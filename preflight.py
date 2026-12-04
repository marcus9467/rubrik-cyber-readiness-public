"""DEPRECATED (2026-12-04): use Invoke-CyberReadiness.ps1 -Preflight, which probes one record per query and finishes
in minutes. This file walks every object (as long as a collection) and will be removed.

Check what a service account can actually read, before a full collection.

Usage: python3 preflight.py --sa ~/.rubrik/<instance>.json

Runs every collector and prints one line per collector and per sub-section that failed, so a role that
is missing a permission shows up as a named gap instead of a silently empty report.
Then probes each restart query on its own, strictly. Several restart collectors fall back quietly when a query is
denied (m365Mvc, devOpsProtectedObjectCountSummary, the licence queries), and a denied nested field comes back null
with partial data, so the collector pass alone can print ok for a role that cannot read them.
Exit code 0 if everything collected, 1 if anything was denied or failed.
"""
import argparse
import sys
from datetime import datetime, timedelta, timezone

from collect import COLLECTORS
from collection_status import failures
from collectors import directory, licensing, protected, recovery, restores, saas
from rsc_client import RscClient


# Permissions whose absence is silent: the collector gets an empty answer, not a denial, so neither the collector
# pass nor the probes can see it. Found by a parity run against a full-admin account (docs/minimum-role.md).
SILENT_PERMS = {
    "VIEW_TPR_POLICY": "quorum policies read as none",
    "VIEW_TPR_CONFIGURATION": "quorum settings read as none",
    "VIEW_ORGANIZATION": "quorum organisations read as none",
    "VIEW_CLUSTER_LICENSES": "cluster licence products read as unknown",
}

OWN_ROLES_Q = "query { currentUser { roles { id name } } }"
ROLE_PERMS_Q = "query R($ids: [String!]!) { getRolesByIds(roleIds: $ids) { name effectivePermissions { operation } } }"


def silent_gaps(client):
    """Return (missing {perm: effect}, None) from the account's own roles, or (None, reason) if they cannot be read."""
    try:
        roles = client.query(OWN_ROLES_Q, strict=True)["currentUser"]["roles"]
        if not roles:
            return None, "the account reports no roles"
        got = client.query(ROLE_PERMS_Q, {"ids": [r["id"] for r in roles]}, strict=True)["getRolesByIds"]
    except Exception as e:
        return None, str(e)
    ops = {p["operation"] for r in got for p in r.get("effectivePermissions") or []}
    return {p: why for p, why in SILENT_PERMS.items() if p not in ops}, None


def _mvc_vars(client):
    """m365Mvc needs a real orgId; with no M365 org there is nothing to probe."""
    nodes = client.query(saas.ORGS_Q, {"after": None}, strict=True)["o365Orgs"]["nodes"]
    return {"orgId": nodes[0]["id"]} if nodes else None


def _series_vars(client):
    since = (datetime.now(timezone.utc) - timedelta(days=restores.WINDOW_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {"after": None, "first": 1, "types": restores.RECOVERY_TYPES, "since": since}


# (name shown to the assessor, query, variables or a callable returning them; None from the callable = skip).
# Every query is the collector's own verified query string, so a probe tests exactly what a full run asks.
PROBES = [
    ("snappableConnection (protected filter)", protected.PROTECTED_Q, {"after": None}),
    ("activeDirectoryDomains", directory.DOMAINS_Q, {"after": None}),
    ("activeDirectoryDomainControllers", directory.DCS_Q, {"after": None}),
    ("azureAdDirectories", directory.ENTRA_Q, {"after": None}),
    ("o365Orgs", saas.ORGS_Q, {"after": None}),
    ("m365Mvc", saas.MVC_Q, _mvc_vars),
    ("devOpsProtectedObjectCountSummary", saas.DEVOPS_Q, {"t": "GITHUB_REPOSITORY"}),
    ("m365LicenseEntitlement", licensing.M365_Q, {}),
    ("allRcvAccountEntitlements", licensing.RCV_Q, {}),
    ("activitySeriesConnection", restores.SERIES_Q, _series_vars),
    ("recoveryPlansBasicInfo.latestRecovery.recoveryType", recovery.PLANS_Q, {"after": None}),
]


# RSC's answer when a tenant feature is off (seen on m365Mvc, rubrik-road-runner 2026-11-12). No permission fixes it,
# so it is not a role problem; the collector already reports that value as unknown.
FEATURE_OFF = "appropriate features enabled"


def probe(client):
    """Yield (name, None | 'skip: reason' | 'n/a: reason' | error) for each restart query, run with strict=True."""
    for name, gql, variables in PROBES:
        try:
            v = variables(client) if callable(variables) else variables
            if v is None:
                yield name, "skip: nothing to test against (no M365 org on this tenant)"
                continue
            client.query(gql, v, strict=True)
            yield name, None
        except Exception as e:
            if FEATURE_OFF in str(e):
                yield name, "n/a: feature not enabled on this tenant (not a permission; reported as unknown)"
            else:
                yield name, str(e)


def main():
    print("preflight.py is deprecated and will be removed. Use Invoke-CyberReadiness.ps1 -ServiceAccount <sa.json> "
          "-Preflight (minutes, not a full walk).", file=sys.stderr)
    ap = argparse.ArgumentParser()
    ap.add_argument("--sa", required=True)
    args = ap.parse_args()
    client = RscClient(args.sa)
    print(f"authenticated to {client.gql_url.split('/api')[0]}")
    bad = 0
    for name, mod in COLLECTORS.items():
        try:
            data = mod.collect(client)
        except Exception as e:
            bad += 1
            print(f"FAIL  {name}: {str(e)[:140]}")
            continue
        sub = list(failures(data))
        if sub:
            bad += len(sub)
            for path, msg in sub:
                print(f"FAIL  {name}.{path}: {msg[:140]}")
        else:
            print(f"ok    {name}")
    print("restart query probes:")
    for name, err in probe(client):
        if err is None:
            print(f"ok    {name}")
        elif err.startswith(("skip:", "n/a:")):
            print(f"{err[:err.index(':')]:<6}{name}: {err[err.index(':') + 2:]}")
        else:
            bad += 1
            print(f"FAIL  {name}: {err[:140]}")
    print("silent-gap permissions (an empty answer, not a denial, if missing):")
    missing, reason = silent_gaps(client)
    if missing is None:
        bad += 1
        print(f"FAIL  could not read this account's role permissions, so these are unverified: {reason[:120]}")
        print(f"      check the role holds {', '.join(SILENT_PERMS)}")
    elif missing:
        for perm, why in missing.items():
            bad += 1
            print(f"FAIL  {perm} not granted: {why}")
    else:
        print("ok    all granted")
    print("all collectors can read" if not bad else f"{bad} problem(s): grant the missing view permissions or "
          "expect those areas to be reported as not assessed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
