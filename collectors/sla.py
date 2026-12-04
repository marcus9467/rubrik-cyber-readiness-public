"""SLA domains: retention lock, replication, archival, and how many objects each protects.

Each SLA also carries its local retention (`localRetentionLimit`, how long snapshots stay on the cluster before
only the archive copy is left) and its total retention (the longest retention in `snapshotSchedule`). Archive
location types are read by the offsite and archive collectors, not here, so no location name enters this section.
"""
from collections import Counter

DAYS = {"MINUTES": 1 / 1440, "HOURS": 1 / 24, "DAYS": 1, "WEEKS": 7, "MONTHS": 30, "QUARTERS": 91, "YEARS": 365}


def days(duration, unit):
    """A Duration in days (months as 30, years as 365). None when either part is missing or the unit is unknown."""
    if duration is None or unit not in DAYS:
        return None
    return duration * DAYS[unit]


def retention_days(s):
    """(local, total) retention in days for one SLA node. Either is None when RSC did not return it.

    local: localRetentionLimit when set. When unset, snapshots stay local for the full retention, so local = total.
    total: the longest retention across the snapshot schedule frequencies."""
    sched = s.get("snapshotSchedule") or {}
    spans = [days((f.get("basicSchedule") or {}).get("retention"), (f.get("basicSchedule") or {}).get("retentionUnit"))
             for f in sched.values() if isinstance(f, dict)]
    spans = [x for x in spans if x is not None]
    total = max(spans) if spans else None
    lim = s.get("localRetentionLimit") or {}
    local = days(lim.get("duration"), lim.get("unit")) if lim else None
    if local is None and "localRetentionLimit" in s and total is not None:
        local = total
    return local, total


_BASIC = "basicSchedule { frequency retention retentionUnit }"
SLA_Q = f"""
query Slas($after: String) {{
  slaDomains(after: $after, first: 200, shouldShowProtectedObjectCount: true) {{
    count
    nodes {{
      id name
      ... on GlobalSlaReply {{
        isRetentionLockedSla retentionLockMode protectedObjectCount objectTypes
        isDefault isArchived
        archivalSpecs {{ isComplianceImmutabilityEnabled threshold thresholdUnit }}
        replicationSpecsV2 {{ retentionDuration {{ duration unit }} }}
        baseFrequency {{ duration unit }}
        localRetentionLimit {{ duration unit }}
        snapshotSchedule {{
          minute {{ {_BASIC} }} hourly {{ {_BASIC} }} daily {{ {_BASIC} }} weekly {{ {_BASIC} }}
          monthly {{ {_BASIC} }} quarterly {{ {_BASIC} }} yearly {{ {_BASIC} }}
        }}
      }}
    }}
    pageInfo {{ hasNextPage endCursor }}
  }}
}}
"""


# NAS Cloud Direct. On a customer tenant the SLA names its shares used were absent from the default listing, so the
# NCD SLAs are asked for by type, then by id for any a share still points at. An id RSC refuses to show (not
# authorized, even for an admin role on a lab tenant) or cannot find is named, never dropped silently.
NCD_SLA_Q = SLA_Q.replace("query Slas($after: String)", "query NcdSlas($after: String)").replace(
    "shouldShowProtectedObjectCount: true)",
    "shouldShowProtectedObjectCount: true, filter: [{field: OBJECT_TYPE, objectTypeList: [NCD_OBJECT_TYPE]}])")
NCD_SHARE_SLA_Q = """
query NcdShareSlas($after: String) {
  cloudDirectNasShares(after: $after, first: 500) {
    count
    nodes { effectiveSlaDomain { id name } ncdPolicyName policyName }
    pageInfo { hasNextPage endCursor }
  }
}
"""
_SLA_FIELDS = SLA_Q[SLA_Q.index("      id name"):SLA_Q.index("    pageInfo")].rstrip()
_SLA_FIELDS = _SLA_FIELDS[:_SLA_FIELDS.rindex("}")].rstrip()  # drop the closing brace of nodes { }
SLA_BY_ID_Q = f"""
query SlaById($id: UUID!) {{
  slaDomain(id: $id) {{
{_SLA_FIELDS}
  }}
}}
"""
PSEUDO_SLA_IDS = {"UNPROTECTED", "DO_NOT_PROTECT", "INHERIT"}


def _ncd(client, known):
    """NCD SLAs missing from the default listing. Adds them to `known` (id -> sla) and returns
    (extra slas, summary, errors)."""
    extra, errors = [], []
    try:
        for s in client.paginate(NCD_SLA_Q, "slaDomains"):
            if s.get("id") not in known:
                known[s["id"]] = s
                extra.append(s)
    except Exception as e:
        errors.append(f"ncd slas: {str(e)[:150]}")
    referenced, policies = {}, set()
    try:
        for n in client.paginate(NCD_SHARE_SLA_Q, "cloudDirectNasShares"):
            sla = n.get("effectiveSlaDomain") or {}
            if sla.get("id") and sla["id"] not in PSEUDO_SLA_IDS:
                referenced[sla["id"]] = sla.get("name")
            for p in (n.get("ncdPolicyName"), n.get("policyName")):
                if p and p not in PSEUDO_SLA_IDS:
                    policies.add(p)
    except Exception as e:
        errors.append(f"ncd shares: {str(e)[:150]}")
    unreadable, missing = [], []
    for sid, name in referenced.items():
        if sid in known:
            continue
        try:
            s = (client.query(SLA_BY_ID_Q, {"id": sid}, strict=True) or {}).get("slaDomain")
        except Exception as e:
            # Seen on a lab tenant even with an admin role: "not authorized ... VIEW_SLA for the relevant objects".
            # The SLA exists but RSC will not show it, so its settings are unknown, not absent.
            (unreadable if "authoriz" in str(e).lower() else missing).append(name or sid)
            continue
        if s and s.get("id"):
            known[s["id"]] = s
            extra.append(s)
        else:
            missing.append(name or sid)
    summary = {"referenced": len(referenced), "resolved": len(referenced) - len(unreadable) - len(missing),
               "unreadable": sorted(unreadable), "notFound": sorted(missing), "policyNames": sorted(policies)}
    return extra, summary, errors


def collect(client):
    slas = client.paginate(SLA_Q, "slaDomains")
    extra, ncd, errors = _ncd(client, {s["id"]: s for s in slas if s.get("id")})
    slas = slas + extra
    # Skip the pseudo-SLAs RSC returns for unprotected / do-not-protect, they have no config.
    real = [s for s in slas if "isRetentionLockedSla" in s and not s.get("isArchived")]
    locked = [s for s in real if s["isRetentionLockedSla"]]
    in_use = [s for s in real if s["protectedObjectCount"] > 0]
    return {
        "total": len(real),
        "retentionLocked": len(locked),
        "inUse": len(in_use),
        "inUseLocked": sum(s["isRetentionLockedSla"] for s in in_use),
        "objectsOnLockedSlas": sum(s["protectedObjectCount"] for s in locked),
        "objectsOnAnySla": sum(s["protectedObjectCount"] for s in real),
        "withArchival": sum(bool(s["archivalSpecs"]) for s in real),
        "withImmutableArchival": sum(
            any(a["isComplianceImmutabilityEnabled"] for a in s["archivalSpecs"]) for s in real
        ),
        "withReplication": sum(bool(s["replicationSpecsV2"]) for s in real),
        "lockModes": [{"key": k, "count": n} for k, n in Counter(s["retentionLockMode"] for s in real).most_common()],
        "slas": real,
        "ncd": ncd,
        **({"errors": errors} if errors else {}),
    }
