"""SaaS and DevOps inventory for restart planning: M365 orgs, MVC profiles, Google Workspace, GitHub, Azure DevOps.

Verified ops: o365Orgs (effectiveSlaDomain, unprotectedUsersCount), m365Mvc (count only, orgId required),
devOpsProtectedObjectCountSummary (protectedCount, totalCount). gitHubRepositories and azureDevOpsRepositories need
an ancestorId (a hierarchy root id) that the collector cannot know without a further lookup, so repo counts come from
devOpsProtectedObjectCountSummary, with snappableConnection counts as the fallback. Google Workspace has no
dedicated query; it is counted through snappableConnection on the four GWS ObjectTypeEnum values.

O365Org.workloadSummary needs a required workloadTypes argument and failed the whole section on a live tenant
(2026-11-11 pilot), so it is not queried. The per-workload M365 split comes from snappableConnection counts over the
O365 object types instead.
"""
from ._estate_common import is_protected_sla, not_assessed, paginate_capped, snappable_count

ORGS_Q = """
query M365Orgs($after: String) {
  o365Orgs(after: $after, first: 100) {
    count
    nodes {
      id name unprotectedUsersCount
      effectiveSlaDomain { id name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

MVC_Q = """
query Mvc($orgId: UUID!) {
  m365Mvc(orgId: $orgId, first: 1) { count }
}
"""

DEVOPS_Q = """
query DevOpsSummary($t: ManagedObjectType!) {
  devOpsProtectedObjectCountSummary(objectType: $t) { protectedCount totalCount }
}
"""

# ObjectTypeEnum values for the M365 split (catalog sa-m365 unprotected_types).
M365_TYPES = ["O365Mailbox", "O365Onedrive", "O365SharePointDrive", "O365SharePointList", "O365Site", "O365Teams",
              "O365Calendar"]

GWS_TYPES = ["GOOGLE_WORKSPACE_USER_MAILBOX", "GOOGLE_WORKSPACE_USER_DRIVE", "GOOGLE_WORKSPACE_SHARED_DRIVE",
             "GOOGLE_WORKSPACE_GROUPS_METADATA"]


def _m365(client):
    nodes, count, _ = paginate_capped(client, ORGS_Q, "o365Orgs", 1000)
    orgs, mvc, mvc_ok = [], 0, True
    for n in nodes:
        orgs.append({"id": n["id"], "name": n["name"],
                     "protected": is_protected_sla(n.get("effectiveSlaDomain")),
                     "unprotectedUsers": n.get("unprotectedUsersCount")})
        try:
            mvc += client.query(MVC_Q, {"orgId": n["id"]})["m365Mvc"]["count"]
        except Exception:
            mvc_ok = False
    by_wl = []
    if nodes:
        base = {"objectState": ["ACTIVE"]}
        for t in M365_TYPES:
            n = snappable_count(client, {**base, "objectType": [t]})
            p = snappable_count(client, {**base, "objectType": [t], "protectionStatus": ["Protected"]})
            if n:
                by_wl.append({"key": t, "protected": p, "unprotected": max(n - p, 0)})
    return {"orgs": orgs, "byWorkload": by_wl,
            "mvcProfiles": mvc if mvc_ok else None,
            **({} if mvc_ok else {"mvcNote": "m365Mvc failed for at least one org; count not reported"})}


def _gws(client):
    base = {"objectState": ["ACTIVE"]}
    by_type, total, prot = [], 0, 0
    for t in GWS_TYPES:
        n = snappable_count(client, {**base, "objectType": [t]})
        p = snappable_count(client, {**base, "objectType": [t], "protectionStatus": ["Protected"]})
        by_type.append({"key": t, "objects": n, "protected": p})
        total += n
        prot += p
    return {"objects": total, "protected": prot, "byType": by_type}


def _devops(client, otype):
    try:
        s = client.query(DEVOPS_Q, {"t": otype})["devOpsProtectedObjectCountSummary"]
        return {"repos": s["totalCount"], "protected": s["protectedCount"], "source": "devOpsProtectedObjectCountSummary"}
    except Exception:
        flt = {"objectState": ["ACTIVE"], "objectType": [otype]}
        return {"repos": snappable_count(client, flt),
                "protected": snappable_count(client, {**flt, "protectionStatus": ["Protected"]}),
                "source": "snappableConnection"}


def _sub(fn, *args):
    try:
        return fn(*args)
    except Exception as e:  # one SaaS source failing must not hide the others
        return not_assessed(e)


def collect(client):
    parts = {
        "m365": _sub(_m365, client),
        "gws": _sub(_gws, client),
        "github": _sub(_devops, client, "GITHUB_REPOSITORY"),
        "ado": _sub(_devops, client, "AZURE_DEVOPS_REPOSITORY"),
    }
    if all(p.get("notAssessed") for p in parts.values()):
        return not_assessed("every SaaS query failed: " + "; ".join(p["error"] for p in parts.values()))
    return parts
