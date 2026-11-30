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


def collect(client):
    slas = client.paginate(SLA_Q, "slaDomains")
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
    }
