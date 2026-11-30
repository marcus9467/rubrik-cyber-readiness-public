"""Restores and recoveries observed in the last 365 days (restart register G2).

One query, `activitySeriesConnection`, filtered to recovery-type activity and a start-time window. Verified:
the filter field `lastActivityType` takes `EventType` (RECOVERY, LOCAL_RECOVERY, ISOLATED_RECOVERY, BULK_RECOVERY,
SCHEDULE_RECOVERY, FAILOVER, TEST_FAILOVER); the returned `lastActivityStatus` is `ActivityStatusEnum`, where the
success values are Success and TaskSuccess (PARTIAL_SUCCESS is not counted as a success); failures are Failure and
TaskFailure. `fid` is the forever id of the object, `objectType` is `ActivityObjectTypeEnum`.

Output: window_days, counts {d30, d90, d365} (all recovery series started inside the window, any status),
byType [{key, lastSuccess, lastFailure}], byObject [{fid, lastSuccess}] (successes only), capped pages, truncated.
An empty result is a real zero for the window only when the query succeeded and was not truncated.
"""
from datetime import datetime, timedelta, timezone

WINDOW_DAYS = 365
PAGE_SIZE = 200
MAX_PAGES = 50  # 10,000 series; truncated is reported when the cap is hit

# EventType values for the filter (verified on ActivitySeriesFilter.lastActivityType).
RECOVERY_TYPES = ["RECOVERY", "LOCAL_RECOVERY", "ISOLATED_RECOVERY", "BULK_RECOVERY", "SCHEDULE_RECOVERY",
                  "FAILOVER", "TEST_FAILOVER"]
# ActivityStatusEnum values on the returned nodes.
SUCCESS = {"Success", "TaskSuccess"}
FAILURE = {"Failure", "TaskFailure"}

SERIES_Q = """
query Restores($after: String, $first: Int, $types: [EventType!], $since: DateTime) {
  activitySeriesConnection(after: $after, first: $first, sortBy: START_TIME, sortOrder: DESC,
                           filters: {lastActivityType: $types, startTimeGt: $since}) {
    count
    nodes { fid objectType lastActivityType lastActivityStatus startTime lastUpdated }
    pageInfo { hasNextPage endCursor }
  }
}
"""


def _parse(ts):
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def summarize(nodes, now, truncated=False):
    d30, d90, d365 = (now - timedelta(days=n) for n in (30, 90, 365))
    counts = {"d30": 0, "d90": 0, "d365": 0}
    by_type, by_obj = {}, {}
    for n in nodes:
        t = _parse(n.get("startTime")) or _parse(n.get("lastUpdated"))
        if t is None:
            continue
        for k, edge in (("d30", d30), ("d90", d90), ("d365", d365)):
            if t >= edge:
                counts[k] += 1
        status = n.get("lastActivityStatus")
        row = by_type.setdefault(n.get("objectType") or "UNKNOWN", {"lastSuccess": None, "lastFailure": None})
        iso = t.isoformat()
        if status in SUCCESS:
            if not row["lastSuccess"] or iso > row["lastSuccess"]:
                row["lastSuccess"] = iso
            fid = n.get("fid")
            if fid and (fid not in by_obj or iso > by_obj[fid]):
                by_obj[fid] = iso
        elif status in FAILURE:
            if not row["lastFailure"] or iso > row["lastFailure"]:
                row["lastFailure"] = iso
    return {
        "window_days": WINDOW_DAYS,
        "counts": counts,
        "byType": [{"key": k, **v} for k, v in sorted(by_type.items())],
        "byObject": [{"fid": k, "lastSuccess": v} for k, v in sorted(by_obj.items())],
        "truncated": truncated,
    }


def collect(client):
    try:
        now = datetime.now(timezone.utc)
        since = (now - timedelta(days=WINDOW_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        nodes, after, truncated = [], None, False
        for page in range(MAX_PAGES):
            conn = client.query(SERIES_Q, {"after": after, "first": PAGE_SIZE, "types": RECOVERY_TYPES,
                                           "since": since})["activitySeriesConnection"]
            nodes.extend(conn["nodes"])
            info = conn["pageInfo"]
            if not info["hasNextPage"]:
                break
            after = info["endCursor"]
            if page == MAX_PAGES - 1:
                truncated = True
        return summarize(nodes, now, truncated)
    except Exception as e:
        return {"error": str(e)[:300], "notAssessed": True}
