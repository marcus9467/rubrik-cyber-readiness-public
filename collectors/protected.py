"""Protected inventory: active, protected objects with last snapshot, so protection is known per object.

Fields are verified on RSC type Snappable (snappableConnection). Rows are capped; the server `count` is always
reported next to `returned` and `truncated`, so a capped list never reads as the whole estate.
"""
from ._estate_common import not_assessed, paginate_capped, snappable_count

DEFAULT_CAP = 5000

PROTECTED_Q = """
query Protected($after: String) {
  snappableConnection(
    after: $after
    first: 500
    filter: {protectionStatus: [Protected], objectState: [ACTIVE]}
  ) {
    count
    nodes {
      id fid name objectType complianceStatus lastSnapshot protectedOn
      slaDomain { name }
      cluster { name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""


def _row(n):
    return {
        "fid": n.get("fid") or n.get("id"),
        "name": n.get("name"),
        "objectType": n.get("objectType"),
        "clusterName": (n.get("cluster") or {}).get("name") or "unknown",
        "slaName": (n.get("slaDomain") or {}).get("name"),
        "lastSnapshot": n.get("lastSnapshot"),
        "complianceStatus": n.get("complianceStatus"),
        "protectedOn": n.get("protectedOn"),
    }


def _dedupe(rows):
    """The same object is listed once per replicating cluster under one id. Keep the first."""
    seen, out = set(), []
    for r in rows:
        if r["fid"] in seen:
            continue
        seen.add(r["fid"])
        out.append(r)
    return out


def _by_type(rows):
    groups = {}
    for r in rows:
        g = groups.setdefault(r["objectType"], {"key": r["objectType"], "count": 0,
                                                "lastSnapshotOldest": None, "lastSnapshotNewest": None})
        g["count"] += 1
        ls = r["lastSnapshot"]
        if ls:
            if g["lastSnapshotOldest"] is None or ls < g["lastSnapshotOldest"]:
                g["lastSnapshotOldest"] = ls
            if g["lastSnapshotNewest"] is None or ls > g["lastSnapshotNewest"]:
                g["lastSnapshotNewest"] = ls
    return sorted(groups.values(), key=lambda g: (-g["count"], str(g["key"])))


def collect(client, cap=DEFAULT_CAP):
    try:
        nodes, count, truncated = paginate_capped(client, PROTECTED_Q, "snappableConnection", cap)
        rows = _dedupe([_row(n) for n in nodes])
        by_type = _by_type(rows)
        note = "byType is computed over the returned rows."
        if truncated:
            # Exact per-type counts, one count-only query per type seen. A type absent from the returned rows
            # is not listed, so say so.
            try:
                for g in by_type:
                    g["count"] = snappable_count(client, {"objectState": ["ACTIVE"], "protectionStatus": ["Protected"],
                                                          "objectType": [g["key"]]})
                note = ("Truncated: byType count is exact per type seen in the returned rows; lastSnapshotOldest "
                        "and lastSnapshotNewest cover the returned rows only; types absent from them are not listed.")
            except Exception:
                note = "Truncated: byType is over the returned rows only, counts are not exact."
        return {
            "count": count,
            "returned": len(rows),
            "truncated": truncated,
            "cap": cap,
            "rows": rows,
            "byType": by_type,
            "byTypeNote": note,
        }
    except Exception as e:  # record and continue
        return not_assessed(e)
