"""Shared helpers for the restart estate collectors (protected, directory, saas). Read-only: queries only."""

# Effective SLA ids that mean "no protection". Same set inventory.py uses.
UNPROTECTED_SLA_IDS = {"UNPROTECTED", "DO_NOT_PROTECT"}

COUNT_Q = "query($f: SnappableFilterInput){snappableConnection(first:1, filter:$f){count}}"


def short_error(e):
    """One short reason. A not-entitled answer is a permission gap on the assessment account, not a finding."""
    text = str(e)
    if "not entitled" in text.lower():
        return "NOT_ENTITLED: the assessment account's role cannot read this resource"
    return text[:200]


def not_assessed(e):
    return {"error": short_error(e), "notAssessed": True}


def is_protected_sla(sla):
    """True when an effectiveSlaDomain {id name} value carries a real SLA."""
    return bool(sla) and sla.get("id") not in UNPROTECTED_SLA_IDS and bool(sla.get("id"))


def snappable_count(client, flt):
    return client.query(COUNT_Q, {"f": flt})["snappableConnection"]["count"]


def paginate_capped(client, gql, path, cap, variables=None):
    """Walk a connection but stop once `cap` nodes are held. Returns (nodes, count, truncated).

    `gql` must declare $after and select count and pageInfo. `count` is the server total, never len(nodes)."""
    nodes, after, count = [], None, None
    while True:
        data = client.query(gql, {**(variables or {}), "after": after})
        conn = data
        for key in path.split("."):
            conn = conn[key]
        if count is None:
            count = conn.get("count")
        nodes.extend(conn["nodes"])
        info = conn["pageInfo"]
        if not info["hasNextPage"]:
            return nodes, count, False
        if len(nodes) >= cap:
            return nodes[:cap], count, True
        after = info["endCursor"]
