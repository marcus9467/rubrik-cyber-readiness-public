"""Identity inventory for restart planning: AD domains and domain controllers, Entra directories, Okta tenants.

Named `directory` so it does not collide with the existing `identity` section (RSC users). Verified ops:
activeDirectoryDomains, activeDirectoryDomainControllers, azureAdDirectories. Okta has no dedicated query; its
tenants are read through snappableConnection with objectType OKTA_TENANT (enum verified on ObjectTypeEnum).
"""
from ._estate_common import is_protected_sla, not_assessed, paginate_capped

DOMAINS_Q = """
query AdDomains($after: String) {
  activeDirectoryDomains(after: $after, first: 500) {
    count
    nodes { id domainName isArchived effectiveSlaDomain { id name } }
    pageInfo { hasNextPage endCursor }
  }
}
"""

DCS_Q = """
query AdDomainControllers($after: String) {
  activeDirectoryDomainControllers(after: $after, first: 500) {
    count
    nodes { id hostname isRelic effectiveSlaDomain { id name } newestSnapshot { date } }
    pageInfo { hasNextPage endCursor }
  }
}
"""

ENTRA_Q = """
query EntraDirectories($after: String) {
  azureAdDirectories(after: $after, first: 500) {
    count
    nodes { id domainName isRelic isIntuneEnabled effectiveSlaDomain { id name } latestSnapshotTime }
    pageInfo { hasNextPage endCursor }
  }
}
"""

OKTA_Q = """
query OktaTenants($after: String) {
  snappableConnection(
    after: $after
    first: 100
    filter: {objectType: [OKTA_TENANT], objectState: [ACTIVE]}
  ) {
    count
    nodes { id fid name protectionStatus lastSnapshot slaDomain { name } }
    pageInfo { hasNextPage endCursor }
  }
}
"""

CAP = 5000


def _sub(fn, client):
    try:
        return fn(client)
    except Exception as e:  # one identity source failing must not hide the others
        return not_assessed(e)


def _domains(client):
    nodes, count, _ = paginate_capped(client, DOMAINS_Q, "activeDirectoryDomains", CAP)
    return [{"id": n["id"], "name": n["domainName"], "protected": is_protected_sla(n.get("effectiveSlaDomain")),
             "slaName": (n.get("effectiveSlaDomain") or {}).get("name"), "lastSnapshot": None}
            for n in nodes if not n.get("isArchived")]


def _dcs(client):
    nodes, count, _ = paginate_capped(client, DCS_Q, "activeDirectoryDomainControllers", CAP)
    return [{"id": n["id"], "name": n["hostname"], "protected": is_protected_sla(n.get("effectiveSlaDomain")),
             "slaName": (n.get("effectiveSlaDomain") or {}).get("name"),
             "lastSnapshot": (n.get("newestSnapshot") or {}).get("date")}
            for n in nodes if not n.get("isRelic")]


def _ad(client):
    out = {}
    for key, fn in (("domains", _domains), ("domainControllers", _dcs)):
        try:
            out[key] = fn(client)
        except Exception as e:
            out[key] = not_assessed(e)
    if all(isinstance(v, dict) for v in out.values()):
        return not_assessed("both AD queries failed")
    return out


def _entra(client):
    nodes, count, _ = paginate_capped(client, ENTRA_Q, "azureAdDirectories", CAP)
    return {"directories": [
        {"id": n["id"], "name": n["domainName"], "protected": is_protected_sla(n.get("effectiveSlaDomain")),
         "slaName": (n.get("effectiveSlaDomain") or {}).get("name"), "lastSnapshot": n.get("latestSnapshotTime"),
         "intuneEnabled": bool(n.get("isIntuneEnabled"))}
        for n in nodes if not n.get("isRelic")]}


def _okta(client):
    nodes, count, _ = paginate_capped(client, OKTA_Q, "snappableConnection", CAP)
    return {"tenants": [
        {"id": n.get("fid") or n["id"], "name": n["name"], "protected": n.get("protectionStatus") == "Protected",
         "slaName": (n.get("slaDomain") or {}).get("name"), "lastSnapshot": n.get("lastSnapshot")}
        for n in nodes]}


def collect(client):
    ad = _sub(_ad, client)
    entra = _sub(_entra, client)
    okta = _sub(_okta, client)
    parts = {"ad": ad, "entra": entra, "okta": okta}
    if all(p.get("notAssessed") for p in parts.values()):
        return not_assessed("every directory query failed: " + "; ".join(p["error"] for p in parts.values()))
    return parts
