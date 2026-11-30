"""Entitlement telemetry for the restart register (G3). Unknown is the default (D5).

Verified operations and what they can honestly say:

- `allRcvAccountEntitlements.entitlements[].entitlement {tier capacity isReplaced expirationDate}`: Rubrik Cloud
  Vault. `tier` is `RcvTier` = ARCHIVE | BACKUP | RECOVERY. The enum does not say "Premium" or "Standard". RECOVERY is
  the tier that holds the recovery vault, so `rcvTier` reports the highest active tier by that order; mapping RECOVERY
  to the Premium edition is an assumption for the assessor to confirm. `rcv` is yes when at least one entitlement is
  not replaced. An empty list stays unknown (empty telemetry is not proof of absence). Confidence: high for yes.
- `m365LicenseEntitlement {usersEntitled capacityEntitledInBytes}`: `m365` is yes when either is above zero. Zero, null
  or an error stays unknown: the 2026-11-11 pilot tenant returned 0/0 while M365 was protected, so zero is not proof
  of absence. Confidence: high for yes.
- `allLicensedProducts.clusterProducts[]`: `product` is hardware or capacity SKU family (SCALE, CLOUD, E1000, EDGE,
  RVC, ...), not a feature. It is recorded under `products` for context and never mapped to a capability.

identity_recovery, orchestrated_recovery, anomaly, monitoring, hunting, sdd and devops have no verified licence
record in the schema, so they stay `unknown` with source `no_licence_record`. The register must use an assessor
flag for those, or infer `not_enabled` from observed state. Never `no` from empty telemetry.
"""

LICENSED_Q = """
query {
  allLicensedProducts {
    clusterProducts { product numClusters purchasedCapacityBytes registeredCapacityBytes nextExpiringTime }
  }
}
"""

M365_Q = """
query {
  m365LicenseEntitlement { usersEntitled capacityEntitledInBytes }
}
"""

RCV_Q = """
query {
  allRcvAccountEntitlements {
    entitlements { orderNumber entitlement { tier capacity isReplaced expirationDate } }
  }
}
"""

CAPS = ["identity_recovery", "orchestrated_recovery", "anomaly", "monitoring", "hunting", "sdd", "m365", "devops",
        "rcv"]
TIER_ORDER = ["ARCHIVE", "BACKUP", "RECOVERY"]  # lowest to highest


def _cap(entitled="unknown", source="no_licence_record"):
    return {"entitled": entitled, "source": source}


def _rcv(client):
    rows = client.query(RCV_Q)["allRcvAccountEntitlements"].get("entitlements") or []
    live = [r["entitlement"] for r in rows if r.get("entitlement") and not r["entitlement"].get("isReplaced")]
    tiers = [e["tier"] for e in live if e.get("tier") in TIER_ORDER]
    tier = max(tiers, key=TIER_ORDER.index) if tiers else None
    return (_cap("yes", "allRcvAccountEntitlements") if live else _cap("unknown", "allRcvAccountEntitlements:empty"),
            tier)


def _m365(client):
    r = client.query(M365_Q)["m365LicenseEntitlement"] or {}
    users, cap = r.get("usersEntitled"), r.get("capacityEntitledInBytes")
    if (users or 0) > 0 or (cap or 0) > 0:
        return _cap("yes", "m365LicenseEntitlement")
    return _cap("unknown", "m365LicenseEntitlement:zero_or_null")


def _products(client):
    rows = client.query(LICENSED_Q)["allLicensedProducts"].get("clusterProducts") or []
    return [{"product": r.get("product"), "numClusters": r.get("numClusters"),
             "purchasedBytes": r.get("purchasedCapacityBytes"), "expires": r.get("nextExpiringTime")} for r in rows]


def collect(client):
    out = {"capabilities": {c: _cap() for c in CAPS}, "rcvTier": None}
    errors = []
    try:
        out["capabilities"]["rcv"], out["rcvTier"] = _rcv(client)
    except Exception as e:  # one failing query must not blank the others
        errors.append(f"rcv: {str(e)[:150]}")
    try:
        out["capabilities"]["m365"] = _m365(client)
    except Exception as e:
        errors.append(f"m365: {str(e)[:150]}")
    try:
        out["products"] = _products(client)
    except Exception as e:
        errors.append(f"products: {str(e)[:150]}")
    if errors:
        out["errors"] = errors
        if len(errors) == 3:
            return {"error": "; ".join(errors)[:300], "notAssessed": True}
    return out
