"""Find Tier-0 assets that RSC itself labels as Tier-0 by object type.

Tier-0 here means assets whose loss stops recovery of everything else: identity (AD domain controllers, forests,
Entra, Okta) and the virtualization management plane (vCenter). Only the RSC object type counts as evidence
("structural", high confidence).

There is deliberately no name matching. Guessing criticality from a VM name ("dc01", "vcenter") is wrong too often
in both directions, and object names are redacted in the bundle a customer sends. Every other Tier-0 server comes
from the customer naming it, never from a heuristic. The report says so.
"""

STRUCTURAL_TYPES = {
    "ACTIVE_DIRECTORY_DOMAIN_CONTROLLER": "Active Directory domain controller",
    "ACTIVE_DIRECTORY_DOMAIN": "Active Directory domain",
    "ACTIVE_DIRECTORY_FOREST": "Active Directory forest",
    "AZURE_AD_DIRECTORY": "Entra ID directory",
    "OKTA_TENANT": "Okta tenant",
    "VSPHERE_VCENTER": "vCenter",
}


def classify(row):
    """Return (kind, "structural") for an inventory row whose object type is Tier-0, else None."""
    t = STRUCTURAL_TYPES.get(row.get("objectType"))
    return (t, "structural") if t else None


def find(rows):
    """Tier-0 candidates among rows, one per (objectType, name).

    RSC lists an object once per cluster that sees it, so rows repeat. The name is used only to dedupe rows of a
    type already known to be Tier-0, never to decide that something is Tier-0.
    """
    seen = {}
    for r in rows:
        c = classify(r)
        if not c:
            continue
        key = (r["objectType"], r["name"])
        e = seen.setdefault(key, {"name": r["name"], "objectType": r["objectType"], "kind": c[0],
                                  "confidence": c[1], "statuses": set(), "clusters": set()})
        e["statuses"].add(r.get("protectionStatus"))
        e["clusters"].add(r.get("clusterName") or "unknown")
    out = []
    for e in seen.values():
        e["statuses"], e["clusters"] = sorted(e["statuses"], key=str), sorted(e["clusters"])
        out.append(e)
    out.sort(key=lambda e: (e["kind"], e["name"]))
    return out
