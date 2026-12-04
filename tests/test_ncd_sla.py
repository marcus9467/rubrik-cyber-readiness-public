"""NAS Cloud Direct SLAs.

A real tenant's Cloud Direct shares named SLAs that the default SLA listing never returned. On a lab tenant the
same pattern showed three of four referenced ids refused by id as "not authorized", even for an admin role: the SLA
exists but RSC will not show it, so its retention lock and immutability are unknown. The collector now asks for NCD
SLAs by type, then by id, and names any it still cannot read. Synthetic data only.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from collectors import sla  # noqa: E402
from redact import redact_bundle  # noqa: E402
from score import score  # noqa: E402


def _sla(sid, name, locked=False, types=("VSPHERE_OBJECT_TYPE",)):
    return {"id": sid, "name": name, "isRetentionLockedSla": locked, "retentionLockMode": "NO_MODE",
            "protectedObjectCount": 1, "objectTypes": list(types), "isDefault": False, "isArchived": False,
            "archivalSpecs": [], "replicationSpecsV2": [], "baseFrequency": {"duration": 1, "unit": "DAYS"}}


class Stub:
    """Answers the four SLA collector queries by operation name."""

    def __init__(self, default, by_type, shares, by_id):
        self.default, self.by_type, self.shares, self.by_id = default, by_type, shares, by_id
        self.id_calls = []

    def paginate(self, gql, path):
        if "query NcdSlas(" in gql:
            return list(self.by_type)
        if "query NcdShareSlas(" in gql:
            return list(self.shares)
        return list(self.default)

    def query(self, gql, variables=None, strict=False):
        assert "query SlaById(" in gql and strict, "by-id lookups must fail loudly so a refusal is not read as absent"
        self.id_calls.append(variables["id"])
        found = self.by_id.get(variables["id"])
        if found == "denied":
            raise RuntimeError("Objects are not authorized. Your RSC role doesn't include the 'View SLA Domain' "
                               "(VIEW_SLA) permission for the relevant objects.")
        return {"slaDomain": found}


def _share(sid, name, policy=None):
    return {"effectiveSlaDomain": {"id": sid, "name": name}, "ncdPolicyName": "", "policyName": policy or name}


def test_ncd_slas_found_by_type_and_by_id_and_unreadable_ones_named():
    c = Stub(default=[_sla("v-1", "Gold")],
             by_type=[_sla("n-type", "NCD-ByType", types=("NCD_OBJECT_TYPE",))],
             shares=[_share("n-type", "NCD-ByType"), _share("n-id", "NCD-ById"), _share("n-denied", "NCD-Denied"),
                     _share("n-gone", "NCD-Gone"), _share("UNPROTECTED", "UNPROTECTED", policy="")],
             by_id={"n-id": _sla("n-id", "NCD-ById", locked=True, types=("NCD_OBJECT_TYPE",)),
                    "n-denied": "denied"})
    out = sla.collect(c)
    ids = {s["id"] for s in out["slas"]}
    assert ids == {"v-1", "n-type", "n-id"}, "type-filtered and by-id NCD SLAs join the list"
    assert c.id_calls == ["n-id", "n-denied", "n-gone"], "only ids still missing after the type query are fetched"
    # A refusal is not an absence: the SLA exists but RSC will not show it.
    assert out["ncd"] == {"referenced": 4, "resolved": 2, "unreadable": ["NCD-Denied"], "notFound": ["NCD-Gone"],
                          "policyNames": ["NCD-ById", "NCD-ByType", "NCD-Denied", "NCD-Gone"]}
    assert out["retentionLocked"] == 1 and "errors" not in out


def test_ncd_query_failure_is_partial_not_fatal():
    class Boom(Stub):
        def paginate(self, gql, path):
            if "query NcdShareSlas(" in gql:
                raise PermissionError("denied")
            return super().paginate(gql, path)
    out = sla.collect(Boom(default=[_sla("v-1", "Gold")], by_type=[], shares=[], by_id={}))
    assert out["total"] == 1 and out["errors"] == ["ncd shares: denied"]


def test_derived_queries_are_balanced():
    for q in (sla.NCD_SLA_Q, sla.SLA_BY_ID_Q, sla.NCD_SHARE_SLA_Q):
        assert q.count("{") == q.count("}"), q
    assert "NCD_OBJECT_TYPE" in sla.NCD_SLA_Q and "slaDomain(id: $id)" in sla.SLA_BY_ID_Q


def _bundle(ncd):
    return {"customer": "Synthetic", "status": {"sla": "ok"}, "data": {"sla": {
        "total": 2, "retentionLocked": 2, "inUse": 2, "inUseLocked": 2, "objectsOnLockedSlas": 2,
        "objectsOnAnySla": 2, "withArchival": 0, "withImmutableArchival": 0, "withReplication": 0,
        "lockModes": [], "slas": [], "ncd": ncd}}}


def test_s5_fires_only_for_unreadable_ncd_slas():
    from test_score import hardened

    def scored(ncd):
        b = hardened()
        if ncd is not None:
            b["data"]["sla"]["ncd"] = ncd
        return {f["id"]: f for f in score(b)["findings"]}
    hit = scored({"referenced": 2, "resolved": 1, "unreadable": ["NCD-X"], "policyNames": ["NCD-X"]})
    assert "S-5" in hit and "1 NAS Cloud Direct SLA Domain" in hit["S-5"]["evidence"]
    assert "S-5" not in scored({"referenced": 1, "resolved": 1, "unreadable": [], "policyNames": []})
    assert "S-5" not in scored(None), "older bundles without ncd"


def test_redaction_pseudonymizes_ncd_policy_names():
    b = _bundle({"referenced": 1, "resolved": 0, "unreadable": ["Epic-Blob-Policy"],
                 "policyNames": ["Epic-Blob-Policy"]})
    red, _ = redact_bundle(b)
    ncd = red["data"]["sla"]["ncd"]
    assert "Epic-Blob-Policy" not in str(red)
    assert ncd["unreadable"] == ncd["policyNames"], "one name keeps one pseudonym"
