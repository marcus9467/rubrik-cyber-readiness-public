"""Per-object placement: brik, intended archive (SLA) and actual archive (RSC's per-object reports)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from collectors import placement  # noqa: E402
from redact import redact_bundle  # noqa: E402

SLAS = [
    {"id": "s-rcv", "archivalSpecs": [{"archivalLocationToClusterMapping": [
        {"cluster": {"id": "c1"}, "location": {"name": "vault-a", "targetType": "RCS_AZURE"}}]}]},
    {"id": "s-own", "archivalSpecs": [{"archivalLocationToClusterMapping": [
        {"cluster": {"id": "c1"}, "location": {"name": "nfs-site", "targetType": "NFS"}}]}]},
    {"id": "s-both", "archivalSpecs": [{"archivalLocationToClusterMapping": [
        {"cluster": {"id": "c1"}, "location": {"name": "vault-a", "targetType": "RCV_AWS"}},
        {"cluster": {"id": "c1"}, "location": {"name": "my-s3", "targetType": "AWS"}}]}]},
    {"id": "s-other-cluster", "archivalSpecs": [{"archivalLocationToClusterMapping": [
        {"cluster": {"id": "c9"}, "location": {"name": "vault-a", "targetType": "RCS_AZURE"}}]}]},
    {"id": "s-none", "archivalSpecs": []},
]
TARGETS = [{"id": "t-rcv", "name": "vault-a", "targetType": "RCS_AZURE"},
           {"id": "t-nfs", "name": "nfs-site", "targetType": "NFS"},
           {"id": "t-bad", "name": "vault-bad", "targetType": "RCS_AZURE"}]


def obj(fid, sla, archived=0, cluster="c1", **kw):
    return {"id": fid, "fid": fid, "name": "vm-" + fid, "objectType": "VmwareVirtualMachine", "location": "/dc/" + fid,
            "localSnapshots": 5, "localStorage": 1000, "replicaSnapshots": 0, "replicaStorage": 0,
            "archiveSnapshots": archived, "archiveStorage": archived * 100, "latestArchivalSnapshot": None,
            "archivalComplianceStatus": None, "slaDomain": {"id": sla, "name": sla},
            "cluster": {"id": cluster, "name": "brik-" + cluster}, **kw}


def info(fid, loc="", ltype="", rcv=False, tier="STANDARD", usage=100):
    return {"workloadFid": fid, "archivalLocationName": loc, "locationType": ltype, "isRcv": rcv, "storageTier": tier,
            "storageUsage": usage, "numActiveSnapshots": 3, "latestArchivedSnapshotDate": "2026-11-09T00:00:00Z"}


class Client:
    """Serves every query the collector makes. per_target maps a target id to its rows, or to an Exception."""
    def __init__(self, nodes, has_next=False, cloud_native=(), per_target=None, ncd=(), ncd_error=None, cn_error=None):
        self.nodes, self.has_next = nodes, has_next
        self.cloud_native, self.per_target = list(cloud_native), per_target or {}
        self.ncd, self.ncd_error, self.cn_error = list(ncd), ncd_error, cn_error

    def paginate(self, q, path, variables=None):
        if path == "slaDomains":
            return SLAS
        if path == "targets":
            return TARGETS
        if path == "allArchivalPerObjectInfo":
            if self.cn_error:
                raise self.cn_error
            return self.cloud_native
        if path == "archivalPerObjectInfo":
            rows = self.per_target.get(variables["input"], [])
            if isinstance(rows, Exception):
                raise rows
            return rows
        if path == "cloudDirectNasShares":
            if self.ncd_error:
                raise self.ncd_error
            return self.ncd
        raise AssertionError(path)

    def query(self, q, v):
        return {"snappableConnection": {"count": len(self.nodes) + (7 if self.has_next else 0), "nodes": self.nodes,
                                        "pageInfo": {"hasNextPage": self.has_next, "endCursor": "x"}}}


def by_fid(out):
    return {r["fid"]: r for r in out["rows"]}


def test_sla_intent_is_kept_apart_from_actual_archive():
    out = placement.collect(Client([obj("a", "s-rcv", 3), obj("b", "s-own", 2), obj("c", "s-both", 4),
                                    obj("d", "s-none")]))
    r = by_fid(out)
    assert [r[k]["archiveDestination"] for k in "abcd"] == ["rcv", "self-hosted", "both", "none"]
    assert r["a"]["clusterName"] == "brik-c1" and r["a"]["archiveBytes"] == 300


def test_actual_comes_from_the_per_target_report_with_the_target_supplying_the_location():
    # archivalPerObjectInfo leaves the five location fields empty; the target being read names the location.
    out = placement.collect(Client([obj("a", "s-rcv", 3), obj("b", "s-own", 2)],
                                   per_target={"t-rcv": [info("a")], "t-nfs": [info("b")]}))
    r = by_fid(out)
    assert r["a"]["actual"][0]["name"] == "vault-a" and r["a"]["actual"][0]["class"] == "rcv"
    assert r["a"]["archive"] == "rcv"
    assert r["b"]["actual"][0]["class"] == "other" and r["b"]["archive"] == "self-hosted"


def test_actual_wins_over_an_sla_that_names_no_target():
    # Cloud-native and Cloud Direct SLAs carry no archive spec, so the SLA alone would say none.
    out = placement.collect(Client([obj("a", "s-none", 2)],
                                   cloud_native=[info("a", "cnp-eastus", "AZURE", tier="COOL")]))
    row = by_fid(out)["a"]
    assert row["archiveDestination"] == "none" and row["actualDestination"] == "self-hosted"
    assert row["archive"] == "self-hosted" and row["actual"][0]["tier"] == "COOL"


def test_configured_but_nothing_archived_when_the_report_has_no_entry():
    r = by_fid(placement.collect(Client([obj("a", "s-rcv", 0), obj("b", "s-none", 0)])))
    assert r["a"]["archive"] == "configured, none archived"
    assert r["b"]["archive"] == "none configured"


def test_a_failed_source_makes_archived_objects_unknown_not_unarchived():
    out = placement.collect(Client([obj("a", "s-none", 2), obj("b", "s-none", 0)], cn_error=RuntimeError("denied")))
    r = by_fid(out)
    assert r["a"]["archive"].startswith("unknown")
    assert r["b"]["archive"] == "none configured"  # nothing was ever archived, so a failure changes nothing
    assert "cloudNative" in out["actualErrors"]


def test_a_target_rsc_cannot_count_is_recorded_and_the_rest_still_read():
    out = placement.collect(Client([obj("a", "s-rcv", 3), obj("b", "s-none", 2)],
                                   per_target={"t-rcv": [info("a")], "t-bad": RuntimeError("internal error")}))
    err = out["actualErrors"]["dataCenter"]
    assert err["partial"] is True and [u["name"] for u in err["unread"]] == ["vault-bad"]
    r = by_fid(out)
    assert r["a"]["archive"] == "rcv"
    assert r["b"]["archive"].startswith("unknown")  # archived somewhere, and a target went unread


def test_cloud_direct_share_answers_for_its_snappable_and_is_not_listed_twice():
    share = {"id": "x", "name": "share-x", "exportPath": "/vol/x", "isRelic": False, "isArchived": False,
             "effectiveSlaDomain": {"id": "n", "name": "NCD-SLA"}, "cloudDirectNasSystem": {"name": "ontap-1"},
             "targets": {"targets": [{"name": "rcv-bucket", "provider": "rcvazs", "region": "eastus", "tier": "Cool"}]}}
    other = dict(share, id="y", name="share-y", targets={"targets": []})
    out = placement.collect(Client([obj("x", "s-none", 1, objectType="CLOUD_DIRECT_NAS_EXPORT")], ncd=[share, other]))
    row = by_fid(out)["x"]
    assert row["archive"] == "rcv" and row["actual"][0]["type"] == "RCS_AZURE"
    assert [s["fid"] for s in out["ncdShares"]] == ["y"]
    assert out["ncdShares"][0]["archive"] == "none configured"


def test_cloud_direct_provider_codes_map_to_rcv_or_the_customers_own_cloud():
    e = placement._ncd_entry
    assert (e({"provider": "rcvazs"})["class"], e({"provider": "s3"})["class"], e({"provider": "azs"})["class"]) == \
           ("rcv", "cloud", "cloud")
    assert e({"provider": "weird"})["class"] == "other"


def test_target_for_another_cluster_does_not_apply():
    r = by_fid(placement.collect(Client([obj("a", "s-other-cluster", 0, cluster="c1"),
                                         obj("b", "s-other-cluster", 1, cluster="c9")])))
    assert r["a"]["archiveDestination"] == "none"
    assert r["b"]["archiveDestination"] == "rcv"


def test_unknown_target_type_is_other_storage_never_rcv_or_cloud():
    assert [placement.target_class(t) for t in ("RCS_AZURE", "RCV_GCP", "AWS", "TAPE", "S3_COMPATIBLE", None)] == \
           ["rcv", "rcv", "cloud", "other", "other", "other"]


def test_truncation_reports_server_count_and_summary_by_brik():
    out = placement.collect(Client([obj("a", "s-rcv", 1), obj("b", "s-rcv", 1, cluster="c2")], has_next=True), cap=2)
    assert out["count"] == 9 and out["returned"] == 2 and out["truncated"] is True
    assert {g["key"] for g in out["byBrik"]} == {"brik-c1", "brik-c2"}


def test_query_failure_is_recorded_not_raised():
    class Boom(Client):
        def paginate(self, q, path, variables=None):
            raise RuntimeError("denied")
    out = placement.collect(Boom([]))
    assert out["notAssessed"] is True and "denied" in out["error"]


def test_redaction_hides_every_real_name_but_keeps_joins_and_types():
    share = {"id": "y", "name": "share-secret", "exportPath": "/vol/secret", "isRelic": False, "isArchived": False,
             "effectiveSlaDomain": {"id": "n", "name": "SLA-secret"}, "cloudDirectNasSystem": {"name": "ontap-secret"},
             "targets": {"targets": [{"name": "bucket-secret", "provider": "s3", "region": "us-secret-1", "tier": "IA"}]}}
    out = placement.collect(Client([obj("a", "s-rcv", 1)], per_target={"t-rcv": [info("a")], "t-bad": RuntimeError("x")},
                                   ncd=[share]))
    bundle = {"data": {"placement": out,
                       "protected": {"rows": [{"fid": "a", "name": "vm-a", "clusterName": "brik-c1", "slaName": "s-rcv"}]}}}
    red, _ = redact_bundle(bundle)
    p, q = red["data"]["placement"]["rows"][0], red["data"]["protected"]["rows"][0]
    assert p["fid"] == q["fid"] and p["fid"].startswith("obj-")
    assert p["name"] == q["name"] and p["clusterName"] == q["clusterName"]
    text = json.dumps(red)
    for secret in ("vault-a", "vault-bad", "/dc/a", "share-secret", "/vol/secret", "ontap-secret", "bucket-secret",
                   "us-secret-1", "SLA-secret"):
        assert secret not in text, secret
    assert p["actual"][0]["type"] == "RCS_AZURE" and p["actual"][0]["class"] == "rcv"  # RCV is read from type
