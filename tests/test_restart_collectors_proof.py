"""Restart proof collectors: restores, licensing, recovery extension, threat G8. Query-only and fail-soft."""
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import mock_rsc  # noqa: E402
from collectors import licensing, recovery, restores, threat  # noqa: E402

NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)


class MockClient:
    """Routes queries through the same answer() the HTTP mock uses, recording every query text."""
    def __init__(self):
        self.seen = []

    def query(self, gql, variables=None, retries=None):
        self.seen.append(gql)
        return mock_rsc.answer(gql, variables or {})

    def paginate(self, gql, path, variables=None):
        self.seen.append(gql)
        conn = mock_rsc.answer(gql, {**(variables or {}), "after": None})
        for k in path.split("."):
            conn = conn[k]
        return conn["nodes"]


class Boom:
    def query(self, *a, **k):
        raise RuntimeError("Not entitled to access this resource")

    paginate = query


def n(fid, status, start, typ="VmwareVirtualMachine"):
    return {"fid": fid, "objectType": typ, "lastActivityStatus": status, "startTime": start, "lastUpdated": start}


def test_restores_summary_windows_and_last_success():
    nodes = [n("a", "Success", "2026-10-25T00:00:00Z"), n("a", "Success", "2026-06-01T00:00:00Z"),
             n("b", "Failure", "2026-10-30T00:00:00Z"), n("c", "PARTIAL_SUCCESS", "2026-10-30T00:00:00Z"),
             n("d", "TaskSuccess", "2025-12-01T00:00:00Z", typ="Mssql")]
    s = restores.summarize(nodes, NOW)
    assert s["counts"] == {"d30": 3, "d90": 3, "d365": 5} or s["counts"]["d365"] == 5
    assert s["counts"]["d30"] == 3 and s["counts"]["d90"] == 3
    vm = next(r for r in s["byType"] if r["key"] == "VmwareVirtualMachine")
    assert vm["lastSuccess"].startswith("2026-10-25") and vm["lastFailure"].startswith("2026-10-30")
    objs = {r["fid"]: r["lastSuccess"] for r in s["byObject"]}
    assert set(objs) == {"a", "d"}  # failure and partial success never count as a restore
    assert objs["a"].startswith("2026-10-25")


def test_restores_collect_against_mock():
    c = MockClient()
    out = restores.collect(c)
    assert out["window_days"] == 365 and "error" not in out
    assert out["byObject"][0]["fid"] == "fid-vm-1"
    assert out["truncated"] is False


def test_licensing_defaults_to_unknown_and_never_infers_no():
    out = licensing.collect(MockClient())
    caps = out["capabilities"]
    assert set(caps) == set(licensing.CAPS)
    assert caps["rcv"]["entitled"] == "yes" and out["rcvTier"] == "RECOVERY"
    assert caps["m365"]["entitled"] == "yes"
    for k in ("identity_recovery", "orchestrated_recovery", "anomaly", "monitoring", "hunting", "sdd", "devops"):
        assert caps[k]["entitled"] == "unknown", k


class Empty:
    def query(self, gql, variables=None, retries=None):
        if "allRcvAccountEntitlements" in gql:
            return {"allRcvAccountEntitlements": {"entitlements": []}}
        if "m365LicenseEntitlement" in gql:
            return {"m365LicenseEntitlement": {"usersEntitled": None, "capacityEntitledInBytes": None}}
        return {"allLicensedProducts": {"clusterProducts": []}}


def test_licensing_empty_telemetry_stays_unknown():
    out = licensing.collect(Empty())
    assert out["capabilities"]["rcv"]["entitled"] == "unknown" and out["rcvTier"] is None
    assert out["capabilities"]["m365"]["entitled"] == "unknown"


class ZeroM365(Empty):
    def query(self, gql, variables=None, retries=None):
        if "m365LicenseEntitlement" in gql:
            return {"m365LicenseEntitlement": {"usersEntitled": 0, "capacityEntitledInBytes": 0}}
        return super().query(gql, variables)


def test_licensing_zero_m365_stays_unknown():
    # The 2026-11-11 pilot tenant returned 0/0 while M365 was protected: zero is not proof of absence.
    assert licensing.collect(ZeroM365())["capabilities"]["m365"]["entitled"] == "unknown"


def test_sections_fail_soft():
    for mod in (restores, licensing):
        out = mod.collect(Boom())
        assert out.get("notAssessed") is True and out.get("error"), mod.__name__


def test_recovery_extension_keeps_old_keys():
    out = recovery.collect(MockClient())
    assert out["total"] == 2 and out["neverRun"] == 1 and out["cyberRecovery"] == 1
    p1 = next(p for p in out["plans"] if p["id"] == "rp1")
    p2 = next(p for p in out["plans"] if p["id"] == "rp2")
    # rp1 last ran as CYBER (isolated clean-room recovery): simulation evidence, not a real recovery.
    assert p1["coverage"] == [{"objectType": "VM", "count": 3}] and p1["runKind"] == "test"
    assert p2["runKind"] == "unknown"


def test_run_kind_test_failover():
    assert recovery.run_kind({"latestRecovery": {"recoveryType": "TEST_FAILOVER"}}) == "test"
    assert recovery.run_kind({"latestRecovery": {"recoveryType": "CYBER"}}) == "test"
    assert recovery.run_kind({"latestRecovery": {"recoveryType": "FAILOVER"}}) == "real"
    assert recovery.run_kind({"latestRecovery": {"recoveryType": "NEW_THING"}}) == "unknown"
    assert recovery.run_kind({"latestRecovery": None}) == "unknown"


def test_threat_cdm_dta_is_not_observable_not_false():
    root = threat.cdm_root([{"id": "c1", "name": "n", "status": "Connected", "isHealthy": True,
                             "lambdaConfig": {"isThreatMonitoringEnabled": True}}])
    assert root["items"][0]["dataThreatAnalyticsEnabled"] is None
    assert root["dataThreatAnalyticsEnabled"] is None
    assert root["threatMonitoringEnabled"] == 1


def test_new_collectors_emit_only_queries():
    root = Path(__file__).resolve().parent.parent
    for f in ("restores.py", "licensing.py", "recovery.py"):
        text = (root / "collectors" / f).read_text()
        for m in re.finditer(r'"""\s*(\w+)', text):
            if m.group(1) in ("query", "mutation", "subscription"):
                assert m.group(1) == "query", (f, m.group(1))
        assert not re.search(r'(^|["\s])(mutation|subscription)\s*\w*\s*[({]', text, re.M)
