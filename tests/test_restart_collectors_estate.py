"""Restart estate collectors (protected, directory, saas): shapes, cap, errors, read-only, redaction."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import mock_rsc  # noqa: E402
from collectors import directory, protected, saas  # noqa: E402
from redact import redact_bundle  # noqa: E402


class MockClient:
    """Drives the collectors through tests/mock_rsc.answer, honouring pagination like RscClient."""

    def __init__(self, fail=None):
        self.queries = []
        self.fail = fail  # substring of a query that should raise

    def query(self, gql, variables=None, retries=5):
        self.queries.append(gql)
        if self.fail and self.fail in gql:
            raise RuntimeError("boom: denied for host vc01.acme.example")
        return mock_rsc.answer(gql, variables or {})

    def paginate(self, gql, path, variables=None):
        raise AssertionError("estate collectors use their own capped pagination")


def test_protected_shape_and_counts():
    out = protected.collect(MockClient())
    assert out["count"] == 3 and out["returned"] == 3 and out["truncated"] is False and out["cap"] == 5000
    r = out["rows"][0]
    assert set(r) == {"fid", "name", "objectType", "clusterName", "slaName", "lastSnapshot",
                      "complianceStatus", "protectedOn"}
    assert r["clusterName"] == "philly-01" and r["slaName"] == "Gold"
    assert out["rows"][2]["clusterName"] == "unknown" and out["rows"][2]["slaName"] is None
    vm = next(g for g in out["byType"] if g["key"] == "VmwareVirtualMachine")
    assert vm["count"] == 2
    assert vm["lastSnapshotOldest"] == "2026-11-01T01:00:00.000Z"
    assert vm["lastSnapshotNewest"] == "2026-11-10T01:00:00.000Z"
    fs = next(g for g in out["byType"] if g["key"] == "WindowsFileset")
    assert fs["lastSnapshotOldest"] is None and fs["lastSnapshotNewest"] is None


def test_protected_cap_truncates_and_reports_exact_type_counts():
    c = MockClient()
    out = protected.collect(c, cap=2)
    assert out["truncated"] is True and out["returned"] == 2 and out["count"] == 3 and out["cap"] == 2
    vm = next(g for g in out["byType"] if g["key"] == "VmwareVirtualMachine")
    assert vm["count"] == 40  # exact count-only query, not the 2 returned rows
    assert "Truncated" in out["byTypeNote"]


def test_protected_error_is_not_assessed():
    out = protected.collect(MockClient(fail="query Protected("))
    assert out["notAssessed"] is True and "boom" in out["error"]
    assert "rows" not in out


def test_directory_shape():
    out = directory.collect(MockClient())
    doms = out["ad"]["domains"]
    assert doms == [{"id": "d-1", "name": "corp.acme.example", "protected": True, "slaName": "Gold",
                     "lastSnapshot": None}]
    dcs = out["ad"]["domainControllers"]
    assert [d["name"] for d in dcs] == ["dc01.acme.example", "dc02.acme.example"]  # relic dropped
    assert [d["protected"] for d in dcs] == [True, False]
    ent = out["entra"]["directories"][0]
    assert ent["protected"] is False and ent["slaName"] == "Unprotected" and ent["lastSnapshot"] is None
    ok = out["okta"]["tenants"][0]
    assert ok["protected"] is True and ok["name"] == "acme.okta.example"


def test_directory_partial_failure_keeps_other_sources():
    out = directory.collect(MockClient(fail="azureAdDirectories("))
    assert out["entra"]["notAssessed"] is True
    assert out["ad"]["domains"] and out["okta"]["tenants"]


def test_directory_total_failure_is_not_assessed():
    c = MockClient()
    c.fail = "query"  # every query contains "query"
    out = directory.collect(c)
    assert out["notAssessed"] is True


def test_saas_shape():
    out = saas.collect(MockClient())
    m = out["m365"]
    assert m["orgs"] == [{"id": "org-1", "name": "Acme M365", "protected": True, "unprotectedUsers": 12}]
    by = {g["key"]: g for g in m["byWorkload"]}
    assert by["O365Mailbox"] == {"key": "O365Mailbox", "protected": 90, "unprotected": 10}
    assert by["O365Site"]["unprotected"] == 0
    assert set(by) == {"O365Mailbox", "O365Site"}  # zero-count types are left out
    assert m["mvcProfiles"] == 2
    assert out["github"] == {"repos": 10, "protected": 8, "source": "devOpsProtectedObjectCountSummary"}
    gws = out["gws"]
    assert gws["objects"] == 16 and gws["protected"] == 8 and len(gws["byType"]) == 4


def test_saas_devops_falls_back_to_snappable_counts_on_error():
    out = saas.collect(MockClient())
    ado = out["ado"]  # the mock denies the summary for AZURE_DEVOPS_REPOSITORY
    assert ado["source"] == "snappableConnection" and ado["repos"] == 0 and ado["protected"] == 0


def test_saas_mvc_failure_reports_none_not_zero():
    out = saas.collect(MockClient(fail="m365Mvc("))
    assert out["m365"]["mvcProfiles"] is None and "mvcNote" in out["m365"]


def test_saas_total_failure_is_not_assessed():
    c = MockClient()
    c.fail = "query"
    out = saas.collect(c)
    assert out["notAssessed"] is True and "error" in out


def test_only_queries_are_sent():
    c = MockClient()
    protected.collect(c, cap=2)
    directory.collect(c)
    saas.collect(c)
    assert c.queries
    for q in c.queries:
        assert re.match(r"\s*query\b", q), q[:60]
    for f in ("protected", "directory", "saas", "_estate_common"):
        text = Path(__file__).resolve().parent.parent.joinpath("collectors", f + ".py").read_text()
        assert not re.search(r'(?:^|["\'\s])(?:mutation|subscription)(?:\s+\w+)?\s*[({]', text, re.M)


def test_redaction_hashes_names_and_ids():
    c = MockClient()
    bundle = {"customer": "ACME", "collected_at": "x", "status": {"protected": "ok"},
              "data": {"protected": protected.collect(c), "directory": directory.collect(c), "saas": saas.collect(c)}}
    red, _ = redact_bundle(bundle)
    blob = json.dumps(red)
    for secret in ("acme-dc01", "acme-vcenter", "acme-fs01", "philly-01", "Gold", "Bronze", "corp.acme.example",
                   "dc01.acme.example", "dc02.acme.example", "acme.onmicrosoft.example", "acme.okta.example",
                   "Acme M365"):
        assert secret not in blob, secret
    rows = red["data"]["protected"]["rows"]
    assert rows[0]["name"].startswith("obj-") and rows[0]["clusterName"].startswith("cluster-")
    # Same real name, same pseudonym, across rows and sections of one bundle.
    assert rows[0]["clusterName"] == rows[1]["clusterName"]
    # Counts, types and dates are kept.
    assert red["data"]["protected"]["count"] == 3
    assert rows[0]["objectType"] == "VmwareVirtualMachine"
    assert rows[0]["lastSnapshot"] == "2026-11-10T01:00:00.000Z"
    assert red["data"]["saas"]["m365"]["byWorkload"][0]["protected"] == 90


def test_redaction_tolerates_not_assessed_sections():
    bundle = {"customer": "ACME", "collected_at": "x", "status": {},
              "data": {"protected": {"error": "x", "notAssessed": True},
                       "directory": {"ad": {"error": "x", "notAssessed": True}, "okta": {"error": "y", "notAssessed": True}},
                       "saas": {"m365": {"error": "z", "notAssessed": True}}}}
    red, _ = redact_bundle(bundle)
    assert red["data"]["protected"]["notAssessed"] is True
