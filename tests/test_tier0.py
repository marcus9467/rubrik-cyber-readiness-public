"""Tier-0 detection: RSC object type only. Names never decide criticality."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tier0  # noqa: E402
from tier0 import classify, find  # noqa: E402
from test_score import hardened, ids  # noqa: E402


def vm(name, t="VmwareVirtualMachine", status="NoSla", cluster="c1"):
    return {"objectType": t, "name": name, "protectionStatus": status, "clusterName": cluster}


def test_structural_type_is_high_confidence():
    assert classify(vm("anything", "ACTIVE_DIRECTORY_DOMAIN_CONTROLLER")) == ("Active Directory domain controller", "structural")
    assert classify(vm("obj-1a2b3c4d", "VSPHERE_VCENTER")) == ("vCenter", "structural")  # survives redaction


def test_names_never_make_something_tier0():
    # These used to match a name heuristic. Guessing criticality from names is wrong too often, and names are
    # redacted in the customer bundle, so none of them is Tier-0 unless RSC's object type says so.
    for n in ("DC01", "prod-dc-2", "rp-nbspo-adds01", "ad-m-child-01", "TNT51-VCENTER", "corp-pki01", "dns02"):
        assert classify(vm(n)) is None, n
    assert not hasattr(tier0, "NAME_PATTERNS")


def test_find_dedupes_rows_seen_from_several_clusters():
    t = "ACTIVE_DIRECTORY_DOMAIN_CONTROLLER"
    out = find([vm("dc01", t, cluster="a"), vm("dc01", t, cluster="b", status="DoNotProtect")])
    assert len(out) == 1 and out[0]["clusters"] == ["a", "b"] and out[0]["statuses"] == ["DoNotProtect", "NoSla"]


def test_find_ignores_non_structural_rows():
    assert find([vm("dc01"), vm("vcenter01")]) == []


def _with_rows(rows):
    b = hardened()
    b["data"]["inventory"]["unprotected"]["rows"] = rows
    return b


def test_c4_is_never_raised():
    # We cannot know the customer's critical workloads, so the report raises no finding for Tier-0 candidates,
    # even for a domain controller by RSC object type.
    assert "C-4" not in ids(hardened())
    assert "C-4" not in ids(_with_rows([vm("dc01")]))
    assert "C-4" not in ids(_with_rows([vm("x", "ACTIVE_DIRECTORY_DOMAIN_CONTROLLER")]))
