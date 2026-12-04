"""The customer runs the PowerShell redactor, not redact.py, and nothing else in the suite exercised it.

A cluster name left in the redacted file is a leak in the one file the customer sends. That shipped once, so this
runs the real script end to end against the mock RSC and checks the redacted file it writes. Skipped when pwsh is
not installed.
"""
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Real names the mock serves. None may appear in a redacted bundle.
NAMES = ("nyc-01", "philly-01", "rcv-az", "acme-philly", "acme-epic-db01", "jane.doe", "Acme-Offsite-Gold",
         "NCD-Gold", "NCD-RSC-Daily")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


OWNER = "ZZ-OWNER-SENTINEL-Dana-Infra-Lead"
NOTE = "ZZ-NOTE-SENTINEL-runbook-in-vault-7"


def _run_mock_and_collect(tmp):
    port = _free_port()
    mock = subprocess.Popen([sys.executable, str(ROOT / "tests" / "mock_rsc.py"), str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=ROOT)
    try:
        sa = ROOT / "tests" / ".mock-sa.json"
        for _ in range(50):
            if sa.exists():
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                    break
                except OSError:
                    pass
            time.sleep(0.1)
        py = subprocess.run([sys.executable, str(ROOT / "collect.py"), "--sa", str(sa), "--customer", "PY",
                             "--redact", "--out", str(tmp)],
                            capture_output=True, text=True, timeout=120)
        ps = subprocess.run(["pwsh", "-NoProfile", "-File", str(ROOT / "Invoke-CyberReadiness.ps1"),
                             "-ServiceAccount", str(sa), "-Customer", "PS", "-Redact", "-Out", str(tmp)],
                            capture_output=True, text=True, timeout=180)
        return py, ps
    finally:
        mock.terminate()


def test_powershell_redacted_bundle_has_no_real_names_and_matches_python():
    if not shutil.which("pwsh"):
        print("skipped: pwsh not installed")
        return
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        py, ps = _run_mock_and_collect(d)
        assert py.returncode == 0, py.stderr[-400:]
        assert ps.returncode == 0, (ps.stdout + ps.stderr)[-400:]
        py_red = json.loads((d / "PY" / "bundle.redacted.json").read_text())
        ps_red = json.loads((d / "PS" / "bundle.redacted.json").read_text())
        for label, red in (("python", py_red), ("powershell", ps_red)):
            text = json.dumps(red)
            for n in NAMES:
                assert n not in text, f"{label} redacted bundle leaks {n}"
        # Provenance keys: same names and types in both runtimes, and redaction leaves them alone.
        for label, red, rt in (("python", py_red, "python"), ("powershell", ps_red, "powershell")):
            assert red["schema_version"] == "5.0", label
            assert set(red["collector"]) == {"name", "version", "runtime"} and red["collector"]["runtime"] == rt
            assert isinstance(red["run_id"], str) and len(red["run_id"]) == 36
            assert isinstance(red["section_times"], dict) and set(red["section_times"]) == set(red["status"])
            assert isinstance(red["complete"], bool) and isinstance(red["incomplete_sections"], list), label
        assert py_red["complete"] == ps_red["complete"]
        # The cluster to archive join must survive redaction in the customer-side collector too.
        ids = {c["id"] for c in ps_red["data"]["clusters"]["clusters"]}
        targets = [t for s in ps_red["data"]["offsite"]["slas"] for t in s["archiveTargets"]]
        assert targets and all(t["clusterId"] in ids for t in targets), "archive clusterId no longer joins"
        cdm = ps_red["data"]["threat"]["roots"]["CDM_CLUSTER"]
        assert {i["id"] for i in cdm["items"] + cdm["notAssessed"]} <= ids, "CDM threat clusters not pseudonymized"
        # Restart sections: same values in both runtimes (unredacted, so ids and names compare directly).
        py_raw = json.loads((d / "PY" / "bundle.json").read_text())["data"]
        ps_raw = json.loads((d / "PS" / "bundle.json").read_text())["data"]
        # NAS Cloud Direct SLAs: same summary in both runtimes; the resolvable one joins the SLA list.
        assert py_raw["sla"]["ncd"] == ps_raw["sla"]["ncd"], (py_raw["sla"]["ncd"], ps_raw["sla"]["ncd"])
        assert py_raw["sla"]["ncd"]["unreadable"] == ["NCD-Gold"] and py_raw["sla"]["ncd"]["notFound"] == []
        assert any(s["id"] == "n-rsc" for s in py_raw["sla"]["slas"])
        assert any(s["id"] == "n-rsc" for s in ps_raw["sla"]["slas"])
        for sec in ("saas", "licensing", "restores", "directory", "placement"):
            if sec == "placement":
                # Both runtimes copy RSC's error text verbatim, but re-serialise it: Python writes '": "', PowerShell
                # '":'. Compare the text without whitespace; every other value must match exactly.
                for rt in (py_raw, ps_raw):
                    for e in rt[sec]["actualErrors"].values():
                        for u in e.get("unread", []):
                            u["error"] = "".join(u["error"].split())
            assert py_raw[sec] == ps_raw[sec], f"{sec} differs between runtimes"
        # Placement: the archive join works in the customer-side redaction too, and no inventory path survives.
        rows = ps_red["data"]["placement"]["rows"]
        prot = {r["fid"] for r in ps_red["data"]["protected"]["rows"]}
        assert rows and {r["fid"] for r in rows if r["objectType"] == "VmwareVirtualMachine"} <= prot | {r["fid"] for r in rows}
        # Actual archive reads from RSC's reports: dc01 landed on RCV and AWS, orphan on cloud-native Azure, and the
        # vcenter was never archived. A target RSC could not read is recorded, and its name is withheld.
        assert [r["archive"] for r in py_raw["placement"]["rows"]] == ["both", "configured, none archived", "self-hosted",
                                                                          "configured, none archived", "self-hosted"]
        assert [s["archive"] for s in py_raw["placement"]["ncdShares"]] == ["rcv", "none configured"]
        assert py_raw["placement"]["actualErrors"]["dataCenter"]["partial"] is True
        placement_text = json.dumps(ps_red["data"]["placement"]) + json.dumps(py_red["data"]["placement"])
        for secret in ("vc01/dc", "acme-ncd-rcv", "acme-share-1", "/vol/acme1", "acme-ontap-1", "acme-unreadable",
                       "cnp-eastus", "RCV-Backup-acme-philly", "AWS:acme-s3-archive", "NCD-Gold"):
            assert secret not in placement_text, secret
        assert ([(p["id"], p["runKind"], p["coverage"]) for p in py_raw["recovery"]["plans"]]
                == [(p["id"], p["runKind"], p["coverage"]) for p in ps_raw["recovery"]["plans"]])


def test_powershell_without_interview_has_no_interview_keys():
    if not shutil.which("pwsh"):
        print("skipped: pwsh not installed")
        return
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        _, ps = _run_mock_and_collect(d)
        assert ps.returncode == 0
        b = json.loads((d / "PS" / "bundle.json").read_text())
        assert "interview" not in b["data"] and "interview" not in b["status"]


def _preflight(tmp, *extra):
    """Run -Preflight against the mock; return (result, list of logged GraphQL calls)."""
    port = _free_port()
    log = Path(tmp) / f"calls{'-'.join(extra)}.jsonl"
    env = {**__import__("os").environ, "MOCK_RSC_LOG": str(log)}
    mock = subprocess.Popen([sys.executable, str(ROOT / "tests" / "mock_rsc.py"), str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=ROOT, env=env)
    try:
        sa = ROOT / "tests" / ".mock-sa.json"
        for _ in range(50):
            if sa.exists():
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                    break
                except OSError:
                    pass
            time.sleep(0.1)
        ps = subprocess.run(["pwsh", "-NoProfile", "-File", str(ROOT / "Invoke-CyberReadiness.ps1"),
                             "-ServiceAccount", str(sa), "-Preflight", *extra], capture_output=True, text=True, timeout=180)
    finally:
        mock.terminate()
        mock.wait()
    calls = [json.loads(ln) for ln in log.read_text().splitlines()] if log.exists() else []
    return ps, calls


def test_preflight_probe_asks_one_record_per_query_and_never_pages():
    # A 50k-object tenant took 25 minutes because preflight ran every collector to completion. The probe asks
    # each query once with first: 1; walking every object is opt-in with -Full.
    if not shutil.which("pwsh"):
        print("skipped: pwsh not installed")
        return
    with tempfile.TemporaryDirectory() as d:
        probe, pcalls = _preflight(d)
        full, fcalls = _preflight(d, "-Full")
    assert "mode: probe" in probe.stdout and "mode: full" in full.stdout
    assert pcalls and all(c["after"] is None for c in pcalls), "probe followed a cursor"
    assert all(f == "1" for c in pcalls for f in c["firsts"]), [c for c in pcalls if any(f != "1" for f in c["firsts"])]
    assert all(c["varFirst"] in (None, 1) for c in pcalls)
    assert any(c["after"] for c in fcalls), "full run should page the mock's two-page connections"

    def fails(out):
        return sorted(ln.split(":")[0] for ln in out.splitlines() if ln.startswith("FAIL"))

    def probes(out):
        lines = out.splitlines()
        i = lines.index("restart query probes:")
        j = next(n for n, ln in enumerate(lines) if ln.startswith("silent-gap"))
        return lines[i + 1:j]
    # Same permission denials either way; -Full also reports the data-dependent unreadable archive target.
    assert probe.returncode == full.returncode == 1, probe.stdout + probe.stderr
    assert "FAIL  access.passwordPolicy" in probe.stdout and "FAIL  threat.roots.GCP_NATIVE_PROJECT" in probe.stdout
    assert set(fails(probe.stdout)) <= set(fails(full.stdout)), (probe.stdout, full.stdout)
    assert len(probes(probe.stdout)) == 11 and all(ln.startswith("ok") for ln in probes(probe.stdout)), probe.stdout
    assert probes(probe.stdout) == probes(full.stdout)
    assert "preflight took" in probe.stdout


def test_powershell_partial_licensing_status_and_redaction():
    if not shutil.which("pwsh"):
        print("skipped: pwsh not installed")
        return
    with tempfile.TemporaryDirectory() as folder:
        script = Path(folder) / "partial.ps1"
        script.write_text("""
param($Collector, $Folder)
$ErrorActionPreference = 'Stop'
. $Collector -Load
$script:Collectors = [ordered]@{ licensing = {
    [ordered]@{ products = @(); errors = @('products: tenant-review.example.invalid') }
} }
Invoke-Collect $null 'Synthetic' $Folder $true
""")
        subprocess.run(["pwsh", "-NoProfile", "-File", str(script), str(ROOT / "Invoke-CyberReadiness.ps1"), folder],
                       check=True, capture_output=True, text=True)
        text = (Path(folder) / "Synthetic" / "bundle.redacted.json").read_text(encoding="utf-8-sig")
        data = json.loads(text)
        assert data["complete"] is False and data["incomplete_sections"] == ["licensing"]
        assert data["status"]["licensing"] == "partial"
        assert data["data"]["licensing"]["errors"] == ["withheld by redaction"]
        assert "tenant-review.example.invalid" not in text
