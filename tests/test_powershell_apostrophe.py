"""An RSC error message with an apostrophe must not corrupt the PowerShell bundle.

Windows PowerShell 5.1 writes ' as \\u0027. Invoke-RscQuery serialized the errors on their own, that string was
nested in the bundle, the outer pass doubled its backslash, and the \\u0027 cleanup then left an invalid \\' escape.
A customer bundle (2026-12-03) failed to parse because of it. pwsh 7 does not emit \\u0027, so this feeds the 5.1
shape in directly and runs the script's own functions. Skipped when pwsh is not installed.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "Invoke-CyberReadiness.ps1").read_text(encoding="utf-8")


def _function(name):
    m = re.search(r"^function " + name + r"\b.*?^}", SCRIPT, flags=re.S | re.M)
    assert m, f"{name} not found in Invoke-CyberReadiness.ps1"
    return m.group(0)


def _bundle(repair_inner):
    # What 5.1 returns from ConvertTo-Json -Compress on an RSC error list. APOS stands in for ' and is swapped
    # inside pwsh, so no quoting layer can decode the escape before the script sees it.
    inner = """'[{"message":"Your RSC role doesnAPOSt include the APOSView threat hunt resultsAPOS permission."}]'"""
    wrap = "Repair-Apostrophe $e" if repair_inner else "$e"
    ps = "\n".join([
        _function("Repair-Apostrophe"),
        _function("ConvertTo-BundleJson"),
        f"$e = {inner}.Replace('APOS', [string][char]92 + 'u0027')",
        f"$m = {wrap}",
        "ConvertTo-BundleJson ([ordered]@{ threat = [ordered]@{ objects = [ordered]@{ error = $m } } })",
    ])
    r = subprocess.run(["pwsh", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_error_with_apostrophe_serializes_to_valid_json():
    if not shutil.which("pwsh"):
        print("skipped: pwsh not installed")
        return
    data = json.loads(_bundle(repair_inner=True))
    msg = data["threat"]["objects"]["error"]
    assert "doesn't include the 'View threat hunt results'" in msg, msg
    assert "\\u0027" not in msg and "\\'" not in msg, msg


def test_unrepaired_inner_string_reproduces_the_customer_bug():
    # Guards the test itself: without the inner repair the output must be the invalid JSON the customer bundle had.
    if not shutil.which("pwsh"):
        print("skipped: pwsh not installed")
        return
    out = _bundle(repair_inner=False)
    assert "\\'" in out
    try:
        json.loads(out)
    except json.JSONDecodeError:
        return
    raise AssertionError("expected invalid JSON without the inner repair")


def test_query_errors_go_through_repair():
    body = _function("Invoke-RscQuery")
    assert re.search(r"Repair-Apostrophe \(ConvertTo-Json -InputObject \$body\.errors", body), body
