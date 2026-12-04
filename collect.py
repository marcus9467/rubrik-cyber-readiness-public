"""DEPRECATED (2026-12-04): use Invoke-CyberReadiness.ps1. Customers run the PowerShell collector; this one is kept
only as the reference the PowerShell parity tests compare against, and will be removed.

Run all collectors and write bundle.json. One collector failing never stops the run.

Usage: python3 collect.py --sa ~/.rubrik/<instance>.json --customer LAB
"""
import argparse
import hashlib
import json
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from collection_status import section_status
from rsc_client import RscClient
from collectors import (access, archive, clusters, detection, dhrc, directory, identity, inventory, licensing, mfa,
                        offsite, placement, protected, quorum, recovery, restores, saas, sla, threat)

COLLECTORS = {
    "identity": identity, "mfa": mfa, "quorum": quorum,
    "inventory": inventory, "dhrc": dhrc, "sla": sla, "access": access,
    "clusters": clusters, "threat": threat, "detection": detection, "recovery": recovery,
    "offsite": offsite, "archive": archive, "placement": placement,
    "protected": protected, "directory": directory, "saas": saas,
    "licensing": licensing, "restores": restores,
}


SCHEMA_VERSION = "5.0"
COLLECTOR_NAME = "rubrik-cyber-readiness"


def collector_version():
    """git describe if this is a checkout, else the first 12 hex of the SHA-256 of this file."""
    here = Path(__file__).resolve().parent
    try:
        r = subprocess.run(["git", "describe", "--tags", "--always", "--dirty"], cwd=here,
                           capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:12]


def provenance_header():
    return {
        "schema_version": SCHEMA_VERSION,
        "collector": {"name": COLLECTOR_NAME, "version": collector_version(), "runtime": "python"},
        "run_id": str(uuid.uuid4()),
        "section_times": {},
    }


def mark_section(bundle, name):
    bundle["section_times"][name] = datetime.now(timezone.utc).isoformat()


def finalize_provenance(bundle):
    bad = [n for n, st in bundle["status"].items() if st != "ok"]
    bundle["complete"] = not bad
    bundle["incomplete_sections"] = bad
    return bundle


DEPRECATED = ("collect.py is deprecated and will be removed. Use Invoke-CyberReadiness.ps1 "
              "(-ServiceAccount <sa.json> -Customer <NAME> -Redact).")


def main():
    print(DEPRECATED, file=sys.stderr)
    ap = argparse.ArgumentParser()
    ap.add_argument("--sa")
    ap.add_argument("--customer")
    ap.add_argument("--scoping-template", metavar="PATH",
                    help="write the scoping CSV (scope and workload rows only) to PATH and exit (no --sa needed)")
    ap.add_argument("--from", dest="from_csv", metavar="SCOPING_CSV",
                    help="with --scoping-template: carry the scope and workload answers from this scoping CSV")
    ap.add_argument("--out", default="~/.local/share/cyber-readiness")
    ap.add_argument("--redact", action="store_true",
                    help="also write bundle.redacted.json (safe to send) and redaction-map.json (keep)")
    args = ap.parse_args()

    if args.from_csv and not args.scoping_template:
        ap.error("--from needs --scoping-template")
    if args.scoping_template:
        from interview.schema import load_bank, read_scoping_carry, write_scoping_template
        bank = load_bank()
        carry = None
        if args.from_csv:
            try:
                carry = read_scoping_carry(args.from_csv, bank)
            except ValueError as e:
                ap.error(f"--from: {str(e)[:300]}")
        write_scoping_template(args.scoping_template, bank, carry=carry)
        print(f"wrote {args.scoping_template}")
        return
    if not args.sa or not args.customer:
        ap.error("--sa and --customer are required")

    client = RscClient(args.sa)
    bundle = {
        "customer": args.customer,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "status": {},
        "data": {},
        **provenance_header(),
    }
    for name, mod in COLLECTORS.items():
        try:
            bundle["data"][name] = mod.collect(client)
            bundle["status"][name] = section_status(bundle["data"][name])
        except Exception as e:  # record and continue
            bundle["status"][name] = f"error: {str(e)[:300]}"
        mark_section(bundle, name)
        print(f"{name}: {bundle['status'][name]}")

    finalize_provenance(bundle)
    out = Path(args.out).expanduser() / args.customer
    out.mkdir(parents=True, exist_ok=True)
    path = out / "bundle.json"
    path.write_text(json.dumps(bundle, indent=2))
    print(f"wrote {path}")
    if args.redact:
        from redact import redact_bundle
        redacted, mapping = redact_bundle(bundle)
        (out / "bundle.redacted.json").write_text(json.dumps(redacted, indent=2))
        (out / "redaction-map.json").write_text(json.dumps(mapping, indent=2))
        print(f"wrote {out / 'bundle.redacted.json'} (send this one)")
        print(f"wrote {out / 'redaction-map.json'} (keep this one, do not send)")


if __name__ == "__main__":
    main()
