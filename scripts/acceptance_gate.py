#!/usr/bin/env python3
"""Run local and release evidence checks for Freefall MSI publication."""
import argparse
import json
import re
from render_evidence_bundle import review_records
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

REVIEW_NAMES = ("security-auditor", "code-reviewer", "red-team-review")
THREAT_KEYS = ("malware", "persistence", "network", "privilege", "data_loss", "supply_chain")


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def live_msi(url):
    """Return (ok, detail), retrying transient HEAD failures three times."""
    if not url:
        return False, "release MSI URL is missing"
    last = "request failed"
    for attempt in range(3):
        request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Freefall-release-acceptance/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                size = int(response.headers.get("Content-Length", "0") or 0)
                if response.status == 200 and size > 20 * 1024 * 1024:
                    return True, f"HTTP 200, {size} bytes"
                last = f"HTTP {response.status}, content length {size}"
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            last = str(exc)
        if attempt < 2:
            time.sleep(1)
    return False, last


def add(results, name, ok, detail=""):
    results.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})


def run_script(root, relative, args=()):
    path = root / relative
    if not path.is_file():
        return False, f"missing {relative}"
    proc = subprocess.run(["python3", str(path), *args], cwd=root, capture_output=True, text=True)
    return proc.returncode == 0, (proc.stdout + proc.stderr).strip()[-1000:]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pre-release", action="store_true")
    mode.add_argument("--candidate", action="store_true")
    mode.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    results = []

    tooling = all((root / p).is_file() for p in (
        "scripts/render_evidence_bundle.py", "scripts/acceptance_gate.py", "scripts/run_release_pipeline.py",
        "scripts/validate_inputs.py", "scripts/check_secret_hygiene.py", "scripts/vt_hash_lookup.py",
        "scripts/build-and-sign-msi.ps1", "scripts/verify-and-scan-msi.ps1", "scripts/compare-msi-contents.ps1",
    ))
    add(results, "release_tooling", tooling)
    ok, detail = run_script(root, "scripts/validate_inputs.py", ("--root", str(root)))
    add(results, "validate_inputs", ok, detail)
    if args.strict or args.candidate:
        evidence = read_json(root / "data/evidence.json")
        if args.strict:
            release = evidence.get("release", {}) if isinstance(evidence, dict) else {}
            ok, detail = live_msi(release.get("msi_url") if isinstance(release, dict) else None)
            add(results, "live_release_msi", ok, detail)
            digest = str(release.get("msi_sha256", "")) if isinstance(release, dict) else ""
            downloaded = str(release.get("downloaded_sha256", "")) if isinstance(release, dict) else ""
            add(results, "release_sha256", bool(re.fullmatch(r"[a-fA-F0-9]{64}", digest) and release.get("msi_verified") is True and digest.lower() == downloaded.lower() and release.get("sha256_match") is True))
        signatures = evidence.get("signatures", {})
        def signature_ok(value):
            if not isinstance(value, dict):
                return False
            status = value.get("authenticode_status", value.get("status"))
            if status is None:
                return value.get("valid") is True
            return value.get("valid", True) is True and str(status).lower() in ("valid", "verified", "validsignature", "valid signature")
        add(results, "authenticode", isinstance(signatures, dict) and all(signature_ok(signatures.get(k)) for k in ("msi", "client_exe")))
        diff = evidence.get("content_diff", evidence.get("diff"))
        add(results, "content_diff", isinstance(diff, dict) and str(diff.get("status", "")).upper() == "PASS")
        scans = evidence.get("scans", [])
        if isinstance(scans, dict):
            scans = list(scans.values())
        for label in ("Microsoft Defender", "ClamAV", "VirusTotal"):
            match = next((x for x in scans if isinstance(x, dict) and (x.get("tool", x.get("scanner", x.get("name"))) == label)), {})
            state = str(match.get("status", match.get("result", ""))).lower()
            clean = state in ("clean", "pass", "passed", "no_threats_found", "no threats found")
            add(results, "scan:" + label.lower().replace(" ", ""), clean, state or "missing")
        review_data = read_json(root / "data/reviews.json")
        review_data = review_records(review_data)
        for name in REVIEW_NAMES:
            review = review_data.get(name, {}) if isinstance(review_data, dict) else {}
            verdict = review.get("verdict", "") if isinstance(review, dict) else ""
            categories = review.get("threat_categories", review.get("categories", {})) if isinstance(review, dict) else {}
            has_six = (isinstance(categories, dict) and len(categories) >= 6) or (isinstance(categories, list) and len(categories) >= 6)
            add(results, "review:" + name, str(verdict).lower() in ("pass", "approved", "approve", "clear") and has_six, f"verdict={verdict}; six_categories={has_six}")
        ok, detail = run_script(root, "scripts/check_secret_hygiene.py", ("--root", str(root)))
        hygiene = evidence.get("secret_hygiene", {})
        clean = (str(hygiene.get("status", "")).lower() == "pass" and
                 hygiene.get("violations") == [] and hygiene.get("symlinks") == [])
        add(results, "secret_hygiene", ok and clean, detail if clean else "Missing or failed hygiene evidence")
        symlinks = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_symlink() and ".git" not in p.parts]
        add(results, "repository_symlinks", not symlinks, ", ".join(symlinks))
        add(results, "workflow_present", (root / ".github/workflows/build-signed-msi.yml").is_file())

    failed = [r for r in results if r["status"] != "PASS"]
    print(json.dumps({"status": "FAIL" if failed else "PASS", "checks": results}, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
