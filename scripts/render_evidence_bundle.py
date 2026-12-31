#!/usr/bin/env python3
"""Combine build and review inputs into the public release evidence bundle."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

REVIEW_NAMES = ("security-auditor", "code-reviewer", "red-team-review")
SCAN_NAMES = {"defender": "Microsoft Defender", "clamav": "ClamAV", "virustotal": "VirusTotal"}
RELEASE_FIELDS = ("tag", "msi_url", "msi_filename", "msi_size_bytes", "msi_sha256", "downloaded_sha256", "msi_verified", "sha256_match", "cert_cer_url", "cert_pem_url", "sums_url", "workflow_run_url")


def load(path, default=None):
    if path is None:
        return default
    with Path(path).open(encoding="utf-8") as f:
        return json.load(f)


def write_json(path, value):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def scan_entry(source, name, key):
    if not isinstance(source, dict):
        return None
    # Accept both the scanner object itself and a wrapper with a scan field.
    value = source.get("defender_scan") if key == "defender" else source
    if isinstance(value, dict) and isinstance(value.get("scan"), dict):
        value = value["scan"]
    if not isinstance(value, dict) or not value:
        return None
    entry = dict(value)
    entry["tool"] = name
    entry.setdefault("raw_output", entry.get("output", ""))
    entry["name"] = name
    entry["scanner"] = name
    return entry


def review_verdicts(raw):
    data = review_records(raw)
    result = {}
    for name in REVIEW_NAMES:
        value = data.get(name)
        if isinstance(value, dict):
            result[name] = value.get("verdict", value.get("status", "unknown"))
        elif isinstance(value, str):
            result[name] = value
        else:
            result[name] = "unknown"
    return result


def review_records(raw):
    data = raw.get("reviews", raw) if isinstance(raw, dict) else raw
    if isinstance(data, list):
        return {str(item.get("id", item.get("name", ""))).strip(): item
                for item in data if isinstance(item, dict)}
    return data if isinstance(data, dict) else {}


def normalized_signature(value):
    value = dict(value) if isinstance(value, dict) else {}
    status = str(value.get("status", value.get("authenticode_status", "unknown")))
    valid = (value.get("valid") is True if "valid" in value else
             status.lower() in ("valid", "verified", "validsignature", "valid signature"))
    value["valid"] = valid
    value["status"] = status
    value["authenticode_status"] = str(value.get("authenticode_status", status))
    value["signer_subject"] = value.get("signer_subject")
    value["thumbprint"] = value.get("thumbprint", value.get("signer_thumbprint"))
    value["timestamped"] = bool(value.get("timestamped") or value.get("timestamper_subject"))
    value["signed"] = bool(value.get("signed") or value.get("signer_subject") or value.get("signer_thumbprint") or valid)
    return value


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", required=True)
    p.add_argument("--out-evidence", required=True)
    p.add_argument("--out-bundle", required=True)
    p.add_argument("--out-sums", required=True)
    p.add_argument("--upstream-manifest")
    p.add_argument("--reviews")
    for flag in ("windows-verify", "diff", "clamav", "vt", "hygiene", "release-check"):
        p.add_argument("--" + flag, dest=flag.replace("-", "_"))
    p.add_argument("--asset", action="append", default=[])
    args = p.parse_args()

    manifest = load(args.manifest, {})
    upstream = load(args.upstream_manifest, {})
    evidence = dict(manifest) if isinstance(manifest, dict) else {}
    if isinstance(upstream, dict):
        # Upstream metadata is retained at the top level and merged into an
        # existing upstream object when both manifests provide one.
        for key, value in upstream.items():
            if key == "upstream" and isinstance(value, dict) and isinstance(evidence.get(key), dict):
                evidence[key] = {**value, **evidence[key]}
            else:
                evidence.setdefault(key, value)

    scans = []
    inputs = (("defender", load(args.windows_verify, {})), ("clamav", load(args.clamav, {})), ("virustotal", load(args.vt, {})))
    for key, source in inputs:
        item = scan_entry(source, SCAN_NAMES[key], key)
        if item and item not in scans:
            scans.append(item)
    evidence["scans"] = scans
    reviews = review_verdicts(load(args.reviews, {}))
    evidence["reviews"] = reviews
    verify = inputs[0][1]
    source_signatures = verify.get("signatures", {}) if isinstance(verify, dict) else {}
    evidence["signatures"] = {key: normalized_signature(source_signatures.get(key))
                              for key in ("msi", "client_exe")} if isinstance(source_signatures, dict) else {
                                  "msi": normalized_signature(None), "client_exe": normalized_signature(None)}
    evidence["generated_at"] = datetime.now(timezone.utc).isoformat()
    if isinstance(verify, dict):
        cert = evidence.setdefault("certificate", {})
        if isinstance(cert, dict):
            cert["subject"] = cert.get("subject") or evidence["signatures"]["msi"].get("signer_subject")
            cert["thumbprint_sha1"] = cert.get("thumbprint_sha1") or verify.get("cert_thumbprint") or evidence["signatures"]["msi"].get("thumbprint")

    diff = load(args.diff)
    if isinstance(diff, dict):
        diff.setdefault("total_files", diff.get("counts", {}).get("signed_files"))
        diff.setdefault("modified_files", diff.get("allowed_diffs", []) + diff.get("unexpected_diffs", []))
        evidence["content_diff"] = diff
    hygiene = load(args.hygiene)
    if isinstance(hygiene, dict):
        evidence["secret_hygiene"] = {
            "status": str(hygiene.get("status", "unknown")).lower(),
            "files_scanned": hygiene.get("files_scanned", hygiene.get("scanned_files")),
            "violations": hygiene.get("violations", hygiene.get("findings")),
            "symlinks": hygiene.get("symlinks", []),
        }

    cert = evidence.setdefault("certificate", {})
    if isinstance(cert, dict):
        cert["public_cer_path"] = "public-cert/Freefall-v0.6.0-SelfSigned.cer"
        cert["public_pem_path"] = "public-cert/Freefall-v0.6.0-SelfSigned.pem"

    release = load(args.release_check, {})
    if isinstance(release, dict) and release.get("msi_verified") is True and release.get("sha256_match") is True:
        evidence["msi_release_status"] = "published"
        evidence["release"] = {**(evidence.get("release", {}) if isinstance(evidence.get("release"), dict) else {}), **{k: release[k] for k in RELEASE_FIELDS if k in release}}

    bundle = {"evidence": evidence, "reviews": reviews}
    write_json(args.out_evidence, evidence)
    write_json(args.out_bundle, bundle)

    target = Path(args.out_sums)
    target.parent.mkdir(parents=True, exist_ok=True)
    assets = [Path(pth) for pth in args.asset if Path(pth).name != "SHA256SUMS.txt"]
    assets.sort(key=lambda x: (x.name.casefold(), x.name))
    lines = []
    for asset in assets:
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        lines.append(f"{digest}  {asset.name}")
    target.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
