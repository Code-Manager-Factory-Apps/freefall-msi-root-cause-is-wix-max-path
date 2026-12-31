#!/usr/bin/env python3
"""Validate repository inputs, manifest digests, JSON data, symlinks, and workflow action pins."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

ACTION_PINS: dict[str, str] = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
}

REQUIRED_FILES: tuple[str, ...] = (
    "data/upstream-manifest.json",
    "data/evidence.json",
    "data/reviews.json",
    "scripts/validate_inputs.py",
    "scripts/check_secret_hygiene.py",
    "scripts/vt_hash_lookup.py",
    "scripts/render_evidence_bundle.py",
    "scripts/acceptance_gate.py",
    "scripts/build-and-sign-msi.ps1",
    "scripts/verify-and-scan-msi.ps1",
    "scripts/compare-msi-contents.ps1",
)

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")


def _make_check(passed: bool, detail: str, **extra: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "PASS" if passed else "FAIL",
        "detail": detail,
    }
    result.update(extra)
    return result


def check_required_files(root: Path) -> dict[str, Any]:
    missing = [rel for rel in REQUIRED_FILES if not (root / rel).is_file()]
    if missing:
        return _make_check(False, f"Missing required files: {', '.join(missing)}", missing=missing)
    return _make_check(True, f"All {len(REQUIRED_FILES)} required files present")


def _load_json(path: Path) -> tuple[Any | None, str | None]:
    if not path.is_file():
        return None, f"File not found: {path}"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Invalid JSON in {path.name}: {exc}"
    return data, None


def _extract_action_pin_map(manifest: dict[str, Any]) -> dict[str, str]:
    found: dict[str, str] = {}
    for key in ("action_pins", "github_actions_pins", "pinned_actions", "github_actions", "actions"):
        val = manifest.get(key)
        if isinstance(val, dict):
            for k, v in val.items():
                if isinstance(k, str) and isinstance(v, str):
                    sha = v.split("@", 1)[1] if "@" in v else v
                    found[k] = sha
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and "@" in item:
                    name, sha = item.split("@", 1)
                    found[name] = sha
    return found


def check_upstream_pins(root: Path) -> dict[str, Any]:
    manifest_path = root / "data/upstream-manifest.json"
    data, err = _load_json(manifest_path)
    if err is not None:
        return _make_check(False, err)
    if not isinstance(data, dict):
        return _make_check(False, "upstream-manifest.json must be a JSON object")

    pin_map = _extract_action_pin_map(data)
    if pin_map:
        mismatches: list[str] = []
        for action, expected_sha in ACTION_PINS.items():
            actual_sha = pin_map.get(action)
            if actual_sha != expected_sha:
                mismatches.append(f"{action}: expected {expected_sha}, got {actual_sha}")
        if mismatches:
            return _make_check(False, "Action pin mismatch in upstream-manifest.json", mismatches=mismatches)

    return _make_check(True, "Upstream manifest and action pins valid")


def _collect_digests(obj: Any, path: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            sub_path = f"{path}.{k}" if path else k
            if isinstance(v, str) and ("sha256" in k.lower() or k.lower() == "digest"):
                found.append((sub_path, v))
            else:
                found.extend(_collect_digests(v, sub_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(_collect_digests(item, f"{path}[{idx}]"))
    return found


def check_manifest_digest_shape(root: Path) -> dict[str, Any]:
    manifest_path = root / "data/upstream-manifest.json"
    data, err = _load_json(manifest_path)
    if err is not None:
        return _make_check(False, err)
    if not isinstance(data, dict):
        return _make_check(False, "upstream-manifest.json must be a JSON object")

    digests = _collect_digests(data)
    if not digests:
        return _make_check(False, "No sha256 digest fields found in upstream-manifest.json")

    invalid = [(k, v) for k, v in digests if not SHA256_RE.match(v)]
    if invalid:
        desc = ", ".join(f"{k}={v!r}" for k, v in invalid)
        return _make_check(False, f"Invalid sha256 digest shape: {desc}", invalid=invalid)

    for commit_key in ("commit", "commit_sha", "upstream_commit"):
        val = data.get(commit_key)
        if val is not None and (not isinstance(val, str) or not SHA1_RE.match(val)):
            return _make_check(False, f"Invalid commit SHA in {commit_key}: {val!r}")

    return _make_check(True, f"Validated {len(digests)} sha256 digest(s) in upstream-manifest.json")


def check_workflow_action_pins(root: Path) -> dict[str, Any]:
    workflow_path = root / ".github/workflows/build-signed-msi.yml"
    if not workflow_path.is_file():
        return _make_check(True, "Workflow file not present; pin check skipped", skipped=True)

    try:
        lines = workflow_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return _make_check(False, f"Failed to read workflow file: {exc}")

    uses_refs: list[str] = []
    for line in lines:
        match = USES_RE.match(line)
        if match:
            uses_refs.append(match.group(1).strip("'\""))

    if not uses_refs:
        return _make_check(False, "No 'uses:' action references found in workflow")

    errors: list[str] = []
    for ref in uses_refs:
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        if "@" not in ref:
            errors.append(f"Unpinned action reference (missing @sha): {ref}")
            continue
        action_name, ref_sha = ref.split("@", 1)
        if not SHA1_RE.match(ref_sha):
            errors.append(f"Action not pinned to 40-char commit SHA: {ref}")
            continue
        expected_sha = ACTION_PINS.get(action_name)
        if expected_sha is not None and ref_sha != expected_sha:
            errors.append(f"Pin mismatch for {action_name}: expected {expected_sha}, got {ref_sha}")

    if errors:
        return _make_check(False, "; ".join(errors), errors=errors)
    return _make_check(True, f"All {len(uses_refs)} workflow action references match pinned SHAs")


def check_json_data_file(root: Path, rel_path: str) -> dict[str, Any]:
    data, err = _load_json(root / rel_path)
    if err is not None:
        return _make_check(False, err)
    if not isinstance(data, (dict, list)) or not data:
        return _make_check(False, f"{rel_path} must be a non-empty JSON object or array")
    return _make_check(True, f"{rel_path} is valid JSON")


def check_symlinks(root: Path) -> dict[str, Any]:
    symlinks: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        current = Path(dirpath)
        for name in dirnames + filenames:
            candidate = current / name
            if candidate.is_symlink():
                symlinks.append(str(candidate.relative_to(root)))
    if symlinks:
        return _make_check(False, f"Symlinks not permitted: {', '.join(symlinks)}", symlinks=symlinks)
    return _make_check(True, "No symlinks found in repository")


def validate_inputs(root: Path) -> dict[str, Any]:
    checks: dict[str, dict[str, Any]] = {
        "required_files": check_required_files(root),
        "upstream_pins": check_upstream_pins(root),
        "manifest_digest_shape": check_manifest_digest_shape(root),
        "workflow_action_pins": check_workflow_action_pins(root),
        "data/evidence.json": check_json_data_file(root, "data/evidence.json"),
        "data/reviews.json": check_json_data_file(root, "data/reviews.json"),
        "symlinks": check_symlinks(root),
    }
    errors = [f"{name}: {c['detail']}" for name, c in checks.items() if c["status"] != "PASS"]
    return {
        "status": "PASS" if not errors else "FAIL",
        "root": str(root),
        "checks": checks,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate inputs and pinned SHAs.")
    parser.add_argument("--root", type=Path, default=Path("."), help="Repository root directory")
    parser.add_argument("--json", dest="json_out", type=Path, default=None, help="Output JSON report path")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    report = validate_inputs(root)

    if args.json_out is not None:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
