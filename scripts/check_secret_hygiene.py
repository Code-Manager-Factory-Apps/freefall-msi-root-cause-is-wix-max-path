#!/usr/bin/env python3
"""Scan repository files and explicit extra targets for leaked secrets or private key material."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        "out",
        "extracted-payload",
        "upstream-freefall",
        "bundle",
        "release-assets",
    }
)

FORBIDDEN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pfx",
        ".p12",
        ".snk",
        ".jks",
        ".keystore",
        ".kdbx",
    }
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_pem", re.compile(r"-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----")),
    ("github_classic_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
)


def _iter_tree_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        current = Path(dirpath)
        for name in sorted(filenames):
            candidate = current / name
            if not candidate.is_symlink() and candidate.is_file():
                files.append(candidate)
    return files


def _resolve_extra_file(root: Path, raw_path: Path) -> Path:
    if raw_path.is_absolute():
        return raw_path
    if raw_path.exists():
        return raw_path.resolve()
    return (root / raw_path).resolve()


def _scan_file(path: Path, display_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if path.suffix.lower() in FORBIDDEN_EXTENSIONS or path.name == ".env":
        findings.append(
            {
                "file": display_name,
                "rule": "forbidden_secret_file",
                "line": None,
                "detail": f"Forbidden secret/key file extension or name: {path.name}",
            }
        )
        return findings

    try:
        raw = path.read_bytes()
    except OSError as exc:
        findings.append(
            {
                "file": display_name,
                "rule": "unreadable_file",
                "line": None,
                "detail": f"Could not read file: {exc}",
            }
        )
        return findings

    if b"\x00" in raw:
        return findings

    text = raw.decode("utf-8", errors="replace")
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(
                    {
                        "file": display_name,
                        "rule": rule_name,
                        "line": line_no,
                        "detail": f"Matched secret pattern '{rule_name}'",
                    }
                )
    return findings


def run_hygiene_check(root: Path, extra_files: list[Path]) -> dict[str, Any]:
    targets: dict[Path, str] = {}
    for f in _iter_tree_files(root):
        resolved = f.resolve()
        try:
            rel = str(resolved.relative_to(root))
        except ValueError:
            rel = str(resolved)
        targets[resolved] = rel

    extra_display: list[str] = []
    for extra in extra_files:
        resolved = _resolve_extra_file(root, extra)
        try:
            rel = str(resolved.relative_to(root))
        except ValueError:
            rel = str(resolved)
        extra_display.append(rel)
        if resolved.is_file():
            targets[resolved] = rel

    findings: list[dict[str, Any]] = []
    for path, display in targets.items():
        findings.extend(_scan_file(path, display))

    return {
        "status": "PASS" if not findings else "FAIL",
        "root": str(root),
        "scanned_files": len(targets),
        "extra_files": extra_display,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check repository and extra files for secret hygiene.")
    parser.add_argument("--root", type=Path, default=Path("."), help="Repository root directory")
    parser.add_argument(
        "--extra-file",
        dest="extra_files",
        action="append",
        type=Path,
        default=[],
        help="Additional file(s) to scan even if inside skipped directories",
    )
    parser.add_argument("--out", type=Path, default=None, help="Output JSON report path")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    report = run_hygiene_check(root, args.extra_files)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
