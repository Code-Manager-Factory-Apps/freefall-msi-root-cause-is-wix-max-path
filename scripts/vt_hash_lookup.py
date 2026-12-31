#!/usr/bin/env python3
"""Look up a SHA-256 digest on VirusTotal v3 (stdlib only) and write a status report."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
VT_API_URL = "https://www.virustotal.com/api/v3/files/{sha256}"


def lookup_vt_hash(sha256: str, api_key: str | None) -> dict[str, Any]:
    digest = sha256.lower()
    base: dict[str, Any] = {
        "sha256": digest,
        "source": "virustotal_v3",
        "permalink": f"https://www.virustotal.com/gui/file/{digest}",
    }

    if not api_key:
        return {
            **base,
            "status": "not_available",
            "reason": "VT_API_KEY environment variable is not set; VirusTotal lookup skipped.",
        }

    req = urllib.request.Request(
        VT_API_URL.format(sha256=digest),
        headers={
            "x-apikey": api_key,
            "Accept": "application/json",
            "User-Agent": "freefall-msi-release-pipeline/1.0",
        },
        method="GET",
    )

    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                **base,
                "status": "not_available",
                "reason": "SHA-256 not found in VirusTotal database (HTTP 404).",
            }
        return {
            **base,
            "status": "not_available",
            "reason": f"VirusTotal API returned HTTP {exc.code}: {exc.reason}",
        }
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {
            **base,
            "status": "not_available",
            "reason": f"VirusTotal lookup failed: {exc}",
        }

    stats = (
        payload.get("data", {})
        .get("attributes", {})
        .get("last_analysis_stats", {})
    )
    if not isinstance(stats, dict) or not stats:
        return {
            **base,
            "status": "not_available",
            "reason": "VirusTotal response missing last_analysis_stats.",
        }

    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    if malicious > 0:
        status = "malicious"
        reason = f"VirusTotal reported {malicious} malicious and {suspicious} suspicious detections."
    elif suspicious > 0:
        status = "suspicious"
        reason = f"VirusTotal reported {suspicious} suspicious detections (0 malicious)."
    else:
        status = "clean"
        reason = (
            f"VirusTotal reported 0 malicious and 0 suspicious detections "
            f"({harmless} harmless, {undetected} undetected)."
        )

    return {
        **base,
        "status": status,
        "reason": reason,
        "stats": stats,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Look up a SHA-256 hash on VirusTotal.")
    parser.add_argument("--sha256", required=True, help="64-character hex SHA-256 digest")
    parser.add_argument("--out", required=True, type=Path, help="Output JSON report path")
    args = parser.parse_args(argv)

    if not SHA256_RE.match(args.sha256):
        print(f"Invalid --sha256 value (expected 64 hex chars): {args.sha256!r}", file=sys.stderr)
        return 1

    api_key = os.environ.get("VT_API_KEY") or os.environ.get("VIRUSTOTAL_API_KEY")
    report = lookup_vt_hash(args.sha256, api_key)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
