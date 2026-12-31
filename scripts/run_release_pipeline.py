#!/usr/bin/env python3
"""Dispatch, watch, and verify the signed MSI GitHub release."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def gh(repo, *args, check=True):
    cmd = ["gh", *args]
    if repo:
        cmd += ["--repo", repo]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f"gh exited {result.returncode}")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", default="Code-Manager-Factory-Apps/freefall-msi-drop-hardcoded-repo-from-di")
    p.add_argument("--workflow", default="build-signed-msi.yml")
    p.add_argument("--ref", default="main")
    p.add_argument("--tag", default="v0.6.0-signed")
    p.add_argument("--timeout", type=int, default=3600)
    p.add_argument("--poll-seconds", type=int, default=15)
    p.add_argument("--out", default="release-verification-report.json")
    p.add_argument("--no-dispatch", action="store_true", help="watch the latest run without dispatching")
    args = p.parse_args()
    try:
        before = gh(args.repo, "run", "list", "--workflow", args.workflow, "--branch", args.ref, "--limit", "1", "--json", "databaseId").stdout
        previous = json.loads(before)
        previous_id = previous[0]["databaseId"] if previous else None
        if not args.no_dispatch:
            gh(args.repo, "workflow", "run", args.workflow, "--ref", args.ref)
        deadline = time.monotonic() + args.timeout
        run = None
        while time.monotonic() < deadline:
            listed = json.loads(gh(args.repo, "run", "list", "--workflow", args.workflow, "--branch", args.ref, "--limit", "5", "--json", "databaseId,status,conclusion,headBranch,createdAt,url,event").stdout)
            candidates = [item for item in listed if item.get("headBranch") == args.ref and item.get("databaseId") > (previous_id or 0) and item.get("event") == "workflow_dispatch"]
            if args.no_dispatch:
                candidates = [item for item in listed if item.get("headBranch") == args.ref]
            if candidates:
                run = candidates[0]
                if run.get("status") == "completed":
                    break
            time.sleep(args.poll_seconds)
        if not run:
            raise RuntimeError("timed out waiting for a workflow run")
        if run.get("status") != "completed":
            gh(args.repo, "run", "watch", str(run["databaseId"]), "--exit-status")
            refreshed = json.loads(gh(args.repo, "run", "view", str(run["databaseId"]), "--json", "databaseId,status,conclusion,url").stdout)
            run.update(refreshed)

        release_text = gh(args.repo, "release", "view", args.tag, "--json", "tagName,url,assets").stdout
        release = json.loads(release_text)
        asset = next((a for a in release.get("assets", []) if a.get("name") == "Freefall-windows-x64.msi"), None)
        downloaded_sha = None
        msi_verified = False
        if asset:
            with tempfile.TemporaryDirectory(prefix="freefall-release-") as temp_dir:
                gh(args.repo, "release", "download", args.tag, "--pattern", asset["name"], "--dir", temp_dir)
                msi = Path(temp_dir) / asset["name"]
                downloaded_sha = hashlib.sha256(msi.read_bytes()).hexdigest()
                # GitHub release assets expose their digest as sha256:<hex>.
                advertised = str(asset.get("digest") or "")
                msi_verified = bool(advertised) and advertised.lower() == "sha256:" + downloaded_sha
                if not advertised:
                    sums = next((a for a in release.get("assets", []) if a.get("name") == "SHA256SUMS.txt"), None)
                    if sums:
                        gh(args.repo, "release", "download", args.tag, "--pattern", sums["name"], "--dir", temp_dir)
                        line = next((line for line in (Path(temp_dir) / sums["name"]).read_text(encoding="utf-8").splitlines() if line.endswith("  " + asset["name"])), "")
                        advertised = line.split()[0] if line else ""
                        msi_verified = bool(advertised) and advertised.lower() == downloaded_sha
        assets = {item["name"]: item["size"] for item in release.get("assets", [])}
        required = ("Freefall-windows-x64.msi", "Freefall-v0.6.0-SelfSigned.cer", "evidence-bundle.json")
        log = gh(args.repo, "run", "view", str(run["databaseId"]), "--log").stdout
        built = re.search(r"(?im)\bbuilt [^\r\n]*Freefall-0\.6\.0-x64\.msi\b", log)
        sha = re.search(r"(?im)\bsha256 [a-f0-9]{64}\b", log)
        verified = (run.get("conclusion") == "success" and release.get("tagName") == args.tag
                    and all(assets.get(name, 0) > 0 for name in required) and msi_verified
                    and built is not None and sha is not None)
        report = {
            "repository": args.repo, "workflow_run_id": run.get("databaseId"),
            "workflow_run_url": run.get("url"), "workflow_conclusion": run.get("conclusion"),
            "release_tag": release.get("tagName"), "release_verified": verified,
            "assets": assets, "msi_asset_present": bool(asset),
            "msi_filename": asset.get("name") if asset else None,
            "msi_size_bytes": asset.get("size") if asset else None,
            "downloaded_sha256": downloaded_sha, "msi_verified": msi_verified,
            "sha256_match": msi_verified,
            "build_log": [match.group() for match in (built, sha) if match],
        }
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0 if verified else 1
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        print(f"release pipeline failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
