# Release verification: v0.6.0-signed

**Status: BLOCKED — no live workflow run or verified release asset.**

The local checkout contains the restored workflow and release tree. `git ls-files` confirmed `.github/workflows/build-signed-msi.yml`, `.gitignore`, `scripts/`, `reviews/`, `features/`, `data/`, `docs/`, `public-cert/`, and `shared/` are tracked in this lane. This does not verify remote `main`.

Live publication could not be performed: `git remote -v` returned no configured remote, and `gh auth status` reported that no GitHub host is logged in. In addition, this executor lane is explicitly prohibited from running `git push`. Therefore no push to `main`, workflow dispatch, run watch, or release download was performed. No workflow run ID or conclusion is available, and the `v0.6.0-signed` release assets, including `Freefall-windows-x64.msi` and `evidence-bundle.json`, have not been verified.

The requested local strict acceptance gate was run with `python3 scripts/acceptance_gate.py --root . --strict`; it exited 1 with status `FAIL`. `release_tooling`, `validate_inputs`, `secret_hygiene`, `repository_symlinks`, and `workflow_present` passed. Live MSI, release SHA-256, Authenticode, content diff, Defender, ClamAV, VirusTotal, and all three review checks failed because release metadata and published evidence are absent from this checkout.

See [release-verification-report.json](release-verification-report.json) for the machine-readable result. The hard gate is unmet.
