# Freefall v0.6.0-signed verification

**Blocked before publication.** The target is [Code-Manager-Factory-Apps/freefall-msi-drop-hardcoded-repo-from-di](https://github.com/Code-Manager-Factory-Apps/freefall-msi-drop-hardcoded-repo-from-di). The inspected main commit `98b1dc4` lacked the workflow. The local workflow was recovered from its parent and updated to clone into `C:\ff`. The upstream tag resolved to `fa158a33c32015ba89e0bc81e23e38678ca09824`.

GitHub CLI has no authenticated host and the Git push dry run failed for lack of credentials. No push or new Windows run occurred. No run ID, success conclusion, build log quotes, release asset sizes or hashes can be confirmed.

The strict gate passes local tooling, input, hygiene, symlink and workflow checks. It fails on missing live MSI and hash verification, signatures, content comparison, three scans and three outstanding independent approvals. The release environment needs reviewer protection configured on GitHub for manual approval. See [the detailed report](release-verification-report.json).
