# Dependency and scanner verification

Verification date: 2026-11-15 UTC. Product dependencies are intentionally
minimal. Python code uses only the standard library. The OPA CLI is an external
runtime executable used by the authorization adapter and integration tests; it
is not copied into this repository or candidate ZIP.

## OPA runtime

- Upstream: [open-policy-agent/opa](https://github.com/open-policy-agent/opa)
- Selected release: `v1.22.4`, immutable upstream release, published 2026-11-12.
- License: Apache-2.0 from the release's `LICENSE` file.
- Tested compatibility: Linux x86_64, Python 3.12.14; process adapter and Rego
  v1 policy passed against the actual OPA executable.
- Downloaded official `opa_linux_amd64_static` release asset to `/tmp`, checked
  SHA-256 against GitHub release metadata, and executed `opa version`:
  `35e3b352e715e80624ead6c89930d8585f6f7d94cdc409eb2a9fe36620dcccba`.
- OSV query for `pkg:golang/github.com/open-policy-agent/opa@v1.22.4`: zero
  matches on 2026-11-15. Reviewed GHSA-g2pf-6v5v-qcc8: affected through 1.21.2,
  patched in 1.21.3; selected 1.22.4 is outside the affected range.
- Policy bundle digest (framed SHA-256 over the exact Rego and JSON files):
  `bb261e1711e444b87a812af1dc99d99995dec7310e30dbad38c4e37f7a233405`.
- OPA runs as a local `opa eval` subprocess. No HTTP listener, network endpoint,
  production bundle, real identity, or real account is configured.

## Scanners used for this candidate

These are temporary development tools, not runtime dependencies or bundled
executables. Their official release asset digests were verified before use.

| Tool | Version | License | Result and scope |
|---|---:|---|---|
| Gitleaks | 8.30.1 | MIT | Git history and working tree: no leaks found. Upstream notes project is feature complete and future releases are security fixes. |
| OSV-Scanner | 2.7.1 | Apache-2.0 | Source/SBOM scan: one component detected (OPA), zero findings; no lockfiles/package sources. Separate OPA package query: zero matches. |
| Semgrep CE | 1.185.0 | LGPL-2.1 | Isolated `/tmp` virtual environment. Public `p/python` ruleset: 151 rules, 3 production Python modules, zero findings. Repository rules: 3 rules on the same 3 modules, zero findings. Semgrep defaults excluded the `tests/` directory; unit/integration tests cover those files. |
| Trivy | 0.76.2 | Apache-2.0 | Filesystem misconfiguration/secret scan: zero findings. No IaC configs were present; Trivy reported missing cached policy checks and fell back to embedded checks. Container scan NOT_RUN because the Docker daemon is unavailable and this project has no image. |

Verified distribution SHA-256 values from each upstream release/API:

- Gitleaks 8.30.1 Linux x64 release archive:
  `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`.
- OSV-Scanner 2.7.1 Linux amd64 binary:
  `fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8`.
- Semgrep 1.185.0 manylinux x86_64 wheel (PyPI JSON digest and downloaded
  wheel matched):
  `0eb6aaadad5b957af96d1300487e10af1dc8016e8ef53072effb48cd4906c02b`.
- Trivy 0.76.2 Linux x86_64 release archive:
  `bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf`.

OSV API queried the selected OPA, Gitleaks, Trivy, and Semgrep versions on
2026-11-15; each returned zero matches. The OSV-Scanner module-coordinate query
did not resolve in OSV, so its own advisory status is NOT_VERIFIED. These are
scanner data results, not a guarantee that no vulnerabilities exist.

No Python package lockfile exists because the project has no third-party Python
dependencies. OPA is represented as the sole required external component in
[`../sbom.cdx.json`](../sbom.cdx.json). Scanner binaries and Semgrep's isolated
tooling environment are not part of the runtime SBOM. To repeat the local gate,
use `scripts/security_checks.sh`; it refuses unpinned scanner versions and
requires the verified OPA binary.
