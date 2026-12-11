# Worker security and API testing (no API key)

## Scope
This repository keeps the existing Cloudflare Worker license, device, challenge-signature, patch authorization and replacement authorization logic as the production source of truth. The tooling here is additive: static inventory, API contract tests, cryptographic regression tests and documentation.

## Run locally
```sh
node --check --input-type=module < worker.js
node --test Tests/worker-contract.test.mjs
node --test Tests/worker-security.test.mjs
python3 tools/static_codebase_report.py
```

## CI
- `worker-check.yml` runs syntax, contract and cryptographic authorization tests.
- `static-codebase-analysis.yml` creates a no-key repository map and Markdown report artifact.
- `deploy.yml` deploys only after the Worker source syntax check. Review and run validation before deployment.

## Security review checklist
1. Preserve fail-closed license/device checks, one-time challenge consumption, action/resource/build binding and signed manifest verification.
2. Keep admin authentication throttling, audit logging, bounded request bodies and upload limits.
3. Verify GitHub Release assets by expected SHA-256 before returning them.
4. Never print or upload tokens, private keys, license keys, device identifiers, request bodies or database backups to analysis artifacts.
5. Prefer static analysis and deterministic tests. Do not run active scans, exploit attempts, credential harvesting or load tests against production.
6. Test authorization failures as well as successful requests using isolated test fixtures.
7. Document each endpoint's method, required fields, authentication, status/error responses and side effects.

## Limits
No model API key is required for the static report or current Node tests. AI-based analysis is not enabled by default. No tool in this repository should replace or bypass the existing License system.
