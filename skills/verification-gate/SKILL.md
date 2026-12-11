---
name: verification-gate
description: Require fresh, relevant command output before reporting work complete or a build successful.
---

# Verification gate

Adapted from verification-before-completion in obra/superpowers and verification-loop in affaan-m/ecc.

| Claim | Required evidence |
|---|---|
| Static analysis passed | Fresh analysis command with successful exit |
| Tests passed | Actual test output and zero relevant failures |
| iOS build passed | Xcode/GitHub Actions build job completed successfully |
| Worker syntax passed | Node syntax check completed successfully |
| Worker deployed | Deployment workflow and deployment result verified |
| Runtime behavior fixed | Reproduction/regression test or authorized target test confirms it |

## Required sequence

1. List exact checks needed for the requested change.
2. Run each check in the correct repository and environment.
3. Read exit status and relevant output; distinguish skipped from passed.
4. Inspect the diff for accidental changes and secret exposure.
5. Report PASS, FAIL, NOT RUN or NOT APPLICABLE per check.
6. Keep build, deployment and runtime acceptance as separate statuses.

Never infer an IPA build from a successful static-analysis workflow. Never claim a Worker deploy from a passing unit test. Do not reuse stale run results as fresh verification.
