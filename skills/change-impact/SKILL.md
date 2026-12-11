---
name: change-impact
description: Map affected modules, contracts, tests, data and deployment risks before cross-cutting changes.
---

# Change impact analysis

Adapted from the change-impact workflow in affaan-m/ecc.

Use before changes involving multiple modules, API contracts, authentication, database schemas, build/release pipelines or production configuration.

## Before editing

1. Restate the requested behavior and acceptance criteria.
2. Locate entry points, direct callers, downstream consumers and relevant configuration using source evidence.
3. Check data formats, API request/response contracts, persistence, migrations and compatibility.
4. Identify affected tests, docs, workflows and release steps.
5. Record unknowns as UNVERIFIED; do not infer dependencies from directory names.
6. For high-risk changes, describe rollback and recovery conditions before implementation.

## Repository guardrails

- Top1-Make: identify Xcode target membership, deployment target, entitlements, file-access scope, state ownership and license/patch call paths.
- Worker: identify route dispatch, authentication, authorization, D1 schema, GitHub release/storage paths and deployment workflow.
- Treat License/device/challenge-signature/patch/replacement authorization as protected invariants.
- Do not use this skill to plan sandbox escapes, exploit execution, credential harvesting or unauthorized production access.

## After editing

Compare the actual diff with the impact plan. List changed interfaces, tests, docs and release steps. Explain scope drift and unverified consumers explicitly.
