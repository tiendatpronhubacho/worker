---
name: spec-driven-development
description: Turn feature requests into bounded, testable implementation plans.
---
# Spec-driven development

Inspired by workflow concepts from vercel-labs/skills, addyosmani/agent-skills and affaan-m/ecc; independently adapted for these repositories.

1. Restate the user-visible outcome and explicit non-goals.
2. Inspect the current implementation before proposing a design.
3. Write acceptance criteria as observable behaviors, including failure and edge states.
4. Map each criterion to code areas, tests and operational risks.
5. Implement the smallest coherent vertical slice; avoid unrelated refactors.
6. Run focused checks, then relevant repository-wide checks.
7. Report changed paths, evidence, remaining risks and anything not verified.

For Worker authorization changes, preserve fail-closed behavior and test denied, expired, malformed and unavailable-service cases. For iOS changes, preserve supported OS behavior and test pure logic separately from device-only APIs.
