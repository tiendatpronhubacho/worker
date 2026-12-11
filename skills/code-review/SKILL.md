---
name: code-review
description: Review changes against requested behavior and repository engineering/security conventions.
---

# Two-axis code review

Adapted from review workflows in mattpocock/skills and obra/superpowers.

## Pin the review scope

- Identify the base commit/branch and exact changed-file set.
- Read the originating request/spec and relevant repository conventions.
- If the base or spec is unavailable, state that limitation instead of guessing.

## Axis A: specification

- Is every requested behavior implemented?
- Are edge cases and failure paths handled?
- Is there unrelated scope creep?
- Do tests demonstrate the expected behavior?

## Axis B: engineering standards

- Does the change follow existing architecture and naming conventions?
- Are errors handled safely and secrets excluded from logs?
- Are API contracts, platform availability and data ownership respected?
- Are there avoidable duplicate paths, broad permissions or unnecessary abstractions?

## Severity

- Critical: security boundary or data integrity compromised; block.
- High: core requirement broken or likely regression; fix before release.
- Medium: maintainability or edge-case concern; resolve or document.
- Low: optional cleanup.

For every finding, include file/line, evidence, impact and a concrete fix. Do not report speculative smells as confirmed defects. If no independent reviewer is available, label the result as self-review.
