---
name: systematic-debugging
description: Diagnose build failures, regressions, API errors and performance issues from evidence before changing code.
---

# Systematic debugging

Adapted from debugging workflows in obra/superpowers and mattpocock/skills.

## 1. Establish a reproducible signal

- Capture the exact error, file, line, environment and command.
- Redact tokens, cookies, license keys, device identifiers and personal data before sharing logs.
- Prefer a deterministic failing test or local reproduction.
- If reproduction is unavailable, state that limitation and collect the smallest useful redacted evidence. Do not invent a root cause.

## 2. Trace the failing path

- Identify the entry point and failing operation.
- Trace inputs and state across each boundary: UI to service to file system, or route to authorization to database/storage.
- Compare with a known-working path and inspect the relevant diff.
- Distinguish observed facts from hypotheses.

## 3. Test hypotheses one at a time

Write down leading causes and the observation that would confirm or reject each. Make one minimal diagnostic change at a time. Do not stack speculative fixes.

## 4. Fix and prove

- Add a regression test at the closest reliable public seam.
- Fix the root cause, not just the visible symptom.
- Re-run the original reproduction and regression test.
- Remove temporary diagnostics and inspect the final diff for unrelated edits.

## 5. Report

State root cause only when evidence supports it. Otherwise label it UNCONFIRMED; list evidence collected, tests run, remaining uncertainty and the next useful diagnostic step.
