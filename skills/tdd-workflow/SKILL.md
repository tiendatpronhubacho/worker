---
name: tdd-workflow
description: Apply a focused red-green-refactor loop to feature work and bug fixes.
---

# Test-driven development workflow

Adapted from testing methods in obra/superpowers and mattpocock/skills. Follow each repository's own test framework.

1. Identify one observable behavior and the public seam where it can be tested.
2. Add the smallest test before changing production code.
3. Run it and confirm it fails for the intended reason. A syntax error is not a valid RED signal.
4. Implement the smallest change that makes the test pass.
5. Run the focused test, then the relevant broader suite.
6. Refactor only while tests remain green; avoid unrelated cleanup and speculative abstractions.
7. Report exact commands, outcomes and checks that could not be run.

## Project-specific checks

- iOS: prefer XCTest around pure logic, model/service boundaries and file coordination. Keep tests independent of private app containers and real game processes.
- Worker: test route contracts, authorization decisions, input validation and failure responses with isolated fixtures. Do not hit production endpoints during routine tests.
- Never weaken License, device binding, challenge-signature, patch authorization or replacement authorization to make tests pass.

For generated files, documentation-only changes or throwaway prototypes, explain why TDD is not useful and run an appropriate validation.
