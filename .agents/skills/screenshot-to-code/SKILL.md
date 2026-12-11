---
name: screenshot-to-code
description: Turn a user-provided UI screenshot or visual reference into a frontend implementation. Use when matching a supplied image, mockup, or design reference to code.
---

# Screenshot to Code — visual-reference implementation

**Upstream:** https://github.com/abi/screenshot-to-code  
**License:** Verify the exact upstream revision and bundled component licenses before copying source. This adapter is independently written.

## Invoke when
The user supplies a screenshot/mockup and explicitly asks to recreate it in code.

## Workflow
1. Inspect the screenshot dimensions, visible content, layout, typography, colors, spacing, and assets.
2. Identify the target framework and existing project conventions.
3. Build semantic structure and reusable components; use local assets where available.
4. Match responsive behavior without assuming unseen states from one screenshot.
5. Compare rendered output against the reference and iterate.
6. Run the Impeccable audit and relevant browser/device tests.

## Output
List visual assumptions, created/modified files, differences that remain, and verification results.

## Guardrails
A screenshot does not grant rights to reuse proprietary logos, photos, or artwork. The upstream project may require a model-provider API key; never invent or expose credentials. Do not copy its source until license and dependency provenance are checked.
