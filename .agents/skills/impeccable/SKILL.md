---
name: impeccable
description: Audit and refine an existing interface. Use for visual critique, UI quality audits, consistency, hierarchy, spacing, typography, color, and focused redesign of an established product.
---

# Impeccable — existing-interface refinement

**Upstream:** https://github.com/pbakaus/impeccable  
**License:** Apache-2.0. This file is an independently written adapter, not a copy of upstream source.

## Invoke when
The user asks to critique, audit, polish, or improve an existing screen or web interface.

## Workflow
1. Inspect the current implementation and identify its design language before proposing changes.
2. Audit hierarchy, typography, spacing, color contrast, component consistency, interaction states, responsive behavior, and accessibility.
3. Rank findings by user impact; distinguish defects from subjective preferences.
4. Propose a small, coherent set of changes and implement only what the task requires.
5. Compare before/after at the relevant viewport sizes and run the available UI checks.

## Output
Return prioritized findings, affected components/files, concise rationale, implementation, and verification evidence.

## Guardrails
Do not replace the entire design system just to make a screen look different. Preserve brand/product intent. For new landing-page concepts, route to `taste-skill` first. Keep original Apache-2.0 notices if upstream files are ever copied.
