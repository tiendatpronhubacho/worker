---
name: ui-ux-pro-max-skill
description: Build or evaluate reusable UI systems across web and mobile platforms. Use for design tokens, component patterns, platform-specific UX, responsive systems, and design-system decisions.
---

# UI UX Pro Max — design-system and cross-platform guidance

**Upstream:** https://github.com/nextlevelbuilder/ui-ux-pro-max-skill  
**License:** MIT. This file is an independently written adapter.

## Invoke when
The task spans multiple screens, platforms, component families, or requires a consistent design system.

## Workflow
1. Identify target platforms, frameworks, supported viewport sizes, and accessibility requirements.
2. Inspect existing tokens and components; reuse them where sound.
3. Define semantic color, typography, spacing, radius, elevation, and motion tokens.
4. Specify component variants, interaction states, responsive rules, and platform differences.
5. Map recommendations to the actual project stack and implement incrementally.
6. Verify contrast, keyboard/touch behavior, responsive layouts, and consistency.

## Output
Produce a token map, component rules, platform adaptations, implementation plan, and test evidence.

## Guardrails
Do not blindly apply web patterns to native iOS. Keep SwiftUI conventions native. If using upstream CSV/search assets or scripts in a future vendoring step, pin the revision and preserve its MIT notice.
