# Master Router — Frontend & UI/UX

## Scope
This router covers Group 1 only. Load only the skill(s) required by the task; do not load every repository or skill directory.

## Routing order
| User task | Load in order | Expected output |
|---|---|---|
| Create a new landing page or a new visual direction | `.agents/skills/taste-skill/SKILL.md` → `.agents/skills/ui-ux-pro-max-skill/SKILL.md` | Visual concept, tokens, responsive layout, implementation plan |
| Improve an existing interface | `.agents/skills/impeccable/SKILL.md` → `.agents/skills/ui-ux-pro-max-skill/SKILL.md` | Audit findings ranked by impact, then focused fixes |
| Build a cross-platform design system | `.agents/skills/ui-ux-pro-max-skill/SKILL.md` → `.agents/skills/taste-skill/SKILL.md` | Tokens, component rules, platform adaptations |
| Add JavaScript/web animation | `.agents/skills/gsap-skills/SKILL.md` | GSAP implementation with lifecycle cleanup and reduced-motion support |
| Convert a screenshot/reference into UI code | `.agents/skills/screenshot-to-code/SKILL.md` → `.agents/skills/impeccable/SKILL.md` | Structure and styling matching the supplied reference, followed by visual review |
| Test a browser-based UI | `.agents/skills/playwright/SKILL.md` | Repeatable browser checks and evidence |

## Conflict resolution
- Existing interface: Impeccable is the audit/refinement lead.
- New landing page: taste-skill establishes the visual direction; UI UX Pro Max supplies system-level patterns and platform guidance.
- Cross-platform design system: UI UX Pro Max is the system lead; taste-skill is the visual quality pass.
- GSAP is for browser/JavaScript interfaces only. Never add GSAP to SwiftUI or the Cloudflare Worker runtime without a browser UI requirement.
- Screenshot-to-code produces a first implementation, not proof of visual correctness. Follow with Impeccable critique and browser/device verification.

## Execution protocol
1. Classify the task using the table.
2. Read only the selected local `SKILL.md` files.
3. Inspect the existing stack, components, design tokens, and accessibility requirements before editing.
4. Make the smallest coherent change; preserve existing product behavior.
5. Run relevant lint, typecheck, tests, and visual/browser checks.
6. Report changed files and actual verification results. Do not claim checks passed unless freshly run.

## Provenance and license
This repository's root `LICENSE` covers only original project material to which the project owner has rights. It does not relicense third-party content. Each adapter below is independently written guidance and links to its upstream project. If upstream source files are later vendored, pin a commit and retain the exact upstream license, copyright notices, NOTICE files, and required attribution beside the copied material.

| Adapter | Upstream | License status to preserve |
|---|---|---|
| impeccable | https://github.com/pbakaus/impeccable | Apache-2.0; keep upstream LICENSE and NOTICE when redistributing copied files |
| taste-skill | https://github.com/Leonxlnx/taste-skill | MIT; retain copyright and permission notice when copying |
| ui-ux-pro-max-skill | https://github.com/nextlevelbuilder/ui-ux-pro-max-skill | MIT; retain copyright and permission notice when copying |
| gsap-skills | https://github.com/greensock/gsap-skills | MIT; retain copyright and permission notice when copying |
| screenshot-to-code | https://github.com/abi/screenshot-to-code | Verify exact upstream revision/license before vendoring; adapter only |
| Playwright | https://github.com/microsoft/playwright | Apache-2.0; retain required notices if redistributing its source |

## Current integration boundary
Only the adapter instructions and optional tooling manifest are included here. The upstream repositories are not cloned or wholesale copied. No Python runtime dependency is required for these Markdown adapters.
