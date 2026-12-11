# AI engineering toolkit

This is a curated, developer-side integration of the repository set supplied by the project owner. Skills are independently adapted workflow guidance, not wholesale copies of upstream repositories. The currently recovered source inventory contains 37 distinct repositories; the user referred to 40 submissions, so three repository identities still need confirmation before the inventory can be marked complete.

## Skill map

| Skill | Main source concepts | Applies to |
|---|---|---|
| ai-codebase-orientation | Understand-Anything, codebase-memory-mcp, OpenViking | Both |
| tdd-workflow, systematic-debugging, code-review | Superpowers, Matt Pocock Skills, ECC | Both |
| change-impact, security-review | ECC, agent skill collections | Both |
| ui-ux-design, visual-critique | Impeccable, Taste, UI UX Pro Max | iOS and Worker admin UI |
| spec-driven-development, agent-orchestration | Vercel Skills, Addy Osmani Agent Skills, ECC | Both |
| playwright-browser-qa, browser-automation-safety | Playwright, browser-use, agent-reach | Web/admin QA only |
| gsap-motion | GSAP skills | Web UI only; not SwiftUI |
| behavioral-parity-porting | rust-anything | Only explicit, tested ports |
| context-handoff | claude-mem and agent workflow patterns | Both |
| research-synthesis | academic-research-skills and research skill patterns | Developer research |
| workflow-automation | n8n and CI workflow patterns | CI/developer tooling |

## Integration boundaries

- All skills, scripts, reports and browser test tooling remain outside the iOS app target/IPA and Worker production bundle.
- Do not replace the existing Worker License, device binding, challenge signatures, patch authorization or replacement authorization.
- No automatic production deployments, trading, penetration testing, exploit execution, sandbox escape, cookie/token collection or authentication bypass.
- Model/provider-dependent projects remain optional; do not claim they work without configured credentials.
- Desktop applications and standalone agent servers are references, not runtime dependencies.
- Preserve upstream notices and comply with each source's actual license. Public visibility alone is not a redistribution license.
- Keep sources with non-commercial or unclear rights as reference-only unless the project owner supplies verifiable permission covering the intended use.
- Do not add API keys, cookies, device/license IDs, signing material or production user data to prompts, reports, logs or artifacts.

## Verification

For each integration, record the source URL, reviewed revision, local adaptation, applicable license, affected files and validation. Never describe a skill as installed into an application runtime: these are repository-side developer instructions.
