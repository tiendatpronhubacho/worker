# Master Skill Router

## Purpose
Route each task to the smallest relevant set of developer skills. Do not load, clone, or scan all upstream repositories. Select a task category, read only the named local `SKILL.md` files, perform the work, then verify it.

## Resolution order
1. Prefer a relevant, checked-in skill under `skills/<name>/SKILL.md`.
2. If no local skill exists, use the local fallback listed below.
3. Treat upstream repositories as references, not automatically installed skills. Before importing code or skill text, inspect the exact upstream files, license/permission, dependencies, platform fit, and security impact.
4. Never claim an upstream skill is installed or invoked unless its files are actually available and inspected.

## Routing table

| Task | Preferred upstream reference | Local skill(s) to load / fallback |
|---|---|---|
| Build UI / landing page | `taste-skill` → `ui-ux-pro-max-skill` → `gsap-skills` for web animation | `skills/ui-ux-design/SKILL.md`; for app-native UI also `skills/swiftui-architecture/SKILL.md`; web motion only `skills/gsap-motion/SKILL.md` |
| Refine / audit existing UI | `impeccable` critique/audit | `skills/visual-critique/SKILL.md` + `skills/ui-ux-design/SKILL.md` |
| Full software lifecycle | `addyosmani/agent-skills` spec → plan → build → test → ship | `skills/spec-driven-development/SKILL.md` → relevant implementation skill → `skills/tdd-workflow/SKILL.md` → `skills/verification-gate/SKILL.md` |
| Deep code / architecture review | `mattpocock/skills` codebase-design/code-review; `ecc` phase-specific checks | `skills/ai-codebase-orientation/SKILL.md` + `skills/code-review/SKILL.md` + `skills/change-impact/SKILL.md` |
| Prompt engineering / agent configuration | `everything-claude-code` → `caveman` | `skills/agent-orchestration/SKILL.md` + `skills/context-handoff/SKILL.md`; do not ingest leaked/private prompts |
| Web scraping / browser automation | `microsoft/playwright` → `browser-use` | `skills/playwright-browser-qa/SKILL.md` + `skills/browser-automation-safety/SKILL.md`; only public or explicitly authorized data |
| UI screenshot to code | `screenshot-to-code` | `skills/ui-screenshot-implementation/SKILL.md` + `skills/ui-ux-design/SKILL.md` |
| Workflow automation | `n8n` | `skills/workflow-automation/SKILL.md`; do not add a separate automation server unless requested and reviewed |
| Research / data gathering | `academic-research-skills` → `agent-reach` | `skills/research-synthesis/SKILL.md`; verify source license and access permissions |
| Memory / context retention | `claude-mem` → `codebase-memory-mcp` | `skills/context-handoff/SKILL.md` + `skills/ai-codebase-orientation/SKILL.md`; never store secrets |
| Security review | Approved defensive checks only | `skills/security-review/SKILL.md`; app-specific Swift review: `skills/swift-security-review/SKILL.md`; Worker API review must preserve auth boundaries |
| Reverse engineering / Rust | `rust-anything` → `rea` | `skills/dependency-provenance/SKILL.md` + `skills/behavioral-parity-porting/SKILL.md`; only authorized targets |
| Trading / quant | `Vibe-Trading` | Not part of app/Worker build path; do not connect accounts or execute trades |
| LLM API / open models | `freellmapi` → `deepseek-harness` | `skills/api-client-resilience/SKILL.md` + `skills/security-review/SKILL.md`; keep API keys server-side |
| Terminal / low-level systems | `ghostty` → `ponytail` → `orca` | `skills/dependency-provenance/SKILL.md`; do not bundle unrelated terminal runtimes |
| Codebase analysis | `Repolyze` → `open-glean` | `skills/ai-codebase-orientation/SKILL.md` + `skills/change-impact/SKILL.md` |
| AI UI / UX concepts | `openclaude` | `skills/ui-ux-design/SKILL.md` + `skills/visual-critique/SKILL.md` |
| Karpathy-style AI logic | `andrej-karpathy-skills` | `skills/spec-driven-development/SKILL.md` + `skills/code-review/SKILL.md` |
| Advanced agent workflows | `superpowers` → `ecc` | `skills/agent-orchestration/SKILL.md` + `skills/tdd-workflow/SKILL.md` + `skills/verification-gate/SKILL.md` |
| iOS patch packages / file access | Relevant iOS engineering references | `skills/ios-file-access/SKILL.md` + `skills/patch-package-validation/SKILL.md` |
| iOS performance / tests / release | Relevant Swift and Xcode references | `skills/ios-performance/SKILL.md` + `skills/swift-testing/SKILL.md` + `skills/release-engineering-ios/SKILL.md` |

## Repository-specific routing

### Top1-Make (iOS app)
- SwiftUI architecture: `skills/swiftui-architecture/SKILL.md`.
- Patch packages and user-authorized file access: `skills/patch-package-validation/SKILL.md` + `skills/ios-file-access/SKILL.md`.
- License, signing, cryptography, or sensitive app flows: `skills/swift-security-review/SKILL.md` + `skills/security-review/SKILL.md`.
- Build/test/release: `skills/swift-testing/SKILL.md` + `skills/release-engineering-ios/SKILL.md`.
- Keep skills, reports, browser tooling, and analysis scripts out of the app target and IPA.

### worker (Cloudflare Worker)
- API behavior or schema changes: `skills/spec-driven-development/SKILL.md` + `skills/api-client-resilience/SKILL.md` + `skills/security-review/SKILL.md`.
- Admin UI: `skills/ui-ux-design/SKILL.md` + `skills/visual-critique/SKILL.md` + `skills/playwright-browser-qa/SKILL.md`.
- Workflow changes: `skills/workflow-automation/SKILL.md` + `skills/verification-gate/SKILL.md`.
- Preserve license, device registration/verification, challenge signatures, patch authorization, and replacement authorization unless the task explicitly requires a reviewed change.

## Excluded / non-executable references
- `heretic`: do not use to remove safety constraints or weaken safeguards.
- `pentagi`: no autonomous or unauthorized penetration testing. Defensive review only.
- `system_prompts_leaks`: do not ingest leaked, private, or credential-bearing prompts.
- `watermarks-remover`: do not remove provenance marks or conceal origin.
- `Vibe-Trading`: no financial account connection or trade execution.
- Any scraper/browser agent: no login-wall bypass, private-data scraping, cookie/token harvesting, CAPTCHA evasion, or access beyond explicit authorization.

## Execution protocol
1. Classify the user request using this table.
2. Load only the relevant local skill file(s); avoid loading unrelated skills.
3. If an upstream reference is needed, inspect only the relevant files and confirm license/permission before reuse.
4. Make the smallest change that preserves existing behavior and project invariants.
5. Run the relevant tests/build/static checks and inspect their fresh results.
6. Report exactly what was changed, which checks ran, and any unresolved limitation.

## Skill availability
This router maps upstream project names to local equivalents. It does not assert that all 39 upstream repositories are cloned or vendored. If a named local path is absent, use the stated fallback and report that the upstream skill itself was not loaded.
