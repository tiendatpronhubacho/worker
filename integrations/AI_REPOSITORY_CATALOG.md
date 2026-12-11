# AI repository integration catalog

Scope: developer-side skill adaptations for `tiendatpronhubacho/Top1-Make` and `tiendatpronhubacho/worker`. These are not wholesale copies and are not bundled into the iOS IPA or Worker runtime.

## Skill-adapted sources

| Upstream repository | Local skill/workflow | License / handling |
|---|---|---|
| obra/superpowers | TDD, debugging, verification, review | MIT; existing notice/license retained |
| mattpocock/skills | TDD seams, diagnosis, review | MIT; existing notice/license retained |
| affaan-m/ecc | change impact, security review, orchestration | MIT; existing notice/license retained |
| Egonex-AI/Understand-Anything | no-key structural inventory/heuristic graph | local implementation documented separately; not full LLM product |
| erkam yaman/rust-anything | behavioral parity and safe porting | MIT |
| pbakaus/impeccable | UI/UX critique | Apache-2.0 |
| Leonxlnx/taste-skill | visual taste and design critique | MIT |
| nextlevelbuilder/ui-ux-pro-max-skill | UI/UX workflow | MIT |
| addyosmani/agent-skills | agent orchestration and engineering workflow | MIT |
| JuliusBrussee/caveman | concise context handoff | Apache-2.0 |
| microsoft/playwright | browser QA | Apache-2.0 |
| greensock/gsap-skills | web motion guidance | MIT |
| vercel-labs/skills | skill conventions and spec workflow | MIT |
| browser-use/browser-use | bounded browser automation | MIT |
| thedotmack/claude-mem | safe context handoff concepts | Apache-2.0 |
| Panniantong/agent-reach | authorized public web research reference | verify dependencies and scope before executable use |
| imbad0202/academic-research-skills | research synthesis reference | CC BY-NC 4.0; no verbatim redistribution |
| DeusData/codebase-memory-mcp | codebase orientation reference | separate developer service; not bundled |
| volcengine/OpenViking | codebase/context architecture reference | AGPL-3.0; reference-only pending compliance review |
| abi/screenshot-to-code | UI prototyping reference | model/provider required |
| n8n-io/n8n | workflow automation reference | separate server; not embedded |
| ghostty-org/ghostty | terminal tooling reference | desktop app; not embedded |
| p-e-w/heretic | excluded | removes model safety constraints |
| vxcontrol/pentagi | excluded | autonomous penetration testing not enabled |
| HKUDS/Vibe-Trading | excluded | no automated trading or financial execution |
| asgeirtj/system_prompts_leaks | excluded | leaked prompt material not ingested |
| guillaumemeyer/watermarks-remover | excluded | no provenance concealment |
| Twigpine/openclaude | reference-only | separate agent runtime; no runtime integration |
| morluto/rea | reference-only | purpose/dependencies reviewed before use |
| stablyai/orca | reference-only | separate runtime; no runtime integration |
| deepseek-ai/deepseek-harness | reference-only | provider/runtime requirements |
| dietrichgebert/ponytail | reference-only | purpose/dependencies reviewed before use |
| MxCorpIn/Repolyze | reference-only | purpose/dependencies reviewed before use |
| hydra-db/open-glean | reference-only | separate service/runtime |
| tashfeenah/freellmapi | reference-only | provider/API requirements |
| multica-ai/andrej-karpathy-skills | research/engineering skill reference | inspect upstream license/permission before copying source |
| [3 repository identities pending] | not yet integrated | user referenced 40 submissions; only 37 distinct names recovered in current context |

## Integration rules

- Skill files are independently authored workflow summaries; they are not copied upstream skill payloads.
- Preserve copyright/license files and notices whenever upstream code or text is redistributed.
- Public GitHub visibility alone is not permission to redistribute. Where a separate X post grants permission, record its URL, author identity and exact scope before relying on it.
- Model-dependent features remain optional until a provider is configured.
- Keep developer tools, browser automation, scripts and reports outside the iOS app target/IPA and Worker production bundle.
- Do not alter Worker License, device binding, challenge signatures, patch authorization or replacement authorization as part of skill integration.
- No exploit execution, sandbox escape, CAPTCHA/bot evasion, credential/cookie collection, unauthorized production actions or autonomous financial execution.
- Record reviewed revision, local adaptation and validation for every executable dependency.
