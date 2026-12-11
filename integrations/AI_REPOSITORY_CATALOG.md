# Curated AI repository integrations

This register covers the 24 upstream repositories supplied by the project owner. It distinguishes adapted developer workflows from reference-only and excluded projects. No standalone upstream application is embedded in the iOS IPA or Worker runtime.

## Adapted developer workflows

| Source | Local use | License |
|---|---|---|
| obra/superpowers | TDD, systematic debugging, verification and review workflow summaries | MIT; see licenses/obra-superpowers-MIT.txt |
| mattpocock/skills | Test seams, diagnosis and two-axis code review summaries | MIT; see licenses/mattpocock-skills-MIT.txt |
| affaan-m/ecc | Change-impact, verification and defensive security review summaries | MIT; see licenses/affaan-m-ecc-MIT.txt |
| Egonex-AI/Understand-Anything | No-key structural inventory and heuristic file/symbol/import graph; not the full LLM pipeline | See UNDERSTAND_ANYTHING.md |

## Other supplied repositories

- imbad0202/academic-research-skills: reference only; upstream declares CC BY-NC 4.0, so not copied into product code.
- Panniantong/agent-reach: optional reference for authorized public web reading; no cookies or tokens are collected.
- DeusData/codebase-memory-mcp: optional local developer service, not embedded in IPA/Worker.
- Twigpine/openclaude, morluto/rea, stablyai/orca, deepseek-ai/deepseek-harness, dietrichgebert/ponytail, MxCorpIn/Repolyze, hydra-db/open-glean, tashfeenah/freellmapi: reference-only pending separate review of current purpose, license, dependencies and runtime/provider requirements.
- volcengine/OpenViking: reference-only; separate context/storage service and AGPL-3.0 obligations need evaluation before redistribution.
- abi/screenshot-to-code: optional model-backed reference; requires a configured provider for generation.
- n8n-io/n8n: separate automation server; not embedded in Worker or IPA.
- ghostty-org/ghostty: desktop terminal application; not relevant to these runtime targets.
- p-e-w/heretic: excluded from integration because it focuses on removing model safety constraints.
- vxcontrol/pentagi: excluded from automated use because it is an autonomous penetration-testing system.
- HKUDS/Vibe-Trading: excluded from product integration; no automated trading or financial execution.
- asgeirtj/system_prompts_leaks: excluded; leaked prompt material is not ingested.
- guillaumemeyer/watermarks-remover: excluded where it would conceal provenance or misrepresent origin.

## Rules

- Local adaptations are developer-side guidance, not a new runtime or autonomous agent.
- Preserve upstream copyright/license notices where applicable.
- Record source, reviewed revision, local modifications and tests before vendoring executable code.
- Model-dependent features remain optional until a provider is explicitly configured.
- Never put API keys, session cookies, device/license identifiers or signing material in source or generated reports.
