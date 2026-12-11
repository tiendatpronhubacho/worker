# AI repository integration catalog

This is a curated integration register for the 24 repositories supplied by the project owner. A listing is not a claim that upstream code has been copied. Only reviewed, compatible components may be vendored; otherwise the repository is kept as a documented optional reference.

## Selected safe developer-side sources

| Upstream repository | Intended use | Integration decision |
|---|---|---|
| [obra/superpowers](https://github.com/obra/superpowers) | Engineering workflow patterns: clarify requirements, plan, test, review | Reference workflow; MIT license verified. Do not install agent runtime into the iOS app or Worker. |
| [msitarzewski/agency-agents](https://github.com/msitarzewski/agency-agents) | Specialist role patterns for engineering, QA and documentation | Curated reference; MIT license verified. No bulk import of every agent. |
| [mattpocock/skills](https://github.com/mattpocock/skills) | Small composable engineering skills | Reference pending a repository-level license check; do not redistribute copied skill text until verified. |
| [affaan-m/ecc](https://github.com/affaan-m/ecc) | Engineering workflow and coding-agent patterns | Reference pending license and individual-skill review. |
| [DeusData/codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp) | Optional local MCP code intelligence | MIT is stated by upstream README. Separate local developer service only; not embedded in IPA/Worker. |
| [imbad0202/academic-research-skills](https://github.com/imbad0202/academic-research-skills) | Research and citation workflow reference | CC BY-NC 4.0 stated upstream; non-commercial terms apply. Not copied into product code. |
| [Panniantong/agent-reach](https://github.com/Panniantong/agent-reach) | Optional web-reading research reference | Use only with authorized public content; never collect/store session cookies or access tokens. |

## Reference-only, optional, or excluded

| Upstream repository | Decision and reason |
|---|---|
| [p-e-w/heretic](https://github.com/p-e-w/heretic) | Excluded: model modification intended to remove safety constraints. |
| [Twigpine/openclaude](https://github.com/Twigpine/openclaude) | Reference only; separate agent/runtime, review dependencies and license before any use. |
| [guillaumemeyer/watermarks-remover](https://github.com/guillaumemeyer/watermarks-remover) | Excluded from integration where removal would conceal provenance or misrepresent ownership/origin. |
| [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) | Excluded: autonomous penetration-testing system; no active pentest automation. |
| [morluto/rea](https://github.com/morluto/rea) | Reference only pending purpose, license and dependency review. |
| [volcengine/OpenViking](https://github.com/volcengine/OpenViking) | Reference only: separate context/memory service with runtime and storage requirements; upstream README indicates AGPL-3.0. |
| [stablyai/orca](https://github.com/stablyai/orca) | Reference only: standalone application/runtime, not an IPA or Worker dependency. |
| [deepseek-ai/deepseek-harness](https://github.com/deepseek-ai/deepseek-harness) | Reference only: separate model-agent harness; provider/runtime configuration required. |
| [HKUDS/Vibe-Trading](https://github.com/HKUDS/Vibe-Trading) | Excluded from product integration: trading and financial execution risks. |
| [asgeirtj/system_prompts_leaks](https://github.com/asgeirtj/system_prompts_leaks) | Excluded: leaked prompt material is not ingested. |
| [abi/screenshot-to-code](https://github.com/abi/screenshot-to-code) | Optional reference only; model-backed generation requires a configured provider. |
| [n8n-io/n8n](https://github.com/n8n-io/n8n) | Separate automation server; not embedded in Worker or IPA. |
| [dietrichgebert/ponytail](https://github.com/dietrichgebert/ponytail) | Reference only pending purpose, license and security review. |
| [ghostty-org/ghostty](https://github.com/ghostty-org/ghostty) | Desktop terminal application; not relevant to app/Worker runtime. |
| [MxCorpIn/Repolyze](https://github.com/MxCorpIn/Repolyze) | Optional repository-analysis reference; verify model/provider requirements before enabling. |
| [hydra-db/open-glean](https://github.com/hydra-db/open-glean) | Reference only: separate database/search stack and deployment requirements. |
| [tashfeenahmed/freellmapi](https://github.com/tashfeenahmed/freellmapi) | Reference only; do not assume free service, reliability, or safe handling of credentials. Never ship third-party API keys. |

## Integration boundaries

- Developer-only material belongs under `tools/`, `skills/`, `docs/`, `integrations/`, and `.github/workflows/`.
- Do not bundle standalone desktop/server apps into the iOS IPA.
- Do not change Worker License, device binding, challenge signatures, patch authorization, replacement authorization, or production secrets as part of AI tooling integration.
- No active pentesting, exploit execution, sandbox escape, watermark/provenance evasion, leaked prompt ingestion, cookie harvesting, or token collection.
- Record upstream URL, version/commit, license, local modifications and tests before vendoring any upstream code.
- AI/model features remain disabled until a provider is explicitly configured. No API key is needed for the local static report and structural graph.
