# Understand Anything integration

Upstream: https://github.com/Egonex-AI/Understand-Anything  
License: MIT (upstream LICENSE checked during integration review).  
Upstream package: `understand-anything`, version `2.9.8` in `.claude-plugin/plugin.json` at review time.

## What is integrated here

The repository's existing no-key static analysis has been extended to emit:
- `reports/static-analysis/codebase-map.json` — file inventory, heuristic declarations and imports.
- `reports/static-analysis/architecture-graph.json` — deterministic nodes/edges for files, declarations and import statements.
- `reports/static-analysis/report.md` — human-readable summary.

GitHub Actions uploads the entire `reports/static-analysis/` directory as an artifact. The graph is structural and heuristic: imports are not resolved to runtime call paths, and no semantic/LLM summaries are generated.

## What is not embedded

The full upstream Understand Anything project is a separate TypeScript/pnpm multi-agent plugin and dashboard. It is not copied into the iOS app or Cloudflare Worker. Its LLM-assisted summaries and multi-agent analysis need a supported coding-agent/model provider; they are not available in this no-key workflow.

To use the full upstream project separately, follow its official installation and provider setup at https://github.com/Egonex-AI/Understand-Anything. Review the current upstream instructions before installing. Do not add provider secrets to source files, reports, app bundles, or public artifacts.

## Run the integrated no-key graph

```sh
python3 tools/static_codebase_report.py
```

Then inspect `reports/static-analysis/report.md`, `codebase-map.json`, and `architecture-graph.json`.

## Security and data handling

The analyzer skips common secret files and generated/build/vendor directories. Review exclusions before adding new file types. Do not upload source trees containing credentials, private patch packages, signing keys, license keys, device identifiers, user data, or Worker database backups. Keep this workflow read-only and do not use it to run active scans against production.
