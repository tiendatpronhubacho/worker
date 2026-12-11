# Integration Plan — 39 submitted URLs / 37 unique repositories

## What is included now
- A repository manifest for all 37 unique upstream repositories.
- A task router with skill-selection rules and conflict resolution.
- A developer-only bootstrap script with two safe profiles.
- Existing local skill adapters remain the fallback if external submodules are not initialized.

## Why not install all 37 as runtime dependencies
These repositories are not all libraries. The list mixes skill collections, agent runtimes, MCP servers, standalone applications, model APIs, workflow engines and security-sensitive tools. Installing every repository into the iOS app or Cloudflare Worker would be unsafe, technically incorrect and would bloat or break production deployment.

## Integration classification

| State | Meaning | Bootstrap behavior |
|---|---|---|
| `submodule` | Curated skill source that can be inspected as external developer content | Eligible for Skills profile |
| `package` | Use a narrow package rather than clone upstream monorepo | npm manifest |
| `reference-only` | Catalogued for future, separately approved service/tool integration | Not installed automatically |
| `excluded` | Not appropriate for automated project integration | Never installed |

## Recommended setup

From a cloned repo on a computer or Codespace:
- UI only: `bash setup.sh --profile=ui`
- Skill libraries: `bash setup.sh --profile=skills`
- Optional screenshot-to-code Python dependencies: add `--with-python`
- Optional Chromium browser: add `--with-browsers`

The setup script requires Git and npm. It does not run on the iOS app itself. GitHub's web editor can commit the files, but cannot execute the bootstrap script.

## What is deliberately not wired into production
- Heretic, PentAGI, watermark removal, Vibe-Trading and leaked prompt material.
- n8n, OpenViking, Open Glean, codebase-memory MCP, Claude Mem and agent runtimes as separate services.
- Browser-use/Agent Reach as automated account operators.
- Rust tools, Ghostty and other standalone developer applications.

These can be evaluated separately with explicit scope, license and security review.

## License checks still required
Verify exact current upstream license files and notices before copying or redistributing content for repositories marked reference-only or with unconfirmed licensing. In particular, do not assume public visibility grants permission to copy. Preserve all upstream notices for any approved vendoring.

## Validation status
The registry and scripts are committed as configuration only. No upstream submodules have been cloned by this update, no dependency installation has been run, and no app/Worker build has been claimed as passing.
