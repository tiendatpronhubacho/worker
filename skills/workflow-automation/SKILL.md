---
name: workflow-automation
description: Design bounded CI and automation workflows with safe triggers and observable outcomes.
---
# Workflow automation

Informed by n8n, vercel-labs/skills and agent-reach; adapted for GitHub Actions and Cloudflare Worker development.

- Prefer event-driven, least-privilege workflows with pinned actions and minimal token permissions.
- Add concurrency only when cancellation cannot interrupt required release or deployment steps.
- Separate validation from deployment; require explicit protected-environment approval for production.
- Make retries idempotent and bound network calls/timeouts.
- Do not put autonomous crawlers or automation servers inside the iOS app or Worker runtime.
- Upload only sanitized artifacts; set retention and avoid secrets/private user data.
