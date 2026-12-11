---
name: security-review
description: Review API, authentication, secrets, file handling and deployment changes defensively.
---

# Defensive security review

Adapted from the security-review checklist in affaan-m/ecc and tailored to these repositories.

- Validate external input with explicit types, bounds and allowlists.
- Keep secrets in hosting secret stores; never commit or print them.
- Redact authorization headers, cookies, tokens, license keys, device IDs and private user data from logs and artifacts.
- Verify authentication and authorization independently on every protected route/action.
- Use parameterized D1/SQL statements and safe file-path handling.
- Check upload/download size, content type, filename and authorization.
- Fail closed when License, device, signature or patch authorization cannot be verified.
- Review dependency and workflow permissions; pin third-party actions to immutable revisions where practical.
- Ensure generated reports exclude credentials, private patch payloads, signing material and database backups.

## Explicit boundaries

This is defensive code review only. Do not automatically run active pentests, exploit attempts, credential collection, cookie/token harvesting, sandbox escape techniques, or unauthorized writes to another app's private container. Do not integrate leaked prompts or provenance-evasion tools.

## Worker-specific invariants

Never remove or bypass current License, device registration/verification, P-256 challenge signing, patch authorization, replacement-file authorization, admin authentication or server-mode controls as part of unrelated tooling work.
