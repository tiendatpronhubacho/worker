# Cloudflare Worker security review skill

## Purpose
Perform a defensive, code-first review of the Worker and its API contracts without attacking a live service.

## Procedure
1. Map routes to handlers and identify authentication, authorization, input validation, rate limits and side effects.
2. Trace license and device state through challenge creation, signature verification, atomic challenge consumption and resource authorization.
3. Verify that signatures bind the action, device, license, build and resource identifier.
4. Review upload/download size limits, content type, upstream response handling, SHA-256 checks, ticket expiry and rollback paths.
5. Review CORS allowlists, admin throttling, audit events, secret handling and D1 query parameterization.
6. Add deterministic regression tests for any confirmed issue. Use mocks/fixtures; do not probe production endpoints or attempt exploitation.
7. Run Worker syntax, contract and cryptographic tests. Report exact test output and any untested paths.

## Invariants
- Never weaken or replace License, device verification, challenge signatures, patch authorization or replacement authorization.
- Never expose secrets in logs, reports, test snapshots or artifacts.
- Never add autonomous penetration testing, credential collection, exploit execution or sandbox bypass functionality.

## Output
List findings by severity with file/line references, evidence, impact, safe remediation and test coverage. Clearly distinguish confirmed vulnerabilities from hypotheses.
