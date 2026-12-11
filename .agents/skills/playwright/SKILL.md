---
name: playwright
description: Verify browser-based UI behavior using Microsoft Playwright. Use for end-to-end checks, responsive viewport validation, accessibility smoke checks, and reproducible browser interaction tests.
---

# Playwright — browser UI verification

**Upstream:** https://github.com/microsoft/playwright  
**License:** Apache-2.0. This adapter is independently written.

## Invoke when
A task changes a web page, admin panel, browser workflow, or other browser-rendered interface.

## Workflow
1. Identify the app's local/test URL and the user-visible flows in scope.
2. Prefer stable role/label/test-id locators over brittle CSS selectors.
3. Cover the primary happy path plus relevant validation, error, loading, and responsive states.
4. Capture traces/screenshots on failure and report reproducible steps.
5. Keep tests deterministic; isolate test data and avoid touching production accounts or data.

## Install
```sh
npm install --save-dev @playwright/test
npx playwright install
```

## Guardrails
Only test systems and accounts the user is authorized to access. No CAPTCHA evasion, login-wall bypass, private-data scraping, or unauthorized production actions. Preserve Apache-2.0 notices if redistributing upstream source.
