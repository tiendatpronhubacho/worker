---
name: playwright-browser-qa
description: Validate owned web interfaces and browser flows using deterministic Playwright tests.
---
# Playwright browser QA

Adapted from microsoft/playwright and addyosmani/agent-skills. Playwright is a developer-side test dependency, not part of the iOS app or Worker runtime.

- Test only a local/preview deployment or a system the project owner explicitly authorizes.
- Use deterministic fixtures and dedicated test accounts; never production customer records.
- Prefer role, label and test-id locators over brittle CSS/XPath selectors.
- Cover keyboard navigation, mobile viewport, loading, empty, success and error states.
- Assert visible outcomes and network/API contracts; capture traces/screenshots on failure.
- Keep secrets in CI secret storage; never print tokens, cookies, authorization headers or session state.
- Do not use Playwright to bypass CAPTCHA, bot controls, authentication or access restrictions.
- Playwright does not validate native SwiftUI rendering; use XCTest/simulator/device checks for iOS.
