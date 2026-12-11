---
name: gsap-skills
description: Implement and review JavaScript animations with GSAP, including timelines, ScrollTrigger, plugins, React integration, framework lifecycle, performance, and reduced-motion behavior.
---

# GSAP Skills — web animation

**Upstream:** https://github.com/greensock/gsap-skills  
**License:** MIT. This file is an independently written adapter.

## Invoke when
The task explicitly needs JavaScript animation in a browser, React, Vue, Svelte, or another web framework.

## Workflow
1. Confirm that GSAP is appropriate for the existing web stack.
2. Select the smallest relevant concept: core tween, timeline, ScrollTrigger, plugin, framework integration, or performance.
3. Register required plugins before use.
4. Scope selectors and animations to the component/root instance.
5. Clean up timelines, ScrollTriggers, observers, and contexts on teardown/unmount.
6. Respect prefers-reduced-motion and avoid animating layout-heavy properties when transforms/opacity suffice.
7. Test resizing, route changes, repeated mounting, and reduced-motion behavior.

## Install
Use the public npm package when the project chooses GSAP:
```sh
npm install gsap
```

## Guardrails
GSAP is not a SwiftUI animation dependency and does not belong in a Worker backend without a browser-facing UI. Keep development-only tools out of production bundles.
