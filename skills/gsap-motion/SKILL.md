---
name: gsap-motion
description: Apply performant, accessible GSAP motion to web interfaces where GSAP is already appropriate.
---
# Web motion

Adapted from greensock/gsap-skills. This is web-only guidance.

- First inspect existing animation dependencies and patterns; do not add GSAP to SwiftUI or Worker backend bundles.
- Animate transforms and opacity where possible; avoid layout-thrashing properties.
- Respect prefers-reduced-motion and provide a non-animated usable state.
- Scope selectors to the component and clean up timelines, listeners and contexts on unmount.
- Avoid competing CSS and JavaScript animations; define one owner per animated property.
- Keep motion purposeful, short and interruptible; verify on low-powered mobile devices.
