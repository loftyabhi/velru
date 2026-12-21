# Velru Design System

**One USB. Every supported OS.**

- [Interactive prototype](demo/index.html)
- [UI requirements](UI_REQUIREMENTS.md)
- [Design tokens](tokens.json)
- [GUI technology decision (ADR-016)](../docs/adr/ADR-016-gui-stack.md)

The production launcher and USB creator GUIs are built with **Rust + Slint** ([`crates/velru-ui`](../crates/velru-ui) and [`crates/velru-flasher`](../crates/velru-flasher)). This directory serves as the visual and interaction specification, not a runtime dependency.

The offline HTML prototype (`demo/index.html`) simulates setup, catalogue browsing, Library management, downloads, verification, handoff, settings, and recovery without performing any disk, network, or firmware operations. Open it locally in a browser to inspect interaction flows.

## Component & accessibility contract

- **App shell:** Header, navigation sidebar, persistent status bar, and scrollable views tested at `1024×768` and `1366×768`.
- **Setup wizard:** Language, keyboard layout test field, network state, and Smart/Advanced mode selection.
- **Catalogue:** Release rows, compatibility badges, metadata details, and USB space fit.
- **Library & transfers:** Active job progress, verification receipts, pause/resume/retry/cancel, and safe removal.
- **Recovery & diagnostics:** Clear warning/error states, confirmation dialogs, handoff guidance, and opt-in redacted diagnostics preview.
- **Keyboard & contrast:** Visible focus outlines, logical tab order, focus restoration after modal dismissal, and WCAG AA contrast without color-only indicators.

Semantic color and spacing tokens in [`tokens.json`](tokens.json) align with the Slint themes and the public website ([`site/`](../site/index.html)).
