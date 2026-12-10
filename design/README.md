# Velru design system

**One USB. Every supported OS.**

[Interactive v2 prototype](demo/index.html) · [UI requirements](UI_REQUIREMENTS.md) · [Design tokens](tokens.json) · [GUI technology ADR](../docs/adr/ADR-016-gui-stack.md)

Clone the repository and open `design/demo/index.html` in a browser. The demo is self-contained and offline; it simulates setup, catalogue, Library, downloads, verification, hand-off, settings and recovery. No real device, network, installation or firmware operations occur. GitHub's source viewer does not execute HTML. GitHub Pages has not been enabled.

The production GUI will be Rust + Slint, not HTML/JS. This directory is a visual and interaction contract, not a runtime dependency. No product GUI crate until P7. Keep UI-01–12 and the core safety policies authoritative over demo behavior. Browser validation is not native validation.

## Component contract

- App shell: header, sidebar, persistent status bar; scrollable content at 1024×768 and 1366×768.
- Setup wizard: language/keyboard test, network, mode.
- Catalogue row, recommendation panel, metadata/details, semantic status chip, USB fit.
- Library job row, progress indicator, verification evidence, pause/resume/retry/cancel.
- Warning/error panel, confirmation dialog, hand-off steps, recovery and redacted diagnostics.
- Terminal: native Debian Bash/TTY entry; preview is illustrative, no command execution. Settings: custom import in Advanced mode, theme, language and keyboard. Preview scenarios are demo-only.
- Keyboard focus: visible outline, logical order, restore after modal dismissal, no color-only meanings. Respect font scaling; no inaccessible buttons on narrow screens.

Semantic tokens in tokens.json are extracted from the v2 demo. Spacing and component sizes should be adapted and tested in Slint; avoid pixel-identical assumptions. No gradients, heavy animation, browser runtime or remote asset downloads.
