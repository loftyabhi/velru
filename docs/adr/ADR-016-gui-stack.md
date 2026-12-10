# ADR-016 — Native UI: Rust + Slint

Date: 2026-12-11. Status: selected for P7 implementation; release conditional on renderer, accessibility, licensing and resource validation. Supersedes tentative GUI framework selection only. P1–P6 gates unchanged.

## Context and decision

Velru is an offline-capable x86-64 live Linux launcher for older and newer PCs. Minimize shipped dependencies, work without GPU acceleration, avoid a full desktop if safe, maintain readable modern UI, keyboard operation, safe privileges and one Rust core. Use Rust for application/presentation adapters and Slint's declarative .slint language for layout, reusable components, styling, bindings and callbacks. Core remains UI-independent. Design-only HTML/CSS/JS lives under design/ and must never enter launcher runtime or invoke privileged operations.

## Alternatives reviewed

| Option | Documented capabilities | Tradeoff for Velru |
|---|---|---|
| Slint + Rust | LinuxKMS direct display, Winit X11/Wayland, CPU rendering, declarative language | Best architectural fit; experimental KMS, renderer features and accessibility must be validated |
| Qt/QML + C++ or Rust bindings | Embedded EGLFS/LinuxFB, Qt Quick software path | Mature alternative, extra integration and package/licence complexity |
| GTK4 + gtk-rs | Cairo/GL/Vulkan GSK renderers, Linux widget ecosystem | Strong Linux accessibility candidate; typically needs display system and GTK stack |
| Iced | Rust, wgpu and tiny-skia software fallback | Rust-native alternative; desktop integration and direct display path need separate validation |
| egui | Rust immediate-mode UI with native integration | Useful for technical tools; polished installer UX and display/accessibility integration need work |
| Tauri / Electron | Web UI; Tauri uses WebKitGTK on Linux | Unneeded web runtime on minimal live system; excluded |

No comparative performance measurements exist. These rankings are engineering judgment, not benchmark results.

## Rendering strategy

1. Prototype LinuxKMS + Slint software renderer with libseat/libinput and restricted session permissions. Do not use no-seat/root mode as a shipping shortcut. No compositor required by this backend, but kernel DRM/display support still required. Upstream calls KMS experimental.
2. Test Winit + software renderer under a minimal X11 or Wayland session as fallback. Select the backend explicitly at launch; avoid silent fallback to a GPU-only path. Include a CLI recovery path if graphics cannot initialize. Measure whole session and dependency footprint.
3. Slint basic software renderer currently documents limited script support (Western scripts) and missing features. Start with validated English; do not offer untested languages. Evaluate CPU Skia or suitable alternative for Indic text shaping, localization, accessibility or rendering gaps; measure its added footprint. Language selection and keyboard layout selection are independent.
4. Test keyboard layout, text input, password focus, cursor, clipboard/report copying and assistive technology on the actual backend. Direct KMS may lack desktop clipboard/accessibility services; provide local redacted report save/view fallback with user consent, only on positively identified USB. Never claim screen reader support without testing. Fail closed for input/permission errors.
5. Published Slint 1.19.1 crate metadata reviewed as research baseline, not a dependency pin. Pin tested release, compatible rustc/MSRV, features and Cargo.lock in P7. Current docs describe backend-linuxkms, backend-linuxkms-libseat, backend-linuxkms-libinput, renderer-software and Winit software; verify exact features for pinned release. Compile only needed backends/renderer features; no default-feature assumptions. Do not require network at runtime for fonts/assets. No GUI dependency added in P1.

## Acceptance and benchmark plan (P7)

Use same machine/VM, RAM, image, renderer profile, resolution and workload; record versions, features, dependencies, build sizes, display driver, and cold/warm repeated runs. Measure incremental compressed ISO size, binary + shared dependencies, whole-session PSS/RSS, peak memory during download, idle CPU, startup-to-interactive time, input responsiveness and rendering faults. Compare direct KMS, Winit software, and CPU Skia if needed. Proposed review targets, not requirements measured today: GUI/session overhead <=128 MiB PSS idle above CLI baseline, <=80 MiB compressed ISO delta, interactive within 3 seconds after session starts on reference hardware, idle CPU <=2% of one core excluding engine work. Revisit targets using evidence, never omit required safety or accessibility for size.

Test QEMU and a small physical Intel/AMD/NVIDIA sample, 1024x768 and 1366x768, both themes, keyboard-only completion, visible focus, low-memory mode, no GPU acceleration, network/password entry, error/recovery states, Secure Boot UI and CLI fallback. Recheck actual input and disk safety; GUI is unprivileged, helper revalidates requests. UI requirements and demo are in [design](../../design/README.md). P7 release gate: evidence, working fallback and no regression to P1–P6.

## Licensing

Use Slint GPLv3 option, compatible in principle with Velru GPL-3.0-only working plan; final licence and exact dependency audit remain pending. Record applicable font/icon and renderer licences and source obligations. No commercial licence purchase assumed.

## Upstream references (accessed 2026-12-11)

- [Slint LinuxKMS](https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backend_linuxkms/)
- [Slint renderers](https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backends_and_renderers/)
- [Slint Winit](https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backend_winit/)
- [Slint crate 1.19.1](https://docs.rs/crate/slint/1.19.1), [feature docs](https://docs.rs/slint/latest/slint/docs/cargo_features/)
- [Slint focus](https://docs.slint.dev/latest/docs/slint/guide/development/focus/), [licensing](https://slint.dev/faqs)
- [Qt embedded](https://doc.qt.io/qt-6/embedded-linux.html), [Qt licensing](https://doc.qt.io/qt-6/licensing.html)
- [GTK overview](https://gnome.pages.gitlab.gnome.org/gtk/gtk4/overview.html), [gtk-rs](https://gtk-rs.org/)
- [Iced](https://github.com/iced-rs/iced), [egui](https://github.com/emilk/egui), [Tauri webview](https://tauri.app/reference/webview-versions/)

No native compilation, QEMU or hardware benchmarks performed for this ADR.
