# ADR-015: Velru brand identity and naming

**Date:** 2026-12-10  
**Status:** Accepted (brand and slogan); external namespace and trademark clearance pending.

## Context

The project needs a concise, standalone identity that can outlast its Linux-only MVP and is not constrained to the USB, ISO or boot vocabulary. The user chose Velru after preliminary screening of alternative names.

## Decision

- Product name: **Velru**.
- Wordmark: `velru` (lowercase).
- Official slogan: **One USB. Every supported OS.**
- Descriptor: Open-source universal OS installer.
- Repository slug: `velru`; no remote repository has been created by this documentation update.
- Rust workspace: `velru`; local packages `velru-core`, `velru-linux`, `velru-cli`, `velru-privileged`, `velru-gui`, `velru-testkit`, added only in their planned phases.
- CLI executable: `velru` (planned).
- Runtime mount path: `/run/velru/data` (proposed).
- Launcher image: `velru-launcher.iso` (proposed); the boot configuration uses `/bootable/velru-launcher.iso`.
- Working project licence remains GPL-3.0-only, pending component-by-component audit.

## Alternatives considered

Instora, Osvia, Instera, Osora, Systora, Tervun, Mirevun and other abstract candidates. Earlier screening identified conflicts for some candidates; Velru was selected for its short standalone identity. No claim of exclusive ownership or legal availability is made.

## Consequences

Use Velru in current documentation and planned product identifiers. Keep historical research identifiable as an archive. This branding decision changes neither the technical architecture nor the release gates. No product code, visual logo, remote repository, registry publication or domain registration is part of this update.

## Follow-up

Before public distribution, verify applicable trademarks (including software and related services), GitHub namespace, package names and any desired domain. Complete the component licence audit independently. If a conflict requires a change, supersede this ADR and migrate identifiers coherently.