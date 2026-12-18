# Debian Live Launcher (`live/`)

This directory holds the Debian 13 (`trixie`) `live-build` configurations used to construct `velru-launcher.iso`:

- **`build-p1.sh`**: Minimal console/recovery baseline ISO used for early QEMU boot, Secure Boot, `toram`, and storage-safety harness tests ([P1 tracker](../docs/testing/P1.md)).
- **`build-launcher.sh`**: Graphical desktop launcher ISO bundling `velru`, `velrud.service`, `velru-healthd.service` and `velru-ui` inside a locked-down X11/Openbox live session (used for graphical VM checks and published in signed GitHub Releases via [`.github/workflows/release.yml`](../.github/workflows/release.yml)).

## Local build instructions

Run from a clean repository checkout on a Debian 13 (`trixie`) amd64 build host/container with `live-build` and `ca-certificates` installed, providing pre-built release binaries for `velru`, `velrud`, `velru-healthd` and `velru-ui`:

```bash
bash live/build-launcher.sh --bin-dir /path/to/release-bins
```

To build only the P1 console baseline image:

```bash
sudo bash live/build-p1.sh
```

Both scripts create an isolated `velru-*-build.*` output directory containing `velru-launcher.iso`, SHA-256 digests, tool versions, and the live package manifest ([`config/package-lists/velru.list.chroot`](config/package-lists/velru.list.chroot)). Production releases enforce a `< 1 GiB` ISO size gate before signing.
