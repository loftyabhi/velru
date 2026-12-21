# Debian Live Launcher (`live/`)

This directory contains the Debian 13 (`trixie`) `live-build` recipes used to build `velru-launcher.iso`:

- **`build-launcher.sh`**: Builds the graphical desktop launcher ISO bundling `velru`, `velrud.service`, `velru-healthd.service`, `velru-ui`, and Firefox ESR (for opening official Microsoft Windows download pages inside the launcher session). Production releases enforce a `< 1 GiB` ISO size gate before signing.
- **`build-p1.sh`**: Builds the minimal console/recovery baseline ISO used in automated QEMU boot, Secure Boot, `toram`, and storage-safety verification jobs.

## Local build

Run on a Debian 13 (`trixie`) `amd64` build host or container with `live-build` and `ca-certificates` installed, passing a directory containing pre-built release binaries (`velru`, `velrud`, `velru-healthd`, and `velru-ui`):

```bash
bash live/build-launcher.sh --bin-dir /path/to/release-bins
```

To build only the minimal console baseline image:

```bash
sudo bash live/build-p1.sh
```

Both scripts write an isolated `velru-*-build.*` directory containing `velru-launcher.iso`, `SHA256SUMS`, tool versions, and the installed package manifest. Package lists live under [`config/package-lists/`](config/package-lists/), and boot/splash branding assets live under [`branding/`](branding/).
