# Debian Live configuration (P1)

The first amd64 console launcher ISO measured **375 MiB** (393,216,000 bytes, SHA-256 `0724e32d37061a20d330cbb08c0a17ba1d46efe812693ead6764fd6ba691dcd4`, [run `48633351701`](https://github.com/loftyabhi/velru/actions/runs/48633351701)). The updated P1 recipe adding `exfatprogs`, `systemd.gpt_auto=0`, and the explicit GRUB `toram` entry (`--hotkey=r`) built `velru-launcher.iso` with SHA-256 `1e5426aca94e6d6c6d4f74149a98500ecbe4e3b2a13355d0f4b2c2cf8a670fec` ([run `48838998239`](https://github.com/loftyabhi/velru/actions/runs/48838998239)). Consult the [P1 tracker](../docs/testing/P1.md) for boot acceptance.

Run the following from the checkout in a disposable Debian 13 amd64 build VM with `live-build` and `ca-certificates` installed.

```bash
sudo bash live/build-p1.sh
```

The script prints the build directory and leaves the ISO, digest, build log, package manifest and build-tool versions there. The [package list](config/package-lists/velru.list.chroot) selects networking and firmware for the first hardware tests. Physical adapter coverage requires measurements on those adapters. The measured size covers the experimental console image. The Rust application and Slint GUI are scheduled for later stages.
