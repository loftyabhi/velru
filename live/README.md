# Debian Live configuration (P1)

The first amd64 console launcher ISO measured **375 MiB** (393,216,000 bytes). Its SHA-256 was `0724e32d37061a20d330cbb08c0a17ba1d46efe812693ead6764fd6ba691dcd4`. The [build log and artifact](https://github.com/loftyabhi/velru/actions/runs/48633351701) correspond to recipe commit `f19e8f68d8c1535330d7736767c7a6cca27277ac`. Consult the [P1 tracker](../docs/testing/P1.md) for boot acceptance.

Run the following from the checkout in a disposable Debian 13 amd64 build VM with `live-build` and `ca-certificates` installed.

```bash
sudo bash live/build-p1.sh
```

The script prints the build directory and leaves the ISO, digest, build log, package manifest and build-tool versions there. The [package list](config/package-lists/velru.list.chroot) selects networking and firmware for the first hardware tests. Physical adapter coverage requires measurements on those adapters. The measured size covers the experimental console image. The Rust application and Slint GUI are scheduled for later stages.
