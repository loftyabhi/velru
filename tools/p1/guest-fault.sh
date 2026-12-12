#!/bin/sh
# P1-10 guest helper: mount VentoyPart RW and stream a nonessential .part file
# until the host kills QEMU to simulate sudden power loss.
set -eux
exec >/dev/ttyS0 2>&1
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "VELRU_FAULT_ABORT"; fi' EXIT

echo "VELRU_FAULT_BEGIN"
test -b /dev/mapper/VentoyPart
mkdir -p /run/velru/data
mount -t exfat -o rw,umask=022 /dev/mapper/VentoyPart /run/velru/data
mkdir -p /run/velru/data/downloads
echo "VELRU_FAULT_WRITING"
# Stream ~128 MiB in 1 MiB synced chunks so dirty exFAT metadata/data are active when killed.
dd if=/dev/zero of=/run/velru/data/downloads/p1-10.part bs=1M count=128 conv=fsync
echo "VELRU_FAULT_ABORT"
