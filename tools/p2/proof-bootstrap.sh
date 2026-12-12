#!/bin/sh
# Stage P2 test artifacts in /tmp and cleanly unmount /mnt before running velru checks.
set -eu
cp /mnt/velru /tmp/velru
chmod 0755 /tmp/velru
if [ -f /mnt/velrud ]; then
    cp /mnt/velrud /tmp/velrud
    chmod 0755 /tmp/velrud
fi
cp /mnt/mode.env /tmp/mode.env
cp /mnt/run-p2.sh /tmp/run-p2.sh
chmod 0755 /tmp/run-p2.sh
cd /tmp
nohup /bin/sh -c 'sleep 1; umount /mnt && exec /tmp/run-p2.sh' >/dev/ttyS0 2>&1 &
