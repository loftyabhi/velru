#!/bin/sh
# Stage P10 graphical VM guest check in /tmp and cleanly unmount /mnt.
set -eu
cp /mnt/run-p10.sh /tmp/run-p10.sh
chmod 0755 /tmp/run-p10.sh
cd /tmp
nohup /bin/sh -c 'sleep 1; umount /mnt && exec /tmp/run-p10.sh' >/dev/ttyS0 2>&1 &
