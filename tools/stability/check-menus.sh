#!/bin/sh
# Validate every launcher kernel command, including recovery entries.
set -eu
for menu in "$1/boot/grub/grub.cfg" "$1/isolinux/live.cfg"; do
    awk -v block="$2" '
        /^[[:space:]]*linux[[:space:]]+.*\/live\/vmlinuz/ || /^[[:space:]]*append[[:space:]]/ {
            n++
            wifi = logs = 0
            for (i=1; i<=NF; i++) {
                if ($i == block) wifi++
                if ($i == "log_buf_len=1M") logs++
            }
            if (wifi != 1 || logs != 1) bad=1
        }
        END { exit (n<3 || bad) }
    ' "$menu" || { echo "Incomplete Ethernet-only or logging policy in $menu" >&2; exit 1; }
done
