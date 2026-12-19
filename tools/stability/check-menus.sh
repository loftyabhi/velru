#!/bin/sh
# Validate every launcher kernel command, including recovery entries.
set -eu
for menu in "$1/boot/grub/grub.cfg" "$1/isolinux/live.cfg"; do
    awk -v block="$2" '
        { sub(/\r$/, "") }
        $1 == "label" { entry=$2 }
        /^[[:space:]]*linux[[:space:]]+.*\/live\/vmlinuz/ || /^[[:space:]]*append[[:space:]]/ {
            n++
            wifi = logs = 0
            for (i=1; i<=NF; i++) {
                if ($i == block) wifi++
                if ($i == "log_buf_len=1M") logs++
            }
            if (wifi != 1 || logs != 1 || /@APPEND_/) {
                printf "%s:%d entry=%s wireless=%d log_limit=%d unresolved=%d\n", FILENAME, FNR, entry, wifi, logs, /@APPEND_/ > "/dev/stderr"
                bad=1
            }
        }
        END {
            min = FILENAME ~ /isolinux\/live.cfg$/ ? 4 : 3
            if (n < min) print FILENAME, "expected at least", min, "commands, found", n+0 > "/dev/stderr"
            exit (n < min || bad)
        }
    ' "$menu" || { echo "Incomplete Ethernet-only or logging policy in $menu" >&2; exit 1; }
done
