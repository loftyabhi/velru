#!/bin/sh
# GRUB carries arguments on linux. ISOLINUX pairs linux and append by label.
set -eu
for menu in "$1/boot/grub/grub.cfg" "$1/isolinux/live.cfg"; do
    awk -v block="$2" '
        function fail(reason) {
            printf "%s:%d entry=%s %s\n", FILENAME, FNR, entry, reason > "/dev/stderr"
            bad=1
        }
        function finish_label() {
            if (entry != "" && (kernels != 1 || appends != 1))
                fail("expected one linux and one append directive")
        }
        function policy(    i,wifi,logs) {
            wifi = logs = 0
            for (i=1; i<=NF; i++) {
                if ($i == block) wifi++
                if ($i == "log_buf_len=1M") logs++
                if ($i ~ /^module_blacklist=/ && $i != block) fail("conflicting module blacklist")
                if ($i ~ /^log_buf_len=/ && $i != "log_buf_len=1M") fail("conflicting log limit")
            }
            if (wifi != 1 || logs != 1 || /@APPEND_/)
                fail("wireless=" wifi " log_limit=" logs " unresolved=" (/@APPEND_/ ? 1 : 0))
            n++
        }
        FNR == 1 { bios = FILENAME ~ /isolinux\/live.cfg$/ }
        { sub(/\r$/, "") }
        !bios && $1 == "menuentry" { entry=$0 }
        !bios && $1 == "linux" {
            if ($2 !~ /^\/live\/vmlinuz/) fail("invalid live kernel")
            policy()
        }
        bios && $1 == "label" {
            finish_label()
            entry=$2
            if (!entry || seen[entry]++) fail("missing or duplicate label")
            kernels=appends=0
        }
        bios && $1 == "linux" {
            if (!entry || NF != 2 || $2 !~ /^\/live\/vmlinuz/) fail("invalid live kernel")
            kernels++
        }
        bios && $1 == "append" {
            if (!entry) fail("append outside a label")
            appends++
            policy()
        }
        END {
            if (bios) finish_label()
            if (n < (bios ? 4 : 3)) fail("too few kernel commands")
            exit bad
        }
    ' "$menu" || { echo "Incomplete Ethernet-only or logging policy in $menu" >&2; exit 1; }
done
