#!/bin/sh
# Run on the launcher after boot and again after attaching a WLAN adapter.
set -eu
fail() { echo "$1" >&2; exit 1; }
[ -f /etc/velru-wifi-disabled ] || fail "Missing launcher policy"
grep -qw 'module_blacklist=rtl8xxxu,cfg80211,mac80211' /proc/cmdline ||
    fail "Kernel block missing"
udevadm settle --timeout=10 || fail "Device discovery did not settle"
for module in rtl8xxxu cfg80211 mac80211; do
    [ ! -d "/sys/module/$module" ] || fail "Wireless module active: $module"
done
for radio in /sys/class/ieee80211/* /sys/class/net/*/wireless; do
    [ ! -e "$radio" ] || fail "Wireless device active"
done
types=$(LC_ALL=C nmcli -w 5 -t -f TYPE device status) || fail "Cannot check NetworkManager"
if printf '%s\n' "$types" | grep -q '^wifi'; then fail "NetworkManager reports Wi-Fi"; fi
echo "Ethernet-only checks passed for current devices"
