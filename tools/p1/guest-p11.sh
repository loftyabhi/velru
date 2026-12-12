#!/bin/sh
# P1-11 guest inventory script for live-session and post-install Ventoy/Velru leakage checks.
set -eu
exec >/dev/ttyS0 2>&1
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "VELRU_P11_FAIL rc=$rc"; fi' EXIT

. /mnt/p11.env

echo "VELRU_P11_BEGIN stage=${P11_STAGE} source=${P11_SOURCE}"
lsblk -o NAME,TYPE,SIZE,FSTYPE,LABEL,TRAN,MOUNTPOINTS
findmnt
cat /etc/fstab || true
echo "--- /etc/udev/rules.d ---"
ls -la /etc/udev/rules.d || true
echo "--- /etc/systemd/system ---"
ls -la /etc/systemd/system /etc/systemd/system/multi-user.target.wants /etc/systemd/system/sysinit.target.wants 2>/dev/null || true
echo "--- rc.local ---"
cat /etc/rc.local 2>/dev/null || true
echo "--- find ventoy/velru ---"
find /etc /lib/systemd /usr/lib/systemd /var/log /run -iname '*ventoy*' -o -iname '*velru*' 2>/dev/null | sort || true
if command -v systemctl >/dev/null 2>&1; then
    echo "--- systemctl ventoy units ---"
    systemctl list-unit-files '*ventoy*' --no-pager 2>/dev/null || true
    systemctl list-units --all '*ventoy*' --no-pager 2>/dev/null || true
fi

if [ "$P11_STAGE" = "live" ]; then
    echo "VELRU_P11_LIVE_OK"
elif [ "$P11_STAGE" = "target" ]; then
    # Installed OS booted without USB/CDROM must not contain active Ventoy rules, scripts, or services.
    leaks=$(find /etc /lib/systemd /usr/lib/systemd -iname '*ventoy*' -o -iname '*velru*' 2>/dev/null | sort || true)
    echo "TARGET_LEAKS=${leaks:-none}"
    test -z "$leaks"
    echo "VELRU_P11_TARGET_OK"
else
    echo "Unknown P11_STAGE: $P11_STAGE" >&2
    exit 1
fi
