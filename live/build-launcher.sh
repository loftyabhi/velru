#!/usr/bin/env bash
# Full graphical launcher ISO build (Debian 13 amd64 live-build + velru/velrud/velru-healthd/velru-ui).
# Pass --bin-dir <DIR> containing compiled `velru`, `velrud`, `velru-healthd` and `velru-ui` release binaries.
set -euo pipefail

BIN_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir)
            BIN_DIR=${2:?Missing --bin-dir path}
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

. /etc/os-release
[[ $ID == debian && $VERSION_CODENAME == trixie && $(dpkg --print-architecture) == amd64 && $EUID == 0 ]] || {
    echo 'Use a disposable Debian 13 amd64 build environment as root.' >&2
    exit 1
}
command -v lb >/dev/null || { echo 'Install live-build in the build VM.' >&2; exit 1; }
[[ -n "$BIN_DIR" ]] || { echo 'Provide --bin-dir containing velru, velrud, velru-healthd and velru-ui.' >&2; exit 1; }
for b in velru velrud velru-healthd velru-ui; do
    [[ -x "$BIN_DIR/$b" ]] || { echo "Missing executable binary: $BIN_DIR/$b" >&2; exit 1; }
done

source_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$source_dir/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/var/tmp}/velru-launcher-build.XXXXXXXX")
echo "Build directory: $work"
cd "$work"

export SOURCE_DATE_EPOCH=1796860800
snapshot=https://snapshot.debian.org/archive/debian/20261210T000000Z/
# Temporary Ethernet-only containment for #38. Applied before kernel module loading.
# cfg80211/mac80211 cover the standard wireless stack; rtl8xxxu is explicitly blocked.
wifi_block='module_blacklist=rtl8xxxu,cfg80211,mac80211'
verbose_args="boot=live components live-config.noroot nopersistence noresume noprompt systemd.gpt_auto=0 log_buf_len=1M $wifi_block"
boot_args="$verbose_args quiet splash fbcon=nodefer loglevel=3 systemd.show_status=auto"
failsafe_args="$verbose_args memtest noapic noapm nodma nomce nosmp nosplash vga=788"

# Exercise the installed Debian templates before the expensive image build.
sh "$repo_root/tools/stability/test-launcher.sh" /usr/share/live/build/bootloaders

lb config --distribution trixie --architecture amd64 --binary-image iso-hybrid \
    --bootloaders 'syslinux grub-efi' --uefi-secure-boot enable \
    --archive-areas 'main non-free-firmware' --mirror-bootstrap "$snapshot" \
    --mirror-chroot "$snapshot" --security false --updates false \
    --apt-recommends false --apt-indices false --firmware-chroot false \
    --debian-installer none --bootappend-live "$boot_args" \
    --bootappend-live-failsafe "$failsafe_args" \
    --iso-volume VELRU_LIVE

# Keep the console-only sudo dependency out of the graphical package list.
sed '/^sudo$/d' "$source_dir/config/package-lists/velru.list.chroot" > config/package-lists/velru.list.chroot
cp "$source_dir/config/package-lists/velru-desktop.list.chroot" config/package-lists/

# Privacy defaults for the user-initiated Microsoft media workflow.
mkdir -p config/includes.chroot/usr/lib/firefox-esr/distribution
cat > config/includes.chroot/usr/lib/firefox-esr/distribution/policies.json <<'EOF'
{
  "policies": {
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "DontCheckDefaultBrowser": true,
    "OfferToSaveLogins": false,
    "OverrideFirstRunPage": "",
    "OverridePostUpdatePage": ""
  }
}
EOF

# Only an explicit local console request may set the live kernel clock.
# No drift file, rtcsync, NTP server, persistent NTS cookies or fallback to plain NTP.
mkdir -p config/includes.chroot/etc/{systemd/system,chrony,polkit-1/rules.d}
cat > config/includes.chroot/etc/chrony/velru.conf <<'EOF'
server time.cloudflare.com iburst nts
port 0
cmdport 0
bindcmdaddress /
pidfile /run/chrony/velru.pid
EOF
cat > config/includes.chroot/etc/systemd/system/velru-time.service <<'EOF'
[Unit]
Description=One-time authenticated live clock sync
ConditionPathExists=/etc/velru-build
StartLimitIntervalSec=60
StartLimitBurst=2

[Service]
Type=oneshot
User=_chrony
RuntimeDirectory=chrony
ExecStart=/usr/sbin/chronyd -U -q -t 14 -f /etc/chrony/velru.conf
TimeoutStartSec=18
TimeoutStopSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
CapabilityBoundingSet=CAP_SYS_TIME
AmbientCapabilities=CAP_SYS_TIME
EOF
cat > config/includes.chroot/etc/polkit-1/rules.d/49-velru-time.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id === "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") === "velru-time.service" &&
        action.lookup("verb") === "start" && subject.local && subject.active) {
        return polkit.Result.YES;
    }
});
EOF

# Inject compiled binaries, helper systemd service, notices, and GUI auto-launch config
mkdir -p config/includes.chroot/usr/local/bin \
         config/includes.chroot/etc/systemd/system/multi-user.target.wants \
         config/includes.chroot/etc/systemd/system/getty@tty1.service.d \
         config/includes.chroot/etc/skel \
         config/includes.chroot/usr/share/velru

install -m 0755 "$BIN_DIR/velru" config/includes.chroot/usr/local/bin/velru
install -m 0755 "$BIN_DIR/velrud" config/includes.chroot/usr/local/bin/velrud
install -m 0755 "$BIN_DIR/velru-healthd" config/includes.chroot/usr/local/bin/velru-healthd
install -m 0755 "$BIN_DIR/velru-ui" config/includes.chroot/usr/local/bin/velru-ui

for doc in LICENSE THIRD_PARTY_NOTICES.md SECURITY.md; do
    if [[ -f "$repo_root/$doc" ]]; then
        install -m 0644 "$repo_root/$doc" "config/includes.chroot/usr/share/velru/$doc"
    fi
done

echo 'Velru graphical launcher' > config/includes.chroot/etc/velru-build

# Launcher-only feature policy; never modify the host or target installer OS.
touch config/includes.chroot/etc/velru-wifi-disabled
install -m 0755 "$repo_root/tools/stability/check-ethernet.sh" config/includes.chroot/usr/local/bin/velru-check-ethernet
install -m 0755 "$repo_root/tools/stability/heartbeat.sh" config/includes.chroot/usr/local/bin/velru-heartbeat
mkdir -p config/includes.chroot/etc/NetworkManager/conf.d
cat > config/includes.chroot/etc/NetworkManager/conf.d/99-velru-ethernet-only.conf << 'EOF'
[keyfile]
unmanaged-devices=type:wifi
EOF

# Keep kernel and userspace messages in a small volatile journal. Do not
# mirror the same flood into a second unbounded text log or console.
mkdir -p config/includes.chroot/etc/{systemd/journald.conf.d,modprobe.d}
cat > config/includes.chroot/etc/systemd/journald.conf.d/90-velru.conf << 'EOF'
[Journal]
Storage=volatile
RuntimeMaxUse=32M
RuntimeMaxFileSize=4M
RuntimeMaxFiles=8
RuntimeKeepFree=64M
RateLimitIntervalSec=10s
RateLimitBurst=200
ForwardToSyslog=no
ForwardToConsole=no
ForwardToKMsg=no
EOF
# Bound non-journal logs (including root Xorg) independently of the live overlay.
cat > config/includes.chroot/etc/systemd/system/var-log.mount << 'EOF'
[Unit]
Description=Bound volatile launcher logs
Before=local-fs.target

[Mount]
What=tmpfs
Where=/var/log
Type=tmpfs
Options=nosuid,nodev,noexec,size=16M,mode=0755

[Install]
WantedBy=local-fs.target
EOF
mkdir -p config/includes.chroot/etc/systemd/system/local-fs.target.wants
ln -sf ../var-log.mount config/includes.chroot/etc/systemd/system/local-fs.target.wants/var-log.mount
# Suppress hotplug alias requests too. The kernel block also covers initramfs.
for module in rtl8xxxu cfg80211 mac80211; do
    printf 'blacklist %s\n' "$module"
done > config/includes.chroot/etc/modprobe.d/velru-ethernet-only.conf

cat > config/includes.chroot/etc/systemd/system/velrud.service << 'EOF'
[Unit]
Description=Velru privileged USB helper daemon
After=local-fs.target systemd-udev-settle.service
Before=display-manager.service getty@tty1.service

[Service]
Type=simple
ExecStart=/usr/local/bin/velrud --socket /run/velru/helper.sock --allow-uid 1000 --socket-gid 1000 --mode 660
# Leave failed writes for explicit recovery. Never auto-unmount after failure.
Restart=no
TimeoutStopSec=infinity

[Install]
WantedBy=multi-user.target
EOF
ln -sf ../velrud.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/velrud.service
cat > config/includes.chroot/etc/systemd/system/velru-healthd.service << 'UNIT'
[Unit]
Description=Velru local health supervisor
After=velrud.service systemd-user-sessions.service

[Service]
User=1000
Group=1000
RuntimeDirectory=velru-health
RuntimeDirectoryMode=0700
UMask=0077
ExecStart=/usr/local/bin/velru-healthd
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
TasksMax=8
MemoryMax=32M

[Install]
WantedBy=multi-user.target
UNIT
ln -sf ../velru-healthd.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/velru-healthd.service

mkdir -p config/includes.chroot/etc/X11
cat > config/includes.chroot/etc/X11/Xwrapper.config << 'EOF'
allowed_users=anybody
needs_root_rights=yes
EOF

# Keep Debian Live SquashFS root layers mounted until final systemd-shutdown halt/reboot.
for unit in run-live-rootfs-filesystem.squashfs.mount run-live-medium.mount run-live-findiso.mount; do
    mkdir -p "config/includes.chroot/etc/systemd/system/${unit}.d"
    cat > "config/includes.chroot/etc/systemd/system/${unit}.d/keep-mounted.conf" << 'EOF'
[Unit]
DefaultDependencies=no
Conflicts=
Before=
EOF
done

cat > config/includes.chroot/etc/skel/.xinitrc << 'EOF'
#!/bin/sh
xset s off -dpms >/dev/null 2>&1 || true
# Restart the window manager independently if the client loses decorations.
(
    while xprop -root >/dev/null 2>&1; do
        systemd-cat -t velru-openbox openbox --sm-disable
        sleep 2
    done
) &
i=0
while [ "$i" -lt 50 ]; do
    if xprop -root _NET_SUPPORTING_WM_CHECK 2>/dev/null | grep -q "window id # 0x"; then
        break
    fi
    i=$((i + 1))
    sleep 0.1
done
while true; do
    systemd-cat -t velru-ui /usr/local/bin/velru-ui --helper-socket /run/velru/helper.sock
    sleep 1
done
EOF
chmod 0755 config/includes.chroot/etc/skel/.xinitrc

cat > config/includes.chroot/etc/skel/.bash_profile << 'EOF'
if [ -z "${DISPLAY:-}" ] && [ "$(tty)" = "/dev/tty1" ] && [ ! -f /tmp/velru-xorg-failed ]; then
    if ! systemd-cat -t velru-startx startx -- -nolisten tcp vt1; then
        touch /tmp/velru-xorg-failed
        echo ""
        echo "Velru graphical session failed to start. Recent Xorg/startx diagnostics:"
        journalctl --no-pager -n 30 -t velru-startx || true
        tail -n 30 "${HOME}/.local/share/xorg/Xorg.0.log" /var/log/Xorg.0.log 2>/dev/null || true
        echo "Inspect the velru-startx journal or run 'sudo poweroff' / 'sudo reboot'."
    fi
fi
EOF
chmod 0644 config/includes.chroot/etc/skel/.bash_profile

bash "$source_dir/branding/splash.sh"
dpkg-query -W live-build debootstrap > build-tools.txt

{
    lb bootstrap
    lb chroot
    # Fail the build if either launcher dependency is absent. Do not run any
    # background time daemon, even when Ethernet comes up before first boot.
    for unit in chrony.service chronyd.service systemd-timesyncd.service; do
        ln -sfn /dev/null "chroot/etc/systemd/system/$unit"
    done
    chroot chroot /usr/sbin/chronyd -p -f /etc/chrony/velru.conf
    # live-build has unmounted /proc here. Firefox resolves its own path
    # through /proc/self/exe, so exercise it after boot in the guest test.
    test -x chroot/usr/bin/firefox-esr
    test -x chroot/usr/lib/firefox-esr/firefox-esr
    chroot chroot dpkg-query -W -f='${Status}\n' firefox-esr | grep -Fxq "install ok installed"
    test -s chroot/etc/ssl/certs/ca-certificates.crt
    test -s chroot/usr/lib/firefox-esr/distribution/policies.json

    bash "$source_dir/branding/menus.sh" /usr/share/live/build/bootloaders config/bootloaders "$verbose_args" "$boot_args" "$failsafe_args"
    lb installer
    lb binary
} 2>&1 | tee build.log

grep -Fq 'Velru launcher (RAM mode - toram)' binary/boot/grub/grub.cfg || {
    echo "Generated binary/boot/grub/grub.cfg lacks toram menuentry" >&2
    exit 1
}
grep -q '^timeout 30$' binary/isolinux/isolinux.cfg
grep -q '^label velru-ram' binary/isolinux/live.cfg
grep -q '^label velru-verbose' binary/isolinux/live.cfg
# Validate normal, RAM and diagnostic boot entries carry the kernel block.
sh "$repo_root/tools/stability/check-menus.sh" binary "$wifi_block"
test -s binary/boot/grub/velru/boot.png
mv live-image-amd64.hybrid.iso velru-launcher.iso
sha256sum velru-launcher.iso | tee SHA256SUMS
stat -c 'ISO size: %s bytes' velru-launcher.iso
echo "Launcher ISO: $work/velru-launcher.iso"
