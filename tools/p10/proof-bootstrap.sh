#!/bin/bash
# Executed by the CI-only copy of build-launcher.sh before live-build bootstrap.
set -euo pipefail
[[ $PWD == /build/velru-launcher-build.* && -f /repo/tools/p10/guest-p10-graphical.sh ]]
root=config/includes.chroot
install -D -m 0644 /repo/tools/p10/helper-check.sh "$root/usr/local/lib/velru/p10-helper-check.sh"
install -m 0755 /repo/tools/p10/guest-p10-graphical.sh "$root/usr/local/bin/p10-guest"
cat > "$root/etc/systemd/system/velru-test.service" <<'EOF'
[Unit]
Description=Disposable graphical VM checks
After=velrud.service velru-healthd.service NetworkManager.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/p10-guest
TimeoutStartSec=600
EOF
ln -s ../velru-test.service "$root/etc/systemd/system/multi-user.target.wants/velru-test.service"
