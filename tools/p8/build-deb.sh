#!/usr/bin/env bash
# Build reproducible Debian .deb packages for velru-flasher (one-click USB creator)
set -euo pipefail

BIN_PATH=${1:?Usage: build-deb.sh <path-to-velru-flasher-bin> <out-dir> [version]}
OUT_DIR=${2:?Usage: build-deb.sh <path-to-velru-flasher-bin> <out-dir> [version]}
VERSION=${3:-0.2.0}
ARCH=$(dpkg --print-architecture 2>/dev/null || echo amd64)

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
pkg_root=$(mktemp -d)
trap 'rm -rf "$pkg_root"' EXIT
chmod 0755 "$pkg_root"

install -d -m 0755 \
    "$pkg_root/DEBIAN" \
    "$pkg_root/usr/bin" \
    "$pkg_root/usr/share/applications" \
    "$pkg_root/usr/share/icons/hicolor/scalable/apps" \
    "$pkg_root/usr/share/doc/velru-flasher"

install -m 0755 "$BIN_PATH" "$pkg_root/usr/bin/velru-flasher"
install -m 0644 "$repo_root/crates/velru-flasher/ui/icons/velru-logo.svg" \
    "$pkg_root/usr/share/icons/hicolor/scalable/apps/velru-flasher.svg"
if [[ -f "$repo_root/LICENSE" ]]; then
    install -m 0644 "$repo_root/LICENSE" "$pkg_root/usr/share/doc/velru-flasher/LICENSE"
fi
if [[ -f "$repo_root/THIRD_PARTY_NOTICES.md" ]]; then
    install -m 0644 "$repo_root/THIRD_PARTY_NOTICES.md" "$pkg_root/usr/share/doc/velru-flasher/THIRD_PARTY_NOTICES.md"
fi
cat > "$pkg_root/usr/share/doc/velru-flasher/copyright" << 'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: velru
Source: https://github.com/loftyabhi/velru

Files: *
Copyright: 2026 Velru Contributors
License: GPL-3.0-only
 See /usr/share/doc/velru-flasher/LICENSE or /usr/share/common-licenses/GPL-3.
EOF
chmod 0644 "$pkg_root/usr/share/doc/velru-flasher/copyright"

cat > "$pkg_root/usr/share/applications/velru-flasher.desktop" << 'EOF'
[Desktop Entry]
Name=Velru USB Creator
Comment=One-click verified Ventoy + Velru live USB provisioner
Exec=/usr/bin/velru-flasher
Icon=velru-flasher
Terminal=false
Type=Application
Categories=System;Utility;
EOF
chmod 0644 "$pkg_root/usr/share/applications/velru-flasher.desktop"

installed_kib=$(du -sk "$pkg_root" | awk '{print $1}')
cat > "$pkg_root/DEBIAN/control" << EOF
Package: velru-flasher
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${installed_kib}
Maintainer: Velru Project <117755801+loftyabhi@users.noreply.github.com>
Homepage: https://github.com/loftyabhi/velru
Depends: libc6 (>= 2.34), libx11-6, libx11-xcb1, libfontconfig1, libxkbcommon0, libxkbcommon-x11-0, util-linux, gpgv, tar, gzip, polkitd | policykit-1, pkexec | policykit-1, udisks2, zenity | kdialog
Description: One-click verified USB creator for Velru
 Fetches or loads verified Ventoy and velru-launcher.iso artifacts, enforces
 strict removable-USB safety filters, provisions the USB drive, and performs
 post-write SHA-256 readback verification.
EOF

mkdir -p "$OUT_DIR"
out_deb="$OUT_DIR/velru-flasher_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$pkg_root" "$out_deb"
dpkg-deb --info "$out_deb"
echo "Built $out_deb"
