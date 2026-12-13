#!/usr/bin/env bash
# Assemble a self-contained AppDir (and optional .AppImage when appimagetool is available) for velru-flasher.
set -euo pipefail

BIN_PATH=${1:?Usage: build-appimage.sh <path-to-velru-flasher-bin> <out-dir> [version]}
OUT_DIR=${2:?Usage: build-appimage.sh <path-to-velru-flasher-bin> <out-dir> [version]}
VERSION=${3:-0.2.0}

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

appdir="$stage/VelruUSBCreator.AppDir"
install -d -m 0755 "$appdir/usr/bin" "$appdir/usr/share/doc/velru-flasher"
install -m 0755 "$BIN_PATH" "$appdir/usr/bin/velru-flasher"
install -m 0644 "$repo_root/crates/velru-flasher/ui/icons/velru-logo.svg" "$appdir/velru-flasher.svg"
if [[ -f "$repo_root/LICENSE" ]]; then
    install -m 0644 "$repo_root/LICENSE" "$appdir/usr/share/doc/velru-flasher/LICENSE"
fi
if [[ -f "$repo_root/THIRD_PARTY_NOTICES.md" ]]; then
    install -m 0644 "$repo_root/THIRD_PARTY_NOTICES.md" "$appdir/usr/share/doc/velru-flasher/THIRD_PARTY_NOTICES.md"
fi

cat > "$appdir/velru-flasher.desktop" << 'EOF'
[Desktop Entry]
Name=Velru USB Creator
Comment=One-click verified Ventoy + Velru live USB provisioner
Exec=velru-flasher
Icon=velru-flasher
Terminal=false
Type=Application
Categories=System;Utility;
EOF

cat > "$appdir/AppRun" << 'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "${0}")")"
exec "$HERE/usr/bin/velru-flasher" "$@"
EOF
chmod 0755 "$appdir/AppRun"

mkdir -p "$OUT_DIR"
if command -v appimagetool >/dev/null 2>&1; then
    ARCH=x86_64 appimagetool "$appdir" "$OUT_DIR/velru-flasher-${VERSION}-x86_64.AppImage"
else
    tar -C "$stage" -czf "$OUT_DIR/velru-flasher-${VERSION}-x86_64-AppDir.tar.gz" VelruUSBCreator.AppDir
    echo "appimagetool not installed; emitted portable AppDir tarball instead."
fi
