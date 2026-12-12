#!/usr/bin/env bash
# Run the CI live QEMU VM smoke suite locally with KVM acceleration (~20-40s per mode).
# Uses cached artifacts under ~/.cache/velru-ci/ so CI builds are not repeated locally.
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CACHE_DIR=${VELRU_CI_CACHE:-"$HOME/.cache/velru-ci"}
ISO_PATH=${VELRU_LAUNCHER_ISO:-"$CACHE_DIR/velru-launcher.iso"}
VENTOY_TAR="$CACHE_DIR/ventoy-1.1.19-linux.tar.gz"
ISO_SHA256="1e5426aca94e6d6c6d4f74149a98500ecbe4e3b2a13355d0f4b2c2cf8a670fec"
VENTOY_SHA256="7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9"
MODE=${1:-normal-internal}

if [[ "$MODE" != "normal-internal" && "$MODE" != "toram" ]]; then
    echo "Usage: $0 [normal-internal|toram]" >&2
    exit 2
fi

for cmd in qemu-system-x86_64 tesseract genisoimage losetup parted mkfs.exfat mkfs.ext4 mkfs.vfat cargo; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Missing required tool: $cmd" >&2
        echo "Install prerequisites once with:" >&2
        echo "  sudo apt update && sudo apt install -y tesseract-ocr tesseract-ocr-eng" >&2
        exit 1
    fi
done

if [[ ! -f /usr/share/OVMF/OVMF_CODE_4M.secboot.fd || ! -f /usr/share/OVMF/OVMF_VARS_4M.fd ]]; then
    echo "Missing /usr/share/OVMF/OVMF_CODE_4M.secboot.fd or OVMF_VARS_4M.fd (install ovmf)" >&2
    exit 1
fi

mkdir -p "$CACHE_DIR"
if [[ ! -f "$VENTOY_TAR" ]]; then
    curl --fail --location --proto '=https' --proto-redir '=https' --retry 3 \
        -o "$VENTOY_TAR" \
        https://github.com/ventoy/Ventoy/releases/download/v1.1.19/ventoy-1.1.19-linux.tar.gz
fi
printf '%s  %s\n' "$VENTOY_SHA256" "$VENTOY_TAR" | sha256sum -c -

if [[ ! -f "$ISO_PATH" ]]; then
    echo "Missing cached launcher ISO at: $ISO_PATH" >&2
    echo "Download artifact 'velru-p1-launcher-toram' from run 48838998239:" >&2
    echo "  https://github.com/loftyabhi/velru/actions/runs/48838998239" >&2
    echo "and extract velru-launcher.iso to $ISO_PATH" >&2
    exit 1
fi
printf '%s  %s\n' "$ISO_SHA256" "$ISO_PATH" | sha256sum -c -

echo "[1/4] Building release velru CLI binary..."
(cd "$REPO_ROOT" && cargo build --release --workspace --locked)

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/velru-local-vm.XXXXXX")
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cd "$WORK_DIR"
echo "[2/4] Provisioning virtual loop stick.raw in $WORK_DIR (requires sudo once)..."
sudo env RUNNER_ENVIRONMENT=github-hosted bash "$REPO_ROOT/tools/p1/provision-ci.sh" \
    "$ISO_PATH" "$VENTOY_TAR" "$REPO_ROOT/live/ventoy/ventoy.json"
sudo chown "$(id -u):$(id -g)" stick.raw

loop=$(sudo losetup --find --show --partscan "$PWD/stick.raw")
mnt="$PWD/seed-mnt"
mkdir -p "$mnt"
sudo udevadm settle
sudo mount -t exfat "${loop}p1" "$mnt"
sudo mkdir -p "$mnt/downloads" "$mnt/bootable/images" "$mnt/state/receipts"
sudo truncate -s 4096 "$mnt/downloads/p2-partial.part"
dd if=/dev/zero bs=4096 count=16 2>/dev/null | sudo tee "$mnt/bootable/images/p4-smoke-debian.iso" >/dev/null
p4_sha=$(sha256sum "$mnt/bootable/images/p4-smoke-debian.iso" | awk '{print $1}')
p4_sz=$(stat -c '%s' "$mnt/bootable/images/p4-smoke-debian.iso")
cat <<EOF | sudo tee "$mnt/state/receipts/p4-smoke-debian.json" >/dev/null
{
  "schema_version": 1,
  "image_id": "p4-smoke-debian",
  "release_id": "debian-live-13.6.0-amd64-standard",
  "generated_name": "p4-smoke-debian.iso",
  "size_bytes": ${p4_sz},
  "actual_sha256": "${p4_sha}",
  "trust_tier": "publisher_verified",
  "verification_method": "trusted_catalogue_digest",
  "signer_fingerprint": "DF9B9C49EAA9298432589D76DA87E80D6294BE9B",
  "trusted_catalogue_version": 1,
  "verified_at_unix": 1700000000,
  "explicit_acknowledgement": false,
  "compatibility_evidence_ids": ["EXP-20261211-02"]
}
EOF
sudo umount "$mnt"
sudo losetup -d "$loop"

if [[ "$MODE" == "normal-internal" ]]; then
    truncate -s 256M sata.raw
    parted -s sata.raw mklabel gpt \
        mkpart persistence ext4 1MiB 80MiB \
        mkpart SWAP_TRAP linux-swap 80MiB 144MiB \
        mkpart DATA_TRAP fat32 144MiB 250MiB
    loop=$(sudo losetup --find --show --partscan "$PWD/sata.raw")
    sudo udevadm settle
    sudo mkfs.ext4 -q -F -L persistence "${loop}p1"
    sudo mkswap -q -L SWAP_TRAP "${loop}p2"
    sudo mkfs.vfat -F 32 -n DATA_TRAP "${loop}p3"
    sudo losetup -d "$loop"

    truncate -s 128M nvme.raw
    parted -s nvme.raw mklabel msdos mkpart primary ext4 1MiB 120MiB
    loop=$(sudo losetup --find --show --partscan "$PWD/nvme.raw")
    sudo udevadm settle
    sudo mkfs.ext4 -q -F -L INTERNAL_EXT4 "${loop}p1"
    sudo losetup -d "$loop"
    sha256sum sata.raw nvme.raw > internal-before.sha256

    cat > mode.env <<'EOF'
P2_CASE=normal-internal
EXPECT_BOOT_MODE=normal
EXPECT_USB_DISK=sdb
EXPECT_USB_PART=sdb1
EXPECT_ORPHAN_PART=1
EXPECT_P4_HANDOFF=1
POWEROFF=1
EOF
    extra_flags=(--writable-usb --disk "sata:$PWD/sata.raw" --disk "nvme:$PWD/nvme.raw" --wait-poweroff)
else
    cat > mode.env <<'EOF'
P2_CASE=toram
EXPECT_BOOT_MODE=to_ram
EXPECT_USB_DISK=sda
EXPECT_USB_PART=sda1
EXPECT_ORPHAN_PART=1
EXPECT_P4_HANDOFF=1
POWEROFF=0
EOF
    extra_flags=(--toram)
fi

genisoimage -quiet -R -V P1PROOF -o proof.iso -graft-points \
    "proof.sh=$REPO_ROOT/tools/p2/proof-bootstrap.sh" \
    "run-p2.sh=$REPO_ROOT/tools/p2/guest-p2-smoke.sh" \
    "velru=$REPO_ROOT/target/release/velru" \
    "mode.env=$PWD/mode.env"

echo "[3/4] Running QEMU deep probe ($MODE)..."
python3 "$REPO_ROOT/tools/p1/p1-deep-probe.py" \
    "$PWD/stick.raw" "$PWD/proof.iso" --ram-mib 4096 "${extra_flags[@]}"

if [[ "$MODE" == "normal-internal" ]]; then
    echo "[4/4] Verifying internal fixture disks untouched and P4 state persisted..."
    sha256sum -c internal-before.sha256
    loop=$(sudo losetup --find --show --partscan "$PWD/stick.raw")
    mnt="$PWD/post-mnt"
    mkdir -p "$mnt"
    sudo udevadm settle
    sudo mount -t exfat -o ro "${loop}p1" "$mnt"
    test -f "$mnt/state/recovery/ventoy.last-good.json"
    test -f "$mnt/ventoy/ventoy.json"
    grep -q '"VTOY_SECURE_BOOT_POLICY": "1"' "$mnt/ventoy/ventoy.json"
    compgen -G "$mnt/state/boot-plans/plan-p4-smoke-debian-*.json" >/dev/null
    sudo umount "$mnt"
    sudo losetup -d "$loop"
fi

echo "LOCAL VM SMOKE PASSED ($MODE)"
