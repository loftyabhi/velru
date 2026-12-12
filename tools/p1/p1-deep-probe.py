"""Run P1-05 through P1-09 deep validation in QEMU against a provisioned virtual USB."""
import argparse
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("image", type=Path)
parser.add_argument("proof_cd", type=Path)
parser.add_argument("--ram-mib", type=int, default=4096)
parser.add_argument("--toram", action="store_true")
parser.add_argument("--writable-usb", action="store_true", help="Attach stick.raw with snapshot=off (disposable copy only)")
parser.add_argument("--network", action="store_true", help="Attach QEMU user-mode virtio-net-pci")
parser.add_argument("--wait-poweroff", action="store_true", help="Wait for guest clean poweroff after VELRU_DEEP_OK")
parser.add_argument("--disk", action="append", default=[], help="Extra writable internal fixture disk spec: type:path (type=sata|nvme)")
args = parser.parse_args()

if not args.image.is_file():
    raise FileNotFoundError(f"Missing USB image: {args.image}")
if not args.proof_cd.is_file():
    raise FileNotFoundError(f"Missing proof CD image: {args.proof_cd}")

firmware = Path("/usr/share/OVMF")
serial = Path("serial.log")
monitor = Path("monitor.sock")
screen = Path("screen.ppm")
shutil.copyfile(firmware / "OVMF_VARS_4M.fd", "vars.fd")

accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
print(f"Booting deep check (ram={args.ram_mib} MiB, toram={args.toram}, writable_usb={args.writable_usb}, net={args.network}, accel={accel})", flush=True)
started = time.monotonic()

snap_flag = "off" if args.writable_usb else "on"
qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,smm=on",
    "-global", "driver=cfi.pflash01,property=secure,value=on",
    "-accel", accel,
    "-m", str(args.ram_mib),
    "-smp", "2",
    "-display", "none",
    "-no-reboot",
    "-monitor", f"unix:{monitor},server=on,wait=off",
    "-serial", f"file:{serial}",
    "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware}/OVMF_CODE_4M.secboot.fd",
    "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
    "-device", "qemu-xhci,id=xhci",
    "-drive", f"if=none,id=stick,format=raw,snapshot={snap_flag},file={args.image}",
    "-device", "usb-storage,bus=xhci.0,drive=stick,bootindex=1",
    "-drive", f"media=cdrom,format=raw,readonly=on,file={args.proof_cd}",
]

if args.network:
    qemu_cmd += ["-nic", "user,model=virtio-net-pci"]
else:
    qemu_cmd += ["-nic", "none"]

for idx, spec in enumerate(args.disk):
    kind, path_str = spec.split(":", 1)
    disk_path = Path(path_str)
    if not disk_path.is_file():
        raise FileNotFoundError(f"Missing fixture disk: {disk_path}")
    drv_id = f"intdisk{idx}"
    qemu_cmd += ["-drive", f"if=none,id={drv_id},format=raw,snapshot=off,file={disk_path}"]
    if kind == "sata":
        qemu_cmd += ["-device", f"ide-hd,drive={drv_id}"]
    elif kind == "nvme":
        qemu_cmd += ["-device", f"nvme,serial=VELRUNVME{idx},drive={drv_id}"]
    else:
        raise ValueError(f"Unsupported disk kind: {kind}")

vm = subprocess.Popen(qemu_cmd)
sock = socket.socket(socket.AF_UNIX)
sock.settimeout(10)


def read_prompt():
    data = b""
    while not data.endswith(b"(qemu) "):
        block = sock.recv(8192)
        if not block:
            raise RuntimeError("QEMU monitor closed")
        data += block
    return data


def hmp(command):
    sock.sendall(command.encode() + b"\n")
    read_prompt()


def key(name):
    hmp(f"sendkey {name} 35")
    time.sleep(0.15)


def write_line(line):
    symbols = {" ": "spc", "/": "slash", "-": "minus", ".": "dot"}
    for char in line:
        key(symbols.get(char, "shift-" + char.lower() if char.isupper() else char))
    key("ret")


def capture():
    hmp(f"screendump {screen}")
    return subprocess.check_output(
        ["tesseract", str(screen), "stdout", "--psm", "11"],
        stderr=subprocess.DEVNULL,
        text=True,
    ).lower()


def serial_text():
    return serial.read_text(errors="replace") if serial.exists() else ""


try:
    for _ in range(100):
        if monitor.exists():
            break
        time.sleep(0.1)
    sock.connect(str(monitor))
    read_prompt()

    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        output = serial_text()
        if any("starting Boot" in line and "USB" in line for line in output.splitlines()):
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("Firmware did not start the USB device")

    toram_selected = False
    normal_selected = False
    toram_ocr = ""
    last_menu_ocr = ""
    ventoy_rets = 0
    last_ret_at = -10.0
    for index in range(45):
        time.sleep(1.0)
        state = capture()
        last_menu_ocr = state[-220:].strip().replace("\n", " ")
        if index in (2, 6, 10):
            shutil.copyfile(screen, f"boot-{index}.ppm")
        print(f"boot menu {index}: {state[-220:].strip()}", flush=True)
        in_ventoy = any(
            tok in state
            for tok in (
                "ventoy",
                "memdisk",
                "boot in normal",
                "grub2 mode",
                "return to previous",
                "launcher.iso",
                "f1 help",
                "f2 browse",
            )
        )
        in_grub = (not in_ventoy) and any(
            tok in state
            for tok in (
                "toram",
                "ram mode",
                "live system",
                "fail-safe",
                "failsafe",
                "velru p1 launcher",
                "utilities",
            )
        )
        now = time.monotonic()
        if args.toram:
            if not toram_selected and ("toram" in state or "ram mode" in state) and not in_ventoy:
                shutil.copyfile(screen, "grub-toram.ppm")
                toram_ocr = last_menu_ocr
                key("r")
                time.sleep(0.5)
                toram_selected = True
                break
            if (in_ventoy and now - last_ret_at >= 2.0) or (
                not in_grub and ventoy_rets < 2 and index >= 3 and now - last_ret_at >= 3.5
            ):
                key("ret")
                ventoy_rets += 1
                last_ret_at = now
        else:
            if in_grub and not normal_selected:
                key("ret")
                normal_selected = True
                break
            if (in_ventoy and now - last_ret_at >= 2.0) or (
                not in_grub and ventoy_rets < 2 and index >= 3 and now - last_ret_at >= 3.5
            ) or index == 44:
                key("ret")
                ventoy_rets += 1
                last_ret_at = now

    if args.toram and not toram_selected:
        raise RuntimeError(f"Did not observe GRUB toram menu entry on screen (last_ocr={last_menu_ocr})")

    deadline = time.monotonic() + (480 if args.toram else 360)
    attempts = 0
    verified = False
    err_msg = None
    while time.monotonic() < deadline:
        data = serial_text()
        lines = data.splitlines()
        if "VELRU_DEEP_OK" in lines:
            proof_out = data[data.index("VELRU_DEEP_BEGIN"):]
            print(proof_out, flush=True)
            elapsed = time.monotonic() - started
            print(f"{elapsed:.1f}s deep proof verified", flush=True)
            summary_keys = (
                "VELRU_DEEP_BEGIN", "BOOT_IMAGE=", "MemTotal:", "MemAvailable:",
                "TORAM_MEDIUM_FSTYPE=", "IDENTIFIED_USB_DISK=", "DISK_SAFETY_CLEAN=",
                "REMOUNT_DEVICE=", "ISO_SHA256_ON_USB=", "REMOUNT_WRITE_OK=",
                "REMOUNT_REBOOT_VERIFIED=", "NETWORK_HTTPS_OK=",
            )
            highlights = [l.strip() for l in proof_out.splitlines() if any(l.strip().startswith(k) for k in summary_keys)]
            if toram_ocr:
                highlights.append(f"TORAM_OCR={toram_ocr[:80]}")
            print("::notice::" + f"{elapsed:.1f}s | " + " | ".join(highlights[:10]), flush=True)
            verified = True
            break
        if any(line.startswith("VELRU_DEEP_FAIL") for line in lines):
            fail_line = next(l for l in lines if l.startswith("VELRU_DEEP_FAIL"))
            err_msg = f"Guest proof script failed: {fail_line}"
            raise RuntimeError(err_msg)
        if "VELRU_DEEP_BEGIN" in data:
            time.sleep(1)
            continue
        state = capture()
        tail = state.rstrip()[-160:]
        last_line = next((line.strip() for line in reversed(tail.splitlines()) if line.strip()), "")
        print(f"console: {state[-220:].strip()}", flush=True)
        if last_line.endswith("login:"):
            write_line("user")
            time.sleep(2)
            write_line("live")
        elif "~$" in last_line or "~#" in last_line or last_line.endswith(("$", "#")) or (attempts >= 20 and attempts % 3 == 0):
            key("ctrl-c")
            time.sleep(0.2)
            key("ctrl-u")
            write_line("sudo -n mount -r -L P1PROOF /mnt")
            time.sleep(1)
            write_line("sudo -n sh /mnt/proof.sh")
        elif attempts in (4, 8, 12):
            key("ctrl-alt-f1")
            key("ret")
        attempts += 1
        time.sleep(5)

    if not verified:
        err_msg = "Guest did not return VELRU_DEEP_OK"
        raise RuntimeError(err_msg)

    if args.wait_poweroff:
        rc = vm.wait(timeout=120)
        if rc != 0:
            err_msg = f"QEMU exited with status {rc} instead of clean poweroff"
            raise RuntimeError(err_msg)
        print("Clean guest poweroff confirmed (rc=0)", flush=True)
except Exception as exc:
    tail_ser = serial_text()[-1200:].replace("\r", "").replace("\n", " | ")
    print(f"::error::{exc} | toram_ocr={toram_ocr} || serial_tail: {tail_ser}", flush=True)
    raise
finally:
    if serial.exists():
        print(serial.read_text(errors="replace")[-8000:], flush=True)
    sock.close()
    if vm.poll() is None:
        vm.terminate()
        try:
            vm.wait(timeout=10)
        except subprocess.TimeoutExpired:
            vm.kill()
            vm.wait()
