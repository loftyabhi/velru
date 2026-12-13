"""Boot P8 graphical Velru USB in QEMU (OVMF UEFI SecureBoot or SeaBIOS Legacy BIOS) and verify P10 guest checks."""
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
parser.add_argument("--firmware", choices=["uefi", "bios"], default="uefi")
parser.add_argument("--ram-mib", type=int, default=4096)
parser.add_argument("--writable-usb", action="store_true")
parser.add_argument("--disk", action="append", default=[], help="Extra internal trap disk: sata:path or nvme:path")
args = parser.parse_args()

serial = Path(f"serial-{args.firmware}.log")
monitor = Path(f"monitor-{args.firmware}.sock")
screen = Path(f"screen-{args.firmware}.ppm")
if monitor.exists():
    monitor.unlink()

accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
snap_flag = "off" if args.writable_usb else "on"
print(f"Booting P10 graphical check (firmware={args.firmware}, accel={accel}, ram={args.ram_mib})", flush=True)

qemu_cmd = [
    "qemu-system-x86_64",
    "-accel", accel,
    "-m", str(args.ram_mib),
    "-smp", "2",
    "-display", "none",
    "-no-reboot",
    "-monitor", f"unix:{monitor},server=on,wait=off",
    "-serial", f"file:{serial}",
    "-device", "qemu-xhci,id=xhci",
    "-drive", f"if=none,id=stick,format=raw,snapshot={snap_flag},file={args.image}",
    "-device", "usb-storage,bus=xhci.0,drive=stick,bootindex=1",
    "-drive", f"media=cdrom,format=raw,readonly=on,file={args.proof_cd}",
    "-nic", "none",
]

if args.firmware == "uefi":
    fw_dir = Path("/usr/share/OVMF")
    vars_fd = Path(f"vars-{args.firmware}.fd")
    shutil.copyfile(fw_dir / "OVMF_VARS_4M.fd", vars_fd)
    qemu_cmd += [
        "-machine", "q35,smm=on",
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={fw_dir}/OVMF_CODE_4M.secboot.fd",
        "-drive", f"if=pflash,unit=1,format=raw,file={vars_fd}",
    ]
else:
    qemu_cmd += ["-machine", "pc"]

for idx, spec in enumerate(args.disk):
    kind, path_str = spec.split(":", 1)
    drv_id = f"intdisk{idx}"
    qemu_cmd += ["-drive", f"if=none,id={drv_id},format=raw,snapshot=off,file={path_str}"]
    if kind == "sata":
        qemu_cmd += ["-device", f"ide-hd,drive={drv_id}"]
    elif kind == "nvme":
        qemu_cmd += ["-device", f"nvme,serial=VELRUNVME{idx},drive={drv_id}"]

vm = subprocess.Popen(qemu_cmd)
sock = socket.socket(socket.AF_UNIX)
sock.settimeout(10)

KEYMAP = {
    " ": "spc", "-": "minus", "=": "equal", "/": "slash", ".": "dot",
    "_": "shift-minus", "\n": "ret", "&": "shift-7", "|": "shift-backslash",
}

def read_prompt():
    buf = b""
    while not buf.endswith(b"(qemu) "):
        chunk = sock.recv(8192)
        if not chunk:
            raise RuntimeError("QEMU monitor closed")
        buf += chunk
    return buf

def hmp(cmd):
    sock.sendall(cmd.encode() + b"\n")
    read_prompt()

def key(k):
    hmp(f"sendkey {k}")

def write_line(text):
    for ch in text:
        if ch in KEYMAP:
            k = KEYMAP[ch]
        elif ch.isupper():
            k = f"shift-{ch.lower()}"
        else:
            k = ch
        key(k)
        time.sleep(0.02)
    key("ret")

def capture():
    if screen.exists():
        screen.unlink()
    hmp(f"screendump {screen}")
    res = subprocess.run(["tesseract", str(screen), "stdout", "--psm", "6"], check=False, capture_output=True, text=True)
    return res.stdout.lower()

def serial_text():
    return serial.read_text(errors="replace") if serial.exists() else ""

try:
    for _ in range(100):
        if monitor.exists():
            try:
                sock.connect(str(monitor))
                break
            except OSError:
                pass
        time.sleep(0.1)
    read_prompt()

    ventoy_rets = 0
    for idx in range(40):
        time.sleep(1.5)
        state = capture()
        in_ventoy = any(tok in state for tok in ("ventoy", "memdisk", "boot in normal", "launcher.iso"))
        in_grub = (not in_ventoy) and any(tok in state for tok in ("live system", "velru", "toram", "failsafe"))
        if in_grub:
            key("ret")
            break
        if in_ventoy or idx in (4, 10, 18):
            key("ret")
            ventoy_rets += 1

    # Switch cleanly to VT2 so VT1 stays free for X11 + velru-ui autostart
    deadline = time.monotonic() + (300 if accel == "kvm" else 720)
    attempts = 0
    time.sleep(18 if accel == "kvm" else 40)
    key("ctrl-alt-f2")
    while time.monotonic() < deadline:
        text = serial_text()
        if "VELRU_P10_OK" in text:
            print(text[text.index("VELRU_P10_BEGIN"):], flush=True)
            break
        if "VELRU_P10_FAIL" in text:
            raise RuntimeError(f"Guest P10 check failed:\n{text[-2000:]}")
        if "VELRU_P10_BEGIN" in text:
            time.sleep(2)
            continue
        state = capture()
        tail = state.rstrip()[-180:]
        last_line = next((l.strip() for l in reversed(tail.splitlines()) if l.strip()), "")
        if last_line.endswith("login:"):
            write_line("user")
            time.sleep(2)
            write_line("live")
        elif "~$" in last_line or "~#" in last_line or last_line.endswith(("$", "#")) or attempts % 4 == 2:
            key("ctrl-c")
            time.sleep(0.2)
            key("ctrl-u")
            write_line("sudo -n mount -r -L P10PROOF /mnt && sudo -n sh /mnt/proof.sh")
        elif attempts % 5 == 0:
            key("ctrl-alt-f2")
            time.sleep(0.5)
            key("ret")
        attempts += 1
        time.sleep(5)

    text = serial_text()
    if "VELRU_P10_OK" not in text:
        raise RuntimeError(f"Timed out waiting for VELRU_P10_OK.\nSerial tail:\n{text[-2000:]}")
    print(f"P10 {args.firmware} graphical check passed cleanly.")
finally:
    try:
        hmp("quit")
    except Exception:
        vm.kill()
    vm.wait(timeout=15)
