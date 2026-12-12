"""P1-10: Boot writable virtual USB, interrupt an active exFAT write, and exit for offline recovery."""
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
args = parser.parse_args()

if not args.image.is_file():
    raise FileNotFoundError(f"Missing USB image: {args.image}")
if not args.proof_cd.is_file():
    raise FileNotFoundError(f"Missing fault CD image: {args.proof_cd}")

firmware = Path("/usr/share/OVMF")
serial = Path("serial.log")
monitor = Path("monitor.sock")
screen = Path("screen.ppm")
shutil.copyfile(firmware / "OVMF_VARS_4M.fd", "vars.fd")
accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
started = time.monotonic()

vm = subprocess.Popen([
    "qemu-system-x86_64",
    "-machine", "q35,smm=on",
    "-global", "driver=cfi.pflash01,property=secure,value=on",
    "-accel", accel,
    "-m", "4096",
    "-smp", "2",
    "-nic", "none",
    "-display", "none",
    "-no-reboot",
    "-monitor", f"unix:{monitor},server=on,wait=off",
    "-serial", f"file:{serial}",
    "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware}/OVMF_CODE_4M.secboot.fd",
    "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
    "-device", "qemu-xhci,id=xhci",
    "-drive", f"if=none,id=stick,format=raw,snapshot=off,file={args.image}",
    "-device", "usb-storage,bus=xhci.0,drive=stick,bootindex=1",
    "-drive", f"media=cdrom,format=raw,readonly=on,file={args.proof_cd}",
])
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


interrupted = False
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

    for index in range(12):
        time.sleep(3)
        state = capture()
        in_grub = any(tok in state for tok in ("toram", "ram mode", "live system", "fail-safe", "failsafe", "velru p1"))
        in_ventoy = any(tok in state for tok in ("ventoy", "memdisk", "boot in normal", "return to previous"))
        if in_grub:
            key("ret")
            break
        if index <= 2 or in_ventoy or index == 11:
            key("ret")

    deadline = time.monotonic() + 300
    attempts = 0
    while time.monotonic() < deadline:
        data = serial_text()
        if "VELRU_FAULT_WRITING" in data.splitlines():
            # Allow active exFAT writes to be in flight, then hard-kill QEMU to simulate power loss.
            time.sleep(2.0)
            vm.kill()
            vm.wait()
            elapsed = time.monotonic() - started
            print(f"::notice::P1-10 interrupted active USB write after {elapsed:.1f}s", flush=True)
            interrupted = True
            break
        if "VELRU_FAULT_ABORT" in data.splitlines():
            raise RuntimeError("Guest fault helper aborted before writing")
        if "VELRU_FAULT_BEGIN" in data:
            time.sleep(0.5)
            continue
        state = capture()
        tail = state.rstrip()[-160:]
        last_line = next((line.strip() for line in reversed(tail.splitlines()) if line.strip()), "")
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
            write_line("sudo -n sh /mnt/fault.sh")
        elif attempts in (4, 8, 12):
            key("ctrl-alt-f1")
            key("ret")
        attempts += 1
        time.sleep(5)

    if not interrupted:
        raise RuntimeError("Did not reach active write stage before timeout")
except Exception as exc:
    tail_ser = serial_text()[-1000:].replace("\r", "").replace("\n", " | ")
    print(f"::error::{exc} || serial_tail: {tail_ser}", flush=True)
    raise
finally:
    if serial.exists():
        print(serial.read_text(errors="replace")[-4000:], flush=True)
    sock.close()
    if vm.poll() is None:
        vm.kill()
        vm.wait()
