"""Boot a provisioned P1 USB image in QEMU and collect live-console evidence."""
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
parser.add_argument("case", choices=("debian", "custom"))
args = parser.parse_args()
firmware = Path("/usr/share/OVMF")
serial = Path("serial.log")
monitor = Path("monitor.sock")
screen = Path("screen.ppm")
shutil.copyfile(firmware / "OVMF_VARS_4M.fd", "vars.fd")
accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
print(f"Booting {args.case} with {accel}", flush=True)
started = time.monotonic()
vm = subprocess.Popen([
    "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-m", "4096",
    "-smp", "2", "-nic", "none", "-display", "none", "-no-reboot",
    "-monitor", f"unix:{monitor},server=on,wait=off", "-serial", f"file:{serial}",
    "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware}/OVMF_CODE_4M.fd",
    "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
    "-device", "qemu-xhci,id=xhci",
    "-drive", f"if=none,id=stick,format=raw,snapshot=on,file={args.image}",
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
    time.sleep(.07)

def write_line(line):
    symbols = {" ": "spc", "/": "slash", "-": "minus", ".": "dot"}
    for char in line:
        key(symbols.get(char, "shift-" + char.lower() if char.isupper() else char))
    key("ret")

def capture():
    hmp(f"screendump {screen}")
    return subprocess.check_output(["tesseract", str(screen), "stdout", "--psm", "6"],
                                   stderr=subprocess.DEVNULL, text=True).lower()

def wait_screen(words, name, seconds=120):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        words_seen = capture()
        if any(word in words_seen for word in words):
            shutil.copyfile(screen, name + ".ppm")
            print(f"{time.monotonic()-started:.1f}s {name}: {words_seen.strip()}", flush=True)
            return
        time.sleep(2)
    raise RuntimeError(f"{name} timeout. Last screen: {words_seen}")

try:
    for _ in range(100):
        if monitor.exists():
            break
        time.sleep(.1)
    sock.connect(str(monitor))
    read_prompt()
    wait_screen(["launcher.iso", "launcher. iso", "velru-launcher", "velru_launcher"], "ventoy")
    key("ret")
    wait_screen(["normal mode"], "normal-mode")
    key("ret")
    # Both GRUB menus boot the live entry by default. Select it if still visible.
    try:
        wait_screen(["live system", "live boot menu", "debian gnu/linux live", "debian live"], "live-menu", 22)
        key("ret")
    except RuntimeError as exc:
        print(exc, flush=True)
    marker = "VELRU_PROOF_" + args.case.upper() + "_OK"
    deadline = time.monotonic() + 300
    authenticated = False
    while time.monotonic() < deadline:
        data = serial.read_text(errors="replace")
        if marker in data.splitlines():
            print(data[data.index("VELRU_PROOF_BEGIN"):], flush=True)
            print(f"{time.monotonic()-started:.1f}s verified", flush=True)
            break
        state = capture()
        print(f"console: {state[-220:].strip()}", flush=True)
        if "login:" in state and not authenticated:
            write_line("user")
            time.sleep(2)
            write_line("live")
            authenticated = True
        elif "@" in state or "$" in state or "user" in state and "debian" in state:
            for line in ("sudo -n mkdir -p /mnt/p1", "sudo -n mount -o ro /dev/disk/by-label/P1PROOF /mnt/p1",
                         "sudo -n sh /mnt/p1/proof.sh"):
                write_line(line)
                time.sleep(.5)
        time.sleep(5)
    else:
        raise RuntimeError("Guest did not return the expected boot evidence")
finally:
    sock.close()
    vm.terminate()
    try:
        vm.wait(timeout=10)
    except subprocess.TimeoutExpired:
        vm.kill()
        vm.wait()
