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
parser.add_argument("--secure", action="store_true", help="Use the enrolled P1 Secure Boot profile")
args = parser.parse_args()
if not args.image.is_file():
    raise FileNotFoundError(f"Missing USB image: {args.image}")
if not args.proof_cd.is_file():
    raise FileNotFoundError(f"Missing proof CD image: {args.proof_cd}")
firmware = Path("/usr/share/OVMF")
serial = Path("serial.log")
monitor = Path("monitor.sock")
screen = Path("screen.ppm")
if args.secure:
    mok_pem = Path("ventoy-mok.pem")
    if not mok_pem.is_file():
        raise FileNotFoundError(f"Missing enrolled MOK certificate: {mok_pem}")
    subprocess.run(["virt-fw-vars", "--input", str(firmware / "OVMF_VARS_4M.ms.fd"),
                    "--add-mok", "605dab50-e046-4300-abb6-3dd810dd8b23",
                    str(mok_pem), "--output", "vars.fd"], check=True)
else:
    shutil.copyfile(firmware / "OVMF_VARS_4M.fd", "vars.fd")
accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
print(f"Booting {args.case} with {accel}", flush=True)
started = time.monotonic()
vm = subprocess.Popen([
    "qemu-system-x86_64", "-machine", "q35,smm=on", "-global", "driver=cfi.pflash01,property=secure,value=on",
    "-accel", accel, "-m", "4096",
    "-smp", "2", "-nic", "none", "-display", "none", "-no-reboot",
    "-monitor", f"unix:{monitor},server=on,wait=off", "-serial", f"file:{serial}",
    "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware}/OVMF_CODE_4M.secboot.fd",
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
    time.sleep(.15)

def write_line(line):
    symbols = {" ": "spc", "/": "slash", "-": "minus", ".": "dot", "'": "apostrophe", ";": "semicolon"}
    for char in line:
        key(symbols.get(char, "shift-" + char.lower() if char.isupper() else char))
    key("ret")

def capture():
    hmp(f"screendump {screen}")
    state = subprocess.check_output(["tesseract", str(screen), "stdout", "--psm", "11"],
                                   stderr=subprocess.DEVNULL, text=True).lower()
    if args.secure and any(msg in state for msg in ("security violation", "verification failed", "sbat self-check failed", "perform mok management")):
        raise RuntimeError("Secure Boot stopped the boot: " + state.strip())
    return state

try:
    for _ in range(100):
        if monitor.exists():
            break
        time.sleep(.1)
    sock.connect(str(monitor))
    read_prompt()
    # The input USB contains one ISO; the other medium is a nonbootable proof CD.
    # Synchronize with the firmware, then select the default on each menu.
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        output = serial.read_text(errors="replace") if serial.exists() else ""
        if any("starting Boot" in line and "USB" in line for line in output.splitlines()):
            break
        time.sleep(.5)
    else:
        raise RuntimeError("Firmware did not start the USB device")
    for index in range(8):
        time.sleep(3)
        state = capture()
        if index in (1, 4):
            shutil.copyfile(screen, f"boot-{index}.ppm")
        print(f"boot menu {index}: {state[-220:].strip()}", flush=True)
        key("ret")
    marker = "VELRU_PROOF_" + args.case.upper() + "_OK"
    deadline = time.monotonic() + 300
    attempts = 0
    while time.monotonic() < deadline:
        data = serial.read_text(errors="replace") if serial.exists() else ""
        lines = data.splitlines()
        if marker in lines and f"UEFI SecureBoot={int(args.secure)}" in lines:
            print(data[data.index("VELRU_PROOF_BEGIN"):], flush=True)
            print(f"{time.monotonic()-started:.1f}s verified", flush=True)
            break
        if "VELRU_PROOF_BEGIN" in data:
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
        elif "~$" in last_line or "~#" in last_line or last_line.endswith(("$", "#")) or (attempts >= 18 and attempts % 3 == 0):
            # Reset any partial input or continuation prompt before sending unquoted commands.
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
    else:
        raise RuntimeError("Guest did not return the expected boot evidence")
finally:
    if serial.exists():
        print(serial.read_text(errors="replace")[-5000:], flush=True)
    sock.close()
    vm.terminate()
    try:
        vm.wait(timeout=10)
    except subprocess.TimeoutExpired:
        vm.kill()
        vm.wait()
