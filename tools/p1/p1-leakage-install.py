"""P1-11: Inventory Ventoy leakage in live Debian 13.6 and installed target via Ventoy vs. direct ISO."""
import argparse
import http.server
import os
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import threading
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--mode", required=True, choices=("live-inventory", "install", "verify-installed"))
parser.add_argument("--source-kind", choices=("ventoy", "direct"), default="ventoy")
parser.add_argument("--usb", type=Path, help="Provisioned Ventoy USB image")
parser.add_argument("--cdrom", type=Path, help="Direct Debian Live ISO")
parser.add_argument("--proof-cd", type=Path, help="Read-only P1PROOF CD")
parser.add_argument("--target", type=Path, help="Disposable virtio target disk")
parser.add_argument("--preseed", type=Path, help="Preseed file to serve over QEMU SLIRP")
parser.add_argument("--vars", type=Path, default=Path("vars.fd"), help="Per-test OVMF VARS file")
args = parser.parse_args()

firmware = Path("/usr/share/OVMF")
serial = Path("serial.log")
monitor = Path("monitor.sock")
screen = Path("screen.ppm")
if not args.vars.exists() or args.mode != "verify-installed":
    shutil.copyfile(firmware / "OVMF_VARS_4M.fd", args.vars)

accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
started = time.monotonic()

httpd = None
http_port = None
if args.mode == "install":
    if not args.preseed or not args.preseed.is_file():
        raise FileNotFoundError(f"Missing preseed file: {args.preseed}")
    preseed_bytes = args.preseed.read_bytes()
    preseed_served = threading.Event()

    class PreseedHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/preseed.cfg":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(preseed_bytes)))
                self.end_headers()
                self.wfile.write(preseed_bytes)
                preseed_served.set()
                print("HTTP served /preseed.cfg to d-i", flush=True)
            else:
                self.send_error(404)

        def log_message(self, fmt, *a):
            pass

    class ReusableTCPServer(socketserver.TCPServer):
        allow_reuse_address = True

    httpd = ReusableTCPServer(("127.0.0.1", 0), PreseedHandler)
    http_port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,smm=on",
    "-global", "driver=cfi.pflash01,property=secure,value=on",
    "-accel", accel,
    "-m", "4096",
    "-smp", "2",
    "-display", "none",
    "-no-reboot",
    "-monitor", f"unix:{monitor},server=on,wait=off",
    "-serial", f"file:{serial}",
    "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware}/OVMF_CODE_4M.secboot.fd",
    "-drive", f"if=pflash,unit=1,format=raw,file={args.vars}",
]

if args.mode == "install":
    qemu_cmd += ["-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0"]
else:
    qemu_cmd += ["-nic", "none"]

if args.mode in ("live-inventory", "install"):
    if args.source_kind == "ventoy":
        if not args.usb or not args.usb.is_file():
            raise FileNotFoundError(f"Missing USB image: {args.usb}")
        qemu_cmd += [
            "-device", "qemu-xhci,id=xhci",
            "-drive", f"if=none,id=stick,format=raw,snapshot=on,file={args.usb}",
            "-device", "usb-storage,bus=xhci.0,drive=stick,bootindex=1",
        ]
    else:
        if not args.cdrom or not args.cdrom.is_file():
            raise FileNotFoundError(f"Missing ISO: {args.cdrom}")
        qemu_cmd += [
            "-drive", f"if=none,id=bootcd,format=raw,readonly=on,file={args.cdrom}",
            "-device", "ide-cd,drive=bootcd,bootindex=1",
        ]

if args.proof_cd:
    if not args.proof_cd.is_file():
        raise FileNotFoundError(f"Missing proof CD: {args.proof_cd}")
    qemu_cmd += ["-drive", f"media=cdrom,format=raw,readonly=on,file={args.proof_cd}"]

if args.target:
    if not args.target.is_file():
        raise FileNotFoundError(f"Missing target disk: {args.target}")
    snap = "off" if args.mode == "install" else "on"
    idx = ",bootindex=1" if args.mode == "verify-installed" else ""
    qemu_cmd += [
        "-drive", f"if=none,id=vda,format=raw,snapshot={snap},file={args.target}",
        "-device", f"virtio-blk-pci,drive=vda{idx}",
    ]

print(f"Launching P1-11 mode={args.mode} source={args.source_kind} accel={accel}", flush=True)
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


def write_text(text):
    symbols = {
        " ": "spc", "/": "slash", "-": "minus", ".": "dot",
        "=": "equal", ":": "shift-semicolon", "_": "shift-minus",
        ",": "comma", "|": "shift-backslash",
    }
    for char in text:
        key(symbols.get(char, "shift-" + char.lower() if char.isupper() else char))


def write_line(line):
    write_text(line)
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


def wait_boot_and_run_proof(username, password, expected_marker, press_boot_menu=True, use_sudo_pw=False):
    if press_boot_menu:
        for index in range(12):
            time.sleep(3)
            state = capture()
            in_ventoy = any(tok in state for tok in ("ventoy", "memdisk", "boot in normal", "return to previous"))
            in_grub = (not in_ventoy) and any(tok in state for tok in ("live system", "advanced install", "utilities"))
            if in_grub:
                key("ret")
                break
            if index <= 2 or in_ventoy or index == 11:
                key("ret")
    deadline = time.monotonic() + 360
    attempts = 0
    while time.monotonic() < deadline:
        data = serial_text()
        lines = data.splitlines()
        if expected_marker in lines:
            out = data[data.index("VELRU_P11_BEGIN"):]
            print(out, flush=True)
            return out
        if any(line.startswith("VELRU_P11_FAIL") for line in lines):
            raise RuntimeError("P1-11 guest check failed")
        if "VELRU_P11_BEGIN" in data:
            time.sleep(1)
            continue
        state = capture()
        tail = state.rstrip()[-160:]
        last_line = next((line.strip() for line in reversed(tail.splitlines()) if line.strip()), "")
        if last_line.endswith("login:"):
            write_line(username)
            time.sleep(2)
            write_line(password)
        elif "~$" in last_line or "~#" in last_line or last_line.endswith(("$", "#")) or (attempts >= 20 and attempts % 3 == 0):
            key("ctrl-c")
            time.sleep(0.2)
            key("ctrl-u")
            if use_sudo_pw:
                write_line(f"echo {password} | sudo -S mount -r -L P1PROOF /mnt")
                time.sleep(1)
                write_line(f"echo {password} | sudo -S sh /mnt/p11.sh")
            else:
                write_line("sudo -n mount -r -L P1PROOF /mnt")
                time.sleep(1)
                write_line("sudo -n sh /mnt/p11.sh")
        elif attempts in (4, 8, 12):
            key("ctrl-alt-f1")
            key("ret")
        attempts += 1
        time.sleep(5)
    raise RuntimeError(f"Timed out waiting for {expected_marker}")


try:
    for _ in range(100):
        if monitor.exists():
            break
        time.sleep(0.1)
    sock.connect(str(monitor))
    read_prompt()

    if args.mode in ("live-inventory", "install"):
        wait_tok = "USB" if args.source_kind == "ventoy" else "DVD-ROM"
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if any("starting Boot" in line and wait_tok in line for line in serial_text().splitlines()):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError(f"Firmware did not start {wait_tok}")

    if args.mode == "live-inventory":
        out = wait_boot_and_run_proof("user", "live", "VELRU_P11_LIVE_OK", press_boot_menu=True, use_sudo_pw=False)
        Path(f"live-inventory-{args.source_kind}.txt").write_text(out)
        print(f"::notice::P1-11 live ({args.source_kind}) verified in {time.monotonic()-started:.1f}s", flush=True)
    elif args.mode == "verify-installed":
        out = wait_boot_and_run_proof("testuser", "testpass", "VELRU_P11_TARGET_OK", press_boot_menu=False, use_sudo_pw=True)
        Path(f"target-boot-{args.source_kind}.txt").write_text(out)
        print(f"::notice::P1-11 installed target ({args.source_kind}) booted without USB in {time.monotonic()-started:.1f}s", flush=True)
    elif args.mode == "install":
        # Navigate Ventoy (if ventoy) -> Debian GRUB -> Advanced install options -> Text installer -> Automated install -> edit
        entered_grub = False
        for index in range(14):
            time.sleep(3)
            state = capture()
            in_ventoy = any(tok in state for tok in ("ventoy", "memdisk", "boot in normal", "return to previous"))
            if (not in_ventoy) and any(tok in state for tok in ("live system", "advanced install", "utilities")):
                entered_grub = True
                break
            if args.source_kind == "ventoy" and (index <= 2 or in_ventoy):
                key("ret")
        if not entered_grub:
            raise RuntimeError("Did not reach Debian Live GRUB menu for installer")

        # Enter Advanced install options -> Text installer -> select Automated install -> edit
        for k in ("a", "t"):
            key(k)
            time.sleep(1.0)
        capture()
        shutil.copyfile(screen, f"d-i-menu-{args.source_kind}.ppm")
        for k in ("down", "down", "e"):
            key(k)
            time.sleep(0.5)
        # Line 1 is setparams, line 2 is blank, line 3 is 'linux /install/vmlinuz ...'
        key("down")
        time.sleep(0.3)
        key("down")
        time.sleep(0.3)
        key("ctrl-e")
        time.sleep(0.3)
        write_text(f" auto=true priority=critical url=http://10.0.2.2:{http_port}/preseed.cfg")
        time.sleep(0.5)
        edited_state = capture()
        shutil.copyfile(screen, f"d-i-cmdline-{args.source_kind}.ppm")
        if "preseed.cfg" not in edited_state:
            raise RuntimeError(f"GRUB edit did not land on linux cmdline; screen OCR: {edited_state[-300:]}")
        key("ctrl-x")

        # Wait up to 300s for d-i to boot and fetch preseed.cfg, then up to 1800s total for install poweroff
        install_deadline = time.monotonic() + 1800
        fetch_deadline = time.monotonic() + 300
        last_snap = 0.0
        while time.monotonic() < install_deadline:
            rc = vm.poll()
            if rc is not None:
                break
            now = time.monotonic()
            if (not preseed_served.is_set()) and now > fetch_deadline:
                capture()
                shutil.copyfile(screen, f"d-i-timeout-{args.source_kind}.ppm")
                raise RuntimeError("Debian Installer did not fetch preseed.cfg within 300s")
            if now - last_snap >= 60:
                last_snap = now
                state = capture()
                print(f"[{time.monotonic()-started:.0f}s] d-i screen tail: {state.strip()[-140:]!r}", flush=True)
            time.sleep(5)
        else:
            capture()
            shutil.copyfile(screen, f"d-i-timeout-{args.source_kind}.ppm")
            raise RuntimeError("Debian Installer timed out after 1200s")
        if not preseed_served.is_set():
            raise RuntimeError("Debian Installer exited before fetching preseed.cfg")
        if rc != 0:
            raise RuntimeError(f"Installer QEMU exited with status {rc}")
        print(f"::notice::P1-11 automated install ({args.source_kind}) completed in {time.monotonic()-started:.1f}s", flush=True)
except Exception as exc:
    tail_ser = serial_text()[-1000:].replace("\r", "").replace("\n", " | ")
    print(f"::error::{exc} || serial_tail: {tail_ser}", flush=True)
    raise
finally:
    if httpd is not None:
        httpd.shutdown()
    if serial.exists():
        print(serial.read_text(errors="replace")[-4000:], flush=True)
    sock.close()
    if vm.poll() is None:
        vm.kill()
        vm.wait()
