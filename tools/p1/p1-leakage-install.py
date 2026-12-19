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

from boot_menu import (
    MonitorClosedError,
    is_shell_prompt,
    recognize,
    select_installer_menu,
    wait_for_grub_state,
)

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
sock.settimeout(45)


def read_prompt():
    data = b""
    while not data.endswith(b"(qemu) "):
        try:
            block = sock.recv(8192)
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise MonitorClosedError("QEMU monitor closed") from exc
        if not block:
            raise MonitorClosedError("QEMU monitor closed")
        data += block
    return data


def hmp(command):
    try:
        sock.sendall(command.encode() + b"\n")
        read_prompt()
    except (BrokenPipeError, ConnectionResetError) as exc:
        raise MonitorClosedError("QEMU monitor closed") from exc
    except TimeoutError as exc:
        raise TimeoutError(f"HMP command {command!r} timed out waiting for prompt") from exc


def key(name):
    hmp(f"sendkey {name} 35")
    time.sleep(0.15)


def write_text(text):
    symbols = {
        " ": "spc", "/": "slash", "-": "minus", ".": "dot",
        "=": "equal", ":": "shift-semicolon", "_": "shift-minus",
        ",": "comma", "&": "shift-7", "|": "shift-backslash",
    }
    for char in text:
        key(symbols.get(char, "shift-" + char.lower() if char.isupper() else char))


def write_line(line):
    write_text(line)
    key("ret")


def capture(psm="11", image=None):
    target = image or screen
    if target == screen:
        hmp(f"screendump {screen}")
    return recognize(target, psm=psm)


def ppm_to_clean_pgm(src: Path, dst: Path, *, upscale=None) -> None:
    """Threshold bright GRUB menu/editor text into a black-on-white PGM for reliable OCR."""
    raw = src.read_bytes()
    pos = 0
    tokens = []
    while len(tokens) < 4:
        while pos < len(raw) and raw[pos] in b" \t\r\n":
            pos += 1
        if raw[pos:pos + 1] == b"#":
            pos = raw.index(b"\n", pos) + 1
            continue
        end = pos
        while end < len(raw) and raw[end] not in b" \t\r\n":
            end += 1
        tokens.append(raw[pos:end])
        pos = end
    pos += 1
    if tokens[0] != b"P6":
        raise ValueError(f"Expected P6 PPM, got {tokens[0]!r}")
    w, h = int(tokens[1]), int(tokens[2])
    do_upscale = (w <= 1024) if upscale is None else bool(upscale)
    rgb = raw[pos:]
    flat = bytes(
        0 if (r + g + b) >= 400 else 255
        for r, g, b in zip(rgb[0::3], rgb[1::3], rgb[2::3])
    )
    if not do_upscale:
        dst.write_bytes(f"P5\n{w} {h}\n255\n".encode() + flat)
        return
    # Double each pixel horizontally and vertically using fast slice operations.
    out = bytearray()
    for y in range(h):
        row = flat[y * w:(y + 1) * w]
        doubled = bytearray(w * 2)
        doubled[0::2] = row
        doubled[1::2] = row
        out.extend(doubled)
        out.extend(doubled)
    dst.write_bytes(f"P5\n{w * 2} {h * 2}\n255\n".encode() + bytes(out))


def ocr_grub_frame(image: Path) -> str:
    clean = Path("screen_clean.pgm")
    ppm_to_clean_pgm(image, clean)
    return recognize(clean, psm="6") + "\n" + recognize(clean, psm="11")


def capture_grub():
    hmp(f"screendump {screen}")
    return ocr_grub_frame(screen)


def serial_text():
    return serial.read_text(errors="replace") if serial.exists() else ""


def wait_boot_and_run_proof(username, password, expected_marker, press_boot_menu=True, use_sudo_pw=False):
    if press_boot_menu:
        select_installer_menu(
            hmp,
            key,
            screen,
            save_prefix=f"p11-live-{args.source_kind}",
            target_states=("grub-advanced", "grub"),
            action_key="ret",
        )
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
        elif is_shell_prompt(last_line) or (attempts >= 20 and attempts % 3 == 0):
            key("ctrl-c")
            time.sleep(0.2)
            key("ctrl-u")
            if use_sudo_pw:
                write_line(f"echo {password} | sudo -S mount -r -L P1PROOF /mnt && echo {password} | sudo -S sh /mnt/p11.sh")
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
        # Wait for Ventoy's auto-boot into Debian Live GRUB and specifically see
        # "Advanced install options" before sending 'a' (no speculative Enter keys).
        select_installer_menu(
            hmp,
            key,
            screen,
            reader=ocr_grub_frame,
            save_prefix=f"p11-install-{args.source_kind}",
            target_states=("grub-advanced",),
            action_key="a",
        )

        # Enter Advanced install options -> Text installer -> select Automated install -> edit
        ok, adv_state = wait_for_grub_state(
            ("text installer", "graphical install"),
            hmp,
            key,
            screen,
            reader=ocr_grub_frame,
            timeout=20.0,
            retry_key="a",
            retry_tokens=("advanced install",),
        )
        if not ok:
            shutil.copyfile(screen, f"d-i-menu-{args.source_kind}.ppm")
            raise RuntimeError(f"Did not enter Advanced install options; OCR: {adv_state.strip()[:300]}")

        key("t")
        ok, txt_state = wait_for_grub_state(
            ("automated install", "rescue mode"),
            hmp,
            key,
            screen,
            reader=ocr_grub_frame,
            timeout=20.0,
            retry_key="t",
            retry_tokens=("text installer", "graphical install"),
        )
        shutil.copyfile(screen, f"d-i-menu-{args.source_kind}.ppm")
        if not ok or "automated install" not in txt_state:
            raise RuntimeError(f"Did not enter Text installer menu; OCR: {txt_state.strip()[:300]}")

        for k in ("down", "down", "e"):
            key(k)
            time.sleep(0.5)
        ok, edit_box = wait_for_grub_state(
            ("setparams", "vmlinuz", "initrd.gz"),
            hmp,
            key,
            screen,
            reader=ocr_grub_frame,
            timeout=20.0,
        )
        if not ok or not any(tok in edit_box for tok in ("setparams", "vmlinuz")):
            shutil.copyfile(screen, f"d-i-cmdline-{args.source_kind}.ppm")
            raise RuntimeError(f"Did not enter GRUB edit screen; OCR: {edit_box.strip()[:300]}")

        # Line 1 is setparams, line 2 is blank, line 3 is 'linux /install/vmlinuz ...'
        key("down")
        time.sleep(0.3)
        key("down")
        time.sleep(0.3)
        key("ctrl-e")
        time.sleep(0.3)
        write_text(f" url=http://10.0.2.2:{http_port}/preseed.cfg")
        time.sleep(0.5)
        edited_state = capture_grub()
        shutil.copyfile(screen, f"d-i-cmdline-{args.source_kind}.ppm")
        compact_edit = "".join(edited_state.split())
        if not (("http://" in compact_edit or "url" in compact_edit) and ("preseed" in compact_edit or "seed" in compact_edit)):
            raise RuntimeError(f"GRUB edit did not land on linux cmdline; screen OCR: {edited_state.strip()[:300]}")
        key("ctrl-x")

        # Wait up to 420s for d-i to boot and fetch preseed.cfg, then up to 1800s total for install poweroff
        install_deadline = time.monotonic() + 1800
        fetch_deadline = time.monotonic() + 420
        last_snap = 0.0
        while time.monotonic() < install_deadline:
            rc = vm.poll()
            if rc is not None:
                break
            now = time.monotonic()
            if (not preseed_served.is_set()) and now > fetch_deadline:
                try:
                    capture()
                    shutil.copyfile(screen, f"d-i-timeout-{args.source_kind}.ppm")
                except MonitorClosedError:
                    break
                raise RuntimeError("Debian Installer did not fetch preseed.cfg within 420s")
            if now - last_snap >= 60:
                last_snap = now
                try:
                    state = capture()
                except MonitorClosedError:
                    rc = vm.wait(timeout=10)
                    break
                print(f"[{time.monotonic()-started:.0f}s] d-i screen tail: {state.strip()[-140:]!r}", flush=True)
            time.sleep(5)
        else:
            capture()
            shutil.copyfile(screen, f"d-i-timeout-{args.source_kind}.ppm")
            raise RuntimeError("Debian Installer timed out after 1800s")
        if rc is None:
            rc = vm.wait(timeout=10)
        if not preseed_served.is_set():
            raise RuntimeError("Debian Installer exited before fetching preseed.cfg")
        if rc != 0:
            raise RuntimeError(f"Installer QEMU exited with status {rc}")
        print(f"::notice::P1-11 automated install ({args.source_kind}) completed in {time.monotonic()-started:.1f}s", flush=True)
except Exception as exc:
    msg = str(exc).replace("\r", "").replace("\n", " | ")
    tail_ser = serial_text()[-1000:].replace("\r", "").replace("\n", " | ")
    print(f"::error::{msg} || serial_tail: {tail_ser}", flush=True)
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
