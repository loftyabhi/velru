"""Boot a provisioned P1 USB image in QEMU and collect live-console or Secure Boot evidence."""
import argparse
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time

from boot_menu import (
    MonitorClosedError,
    check_unsigned_efi_monitor_close,
    recognize,
)

REJECTION_MARKERS = (
    "ventoy security boot violation",
    "security violation",
    "verification failed",
    "sbat self-check failed",
    "perform mok management",
    "access denied",
    "image failed to verify",
    "invalid signature",
)

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("image", type=Path)
parser.add_argument("proof_cd", type=Path)
parser.add_argument("case", choices=("debian", "custom", "unsigned-efi"))
mode = parser.add_mutually_exclusive_group()
mode.add_argument("--secure", action="store_true", help="Use the enrolled P1 Secure Boot profile")
mode.add_argument("--bios", action="store_true", help="Use QEMU legacy BIOS without OVMF")
args = parser.parse_args()

if not args.image.is_file():
    raise FileNotFoundError(f"Missing USB image: {args.image}")
if args.case != "unsigned-efi" and not args.proof_cd.is_file():
    raise FileNotFoundError(f"Missing proof CD image: {args.proof_cd}")
if args.case == "unsigned-efi" and args.bios:
    raise ValueError("unsigned-efi negative control applies to UEFI Secure Boot, not --bios")

firmware = Path("/usr/share/OVMF")
serial = Path("serial.log")
monitor = Path("monitor.sock")
screen = Path("screen.ppm")

qemu_cmd = ["qemu-system-x86_64"]
if args.bios:
    qemu_cmd += ["-machine", "q35", "-boot", "menu=on"]
else:
    if args.secure:
        mok_pem = Path("ventoy-mok.pem")
        if not mok_pem.is_file():
            raise FileNotFoundError(f"Missing enrolled MOK certificate: {mok_pem}")
        subprocess.run(
            [
                "virt-fw-vars",
                "--input",
                str(firmware / "OVMF_VARS_4M.ms.fd"),
                "--add-mok",
                "605dab50-e046-4300-abb6-3dd810dd8b23",
                str(mok_pem),
                "--output",
                "vars.fd",
            ],
            check=True,
        )
    else:
        shutil.copyfile(firmware / "OVMF_VARS_4M.fd", "vars.fd")
    qemu_cmd += [
        "-machine",
        "q35,smm=on",
        "-global",
        "driver=cfi.pflash01,property=secure,value=on",
        "-drive",
        f"if=pflash,unit=0,format=raw,readonly=on,file={firmware}/OVMF_CODE_4M.secboot.fd",
        "-drive",
        "if=pflash,unit=1,format=raw,file=vars.fd",
    ]

accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
profile_name = "bios" if args.bios else ("secure" if args.secure else "baseline")
print(f"Booting {args.case} ({profile_name}) with {accel}", flush=True)
started = time.monotonic()
qemu_cmd += [
    "-accel",
    accel,
    "-m",
    "4096",
    "-smp",
    "2",
    "-nic",
    "none",
    "-display",
    "none",
    "-no-reboot",
    "-monitor",
    f"unix:{monitor},server=on,wait=off",
    "-serial",
    f"file:{serial}",
    "-device",
    "qemu-xhci,id=xhci",
    "-drive",
    f"if=none,id=stick,format=raw,snapshot=on,file={args.image}",
    "-device",
    "usb-storage,bus=xhci.0,drive=stick,bootindex=1",
]
if args.case != "unsigned-efi":
    qemu_cmd += ["-drive", f"media=cdrom,format=raw,readonly=on,file={args.proof_cd}"]

vm = subprocess.Popen(qemu_cmd)
sock = socket.socket(socket.AF_UNIX)
sock.settimeout(10)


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
    except (BrokenPipeError, ConnectionResetError) as exc:
        raise MonitorClosedError("QEMU monitor closed") from exc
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
    state = recognize(screen)
    if args.secure and args.case != "unsigned-efi":
        if any(msg in state for msg in REJECTION_MARKERS):
            raise RuntimeError("Secure Boot stopped the boot: " + state.strip())
    return state


def find_rejection(state, serial_data=""):
    combined = state + "\n" + serial_data.lower()
    for msg in REJECTION_MARKERS:
        if msg in combined:
            return msg
    return None


def wait_short_for_exit():
    if vm.poll() is None:
        try:
            vm.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def serial_text():
    return serial.read_text(errors="replace") if serial.exists() else ""


try:
    for _ in range(100):
        if monitor.exists():
            break
        time.sleep(0.1)
    sock.connect(str(monitor))
    read_prompt()

    if args.bios:
        # SeaBIOS boots USB MBR quickly without OVMF serial markers; allow BIOS POST
        # to hand off to Ventoy before entering the menu selection loop.
        time.sleep(5)
        print(f"BIOS initial screen: {capture()[-220:].strip()}", flush=True)
    else:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            output = serial_text()
            if any("starting Boot" in line and "USB" in line for line in output.splitlines()):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("Firmware did not start the USB device")

    rejection_reason = None
    for index in range(8):
        if vm.poll() is not None:
            break
        data = serial_text()
        if args.case == "unsigned-efi":
            if args.secure:
                if "VELRU_UNSIGNED_EFI_STARTED" in data:
                    raise RuntimeError("Unsigned EFI fixture executed despite Secure Boot enforcement")
                rejection_reason = find_rejection("", data)
                if rejection_reason:
                    print(f"Negative control rejection captured: {rejection_reason}", flush=True)
                    break
            elif "VELRU_UNSIGNED_EFI_STARTED" in data:
                break
        time.sleep(3)
        if vm.poll() is not None:
            break
        if args.case == "unsigned-efi" and not args.secure and "VELRU_UNSIGNED_EFI_STARTED" in serial_text():
            break
        try:
            state = capture()
        except (MonitorClosedError, BrokenPipeError, ConnectionResetError) as exc:
            if args.case != "unsigned-efi":
                raise
            wait_short_for_exit()
            rejection_reason = check_unsigned_efi_monitor_close(
                exc, serial_text(), secure=args.secure, rejection_finder=find_rejection
            )
            if rejection_reason:
                print(f"Negative control rejection captured: {rejection_reason}", flush=True)
            break
        if index in (1, 4):
            shutil.copyfile(screen, f"boot-{index}.ppm")
        print(f"boot menu {index}: {state[-220:].strip()}", flush=True)
        if args.case == "unsigned-efi":
            data = serial_text()
            if args.secure:
                rejection_reason = find_rejection(state, data)
                if rejection_reason:
                    shutil.copyfile(screen, "negative-reject.ppm")
                    print(f"Negative control rejection captured: {rejection_reason}", flush=True)
                    break
            elif "VELRU_UNSIGNED_EFI_STARTED" in data:
                break
        if vm.poll() is not None:
            break
        try:
            key("ret")
        except (MonitorClosedError, BrokenPipeError, ConnectionResetError) as exc:
            if args.case != "unsigned-efi":
                raise
            wait_short_for_exit()
            rejection_reason = check_unsigned_efi_monitor_close(
                exc, serial_text(), secure=args.secure, rejection_finder=find_rejection
            )
            if rejection_reason:
                print(f"Negative control rejection captured: {rejection_reason}", flush=True)
            break

    if args.case == "unsigned-efi":
        if args.secure:
            deadline = time.monotonic() + 45
            while rejection_reason is None and time.monotonic() < deadline:
                sdata = serial_text()
                if "VELRU_UNSIGNED_EFI_STARTED" in sdata:
                    raise RuntimeError("Unsigned EFI fixture executed despite Secure Boot enforcement")
                rejection_reason = find_rejection("", sdata)
                if rejection_reason:
                    try:
                        capture()
                        shutil.copyfile(screen, "negative-reject.ppm")
                    except (MonitorClosedError, BrokenPipeError, ConnectionResetError):
                        pass
                    print(f"Negative control rejection captured: {rejection_reason}", flush=True)
                    break
                if vm.poll() is not None:
                    break
                try:
                    state = capture()
                except (MonitorClosedError, BrokenPipeError, ConnectionResetError) as exc:
                    wait_short_for_exit()
                    rejection_reason = check_unsigned_efi_monitor_close(
                        exc, serial_text(), secure=True, rejection_finder=find_rejection
                    )
                    print(f"Negative control rejection captured: {rejection_reason}", flush=True)
                    break
                print(f"secure wait: {state[-220:].strip()}", flush=True)
                rejection_reason = find_rejection(state, serial_text())
                if rejection_reason:
                    shutil.copyfile(screen, "negative-reject.ppm")
                    print(f"Negative control rejection captured: {rejection_reason}", flush=True)
                    break
                time.sleep(2)
            if "VELRU_UNSIGNED_EFI_STARTED" in serial_text():
                raise RuntimeError("Unsigned EFI fixture executed despite Secure Boot enforcement")
            if rejection_reason is None:
                raise RuntimeError("Expected explicit Secure Boot rejection for unsigned-efi, got none")
            print(f"{time.monotonic()-started:.1f}s negative control verified ({rejection_reason})", flush=True)
        else:
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                data = serial_text()
                if "VELRU_UNSIGNED_EFI_STARTED" in data:
                    rc = vm.poll()
                    if rc not in (None, 0):
                        raise RuntimeError(f"Unsigned EFI fixture QEMU exited with status {rc}")
                    print(f"{time.monotonic()-started:.1f}s unsigned baseline verified", flush=True)
                    break
                if vm.poll() is not None:
                    break
                time.sleep(1)
            else:
                raise RuntimeError("Unsigned EFI fixture did not start under disabled Secure Boot")
            if "VELRU_UNSIGNED_EFI_STARTED" not in serial_text():
                raise RuntimeError("Unsigned EFI fixture exited without printing marker")
            if vm.poll() not in (None, 0):
                raise RuntimeError(f"Unsigned EFI fixture QEMU exited with status {vm.returncode}")
    else:
        marker = "VELRU_PROOF_" + args.case.upper() + "_OK"
        expected_fw = "FIRMWARE=BIOS" if args.bios else "FIRMWARE=UEFI"
        deadline = time.monotonic() + 300
        attempts = 0
        while time.monotonic() < deadline:
            data = serial_text()
            lines = data.splitlines()
            if marker in lines and expected_fw in lines:
                if args.bios:
                    if any(line.startswith("UEFI SecureBoot=") for line in lines):
                        raise RuntimeError("Unexpected UEFI SecureBoot marker in BIOS mode")
                    print(data[data.index("VELRU_PROOF_BEGIN"):], flush=True)
                    print(f"{time.monotonic()-started:.1f}s verified", flush=True)
                    break
                elif f"UEFI SecureBoot={int(args.secure)}" in lines:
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
    if vm.poll() is None:
        vm.terminate()
        try:
            vm.wait(timeout=10)
        except subprocess.TimeoutExpired:
            vm.kill()
            vm.wait()
