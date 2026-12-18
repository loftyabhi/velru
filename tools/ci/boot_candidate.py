"""Boot the exact release CD via UEFI, without a modified guest, network or host disks."""
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time

image, mode = sys.argv[1:]
if mode not in ("normal", "toram") or not Path(image).is_file():
    raise ValueError("Expected regular ISO file and normal or toram")
shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", "vars.fd")
cmd = ["qemu-system-x86_64", "-accel", "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg",
       "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
       "-drive", "if=pflash,format=raw,file=vars.fd", "-m", "6144", "-smp", "2",
       "-cdrom", image, "-boot", "d", "-display", "none", "-nic", "none", "-no-reboot",
       "-monitor", "unix:monitor.sock,server=on,wait=off"]
with subprocess.Popen(cmd) as vm, socket.socket(socket.AF_UNIX) as monitor:
    try:
        monitor.settimeout(10)
        def prompt():
            buf = b""
            while not buf.endswith(b"(qemu) "):
                part = monitor.recv(4096)
                if not part:
                    raise RuntimeError("Monitor closed")
                buf += part
        def command(line):
            monitor.sendall((line + "\n").encode())
            prompt()
        for _ in range(100):
            try:
                monitor.connect("monitor.sock")
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(.1)
        prompt()
        deadline = time.monotonic() + 900
        selected = mode == "normal"
        while time.monotonic() < deadline:
            if not selected:
                command("stop")
            command("screendump screen.ppm")
            # Only select RAM mode at the GRUB menu. Normal must boot unattended.
            text = subprocess.check_output(["tesseract", "screen.ppm", "stdout", "--psm", "11"],
                                           text=True, timeout=45, env={**os.environ,"OMP_THREAD_LIMIT":"1"}).lower()
            if not selected:
                command("cont")
            if not selected and ("ram mode" in text or "verbose diagnostics" in text):
                command("sendkey r")
                selected = True
            if selected and "secure boot" in text and "usb free" in text and re.search(r"\b"+mode+r"\b", text):
                print("Verified graphical launcher and reported boot mode", mode)
                break
            time.sleep(2 if selected else .1)
        else:
            raise RuntimeError("No matching GUI boot proof")
    finally:
        vm.terminate()
        try:
            vm.wait(timeout=5)
        except subprocess.TimeoutExpired:
            vm.kill()
