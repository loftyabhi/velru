"""Disposable exFAT and QEMU fixtures. Called by check-once.sh in a new directory."""
from pathlib import Path
import shutil
import subprocess
import sys
import time

from FATtools import Volume


def write(folder, name, data):
    handle = folder.create(name)
    handle.write(bytearray(data))
    handle.close()


def populate():
    # Run in a separate process to close the FATtools writeback cache before dd.
    volume = Volume.vopen("data.img", "r+b")
    boot = volume.mkdir("bootable")
    images = boot.mkdir("images")
    cfg = volume.mkdir("ventoy")
    write(boot, "velru-launcher.iso", Path("velru-launcher.iso").read_bytes())
    write(images, Path("rust/name").read_text(), Path("rust/installer.iso").read_bytes())
    for file in ("velru-once.env", "ventoy_grub.cfg", "ventoy.json"):
        write(cfg, file, Path("rust", file).read_bytes())
    volume.close()


def boot(mode, stage, offset):
    key = mode + "-" + stage
    args = []
    if mode == "uefi":
        if stage != "return":
            shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", "vars.fd")
        args = ["-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                "-drive", "if=pflash,format=raw,file=vars.fd"]
    log = Path(key + ".log")
    shot = Path(key + ".ppm").absolute()
    command = ["qemu-system-x86_64", "-m", "1024", "-machine", "q35", "-display", "none",
               "-net", "none", "-serial", "file:" + str(log), "-monitor", "stdio",
               "-no-reboot", *args, "-device", "qemu-xhci", "-drive",
               "if=none,id=vtoy,format=raw,file=stick", "-device", "usb-storage,drive=vtoy,bootindex=1"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as vm:
        try:
            if stage == "interrupt":
                deadline = time.monotonic() + 40
                with open("stick", "rb", buffering=0) as disk:
                    while time.monotonic() < deadline:
                        disk.seek(offset)
                        if b"velru_pending=spent\n" in disk.read(1024):
                            vm.kill()
                            vm.wait()
                            break
                        time.sleep(0.01)
                    else:
                        raise RuntimeError("No consume observed")
            else:
                try:
                    vm.wait(timeout=28)
                except subprocess.TimeoutExpired:
                    vm.stdin.write(f"screendump {shot}\nquit\n".encode())
                    vm.stdin.flush()
                    vm.wait(timeout=10)
        finally:
            if vm.poll() is None:
                vm.kill()
    launched = b"ENTERED-velru-launcher" in log.read_bytes()
    with open("stick", "rb") as disk:
        disk.seek(offset)
        spent = b"velru_pending=spent\n" in disk.read(1024)
    print(key, "launcher=", launched, "spent=", spent, flush=True)
    if stage == "installer":
        assert not launched and spent and shot.exists(), "Inspect installer boot failure"
    elif stage == "interrupt":
        assert spent
    else:
        assert launched, "Launcher marker missing"
        if stage not in ("stale","truncated"):
            assert spent


def test():
    import mmap
    ticket = Path("rust/velru-once.env").read_bytes()
    with open("stick", "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disk:
        offset = disk.find(ticket)
        assert offset > 0 and disk.find(ticket, offset + 1) < 0
    shutil.copyfile("stick", "fresh")
    for mode in ("uefi", "bios"):
        shutil.copyfile("fresh", "stick")
        boot(mode, "installer", offset)
        boot(mode, "return", offset)
    shutil.copyfile("fresh", "stick")
    boot("uefi", "interrupt", offset)
    boot("uefi", "after-interrupt", offset)
    shutil.copyfile("fresh", "stick")
    with open("stick", "r+b") as disk:
        disk.seek(offset + ticket.index(b"velru_pending=") + len(b"velru_pending="))
        disk.write(b"X")
    boot("bios", "stale", offset)
    for fault in ("missing", "truncated"):
        shutil.copyfile("fresh", "stick")
        subprocess.run([sys.executable, __file__, fault], check=True)
        boot("bios", fault, offset)
    print("Inspect both installer screenshots for the upstream Debian menu.")


if __name__ == "__main__":
    if not Path("rust/name").is_file() or not Path("stick").is_file():
        raise SystemExit("Run via check-once.sh")
    if sys.argv[1] in ("missing", "truncated"):
        volume = Volume.vopen("stick", "r+b")
        if sys.argv[1] == "missing":
            volume.opendir("bootable").opendir("images").erase(Path("rust/name").read_text())
        else:
            write(volume.opendir("ventoy"), "velru-once.env", Path("rust/velru-once.env").read_bytes()[:200])
        volume.close()
    else:
        {"populate": populate, "test": test}[sys.argv[1]]()
