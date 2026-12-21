"""Check the SBOMs and packaged contents before exposing a release candidate."""
from pathlib import Path
import json
import sys
import tarfile
import zipfile
from windows_package import verify_archive

def check(directory):
    for name in ("velru-sbom.cdx.json", "velru-windows-sbom.cdx.json"):
        bom = json.loads((directory / name).read_bytes())
        if bom["bomFormat"] != "CycloneDX" or bom["specVersion"] != "1.5" or not bom["components"]:
            raise ValueError("Missing CycloneDX software inventory")
    with zipfile.ZipFile(next(directory.glob("*-windows-x86_64.zip"))) as win:
        verify_archive(win)
        name = "velru-windows-sbom.cdx.json"
        if win.testzip() or win.read(name) != (directory / name).read_bytes() or not win.getinfo("velru-flasher.exe").file_size:
            raise ValueError("Windows package integrity failure")
    with tarfile.open(next(directory.glob("velru-linux-x86_64-*.tar.gz"))) as linux:
        for name in ("velru", "velrud", "velru-ui", "velru-healthd", "velru-flasher"):
            member = linux.getmember(name)
            if not member.isfile() or not member.size or not member.mode & 0o111:
                raise ValueError(f"Invalid executable {name}")

if __name__ == "__main__":
    check(Path(sys.argv[1]))
