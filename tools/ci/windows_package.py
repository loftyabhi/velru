"""Build the portable archive without executing the upstream installer."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.request import urlopen
from zipfile import ZipFile, ZIP_STORED

HERE = Path(__file__).resolve().parent
BASE = "https://gnupg.org/ftp/gcrypt/"
INSTALLER = "gnupg-w32-2.5.25_20261209.exe"
DIGEST = "2924fd01ae92803a8bea9a0ee5ea3b04b92bf099666e8f40de326515872cdc04"
FILES = ("velru-flasher.exe", "velru-windows-sbom.cdx.json", "LICENSE", "THIRD_PARTY_NOTICES.md")


def pins(path):
    return {name: digest for digest, name in
            (line.split() for line in path.read_text().splitlines())}


BIN = pins(HERE.parents[1] / "crates/velru-flasher/verifier.sha256")
SRC = pins(HERE / "verifier-sources.sha256")


def check(data, digest, name):
    if sha256(data).hexdigest() != digest:
        raise ValueError(f"Verifier package integrity failure for {name}")


def fetch(url, digest, cache):
    if cache:
        data = (cache / url.split("/")[-1]).read_bytes()
    else:
        with urlopen(url, timeout=90) as response:
            data = response.read(32 * 1024 * 1024)
    check(data, digest, url)
    return data


def verify_archive(archive):
    expected = set(FILES) | {"verifier/README.txt", "verifier/pkgversioninfo.txt"}
    for folder, entries in (("verifier", BIN), ("sources", SRC)):
        for name, digest in entries.items():
            path = folder + "/" + name
            expected.add(path)
            check(archive.read(path), digest, name)
    if sorted(archive.namelist()) != sorted(expected):
        raise ValueError("Unexpected, duplicate or missing Windows package entries")


def build(destination, cache=None):
    with TemporaryDirectory() as work:
        root = Path(work)
        installer = root / INSTALLER
        installer.write_bytes(fetch(BASE + "binary/" + INSTALLER, DIGEST, cache))
        subprocess.run(["7z", "e", str(installer), "-o" + work, "README.txt",
                        "share/gnupg/pkgversioninfo.txt", *("bin/" + n for n in BIN)],
                       check=True, stdout=subprocess.DEVNULL)
        with ZipFile(destination, "x", ZIP_STORED) as archive:
            for name in FILES:
                archive.write(destination.parent / name, name)
            for name in [*BIN, "README.txt", "pkgversioninfo.txt"]:
                archive.write(root / name, "verifier/" + name)
            for name, digest in SRC.items():
                site = ("https://zlib.net/fossils/" if name.startswith("zlib-")
                        else BASE + name.rsplit("-", 1)[0] + "/")
                archive.writestr("sources/" + name, fetch(site + name, digest, cache))
        with ZipFile(destination) as archive:
            verify_archive(archive)
            if os.name == "nt":
                clean = root / "fresh install"
                archive.extractall(clean)
                cmd = [str(clean / FILES[0]), "check-trust"]
                opts = dict(cwd=clean, env=dict(os.environ, PATH=""), timeout=30)
                subprocess.run(cmd, check=True, **opts)
                library = clean / "verifier/libgcrypt-20.dll"
                library.rename(clean / "missing.dll")
                if subprocess.run(cmd, **opts).returncode != 1:
                    raise ValueError("Missing verifier library did not fail safely")
                (clean / "missing.dll").rename(library)
                (clean / "verifier/gpgv.exe").write_bytes(b"corrupt")
                if subprocess.run(cmd, **opts).returncode != 1:
                    raise ValueError("Tampered verifier did not fail safely")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
