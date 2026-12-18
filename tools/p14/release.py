"""Assemble a candidate from one P8 run. Only the approved publish stage can expose a verified draft."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import time
import tomllib

ROOT = Path(__file__).resolve().parents[2]
REPO = "loftyabhi/velru"
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
TAG = "v" + VERSION
ISO = f"velru-launcher-{VERSION}-amd64.iso"
MANIFEST = "velru-release-manifest.json"
SUMS = "SHA256SUMS"
PORTABLE = [f"velru-flasher-{VERSION}-x86_64{s}" for s in ("-AppDir.tar.gz", ".AppImage")]
COMMITS = ["velru-linux.commit", "velru-windows.commit", "velru-launcher.commit"]
REQUIRED = COMMITS + [MANIFEST, ISO, f"velru-linux-x86_64-{VERSION}.tar.gz", f"velru-flasher_{VERSION}_amd64.deb",
            f"velru-flasher-{VERSION}-windows-x86_64.zip",
            "velru-sbom.cdx.json", "velru-windows-sbom.cdx.json"]


def asset_paths(directory, recursive=False):
    paths = list(directory.rglob("*") if recursive else directory.iterdir())
    assets = []
    for names in [[name] for name in REQUIRED] + [PORTABLE]:
        matches = [p for p in paths if p.name in names]
        if len(matches) != 1 or not matches[0].is_file() or matches[0].is_symlink():
            raise ValueError(f"Expected exactly one regular file for {names}")
        assets.append(matches[0])
    return sorted(assets)


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checksums(directory):
    manifest = json.loads((directory / MANIFEST).read_bytes())
    if (manifest["version"] != VERSION or manifest["artifact_name"] != ISO
            or manifest["iso_url"] != f"https://github.com/{REPO}/releases/download/{TAG}/{ISO}"
            or manifest["iso_sha256"] != digest(directory / ISO)
            or not 0 < (directory / ISO).stat().st_size < 2**30):
        raise ValueError("Launcher metadata, size or checksum mismatch")
    return "".join(f"{digest(p)}  {p.name}\n" for p in asset_paths(directory)).encode()


def signed_by(path, pins):
    keyring = ROOT / "catalogue/keys/velru-trust-root.gpg"
    result = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", str(keyring),
                             str(path) + ".sig", str(path)], check=True, stdout=subprocess.PIPE)
    statuses = [line.split()[1:] for line in result.stdout.decode().splitlines()
                if line.startswith("[GNUPG:] ")]
    if any(row[0] in {"EXPKEYSIG", "EXPSIG", "REVKEYSIG", "BADSIG", "ERRSIG"} for row in statuses):
        raise ValueError(f"Rejected signature for {path}")
    if not any(row[0] == "VALIDSIG" and (row[10] if len(row) >= 11 else row[1]) in pins
               for row in statuses):
        raise ValueError(f"Untrusted signer for {path}")


def check_sources(directory):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if any((directory / name).read_text().strip() != head for name in COMMITS):
        raise ValueError("All P8 builds must match the checked-out commit")
    for name in ("trust-root.json", "trust-root.json.sig", "keys/velru-trust-root.gpg",
                 "catalogue.json", "catalogue.json.sig"):
        path = "catalogue/" + name
        committed = subprocess.check_output(["git", "show", "HEAD:" + path], cwd=ROOT)
        if not committed or committed != (ROOT / path).read_bytes():
            raise ValueError(f"Missing or changed public signing material: {path}")


def verify(directory):
    paths = asset_paths(directory)
    if (directory / SUMS).read_bytes() != checksums(directory):
        raise ValueError("Candidate changed after assembly")
    check_sources(directory)
    root = ROOT / "catalogue/trust-root.json"
    trust = json.loads(root.read_bytes())
    signed_by(root, trust["root_key_fingerprints"])
    active = set(trust["catalogue_key_fingerprints"])
    if (not trust["published_at_unix"] <= time.time() < trust["expires_at_unix"]
            or set(trust["retired_key_fingerprints"]) & (active | set(trust["root_key_fingerprints"]))):
        raise ValueError("Expired or retired trust metadata")
    catalogue = ROOT / "catalogue/catalogue.json"
    signed_by(catalogue, active)
    subprocess.run(["cargo", "run", "--locked", "-p", "velru-cli", "--bin", "velru",
                    "--", "catalogue", "validate", str(catalogue), "--check-expiry"], check=True, cwd=ROOT)
    signed_by(directory / SUMS, active)
    signed_by(directory / MANIFEST, active)
    subprocess.run(["cargo", "run", "--locked", "-p", "velru-flasher", "--", "verify-manifest",
                    str(directory / MANIFEST), "--sig", str(directory / (MANIFEST + ".sig"))],
                   check=True, cwd=ROOT)
    return paths + [directory / name for name in (SUMS, SUMS + ".sig", MANIFEST + ".sig")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["assemble", "verify", "stage", "publish"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--artifacts", type=Path)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if args.action == "assemble":
        if not args.artifacts:
            parser.error("assemble requires --artifacts")
        files = asset_paths(args.artifacts, recursive=True)
        directory.mkdir(parents=True, exist_ok=False)
        for source in files:
            shutil.copyfile(source, directory / source.name)
        check_sources(directory)
        (directory / SUMS).write_bytes(checksums(directory))
        return
    assets = verify(directory)
    if args.action in ("stage", "publish"):
        def git(*cmd):
            return subprocess.check_output(["git", *cmd], cwd=ROOT, text=True).strip()
        if git("status", "--porcelain") or git("rev-parse", TAG + "^{commit}") != git("rev-parse", "HEAD"):
            raise ValueError("Publish from the clean checkout of the release tag")
        remote = git("ls-remote", "--tags", f"https://github.com/{REPO}.git",
                     f"refs/tags/{TAG}", f"refs/tags/{TAG}^{{}}")
        if not remote or remote.splitlines()[-1].split()[0] != git("rev-parse", "HEAD"):
            raise ValueError("Remote release tag must point to this checkout")
        if args.action == "stage":
            subprocess.run(["gh", "release", "create", TAG, "--repo", REPO, "--verify-tag",
                            "--draft", "--generate-notes", *map(str, assets)], check=True)
            return
        releases = json.loads(subprocess.check_output(["gh","api",f"repos/{REPO}/releases?per_page=100"]))
        drafts = [r for r in releases if r["draft"] and r["tag_name"] == TAG]
        if len(drafts) != 1:
            raise ValueError("Expected exactly one staged draft")
        draft = drafts[0]
        verify_upload(draft, assets)
        head = subprocess.check_output(["gh","api",f"repos/{REPO}/commits/main","--jq",".sha"], text=True).strip()
        if head != git("rev-parse","HEAD"):
            raise ValueError("Stale source revision")
        subprocess.run(["gh","api","--method","PATCH",f"repos/{REPO}/releases/{draft['id']}",
                        "-F","draft=false"],check=True)


def verify_upload(draft, assets):
    expected = {p.name: ("sha256:" + digest(p), p.stat().st_size) for p in assets}
    uploaded = {a["name"]: (a.get("digest"), a["size"]) for a in draft["assets"] if a["state"]=="uploaded"}
    if (not draft["draft"] or draft["prerelease"] or draft["tag_name"] != TAG
            or len(draft["assets"]) != len(expected) or uploaded != expected):
        raise ValueError("Unverified draft or remote asset mismatch")


if __name__ == "__main__":
    main()
