"""Generate the entire public snapshot before replacing any published files."""
import datetime as dt
import json
import hashlib
import os
import re
import shutil
import urllib.request
from html import escape
from pathlib import Path

GITHUB = "https://api.github.com/repos/loftyabhi/velru/releases?per_page=100&page="
STATS = "https://velru-telemetry.pdfworker.workers.dev/v1/stats"
RELEASES_URL = "https://github.com/loftyabhi/velru/releases"
CI_BUILDS_URL = "https://github.com/loftyabhi/velru/actions/workflows/p8-release.yml"
ASSET = re.compile(r"velru-flasher(?:_\d+\.\d+\.\d+_amd64\.deb|-\d+\.\d+\.\d+-(?:x86_64(?:\.AppImage|-AppDir\.tar\.gz)|windows-x86_64\.zip))")
LAUNCHER = re.compile(r"velru-launcher-\d+\.\d+\.\d+-amd64\.iso")
INSTALLER_SPECS = [
    ("linux-deb", "Debian, Ubuntu & Mint", "DEB package",
     "Install the DEB package and open Velru USB Creator.",
     "sha256sum --ignore-missing -c SHA256SUMS",
     re.compile(r"^velru-flasher_.*_amd64\.deb$")),
    ("linux-portable", "Other Linux", "Portable archive",
     "Extract the archive and run AppRun from the extracted folder.",
     "sha256sum --ignore-missing -c SHA256SUMS",
     re.compile(r"^velru-flasher-.*-x86_64(?:\.AppImage|-AppDir\.tar\.gz)$")),
    ("windows", "Windows 10 & 11", "ZIP archive",
     "Extract the ZIP and run velru-flasher.exe.",
     "Get-FileHash velru-flasher-*.zip -Algorithm SHA256",
     re.compile(r"^velru-flasher-.*-windows-x86_64\.zip$")),
    ("iso", "Velru launcher", "Launcher ISO",
     "For manual setup, select this file with Browse in Velru USB Creator.",
     "sha256sum --ignore-missing -c SHA256SUMS",
     re.compile(r"^velru-launcher-.*-amd64\.iso$")),
]
POLICIES = ("uefi", "legacy_bios", "secure_boot_strict")


AGENT = "Velru-Pages/1.0 (+https://github.com/loftyabhi/velru)"


def fetch(url, limit):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    token = os.getenv("GH_TOKEN")
    if token and url.startswith(GITHUB) and url[len(GITHUB):].isdigit():
        # Only authenticate this repository's release list, never telemetry or redirects.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=15) as response:
        if response.geturl() != url or response.status != 200:
            raise ValueError("unexpected upstream")
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("oversized response")
        return json.loads(data)


def count(n, minimum=0):
    if type(n) is not int or not minimum <= n < 2**53:
        raise ValueError("invalid count")
    return n


def published_releases(read):
    items = []
    for page in range(1, 11):
        releases = read(GITHUB + str(page), 2_000_000)
        if not isinstance(releases, list):
            raise ValueError("release list expected")
        for release in releases:
            if not (release["draft"] or release["prerelease"]):
                items.append(release)
        if len(releases) < 100:
            return items
    raise ValueError("incomplete release list")


def count_downloads(releases):
    seen = set()
    total = 0
    for release in releases:
        for asset in release["assets"]:
            if asset["state"] == "uploaded" and ASSET.fullmatch(asset["name"]):
                key = count(asset["id"])
                if key not in seen:
                    total += count(asset["download_count"])
                    seen.add(key)
    return count(total) if seen else None


def downloads(read):
    return count_downloads(published_releases(read))


def stage_preview(source, out, sha):
    """Expose three USB creator packages and their matching launcher from one build."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid preview commit")
    packages = []
    for folder, platform in [("linux", "linux"), ("windows", "windows")]:
        root = source / folder
        if (root / f"velru-{platform}.commit").read_text().strip() != sha:
            raise ValueError("preview commit mismatch")
        for package in root.iterdir():
            if ASSET.fullmatch(package.name):
                if package.is_symlink() or not package.is_file() or not package.stat().st_size:
                    raise ValueError("invalid package")
                packages.append(package)
    markers = list((source / "launcher").rglob("velru-launcher.commit"))
    if len(markers) != 1 or markers[0].read_text().strip() != sha:
        raise ValueError("missing or mismatched launcher commit")
    root = markers[0].parent
    manifest = json.loads((root / "velru-release-manifest.json").read_bytes())
    name = manifest["artifact_name"]
    if not LAUNCHER.fullmatch(name) or name != f'velru-launcher-{manifest["version"]}-amd64.iso':
        raise ValueError("invalid launcher filename")
    iso = root / name
    if iso.is_symlink() or not iso.is_file() or not iso.stat().st_size:
        raise ValueError("missing launcher")
    packages.append(iso)
    if sum(p.stat().st_size for p in packages) > 990_000_000:
        raise ValueError("preview exceeds Pages size budget")
    for *_, pattern in INSTALLER_SPECS:
        if sum(bool(pattern.fullmatch(p.name)) for p in packages) != 1:
            raise ValueError("missing or duplicate preview package")
    directory = Path("downloads") / sha
    dest = out / directory
    dest.mkdir(parents=True, exist_ok=True)
    checks = []
    assets = []
    for package in sorted(packages):
        target = dest / package.name
        shutil.copyfile(package, target)
        with target.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if package == iso and digest != manifest["iso_sha256"]:
            raise ValueError("launcher checksum mismatch")
        checks.append(f"{digest}  {target.name}\n")
        assets.append(dict(name=target.name, state="uploaded", size=target.stat().st_size,
                           browser_download_url=str(directory / target.name)))
    (dest / "SHA256SUMS").write_text("".join(checks))
    assets.append(dict(name="SHA256SUMS", state="uploaded",
                       browser_download_url=str(directory / "SHA256SUMS")))
    return dict(tag_name=f"Unsigned preview · {sha[:7]}", assets=assets)


def render_download(releases, preview=None):
    latest = releases[0] if releases else preview or {}
    assets = [a for a in latest.get("assets", []) if a.get("state") == "uploaded"]
    tag = latest.get("tag_name", "")
    checks = "".join(
        f'<a href="{escape(a["browser_download_url"])}">{escape(a["name"])}</a>'
        for a in assets if a["name"] in ("SHA256SUMS", "SHA256SUMS.sig")
    )
    options = []
    for key, title, subtitle, note, verify, pattern in INSTALLER_SPECS:
        match = next((a for a in assets if pattern.fullmatch(a["name"])), None)
        if match:
            if match["name"].endswith(".AppImage"):
                subtitle = "AppImage"
                note = "Make the AppImage executable and run it. Requires gpgv, pkexec and udisksctl."
            size = count(match["size"]) / (1024 * 1024)
            url = match["browser_download_url"]
            meta = f"{tag} · {size:.1f} MiB"
            cta = f"Download {subtitle} ↓"
        else:
            continue
        options.append(dict(key=key, title=title, subtitle=subtitle, note=note, verify=verify,
                            url=url, meta=meta, cta=cta))
    if not options:
        return (
            '<div class="dl-box"><h3>Build Velru from source</h3>'
            '<p>The source archive includes the USB creator and Debian Live launcher.</p>'
            '<div class="links"><a class="cta" href="https://github.com/loftyabhi/velru/archive/refs/heads/main.zip">'
            'Download source ZIP ↓</a><a href="https://github.com/loftyabhi/velru/blob/main/live/README.md">Launcher build guide ↗</a>'
            f'<a href="{CI_BUILDS_URL}">Preview builds ↗</a></div></div>'
        )
    first = options[0]
    cards = []
    for opt in options:
        attrs = " ".join(f'data-{k}="{escape(v)}"' for k, v in opt.items())
        cards.append(
            f'<button type="button" class="dl-opt" data-dl-opt aria-pressed="{str(opt is first).lower()}" {attrs}>'
            f'<strong>{escape(opt["title"])}</strong><span>{escape(opt["subtitle"])}</span></button>'
        )
    links = (f'<a href="{RELEASES_URL}">Release notes ↗</a>' if releases else "")
    warning = ("" if releases else
               '<p>In USB Creator, choose <strong>Download Velru ISO</strong> to download, verify and select the launcher automatically.</p>')
    verification = (
        f'<details><summary>Verify your download</summary><code data-dl-verify>{escape(first["verify"])}</code>'
        f'<div class="links">{checks}{links}</div></details>{warning}'
    )
    fallback = "".join(f'<a href="{escape(o["url"])}">{escape(o["title"])}</a> ' for o in options)
    return (
        '<div class="dl-box" data-dl-box>'
        f'<div class="dl-tabs" role="group" aria-label="Package format">{"".join(cards)}</div>'
        '<div class="dl-head"><div aria-live="polite">'
        f'<span class="dl-detect" data-dl-meta>{escape(first["meta"])}</span>'
        f'<h3 data-dl-title>{escape(first["title"])}</h3>'
        f'<p class="dl-meta" data-dl-note>{escape(first["note"])}</p></div>'
        f'<a class="cta" data-dl-cta download href="{escape(first["url"])}">{escape(first["cta"])}</a></div>'
        f'<div class="dl-foot">{verification}</div>'
        f'<noscript>{fallback}</noscript></div>'
    )


def aggregate(data, today):
    end = today.replace(day=1)
    start = (end - dt.timedelta(days=1)).replace(day=1)
    if (set(data) != {"v", "start", "end", "sessions", "downloads"}
            or count(data["v"]) != 1 or data["start"] != start.isoformat()
            or data["end"] != end.isoformat()):
        raise ValueError("unexpected aggregate or stale window")
    for key in ("sessions", "downloads"):
        if data[key] is not None:
            count(data[key], 20)
    return data


def build(out, read=fetch, endpoint=STATS, preview_sha=None, source=Path("build/preview")):
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = now.isoformat()
    try:
        monthly = aggregate(read(endpoint, 512), now.date()) if endpoint else None
    except (OSError, ValueError, TypeError, KeyError):
        monthly = None
    release_items = published_releases(read)
    releases = count_downloads(release_items)
    catalogue = json.loads(Path("catalogue/catalogue.json").read_text())
    rows, supported = [], set()
    validated = 0
    for entry in catalogue["releases"]:
        flags = entry["tested_compatibility"]
        cells = [flags[p] == "supported" and bool(flags["evidence_ids"]) for p in POLICIES]
        if any(cells):
            supported.add(entry["distribution"])
            validated += 1
        name = escape(entry["display_name"])
        values = "".join('<td><span class="pass">VM tested</span></td>' if yes
                         else '<td>—</td>' for yes in cells)
        rows.append(f'<tr><th scope="row">{name}</th>{values}</tr>')
    snapshot = dict(schema_version=1, as_of=stamp, release_downloads=releases,
                    supported_os_count=len(supported), supported_release_count=validated,
                    previous_month=monthly, coverage="opt-in reports only, minimum 20 per cell")
    metrics = [("Images in catalogue", len(rows)), ("VM-tested images", validated)]
    if releases is not None:
        metrics.append(("Release downloads", releases))
    for label, key in [("Opt-in sessions", "sessions"), ("OS downloads", "downloads")]:
        value = monthly[key] if monthly else None
        if value is not None:
            metrics.append((label, value))
    html = Path("site/index.html").read_text().replace("<!-- matrix -->", "".join(rows))
    preview = stage_preview(source, out, preview_sha) if preview_sha and not release_items else None
    html = html.replace("<!-- download -->", render_download(release_items, preview))
    cards = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in metrics)
    html = html.replace("<!-- metrics -->", f"<dl>{cards}</dl>")
    window = f' · Reporting month {monthly["start"][:7]} UTC' if monthly else ""
    html = html.replace("<!-- freshness -->",
                        f'<time datetime="{stamp}">{now:%d %b %Y, %H:%M UTC}</time>{window}')
    out.mkdir(parents=True, exist_ok=True)
    for filename in ["drive.svg", "style.css", "status.js"]:
        shutil.copyfile(Path("site") / filename, out / filename)
    (out / "index.html").write_text(html)
    (out / "stats.json").write_text(json.dumps(snapshot, allow_nan=False) + "\n")


if __name__ == "__main__":
    build(Path("build/pages"), preview_sha=os.getenv("PREVIEW_SHA"))
