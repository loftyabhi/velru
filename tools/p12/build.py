"""Generate the entire public snapshot before replacing any published files."""
import datetime as dt
import json
import re
import shutil
import urllib.request
from html import escape
from pathlib import Path

GITHUB = "https://api.github.com/repos/loftyabhi/velru/releases?per_page=100&page="
STATS = "https://velru-telemetry.pdfworker.workers.dev/v1/stats"
RELEASES_URL = "https://github.com/loftyabhi/velru/releases"
CI_BUILDS_URL = "https://github.com/loftyabhi/velru/actions/workflows/p8-release.yml"
ASSET = re.compile(r"velru-flasher(?:_\d+\.\d+\.\d+_amd64\.deb|-\d+\.\d+\.\d+-(?:x86_64\.(?:AppImage|AppDir\.tar\.gz)|windows-x86_64\.zip))")
INSTALLER_SPECS = [
    ("linux-deb", "Debian / Ubuntu (.deb)", "x86_64 .deb package",
     "sudo apt install ./velru-flasher_*.deb",
     "sha256sum -c SHA256SUMS",
     re.compile(r"^velru-flasher_.*_amd64\.deb$")),
    ("linux-portable", "Linux Portable (AppDir / tar.gz)", "Any Linux x86_64",
     "Extract archive and launch ./AppRun (Fedora, Arch, Mint, etc.)",
     "sha256sum -c SHA256SUMS",
     re.compile(r"^(?:velru-flasher-.*-x86_64\.(?:AppImage|AppDir\.tar\.gz)|velru-linux-x86_64-.*\.tar\.gz)$")),
    ("windows", "Windows 10 / 11 (.zip)", "x86_64 USB creator .exe",
     "Unzip and run velru-flasher.exe (Windows VM runtime test pending)",
     "Get-FileHash velru-flasher-*.zip -Algorithm SHA256",
     re.compile(r"^velru-flasher-.*-windows-x86_64\.zip$")),
    ("iso", "Live Launcher (.iso)", "Direct x86_64 Ventoy ISO",
     "Direct Debian Live launcher ISO (< 1 GiB) for manual Ventoy setup",
     "sha256sum -c SHA256SUMS",
     re.compile(r"^velru-launcher-.*-amd64\.iso$")),
]
POLICIES = ("uefi", "legacy_bios", "secure_boot_strict")


AGENT = "Velru-Pages/1.0 (+https://github.com/loftyabhi/velru)"


def fetch(url, limit):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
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


def render_download(releases):
    latest = releases[0] if releases else None
    assets = [a for a in latest.get("assets", []) if a.get("state") == "uploaded"] if latest else []
    tag = escape(str(latest.get("tag_name") or "latest")) if latest else None
    rel_page = escape(str(latest.get("html_url") or RELEASES_URL)) if latest else RELEASES_URL

    cards = []
    chosen = None
    for key, title, subtitle, note, verify, pat in INSTALLER_SPECS:
        match = next((a for a in assets if pat.fullmatch(str(a.get("name", "")))), None)
        if match:
            url = escape(str(match["browser_download_url"]))
            size_mb = f"{count(int(match.get('size', 0))) / (1024 * 1024):.1f} MiB"
            filename = escape(str(match["name"]))
            meta = f"{tag} · {filename} · {size_mb}"
            cta_text = f"Download {title} ({size_mb}) →"
            badge = f"{tag} · {size_mb}"
            avail = "1"
        else:
            url = CI_BUILDS_URL
            meta = f"{subtitle} · No public release tagged yet — built on P8 CI workflow"
            cta_text = "Open P8 CI preview builds →"
            badge = "CI preview"
            avail = "0"
        item = (key, title, subtitle, note, verify, url, meta, cta_text, badge, avail)
        if chosen is None:
            chosen = item
        pressed = "true" if key == chosen[0] else "false"
        cards.append(
            f'<button type="button" class="dl-opt" data-dl-opt aria-pressed="{pressed}" '
            f'data-key="{key}" data-title="{escape(title)}" data-url="{url}" '
            f'data-meta="{escape(meta)}" data-note="{escape(note)}" '
            f'data-verify="{escape(verify)}" data-cta="{escape(cta_text)}">'
            f'<strong>{escape(title)}</strong><span>{escape(badge)} · {escape(subtitle)}</span></button>'
        )

    assert chosen is not None
    status_pill = (
        f"Published release {tag}"
        if latest
        else "CI preview only · No public GitHub Release tagged yet"
    )
    return (
        '<div class="dl-box" data-dl-box>'
        '<div class="dl-head"><div>'
        f'<span class="dl-detect" data-dl-detect>{status_pill}</span>'
        f'<h3 data-dl-title>{escape(chosen[1])}</h3>'
        f'<p class="dl-meta" data-dl-meta>{escape(chosen[6])}</p>'
        f'<p class="dl-verify"><strong>Run:</strong> <span data-dl-note>{escape(chosen[3])}</span> '
        f'· <strong>Verify:</strong> <code data-dl-verify>{escape(chosen[4])}</code></p>'
        '</div>'
        f'<a class="cta" data-dl-cta href="{chosen[5]}">{escape(chosen[7])}</a>'
        '</div>'
        f'<div class="dl-tabs" role="group" aria-label="Installer format options">{"".join(cards)}</div>'
        '<div class="dl-foot">'
        '<span>Auto-selection runs locally in your browser; pick any format above before downloading.</span>'
        f'<span class="links"><a href="{rel_page}">All GitHub Releases ↗</a>'
        f'<a href="{CI_BUILDS_URL}">P8 CI Artifacts ↗</a></span>'
        '</div>'
        '</div>'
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


def build(out, read=fetch, endpoint=STATS):
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = now.isoformat()
    monthly = aggregate(read(endpoint, 512), now.date()) if endpoint else None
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
                         else '<td>Unvalidated</td>' for yes in cells)
        rows.append(f'<tr><th scope="row">{name}</th>{values}</tr>')
    snapshot = dict(schema_version=1, as_of=stamp, release_downloads=releases,
                    supported_os_count=len(supported), supported_release_count=validated,
                    previous_month=monthly, coverage="opt-in reports only, minimum 20 per cell")
    metrics = [("Supported OS families", len(supported)),
               ("Release downloads", releases if releases is not None else "No assets")]
    for label, key in [("Opt-in sessions", "sessions"), ("OS downloads", "downloads")]:
        value = monthly[key] if monthly else None
        metrics.append((label, value if value is not None else
                        ("Withheld" if monthly else "Unavailable")))
    html = Path("site/index.html").read_text().replace("<!-- matrix -->", "".join(rows))
    html = html.replace("<!-- download -->", render_download(release_items))
    cards = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in metrics)
    html = html.replace("<!-- metrics -->", f"<dl>{cards}</dl>")
    window = f' · Reporting month {monthly["start"][:7]} UTC' if monthly else " · Telemetry offline"
    html = html.replace("<!-- freshness -->",
                        f'<time datetime="{stamp}">{now:%d %b %Y, %H:%M UTC}</time>{window}')
    out.mkdir(parents=True, exist_ok=True)
    for filename in ["drive.svg", "style.css", "status.js"]:
        shutil.copyfile(Path("site") / filename, out / filename)
    (out / "index.html").write_text(html)
    (out / "stats.json").write_text(json.dumps(snapshot, allow_nan=False) + "\n")


if __name__ == "__main__":
    build(Path("build/pages"))
