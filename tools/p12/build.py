"""Generate the entire public snapshot before replacing any published files."""
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.request
from html import escape
from pathlib import Path

GITHUB = "https://api.github.com/repos/loftyabhi/velru/releases?per_page=100&page="
STATS = "https://velru-telemetry.loftyabhi.site/v1/stats"
RELEASES_URL = "https://github.com/loftyabhi/velru/releases"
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
     "Extract the entire ZIP and keep the verifier folder beside velru-flasher.exe.",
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
            if release["draft"] or release["prerelease"]:
                continue
            names = {
                a.get("name")
                for a in release.get("assets", [])
                if a.get("state") == "uploaded"
            }
            if {"SHA256SUMS", "SHA256SUMS.sig", "velru-release-manifest.json", "velru-release-manifest.json.sig"} <= names:
                items.append(release)
        if len(releases) < 100:
            return items
    raise ValueError("incomplete release list")


def count_downloads(releases):
    seen = set()
    total = 0
    for release in releases:
        for asset in release["assets"]:
            if asset["state"] == "uploaded" and (ASSET.fullmatch(asset["name"]) or LAUNCHER.fullmatch(asset["name"])):
                key = count(asset["id"])
                if key not in seen:
                    total += count(asset["download_count"])
                    seen.add(key)
    return count(total) if seen else None


def downloads(read):
    return count_downloads(published_releases(read))


def render_download(releases):
    latest = releases[0] if releases else {}
    assets = [a for a in latest.get("assets", []) if a.get("state") == "uploaded"]
    tag = latest.get("tag_name", "")
    checks = "".join(
        f'<a href="{escape(a["browser_download_url"])}">{escape(a["name"])}</a>'
        for a in assets if a["name"] in ("SHA256SUMS", "SHA256SUMS.sig", "velru-release-manifest.json.sig")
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
            f'<a href="{RELEASES_URL}">Releases ↗</a></div></div>'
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


def aggregate_v2(data, today):
    expected_keys = {
        "v", "start", "end", "sessions", "downloads",
        "flashes", "errors", "flash_avg_ms_by_usb", "hardware", "boot_compatibility",
    }
    if set(data) != expected_keys or count(data["v"]) != 2:
        raise ValueError("unexpected v2 aggregate keys")
    start_d = dt.date.fromisoformat(data["start"])
    end_d = dt.date.fromisoformat(data["end"])
    if not (start_d <= end_d and (end_d - start_d).days <= 30 and abs((today - end_d).days) <= 2):
        raise ValueError("unexpected v2 aggregate or stale window")
    for key in ("sessions", "downloads", "flashes", "errors"):
        if data[key] is not None:
            count(data[key], 20)
    compat = data["boot_compatibility"]
    if not isinstance(compat, dict):
        raise ValueError("invalid boot_compatibility")
    for release_id, modes in compat.items():
        if not isinstance(release_id, str) or not isinstance(modes, dict):
            raise ValueError("invalid boot_compatibility entry")
        for mode, val in modes.items():
            if not isinstance(mode, str):
                raise ValueError("invalid boot_compatibility mode")
            count(val, 1)
    return data


def load_monthly(read, endpoint, today):
    if not endpoint:
        return None
    if endpoint.endswith("/v1/stats"):
        v2_url = endpoint[:-len("/v1/stats")] + "/v2/stats"
        try:
            return aggregate_v2(read(v2_url, 16384), today)
        except (OSError, ValueError, TypeError, KeyError):
            pass
    return aggregate(read(endpoint, 512), today)


def counted(number, noun):
    return f"{number} {noun}" + ("" if number == 1 else "s")


def compat_label(vm_tested, community_count):
    n = community_count if type(community_count) is int and community_count >= 1 else 0
    if vm_tested:
        return f"VM tested · {counted(n, 'boot')}" if n > 0 else "VM tested"
    if n > 0:
        return f"Verified ({counted(n, 'boot')})"
    return None


def compat_cell(vm_tested, community_count, mode=None):
    label = compat_label(vm_tested, community_count)
    attrs = f' data-mode="{escape(mode)}" data-vm-tested="{str(bool(vm_tested)).lower()}"' if mode else ""
    if label:
        return f'<td{attrs}><span class="pass">{escape(label)}</span></td>'
    return f'<td{attrs}>—</td>'


def render_llms_txt(stamp, release_tag, catalogue_revision, family_count, image_count, verified_items):
    base = Path("site/llms.txt").read_text().rstrip()
    lines = [
        base,
        "",
        "## Live Catalogue & Boot Compatibility Snapshot",
        "",
        f"- Snapshot updated: {stamp}",
        f"- Latest signed release: {release_tag or 'source build'}",
        f"- Signed catalogue revision: r{catalogue_revision}",
        f"- Catalogue coverage: {counted(family_count, 'distribution')} · {counted(image_count, 'downloadable image')}",
        f"- Boot-verified OS images: {len(verified_items)}",
    ]
    if verified_items:
        lines.append("")
        lines.append("### Boot-Verified OS Images")
        lines.append("")
        for label, mode_summary in verified_items:
            lines.append(f"- {label}: {mode_summary}")
    return "\n".join(lines) + "\n"


def render_sitemap_xml(today_iso):
    raw = Path("site/sitemap.xml").read_text()
    return raw.replace(
        "<changefreq>hourly</changefreq>",
        f"<lastmod>{today_iso}</lastmod>\n    <changefreq>hourly</changefreq>",
    )


def validate_release(latest, expected):
    tag = latest["tag_name"]
    if (latest["draft"] or latest["prerelease"] or not latest.get("published_at")
            or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) or expected and expected != tag):
        raise ValueError("Release is missing, stale or unpublished")
    version = tag[1:]
    names = set()
    for asset in latest["assets"]:
        if asset["state"] != "uploaded":
            continue
        name = asset["name"]
        if (name in names or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", name)
                or asset["browser_download_url"] != f"{RELEASES_URL}/download/{tag}/{name}"
                or count(asset["size"]) <= 0):
            raise ValueError("Invalid release asset")
        if any(pattern.fullmatch(name) for *_, pattern in INSTALLER_SPECS):
            if not (ASSET.fullmatch(name) or LAUNCHER.fullmatch(name)) or re.search(r"\d+\.\d+\.\d+", name)[0] != version:
                raise ValueError("Mismatched installer version")
        names.add(name)
    if not {f"velru-launcher-{version}-amd64.iso", f"velru-flasher-{version}-windows-x86_64.zip",
            f"velru-flasher_{version}_amd64.deb", "SHA256SUMS", "SHA256SUMS.sig",
            "velru-release-manifest.json", "velru-release-manifest.json.sig"} <= names:
        raise ValueError("Incomplete published release")


def build(out, read=fetch, endpoint=STATS):
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = now.isoformat()
    try:
        monthly = load_monthly(read, endpoint, now.date())
    except (OSError, ValueError, TypeError, KeyError):
        monthly = None
    release_items = published_releases(read)
    if os.getenv("REQUIRE_RELEASE") == "1":
        if not release_items or monthly is None:
            raise ValueError("Missing published release or statistics, preserving previous site")
        validate_release(release_items[0], os.getenv("EXPECTED_RELEASE"))
    releases = count_downloads(release_items)
    if os.getenv("REQUIRE_RELEASE") == "1":
        row = read("https://velru-telemetry.loftyabhi.site/v2/catalogue", 1536 * 1024)
        catalogue = json.loads(subprocess.check_output(
            ["node", "tools/p12/verify-catalogue.mjs"], input=json.dumps(row).encode(), timeout=15))
    else:
        catalogue = json.loads(Path("catalogue/catalogue.json").read_text())
    families = {r["distribution"] for r in catalogue["releases"]}
    dynamic_compat = (monthly or {}).get("boot_compatibility") or {}
    catalogue_ids = {r["release_id"] for r in catalogue["releases"]}
    verified_rows, unverified_rows = [], []
    supported = set()
    validated = 0
    extra_validated = 0
    verified_items = []
    for entry in catalogue["releases"]:
        flags = entry["tested_compatibility"]
        comm = dynamic_compat.get(entry["release_id"], {})
        cells = []
        row_ok = False
        mode_notes = []
        for policy in POLICIES:
            vm_ok = flags[policy] == "supported" and bool(flags["evidence_ids"])
            comm_n = comm.get(policy, 0)
            if type(comm_n) is not int or comm_n < 1:
                comm_n = 0
            label = compat_label(vm_ok, comm_n)
            if label:
                row_ok = True
                mode_notes.append(f"{policy}: {label}")
            cells.append(compat_cell(vm_ok, comm_n, policy))
        name = escape(entry["display_name"])
        rid = escape(entry["release_id"])
        dist = escape(entry["distribution"])
        row_html = (
            f'<tr data-release-id="{rid}" data-distribution="{dist}">'
            f'<th scope="row">{name}</th>{"".join(cells)}</tr>'
        )
        if row_ok:
            supported.add(entry["distribution"])
            validated += 1
            verified_items.append((entry["display_name"], ", ".join(mode_notes)))
            verified_rows.append(row_html)
        else:
            unverified_rows.append(row_html)
    for release_id in sorted(dynamic_compat):
        if release_id in catalogue_ids or not re.fullmatch(r"[a-z0-9._-]{1,80}", release_id):
            continue
        comm = dynamic_compat.get(release_id)
        if not isinstance(comm, dict):
            continue
        cells = []
        row_ok = False
        mode_notes = []
        for policy in POLICIES:
            comm_n = comm.get(policy, 0)
            if type(comm_n) is not int or comm_n < 1:
                comm_n = 0
            label = compat_label(False, comm_n)
            if label:
                row_ok = True
                mode_notes.append(f"{policy}: {label}")
            cells.append(compat_cell(False, comm_n, policy))
        if row_ok:
            extra_validated += 1
            verified_items.append((f"{release_id} (community)", ", ".join(mode_notes)))
            rid = escape(release_id)
            verified_rows.append(
                f'<tr data-release-id="{rid}" data-extra="true">'
                f'<th scope="row">{rid}<span class="comm-tag">Community</span></th>{"".join(cells)}</tr>'
            )
    rows = verified_rows + unverified_rows
    total_verified = validated + extra_validated
    catalogue_image_count = len(catalogue["releases"])
    snapshot = dict(schema_version=1, as_of=stamp, release_downloads=releases,
                    catalogue_revision=catalogue["catalogue_version"], available_os_count=len(families),
                    available_image_count=catalogue_image_count, supported_os_count=len(supported),
                    supported_release_count=total_verified,
                    previous_month=monthly, coverage="anonymous activity k>=20 aggregates; boot compatibility >=1")
    usb_avg = (monthly or {}).get("flash_avg_ms_by_usb") or {}
    metrics = [
        ("Distributions", len(families)),
        ("Images in catalogue", catalogue_image_count),
        ("Boot-verified images", total_verified),
        ("Release downloads", releases if releases is not None else "—"),
        ("Sessions", monthly.get("sessions") if monthly and monthly.get("sessions") is not None else "Private (<20)"),
        ("OS downloads", monthly.get("downloads") if monthly and monthly.get("downloads") is not None else "Private (<20)"),
        ("USBs flashed", monthly.get("flashes") if monthly and monthly.get("flashes") is not None else "Private (<20)"),
        ("Avg flash (USB 3)", f'{usb_avg["usb3"] // 1000}s' if isinstance(usb_avg.get("usb3"), int) and usb_avg["usb3"] > 0 else "Private (<20)"),
        ("Avg flash (USB 2)", f'{usb_avg["usb2"] // 1000}s' if isinstance(usb_avg.get("usb2"), int) and usb_avg["usb2"] > 0 else "Private (<20)"),
    ]
    html = Path("site/index.html").read_text().replace("<!-- matrix -->", "".join(rows))
    summary = (f"{counted(len(families), 'distribution')} · {counted(catalogue_image_count, 'downloadable image')} · "
               f"{counted(validated, 'image')} with verified boots across {counted(len(supported), 'distribution')}")
    if extra_validated:
        summary += f" (+ {counted(extra_validated, 'community-reported image')})"
    html = html.replace("<!-- catalogue-count -->", summary)
    html = html.replace("<!-- catalogue-revision -->", str(catalogue["catalogue_version"]))
    html = html.replace("<!-- download -->", render_download(release_items))
    cards = "".join(f"<div><dt>{escape(label)}</dt><dd>{escape(str(value))}</dd></div>" for label, value in metrics)
    html = html.replace("<!-- metrics -->", f"<dl>{cards}</dl>")
    window = (
        f' · Rolling window {monthly["start"]}..{monthly["end"]} UTC'
        if monthly and monthly.get("v") == 2
        else f' · Reporting month {monthly["start"][:7]} UTC' if monthly else ""
    )
    html = html.replace("<!-- freshness -->",
                        f'<time datetime="{stamp}">{now:%d %b %Y, %H:%M UTC}</time>{window}')
    out.mkdir(parents=True, exist_ok=True)
    for filename in [
        "drive.svg", "logo.svg", "favicon.svg", "favicon.ico",
        "favicon-32x32.png", "apple-touch-icon.png", "icon-192.png", "icon-512.png",
        "og-image.png", "site.webmanifest", "robots.txt",
        "style.css", "status.js", "gallery.js",
    ]:
        shutil.copyfile(Path("site") / filename, out / filename)
    for asset_name in ("style.css", "status.js", "gallery.js"):
        digest = hashlib.sha256((out / asset_name).read_bytes()).hexdigest()[:8]
        html = html.replace(f'href="{asset_name}"', f'href="{asset_name}?v={digest}"')
        html = html.replace(f'src="{asset_name}"', f'src="{asset_name}?v={digest}"')
    (out / "screenshots").mkdir(exist_ok=True)
    for image in Path("site/screenshots").glob("*.webp"):
        shutil.copyfile(image, out / "screenshots" / image.name)
    latest_tag = release_items[0].get("tag_name") if release_items else None
    (out / "index.html").write_text(html)
    (out / "llms.txt").write_text(render_llms_txt(
        stamp, latest_tag, catalogue["catalogue_version"],
        len(families), catalogue_image_count, verified_items,
    ))
    (out / "sitemap.xml").write_text(render_sitemap_xml(now.date().isoformat()))
    (out / "stats.json").write_text(json.dumps(snapshot, allow_nan=False) + "\n")


if __name__ == "__main__":
    build(Path("build/pages"))
