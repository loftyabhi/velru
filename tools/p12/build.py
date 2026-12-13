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
ASSET = re.compile(r"velru-flasher(?:_\d+\.\d+\.\d+_amd64\.deb|-\d+\.\d+\.\d+-(?:x86_64\.AppImage|windows-x86_64\.zip))")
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


def downloads(read):
    seen = set()
    total = 0
    for page in range(1, 11):
        releases = read(GITHUB + str(page), 2_000_000)
        if not isinstance(releases, list):
            raise ValueError("release list expected")
        for release in releases:
            if release["draft"] or release["prerelease"]:
                continue
            for asset in release["assets"]:
                if asset["state"] == "uploaded" and ASSET.fullmatch(asset["name"]):
                    key = count(asset["id"])
                    if key not in seen:
                        total += count(asset["download_count"])
                        seen.add(key)
        if len(releases) < 100:
            return count(total) if seen else None
    raise ValueError("incomplete release list")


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
    releases = downloads(read)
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
