"""Confirm deployed Pages assets and the public aggregate without submitting any events."""
import datetime as dt
import time
import os
import hashlib
from urllib.request import Request, urlopen
from build import ASSET, LAUNCHER, AGENT, aggregate, fetch

site = "https://loftyabhi.github.io/velru/"


def check_downloads(sha):
    prefix = f"downloads/{sha}/"
    with urlopen(site, timeout=15) as response:
        html = response.read().decode()
    with urlopen(site + prefix + "SHA256SUMS", timeout=15) as response:
        rows = response.read(4096).decode().splitlines()
    if len(rows) != 4 or f'href="{prefix}SHA256SUMS"' not in html:
        raise ValueError("missing package checksums")
    for row in rows:
        digest, name = row.split("  ", 1)
        if not (ASSET.fullmatch(name) or LAUNCHER.fullmatch(name)) or f'data-url="{prefix}{name}"' not in html:
            raise ValueError("invalid download link")
        with urlopen(site + prefix + name, timeout=90) as response:
            if response.status != 200 or hashlib.file_digest(response, "sha256").hexdigest() != digest:
                raise ValueError(f"invalid public download {name}")
        print(f"Verified anonymous download {name} {digest}")


def check():
    if os.getenv("PREVIEW_SHA"):
        check_downloads(os.environ["PREVIEW_SHA"])
    now = dt.datetime.now(dt.timezone.utc)
    data = fetch(site + "stats.json", 2048)
    if data["schema_version"] != 1:
        raise ValueError("unexpected public schema")
    if data["previous_month"] is not None:
        aggregate(data["previous_month"], now.date())
    age = now - dt.datetime.fromisoformat(data["as_of"])
    if not dt.timedelta(0) <= age < dt.timedelta(hours=48):
        raise ValueError("stale snapshot")
    for path, marker in [("", b"One USB. Every supported OS."), ("", b"dl-box"), ("drive.svg", b"<svg"),
                         ("status.js", b"Stale snapshot"), ("style.css", b"@media")]:
        with urlopen(Request(site + path, headers={"User-Agent": AGENT}), timeout=10) as r:
            if r.status != 200 or marker not in r.read(32768):
                raise ValueError(f"invalid asset {path}")


if __name__ == "__main__":
    for attempt in range(4):
        try:
            check()
            print("Public Pages HTML, CSS, SVG, script and statistics verified")
            break
        except (ValueError, OSError, KeyError, TypeError):
            if attempt == 3:
                raise
            time.sleep(12)
