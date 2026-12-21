"""Confirm deployed Pages assets and the public aggregate without submitting any events."""
import datetime as dt
import time
from urllib.request import Request, urlopen
from build import AGENT, aggregate, aggregate_v2, fetch

site = "https://loftyabhi.site/velru/"


def check():
    now = dt.datetime.now(dt.timezone.utc)
    data = fetch(site + "stats.json", 4096)
    if data["schema_version"] != 1:
        raise ValueError("unexpected public schema")
    prev = data["previous_month"]
    if prev is not None:
        if prev.get("v") == 2:
            aggregate_v2(prev, now.date())
        else:
            aggregate(prev, now.date())
    age = now - dt.datetime.fromisoformat(data["as_of"])
    if not dt.timedelta(0) <= age < dt.timedelta(hours=48):
        raise ValueError("stale snapshot")
    for path, marker in [("", b"One USB. Every supported OS."), ("", b"dl-box"),
                         ("", b'rel="canonical"'), ("", b"og:image"), ("", b"application/ld+json"),
                         ("drive.svg", b"<svg"), ("logo.svg", b"<svg"), ("favicon.svg", b"<svg"),
                         ("favicon.ico", b"\x00\x00\x01\x00"), ("og-image.png", b"\x89PNG"),
                         ("site.webmanifest", b"Velru"), ("robots.txt", b"Sitemap:"),
                         ("sitemap.xml", b"loftyabhi.site/velru/"), ("llms.txt", b"# Velru"),
                         ("status.js", b"Stale snapshot"), ("style.css", b"@media")]:
        with urlopen(Request(site + path, headers={"User-Agent": AGENT}), timeout=10) as r:
            if r.status != 200 or marker not in r.read(65536):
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
