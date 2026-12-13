import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from build import aggregate, build, downloads, preview_links, render_download


class Snapshot(unittest.TestCase):
    def test_assets(self):
        asset = dict(name="velru-flasher_0.2.0_amd64.deb", state="uploaded", id=5, download_count=23)
        release = dict(draft=False, prerelease=False, assets=[
            asset, asset, dict(asset, id=6, name="SHA256SUMS"),
            dict(asset, id=7, name="velru-flasher-0.2.0-windows-x86_64.zip")])
        self.assertEqual(downloads(lambda *_: [release]), 46)
        release["draft"] = True
        self.assertIsNone(downloads(lambda *_: [release]))

    def test_public_schema(self):
        now = dt.date(2027, 1, 8)
        good = dict(v=1, start="2026-12-01", end="2027-01-01", sessions=None, downloads=20)
        self.assertEqual(aggregate(good, now), good)
        for patch in [dict(start="2026-11-01"), dict(sessions=19), dict(v=True),
                      dict(downloads=-1), dict(downloads=1.5), dict(id="private")]:
            with self.assertRaises(ValueError):
                aggregate({**good, **patch}, now)

    def test_static_and_refresh_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            build(out, lambda *_: [], None)
            previous = (out / "stats.json").read_bytes()
            data = json.loads(previous)
            self.assertIsNone(data["release_downloads"])
            self.assertIsNone(data["previous_month"])
            html = (out / "index.html").read_text()
            self.assertNotIn("Unavailable", html)
            self.assertIn("48 hours", html)
            self.assertIn("Debian Live", html)
            self.assertIn("Download source ZIP", html)
            self.assertNotIn("data-dl-cta", html)
            self.assertNotIn("<!--", html)
            with self.assertRaises(TimeoutError):
                build(out, fail, "test")
            self.assertEqual((out / "stats.json").read_bytes(), previous)

    def test_published_release_assets_render_direct_downloads(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            release = dict(
                tag_name="v0.2.0",
                html_url="https://github.com/loftyabhi/velru/releases/tag/v0.2.0",
                draft=False,
                prerelease=False,
                assets=[
                    dict(id=1, state="uploaded", name="velru-flasher_0.2.0_amd64.deb",
                         download_count=10, size=5_242_880,
                         browser_download_url="https://example.invalid/velru.deb"),
                    dict(id=2, state="uploaded", name="velru-flasher-0.2.0-x86_64-AppDir.tar.gz",
                         download_count=5, size=6_291_456,
                         browser_download_url="https://example.invalid/velru-appdir.tar.gz"),
                    dict(id=3, state="uploaded", name="velru-flasher-0.2.0-windows-x86_64.zip",
                         download_count=8, size=7_340_032,
                         browser_download_url="https://example.invalid/velru-win.zip"),
                    dict(id=4, state="uploaded", name="velru-launcher-0.2.0-amd64.iso",
                         download_count=4, size=500_000_000,
                         browser_download_url="https://example.invalid/velru.iso"),
                    dict(id=5, state="uploaded", name="SHA256SUMS", download_count=2,
                         browser_download_url="https://example.invalid/SHA256SUMS"),
                    dict(id=6, state="uploaded", name="SHA256SUMS.sig", download_count=4,
                         browser_download_url="https://example.invalid/SHA256SUMS.sig"),
                ],
            )
            build(out, lambda *_: [release], None)
            html = (out / "index.html").read_text()
            self.assertIn("https://example.invalid/velru.deb", html)
            self.assertIn("https://example.invalid/velru-win.zip", html)
            self.assertIn("https://example.invalid/velru.iso", html)
            self.assertIn("https://example.invalid/velru-appdir.tar.gz", html)
            self.assertIn('href="https://example.invalid/SHA256SUMS"', html)
            self.assertIn('href="https://example.invalid/SHA256SUMS.sig"', html)
            self.assertEqual(downloads(lambda *_: [release]), 23)
            self.assertIn("v0.2.0 · 5.0 MiB", html)
            self.assertNotIn("View build on GitHub", html)

    def test_telemetry_outage_keeps_downloads(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            build(out, lambda url, size: fail() if url == "stats" else [], "stats")
            self.assertIn("Download source ZIP", (out / "index.html").read_text())
            self.assertIsNone(json.loads((out / "stats.json").read_text())["previous_month"])

    def test_only_current_main_previews(self):
        def read(url, _):
            if "workflow_runs" in url or "workflows/" in url:
                self.assertIn("branch=main&status=success", url)
                return {"workflow_runs": [dict(event="pull_request", id=9), dict(event="push", id=10)]}
            self.assertIn("/runs/10/", url)
            return {"artifacts": [dict(name="velru-windows-provisioner", expired=False),
                                  dict(name="velru-linux-packages", expired=True)]}

        html = render_download([], preview_links(read))
        self.assertIn('data-key="windows"', html)
        self.assertNotIn('data-key="linux-deb"', html)
        self.assertIn("runs/10#artifacts", html)
        self.assertNotIn("SHA256SUMS", html)


def fail(*_):
    raise TimeoutError
