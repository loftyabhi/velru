import datetime as dt
import json
import hashlib
import re
import tempfile
import unittest
from pathlib import Path
from build import aggregate, build, downloads


class Snapshot(unittest.TestCase):
    def test_catalogue_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            build(out, lambda *_: [])
            stats = json.loads((out / "stats.json").read_text())
            html = (out / "index.html").read_text()
            self.assertEqual(stats["available_os_count"], 4)
            self.assertEqual(stats["available_image_count"], 4)
            self.assertIn("1 image with verified boots across 1 distribution", html)
            self.assertNotIn("1 distributions", html)

    def test_gallery(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            build(out, lambda *_: [])
            html = (out / "index.html").read_text()
            self.assertRegex(html, r'src="gallery\.js\?v=[0-9a-f]{8}"')
            self.assertRegex(html, r'src="status\.js\?v=[0-9a-f]{8}"')
            self.assertRegex(html, r'href="style\.css\?v=[0-9a-f]{8}"')
            self.assertTrue((out / "gallery.js").is_file())
            images = re.findall(r'src="(screenshots/[^"]+)"', html)
            self.assertTrue(images)
            for name in images:
                self.assertIn(f'href="{name}"', html)
                self.assertEqual((out / name).read_bytes()[8:12], b"WEBP")

    def test_assets(self):
        asset = dict(name="velru-flasher_0.2.0_amd64.deb", state="uploaded", id=5, download_count=23)
        release = dict(draft=False, prerelease=False, assets=[
            asset, asset,
            dict(asset, id=6, name="SHA256SUMS"),
            dict(asset, id=7, name="SHA256SUMS.sig"),
            dict(asset, id=8, name="velru-release-manifest.json"),
            dict(asset, id=9, name="velru-release-manifest.json.sig"),
            dict(asset, id=10, name="velru-flasher-0.2.0-windows-x86_64.zip")])
        self.assertEqual(downloads(lambda *_: [release]), 46)
        release["draft"] = True
        self.assertIsNone(downloads(lambda *_: [release]))
        # Unsigned releases without .sig assets must be filtered out completely.
        unsigned = dict(draft=False, prerelease=False, assets=[asset, dict(asset, id=11, name="SHA256SUMS")])
        self.assertIsNone(downloads(lambda *_: [unsigned]))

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
            self.assertIn("Release downloads</dt><dd>—</dd>", html)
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
                    dict(id=7, state="uploaded", name="velru-release-manifest.json", download_count=2,
                         browser_download_url="https://example.invalid/velru-release-manifest.json"),
                    dict(id=8, state="uploaded", name="velru-release-manifest.json.sig", download_count=2,
                         browser_download_url="https://example.invalid/velru-release-manifest.json.sig"),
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
            self.assertEqual(downloads(lambda *_: [release]), 27)
            self.assertIn("v0.2.0 · 5.0 MiB", html)
            self.assertNotIn("View build on GitHub", html)

    def test_telemetry_outage_keeps_downloads(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            build(out, lambda url, size: fail() if url == "stats" else [], "stats")
            self.assertIn("Download source ZIP", (out / "index.html").read_text())
            self.assertIsNone(json.loads((out / "stats.json").read_text())["previous_month"])

            self.assertIn("Private (&lt;20)", (out / "index.html").read_text())

    def test_v2_stats_benchmark_cards_and_dynamic_boot_compat(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            today = dt.date.today()
            start = today - dt.timedelta(days=29)
            v2_payload = dict(
                v=2,
                start=start.isoformat(),
                end=today.isoformat(),
                sessions=40,
                downloads=25,
                flashes=30,
                errors=None,
                flash_avg_ms_by_usb=dict(usb3=42000),
                hardware=dict(gpu_driver=dict(amdgpu=22)),
                boot_compatibility={
                    "debian-live-13.6.0-amd64-standard": {"uefi": 2},
                    "ubuntu-24.04.4-desktop-amd64": {"uefi": 6, "secure_boot_strict": 5},
                    "linuxmint-22.3-cinnamon-x86_64": {"uefi": 1},
                    "custom-arch-2026-x86_64": {"legacy_bios": 1},
                },
            )
            def reader(url, _limit):
                if url.endswith("/v2/stats"):
                    return v2_payload
                return []
            build(out, reader, "https://velru-telemetry.loftyabhi.site/v1/stats")
            html = (out / "index.html").read_text()
            stats = json.loads((out / "stats.json").read_text())
            llms = (out / "llms.txt").read_text()
            sitemap = (out / "sitemap.xml").read_text()
            self.assertIn("USBs flashed", html)
            self.assertIn("Avg flash (USB 3)", html)
            self.assertIn("42s", html)
            self.assertIn("Avg flash (USB 2)", html)
            self.assertIn("Private (&lt;20)", html)
            self.assertIn("VM tested · 2 boots", html)
            self.assertIn("Verified (6 boots)", html)
            self.assertIn("Verified (5 boots)", html)
            self.assertIn("Verified (1 boot)", html)
            self.assertIn('data-release-id="custom-arch-2026-x86_64" data-extra="true"', html)
            self.assertIn("(+ 1 community-reported image)", html)
            self.assertEqual(stats["available_image_count"], 4)
            self.assertEqual(stats["supported_release_count"], 4)
            self.assertIn("custom-arch-2026-x86_64 (community)", llms)
            self.assertIn("Boot-verified OS images: 4", llms)
            self.assertIn(f"<lastmod>{today.isoformat()}</lastmod>", sitemap)
            # Verified rows must be rendered before unverified rows
            self.assertLess(
                html.index('data-release-id="custom-arch-2026-x86_64"'),
                html.index('data-release-id="fedora-workstation-44-x86_64"'),
            )

    def test_seo_brand_and_ai_assets(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            build(out, lambda *_: [], None)
            html = (out / "index.html").read_text()
            for needle in [
                '<link rel="canonical" href="https://loftyabhi.site/velru/">',
                'property="og:image" content="https://loftyabhi.site/velru/og-image.png"',
                'name="twitter:card" content="summary_large_image"',
                'rel="icon" href="favicon.svg"',
                'rel="icon" href="favicon.ico"',
                'rel="apple-touch-icon" href="apple-touch-icon.png"',
                'rel="manifest" href="site.webmanifest"',
                'type="application/ld+json"',
                'src="logo.svg"',
                "manifest-src 'self'",
                "https://velru-telemetry.loftyabhi.site",
                'href="llms.txt"',
                'href="sitemap.xml"',
                'id="os-toggle"',
                'class="search-field"',
                'class="footer-brand"',
            ]:
                self.assertIn(needle, html)
            for asset in [
                "logo.svg", "favicon.svg", "favicon.ico", "favicon-32x32.png",
                "apple-touch-icon.png", "icon-192.png", "icon-512.png",
                "og-image.png", "site.webmanifest", "robots.txt", "sitemap.xml", "llms.txt",
            ]:
                self.assertTrue((out / asset).is_file(), asset)
            self.assertEqual((out / "og-image.png").read_bytes()[:4], b"\x89PNG")
            self.assertEqual((out / "favicon.ico").read_bytes()[:4], b"\x00\x00\x01\x00")


def fail(*_):
    raise TimeoutError


class PublicationGate(unittest.TestCase):
    def test_only_exact_published_assets(self):
        from build import validate_release, RELEASES_URL
        tag = "v0.2.1"
        names = ["velru-flasher_0.2.1_amd64.deb", "velru-launcher-0.2.1-amd64.iso",
                 "velru-flasher-0.2.1-windows-x86_64.zip", "SHA256SUMS", "SHA256SUMS.sig",
                 "velru-release-manifest.json", "velru-release-manifest.json.sig"]

        def asset(name):
            return dict(state="uploaded", name=name, size=100,
                        browser_download_url=f"{RELEASES_URL}/download/{tag}/{name}")
        assets = list(map(asset, names))
        release = dict(tag_name=tag, published_at="2026-12-13T00:00:00Z", assets=assets,
                       draft=False, prerelease=False)
        validate_release(release, tag)
        for patch in [dict(draft=True), dict(prerelease=True), dict(published_at=None),
                      dict(assets=assets[1:]), dict(assets=assets[:-1]),
                      dict(assets=assets+[asset("velru-flasher-0.2.10-windows-x86_64.zip")])]:
            with self.assertRaises(ValueError):
                validate_release({**release, **patch}, tag)
        with self.assertRaises(ValueError):
            validate_release(release, "v0.2.2")
