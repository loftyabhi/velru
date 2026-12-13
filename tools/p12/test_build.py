import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from build import aggregate, build, downloads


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
            self.assertIn("Unavailable", html)
            self.assertIn("48 hours", html)
            self.assertIn("Debian Live", html)
            self.assertNotIn("<!--", html)
            with self.assertRaises(TimeoutError):
                build(out, fail, "test")
            self.assertEqual((out / "stats.json").read_bytes(), previous)


def fail(*_):
    raise TimeoutError
