import json
import tempfile
import unittest
from pathlib import Path
import release


class Candidate(unittest.TestCase):
    def test_package_selection_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in release.REQUIRED + [release.PORTABLE[0]]:
                (folder / name).write_bytes(b"test")
            with self.assertRaises(ValueError):
                release.checksums(folder)
            (folder / release.MANIFEST).write_text(json.dumps(dict(
                version=release.VERSION, artifact_name=release.ISO,
                iso_url=f"https://github.com/{release.REPO}/releases/download/{release.TAG}/{release.ISO}",
                iso_sha256=release.digest(folder / release.ISO))))
            with self.assertRaisesRegex(ValueError, "checked-out commit"):
                release.check_sources(folder)
            sums = release.checksums(folder)
            self.assertIn(release.PORTABLE[0].encode(), sums)
            (folder / release.SUMS).write_bytes(sums)
            (folder / release.PORTABLE[0]).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Candidate changed"):
                release.verify(folder)
            (folder / release.ISO).write_bytes(b"mismatch")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                release.checksums(folder)
            (folder / release.PORTABLE[1]).write_bytes(b"duplicate")
            with self.assertRaisesRegex(ValueError, "exactly one"):
                release.asset_paths(folder)
