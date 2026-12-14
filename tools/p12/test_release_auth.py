import os
import unittest
from unittest.mock import patch
from urllib.request import HTTPRedirectHandler

from tools.p12.build import GITHUB, STATS, fetch


class ReleaseAuthTest(unittest.TestCase):
    @patch.dict(os.environ, {"GH_TOKEN": "fixture"})
    @patch("urllib.request.urlopen")
    def test_release_token_stays_on_initial_github_request(self, open_url):
        response = open_url.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b"[]"
        for url in (GITHUB + "1", STATS):
            response.geturl.return_value = url
            fetch(url, 128)
            request = open_url.call_args.args[0]
            expected = "Bearer fixture" if url.startswith(GITHUB) else None
            self.assertEqual(request.get_header("Authorization"), expected)
            redirected = HTTPRedirectHandler().redirect_request(
                request, None, 302, "Found", {}, "https://example.org/"
            )
            self.assertFalse(redirected.has_header("Authorization"))
