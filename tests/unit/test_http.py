"""The fetcher: allowlist and private ranges on every redirect hop, size cap."""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import requests

from collectors.framework import EgressBlocked, Fetcher, safety
from collectors.framework.http import MAX_BYTES

REDIRECTS = {
    "/to-feed": "/feed",
    "/loop": "/loop",
    "/to-other-host": "http://example.net/feed",
    "/to-private": "http://10.0.0.1/admin",
    "/to-metadata": "http://169.254.169.254/latest/meta-data/",
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path in REDIRECTS:
            self.send_response(302)
            self.send_header("Location", REDIRECTS[self.path])
            self.end_headers()
            return
        body = b"x" * (MAX_BYTES + 1024 * 1024) if self.path == "/big" else b"<rss>ok</rss>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Fetching(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        # the test server is on loopback, which the guard rightly refuses: let
        # exactly that address through and keep the real check for everything else
        real = safety._is_private
        cls.loopback_allowed = mock.patch.object(
            safety, "_is_private", lambda host: host != "127.0.0.1" and real(host))
        cls.loopback_allowed.start()

    @classmethod
    def tearDownClass(cls):
        cls.loopback_allowed.stop()
        cls.server.shutdown()

    def fetcher(self, allowed=("127.0.0.1",)):
        return Fetcher(allowed_hosts=set(allowed) if allowed else None, min_interval=0)

    def test_plain_fetch(self):
        self.assertEqual(self.fetcher().get(self.base + "/feed"), b"<rss>ok</rss>")

    def test_same_host_redirect_is_followed(self):
        self.assertEqual(self.fetcher().get(self.base + "/to-feed"), b"<rss>ok</rss>")

    def test_redirect_off_the_allowlist_is_refused(self):
        with self.assertRaisesRegex(EgressBlocked, "not in allowlist: example.net"):
            self.fetcher().get(self.base + "/to-other-host")

    def test_redirect_into_a_private_range_is_refused(self):
        # no allowlist, as for torbot: only the private-address check stands in the way
        for path in ("/to-private", "/to-metadata"):
            with self.subTest(path=path), self.assertRaisesRegex(EgressBlocked, "inside the lab"):
                self.fetcher(allowed=None).get(self.base + path)

    def test_redirect_loop_stops(self):
        with self.assertRaises(requests.TooManyRedirects):
            self.fetcher().get(self.base + "/loop")

    def test_response_is_capped(self):
        self.assertEqual(len(self.fetcher().get(self.base + "/big")), MAX_BYTES)


if __name__ == "__main__":
    unittest.main()
