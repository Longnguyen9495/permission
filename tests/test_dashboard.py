import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

from permission_lab.dashboard import DashboardServer, make_handler, render_dashboard, serve
from permission_lab.evidence import ingest


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name) / "vault"
        ingest(self.vault, source="https://example.org/?x=<script>alert(1)</script>",
               content=b"example", classification="public", actor="tester",
               title="<script>attack()</script>")

    def test_source_and_title_are_escaped(self):
        page = render_dashboard(self.vault)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("Evidence Dashboard", page)
        # Search retains the browser path when Apache mounts /permission/.
        self.assertIn("<form method='get' action=''>", page)

    def test_read_only_api_and_security_headers(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.vault))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            address = f"http://127.0.0.1:{server.server_port}"
            with urlopen(address + "/api/status") as res:
                body = json.load(res)
                self.assertEqual(body["total"], 1)
                self.assertEqual(res.headers["X-Frame-Options"], "DENY")
                self.assertIn("default-src 'none'", res.headers["Content-Security-Policy"])
            with self.assertRaises(HTTPError) as err:
                urlopen(address + "/api/delete")
            self.assertEqual(err.exception.code, 404)
        finally:
            server.shutdown()
            worker.join(timeout=3)
            server.server_close()

    def test_reject_nonlocal_bind(self):
        with self.assertRaises(ValueError):
            serve(self.vault, host="0.0.0.0", port=0)

    def test_second_listener_rejected(self):
        server = DashboardServer(("127.0.0.1", 0), make_handler(self.vault))
        self.addCleanup(server.server_close)
        with self.assertRaises(OSError):
            DashboardServer(server.server_address, make_handler(self.vault))
