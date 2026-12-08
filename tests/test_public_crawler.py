import tempfile
import unittest
from pathlib import Path

from permission_lab.evidence import list_artifacts, verify
from permission_lab.public_crawler import Response, crawl, validate_url

HOST = "example.org"
ROOT = f"https://{HOST}/"


class MockTransport:
    def __init__(self, robots=b"User-agent: *\nDisallow: /hidden.pdf\n", extra=None):
        self.calls = []
        self.routes = {
            ROOT + "robots.txt": Response(ROOT + "robots.txt", 200, "text/plain", robots),
            ROOT: Response(ROOT, 200, "text/html", b"""<!doctype html><html><head><title>Test &amp; Terms</title></head><body>
                <a href='/notice.html'>Notice</a><a href='/terms.pdf'>PDF</a>
                <a href='/hidden.pdf'>Disallowed by robots</a>
                <a href='/admin'>Admin area</a><a href='https://evil.example.net/secret.pdf'>Other host</a>
                <a href='http://example.org/insecure.pdf'>HTTP blocked</a>
                </body></html>"""),
            ROOT + "notice.html": Response(ROOT + "notice.html", 200, "text/html", b"<h1>Notice</h1>"),
            ROOT + "terms.pdf": Response(ROOT + "terms.pdf", 200, "application/pdf", b"%PDF-test-public-file"),
            ROOT + "hidden.pdf": Response(ROOT + "hidden.pdf", 200, "application/pdf", b"hidden"),
        }
        self.routes.update(extra or {})

    def fetch(self, url, limit, expected_host):
        self.calls.append(url)
        return self.routes.get(url, Response(url, 404, "text/plain", b""))


class PublicCrawlerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name) / "vault"
        self.fake = MockTransport()

    def test_public_content_only_and_robots(self):
        result = crawl(ROOT, self.vault, transport=self.fake, delay=0, sleeper=lambda _: None)
        self.assertEqual(len(result["pages"]), 2)
        self.assertEqual(len(result["documents"]), 1)
        self.assertEqual(verify(self.vault)["verified"], 3)
        self.assertNotIn(ROOT + "hidden.pdf", self.fake.calls)
        self.assertNotIn(ROOT + "admin", self.fake.calls)
        self.assertNotIn("https://evil.example.net/secret.pdf", self.fake.calls)
        self.assertTrue(any(x["reason"] == "robots.txt disallow" for x in result["skipped"]))

    def test_repeat_is_idempotent(self):
        crawl(ROOT, self.vault, transport=self.fake, delay=0, sleeper=lambda _: None)
        crawl(ROOT, self.vault, transport=self.fake, delay=0, sleeper=lambda _: None)
        self.assertEqual(len(list_artifacts(self.vault)), 3)
        self.assertEqual(verify(self.vault)["custody"]["events"], 3)

    def test_changed_document_retains_both_versions(self):
        crawl(ROOT, self.vault, transport=self.fake, delay=0, sleeper=lambda _: None)
        self.fake.routes[ROOT + "terms.pdf"] = Response(ROOT + "terms.pdf", 200, "application/pdf", b"%PDF-updated")
        crawl(ROOT, self.vault, transport=self.fake, delay=0, sleeper=lambda _: None)
        self.assertEqual(verify(self.vault)["verified"], 4)

    def test_robots_fail_closed(self):
        self.fake.routes[ROOT + "robots.txt"] = Response(ROOT + "robots.txt", 403, "text/plain", b"Forbidden")
        with self.assertRaises(ValueError):
            crawl(ROOT, self.vault, transport=self.fake, delay=0, sleeper=lambda _: None)
        self.assertEqual(self.fake.calls, [ROOT + "robots.txt"])

    def test_reject_non_https_auth_and_sensitive_paths(self):
        for value in ["http://example.org/", "https://user:pass@example.org/", "https://localhost/",
                      "https://127.0.0.1/", "https://example.org:8443/", "https://example.org/admin/",
                      "https://example.org/file.pdf?token=123", "https://other.example.net/"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_url(value, HOST)

    def test_respects_zero_document_limit(self):
        result = crawl(ROOT, self.vault, max_documents=0, transport=self.fake, delay=0, sleeper=lambda _: None)
        self.assertEqual(len(result["documents"]), 0)
        self.assertEqual(len(result["pages"]), 2)

    def test_collect_document_when_page_limit_reached(self):
        result = crawl(ROOT, self.vault, max_pages=1, max_documents=1,
                       transport=self.fake, delay=0, sleeper=lambda _: None)
        self.assertEqual(len(result["pages"]), 1)
        self.assertEqual(len(result["documents"]), 1)

    def test_document_size_cap_with_fake_transport(self):
        self.fake.routes[ROOT + "terms.pdf"] = Response(ROOT + "terms.pdf", 200, "application/pdf", b"x" * (4 * 1024 * 1024))
        result = crawl(ROOT, self.vault, transport=self.fake, delay=0, sleeper=lambda _: None)
        self.assertEqual(len(result["documents"]), 0)
        self.assertTrue(any("size cap" in x["reason"] for x in result["skipped"]))
