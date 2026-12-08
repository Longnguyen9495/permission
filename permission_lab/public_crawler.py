"""Conservative HTTPS-only, same-host crawler for *linked public* content.

No login, tokens, form posts, directory enumeration, password guessing,
vulnerability probing, or private-network access. Live transport resolves and
pins a publicly routable IP before TLS with hostname verification.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from .evidence import ingest

AGENT = "PermissionLab/0.2 (+public-document-acquisition; local-PoC)"
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".txt"}
DOCUMENT_MIME = {
    "application/pdf", "application/msword", "application/vnd.ms-excel", "text/csv", "text/plain",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/octet-stream",
}
BLOCKED_SEGMENTS = {"login", "logout", "signin", "signup", "admin", "auth", "account", "internal", "private", "api", "dashboard"}
BLOCKED_QUERY_KEYS = {"token", "secret", "password", "session", "sessionid", "auth", "apikey", "api_key", "key"}
MAX_PAGE_BYTES = 1024 * 1024
MAX_DOC_BYTES = 3 * 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    content_type: str
    body: bytes


def validate_url(url: str, expected_host: str | None = None) -> str:
    """Validate URLs before any network request; only public FQDN on HTTPS/443."""
    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError as exc:
        raise ValueError("Invalid URL") from exc
    if p.scheme != "https" or not host or p.username or p.password or port not in (None, 443):
        raise ValueError("Only unauthenticated HTTPS/443 URLs are permitted")
    if (not re.fullmatch(r"[a-z0-9.-]{4,253}", host) or host.startswith(".") or host.endswith(".")
            or ".." in host or any(not part or part.startswith("-") or part.endswith("-") for part in host.split("."))
            or "." not in host or host.endswith((".local", ".internal", ".localhost", ".test", ".invalid"))):
        raise ValueError("A public fully-qualified hostname is required")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not supported")
    if expected_host is not None and host != expected_host:
        raise ValueError("Cross-host navigation is disabled")
    path = p.path or "/"
    if any(seg.lower() in BLOCKED_SEGMENTS for seg in path.split("/")):
        raise ValueError("Login, admin, API and private paths are outside scope")
    if len(path) > 1024 or len(p.query) > 256 or any(k.lower() in BLOCKED_QUERY_KEYS for k, _ in parse_qsl(p.query)):
        raise ValueError("Unsafe or overly long URL")
    return urlunsplit(("https", host, path, p.query, ""))


class SafeHTTPClient:
    """HTTPS transport with DNS/public-IP validation, pinned socket and no cookies."""

    def __init__(self, timeout: float = 8.0):
        self.timeout = timeout

    def fetch(self, url: str, limit: int, expected_host: str) -> Response:
        for _ in range(4):
            url = validate_url(url, expected_host)
            parts = urlsplit(url)
            answers = socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)
            addresses = [answer[4][0] for answer in answers]
            if not addresses or any(not ipaddress.ip_address(ip).is_global for ip in addresses):
                raise ValueError("DNS does not resolve exclusively to public IP addresses")
            # Connect to the *validated* address, not to the hostname again.
            raw = socket.create_connection((addresses[0], 443), timeout=self.timeout)
            conn = http.client.HTTPSConnection(parts.hostname, timeout=self.timeout, context=ssl.create_default_context())
            try:
                try:
                    conn.sock = conn._context.wrap_socket(raw, server_hostname=parts.hostname)
                except Exception:
                    raw.close()
                    raise
                path = parts.path + (("?" + parts.query) if parts.query else "")
                conn.request("GET", path, headers={
                    "Host": parts.hostname, "User-Agent": AGENT,
                    "Accept": "text/html,application/pdf,text/plain,application/octet-stream,application/msword,application/vnd.ms-excel,*/*;q=0.1",
                    "Accept-Encoding": "identity", "Connection": "close",
                })
                response = conn.getresponse()
                status = response.status
                if status in (301, 302, 303, 307, 308):
                    location = response.getheader("Location")
                    if not location:
                        raise ValueError("Redirect missing location")
                    url = validate_url(urljoin(url, location), expected_host)
                    continue
                if response.getheader("Content-Encoding", "identity").lower() not in ("", "identity"):
                    raise ValueError("Compressed content is not accepted by this PoC")
                declared = response.getheader("Content-Length", "")
                if declared.isdigit() and int(declared) > limit:
                    raise ValueError("Content-Length exceeds size cap")
                body = response.read(limit + 1)
                if len(body) > limit:
                    raise ValueError("Response exceeds size cap")
                return Response(url, status, response.getheader("Content-Type", "").split(";", 1)[0].lower(), body)
            finally:
                conn.close()
        raise ValueError("Too many redirects")


class _Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            link = dict(attrs).get("href")
            if link:
                self.links.append(link)
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def crawl(url: str, vault: Path, *, actor: str = "public-investigator", max_pages: int = 5,
          max_documents: int = 10, delay: float = 1.0, transport=None, sleeper=time.sleep) -> dict:
    """Crawl only links found on allowed public pages, respecting robots.txt.

    Transport/sleeper injection makes the entire test suite offline and deterministic.
    """
    start = validate_url(url)
    host = urlsplit(start).hostname
    if not actor.strip() or not (1 <= max_pages <= 12) or not (0 <= max_documents <= 25):
        raise ValueError("Invalid actor or crawl limits")
    transport = transport or SafeHTTPClient()
    if delay < 0 or (isinstance(transport, SafeHTTPClient) and delay < 1.0):
        raise ValueError("Live crawling requires >= 1 second between requests")
    last_request = False

    def request(request_url: str, cap: int) -> Response:
        nonlocal last_request
        if last_request:
            sleeper(delay)
        last_request = True
        return transport.fetch(request_url, cap, host)

    robot_url = f"https://{host}/robots.txt"
    robots_response = request(robot_url, 256 * 1024)
    if robots_response.status == 200:
        robots_lines = robots_response.body.decode("utf-8", errors="replace").splitlines()
    elif robots_response.status == 404:
        robots_lines = []
    else:
        raise ValueError(f"robots.txt unavailable (HTTP {robots_response.status}); fail closed")
    robots = RobotFileParser()
    robots.parse(robots_lines)

    queue = deque([(start, 0)])
    visited: set[str] = set()
    result = {"origin": start, "scope_host": host, "started_at": datetime.now(timezone.utc).isoformat(),
              "pages": [], "documents": [], "skipped": [], "errors": [], "total_bytes": 0}
    while queue:
        if len(result["pages"]) >= max_pages and len(result["documents"]) >= max_documents:
            break
        current, depth = queue.popleft()
        try:
            current = validate_url(current, host)
        except ValueError:
            continue
        if current in visited:
            continue
        visited.add(current)
        if not robots.can_fetch(AGENT, current):
            result["skipped"].append({"url": current, "reason": "robots.txt disallow"})
            continue
        if len(result["pages"]) >= max_pages and not current.lower().split("?", 1)[0].endswith(tuple(DOC_EXT)):
            continue
        try:
            response = request(current, MAX_DOC_BYTES)
            if response.status != 200:
                result["skipped"].append({"url": current, "reason": f"HTTP {response.status}"})
                continue
            if len(response.body) > MAX_DOC_BYTES:
                result["skipped"].append({"url": current, "reason": "response size cap"})
                continue
            mimetype = response.content_type
            is_html = mimetype in ("text/html", "application/xhtml+xml")
            extension = Path(urlsplit(current).path).suffix.lower()
            is_doc = extension in DOC_EXT and mimetype in DOCUMENT_MIME
            if not is_html and not is_doc:
                result["skipped"].append({"url": current, "reason": "unsupported content type"})
                continue
            if is_html and len(response.body) > MAX_PAGE_BYTES:
                result["skipped"].append({"url": current, "reason": "HTML size cap"})
                continue
            if is_html and len(result["pages"]) >= max_pages:
                continue
            if is_doc and len(result["documents"]) >= max_documents:
                continue
            if result["total_bytes"] + len(response.body) > MAX_TOTAL_BYTES:
                result["skipped"].append({"url": current, "reason": "total byte limit"})
                break
            parsed = None
            if is_html:
                parsed = _Links()
                parsed.feed(response.body.decode("utf-8", errors="replace"))
            item = ingest(vault, source=response.url, content=response.body, classification="public",
                          actor=actor, media_type=mimetype, title=(parsed.title.strip()[:150] if parsed else Path(urlsplit(current).path).name),
                          collector="public-web")
            result["total_bytes"] += len(response.body)
            (result["pages"] if is_html else result["documents"]).append(item)
            if parsed and depth < 2:
                for link in parsed.links[:250]:
                    try:
                        candidate = validate_url(urljoin(current, link), host)
                    except ValueError:
                        continue
                    if candidate not in visited:
                        queue.append((candidate, depth + 1))
        except (OSError, TimeoutError, ValueError, http.client.HTTPException, ssl.SSLError) as exc:
            result["errors"].append({"url": current, "message": str(exc)[:250]})
    result["finished_at"] = datetime.now(timezone.utc).isoformat()
    vault = Path(vault)
    vault.mkdir(parents=True, exist_ok=True)
    (vault / "public-crawl-report.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result
