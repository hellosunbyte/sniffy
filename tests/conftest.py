"""All browser tests use an ephemeral localhost server; no external sites."""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

PAGE = b"""<!doctype html><html><body><h1>Fixture</h1><script>
const calls = [
  fetch('/api/users/123?page=1&page=2&token=query-secret', {
    headers: {'Authorization': 'Bearer auth-secret', 'X-API-Key': 'header-secret'}
  }),
  fetch('/api/users/456?sort=name'),
  fetch('/api/uuid/550e8400-e29b-41d4-a716-446655440000'),
  fetch('/api/hash/abcdef0123456789'),
  fetch('/api/posts/this-is-a-very-long-human-readable-post-slug'),
  fetch('/api/plain'), fetch('/api/large'), fetch('/api/missing'),
  fetch('/api/echo', {method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({name:'Alice',password:'body-secret',nested:{token:'nested-secret'}})}),
  fetch('/api/form', {method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
    body:'name=Alice&api_key=form-secret'}),
  fetch('/api/abort').catch(() => {}), fetch('/api/redirect'),
  new Promise(resolve => { const xhr = new XMLHttpRequest();
    xhr.open('GET', '/api/xhr'); xhr.onloadend = resolve; xhr.send(); })
];
Promise.allSettled(calls).then(() => document.title = 'done');
</script></body></html>"""


def crawl_page(api: str, *links: str, extra: str = "") -> bytes:
    anchors = "".join(f'<a href="{link}">{link}</a> ' for link in links)
    return (
        f"<!doctype html><html><body>{anchors}{extra}"
        f"<script>fetch('/api/crawl/{api}')</script></body></html>"
    ).encode()


SCROLL_PAGE = b"""<!doctype html><html><body style="margin:0">
<div style="height:1500px">feed</div><script>
fetch('/api/crawl/scroll');
let loaded = 0, loading = false;
window.addEventListener('scroll', () => {
  const root = document.scrollingElement;
  const bottom = window.scrollY + window.innerHeight >= root.scrollHeight - 50;
  if (loading || loaded >= 3 || !bottom) return;
  loading = true;
  fetch('/api/crawl/more?page=' + (loaded + 1)).then(r => r.json()).then(() => {
    const more = document.createElement('div');
    more.style.height = '1000px';
    document.body.appendChild(more);
    loaded += 1;
    loading = false;
  });
});
</script></body></html>"""


HITS: dict[str, int] = {}
HITS_LOCK = threading.Lock()
SEEN_HEADERS: dict[str, dict[str, str]] = {}


class Handler(BaseHTTPRequestHandler):
    def date_time_string(self, timestamp: float | None = None) -> str:
        return "Mon, 01 Jan 2024 00:00:00 GMT"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        self.respond()

    def do_POST(self) -> None:
        self.respond()

    def send(
        self, status: int, content_type: str, body: bytes, headers: dict[str, str] | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def access_fixture(self, path: str, query: str) -> bool:
        """Bot-protection, robots, header, session, and tracker fixtures."""
        port = self.server.server_address[1]
        if path == "/robots.txt":
            self.send(200, "text/plain", b"User-agent: *\nDisallow: /private\n")
        elif path == "/private":
            self.send(200, "text/html", PAGE)
        elif path == "/challenge":
            body = b"<html><head><title>Just a moment...</title></head><body>Checking</body></html>"
            self.send(403, "text/html", body, {"cf-mitigated": "challenge"})
        elif path == "/challenge-clears":
            body = (
                b"<html><head><title>Just a moment...</title></head><body>"
                b"<script>setTimeout(() => location.replace('/'), 300)</script></body></html>"
            )
            self.send(200, "text/html", body)
        elif path == "/limited":
            with HITS_LOCK:
                HITS[query] = HITS.get(query, 0) + 1
                first = HITS[query] == 1
            if first:
                self.send(429, "text/plain", b"slow down", {"Retry-After": "0"})
            else:
                self.send(200, "text/html", PAGE)
        elif path == "/header-page":
            body = (
                f"<script>fetch('/api/headers');"
                f"fetch('http://localhost:{port}/api/headers-other')</script>"
            ).encode()
            self.send(200, "text/html", body, {"Set-Cookie": "session=cookie-secret; Path=/"})
        elif path in {"/api/headers", "/api/headers-other"}:
            SEEN_HEADERS[path] = {key.lower(): value for key, value in self.headers.items()}
            self.send(200, "application/json", b'{"ok":true}')
        elif path == "/tracked":
            body = (
                f"<script>fetch('/api/items');fetch('/g/collect?v=2&tid=G-1');"
                f"fetch('http://localhost:{port}/api/items')</script>"
            ).encode()
            self.send(200, "text/html", body)
        elif path == "/nextjs":
            body = (
                b"<script>fetch('/api/items');"
                b"fetch('/compare?_rsc=abc',{headers:{RSC:'1'}})</script>"
            )
            self.send(200, "text/html", body)
        elif path == "/persist":
            body = b"<html><body>stored</body></html>"
            self.send(200, "text/html", body, {"Set-Cookie": "keep=1; Max-Age=3600; Path=/"})
        else:
            return False
        return True

    def crawl_fixture(self, path: str) -> bool:
        """A small linked site: /crawl/ -> a, b -> deep, scroll, broken -> deeper."""
        port = self.server.server_address[1]
        pages = {
            "/crawl/": crawl_page(
                "home",
                "/crawl/a",
                "/crawl/a#section",
                "/crawl/b",
                f"http://localhost:{port}/crawl/offsite",
                "/private/crawl",
                "/crawl/report.pdf",
                "/crawl/logout",
                "mailto:team@example.com",
                "javascript:void(0)",
            ),
            "/crawl/a": crawl_page("a", "/crawl/", "/crawl/deep#top"),
            "/crawl/b": crawl_page("b", "/crawl/scroll", "/crawl/broken"),
            "/crawl/deep": crawl_page("deep", "/crawl/deeper"),
            "/crawl/deeper": crawl_page("deeper"),
            "/crawl/offsite": crawl_page("offsite"),
            "/crawl/logout": crawl_page("logout"),
            "/private/crawl": crawl_page("private"),
            "/crawl/scroll": SCROLL_PAGE,
        }
        if path == "/crawl/broken":
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
        elif path in pages:
            self.send(200, "text/html", pages[path])
        else:
            return False
        return True

    def respond(self) -> None:
        parts = urlsplit(self.path)
        path = parts.path
        if self.access_fixture(path, parts.query) or self.crawl_fixture(path):
            return
        status, content_type = 200, "application/json"
        if path == "/":
            content_type, body = "text/html", PAGE
        elif path == "/poll":
            content_type = "text/html"
            body = b"<script>setInterval(() => fetch('/api/tick'), 75)</script>"
        elif path == "/slow":
            time.sleep(0.3)
            content_type, body = "text/html", PAGE
        elif path == "/pending":
            content_type, body = "text/html", b"<script>fetch('/api/delayed-headers')</script>"
        elif path == "/pending-body":
            content_type, body = "text/html", b"<script>fetch('/api/delayed-body')</script>"
        elif path == "/busy":
            content_type, body = (
                "text/html",
                (
                    b"<script>fetch('/api/delayed-headers');"
                    b"setInterval(() => fetch('/api/delayed-headers'),75)</script>"
                ),
            )
        elif path == "/api/delayed-headers":
            time.sleep(1)
            body = b'{"ok":true}'
        elif path == "/api/delayed-body":
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body[:5])
                self.wfile.flush()
                time.sleep(1)
                self.wfile.write(body[5:])
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        elif path == "/api/abort":
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        elif path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "100000")
            self.end_headers()
            self.wfile.write(b'{"data":')
            self.wfile.flush()
            time.sleep(1)
            return
        elif path == "/api/redirect":
            self.send_response(302)
            self.send_header("Location", "/api/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif path == "/api/large":
            body = json.dumps({"password": "huge-secret", "data": "x" * 4096}).encode()
        elif path == "/api/plain":
            content_type, body = "text/plain", b"plain response"
        elif path in {"/api/echo", "/api/form"}:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            content_type = self.headers.get("Content-Type", "")
        else:
            status = 404 if path == "/api/missing" else 200
            body = json.dumps({"ok": True, "access_token": "response-secret"}).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Set-Cookie", "session=cookie-secret; Path=/; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


@pytest.fixture(scope="session")
def local_site() -> Iterator[str]:
    class Server(ThreadingHTTPServer):
        request_queue_size = 128

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def seen_headers() -> dict[str, dict[str, str]]:
    """Request headers the fixture server last received, by path."""
    SEEN_HEADERS.clear()
    return SEEN_HEADERS
