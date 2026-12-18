"""Breadth-first multi-page crawling inside one browser context.

This module decides which pages to visit and in what order. Opening a page
(navigation, retries, bot checks, robots.txt) is supplied by the caller through
``PageDriver`` so that crawl scope stays separate from what is recorded.
"""

from __future__ import annotations

import re
from collections import Counter, deque
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit

from playwright.sync_api import Error, Page

from .access import host_matches

# Resolved link targets in document order; bounded for very large pages.
LINKS = """() => Array.from(document.querySelectorAll('a[href], area[href]'), e => e.href)
  .filter(href => typeof href === 'string').slice(0, 5000)"""

_SCROLL_STEP = """() => {
  const root = document.scrollingElement || document.documentElement;
  window.scrollBy(0, window.innerHeight);
  return {
    bottom: window.scrollY + window.innerHeight >= root.scrollHeight - 2,
    height: root.scrollHeight,
  };
}"""
_SCROLL_HEIGHT = "() => (document.scrollingElement || document.documentElement).scrollHeight"
SCROLL_PAUSE = 0.3

# Followed links never lead to downloads or media; navigating to them is not a page visit.
_SKIPPED_EXTENSIONS = frozenset(
    ".7z .apk .avi .bmp .css .csv .deb .dmg .doc .docx .exe .gif .gz .ico .iso .jpeg .jpg "
    ".js .json .m4a .mov .mp3 .mp4 .msi .ogg .pdf .pkg .png .ppt .pptx .rar .rpm .rss .svg "
    ".tar .tgz .ttf .txt .wav .webm .webp .woff .woff2 .xls .xlsx .xml .zip".split()
)
# Following a sign-out link would end the session the crawl is meant to keep.
_SIGN_OUT = re.compile(r"(^|/)(log-?out|log-?off|sign-?out|sign-?off)(/|$|\.)", re.IGNORECASE)


def canonical_url(url: str) -> str | None:
    """Normalized HTTP(S) URL without its fragment, or None if it is not crawlable."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = parts.hostname
    if scheme not in {"http", "https"} or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    netloc = host
    if port is not None and port != {"http": 80, "https": 443}[scheme]:
        netloc += f":{port}"
    if parts.username is not None:
        credentials = parts.username + (f":{parts.password}" if parts.password is not None else "")
        netloc = f"{credentials}@{netloc}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def followable(url: str) -> bool:
    """False for links to downloads, media, or signing out."""
    path = urlsplit(url).path
    name = path.rsplit("/", 1)[-1].lower()
    extension = name[name.rfind(".") :] if "." in name else ""
    return extension not in _SKIPPED_EXTENSIONS and not _SIGN_OUT.search(path)


class Frontier:
    """Breadth-first queue of canonical URLs, each queued at most once."""

    def __init__(
        self, starts: Iterable[str], *, max_depth: int, scope: Collection[str] | None
    ) -> None:
        self.max_depth = max_depth
        self.scope = scope
        self.queue: deque[tuple[str, int]] = deque()
        self.seen: set[str] = set()
        for url in starts:
            canonical = canonical_url(url)
            if canonical is not None and canonical not in self.seen:
                self.seen.add(canonical)
                self.queue.append((canonical, 0))

    def __len__(self) -> int:
        return len(self.queue)

    def pop(self) -> tuple[str, int] | None:
        return self.queue.popleft() if self.queue else None

    def mark_seen(self, url: str) -> None:
        """Record a URL reached another way, such as a redirect target."""
        canonical = canonical_url(url)
        if canonical is not None:
            self.seen.add(canonical)

    def add_links(self, links: Iterable[str], depth: int) -> None:
        if depth > self.max_depth:
            return
        for link in links:
            canonical = canonical_url(link)
            if canonical is None or canonical in self.seen or not followable(canonical):
                continue
            if self.scope is not None and not host_matches(canonical, self.scope):
                continue
            self.seen.add(canonical)
            self.queue.append((canonical, depth))


@dataclass
class Visit:
    """What happened when a driver opened one page."""

    loaded: bool
    blocked: str | None = None
    final_url: str | None = None
    closed: bool = False


class PageDriver(Protocol):
    """Opens pages in the crawl's single browser page. Implemented by the SDK."""

    def allowed(self, url: str) -> bool:
        """False if robots.txt disallows the URL."""
        ...

    def open(self, url: str) -> Visit:
        """Navigate and settle; record navigation warnings itself."""
        ...

    def scroll(self, max_scrolls: int) -> None: ...

    def links(self) -> list[str]: ...

    def pause(self, seconds: float) -> None: ...


@dataclass
class CrawlOutcome:
    pages: list[str] = field(default_factory=list)
    blocked: str | None = None
    attempts: int = 0
    disallowed: int = 0


def crawl_pages(
    driver: PageDriver,
    starts: Sequence[str],
    *,
    max_pages: int,
    max_depth: int,
    delay: float,
    follow: bool,
    same_domain: bool,
    scroll: bool,
    max_scrolls: int,
    warnings: list[str],
    display: Callable[[str], str] = str,
) -> CrawlOutcome:
    """Visit pages breadth first; per-page failures become warnings.

    At most max_pages navigations are made, each after a delay except the first.
    A host that answers with bot protection is not visited again in this crawl.
    """
    scope = {urlsplit(url).hostname or "" for url in starts} if same_domain else None
    frontier = Frontier(starts, max_depth=max_depth, scope=scope)
    outcome = CrawlOutcome()
    blocked_hosts: set[str] = set()
    skipped: Counter[str] = Counter()
    while outcome.attempts < max_pages:
        target = frontier.pop()
        if target is None:
            break
        url, depth = target
        host = urlsplit(url).hostname or ""
        if host in blocked_hosts:
            skipped[host] += 1
            continue
        if not driver.allowed(url):
            outcome.disallowed += 1
            warnings.append(f"robots.txt disallows {display(url)}; skipped.")
            continue
        if outcome.attempts:
            driver.pause(delay)
        outcome.attempts += 1
        visit = driver.open(url)
        if visit.final_url is not None:
            frontier.mark_seen(visit.final_url)
        if visit.closed:
            warnings.append("The browser page closed; the crawl stopped early.")
            break
        if visit.blocked:
            outcome.blocked = outcome.blocked or visit.blocked
            blocked_hosts.add(host)
            warnings.append(
                f"Blocked by bot protection on {display(url)}: {visit.blocked}; "
                f"no further pages on {host} were visited."
            )
            continue
        if not visit.loaded:
            continue
        outcome.pages.append(url)
        if scroll:
            driver.scroll(max_scrolls)
        if follow and depth < max_depth:
            frontier.add_links(driver.links(), depth + 1)
    if outcome.attempts >= max_pages and frontier:
        warnings.append(
            f"Stopped after max_pages={max_pages}; {len(frontier)} queued page(s) not visited."
        )
    for host, count in skipped.items():
        warnings.append(f"Skipped {count} queued page(s) on blocked host {host}.")
    return outcome


def scroll_page(page: Page, max_scrolls: int, pause: float = SCROLL_PAUSE) -> None:
    """Scroll one viewport at a time until the page stops growing, at most max_scrolls times."""
    try:
        for _ in range(max_scrolls):
            state = page.evaluate(_SCROLL_STEP)
            page.wait_for_timeout(pause * 1000)
            if state["bottom"] and page.evaluate(_SCROLL_HEIGHT) <= state["height"]:
                return
    except Error:
        # The page navigated or closed while scrolling; keep what was captured.
        return


def page_links(page: Page) -> list[str]:
    try:
        links = page.evaluate(LINKS)
    except Error:
        return []
    return [link for link in links if isinstance(link, str)]
