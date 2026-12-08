"""Bot-protection detection and polite access rules.

Nothing here disguises automation: it recognizes when a site refuses the scan,
honors robots.txt and rate limits, and scopes allowlist headers to their sites.
"""

from __future__ import annotations

import math
from collections.abc import Collection, Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

ROBOTS_AGENT = "sniffier"
RETRY_STATUSES = frozenset({429, 503})

# Evaluated in the page. Returns short markers only, never form values or cookies.
PAGE_SIGNALS = """() => ({
  title: document.title || '',
  text: ((document.body && document.body.innerText) || '').slice(0, 2000),
  sources: Array.from(document.querySelectorAll('iframe[src], script[src]'), e => e.src)
    .slice(0, 150),
  markers: ['#challenge-form', '#challenge-running', '#cf-challenge-running', '#px-captcha',
            '.cf-turnstile', '.g-recaptcha', '.h-captcha']
    .filter(selector => document.querySelector(selector)),
})"""

_CLOUDFLARE_TITLES = {"just a moment...", "just a moment…", "attention required! | cloudflare"}
_CLOUDFLARE_MARKERS = {"#challenge-form", "#challenge-running", "#cf-challenge-running"}
_CAPTCHA_MARKERS = {".cf-turnstile", ".g-recaptcha", ".h-captcha"}


def vendor_challenge(
    status: int | None, headers: Mapping[str, str], signals: Mapping[str, Any]
) -> str | None:
    """Name the bot-protection interstitial on a page, if one is recognizable."""
    lowered = {key.lower(): value for key, value in headers.items()}
    title = str(signals.get("title", "")).strip().lower()
    text = str(signals.get("text", "")).lower()
    sources = " ".join(map(str, signals.get("sources", []))).lower()
    markers = set(signals.get("markers", []))
    if (
        lowered.get("cf-mitigated", "").lower() == "challenge"
        or title in _CLOUDFLARE_TITLES
        or markers & _CLOUDFLARE_MARKERS
    ):
        return "Cloudflare challenge"
    if "captcha-delivery.com" in sources:
        return "DataDome challenge"
    if "#px-captcha" in markers:
        return "PerimeterX (HUMAN) challenge"
    if "_incapsula_resource" in sources or "incapsula incident id" in text:
        return "Imperva challenge"
    if title == "access denied" and ("edgesuite.net" in text or "reference #" in text):
        return "Akamai block"
    # A CAPTCHA widget on a normal page (a login form, say) is not a block.
    if status in {403, 429, 503} and markers & _CAPTCHA_MARKERS:
        return "CAPTCHA challenge"
    return None


def detect_block(
    status: int | None, headers: Mapping[str, str], signals: Mapping[str, Any]
) -> str | None:
    """Explain why the site refused the scan, or return None if it did not."""
    vendor = vendor_challenge(status, headers, signals)
    if vendor is None and status == 429:
        return "rate limited (HTTP 429)"
    return vendor


def retry_delay(headers: Mapping[str, str], attempt: int, cap: float = 30.0) -> float:
    """Seconds to wait before retrying a 429/503, honoring Retry-After within a cap."""
    value = {key.lower(): item for key, item in headers.items()}.get("retry-after", "").strip()
    delay: float = 2.0 * 2.0**attempt
    if value:
        try:
            delay = float(value)
        except ValueError:
            try:
                when = parsedate_to_datetime(value)
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                delay = (when - datetime.now(timezone.utc)).total_seconds()
            except (TypeError, ValueError, IndexError, OverflowError):
                pass
    if not math.isfinite(delay):
        delay = cap
    return min(max(delay, 0.0), cap)


def robots_url(url: str) -> str:
    """robots.txt location for a URL's origin, without credentials, path, or query."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}/robots.txt"


def robots_allows(robots_text: str, url: str, agent: str = ROBOTS_AGENT) -> bool:
    parser = RobotFileParser()
    parser.parse(robots_text.splitlines())
    return parser.can_fetch(agent, url)


def host_matches(url: str, domains: Collection[str]) -> bool:
    """True if the URL's host is one of the domains or a subdomain of one."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    for domain in domains:
        domain = domain.lower().rstrip(".")
        if host == domain or host.endswith("." + domain):
            return True
    return False


def parse_header(value: str) -> tuple[str, str]:
    """Parse 'Name: value' into a validated header pair."""
    name, separator, content = value.partition(":")
    name, content = name.strip(), content.strip()
    validate_header(name, content)
    if not separator:
        raise ValueError("headers must use the form 'Name: value'")
    return name, content


def validate_header(name: str, value: str) -> None:
    allowed = set("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
    if not name or not set(name) <= allowed:
        raise ValueError("header names must be non-empty HTTP tokens")
    if any(char in value for char in "\r\n\0"):
        raise ValueError("header values must not contain line breaks")
