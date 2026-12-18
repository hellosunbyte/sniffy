"""Offline classification of analytics, advertising, telemetry and error-reporting requests.

Classification uses only the request's hostname and path. Hosts match on a label boundary
(``example.com`` matches ``example.com`` and ``a.example.com`` but never
``notexample.com`` or ``example.com.evil``). The built-in rules are a short curated list;
nothing is downloaded.

Known false-positive risks: scanning a vendor's own site (for example amplitude.com or
sentry.io) labels that vendor's product APIs as trackers, and a first-party host whose
leftmost label is one of ``FIRST_PARTY_LABELS`` (such as ``metrics.example.com``) is
labelled even if it serves a real API. Use ``not_tracker_domains`` to correct either case.
Generic paths such as ``/events``, ``/track`` or ``/analytics`` are deliberately not
matched because real APIs commonly use them.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from urllib.parse import urlsplit

ANALYTICS = "analytics"
ADVERTISING = "advertising"
TELEMETRY = "telemetry"
ERROR_REPORTING = "error-reporting"
CUSTOM = "custom"
"""Category for hosts given in ``tracker_domains``."""

_HOSTS: dict[str, tuple[str, ...]] = {
    ANALYTICS: (
        "google-analytics.com",
        "analytics.google.com",
        "googletagmanager.com",
        "segment.io",
        "segment.com",
        "mixpanel.com",
        "mxpnl.com",
        "amplitude.com",
        "heap.io",
        "heapanalytics.com",
        "hotjar.com",
        "hotjar.io",
        "fullstory.com",
        "clarity.ms",
        "mouseflow.com",
        "crazyegg.com",
        "luckyorange.com",
        "luckyorange.net",
        "logrocket.io",
        "lr-ingest.io",
        "lr-in.com",
        "smartlook.com",
        "contentsquare.net",
        "quantummetric.com",
        "pendo.io",
        "posthog.com",
        "plausible.io",
        "usefathom.com",
        "matomo.cloud",
        "statcounter.com",
        "chartbeat.com",
        "chartbeat.net",
        "parsely.com",
        "parse.ly",
        "scorecardresearch.com",
        "comscore.com",
        "quantserve.com",
        "quantcount.com",
        "omtrdc.net",
        "2o7.net",
        "snowplowanalytics.com",
        "optimizely.com",
        "kissmetrics.io",
        "mc.yandex.ru",
        "mc.yandex.com",
        "stats.wp.com",
        "pixel.wp.com",
        "branch.io",
        "appsflyer.com",
        "adjust.com",
        "kochava.com",
    ),
    ADVERTISING: (
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "connect.facebook.net",
        "ads-twitter.com",
        "ads.linkedin.com",
        "snap.licdn.com",
        "bat.bing.com",
        "ct.pinterest.com",
        "tr.snapchat.com",
        "sc-static.net",
        "events.redditmedia.com",
        "alb.reddit.com",
        "adnxs.com",
        "criteo.com",
        "criteo.net",
        "taboola.com",
        "outbrain.com",
        "amazon-adsystem.com",
        "adsrvr.org",
        "rubiconproject.com",
        "pubmatic.com",
        "openx.net",
        "casalemedia.com",
        "moatads.com",
        "adform.net",
        "smartadserver.com",
        "teads.tv",
        "demdex.net",
        "everesttech.net",
        "rlcdn.com",
        "bluekai.com",
        "krxd.net",
        "exelator.com",
        "permutive.com",
        "permutive.app",
        "id5-sync.com",
        "adsafeprotected.com",
        "doubleverify.com",
        "flashtalking.com",
        "media.net",
        "sharethrough.com",
        "33across.com",
        "yieldmo.com",
    ),
    TELEMETRY: (
        "nr-data.net",
        "browser-intake-datadoghq.com",
        "browser-intake-datadoghq.eu",
        "browser-intake-us3-datadoghq.com",
        "browser-intake-us5-datadoghq.com",
        "browser-intake-ap1-datadoghq.com",
        "cloudflareinsights.com",
        "go-mpulse.net",
        "akstat.io",
        "speedcurve.com",
        "eum-appdynamics.com",
    ),
    ERROR_REPORTING: (
        "sentry.io",
        "sentry-cdn.com",
        "bugsnag.com",
        "rollbar.com",
        "raygun.io",
        "trackjs.com",
        "honeybadger.io",
    ),
}

BUILTIN_DOMAINS: dict[str, str] = {
    domain: category for category, domains in _HOSTS.items() for domain in domains
}
"""Built-in tracker host suffixes and their categories."""

FIRST_PARTY_LABELS: dict[str, str] = {
    "ophan": ANALYTICS,
    "analytics": ANALYTICS,
    "tracking": ANALYTICS,
    "tracker": ANALYTICS,
    "pixel": ANALYTICS,
    "beacon": ANALYTICS,
    "beacons": ANALYTICS,
    "metrics": ANALYTICS,
    "smetrics": ANALYTICS,
    "telemetry": TELEMETRY,
}
"""Leftmost host labels of first-party tracking subdomains (hosts with 3+ labels only)."""

_EXACT_PATHS: dict[str, str] = {
    "/collect": ANALYTICS,
    "/g/collect": ANALYTICS,
    "/j/collect": ANALYTICS,
    "/r/collect": ANALYTICS,
    "/beacon": ANALYTICS,
    "/pixel": ANALYTICS,
    "/__utm.gif": ANALYTICS,
    "/cdn-cgi/rum": TELEMETRY,
}
_PATH_PREFIXES: tuple[tuple[str, str], ...] = (
    ("/b/ss/", ANALYTICS),
    ("/_vercel/insights/", ANALYTICS),
    ("/_vercel/speed-insights/", TELEMETRY),
)
_HOST_PATHS: tuple[tuple[str, str, str], ...] = (("facebook.com", "/tr", ADVERTISING),)


def _clean(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or any(c in cleaned for c in "/:@ ") or cleaned.startswith("."):
        raise ValueError(f"invalid tracker domain: {domain!r} (use a host name like example.com)")
    return cleaned


def _matches(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


class TrackerClassifier:
    """Label a URL's host and path with a tracker category, or None for ordinary APIs.

    ``tracker_domains`` adds hosts (and their subdomains) labelled ``custom``.
    ``not_tracker_domains`` wins over every rule, including ``tracker_domains``.
    """

    def __init__(
        self, tracker_domains: Iterable[str] = (), not_tracker_domains: Iterable[str] = ()
    ) -> None:
        self.tracker_domains: Sequence[str] = [_clean(d) for d in tracker_domains]
        self.not_tracker_domains: Sequence[str] = [_clean(d) for d in not_tracker_domains]

    def classify(self, url: str) -> str | None:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        if not host or any(_matches(host, d) for d in self.not_tracker_domains):
            return None
        if any(_matches(host, d) for d in self.tracker_domains):
            return CUSTOM
        labels = host.split(".")
        for index in range(len(labels)):
            category = BUILTIN_DOMAINS.get(".".join(labels[index:]))
            if category:
                return category
        path = parts.path or "/"
        for domain, prefix, category in _HOST_PATHS:
            if _matches(host, domain) and (path == prefix or path.startswith(prefix + "/")):
                return category
        if len(labels) >= 3 and not labels[-1].isdigit() and labels[0] in FIRST_PARTY_LABELS:
            return FIRST_PARTY_LABELS[labels[0]]
        normalized = path.rstrip("/") or "/"
        if normalized in _EXACT_PATHS:
            return _EXACT_PATHS[normalized]
        for prefix, category in _PATH_PREFIXES:
            if path.startswith(prefix):
                return category
        return None


def classify(url: str) -> str | None:
    """Classify a URL with the built-in rules only."""
    return TrackerClassifier().classify(url)
