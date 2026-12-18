"""Multi-page crawling: queue rules with a fake driver, then the real browser locally."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from sniffier import CaptureError, Endpointer, ScanResult
from sniffier.crawl import Visit, canonical_url, crawl_pages, followable
from sniffier.monitor import _Attempt, _CrawlDriver, _CrawlPlan

SITE = "https://example.com"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("HTTPS://Example.COM", "https://example.com/"),
        ("https://example.com:443/a#frag", "https://example.com/a"),
        ("http://example.com:8080/a?b=1#x", "http://example.com:8080/a?b=1"),
        ("http://[::1]:80/", "http://[::1]/"),
        ("mailto:team@example.com", None),
        ("javascript:void(0)", None),
        ("ftp://example.com/file", None),
        ("http://example.com:99999/", None),
        ("/relative", None),
    ],
)
def test_canonical_url(url: str, expected: str | None) -> None:
    assert canonical_url(url) == expected


def test_followable_skips_downloads_and_sign_out() -> None:
    assert followable(SITE + "/docs/page")
    assert followable(SITE + "/v1.2/guide")
    assert followable(SITE + "/catalog")
    assert not followable(SITE + "/report.PDF")
    assert not followable(SITE + "/assets/logo.png")
    assert not followable(SITE + "/logout")
    assert not followable(SITE + "/account/sign-out/")


class FakeDriver:
    def __init__(
        self,
        graph: dict[str, list[str]],
        *,
        disallowed: tuple[str, ...] = (),
        blocked: tuple[str, ...] = (),
        failing: tuple[str, ...] = (),
        redirects: dict[str, str] | None = None,
    ) -> None:
        self.graph = graph
        self.disallowed = disallowed
        self.blocked = blocked
        self.failing = failing
        self.redirects = redirects or {}
        self.opened: list[str] = []
        self.scrolled: list[str] = []
        self.pauses: list[float] = []
        self.current = ""

    def allowed(self, url: str) -> bool:
        return url not in self.disallowed

    def open(self, url: str) -> Visit:
        self.opened.append(url)
        self.current = self.redirects.get(url, url)
        if url in self.blocked:
            return Visit(loaded=True, blocked="Cloudflare challenge", final_url=url)
        if url in self.failing:
            return Visit(loaded=False, final_url=url)
        return Visit(loaded=True, final_url=self.current)

    def scroll(self, max_scrolls: int) -> None:
        self.scrolled.append(self.current)

    def links(self) -> list[str]:
        return self.graph.get(self.current, [])

    def pause(self, seconds: float) -> None:
        self.pauses.append(seconds)


GRAPH = {
    f"{SITE}/": [f"{SITE}/a", f"{SITE}/a#top", f"{SITE}/b", "https://other.org/x", "mailto:x@y"],
    f"{SITE}/a": [f"{SITE}/", f"{SITE}/a1", "https://docs.example.com/guide"],
    f"{SITE}/b": [f"{SITE}/b1", f"{SITE}/file.zip"],
    f"{SITE}/a1": [f"{SITE}/a2"],
}


def run(driver: FakeDriver, starts: list[str], **options: Any) -> tuple[Any, list[str]]:
    settings: dict[str, Any] = {
        "max_pages": 20,
        "max_depth": 2,
        "delay": 0.5,
        "follow": True,
        "same_domain": True,
        "scroll": True,
        "max_scrolls": 3,
    }
    settings.update(options)
    warnings: list[str] = []
    outcome = crawl_pages(driver, starts, warnings=warnings, **settings)
    return outcome, warnings


def test_breadth_first_order_depth_and_fragment_dedupe() -> None:
    driver = FakeDriver(GRAPH)
    outcome, warnings = run(driver, [SITE])
    expected = [
        f"{SITE}/",
        f"{SITE}/a",
        f"{SITE}/b",
        f"{SITE}/a1",
        "https://docs.example.com/guide",
    ]
    assert driver.opened == [*expected, f"{SITE}/b1"]
    assert outcome.pages == driver.opened
    assert f"{SITE}/a2" not in driver.opened  # depth 3
    assert driver.scrolled == driver.opened
    assert driver.pauses == [0.5] * (len(driver.opened) - 1)
    assert warnings == []


def test_depth_zero_and_no_follow_visit_only_start_pages() -> None:
    for options in ({"max_depth": 0}, {"follow": False}):
        driver = FakeDriver(GRAPH)
        outcome, _ = run(driver, [SITE, f"{SITE}/b#x", f"{SITE}/b"], **options)
        assert outcome.pages == [f"{SITE}/", f"{SITE}/b"]


def test_max_pages_is_strict() -> None:
    driver = FakeDriver(GRAPH)
    outcome, warnings = run(driver, [SITE], max_pages=2)
    assert driver.opened == [f"{SITE}/", f"{SITE}/a"]
    assert warnings == ["Stopped after max_pages=2; 3 queued page(s) not visited."]


def test_other_domains_only_when_allowed() -> None:
    driver = FakeDriver(GRAPH)
    run(driver, [SITE], same_domain=False, max_depth=1)
    assert "https://other.org/x" in driver.opened


def test_scroll_disabled() -> None:
    driver = FakeDriver(GRAPH)
    run(driver, [SITE], scroll=False, max_depth=0)
    assert driver.scrolled == []


def test_robots_failures_and_redirects() -> None:
    driver = FakeDriver(
        GRAPH,
        disallowed=(f"{SITE}/a",),
        failing=(f"{SITE}/b",),
        redirects={f"{SITE}/": f"{SITE}/home"},
    )
    driver.graph[f"{SITE}/home"] = [f"{SITE}/home", f"{SITE}/a", f"{SITE}/b"]
    outcome, warnings = run(driver, [SITE], max_pages=2)
    # The disallowed page is not opened and does not count toward max_pages.
    assert driver.opened == [f"{SITE}/", f"{SITE}/b"]
    assert outcome.pages == [f"{SITE}/"]
    assert outcome.disallowed == 1
    assert warnings == [f"robots.txt disallows {SITE}/a; skipped."]


def test_blocked_host_is_not_hammered() -> None:
    graph = {f"{SITE}/": [f"{SITE}/a", f"{SITE}/b"], "https://two.example/": []}
    driver = FakeDriver(graph, blocked=(f"{SITE}/a",))
    outcome, warnings = run(driver, [SITE, "https://two.example"])
    assert driver.opened == [f"{SITE}/", "https://two.example/", f"{SITE}/a"]
    assert outcome.blocked == "Cloudflare challenge"
    assert outcome.pages == [f"{SITE}/", "https://two.example/"]
    assert warnings == [
        f"Blocked by bot protection on {SITE}/a: Cloudflare challenge; "
        "no further pages on example.com were visited.",
        "Skipped 1 queued page(s) on blocked host example.com.",
    ]


def test_closed_page_stops_crawl() -> None:
    class Closing(FakeDriver):
        def open(self, url: str) -> Visit:
            self.opened.append(url)
            return Visit(loaded=False, closed=True)

    driver = Closing(GRAPH)
    outcome, warnings = run(driver, [SITE, f"{SITE}/b"])
    assert driver.opened == [f"{SITE}/"]
    assert warnings == ["The browser page closed; the crawl stopped early."]


@pytest.mark.parametrize(
    ("args", "kwargs", "message"),
    [
        ([], {}, "at least one"),
        (["ftp://example.com"], {}, "absolute HTTP"),
        ([SITE], {"max_pages": 0}, "max_pages"),
        ([SITE], {"max_depth": -1}, "max_depth"),
        ([SITE], {"max_scrolls": -1}, "max_scrolls"),
        ([SITE], {"delay": float("nan")}, "delay"),
        ([SITE], {"delay": -1}, "delay"),
        ([SITE], {"wait": -1}, "wait"),
        ([SITE], {"timeout": 0}, "timeout"),
        ([SITE], {"interactive": True}, "requires headless=False"),
    ],
)
def test_crawl_argument_validation(
    args: list[str], kwargs: dict[str, Any], message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Endpointer, "_crawl_attempt", lambda *a, **k: pytest.fail("ran"))
    with pytest.raises(ValueError, match=message):
        Endpointer().crawl(args, **kwargs)


def test_blocked_crawl_retries_in_visible_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def attempt(self: Endpointer, starts: list[str], plan: _CrawlPlan, **kwargs: Any) -> _Attempt:
        calls.append(kwargs)
        return _Attempt([], [], "Cloudflare challenge" if len(calls) == 1 else None, starts)

    monkeypatch.setattr(Endpointer, "_crawl_attempt", attempt)
    result = Endpointer(solve_challenges=True).crawl(SITE, solve_timeout=42)
    assert [(c["headless"], c["challenge_timeout"]) for c in calls] == [(True, 15), (False, 42)]
    assert result.blocked is None
    assert result.pages == [SITE]


# Browser tests against the local fixture site.

ALL_PAGES = ["/crawl/", "/crawl/a", "/crawl/b", "/crawl/deep", "/crawl/scroll"]


def paths(result: ScanResult) -> set[str]:
    return {endpoint.path_template for endpoint in result.endpoints}


def test_crawl_local_site(local_site: str, tmp_path: Path) -> None:
    result = Endpointer().crawl(local_site + "/crawl/", delay=0.05, wait=0)
    assert result.pages == [local_site + page for page in ALL_PAGES]
    assert result.url == local_site + "/crawl/"
    found = paths(result)
    for name in ("home", "a", "b", "deep", "scroll", "more"):
        assert f"/api/crawl/{name}" in found
    for name in ("deeper", "offsite", "private", "logout"):
        assert f"/api/crawl/{name}" not in found
    assert f"robots.txt disallows {local_site}/private/crawl; skipped." in result.warnings
    assert any(
        w.startswith(f"{local_site}/crawl/broken: Navigation failed") for w in result.warnings
    )
    assert ScanResult.model_validate_json(result.model_dump_json()) == result

    result.save(tmp_path)
    assert (tmp_path / "pages.txt").read_text().splitlines() == result.pages
    assert "Pages crawled: 5" in (tmp_path / "summary.md").read_text()


def test_old_snapshots_without_pages_still_load(local_site: str, tmp_path: Path) -> None:
    data = json.loads(ScanResult(url=local_site).model_dump_json())
    del data["pages"]
    restored = ScanResult.model_validate(data)
    assert restored.pages == []
    (tmp_path / "pages.txt").write_text("stale\n")
    restored.save(tmp_path)
    assert not (tmp_path / "pages.txt").exists()


def test_crawl_limits_and_scope(local_site: str) -> None:
    limited = Endpointer().crawl(local_site + "/crawl/", max_pages=2, delay=0, wait=0)
    assert limited.pages == [local_site + "/crawl/", local_site + "/crawl/a"]
    assert any(w.startswith("Stopped after max_pages=2") for w in limited.warnings)

    wide = Endpointer().crawl(
        local_site + "/crawl/", max_depth=1, same_domain=False, scroll=False, delay=0, wait=0
    )
    offsite = local_site.replace("127.0.0.1", "localhost") + "/crawl/offsite"
    assert offsite in wide.pages
    assert "/api/crawl/offsite" in paths(wide)


def test_scroll_loads_lazy_content(local_site: str) -> None:
    scrolled = Endpointer().crawl(local_site + "/crawl/scroll", wait=0)
    more = next(e for e in scrolled.endpoints if e.path_template == "/api/crawl/more")
    assert more.count == 3
    assert more.query_params == {"page": ["1", "2", "3"]}

    still = Endpointer().crawl(local_site + "/crawl/scroll", scroll=False, wait=0)
    assert "/api/crawl/more" not in paths(still)
    assert "/api/crawl/scroll" in paths(still)


def test_delay_is_applied_between_pages(local_site: str, monkeypatch: pytest.MonkeyPatch) -> None:
    pauses: list[tuple[float, float]] = []
    original = _CrawlDriver.pause

    def pause(self: _CrawlDriver, seconds: float) -> None:
        started = time.monotonic()
        original(self, seconds)
        pauses.append((seconds, time.monotonic() - started))

    monkeypatch.setattr(_CrawlDriver, "pause", pause)
    Endpointer().crawl(local_site + "/crawl/", max_pages=3, delay=0.3, wait=0, scroll=False)
    assert [seconds for seconds, _ in pauses] == [0.3, 0.3]
    assert all(elapsed >= 0.29 for _, elapsed in pauses)


def test_crawl_respects_robots(local_site: str) -> None:
    with pytest.raises(CaptureError, match="robots.txt disallows every start URL"):
        Endpointer().crawl(local_site + "/private/crawl", wait=0)
    result = Endpointer(respect_robots=False).crawl(local_site + "/private/crawl", wait=0)
    assert result.pages == [local_site + "/private/crawl"]
    everything = Endpointer(resource_types=["*"]).crawl(local_site + "/crawl/a", max_depth=0)
    assert everything.raw and not any("robots.txt" in r.url for r in everything.raw)


def test_crawl_stops_visiting_blocked_host(local_site: str) -> None:
    result = Endpointer().crawl(
        [local_site + "/challenge", local_site + "/crawl/"], challenge_timeout=0.2, wait=0, delay=0
    )
    assert result.blocked == "Cloudflare challenge"
    assert result.pages == []
    assert "Skipped 1 queued page(s) on blocked host 127.0.0.1." in result.warnings


def test_interactive_crawl_keeps_session(local_site: str) -> None:
    # Manual browsing sets a cookie; every crawled page then sends it.
    monitor = Endpointer(redact=False, resource_types=["document"])
    plan = _CrawlPlan(
        max_pages=2,
        max_depth=1,
        delay=0,
        follow=True,
        same_domain=True,
        scroll=False,
        max_scrolls=0,
    )
    attempt = monitor._crawl_attempt(
        [local_site + "/persist"],
        plan,
        headless=True,
        browse=True,
        wait=0,
        timeout=10,
        idle_timeout=1,
        drain_timeout=1,
        challenge_timeout=0,
        stop=lambda: True,
    )
    assert attempt.pages == [local_site + "/persist"]
    documents = [r for r in attempt.raw if r.url == local_site + "/persist"]
    assert len(documents) == 2
    assert "keep=1" in documents[1].request_headers.get("cookie", "")
