"""Public SDK and browser lifecycle orchestration."""

from __future__ import annotations

import json
import logging
import math
import os
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from playwright.sync_api import (
    BrowserContext,
    Error,
    Page,
    Response,
    Route,
    TimeoutError,
    sync_playwright,
)

from .access import (
    PAGE_SIGNALS,
    RETRY_STATUSES,
    detect_block,
    host_matches,
    retry_delay,
    robots_allows,
    robots_url,
    validate_header,
    vendor_challenge,
)
from .capture import NetworkRecorder
from .crawl import Visit, crawl_pages, page_links, scroll_page
from .filters import CaptureFilter
from .models import RawRequest, ScanResult
from .normalize import group_requests
from .pagedata import is_page_data
from .redact import MASK, redact_request, redact_url
from .trackers import TrackerClassifier

logger = logging.getLogger("sniffier")

_ROBOTS_MAX_BYTES = 500 * 1024


class CaptureError(RuntimeError):
    """A browser could not be started or a capture could not be completed."""


@dataclass
class _Attempt:
    raw: list[RawRequest]
    warnings: list[str]
    blocked: str | None
    pages: list[str] = field(default_factory=list)


class _Document:
    """Status and headers of the page's latest main-frame document response."""

    def __init__(self, page: Page) -> None:
        self.page = page
        self.status: int | None = None
        self.headers: dict[str, str] = {}
        page.on("response", self._on_response)

    def reset(self) -> None:
        self.status, self.headers = None, {}

    def _on_response(self, response: Response) -> None:
        try:
            if response.request.is_navigation_request() and response.frame == self.page.main_frame:
                self.status, self.headers = response.status, dict(response.headers)
        except Error:
            pass

    def blocked(self) -> str | None:
        """Raises playwright Error while the page is navigating."""
        return detect_block(self.status, self.headers, self.page.evaluate(PAGE_SIGNALS))


def _connected(context: BrowserContext) -> bool:
    browser = context.browser
    return browser is None or browser.is_connected()


class Endpointer:
    def __init__(
        self,
        *,
        domains: Sequence[str] = (),
        exclude_domains: Sequence[str] = (),
        include: Sequence[str] = (),
        exclude: Sequence[str] = (),
        resource_types: Sequence[str] = ("xhr", "fetch"),
        redact: bool = True,
        max_body_bytes: int = 1024 * 1024,
        max_examples: int = 3,
        channel: str | None = None,
        profile: str | Path | None = None,
        storage_state: str | Path | None = None,
        save_storage_state: str | Path | None = None,
        headers: Mapping[str, str] | None = None,
        header_domains: Sequence[str] = (),
        respect_robots: bool = True,
        retries: int = 2,
        solve_challenges: bool = False,
        trackers: Literal["label", "exclude"] = "label",
        tracker_domains: Sequence[str] = (),
        not_tracker_domains: Sequence[str] = (),
    ) -> None:
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive")
        if not 1 <= max_examples <= 3:
            raise ValueError("max_examples must be between 1 and 3")
        if profile is not None and storage_state is not None:
            raise ValueError("use either profile or storage_state, not both")
        if not 0 <= retries <= 10:
            raise ValueError("retries must be between 0 and 10")
        if trackers not in ("label", "exclude"):
            raise ValueError("trackers must be 'label' or 'exclude'")
        for name, value in (headers or {}).items():
            validate_header(name, value)
        self.filters = CaptureFilter(
            domains=list(domains),
            exclude_domains=list(exclude_domains),
            include=list(include),
            exclude=list(exclude),
            resource_types=list(resource_types),
        )
        self.redact = redact
        self.max_body_bytes = max_body_bytes
        self.max_examples = max_examples
        self.channel = channel
        self.profile = profile
        self.storage_state = storage_state
        self.save_storage_state = save_storage_state
        self.headers = dict(headers or {})
        self.header_domains = list(header_domains)
        self.respect_robots = respect_robots
        self.retries = retries
        self.solve_challenges = solve_challenges
        self.trackers = trackers
        self.classifier = TrackerClassifier(tracker_domains, not_tracker_domains)

    def capture(
        self,
        url: str,
        *,
        headless: bool = True,
        interactive: bool | None = None,
        wait: float = 5,
        timeout: float = 30,
        idle_timeout: float = 5,
        drain_timeout: float = 10,
        challenge_timeout: float = 15,
        solve_timeout: float = 120,
        stop: Callable[[], bool] | None = None,
    ) -> ScanResult:
        """Capture one page, optionally waiting for manual browsing.

        interactive=False finishes automatically, including with headless=False.
        If omitted, interactive defaults to not headless for backward compatibility.
        interactive=True requires headless=False and waits for Enter or stop.

        Timeouts and wait are seconds. drain_timeout bounds a final wait for
        selected requests still in progress; zero disables that final wait.
        challenge_timeout bounds the wait for a bot check to clear by itself; if
        it does not, the result's ``blocked`` names it. With solve_challenges,
        a blocked headless scan is retried once in a visible browser, waiting up
        to solve_timeout for a person to complete the check.
        In interactive mode stop is polled on the
        calling thread while Playwright continues to process browser events.
        Use this synchronous SDK outside an already running asyncio loop.
        """
        _check_url(url)
        if interactive is None:
            interactive = not headless
        timing = self._validate(
            headless=headless,
            interactive=interactive,
            wait=wait,
            timeout=timeout,
            idle_timeout=idle_timeout,
            drain_timeout=drain_timeout,
            challenge_timeout=challenge_timeout,
            solve_timeout=solve_timeout,
        )
        started = datetime.now(timezone.utc)
        attempt = self._solving(
            lambda visible, first, challenge: self._attempt(
                url,
                headless=not visible,
                browse=interactive and first,
                challenge_timeout=challenge,
                stop=stop,
                **timing,
            ),
            headless=headless,
            challenge_timeout=challenge_timeout,
            solve_timeout=solve_timeout,
        )
        return self._result(url, started, attempt)

    def crawl(
        self,
        urls: str | Sequence[str],
        *,
        max_pages: int = 20,
        max_depth: int = 2,
        delay: float = 2.0,
        follow: bool = True,
        same_domain: bool = True,
        scroll: bool = True,
        max_scrolls: int = 10,
        headless: bool = True,
        interactive: bool = False,
        wait: float = 2,
        timeout: float = 30,
        idle_timeout: float = 5,
        drain_timeout: float = 10,
        challenge_timeout: float = 15,
        solve_timeout: float = 120,
        stop: Callable[[], bool] | None = None,
    ) -> ScanResult:
        """Visit several pages in one browser context and merge their traffic.

        Pages are visited breadth first from the start URLs. With follow, links
        on each page are queued up to max_depth link hops away; with same_domain,
        only links to a start URL's host or its subdomains are followed. At most
        max_pages navigations are made, delay seconds apart. With scroll, each
        page is scrolled to the bottom (at most max_scrolls viewports) so lazy
        content loads. Recording filters do not change which pages are visited.

        robots.txt is checked for every page unless respect_robots is False;
        disallowed pages are skipped with a warning. A host that answers with
        bot protection is not visited again, and ``blocked`` names the first
        block. With interactive=True (requires headless=False) the first start
        URL opens for manual browsing, such as signing in, and the crawl starts
        after Enter or stop; that session is kept for every crawled page.
        Other options behave as in capture(). The result's ``pages`` lists the
        pages that loaded, in visiting order.
        """
        starts = [urls] if isinstance(urls, str) else list(urls)
        if not starts:
            raise ValueError("crawl needs at least one start URL")
        for url in starts:
            _check_url(url)
        if not 1 <= max_pages <= 10_000:
            raise ValueError("max_pages must be between 1 and 10000")
        if not 0 <= max_depth <= 100:
            raise ValueError("max_depth must be between 0 and 100")
        if not 0 <= max_scrolls <= 1_000:
            raise ValueError("max_scrolls must be between 0 and 1000")
        if not math.isfinite(delay) or delay < 0:
            raise ValueError("delay must be finite and nonnegative")
        timing = self._validate(
            headless=headless,
            interactive=interactive,
            wait=wait,
            timeout=timeout,
            idle_timeout=idle_timeout,
            drain_timeout=drain_timeout,
            challenge_timeout=challenge_timeout,
            solve_timeout=solve_timeout,
        )
        plan = _CrawlPlan(
            max_pages=max_pages,
            max_depth=max_depth,
            delay=delay,
            follow=follow,
            same_domain=same_domain,
            scroll=scroll and max_scrolls > 0,
            max_scrolls=max_scrolls,
        )
        started = datetime.now(timezone.utc)
        attempt = self._solving(
            lambda visible, first, challenge: self._crawl_attempt(
                starts,
                plan,
                headless=not visible,
                browse=interactive and first,
                challenge_timeout=challenge,
                stop=stop,
                **timing,
            ),
            headless=headless,
            challenge_timeout=challenge_timeout,
            solve_timeout=solve_timeout,
        )
        return self._result(starts[0], started, attempt)

    def _validate(
        self, *, headless: bool, interactive: bool, solve_timeout: float, **timing: float
    ) -> dict[str, float]:
        """Check shared capture/crawl options; return the per-attempt timing options."""
        if interactive and headless:
            raise ValueError("interactive mode requires headless=False")
        for name, value in (*timing.items(), ("solve_timeout", solve_timeout)):
            positive = name in {"timeout", "idle_timeout", "solve_timeout"}
            if not math.isfinite(value) or value < 0 or (positive and value == 0):
                bound = "positive" if positive else "nonnegative"
                raise ValueError(f"{name} must be finite and {bound}")
        if self.storage_state is not None and not Path(self.storage_state).is_file():
            raise ValueError("storage_state file does not exist")
        timing.pop("challenge_timeout")
        return timing

    def _solving(
        self,
        run: Callable[[bool, bool, float], _Attempt],
        *,
        headless: bool,
        challenge_timeout: float,
        solve_timeout: float,
    ) -> _Attempt:
        """Run an attempt; with solve_challenges, repeat a blocked headless one visibly."""
        attempt = run(not headless, True, challenge_timeout)
        if attempt.blocked and headless and self.solve_challenges:
            first = attempt.blocked
            logger.warning(
                "Blocked by %s. Opening a visible browser; complete the check there "
                "within %g seconds.",
                first,
                solve_timeout,
            )
            attempt = run(True, False, solve_timeout)
            attempt.warnings.insert(
                0, f"Headless capture was blocked ({first}); retried in a visible browser."
            )
        return attempt

    def _result(self, url: str, started: datetime, attempt: _Attempt) -> ScanResult:
        # Labelling and exclusion use original URLs, before redaction can mask them.
        raw = self._label_trackers(attempt.raw, attempt.warnings)
        for request in raw:
            request.page_data = request.tracker is None and is_page_data(request)
        pages = attempt.pages
        if self.redact:
            raw = [self._mask_added_headers(redact_request(request)) for request in raw]
            url = redact_url(url)
            pages = [redact_url(page) for page in pages]
        return ScanResult(
            url=url,
            started_at=started,
            finished_at=datetime.now(timezone.utc),
            raw=raw,
            endpoints=group_requests(raw, self.max_examples),
            warnings=attempt.warnings,
            blocked=attempt.blocked,
            redacted=self.redact,
            pages=pages,
        )

    @contextmanager
    def _session(
        self, *, headless: bool, hosts: Sequence[str]
    ) -> Iterator[tuple[BrowserContext, NetworkRecorder]]:
        """One browser context for one attempt; Playwright errors become CaptureError.

        The recorder is not attached yet, so robots.txt can be checked first.
        """
        recorder = NetworkRecorder(self.filters, self.max_body_bytes)
        stage = "starting Playwright"
        try:
            with sync_playwright() as playwright:
                stage = "launching Chromium"
                launch: dict[str, Any] = {"headless": headless}
                if self.channel:
                    launch["channel"] = self.channel
                browser = None
                if self.profile is not None:
                    context = playwright.chromium.launch_persistent_context(
                        str(self.profile), **launch
                    )
                else:
                    browser = playwright.chromium.launch(**launch)
                try:
                    stage = "capturing traffic"
                    if browser is not None:
                        options: dict[str, Any] = {}
                        if self.storage_state is not None:
                            options["storage_state"] = str(self.storage_state)
                        context = browser.new_context(**options)
                    self._route_headers(context, hosts)
                    yield context, recorder
                finally:
                    if browser is not None:
                        browser.close()
                    else:
                        context.close()
        except Error as error:
            if "inside the asyncio loop" in str(error):
                message = (
                    "The synchronous SDK cannot run inside an asyncio loop. "
                    "Use 'await asyncio.to_thread(end.capture, url)' instead."
                )
            elif stage == "launching Chromium":
                message = "Could not launch Chromium. Run 'playwright install chromium' and retry."
            else:
                message = (
                    f"Browser capture failed while {stage}; check for a closed or crashed browser."
                )
            raise CaptureError(message) from None

    def _finish(
        self,
        context: BrowserContext,
        recorder: NetworkRecorder,
        drain_timeout: float,
        warnings: list[str],
    ) -> list[RawRequest]:
        """Drain, save the session, and freeze the records before the browser closes."""
        self._drain(context, recorder, drain_timeout)
        if recorder.pending:
            warnings.append(
                f"{len(recorder.pending)} selected request(s) remained incomplete "
                f"after the final {drain_timeout:g}-second wait."
            )
        if self.save_storage_state is not None:
            self._save_state(context, warnings)
        return recorder.finish()

    @staticmethod
    def _first_page(context: BrowserContext) -> Page:
        # A persistent profile opens with a blank tab; reuse it.
        pages = [page for page in context.pages if not page.is_closed()]
        return pages[0] if pages else context.new_page()

    def _attempt(
        self,
        url: str,
        *,
        headless: bool,
        browse: bool,
        wait: float,
        timeout: float,
        idle_timeout: float,
        drain_timeout: float,
        challenge_timeout: float,
        stop: Callable[[], bool] | None,
    ) -> _Attempt:
        warnings: list[str] = []
        with self._session(headless=headless, hosts=[_host(url)]) as (context, recorder):
            if self.respect_robots:
                rules = self._robots_rules(context, url, timeout, warnings)
                if rules is not None and not robots_allows(rules, url):
                    raise CaptureError(
                        "robots.txt disallows the start URL. Set respect_robots=False "
                        "(--ignore-robots) only if you are authorized to scan it."
                    )
            recorder.attach(context)
            page = self._first_page(context)
            document = _Document(page)
            self._navigate(page, url, timeout, warnings)
            blocked = self._settle(page, document, challenge_timeout, idle_timeout, wait, warnings)
            if browse:
                self._browse(context, stop)
                if not page.is_closed():
                    blocked = self._recheck(document, blocked)
            raw = self._finish(context, recorder, drain_timeout, warnings)
            if blocked:
                warnings.append(f"Blocked by bot protection: {blocked}.")
        return _Attempt(raw, warnings, blocked)

    def _label_trackers(self, raw: list[RawRequest], warnings: list[str]) -> list[RawRequest]:
        """Label analytics/ads/telemetry requests; drop them instead when excluding."""
        for request in raw:
            request.tracker = self.classifier.classify(request.url)
        if self.trackers == "exclude":
            kept = [request for request in raw if request.tracker is None]
            if len(kept) < len(raw):
                warnings.append(f"Excluded {len(raw) - len(kept)} tracker requests.")
            return kept
        return raw

    def _crawl_attempt(
        self,
        starts: Sequence[str],
        plan: _CrawlPlan,
        *,
        headless: bool,
        browse: bool,
        wait: float,
        timeout: float,
        idle_timeout: float,
        drain_timeout: float,
        challenge_timeout: float,
        stop: Callable[[], bool] | None,
    ) -> _Attempt:
        warnings: list[str] = []
        hosts = list(dict.fromkeys(_host(url) for url in starts))
        with self._session(headless=headless, hosts=hosts) as (context, recorder):
            recorder.attach(context)
            driver = _CrawlDriver(
                self,
                context,
                self._first_page(context),
                warnings,
                wait=wait,
                timeout=timeout,
                idle_timeout=idle_timeout,
                challenge_timeout=challenge_timeout,
            )
            if browse:
                # Manual sign-in or consent first; the crawl reuses that session.
                if driver.allowed(starts[0]):
                    self._navigate(driver.page, starts[0], timeout, [])
                self._browse(context, stop)
                if driver.page.is_closed() and _connected(context):
                    driver.use(self._first_page(context))
            outcome = crawl_pages(
                driver,
                starts,
                max_pages=plan.max_pages,
                max_depth=plan.max_depth,
                delay=plan.delay,
                follow=plan.follow,
                same_domain=plan.same_domain,
                scroll=plan.scroll,
                max_scrolls=plan.max_scrolls,
                warnings=warnings,
                display=redact_url if self.redact else str,
            )
            if not outcome.attempts and outcome.disallowed:
                raise CaptureError(
                    "robots.txt disallows every start URL. Set respect_robots=False "
                    "(--ignore-robots) only if you are authorized to scan them."
                )
            raw = self._finish(context, recorder, drain_timeout, warnings)
        return _Attempt(raw, warnings, outcome.blocked, outcome.pages)

    def _mask_added_headers(self, request: RawRequest) -> RawRequest:
        # Allowlist tokens are credentials; never write them to results.
        names = {name.lower() for name in self.headers}
        if names:
            request.request_headers = {
                key: MASK if key.lower() in names else value
                for key, value in request.request_headers.items()
            }
        return request

    def _route_headers(self, context: BrowserContext, hosts: Sequence[str]) -> None:
        # Added headers go only to the named sites, never to third parties.
        if not self.headers:
            return
        domains = self.header_domains or list(hosts)
        extra = {name.lower(): value for name, value in self.headers.items()}

        def add(route: Route) -> None:
            try:
                route.continue_(headers={**route.request.headers, **extra})
            except Error:
                pass

        context.route(lambda target: host_matches(target, domains), add)

    @staticmethod
    def _robots_rules(
        context: BrowserContext, url: str, timeout: float, warnings: list[str]
    ) -> str | None:
        """robots.txt text for the URL's origin, or None if it imposes no rules."""
        try:
            response = context.request.get(
                robots_url(url), timeout=min(timeout, 10) * 1000, fail_on_status_code=False
            )
            status = response.status
            text = response.body()[:_ROBOTS_MAX_BYTES].decode("utf-8", "replace")
        except Error:
            warnings.append("robots.txt could not be fetched; continued.")
            return None
        if status >= 500:
            warnings.append(f"robots.txt returned HTTP {status}; continued.")
        return text if 200 <= status < 300 else None

    def _navigate(self, page: Page, url: str, timeout: float, warnings: list[str]) -> bool:
        """Open the URL, retrying plain 429/503; False if navigation failed or timed out."""
        for attempt in range(self.retries + 1):
            try:
                response = page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)
            except TimeoutError:
                warnings.append("Navigation timed out; captured available traffic.")
                return False
            except Error:
                warnings.append("Navigation failed; captured available traffic.")
                return False
            if response is None:
                return True
            status = response.status
            if (
                status in RETRY_STATUSES
                and attempt < self.retries
                and not self._is_challenge(page, response)
            ):
                delay = retry_delay(response.headers, attempt)
                warnings.append(f"Page returned HTTP {status}; retried after {delay:g} seconds.")
                try:
                    page.wait_for_timeout(delay * 1000)
                except Error:
                    if page.is_closed():
                        return False
                    raise
                continue
            if status >= 400:
                warnings.append(f"Page navigation returned HTTP {status}.")
            return True
        return True

    @staticmethod
    def _is_challenge(page: Page, response: Response) -> bool:
        # Retrying a challenge page cannot help; retry only plain overload responses.
        try:
            signals = page.evaluate(PAGE_SIGNALS)
        except Error:
            signals = {}
        return vendor_challenge(response.status, response.headers, signals) is not None

    def _settle(
        self,
        page: Page,
        document: _Document,
        challenge_timeout: float,
        idle_timeout: float,
        wait: float,
        warnings: list[str],
    ) -> str | None:
        if page.is_closed():
            return None
        try:
            blocked = self._await_clear(page, document, challenge_timeout)
            if blocked:
                return blocked
            try:
                page.wait_for_load_state("networkidle", timeout=idle_timeout * 1000)
            except TimeoutError:
                warnings.append("Network idle timed out; continued with configured wait.")
            if wait:
                page.wait_for_timeout(wait * 1000)
        except Error:
            if not page.is_closed() and _connected(page.context):
                raise
            warnings.append("Page closed; preserved captured traffic.")
        return None

    @staticmethod
    def _await_clear(page: Page, document: _Document, timeout: float) -> str | None:
        """Wait for a bot check to finish on its own; return what still blocks, if any."""
        deadline = time.monotonic() + timeout
        blocked: str | None = None
        while True:
            known = True
            try:
                blocked = document.blocked()
            except Error:
                if page.is_closed():
                    return blocked
                known = False  # usually a navigation away from the check
            remaining = deadline - time.monotonic()
            if (known and blocked is None) or remaining <= 0:
                return blocked
            page.wait_for_timeout(min(remaining, 0.5) * 1000)

    @staticmethod
    def _recheck(document: _Document, blocked: str | None) -> str | None:
        try:
            return document.blocked()
        except Error:
            return blocked

    def _save_state(self, context: BrowserContext, warnings: list[str]) -> None:
        assert self.save_storage_state is not None
        try:
            state = context.storage_state()
        except Error:
            warnings.append("Session state could not be saved because the browser closed.")
            return
        # Session state holds cookies; keep the file private to its owner.
        path = Path(self.save_storage_state)
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(state, file, indent=2)
        os.chmod(path, 0o600)

    @staticmethod
    def _drain(context: BrowserContext, recorder: NetworkRecorder, timeout: float) -> None:
        # A fixed deadline and target set prevent polling/streaming traffic from
        # extending a scan indefinitely. Filters apply before requests enter this set.
        targets = recorder.pending.copy()
        deadline = time.monotonic() + timeout
        while targets & recorder.pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            if not _connected(context):
                return
            pages = [page for page in context.pages if not page.is_closed()]
            if not pages:
                return
            try:
                pages[0].wait_for_timeout(min(remaining * 1000, 50))
            except Error:
                if pages[0].is_closed() or not _connected(context):
                    continue
                raise

    @staticmethod
    def _browse(context: BrowserContext, stop: Callable[[], bool] | None) -> None:
        if stop is None:
            import threading

            done = threading.Event()

            def read_enter() -> None:
                try:
                    input("Browse the site, then press Enter here to save: ")
                except EOFError:
                    pass
                finally:
                    done.set()

            threading.Thread(target=read_enter, daemon=True).start()
            stop = done.is_set
        while not stop():
            pages = [page for page in context.pages if not page.is_closed()]
            if not pages:
                break
            try:
                pages[0].wait_for_timeout(100)
            except Error:
                if not _connected(context):
                    break
                if not any(not page.is_closed() for page in context.pages):
                    break
                if not pages[0].is_closed():
                    raise


@dataclass(frozen=True)
class _CrawlPlan:
    max_pages: int
    max_depth: int
    delay: float
    follow: bool
    same_domain: bool
    scroll: bool
    max_scrolls: int


class _CrawlDriver:
    """Opens crawl pages in one tab with the SDK's navigation, retry, and bot-check rules."""

    def __init__(
        self,
        owner: Endpointer,
        context: BrowserContext,
        page: Page,
        warnings: list[str],
        *,
        wait: float,
        timeout: float,
        idle_timeout: float,
        challenge_timeout: float,
    ) -> None:
        self.owner = owner
        self.context = context
        self.warnings = warnings
        self.wait = wait
        self.timeout = timeout
        self.idle_timeout = idle_timeout
        self.challenge_timeout = challenge_timeout
        self.robots: dict[str, str | None] = {}
        self.use(page)

    def use(self, page: Page) -> None:
        self.page = page
        self.document = _Document(page)

    def allowed(self, url: str) -> bool:
        if not self.owner.respect_robots:
            return True
        key = robots_url(url)
        if key not in self.robots:
            self.robots[key] = self.owner._robots_rules(
                self.context, url, self.timeout, self.warnings
            )
        rules = self.robots[key]
        return rules is None or robots_allows(rules, url)

    def open(self, url: str) -> Visit:
        page = self.page
        if page.is_closed():
            return Visit(loaded=False, closed=True)
        self.document.reset()
        notes: list[str] = []
        loaded = self.owner._navigate(page, url, self.timeout, notes)
        blocked = None
        if loaded:
            blocked = self.owner._settle(
                page,
                self.document,
                self.challenge_timeout,
                self.idle_timeout,
                self.wait,
                notes,
            )
        label = redact_url(url) if self.owner.redact else url
        self.warnings.extend(f"{label}: {note}" for note in notes)
        if page.is_closed():
            return Visit(loaded=False, blocked=blocked, closed=True)
        return Visit(loaded=loaded, blocked=blocked, final_url=page.url)

    def scroll(self, max_scrolls: int) -> None:
        scroll_page(self.page, max_scrolls)

    def links(self) -> list[str]:
        return page_links(self.page)

    def pause(self, seconds: float) -> None:
        if seconds and not self.page.is_closed():
            try:
                self.page.wait_for_timeout(seconds * 1000)
            except Error:
                if not self.page.is_closed():
                    raise


def _check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("url must be an absolute HTTP or HTTPS URL")


def _host(url: str) -> str:
    return urlsplit(url).hostname or ""


Monitor = Endpointer
