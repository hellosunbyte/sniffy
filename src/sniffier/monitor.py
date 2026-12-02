"""Public SDK and browser lifecycle orchestration."""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from urllib.parse import urlsplit

from playwright.sync_api import BrowserContext, Error, TimeoutError, sync_playwright

from .capture import NetworkRecorder
from .filters import CaptureFilter
from .models import ScanResult
from .normalize import group_requests
from .redact import redact_request, redact_url


class CaptureError(RuntimeError):
    """A browser could not be started or a capture could not be completed."""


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
    ) -> None:
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive")
        if not 1 <= max_examples <= 3:
            raise ValueError("max_examples must be between 1 and 3")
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

    def capture(
        self,
        url: str,
        *,
        headless: bool = True,
        wait: float = 5,
        timeout: float = 30,
        idle_timeout: float = 5,
        drain_timeout: float = 10,
        stop: Callable[[], bool] | None = None,
    ) -> ScanResult:
        """Capture one page; headed mode waits for Enter (or a supplied stop callback).

        Timeouts and wait are seconds. drain_timeout bounds a final wait for
        selected requests still in progress; zero disables that final wait.
        In headed mode stop is polled on the
        calling thread while Playwright continues to process browser events.
        Use this synchronous SDK outside an already running asyncio loop.
        """
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("url must be an absolute HTTP or HTTPS URL")
        for name, value in (
            ("wait", wait),
            ("timeout", timeout),
            ("idle_timeout", idle_timeout),
            ("drain_timeout", drain_timeout),
        ):
            positive = name in {"timeout", "idle_timeout"}
            if not math.isfinite(value) or value < 0 or (positive and value == 0):
                bound = "positive" if positive else "nonnegative"
                raise ValueError(f"{name} must be finite and {bound}")
        started = datetime.now(timezone.utc)
        warnings: list[str] = []
        recorder = NetworkRecorder(self.filters, self.max_body_bytes)
        stage = "starting Playwright"
        try:
            with sync_playwright() as playwright:
                stage = "launching Chromium"
                browser = playwright.chromium.launch(headless=headless)
                try:
                    stage = "capturing traffic"
                    context = browser.new_context()
                    recorder.attach(context)
                    page = context.new_page()
                    try:
                        navigation = page.goto(
                            url,
                            wait_until="domcontentloaded",
                            timeout=timeout * 1000,
                        )
                        if navigation is not None and navigation.status >= 400:
                            warnings.append(f"Page navigation returned HTTP {navigation.status}.")
                    except TimeoutError:
                        warnings.append("Navigation timed out; captured available traffic.")
                    except Error:
                        warnings.append("Navigation failed; captured available traffic.")
                    if not page.is_closed():
                        try:
                            try:
                                page.wait_for_load_state("networkidle", timeout=idle_timeout * 1000)
                            except TimeoutError:
                                warnings.append(
                                    "Network idle timed out; continued with configured wait."
                                )
                            if wait:
                                page.wait_for_timeout(wait * 1000)
                        except Error:
                            if not page.is_closed() and browser.is_connected():
                                raise
                            warnings.append("Page closed; preserved captured traffic.")
                    if not headless:
                        self._browse(context, stop)
                    self._drain(context, recorder, drain_timeout)
                    if recorder.pending:
                        warnings.append(
                            f"{len(recorder.pending)} selected request(s) remained incomplete "
                            f"after the final {drain_timeout:g}-second wait."
                        )
                    raw = recorder.finish()
                finally:
                    browser.close()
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
        if self.redact:
            raw = [redact_request(request) for request in raw]
        return ScanResult(
            url=redact_url(url) if self.redact else url,
            started_at=started,
            finished_at=datetime.now(timezone.utc),
            raw=raw,
            endpoints=group_requests(raw, self.max_examples),
            warnings=warnings,
            redacted=self.redact,
        )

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
            browser = context.browser
            if browser is not None and not browser.is_connected():
                return
            pages = [page for page in context.pages if not page.is_closed()]
            if not pages:
                return
            try:
                pages[0].wait_for_timeout(min(remaining * 1000, 50))
            except Error:
                if pages[0].is_closed() or (browser is not None and not browser.is_connected()):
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
                browser = context.browser
                if browser is not None and not browser.is_connected():
                    break
                if not any(not page.is_closed() for page in context.pages):
                    break
                if not pages[0].is_closed():
                    raise


Monitor = Endpointer
