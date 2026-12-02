"""Browser regressions for interactive tab closure and context lifetime."""

from unittest.mock import MagicMock

import pytest
from playwright.sync_api import BrowserContext, Error, Page, Request, sync_playwright

from endpointer.capture import NetworkRecorder
from endpointer.filters import CaptureFilter
from endpointer.monitor import Monitor


def test_closing_first_tab_keeps_recording_second_tab(local_site: str) -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            first = context.new_page()
            second = context.new_page()
            second.goto(local_site + "/poll")
            recorder = NetworkRecorder(CaptureFilter(), 1024)
            recorder.attach(context)

            def close_first(request: Request) -> None:
                if request.url.endswith("/api/tick") and not first.is_closed():
                    first.close()

            context.on("requestfinished", close_first)
            polls = 0

            def stop() -> bool:
                nonlocal polls
                polls += 1
                return polls > 7

            Monitor._browse(context, stop)
            assert first.is_closed()
            assert not second.is_closed()
            assert polls == 8  # Do not return early after the first tab closes.
            assert len(recorder.finish()) >= 2
        finally:
            browser.close()


@pytest.mark.parametrize("state", ["disconnected", "all_closed", "unexpected_error"])
def test_interactive_wait_error_handling(state: str) -> None:
    context = MagicMock(spec=BrowserContext)
    page = MagicMock(spec=Page)
    context.pages = [page]
    page.is_closed.return_value = False

    def fail(timeout: float) -> None:
        if state == "disconnected":
            context.browser.is_connected.return_value = False
        elif state == "all_closed":
            page.is_closed.return_value = True
        raise Error("wait failed")

    context.browser.is_connected.return_value = True
    page.wait_for_timeout.side_effect = fail
    if state == "unexpected_error":
        with pytest.raises(Error, match="wait failed"):
            Monitor._browse(context, lambda: False)
    else:
        Monitor._browse(context, lambda: False)
        page.wait_for_timeout.assert_called_once()
