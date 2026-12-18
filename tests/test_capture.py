from __future__ import annotations

import json
import math
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import sync_playwright

from sniffier import CaptureError, Endpointer, ScanResult
from sniffier.capture import decode_body
from sniffier.monitor import Monitor

EXPECTED = {
    ("GET", "/api/users/{id}"),
    ("GET", "/api/uuid/{id}"),
    ("GET", "/api/hash/{id}"),
    ("GET", "/api/posts/{id}"),
    ("GET", "/api/plain"),
    ("GET", "/api/large"),
    ("GET", "/api/missing"),
    ("POST", "/api/echo"),
    ("POST", "/api/form"),
    ("GET", "/api/abort"),
    ("GET", "/api/redirect"),
    ("GET", "/api/final"),
    ("GET", "/api/xhr"),
}


def test_capture_known_endpoints_and_safe_output(local_site: str, tmp_path: Path) -> None:
    result = Endpointer(max_body_bytes=1024).capture(local_site, wait=0.2)
    assert {(e.method, e.path_template) for e in result.endpoints} == EXPECTED
    assert len(result.raw) == 14
    users = next(e for e in result.endpoints if e.path_template == "/api/users/{id}")
    assert users.count == 2
    assert users.query_params == {"page": ["1", "2"], "sort": ["name"], "token": ["[REDACTED]"]}
    assert all(r.timing for r in result.raw)
    assert all(r.duration_ms is not None for r in result.raw if r.status is not None)
    assert (
        next(r for r in result.raw if r.url.endswith("/api/plain")).response_body
        == "plain response"
    )
    assert next(r for r in result.raw if r.url.endswith("/api/missing")).status == 404
    assert next(r for r in result.raw if r.url.endswith("/api/abort")).error
    large = next(r for r in result.raw if r.url.endswith("/api/large"))
    assert large.response_body_truncated and large.response_body == "[REDACTED]"
    assert ScanResult.model_validate_json(result.model_dump_json()) == result
    (api,) = result.apis
    assert api.origin == local_site.rstrip("/")
    assert {(e.method, e.path_template) for e in api.endpoints} == EXPECTED
    assert api.request_count == len(result.raw)
    result.save(tmp_path)
    assert {p.name for p in tmp_path.iterdir()} == {
        "apis.json",
        "endpoints.json",
        "raw.json",
        "summary.md",
        "urls.txt",
    }
    for file in tmp_path.iterdir():
        assert "-secret" not in file.read_text()
    assert "/api/users/{id}" in (tmp_path / "summary.md").read_text()


def test_no_redact_and_custom_types(local_site: str) -> None:
    result = Endpointer(
        redact=False, resource_types=["document", "fetch"], max_body_bytes=1024
    ).capture(local_site, wait=0.1)
    assert any(r.resource_type == "document" for r in result.raw)
    assert not any(r.resource_type == "xhr" for r in result.raw)
    assert "body-secret" in result.model_dump_json()
    assert "cookie-secret" in result.model_dump_json()
    cookies = {
        r.request_headers.get("cookie")
        for r in result.raw
        if r.resource_type == "fetch" and r.status is not None
    }
    assert cookies == {"session=cookie-secret"}
    large = next(r for r in result.raw if r.url.endswith("/api/large"))
    assert len(large.response_body.encode()) <= 1024
    assert large.response_body_truncated


def test_capture_filters(local_site: str) -> None:
    result = Endpointer(
        domains=["127.0.0.1"], include=["*/api/users/*"], exclude=["*456*"]
    ).capture(local_site, wait=0)
    assert len(result.raw) == 1
    assert result.endpoints[0].path_template == "/api/users/{id}"


def comparable(endpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Only timestamps and network timings vary between otherwise identical scans.
    for endpoint in endpoints:
        for example in endpoint["examples"]:
            for field in ("started_at", "timing", "duration_ms"):
                example.pop(field)
    return endpoints


@pytest.mark.parametrize(
    ("command", "redact"), [("sniffier", True), ("endpointer", True), ("sniffy", False)]
)
def test_cli_and_library_match(
    local_site: str,
    tmp_path: Path,
    command: str,
    redact: bool,
) -> None:
    result = Endpointer(redact=redact).capture(local_site, wait=0.1)
    process = subprocess.run(
        [
            str(Path(sys.executable).with_name(command)),
            "scan",
            local_site,
            "--headless",
            "--wait",
            "0.1",
            "-o",
            str(tmp_path),
            *([] if redact else ["--no-redact"]),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert process.returncode == 0, process.stderr
    sdk = [e.model_dump(mode="json") for e in result.endpoints]
    cli = json.loads((tmp_path / "endpoints.json").read_text())
    assert comparable(sdk) == comparable(cli)
    library_output = tmp_path / "library"
    result.save(library_output)
    assert (tmp_path / "urls.txt").read_text() == (library_output / "urls.txt").read_text()
    assert (tmp_path / "apis.json").read_text() == (library_output / "apis.json").read_text()
    assert f"1 API: {local_site} (" in process.stdout


def test_never_idle_is_bounded(local_site: str) -> None:
    result = Endpointer().capture(local_site + "/poll", idle_timeout=0.3, wait=0.1)
    assert any("idle timed out" in w for w in result.warnings)
    assert any(e.path_template == "/api/tick" for e in result.endpoints)


def test_navigation_timeout_returns_partial_result(local_site: str) -> None:
    result = Endpointer(resource_types=["document", "fetch"]).capture(
        local_site + "/slow",
        timeout=0.05,
        idle_timeout=1,
        wait=0.1,
    )
    assert any("Navigation timed out" in w for w in result.warnings)
    assert result.raw


def test_page_closing_during_initial_wait_preserves_traffic(
    local_site: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from playwright.sync_api import Request

    from sniffier.capture import NetworkRecorder

    original = NetworkRecorder.on_finished

    def close_after_response(self: NetworkRecorder, request: Request) -> None:
        original(self, request)
        if request.url.endswith("/api/tick"):
            request.frame.page.close()

    monkeypatch.setattr(NetworkRecorder, "on_finished", close_after_response)
    result = Endpointer().capture(local_site + "/poll", wait=1)
    assert any(e.path_template == "/api/tick" for e in result.endpoints)
    assert any("Page closed" in w for w in result.warnings)


def test_interactive_event_pump_captures_manual_navigation(local_site: str) -> None:
    # Exercise the same interactive loop in a headless test browser.
    from sniffier.capture import NetworkRecorder
    from sniffier.filters import CaptureFilter

    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context()
        recorder = NetworkRecorder(CaptureFilter(), 1024)
        recorder.attach(context)
        page = context.new_page()
        page.goto(local_site + "/poll")
        polls = 0

        def stop() -> bool:
            nonlocal polls
            polls += 1
            return polls > 5

        Monitor._browse(context, stop)
        assert any("/api/tick" in r.url for r in recorder.finish())
        browser.close()


def test_enter_wait_keeps_capturing(local_site: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from sniffier.capture import NetworkRecorder
    from sniffier.filters import CaptureFilter

    def enter(prompt: str) -> str:
        threading.Event().wait(0.4)
        return ""

    monkeypatch.setattr("builtins.input", enter)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context()
        recorder = NetworkRecorder(CaptureFilter(), 1024)
        recorder.attach(context)
        context.new_page().goto(local_site + "/poll")
        Monitor._browse(context, None)
        assert any("/api/tick" in r.url for r in recorder.finish())
        browser.close()


def test_unfinished_stream_retains_metadata(local_site: str) -> None:
    from sniffier.capture import NetworkRecorder
    from sniffier.filters import CaptureFilter

    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context()
        recorder = NetworkRecorder(CaptureFilter(), 1024)
        recorder.attach(context)
        page = context.new_page()
        page.goto(local_site + "/poll")
        page.evaluate("fetch('/stream')")
        stream = next(r for r in recorder.finish() if r.url.endswith("/stream"))
        assert stream.status == 200
        assert stream.response_body is None
        assert stream.error and "in flight" in stream.error
        browser.close()


def test_startup_error_is_sanitized(monkeypatch: pytest.MonkeyPatch, local_site: str) -> None:
    from playwright.sync_api import Error

    def fail() -> None:
        raise Error("Failure including secret: https://example.com/?token=private")

    monkeypatch.setattr("sniffier.monitor.sync_playwright", fail)
    with pytest.raises(CaptureError, match="starting Playwright") as caught:
        Endpointer().capture(local_site)
    assert "private" not in str(caught.value)


def test_cli_invalid_arguments() -> None:
    from typer.testing import CliRunner

    from sniffier.cli import app

    runner = CliRunner()
    assert runner.invoke(app, ["scan", "not-a-url"]).exit_code == 1
    assert (
        runner.invoke(app, ["scan", "http://localhost", "--interactive", "--headless"]).exit_code
        == 2
    )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"wait": -1},
        {"wait": math.nan},
        {"timeout": 0},
        {"idle_timeout": math.inf},
        {"drain_timeout": -1},
        {"drain_timeout": math.nan},
        {"drain_timeout": math.inf},
    ],
)
def test_invalid_waits(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        Endpointer().capture("https://example.com", **kwargs)


def test_body_decoder() -> None:
    assert decode_body(b"not json", "text/plain", 3) == ("not", True)
    assert decode_body(b"\xff", "application/octet-stream", 3) == ("\ufffd", False)
    assert decode_body(None, "", 3) == (None, False)
    assert decode_body(b"key=a&key=b", "application/x-www-form-urlencoded", 100) == (
        {"key": ["a", "b"]},
        False,
    )
