"""Regression coverage for core PR review findings; no browser or internet needed."""

from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from playwright.sync_api import Error, Request
from typer.testing import CliRunner

from endpointer import CaptureError, Endpointer, RawRequest
from endpointer.capture import NetworkRecorder, decode_body
from endpointer.cli import app
from endpointer.filters import CaptureFilter
from endpointer.redact import MASK, redact_request, redact_url, redact_value


@pytest.mark.parametrize("outcome", ["finished", "failed", "pending"])
def test_completion_does_not_depend_on_timing(outcome: str) -> None:
    request = MagicMock(spec=Request)
    request.timing = {"responseEnd": -1}
    request.response.return_value = None
    request.failure = "net::ERR_FAILED"
    recorder = NetworkRecorder(CaptureFilter(), 1024)
    recorder.records[request] = RawRequest(method="GET", url="https://example.com/api")
    if outcome == "finished":
        recorder.on_finished(request)
    elif outcome == "failed":
        recorder.on_failed(request)
    (record,) = recorder.finish()
    assert record.duration_ms is None
    if outcome == "finished":
        assert record.error is None
    elif outcome == "pending":
        assert record.error and "in flight" in record.error
    else:
        assert record.error and "in flight" not in record.error


@pytest.mark.parametrize(
    ("body", "content_type", "expected"),
    [
        (b"null", "text/plain", "null"),
        (b"123", "TEXT/PLAIN; charset=UTF-8", "123"),
        (b"true", "text/plain", "true"),
        (b"null", "APPLICATION/JSON; charset=UTF-8", None),
        (b"123", "application/problem+json", 123),
        (b'{"ok": true}', "text/plain", {"ok": True}),
        (b"not json", "application/json", "not json"),
        (b"key=a&key=b", "APPLICATION/X-WWW-FORM-URLENCODED; charset=UTF-8", {"key": ["a", "b"]}),
    ],
)
def test_body_content_types(body: bytes, content_type: str, expected: object) -> None:
    assert decode_body(body, content_type, 1024) == (expected, False)


def test_nested_query_urls_strip_credentials_consistently() -> None:
    nested = "https://alice:private@example.com/path?token=short"
    outer = "https://example.com/?" + urlencode({"next": nested})
    record = RawRequest(method="GET", url=outer, query_params={"next": [nested]})
    safe = redact_request(record)
    query = parse_qs(urlsplit(safe.url).query)
    assert query == safe.query_params
    assert "alice" not in query["next"][0] and "private" not in query["next"][0]
    assert parse_qs(urlsplit(query["next"][0]).query)["token"] == [MASK]
    assert record.url == outer


def test_nested_url_redaction_has_bounded_depth() -> None:
    value = "https://alice:private@example.com/"
    for _ in range(12):
        value = "https://example.com/?" + urlencode({"next": value})
    safe = redact_url(value)
    for _ in range(8):
        safe = parse_qs(urlsplit(safe).query)["next"][0]
    assert safe == MASK


def test_uuid_identifiers_survive_but_secret_fields_are_masked() -> None:
    identifier = "550e8400-e29b-41d4-a716-446655440000"
    assert redact_url(f"https://example.com/users/{identifier}?id={identifier}") == (
        f"https://example.com/users/{identifier}?id={identifier}"
    )
    assert redact_value({"id": identifier, "token": identifier}) == {
        "id": identifier,
        "token": MASK,
    }
    assert redact_value("Bearer " + identifier) == MASK


@pytest.mark.parametrize("stage", ["launch", "runtime", "asyncio"])
def test_capture_errors_distinguish_failures(stage: str, monkeypatch: pytest.MonkeyPatch) -> None:
    manager = MagicMock()
    playwright = manager.__enter__.return_value
    failure = Error("A browser failure with https://alice:private@example.com/?token=short")
    if stage == "asyncio":
        manager.__enter__.side_effect = Error("Playwright Sync API inside the asyncio loop")
    elif stage == "launch":
        playwright.chromium.launch.side_effect = failure
    else:
        playwright.chromium.launch.return_value.new_context.side_effect = failure
    monkeypatch.setattr("endpointer.monitor.sync_playwright", lambda: manager)
    with pytest.raises(CaptureError) as caught:
        Endpointer().capture("https://example.com")
    message = str(caught.value)
    assert "private" not in message and "short" not in message
    if stage == "launch":
        assert "playwright install chromium" in message
    elif stage == "asyncio":
        assert "asyncio.to_thread" in message
    else:
        assert "capturing traffic" in message
        assert "playwright install chromium" not in message


def test_scan_is_a_subcommand() -> None:
    result = CliRunner().invoke(app, ["scan", "not-a-url"])
    assert result.exit_code == 1
    assert "absolute HTTP or HTTPS URL" in result.stderr
