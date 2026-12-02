"""Capture must preserve pending requests without waiting for full headers."""

from pathlib import Path
from unittest.mock import MagicMock

from playwright.sync_api import Error, Request, Response

from sniffier import Endpointer, RawRequest
from sniffier.capture import NetworkRecorder
from sniffier.filters import CaptureFilter


def test_request_arrival_uses_available_metadata_without_waiting() -> None:
    request = MagicMock(spec=Request)
    request.url = "https://api.example.com/pending"
    request.method = "POST"
    request.resource_type = "fetch"
    request.headers = {"content-type": "application/json", "x-test": "available"}
    request.post_data_buffer = b'{"name":"Alice"}'
    request.all_headers.side_effect = AssertionError(
        "Full headers can wait until the browser closes"
    )
    recorder = NetworkRecorder(CaptureFilter(), 1024)
    recorder.on_request(request)
    record = recorder.records[request]
    assert record.request_headers["x-test"] == "available"
    assert record.request_body == {"name": "Alice"}
    request.all_headers.assert_not_called()


def test_metadata_enrichment_failure_keeps_available_headers_and_body() -> None:
    request = MagicMock(spec=Request)
    request.url = "https://api.example.com/resource"
    request.method = "POST"
    request.resource_type = "fetch"
    request.headers = {"content-type": "application/json", "x-test": "request"}
    request.post_data_buffer = b'{"name":"Alice"}'
    request.timing = {"responseEnd": 10}
    request.all_headers.side_effect = Error("Full request headers unavailable")
    response = MagicMock(spec=Response)
    response.request = request
    response.status = 200
    response.headers = {"content-type": "application/json", "x-test": "response"}
    response.all_headers.side_effect = Error("Full response headers unavailable")
    response.body.return_value = b'{"ok":true}'
    request.response.return_value = response
    recorder = NetworkRecorder(CaptureFilter(), 1024)
    recorder.on_request(request)
    recorder.on_response(response)
    response.all_headers.assert_not_called()
    recorder.on_finished(request)
    (record,) = recorder.finish()
    assert record.request_headers["x-test"] == "request"
    assert record.response_headers["x-test"] == "response"
    assert record.request_body == {"name": "Alice"}
    assert record.response_body == {"ok": True}
    assert record.status == 200
    assert record.error and "retained initial headers" in record.error
    assert "in flight" not in record.error


def test_metadata_issue_does_not_hide_pending_state() -> None:
    request = MagicMock(spec=Request)
    request.timing = {"responseEnd": -1}
    recorder = NetworkRecorder(CaptureFilter(), 1024)
    recorder.records[request] = RawRequest(
        method="GET",
        url="https://api.example.com/pending",
        error="Request body unavailable.",
    )
    (record,) = recorder.finish()
    assert record.error and "Request body unavailable." in record.error
    assert "in flight" in record.error


def test_pending_request_has_headers_and_an_explicit_incomplete_reason(local_site: str) -> None:
    result = Endpointer().capture(
        local_site + "/pending",
        idle_timeout=0.1,
        wait=0,
        drain_timeout=0,
    )
    (record,) = result.raw
    assert record.url.endswith("/api/delayed-headers")
    assert record.status is None
    assert record.request_headers
    assert record.error and "in flight" in record.error
    assert "metadata was unavailable" not in record.error


def test_waiting_for_response_preserves_full_headers_and_body(local_site: str) -> None:
    result = Endpointer(redact=False).capture(
        local_site + "/pending",
        idle_timeout=0.1,
        wait=1.2,
    )
    (record,) = result.raw
    assert record.status == 200
    assert record.response_body == {"ok": True}
    assert record.request_headers["cookie"] == "session=cookie-secret"
    assert record.response_headers["set-cookie"] == "session=cookie-secret; Path=/; HttpOnly"
    assert record.error is None


def test_summary_explains_missing_status_and_names_the_origin(
    local_site: str,
    tmp_path: Path,
) -> None:
    result = Endpointer().capture(
        local_site + "/pending",
        idle_timeout=0.1,
        wait=0,
        drain_timeout=0,
    )
    result.save(tmp_path)
    summary = (tmp_path / "summary.md").read_text()
    assert local_site in summary
    assert "Not captured" in summary
    assert "in flight" in summary
    assert "## Capture issues" in summary
