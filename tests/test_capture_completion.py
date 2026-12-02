"""Validate complete responses, bounded observation, and immutable results."""

from unittest.mock import MagicMock

import pytest
from playwright.sync_api import Request

from sniffier import Endpointer, RawRequest
from sniffier.capture import NetworkRecorder
from sniffier.filters import CaptureFilter


@pytest.mark.parametrize("path", ["/pending", "/pending-body"])
def test_default_final_wait_captures_late_headers_and_body(local_site: str, path: str) -> None:
    result = Endpointer().capture(local_site + path, idle_timeout=0.1, wait=0)
    (record,) = result.raw
    assert record.status == 200
    assert record.response_body == {"ok": True}
    assert record.error is None
    assert not any("remained incomplete" in warning for warning in result.warnings)


def test_final_wait_is_bounded_during_continuous_traffic(local_site: str) -> None:
    result = Endpointer().capture(
        local_site + "/busy",
        idle_timeout=0.1,
        wait=0,
        drain_timeout=0.2,
    )
    assert len(result.raw) > 1
    pending = [record for record in result.raw if record.status is None]
    assert pending
    assert all(record.error and "in flight" in record.error for record in pending)
    assert any("final 0.2-second wait" in warning for warning in result.warnings)


def test_unselected_requests_do_not_enter_final_wait(local_site: str) -> None:
    result = Endpointer(include=["*/not-requested/*"]).capture(
        local_site + "/pending",
        idle_timeout=0.1,
        wait=0,
    )
    assert not result.raw
    assert not any("remained incomplete" in warning for warning in result.warnings)


def test_failed_navigation_is_reported(local_site: str) -> None:
    result = Endpointer().capture(local_site + "/api/missing", wait=0)
    assert any("HTTP 404" in warning for warning in result.warnings)


def test_late_metadata_cannot_change_frozen_result() -> None:
    request = MagicMock(spec=Request)
    request.url = "https://example.com/api"
    request.method = "GET"
    request.resource_type = "fetch"
    request.headers = {"x-cached": "initial"}
    request.post_data_buffer = None
    request.timing = {"responseEnd": 100}
    recorder = NetworkRecorder(CaptureFilter(), 1024)
    recorder.on_request(request)
    frozen: list[RawRequest] = []

    def stop_while_headers_are_loading() -> dict[str, str]:
        assert request in recorder.pending
        frozen.extend(recorder.finish())
        return {"x-late": "must not appear"}

    request.all_headers.side_effect = stop_while_headers_are_loading
    recorder.on_finished(request)
    assert frozen[0].request_headers == {"x-cached": "initial"}
    assert frozen[0].error and "capture was still in progress" in frozen[0].error
    request.response.assert_not_called()
    recorder.records[request].request_headers["late mutation"] = "ignored"
    assert "late mutation" not in frozen[0].request_headers
