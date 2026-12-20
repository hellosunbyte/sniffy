"""Framework page loads are kept but listed apart from real API calls."""

from __future__ import annotations

from pathlib import Path

import pytest

from sniffier import Endpointer, RawRequest, ScanResult
from sniffier.normalize import group_by_api, group_requests
from sniffier.output import apis_line, summary_markdown
from sniffier.pagedata import is_page_data

SITE = "https://example.com"


def load(path: str) -> RawRequest:
    return RawRequest(method="GET", url=SITE + path, page_data=True)


@pytest.mark.parametrize(
    ("request_", "expected"),
    [
        (RawRequest(method="GET", url=f"{SITE}/a", request_headers={"rsc": "1"}), True),
        (RawRequest(method="GET", url=f"{SITE}/a", request_headers={"RSC": "1"}), True),
        (RawRequest(method="GET", url=f"{SITE}/a", query_params={"_rsc": ["x"]}), True),
        (RawRequest(method="GET", url=f"{SITE}/_next/data/build/a.json"), True),
        (RawRequest(method="GET", url=f"{SITE}/api/users"), False),
        (RawRequest(method="GET", url=f"{SITE}/api/_next/users"), False),
        (RawRequest(method="POST", url=f"{SITE}/a", request_headers={"rsc": "1"}), False),
    ],
)
def test_page_data_detection(request_: RawRequest, expected: bool) -> None:
    assert is_page_data(request_) is expected


def test_group_is_page_data_only_when_every_request_is() -> None:
    raw = [load("/a"), load("/a"), load("/b"), RawRequest(method="GET", url=f"{SITE}/b")]
    expected = {"/a": True, "/b": False}
    assert {e.path_template: e.page_data for e in group_requests(raw)} == expected
    assert {e.path_template: e.page_data for e in group_by_api(raw)[0].endpoints} == expected


def test_summary_and_cli_line_list_page_loads_apart() -> None:
    raw = [
        load("/compare"),
        load("/learn"),
        RawRequest(method="GET", url=f"{SITE}/api/users"),
        RawRequest(method="GET", url="https://api.example.com/v1/tokens"),
    ]
    result = ScanResult(url=SITE, raw=raw, endpoints=group_requests(raw))
    assert apis_line(result.apis) == (
        "2 APIs: https://api.example.com (1 endpoints), https://example.com (1 endpoints); "
        "2 page loads (not APIs) (see apis.json)"
    )
    apis, pages = summary_markdown(result).split("## APIs", 1)[1].split("## Page loads", 1)
    assert "/api/users" in apis and "/v1/tokens" in apis
    assert "/compare" not in apis and "/learn" not in apis
    assert "/compare" in pages and "/learn" in pages


def test_origin_with_only_page_loads_is_not_an_api() -> None:
    line = apis_line(group_by_api([load("/compare")]))
    assert line == "0 APIs; 1 page load (not APIs) (see apis.json)"


def test_page_loads_do_not_hide_that_the_rest_of_an_origin_is_trackers() -> None:
    pixel = RawRequest(method="POST", url=f"{SITE}/g/collect", tracker="analytics")
    line = apis_line(group_by_api([load("/compare"), pixel]))
    assert line == (
        "0 APIs; 1 tracker host: https://example.com; 1 page load (not APIs) (see apis.json)"
    )


def test_capture_labels_page_loads_and_keeps_them(local_site: str, tmp_path: Path) -> None:
    result = Endpointer().capture(f"{local_site}/nextjs", wait=0.2)
    assert {e.path_template: e.page_data for e in result.endpoints} == {
        "/api/items": False,
        "/compare": True,
    }
    result.save(tmp_path)
    assert f"{local_site}/compare" in (tmp_path / "urls.txt").read_text()
