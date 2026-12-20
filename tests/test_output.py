"""Plain URL export must be small, deduplicated, and preserve endpoint origins."""

import json
from pathlib import Path

from sniffier import Endpoint, RawRequest, ScanResult
from sniffier.normalize import group_requests
from sniffier.output import endpoint_urls
from sniffier.redact import redact_request


def test_plain_urls_have_only_origins_and_endpoint_paths(tmp_path: Path) -> None:
    records = [
        RawRequest(method="GET", url="https://api.example.com/users/1?token=private"),
        RawRequest(method="GET", url="https://api.example.com/users/2?page=2"),
        RawRequest(method="POST", url="https://api.example.com/users/3"),
        RawRequest(method="GET", url="https://other.example.com/users/4"),
    ]
    safe = [redact_request(record) for record in records]
    result = ScanResult(url="https://example.com", raw=safe, endpoints=group_requests(safe))
    result.save(tmp_path)
    text = (tmp_path / "urls.txt").read_text()
    assert text == ("https://api.example.com/users/{id}\nhttps://other.example.com/users/{id}\n")
    assert "private" not in text
    assert "?" not in text and "GET" not in text and "POST" not in text
    result.save(tmp_path)
    assert (tmp_path / "urls.txt").read_text() == text


def test_empty_scan_writes_an_empty_url_list(tmp_path: Path) -> None:
    ScanResult(url="https://example.com").save(tmp_path)
    assert (tmp_path / "urls.txt").read_text() == ""


def test_url_export_preserves_slashes_and_keeps_one_url_per_line() -> None:
    assert endpoint_urls(
        [
            Endpoint(method="GET", origins=["https://example.com"], path_template="//api"),
            Endpoint(method="GET", origins=["https://example.com"], path_template="/a\nb"),
        ]
    ) == ["https://example.com//api", "https://example.com/a%0Ab"]


def test_apis_json_and_summary_section(tmp_path: Path) -> None:
    records = [
        RawRequest(
            method="GET",
            url="https://api.example.com/users/1?token=private",
            query_params={"token": ["private"]},
            status=200,
        ),
        RawRequest(method="POST", url="https://api.example.com/users/2", status=201),
        RawRequest(method="GET", url="https://cdn.example.com/users/3", status=304),
    ]
    safe = [redact_request(record) for record in records]
    result = ScanResult(url="https://example.com", raw=safe, endpoints=group_requests(safe))
    result.save(tmp_path)
    apis = json.loads((tmp_path / "apis.json").read_text())
    assert apis == [
        {
            "origin": "https://api.example.com",
            "request_count": 2,
            "endpoints": [
                {
                    "method": "GET",
                    "path_template": "/users/{id}",
                    "query_params": ["token"],
                    "status_codes": [200],
                    "count": 1,
                    "tracker": None,
                    "page_data": False,
                },
                {
                    "method": "POST",
                    "path_template": "/users/{id}",
                    "query_params": [],
                    "status_codes": [201],
                    "count": 1,
                    "tracker": None,
                    "page_data": False,
                },
            ],
            "tracker": None,
        },
        {
            "origin": "https://cdn.example.com",
            "request_count": 1,
            "endpoints": [
                {
                    "method": "GET",
                    "path_template": "/users/{id}",
                    "query_params": [],
                    "status_codes": [304],
                    "count": 1,
                    "tracker": None,
                    "page_data": False,
                }
            ],
            "tracker": None,
        },
    ]
    assert "private" not in (tmp_path / "apis.json").read_text()
    summary = (tmp_path / "summary.md").read_text()
    assert "| Method | Origins | Path template |" in summary
    section = summary.split("## APIs", 1)[1]
    assert "### https://api.example.com\n" in section
    assert "### https://cdn.example.com\n" in section
    assert "| POST | /users/{id} |  | 201 | 1 |" in section
    assert section.index("api.example.com") < section.index("cdn.example.com")


def test_empty_scan_writes_empty_apis(tmp_path: Path) -> None:
    ScanResult(url="https://example.com").save(tmp_path)
    assert json.loads((tmp_path / "apis.json").read_text()) == []
    assert "APIs (origins): 0." in (tmp_path / "summary.md").read_text()
