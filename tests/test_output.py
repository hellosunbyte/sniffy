"""Plain URL export must be small, deduplicated, and preserve endpoint origins."""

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
