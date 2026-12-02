from endpointer.filters import CaptureFilter


def test_defaults() -> None:
    filters = CaptureFilter()
    assert filters.allows("https://example.com/api", "xhr")
    assert filters.allows("https://example.com/api", "fetch")
    assert not filters.allows("https://example.com/image", "image")
    assert not filters.allows("data:text/plain,hi", "fetch")


def test_domains_use_hostname_boundaries() -> None:
    filters = CaptureFilter(domains=["EXAMPLE.com"], exclude_domains=["track.example.com"])
    assert filters.allows("https://api.example.com:8080/users", "fetch")
    assert not filters.allows("https://evil-example.com/users", "fetch")
    assert not filters.allows("https://example.com.attacker.com/users", "fetch")
    assert not filters.allows("https://track.example.com/users", "fetch")


def test_patterns_and_types() -> None:
    filters = CaptureFilter(include=["*/api/*"], exclude=["*/analytics/*"], resource_types=["*"])
    assert filters.allows("https://example.com/api/file", "document")
    assert not filters.allows("https://example.com/api/analytics/event", "fetch")
    assert not filters.allows("https://example.com/other", "fetch")
    assert not CaptureFilter(resource_types=[]).allows("https://example.com", "fetch")
