from endpointer import RawRequest
from endpointer.redact import MASK, redact_request, redact_url, redact_value


def test_recursive_secrets() -> None:
    data = {
        "Authorization": "Bearer secret",
        "Set-Cookie": "session=hello",
        "nested": [{"apiKey": "abc", "access_token": "def", "password": "ghi", "name": "Alice"}],
    }
    safe = redact_value(data)
    assert safe["Authorization"] == MASK
    assert safe["Set-Cookie"] == MASK
    assert safe["nested"][0] == {
        "apiKey": MASK,
        "access_token": MASK,
        "password": MASK,
        "name": "Alice",
    }
    assert data["Authorization"] == "Bearer secret"


def test_urls_bodies_and_token_values() -> None:
    record = RawRequest(
        method="POST",
        url="https://alice:secret@example.com/api?token=short&page=1#secret",
        query_params={"token": ["short"], "page": ["1"]},
        request_headers={"referer": "https://example.com/?api_key=short"},
        request_body="password=short&name=Alice",
        response_body={"opaque": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"},
    )
    safe = redact_request(record)
    assert "alice" not in safe.url and "secret" not in safe.url
    assert safe.query_params["token"] == [MASK]
    assert "short" not in safe.model_dump_json()
    assert safe.response_body["opaque"] == MASK
    assert record.request_body == "password=short&name=Alice"


def test_truncated_bodies_are_fully_masked() -> None:
    safe = redact_request(
        RawRequest(
            method="GET",
            url="https://example.com",
            response_body='{"token": "partial',
            response_body_truncated=True,
        )
    )
    assert safe.response_body == MASK


def test_url_retains_repeated_blank_query_values() -> None:
    assert redact_url("https://example.com/?q=&q=hello") == "https://example.com/?q=&q=hello"


def test_malformed_urls_in_bodies_do_not_break_redaction() -> None:
    assert redact_value({"message": "invalid URL https://[broken"}) == {
        "message": "invalid URL " + MASK
    }


def test_encoded_path_tokens_and_relative_urls() -> None:
    secret = "sk-abcdefghijklmnopqrstuv"
    encoded = "".join(f"%{ord(char):02x}" for char in secret)
    assert secret not in redact_url(f"https://example.com/{encoded}")
    assert encoded not in redact_url(f"https://example.com/{encoded}")
    assert "private" not in redact_value("/callback?token=private&ok=1")


def test_large_nonsecret_text_is_preserved() -> None:
    # Token and assignment detection must handle maximum-size non-JSON bodies.
    value = "x-" * (1024 * 512)
    assert redact_value(value) == value
