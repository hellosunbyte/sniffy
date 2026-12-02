"""Best-effort secret masking before data reaches public results or disk."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from .models import RawRequest

MASK = "[REDACTED]"
_KEY = re.compile(
    r"authorization|cookie|password|passwd|secret|token|api[-_]?key|"
    r"access[-_]?key|session|credential|signature|^key$|^auth$",
    re.I,
)
_TOKEN = re.compile(
    r"\b(?:Bearer|Basic)\s+[^\s,;\"'<>]+|"
    r"(?<![A-Za-z0-9_-])(?:"
    r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|"
    r"(?:sk|pk)[-_][A-Za-z0-9_-]{16,}|[a-f0-9]{32,}|"
    r"(?=[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-]))(?=[A-Za-z0-9_-]*[A-Za-z])"
    r"(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]+)(?![A-Za-z0-9_-])",
    re.I,
)
_ASSIGNMENT = re.compile(
    r"(?<![\w-])([\"']?(?:[\w-]*(?:token|secret|password|api[-_]?key|authorization|cookie)"
    r"[\w-]*|key)[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s&;,}]+)",
    re.I,
)
_URL = re.compile(r"https?://[^\s\"'<>]+")
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)


def redact_url(url: str, *, _depth: int = 0) -> str:
    if _depth >= 8:
        return MASK
    try:
        parts = urlsplit(url)
    except ValueError:
        return MASK
    # Strip userinfo; preserve bracketed IPv6 and explicit ports.
    netloc = parts.netloc.rsplit("@", 1)[-1]
    query = urlencode(
        [
            (key, MASK if _KEY.search(key) else _redact_string(value, _depth + 1))
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
        ]
    )
    path = "/".join(
        MASK if redact_text(unquote(segment)) != unquote(segment) else segment
        for segment in parts.path.split("/")
    )
    return urlunsplit((parts.scheme, netloc, path, query, ""))


def redact_text(value: str) -> str:
    value = _TOKEN.sub(lambda m: m[0] if _UUID.fullmatch(m[0]) else MASK, value)
    return _ASSIGNMENT.sub(lambda m: m[1] + MASK, value)


def _redact_string(value: str, depth: int) -> str:
    value = _URL.sub(lambda m: redact_url(m[0], _depth=depth), value)
    return redact_text(value)


def redact_value(value: Any, key: str = "") -> Any:
    if _KEY.search(key):
        return MASK
    if isinstance(value, dict):
        return {k: redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return _redact_string(value, 0)
    return value


def redact_request(request: RawRequest) -> RawRequest:
    data = request.model_dump()
    for field in ("request_headers", "response_headers", "request_body", "response_body", "error"):
        data[field] = redact_value(data[field])
    # A partial structured value may contain a secret with its key cut off.
    for side in ("request", "response"):
        if data[f"{side}_body_truncated"]:
            data[f"{side}_body"] = MASK
    data["url"] = redact_url(request.url)
    data["query_params"] = {
        key: [MASK if _KEY.search(key) else redact_value(v) for v in values]
        for key, values in request.query_params.items()
    }
    return RawRequest.model_validate(data)
