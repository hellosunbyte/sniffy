"""Conservative path heuristics and deterministic endpoint aggregation."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from .models import Api, ApiEndpoint, Endpoint, RawRequest

_IDENTIFIER = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}|"
    r"(?=[\w-]{32,}$)(?=.*[-_])[\w-]+)$"
)


def template_path(path: str) -> str:
    """Replace numeric IDs, UUIDs, hex hashes and long slug segments with {id}."""
    return "/".join(
        "{id}" if part == "[REDACTED]" or _IDENTIFIER.fullmatch(unquote(part)) else part
        for part in (path or "/").split("/")
    )


def _origin(scheme: str, netloc: str) -> str:
    return f"{scheme}://{netloc}"


def group_by_api(requests: list[RawRequest]) -> list[Api]:
    """Group requests per origin; each origin lists its own method + path-template endpoints.

    Counts, status codes and query parameter names are computed per origin, so an endpoint
    seen on two hosts appears under both APIs with that host's numbers only.
    """
    apis: dict[str, dict[tuple[str, str], ApiEndpoint]] = {}
    totals: dict[str, int] = {}
    for request in requests:
        parts = urlsplit(request.url)
        origin = _origin(parts.scheme, parts.netloc)
        path = template_path(parts.path)
        method = request.method.upper()
        endpoint = apis.setdefault(origin, {}).setdefault(
            (path, method), ApiEndpoint(method=method, path_template=path)
        )
        totals[origin] = totals.get(origin, 0) + 1
        endpoint.count += 1
        if request.status is not None and request.status not in endpoint.status_codes:
            endpoint.status_codes.append(request.status)
        for name in request.query_params:
            if name not in endpoint.query_params:
                endpoint.query_params.append(name)
    result = []
    for origin in sorted(apis):
        endpoints = [apis[origin][key] for key in sorted(apis[origin])]
        for endpoint in endpoints:
            endpoint.status_codes.sort()
            endpoint.query_params.sort()
        result.append(Api(origin=origin, request_count=totals[origin], endpoints=endpoints))
    return result


def group_requests(requests: list[RawRequest], max_examples: int = 3) -> list[Endpoint]:
    if not 1 <= max_examples <= 3:
        raise ValueError("max_examples must be between 1 and 3")
    groups: dict[tuple[str, str], Endpoint] = {}
    for request in requests:
        parts = urlsplit(request.url)
        key = (request.method.upper(), template_path(parts.path))
        endpoint = groups.setdefault(key, Endpoint(method=key[0], path_template=key[1]))
        endpoint.count += 1
        origin = _origin(parts.scheme, parts.netloc)
        if origin not in endpoint.origins:
            endpoint.origins.append(origin)
        if request.status is not None and request.status not in endpoint.status_codes:
            endpoint.status_codes.append(request.status)
        for name, values in request.query_params.items():
            seen = endpoint.query_params.setdefault(name, [])
            for value in values:
                if value not in seen and len(seen) < max_examples:
                    seen.append(value)
        if len(endpoint.examples) < max_examples:
            endpoint.examples.append(request.model_copy(deep=True))
    for endpoint in groups.values():
        endpoint.origins.sort()
        endpoint.status_codes.sort()
        endpoint.query_params = dict(sorted(endpoint.query_params.items()))
    return [groups[key] for key in sorted(groups)]
