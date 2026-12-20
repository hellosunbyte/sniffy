"""Recognise framework page loads, which use fetch but are not API calls."""

from __future__ import annotations

from urllib.parse import urlsplit

from .models import RawRequest


def is_page_data(request: RawRequest) -> bool:
    """Whether Next.js made this request to load or prefetch one of the site's own pages.

    The App Router sends an ``RSC: 1`` header and an ``_rsc`` query parameter; the Pages
    Router reads ``/_next/data/<build>/<page>.json``. Only GET counts: server actions are
    POST requests to page URLs and do run backend code.
    """
    if request.method.upper() != "GET":
        return False
    parts = urlsplit(request.url)
    return (
        any(k.lower() == "rsc" and v == "1" for k, v in request.request_headers.items())
        or "_rsc" in request.query_params
        or ("/_next/data/" in parts.path and parts.path.endswith(".json"))
    )
