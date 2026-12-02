"""Playwright network listeners. One record per request, including failures."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import BrowserContext, Error, Request, Response

from .filters import CaptureFilter
from .models import RawRequest


def decode_body(body: bytes | None, content_type: str, limit: int) -> tuple[Any, bool]:
    if body is None:
        return None, False
    truncated = len(body) > limit
    text = body[:limit].decode("utf-8", errors="replace")
    if not truncated:
        media_type = content_type.partition(";")[0].strip().lower()
        if media_type == "application/x-www-form-urlencoded":
            return parse_qs(text, keep_blank_values=True), False
        if media_type.endswith(("/json", "+json")) or text.lstrip().startswith(("{", "[")):
            try:
                return json.loads(text), False
            except (ValueError, RecursionError):
                pass
    return text, truncated


class NetworkRecorder:
    def __init__(self, filters: CaptureFilter, max_body_bytes: int) -> None:
        self.filters = filters
        self.max_body_bytes = max_body_bytes
        self.records: dict[Request, RawRequest] = {}
        self.completed: set[Request] = set()
        self.active = True

    def attach(self, context: BrowserContext) -> None:
        # Context listeners also capture popups and newly opened pages.
        context.on("request", self.on_request)
        context.on("response", self.on_response)
        context.on("requestfinished", self.on_finished)
        context.on("requestfailed", self.on_failed)

    def on_request(self, request: Request) -> None:
        if not self.active or not self.filters.allows(request.url, request.resource_type):
            return
        record = RawRequest(
            method=request.method,
            url=request.url,
            resource_type=request.resource_type,
            query_params=parse_qs(urlsplit(request.url).query, keep_blank_values=True),
        )
        self.records[request] = record
        try:
            # Full headers may wait for network metadata until the browser closes.
            # The event's cached headers and body are available immediately.
            record.request_headers = dict(request.headers)
            record.request_body, record.request_body_truncated = decode_body(
                request.post_data_buffer,
                record.request_headers.get("content-type", ""),
                self.max_body_bytes,
            )
        except Error:
            record.error = "Request metadata was unavailable."

    def on_response(self, response: Response) -> None:
        record = self.records.get(response.request)
        if record is None or not self.active:
            return
        record.status = response.status
        try:
            record.response_headers = dict(response.headers)
        except Error:
            record.error = "Response headers were unavailable."

    def _timing(self, request: Request, record: RawRequest) -> None:
        try:
            record.timing = {
                key: float(value)
                for key, value in request.timing.items()
                if isinstance(value, (int, float))
            }
            end = record.timing.get("responseEnd", -1)
            if end >= 0:
                record.duration_ms = end
        except Error:
            pass

    def on_finished(self, request: Request) -> None:
        record = self.records.get(request)
        if record is None or not self.active:
            return
        self.completed.add(request)
        self._timing(request, record)
        # Enrich only completed requests, after their network metadata is available.
        try:
            record.request_headers = request.all_headers()
        except Error:
            record.error = "Full request headers were unavailable; retained initial headers."
        try:
            response = request.response()
            if response is not None:
                try:
                    record.response_headers = response.all_headers()
                except Error:
                    record.error = (
                        "Full response headers were unavailable; retained initial headers."
                    )
                record.response_body, record.response_body_truncated = decode_body(
                    response.body(),
                    record.response_headers.get("content-type", ""),
                    self.max_body_bytes,
                )
        except Error:
            record.error = "Response body was unavailable."

    def on_failed(self, request: Request) -> None:
        record = self.records.get(request)
        if record is not None and self.active:
            self.completed.add(request)
            self._timing(request, record)
            record.error = request.failure or "Request failed."

    def finish(self) -> list[RawRequest]:
        self.active = False
        for request, record in self.records.items():
            self._timing(request, record)
            if request not in self.completed:
                pending = "Request was still in flight when capture stopped."
                record.error = f"{record.error} {pending}" if record.error else pending
        return list(self.records.values())
