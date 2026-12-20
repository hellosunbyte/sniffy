"""Serializable, typed public capture models (all timing values are milliseconds)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RawRequest(Model):
    method: str
    url: str
    resource_type: str = "fetch"
    query_params: dict[str, list[str]] = Field(default_factory=dict)
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: Any = None
    status: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: Any = None
    timing: dict[str, float] = Field(default_factory=dict)
    duration_ms: float | None = None
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    request_body_truncated: bool = False
    response_body_truncated: bool = False
    error: str | None = None
    tracker: str | None = None
    """Tracker category (analytics, advertising, telemetry, error-reporting, custom) or None."""
    page_data: bool = False
    """A framework (Next.js) load of one of the site's own pages, not an API call."""


class Endpoint(Model):
    method: str
    path_template: str
    origins: list[str] = Field(default_factory=list)
    query_params: dict[str, list[str]] = Field(default_factory=dict)
    status_codes: list[int] = Field(default_factory=list)
    count: int = 0
    examples: list[RawRequest] = Field(default_factory=list)
    tracker: str | None = None
    """Set when every request in the group is labelled as a tracker."""
    page_data: bool = False
    """Set when every request in the group is a framework page load."""


class ApiEndpoint(Model):
    """One endpoint of a single API origin, with counts and statuses for that origin only."""

    method: str
    path_template: str
    query_params: list[str] = Field(default_factory=list)
    status_codes: list[int] = Field(default_factory=list)
    count: int = 0
    tracker: str | None = None
    page_data: bool = False


class Api(Model):
    """An API is one origin (scheme://host[:port]) and the endpoints called on it."""

    origin: str
    request_count: int = 0
    endpoints: list[ApiEndpoint] = Field(default_factory=list)
    tracker: str | None = None
    """Set when every request to this origin is labelled as a tracker."""


class ScanResult(Model):
    url: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    endpoints: list[Endpoint] = Field(default_factory=list)
    raw: list[RawRequest] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    blocked: str | None = None
    """Why the site refused the scan (for example a bot-protection challenge), if it did."""
    redacted: bool = True
    pages: list[str] = Field(default_factory=list)
    """Pages a crawl loaded, in visiting order; empty for a single-page capture."""

    @property
    def apis(self) -> list[Api]:
        """Endpoints grouped per API origin, computed from the (already redacted) raw records."""
        from .normalize import group_by_api

        return group_by_api(self.raw)

    def save(self, directory: str | Path) -> None:
        """Write endpoints.json, apis.json, raw.json, summary.md and urls.txt into a directory."""
        from .output import save_result

        save_result(self, directory)
