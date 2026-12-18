"""Phase 1 JSON and Markdown writers."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel

from .models import Api, Endpoint, ScanResult


def _cell(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "&#124;")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def _api_tables(apis: list[Api]) -> list[str]:
    lines: list[str] = []
    for api in apis:
        kind = f"; tracker: {api.tracker}" if api.tracker else ""
        lines.extend(
            [
                "",
                f"### {_cell(api.origin)}",
                "",
                f"Requests: {api.request_count}; endpoints: {len(api.endpoints)}{_cell(kind)}.",
                "",
                "| Method | Path template | Params | Status codes | Count | Tracker |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for endpoint in api.endpoints:
            values = [
                endpoint.method,
                endpoint.path_template,
                ", ".join(endpoint.query_params),
                ", ".join(map(str, endpoint.status_codes)) or "Not captured",
                str(endpoint.count),
                endpoint.tracker or "",
            ]
            lines.append("| " + " | ".join(map(_cell, values)) + " |")
    return lines


def _apis_markdown(apis: list[Api]) -> list[str]:
    """First-party/real APIs first; origins whose every request is a tracker after them."""
    real = [api for api in apis if not api.tracker]
    trackers = [api for api in apis if api.tracker]
    lines = ["", "## APIs", "", f"APIs (origins): {len(real)}.", *_api_tables(real)]
    if trackers:
        lines.extend(
            [
                "",
                "## Trackers and analytics",
                "",
                f"Tracker hosts (origins): {len(trackers)}. These requests were labelled as "
                "analytics, advertising, telemetry or error reporting, not site APIs.",
                *_api_tables(trackers),
            ]
        )
    return lines


def apis_line(apis: list[Api]) -> str | None:
    """One line naming the APIs and, separately, the tracker hosts; None if there are none."""
    if not apis:
        return None
    real = [api for api in apis if not api.tracker]
    trackers = [api for api in apis if api.tracker]
    shown = ", ".join(f"{api.origin} ({len(api.endpoints)} endpoints)" for api in real[:5])
    more = f", and {len(real) - 5} more" if len(real) > 5 else ""
    line = f"{len(real)} {'API' if len(real) == 1 else 'APIs'}" + (
        f": {shown}{more}" if real else ""
    )
    if trackers:
        hosts = ", ".join(api.origin for api in trackers[:5])
        hosts += f", and {len(trackers) - 5} more" if len(trackers) > 5 else ""
        label = "tracker host" if len(trackers) == 1 else "tracker hosts"
        line += f"; {len(trackers)} {label}: {hosts}"
    return line + " (see apis.json)"


def summary_markdown(result: ScanResult) -> str:
    lines = [
        "# Sniffier endpoint summary",
        "",
        f"Source: {_cell(result.url)}",
        "",
        *(
            [f"Pages crawled: {len(result.pages)} (listed in pages.txt).", ""]
            if result.pages
            else []
        ),
        *(
            [
                f"**Blocked by bot protection: {_cell(result.blocked)}.** "
                "The endpoint list below is likely incomplete.",
                "",
            ]
            if result.blocked
            else []
        ),
        f"Recorded requests: {len(result.raw)}; endpoint groups: {len(result.endpoints)}.",
        "",
        f"Requests without a captured status: {sum(r.status is None for r in result.raw)}; "
        f"requests with capture issues: {sum(bool(r.error) for r in result.raw)}; "
        f"truncated response bodies: {sum(r.response_body_truncated for r in result.raw)}.",
        "",
        f"{sum(bool(r.tracker) for r in result.raw)} tracker requests labelled "
        "(analytics, advertising, telemetry, error reporting or custom).",
        "",
        "| Method | Origins | Path template | Params | Status codes | Count | Tracker |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for endpoint in result.endpoints:
        values = [
            endpoint.method,
            ", ".join(endpoint.origins),
            endpoint.path_template,
            ", ".join(endpoint.query_params),
            ", ".join(map(str, endpoint.status_codes)) or "Not captured",
            str(endpoint.count),
            endpoint.tracker or "",
        ]
        lines.append("| " + " | ".join(map(_cell, values)) + " |")
    lines.extend(_apis_markdown(result.apis))
    issues = [request for request in result.raw if request.error]
    if issues:
        lines.extend(["", "## Capture issues", ""])
        lines.extend(
            f"- {_cell(request.method)} {_cell(request.url)}: {_cell(request.error or '')}"
            for request in issues
        )
    if result.warnings:
        lines.extend(["", "## Warnings", ""] + [f"- {_cell(w)}" for w in result.warnings])
    return "\n".join(lines) + "\n"


def endpoint_urls(endpoints: list[Endpoint]) -> list[str]:
    """Unique full endpoint URLs, without query values, methods, or payloads."""
    urls = {
        (
            origin.rstrip("/")
            + (
                endpoint.path_template
                if endpoint.path_template.startswith("/")
                else "/" + endpoint.path_template
            )
        )
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        for endpoint in endpoints
        for origin in endpoint.origins
    }
    return sorted(urls)


def save_result(result: ScanResult, directory: str | Path) -> None:
    destination = Path(directory)
    destination.mkdir(parents=True, exist_ok=True)
    outputs: tuple[tuple[str, Sequence[BaseModel]], ...] = (
        ("endpoints", result.endpoints),
        ("apis", result.apis),
        ("raw", result.raw),
    )
    for name, records in outputs:
        data = [record.model_dump(mode="json") for record in records]
        (destination / f"{name}.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    (destination / "summary.md").write_text(summary_markdown(result), encoding="utf-8")
    urls = endpoint_urls(result.endpoints)
    (destination / "urls.txt").write_text(
        "\n".join(urls) + ("\n" if urls else ""),
        encoding="utf-8",
    )
    pages = destination / "pages.txt"
    if result.pages:
        lines = (page.replace("\r", "%0D").replace("\n", "%0A") for page in result.pages)
        pages.write_text("\n".join(lines) + "\n", encoding="utf-8")
    else:
        pages.unlink(missing_ok=True)  # not left over from an earlier crawl
