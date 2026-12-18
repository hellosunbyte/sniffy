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


def _apis_markdown(apis: list[Api]) -> list[str]:
    lines = ["", "## APIs", "", f"APIs (origins): {len(apis)}."]
    for api in apis:
        lines.extend(
            [
                "",
                f"### {_cell(api.origin)}",
                "",
                f"Requests: {api.request_count}; endpoints: {len(api.endpoints)}.",
                "",
                "| Method | Path template | Params | Status codes | Count |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for endpoint in api.endpoints:
            values = [
                endpoint.method,
                endpoint.path_template,
                ", ".join(endpoint.query_params),
                ", ".join(map(str, endpoint.status_codes)) or "Not captured",
                str(endpoint.count),
            ]
            lines.append("| " + " | ".join(map(_cell, values)) + " |")
    return lines


def summary_markdown(result: ScanResult) -> str:
    lines = [
        "# Sniffier endpoint summary",
        "",
        f"Source: {_cell(result.url)}",
        "",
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
        "| Method | Origins | Path template | Params | Status codes | Count |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for endpoint in result.endpoints:
        values = [
            endpoint.method,
            ", ".join(endpoint.origins),
            endpoint.path_template,
            ", ".join(endpoint.query_params),
            ", ".join(map(str, endpoint.status_codes)) or "Not captured",
            str(endpoint.count),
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
