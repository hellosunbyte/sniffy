"""Phase 1 JSON and Markdown writers."""

from __future__ import annotations

import json
from pathlib import Path

from .models import ScanResult


def _cell(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "&#124;")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def summary_markdown(result: ScanResult) -> str:
    lines = [
        "# Sniffier endpoint summary",
        "",
        f"Source: {_cell(result.url)}",
        "",
        f"Recorded requests: {len(result.raw)}; endpoint groups: {len(result.endpoints)}.",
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


def save_result(result: ScanResult, directory: str | Path) -> None:
    destination = Path(directory)
    destination.mkdir(parents=True, exist_ok=True)
    for name, records in (("endpoints", result.endpoints), ("raw", result.raw)):
        data = [record.model_dump(mode="json") for record in records]
        (destination / f"{name}.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    (destination / "summary.md").write_text(summary_markdown(result), encoding="utf-8")
