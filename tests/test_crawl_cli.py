"""The crawl command: SDK parity, option mapping, and exit codes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from sniffier import Endpointer, ScanResult
from sniffier.cli import BLOCKED_EXIT_CODE, app

SITE = "https://example.com"


def test_cli_and_sdk_crawl_match(local_site: str, tmp_path: Path) -> None:
    options = {"max_pages": 3, "delay": 0, "wait": 0}
    sdk = Endpointer().crawl(local_site + "/crawl/", **options)
    cli = CliRunner().invoke(
        app,
        [
            "crawl",
            local_site + "/crawl/",
            "--headless",
            "--max-pages",
            "3",
            "--delay",
            "0",
            "--wait",
            "0",
            "-o",
            str(tmp_path),
        ],
    )
    assert cli.exit_code == 0, cli.output
    assert "across 3 pages" in cli.stdout
    saved = json.loads((tmp_path / "endpoints.json").read_text())
    assert {(e["method"], e["path_template"]) for e in saved} == {
        (e.method, e.path_template) for e in sdk.endpoints
    }
    assert (tmp_path / "pages.txt").read_text().splitlines() == sdk.pages


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ([], {"headless": True, "interactive": False}),
        (["--headed"], {"headless": False, "interactive": False}),
        (["--interactive"], {"headless": False, "interactive": True}),
        (
            ["--max-pages", "7", "--max-depth", "0", "--delay", "0.5"],
            {"max_pages": 7, "max_depth": 0, "delay": 0.5},
        ),
        (
            ["--no-follow", "--all-domains", "--no-scroll", "--max-scrolls", "4"],
            {"follow": False, "same_domain": False, "scroll": False, "max_scrolls": 4},
        ),
    ],
)
def test_cli_crawl_options(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, flags: list[str], expected: dict[str, Any]
) -> None:
    calls: list[tuple[Any, dict[str, Any]]] = []

    def crawl(self: Endpointer, urls: Any, **kwargs: Any) -> ScanResult:
        calls.append((urls, kwargs))
        return ScanResult(url=urls[0], pages=list(urls))

    monkeypatch.setattr(Endpointer, "crawl", crawl)
    result = CliRunner().invoke(app, ["crawl", SITE, SITE + "/two", "-o", str(tmp_path), *flags])
    assert result.exit_code == 0, result.output
    urls, kwargs = calls[0]
    assert urls == [SITE, SITE + "/two"]
    assert {key: kwargs[key] for key in expected} == expected
    defaults = {"max_pages": 20, "max_depth": 2, "delay": 2.0, "wait": 2}
    assert all(kwargs[key] == value for key, value in defaults.items() if key not in expected)


def test_cli_crawl_errors_and_blocked_exit(local_site: str, tmp_path: Path) -> None:
    runner = CliRunner()
    assert runner.invoke(app, ["crawl", "not-a-url"]).exit_code == 1
    assert runner.invoke(app, ["crawl", SITE, "--headed", "--headless"]).exit_code == 2
    assert runner.invoke(app, ["crawl", SITE, "--max-pages", "0"]).exit_code == 2
    blocked = runner.invoke(
        app,
        [
            "crawl",
            local_site + "/challenge",
            "--wait",
            "0",
            "--challenge-timeout",
            "0.2",
            "-o",
            str(tmp_path),
        ],
    )
    assert blocked.exit_code == BLOCKED_EXIT_CODE, blocked.output
    assert "Blocked by bot protection" in blocked.stderr
