"""Browser visibility and manual browsing can be selected independently."""

from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from sniffier import Endpointer
from sniffier.cli import app
from sniffier.monitor import _Attempt


@pytest.mark.parametrize(
    ("options", "headless", "browse"),
    [
        ({}, True, False),
        ({"headless": False}, False, True),
        ({"headless": False, "interactive": False}, False, False),
        ({"headless": True, "interactive": False}, True, False),
        ({"headless": False, "interactive": True}, False, True),
    ],
)
def test_sdk_browser_modes(
    monkeypatch: pytest.MonkeyPatch,
    options: dict[str, bool],
    headless: bool,
    browse: bool,
) -> None:
    attempt = Mock(return_value=_Attempt([], [], None))
    monkeypatch.setattr(Endpointer, "_attempt", attempt)
    Endpointer().capture("https://example.com", **options)
    assert attempt.call_args.kwargs["headless"] is headless
    assert attempt.call_args.kwargs["browse"] is browse


def test_sdk_rejects_headless_interactive_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    attempt = Mock()
    monkeypatch.setattr(Endpointer, "_attempt", attempt)
    with pytest.raises(ValueError, match="requires headless=False"):
        Endpointer().capture("https://example.com", interactive=True)
    attempt.assert_not_called()


@pytest.mark.parametrize(
    ("flags", "headless", "browse"),
    [
        ([], True, False),
        (["--headless"], True, False),
        (["--headed"], False, False),
        (["--interactive"], False, True),
    ],
)
def test_cli_browser_modes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    flags: list[str],
    headless: bool,
    browse: bool,
) -> None:
    calls: list[dict[str, Any]] = []
    profile = tmp_path / "profile"

    def attempt(self: Endpointer, url: str, **kwargs: Any) -> _Attempt:
        assert self.channel == "chrome"
        assert self.profile == profile
        calls.append(kwargs)
        return _Attempt([], [], None)

    monkeypatch.setattr(Endpointer, "_attempt", attempt)
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "https://example.com",
            "--channel",
            "chrome",
            "--profile",
            str(profile),
            "-o",
            str(tmp_path),
            *flags,
        ],
    )
    assert result.exit_code == 0, result.output
    assert len(calls) == 1
    assert calls[0]["headless"] is headless
    assert calls[0]["browse"] is browse
    assert (tmp_path / "raw.json").read_text().strip() == "[]"


@pytest.mark.parametrize(
    "flags",
    [
        ["--headed", "--headless"],
        ["--headed", "--interactive"],
        ["--headless", "--interactive"],
    ],
)
def test_cli_rejects_conflicting_browser_modes(
    monkeypatch: pytest.MonkeyPatch, flags: list[str]
) -> None:
    attempt = Mock()
    monkeypatch.setattr(Endpointer, "_attempt", attempt)
    result = CliRunner().invoke(app, ["scan", "https://example.com", *flags])
    assert result.exit_code == 2
    assert "Choose only one" in result.output
    attempt.assert_not_called()
