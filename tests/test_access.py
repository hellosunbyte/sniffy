"""Bot-protection detection, polite access, sessions, and allowlist headers."""

from __future__ import annotations

import json
import os
import stat
import sys
import uuid
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from sniffier import CaptureError, Endpointer
from sniffier.access import detect_block, parse_header, retry_delay, robots_allows, robots_url
from sniffier.cli import BLOCKED_EXIT_CODE, app
from sniffier.monitor import _Attempt


@pytest.mark.parametrize(
    ("status", "headers", "signals", "expected"),
    [
        (403, {"CF-Mitigated": "challenge"}, {}, "Cloudflare challenge"),
        (200, {}, {"title": "Just a moment..."}, "Cloudflare challenge"),
        (503, {}, {"markers": ["#challenge-running"]}, "Cloudflare challenge"),
        (
            403,
            {},
            {"sources": ["https://geo.captcha-delivery.com/captcha/?x=1"]},
            "DataDome challenge",
        ),
        (403, {}, {"markers": ["#px-captcha"]}, "PerimeterX (HUMAN) challenge"),
        (200, {}, {"text": "Request unsuccessful. Incapsula incident ID: 1"}, "Imperva challenge"),
        (
            403,
            {},
            {"title": "Access Denied", "text": "Reference #18.abc https://errors.edgesuite.net/x"},
            "Akamai block",
        ),
        (403, {}, {"markers": [".h-captcha"]}, "CAPTCHA challenge"),
        (429, {}, {}, "rate limited (HTTP 429)"),
        (200, {}, {"title": "Sign in", "markers": [".g-recaptcha"]}, None),
        (200, {}, {"title": "Shop", "text": "Welcome"}, None),
        (None, {}, {}, None),
    ],
)
def test_detect_block(
    status: int | None, headers: dict[str, str], signals: dict[str, Any], expected: str | None
) -> None:
    assert detect_block(status, headers, signals) == expected


def test_retry_delay() -> None:
    assert retry_delay({"Retry-After": "0"}, 0) == 0
    assert retry_delay({"retry-after": "5"}, 0) == 5
    assert retry_delay({"Retry-After": "100000"}, 0) == 30
    assert retry_delay({"Retry-After": "-4"}, 0) == 0
    assert retry_delay({"Retry-After": "nan"}, 0) == 30
    past = format_datetime(datetime.now(timezone.utc) - timedelta(minutes=5), usegmt=True)
    assert retry_delay({"Retry-After": past}, 0) == 0
    future = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=20), usegmt=True)
    assert 15 <= retry_delay({"Retry-After": future}, 0) <= 20
    assert retry_delay({}, 0) == 2
    assert retry_delay({"Retry-After": "soon"}, 1) == 4


def test_robots_helpers() -> None:
    assert (
        robots_url("https://user:pass@Example.com:8443/a?b=1")
        == "https://example.com:8443/robots.txt"
    )
    assert robots_url("http://[::1]:8080/x") == "http://[::1]:8080/robots.txt"
    rules = "User-agent: *\nDisallow: /private\n"
    assert robots_allows(rules, "https://example.com/public")
    assert not robots_allows(rules, "https://example.com/private/page")


def test_header_validation() -> None:
    assert parse_header("X-Allow:  token value ") == ("X-Allow", "token value")
    for value in ("NoColon", ": value", "Bad Name: v", "X-Test: a\r\nInjected: b"):
        with pytest.raises(ValueError):
            parse_header(value)
    with pytest.raises(ValueError, match="line breaks"):
        Endpointer(headers={"X-Test": "a\nb"})
    with pytest.raises(ValueError, match="profile or storage_state"):
        Endpointer(profile="p", storage_state="s.json")
    with pytest.raises(ValueError, match="retries"):
        Endpointer(retries=11)
    with pytest.raises(ValueError, match="does not exist"):
        Endpointer(storage_state="/nonexistent/state.json").capture("https://example.com")


def test_challenge_is_reported_as_blocked(local_site: str, tmp_path: Path) -> None:
    result = Endpointer().capture(local_site + "/challenge", challenge_timeout=0.3, wait=0)
    assert result.blocked == "Cloudflare challenge"
    assert "Blocked by bot protection: Cloudflare challenge." in result.warnings
    result.save(tmp_path)
    assert "Blocked by bot protection" in (tmp_path / "summary.md").read_text()


def test_self_clearing_challenge_is_awaited(local_site: str) -> None:
    result = Endpointer().capture(local_site + "/challenge-clears", challenge_timeout=10, wait=0.2)
    assert result.blocked is None
    assert any(e.path_template == "/api/users/{id}" for e in result.endpoints)


def test_rate_limit_is_retried_then_reported(local_site: str) -> None:
    url = f"{local_site}/limited?key={uuid.uuid4().hex}"
    result = Endpointer(retries=1).capture(url, wait=0.2)
    assert result.blocked is None
    assert "Page returned HTTP 429; retried after 0 seconds." in result.warnings
    assert any(e.path_template == "/api/users/{id}" for e in result.endpoints)

    url = f"{local_site}/limited?key={uuid.uuid4().hex}"
    limited = Endpointer(retries=0).capture(url, wait=0, challenge_timeout=0)
    assert limited.blocked == "rate limited (HTTP 429)"


def test_robots_txt_is_respected_by_default(local_site: str) -> None:
    with pytest.raises(CaptureError, match="robots.txt disallows"):
        Endpointer().capture(local_site + "/private", wait=0)
    result = Endpointer(respect_robots=False).capture(local_site + "/private", wait=0.2)
    assert any(e.path_template == "/api/users/{id}" for e in result.endpoints)


def test_headers_reach_only_named_hosts_and_stay_out_of_results(
    local_site: str, seen_headers: dict[str, dict[str, str]]
) -> None:
    result = Endpointer(headers={"X-Allow": "allow-value"}).capture(
        local_site + "/header-page", wait=0.3
    )
    target = seen_headers["/api/headers"]
    assert target["x-allow"] == "allow-value"
    assert target.get("cookie") == "session=cookie-secret"
    assert "x-allow" not in seen_headers["/api/headers-other"]
    assert "allow-value" not in result.model_dump_json()
    added = next(r for r in result.raw if r.url.endswith("/api/headers"))
    assert added.request_headers["x-allow"] == "[REDACTED]"


def test_storage_state_round_trip(local_site: str, tmp_path: Path) -> None:
    state = tmp_path / "state" / "session.json"
    Endpointer(save_storage_state=state).capture(local_site + "/persist", wait=0)
    assert any(c["name"] == "keep" for c in json.loads(state.read_text())["cookies"])
    if os.name == "posix":
        assert stat.S_IMODE(state.stat().st_mode) == 0o600
    result = Endpointer(storage_state=state, redact=False, resource_types=["document"]).capture(
        local_site + "/", wait=0
    )
    assert "keep=1" in (result.raw[0].request_headers.get("cookie") or "")


def test_profile_keeps_cookies_between_scans(local_site: str, tmp_path: Path) -> None:
    profile = tmp_path / "profile"
    Endpointer(profile=profile).capture(local_site + "/persist", wait=0)
    result = Endpointer(profile=profile, redact=False, resource_types=["document"]).capture(
        local_site + "/", wait=0
    )
    assert "keep=1" in (result.raw[0].request_headers.get("cookie") or "")


def test_blocked_headless_scan_retries_in_visible_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    def attempt(self: Endpointer, url: str, **kwargs: Any) -> _Attempt:
        calls.append(kwargs)
        return _Attempt([], [], "Cloudflare challenge" if len(calls) == 1 else None)

    monkeypatch.setattr(Endpointer, "_attempt", attempt)
    result = Endpointer(solve_challenges=True).capture("https://example.com", solve_timeout=42)
    assert [(c["headless"], c["browse"]) for c in calls] == [(True, False), (False, False)]
    assert calls[1]["challenge_timeout"] == 42
    assert result.blocked is None
    assert result.warnings[0].startswith("Headless capture was blocked (Cloudflare challenge)")

    calls.clear()
    Endpointer().capture("https://example.com")
    assert len(calls) == 1


def test_cli_blocked_exit_code_and_header_errors(local_site: str, tmp_path: Path) -> None:
    runner = CliRunner()
    blocked = runner.invoke(
        app,
        [
            "scan",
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
    assert (tmp_path / "summary.md").exists()
    assert "Blocked by bot protection" in blocked.stderr
    bad = runner.invoke(app, ["scan", local_site, "--header", "NoColon"])
    assert bad.exit_code == 1
    assert "Name: value" in bad.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_storage_state_is_private_even_if_file_existed(local_site: str, tmp_path: Path) -> None:
    state = tmp_path / "session.json"
    state.write_text("{}")
    state.chmod(0o644)
    Endpointer(save_storage_state=state).capture(local_site + "/persist", wait=0)
    assert stat.S_IMODE(state.stat().st_mode) == 0o600
