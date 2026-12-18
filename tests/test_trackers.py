"""Tracker labelling: offline classifier, model defaults, output, exclusion and CLI parity."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sniffier import Api, ApiEndpoint, Endpoint, Endpointer, RawRequest, ScanResult
from sniffier.cli import app, tracker_options
from sniffier.normalize import group_by_api, group_requests
from sniffier.output import apis_line
from sniffier.trackers import BUILTIN_DOMAINS, TrackerClassifier, classify


@pytest.mark.parametrize(
    ("url", "category"),
    [
        ("https://www.google-analytics.com/g/collect?v=2", "analytics"),
        ("https://region1.google-analytics.com/g/collect", "analytics"),
        ("https://www.googletagmanager.com/gtag/js?id=G-1", "analytics"),
        ("https://api.segment.io/v1/t", "analytics"),
        ("https://ophan.theguardian.com/img/1?platform=next-gen", "analytics"),
        ("https://analytics.example.com/v1/data", "analytics"),
        ("https://smetrics.shop.example/b/ss/rsid/1/JS-2.0", "analytics"),
        ("https://shop.example/b/ss/rsid/1", "analytics"),
        ("https://example.com/collect", "analytics"),
        ("https://example.com/g/collect?v=2", "analytics"),
        ("https://example.com/_vercel/insights/view", "analytics"),
        ("https://example.com/cdn-cgi/rum?", "telemetry"),
        ("https://stats.g.doubleclick.net/j/collect", "advertising"),
        ("https://www.facebook.com/tr/?id=1&ev=PageView", "advertising"),
        ("https://securepubads.g.doubleclick.net/gampad/ads", "advertising"),
        ("https://bam.nr-data.net/1/abc", "telemetry"),
        ("https://browser-intake-datadoghq.com/api/v2/rum", "telemetry"),
        ("https://telemetry.example.org/v1/traces", "telemetry"),
        ("https://o1.ingest.sentry.io/api/2/envelope/", "error-reporting"),
        ("https://GOOGLE-ANALYTICS.COM./collect", "analytics"),
    ],
)
def test_known_trackers_are_labelled(url: str, category: str) -> None:
    assert classify(url) == category


@pytest.mark.parametrize(
    "url",
    [
        "https://notgoogle-analytics.com.evil/g/collect/x",
        "https://google-analytics.com.evil.net/x",
        "https://notgoogle-analytics.com/x",
        "https://api.example.com/events",
        "https://api.example.com/v1/track",
        "https://api.example.com/api/analytics",
        "https://api.example.com/api/collect",
        "https://developer.mozilla.org/api/v1/whoami",
        "https://developer.mozilla.org/pong/get",
        "https://analytics.com/api/v1/users",
        "https://www.facebook.com/api/graphql/",
        "https://www.facebook.com/trending",
        "http://127.0.0.1:8000/api/items",
        "http://[::1]:8000/api/items",
        "https://example.com/collections/42",
        "not a url",
        "",
    ],
)
def test_real_apis_and_lookalikes_are_not_labelled(url: str) -> None:
    assert classify(url) is None


def test_builtin_list_is_curated_and_lowercase() -> None:
    assert 80 <= len(BUILTIN_DOMAINS) <= 300
    assert all(domain == domain.lower().strip(".") for domain in BUILTIN_DOMAINS)


def test_user_overrides() -> None:
    classifier = TrackerClassifier(
        tracker_domains=["Collector.Example.com."],
        not_tracker_domains=["metrics.example.com", "sentry.io"],
    )
    assert classifier.classify("https://collector.example.com/v1") == "custom"
    assert classifier.classify("https://a.collector.example.com/v1") == "custom"
    assert classifier.classify("https://notcollector.example.com/v1") is None
    assert classifier.classify("https://metrics.example.com/api/series") is None
    assert classifier.classify("https://metrics.example.com/collect") is None
    assert classifier.classify("https://o1.ingest.sentry.io/api/1/store/") is None
    assert classifier.classify("https://www.google-analytics.com/g/collect") == "analytics"
    both = TrackerClassifier(tracker_domains=["example.com"], not_tracker_domains=["example.com"])
    assert both.classify("https://example.com/x") is None


@pytest.mark.parametrize("domain", ["", " ", "https://example.com", "example.com/x", ".x.com"])
def test_invalid_override_domains_are_rejected(domain: str) -> None:
    with pytest.raises(ValueError, match="tracker domain"):
        TrackerClassifier(tracker_domains=[domain])
    with pytest.raises(ValueError, match="tracker domain"):
        Endpointer(not_tracker_domains=[domain])


def test_endpointer_rejects_unknown_tracker_mode() -> None:
    with pytest.raises(ValueError, match="trackers"):
        Endpointer(trackers="drop")  # type: ignore[arg-type]


def test_models_default_to_unlabelled_and_old_snapshots_validate() -> None:
    old = {
        "url": "https://example.com",
        "raw": [{"method": "GET", "url": "https://example.com/api"}],
        "endpoints": [{"method": "GET", "path_template": "/api"}],
    }
    result = ScanResult.model_validate(old)
    assert result.raw[0].tracker is None and result.endpoints[0].tracker is None
    assert Api(origin="https://example.com").tracker is None
    assert ApiEndpoint(method="GET", path_template="/").tracker is None
    assert ScanResult.model_validate_json(result.model_dump_json()) == result


def _labelled(url: str, method: str = "GET", tracker: str | None = None) -> RawRequest:
    return RawRequest(method=method, url=url, status=200, tracker=tracker)


def test_grouping_labels_only_fully_tracked_groups() -> None:
    raw = [
        _labelled("https://api.example.com/users/1"),
        _labelled("https://api.example.com/collect", "POST", "analytics"),
        _labelled("https://ophan.example.com/img/1", tracker="analytics"),
        _labelled("https://ophan.example.com/img/2", tracker="analytics"),
        _labelled("https://other.example.com/collect", "POST"),
    ]
    first_party, ophan, other = group_by_api(raw)
    assert first_party.tracker is None
    assert [e.tracker for e in first_party.endpoints] == ["analytics", None]
    assert ophan.tracker == "analytics" and ophan.endpoints[0].tracker == "analytics"
    assert other.tracker is None
    endpoints = {e.path_template: e for e in group_requests(raw)}
    assert endpoints["/img/{id}"].tracker == "analytics"
    assert endpoints["/collect"].tracker is None  # one origin labelled, one not


def test_outputs_carry_labels_and_summary_separates_trackers(tmp_path: Path) -> None:
    raw = [
        _labelled("https://developer.mozilla.org/api/v1/whoami"),
        _labelled("https://ophan.theguardian.com/img/1", tracker="analytics"),
        _labelled("https://www.google-analytics.com/g/collect", "POST", "analytics"),
    ]
    result = ScanResult(url="https://example.com", raw=raw, endpoints=group_requests(raw))
    result.save(tmp_path)
    for name in ("raw", "endpoints", "apis"):
        records = json.loads((tmp_path / f"{name}.json").read_text())
        assert {r["tracker"] for r in records} == {None, "analytics"}
    summary = (tmp_path / "summary.md").read_text()
    assert "2 tracker requests labelled" in summary
    apis, trackers = summary.split("## APIs", 1)[1].split("## Trackers and analytics")
    assert "APIs (origins): 1." in apis and "developer.mozilla.org" in apis
    assert "ophan" not in apis and "google-analytics" not in apis
    assert "Tracker hosts (origins): 2." in trackers
    assert "### https://ophan.theguardian.com\n" in trackers
    assert "tracker: analytics." in trackers
    assert "| GET | /img/{id} |  | 200 | 1 | analytics |" in trackers
    assert (tmp_path / "urls.txt").read_text() == (
        "https://developer.mozilla.org/api/v1/whoami\n"
        "https://ophan.theguardian.com/img/{id}\n"
        "https://www.google-analytics.com/g/collect\n"
    )


def test_summary_without_trackers_has_no_tracker_section(tmp_path: Path) -> None:
    raw = [_labelled("https://api.example.com/x")]
    ScanResult(url="https://example.com", raw=raw, endpoints=group_requests(raw)).save(tmp_path)
    summary = (tmp_path / "summary.md").read_text()
    assert "0 tracker requests labelled" in summary
    assert "Trackers and analytics" not in summary


def test_apis_line_lists_trackers_separately() -> None:
    real = Api(
        origin="https://developer.mozilla.org",
        endpoints=[ApiEndpoint(method="GET", path_template="/a")] * 2,
    )
    pixel = Api(origin="https://ophan.theguardian.com", tracker="analytics")
    assert apis_line([]) is None
    assert apis_line([real, pixel]) == (
        "1 API: https://developer.mozilla.org (2 endpoints); "
        "1 tracker host: https://ophan.theguardian.com (see apis.json)"
    )
    assert apis_line([pixel, pixel]) == (
        "0 APIs; 2 tracker hosts: https://ophan.theguardian.com, "
        "https://ophan.theguardian.com (see apis.json)"
    )


def test_tracker_options_helper() -> None:
    assert tracker_options(False, None, None) == {
        "trackers": "label",
        "tracker_domains": (),
        "not_tracker_domains": (),
    }
    assert tracker_options(True, ["a.com"], ["b.com"]) == {
        "trackers": "exclude",
        "tracker_domains": ["a.com"],
        "not_tracker_domains": ["b.com"],
    }


def test_capture_labels_first_party_collect(local_site: str) -> None:
    result = Endpointer().capture(local_site + "/tracked", wait=0.2)
    labels = {(r.url.split("?")[0].replace(local_site, ""), r.tracker) for r in result.raw}
    assert ("/g/collect", "analytics") in labels
    assert ("/api/items", None) in labels
    endpoints = {e.path_template: e.tracker for e in result.endpoints}
    assert endpoints == {"/api/items": None, "/g/collect": "analytics"}


def test_capture_custom_domains_and_exclusion(local_site: str) -> None:
    port = local_site.rsplit(":", 1)[1]
    result = Endpointer(tracker_domains=["localhost"]).capture(local_site + "/tracked", wait=0.2)
    apis = {api.origin: api.tracker for api in result.apis}
    assert apis == {local_site: None, f"http://localhost:{port}": "custom"}
    excluded = Endpointer(
        trackers="exclude", tracker_domains=["localhost"], not_tracker_domains=["127.0.0.1"]
    ).capture(local_site + "/tracked", wait=0.2)
    assert {r.url.split("?")[0] for r in excluded.raw} == {
        local_site + "/api/items",
        local_site + "/g/collect",
    }
    assert all(r.tracker is None for r in excluded.raw)
    assert "Excluded 1 tracker requests." in excluded.warnings


def test_cli_flags_match_sdk(local_site: str, tmp_path: Path) -> None:
    port = local_site.rsplit(":", 1)[1]
    process = subprocess.run(
        [
            str(Path(sys.executable).with_name("sniffier")),
            "scan",
            local_site + "/tracked",
            "--headless",
            "--wait",
            "0.2",
            "-o",
            str(tmp_path),
            "--exclude-trackers",
            "--tracker-domain",
            "localhost",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert process.returncode == 0, process.stderr
    sdk = Endpointer(trackers="exclude", tracker_domains=["localhost"]).capture(
        local_site + "/tracked", wait=0.2
    )
    cli = json.loads((tmp_path / "apis.json").read_text())
    assert cli == [api.model_dump(mode="json") for api in sdk.apis]
    assert [a["origin"] for a in cli] == [local_site]
    assert f"localhost:{port}" not in (tmp_path / "urls.txt").read_text()
    assert "1 API: " in process.stdout


def test_cli_labels_trackers_in_api_line(local_site: str, tmp_path: Path) -> None:
    port = local_site.rsplit(":", 1)[1]
    result = CliRunner().invoke(
        app,
        [
            "scan",
            local_site + "/tracked",
            "--headless",
            "--wait",
            "0.2",
            "-o",
            str(tmp_path),
            "--tracker-domain",
            "localhost",
        ],
    )
    assert result.exit_code == 0, result.output
    assert f"1 tracker host: http://localhost:{port} (see apis.json)" in result.output
    assert f"localhost:{port}/api/items" in (tmp_path / "urls.txt").read_text()


def test_cli_rejects_bad_tracker_domain(local_site: str, tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["scan", local_site, "--headless", "-o", str(tmp_path), "--tracker-domain", "a/b"]
    )
    assert result.exit_code == 1
    assert "tracker domain" in result.output


def test_endpoint_model_accepts_label() -> None:
    assert Endpoint(method="GET", path_template="/", tracker="custom").tracker == "custom"
