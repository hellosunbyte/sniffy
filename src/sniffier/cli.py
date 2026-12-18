"""Argument parsing only; capture and serialization live in the SDK."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated, Any

import typer

from .access import parse_header
from .monitor import CaptureError, Endpointer
from .output import apis_line

app = typer.Typer(no_args_is_help=True, help="Discover the API endpoints a website calls.")

BLOCKED_EXIT_CODE = 3

# Tracker options shared by every capturing command; pass them to tracker_options().
ExcludeTrackers = Annotated[
    bool,
    typer.Option(
        "--exclude-trackers",
        help="Drop analytics, ad, telemetry and error-reporting requests instead of labelling.",
    ),
]
TrackerDomains = Annotated[
    list[str] | None,
    typer.Option("--tracker-domain", help="Also label this host and its subdomains a tracker."),
]
NotTrackerDomains = Annotated[
    list[str] | None,
    typer.Option("--not-tracker-domain", help="Never label this host or its subdomains a tracker."),
]


def tracker_options(
    exclude_trackers: bool,
    tracker_domain: list[str] | None,
    not_tracker_domain: list[str] | None,
) -> dict[str, Any]:
    """Endpointer keyword arguments for the shared tracker CLI options."""
    return {
        "trackers": "exclude" if exclude_trackers else "label",
        "tracker_domains": tracker_domain or (),
        "not_tracker_domains": not_tracker_domain or (),
    }


@app.callback()
def main() -> None:
    """Sniffier endpoint discovery."""


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="HTTP(S) page to open.")],
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("output"),
    interactive: Annotated[bool, typer.Option("--interactive", help="Browse until Enter.")] = False,
    headless: Annotated[bool, typer.Option("--headless", help="Use an invisible browser.")] = False,
    headed: Annotated[
        bool, typer.Option("--headed", help="Use a visible browser and finish automatically.")
    ] = False,
    wait: Annotated[float, typer.Option(min=0, help="Extra wait in seconds.")] = 5,
    timeout: Annotated[float, typer.Option(min=0.001, help="Navigation timeout in seconds.")] = 30,
    idle_timeout: Annotated[
        float, typer.Option(min=0.001, help="Network idle timeout in seconds.")
    ] = 5,
    drain_timeout: Annotated[
        float, typer.Option(min=0, help="Final wait for pending requests, in seconds; 0 disables.")
    ] = 10,
    domain: Annotated[list[str] | None, typer.Option("--domain")] = None,
    exclude_domain: Annotated[list[str] | None, typer.Option("--exclude-domain")] = None,
    include: Annotated[list[str] | None, typer.Option("--include")] = None,
    exclude: Annotated[list[str] | None, typer.Option("--exclude")] = None,
    resource_type: Annotated[list[str] | None, typer.Option("--resource-type")] = None,
    no_redact: Annotated[bool, typer.Option("--no-redact")] = False,
    max_body_bytes: Annotated[int, typer.Option(min=1)] = 1024 * 1024,
    max_examples: Annotated[int, typer.Option(min=1, max=3)] = 3,
    channel: Annotated[
        str | None, typer.Option(help="Installed browser to use, such as chrome or msedge.")
    ] = None,
    profile: Annotated[
        Path | None, typer.Option(help="Browser profile directory kept between scans.")
    ] = None,
    storage_state: Annotated[
        Path | None, typer.Option(help="Load cookies and storage from a saved session file.")
    ] = None,
    save_storage_state: Annotated[
        Path | None, typer.Option(help="Save cookies and storage to this file after the scan.")
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option("--header", help="'Name: value' sent only to --header-domain hosts."),
    ] = None,
    header_domain: Annotated[
        list[str] | None,
        typer.Option("--header-domain", help="Hosts that receive --header (default: URL host)."),
    ] = None,
    ignore_robots: Annotated[
        bool, typer.Option("--ignore-robots", help="Scan even if robots.txt disallows the URL.")
    ] = False,
    retries: Annotated[
        int, typer.Option(min=0, max=10, help="Retries after HTTP 429/503 responses.")
    ] = 2,
    challenge_timeout: Annotated[
        float, typer.Option(min=0, help="Seconds to wait for a bot check to clear by itself.")
    ] = 15,
    solve_challenges: Annotated[
        bool,
        typer.Option(
            "--solve-challenges",
            help="If blocked, reopen in a visible browser for a person to complete the check.",
        ),
    ] = False,
    solve_timeout: Annotated[
        float, typer.Option(min=0.001, help="Seconds to wait for a person to complete a check.")
    ] = 120,
    exclude_trackers: ExcludeTrackers = False,
    tracker_domain: TrackerDomains = None,
    not_tracker_domain: NotTrackerDomains = None,
) -> None:
    """Capture a page and write JSON, Markdown, and a plain URL list."""
    if sum((interactive, headless, headed)) > 1:
        raise typer.BadParameter("Choose only one of --interactive, --headless, or --headed.")
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logging.getLogger("sniffier").addHandler(handler)
    try:
        monitor = Endpointer(
            domains=domain or (),
            exclude_domains=exclude_domain or (),
            include=include or (),
            exclude=exclude or (),
            resource_types=resource_type if resource_type is not None else ("xhr", "fetch"),
            redact=not no_redact,
            max_body_bytes=max_body_bytes,
            max_examples=max_examples,
            channel=channel,
            profile=profile,
            storage_state=storage_state,
            save_storage_state=save_storage_state,
            headers=dict(parse_header(value) for value in header or ()),
            header_domains=header_domain or (),
            respect_robots=not ignore_robots,
            retries=retries,
            solve_challenges=solve_challenges,
            **tracker_options(exclude_trackers, tracker_domain, not_tracker_domain),
        )
        result = monitor.capture(
            url,
            headless=not (interactive or headed),
            interactive=interactive,
            wait=wait,
            timeout=timeout,
            idle_timeout=idle_timeout,
            drain_timeout=drain_timeout,
            challenge_timeout=challenge_timeout,
            solve_timeout=solve_timeout,
        )
        result.save(output)
    except (CaptureError, ValueError, OSError) as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(1) from None
    finally:
        logging.getLogger("sniffier").removeHandler(handler)
    typer.echo(
        f"Saved {len(result.endpoints)} endpoints from {len(result.raw)} requests to {output}"
    )
    line = apis_line(result.apis)
    if line:
        typer.echo(line)
    for warning in result.warnings:
        typer.echo(f"Warning: {warning}", err=True)
    if result.blocked:
        raise typer.Exit(BLOCKED_EXIT_CODE)


if __name__ == "__main__":
    app()
