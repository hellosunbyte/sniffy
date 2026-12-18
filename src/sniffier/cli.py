"""Argument parsing only; capture and serialization live in the SDK."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any

import typer

from .access import parse_header
from .models import ScanResult
from .monitor import CaptureError, Endpointer
from .output import apis_line

app = typer.Typer(no_args_is_help=True, help="Discover the API endpoints a website calls.")

BLOCKED_EXIT_CODE = 3

# Options shared by scan and crawl.
Output = Annotated[Path, typer.Option("--output", "-o")]
Interactive = Annotated[bool, typer.Option("--interactive", help="Browse until Enter.")]
Headless = Annotated[bool, typer.Option("--headless", help="Use an invisible browser.")]
Headed = Annotated[
    bool, typer.Option("--headed", help="Use a visible browser and finish automatically.")
]
Wait = Annotated[float, typer.Option(min=0, help="Extra wait in seconds.")]
Timeout = Annotated[float, typer.Option(min=0.001, help="Navigation timeout in seconds.")]
IdleTimeout = Annotated[float, typer.Option(min=0.001, help="Network idle timeout in seconds.")]
DrainTimeout = Annotated[
    float, typer.Option(min=0, help="Final wait for pending requests, in seconds; 0 disables.")
]
Domain = Annotated[list[str] | None, typer.Option("--domain")]
ExcludeDomain = Annotated[list[str] | None, typer.Option("--exclude-domain")]
Include = Annotated[list[str] | None, typer.Option("--include")]
Exclude = Annotated[list[str] | None, typer.Option("--exclude")]
ResourceType = Annotated[list[str] | None, typer.Option("--resource-type")]
NoRedact = Annotated[bool, typer.Option("--no-redact")]
MaxBodyBytes = Annotated[int, typer.Option(min=1)]
MaxExamples = Annotated[int, typer.Option(min=1, max=3)]
Channel = Annotated[
    str | None, typer.Option(help="Installed browser to use, such as chrome or msedge.")
]
Profile = Annotated[Path | None, typer.Option(help="Browser profile directory kept between scans.")]
StorageState = Annotated[
    Path | None, typer.Option(help="Load cookies and storage from a saved session file.")
]
SaveStorageState = Annotated[
    Path | None, typer.Option(help="Save cookies and storage to this file after the scan.")
]
Header = Annotated[
    list[str] | None,
    typer.Option("--header", help="'Name: value' sent only to --header-domain hosts."),
]
HeaderDomain = Annotated[
    list[str] | None,
    typer.Option("--header-domain", help="Hosts that receive --header (default: URL host)."),
]
IgnoreRobots = Annotated[
    bool, typer.Option("--ignore-robots", help="Scan even if robots.txt disallows the URL.")
]
Retries = Annotated[int, typer.Option(min=0, max=10, help="Retries after HTTP 429/503 responses.")]
ChallengeTimeout = Annotated[
    float, typer.Option(min=0, help="Seconds to wait for a bot check to clear by itself.")
]
SolveChallenges = Annotated[
    bool,
    typer.Option(
        "--solve-challenges",
        help="If blocked, reopen in a visible browser for a person to complete the check.",
    ),
]
SolveTimeout = Annotated[
    float, typer.Option(min=0.001, help="Seconds to wait for a person to complete a check.")
]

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


@contextmanager
def _logging() -> Iterator[None]:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logging.getLogger("sniffier").addHandler(handler)
    try:
        yield
    finally:
        logging.getLogger("sniffier").removeHandler(handler)


def _run(output: Path, run: Callable[[], ScanResult]) -> None:
    """Run the SDK call, save its result, report errors and warnings, and set the exit code."""
    with _logging():
        try:
            result = run()
            result.save(output)
        except (CaptureError, ValueError, OSError) as error:
            typer.echo(f"Error: {error}", err=True)
            raise typer.Exit(1) from None
    pages = f" across {len(result.pages)} pages" if result.pages else ""
    typer.echo(
        f"Saved {len(result.endpoints)} endpoints from {len(result.raw)} requests{pages} "
        f"to {output}"
    )
    line = apis_line(result.apis)
    if line:
        typer.echo(line)
    for warning in result.warnings:
        typer.echo(f"Warning: {warning}", err=True)
    if result.blocked:
        raise typer.Exit(BLOCKED_EXIT_CODE)


def _endpointer(
    *,
    domain: list[str] | None,
    exclude_domain: list[str] | None,
    include: list[str] | None,
    exclude: list[str] | None,
    resource_type: list[str] | None,
    no_redact: bool,
    max_body_bytes: int,
    max_examples: int,
    channel: str | None,
    profile: Path | None,
    storage_state: Path | None,
    save_storage_state: Path | None,
    header: list[str] | None,
    header_domain: list[str] | None,
    ignore_robots: bool,
    retries: int,
    solve_challenges: bool,
    trackers: dict[str, Any],
) -> Endpointer:
    return Endpointer(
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
        **trackers,
    )


def _check_mode(interactive: bool, headless: bool, headed: bool) -> None:
    if sum((interactive, headless, headed)) > 1:
        raise typer.BadParameter("Choose only one of --interactive, --headless, or --headed.")


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="HTTP(S) page to open.")],
    output: Output = Path("output"),
    interactive: Interactive = False,
    headless: Headless = False,
    headed: Headed = False,
    wait: Wait = 5,
    timeout: Timeout = 30,
    idle_timeout: IdleTimeout = 5,
    drain_timeout: DrainTimeout = 10,
    domain: Domain = None,
    exclude_domain: ExcludeDomain = None,
    include: Include = None,
    exclude: Exclude = None,
    resource_type: ResourceType = None,
    no_redact: NoRedact = False,
    max_body_bytes: MaxBodyBytes = 1024 * 1024,
    max_examples: MaxExamples = 3,
    channel: Channel = None,
    profile: Profile = None,
    storage_state: StorageState = None,
    save_storage_state: SaveStorageState = None,
    header: Header = None,
    header_domain: HeaderDomain = None,
    ignore_robots: IgnoreRobots = False,
    retries: Retries = 2,
    challenge_timeout: ChallengeTimeout = 15,
    solve_challenges: SolveChallenges = False,
    solve_timeout: SolveTimeout = 120,
    exclude_trackers: ExcludeTrackers = False,
    tracker_domain: TrackerDomains = None,
    not_tracker_domain: NotTrackerDomains = None,
) -> None:
    """Capture a page and write JSON, Markdown, and a plain URL list."""
    _check_mode(interactive, headless, headed)

    def run() -> ScanResult:
        return _endpointer(
            domain=domain,
            exclude_domain=exclude_domain,
            include=include,
            exclude=exclude,
            resource_type=resource_type,
            no_redact=no_redact,
            max_body_bytes=max_body_bytes,
            max_examples=max_examples,
            channel=channel,
            profile=profile,
            storage_state=storage_state,
            save_storage_state=save_storage_state,
            header=header,
            header_domain=header_domain,
            ignore_robots=ignore_robots,
            retries=retries,
            solve_challenges=solve_challenges,
            trackers=tracker_options(exclude_trackers, tracker_domain, not_tracker_domain),
        ).capture(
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

    _run(output, run)


@app.command()
def crawl(
    urls: Annotated[list[str], typer.Argument(help="HTTP(S) pages to start from.")],
    output: Output = Path("output"),
    max_pages: Annotated[
        int, typer.Option(min=1, max=10_000, help="Most pages to open, including start pages.")
    ] = 20,
    max_depth: Annotated[
        int, typer.Option(min=0, max=100, help="Most link hops from a start page.")
    ] = 2,
    delay: Annotated[float, typer.Option(min=0, help="Seconds to wait between pages.")] = 2.0,
    no_follow: Annotated[
        bool, typer.Option("--no-follow", help="Visit only the start pages.")
    ] = False,
    all_domains: Annotated[
        bool,
        typer.Option(
            "--all-domains", help="Also follow links to hosts other than the start hosts."
        ),
    ] = False,
    no_scroll: Annotated[
        bool, typer.Option("--no-scroll", help="Do not scroll pages to load lazy content.")
    ] = False,
    max_scrolls: Annotated[
        int, typer.Option(min=1, max=1_000, help="Most viewport scrolls per page.")
    ] = 10,
    interactive: Annotated[
        bool,
        typer.Option(
            "--interactive", help="Browse (for example, sign in) until Enter, then crawl."
        ),
    ] = False,
    headless: Headless = False,
    headed: Headed = False,
    wait: Annotated[float, typer.Option(min=0, help="Extra wait per page in seconds.")] = 2,
    timeout: Timeout = 30,
    idle_timeout: IdleTimeout = 5,
    drain_timeout: DrainTimeout = 10,
    domain: Domain = None,
    exclude_domain: ExcludeDomain = None,
    include: Include = None,
    exclude: Exclude = None,
    resource_type: ResourceType = None,
    no_redact: NoRedact = False,
    max_body_bytes: MaxBodyBytes = 1024 * 1024,
    max_examples: MaxExamples = 3,
    channel: Channel = None,
    profile: Profile = None,
    storage_state: StorageState = None,
    save_storage_state: SaveStorageState = None,
    header: Header = None,
    header_domain: Annotated[
        list[str] | None,
        typer.Option("--header-domain", help="Hosts that receive --header (default: start hosts)."),
    ] = None,
    ignore_robots: Annotated[
        bool, typer.Option("--ignore-robots", help="Visit pages even if robots.txt disallows them.")
    ] = False,
    retries: Retries = 2,
    challenge_timeout: ChallengeTimeout = 15,
    solve_challenges: SolveChallenges = False,
    solve_timeout: SolveTimeout = 120,
    exclude_trackers: ExcludeTrackers = False,
    tracker_domain: TrackerDomains = None,
    not_tracker_domain: NotTrackerDomains = None,
) -> None:
    """Visit pages and same-site links in one browser and write the merged endpoints."""
    _check_mode(interactive, headless, headed)

    def run() -> ScanResult:
        return _endpointer(
            domain=domain,
            exclude_domain=exclude_domain,
            include=include,
            exclude=exclude,
            resource_type=resource_type,
            no_redact=no_redact,
            max_body_bytes=max_body_bytes,
            max_examples=max_examples,
            channel=channel,
            profile=profile,
            storage_state=storage_state,
            save_storage_state=save_storage_state,
            header=header,
            header_domain=header_domain,
            ignore_robots=ignore_robots,
            retries=retries,
            solve_challenges=solve_challenges,
            trackers=tracker_options(exclude_trackers, tracker_domain, not_tracker_domain),
        ).crawl(
            urls,
            max_pages=max_pages,
            max_depth=max_depth,
            delay=delay,
            follow=not no_follow,
            same_domain=not all_domains,
            scroll=not no_scroll,
            max_scrolls=max_scrolls,
            headless=not (interactive or headed),
            interactive=interactive,
            wait=wait,
            timeout=timeout,
            idle_timeout=idle_timeout,
            drain_timeout=drain_timeout,
            challenge_timeout=challenge_timeout,
            solve_timeout=solve_timeout,
        )

    _run(output, run)


if __name__ == "__main__":
    app()
