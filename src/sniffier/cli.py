"""Argument parsing only; capture and serialization live in the SDK."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from .monitor import CaptureError, Endpointer

app = typer.Typer(no_args_is_help=True, help="Discover the API endpoints a website calls.")


@app.callback()
def main() -> None:
    """Sniffier endpoint discovery."""


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="HTTP(S) page to open.")],
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("output"),
    interactive: Annotated[bool, typer.Option("--interactive", help="Browse until Enter.")] = False,
    headless: Annotated[bool, typer.Option("--headless", help="Use an invisible browser.")] = False,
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
) -> None:
    """Capture a page and write JSON, Markdown, and a plain URL list."""
    if interactive and headless:
        raise typer.BadParameter("Choose --interactive or --headless.")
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
        )
        result = monitor.capture(
            url,
            headless=not interactive,
            wait=wait,
            timeout=timeout,
            idle_timeout=idle_timeout,
            drain_timeout=drain_timeout,
        )
        result.save(output)
    except (CaptureError, ValueError, OSError) as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"Saved {len(result.endpoints)} endpoints from {len(result.raw)} requests to {output}"
    )
    for warning in result.warnings:
        typer.echo(f"Warning: {warning}", err=True)


if __name__ == "__main__":
    app()
