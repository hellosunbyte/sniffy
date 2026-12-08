"""Capture traffic with installed Chrome and finish without terminal input."""

from __future__ import annotations

import argparse
from pathlib import Path

from sniffier import CaptureError, Endpointer


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="HTTP(S) page to capture.")
    parser.add_argument("--output", "-o", type=Path, default=Path("output"))
    parser.add_argument(
        "--profile",
        type=Path,
        default=Path.home() / ".sniffier" / "chrome-profile",
        help="Separate Chrome profile kept between runs.",
    )
    parser.add_argument("--headless", action="store_true", help="Run without a browser window.")
    args = parser.parse_args()

    scanner = Endpointer(channel="chrome", profile=args.profile, resource_types=["*"])
    try:
        result = scanner.capture(
            args.url,
            headless=args.headless,
            wait=5,
            stop=lambda: True,  # Finish after navigation and settling; never wait for Enter.
        )
        result.save(args.output)
    except (CaptureError, ValueError, OSError) as error:
        parser.exit(1, f"Error: {error}\n")

    print(f"Captured {len(result.raw)} requests; saved to {args.output}")
    if result.blocked:
        print(f"Blocked: {result.blocked}")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
