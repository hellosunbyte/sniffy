# Sniffier architecture

## Phase 1: implemented

The distribution and public Python namespace are `sniffier`. The primary CLI is
`sniffier`, with `endpointer` and `sniffy` retained as command aliases. The SDK class
remains `Endpointer`. The GitHub repository remains `hellosunbyte/sniffy`.
Python 3.10+ and Pydantic v2 are required. `py.typed` ships with the wheel.
All three console entry points call the same Typer application.

The dependency flow is:

```text
SDK caller / Typer CLI
          |
     Endpointer.capture
          |
   isolated Chromium context
          |
  NetworkRecorder + CaptureFilter
          |
  bounded body decoding + timing
          |
     tracker labelling
          |
     secret redaction
          |
    endpoint grouping
          |
   ScanResult -> JSON / per-API JSON / Markdown / plain URLs
```

`monitor.py` owns configuration, argument validation, lifecycle, bounded waits,
interactive input, and result assembly. The CLI parses arguments, selects the mode,
calls the SDK, saves, and displays the result or error. No browser, filtering,
normalization, redaction, or serialization logic lives in the CLI.

Browser visibility and manual browsing are independent: CLI `--headed` maps to
SDK `capture(headless=False, interactive=False)` and finishes automatically after
the observation and drain waits. `--interactive` maps to both a visible browser
and manual browsing. Omitting the SDK's `interactive` argument retains its original
default of manual browsing when `headless=False`. Installed Chrome is selected
with `channel="chrome"` / `--channel chrome` in any mode.

`access.py` holds pure, unit-tested access rules: block detection from the main
document's status, headers, and a small set of page markers; `Retry-After`
handling; robots.txt evaluation; and host matching for allowlist headers. It never
disguises automation. `monitor.py` applies them: one capture attempt fetches
robots.txt through the context's API client (not recorded as page traffic), routes
added headers only to named hosts, retries plain 429/503 navigation, waits a
bounded time for a challenge to clear, and records any remaining block on the
result. With `solve_challenges`, a blocked headless attempt is repeated once in a
visible browser with no Enter prompt, ending when the check clears or times out.
Persistent profiles use `launch_persistent_context`; storage-state files are
loaded into a normal context and saved with owner-only permissions.

`capture.py` listens at browser-context scope so popups are included. Request
arrival creates a record; response arrival adds status/headers; request completion
adds a bounded retained body and timing. Failed requests preserve their metadata.
Completion is tracked by finished/failed events, independently of timing fields
that may be unavailable for completed requests.
Arrival listeners read cached headers and body data without awaiting full-header
network metadata, which can remain pending until browser shutdown. Completed
requests are then enriched with full headers; failures preserve initial metadata.
An earlier metadata issue never suppresses the unfinished-request label at shutdown.
After the configured observation period, a bounded final wait follows the selected
requests already in progress, including callbacks still collecting response data.
The target set and deadline are fixed; new polling traffic does not reset them.
Requests left in flight or response capture left in progress are explicitly marked
incomplete. Frozen result copies are made before browser close, and callbacks check
capture state after yielding Playwright calls so late metadata cannot mutate them.
Interactive
input runs in a daemon thread while the main thread keeps Playwright processing
events; an injectable stop callback supports embedding.
Closing one tab keeps the loop running while other tabs remain open; browser
disconnects and closure of all pages end interactive capture.

`filters.py` applies type, domain, and URL rules to original URLs. Filtering controls
what is retained, not what the website sends. Exclusions take precedence. Domain
matching requires a hostname boundary to avoid matching attacker-controlled suffixes.

`redact.py` makes copies and masks structured secret fields, URLs, forms, free-text
assignments and recognizable token values. Truncated bodies are masked entirely
with redaction enabled. Both raw and grouped results are safe by the same heuristic;
the unredacted event data stays inside the capture pipeline. Custom input models
constructed by callers are serialized as supplied; `save()` does not silently
reapply redaction or override an explicit `redact=False` capture.

`normalize.py` groups by method + templated path and retains all origins, merged
query names, bounded query examples, statuses and request examples. Deterministic
sorting applies to endpoints, origins, status codes, and query names. Raw records
and examples preserve request arrival order.
`group_by_api` provides the per-API view: one `Api` per origin, each listing its
own method + path-template endpoints with counts, statuses and query names computed
from that origin's requests only. It is derived from the same redacted raw records.

`trackers.py` is an offline classifier. `TrackerClassifier.classify(url)` returns a
category (`analytics`, `advertising`, `telemetry`, `error-reporting`, `custom`) or `None`
from the hostname and path only: user `not_tracker_domains` first (always wins), then
user `tracker_domains`, a curated built-in suffix map matched on label boundaries, a
host + path rule for the Facebook pixel, leftmost first-party labels (`ophan.`,
`analytics.`, `metrics.`, ...; hosts with three or more labels, never IPs), and a few
exact paths or prefixes (`/collect`, `/g/collect`, `/b/ss/`, `/cdn-cgi/rum`). Generic
paths such as `/events` are deliberately not matched. `Endpointer` labels every raw
record before redaction, then either keeps them (`trackers="label"`, the default) or
drops them with a warning (`"exclude"`). Grouping propagates labels: an `Endpoint`,
`ApiEndpoint` or `Api` carries the most common label only if every request in it is
labelled. The CLI's tracker options are shared module-level `Annotated` aliases plus
`tracker_options()`, which maps them to `Endpointer` keyword arguments.

`pagedata.py` recognises Next.js page loads (RSC header or `_rsc` parameter, and
`/_next/data/`). `_result` marks them with `page_data` before redaction, unless they are
already labelled as trackers. `output.py` lists them apart from APIs, even when both share
an origin.

`models.py` exposes Pydantic `RawRequest`, `Endpoint`, `Api`, `ApiEndpoint`, and
`ScanResult`. `ScanResult.apis` is a plain property (not a serialized field), so
snapshots are unchanged and older snapshots still validate.
`output.py` writes JSON arrays (`endpoints.json`, `apis.json`, `raw.json`) and a
Markdown table with origins and explicit missing-status labels, then an `## APIs`
section with one table per origin (real APIs) and a `## Trackers and analytics`
section for origins whose every request is a tracker, followed by per-request capture issues. `urls.txt` contains
sorted unique origin + path-template URLs across all groups, without query strings,
methods, or bodies. Multiple methods on the same URL share one plain-list entry.
Full result model serialization
also preserves scan metadata for applications needing to restore a result.

## Crawling: implemented

`Endpointer.crawl(urls, ...)` and `sniffier crawl URL [URL...]` visit several pages
in one capture and return one `ScanResult`. The flow is:

```text
Endpointer.crawl -> one _session (browser context, header routing)
                    NetworkRecorder attached once to the context
                    crawl_pages(Frontier, _CrawlDriver) -> pages, warnings, blocked
                    shared _finish (drain, storage state, frozen copies)
```

`crawl.py` holds the crawl policy and no CLI or capture concerns:
`canonical_url` (HTTP(S) only, lowercase scheme/host, default ports and fragments
removed), `followable` (no downloads, media, or sign-out links), `Frontier` (a
breadth-first queue in which every canonical URL is queued at most once, with an
explicit depth limit and an optional host scope), and `crawl_pages`, the loop. The
loop talks to a small `PageDriver` protocol (`allowed`, `open`, `scroll`, `links`,
`pause`), so ordering, limits, delays, robots skips and blocked-host handling are
unit-tested with a fake driver. `scroll_page` scrolls one viewport at a time and
stops when the page no longer grows or after `max_scrolls`; `page_links` reads
resolved `a[href]`/`area[href]` targets in document order.

`monitor.py` implements the driver (`_CrawlDriver`) with the same rules as
`capture`: robots.txt is fetched once per origin through the context's API client
(not recorded) and disallowed pages are skipped with a warning; navigation uses the
429/503 retry logic; each page then goes through the bounded challenge wait,
network-idle wait and `wait`. Per-page navigation failures become warnings prefixed
with the (redacted) page URL. `max_pages` counts navigations, so skipped pages do
not use it; there is a `delay` (default 2 seconds) before every navigation after the
first. A page that shows bot protection marks its host as blocked: no further pages
on that host are opened, `blocked` names the first block, and the CLI exits 3. If
every start URL is disallowed by robots.txt the crawl raises `CaptureError`, as
`capture` does. With `interactive=True` the first start URL opens for manual
browsing (for example, signing in) before the crawl, which reuses that session.
`solve_challenges` repeats a blocked headless crawl once in a visible browser.

Crawl scope (`follow`, `max_depth`, `same_domain`) decides which pages are visited;
`CaptureFilter` still decides which requests are recorded. `same_domain` allows the
start URLs' hosts and their subdomains. `ScanResult.pages` (default empty, so older
snapshots validate) lists loaded pages in order, `url` is the first start URL, and
`save()` writes `pages.txt` and a page count in `summary.md` for crawls.

`capture` and `crawl` share `_validate`, `_solving` (the visible-browser retry),
`_session` (launch, profile/storage state, header routing, Playwright error
translation), `_finish`, and `_result` (tracker labelling or exclusion on original
URLs, then redaction and grouping). A crawl's `apis`, `apis.json` and tracker
labels therefore cover every crawled page, exactly as for a single capture. The
`crawl` CLI command reuses `scan`'s option aliases, including the tracker options.

## Tradeoffs and limits

- Each capture or crawl owns a new browser/context; no browser session is shared
  across calls. A crawl reuses one tab for all of its pages.
- Crawling follows plain links only. Pages reached through forms, buttons, or
  client-side routes without `href` are not discovered automatically; requests still
  in flight when the crawl moves to the next page may be recorded as failed.
- Crawled pages are visited sequentially; the delay applies globally, not per host.
- The synchronous SDK must run in a worker thread within asyncio applications.
- One captured request is retained once; endpoints hold deep copies of at most three
  examples. Total capture memory grows with the number of requests.
- Playwright buffers response bodies before application truncation. The 1 MiB
  limit bounds retained bytes, not transport buffering or peak browser memory.
- Path and secret detection are heuristics. Repeated `{id}` placeholders are suitable
  for grouping but will need distinct names when generating valid OpenAPI paths.
- Response bodies for redirects, caches, opaque responses, and browser failures can
  be unavailable. This is represented per record instead of losing the whole scan.
- Snapshot timestamps and timings are expected to differ between captures. Tests
  compare endpoint content after omitting those nondeterministic fields.
- Endpoint identity currently spans origins; Phase 2 comparison/export must retain
  origin context to avoid incorrectly combining incompatible response shapes.

## Phase 2: future work, not shipped

Auto-browse shipped as `crawl` (see above). No `watch`, `export`, `compare`, or
`Diff` API is exposed yet. They should extend the library first and receive thin
CLI wrappers afterward.

### Comparison and watch (`diff.py`)

Add `Diff` models and `Endpointer.compare(old_result, new_result)`. Report new and
removed endpoints, newly seen parameter names, and changed JSON response shapes.
Shape inference should compare types, nested object properties, array elements,
nullability and optional fields, with bounded depth/sample counts. Compare sanitized
snapshots, distinguishing unavailable/truncated bodies from meaningful shape changes.
Sampled traffic cannot prove an endpoint has been removed; label this as unobserved
in the latest scan. Keep origin context, exclude volatile values, and version the
snapshot schema.

`watch` should parse intervals such as `1h`, prevent overlapping runs, preserve the
last successful baseline, and write UTC timestamped snapshots and diffs to separate
directories. Add cancellation, failure backoff, and tests with an injected clock;
do not make the CLI the scheduler or comparison engine.

### Export (`output.py` or dedicated exporter modules)

HAR export should translate raw request/response timing and payload metadata to
HAR 1.2, retaining redaction and truncation indicators. If exact browser HAR is
offered, route it through the same redaction policy before writing it.

Basic OpenAPI 3.0 export should use origins as servers, emit unique parameter names
for repeated path IDs, infer query parameters and JSON response schemas, mark
heuristic guesses, and include status-specific examples. Merge compatible samples
without treating a small observed sample as a complete contract. Support loading
the existing `endpoints.json` array and validate generated documents in local tests.

## Branch and validation workflow

The initial stack (`feat/phase1-core`, `feat/phase1-validation-docs`, and
`chore/rename-sniffier`) and the subsequent capture-diagnostics fix were merged into
`dev`. New fixes branch from the current `dev` and open a PR **targeting `dev`**.
When stacking unmerged branches, merge in order and update later branches after a
squash merge if necessary to remove duplicated history. No PR is merged automatically.

Unit tests cover filtering, redaction and grouping. Integration tests run against a
threaded localhost HTTP server with known endpoints; real Chromium is required.
CI runs Ruff, strict mypy, the full test suite, and a wheel/sdist build on supported
Python versions. No test depends on a public website or third-party API.
