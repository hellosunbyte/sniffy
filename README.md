# Sniffier

Discover the API endpoints a website calls while loading or browsing it. Sniffier uses
Playwright Chromium to capture fetch/XHR traffic, groups duplicate endpoints, and
writes redacted JSON plus a readable Markdown summary.

Requires **Python 3.10+**. The distribution and Python import are **`sniffier`**;
run `sniffier` for the CLI. `endpointer` and `sniffy` remain command aliases.
PyPI's project API and Simple Index both returned HTTP 404 for `sniffier` on
December 2, 2026; the name has not been reserved or published. Phase 1 and
multi-page crawling are implemented; [architecture.md](architecture.md) describes
the remaining Phase 2 roadmap.

## Install

From a local checkout, using Python 3.10+ (for example, Python 3.12):

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
playwright install chromium
```

From the current `dev` branch:

```bash
python -m pip install 'git+https://github.com/hellosunbyte/sniffy.git@dev'
playwright install chromium
```

To test an unmerged change, replace `@dev` with its branch name. Linux CI may need
`playwright install --with-deps chromium`. On Windows, activate with
`.venv\Scripts\activate`. Browser installation is separate from package installation.

## Library

```python
from sniffier import Endpointer

end = Endpointer(
    domains=["example.com"],
    resource_types=["xhr", "fetch"],
    redact=True,
)
result = end.capture("https://example.com", headless=True, wait=5, drain_timeout=10)

for endpoint in result.endpoints:
    print(endpoint.method, endpoint.path_template, endpoint.query_params, endpoint.count)

result.save("output")
```

This runs without terminal input. `output/urls.txt` contains one unique full
endpoint URL per line, without methods, query values, headers, or response bodies.
Numeric IDs and other recognized dynamic segments appear as `{id}`, consistent
with `endpoints.json`. For example:

```text
https://api.example.com/users/{id}
https://api.example.com/users/{id}/orders
```

The file uses the same filters as the capture. To focus on a known API host and
omit frontend prefetches and third-party traffic, set `domains=["api.example.com"]`
while still passing the website's page URL to `capture`.

To list every API and the endpoints under it, use `result.apis`. An API is one
origin (scheme, host, and port). An endpoint called on two hosts appears under both,
with each host's own counts and status codes. `save` writes the same data to
`output/apis.json`:

```python
for api in result.apis:
    print(api.origin, api.request_count)
    for endpoint in api.endpoints:
        print("  ", endpoint.method, endpoint.path_template, endpoint.query_params)
```

```json
[
  {
    "origin": "https://api.example.com",
    "request_count": 3,
    "endpoints": [
      {"method": "GET", "path_template": "/users/{id}", "query_params": ["page"],
       "status_codes": [200], "count": 2, "tracker": null, "page_data": false},
      {"method": "POST", "path_template": "/users/{id}", "query_params": [],
       "status_codes": [201], "count": 1, "tracker": null, "page_data": false}
    ],
    "tracker": null
  }
]
```

APIs are sorted by origin and endpoints by path template, then method. `apis` is
computed from `result.raw` (already redacted), so it is not stored in snapshots and
older snapshots keep loading unchanged.

### Next.js page loads

Next.js sites fetch their own pages in the background. These requests are kept but marked
`page_data: true` on `RawRequest`, `Endpoint` and `ApiEndpoint`, and `summary.md` lists them
under `## Page loads` instead of `## APIs`. An endpoint is marked only when every request in
it is a page load. Detection covers GET requests with the `RSC: 1` header, an `_rsc` query
parameter, or a `/_next/data/*.json` path. Server actions are POST requests and stay listed
as API calls. `urls.txt` still lists every URL.

### Trackers and analytics

Analytics, advertising, telemetry (RUM) and error-reporting requests are kept but
labelled. Each `RawRequest`, `Endpoint`, `Api` and `ApiEndpoint` has a `tracker` field:
`"analytics"`, `"advertising"`, `"telemetry"`, `"error-reporting"`, `"custom"` (a host
from `tracker_domains`), or `None` for ordinary requests. An endpoint or API is labelled
only when every request in it is. `summary.md` lists real APIs first and tracker hosts in
a separate `## Trackers and analytics` section, with a count of labelled requests.
`urls.txt` is unchanged and still lists every URL.

```python
monitor = Endpointer(
    trackers="label",                      # or "exclude" to drop them from the result
    tracker_domains=["telemetry.mysite.example"],  # also label these hosts ("custom")
    not_tracker_domains=["metrics.mysite.example"],  # never label these hosts
)
real_apis = [api for api in result.apis if not api.tracker]
```

Classification is offline and uses only the host and path: a built-in list of about
110 well-known vendor domains (Google Analytics/Tag Manager, Segment, Mixpanel,
Amplitude, Hotjar, DoubleClick, Facebook pixel, Datadog RUM, New Relic, Sentry, and
similar), first-party tracking subdomains (leftmost label `ophan`, `analytics`,
`tracking`, `tracker`, `pixel`, `beacon(s)`, `metrics`, `smetrics`, `telemetry`), and a
few unambiguous paths (`/collect`, `/g/collect`, `/beacon`, `/pixel`, Adobe `/b/ss/`,
Vercel and Cloudflare insights). Hosts match on a label boundary, so
`notgoogle-analytics.com` is not labelled. Generic paths such as `/events`, `/track` or
`/api/analytics` are never labelled because real APIs use them. Known false positives:
scanning a vendor's own site (for example `sentry.io`) labels its APIs, and a real API on
a host such as `metrics.example.com` is labelled; add it to `not_tracker_domains`, which
wins over every other rule. Consent-management hosts and first-party ad servers are not
labelled. With `trackers="exclude"`, labelled requests are removed from every output and
a warning gives the count.

`Monitor` is an alias of `Endpointer`. `RawRequest`, `Endpoint`, `Api`, `ApiEndpoint`,
`ScanResult`, and `CaptureError` are also exported. Models are Pydantic v2 models; use
`model_dump(mode="json")` or `model_dump_json()` for serialization. To retain a full
snapshot including scan metadata, serialize the result itself:

```python
from pathlib import Path
from sniffier import ScanResult

Path("snapshot.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
restored = ScanResult.model_validate_json(Path("snapshot.json").read_text(encoding="utf-8"))
```

For manual browsing, call `end.capture(url, headless=False, wait=0)`. Browse in the
visible browser and press Enter in the terminal to finish and save the returned
result. The SDK pumps browser events while waiting, including traffic from popups
and other pages in the same context. Closing all tabs also ends interactive capture.
Applications can supply a nonblocking `stop: Callable[[], bool]` instead of terminal
input; it is checked approximately every 100 ms on the calling thread.

Automatic capture with installed Google Chrome is available directly in the CLI:

```bash
sniffier scan http://localhost:8000 --channel chrome --headed -o output/
# To run without a browser window:
sniffier scan http://localhost:8000 --channel chrome --headless -o output/
```

Both modes load the page, observe traffic, save, and close without terminal input.
Add `--profile ~/.sniffier/chrome-profile` to reuse a separate browser profile and
`--resource-type '*'` to record all HTTP(S) resource types. Chrome must be installed;
it supplies its browser headers and JavaScript properties, while remaining an
automated browser that may differ from your regular Chrome session. Captured
requests and headers are in `output/raw.json`.

The SDK supports automatic visible capture without a stop callback:

```python
scanner = Endpointer(channel="chrome", profile="/tmp/sniffier-chrome-profile")
result = scanner.capture("http://localhost:8000", headless=False, interactive=False, wait=5)
result.save("output")
```

The SDK is synchronous. Inside an asyncio application, use `await asyncio.to_thread(
end.capture, url, headless=True)` so Playwright runs outside the active event loop.
Each call starts a browser context; `profile` or `storage_state` can preserve
authentication across captures.

## CLI

```bash
sniffier scan https://example.com -o output/ --headless --wait 5
sniffier scan https://example.com --interactive
sniffier scan https://example.com --channel chrome --headed
sniffier scan https://example.com --domain api.example.com --exclude '*/analytics/*'
sniffier scan https://example.com --include '*/api/*' --exclude-domain metrics.example.com
sniffier scan https://example.com --resource-type fetch --resource-type xhr --resource-type document
sniffier scan https://example.com --max-body-bytes 262144 --max-examples 2
sniffier scan https://example.com --timeout 20 --idle-timeout 3 --wait 2
sniffier scan https://example.com --drain-timeout 15
sniffier scan https://example.com --no-redact
sniffier scan https://example.com --channel chrome --profile ~/.sniffier/profile
sniffier scan https://example.com --save-storage-state session.json
sniffier scan https://example.com --storage-state session.json
sniffier scan https://example.com --header 'X-Scan-Token: ...' --header-domain api.example.com
sniffier scan https://example.com --solve-challenges --challenge-timeout 20
sniffier scan https://example.com --exclude-trackers
sniffier scan https://example.com --tracker-domain stats.example.com --not-tracker-domain metrics.example.com
sniffier scan --help
```

Headless capture is the default. `--headed` selects a visible browser that finishes
automatically. `--interactive` selects a visible browser and terminal Enter control.
These three mode flags are mutually exclusive. In the SDK, `interactive=False`
enables automatic capture with either value of `headless`; omitting `interactive`
preserves the existing behavior of waiting for Enter when `headless=False`.
All time options are in seconds. Navigation waits for DOM content, then waits up
to `--idle-timeout` (default 5 seconds) for network idle, then adds `--wait` (default
5 seconds). Before closing the browser, Sniffier waits up to `--drain-timeout`
(default 10 seconds) for selected requests already in progress and their response
capture to finish. This wait has a fixed deadline; recurring traffic cannot extend
it indefinitely. `--drain-timeout 0` disables the final wait. Closing all browser
tabs ends observation immediately. Pages that never become idle still complete. Navigation timeouts
(default 30 seconds) and failures produce warnings and preserve available traffic.
Browser startup/runtime failures raise `CaptureError` in the SDK and exit nonzero
in the CLI. Errors distinguish launch failures, runtime failures, and use inside
an active asyncio loop without exposing original error text that may contain secrets.

Domain, pattern, and resource options are repeatable. Domains match an exact
hostname and its subdomains, ignoring case and ports; use hostnames without a scheme
or path. Globs match the full original URL (including its query), are case sensitive,
and use Python `fnmatch` semantics; `*` also matches `/`. Exclusions win over
inclusions. Resource types default to `xhr` and `fetch`; supplying resource types
replaces the default list. Use `--resource-type '*'` for all HTTP(S) types.
These options filter recorded traffic; they do not prevent requests from being sent.
`--tracker-domain` and `--not-tracker-domain` (repeatable) adjust tracker labelling,
and `--exclude-trackers` drops labelled requests (see Trackers and analytics). The
CLI prints tracker hosts separately from APIs, for example
`1 API: https://example.com (3 endpoints); 1 tracker host: https://www.google-analytics.com`.

The same options are available as SDK constructor arguments: `domains`,
`exclude_domains`, `include`, `exclude`, `resource_types`, `redact`, `max_body_bytes`,
`max_examples`, `channel`, `profile`, `storage_state`, `save_storage_state`, `headers`,
`header_domains`, `respect_robots`, `retries`, `solve_challenges`, `trackers`
(`"label"` by default, or `"exclude"`), `tracker_domains`, and `not_tracker_domains`. `capture`
accepts `headless`, `interactive`, `stop`, `wait`, `timeout`, `idle_timeout`,
`drain_timeout`, `challenge_timeout`, and `solve_timeout`.

## Crawl

One page load shows only the endpoints that page calls. `crawl` visits several
pages in **one** browser context and merges everything they call into a single
result, so cookies from a sign-in, `--profile`, or `--storage-state` apply to
every page.

```python
from sniffier import Endpointer

end = Endpointer(domains=["example.com"])
result = end.crawl(
    "https://example.com",  # or a list of start URLs
    max_pages=20,           # strict cap on page navigations, start pages included
    max_depth=2,            # link hops from a start page; 0 visits only the start pages
    delay=2.0,              # seconds between pages
    same_domain=True,       # follow links only to the start hosts and their subdomains
)
print(result.pages)          # pages that loaded, in visiting order
for api in result.apis:      # every API seen on any crawled page
    print(api.origin, api.tracker or "", len(api.endpoints))
result.save("output")        # also writes pages.txt
```

```bash
sniffier crawl https://example.com -o output/
sniffier crawl https://example.com https://example.com/pricing --max-pages 50 --max-depth 3
sniffier crawl https://example.com --no-follow          # only the given pages
sniffier crawl https://example.com --all-domains        # also follow links to other hosts
sniffier crawl https://example.com --no-scroll --delay 5
sniffier crawl https://app.example.com --interactive    # sign in, press Enter, then crawl
sniffier crawl https://example.com --exclude-trackers   # drop analytics instead of labelling
```

Pages are visited breadth first. Links (`<a href>`/`<area href>`) are resolved,
fragments are removed, and each URL is opened at most once. Only HTTP(S) links
are followed; links to downloads and media (`.pdf`, `.zip`, images, …) and
sign-out links (`/logout`, `/sign-out`, …) are skipped so the session survives.
After each page settles (same `--timeout`, `--idle-timeout`, and `--wait` as
`scan`; crawl's `--wait` defaults to 2 seconds), it is scrolled one viewport at a
time until it stops growing, at most `--max-scrolls` (default 10) times, so
infinite-scroll and lazy-loaded API calls are captured. Links are collected after
scrolling.

The result merges every page: `endpoints.json`, `apis.json` (one entry per API
origin with its endpoints), `summary.md`'s `## APIs` section, and `urls.txt` cover
all crawled pages, and the CLI prints the same one-line API summary as `scan`.
Tracker requests are labelled the same way as in `scan`; `--exclude-trackers`,
`--tracker-domain`, and `--not-tracker-domain` (SDK: `trackers`, `tracker_domains`,
`not_tracker_domains`) work identically for crawls.

Crawl scope and recording filters are separate: `--domain`, `--include`, and the
other filters choose which requests are **recorded**; `--max-depth`, `--no-follow`,
and `--all-domains` choose which pages are **visited**.

Crawling is polite by default. There is a 2-second `--delay` between pages,
`robots.txt` is checked for every page (once per origin) and disallowed pages are
skipped with a warning (`--ignore-robots` turns this off; if every start URL is
disallowed, the crawl fails like `scan`). HTTP 429/503 responses are retried as in
`scan`. If a page shows bot protection, it is recorded in `blocked` and the
warnings, and no further pages on that host are opened; the CLI exits with code 3.
A navigation failure on one page is a warning and the crawl continues.
`--headed` and `--interactive` work as in `scan`; with `--interactive` you browse
(for example, sign in) first and the crawl starts when you press Enter. With
`--solve-challenges`, a blocked headless crawl is repeated once in a visible
browser. `--header` values go to the start hosts unless `--header-domain` is given.

SDK arguments: `crawl(urls, *, max_pages=20, max_depth=2, delay=2.0, follow=True,
same_domain=True, scroll=True, max_scrolls=10, headless=True, interactive=False,
wait=2, timeout=30, idle_timeout=5, drain_timeout=10, challenge_timeout=15,
solve_timeout=120, stop=None)`. It returns the same `ScanResult` as `capture`;
`result.url` is the first start URL and `result.pages` lists the loaded pages
(empty for `capture`; older snapshots without it still load).

## Bot protection and polite access

Sniffier does not disguise automation or defeat bot checks. It recognizes when a
site refuses the scan, says so, and offers legitimate ways through.

**Detection.** After navigation, Sniffier looks for Cloudflare, DataDome, PerimeterX
(HUMAN), Imperva, and Akamai interstitials, CAPTCHA widgets on 403/429/503 pages,
and HTTP 429. Many checks clear by themselves; Sniffier waits up to
`--challenge-timeout` (default 15 seconds) for that. If the check remains,
`result.blocked` names it, `summary.md` says the list is likely incomplete, a
warning is added, and the CLI saves its output and exits with code **3**. A blocked
scan is therefore never mistaken for a site without APIs.

**Sessions.** `--profile DIR` keeps a browser profile between scans, so cookies a
site issues after a sign-in or a passed check are reused. Session cookies (without
an expiry) are not kept by Chromium profiles. `--save-storage-state FILE` writes
cookies and local storage after a scan (file mode `0600`; it holds credentials, so
keep it out of version control); `--storage-state FILE` loads it, which suits CI.
A profile and a storage-state file cannot be loaded together.
`--channel chrome` (or `msedge`) uses an installed browser instead of Playwright's.

**One-time human step.** With `--solve-challenges`, a blocked headless scan is
retried once in a visible browser. Complete the check there; the scan continues
automatically as soon as it clears, or reports the block after `--solve-timeout`
(default 120 seconds). Combine it with `--profile` or `--save-storage-state` so
later scans reuse the result without a person.

**Allowlisting.** Site owners and authorized testers can let Sniffier through
their firewall with a token header, for example a Cloudflare WAF skip rule matching
`X-Scan-Token`. `--header 'Name: value'` (repeatable) adds it only to requests for
`--header-domain` hosts and their subdomains (default: the scanned URL's host), never
to third parties. Added header values are masked in results when redaction is on.
Request interception for these headers disables the browser HTTP cache.

**Politeness.** `robots.txt` for the start URL's origin is honored by default for
the `sniffier` user agent token; a disallowed URL raises `CaptureError` (exit 1).
Use `respect_robots=False` / `--ignore-robots` only for sites you are authorized
to scan. An unreachable or 5xx `robots.txt` produces a warning and the scan
continues. Navigation answered with HTTP 429 or 503 (and no challenge) is retried
up to `--retries` times (default 2), honoring `Retry-After` up to 30 seconds and
otherwise backing off 2, 4, 8… seconds.

## Output and behavior

`result.save(directory)` creates or overwrites five UTF-8 files (six for a crawl):

| File | Contents |
| --- | --- |
| `endpoints.json` | Array of grouped endpoints with origins, query examples, statuses, counts, and 1–3 request examples |
| `apis.json` | Array of APIs (one per origin), each with its request count, tracker label, and endpoints (method, path template, query names, statuses, count for that origin, tracker label) |
| `raw.json` | Array of every selected request, including failed and unfinished requests |
| `summary.md` | Block notice (if any), labelled tracker count, method, origins, path template, query names, status codes, counts, tracker label, an `## APIs` section with one endpoint table per origin, a `## Trackers and analytics` section for tracker hosts, a `## Page loads` section for Next.js page fetches, capture issues, and scan warnings |
| `urls.txt` | Sorted unique full endpoint URLs with path templates; no query strings or metadata |
| `pages.txt` | Crawls only: the pages that loaded, in visiting order (removed when saving a single-page scan) |

Each raw record includes method, URL, resource type, repeated/blank query values,
request headers/body, status, response headers/body, UTC start time, Playwright
timing, total duration, error, and truncation flags. Durations and timing offsets
are milliseconds; Playwright's `startTime` is an epoch timestamp in milliseconds.
Unavailable timing phases remain `-1`; unfinished requests may have no duration.
Requests still awaiting a response retain the headers and body available at arrival.
Full headers (including cookies) are added after completion so pending network
metadata cannot block arrival listeners. The final wait also tracks callbacks
still collecting response data. Returned results are frozen copies, so callbacks
resuming during browser shutdown cannot modify a saved snapshot. A scan can finish
before an API responds even after the final wait; increasing `wait` or
`drain_timeout` extends observation but does not guarantee a server response.
The summary labels missing status codes `Not captured`, lists each capture issue,
and includes origins so third-party traffic is identifiable. It also reports
missing statuses, capture issues, and truncated response-body counts.
HTTP error responses are captured normally. Redirect hops are individual records;
the browser may not expose a redirect response body. Headers use Playwright's
combined dictionary representation, so duplicate header lines are not retained.

JSON media types (including `+json`) are parsed when valid. Objects/arrays are also
recognized in mislabeled bodies; non-JSON scalars such as `text/plain` `null` stay
text. URL-encoded forms become dictionaries of value lists. Media types are case
insensitive. Other bodies are UTF-8 text with replacement characters for invalid bytes.
Retained bodies are truncated after 1 MiB by default, before parsing. When
redaction is enabled, truncated bodies are fully masked because partial data can
hide the name of a secret field. Playwright buffers a completed response before
Sniffier truncates it, so this limit bounds retained output, **not peak browser memory**.
Streaming requests still in flight when capture stops retain their available
metadata and an explanatory error instead of waiting indefinitely for their bodies.

Grouping uses uppercase method plus path template. Numeric segments, UUIDs,
hex strings of at least 16 characters, and slugs of at least 32 characters containing
a hyphen or underscore become `{id}`. Masked token path segments also become `{id}`.
The same method/path on multiple hosts shares a group whose `origins` lists each
host. Query names merge across requests; each retains up to `max_examples` unique
values (default 3, allowed 1–3). Heuristics may group a static hash-like route as an ID.

Secret masking is enabled before results leave the SDK: authorization and cookie
headers, API keys, password/token/session fields, URL credentials, and recognizable
token-like values are replaced by `[REDACTED]`. URLs in headers/bodies are sanitized
too, and URL fragments are removed. Masking is heuristic and can also mask ordinary
long identifiers. Standard UUID identifiers are preserved unless they occur in a
secret field or authorization value. Nested URLs in query values are sanitized,
with a bounded nesting depth. Review output before sharing it. `redact=False` / `--no-redact`
preserves the original captured values.

## Development

```bash
python -m pip install -e '.[dev]'
playwright install chromium
pytest -q
ruff check src tests
ruff format --check src tests
mypy
python -m build
```

Tests use an ephemeral Python HTTP server on `127.0.0.1`; they never scan external
sites. Browser integration tests cover fetch/XHR, path templates, filters, JSON and
form bodies, failed requests, redirects, truncation, timeouts, delayed response
headers/bodies, bounded final waits, shutdown races, interactive event processing,
plain URL output, output redaction, multi-page crawling (queue order, limits,
scope, scrolling, delays, robots.txt, blocked hosts), and SDK/CLI parity (excluding capture timestamps and
timings that naturally vary). Chromium must be installed for these tests; missing
browser binaries fail visibly instead of silently skipping acceptance checks.

Users are responsible for following the terms of service of the sites they scan.

Captures describe traffic observed in the browser during the scan. Framework page
prefetches and analytics can use fetch/XHR too; use domain/path filters to focus on
your API. Calls made by a website's server to another server are outside this
browser capture, and endpoints that were never requested cannot be inferred from
a single page load. `crawl` expands browser coverage to more pages; it still only
sees requests the browser makes, and pages behind forms, buttons, or other actions
that are not plain links are not visited automatically.
