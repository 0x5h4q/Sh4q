# Known Limitations

This list describes the v1.5.0 boundary. Read it before judging scan output.

## Discovery and providers

- Certificate-transparency services can time out, return errors, or rate-limit requests.
- Subfinder output varies with provider availability, configuration, cache state, and network conditions.
- Passive names can be stale, wildcard-generated, or nonexistent.
- Discovered-host DNS resolution and HTTP probing are bounded by `enrichment.max_names_resolved` (default 500) and `enrichment.max_hosts_probed` (default 200). Raising them raises the stage deadlines with them, since both deadlines are derived from the bound rather than fixed; a large bound still takes proportionally longer, and the stage reports how many names it never reached if it runs out of time anyway. Both are configurable; see [Configuration](configuration.md) before assuming the request budget is what limited a scan.
- Names are drawn from certificate transparency and Subfinder, plus any list supplied with `--hosts-file`.
- Historical URLs are bounded by `enrichment.max_historical_urls` (default 5000). One real target returned 14658, so this bound binds often.
- When more names are found than the bound allows, the selection is **not** the first N. Operator-supplied names come first, then names more than one source agrees on, then an even spread across the sorted remainder. Taking the alphabetically first N spent 62% of a 500-name budget on hostnames beginning with `c` and never reached anything after `m`. The selection is deterministic, but it is a sample: raise the bound rather than infer absence from it.
- Historical URLs are selected the same way, spread across hosts rather than truncated. Truncating kept 5000 of 14658 and the loss was systematic rather than proportional: one host was 91% of what survived, 20 hosts appeared out of 51, and all 30 `https` URLs were discarded — not because they mattered less, but because `http://` sorts before `https://`.
- A stage cut off at its deadline keeps what it completed rather than discarding it. `discovered-dns`, `discovered-http`, `vhost-discovery`, `directory-discovery`, `http`, `ct`, and `javascript-bundles` all do this. `discovered-dns`, `discovered-http`, and `directory-discovery` additionally report how much they never got to: names never queried, hosts never contacted, candidates never probed. A partial stage is never presented as a whole one, and a cancelled stage that preserved nothing is reported as incomplete rather than as an empty success.
- Two stages do not preserve partial results, deliberately:
  - `javascript-extraction` has a single awaitable step, so either it completes or there is nothing to keep.
  - `httpx-fingerprint` is one external process bounded by its own shorter timeout, already reported as an adapter execution failure.
- Transport exceptions with empty messages are reported with their exception class and phase so provider or TLS failures remain diagnosable.
- **A scan is not proof that every asset was found.**

## DNS and HTTP

- DNS results reflect the resolver and network conditions at scan time.
- NXDOMAIN, timeout, SERVFAIL, and no-answer conditions are observations, not permanent facts.
- HTTP `403`, `404`, and `500` responses still prove that an endpoint responded.
- A timeout does not prove that a host is permanently down.
- Redirects outside configured scope are blocked, which may prevent a final application page from being observed.
- Interrupted network or adapter calls restart on a later scan rather than resuming mid-call.

## Technology observations

- Technology matching is performed locally against responses already admitted by Sh4q. It does not create a second fingerprinting request.
- Exact versions appear only when an inspected header, meta value, script path, stylesheet path, cookie, or HTML marker explicitly exposes one.
- A `403` or `404` still means an HTTP server responded. It does not mean access was granted or the application is healthy.
- Sh4q does not grade technology observations or response attributes. The record is factual and the judgement is the reader's.

## JavaScript extraction

- Extraction does not execute scripts, follow references, or render pages.
- References come from HTML and inline script text up to a byte ceiling, so a large page is sampled rather than read in full.
- URL-shaped strings in a bundle are extracted whether or not they are endpoints. Minified libraries carry their own test vectors, and values like `http://a` or `https://a@b` are observations of text, not destinations.
- `secret_like_pattern` matches shapes, not secrets. A deliberately vulnerable application will produce planted matches, and a real one may produce none.
- Sh4q does not validate credentials or automatically request extracted URLs.

## Active discovery (katana, vhosts, directories)

- Katana runs with bounded crawl depth, duration, response size, retries, and redirects. Only same-scope HTTP(S) URLs are retained. Katana is not enabled by the `web` or `full` profiles.
- Virtual-host and directory discovery probe at most one request per second, are capped at 500 and 200 candidates respectively, and draw on the same `rate_limit.budget` as every other stage.
- Virtual-host and directory results are **response differences against a baseline**, not proof that a host or path exists. They are observations for operator review.
- Directory/content discovery requires an operator-supplied relative-path wordlist (`--directories`). Virtual-host discovery requires a candidate file (`--vhosts`) or `--vhosts-from-scan`.

## Operational

- Live-provider results are variable. Expect minutes, not seconds, for profile scans: both profiles resolve up to 500 discovered names and probe up to 200 of them, one request at a time at the configured rate.
- GitHub Actions workflows are disabled (account billing lock); the offline suite is run locally before every release. The offline suite has never passed on GitHub.
- The default database (`./sh4q-output/sh4q.db`) may contain sensitive target data and must not be committed or shared without review.
- Not yet implemented: built-in scheduling, proxy configuration, comparison metadata for effective configuration and tool versions, public API, dashboard, worker queue, PostgreSQL deployment, authentication, or RBAC.


