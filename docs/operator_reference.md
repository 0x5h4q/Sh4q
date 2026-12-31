# Operator Reference

This reference describes the commands and options used to run and inspect an
authorised Sh4q scan. Sh4q is discovery-only: use it only for targets you own
or are explicitly permitted to assess.

## Scan Modes

```bash
sh4q scan example.com
```

The default scan runs native DNS, HTTP, and certificate-transparency discovery.

Progress output is detailed by default. Use `--progress quiet` for scripts or
scheduled jobs when only the final scan summary is needed.

```bash
sh4q scan example.com --progress quiet
```

For automation, emit one JSON object per lifecycle update:

```bash
sh4q scan example.com --progress jsonl
```

JSONL progress includes Gate 1, stage attempts, retries, timeouts, errors,
stage completion, and the final scan summary. Discovery records and evidence
remain available through the database and normal result commands.

Directory/content discovery is not enabled by any profile. It is available as
a separately bounded, operator-supplied wordlist stage and requires explicit
opt-in with `--directories <wordlist-file>`.

Certificate transparency runs by default and often returns the largest set of
names a scan finds, but those names are only names. Resolving them and probing
the ones that answer is a large traffic increase, so it is opt-in:

```bash
sh4q scan example.com --sub
```

`--sub` runs Subfinder and then resolves and probes the discovered names. To
resolve names found by certificate transparency without Subfinder, use a
template that lists only the `resolve` stage. If the first scan used
`--config`, repeat it on the follow-up. Without it the second run falls back
to a target-only scope on ports 80/443, which for a private-address lab scope
refuses every address the first run resolved. The command printed under
**Next** at the end of a scan already carries whichever scope selector that
run used, so running it as printed is safest.

A list you already hold -- from a prior scan, a client inventory, or a
certificate dump -- can be checked the same way:

```bash
sh4q scan example.com --hosts-file candidates.txt
```

The file takes one hostname per line. URLs, `host:port` pairs, mixed case,
trailing dots, and `#` comments are all accepted and normalised; at most 500
names are allowed and an oversized file is refused rather than truncated.
Every name is authorised before it is contacted, so a list may safely contain
out-of-scope entries -- they are refused at Gate 2 and recorded. Supplying a
list enables resolution on its own.

`--sub` takes the subdomain names found during the scan, from certificate
transparency or Subfinder, resolves up to 500 of them, and probes up to 200
that answer. Both stages draw on the same shared request budget, so a large
name list may exhaust it; the refusals are recorded.

Profiles enable tested passive bundles:

```bash
sh4q scan example.com --profile web
sh4q scan example.com --profile full
```

`web` resolves and probes the names the scan discovers, then extracts
JavaScript from everything that answered. It needs no external tools, which
makes it the widest result available from a clean installation.

It is not a quick scan. Resolution is bounded to 500 names and probing to 200,
and those run at `rate_limit.requests_per_second`, so on a target with many
certificate-transparency names a profile scan runs for minutes. A real run
against a target with 907 names took twelve at one request per second. The
scan states the bounds and the rate before it reaches those stages, so the
cost is visible before it is paid.

`full` additionally enables Subfinder, HTTPX enrichment, and URL history, and
requires those tools on `PATH`.

Before `v1.4.0`, `web` extracted JavaScript from the scan target alone: it did
not resolve discovered names, so on a target with many subdomains it examined
one host.

The following stages remain explicit opt-ins because they can be high-volume or
active:

```bash
sh4q scan example.com --katana
sh4q scan example.com --vhosts candidates.txt
```

Virtual-host and directory discovery both probe at most one request per second,
are capped at 500 and 200 candidates respectively, and draw on the same
`rate_limit.budget` as every other stage. Exhausting that budget stops further
probes and records the refusal rather than failing the scan.

Virtual-host discovery requires `--vhosts <candidates-file>` or
`--vhosts-from-scan SCAN_ID` (which implies the stage). A prior scan can
provide bounded domain candidates:

```bash
sh4q scan example.com --vhosts-from-scan SCAN_ID
```

## Scan Templates

A template is a named, reviewable recipe: it records the stages a scan runs, so
a long command does not have to be remembered, retyped, or reconstructed from
shell history before a repeat run.

```bash
sh4q scan example.com --template config/example-template.yaml
```

Sh4q prints the template name and its stage list before the scan starts.

```yaml
schema_version: 1
name: passive-web-inventory
stages:
  - sub
  - httpx
  - url-history
  - js
  - js-bundles
```

Fields:

| Field | Required | Meaning |
| --- | --- | --- |
| `schema_version` | yes | Must be `1`. Unsupported versions fail before any network activity. |
| `name` | yes | Shown before the scan runs. |
| `stages` | yes | Any of `sub`, `resolve`, `httpx`, `url-history`, `js`, `js-bundles`, `katana`, `vhosts`, `directories`. No duplicates, no unknown names. |
| `config` | no | A configuration file, resolved relative to the template. Omit it to derive a narrow scope from the target on the command line. |
| `hosts_file` | no | A list of hostnames to resolve and probe alongside anything discovered. |
| `vhosts_file` | no | Candidate file for the `vhosts` stage. |
| `directories_file` | no | Candidate file for the `directories` stage. Required whenever `directories` is selected. |

A template declares stages and configuration, so it cannot be combined with
`--config`, `--profile`, or any stage flag. Supplying one is an error rather
than a silent override, and the conflicting option is named:

```text
sh4q: error: --template cannot be combined with --sub; the template already
declares stages and configuration
```

A template selects existing bounded stages. It does not bypass Gate 1, Gate 2,
request budgets, evidence retention, or provenance, and it cannot enable an
active stage implicitly: `katana`, `vhosts`, and `directories` are only ever
run when the template lists them by name.

## Stage disclosure and dry-run

Before every scan starts, Sh4q prints a disclosure table listing each stage
that will run, its risk level (`passive`, `active-low`, or `external`), the
external tool it requires (if any), whether that tool is on `PATH`, and the
effective bound (timeout, max candidates, or request budget). Active-low and
external-controlled stages are visually distinct from passive ones.

```bash
sh4q scan example.com --template config/example-template.yaml
```

If a selected stage requires an external tool that is not on `PATH`, Sh4q
fails before Gate 1 with one combined message naming every missing tool and
how to install them:

```text
Scan cannot start because requested optional tools are missing.

Missing:
  subfinder  required by a selected scan stage
  katana     required by a selected scan stage

Install:
  go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  go install -v github.com/projectdiscovery/katana/cmd/katana@latest

Run `sh4q doctor` to check all optional dependencies.
```

### Dry-run

`--dry-run` performs Gate 1, prints the resolved scope, the stage disclosure
table, the worst-case request budget, and the planned third-party disclosures,
then exits without making a single network request. It is safe to show to a
supervisor or client before touching any infrastructure:

```bash
sh4q scan example.com --dry-run
```

With `--config`, the dry run uses that configuration's scope and bounds:

```bash
sh4q scan example.com --config scope.yaml --dry-run
```

## Configuration

Use `--config path.yaml` to define scope, ports, rate limits, timeouts, output,
and adapter bounds. Without a config file, the target and its subdomains are
allowed on ports 80 and 443.

`logging` is not a configuration key. Earlier releases accepted a
`logging.level` and `logging.structured` block that nothing read; the schema no
longer defines it, and a file that still contains a `logging` block loads with
that block ignored. Sh4q prints directly and imports no logging module, so there
is no log level to set.

`scope.ports` does two things: it authorizes destinations, and it decides which
origins the HTTP stage probes. Every authorized port is probed. A port with an
unambiguous scheme uses it -- 80 and 8080 over HTTP, 443 and 8443 over HTTPS --
and any other port is probed over both, since guessing wrong would skip a
service silently. An empty port list authorizes every port, in which case the
well-known pair is probed rather than an unbounded sweep.

Virtual-host and directory discovery sweep a single origin rather than every
authorized port, so a candidate list is not multiplied by the port count. They
prefer HTTPS when it is authorized.

```yaml
schema_version: 1

scope:
  targets: ["example.com"]
  excluded: []
  ports: [80, 443]
  allow_private_addresses: false

rate_limit:
  max_concurrent: 3
  requests_per_second: 2.0
  budget: 1000

timeout:
  dns_seconds: 5.0
  http_seconds: 10.0

output:
  directory: "./sh4q-output"
  format: "json"

adapters:
  httpx:
    max_endpoints: 200
    timeout_seconds: 120.0
```

### What a scan disclosed

Every scan prints what it is about to tell third parties, before it tells them:

```text
[~] DISCLOSE this scan may tell: api.certspotter.com, crt.sh, subfinder passive sources, web.archive.org, system resolver
```

It is printed, never prompted — the same command runs under `--progress jsonl`
and from a scheduled job, and a confirmation would hang both. Stopping the scan
is the control; the line exists so the decision is informed.

Afterwards, the same ledger is readable from the database:

```bash
sh4q results --latest --target example.com --disclosures
```

```text
  SERVICE                         VIA                 FIDELITY   SUBJECTS
  ------------------------------  ------------------  ---------  --------
  api.certspotter.com             native              observed   1
  crt.sh                          native              observed   1
  subfinder passive sources       subfinder           declared   1
  web.archive.org                 url-history         declared   1
  system resolver                 native              observed   1210
```

Two tiers, because Sh4q cannot honestly claim more than it knows. **Observed**
means Sh4q made the request, so the service and the subject are both known.
**Declared** means an external tool made requests Sh4q never saw: only what the
tool is documented to contact is listed, and that changes with its version.
Treat a declared row as weaker evidence than an observed one.

`SUBJECTS` counts distinct hostnames disclosed, not requests sent — one name
resolving to six addresses is six requests and one disclosure. The resolver is
usually the largest row, which is the point: a scan that resolves 1210 names
tells whichever resolver the host uses about 1210 hostnames, one at a time.

The ledger is read from durable evidence rather than recorded separately, so it
also answers the question for scans already on disk.

### What a defender would have seen

The disclosure ledger answers *who did this tell about my target*. The detection
view answers the other half, from the target's side:

```bash
sh4q results --latest --target example.com --detections
```

```text
    SIGNAL                      EVENTS    RATE/S    LOG SOURCE
    --------------------------  --------  --------  ------------
    subdomain_enumeration          781      4.28    dns
    http_probing                   121      1.01    webserver
    directory_enumeration            6      0.19    webserver
    certificate_transparency      1750      8.04    not visible
    passive_subdomain_adapter     1211      9.32    not visible
    historical_url_retrieval      5000    108.99    not visible

    3 stages never contact the target, so nothing on its
    side records them. A rule for those could never fire, so
    none is written:
      certificate_transparency
      passive_subdomain_adapter
      historical_url_retrieval
```

**The rate is events over each stage's own recorded duration**, read from the
`stage_metrics` evidence every run writes — not the span between evidence rows,
and not the whole scan. Both of those were tried and both were wrong. Evidence
`captured_at` records when a row was *written*: the directory stage probes every
candidate with a 1s pause, then returns them together, so six rows landed within
0.195s of each other and the span gave **30.89 requests per second for six
requests over 31 seconds**, which projected to a threshold of 926. The whole-scan
span fails the other way, counting the minutes between stages as time the target
spent being probed. A rate shown as `?` means the stage left no duration in the
record, so none could be measured — those rules carry the floor threshold and
say so in their description.

The invisible rows are the useful ones. Certificate transparency, Subfinder and URL
history retrieve their answers from third parties, so no log on the target's
side records them — a detection artifact claiming coverage of passive
reconnaissance would be false. You cannot detect the stage that found your
subdomains, only the stage that probed them.

Exporting writes one Sigma rule per detectable signal:

```bash
sh4q export --latest --target example.com --format sigma --output detections/
```

`sigma` is the only format whose `--output` is a directory: a defender would
have to split a single file before use. Alongside the rules it writes
`telemetry.jsonl`, one line per signal, carrying the measurements each rule was
derived from.

Each file is two YAML documents: the events, and a correlation counting them.

```yaml
title: Many DNS lookups for distinct names in one zone (events)
id: fdac2dad-9fd1-519b-b124-c2b79039a855
name: sh4q_subdomain_enumeration_events
logsource:
  category: dns
detection:
  selection:
    query_type: 'A'
  condition: selection
level: informational
---
title: Many DNS lookups for distinct names in one zone, in a short window
id: 1fb34666-9bbf-584f-8f28-67d9e6da1157
description: >
  Derived from a real Sh4q scan of example.com, which
  produced 1065 observable event(s) over 84s (12.69/s).
  At that rate a 60s window sees about 761; the
  threshold is half, so a slower scan still trips it.
correlation:
  type: value_count
  rules:
    - sh4q_subdomain_enumeration_events
  group-by:
    - src_ip
  timespan: 60s
  condition:
    gte: 380
    field: query_name
level: medium
```

The base rule alone matches ordinary traffic, which is why it is
`informational`; only the correlation is an alert. `value_count` rather than
`event_count` because reconnaissance is **breadth** — many distinct names from
one source — not request volume.

The single-document aggregation form (`condition: selection | count(x) by y >
n`) is deprecated Sigma and pySigma rejects it, so the first version of this
exporter produced files no pipeline would load. Rule `id`s are UUIDs derived
deterministically from the signal name, so re-exporting updates the rule a
defender already tuned instead of looking like a new one.

Validate the output against Sigma's own parser with `pip install sigma-cli`
and `sigma check detections/`; `tests/test_detection_sigma_validation.py`
does the same under `run_offline_tests.py --include-integration`.

Parsing is not conversion. To prove a backend can turn a rule into a query,
install its backend package and convert it. The Splunk CLI needs
`--without-pipeline` here because these rules carry no processing pipeline:

```bash
pip install pysigma-backend-splunk
sigma convert -t splunk --without-pipeline detections/sh4q_*.yml
```

`tests/test_detection_sigma_backend.py` performs the same conversion and
asserts that the distinct count, fixed window, grouping and threshold survive.
It is skipped loudly when no backend is installed.

ATT&CK tags are checked as well. pySigma downloads the enterprise ATT&CK
bundle on first use and caches it under `~/.cache/pysigma/mitre_attack`; once
cached, validation runs offline. If the data cannot be loaded, the test names
that one unchecked item rather than passing silently.

**The threshold is measured, not guessed.** It comes from what the scan actually
did, so there is nothing to argue about — the rate is in the description next to
it. The rate is then projected onto a fixed 60-second window, because the
measured span is a property of this scan's rate limit, not of the behaviour: a
scan throttled across 17 hours produced `timeframe: 62813s` with a threshold of
1887 before that projection, which is a rule that can never fire. Halving the
projected count is deliberate headroom, so a scan slower than the one measured
still trips the rule.

**Two stages can be one detection.** `http_probing` and `virtual_host_probing`
generate byte-identical Sigma — `category: webserver`, `cs-method: GET`,
distinct `cs-host` per `c-ip` — because nothing in that taxonomy separates
fuzzing a Host header from probing many hosts. Exported separately they were two
rules over the same events with thresholds of 12 and 16, so the lower always
fired first and the other could never contribute anything. They are now one
rule, from the combined measurement, in a file named for both signals. The
`telemetry.jsonl` still reports each signal separately, because they remain
distinct Sh4q behaviours even where they are one detection.

**A rate needs enough events to be a rate.** Below 30 observations the view
marks it `~` and the rule says what it rests on. A real scan probed two
endpoints in 4.85s; 0.41/s read identically to the 302-event measurement beside
it and projected to a threshold of 12 distinct hosts a minute, which ordinary
CDN or proxy traffic clears. Merging also resolves this where it applies: the
thin stage is measured together with whatever shares its detection logic.

Rules are a starting point, not a drop-in. Field names (`query_name`, `src_ip`)
follow the Sigma DNS and webserver taxonomies and will need mapping to whatever
your pipeline actually calls them. Like the ledger, this is read from durable
evidence, so it works on scans already on disk — and `--scan` scopes it to one
run, where averaging several is misleading.

### Certificate-transparency sources

Which CT services a scan contacts is declared, not fixed:

```yaml
certificate_transparency:
  sources: ["certspotter", "crt.sh", "crt.name"]   # the default
```

Setting `sources: []` skips the stage entirely. That is worth doing when the
target is already a subdomain: certificate transparency searches for subdomains
*of the target*, so it hunts for sub-subdomains, which rarely exist, while
costing minutes and a disclosure to every configured service.

All three sources are default because provider failure is the normal case:
on one engagement run, `certspotter` returned 176 names, `crt.sh` timed out
as it often does, and `crt.name` returned 1750, and the stage keeps whatever
the others returned. The default set is disclosed before the scan runs (see
the pre-scan third-party list), so the third party is never a surprise.

Narrowing the list is the disclosure control in the other direction: a scan
configured with one source discloses to one service. Each source is another
party that learns which domain you are interested in, and narrowing it is
your decision rather than a property of the code. An unknown name is
rejected when the config loads, before any network activity.

### Coverage

Two bounds decide how much of what a scan finds it goes on to check:

```yaml
enrichment:
  max_names_resolved: 500    # discovered names to resolve
  max_hosts_probed: 200      # of those that resolved, how many to contact
  max_historical_urls: 5000  # URLs kept from --url-history
```

**The request budget is usually not the limit.** A real scan of a large estate
used 316 of its 900 requests while leaving 711 discovered names unexamined:
raising the budget would have changed nothing, because the bound that bit was
`max_names_resolved`. Check which one is actually binding before adjusting
either — `results --names` reports how many names were left past the bound.

Raising `max_names_resolved` costs DNS lookups, which are fast and not drawn
from the request budget. Raising `max_hosts_probed` costs HTTP requests, which
are, and which are rate limited. Raising `max_historical_urls` costs nothing at
all -- the Wayback CDX API returns everything in one call and the bound only decides
how much is kept -- and it is the bound that binds most often: one target
returned 14658 URLs against a default of 5000.

**When more names are found than the bound allows, the ones checked are a
sample, not a prefix.** Names you supplied with `--hosts-file` are taken first,
then names more than one source agrees on, then an even spread across the sorted
remainder. This matters when reading a result: an earlier version took the
alphabetically first N, which on a real target spent 62% of a 500-name budget on
hostnames beginning with `c` and never reached anything after `m`. The selection
is deterministic — the same input always produces the same set — but absence
from the checked set is not evidence of absence. Raise the bound instead.

`requests_per_second` is the main control over how long a scan takes. The
default of 2.0 is deliberately conservative. Raising it shortens a scan
proportionally and increases the load placed on the target, which is the
operator's decision to make and to have authorised.


Private or reserved address access is denied by default. Enabling
`allow_private_addresses` is an explicit policy decision and should be limited
to controlled test environments.

`schema_version: 1` identifies the configuration contract. New files should
declare it explicitly. Existing unversioned files are treated as legacy version
1 files, while unsupported or malformed versions are rejected before any scan
or network activity starts.

## Inspecting Results

Every read command takes `--database`. It defaults to `./sh4q-output/sh4q.db`,
so it can be omitted only when the scan used the default `output.directory`:

```bash
sh4q results --database ./engagements/acme/sh4q.db --latest --target acme.example --names
```

A scan whose config sets `output.directory` writes elsewhere, and the commands
Sh4q suggests at the end of such a scan already carry the flag. Copy them
rather than retyping, or a read command will quietly inspect a different
database -- or an empty one.

### Malformed records and storage errors

A stored JSON field that cannot be decoded is reported, not fatal. `results`
and `show` skip the affected row, print how many were skipped, and name up to
three record identifiers where the table provides one. `export` reports the
same count and still writes the rows it could read. Event recovery moves an
undecodable payload to `DEAD_LETTER` with the decode error instead of retrying
it on every scan.

A database that cannot be opened or read produces one actionable line naming
the path and the operation, not a traceback. The prefix depends on where it
happens: `sh4q: error:` when the schema check fails, `Scan failed` during a
scan, or `Storage error` from a read command that fails later. A schema-version
failure is reported at the same point and in the same form as before.

List recorded scans and inspect one overview:

```bash
sh4q scans
sh4q show --latest
sh4q show --scan SCAN_ID
```

List assets by type or source:

```bash
sh4q results --latest --type domain
sh4q results --latest --type url --source vhost-discovery
sh4q results --latest --type technology --details
sh4q results --latest --type javascript --js-kind endpoint_reference
```

Use `--target`, `--limit`, `--category`, `--status`, and
`--source-endpoint` to narrow output. Use `--failures` to inspect recorded
provider, DNS, HTTP, and adapter failures.

Durable event state is available for recovery and troubleshooting:

```bash
sh4q events --status FAILED --details
sh4q events --target example.com
```

### Name composition

Certificate transparency returns every name a certificate was issued for, and
hosting panels request certificates for service subdomains on every hosted
domain. A large share of a CT result can therefore be names that were never
deployed.

```bash
sh4q results --latest --target example.com --names
```

```text
  Hostnames                  908
    resolved                 172
    did not resolve          329
    not checked              407   (run with --sub)

  Service-prefix names       524 (58% of the total)
    of those, resolved       0
```

A prefix is a hint, not a verdict -- an organisation may genuinely run
`mail.example.com`, and a service-prefix name that resolves is counted as
resolved rather than dismissed. The figure that settles it is how many of them
answered, which requires `--sub` or `--hosts-file`; names nothing tried are
reported as not checked rather than as failures.

### Response attributes

Every HTTP probe records the cookie attributes and review headers the server
sent. No extra request is made; these come from responses the scan already
fetched.

```bash
sh4q results --latest --target example.com --response-attributes
```

```text
  https://example.com/
    cookie  PHPSESSID    no Secure, no HttpOnly, no SameSite
    headers not sent: content-security-policy, strict-transport-security, x-frame-options
```

Cookie **values are never recorded** -- only the name and its attributes --
because a value is frequently a live session token and evidence is written to
disk and included in exports.

Sh4q does not grade these. A missing `Secure` flag on a host that redirects to
HTTPS and sets no cookie over plaintext is a different matter from the same
flag missing on a host that serves both; a missing `Content-Security-Policy`
on a static page is not the same as one on an application. The record is
factual and the judgement is the reader's.

### Inventory history

`first_seen` and `last_seen` are graph-wide timestamps on each asset. They are
not scan timestamps: selecting a scan restricts the rows to the assets that
scan owns, but it does not reset when those assets first existed. That
distinction is what `scan_assets` preserves.

```bash
sh4q results --latest --target example.com --history
```

```text
  Scan     be2174b5...
  TYPE        VALUE                                           FIRST SEEN            LAST SEEN             ORIGIN
  ----------  ----------------------------------------------  --------------------  --------------------  ----------
  domain      api.example.com                                2025-12-31T12:00:00Z  2026-02-10T12:00:00Z  returning
  domain      new.example.com                                2026-02-01T00:00:01Z  2026-02-10T12:00:00Z  new
```

`new` means the asset was first recorded at or after the selected scan started;
`returning` means it predates that scan. Without `--latest` or `--scan`, the
view shows every asset for the target and omits the origin column. A database
that predates the timestamp columns shows `-` rather than inventing a date,
and `unknown` for the origin.

JSON and CSV asset exports carry `first_seen` and `last_seen`. The technology
CSV carries the technology node's timestamps; the HTTP-inventory CSV carries
the endpoint's. The HTML report adds First seen and Last seen columns to its
asset table. `--history` is read-only and changes no ownership.

## Export and Comparison

```bash
sh4q export --latest --format json --output scan.json
sh4q export --latest --format csv --output assets.csv --alive http
sh4q export --latest --format html --output report.html --redact
sh4q diff --before BEFORE_ID --after AFTER_ID --format text
```

The HTML report is self-contained and can be opened offline. The asset table
is the verified scan-owned surface; the JavaScript, vhost, and directory
sections contain bounded observations that still require operator review.
Observation labels are explained under [Reading Observations](#reading-observations);
neither label is a security finding.

`--redact` replaces the value of query parameters whose key looks like a secret
(`token`, `api_key`, `password`, and similar) with `[REDACTED]`, and drops URL
fragments. It covers every URL-bearing field in the export, including the
technology and HTTP-inventory endpoint columns, the JavaScript observations, and
the report's vhost, directory and failure rows. Anything else is left
byte-for-byte, so a redacted export differs from the observation only where a
secret was removed.

Because that can legitimately be nowhere, the export reports what it did:

```text
  Exported 1460 asset(s) from scan be2174b5... to report.json
  Redaction rewrote 0 of 374 URL-bearing field(s).
```

A zero there means this scan recorded no secret-like query parameters, not that
redaction failed. Redaction changes only the exported file: the SQLite database
and raw evidence keep the original values, may contain sensitive target data,
and should be reviewed before distribution.

## Reading Observations

Virtual-host and directory discovery do not report what exists. They report
how a server's response to a probe **differed from a baseline**, and leave the
judgement to the operator. Both stages label every result, and the labels mean
specific things.

### Virtual hosts

A virtual-host probe sends a different `Host:` header to the *same* address.
The baseline is the response the server gives for the scan target's own name.
Each candidate is then compared against it.

| Label | Terminal | Meaning |
| --- | --- | --- |
| `default_vhost_match` | `[-] vhost ... same as the default host` | The server returned the same response as the baseline. It is not configured for this name and fell through to its default site. Not interesting. |
| `candidate_observation` | `[!] VHOST ... responds differently to this name` | The server answered this name differently, which is consistent with a separate virtual host being configured. Worth a look. |

`candidate_observation` is not proof. A different response can also come from
an error page, a redirect, a load balancer, or content that varies per request.
Sh4q reports the difference it measured and stops there.

### Directory paths

A directory probe requests a path and compares the response to two baselines:
the site root, and a **randomly generated path that cannot exist**, which
reveals what this particular server's "not found" looks like.

| Label | Terminal | Meaning |
| --- | --- | --- |
| `not_found_match` | `[-] path ... matches this server's not-found response` | The response matched the not-found baseline, repeated the root page (a soft 404), or carried the same error status. The path is absent. |
| `candidate_observation` | `[!] PATH ... distinct response` | The response differed from both baselines. Something is there. |

The random-path baseline matters: comparing only against the site root would
label every ordinary 404 as a candidate, because a 404 page never looks like a
homepage.

A `not_found_match` stays in the evidence record — it is part of what was
probed — but does not become a scan asset. That is why the evidence count and
the asset count differ.

### Stage statuses

`sh4q show` ends with a Stages table, and its STATUS column is the durable
record of what each stage did. A scan prints these as they happen; the table is
what survives to be read later.

| Status | Meaning |
| --- | --- |
| `completed` | The stage ran to the end and kept everything it found. |
| `truncated` | A bound cut it short. It kept what it had and recorded how much it never reached -- see the `INCOMPLETE` line in the scan output for the counts. |
| `retry_exhausted` | A stage reported a transient failure on every attempt. Results from the attempts are kept; the FINDINGS column says how many. |
| `timeout_exhausted` | The stage deadline fired on every attempt, and the stage retries on timeout. |
| `timeout` | The deadline fired and this stage does not retry on timeout, because it already spends a large bounded budget. |
| `error` | The stage raised. Generic exceptions are never retried. |
| `skipped` | Preflight refused to run the stage, usually a missing dependency. |
| `interrupted` | The scan was interrupted while this stage was running. Unfinished events stay recoverable on the next run. |
| `cleanup_error` | The stage finished, but releasing its resources failed. Its results are unaffected. |

Only `completed` means the whole stage. **`truncated` and `retry_exhausted` both
carry real results** -- a truncated stage is not a failed one, and reading its
FINDINGS as zero would be wrong. What it does mean is that the stage did not see
everything it was asked to, so absence from the results is not evidence of
absence on the target.

### JavaScript extraction

Extraction is a bounded, pattern-based read of already-authorised responses. It
does not execute scripts, follow references, or render pages, and what it finds
reflects that:

- References come from HTML and inline script text up to a byte ceiling, so a
  large page is sampled rather than read in full.
- A reference is lifted out of surrounding syntax, so trailing punctuation and
  JavaScript escapes are trimmed from it. One real scan produced 26 values
  carrying the escape from their own string literal.
- URL-shaped strings in a bundle are extracted whether or not they are
  endpoints. Minified libraries carry their own test vectors, and values like
  `http://a` or `https://a@b` are observations of text, not destinations.
- `secret_like_pattern` matches shapes, not secrets. A deliberately vulnerable
  application will produce planted matches, and a real one may produce none.
- Every reference is authorised before it becomes an asset. The listing marks
  which were refused; see [What a scan disclosed](#what-a-scan-disclosed) for
  the related question of who was told.

### Output markers

| Marker | Meaning |
| --- | --- |
| `[!]` | An observation worth review |
| `[+]` | An authorised asset was stored |
| `[x]` | Gate 2 refused a destination. Expected policy behaviour, not a failure |
| `[-]` | A negative result, or an error |
| `[~]` | Progress |

Colour is used only when output is an interactive terminal. Piped or
redirected output is plain text, and setting `NO_COLOR` disables colour
entirely.

## Optional Dependencies

```bash
sh4q doctor
```

This reports whether optional external tools are available. A missing optional
tool does not affect the native scan, but requesting that stage will stop the
scan before execution.
