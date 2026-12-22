# Operator Reference

This reference describes every `sh4q` command and option. Sh4q is discovery-only: use it only for targets you own or are explicitly permitted to assess.

```text
sh4q (*_*)/ - policy-controlled reconnaissance with evidence and scope checks.
```

## Command overview

| Command | Purpose |
|---|---|
| `scan` | Scan a target (runs discovery stages) |
| `show` | Show a persisted overview of one scan |
| `results` | View stored assets without writing SQL |
| `export` | Export one scan to JSON, CSV, HTML, or Sigma |
| `diff` | Compare scan-owned assets between two scans |
| `events` | Inspect durable event state |
| `scans` | List recorded scan runs |
| `doctor` | Check optional external-tool dependencies |

Every read command (`show`, `results`, `export`, `diff`, `events`, `scans`) accepts `--database` (default `./sh4q-output/sh4q.db`). Copy the command Sh4q suggests at the end of a scan rather than retyping it — if the scan used a custom `output.directory`, a read command without `--database` will inspect a different (possibly empty) database.

---

## `sh4q scan`

Scan a target.

```bash
sh4q scan example.com
```

### Scope and configuration

| Option | Meaning |
|---|---|
| `TARGET` (positional) | Hostname to scan, e.g. `example.com` |
| `-c, --config PATH` | Path to a YAML config file. Omitted: scope defaults to the target and its subdomains on ports 80/443 |
| `-t, --template PATH` | Path to a versioned YAML scan template that selects stages and configuration |
| `--dry-run` | Perform Gate 1 and print the resolved scope, stage list, bounds, and planned disclosures without making any network request |
| `-p, --profile {web,full}` | Enable a tested bundle of passive stages |

### Output

| Option | Meaning |
|---|---|
| `--progress {human,jsonl,quiet}` | `human` = detailed live progress (default); `quiet` = final summary only; `jsonl` = one JSON object per lifecycle update |

### Passive stages (observe without contacting anything beyond the authorised target)

| Option | Meaning |
|---|---|
| `-s, --sub` | Run the optional Subfinder adapter. Implies resolution. |
| `--hosts-file PATH` | Resolve and probe a supplied list of hostnames, in addition to anything discovered. Each is authorised before contact. |
| `-H, --httpx` | Run optional httpx technology enrichment on approved HTTP endpoints. |
| `-u, --url-history` | Run the opt-in passive Wayback URL-history adapter. |
| `-j, --js` | Run bounded passive extraction on authorised HTTP response samples. |
| `--js-bundles` | Fetch and passively parse a bounded set of same-scope JavaScript bundles. |

### Active stages (generate additional traffic against the target; never enabled by a profile)

| Option | Meaning |
|---|---|
| `-k, --katana` | Run the opt-in bounded Katana crawler for same-scope runtime URLs and XHR references. |
| `-V, --vhosts FILE` | Bounded virtual-host discovery using `FILE` as the candidate list (max 500 unique candidates). |
| `--vhosts-from-scan SCAN_ID` | Use domain assets from a prior scan as bounded vhost candidates. |
| `-d, --directories FILE` | Bounded directory discovery using `FILE` as the candidate wordlist (max 200 paths). |

`--vhosts` and `--vhosts-from-scan` cannot be combined.

### Stage profiles

| Profile | Additional stages |
|---|---|
| `--profile web` | Resolve and probe discovered names, then extract JavaScript (`--js`, `--js-bundles`). Needs no external tools — the widest result from a clean installation. |
| `--profile full` | Everything in `web`, plus Subfinder (`--sub`), HTTPX (`--httpx`), and URL history (`--url-history`). Requires those external tools on PATH. |

Neither profile enables `katana`, `vhosts`, or `directories` — those remain explicit because they are active.

### Template conflicts

`--template` cannot be combined with `--config`, `--profile`, or any stage flag (`--sub`, `--httpx`, `--url-history`, `--js`, `--js-bundles`, `--katana`, `--vhosts`, `--directories`). Supplying one is an error, and the conflicting option is named:

```text
sh4q: error: --template cannot be combined with --sub; the template already declares stages and configuration
```

### Pre-scan disclosure

Before every scan starts, Sh4q prints a disclosure table listing each stage that will run, its risk level (`passive`, `active-low`, or `external`), the external tool it requires (if any), whether that tool is on PATH, and the effective bound. Active-low and external-controlled stages are visually distinct from passive ones.

If a selected stage requires an external tool that is not on PATH, Sh4q fails **before Gate 1** with one combined message naming every missing tool:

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

`--dry-run` performs Gate 1, prints the resolved scope, the stage disclosure table, the worst-case request budget, and the planned third-party disclosures, then exits without making a single network request. Safe to show to a supervisor or client before touching infrastructure:

```bash
sh4q scan example.com --dry-run
sh4q scan example.com --config scope.yaml --dry-run
```

Every scan also prints what it may tell third parties before it runs:

```text
[~] DISCLOSE this scan may tell: api.certspotter.com, crt.sh, subfinder passive sources, web.archive.org, system resolver
```

It is printed, never prompted — the same command runs under `--progress jsonl` and from a scheduled job. Stopping the scan is the control.

### Coverage bounds

Two bounds decide how much of what a scan finds it goes on to check:

```yaml
enrichment:
  max_names_resolved: 500    # discovered names to resolve
  max_hosts_probed: 200      # of those that resolved, how many to contact
  max_historical_urls: 5000  # URLs kept from --url-history
```

The request budget is usually not the limit — check which bound is actually binding before adjusting either (`results --names` reports how many names were left past the bound).

When more names are found than the bound allows, the ones checked are a **sample, not a prefix**: operator-supplied names (`--hosts-file`) come first, then names more than one source agrees on, then an even spread across the sorted remainder. Absence from the checked set is not evidence of absence.

`requests_per_second` is the main control over how long a scan takes. The default of 2.0 is deliberately conservative.

### Interruption

Press `Ctrl+C` once. Sh4q prints:

```text
Scan interrupted by user.
Unfinished durable events will be recovered on the next scan.
```

Exit code 130. The interrupted scan remains visible through `sh4q scans`. A later scan may recover unfinished durable events, but an interrupted network or adapter call restarts rather than resuming mid-call.

---

## `sh4q show`

Show a persisted overview of one scan.

```bash
sh4q show --latest
sh4q show --latest --target example.com
sh4q show --scan SCAN_ID
```

Options:

| Option | Meaning |
|---|---|
| `--database PATH` | Path to the SQLite database (default `./sh4q-output/sh4q.db`) |
| `--target` | Select the latest completed scan for this target |
| `--scan SCAN_ID` | Show one scan run ID (mutually exclusive with `--latest`) |

The overview prints the verified surface (hostnames with addresses, addresses, HTTP hosts/endpoints, historical URLs, technologies, tech observations), stored record counts, failures, native request metrics, external adapter metrics, and a Stages table (name, status, attempts, findings, duration).

Stage statuses:

| Status | Meaning |
|---|---|
| `completed` | The stage ran to the end and kept everything it found. |
| `truncated` | A bound cut it short. It kept what it had and recorded how much it never reached. |
| `retry_exhausted` | A stage reported a transient failure on every attempt. Results from attempts are kept. |
| `timeout_exhausted` | The stage deadline fired on every attempt, and the stage retries on timeout. |
| `timeout` | The deadline fired and this stage does not retry on timeout. |
| `error` | The stage raised. Generic exceptions are never retried. |
| `skipped` | Preflight refused to run the stage, usually a missing dependency. |
| `interrupted` | The scan was interrupted while this stage was running. Unfinished events stay recoverable. |
| `cleanup_error` | The stage finished, but releasing its resources failed. Results unaffected. |

Only `completed` means the whole stage. `truncated` and `retry_exhausted` both carry real results — absence from the results is not evidence of absence on the target.

---

## `sh4q results`

View stored assets without writing SQL.

```bash
sh4q results --latest --target example.com --type domain
sh4q results --scan SCAN_ID --type url --limit 200
```

### Selection (mutually exclusive)

| Option | Meaning |
|---|---|
| `--scan SCAN_ID` | Show assets observed in one scan run |
| `--latest` | Show the latest recorded scan |

### Filters

| Option | Meaning |
|---|---|
| `--type {domain,ip,url,technology,javascript}` | Asset type |
| `--limit N` | Max rows (default 100; honoured as given, not silently clamped) |
| `--target` | Filter by root target |
| `--source` | Filter by source plugin |
| `--category` | Filter technology observations by category (requires `--type technology`) |
| `--status N` | Filter technology observations by HTTP status (requires `--type technology`) |
| `--details` | Show endpoint-level technology observations |
| `--failures` | Show recorded errors and provider failures |
| `--names` | Summarise hostnames by resolution outcome and leftmost label |
| `--response-attributes` | Show cookie flags and review headers per endpoint |
| `--disclosures` | Show which third parties this scan told about the target |
| `--detections` | Show what a defender would have seen, and what they could not |
| `--history` | Show first-seen and last-seen for each stored asset |
| `--js-kind {script_url,style_url,page_url,xhr_endpoint,endpoint_reference,secret_like_pattern}` | Filter JavaScript observations by kind (requires `--type javascript`) |
| `--source-endpoint PATH` | Filter JavaScript observations by source endpoint (requires `--type javascript`) |

Every listing states how much of the matching set it is showing (e.g. "Showing 100 of 194 technology observation(s)"). Use `--limit` to increase the view.

### Name composition

Certificate transparency returns every name a certificate was issued for, and hosting panels request certificates for service subdomains automatically. A large share of a CT result can be names never deployed:

```text
  Hostnames                  908
    resolved                 172
    did not resolve          329
    not checked              407   (run with --sub)

  Service-prefix names       524 (58% of the total)
    of those, resolved       0
```

A prefix is a hint, not a verdict. Names nothing tried are reported as not checked rather than as failures.

### Output markers

| Marker | Meaning |
|---|---|
| `[!]` | An observation worth review |
| `[+]` | An authorised asset was stored |
| `[x]` | Gate 2 refused a destination (expected, not a failure) |
| `[-]` | A negative result, or an error |
| `[~]` | Progress |

Cookie values are never recorded — only the name and its attributes.

---

## `sh4q export`

Export one scan to JSON, CSV, HTML, or Sigma.

```bash
sh4q export --latest --target example.com --format json --output scan.json
sh4q export --latest --target example.com --alive http --format csv --output alive.csv --force
sh4q export --latest --target example.com --format html --output report.html --redact
sh4q export --latest --target example.com --format sigma --output detections/
```

### Required options

| Option | Meaning |
|---|---|
| `--format {json,csv,html,sigma}` | Export format (required) |
| `--output PATH` | Output file or directory (required) |
| `--scan SCAN_ID` or `--latest` | Select the scan (required, mutually exclusive) |

### Optional options

| Option | Meaning |
|---|---|
| `--database PATH` | Path to the SQLite database |
| `--target` | Select the latest scan for this target |
| `--force` | Overwrite an existing output file (Sh4q refuses to overwrite otherwise) |
| `--redact` | Redact secret-like URL query values and drop URL fragments in the exported report |
| `--alive {http,dns}` | Export only domains with observed HTTP or DNS liveness evidence |
| `--type {technology,http-inventory}` | Export a structured technology or combined HTTP inventory view |

`sigma` is the only format whose `--output` is a directory: it writes one Sigma rule per detectable signal plus `telemetry.jsonl`. The rules are validated against pySigma's parser; an optional backend test converts them to a Splunk query.

Redaction replaces the value of query parameters whose key looks secret-like (`token`, `api_key`, `password`, and similar) with `[REDACTED]`, and drops URL fragments. It covers every URL-bearing field. Redaction changes only the exported file — the SQLite database and raw evidence keep the original values.

The export reports what it did:

```text
  Exported 1460 asset(s) from scan be2174b5... to report.json
  Redaction rewrote 0 of 374 URL-bearing field(s).
```

A zero means the scan recorded no secret-like query parameters, not that redaction failed.

---

## `sh4q diff`

Compare scan-owned assets between two scans.

```bash
sh4q diff --before OLDER_SCAN_ID --after NEWER_SCAN_ID
sh4q diff --before ID1 --after ID2 --format json
sh4q diff --before ID1 --after ID2 --format csv
```

Options:

| Option | Meaning |
|---|---|
| `--database PATH` | Path to the SQLite database |
| `--before SCAN_ID` | Earlier scan run ID (required) |
| `--after SCAN_ID` | Later scan run ID (required) |
| `--format {text,json,csv}` | Output format (default `text`) |

---

## `sh4q events`

Inspect durable event state.

```bash
sh4q events --target example.com
sh4q events --status FAILED --details
sh4q events --status DEAD_LETTER --limit 100
```

Options:

| Option | Meaning |
|---|---|
| `--database PATH` | Path to the SQLite database |
| `--status {PENDING,PROCESSING,FAILED,DEAD_LETTER,COMPLETED}` | Show only events with this status |
| `--limit N` | Max rows (default 25) |
| `--target` | Filter events by scan target |
| `--details` | Show individual durable event records and IDs |

Mainly useful for confirming discoveries completed, identifying retries or dead letters, and auditing recovery after interruption.

Event recovery: a stored JSON field that cannot be decoded is reported, not fatal. Event recovery moves an undecodable payload to `DEAD_LETTER` with the decode error instead of retrying it forever.

---

## `sh4q scans`

List recorded scan runs.

```bash
sh4q scans
sh4q scans --limit 20
```

Options:

| Option | Meaning |
|---|---|
| `--database PATH` | Path to the SQLite database |
| `--limit N` | Max rows (default 50) |

Prints status, target, started-at, and scan ID for each run.

---

## `sh4q doctor`

Check optional external-tool dependencies.

```bash
sh4q doctor
```

Reports whether optional external tools are available:

```text
  SH4Q DOCTOR
  ===========
  PASS  subfinder    /usr/local/bin/subfinder
  MISS  katana       not found on PATH
        Install: go install -v github.com/projectdiscovery/katana/cmd/katana@latest
        ignored amass (not the katana Sh4q needs)
```

A missing optional tool does not affect the native scan, but requesting that stage will stop the scan before execution. Exit code 1 if any optional tool is missing.

---

## Output markers (all commands)

| Marker | Meaning |
|---|---|
| `[!]` | An observation worth review |
| `[+]` | An authorised asset was stored |
| `[x]` | Gate 2 refused a destination — expected policy behaviour, not a failure |
| `[-]` | A negative result, or an error |
| `[~]` | Progress |

Colour is used only when output is an interactive terminal. Piped or redirected output is plain text, and `NO_COLOR` disables colour entirely.


