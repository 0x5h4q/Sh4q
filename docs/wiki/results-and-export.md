# Results & Export

Sh4q stores every observation in a local SQLite database (`./sh4q-output/sh4q.db` by default) and provides read commands to inspect it without writing SQL.

## Inspecting results

### List scans

```bash
sh4q scans
sh4q scans --limit 20
```

Prints status, target, started-at, and scan ID for each run.

### Show a scan overview

```bash
sh4q show --latest
sh4q show --latest --target example.com
sh4q show --scan SCAN_ID
```

`sh4q show` prints:

- **Verified surface** — hostnames with addresses, addresses, HTTP hosts, HTTP endpoints, historical URLs, technologies, tech observations
- **Stored record** — unique assets, relationships, evidence, owned assets by source
- **Failures** — HTTP, DNS (by reason)
- **Native requests** — admitted, completed, failed, budget denied, peak concurrency, limits
- **External adapter requests** — adapter, input endpoints, reported responses, unreported endpoints, tool processes
- **Stages** — name, status, attempts, findings, duration

### List assets by type

```bash
sh4q results --latest --target example.com --type domain
sh4q results --latest --target example.com --type url --source vhost-discovery
sh4q results --latest --target example.com --type technology --details
sh4q results --latest --target example.com --type javascript --js-kind endpoint_reference
```

Use `--target`, `--limit`, `--category`, `--status`, and `--source-endpoint` to narrow output. Use `--failures` to inspect recorded provider, DNS, HTTP, and adapter failures.

Every listing states how much of the matching set it is showing (e.g. "Showing 100 of 194 technology observation(s)"). `--limit` is honoured as given, not silently clamped.

### Named views

| Flag | What it shows |
|---|---|
| `--names` | Hostnames broken down by resolution outcome and leftmost label |
| `--response-attributes` | Cookie flags and review headers each endpoint sent |
| `--disclosures` | Which third parties this scan told about the target |
| `--detections` | What a defender would have seen, and what they could not |
| `--history` | First-seen and last-seen for each stored asset |

#### `--names`

Certificate transparency returns every name a certificate was issued for, and hosting panels request certificates for service subdomains automatically. A large share can be names never deployed:

```text
  Hostnames                  908
    resolved                 172
    did not resolve          329
    not checked              407   (run with --sub)

  Service-prefix names       524 (58% of the total)
    of those, resolved       0
```

A prefix is a hint, not a verdict — an organisation may genuinely run `mail.example.com`, and a service-prefix name that resolves is counted as resolved rather than dismissed. The figure that settles it is how many answered, which requires `--sub` or `--hosts-file`; names nothing tried are reported as not checked rather than as failures.

#### `--response-attributes`

Every HTTP probe records the cookie attributes and review headers the server sent. No extra request is made; these come from responses the scan already fetched.

```text
  https://example.com/
    cookie  PHPSESSID    no Secure, no HttpOnly, no SameSite
    headers not sent: content-security-policy, strict-transport-security, x-frame-options
```

Cookie **values are never recorded** — only the name and its attributes — because a value is frequently a live session token and evidence is written to disk and included in exports.

Sh4q does not grade these. A missing `Secure` flag on a host that redirects to HTTPS and sets no cookie over plaintext is a different matter from the same flag missing on a host that serves both; a missing `Content-Security-Policy` on a static page is not the same as one on an application. The record is factual and the judgement is the reader's.

#### `--history`

`first_seen` and `last_seen` are graph-wide timestamps on each asset. They are not scan timestamps: selecting a scan restricts the rows to the assets that scan owns, but it does not reset when those assets first existed.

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

`new` means the asset was first recorded at or after the selected scan started; `returning` means it predates that scan. Without `--latest` or `--scan`, the view shows every asset for the target and omits the origin column. A database that predates the timestamp columns shows `-` rather than inventing a date, and `unknown` for the origin.

JSON and CSV asset exports carry `first_seen` and `last_seen`. The HTML report adds First seen and Last seen columns to its asset table. `--history` is read-only and changes no ownership.

## Events

Durable event state is available for recovery and troubleshooting:

```bash
sh4q events --status FAILED --details
sh4q events --target example.com
```

The default event view groups records by target, source stage, discovery kind, and status. It is mainly useful for confirming that discoveries completed, identifying retries or dead letters, and auditing recovery after interruption. Use `--details` only when individual event IDs are needed.

Event recovery: a stored JSON field that cannot be decoded is reported, not fatal. Event recovery moves an undecodable payload to `DEAD_LETTER` with the decode error instead of retrying it forever.

## Export

### All scan-owned assets

```bash
sh4q export --latest --target example.com --format json --output scan.json
```

### DNS-verified domains and addresses

```bash
sh4q export --latest --target example.com --alive dns \
  --format csv --output dns-alive.csv
```

### HTTP-responsive domains, endpoints, and status codes

```bash
sh4q export --latest --target example.com --alive http \
  --format csv --output http-alive.csv
```

### Technology observations

```bash
sh4q export --latest --target example.com --type technology \
  --format csv --output technologies.csv
```

### Combined HTTP inventory

```bash
sh4q export --latest --target example.com --type http-inventory \
  --format csv --output http-inventory.csv
```

### Self-contained HTML report

```bash
sh4q export --latest --target example.com --format html --output report.html
```

The HTML report is self-contained and works offline. The asset table is the verified scan-owned surface; the JavaScript, vhost, and directory sections contain bounded observations that still require operator review. Observation labels are explained under [Reading Observations](observations.md) — neither label is a security finding.

### Redaction

Before sharing a report, use opt-in redaction:

```bash
sh4q export --latest --format html --output report-redacted.html --redact
```

`--redact` replaces the value of query parameters whose key looks like a secret (`token`, `api_key`, `password`, and similar) with `[REDACTED]`, and drops URL fragments. It covers every URL-bearing field in the export, including the technology and HTTP-inventory endpoint columns, the JavaScript observations, and the report's vhost, directory and failure rows. Anything else is left byte-for-byte.

The export reports what it did:

```text
  Exported 1460 asset(s) from scan be2174b5... to report.json
  Redaction rewrote 0 of 374 URL-bearing field(s).
```

A zero means the scan recorded no secret-like query parameters, not that redaction failed. Redaction changes only the exported file: the SQLite database and raw evidence keep the original values, may contain sensitive target data, and should be reviewed before distribution.

Sh4q refuses to overwrite an existing export unless `--force` is supplied.

### Sigma detection rules

```bash
sh4q export --latest --target example.com --format sigma --output detections/
```

`sigma` is the only format whose `--output` is a directory: it writes one Sigma rule per detectable signal plus `telemetry.jsonl`, one line per signal carrying the measurements each rule was derived from. See [Disclosures & Detections](disclosures-and-detections.md).

### Diff

Compare two scan snapshots without changing either:

```bash
sh4q diff --before OLDER_SCAN_ID --after NEWER_SCAN_ID
sh4q diff --before ID1 --after ID2 --format json
sh4q diff --before ID1 --after ID2 --format csv
```

Formats: `text` (default), `json`, `csv`.

## Malformed records and storage errors

A stored JSON field that cannot be decoded is reported, not fatal. `results` and `show` skip the affected row, print how many were skipped, and name up to three record identifiers where the table provides one. `export` reports the same count and still writes the rows it could read.

A database that cannot be opened or read produces one actionable line naming the path and the operation, not a traceback. The prefix depends on where it happens: `sh4q: error:` when the schema check fails, `Scan failed` during a scan, or `Storage error` from a read command that fails later.

## Default database

The default database is `./sh4q-output/sh4q.db`. It may contain sensitive target data and must not be committed or shared without review. Every read command takes `--database`; copy the command Sh4q suggests at the end of a scan rather than retyping it, since a custom `output.directory` means the default path inspects a different (possibly empty) database.


