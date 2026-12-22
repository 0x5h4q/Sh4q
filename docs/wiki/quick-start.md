# Quick Start

This guide gets you from install to your first report. It assumes Sh4q is installed and the target is yours or covered by explicit written permission.

> Scan targets are **hostnames, not full URLs**. Use `example.com` rather than `https://example.com/`.

## 1. Run a basic scan

```bash
sh4q scan your-domain.example
```

Without a config file, Sh4q permits the target hostname and its subdomains on HTTP/HTTPS ports (80, 443). Only use domains you own or are explicitly authorised to test.

Record the **scan ID** printed in the summary — you will use it to inspect and export the result.

If Subfinder is installed:

```bash
sh4q scan your-domain.example --sub
```

Subfinder looks for additional names; Sh4q then checks which names resolve and respond.

For passive Wayback URL history (install `waybackurls` separately and opt in):

```bash
sh4q scan your-domain.example --url-history
```

Historical URLs are labelled separately and are never presented as currently live without a later HTTP observation.

## 2. Review the scan

List recorded scans and inspect one overview:

```bash
sh4q scans
sh4q show --latest --target your-domain.example
```

`sh4q show` prints the scan overview: verified surface (hostnames, addresses, HTTP hosts/endpoints, historical URLs, technologies), stored record counts, failures, native request metrics, external adapter metrics, and a Stages table with each stage's status, attempts, findings, and duration.

List assets by type:

```bash
sh4q results --latest --target your-domain.example --type domain
sh4q results --latest --target your-domain.example --type url
sh4q results --latest --target your-domain.example --type technology
sh4q results --latest --target your-domain.example --type javascript --js-kind endpoint_reference
```

Check how hostnames broke down by resolution outcome and leftmost label:

```bash
sh4q results --latest --target your-domain.example --names
```

Check cookie flags and review headers each endpoint sent:

```bash
sh4q results --latest --target your-domain.example --response-attributes
```

See which third parties learned about the target:

```bash
sh4q results --latest --target your-domain.example --disclosures
```

See what a defender on the target's side would have observed:

```bash
sh4q results --latest --target your-domain.example --detections
```

Inspect durable event state (useful for confirming discoveries completed, identifying retries or dead letters, and auditing recovery after interruption):

```bash
sh4q events --target your-domain.example
```

Every read command takes `--database`. It defaults to `./sh4q-output/sh4q.db`, so you can omit it only when the scan used the default output directory.

## 3. Optional discovery modes

| Mode | Flag | Notes |
|---|---|---|
| Subfinder passive subdomain discovery | `--sub` | Requires `subfinder` on PATH |
| Wayback URL history | `--url-history` | Requires `waybackurls`; historical clues, not proof of liveness |
| Passive JS extraction | `--js` | Bounded, pattern-based; no execution |
| JS bundle inspection | `--js-bundles` | Fetch and parse same-scope bundles |
| Profile: web | `--profile web` | `--js` + `--js-bundles`; no external tools |
| Profile: full | `--profile full` | Subfinder, HTTPX, URL history, JS, bundles |
| Katana crawler | `--katana` | Requires `katana`; active, bounded, same-scope |
| Virtual-host discovery | `--vhosts candidates.txt` | Requires candidate file; active-low |
| Directory discovery | `--directories wordlist.txt` | Requires wordlist file; active-low |

Use `sh4q doctor` to check optional tool availability before using those stages.

## 4. Export results

All scan-owned assets:

```bash
sh4q export --latest --target your-domain.example --format json --output scan.json
```

HTTP-responsive domains, endpoints, and status codes:

```bash
sh4q export --latest --target your-domain.example --alive http \
  --format csv --output http-alive.csv
```

Technology observations:

```bash
sh4q export --latest --target your-domain.example --type technology \
  --format csv --output technologies.csv
```

Combined HTTP inventory:

```bash
sh4q export --latest --target your-domain.example --type http-inventory \
  --format csv --output http-inventory.csv
```

Self-contained, offline-filterable HTML report:

```bash
sh4q export --latest --target your-domain.example --format html --output report.html
```

Before sharing a report, use opt-in redaction to mask secret-like query values and remove URL fragments:

```bash
sh4q export --latest --format html --output report-redacted.html --redact
```

Sh4q refuses to overwrite an existing export unless `--force` is supplied.

## 5. Compare two scans

```bash
sh4q diff --before OLDER_SCAN_ID --after NEWER_SCAN_ID
```

Formats: `text` (default), `json`, `csv`.

## 6. Stop a scan cleanly

Press `Ctrl+C` once. Sh4q prints:

```text
Scan interrupted by user.
Unfinished durable events will be recovered on the next scan.
```

The interrupted scan remains visible through `sh4q scans`. A later scan may recover unfinished durable events, but an interrupted network or adapter call restarts rather than resuming mid-call.

## Example scenarios

**Learning on a lab domain**

```bash
sh4q scan lab.example
```

Start with the default scan. Review the summary, then open the HTML report to filter by host, response status, technology, or source.

**Authorised bug-bounty reconnaissance**

```bash
sh4q scan company.example --sub --httpx
```

Subfinder looks for additional names, Sh4q checks which names resolve and respond, and HTTPX adds technology observations for approved endpoints.

**Looking for older paths**

```bash
sh4q scan company.example --url-history
```

**Passive JavaScript extraction**

```bash
sh4q scan company.example --js
```

To additionally fetch and inspect a bounded set of same-scope JavaScript bundles:

```bash
sh4q scan company.example --js-bundles
```

For runtime-loaded JavaScript and XHR references, install Katana and opt in explicitly:

```bash
sh4q scan company.example --katana
```

For bounded virtual-host discovery, provide an explicit candidate file:

```bash
sh4q scan company.example --vhosts ./vhosts.txt
```

Directory/content discovery requires an operator-supplied relative-path wordlist:

```bash
sh4q scan company.example --directories ./directories.txt
```

## Reading the output

- **Found:** a source reported a name or URL.
- **Resolved:** DNS returned an address.
- **Responded:** an HTTP request received a response. A `403` still counts as a response; it does not mean access was granted.
- **Technology:** a clue in an already-collected response, not a guarantee of the software or version in use.
- **Historical URL:** an archived URL that may no longer exist.
- **Rejected:** Sh4q kept the observation for audit purposes but did not add it to the trusted results because it was outside scope or unsafe.

Output markers:

| Marker | Meaning |
|---|---|
| `[!]` | An observation worth review |
| `[+]` | An authorised asset was stored |
| `[x]` | Gate 2 refused a destination (expected policy behaviour, not a failure) |
| `[-]` | A negative result, or an error |
| `[~]` | Progress |

Colour is used only when output is an interactive terminal. Piped or redirected output is plain text, and `NO_COLOR` disables colour entirely.


