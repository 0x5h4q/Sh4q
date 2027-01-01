# Configuration

Use `--config path.yaml` to define scope, ports, rate limits, timeouts, output, and adapter bounds. Without a config file, Sh4q derives a narrow scope from the target and permits its subdomains on ports 80 and 443.

## Full config reference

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

enrichment:
  max_names_resolved: 500
  max_hosts_probed: 200
  max_historical_urls: 5000

certificate_transparency:
  sources: ["certspotter", "crt.sh", "crt.name"]
```

### `schema_version`

Identifies the configuration contract. Must be `1`. New files should declare it explicitly. Existing unversioned files are treated as legacy version 1. Unsupported or malformed versions are rejected before any scan or network activity.

### `scope`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `targets` | list of strings | (required) | Hostnames the scan is authorised to assess |
| `excluded` | list of strings | `[]` | Hostnames explicitly out of scope |
| `ports` | list of ints | `[80, 443]` | Authorised ports; also decides which origins the HTTP stage probes |
| `allow_private_addresses` | bool | `false` | When true, permits private/reserved addresses (controlled test environments only) |

An empty `ports` list authorises every port; the well-known pair (80/443) is probed rather than an unbounded sweep.

### `rate_limit`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `max_concurrent` | int | 3 | Maximum concurrent requests |
| `requests_per_second` | float | 2.0 | Request rate ceiling |
| `budget` | int | 1000 | Total request budget across stages |

`requests_per_second` is the main control over how long a scan takes. The default of 2.0 is deliberately conservative. Raising it shortens a scan proportionally and increases the load placed on the target — your decision to make and to have authorised.

### `timeout`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `dns_seconds` | float | 5.0 | DNS lookup timeout |
| `http_seconds` | float | 10.0 | HTTP request timeout |

### `output`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `directory` | string | `./sh4q-output` | Directory for the SQLite database, reports, and exports |
| `format` | string | `json` | Default output format |

The default database is `./sh4q-output/sh4q.db`. Treat it and generated reports as potentially sensitive engagement data — do not commit or share the database without review.

### `adapters`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `httpx.max_endpoints` | int | 200 | Max endpoints passed to httpx enrichment |
| `httpx.timeout_seconds` | float | 120.0 | httpx process timeout |

### `enrichment`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `max_names_resolved` | int | 500 | Discovered names to resolve |
| `max_hosts_probed` | int | 200 | Of those that resolved, how many to contact |
| `max_historical_urls` | int | 5000 | URLs kept from `--url-history` |

The request budget is usually not the limit. A real scan of a large estate used 316 of its 900 requests while leaving 711 discovered names unexamined — the bound that bit was `max_names_resolved`. Check which one is actually binding before adjusting either (`results --names` reports how many names were left past the bound).

- Raising `max_names_resolved` costs DNS lookups (fast, not drawn from the request budget).
- Raising `max_hosts_probed` costs HTTP requests (rate limited, drawn from the budget).
- Raising `max_historical_urls` costs nothing at all — `waybackurls` returns everything in one call; the bound only decides how much is kept.

When more names are found than the bound allows, the checked set is a sample, not a prefix: operator-supplied names (`--hosts-file`) first, then names more than one source agrees on, then an even spread across the sorted remainder.

### `certificate_transparency`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `sources` | list of strings | `["certspotter", "crt.sh", "crt.name"]` | CT services to query |

Setting `sources: []` skips the stage entirely. Unknown source names are rejected when the config loads, before any network activity.

## Config validation

Unsupported or malformed schema versions fail before any network activity. A `logging` block, if present, is ignored (it was removed in a prior release). Every scan prints the effective config-derived scope before it runs, so you can verify the boundaries before network activity begins.

## Config and templates

A scan template (`--template`) can declare a `config` field, resolved relative to the template. A template cannot be combined with `--config` on the command line — the template is the single source of truth for stages and configuration.

See [Scan Templates](scan-templates.md) for the template format.


