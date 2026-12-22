# Scan Templates

A template is a named, reviewable recipe: it records the stages a scan runs, so a long command does not have to be remembered, retyped, or reconstructed from shell history before a repeat run.

```bash
sh4q scan example.com --template config/example-template.yaml
```

Sh4q prints the template name and its stage list before the scan starts:

```text
  TEMPLATE passive-web-inventory
  STAGES   sub, httpx, url-history, js, js-bundles
```

### Template format

```yaml
schema_version: 1
name: passive-web-inventory
stages:
  - sub
  - httpx
  - url-history
  - js
  - js-bundles
# config: config/acme-bank.yaml   # optional, resolved relative to the template
# hosts_file: candidates.txt      # optional
# vhosts_file: vhosts.txt         # optional
# directories_file: wordlist.txt  # required when `directories` is selected
```

| Field | Required | Meaning |
|---|---|---|
| `schema_version` | yes | Must be `1`. Unsupported versions fail before any network activity. |
| `name` | yes | Shown before the scan runs. |
| `stages` | yes | Any of `sub`, `resolve`, `httpx`, `url-history`, `js`, `js-bundles`, `katana`, `vhosts`, `directories`. No duplicates, no unknown names. |
| `config` | no | A configuration file, resolved relative to the template. Omit it to derive a narrow scope from the target on the command line. |
| `hosts_file` | no | A list of hostnames to resolve and probe alongside anything discovered. |
| `vhosts_file` | no | Candidate file for the `vhosts` stage. |
| `directories_file` | no | Candidate file for the `directories` stage. Required whenever `directories` is selected. |

### Template conflicts

A template declares stages and configuration, so it cannot be combined with `--config`, `--profile`, or any stage flag. Supplying one is an error rather than a silent override, and the conflicting option is named:

```text
sh4q: error: --template cannot be combined with --sub; the template already declares stages and configuration
```

### Active stages in templates

A template selects existing bounded stages. It does not bypass Gate 1, Gate 2, request budgets, evidence retention, or provenance, and it cannot enable an active stage implicitly: `katana`, `vhosts`, and `directories` are only ever run when the template lists them by name.

### Dry-run with a template

`--dry-run` performs Gate 1, prints the resolved scope, the stage disclosure table, the worst-case request budget, and the planned third-party disclosures, then exits without making a single network request:

```bash
sh4q scan example.com --template config/example-template.yaml --dry-run
```

With `--config`, the dry run uses that configuration's scope and bounds:

```bash
sh4q scan example.com --config scope.yaml --dry-run
```

If a selected stage requires an external tool that is not on PATH, Sh4q fails before Gate 1 with one combined message naming every missing tool.

### Template vs flags — when to use which

| Situation | Recommendation |
|---|---|
| One-off, exploratory scan | Use stage flags directly |
| Repeatable, reviewable stage selection | Use a template |
| Need a specific config + stages together | Template with a `config` field |
| Want `--profile web` or `--full` convenience | Use `--profile` (can't combine with template) |
| Need `katana`, `vhosts`, or `directories` | List them explicitly in flags or template |

### Example: authorised financial-services engagement

Place the approved targets and exclusions in a configuration file:

```yaml
schema_version: 1

scope:
  targets:
    - "acme-bank.example"
  excluded:
    - "internal.acme-bank.example"
    - "payments.acme-bank.example"
  ports: [80, 443]
rate_limit:
  requests_per_second: 2
  max_concurrent: 3
  budget: 1000
```

Then run only the explicitly authorised workflow:

```bash
sh4q scan acme-bank.example --sub --httpx --config config/acme-bank.yaml
```

Or capture it as a template for repeat runs:

```yaml
schema_version: 1
name: acme-bank-authorised-inventory
config: config/acme-bank.yaml
stages:
  - sub
  - httpx
```

```bash
sh4q scan acme-bank.example --template config/acme-bank-template.yaml
```

The report makes the boundaries visible: a discovered hostname is checked before it is trusted, a private address is rejected by default, and a redirect to an excluded or unrelated service is recorded as denied rather than followed.


