# FAQ

## What is Sh4q?

Sh4q is a scope-aware, discovery-only reconnaissance orchestration framework. Give it a domain you own or are authorised to test, and it checks DNS, looks for related subdomains, checks which hosts respond over HTTP, records detected technologies, and produces reports you can inspect or share.

## Is Sh4q a vulnerability scanner?

No. Sh4q is discovery-only: it maps and inventories authorised assets. It does not test for vulnerabilities or exploit anything. For maximum collection breadth or active testing, use specialist tools such as reconFTW alongside Sh4q.

## What platforms are supported?

Linux, Python 3.11+, and Git. It is a local, single-user CLI backed by SQLite.

## How do I install Sh4q?

See [Installation](installation.md). The recommended approach is a virtualenv with `pip install -e .`, or `pipx install git+https://github.com/Cyber-Freak999/Sh4q.git@main`.

## What external tools does Sh4q need?

None for the native scan. Optional tools are needed only for the stages that use them:

- `subfinder` — `--sub` passive subdomain discovery
- `katana` — `--katana` runtime URL/XHR discovery
- `httpx` — `--httpx` technology enrichment
- `waybackurls` — `--url-history` archived URL history

Run `sh4q doctor` to check availability.

## What's the difference between a "found" name and an "asset"?

- **Found:** a source reported a name or URL.
- **Resolved:** DNS returned an address.
- **Responded:** an HTTP request received a response.
- **Asset:** a discovery that passed Gate 1 and Gate 2 and is stored as scan-owned, trusted inventory.

A name can be found but never become an asset if it is out of scope, fails to resolve, or is refused at Gate 2.

## What are Gate 1 and Gate 2?

- **Gate 1** authorises the initial target before anything runs.
- **Gate 2** validates each discovered destination (name, address, redirect) before it becomes a trusted asset.

Evidence is written before Gate 2 decides, so a refusal is a recorded outcome, not a failure.

## Can I scan any domain?

Only domains you own or are explicitly permitted to assess. Confirm written authorisation and program scope before running a scan. See [Authorized Use](authorized-use.md).

## Does Sh4q run on GitHub Actions?

No. The GitHub Actions workflows are disabled (account billing lock) and have never passed on GitHub. The offline test suite is run locally before every release.

## How do I compare two scans?

```bash
sh4q diff --before OLDER_SCAN_ID --after NEWER_SCAN_ID
```

## How do I export a report?

```bash
sh4q export --latest --target example.com --format html --output report.html
```

Formats: `json`, `csv`, `html`, `sigma` (Sigma writes a directory of detection rules plus telemetry).

## What does `--redact` do?

It replaces secret-like URL query values (`token`, `api_key`, `password`, and similar) with `[REDACTED]` and drops URL fragments in the exported file only. The database and raw evidence keep the original values.

## Why are some JavaScript observations marked "refused"?

Every JavaScript reference is authorised before it becomes an asset. References that point outside scope are recorded but not added to inventory — they stay on the record as refused observations.

## What does a stage status of "truncated" mean?

A bound cut the stage short, but it kept what it completed. `truncated` is not a failed stage — it carries real results. Absence from the results is not evidence of absence on the target.

## How do I stop a scan?

Press `Ctrl+C` once. Unfinished durable events are recovered on the next scan; interrupted network or adapter calls restart rather than resuming mid-call.

## Where is the database?

`./sh4q-output/sh4q.db` by default. Use `--database` to point at a different one, and treat the database as sensitive engagement data — do not commit or share it without review.

## Where can I give feedback?

See [docs/feedback.md](https://github.com/Cyber-Freak999/Sh4q/blob/main/docs/feedback.md) in the repository.


