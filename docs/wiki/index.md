# Sh4q Wiki

Sh4q helps security learners and practitioners map domains they own or are authorised to test. Give it a domain and it checks DNS, looks for related subdomains, checks which hosts respond over HTTP, records detected technologies, and produces reports you can inspect or share.

> **Research prototype.** Sh4q is not a vulnerability scanner, an exploitation framework, or a replacement for mature reconnaissance suites. It is a **scope-aware, discovery-only orchestration layer**: every accepted asset carries a scope decision, source information, durable state, and reviewable output.

## What Sh4q does

- **Gate 1** authorises the target before anything runs.
- **Gate 2** validates every discovered destination (name, address, redirect) before it becomes a trusted asset.
- Native DNS, HTTP, certificate-transparency, and technology checks run inside policy bounds.
- Optional adapters integrate Subfinder, Waybackurls (`waybackurls`), HTTPX, Katana, virtual-host discovery, and directory discovery — all explicit, bounded, and scope-checked.
- Everything observed is written to evidence **before** Gate 2 decides, so an observation is never lost and a refusal is a recorded outcome, not a failure.
- Results live in a local SQLite database and can be inspected with `sh4q results`, `sh4q show`, exported to JSON/CSV/HTML, compared with `sh4q diff`, and rendered as Sigma detection rules.

## The difference in one view

| Typical shell workflow | With Sh4q |
|---|---|
| Run `subfinder`, `httpx`, `waybackurls` by hand | `sh4q scan target.example` — one command |
| Join output files and filter names by eye | Scope gates run automatically |
| Failures live in shell history | Every refusal and failure is recorded durably |
| No record of what was contacted | Scan ID, evidence index, and metrics answer "what did it contact?" |
| No provenance per result | Every asset knows which tool or stage found it |

## Current capabilities (v1.5.0)

- Gate 1 target authorisation and Gate 2 discovery validation
- Reserved/private address controls and redirect validation
- DNS, HTTP, certificate-transparency, and optional Subfinder discovery
- Optional HTTPX enrichment
- Discovered-host DNS and HTTP enrichment, bounded by configurable limits
- Durable events, retries, interruption handling, and evidence storage
- Per-scan ownership, results, scan overview, JSON/CSV export, and liveness filters
- Conservative native technology observations from authorised HTTP responses
- Opt-in passive JavaScript extraction with bounded bundle inspection
- Opt-in Katana runtime URL discovery (bounded, same-scope)
- Opt-in virtual-host discovery from candidate files or prior scan assets
- Opt-in directory discovery with path normalization, baseline comparison, and request budgets
- Third-party disclosure ledger (what external services learned about the target)
- Configurable certificate-transparency sources
- Detection surface: what a defender would have seen, exported as Sigma rules
- Every listing states how much of the matching set it is showing
- Quiet/verbose output and machine-readable JSON Lines progress
- Deterministic offline test suite (108 checks), run locally before every merge
- Self-contained HTML asset report with client-side filters

## Quick links

| Goal | Page |
|---|---|
| Install Sh4q | [Installation](installation.md) |
| Run your first scan | [Quick Start](quick-start.md) |
| All commands and flags | [Operator Reference](operator-reference.md) |
| Understand Gate 1 / Gate 2 | [Scope & Policy](scope-and-policy.md) |
| Write a YAML config | [Configuration](configuration.md) |
| Use scan templates | [Scan Templates](scan-templates.md) |
| Inspect and export results | [Results & Export](results-and-export.md) |
| Read vhost/directory/JS observations | [Reading Observations](observations.md) |
| Disclosure ledger and Sigma rules | [Disclosures & Detections](disclosures-and-detections.md) |
| How the code is organised | [Architecture](architecture.md) |
| Security boundaries and trust | [Threat Model](threat-model.md) |
| What Sh4q does not do | [Known Limitations](limitations.md) |
| Legal and ethical use | [Authorized Use](authorized-use.md) |
| Fix common problems | [Troubleshooting](troubleshooting.md) |
| Run the offline test suite | [Testing](testing.md) |
| Contribute to Sh4q | [Contributing](contributing.md) |

## About this documentation

This directory contains a complete, user-facing documentation suite for Sh4q, originally written as a GitHub wiki. It covers installation, quick start, operator reference, scope and policy, configuration, scan templates, results and export, reading observations, disclosures and detections, architecture, threat model, limitations, authorized use, troubleshooting, testing, contributing, and FAQ.

Some topics overlap with existing files in `docs/` (such as `operator_reference.md`, `architecture_overview.md`, `threat_model.md`, `limitations.md`, `authorized_use.md`, `troubleshooting.md`, `testing.md`, `installation.md`, and `quickstart.md`). The maintainer can integrate these pages into the existing structure, replace overlapping files, or keep `docs/wiki/` as a separate documentation suite.

## Support boundaries

- **Platform:** Linux, Python 3.11+, Git
- **Deployment:** local, single-user CLI backed by SQLite
- **Database:** `./sh4q-output/sh4q.db` by default — treat it as sensitive engagement data
- **CI:** GitHub Actions workflows are disabled (account billing lock); the offline suite is run locally before every release

Sh4q is released under the [MIT License](https://github.com/Cyber-Freak999/Sh4q/blob/main/LICENSE). Current release: **v1.5.0**.


