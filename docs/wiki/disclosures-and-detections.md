# Disclosures & Detections

Sh4q answers two questions about a scan's blast radius:

1. **Who did this tell about my target?** — the third-party disclosure ledger.
2. **What would a defender on the target's side have seen?** — the detection surface, exported as Sigma rules.

Both are read from durable evidence rather than adding instrumentation, so they work on scans already on disk.

## Third-party disclosure ledger

Every scan prints what it may tell third parties before it runs:

```text
[~] DISCLOSE this scan may tell: api.certspotter.com, crt.sh, subfinder passive sources, web.archive.org, system resolver
```

It is printed, never prompted — the same command runs under `--progress jsonl` and from a scheduled job, and a confirmation would hang both. Stopping the scan is the control; the line exists so the decision is informed.

Read the ledger from the database:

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

**Two tiers, because Sh4q cannot honestly claim more than it knows:**

- **Observed** — Sh4q made the request, so the service and the subject are both known.
- **Declared** — an external tool made requests Sh4q never saw: only what the tool is documented to contact is listed, and that changes with its version. Treat a declared row as weaker evidence than an observed one.

`SUBJECTS` counts distinct hostnames disclosed, not requests sent — one name resolving to six addresses is six requests and one disclosure. The resolver is usually the largest row, which is the point: a scan that resolves 1210 names tells whichever resolver the host uses about 1210 hostnames, one at a time.

The ledger is read from durable evidence rather than recorded separately, so it also answers the question for scans already on disk.

## Detection surface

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

**The rate is events over each stage's own recorded duration**, read from the `stage_metrics` evidence every run writes — not the span between evidence rows, and not the whole scan. Both of those were tried and both were wrong.

- Evidence `captured_at` records when a row was *written*: the directory stage probes every candidate with a 1s pause, then returns them together, so six rows landed within 0.195s of each other and the span gave **30.89 requests per second for six requests over 31 seconds**, which projected to a threshold of 926.
- The whole-scan span fails the other way, counting the minutes between stages as time the target spent being probed.
- A rate shown as `?` means the stage left no duration in the record, so none could be measured — those rules carry the floor threshold and say so.
- A rate marked `~` rests on fewer than 30 observations — too few to extrapolate from. Those rules say so, and their thresholds need tuning.

**The invisible rows are the useful ones.** Certificate transparency, Subfinder, and URL history retrieve their answers from third parties, so no log on the target's side records them — a detection artifact claiming coverage of passive reconnaissance would be false. You cannot detect the stage that found your subdomains, only the stage that probed them.

**A rate needs enough events to be a rate.** Below 30 observations the view marks it `~` and the rule says what it rests on. Merging resolves thin stages where they share detection logic.

**Two stages can be one detection.** `http_probing` and `virtual_host_probing` generate byte-identical Sigma — `category: webserver`, `cs-method: GET`, distinct `cs-host` per `c-ip` — because nothing in that taxonomy separates fuzzing a Host header from probing many hosts. They are now one rule, from the combined measurement, in a file named for both signals. The `telemetry.jsonl` still reports each signal separately, because they remain distinct Sh4q behaviours even where they are one detection.

## Exporting Sigma rules

```bash
sh4q export --latest --target example.com --format sigma --output detections/
```

`sigma` is the only format whose `--output` is a directory: a defender would have to split a single file before use. Alongside the rules it writes `telemetry.jsonl`, one line per signal, carrying the measurements each rule was derived from.

Each file is two YAML documents: the events, and a correlation counting them:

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

The base rule alone matches ordinary traffic, which is why it is `informational`; only the correlation is an alert. `value_count` rather than `event_count` because reconnaissance is **breadth** — many distinct names from one source — not request volume.

Rule `id`s are UUIDs derived deterministically from the signal name, so re-exporting updates the rule a defender already tuned instead of looking like a new one.

**The threshold is measured, not guessed.** It comes from what the scan actually did, so there is nothing to argue about — the rate is in the description next to it. The rate is then projected onto a fixed 60-second window, because the measured span is a property of this scan's rate limit, not of the behaviour: a scan throttled across 17 hours produced `timeframe: 62813s` with a threshold of 1887 before that projection, which is a rule that can never fire. Halving the projected count is deliberate headroom, so a scan slower than the one measured still trips the rule.

Rules are a starting point, not a drop-in. Field names (`query_name`, `src_ip`) follow the Sigma DNS and webserver taxonomies and will need mapping to whatever your pipeline actually calls them.

## Validating Sigma output

Validate the output against Sigma's own parser:

```bash
pip install sigma-cli
sigma check detections/
```

To prove a backend can turn a rule into a query, install its backend package and convert it. The Splunk CLI needs `--without-pipeline` here because these rules carry no processing pipeline:

```bash
pip install pysigma-backend-splunk
sigma convert -t splunk --without-pipeline detections/sh4q_*.yml
```

ATT&CK tags are checked as well. pySigma downloads the enterprise ATT&CK bundle on first use and caches it under `~/.cache/pysigma/mitre_attack`; once cached, validation runs offline. If the data cannot be loaded, the test names that one unchecked item rather than passing silently.

The offline test suite validates Sigma rules under `run_offline_tests.py --include-integration`; an optional backend test converts them to a Splunk query and is skipped loudly when no backend is installed.


