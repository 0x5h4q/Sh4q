# Troubleshooting

## Quick checks

```bash
sh4q --version
sh4q --help
sh4q scan --help
sh4q doctor
```

`sh4q doctor` reports whether optional external tools are on PATH. A missing optional tool does not affect the native scan, but requesting that stage will stop the scan before execution.

## "Target is not authorized" / scan did not run

Gate 1 denied the target. Causes:

- The target is outside the configured scope targets.
- The target is in the `excluded` list.
- No config file was supplied and the default scope (target + subdomains on ports 80/443) does not cover what you intended.

Fix: review your `--config` scope block (`scope.targets`, `scope.excluded`), or run without `--config` against the exact hostname you own.

## Stage reports `skipped`

Preflight refused to run the stage, usually a missing external dependency. Run `sh4q doctor` to see which tool is missing and how to install it.

## Missing external tool before Gate 1

```text
Scan cannot start because requested optional tools are missing.

Missing:
  subfinder  required by a selected scan stage
```

Fix: install the named tools (`go install ...`) or remove the stage from your scan/template.

## `--template` cannot be combined with ...

A template owns stage selection and configuration, so it cannot be combined with `--config`, `--profile`, or stage flags. Move the conflicting option into the template or drop `--template` and use flags directly.

## Database / schema errors

- `sh4q: error:` — the schema check failed. The database may be from an unsupported schema version.
- `Scan failed` — a storage or adapter failure arrived during the scan.
- `Storage error` — a read command failed to open/read the database.

Fix: verify the `--database` path points to the database the scan actually wrote (copy the command Sh4q suggested at the end of the scan). The default is `./sh4q-output/sh4q.db`; a custom `output.directory` writes elsewhere.

## Malformed records skipped

`results`/`show` skip a stored JSON field that cannot be decoded, print how many were skipped, and name up to three record identifiers. `export` reports the same count and still writes the rows it could read. This is reported, not fatal.

## Results look incomplete

- Absence from the results is **not** evidence of absence. A stage may have been truncated by a bound (`max_names_resolved`, `max_hosts_probed`, `max_historical_urls`) or a deadline.
- Check the Stages table in `sh4q show` for `truncated` or `retry_exhausted` statuses — both carry real results.
- `results --names` reports how many names were left past the resolution bound. Raise `enrichment.max_names_resolved` to reach them.
- Historical URLs are bounded by `enrichment.max_historical_urls` (default 5000). One real target returned 14658.

## Names not checked

Certificate transparency returns names, not verified hosts. Names found by CT or Subfinder are only checked if you run `--sub` or supply `--hosts-file`. Names nothing tried are reported as "not checked", not as failures.

## Interrupted scan

Press `Ctrl+C` once. Sh4q prints:

```text
Scan interrupted by user.
Unfinished durable events will be recovered on the next scan.
```

Exit code 130. The interrupted scan remains visible through `sh4q scans`. A later scan may recover unfinished durable events, but an interrupted network or adapter call restarts rather than resuming mid-call.

## `sh4q doctor` exit code 1

One or more optional tools are missing. Core scans still work; requested missing tools block their stages. Install the missing tools, or avoid the stages that need them.

## Colour missing from output

Colour is used only when output is an interactive terminal. Piped or redirected output is plain text, and `NO_COLOR` disables colour entirely.

## Still stuck

- Re-read [Scope & Policy](scope-and-policy.md) for Gate 1 / Gate 2 behaviour.
- Re-read [Known Limitations](limitations.md) for behaviours explicitly out of scope.
- Check `sh4q events --status FAILED --details` for recorded provider, DNS, HTTP, and adapter failures.
- See [Feedback](https://github.com/Cyber-Freak999/Sh4q/blob/main/docs/feedback.md) in the repository for how to report problems.


