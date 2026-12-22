# Contributing

Sh4q welcomes contributions. It is a research prototype for authorised reconnaissance, so contributions must respect its core invariant: **scope before trust**.

## Before you contribute

- Read [docs/current_state.md](https://github.com/Cyber-Freak999/Sh4q/blob/main/docs/current_state.md) in the repository — it is the primary orientation document for maintainers and describes the current product, how its parts fit together, and the checks required before work moves forward.
- Read [CONTRIBUTING.md](https://github.com/Cyber-Freak999/Sh4q/blob/main/CONTRIBUTING.md) in the repository for the project's contribution process.
- Read [Scope & Policy](scope-and-policy.md) — Gate 1 and Gate 2 are core invariants. New features must not bypass them.
- Read [Known Limitations](limitations.md) — behaviours explicitly out of scope.

## Development order

The current workflow-foundations milestone proceeds in this order:

1. Versioned configuration files — complete.
2. Named scan templates with explicit stage/risk disclosure — implemented and merged.
3. Persist effective template/configuration and tool-version identity for repeatable comparisons — execution identity complete (schema migration v4 → v5 records `config_hash`, `template_name`, `stages`, and `tool_versions`).
4. Proxy support with explicit per-transport and per-adapter behavior.
5. Scheduling guidance or integration built on stable templates.
6. Platform v2 design only after the local workflow is stable.

Do not add another discovery adapter merely because one is available. Add one only when it solves a defined operator workflow and retains scope, evidence, provenance, bounds, and offline coverage.

## Post-merge acceptance checklist

Run these from the repository root with the development environment active:

```bash
git switch main
git pull --ff-only origin main
python -m pip install -e .
sh4q --version
sh4q --help
sh4q scan --help
PYTHONPATH=. python tests/test_documentation_qa.py
PYTHONPATH=. python tests/test_config_schema_version.py
python tools/run_offline_tests.py
git status --short
```

## Pull requests

The PR should state:

- Motivation
- Implementation
- Exact tests
- Any unverified environment-dependent behavior

No database, report, recording, candidate list, credential, or target evidence should be staged in a PR.

## Documentation authority

When claims conflict, use documents in this order:

1. Current code and focused executable tests.
2. The current-state guide (`docs/current_state.md`).
3. Operator, installation, architecture, threat-model, and limitations docs.
4. The roadmap.
5. Design records under `docs/design/`.
6. Historical and academic material.

Git history replaces session handoff transcripts. New handoff files should not be committed as permanent product documentation.


