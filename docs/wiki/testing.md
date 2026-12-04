# Testing

Sh4q has a deterministic offline test suite that is run locally before every merge. There is no remote CI: the GitHub Actions workflows are disabled (account billing lock) and have never passed on GitHub.

## Run the offline suite

From the repository root with the development environment active:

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

Acceptance means:

- The package version and release documentation agree.
- CLI help opens without a traceback.
- Focused tests for the changed behavior pass.
- The full offline runner passes on a supported, known-good environment.
- Network-dependent checks are clearly identified and run only by the operator against an authorized target.
- No database, report, recording, candidate list, credential, or target evidence is staged.
- The PR states motivation, implementation, exact tests, and any unverified environment-dependent behavior.

## Offline vs network tests

- Offline tests: run by `tools/run_offline_tests.py`, part of the pre-merge gate (108/108 for v1.5.0).
- Network tests: run separately under `--network` against authorized targets only. Not part of the offline gate.

## Documentation QA

```bash
PYTHONPATH=. python tests/test_documentation_qa.py
```

Verifies documentation stays consistent with the code and configuration schema.

## Configuration schema version

```bash
PYTHONPATH=. python tests/test_config_schema_version.py
```

Verifies config files declare a supported schema version.

## Sigma validation (optional)

```bash
pip install sigma-cli
sigma check detections/
```

To prove a backend can convert a rule to a query:

```bash
pip install pysigma-backend-splunk
sigma convert -t splunk --without-pipeline detections/sh4q_*.yml
```

ATT&CK tags are checked as well. pySigma downloads the enterprise ATT&CK bundle on first use and caches it under `~/.cache/pysigma/mitre_attack`; once cached, validation runs offline.

## Release validation

Each release is validated locally after the offline suite passes: documentation QA, configuration-schema checks, CLI version/help, a fresh-wheel installation, schema migration on a pre-existing database, and end-to-end scans against authorized targets. Releases are published by hand after local verification.

See [docs/current_state.md](https://github.com/Cyber-Freak999/Sh4q/blob/main/docs/current_state.md) in the repository for the full maintainer guide, acceptance checklist, and development order.


