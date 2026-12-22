# Installation

Sh4q is a Python 3.11+ command-line tool distributed from GitHub. It runs locally on Linux and stores everything in a SQLite database under `./sh4q-output/sh4q.db`.

## Requirements

- Linux
- Python 3.11 or newer
- Git
- `pip` (or `pipx`)

Optional external tools (only needed for the stages that use them):

| Tool | Used by | Install hint |
|---|---|---|
| `subfinder` | `--sub` passive subdomain discovery | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `katana` | `--katana` runtime URL/XHR discovery | `go install -v github.com/projectdiscovery/katana/cmd/katana@latest` |
| `httpx` | `--httpx` technology enrichment | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `waybackurls` | `--url-history` archived URL history | projectdiscovery/waybackurls |

Run `sh4q doctor` after installation to see which optional tools are on `PATH`. A missing optional tool does not affect the native scan, but requesting that stage will stop the scan before execution.

## Install from source (recommended for development)

```bash
git clone https://github.com/Cyber-Freak999/Sh4q.git sh4q
cd sh4q
python3 -m venv venv
source venv/bin/activate
python -m pip install -e .
```

Verify the install:

```bash
sh4q --version
sh4q --help
```

## Install with pipx (globally available, isolated dependencies)

```bash
pipx install git+https://github.com/Cyber-Freak999/Sh4q.git@main
```

`@main` is recommended: it is where fixes land, and work merges only with the offline suite green. Swap `main` for a tag such as `v1.5.0` when you need a fixed snapshot.

> A tag gives you a fixed snapshot of the code. It does **not** include external tools (Subfinder, Katana, HTTPX, waybackurls) — install those separately if you use the stages that need them.

## Which reference to install

| Reference | What you get |
|---|---|
| `@main` | Latest fixes; work merges only with the offline suite green |
| `@v1.5.0` | A fixed release snapshot |
| Local checkout + `pip install -e .` | Editable install for development |

## After installing

Run the acceptance smoke checks:

```bash
sh4q --version
sh4q --help
sh4q scan --help
sh4q doctor
```

`sh4q doctor` lists each optional dependency, its PATH location when installed, and an install command when it is missing.

## Uninstall

If you installed with pip:

```bash
python -m pip uninstall sh4q
```

If you installed with pipx:

```bash
pipx uninstall sh4q
```

The `./sh4q-output/` directory (database, reports, exports) is not created by the package and is not removed by uninstalling. Review it before sharing or deleting — it may contain sensitive target data.


