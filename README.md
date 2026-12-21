# FederationGuard

FederationGuard models which Azure DevOps pipelines can use Google Cloud
service accounts through workload identity federation. Compare direct trust
paths with the accounts each pipeline is expected to use.

**v0.1 development preview.** Offline by default. Live inputs have been tested
with simulated API responses only. Results describe the supplied configuration.
They cannot establish effective access in a cloud environment.

## Licence

[Apache License 2.0](LICENSE).

## Local setup

Use Python 3.11 or newer. From the repository root on macOS or Linux:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
federationguard --help
python -m federationguard --version
```

On Windows use `py -m venv .venv` and `.venv\Scripts\Activate.ps1` in PowerShell.
Open the folder in VS Code, install the recommended extensions and select
the .venv interpreter. The Testing panel discovers pytest tests.

## Run the isolation demo

```sh
federationguard scan examples/isolation.json --format markdown
federationguard scan examples/isolation.json --fail-on-findings
federationguard schema inventory
```

| Pipeline | Account 1 | Account 2 |
| --- | --- | --- |
| 1 | allowed | denied |
| 2 | denied | allowed |

In a copy of the example, set alpha's `all_pipelines` to true. Pipeline 2 can
now use account 1. FG-004 identifies the broad permission and FG-003 reports
the unexpected path. Set it to null instead to see an unknown result.

JSON includes every route and its evidence. Markdown summarizes paths and
findings. SARIF 2.1.0 lists warnings and unknowns without source locations.
Exit codes are 0 for a completed scan, 1 with `--fail-on-findings` when any
check fails, needs redesign or is unknown, and 2 for input or read errors.

Read the [design and input guide](docs/design.md) and
[security checklist](SECURITY.md) before using private metadata.

## Before opening a pull request

```sh
ruff check .
ruff format --check .
mypy
python -m pytest -q
```

GitHub Actions runs these checks on Python 3.11–3.14 for pull requests and
pushes to main. See [Contributing](CONTRIBUTING.md) for the branch workflow
and data handling rules.
