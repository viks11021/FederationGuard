# FederationGuard

FederationGuard aims to help teams answer a question before deployment: can an
Azure DevOps pipeline obtain access to a Google Cloud resource through workload
identity federation?

The v0.1 plan covers read-only inventory, a trust graph, rules FG-001 through
FG-005 and reports distinguishing allowed, denied and unknown paths.

**Status:** Repository setup. No cloud connections or trust decisions yet.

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

The CLI prints help by default. It accepts only help and version flags.
It needs no credentials. An unsupported command exits with code 2.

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
