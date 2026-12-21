"""Command-line interface for FederationGuard."""

import argparse
from collections.abc import Sequence
from importlib.metadata import version


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="federationguard",
        description="Read-only trust validation for Azure DevOps and Google Cloud. "
        "Preview only. No cloud checks are implemented.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {version('federationguard')}"
    )
    parser.parse_args(argv)
    parser.print_help()
    return 0
