"""Command-line interface for FederationGuard."""

import argparse
import sys
from collections.abc import Sequence
from http.client import HTTPException
from importlib.metadata import version
from pathlib import Path

from .adapters import LIMIT, Scope, azure_inventory, decode, google_inventory, terraform
from .engine import evaluate
from .model import Inventory, Model, Report
from .reporting import render


def load(path: Path) -> bytes:
    with path.open("rb") as stream:
        return stream.read(LIMIT + 1)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="federationguard",
        description="Read-only trust validation. No cloud checks without --live.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {version('federationguard')}"
    )
    commands = parser.add_subparsers(dest="command")
    schema = commands.add_parser("schema")
    schema.add_argument("model", choices=["inventory", "report", "scope"])
    scan = commands.add_parser("scan", allow_abbrev=False)
    scan.add_argument("inventory", type=Path)
    scan.add_argument("--format", choices=["json", "markdown", "sarif"], default="json")
    scan.add_argument("--fail-on-findings", action="store_true")
    mode = scan.add_mutually_exclusive_group()
    mode.add_argument("--live", type=Path, metavar="SCOPE")
    mode.add_argument("--terraform", nargs=2, type=Path, metavar=("SCOPE", "CONFIG"))
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    if args.command == "schema":
        import json

        models: dict[str, type[Model]] = {
            "inventory": Inventory,
            "report": Report,
            "scope": Scope,
        }
        print(json.dumps(models[args.model].model_json_schema(), indent=2))
        return 0
    try:
        inv = Inventory.model_validate(decode(load(args.inventory)))
        if args.live:
            scope = Scope.model_validate(decode(load(args.live)))
            if not (scope.azure or scope.google):
                raise ValueError("empty scope")
            if scope.azure:
                azure_inventory(inv, scope.azure)
            if scope.google:
                google_inventory(inv, scope.google)
        if args.terraform:
            config, resources = args.terraform
            google = Scope.model_validate(decode(load(config))).google
            if not google:
                raise ValueError("missing scope")
            terraform(inv, google, decode(load(resources)))
        report = evaluate(inv)
    except (
        ValueError,
        OSError,
        LookupError,
        TypeError,
        AttributeError,
        HTTPException,
        RecursionError,
    ):
        print(
            "Check inventory, scope and metadata permissions.",
            file=sys.stderr,
        )
        return 2
    print(render(report, args.format))
    return int(
        args.fail_on_findings
        and any(f.result not in ("pass", "compatible") for f in report.findings)
    )
