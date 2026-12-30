"""Command-line entry point for fwac."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from src import __version__
from src.generator import generate
from src.models import Policy, PolicyError


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="fwac",
        description="Firewall-as-Code: declarative nftables policies.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    generate_parser = subparsers.add_parser(
        "generate",
        help="print the nftables JSON for a policy",
        description="Render a policy as an nftables JSON document on stdout.",
    )
    generate_parser.add_argument(
        "policy",
        type=Path,
        metavar="<policy.yaml>",
        help="policy file to render",
    )
    generate_parser.set_defaults(func=_generate_command)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return an exit status."""
    parser = build_parser()
    args = parser.parse_args(argv)

    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 0

    return func(args)


def _generate_command(args: argparse.Namespace) -> int:
    try:
        policy = _load_policy(args.policy)
    except PolicyError as exc:
        print(f"fwac: error: {exc}", file=sys.stderr)
        return 1

    json.dump(generate(policy), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def _load_policy(path: Path) -> Policy:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise PolicyError(f"cannot read {path}: {reason}") from exc
    
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML in {path}: {exc}") from exc

    return Policy.from_mapping(document)
