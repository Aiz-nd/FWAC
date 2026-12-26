"""Command-line entry point for fwac."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

import yaml

from . import __version__
from .generator import generate
from  lab.topology import LabError
from .models import Policy
from .nft import NftablesError
from .tester import PROBE_TIMEOUT, TestError, format_report, run_policy_tests
from .validator import ValidationFailed, parse_policy


class PolicyLoadError(ValueError):
    """Raised when a policy file cannot be read or parsed as YAML."""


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

    validate_parser = subparsers.add_parser(
        "validate",
        help="check a policy for errors",
        description="Validate a policy file without touching the system.",
    )
    _add_policy_argument(validate_parser)
    validate_parser.set_defaults(func=_validate_command)

    generate_parser = subparsers.add_parser(
        "generate",
        help="print the nftables JSON for a policy",
        description="Render a policy as an nftables JSON document on stdout.",
    )
    _add_policy_argument(generate_parser)
    generate_parser.set_defaults(func=_generate_command)

    test_parser = subparsers.add_parser(
        "test",
        help="verify a policy in the namespace lab",
        description=(
            "Build a disposable client/firewall/server lab, load the policy "
            "into its firewall namespace, and probe every rule and the "
            "default action. Requires Linux and root."
        ),
    )
    _add_policy_argument(test_parser)
    test_parser.add_argument(
        "--timeout",
        type=_positive_seconds,
        default=PROBE_TIMEOUT,
        metavar="SECONDS",
        help="how long to wait for dropped traffic (default: %(default)s)",
    )
    test_parser.set_defaults(func=_test_command)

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


def _add_policy_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "policy",
        type=Path,
        metavar="<policy.yaml>",
        help="policy file to read",
    )


def _positive_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return seconds


def _validate_command(args: argparse.Namespace) -> int:
    try:
        policy = _load_policy(args.policy)
    except PolicyLoadError as exc:
        print(f"fwac: error: {exc}", file=sys.stderr)
        return 1
    except ValidationFailed as exc:
        _print_validation_errors(args.policy, exc)
        return 1

    rule_word = "rule" if len(policy.rules) == 1 else "rules"
    print(
        f"{args.policy}: valid "
        f"({len(policy.rules)} {rule_word}, "
        f"hook={policy.hook.value}, default={policy.default.value})"
    )
    return 0


def _generate_command(args: argparse.Namespace) -> int:
    try:
        policy = _load_policy(args.policy)
    except PolicyLoadError as exc:
        print(f"fwac: error: {exc}", file=sys.stderr)
        return 1
    except ValidationFailed as exc:
        _print_validation_errors(args.policy, exc)
        return 1

    json.dump(generate(policy), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def _test_command(args: argparse.Namespace) -> int:
    try:
        policy = _load_policy(args.policy)
    except PolicyLoadError as exc:
        print(f"fwac: error: {exc}", file=sys.stderr)
        return 1
    except ValidationFailed as exc:
        _print_validation_errors(args.policy, exc)
        return 1

    try:
        report = run_policy_tests(policy, timeout=args.timeout)
    except (LabError, NftablesError, TestError) as exc:
        print(f"fwac: error: {exc}", file=sys.stderr)
        return 1

    print(format_report(report))
    return 0 if report.ok else 1


def _print_validation_errors(path: Path, exc: ValidationFailed) -> None:
    print(f"fwac: error: {path} is invalid:", file=sys.stderr)
    for error in exc.errors:
        print(f"  - {error}", file=sys.stderr)


def _load_policy(path: Path) -> Policy:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise PolicyLoadError(f"cannot read {path}: {reason}") from exc

    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"invalid YAML in {path}: {exc}") from exc

    return parse_policy(document)
