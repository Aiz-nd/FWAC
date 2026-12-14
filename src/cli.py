from __future__ import annotations
from pathlib import Path
import json
import yaml
import sys
import argparse

from src import __version__  
from src.models import Policy, PolicyError
from src.generator import generate
from src.validator import ValidationFailed, parse_policy

class PolicyLoadError(ValueError):
  """sss"""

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
    
    return parser
   


def main(argv: list[str] | None = None) -> int:
  parser= build_parser()
  args=parser.parse_args(argv)

  func= getattr(args, "func", None)
  if func is None:
    parser.print_help()
    return 0

  return func(args)

def _load_policy(path: Path)-> Policy:
  try :
    text = path.read_text(encoding= "utf-8")
  except (OSError, UnicodeError) as err:
    reason= getattr(err, "strerroe", None) or str (err)
    raise Policy(f"ERROR: cannot read {path}: {reason}") from err 

  try: 
    document= yaml.safe_load(text)
  except yaml.YAMLError as err:
    raise PolicyError(f"ERROR: invalid yaml in {path}:  {err}") from err 
  
  return parse_policy(document)


def _generate_command(args: argparse.Namespace)-> int:
  try: 
    policy= _load_policy(args.policy)
  except PolicyError as err:
    print(f"ERROR: {err}" , file=sys.stderr)
    return 1  
  except ValidationFailed as err:
    _print_validation_errors(args.policy, err)
    return 1

  json.dump(generate(policy), sys.stdout, indent=2)
  sys.stdout.write("\n")
  return 0


def _add_policy_argument(parser: argparse.ArgumentParser)-> None:
  parser.add_argument(
    "policy",
    type= Path,
    metavar="<policy.yaml>",
    help="policy file to read", 
  )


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



def _print_validation_errors(path: Path, exc: ValidationFailed) -> None:
    print(f"fwac: error: {path} is invalid:", file=sys.stderr)
    for error in exc.errors:
        print(f"  - {error}", file=sys.stderr)
