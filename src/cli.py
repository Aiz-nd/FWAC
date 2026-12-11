from __future__ import annotations
from pathlib import Path
import json
import yaml
import sys
import argparse

from src import __version__  
from src.models import Policy, PolicyError
from src.generator import generate


def build_parser()-> argparse.ArgumentParser:
  parser= argparse.ArgumentParser(
    prog= "fwac",
    description= "firewall as code: for nftables policies ",
    version=f"%(prog)s {__version__} ",
  )
  parser.add_argument("--version", 
    action= "version",
    version=f"%(prog)s {__version__}",  
  )

  subparsers= parser.add_subparsers(dest="commande", metavar= "<commande>")
  generate_parser= subparsers.add_parser("generate",
    help= "print the nftables JSON for policy",
    description="Render a policy as an nftables JSON document or stdout",  
  )
  generate_parser.add_argument("policy", 
    type= Path,
    metavar= "<policy.yaml>",
    help=" policy yaml file to render",
  )

  generate_parser.set_defaults(func= _generate_command)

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

  return Policy._from_mapping(document) 


def _generate_command(args: argparse.Namespace)-> int:
  try: 
    policy= _load_policy(args.policy)
  except PolicyError as err:
    print(f"ERROR: {err}" , file=sys.stderr)
    return 1  

  json.dump(generate(policy), sys.stdout, indent=2)
  sys.stdout.write("\n")
  return 0

