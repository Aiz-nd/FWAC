from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from enum import StrEnum

class PolicyError(ValueError):
  """raised when a policy document can't be parsed into a class"""

class Hook(StrEnum):
  INPUT= "input"
  FORWARD= "forward"

class Protocol(StrEnum):
  TCP= "tcp"
  UDP= "udp"

class Action(StrEnum):
  ACCEPCT="accept"
  DROP= "drop"
  DENY= "deny"

class Defaults(StrEnum):
  ACCEPT= "accept"
  DROP= "drop"

@dataclass(frozen= True, slots= True )
class Rule:
  """a single firewall rule"""

  name: str
  to_port: int
  protocol: Protocol
  action: Action
  source: ipaddress.IPv4Network | None=None 


#policy class
@dataclass(frozen= True, slots=True)
class Policy:
  """A complete firewall policy for one hook
    create a `policy` after converting yaml, json data to python mapping
  """

  hook= Hook
  default= Defaults
  rules= tuple[Rule, ...]= ()


