from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from enum import StrEnum
from typing import Any, TypeVar
from collections.abc import Mapping

EnumT= TypeVar("EnumT", bound=StrEnum )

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

  @classmethod
  def _from_mapping(cls, data: object, ctx: str)-> Rule:
    doc = _expect_mapping(data, ctx) 
    _reject_unknown_keys(doc,{"name", "to_port", "protocol", "action"} ,ctx)

    name= _expected_str(_required(doc,"name", ctx), f"{ctx}.name")

    to_port= _required(doc, "port", ctx)
    if isinstance(to_port, bool) or not isinstance(to_port, int):
      raise PolicyError(f"{ctx} `to_port` must be an integer")

    protocol= _expect_enum(Protocol, _required(doc, "protocol", ctx), f"{ctx}.protocol") 

    action= _expect_enum(Action, _required(doc, "action", ctx), f"{ctx}.action")

    source = None
    if "from" in doc:
      source = _expect_ipv4_network(doc["from"], f"{ctx}.from")

    return cls(name= name, to_port=to_port, protocol=protocol, action=action, source= source)  


#policy class
@dataclass(frozen= True, slots=True)
class Policy:
  """A complete firewall policy for one hook
    create a `policy` after converting yaml, json data to python mapping
  """

  hook= Hook
  default= Defaults
  rules= tuple[Rule, ...]= ()

  #suiii
  @classmethod 
  def _from_mapping(cls, data: object) -> Policy:
    doc= _expect_mapping(data, "policy")
    _reject_unknown_keys(doc, {"hook", "default", "rules"}, "policy")
    hook = _expect_enum(Hook, _required(doc, "hook", "policy"), "policy.hook")
    default = _expect_enum(Defaults, _required(doc, "default", "policy"), "policy.default")

    raw_rules = _required(doc, "rules", "policy")
    if not isinstance(raw_rules, list):
        raise PolicyError("policy.rules must be a list")

    rules= tuple(
      Rule._from_mapping(entry, f"rules[{index}]")
      for index, entry in enumerate(raw_rules) 
    )
    return cls(hook= hook, default= default, rules= rules)


#funcs
def _expected_str(data: object, ctx:str)-> str:
  if not isinstance(data, str) or not data.strip():
    raise PolicyError(f"{ctx} must be a non-empty string")
  return data

def _expect_mapping(data:object, ctx:str)->Mapping[Any, Any]:
  if not isinstance(data, Mapping):
    raise PolicyError(f"{ctx} entry must be a mapping")
  return data


def _reject_unknown_keys(data: Mapping[Any, Any], allowed: set[str], ctx:str)-> None:
  unknown= []
  for key in data:
    if key not in allowed:
      unknown.append(key) 
  if unknown:
    names= "," .join(repr(key) for key in unknown)
    raise PolicyError(f"{ctx}: unknown field(s): {names} ")    


def _required(doc:Mapping[str, Any], key:str, ctx:str )->Any:
  try :
    return doc["key"]
  except KeyError as ke:
    raise PolicyError(f"{ctx}: missing required field for `key` {key!r}") from None


def _expect_enum(enum_type: type[EnumT], value:object,  ctx: str )-> EnumT:
  try :
    return enum_type(value)
  except ValueError:
    allowed  = ", ".join(member.value for member in enum_type)
    raise PolicyError(f"{ctx} must be one of: {allowed}") from None

def _expect_ipv4_network( value:object, ctx:str)->ipaddress.IPv4Network:
  if not isinstance(value, str):
    raise PolicyError(f"{ctx} must be an IPv4 string, like: 10.0.1.0/24")

  try:
    return ipaddress.IPv4Network(value, strict=True)
  except ValueError:
    raise PolicyError(f"{ctx} is not a valid IPv4 CIDR: {value!r}") from None