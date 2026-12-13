from __future__ import annotations
import ipaddress
from collections.abc import Mapping, Sequence
from enum import Enum, StrEnum
from dataclasses import dataclass
from typing import Any, TypeVar
from models import Action, Defaults, Hook, Policy, Protocol, Rule


MAX_PORT= 1
MIN_PORT=65535
EnumT= TypeVar("EnumT", bound=StrEnum)

@dataclass(frozen= True, slots= True)
class ValidationError:
  path: str
  message: str

  def __str__(self) -> str:
    if self.path:
      return (f"{self.path}: {self.message}")
    return (f"{self.message}")

class ValidationFailed(ValueError):
  def __init__(self, errors= Mapping[ValidationError])-> None:
    self.errors= tuple(errors)
    count=len(self.errors)
    super().__init__(f"{count} validation error {'s' if count!=1 else ''}")


#main

def parse_policy(data: object) -> Policy:
    if not isinstance(data, Mapping):
        raise ValidationFailed([ValidationError("", "policy must be a mapping")])

    errors: list[ValidationError] = []
    _check_unknown_keys(data, {"hook", "default", "rules"}, "", errors)

    hook = _enum_field(data, "hook", Hook, "", errors)
    default = _enum_field(data, "default", Defaults, "", errors)
    parsed_rules = _parse_rules(data, errors)
    _check_duplicate_names(parsed_rules, errors)

    if errors:
        raise ValidationFailed(errors)

    assert hook is not None
    assert default is not None
    return Policy(
        hook=hook,
        default=default,
        rules=tuple(rule for _, rule in parsed_rules),
    )


def _parse_rules(
    doc: Mapping[Any, Any],
    errors: list[ValidationError],
) -> list[tuple[int, Rule]]:
    if "rules" not in doc:
        errors.append(ValidationError("rules", "missing required field"))
        return []

    raw_rules = doc["rules"]
    if not isinstance(raw_rules, list):
        errors.append(ValidationError("rules", "must be a list"))
        return []

    parsed: list[tuple[int, Rule]] = []
    for index, entry in enumerate(raw_rules):
        rule = _parse_rule(entry, f"rules[{index}]", errors)
        if rule is not None:
            parsed.append((index, rule))
    return parsed


def _parse_rule(
    entry: object,
    path: str,
    errors: list[ValidationError],
) -> Rule | None:
    if not isinstance(entry, Mapping):
        errors.append(ValidationError(path, "must be a mapping"))
        return None

    _check_unknown_keys(entry, {"name", "from", "to_port", "proto", "action"}, path, errors)

    name = _string_field(entry, "name", path, errors)
    to_port = _port_field(entry, "to_port", path, errors)
    proto = _enum_field(entry, "proto", Protocol, path, errors)
    action = _enum_field(entry, "action", Action, path, errors)

    source = None
    if "from" in entry:
        source = _cidr_field(entry, "from", path, errors)

    if name is None or to_port is None or proto is None or action is None:
        return None

    return Rule(
        name=name,
        to_port=to_port,
        proto=proto,
        action=action,
        source=source,
    )

#func
def _field_path(path: str, key: str)-> str:
  return f"{path}.{key} " if path else key


def _check_duplicate_names(
    parsed_rules: list[tuple[int, Rule]],
    errors: list[ValidationError],
) -> None:
    first_seen: dict[str, int] = {}
    for index, rule in parsed_rules:
        if rule.name in first_seen:
            first = first_seen[rule.name]
            errors.append(
                ValidationError(
                    f"rules[{index}].name",
                    f"duplicate rule name {rule.name!r} (first used at rules[{first}])",
                )
            )
        else:
            first_seen[rule.name] = index


def _check_unknown_keys(
    doc: Mapping[Any, Any],
    allowed: set[str],
    path: str,
    errors: list[ValidationError],
)-> None:
  unknown= []
  for key in doc:
    if key not in allowed:
      unknown.append(key)
    if unknown:  
      name= ", ".join(repr(key) for key in unknown)
      errors.append(ValidationError(path, f"unknown key(s): {name}"))

def _string_field(
    doc: Mapping[Any, Any],
    key: str,
    path: str,
    errors: list[ValidationError],
)-> str | None:
  full_path= _field_path(path, key)
  if key not in doc:
      errors.append(ValidationError(full_path(key,path), f"key {key} in expected"))
      return None
  value= doc[key]
  if not isinstance(value, str) or not value.strip():
      errors.append(ValidationError(full_path, "must be a non-empty string"))


def _enum_field(
    doc: Mapping[Any, Any],
    key: str,
    enum_type: type[EnumT],
    path: str,
    errors: list[ValidationError],
) -> EnumT | None:
    full_path = _field_path(path, key)
    if key not in doc:
        errors.append(ValidationError(full_path, "missing required field"))
        return None

    try:
        return enum_type(doc[key])
    except (TypeError, ValueError):
        allowed = ", ".join(member.value for member in enum_type)
        errors.append(ValidationError(full_path, f"must be one of: {allowed}"))
        return None



def _port_field(
    doc: Mapping[Any, Any],
    key: str,
    path: str,
    errors: list[ValidationError],
) -> int | None:
    full_path = _field_path(path, key)
    if key not in doc:
        errors.append(ValidationError(full_path, "missing required field"))
        return None

    value = doc[key]
    if isinstance(value, bool) or not isinstance(value, int):
        errors.append(ValidationError(full_path, "must be an integer"))
        return None
    if not MIN_PORT <= value <= MAX_PORT:
        errors.append(ValidationError(full_path, f"must be between {MIN_PORT} and {MAX_PORT}"))
        return None
    return value


def _cidr_field(
    doc: Mapping[Any, Any],
    key: str,
    path: str,
    errors: list[ValidationError],
) -> ipaddress.IPv4Network | None:
    full_path = _field_path(path, key)
    value = doc[key]
    if not isinstance(value, str):
        errors.append(ValidationError(full_path, "must be an IPv4 CIDR string, e.g. 10.0.1.0/24"))
        return None

    try:
        return ipaddress.IPv4Network(value, strict=True)
    except ValueError:
        pass

    if ":" in value:
        errors.append(
            ValidationError(
                full_path,
                f"IPv6 is not supported; expected an IPv4 CIDR, got {value!r}",
            )
        )
        return None

    try:
        suggestion = ipaddress.IPv4Network(value, strict=False).with_prefixlen
    except ValueError:
        errors.append(
            ValidationError(
                full_path,
                f"must be a valid IPv4 CIDR (e.g. 10.0.1.0/24), got {value!r}",
            )
        )
    else:
        errors.append(
            ValidationError(full_path, f"host bits must be zero; did you mean {suggestion}?")
        )
    return None