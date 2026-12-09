from __future__ import annotations
from typing import Any, assert_never
from models import Action, Policy, Rule

TABLE_NAME= "fwac"
FAMILY= "inet"

def generate(policy: Policy)-> dict[str, Any]:

  chain = policy.hook.value
  commands: list[dict[str, Any]]= [
    {"add": {"table": {"family": FAMILY, "name": TABLE_NAME}}},
    {
      "add": {
        "chain": {
          "family": FAMILY,
          "table": TABLE_NAME,
          "name": chain,
          "type": "filter",
          "hook": policy.hook.value,
          "prio": 0,
          "policy": policy.default.value,
        }
      }
    },
    {"add": {"rule": _rule(chain, _stateful_expressions())}},
    ]
  commands.extend(
    {"add": {"rule": _rule(chain, _rule_expressions(rule), comment=rule.name)}}
    for rule in policy.rules
    )
  return {"nftables": commands}


def _rule(
    chain: str,
    expressions: list[dict[str, Any]],
    *,
    comment: str | None = None,
) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "family": FAMILY,
        "table": TABLE_NAME,
        "chain": chain,
        "expr": expressions,
    }
    if comment is not None:
        rule["comment"] = comment
    return rule


def _stateful_expressions() -> list[dict[str, Any]]:
    """Accept return traffic for connections allowed by the user rules."""
    return [
        {
            "match": {
                "op": "==",
                "left": {"ct": {"key": "state"}},
                "right": {"set": ["established", "related"]},
            }
        },
        {"accept": None},
    ]


def _rule_expressions(rule: Rule) -> list[dict[str, Any]]:
    expressions: list[dict[str, Any]] = []

    if rule.source is not None:
      expressions.append(
      {
        "match": {
          "op": "==",
          "left": {"payload": {"protocol": "ip", "field": "saddr"}},
          "right": {
            "prefix": {
              "addr": str(rule.source.network_address),
              "len": rule.source.prefixlen,
            }
          },
        }
      }
      )

    expressions.append(
      {
          "match": {
                "op": "==",
                "left": {"meta": {"key": "l4proto"}},
                "right": rule.proto.value,
            }
        }
    )
    expressions.append(
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": rule.proto.value, "field": "dport"}},
                "right": rule.to_port,
            }
        }
    )
    expressions.append(_verdict(rule.action))
    return expressions


def _verdict(action: Action) -> dict[str, Any]:
    if action is Action.ACCEPT:
        return {"accept": None}
    if action is Action.DROP:
        return {"drop": None}
    if action is Action.REJECT:
        return {"reject": None}
    assert_never(action)

