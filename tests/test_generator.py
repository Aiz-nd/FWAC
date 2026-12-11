"""Unit tests for the pure nftables JSON generator."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

import pytest

from src.generator import FAMILY, TABLE_NAME, generate
from src.models import Action, DefaultAction, Hook, Policy, Protocol, Rule


def make_policy(
    *rules: Rule,
    hook: Hook = Hook.FORWARD,
    default: DefaultAction = DefaultAction.DROP,
) -> Policy:
    return Policy(hook=hook, default=default, rules=rules)


def make_rule(
    *,
    name: str = "web",
    to_port: int = 443,
    proto: Protocol = Protocol.TCP,
    action: Action = Action.ACCEPT,
    source: str | None = None,
) -> Rule:
    return Rule(
        name=name,
        to_port=to_port,
        proto=proto,
        action=action,
        source=ipaddress.ip_network(source) if source else None,
    )


def rule_expressions(policy: Policy, index: int) -> list[dict[str, Any]]:
    """Return the expressions of the index-th user rule."""
    commands = generate(policy)["nftables"]
    return commands[3 + index]["add"]["rule"]["expr"]


def test_generate_creates_table_and_base_chain() -> None:
    commands = generate(make_policy())["nftables"]

    assert commands[0] == {"add": {"table": {"family": FAMILY, "name": TABLE_NAME}}}
    assert commands[1] == {
        "add": {
            "chain": {
                "family": FAMILY,
                "table": TABLE_NAME,
                "name": "forward",
                "type": "filter",
                "hook": "forward",
                "prio": 0,
                "policy": "drop",
            }
        }
    }


def test_generate_uses_policy_hook_and_default() -> None:
    commands = generate(make_policy(hook=Hook.INPUT, default=DefaultAction.ACCEPT))["nftables"]

    chain = commands[1]["add"]["chain"]
    assert chain["hook"] == "input"
    assert chain["name"] == "input"
    assert chain["policy"] == "accept"


def test_stateful_rule_accepts_established_and_related() -> None:
    commands = generate(make_policy())["nftables"]

    assert commands[2] == {
        "add": {
            "rule": {
                "family": FAMILY,
                "table": TABLE_NAME,
                "chain": "forward",
                "expr": [
                    {
                        "match": {
                            "op": "==",
                            "left": {"ct": {"key": "state"}},
                            "right": {"set": ["established", "related"]},
                        }
                    },
                    {"accept": None},
                ],
            }
        }
    }


def test_accept_rule_with_source_cidr_and_port() -> None:
    policy = make_policy(make_rule(name="ssh-from-admin", to_port=22, source="10.0.1.0/24"))

    assert rule_expressions(policy, 0) == [
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                "right": {"prefix": {"addr": "10.0.1.0", "len": 24}},
            }
        },
        {
            "match": {
                "op": "==",
                "left": {"meta": {"key": "l4proto"}},
                "right": "tcp",
            }
        },
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": 22,
            }
        },
        {"accept": None},
    ]


def test_udp_rule_without_source_has_no_saddr_match() -> None:
    policy = make_policy(
        make_rule(name="dns", to_port=53, proto=Protocol.UDP, action=Action.ACCEPT)
    )

    expressions = rule_expressions(policy, 0)
    assert expressions[0]["match"]["left"] == {"meta": {"key": "l4proto"}}
    assert expressions[0]["match"]["right"] == "udp"
    assert expressions[1]["match"]["left"] == {"payload": {"protocol": "udp", "field": "dport"}}
    assert expressions[1]["match"]["right"] == 53


@pytest.mark.parametrize(
    ("action", "verdict"),
    [
        (Action.ACCEPT, {"accept": None}),
        (Action.DROP, {"drop": None}),
        (Action.REJECT, {"reject": None}),
    ],
)
def test_actions_map_to_verdicts(action: Action, verdict: dict[str, None]) -> None:
    policy = make_policy(make_rule(name="rule", action=action))

    assert rule_expressions(policy, 0)[-1] == verdict


def test_rules_keep_policy_order_and_are_named() -> None:
    policy = make_policy(
        make_rule(name="first", to_port=22),
        make_rule(name="second", to_port=443, action=Action.DROP),
    )

    commands = generate(policy)["nftables"]
    user_rules = commands[3:]

    assert [command["add"]["rule"]["comment"] for command in user_rules] == [
        "first",
        "second",
    ]
    assert user_rules[0]["add"]["rule"]["expr"][-1] == {"accept": None}
    assert user_rules[1]["add"]["rule"]["expr"][-1] == {"drop": None}


def test_generate_is_deterministic_and_does_not_mutate_policy() -> None:
    policy = make_policy(make_rule(name="web"))

    first = generate(policy)
    second = generate(policy)

    assert first == second
    assert policy.rules[0].name == "web"


def test_generate_output_is_json_serializable() -> None:
    document = generate(make_policy(make_rule()))

    assert json.loads(json.dumps(document)) == document
