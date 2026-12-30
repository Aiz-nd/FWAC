"""Unit tests for the pure policy validator."""

from __future__ import annotations

import ipaddress

import pytest

from src.models import Action, DefaultAction, Hook, Policy, Protocol, Rule
from src.validator import ValidationError, ValidationFailed, parse_policy


def policy_with_rule(**overrides: object) -> dict[str, object]:
    rule: dict[str, object] = {
        "name": "web",
        "to_port": 443,
        "proto": "tcp",
        "action": "accept",
    }
    rule.update(overrides)
    return {"hook": "forward", "default": "drop", "rules": [rule]}


def errors_for(document: object) -> list[str]:
    with pytest.raises(ValidationFailed) as excinfo:
        parse_policy(document)
    return [str(error) for error in excinfo.value.errors]


def test_parse_full_policy() -> None:
    policy = parse_policy(
        {
            "hook": "forward",
            "default": "drop",
            "rules": [
                {
                    "name": "ssh-from-admin",
                    "from": "10.0.1.0/24",
                    "to_port": 22,
                    "proto": "tcp",
                    "action": "accept",
                },
                {
                    "name": "web-public",
                    "to_port": 443,
                    "proto": "tcp",
                    "action": "accept",
                },
            ],
        }
    )

    assert policy == Policy(
        hook=Hook.FORWARD,
        default=DefaultAction.DROP,
        rules=(
            Rule(
                name="ssh-from-admin",
                to_port=22,
                proto=Protocol.TCP,
                action=Action.ACCEPT,
                source=ipaddress.ip_network("10.0.1.0/24"),
            ),
            Rule(
                name="web-public",
                to_port=443,
                proto=Protocol.TCP,
                action=Action.ACCEPT,
            ),
        ),
    )


def test_parse_accepts_empty_rules() -> None:
    policy = parse_policy({"hook": "input", "default": "accept", "rules": []})

    assert policy == Policy(hook=Hook.INPUT, default=DefaultAction.ACCEPT)


def test_parse_treats_bare_address_as_host_network() -> None:
    policy = parse_policy(
        {
            "hook": "forward",
            "default": "drop",
            "rules": [
                {
                    "name": "admin",
                    "from": "10.0.1.5",
                    "to_port": 22,
                    "proto": "tcp",
                    "action": "accept",
                }
            ],
        }
    )

    assert policy.rules[0].source == ipaddress.ip_network("10.0.1.5/32")


@pytest.mark.parametrize("proto", list(Protocol))
@pytest.mark.parametrize("action", list(Action))
def test_all_protocols_and_actions_are_accepted(proto: Protocol, action: Action) -> None:
    policy = parse_policy(policy_with_rule(proto=proto.value, action=action.value))

    assert policy.rules[0].proto is proto
    assert policy.rules[0].action is action


@pytest.mark.parametrize("hook", list(Hook))
@pytest.mark.parametrize("default", list(DefaultAction))
def test_all_hooks_and_defaults_are_accepted(hook: Hook, default: DefaultAction) -> None:
    policy = parse_policy({"hook": hook.value, "default": default.value, "rules": []})

    assert policy.hook is hook
    assert policy.default is default


@pytest.mark.parametrize("port", [1, 65535])
def test_port_boundaries_are_accepted(port: int) -> None:
    policy = parse_policy(policy_with_rule(to_port=port))

    assert policy.rules[0].to_port == port


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        (None, ["policy must be a mapping"]),
        (
            {},
            [
                "hook: missing required field",
                "default: missing required field",
                "rules: missing required field",
            ],
        ),
        (
            {"hook": "output", "default": "drop", "rules": []},
            ["hook: must be one of: input, forward"],
        ),
        (
            {"hook": "forward", "default": "reject", "rules": []},
            ["default: must be one of: accept, drop"],
        ),
        (
            {"hook": "forward", "default": "drop", "rules": "nope"},
            ["rules: must be a list"],
        ),
        (
            {"hook": "forward", "default": "drop", "rules": [None]},
            ["rules[0]: must be a mapping"],
        ),
        (
            policy_with_rule(name=" "),
            ["rules[0].name: must be a non-empty string"],
        ),
        (
            policy_with_rule(to_port="443"),
            ["rules[0].to_port: must be an integer"],
        ),
        (
            policy_with_rule(to_port=True),
            ["rules[0].to_port: must be an integer"],
        ),
        (
            policy_with_rule(to_port=0),
            ["rules[0].to_port: must be between 1 and 65535"],
        ),
        (
            policy_with_rule(to_port=65536),
            ["rules[0].to_port: must be between 1 and 65535"],
        ),
        (
            policy_with_rule(proto="icmp"),
            ["rules[0].proto: must be one of: tcp, udp"],
        ),
        (
            policy_with_rule(action="log"),
            ["rules[0].action: must be one of: accept, drop, reject"],
        ),
    ],
)
def test_parse_rejects_invalid_fields(document: object, expected: list[str]) -> None:
    assert errors_for(document) == expected


@pytest.mark.parametrize(
    ("from_value", "message"),
    [
        (
            "not-a-cidr",
            "rules[0].from: must be a valid IPv4 CIDR (e.g. 10.0.1.0/24), got 'not-a-cidr'",
        ),
        (
            "::1/128",
            "rules[0].from: IPv6 is not supported; expected an IPv4 CIDR, got '::1/128'",
        ),
        (
            "10.0.1.5/24",
            "rules[0].from: host bits must be zero; did you mean 10.0.1.0/24?",
        ),
        (
            10,
            "rules[0].from: must be an IPv4 CIDR string, e.g. 10.0.1.0/24",
        ),
    ],
)
def test_parse_rejects_invalid_source(from_value: object, message: str) -> None:
    assert errors_for(policy_with_rule(**{"from": from_value})) == [message]


def test_parse_rejects_missing_required_rule_fields() -> None:
    assert errors_for(
        {
            "hook": "forward",
            "default": "drop",
            "rules": [{"name": "incomplete"}],
        }
    ) == [
        "rules[0].to_port: missing required field",
        "rules[0].proto: missing required field",
        "rules[0].action: missing required field",
    ]


def test_parse_rejects_unknown_fields() -> None:
    document = policy_with_rule(src="10.0.0.0/8")
    document["extra"] = True

    assert errors_for(document) == [
        "unknown field(s): 'extra'",
        "rules[0]: unknown field(s): 'src'",
    ]


def test_parse_reports_all_rule_errors_at_once() -> None:
    document = {
        "hook": "forward",
        "default": "drop",
        "rules": [
            {"name": "one", "to_port": 70000, "proto": "tcp", "action": "accept"},
            {"name": "two", "to_port": "443", "proto": "tcp", "action": "accept"},
            {"name": "three", "to_port": 22, "proto": "tcp", "action": "log"},
        ],
    }

    assert errors_for(document) == [
        "rules[0].to_port: must be between 1 and 65535",
        "rules[1].to_port: must be an integer",
        "rules[2].action: must be one of: accept, drop, reject",
    ]


def test_parse_rejects_duplicate_rule_names() -> None:
    document = {
        "hook": "forward",
        "default": "drop",
        "rules": [
            {"name": "web", "to_port": 80, "proto": "tcp", "action": "accept"},
            {"name": "db", "to_port": 5432, "proto": "tcp", "action": "accept"},
            {"name": "web", "to_port": 443, "proto": "tcp", "action": "accept"},
        ],
    }

    assert errors_for(document) == [
        "rules[2].name: duplicate rule name 'web' (first used at rules[0])",
    ]


def test_rule_names_are_case_sensitive() -> None:
    document = {
        "hook": "forward",
        "default": "drop",
        "rules": [
            {"name": "Web", "to_port": 80, "proto": "tcp", "action": "accept"},
            {"name": "web", "to_port": 443, "proto": "tcp", "action": "accept"},
        ],
    }

    policy = parse_policy(document)

    assert [rule.name for rule in policy.rules] == ["Web", "web"]


def test_validation_failed_exposes_structured_errors() -> None:
    with pytest.raises(ValidationFailed) as excinfo:
        parse_policy(policy_with_rule(to_port=0))

    error = excinfo.value.errors[0]
    assert isinstance(error, ValidationError)
    assert error.path == "rules[0].to_port"
    assert error.message == "must be between 1 and 65535"
    assert str(error) == "rules[0].to_port: must be between 1 and 65535"
    assert str(excinfo.value) == "1 validation error"
