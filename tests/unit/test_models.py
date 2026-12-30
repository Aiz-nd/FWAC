"""Unit tests for the pure policy model."""

from __future__ import annotations

import ipaddress
import re

import pytest

from src.models import (
    Action,
    DefaultAction,
    Hook,
    Policy,
    PolicyError,
    Protocol,
    Rule,
)


def test_from_mapping_parses_full_policy() -> None:
    policy = Policy.from_mapping(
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


def test_from_mapping_accepts_empty_rules() -> None:
    policy = Policy.from_mapping({"hook": "input", "default": "accept", "rules": []})

    assert policy == Policy(hook=Hook.INPUT, default=DefaultAction.ACCEPT)


def test_from_mapping_treats_bare_address_as_host_network() -> None:
    policy = Policy.from_mapping(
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


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (None, "policy must be a mapping"),
        ({}, "missing required field 'hook'"),
        ({"hook": "output", "default": "drop", "rules": []}, "policy.hook must be one of"),
        ({"hook": "input", "default": "reject", "rules": []}, "policy.default must be one of"),
        ({"hook": "input", "default": "drop", "rules": "nope"}, "policy.rules must be a list"),
        (
            {"hook": "input", "default": "drop", "rules": [], "extra": True},
            "unknown field(s): 'extra'",
        ),
        (
            {"hook": "input", "default": "drop", "rules": [{"to_port": 22}]},
            "rules[0]: missing required field 'name'",
        ),
        (
            {
                "hook": "input",
                "default": "drop",
                "rules": [{"name": "x", "to_port": "22", "proto": "tcp", "action": "accept"}],
            },
            "rules[0].to_port must be an integer",
        ),
        (
            {
                "hook": "input",
                "default": "drop",
                "rules": [{"name": "x", "to_port": True, "proto": "tcp", "action": "accept"}],
            },
            "rules[0].to_port must be an integer",
        ),
        (
            {
                "hook": "input",
                "default": "drop",
                "rules": [{"name": "x", "to_port": 22, "proto": "icmp", "action": "accept"}],
            },
            "rules[0].proto must be one of: tcp, udp",
        ),
        (
            {
                "hook": "input",
                "default": "drop",
                "rules": [{"name": "x", "to_port": 22, "proto": "tcp", "action": "log"}],
            },
            "rules[0].action must be one of: accept, drop, reject",
        ),
        (
            {
                "hook": "input",
                "default": "drop",
                "rules": [
                    {
                        "name": "x",
                        "from": "not-a-cidr",
                        "to_port": 22,
                        "proto": "tcp",
                        "action": "accept",
                    }
                ],
            },
            "rules[0].from is not a valid IPv4 CIDR",
        ),
        (
            {
                "hook": "input",
                "default": "drop",
                "rules": [
                    {
                        "name": "x",
                        "from": "::1/128",
                        "to_port": 22,
                        "proto": "tcp",
                        "action": "accept",
                    }
                ],
            },
            "rules[0].from is not a valid IPv4 CIDR",
        ),
        (
            {
                "hook": "input",
                "default": "drop",
                "rules": [{"name": " ", "to_port": 22, "proto": "tcp", "action": "accept"}],
            },
            "rules[0].name must be a non-empty string",
        ),
        (
            {
                "hook": "input",
                "default": "drop",
                "rules": [
                    {
                        "name": "x",
                        "to_port": 22,
                        "proto": "tcp",
                        "action": "accept",
                        "src": "10.0.0.0/8",
                    }
                ],
            },
            "rules[0]: unknown field(s): 'src'",
        ),
    ],
)
def test_from_mapping_rejects_invalid_documents(document: object, message: str) -> None:
    with pytest.raises(PolicyError, match=re.escape(message)):
        Policy.from_mapping(document)
