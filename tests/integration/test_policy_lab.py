"""End-to-end policy tests in real Linux network namespaces.

These tests need Linux, root privileges and ``python3-nftables``. They are
marked ``integration`` and skip cleanly elsewhere; run them with::

    sudo .venv/bin/python -m pytest -m integration
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from src.cli import main
from src.lab.probe import ProbeOutcome
from src.models import Action, Defaults, Hook, Policy, Protocol, Rule
from src.tester import format_report, run_policy_tests

RULE_TIMEOUT = 1.0


def _is_linux_root() -> bool:
    if sys.platform != "linux":
        return False
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0


pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not _is_linux_root(), reason="requires Linux with root privileges"),
]


@pytest.mark.parametrize(
    ("action", "default", "port", "expected"),
    [
        pytest.param(
            Action.ACCEPT,
            Defaults.DROP,
            9443,
            ProbeOutcome.ACCEPTED,
            id="allowed-succeeds",
        ),
        pytest.param(
            Action.DROP,
            Defaults.ACCEPT,
            9444,
            ProbeOutcome.TIMED_OUT,
            id="drop-times-out",
        ),
        pytest.param(
            Action.REJECT,
            Defaults.DROP,
            9445,
            ProbeOutcome.REFUSED,
            id="reject-is-refused",
        ),
    ],
)
def test_tcp_rule_action(
    action: Action,
    default: Defaults,
    port: int,
    expected: ProbeOutcome,
) -> None:
    policy = Policy(
        hook=Hook.FORWARD,
        default=default,
        rules=(
            Rule(
                name="rule-under-test",
                to_port=port,
                proto=Protocol.TCP,
                action=action,
            ),
        ),
    )

    report = run_policy_tests(policy, timeout=RULE_TIMEOUT)

    assert report.ok, format_report(report)
    result = report.results[0]
    assert result.name == "rule-under-test"
    assert result.expected is expected
    assert result.observed is expected
    assert result.passed is True


@pytest.mark.parametrize(
    ("default", "expected"),
    [
        pytest.param(Defaults.ACCEPT, ProbeOutcome.ACCEPTED, id="default-accept"),
        pytest.param(Defaults.DROP, ProbeOutcome.TIMED_OUT, id="default-drop"),
    ],
)
def test_default_action_on_an_unmatched_port(
    default: Defaults,
    expected: ProbeOutcome,
) -> None:
    policy = Policy(hook=Hook.FORWARD, default=default, rules=())

    report = run_policy_tests(policy, timeout=RULE_TIMEOUT)

    assert report.ok, format_report(report)
    assert len(report.results) == 1
    result = report.results[0]
    assert result.is_default is True
    assert result.expected is expected
    assert result.observed is expected


def test_udp_rules_can_accept_drop_and_reject() -> None:
    policy = Policy(
        hook=Hook.FORWARD,
        default=Defaults.DROP,
        rules=(
            Rule(name="udp-accept", to_port=9450, proto=Protocol.UDP, action=Action.ACCEPT),
            Rule(name="udp-drop", to_port=9451, proto=Protocol.UDP, action=Action.DROP),
            Rule(name="udp-reject", to_port=9452, proto=Protocol.UDP, action=Action.REJECT),
        ),
    )

    report = run_policy_tests(policy, timeout=RULE_TIMEOUT)

    assert report.ok, format_report(report)
    observed = {result.name: result.observed for result in report.results}
    assert observed == {
        "udp-accept": ProbeOutcome.ACCEPTED,
        "udp-drop": ProbeOutcome.TIMED_OUT,
        "udp-reject": ProbeOutcome.REFUSED,
        "default": ProbeOutcome.TIMED_OUT,
    }


def test_input_hook_policy_is_probed_against_the_firewall() -> None:
    policy = Policy(
        hook=Hook.INPUT,
        default=Defaults.DROP,
        rules=(
            Rule(
                name="fw-web",
                to_port=9460,
                proto=Protocol.TCP,
                action=Action.ACCEPT,
            ),
        ),
    )

    report = run_policy_tests(policy, timeout=RULE_TIMEOUT)

    assert report.ok, format_report(report)
    observed = {result.name: result.observed for result in report.results}
    assert observed == {
        "fw-web": ProbeOutcome.ACCEPTED,
        "default": ProbeOutcome.TIMED_OUT,
    }


def test_cli_runs_a_policy_in_the_lab(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        """\
hook: forward
default: drop
rules:
  - name: web
    to_port: 9470
    proto: tcp
    action: accept
  - name: blocked
    to_port: 9471
    proto: tcp
    action: reject
""",
        encoding="utf-8",
    )

    status = main(["test", str(policy_path), "--timeout", "0.5"])

    out = capsys.readouterr().out
    assert status == 0, out
    assert "PASS  web (tcp/9470): expected accepted, observed accepted" in out
    assert "PASS  blocked (tcp/9471): expected refused, observed refused" in out
    assert "PASS  default action (tcp/65000): expected timed_out, observed timed_out" in out
    assert out.rstrip().endswith("3 passed, 0 failed, 0 skipped")


def test_cli_reports_a_shadowed_rule_as_a_failure(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        """\
hook: forward
default: drop
rules:
  - name: block
    to_port: 9480
    proto: tcp
    action: drop
  - name: allow-same-port
    to_port: 9480
    proto: tcp
    action: accept
""",
        encoding="utf-8",
    )

    status = main(["test", str(policy_path), "--timeout", "0.5"])

    out = capsys.readouterr().out
    assert status == 1
    assert "PASS  block (tcp/9480): expected timed_out, observed timed_out" in out
    assert (
        "FAIL  allow-same-port (tcp/9480): expected accepted, observed timed_out" in out
    )
    assert out.rstrip().endswith("2 passed, 1 failed, 0 skipped")
