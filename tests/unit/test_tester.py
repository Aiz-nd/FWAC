"""Unit tests for the policy test plan, report and runner orchestration."""

from __future__ import annotations

import ipaddress
from enum import StrEnum

import pytest

from src import tester
from src.generator import generate
from src.lab.probe import ProbeObservation, ProbeOutcome
from src.models import Action, DefaultAction, Hook, Policy, Protocol, Rule
from src.nft import NftablesError
from src.tester import (
    DEFAULT_PROBE_PORT,
    ProbeResult,
    TestError,
    TestReport,
    _choose_default_port,
    build_probes,
    expected_outcome,
    format_report,
    run_policy_tests,
)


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


def test_expected_outcome_maps_every_verdict() -> None:
    assert expected_outcome(Action.ACCEPT) is ProbeOutcome.ACCEPTED
    assert expected_outcome(Action.DROP) is ProbeOutcome.TIMED_OUT
    assert expected_outcome(Action.REJECT) is ProbeOutcome.REFUSED
    assert expected_outcome(DefaultAction.ACCEPT) is ProbeOutcome.ACCEPTED
    assert expected_outcome(DefaultAction.DROP) is ProbeOutcome.TIMED_OUT


def test_expected_outcome_rejects_unknown_verdicts() -> None:
    class _Other(StrEnum):
        OTHER = "other"

    with pytest.raises(TestError, match="unsupported action"):
        expected_outcome(_Other.OTHER)  # type: ignore[arg-type]


def test_build_probes_covers_every_rule_and_the_default_action() -> None:
    policy = make_policy(
        make_rule(name="web", to_port=443, action=Action.ACCEPT),
        make_rule(name="dns", to_port=53, proto=Protocol.UDP, action=Action.ACCEPT),
        make_rule(name="ssh-block", to_port=22, action=Action.REJECT),
        make_rule(name="ntp-drop", to_port=123, proto=Protocol.UDP, action=Action.DROP),
    )

    probes = build_probes(policy)

    assert [(probe.name, probe.proto, probe.port, probe.expected) for probe in probes[:4]] == [
        ("web", Protocol.TCP, 443, ProbeOutcome.ACCEPTED),
        ("dns", Protocol.UDP, 53, ProbeOutcome.ACCEPTED),
        ("ssh-block", Protocol.TCP, 22, ProbeOutcome.REFUSED),
        ("ntp-drop", Protocol.UDP, 123, ProbeOutcome.TIMED_OUT),
    ]
    default = probes[4]
    assert default.name == "default"
    assert default.label == "default action"
    assert default.is_default is True
    assert default.proto is Protocol.TCP
    assert default.port not in {22, 53, 123, 443}
    assert default.expected is ProbeOutcome.TIMED_OUT


def test_build_probes_default_accept_expectation() -> None:
    probes = build_probes(make_policy(default=DefaultAction.ACCEPT))

    assert len(probes) == 1
    assert probes[0].expected is ProbeOutcome.ACCEPTED


def test_build_probes_skips_rules_whose_source_excludes_lab_client() -> None:
    policy = make_policy(
        make_rule(name="admin", to_port=22, source="10.0.1.0/24"),
        make_rule(name="lan", to_port=80, source="10.200.0.0/24"),
        make_rule(name="client-only", to_port=81, source="10.200.0.2/32"),
    )

    probes = build_probes(policy, client_ip="10.200.0.2")

    assert probes[0].name == "admin"
    assert probes[0].skip_reason == "source 10.0.1.0/24 does not include lab client 10.200.0.2"
    assert probes[1].skip_reason is None
    assert probes[2].skip_reason is None


def test_build_probes_default_port_avoids_ports_used_by_rules() -> None:
    policy = make_policy(
        make_rule(name="first", to_port=DEFAULT_PROBE_PORT, action=Action.DROP),
        make_rule(name="second", to_port=DEFAULT_PROBE_PORT + 1, action=Action.DROP),
    )

    default = build_probes(policy)[-1]

    assert default.port == DEFAULT_PROBE_PORT + 2


def test_choose_default_port_wraps_below_the_starting_port() -> None:
    used = set(range(DEFAULT_PROBE_PORT, 65536))

    assert _choose_default_port(used) == 1024


def test_choose_default_port_raises_when_every_unprivileged_port_is_used() -> None:
    with pytest.raises(TestError, match="no free port"):
        _choose_default_port(set(range(1024, 65536)))


def _result(
    *,
    name: str,
    expected: ProbeOutcome,
    observed: ProbeOutcome | None,
    detail: str = "",
    skipped: bool = False,
    is_default: bool = False,
) -> ProbeResult:
    return ProbeResult(
        name=name,
        proto=Protocol.TCP,
        port=443 if name == "web" else 22,
        expected=expected,
        observed=observed,
        detail=detail,
        skipped=skipped,
        is_default=is_default,
    )


def test_format_report_renders_pass_fail_and_skip_lines() -> None:
    report = TestReport(
        (
            _result(name="web", expected=ProbeOutcome.ACCEPTED, observed=ProbeOutcome.ACCEPTED),
            _result(
                name="blocked",
                expected=ProbeOutcome.TIMED_OUT,
                observed=ProbeOutcome.REFUSED,
                detail="Connection refused",
            ),
            _result(
                name="admin",
                expected=ProbeOutcome.ACCEPTED,
                observed=None,
                detail="source 10.0.1.0/24 does not include lab client 10.200.0.2",
                skipped=True,
            ),
            _result(
                name="default",
                expected=ProbeOutcome.TIMED_OUT,
                observed=ProbeOutcome.TIMED_OUT,
                is_default=True,
            ),
        )
    )

    assert format_report(report) == (
        "PASS  web (tcp/443): expected accepted, observed accepted\n"
        "FAIL  blocked (tcp/22): expected timed_out, observed refused (Connection refused)\n"
        "SKIP  admin (tcp/22): source 10.0.1.0/24 does not include lab client 10.200.0.2\n"
        "PASS  default action (tcp/22): expected timed_out, observed timed_out\n"
        "\n"
        "2 passed, 1 failed, 1 skipped"
    )
    assert report.passed == 2
    assert report.failed == 1
    assert report.skipped == 1
    assert report.ok is False


def test_report_is_ok_when_only_passes_and_skips_exist() -> None:
    report = TestReport(
        (
            _result(name="web", expected=ProbeOutcome.ACCEPTED, observed=ProbeOutcome.ACCEPTED),
            _result(
                name="admin",
                expected=ProbeOutcome.TIMED_OUT,
                observed=None,
                detail="skipped",
                skipped=True,
            ),
        )
    )

    assert report.ok is True
    assert report.summary() == "1 passed, 0 failed, 1 skipped"


class _FakeLab:
    def __init__(self) -> None:
        self.client_ns = "fake-client"
        self.firewall_ns = "fake-fw"
        self.server_ns = "fake-server"
        self.client_ip = "10.200.0.2"
        self.client_gateway = "10.200.0.1"
        self.server_ip = "10.200.1.2"
        self.server_gateway = "10.200.1.1"
        self.entered = False
        self.exited = False

    def __enter__(self) -> _FakeLab:
        self.entered = True
        return self

    def __exit__(self, *_exc: object) -> bool:
        self.exited = True
        return False


class _FakeServer:
    def __init__(self, label: str) -> None:
        self.label = label
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True


def test_run_policy_tests_orchestrates_lab_services_and_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = make_policy(
        make_rule(name="web", to_port=443, action=Action.ACCEPT),
        make_rule(name="dns", to_port=53, proto=Protocol.UDP, action=Action.ACCEPT),
        make_rule(name="web-again", to_port=443, action=Action.ACCEPT),
        make_rule(name="drop-ssh", to_port=22, action=Action.DROP),
        make_rule(name="reject-telnet", to_port=23, action=Action.REJECT),
    )
    lab = _FakeLab()
    servers: list[_FakeServer] = []
    service_starts: list[tuple[str, str, int, str]] = []

    def fake_tcp_server(namespace: str, *, port: int) -> _FakeServer:
        server = _FakeServer(f"tcp:{port}")
        servers.append(server)
        service_starts.append(("tcp", namespace, port, server.label))
        return server

    def fake_udp_server(namespace: str, *, port: int) -> _FakeServer:
        server = _FakeServer(f"udp:{port}")
        servers.append(server)
        service_starts.append(("udp", namespace, port, server.label))
        return server

    loaded: list[tuple[str, object, str | None]] = []

    def fake_load(
        namespace: str,
        document: object,
        *,
        python: str | None = None,
    ) -> None:
        loaded.append((namespace, document, python))

    probe_calls: list[tuple[str, Protocol, str, int, float]] = []
    outcomes = {
        (Protocol.TCP, 443): ProbeObservation(ProbeOutcome.ACCEPTED),
        (Protocol.UDP, 53): ProbeObservation(ProbeOutcome.ACCEPTED),
        (Protocol.TCP, 22): ProbeObservation(ProbeOutcome.TIMED_OUT, "connection timed out"),
        (Protocol.TCP, 23): ProbeObservation(ProbeOutcome.REFUSED, "Connection refused"),
    }
    probes = build_probes(policy)
    default = probes[-1]
    outcomes[(default.proto, default.port)] = ProbeObservation(ProbeOutcome.TIMED_OUT)

    def fake_probe(
        namespace: str,
        *,
        proto: Protocol,
        host: str,
        port: int,
        timeout: float,
    ) -> ProbeObservation:
        probe_calls.append((namespace, proto, host, port, timeout))
        return outcomes[(proto, port)]

    monkeypatch.setattr(tester, "Lab", lambda: lab)
    monkeypatch.setattr(tester, "find_nft_python", lambda: "/usr/bin/python3")
    monkeypatch.setattr(tester, "start_echo_server", fake_tcp_server)
    monkeypatch.setattr(tester, "start_udp_echo_server", fake_udp_server)
    monkeypatch.setattr(tester, "load_nftables_json", fake_load)
    monkeypatch.setattr(tester, "probe_in_namespace", fake_probe)

    report = run_policy_tests(policy, timeout=0.5)

    assert lab.entered is True
    assert lab.exited is True
    assert sorted((kind, ns, port) for kind, ns, port, _label in service_starts) == [
        ("tcp", "fake-server", 443),
        ("udp", "fake-server", 53),
    ]
    assert all(server.stopped for server in servers)
    assert loaded == [("fake-fw", generate(policy), "/usr/bin/python3")]
    assert len(probe_calls) == len(probes) == 6
    assert all(call[0] == "fake-client" for call in probe_calls)
    assert all(call[2] == "10.200.1.2" for call in probe_calls)
    assert all(call[4] == 0.5 for call in probe_calls)
    assert [(result.name, result.observed) for result in report.results] == [
        ("web", ProbeOutcome.ACCEPTED),
        ("dns", ProbeOutcome.ACCEPTED),
        ("web-again", ProbeOutcome.ACCEPTED),
        ("drop-ssh", ProbeOutcome.TIMED_OUT),
        ("reject-telnet", ProbeOutcome.REFUSED),
        ("default", ProbeOutcome.TIMED_OUT),
    ]
    assert report.ok is True
    assert report.passed == 6


def test_run_policy_tests_reports_a_failed_expectation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = make_policy(make_rule(name="drop-ssh", to_port=22, action=Action.DROP))
    lab = _FakeLab()

    def fake_probe(
        _namespace: str,
        *,
        proto: Protocol,
        host: str,
        port: int,
        timeout: float,
    ) -> ProbeObservation:
        if port == 22:
            return ProbeObservation(ProbeOutcome.REFUSED, "Connection refused")
        return ProbeObservation(ProbeOutcome.TIMED_OUT)

    monkeypatch.setattr(tester, "Lab", lambda: lab)
    monkeypatch.setattr(tester, "find_nft_python", lambda: "/usr/bin/python3")
    monkeypatch.setattr(tester, "load_nftables_json", lambda *args, **kwargs: None)
    monkeypatch.setattr(tester, "probe_in_namespace", fake_probe)

    report = run_policy_tests(policy, timeout=0.1)

    assert report.ok is False
    assert report.failed == 1
    assert report.passed == 1
    first = report.results[0]
    assert first.name == "drop-ssh"
    assert first.expected is ProbeOutcome.TIMED_OUT
    assert first.observed is ProbeOutcome.REFUSED
    assert "FAIL  drop-ssh (tcp/22)" in format_report(report)
    assert "Connection refused" in format_report(report)


def test_run_policy_tests_skips_source_scoped_rules_and_default_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = make_policy(
        make_rule(name="admin", to_port=22, source="10.0.1.0/24"),
        default=DefaultAction.DROP,
    )
    lab = _FakeLab()
    probe_hosts: list[str] = []

    def fake_probe(
        _namespace: str,
        *,
        proto: Protocol,
        host: str,
        port: int,
        timeout: float,
    ) -> ProbeObservation:
        probe_hosts.append(host)
        return ProbeObservation(ProbeOutcome.TIMED_OUT)

    def fail_start(*_args: object, **_kwargs: object) -> _FakeServer:
        raise AssertionError("no echo server should start for a skipped accept rule")

    monkeypatch.setattr(tester, "Lab", lambda: lab)
    monkeypatch.setattr(tester, "find_nft_python", lambda: "/usr/bin/python3")
    monkeypatch.setattr(tester, "start_echo_server", fail_start)
    monkeypatch.setattr(tester, "start_udp_echo_server", fail_start)
    monkeypatch.setattr(tester, "load_nftables_json", lambda *args, **kwargs: None)
    monkeypatch.setattr(tester, "probe_in_namespace", fake_probe)

    report = run_policy_tests(policy, timeout=0.1)

    assert report.ok is True
    assert report.skipped == 1
    assert report.passed == 1
    skipped, default = report.results
    assert skipped.name == "admin"
    assert skipped.skipped is True
    assert skipped.observed is None
    assert skipped.detail == "source 10.0.1.0/24 does not include lab client 10.200.0.2"
    assert default.is_default is True
    assert probe_hosts == ["10.200.1.2"]


def test_run_policy_tests_probes_the_firewall_for_input_hook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = make_policy(hook=Hook.INPUT, default=DefaultAction.ACCEPT)
    lab = _FakeLab()
    service_namespaces: list[str] = []
    servers: list[_FakeServer] = []

    def fake_tcp_server(namespace: str, *, port: int) -> _FakeServer:
        service_namespaces.append(namespace)
        server = _FakeServer(f"tcp:{port}")
        servers.append(server)
        return server

    probe_targets: list[tuple[str, str, int]] = []

    def fake_probe(
        namespace: str,
        *,
        proto: Protocol,
        host: str,
        port: int,
        timeout: float,
    ) -> ProbeObservation:
        probe_targets.append((namespace, host, port))
        return ProbeObservation(ProbeOutcome.ACCEPTED)

    monkeypatch.setattr(tester, "Lab", lambda: lab)
    monkeypatch.setattr(tester, "find_nft_python", lambda: "/usr/bin/python3")
    monkeypatch.setattr(tester, "start_echo_server", fake_tcp_server)
    monkeypatch.setattr(tester, "load_nftables_json", lambda *args, **kwargs: None)
    monkeypatch.setattr(tester, "probe_in_namespace", fake_probe)

    report = run_policy_tests(policy, timeout=0.1)

    assert report.ok is True
    assert service_namespaces == ["fake-fw"]
    assert all(server.stopped for server in servers)
    assert probe_targets == [("fake-client", "10.200.0.1", DEFAULT_PROBE_PORT)]


def test_run_policy_tests_cleans_up_when_loading_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = make_policy(make_rule(name="web", to_port=443, action=Action.ACCEPT))
    lab = _FakeLab()
    server = _FakeServer("tcp:443")

    def fake_load(*_args: object, **_kwargs: object) -> None:
        raise NftablesError("nftables rejected the ruleset")

    monkeypatch.setattr(tester, "Lab", lambda: lab)
    monkeypatch.setattr(tester, "find_nft_python", lambda: "/usr/bin/python3")
    monkeypatch.setattr(tester, "start_echo_server", lambda *args, **kwargs: server)
    monkeypatch.setattr(tester, "load_nftables_json", fake_load)

    with pytest.raises(NftablesError, match="nftables rejected"):
        run_policy_tests(policy, timeout=0.1)

    assert server.stopped is True
    assert lab.exited is True
