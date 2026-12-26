from __future__ import annotations

import contextlib
import ipaddress
from dataclasses import dataclass
from typing import ClassVar, assert_never

from .generator import generate
from .lab.probe import PROBE_TIMEOUT, ProbeOutcome, probe_in_namespace
from .lab.services import start_echo_server, start_udp_echo_server
from .lab.topology import Lab
from .models import Action, DefaultAction, Hook, Policy, Protocol
from .nft import find_nft_python, load_nftables_json

DEFAULT_PROBE_PORT = 65000


class TestError(RuntimeError):
    """Raised when the test plan cannot be built or executed."""

    __test__ = False


@dataclass(frozen=True, slots=True)
class Probe:
    """One planned connectivity check."""

    name: str
    proto: Protocol
    port: int
    expected: ProbeOutcome
    is_default: bool = False
    skip_reason: str | None = None

    @property
    def label(self) -> str:
        return "default action" if self.is_default else self.name


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Observed result of one planned probe."""

    name: str
    proto: Protocol
    port: int
    expected: ProbeOutcome
    observed: ProbeOutcome | None
    detail: str = ""
    skipped: bool = False
    is_default: bool = False

    @property
    def label(self) -> str:
        return "default action" if self.is_default else self.name

    @property
    def passed(self) -> bool:
        return not self.skipped and self.observed is self.expected


@dataclass(frozen=True, slots=True)
class TestReport:
    """All probe results for one policy."""

    __test__: ClassVar[bool] = False

    results: tuple[ProbeResult, ...]

    @property
    def passed(self) -> int:
        return sum(1 for result in self.results if result.passed)

    @property
    def failed(self) -> int:
        return sum(
            1 for result in self.results if not result.skipped and not result.passed
        )

    @property
    def skipped(self) -> int:
        return sum(1 for result in self.results if result.skipped)

    @property
    def ok(self) -> bool:
        return self.failed == 0

    def summary(self) -> str:
        return f"{self.passed} passed, {self.failed} failed, {self.skipped} skipped"


def expected_outcome(action: Action | DefaultAction) -> ProbeOutcome:
    """Map a policy verdict to the probe outcome it should produce."""
    match action.value:
        case "accept":
            return ProbeOutcome.ACCEPTED
        case "drop":
            return ProbeOutcome.TIMED_OUT
        case "reject":
            return ProbeOutcome.REFUSED
    raise TestError(f"unsupported action: {action.value!r}")


def build_probes(policy: Policy, *, client_ip: str = Lab.client_ip) -> tuple[Probe, ...]:
    """Build the probe plan for *policy*.

    Every rule gets a probe from the lab client. A rule whose ``from`` CIDR
    does not contain the lab client address is marked as skipped, because the
    lab client cannot exercise it. A final probe targets a TCP port that no
    rule mentions and checks the chain's default action.
    """
    client_address = ipaddress.IPv4Address(client_ip)
    used_ports = {rule.to_port for rule in policy.rules}
    probes: list[Probe] = []
    for rule in policy.rules:
        skip_reason = None
        if rule.source is not None and client_address not in rule.source:
            skip_reason = f"source {rule.source} does not include lab client {client_ip}"
        probes.append(
            Probe(
                name=rule.name,
                proto=rule.proto,
                port=rule.to_port,
                expected=expected_outcome(rule.action),
                skip_reason=skip_reason,
            )
        )
    probes.append(
        Probe(
            name="default",
            proto=Protocol.TCP,
            port=_choose_default_port(used_ports),
            expected=expected_outcome(policy.default),
            is_default=True,
        )
    )
    return tuple(probes)


def format_report(report: TestReport) -> str:
    """Render *report* as human-readable PASS/FAIL/SKIP lines and a summary."""
    lines: list[str] = []
    for result in report.results:
        target = f"{result.label} ({result.proto.value}/{result.port})"
        if result.skipped:
            lines.append(f"SKIP  {target}: {result.detail}")
            continue
        observed = result.observed.value if result.observed is not None else "no result"
        if result.passed:
            lines.append(
                f"PASS  {target}: expected {result.expected.value}, observed {observed}"
            )
        else:
            detail = f" ({result.detail})" if result.detail else ""
            lines.append(
                f"FAIL  {target}: expected {result.expected.value}, "
                f"observed {observed}{detail}"
            )
    if lines:
        lines.append("")
    lines.append(report.summary())
    return "\n".join(lines)


def run_policy_tests(policy: Policy, *, timeout: float = PROBE_TIMEOUT) -> TestReport:
    """Run every planned probe for *policy* in a fresh lab.

    The lab and all echo services are always torn down, including when setup,
    rule loading or a probe fails.
    """
    probes = build_probes(policy)
    results: list[ProbeResult] = []
    with Lab() as lab:
        nft_python = find_nft_python()
        service_ns, target_ip = _target_for_hook(lab, policy.hook)
        with contextlib.ExitStack() as stack:
            started: set[tuple[Protocol, int]] = set()
            for probe in probes:
                if probe.skip_reason is not None or probe.expected is not ProbeOutcome.ACCEPTED:
                    continue
                key = (probe.proto, probe.port)
                if key in started:
                    continue
                if probe.proto is Protocol.TCP:
                    server = start_echo_server(service_ns, port=probe.port)
                else:
                    server = start_udp_echo_server(service_ns, port=probe.port)
                stack.callback(server.stop)
                started.add(key)

            load_nftables_json(lab.firewall_ns, generate(policy), python=nft_python)

            for probe in probes:
                if probe.skip_reason is not None:
                    results.append(
                        ProbeResult(
                            name=probe.name,
                            proto=probe.proto,
                            port=probe.port,
                            expected=probe.expected,
                            observed=None,
                            detail=probe.skip_reason,
                            skipped=True,
                            is_default=probe.is_default,
                        )
                    )
                    continue
                observation = probe_in_namespace(
                    lab.client_ns,
                    proto=probe.proto,
                    host=target_ip,
                    port=probe.port,
                    timeout=timeout,
                )
                results.append(
                    ProbeResult(
                        name=probe.name,
                        proto=probe.proto,
                        port=probe.port,
                        expected=probe.expected,
                        observed=observation.outcome,
                        detail=observation.detail,
                        is_default=probe.is_default,
                    )
                )
    return TestReport(tuple(results))


def _target_for_hook(lab: Lab, hook: Hook) -> tuple[str, str]:
    """Return the (service namespace, target IP) pair for *hook*.

    Forwarded traffic is served by the server namespace; traffic to the input
    hook is destined for the firewall host itself, so the echo service runs in
    the firewall namespace and the client targets its client-facing gateway.
    """
    if hook is Hook.FORWARD:
        return lab.server_ns, lab.server_ip
    if hook is Hook.INPUT:
        return lab.firewall_ns, lab.client_gateway
    assert_never(hook)


def _choose_default_port(used_ports: set[int]) -> int:
    for port in range(DEFAULT_PROBE_PORT, 65536):
        if port not in used_ports:
            return port
    for port in range(1024, DEFAULT_PROBE_PORT):
        if port not in used_ports:
            return port
    raise TestError("no free port available for the default-action probe")
