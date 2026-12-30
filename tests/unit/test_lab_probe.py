"""Unit tests for the connectivity probes (no privileges required)."""

from __future__ import annotations

import contextlib
import json
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator

import pytest

from src.lab import probe as probe_module
from src.lab.probe import (
    ProbeObservation,
    ProbeOutcome,
    Probe,
    probe_in_namespace,
    probe_tcp,
    probe_udp,
)
from src.lab.services import EchoServer
from src.models import Protocol


def _unused_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextlib.contextmanager
def _silent_tcp_server() -> Iterator[int]:
    """Accept one connection and keep it open without sending anything."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = int(listener.getsockname()[1])
    accepted: list[socket.socket] = []

    def serve() -> None:
        try:
            conn, _address = listener.accept()
        except OSError:
            return
        accepted.append(conn)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        listener.close()
        for conn in accepted:
            conn.close()
        thread.join(timeout=2.0)


def test_tcp_probe_accepts_echo_from_server() -> None:
    with EchoServer() as server:
        observation = probe_tcp("127.0.0.1", server.port, timeout=2.0)

    assert observation.outcome is ProbeOutcome.ACCEPTED


def test_tcp_probe_reports_refused_when_nothing_listens() -> None:
    port = _unused_tcp_port()

    observation = probe_tcp("127.0.0.1", port, timeout=5.0)

    assert observation.outcome is ProbeOutcome.REFUSED
    assert observation.detail


def test_tcp_probe_reports_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_connect(*_args: object, **_kwargs: object) -> socket.socket:
        raise TimeoutError("timed out")

    monkeypatch.setattr(socket, "create_connection", fake_connect)

    observation = probe_tcp("10.200.1.2", 443, timeout=0.5)

    assert observation.outcome is ProbeOutcome.TIMED_OUT


def test_tcp_probe_reports_error_when_connected_but_no_echo() -> None:
    with _silent_tcp_server() as port:
        observation = probe_tcp("127.0.0.1", port, timeout=0.2)

    assert observation.outcome is ProbeOutcome.ERROR
    assert "echo timed out" in observation.detail


def test_udp_probe_accepts_echo_from_server() -> None:
    with EchoServer(udp=True) as server:
        observation = probe_udp("127.0.0.1", server.port, timeout=2.0)

    assert observation.outcome is ProbeOutcome.ACCEPTED


def test_udp_probe_reports_timeout_when_peer_is_silent() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        port = int(silent.getsockname()[1])

        observation = probe_udp("127.0.0.1", port, timeout=0.2)

    assert observation.outcome is ProbeOutcome.TIMED_OUT


def test_udp_probe_reports_refused_when_nothing_listens() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    observation = probe_udp("127.0.0.1", port, timeout=1.0)

    assert observation.outcome is ProbeOutcome.REFUSED


def test_probe_dispatches_on_protocol() -> None:
    with EchoServer() as tcp_server, EchoServer(udp=True) as udp_server:
        tcp_observation = Probe(Protocol.TCP, "127.0.0.1", tcp_server.port, timeout=2.0)
        udp_observation = Probe(Protocol.UDP, "127.0.0.1", udp_server.port, timeout=2.0)

    assert tcp_observation.outcome is ProbeOutcome.ACCEPTED
    assert udp_observation.outcome is ProbeOutcome.ACCEPTED


def test_probe_rejects_unknown_protocol() -> None:
    with pytest.raises(ValueError, match="unsupported protocol"):
        probe("icmp", "127.0.0.1", 1)  # type: ignore[arg-type]


def test_probe_in_namespace_parses_helper_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, list[str], dict[str, object]]] = []

    def fake_run(
        namespace: str,
        argv: list[str],
        **kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        calls.append((namespace, argv, kwargs))
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout=json.dumps({"outcome": "refused", "detail": "Connection refused"}) + "\n",
            stderr="",
        )

    monkeypatch.setattr(probe_module, "run_in_namespace", fake_run)

    observation = probe_in_namespace(
        "fwac-test-client",
        proto=Protocol.TCP,
        host="10.200.1.2",
        port=443,
        timeout=1.5,
        python="/usr/bin/python3",
    )

    assert observation == ProbeObservation(ProbeOutcome.REFUSED, "Connection refused")
    namespace, argv, kwargs = calls[0]
    assert namespace == "fwac-test-client"
    assert argv == [
        "/usr/bin/python3",
        "-m",
        "fwac.lab.probe",
        "--proto",
        "tcp",
        "--host",
        "10.200.1.2",
        "--port",
        "443",
        "--timeout",
        "1.5",
    ]
    assert kwargs == {"check": False, "timeout": 8.0}


def test_probe_in_namespace_uses_current_interpreter_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[list[str]] = []

    def fake_run(
        _namespace: str,
        argv: list[str],
        **_kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        captured.append(argv)
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout=json.dumps({"outcome": "timed_out", "detail": "no response"}) + "\n",
            stderr="",
        )

    monkeypatch.setattr(probe_module, "run_in_namespace", fake_run)

    observation = probe_in_namespace(
        "fwac-test-client",
        proto=Protocol.UDP,
        host="10.200.1.2",
        port=53,
    )

    assert observation.outcome is ProbeOutcome.TIMED_OUT
    assert captured[0][0] == sys.executable
    assert captured[0][captured[0].index("--proto") + 1] == "udp"


def test_probe_in_namespace_reports_helper_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(
        _namespace: str,
        argv: list[str],
        **_kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 2, stdout="", stderr="import error")

    monkeypatch.setattr(probe_module, "run_in_namespace", fake_run)

    observation = probe_in_namespace(
        "fwac-test-client",
        proto=Protocol.TCP,
        host="10.200.1.2",
        port=443,
    )

    assert observation == ProbeObservation(ProbeOutcome.ERROR, "import error")


def test_probe_in_namespace_reports_helper_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="probe", timeout=1.0)

    monkeypatch.setattr(probe_module, "run_in_namespace", fake_run)

    observation = probe_in_namespace(
        "fwac-test-client",
        proto=Protocol.TCP,
        host="10.200.1.2",
        port=443,
    )

    assert observation.outcome is ProbeOutcome.ERROR
    assert "timed out" in observation.detail


def test_probe_in_namespace_rejects_garbage_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(
        _namespace: str,
        argv: list[str],
        **_kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 0, stdout="not json\n", stderr="")

    monkeypatch.setattr(probe_module, "run_in_namespace", fake_run)

    observation = probe_in_namespace(
        "fwac-test-client",
        proto=Protocol.TCP,
        host="10.200.1.2",
        port=443,
    )

    assert observation.outcome is ProbeOutcome.ERROR
    assert "invalid probe output" in observation.detail


def test_probe_main_prints_json_observation(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with EchoServer(udp=True) as server:
        status = probe_module.main(
            [
                "--proto",
                "udp",
                "--host",
                "127.0.0.1",
                "--port",
                str(server.port),
                "--timeout",
                "2.0",
            ]
        )

    assert status == 0
    assert json.loads(capsys.readouterr().out) == {"outcome": "accepted", "detail": ""}
