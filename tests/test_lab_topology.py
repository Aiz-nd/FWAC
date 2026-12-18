"""Unit tests for the namespace lab that do not need Linux or root."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from src.lab.topology import Lab, LabError, run_in_namespace


def test_namespaces_follow_client_firewall_server_order() -> None:
    lab = Lab(prefix="fwac-test")

    assert lab.namespaces == ("fwac-test-client", "fwac-test-fw", "fwac-test-server")
    assert len(set(lab.namespaces)) == 3


def test_generated_prefixes_are_unique() -> None:
    assert Lab().prefix != Lab().prefix


def test_topology_constants_match_the_documented_subnets() -> None:
    lab = Lab(prefix="fwac-test")

    assert (lab.client_ip, lab.client_gateway) == ("10.200.0.2", "10.200.0.1")
    assert (lab.server_ip, lab.server_gateway) == ("10.200.1.2", "10.200.1.1")
    assert lab.subnet_prefixlen == 24


def test_teardown_is_a_noop_off_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    lab = Lab(prefix="fwac-test")

    lab.teardown()
    lab.teardown()


def test_setup_requires_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")

    with pytest.raises(LabError, match="requires Linux network namespaces"):
        Lab().setup()


def test_setup_requires_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)

    with pytest.raises(LabError, match="requires root privileges"):
        Lab().setup()


def test_setup_requires_the_ip_command(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(shutil, "which", lambda _name: None)

    with pytest.raises(LabError, match="install the iproute2 package"):
        Lab().setup()


def test_context_manager_propagates_setup_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")

    with pytest.raises(LabError), Lab():
        pass


def test_run_in_namespace_wraps_the_command_with_ip_netns_exec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = run_in_namespace("fwac-test-client", ["true"], timeout=2.5)

    assert result.stdout == "ok\n"
    assert calls[0][0] == ["ip", "netns", "exec", "fwac-test-client", "true"]
    assert calls[0][1] == {
        "check": True,
        "capture_output": True,
        "text": True,
        "timeout": 2.5,
    }
