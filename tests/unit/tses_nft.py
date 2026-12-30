"""Unit tests for the namespace-aware nftables JSON loader."""

from __future__ import annotations

import json
import subprocess

import pytest

from src import nft
from src.nft import (
    _LOAD_SCRIPT,
    NFTABLES_PYTHON_ENV,
    NftablesError,
    find_nft_python,
    load_nftables_json,
)

DOCUMENT = {
    "nftables": [
        {"add": {"table": {"family": "inet", "name": "fwac"}}},
    ]
}


def test_find_nft_python_prefers_the_override_when_it_works(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(NFTABLES_PYTHON_ENV, "/opt/nft-python")
    probed: list[str] = []

    def fake_can_import(python: str) -> bool:
        probed.append(python)
        return python == "/opt/nft-python"

    monkeypatch.setattr(nft, "_can_import_nftables", fake_can_import)

    assert find_nft_python() == "/opt/nft-python"
    assert probed == ["/opt/nft-python"]


def test_find_nft_python_falls_back_to_other_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(NFTABLES_PYTHON_ENV, raising=False)
    monkeypatch.setattr(nft.shutil, "which", lambda name: "/usr/local/bin/python3")
    monkeypatch.setattr(nft.os.path, "exists", lambda path: path == "/usr/bin/python3")
    probed: list[str] = []

    def fake_can_import(python: str) -> bool:
        probed.append(python)
        return python == "/usr/bin/python3"

    monkeypatch.setattr(nft, "_can_import_nftables", fake_can_import)

    assert find_nft_python() == "/usr/bin/python3"
    assert probed[-1] == "/usr/bin/python3"
    assert "/usr/local/bin/python3" in probed


def test_find_nft_python_deduplicates_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(NFTABLES_PYTHON_ENV, raising=False)
    monkeypatch.setattr(nft, "_can_import_nftables", lambda _python: False)
    monkeypatch.setattr(nft.shutil, "which", lambda _name: None)
    monkeypatch.setattr(nft.os.path, "exists", lambda _path: False)
    probed: list[str] = []

    def fake_can_import(python: str) -> bool:
        probed.append(python)
        return False

    monkeypatch.setattr(nft, "_can_import_nftables", fake_can_import)

    with pytest.raises(NftablesError, match="python3-nftables is required"):
        find_nft_python()

    assert len(probed) == len(set(probed))


def test_find_nft_python_error_mentions_the_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(NFTABLES_PYTHON_ENV, raising=False)
    monkeypatch.setattr(nft, "_can_import_nftables", lambda _python: False)
    monkeypatch.setattr(nft.shutil, "which", lambda _name: None)
    monkeypatch.setattr(nft.os.path, "exists", lambda _path: False)

    with pytest.raises(NftablesError) as excinfo:
        find_nft_python()

    message = str(excinfo.value)
    assert NFTABLES_PYTHON_ENV in message
    assert "install the python3-nftables package" in message


def test_can_import_nftables_returns_false_for_missing_interpreter() -> None:
    assert nft._can_import_nftables("fwac-definitely-missing-interpreter") is False


def test_can_import_nftables_runs_an_import_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        assert kwargs["check"] is False
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(nft.subprocess, "run", fake_run)

    assert nft._can_import_nftables("/usr/bin/python3") is True
    assert calls == [["/usr/bin/python3", "-c", "import nftables"]]


def test_can_import_nftables_handles_timeouts(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="python", timeout=10.0)

    monkeypatch.setattr(nft.subprocess, "run", fake_run)

    assert nft._can_import_nftables("/usr/bin/python3") is False


def test_load_nftables_json_pipes_document_into_namespace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, list[str], dict[str, object]]] = []

    def fake_run(
        namespace: str,
        argv: list[str],
        **kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        calls.append((namespace, argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(nft, "run_in_namespace", fake_run)

    load_nftables_json("fwac-test-fw", DOCUMENT, python="/usr/bin/python3", timeout=12.5)

    namespace, argv, kwargs = calls[0]
    assert namespace == "fwac-test-fw"
    assert argv == ["/usr/bin/python3", "-c", _LOAD_SCRIPT]
    assert kwargs["check"] is False
    assert kwargs["timeout"] == 12.5
    assert json.loads(str(kwargs["input_text"])) == DOCUMENT


def test_load_nftables_json_discovers_interpreter_when_omitted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[list[str]] = []

    def fake_run(
        _namespace: str,
        argv: list[str],
        **_kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        captured.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(nft, "find_nft_python", lambda: "/usr/bin/python3")
    monkeypatch.setattr(nft, "run_in_namespace", fake_run)

    load_nftables_json("fwac-test-fw", DOCUMENT)

    assert captured[0][0] == "/usr/bin/python3"


def test_load_nftables_json_surfaces_libnftables_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(
        _namespace: str,
        argv: list[str],
        **_kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            argv,
            1,
            stdout="",
            stderr="Error: Could not process rule: Operation not permitted\n",
        )

    monkeypatch.setattr(nft, "run_in_namespace", fake_run)

    with pytest.raises(NftablesError) as excinfo:
        load_nftables_json("fwac-test-fw", DOCUMENT, python="/usr/bin/python3")

    message = str(excinfo.value)
    assert "nftables rejected the ruleset in namespace 'fwac-test-fw'" in message
    assert "Operation not permitted" in message


def test_load_nftables_json_uses_stdout_when_stderr_is_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(
        _namespace: str,
        argv: list[str],
        **_kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 1, stdout="bad document", stderr="")

    monkeypatch.setattr(nft, "run_in_namespace", fake_run)

    with pytest.raises(NftablesError, match="bad document"):
        load_nftables_json("fwac-test-fw", DOCUMENT, python="/usr/bin/python3")


def test_load_script_uses_python3_nftables_json_api() -> None:
    assert "import nftables" in _LOAD_SCRIPT
    assert "json_cmd(document)" in _LOAD_SCRIPT
