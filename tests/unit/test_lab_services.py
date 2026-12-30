"""Unit tests for the TCP echo helper used by the lab."""

from __future__ import annotations

import socket

import pytest

from src.lab.services import DEFAULT_PORT, EchoServer


def _roundtrip(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as client:
        client.sendall(payload)
        chunks: list[bytes] = []
        remaining = len(payload)
        while remaining > 0:
            chunk = client.recv(min(4096, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    return b"".join(chunks)


def test_echo_roundtrip_on_loopback() -> None:
    with EchoServer() as server:
        assert server.port > 0
        assert _roundtrip(server.port, b"hello fwac") == b"hello fwac"


def test_echo_handles_large_and_binary_payloads() -> None:
    payload = bytes(range(256)) * 32

    with EchoServer() as server:
        assert _roundtrip(server.port, payload) == payload


def test_echo_serves_multiple_clients() -> None:
    with (
        EchoServer() as server,
        socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as first,
        socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as second,
    ):
        first.sendall(b"first")
        second.sendall(b"second")

        assert first.recv(64) == b"first"
        assert second.recv(64) == b"second"


def test_stop_closes_the_listening_socket() -> None:
    server = EchoServer().start()
    port = server.port
    server.stop()

    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=0.5)


def test_stop_is_idempotent() -> None:
    server = EchoServer().start()
    server.stop()
    server.stop()


def test_explicit_port_is_used() -> None:
    with EchoServer() as server:
        port = server.port

    with EchoServer(port=port) as server:
        assert server.port == port


def test_udp_echo_roundtrip_on_loopback() -> None:
    with EchoServer(udp=True) as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        port = server.port
        client.settimeout(5.0)
        client.sendto(b"hello udp", ("127.0.0.1", port))
        data, _address = client.recvfrom(1024)

    assert port > 0
    assert data == b"hello udp"


def test_udp_echo_serves_multiple_payloads() -> None:
    with EchoServer(udp=True) as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5.0)
        for payload in (b"first", bytes(range(256))):
            client.sendto(payload, ("127.0.0.1", server.port))
            data, _address = client.recvfrom(4096)
            assert data == payload


def test_udp_stop_is_idempotent() -> None:
    server = EchoServer(udp=True).start()
    server.stop()
    server.stop()


def test_default_port_constant_is_in_the_unprivileged_range() -> None:
    assert 1024 <= DEFAULT_PORT <= 65535
