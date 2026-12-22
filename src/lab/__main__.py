from __future__ import annotations

import argparse
import subprocess
import sys
from collections.abc import Sequence

from .services import DEFAULT_PORT, start_echo_server
from .topology import Lab, LabError, run_in_namespace

PROBE = """\
import socket
import sys

with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5) as sock:
    sock.sendall(b"fwac-lab")
    print(sock.recv(64).decode(), end="")
"""


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m fwac.lab",
        description="Build the client/firewall/server lab and test it end to end.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="server echo port (default: %(default)s)",
    )
    args = parser.parse_args(argv)

    try:
        with Lab() as lab:
            print(
                f"lab {lab.prefix}: "
                f"client {lab.client_ip} -> firewall {lab.client_gateway}/{lab.server_gateway}"
                f" -> server {lab.server_ip}"
            )
            with start_echo_server(lab.server_ns, port=args.port) as echo:
                try:
                    result = run_in_namespace(
                        lab.client_ns,
                        [sys.executable, "-c", PROBE, lab.server_ip, str(echo.port)],
                        timeout=15,
                    )
                except subprocess.SubprocessError as exc:
                    stderr = getattr(exc, "stderr", None)
                    detail = stderr.strip() if isinstance(stderr, str) and stderr.strip() else exc
                    raise LabError(f"client probe failed: {detail}") from exc
            reply = result.stdout.strip()
            if reply != "fwac-lab":
                print(f"unexpected echo reply: {reply!r}", file=sys.stderr)
                return 1
            print(f"client -> server echo through the firewall namespace: {reply}")
    except LabError as exc:
        print(f"fwac: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
