from __future__ import annotations

import argparse
import contextlib
import socketserver
import subprocess
import sys
import threading
import time
from collections import deque
from types import TracebackType
from .topology import LabError

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 9000
READY = "fwac-echo ready"


class _ThreadingEchoServer(socketserver.ThreadingTCPServer):
  allow_reuse_address = True
  daemon_threads = True


class _EchoHandler(socketserver.BaseRequestHandler):
  def handle(self) -> None:
    while True:
      data = self.request.recv(4096)
      if not data:
        return
      self.request.sendall(data)

class _UdpEchoHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
      data, sock = self.request
      sock.sendto(data, self.client_address)


class _ThreadingUdpEchoServer(socketserver.ThreadingUDPServer):
  allow_reuse_address = True
  daemon_threads = True


class EchoServer:
  def __init__(self, host:str="127.0.0.1", port:int=0, *,udp:bool= False)->None:
    self.host= host
    self._requested_port=port
    self._udp= udp,
    self._server: _ThreadingEchoServer |_ThreadingUdpEchoServer |None= None
    self._thread:threading.Thread | None= None

  @property
  def port(self) -> int:
    if self._server is None:
      return self._requested_port
    return int(self._server.server_address)

  def start(self)->EchoServer:
    if self._server is not None:
      return
    if self._udp:
      self._server = _ThreadingUdpEchoServer(
        (self.host, self._requested_port), _UdpEchoHandler
      )
    else:  
      self._server= _ThreadingEchoServer((self.host, self._requested_port), _EchoHandler)
    #we used thread here bc of 'serve_forever', so we can run a thread in bg while the program run with no prblm
      self._thread= threading.Thread(
        target=self._server.serve_forever,
        name= "fwac-echoser",
        daemon=True,
      )
      self._thread.start()
      return self

  def stop(self)->None:
    if self._server is None:
      return
    self._server.shutdown()
    self._server.server_close()
    if self._thread is not None:
      self._thread.join(timeout=5.0)
    self._server=None
    self._thread=None

  def __enter__(self)-> EchoServer:
    return self.start()
        
  def __exit__(self, exc_type: type[BaseException] | None, exc_value:BaseException |None, tb:TracebackType|None)-> bool:
    self.stop()
    return False

class NamespaceEchoServer:
  def __init__(
    self,
    process: subprocess.Popen[str],
    output: deque[str],
    ready: threading.Event,
) -> None:
    self._process = process
    self._output = output
    self._ready = ready
    self._port = 0

    @property
    def pid(self) -> int:
      return self._process.pid

    @property
    def port(self) -> int:
      return self._port

    @property
    def output(self) -> list[str]:
      return list(self._output)

  def stop(self) -> None:
    if self._process.poll() is not None:
      return
    self._process.terminate()
    try:
      self._process.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
      self._process.kill()
      self._process.wait(timeout=5.0)

  def __enter__(self) -> NamespaceEchoServer:
    return self

  def __exit__(
    self,
    exc_type: type[BaseException] | None,
    exc_value: BaseException | None,
    traceback: TracebackType | None,
) -> bool:
    self.stop()
    return False

def start_echo_server(
    namespace: str,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    timeout: float = 10.0,
    python: str | None = None,
) -> NamespaceEchoServer:
    """Start an echo server inside *namespace* and wait until it is ready."""
    return _start_echo_process(
      namespace, host=host, port=port, timeout=timeout, python=python, udp=False
    )

def start_udp_echo_server(
    namespace: str,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    timeout: float = 10.0,
    python: str | None = None,
) -> NamespaceEchoServer:
    """Start a UDP echo server inside *namespace* and wait until it is ready."""
    return _start_echo_process(
      namespace, host=host, port=port, timeout=timeout, python=python, udp=True
    )


def _start_echo_process(
    namespace: str,
    *,
    host: str,
    port: int,
    timeout: float,
    python: str | None,
    udp: bool,
) -> NamespaceEchoServer:
    interpreter = python or sys.executable
    argv = [
      "ip",
      "netns",
      "exec",
      namespace,
      interpreter,
      "-m",
      "fwac.lab.services",
      "--host",
      host,
      "--port",
      str(port),
    ]
    if udp:
      argv.append("--udp")
    process = subprocess.Popen(
      argv,
      stdout=subprocess.PIPE,
      stderr=subprocess.STDOUT,
      text=True,
      bufsize=1,
    )
    output: deque[str] = deque(maxlen=100)
    ready = threading.Event()
    server = NamespaceEchoServer(process, output, ready)

    def pump() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            stripped = line.rstrip()
            output.append(stripped)
            if stripped.startswith(READY):
                parts = stripped.split()
                if len(parts) >= 3 and parts[-2] == "port":
                    server._port = int(parts[-1])
                ready.set()

    threading.Thread(target=pump, name="fwac-echo-output", daemon=True).start()

    deadline = time.monotonic() + timeout
    while not ready.wait(0.05):
        if process.poll() is not None:
            server.stop()
            raise LabError(_start_failure(namespace, port, output, "exited"))
        if time.monotonic() >= deadline:
            server.stop()
            raise LabError(_start_failure(namespace, port, output, "timed out"))

    return server

def _start_failure(
    namespace: str,
    port: int,
    output: deque[str],
    reason: str,
    *,
    udp: bool = False,
) -> str:
    details = "\n".join(output) or "<no output>"
    label = "UDP echo server" if udp else "TCP echo server"
    return (
        f"{label} on port {port} in namespace {namespace!r} {reason} "
        f"before becoming ready:\n{details}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m fwac.lab.services",
        description="Run a TCP echo server, usually inside a lab namespace.",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="address to bind (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="port to bind, 0 picks a free port (default: %(default)s)",
    )
    parser.add_argument(
        "--udp",
        action="store_true",
        help="serve UDP instead of TCP",
    )
    args = parser.parse_args(argv)

    with EchoServer(args.host, args.port, udp=args.udp) as server:
        print(f"{READY} host={args.host} port={server.port}", flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            threading.Event().wait()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
