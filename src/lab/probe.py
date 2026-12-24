from __future__ import annotations
import argparse
import errno
import json
import socket
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from topology import run_in_namespace
from models import Protocol

PROBE_TIMEOUT = 2.0
PROBE_PAYLOAD = b"fwac-probe"

class ProbeOutcome(StrEnum):
  ACCEPTED = "accepted"
  REFUSED = "refused"
  TIMED_OUT = "timed_out"
  ERROR = "error"

@dataclass(frozen=True, slots=True)
class ProbeObservation:
  outcome: ProbeOutcome
  detail: str=""

def Probe(
    proto: Protocol,
    host: str,
    port:int,
    *,
    timeout: float= PROBE_TIMEOUT,
    payload: bytes= PROBE_PAYLOAD
)->ProbeObservation:
  if proto is Protocol.TCP:
    return probe_tcp(host, port, timeout=timeout,payload=payload)
  if proto is Protocol.UDP:
    return probe_udp(host, port, timeout=timeout, payload=payload)
  raise ValueError(f"unsupported protocol: {proto!r}")


def probe_tcp(
    host:str,
    port: int,
    *,
    timeout: float= PROBE_TIMEOUT,
    payload: bytes= PROBE_PAYLOAD,
)-> ProbeObservation:
  try:
    sock = socket.create_connection((host, port), timeout=timeout)
  except (ConnectionRefusedError, ConnectionResetError) as exc:
    return ProbeObservation(ProbeOutcome.REFUSED, _reason(exc))
  except TimeoutError:
    return ProbeObservation(ProbeOutcome.TIMED_OUT, "connection timed out")
  except OSError as exc:
    if exc.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
      return ProbeObservation(ProbeOutcome.REFUSED, _reason(exc))
    if exc.errno == errno.ETIMEDOUT:
      return ProbeObservation(ProbeOutcome.TIMED_OUT, "connection timed out")
    return ProbeObservation(ProbeOutcome.ERROR, _reason(exc))

  try: 
    sock.settimeout(timeout)
    sock.sendall(payload)
    data= _recv_exectly(sock, len(payload))
  except TimeoutError :
    return ProbeObservation(ProbeOutcome.ERROR, "connected but the echo timed out")
  except OSError as exc:
    return ProbeObservation(ProbeOutcome.ERROR, _reason(exc))
  finally:
    sock.close()

  if data != payload:
    return ProbeObservation(
      ProbeOutcome.ERROR,
      f"unexpected echo response: expected {payload!r}, got {data!r}",
    )
  
  return ProbeObservation(ProbeOutcome.ACCEPTED)

def probe_udp(
    host: str,
    port: int,
    *,
    timeout: float = PROBE_TIMEOUT,
    payload: bytes = PROBE_PAYLOAD,
) -> ProbeObservation:
    """Send one UDP datagram, wait for the echo, and classify the result."""
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as exc:
      return ProbeObservation(ProbeOutcome.ERROR, _reason(exc))

    try:
      sock.settimeout(timeout)
      sock.connect((host, port))
      sock.send(payload)
      data = sock.recv(65535)
    except (ConnectionRefusedError, ConnectionResetError) as exc:
      return ProbeObservation(ProbeOutcome.REFUSED, _reason(exc))
    except TimeoutError:
      return ProbeObservation(ProbeOutcome.TIMED_OUT, "no response")
    except OSError as exc:
      if exc.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
        return ProbeObservation(ProbeOutcome.REFUSED, _reason(exc))
      if exc.errno == errno.ETIMEDOUT:
        return ProbeObservation(ProbeOutcome.TIMED_OUT, "no response")
      return ProbeObservation(ProbeOutcome.ERROR, _reason(exc))
    finally:
      sock.close()

    if data != payload:
      return ProbeObservation(
        ProbeOutcome.ERROR,
        f"unexpected echo response: expected {payload!r}, got {data!r}",
      )
    return ProbeObservation(ProbeOutcome.ACCEPTED)

def probe_in_namespace(
    namespace: str,
    *,
    proto: Protocol,
    host: str,
    port: int,
    timeout: float = PROBE_TIMEOUT,
    python: str | None = None,
) -> ProbeObservation:
    argv = [
      python or sys.executable,
      "-m",
      "src.lab.probe",
      "--proto",
      proto.value,
      "--host",
      host,
      "--port",
      str(port),
      "--timeout",
      str(timeout),
    ]
    try:
      result = run_in_namespace(
        namespace,
        argv,
        check=False,
        timeout=timeout * 2 + 5.0,
      )
    except subprocess.TimeoutExpired:
      return ProbeObservation(ProbeOutcome.ERROR, "probe helper timed out")
    except OSError as exc:
      return ProbeObservation(ProbeOutcome.ERROR, str(exc))

    if result.returncode != 0:
      detail = (result.stderr or result.stdout or "").strip()
      detail = detail or f"probe helper exited with status {result.returncode}"
      return ProbeObservation(ProbeOutcome.ERROR, detail)

    lines = result.stdout.strip().splitlines()
    if not lines:
      return ProbeObservation(ProbeOutcome.ERROR, "probe helper produced no output")
    try:
      payload = json.loads(lines[-1])
      outcome = ProbeOutcome(payload["outcome"])
      detail = str(payload.get("detail", ""))
    except (KeyError, TypeError, ValueError) as exc:
      return ProbeObservation(ProbeOutcome.ERROR, f"invalid probe output: {exc}")
    return ProbeObservation(outcome, detail)

#f
def _reason(exc: OSError)-> str:
  return exc.strerror or str(exc)

def _recv_exectly(sock: socket.socket, size:int)-> bytes:
  array= bytearray()
  while len(arr)< size:
    arr= sock.recv(size -len(array))
    if not arr:
      break
    array.extend(arr)
  return bytes(array)  

def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
      prog="python -m src.lab.probe",
      description="Probe one TCP or UDP port and print the observation as JSON.",
    )
    parser.add_argument("--proto", choices=[member.value for member in Protocol], required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--timeout", type=float, default=PROBE_TIMEOUT)
    args = parser.parse_args(argv)

    observation = Probe(
      Protocol(args.proto),
      args.host,
      args.port,
      timeout=args.timeout,
    )
    print(json.dumps({"outcome": observation.outcome.value, "detail": observation.detail}))
    return 0

if __name__ == "__main__":
  raise SystemExit(main())
