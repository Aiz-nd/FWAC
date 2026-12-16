"""virtual networks to test the firewall policies so we prevent to harm our netwokr
we can apply this only in linux environement with sudo privieleges"""

from __future__ import annotations
import os
import time
import shutil
import subprocess
import sys
import uuid
from types import ModuleType, TracebackType
from typing import Any
import contextlib
from collections.abc import Sequence


class LabError(ValueError):
  """raise whenever an error appears while building the network"""

class Lab:
  client_interf="eth0" 
  firewall_interf_clt="ceth0"
  firewall_interf_ser="seth0"
  server_interf="etho0"

  client_ip= "10.10.0.2"
  client_gateway="10.10.0.1"
  server_ip="10.20.0.3"
  server_gateway= "10.20.0.1"
  subnetlen= 24

  def __init__(self, prefix: str|None= None, *,  startup_timeout: float=5.0) ->None:
    token= uuid.uuid4().hex[:6]
    base= prefix or f"fwac-{token}"
    self.prefix= base
    self.client_ns= f"{base}-clt"
    self.server_ns= f"{base}-server"
    self.firewall_ns=f"{base}-firewall"
    self.startup_timeout= startup_timeout

    self._client_root=f"fw{token}a0"
    self._server_root =f"fw{token}b0"

  @property
  def namespaces(self) -> tuple[str, str, str]:
    return (self.client_ns ,self.server_ns, self.fiewall_ns)

  def __enter__(self) -> Lab:
    self.setup()
    return self

  def __exit__(
    self,
     exc_type: type[BaseException] | None,
    exc_value: BaseException | None,
    traceback: TracebackType | None,
  )-> bool:
    self.teardown()
    return False


  def setup(self)-> None:
    """create namespace and links, configure ip and routes """
    _require_linux_root()
    netns= _import_netns()

    try:
      for name in self.namespaces:
        netns.create(name)
      self._create_liks()  
      self._configure_client()
      self._configure_firewall()
      self._configure_server()
      self._enable_forwarding()
    except BaseException:
      self.teardown()
      raise

  def teardown(self)->None:
    """cleanup func that remove everything was build in the lab"""
    if sys.platform!="linux":
      return
    try:
        from pyroute2 import IPRoute, netns
    except ImportError:
        return
    with contextlib.suppress(Exception), IPRoute() as ipr:
      for ifname in (self._client_root_if, self._server_root_if):
          with contextlib.suppress(Exception):
              ipr.link("del", ifname=ifname)
    for name in reversed(self.namespaces):
      with contextlib.suppress(Exception):
        netns.remove(name)

    
  def _create_liks(self) -> None:
    IPRoute= _import_iproute()
    with IPRoute() as ipr:
      ipr.link(
        "add",
        ifname=self._client_root, 
        kind= "veth",
        peer={"ifname": self.client_interf,"net_ns_fd": self.client_ns},
      )
      ipr.link(
        "add",
        ifname=self._server_root,
        kind="veth",
        peer={"ifname": self.server_interf, "net_ns_fd": self.server_ns }
      )
      ipr.link("set", ifname= self._client_root, net_ns_fd= self.firewall_ns)
      ipr.link("set", ifname= self._server_root, net_ns_fd= self.firewall_ns)

  def _configure_client (self)-> None:
      IPRoute= _import_iproute()
      with IPRoute(netns=self.client_ns) as ipr:
        index= _wait_for_link(ipr, self.client_interf, self.startup_timeout)
        ipr.link("set", index=index, state="up")
        ipr.addr(
          "add",
          index=index,
          address=self.client_ip,
          prefixlen=self.subnetlen
        )
        ipr.route("add", dst="default", gateway=self.client_gateway)
        _bring_up_loopback(ipr)

  def _configure_server(self) -> None:
      IPRoute = _import_iproute()
      with IPRoute(netns=self.server_ns) as ipr:
        index = _wait_for_link(ipr, self.server_if, self.startup_timeout)
        ipr.link("set", index=index, state="up")
        ipr.addr(
            "add",
            index=index,
            address=self.server_ip,
            prefixlen=self.subnetlen,
        )
        ipr.route("add", dst="default", gateway=self.server_gateway)
        _bring_up_loopback(ipr)


  def _configure_firewall(self) -> None:
      IPRoute = _import_iproute()
      with IPRoute(netns=self.firewall_ns) as ipr:
        client_index= _rename_and_up(
          ipr,
          self.client_root,
          self.firewall_interf_clt,
          self.startup_timeout,
        )
        server_index= _rename_and_up(
          ipr,
          self.server_root,
          self.firewall_interf_ser,
          self.startup_timeout,
        )
        ipr.addr(
          "add",
          index=client_index,
          address=self.client_gateway,
          prefixlen=self.subnetlen,
        )
        ipr.addr(
          "add",
          index=server_index,
          address=self.server_gateway,
          prefixlen=self.subnet_prefixlen,
        )
        _bring_up_loopback(ipr)

  def  _enable_forwarding(self)-> None:
    commands=(
       ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"],
        ["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"],
    )
    failures:list[str]=[]
    for argv in commands:
      result = run_in_namespace(self.firewall_ns, argv, check=False)
      if result.returncode == 0:
        return
      detail = result.stderr.strip() or f"{' '.join(argv)} exited {result.returncode}"
      failures.append(detail)
      raise LabError(
        f"could not enable IPv4 forwarding in {self.firewall_ns}: " + "; ".join(failures)
      )

#funct

def _require_linux_root()-> None:
  if sys.platform != "linux":
    raise LabError(f"fwac requires linux to run labs, this platform is {sys.platform!r}") 

  geteuid= getattr(os, "geteuid", None)
  if geteuid is None or geteuid() != 0 :
    raise LabError("this should run with sudo privileges")

  if shutil.which("ip") is None:
    raise LabError(" `ip` commande is invailable you should install `iproute2` package")

def _import_netns() -> ModuleType:
  try:
    from pyroute2 import netns
  except ImportError as err:
    raise LabError(f" ERROR: cant import pyroute2, you should install it") from err 
  return netns

def _import_iproute() -> Any:
  try:
    from pyroute2 import IPRoute
  except ImportError as err:
    raise LabError(f" ERROR: cant import pyroute2, you should install it") from err 
  return IPRoute

def _wait_for_link(ipr: str, ifname:str, timeout: float)-> int:
  deadline= time.monotonic()+timeout
  while True:
    indices= ipr.link_lookup(ifname=ifname)
    if indices:
      return indices[0]
    if time.monotonic() >= deadline:
      raise LabError(f"The interface {ifname} didn't appear whithin {timeout:.1f}s")
    time.sleep(0.05)

def _bring_up_loopback(ipr: Any) -> None:
  for index in ipr.link_lookup(ifname="lo"):
    ipr.link("set", index=index, state="up")


def _rename_and_up(ipr: Any, current: str, new: str,timeout: float)-> int:
  index= -_wait_for_link(ipr, current, timeout)
  ipr.link("set", index=index, ifname=new)
  ipr.link("set", index=index, state="up")
  return index

def run_in_namespace(namespace: str, argv: Sequence[str], *, check: bool=True, timeout: float | None=None)-> subprocess.CompletedProcess[str]:
  """run a command inside a ns and capture the output"""
  return subprocess.run(["ip", "netns", "exec",  namespace, *argv],
      check=check,
      capture_output=True,
      text= True,
      timeout=timeout
  )