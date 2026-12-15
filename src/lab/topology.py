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
    self.fiewall_ns=f"{base}-firewall"
    self.startup_timeout= startup_timeout

    self._client_root=f"fw{token}a0"
    self._server_root =f"fw{token}b0"

  @property
  def namespaces(self) -> tuple[str, str, str]:
    return (self.client_ns ,self.server_ns, self.fiewall_ns)

  def __enter__(self) -> Lab:
    self.setup()
    return self

def __exit__(self)-> bool:

  def setup(self)-> None:
    """create namespace and links, configure ip and routes """
    _require_linux_root()
    netns= _import_netns()
    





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