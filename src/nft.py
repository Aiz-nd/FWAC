from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from typing import Any

from src.lab.topology import run_in_namespace

NFTABLES_PYTHON_ENV = "FWAC_NFT_PYTHON"

_LOAD_SCRIPT = """\
import json
import sys

import nftables

document = json.load(sys.stdin)
rc, output, error = nftables.Nftables().json_cmd(document)
if rc != 0 or error:
    if output:
        sys.stderr.write(str(output) + "\\n")
    if error:
        sys.stderr.write(error)
    raise SystemExit(rc or 1)
"""

class NftablesError(RuntimeError):
    """Raised when python3-nftables is unavailable or rejects a ruleset."""


def find_nft_python() -> str:

    override = os.environ.get(NFTABLES_PYTHON_ENV, "").strip()
    candidates: list[str] = []
    if override:
        candidates.append(override)
    candidates.append(sys.executable)

    python3 = shutil.which("python3")
    if python3 is not None:
        candidates.append(python3)
    system_python = "/usr/bin/python3"
    if os.path.exists(system_python):
        candidates.append(system_python)

    tried = list(dict.fromkeys(candidate for candidate in candidates if candidate))
    for candidate in tried:
        if _can_import_nftables(candidate):
            return candidate

    raise NftablesError(
        "python3-nftables is required to load rulesets; install the "
        "python3-nftables package or set "
        f"{NFTABLES_PYTHON_ENV} to an interpreter that can import it "
        f"(tried: {', '.join(tried) or 'no interpreters found'})"
    )


def load_nftables_json(
    namespace: str,
    document: Mapping[str, Any],
    *,
    python: str | None = None,
    timeout: float = 30.0,
) -> None:
    """Load an nftables JSON *document* inside *namespace*.

    Raises:
      NftablesError: if python3-nftables is unavailable or libnftables
        rejects the document.
    """
    interpreter = python or find_nft_python()
    result = run_in_namespace(
      namespace,
      [interpreter, "-c", _LOAD_SCRIPT],
      check=False,
      timeout=timeout,
      input_text=json.dumps(document),
    )
    if result.returncode != 0:
      detail = (result.stderr or result.stdout or "").strip()
      if not detail:
        detail = f"{interpreter} exited with status {result.returncode}"
      raise NftablesError(
        f"nftables rejected the ruleset in namespace {namespace!r}: {detail}"
        )


def _can_import_nftables(python: str) -> bool:
  try:
    result = subprocess.run(
      [python, "-c", "import nftables"],
      capture_output=True,
      text=True,
      timeout=10.0,
      check=False,
    )
  except (OSError, subprocess.TimeoutExpired):
    return False
  return result.returncode == 0
