"""rotate.py runs as a uv script, with the dependencies its own header
declares rather than the project's lock: the header must admit the
common-utils the project is locked to, or the script reads the API with an
older contract than the worker and refuses records the worker writes."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "rotate.py"
LOCK = ROOT / "uv.lock"
PACKAGE = "miniapppolis-common-utils"


def _header_requirement() -> Requirement:
    block = re.search(r"^# /// script\n(.*?)^# ///$", SCRIPT.read_text(), re.S | re.M)
    assert block, "rotate.py has no inline script metadata"
    meta = tomllib.loads(
        "\n".join(line.removeprefix("# ") for line in block.group(1).splitlines())
    )
    for dep in meta["dependencies"]:
        req = Requirement(dep)
        if req.name == PACKAGE:
            return req
    raise AssertionError(f"rotate.py's header does not declare {PACKAGE}")


def _locked_version() -> str:
    lock = tomllib.loads(LOCK.read_text())
    for package in lock["package"]:
        if package["name"] == PACKAGE:
            return str(package["version"])
    raise AssertionError(f"uv.lock does not lock {PACKAGE}")


def test_the_script_header_admits_the_locked_common_utils() -> None:
    assert _header_requirement().specifier.contains(_locked_version())
