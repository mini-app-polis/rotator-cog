"""rotate.py verify: re-runs checks and records the result, or with --dry-run
only prints it."""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rotate.py"

INVENTORY = {
    "doppler_project": "proj",
    "api_base_url": "https://api.example.test",
    "api_base_url_dev": "https://dev-api.example.test",
    "secrets": {
        "GOOD_TOKEN": {"kind": "manual", "tier": 1, "verify": "good"},
        "BAD_TOKEN": {"kind": "manual", "tier": 1, "verify": "bad"},
        "NO_CHECK": {"kind": "manual", "tier": 1},
    },
}


@pytest.fixture(scope="module")
def rotate() -> Any:
    spec = importlib.util.spec_from_file_location("rotate_script_verify", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["rotate_script_verify"] = module
    spec.loader.exec_module(module)
    return module


def _args(**kw: Any) -> argparse.Namespace:
    base = dict(cmd="verify", names=[], kind=None, config="prd", dry_run=False, api="x")
    base.update(kw)
    return argparse.Namespace(**base)


class FakeRecord:
    def __init__(self) -> None:
        self.recorded: list[dict] = []

    def list(self, **kw: Any) -> list[dict]:
        return [{"name": kw["name"], "config": kw["config"]}]

    def record(self, event: dict) -> None:
        self.recorded.append(event)


@pytest.fixture
def checks(rotate: Any, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    ran: list[str] = []
    monkeypatch.setattr(
        rotate,
        "verify",
        lambda project, config, command: ran.append(command) or command == "good",
    )
    monkeypatch.setattr(
        rotate.events, "rechecked", lambda latest, ok: {**latest, "ok": ok}
    )
    return ran


def test_verify_records_each_result(
    rotate: Any, checks: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = FakeRecord()
    monkeypatch.setattr(rotate, "record_api_for", lambda args: record)
    assert rotate.cmd_verify(_args(), INVENTORY) == 1
    assert sorted(checks) == ["bad", "good"]
    assert {(e["name"], e["ok"]) for e in record.recorded} == {
        ("GOOD_TOKEN", True),
        ("BAD_TOKEN", False),
    }


def test_a_dry_run_checks_and_records_nothing(
    rotate: Any,
    checks: list,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def no_record(args: Any) -> Any:
        raise AssertionError("a dry run must not reach the record")

    monkeypatch.setattr(rotate, "record_api_for", no_record)
    assert rotate.dispatch(_args(dry_run=True), INVENTORY) == 1
    out = capsys.readouterr().out
    assert "GOOD_TOKEN: verified" in out and "BAD_TOKEN: VERIFY FAILED" in out


def test_the_parser_takes_dry_run_for_verify(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(
        rotate, "dispatch", lambda args, inv: seen.update(args=args) or 0
    )
    monkeypatch.setattr(rotate, "load_inventory", lambda: {"api_base_url": "x"})
    monkeypatch.setattr(
        sys, "argv", ["rotate.py", "verify", "--dry-run", "--config", "dev"]
    )
    assert rotate.main() == 0
    assert seen["args"].dry_run is True and seen["args"].config == "dev"
