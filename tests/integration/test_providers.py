"""The real inventory, grouped by provider: the sweep's tasks and rotate.py."""

from __future__ import annotations

import argparse
import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from rotator_cog import entries, sweep, worker

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rotate.py"
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def inventory() -> dict[str, Any]:
    return worker.load_inventory()


@pytest.fixture(scope="module")
def rotate() -> Any:
    spec = importlib.util.spec_from_file_location("rotate_script_real", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["rotate_script_real"] = module
    spec.loader.exec_module(module)
    return module


def test_the_sweep_asks_for_one_task_per_provider_of_the_inventory(
    inventory: dict[str, Any],
) -> None:
    providers = entries.manual_by_provider(inventory)
    assert providers, "the inventory has manual secrets"
    asked = {
        cfg: sweep.provider_due(inventory, {}, cfg, now=NOW) for cfg in entries.CONFIGS
    }
    keys = {
        cfg: [sweep.provider_task_for(d, inventory).external_id for d in due]
        for cfg, due in asked.items()
    }
    # Nothing is rotated, so every provider is due: once in each sweep that
    # looks after one of its secrets, under the same key in both.
    assert len(keys["prd"]) == len(set(keys["prd"])) == len(providers)
    assert set(keys["dev"]) <= set(keys["prd"])
    for due in asked["prd"]:
        assert list(due.members) == providers[due.name]


def test_a_task_covers_every_manual_secret_of_its_provider_across_configs(
    inventory: dict[str, Any],
) -> None:
    for due in sweep.provider_due(inventory, {}, "prd", now=NOW):
        request = sweep.provider_task_for(due, inventory)
        command = f"rotate --provider {due.name} --reason scheduled"
        assert command in (request.draft.body or "")
        for name, config in entries.manual_by_provider(inventory)[due.name]:
            assert f"{name} in {config}" in (request.draft.done_when or "")


def test_provider_dry_runs_plan_every_manual_secret_of_each_provider(
    inventory: dict[str, Any],
    rotate: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for provider, members in entries.manual_by_provider(inventory).items():
        args = argparse.Namespace(
            names=[],
            tier=None,
            kind=None,
            railway_exposed=False,
            provider=provider,
            value_file=None,
            compromised=False,
            config="prd",
            dry_run=True,
            reason="scheduled",
            api=None,
        )
        assert rotate.cmd_rotate(args, inventory) == 0
        out = capsys.readouterr().out
        for name, config in members:
            assert name in out
            assert f"Doppler {inventory['doppler_project']}/{config}" in out
