"""rotate.py rotate --provider: every manual secret of a provider, both configs."""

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
    "secrets": {
        "CLERK_SECRET_KEY": {
            "kind": "manual",
            "provider": "clerk",
            "tier": 1,
            "configs": ["prd", "dev"],
        },
        "CLERK_WEBHOOK_SECRET": {"kind": "manual", "provider": "clerk", "tier": 2},
        "CLERK_OUTSIDE_TOKEN": {
            "kind": "manual",
            "provider": "clerk",
            "tier": 2,
            "configs": [],
        },
        "BREVO_API_KEY": {"kind": "manual", "provider": "brevo", "tier": 1},
        "CLERK_MACHINE_API_KEY": {
            "kind": "machine-key",
            "provider": "clerk",
            "tier": 1,
            "configs": ["prd", "dev"],
        },
    },
}


@pytest.fixture(scope="module")
def rotate() -> Any:
    spec = importlib.util.spec_from_file_location("rotate_script_provider", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["rotate_script_provider"] = module
    spec.loader.exec_module(module)
    return module


def _args(**kw: Any) -> argparse.Namespace:
    base = dict(
        names=[],
        tier=None,
        kind=None,
        railway_exposed=False,
        provider="clerk",
        value_file=None,
        compromised=False,
        config="prd",
        dry_run=False,
        reason="scheduled",
        api=None,
    )
    base.update(kw)
    return argparse.Namespace(**base)


@pytest.fixture
def fakes(rotate: Any, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {"stored": [], "recorded": [], "confirms": []}
    monkeypatch.setattr(
        rotate, "confirm", lambda prompt: seen["confirms"].append(prompt) or True
    )
    monkeypatch.setattr(rotate.getpass, "getpass", lambda prompt: "typed-value")
    monkeypatch.setattr(
        rotate,
        "doppler_set",
        lambda project, config, name, value: seen["stored"].append(
            (config, name, value)
        ),
    )
    monkeypatch.setattr(
        rotate,
        "write_events",
        lambda args, record: seen["recorded"].extend(record) or True,
    )
    monkeypatch.setattr(rotate, "railway_redeploy", lambda config, services: None)
    monkeypatch.setattr(rotate, "actor", lambda: "owner")
    return seen


def test_provider_rotates_every_manual_secret_of_it_in_both_configs(
    rotate: Any, fakes: dict
) -> None:
    assert rotate.cmd_rotate(_args(), INVENTORY) == 0
    assert sorted((c, n) for c, n, _ in fakes["stored"]) == [
        ("dev", "CLERK_SECRET_KEY"),
        ("prd", "CLERK_SECRET_KEY"),
        ("prd", "CLERK_WEBHOOK_SECRET"),
    ]
    assert sorted((e["config"], e["name"]) for e in fakes["recorded"]) == [
        ("dev", "CLERK_SECRET_KEY"),
        ("prd", "CLERK_OUTSIDE_TOKEN"),
        ("prd", "CLERK_SECRET_KEY"),
        ("prd", "CLERK_WEBHOOK_SECRET"),
    ]


def test_provider_leaves_other_providers_and_other_kinds_alone(
    rotate: Any, fakes: dict
) -> None:
    rotate.cmd_rotate(_args(), INVENTORY)
    touched = {e["name"] for e in fakes["recorded"]}
    assert "BREVO_API_KEY" not in touched
    assert "CLERK_MACHINE_API_KEY" not in touched


def test_provider_asks_once_to_go_ahead_for_both_configs(
    rotate: Any, fakes: dict
) -> None:
    rotate.cmd_rotate(_args(), INVENTORY)
    assert fakes["confirms"].count("go?") == 1


def test_provider_with_a_dry_run_names_both_configs_and_changes_nothing(
    rotate: Any, fakes: dict, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rotate.cmd_rotate(_args(dry_run=True), INVENTORY) == 0
    out = capsys.readouterr().out
    assert "Doppler proj/prd" in out and "Doppler proj/dev" in out
    assert "CLERK_SECRET_KEY" in out and "CLERK_WEBHOOK_SECRET" in out
    assert fakes["stored"] == [] and fakes["recorded"] == []


def test_an_unknown_provider_lists_the_inventorys_providers(
    rotate: Any, fakes: dict
) -> None:
    with pytest.raises(SystemExit) as stop:
        rotate.cmd_rotate(_args(provider="nope"), INVENTORY)
    assert "brevo, clerk" in str(stop.value)
    assert fakes["stored"] == []


@pytest.mark.parametrize(
    "extra", [{"names": ["BREVO_API_KEY"]}, {"tier": 1}, {"kind": "manual"}]
)
def test_provider_takes_no_names_or_selectors(
    rotate: Any, fakes: dict, extra: dict
) -> None:
    with pytest.raises(SystemExit, match="--provider takes no names"):
        rotate.cmd_rotate(_args(**extra), INVENTORY)


def test_a_value_file_is_named_for_its_secret_with_provider(
    rotate: Any, fakes: dict, tmp_path: Path
) -> None:
    pem = tmp_path / "key.pem"
    pem.write_text("-----BEGIN-----\nline\n-----END-----\n")
    rotate.cmd_rotate(_args(value_file=[f"CLERK_WEBHOOK_SECRET={pem}"]), INVENTORY)
    values = {(c, n): v for c, n, v in fakes["stored"]}
    assert values[("prd", "CLERK_WEBHOOK_SECRET")] == pem.read_text()
    # The rest still come from the hidden prompt.
    assert values[("prd", "CLERK_SECRET_KEY")] == "typed-value"
    assert values[("dev", "CLERK_SECRET_KEY")] == "typed-value"


def test_a_bare_value_file_is_refused_with_provider(rotate: Any, fakes: dict) -> None:
    with pytest.raises(SystemExit, match="NAME=PATH"):
        rotate.cmd_rotate(_args(value_file=["somewhere.pem"]), INVENTORY)
    assert fakes["stored"] == []


def test_a_value_file_for_a_secret_of_another_provider_is_refused(
    rotate: Any, fakes: dict
) -> None:
    with pytest.raises(SystemExit, match="not a manual secret of provider clerk"):
        rotate.cmd_rotate(_args(value_file=["BREVO_API_KEY=k.pem"]), INVENTORY)
    assert fakes["stored"] == []


def test_a_single_secret_still_takes_a_bare_value_file(
    rotate: Any, fakes: dict, tmp_path: Path
) -> None:
    pem = tmp_path / "key.pem"
    pem.write_text("one\ntwo\n")
    rotate.cmd_rotate(
        _args(provider=None, names=["BREVO_API_KEY"], value_file=[str(pem)]),
        INVENTORY,
    )
    assert fakes["stored"] == [("prd", "BREVO_API_KEY", "one\ntwo\n")]


def test_the_parser_accepts_provider(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(
        rotate, "dispatch", lambda args, inv: seen.update(args=args) or 0
    )
    monkeypatch.setattr(rotate, "load_inventory", lambda: {"api_base_url": "x"})
    monkeypatch.setattr(
        sys,
        "argv",
        ["rotate.py", "rotate", "--provider", "clerk", "--reason", "scheduled"],
    )
    assert rotate.main() == 0
    assert seen["args"].provider == "clerk"
