"""The inventory is data rotate.py trusts; check its shape."""

from __future__ import annotations

from pathlib import Path

import yaml

import rotator_cog
from rotator_cog import entries, minting

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "secrets" / "inventory.yaml"


def _inventory() -> dict:
    return yaml.safe_load(INVENTORY.read_text())


def test_the_package_has_a_version() -> None:
    assert isinstance(rotator_cog.__version__, str)


def test_every_kind_has_a_cadence() -> None:
    inv = _inventory()
    cadences = inv["cadence_days"]
    for name, entry in inv["secrets"].items():
        kind = entry["kind"]
        assert kind in cadences, f"{name}: kind {kind} has no cadence_days entry"
        assert cadences[kind] > 0


def test_every_secret_has_a_tier() -> None:
    for name, entry in _inventory()["secrets"].items():
        assert isinstance(entry.get("tier"), int), f"{name} has no tier"


def test_every_manual_secret_names_its_provider() -> None:
    missing = [
        name
        for name, entry in _inventory()["secrets"].items()
        if entry["kind"] == "manual"
        and not (isinstance(entry.get("provider"), str) and entry["provider"].strip())
    ]
    assert missing == [], f"manual entries without a provider: {missing}"


def test_every_manual_secret_is_in_exactly_one_providers_group() -> None:
    inv = _inventory()
    grouped = entries.manual_by_provider(inv)
    for name, entry in inv["secrets"].items():
        if entry["kind"] != "manual":
            continue
        found = [
            p for p, members in grouped.items() if any(n == name for n, _ in members)
        ]
        assert found == [entry["provider"]], name


def test_a_per_config_redeploy_names_only_configs_the_entry_is_held_in() -> None:
    for name, entry in _inventory()["secrets"].items():
        redeploy = entry.get("redeploy")
        if isinstance(redeploy, dict):
            held = entry.get("configs", ["prd"])
            assert set(redeploy) <= set(held), (
                f"{name}: redeploy names {sorted(redeploy)}"
            )
            assert all(isinstance(v, list) for v in redeploy.values()), name


def test_a_switch_off_is_pause_delete_or_replace_with_every_field() -> None:
    found = {
        name: entry["switch_off"]
        for name, entry in _inventory()["secrets"].items()
        if "switch_off" in entry
    }
    assert "BREVO_API_KEY" in found
    for name, off in found.items():
        assert set(off) == {"how", "step", "stops", "limits"}, name
        assert off["how"] in ("pause", "delete", "replace"), name
        assert all(isinstance(v, str) and v.strip() for v in off.values()), name


def test_every_mint_is_a_manual_secret_with_a_valid_spec() -> None:
    def never(*args: object) -> str:
        raise AssertionError("a spec check calls nothing")

    for name, entry in _inventory()["secrets"].items():
        if not entry.get("mint"):
            continue
        assert entry["kind"] == "manual", f"{name}: only a manual secret is minted"
        assert minting.for_entry(entry, never, never) is not None, name
        if entry.get("configs") == []:
            assert entry.get("parameter") or entry.get("doppler"), (
                f"{name}: held outside the vault, no parameter or doppler"
            )


def test_every_minted_secret_held_in_doppler_has_a_check() -> None:
    missing = [
        name
        for name, entry in _inventory()["secrets"].items()
        if entry.get("mint") and entry.get("configs") != [] and not entry.get("verify")
    ]
    assert missing == [], f"minted secrets in Doppler without a verify: {missing}"


def test_every_doppler_location_outside_the_vault_is_project_and_config() -> None:
    for name, entry in _inventory()["secrets"].items():
        held = entry.get("doppler")
        if held is None:
            continue
        project, _, config = str(held).partition("/")
        assert project and config and "/" not in config, (
            f"{name}: doppler must be project/config, not {held!r}"
        )
