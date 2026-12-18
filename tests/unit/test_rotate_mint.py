"""rotate.py with a manual secret it mints itself, through the provider's CLI
or API: stored, put in Parameter Store when held outside Doppler, and the old
token revoked as the person picks."""

from __future__ import annotations

import argparse
import importlib.util
import io
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from rotator_cog import minting

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rotate.py"

INVENTORY = {
    "doppler_project": "proj",
    "secrets": {
        "DOPPLER_PAGES": {
            "kind": "manual",
            "provider": "doppler",
            "tier": 0,
            "mint": {
                "doppler-service-token": {
                    "project": "pages",
                    "config": "prd",
                    "access": "read",
                    "name": "github-infra",
                }
            },
        },
        "ROTATOR_TOKEN": {
            "kind": "manual",
            "provider": "doppler",
            "tier": 0,
            "configs": [],
            "parameter": "/rotator/TOKEN",
            "mint": {
                "doppler-service-token": {
                    "project": "proj",
                    "config": "prd",
                    "access": "read/write",
                    "name": "rotator-prd",
                }
            },
        },
        "CONSOLE_KEY": {"kind": "manual", "provider": "doppler", "tier": 1},
    },
}


@pytest.fixture(scope="module")
def rotate() -> Any:
    spec = importlib.util.spec_from_file_location("rotate_script_mint", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["rotate_script_mint"] = module
    spec.loader.exec_module(module)
    return module


def _args(**kw: Any) -> argparse.Namespace:
    base = dict(
        names=[],
        tier=None,
        kind=None,
        railway_exposed=False,
        provider="doppler",
        value_file=None,
        compromised=False,
        config="prd",
        dry_run=False,
        reason="scheduled",
        api=None,
    )
    base.update(kw)
    return argparse.Namespace(**base)


class FakeMinter:
    def __init__(self, seen: dict, name: str) -> None:
        self.seen, self.name = seen, name

    def mint(self, today: Any) -> minting.Minted:
        self.seen["minted"].append(self.name)
        return minting.Minted(value=f"value-{self.name}", slug=f"new-{self.name}")

    def others(self, keep: str) -> list[minting.Token]:
        return [minting.Token(f"old-{self.name}", "old"), minting.Token("other", "x")]

    def revoke(self, slug: str) -> None:
        self.seen["revoked"].append(slug)


@pytest.fixture
def fakes(rotate: Any, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {
        "stored": [],
        "put": [],
        "recorded": [],
        "minted": [],
        "revoked": [],
        "answers": ["1"],
    }
    monkeypatch.setattr(rotate, "confirm", lambda prompt: True)
    monkeypatch.setattr(rotate.getpass, "getpass", lambda prompt: "typed-value")
    monkeypatch.setattr(
        rotate,
        "doppler_set",
        lambda project, config, name, value: seen["stored"].append(
            (config, name, value)
        ),
    )
    monkeypatch.setattr(
        rotate, "ssm_put", lambda name, value: seen["put"].append((name, value))
    )
    monkeypatch.setattr(
        rotate,
        "write_events",
        lambda args, record: seen["recorded"].extend(record) or True,
    )
    monkeypatch.setattr(rotate, "railway_redeploy", lambda config, services: None)
    monkeypatch.setattr(rotate, "actor", lambda: "owner")

    real_for_entry = rotate.minting.for_entry

    def for_entry(entry: dict, run: Any, api: Any, *rest: Any) -> Any:
        real_for_entry(entry, run, api, *rest)  # the spec is still checked
        if not entry.get("mint"):
            return None
        name = next(
            n for n, e in INVENTORY["secrets"].items() if e["mint"] == entry.get("mint")
        )
        return FakeMinter(seen, name)

    monkeypatch.setattr(rotate.minting, "for_entry", for_entry)
    monkeypatch.setattr(
        "builtins.input",
        lambda prompt="": seen["answers"].pop(0) if seen["answers"] else "",
    )
    return seen


def test_a_minted_secret_is_stored_without_a_prompt(rotate: Any, fakes: dict) -> None:
    rotate.cmd_rotate(_args(provider=None, names=["DOPPLER_PAGES"]), INVENTORY)
    assert fakes["minted"] == ["DOPPLER_PAGES"]
    assert fakes["stored"] == [("prd", "DOPPLER_PAGES", "value-DOPPLER_PAGES")]


def test_a_minted_secret_held_outside_doppler_goes_to_its_parameter(
    rotate: Any, fakes: dict
) -> None:
    rotate.cmd_rotate(_args(provider=None, names=["ROTATOR_TOKEN"]), INVENTORY)
    assert fakes["put"] == [("/rotator/TOKEN", "value-ROTATOR_TOKEN")]
    assert fakes["stored"] == []


def test_the_old_token_picked_is_revoked_and_recorded_retired(
    rotate: Any, fakes: dict
) -> None:
    assert (
        rotate.cmd_rotate(_args(provider=None, names=["DOPPLER_PAGES"]), INVENTORY) == 0
    )
    assert fakes["revoked"] == ["old-DOPPLER_PAGES"]
    (event,) = fakes["recorded"]
    assert event["retired"] is not None


def test_revoking_nothing_leaves_the_rotation_needing_attention(
    rotate: Any, fakes: dict
) -> None:
    fakes["answers"] = [""]
    assert (
        rotate.cmd_rotate(_args(provider=None, names=["DOPPLER_PAGES"]), INVENTORY) == 1
    )
    assert fakes["revoked"] == []
    assert fakes["recorded"][0]["retired"] is None


def test_a_failed_check_leaves_the_old_token(
    rotate: Any, fakes: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    inv = {
        **INVENTORY,
        "secrets": {
            **INVENTORY["secrets"],
            "DOPPLER_PAGES": {
                **INVENTORY["secrets"]["DOPPLER_PAGES"],
                "verify": "false",
            },
        },
    }
    monkeypatch.setattr(rotate, "verify", lambda project, config, command: False)
    assert rotate.cmd_rotate(_args(provider=None, names=["DOPPLER_PAGES"]), inv) == 1
    assert fakes["revoked"] == []


def test_compromised_revokes_as_soon_as_the_new_token_is_stored(
    rotate: Any, fakes: dict
) -> None:
    rotate.cmd_rotate(
        _args(provider=None, names=["DOPPLER_PAGES"], compromised=True), INVENTORY
    )
    assert fakes["revoked"] == ["old-DOPPLER_PAGES"]


def test_provider_mints_what_it_can_and_prompts_for_the_rest(
    rotate: Any, fakes: dict
) -> None:
    fakes["answers"] = ["1", "1"]
    rotate.cmd_rotate(_args(), INVENTORY)
    assert sorted(fakes["minted"]) == ["DOPPLER_PAGES", "ROTATOR_TOKEN"]
    assert ("prd", "CONSOLE_KEY", "typed-value") in fakes["stored"]


def test_a_value_file_for_a_minted_secret_is_refused(rotate: Any, fakes: dict) -> None:
    with pytest.raises(SystemExit, match="mints itself"):
        rotate.cmd_rotate(
            _args(provider=None, names=["DOPPLER_PAGES"], value_file=["x.txt"]),
            INVENTORY,
        )
    assert fakes["minted"] == []


def test_a_dry_run_says_which_are_minted_here(
    rotate: Any, fakes: dict, capsys: pytest.CaptureFixture[str]
) -> None:
    rotate.cmd_rotate(_args(dry_run=True), INVENTORY)
    out = capsys.readouterr().out
    assert "DOPPLER_PAGES (manual, minted here)" in out
    assert "CONSOLE_KEY (manual)" in out
    assert fakes["minted"] == []


def test_a_minted_secret_outside_doppler_needs_a_parameter(
    rotate: Any, fakes: dict
) -> None:
    entry = {**INVENTORY["secrets"]["ROTATOR_TOKEN"]}
    del entry["parameter"]
    inv = {**INVENTORY, "secrets": {**INVENTORY["secrets"], "ROTATOR_TOKEN": entry}}
    with pytest.raises(SystemExit, match="names no parameter or doppler"):
        rotate.cmd_rotate(_args(provider=None, names=["ROTATOR_TOKEN"]), inv)
    assert fakes["minted"] == []


def test_doppler_api_errors_name_the_request_not_the_body(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rotate, "run", lambda cmd, **kw: "dp.ct.owner\n")

    def refuse(request: Any, timeout: float) -> Any:
        assert request.get_header("Authorization") == "Bearer dp.ct.owner"
        raise urllib.error.HTTPError(
            request.full_url, 403, "no", {}, io.BytesIO(b'{"api_key": "leak"}')
        )

    monkeypatch.setattr(rotate.urllib.request, "urlopen", refuse)
    with pytest.raises(SystemExit) as stop:
        rotate.doppler_api("POST", "/v3/x", {"name": "n"})
    assert "403" in str(stop.value) and "leak" not in str(stop.value)
    assert "dp.ct.owner" not in str(stop.value)


def test_ssm_put_sends_the_value_on_stdin(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[list[str], Any]] = []
    monkeypatch.setattr(
        rotate, "run", lambda cmd, stdin=None, **kw: calls.append((cmd, stdin)) or ""
    )
    rotate.ssm_put("/rotator/TOKEN", "the-value")
    ((cmd, stdin),) = calls
    assert stdin == "the-value" and "the-value" not in cmd
    assert cmd[cmd.index("--value") + 1] == "file:///dev/stdin"
    assert "SecureString" in cmd and "--overwrite" in cmd


def test_a_minted_secret_held_in_another_doppler_project_goes_there(
    rotate: Any, fakes: dict
) -> None:
    entry = {**INVENTORY["secrets"]["ROTATOR_TOKEN"]}
    del entry["parameter"]
    entry["doppler"] = "rotator-cog/prd"
    inv = {**INVENTORY, "secrets": {**INVENTORY["secrets"], "ROTATOR_TOKEN": entry}}
    rotate.cmd_rotate(_args(provider=None, names=["ROTATOR_TOKEN"]), inv)
    assert fakes["stored"] == [("prd", "ROTATOR_TOKEN", "value-ROTATOR_TOKEN")]
    assert fakes["put"] == []


def test_a_minter_reads_the_current_value_from_the_vault(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(rotate, "run", lambda cmd, **kw: calls.append(cmd) or "value")
    assert rotate.doppler_get("proj", "prd", "GOOGLE_KEY") == "value"
    assert calls == [
        [
            "doppler",
            "secrets",
            "get",
            "GOOGLE_KEY",
            "--project",
            "proj",
            "--config",
            "prd",
            "--plain",
        ]
    ]


def test_a_failed_mint_falls_back_to_the_console_prompt(
    rotate: Any, fakes: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Refused(FakeMinter):
        def mint(self, today: Any) -> minting.Minted:
            raise minting.MintError("Missing Permissions")

    monkeypatch.setattr(
        rotate.minting,
        "for_entry",
        lambda entry, *rest: Refused(fakes, "x") if entry.get("mint") else None,
    )
    fakes["answers"] = ["y"]
    rotate.cmd_rotate(_args(provider=None, names=["DOPPLER_PAGES"]), INVENTORY)
    assert fakes["stored"] == [("prd", "DOPPLER_PAGES", "typed-value")]


def test_a_value_taken_at_the_prompt_goes_to_its_doppler_config(
    rotate: Any, fakes: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    inv = {
        **INVENTORY,
        "secrets": {
            "ROTATOR_TURNSTILE": {
                "kind": "manual",
                "provider": "cloudflare",
                "tier": 2,
                "configs": [],
                "doppler": "rotator-cog/prd",
            }
        },
    }
    stored: list = []
    monkeypatch.setattr(
        rotate,
        "doppler_set",
        lambda project, config, name, value: stored.append(
            (project, config, name, value)
        ),
    )
    rotate.cmd_rotate(_args(provider=None, names=["ROTATOR_TURNSTILE"]), inv)
    assert stored == [("rotator-cog", "prd", "ROTATOR_TURNSTILE", "typed-value")]


def test_a_download_entry_takes_the_new_file_and_deletes_it(
    rotate: Any, fakes: dict, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(rotate, "DOWNLOADS", tmp_path)
    old = tmp_path / "old.pem"
    old.write_text("old")
    import os

    os.utime(old, (1, 1))
    new = tmp_path / "app.2026-12-18.private-key.pem"
    new.write_text("-----BEGIN-----\nkey\n-----END-----\n")
    inv = {
        **INVENTORY,
        "secrets": {
            "APP_KEY": {
                "kind": "manual",
                "provider": "github",
                "tier": 0,
                "download": "*.pem",
            }
        },
    }
    rotate.cmd_rotate(_args(provider=None, names=["APP_KEY"]), inv)
    assert fakes["stored"] == [
        ("prd", "APP_KEY", "-----BEGIN-----\nkey\n-----END-----\n")
    ]
    assert not new.exists() and old.exists()


def test_take_download_gives_up_with_nothing(
    rotate: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(rotate, "DOWNLOADS", tmp_path)
    monkeypatch.setattr(rotate, "DOWNLOAD_TIMEOUT_SECONDS", 0.0)
    assert rotate.take_download("*.pem") == ""


def test_a_reauth_token_is_renewed_after_the_redeploy(
    rotate: Any, fakes: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []
    issued = iter(["2026-06-01", "2026-06-01", "2026-12-18"])
    monkeypatch.setattr(rotate, "doppler_get", lambda p, c, n: next(issued))
    monkeypatch.setattr(rotate.time, "sleep", lambda s: None)
    monkeypatch.setattr(
        rotate.subprocess, "run", lambda cmd, **kw: order.append(" ".join(cmd))
    )
    monkeypatch.setattr(
        rotate, "railway_redeploy", lambda config, services: order.append("redeploy")
    )
    inv = {
        **INVENTORY,
        "secrets": {
            "SPOTIFY_SECRET": {
                "kind": "manual",
                "provider": "spotify",
                "tier": 2,
                "redeploy": ["api"],
            },
            "SPOTIFY_REFRESH": {
                "kind": "manual",
                "provider": "spotify",
                "tier": 2,
                "configs": [],
                "reauth": {
                    "url": "https://api.example.test/v1/spotify/authorize",
                    "issued_at": "spotify/prd/ISSUED_AT",
                },
            },
        },
    }
    rotate.cmd_rotate(_args(provider="spotify"), inv)
    assert order == ["redeploy", "open https://api.example.test/v1/spotify/authorize"]
    assert {e["name"] for e in fakes["recorded"]} == {
        "SPOTIFY_SECRET",
        "SPOTIFY_REFRESH",
    }


def test_a_reauth_that_never_comes_is_not_recorded(
    rotate: Any, fakes: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rotate, "doppler_get", lambda p, c, n: "2026-06-01")
    monkeypatch.setattr(rotate, "REAUTH_TIMEOUT_SECONDS", 0.0)
    monkeypatch.setattr(rotate.subprocess, "run", lambda cmd, **kw: None)
    inv = {
        **INVENTORY,
        "secrets": {
            "TIDAL_REFRESH": {
                "kind": "manual",
                "provider": "tidal",
                "tier": 2,
                "configs": [],
                "reauth": {
                    "url": "https://x.test/a",
                    "issued_at": "tidal/prd/ISSUED_AT",
                },
            },
        },
    }
    rotate.cmd_rotate(_args(provider="tidal"), inv)
    assert fakes["recorded"] == []


def test_http_json_errors_name_the_host_not_the_path(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(request.full_url, 403, "no", {}, io.BytesIO(b"{}"))

    monkeypatch.setattr(rotate.urllib.request, "urlopen", refuse)
    with pytest.raises(minting.MintError) as err:
        rotate.http_json(
            "GET", "https://discord.com/api/webhooks/1/secret-token", {}, None
        )
    assert str(err.value) == "GET discord.com: 403"


@pytest.mark.parametrize("held", ["rotator-cog", "/prd", "rotator-cog/", "a/b/c"])
def test_a_malformed_doppler_location_is_refused_before_a_value_is_written(
    rotate: Any, monkeypatch: pytest.MonkeyPatch, held: str
) -> None:
    written: list[tuple[str, ...]] = []
    monkeypatch.setattr(rotate, "doppler_set", lambda *a: written.append(a))
    entry = {"configs": [], "doppler": held}
    with pytest.raises(SystemExit, match="doppler must be project/config"):
        rotate.store("proj", "prd", "HELD_ELSEWHERE", entry, "new-value", {})
    assert written == []


def test_a_doppler_location_names_its_project_and_config(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    written: list[tuple[str, ...]] = []
    monkeypatch.setattr(rotate, "doppler_set", lambda *a: written.append(a))
    entry = {"configs": [], "doppler": "rotator-cog/prd"}
    rotate.store("proj", "prd", "HELD_ELSEWHERE", entry, "new-value", {})
    assert written == [("rotator-cog", "prd", "HELD_ELSEWHERE", "new-value")]
