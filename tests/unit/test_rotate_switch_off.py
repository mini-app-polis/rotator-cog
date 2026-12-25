"""rotate.py switch-off: switch a reported secret off and prove the provider
refuses it; rotate.py list shows reported secrets first."""

from __future__ import annotations

import argparse
import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from rotator_cog import entries

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rotate.py"
INCIDENT = "0b9f1f5e-1c3a-4a53-9a43-0d2f3b1a9c11"

OFF = {
    "how": "pause",
    "step": "Provider > Keys > Deactivate",
    "stops": "the API sends no email",
    "limits": "emails are retried for three hours",
}

INVENTORY = {
    "doppler_project": "proj",
    "api_base_url": "https://api.example.test",
    "api_base_url_dev": "https://dev-api.example.test",
    "cadence_days": {"manual": 90},
    "secrets": {
        "CHECKED_KEY": {
            "kind": "manual",
            "provider": "brevo",
            "tier": 1,
            "configs": ["prd", "dev"],
            "verify": "curl https://p.test/me",
            "switch_off": OFF,
        },
        "UNCHECKED_KEY": {
            "kind": "manual",
            "tier": 2,
            "switch_off": {**OFF, "limits": "nothing"},
        },
        "REPLACE_ONLY": {"kind": "manual", "tier": 1},
        "REPLACE_HOW": {
            "kind": "manual",
            "tier": 1,
            "switch_off": {**OFF, "how": "replace"},
        },
        "NOT_REPORTED": {"kind": "manual", "tier": 3, "switch_off": OFF},
    },
}


@pytest.fixture(scope="module")
def rotate() -> Any:
    spec = importlib.util.spec_from_file_location("rotate_script_switch_off", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["rotate_script_switch_off"] = module
    spec.loader.exec_module(module)
    return module


def leak(name: str, config: str = "prd", off: str | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        name=name,
        config=config,
        incident_id=INCIDENT,
        switched_off_at=datetime.now(UTC) if off else None,
        switched_off_check=off,
    )


class FakeRecord:
    def __init__(self, reported: list) -> None:
        self.reported = reported
        self.marked: list[tuple] = []

    def compromised(self) -> list:
        return self.reported

    def switched_off(self, incident_id: str, name: str, config: str, check: str):
        self.marked.append((incident_id, name, config, check))

    def list(self, **kw: Any) -> list[dict]:
        return []


@pytest.fixture
def world(rotate: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    w = SimpleNamespace(
        record=FakeRecord(
            [leak("CHECKED_KEY"), leak("UNCHECKED_KEY"), leak("REPLACE_ONLY")]
        ),
        opened=[],
        probed=[],
        answer=(1, 401),
        confirmed=True,
    )
    monkeypatch.setattr(rotate, "record_api_for", lambda args: w.record)
    monkeypatch.setattr(rotate, "confirm", lambda prompt: w.confirmed)
    monkeypatch.setattr(
        rotate.subprocess, "run", lambda cmd, **kw: w.opened.append(cmd)
    )

    def fake_probe(project: str, config: str, command: str) -> tuple:
        w.probed.append((project, config, command))
        return w.answer

    monkeypatch.setattr(rotate, "probe", fake_probe)
    return w


def args(name: str, config: str = "prd") -> argparse.Namespace:
    return argparse.Namespace(cmd="switch-off", name=name, config=config, api="x")


def test_it_says_what_stops_and_the_step_opens_the_page_then_checks(
    rotate: Any, world: SimpleNamespace, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rotate.cmd_switch_off(args("CHECKED_KEY"), INVENTORY) == 0
    out = capsys.readouterr().out
    assert OFF["stops"] in out and OFF["step"] in out
    assert world.opened == [["open", entries.SWITCH_OFF_PAGES["brevo"]]]
    assert world.probed == [("proj", "prd", "curl https://p.test/me")]


@pytest.mark.parametrize("status", [401, 403])
def test_a_refusal_is_recorded_as_switched_off_and_checked(
    rotate: Any, world: SimpleNamespace, status: int
) -> None:
    world.answer = (22, status)
    assert rotate.cmd_switch_off(args("CHECKED_KEY"), INVENTORY) == 0
    assert world.record.marked == [(INCIDENT, "CHECKED_KEY", "prd", "refused")]


def test_a_value_that_still_works_is_live_records_nothing_and_fails(
    rotate: Any, world: SimpleNamespace, capsys: pytest.CaptureFixture[str]
) -> None:
    world.answer = (0, 200)
    assert rotate.cmd_switch_off(args("CHECKED_KEY"), INVENTORY) == 1
    assert "STILL LIVE" in capsys.readouterr().out
    assert world.record.marked == []


@pytest.mark.parametrize(
    "answer",
    [(22, None), (1, None), (22, 429), (22, 500), (22, 503), (22, 404), (6, None)],
)
def test_no_answer_a_timeout_a_429_or_a_5xx_is_not_checked_never_off(
    rotate: Any,
    world: SimpleNamespace,
    capsys: pytest.CaptureFixture[str],
    answer: tuple,
) -> None:
    world.answer = answer
    assert rotate.cmd_switch_off(args("CHECKED_KEY"), INVENTORY) == 1
    out = capsys.readouterr().out
    assert "not checked" in out and "switched off;" not in out
    assert world.record.marked == []


def _with_refused() -> dict:
    checked: dict = INVENTORY["secrets"]["CHECKED_KEY"]  # type: ignore[index]
    entry = {**checked, "verify": "tool check", "refused": "tool refused"}
    return {**INVENTORY, "secrets": {"CHECKED_KEY": entry}}


@pytest.mark.parametrize(
    ("given", "code", "marked", "asked"),
    [
        # The provider says it is off.
        ({"tool check": (1, None), "tool refused": (0, None)}, 0, True, 2),
        # No answer to either: never off.
        ({"tool check": (1, None), "tool refused": (1, None)}, 1, False, 2),
        # It still works, so the second is not asked.
        ({"tool check": (0, None)}, 1, False, 1),
    ],
)
def test_a_check_with_no_status_asks_for_the_providers_own_answer(
    rotate: Any,
    world: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    given: dict,
    code: int,
    marked: bool,
    asked: int,
) -> None:
    def answer(project: str, config: str, command: str) -> tuple:
        world.probed.append(command)
        return given[command]

    monkeypatch.setattr(rotate, "probe", answer)
    assert rotate.cmd_switch_off(args("CHECKED_KEY"), _with_refused()) == code
    assert len(world.probed) == asked
    expected = [(INCIDENT, "CHECKED_KEY", "prd", "refused")] if marked else []
    assert world.record.marked == expected


def test_an_unreachable_provider_prints_what_limits_the_damage(
    rotate: Any, world: SimpleNamespace, capsys: pytest.CaptureFixture[str]
) -> None:
    world.answer = (22, 503)
    rotate.cmd_switch_off(args("CHECKED_KEY"), INVENTORY)
    assert OFF["limits"] in capsys.readouterr().out


def test_an_unreachable_provider_says_when_nothing_limits_it(
    rotate: Any, world: SimpleNamespace, capsys: pytest.CaptureFixture[str]
) -> None:
    world.record.reported = [leak("CHECKED_KEY")]
    inv = {
        "doppler_project": "proj",
        "secrets": {
            "CHECKED_KEY": {
                **INVENTORY["secrets"]["CHECKED_KEY"],  # type: ignore[dict-item]
                "switch_off": {**OFF, "limits": "nothing"},
            }
        },
    }
    world.answer = (1, None)
    assert rotate.cmd_switch_off(args("CHECKED_KEY"), inv) == 1
    assert "nothing limits the damage from our side" in capsys.readouterr().out


def test_an_entry_with_no_check_is_recorded_unchecked_on_the_persons_word(
    rotate: Any, world: SimpleNamespace
) -> None:
    assert rotate.cmd_switch_off(args("UNCHECKED_KEY"), INVENTORY) == 0
    assert world.probed == []
    assert world.record.marked == [(INCIDENT, "UNCHECKED_KEY", "prd", "unchecked")]


def test_a_person_who_has_not_switched_it_off_records_nothing(
    rotate: Any, world: SimpleNamespace
) -> None:
    world.confirmed = False
    assert rotate.cmd_switch_off(args("CHECKED_KEY"), INVENTORY) == 1
    assert world.probed == [] and world.record.marked == []


@pytest.mark.parametrize("name", ["REPLACE_ONLY", "REPLACE_HOW"])
def test_a_secret_that_can_only_be_replaced_is_refused_with_its_rotate_command(
    rotate: Any, world: SimpleNamespace, name: str
) -> None:
    world.record.reported.append(leak("REPLACE_HOW"))
    with pytest.raises(SystemExit) as exc:
        rotate.cmd_switch_off(args(name), INVENTORY)
    message = str(exc.value)
    assert "can only be replaced" in message
    assert f"rotate {name} --compromised" in message
    assert world.opened == [] and world.probed == [] and world.record.marked == []


def test_a_secret_that_is_not_reported_is_refused(
    rotate: Any, world: SimpleNamespace
) -> None:
    with pytest.raises(SystemExit, match="not reported"):
        rotate.cmd_switch_off(args("NOT_REPORTED"), INVENTORY)
    assert world.opened == [] and world.record.marked == []


def test_the_parser_and_dispatch_take_switch_off(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(rotate, "load_inventory", lambda: {"api_base_url": "x"})
    monkeypatch.setattr(rotate, "record_api_for", lambda a: None)
    monkeypatch.setattr(
        rotate, "cmd_switch_off", lambda a, inv: seen.update(args=a) or 0
    )
    monkeypatch.setattr(
        sys, "argv", ["rotate.py", "switch-off", "BREVO_API_KEY", "--config", "dev"]
    )
    assert rotate.main() == 0
    assert (seen["args"].name, seen["args"].config) == ("BREVO_API_KEY", "dev")


@pytest.mark.parametrize(
    ("code", "status", "outcome"),
    [
        (0, 200, "live"),
        (0, None, "live"),
        (22, 401, "refused"),
        (22, 403, "refused"),
        (22, 429, "not checked"),
        (22, 502, "not checked"),
        (28, None, "not checked"),
        (1, 200, "not checked"),
    ],
)
def test_classify_probe(code: int, status: int | None, outcome: str) -> None:
    assert entries.classify_probe(code, status) == outcome


def test_probe_reads_the_status_curl_wrote(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kw: Any) -> SimpleNamespace:
        seen.update(cmd=cmd, env=kw["env"])
        Path(kw["env"]["SWITCH_OFF_STATUS"]).write_text("200\n401\n")
        return SimpleNamespace(returncode=22)

    monkeypatch.setattr(rotate.subprocess, "run", fake_run)
    assert rotate.probe("proj", "prd", "curl x") == (22, 401)
    assert seen["cmd"][:3] == ["doppler", "run", "--project"]
    assert seen["cmd"][-1].endswith("curl x")


def test_probe_with_no_status_or_a_timeout_has_none(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        rotate.subprocess, "run", lambda cmd, **kw: SimpleNamespace(returncode=6)
    )
    assert rotate.probe("proj", "prd", "curl x") == (6, None)

    def timeout(cmd: list[str], **kw: Any) -> None:
        raise rotate.subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(rotate.subprocess, "run", timeout)
    assert rotate.probe("proj", "prd", "curl x") == (1, None)


def test_list_shows_reported_secrets_first_with_whether_each_is_off(
    rotate: Any, world: SimpleNamespace, capsys: pytest.CaptureFixture[str]
) -> None:
    world.record.reported = [
        leak("UNCHECKED_KEY", off="unchecked"),
        leak("CHECKED_KEY", config="dev"),
    ]
    rotate.cmd_list(argparse.Namespace(tier=None, due=False, api="x"), INVENTORY)
    lines = capsys.readouterr().out.splitlines()
    reported = [line for line in lines if "REPORTED," in line]
    assert lines[:2] == reported[:2] and len(reported) == 2
    assert "CHECKED_KEY" in lines[0] and "not switched off" in lines[0]
    assert "UNCHECKED_KEY" in lines[1] and "switched off (unchecked)" in lines[1]
    assert "REPORTED," not in "".join(lines[2:])
