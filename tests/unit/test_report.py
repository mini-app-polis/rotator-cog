"""Reporting secrets compromised: `rotate.py report` and the worker's expansion
of the incident it starts.

Nothing here reaches the API, a queue, the board or a provider: each is a fake.
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from mini_app_polis.api.contract import (
    ReportedEntryAnswer,
    RotationIncident,
    RotationIncidentAccepted,
    RotationIncidentRequest,
)

from rotator_cog import entries, worker
from tests.unit.test_incident import INCIDENT, INVENTORY, FakeApi, Queue

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rotate.py"
REASON = "pasted into a public gist"
OTHER_INCIDENT = "0b9c8d7e-6f5a-4b3c-9d2e-1a0b9c8d7e6f"

SWITCH_OFF = {
    "how": "pause",
    "step": "github.com > settings > deactivate the token",
    "stops": "the dashboard stops reading repositories",
    "limits": "nothing",
}


def _inventory() -> dict[str, Any]:
    inventory = copy.deepcopy(INVENTORY)
    inventory["secrets"]["GITHUB_DASHBOARD_TOKEN"]["switch_off"] = SWITCH_OFF
    inventory["secrets"]["GITHUB_DASHBOARD_TOKEN"]["can"] = "read repositories"
    for name in entries.ROTATOR_OWN:
        inventory["secrets"][name] = {"kind": "machine-key", "tier": 0}
    return inventory


@pytest.fixture(scope="module")
def rotate() -> Any:
    spec = importlib.util.spec_from_file_location("rotate_script_report", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["rotate_script_report"] = module
    spec.loader.exec_module(module)
    return module


class FakeRecord:
    """The API's report endpoint, in memory: what was sent, and who was
    already reported."""

    def __init__(self, already: set[tuple[str, str]] | None = None) -> None:
        self.sent: list[RotationIncidentRequest] = []
        self.already = already or set()

    def report(self, request: RotationIncidentRequest) -> RotationIncidentAccepted:
        self.sent.append(request)
        assert request.reported
        answers = [
            ReportedEntryAnswer(
                name=e.name,
                config=e.config,
                incident_id=OTHER_INCIDENT
                if (e.name, e.config) in self.already
                else INCIDENT,
                already_reported=(e.name, e.config) in self.already,
            )
            for e in request.reported
        ]
        new = [a for a in answers if not a.already_reported]
        return RotationIncidentAccepted(
            message_id="m" if new else "",
            incident_id=INCIDENT if new else OTHER_INCIDENT,
            started_at="2026-12-24T10:00:00+00:00",  # type: ignore[arg-type]
            queued=bool(new),
            reported=answers,
        )


def _report(
    rotate: Any,
    monkeypatch: pytest.MonkeyPatch,
    names: list[str],
    config: str | None = None,
    record: FakeRecord | None = None,
) -> tuple[int, FakeRecord]:
    record = record or FakeRecord()
    monkeypatch.setattr(rotate, "record_api_for", lambda args: record)
    args = argparse.Namespace(
        api="https://api.test.invalid", names=names, reason=REASON, config=config
    )
    return rotate.cmd_report(args, _inventory()), record


# -- the command ------------------------------------------------------------


def test_it_reports_each_secret_in_every_config_that_holds_it(
    rotate: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    status, record = _report(
        rotate, monkeypatch, ["DEEJAY_COG_API_KEY", "GITHUB_DASHBOARD_TOKEN"]
    )

    assert status == 0
    (request,) = record.sent
    assert request.mode == "compromised"
    assert request.reason == REASON
    assert [(e.name, e.config) for e in request.reported or []] == [
        ("DEEJAY_COG_API_KEY", "prd"),
        ("DEEJAY_COG_API_KEY", "dev"),
        ("GITHUB_DASHBOARD_TOKEN", "prd"),
    ]
    out = capsys.readouterr().out
    assert "DEEJAY_COG_API_KEY in prd: rotated at once by the worker" in out
    assert "DEEJAY_COG_API_KEY in dev: rotated at once by the worker" in out
    assert "GITHUB_DASHBOARD_TOKEN in prd: a task is coming" in out


def test_it_prints_the_command_to_run_without_waiting(
    rotate: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _report(rotate, monkeypatch, ["DEEJAY_COG_API_KEY"])

    out = capsys.readouterr().out
    prefix = (
        "doppler run --project owner-session --config prd -- "
        "uv run scripts/rotate.py rotate DEEJAY_COG_API_KEY --compromised "
        f"--reason incident-{INCIDENT}"
    )
    assert f"without waiting: {prefix}\n" in out
    assert f"without waiting: {prefix} --config dev\n" in out


def test_a_config_given_reports_that_config_alone(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, record = _report(rotate, monkeypatch, ["DEEJAY_COG_API_KEY"], config="dev")

    assert [(e.name, e.config) for e in record.sent[0].reported or []] == [
        ("DEEJAY_COG_API_KEY", "dev")
    ]


def test_a_secret_already_reported_is_said_so(
    rotate: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record = FakeRecord(already={("GITHUB_DASHBOARD_TOKEN", "prd")})

    _report(rotate, monkeypatch, ["GITHUB_DASHBOARD_TOKEN"], record=record)

    out = capsys.readouterr().out
    assert f"already reported (incident {OTHER_INCIDENT}); nothing new is sent" in out
    assert "a task is coming" not in out


@pytest.mark.parametrize(
    ("names", "config", "message"),
    [
        (["NOT_A_SECRET"], None, "NOT_A_SECRET is not in the inventory"),
        (["DEV_ONLY_API_KEY"], "prd", "DEV_ONLY_API_KEY is not held in prd"),
        (
            ["GITHUB_DASHBOARD_TOKEN"],
            "dev",
            "GITHUB_DASHBOARD_TOKEN is not held in dev",
        ),
        (["ROTATOR_COG_API_KEY"], None, "ROTATOR_COG_API_KEY cannot be reported: "),
        (["OWNER_CONSOLE_API_KEY"], "dev", "this command presents it"),
        (["ROTATOR_RAILWAY_TOKEN_PRD"], None, "redeploys production services"),
    ],
)
def test_a_name_it_cannot_cover_is_refused_before_anything_is_sent(
    rotate: Any,
    monkeypatch: pytest.MonkeyPatch,
    names: list[str],
    config: str | None,
    message: str,
) -> None:
    monkeypatch.setattr(
        rotate,
        "record_api_for",
        lambda args: pytest.fail("the API is not reached for a refused report"),
    )

    with pytest.raises(SystemExit, match="nothing was reported") as refused:
        rotate.cmd_report(
            argparse.Namespace(
                api="https://api.test.invalid",
                names=["DEEJAY_COG_API_KEY", *names],
                reason=REASON,
                config=config,
            ),
            _inventory(),
        )

    assert message in str(refused.value)


def test_one_refused_name_stops_the_whole_report() -> None:
    with pytest.raises(entries.ReportRefused) as refused:
        entries.report_plan(_inventory(), ["DEEJAY_COG_API_KEY", "NOPE", "ALSO_NOPE"])
    assert "NOPE is not in the inventory; ALSO_NOPE is not in the inventory" in str(
        refused.value
    )


def test_a_refused_report_needs_no_owner_key(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    rotate._record.clear()
    monkeypatch.delenv(rotate.OWNER_KEY_VAR, raising=False)
    monkeypatch.setattr(rotate, "load_inventory", _inventory)
    args = argparse.Namespace(
        api="https://api.test.invalid",
        cmd="report",
        names=["NOPE"],
        reason=REASON,
        config=None,
    )

    with pytest.raises(SystemExit, match="NOPE is not in the inventory"):
        rotate.dispatch(args, _inventory())


def test_without_the_owner_key_a_good_report_stops_before_sending(
    rotate: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    rotate._record.clear()
    monkeypatch.delenv(rotate.OWNER_KEY_VAR, raising=False)
    args = argparse.Namespace(
        api="https://api.test.invalid",
        cmd="report",
        names=["DEEJAY_COG_API_KEY"],
        reason=REASON,
        config=None,
    )

    with pytest.raises(SystemExit, match=rotate.OWNER_KEY_VAR):
        rotate.dispatch(args, _inventory())


def test_the_rotators_own_secrets_are_in_the_inventory() -> None:
    inventory = worker.load_inventory()
    assert set(entries.ROTATOR_OWN) <= set(inventory["secrets"])


# -- the worker -------------------------------------------------------------


@pytest.fixture
def posted(monkeypatch: pytest.MonkeyPatch) -> list[tuple]:
    sent: list[tuple] = []
    monkeypatch.setattr(
        "mini_app_polis.pipeline_status.post_run_finding",
        lambda *a, **kw: sent.append((a, kw)),
    )
    return sent


class ReportedApi(FakeApi):
    """The incident as the API holds it: with the reason it was reported for."""

    def register(self, incident_id, registration):  # type: ignore[no-untyped-def]
        incident: RotationIncident = super().register(incident_id, registration)
        incident.reason = REASON
        return incident


def _expand(
    api: FakeApi,
    queue: Queue,
    reported: list[tuple[str, str]],
    inventory: dict[str, Any] | None = None,
) -> None:
    inventory = inventory or _inventory()
    worker.expand_incident(
        INCIDENT,
        run_id="m-1",
        reported=reported,
        inventory_loader=lambda: inventory,
        api_factory=lambda machine: api,
        sender_factory=lambda: queue.send,
    )


REPORTED = [
    ("DEEJAY_COG_API_KEY", "prd"),
    ("GITHUB_DASHBOARD_TOKEN", "prd"),
    ("OPENAI_API_KEY", "dev"),
]


def test_a_named_incident_covers_those_secrets_alone(
    posted: list[tuple],
) -> None:
    api, queue = ReportedApi(), Queue()

    _expand(api, queue, REPORTED)

    (registration,) = api.registered
    assert [(e.name, e.config, e.handling) for e in registration.entries] == [
        ("GITHUB_DASHBOARD_TOKEN", "prd", "task"),
        ("DEEJAY_COG_API_KEY", "prd", "worker"),
        ("OPENAI_API_KEY", "dev", "task"),
    ]
    assert [(j.name, j.config, j.mode, j.incident_id) for j in queue.sent] == [
        ("DEEJAY_COG_API_KEY", "prd", "compromised", INCIDENT)
    ]
    assert [t.external_id for t in api.tasks] == [
        f"secret-rotation.prd.GITHUB_DASHBOARD_TOKEN.{INCIDENT}",
        f"secret-rotation.dev.OPENAI_API_KEY.{INCIDENT}",
    ]


def test_an_incident_naming_nothing_still_covers_everything(
    posted: list[tuple],
) -> None:
    api, queue = FakeApi(), Queue()
    worker.expand_incident(
        INCIDENT,
        run_id="m-1",
        inventory_loader=lambda: INVENTORY,
        api_factory=lambda machine: api,
        sender_factory=lambda: queue.send,
    )
    assert len(api.registered[0].entries) == 9


def test_the_task_says_it_was_reported_why_how_to_switch_off_and_what_stops(
    posted: list[tuple],
) -> None:
    api, queue = ReportedApi(), Queue()

    _expand(api, queue, REPORTED)

    task = next(t for t in api.tasks if "GITHUB_DASHBOARD_TOKEN" in t.external_id)
    body = task.draft.body or ""
    assert (
        f"GITHUB_DASHBOARD_TOKEN in prd was reported compromised (incident "
        f"{INCIDENT}): {REASON}"
    ) in body
    assert f"Switch it off now (pause): {SWITCH_OFF['step']}" in body
    assert f"What stops while it is off: {SWITCH_OFF['stops']}" in body
    assert f"What limits the damage meanwhile: {SWITCH_OFF['limits']}" in body
    assert (
        "uv run scripts/rotate.py rotate GITHUB_DASHBOARD_TOKEN --compromised "
        f"--reason incident-{INCIDENT}"
    ) in body
    assert "What it can do: read repositories" in body


def test_a_secret_with_no_switch_off_says_to_rotate_now(posted: list[tuple]) -> None:
    api, queue = ReportedApi(), Queue()

    _expand(api, queue, REPORTED)

    task = next(t for t in api.tasks if "OPENAI_API_KEY" in t.external_id)
    assert "Switch-off: none is recorded" in (task.draft.body or "")
    assert "--config dev" in (task.draft.body or "")


def test_a_secret_that_can_only_be_replaced_says_so() -> None:
    entry = {
        **INVENTORY["secrets"]["GITHUB_DASHBOARD_TOKEN"],
        "switch_off": {**SWITCH_OFF, "how": "replace"},
    }
    task = worker.sweep_mod.incident_task_for(
        "GITHUB_DASHBOARD_TOKEN", entry, "prd", INCIDENT, why="why", reason=REASON
    )
    body = task.draft.body or ""
    assert f"only replaced: {SWITCH_OFF['step']}" in body
    assert f"What stops until it is replaced: {SWITCH_OFF['stops']}" in body
    assert "Switch it off now" not in body


def test_a_full_incident_task_is_unchanged(posted: list[tuple]) -> None:
    entry = INVENTORY["secrets"]["GITHUB_DASHBOARD_TOKEN"]
    task = worker.sweep_mod.incident_task_for(
        "GITHUB_DASHBOARD_TOKEN", entry, "prd", INCIDENT, why="why"
    )
    body = task.draft.body or ""
    assert body.startswith(
        f"Rotation incident {INCIDENT}: every secret is being invalidated.\nwhy\n"
    )
    assert "reported" not in body


def test_reporting_again_makes_no_second_job_or_task(posted: list[tuple]) -> None:
    api, queue = ReportedApi(), Queue()
    _expand(api, queue, REPORTED)
    api.states = {(j.name, j.config): "rotated" for j in queue.sent}
    jobs, tasks = len(queue.sent), len(api.tasks)

    _expand(api, queue, REPORTED)

    assert len(queue.sent) == jobs
    assert len(api.tasks) == tasks
    assert len(api.board) == tasks


def test_a_reported_name_the_inventory_does_not_hold_is_an_issue(
    posted: list[tuple],
) -> None:
    api, queue = ReportedApi(), Queue()

    _expand(api, queue, [("DEEJAY_COG_API_KEY", "prd"), ("GONE_KEY", "prd")])

    ((_, kwargs),) = posted
    assert "reported secret not in the inventory" in kwargs["text"]
    assert "GONE_KEY in prd" in kwargs["text"]
    assert [(j.name, j.config) for j in queue.sent] == [("DEEJAY_COG_API_KEY", "prd")]


def test_a_named_incident_with_nothing_held_registers_nothing(
    posted: list[tuple],
) -> None:
    api, queue = ReportedApi(), Queue()

    _expand(api, queue, [("GONE_KEY", "prd")])

    assert api.registered == []
    assert queue.sent == [] and api.tasks == []


def test_a_named_incident_message_reaches_the_expansion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, Any]] = []
    monkeypatch.setattr(
        worker,
        "expand_incident",
        lambda incident_id, *, run_id, reported=None: seen.append(
            (incident_id, reported)
        ),
    )
    body = json.dumps(
        {
            "type": "rotation.incident",
            "version": 1,
            "payload": {
                "incident_id": INCIDENT,
                "reported": [{"name": "BREVO_API_KEY", "config": "dev"}],
            },
        }
    )

    worker.process_message(body, run_id="m-1")

    assert seen == [(INCIDENT, [("BREVO_API_KEY", "dev")])]


# -- the inventory ----------------------------------------------------------


def test_brevo_carries_the_switch_off_fields() -> None:
    brevo = worker.load_inventory()["secrets"]["BREVO_API_KEY"]
    off = brevo["switch_off"]
    assert off["how"] == "pause"
    assert "Deactivate API key" in off["step"]
    assert "API Keys & MCP" in off["step"]
    assert "neither API sends email" in off["stops"]
    assert "three hours" in off["limits"]
    assert "contact form and song reminders fail at once" in off["stops"]


def test_brevo_task_names_the_pause_and_what_stops() -> None:
    inventory = worker.load_inventory()
    brevo = inventory["secrets"]["BREVO_API_KEY"]
    task = worker.sweep_mod.incident_task_for(
        "BREVO_API_KEY", brevo, "prd", INCIDENT, why="manual", reason=REASON
    )
    body = task.draft.body or ""
    assert "Deactivate API key" in body
    assert "retried for about three hours" in body
    assert "send email as your domains" in body
