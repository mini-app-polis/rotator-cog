"""The daily sweep: what it retires, what is due, what is drift, and one run."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

import httpx
import pytest
from mini_app_polis import pipeline_status
from mini_app_polis.api.contract import RotationEvent, SecretChange
from test_doppler import FakeDoppler

from rotator_cog import doppler, entries, sweep, worker

NOW = dt.datetime(2026, 10, 25, 14, 0, tzinfo=dt.UTC)
TOKEN = "dp.st.token-for-tests"
ROTATOR = "rotator-cog"
#: rotate.py records a rotation under the person who ran it.
PERSON = "owner@example.com"


def _event(
    name: str = "DEEJAY_COG_API_KEY",
    *,
    config: str = "prd",
    age: dt.timedelta = dt.timedelta(days=2),
    actor: str = ROTATOR,
    mode: str = "routine",
    verification: str = "ok",
    retired: dt.datetime | None = None,
) -> RotationEvent:
    return RotationEvent(
        id="00000000-0000-4000-8000-000000000001",
        name=name,
        config=config,  # type: ignore[arg-type]
        kind="machine-key",
        mode=mode,  # type: ignore[arg-type]
        actor=actor,
        minted=NOW - age,
        retired=retired,
        verification=verification,  # type: ignore[arg-type]
        verification_reason=None
        if verification != "failed"
        else "whoami answered HTTP 401",
        recorded_at=NOW - age,
    )


def _retire(events: list[RotationEvent], config: str = "prd", last: Any = None):
    return sweep.retirements(
        events,
        config,
        actor=ROTATOR,
        machine_of=worker.machine_name,
        last_use=lambda machine: last,
        now=NOW,
    )


# -- retiring ---------------------------------------------------------------


def test_a_previous_key_unused_for_a_day_is_retired() -> None:
    (r,) = _retire([_event()], last=NOW - dt.timedelta(hours=25))
    assert (r.machine, r.forced) == ("deejay-cog", False)


def test_a_previous_key_used_within_the_day_stays() -> None:
    assert _retire([_event()], last=NOW - dt.timedelta(hours=3)) == []


def test_a_previous_key_never_used_is_retired_a_day_after_the_rotation() -> None:
    assert _retire([_event(age=dt.timedelta(hours=23))]) == []
    assert len(_retire([_event(age=dt.timedelta(hours=25))])) == 1


def test_at_seven_days_a_key_still_in_use_is_retired_and_flagged() -> None:
    last = NOW - dt.timedelta(hours=1)
    (r,) = _retire([_event(age=dt.timedelta(days=7))], last=last)
    assert r.forced and r.last_used == last


def test_dev_retires_on_time_without_asking_about_use() -> None:
    def last_use(machine: str) -> Any:
        pytest.fail("asked about dev use")

    found = sweep.retirements(
        [_event(config="dev", age=dt.timedelta(hours=25))],
        "dev",
        actor=ROTATOR,
        machine_of=worker.machine_name,
        last_use=last_use,
        now=NOW,
    )
    assert len(found) == 1


@pytest.mark.parametrize(
    "event",
    [
        _event(actor="kaiano.levine@gmail.com"),
        _event(mode="compromised"),
        _event(verification="failed"),
        _event(retired=NOW - dt.timedelta(days=1)),
    ],
)
def test_only_the_workers_live_routine_handovers_are_retired(event) -> None:
    assert _retire([event], last=None) == []


def test_a_retired_event_keeps_its_key_and_gains_the_time() -> None:
    event = _event()
    retired = sweep.retired_event(event, NOW)
    assert (retired.name, retired.config, retired.minted) == (
        event.name,
        event.config,
        event.minted,
    )
    assert retired.retired == NOW


# -- what is due ------------------------------------------------------------


def test_due_is_never_rotated_or_past_cadence_most_overdue_first() -> None:
    latest = {
        "A_API_KEY": _event("A_API_KEY", age=dt.timedelta(days=91), retired=NOW),
        "B_API_KEY": _event("B_API_KEY", age=dt.timedelta(days=200), retired=NOW),
        "C_API_KEY": _event("C_API_KEY", age=dt.timedelta(days=10), retired=NOW),
    }
    names = ["A_API_KEY", "B_API_KEY", "C_API_KEY", "D_API_KEY"]
    overdue, failed = sweep.due(
        names, latest, dict.fromkeys(names, 90), actor=ROTATOR, now=NOW
    )
    assert overdue == ["D_API_KEY", "B_API_KEY", "A_API_KEY"] and failed == []


def test_a_key_mid_handover_is_not_rotated_again() -> None:
    latest = {"A_API_KEY": _event("A_API_KEY", age=dt.timedelta(days=100))}
    assert sweep.due(
        ["A_API_KEY"], latest, {"A_API_KEY": 90}, actor=ROTATOR, now=NOW
    ) == ([], [])


def test_a_failed_rotation_is_reported_not_retried() -> None:
    latest = {"A_API_KEY": _event("A_API_KEY", verification="failed")}
    assert sweep.due(
        ["A_API_KEY"], latest, {"A_API_KEY": 90}, actor=ROTATOR, now=NOW
    ) == (
        [],
        ["A_API_KEY"],
    )


def test_an_unchecked_rotation_counts_as_rotated() -> None:
    """Not reported as failed, and due again only once its cadence passes."""
    recent = {
        "A_API_KEY": _event(
            "A_API_KEY",
            age=dt.timedelta(days=10),
            actor=PERSON,
            verification="unchecked",
        )
    }
    assert sweep.due(
        ["A_API_KEY"], recent, {"A_API_KEY": 90}, actor=ROTATOR, now=NOW
    ) == ([], [])
    old = {
        "A_API_KEY": _event(
            "A_API_KEY",
            age=dt.timedelta(days=100),
            actor=PERSON,
            verification="unchecked",
        )
    }
    assert sweep.due(["A_API_KEY"], old, {"A_API_KEY": 90}, actor=ROTATOR, now=NOW) == (
        ["A_API_KEY"],
        [],
    )


# -- drift --------------------------------------------------------------------


def test_drift_is_secret_looking_names_unknown_and_entries_missing() -> None:
    inventory = {
        "secrets": {
            "A_API_KEY": {"kind": "machine-key", "configs": ["prd", "dev"]},
            "B_API_KEY": {"kind": "machine-key"},
            "DB_SECRET": {"kind": "aws-access-key", "id_var": "DB_KEY_ID"},
            "C_TOKEN": {"kind": "manual", "configs": []},
        }
    }
    names = {
        "A_API_KEY",
        "A_API_KEY_PREVIOUS",
        "DB_SECRET",
        "DB_KEY_ID",
        "LOGGING_LEVEL",
        "NEW_TOKEN",
        "DOPPLER_CONFIG",
    }
    assert sweep.drift(names, inventory, "prd") == (["NEW_TOKEN"], ["B_API_KEY"])
    assert sweep.drift(names, inventory, "dev") == (["NEW_TOKEN"], [])


# -- one run ------------------------------------------------------------------


INVENTORY = {
    "doppler_project": "proj",
    "key_prefix": {"dev": "dev_"},
    "cadence_days": {"machine-key": 90, "manual": 365},
    "api_base_url": "https://api.test.invalid",
    "api_base_url_dev": "https://dev-api.test.invalid",
    "secrets": {
        "DEEJAY_COG_API_KEY": {
            "kind": "machine-key",
            "configs": ["prd", "dev"],
            "redeploy": ["api-kaianolevine-com"],
        },
        "WATCHER_COG_API_KEY": {
            "kind": "machine-key",
            "configs": ["prd", "dev"],
            "redeploy": ["api-kaianolevine-com", "db-poller"],
        },
        "OPENAI_API_KEY": {"kind": "manual", "provider": "openai"},
    },
}


class FakeApi:
    def __init__(
        self,
        events: list[RotationEvent],
        last: Any = None,
        *,
        reported: list[Any] | None = None,
        all_events: list[RotationEvent] | None = None,
    ) -> None:
        self.events_ = events
        self.last = last
        self.asked: list[Any] = []
        self.updates: list[Any] = []
        self.reported = reported or []
        self.all_events = all_events
        self.change_reads: list[Any] = []

    def latest(self, config: str) -> list[RotationEvent]:
        return self.events_

    def last_previous_use(self, machine: str) -> Any:
        return self.last

    def request_task(self, request: Any) -> None:
        self.asked.append(request)

    def update_task(self, request: Any) -> None:
        self.updates.append(request)

    def events(self, config: str) -> list[RotationEvent]:
        return self.all_events if self.all_events is not None else self.events_

    def changes(self, config: str, *, since: Any, until: Any) -> list[Any]:
        self.change_reads.append((config, since, until))
        return self.reported


def _run(
    fake: FakeDoppler,
    api: FakeApi,
    posted: list,
    check: Any = None,
    *,
    config: str = "prd",
    inventory: Any = None,
    verify: Any = None,
) -> list[Any]:
    steps: list[Any] = []

    def redeploy(cfg: str, targets: Any) -> None:
        steps.append(("redeploy", dict(fake.secrets), targets))

    worker.run_sweep(
        config,
        run_id="s-1",
        inventory_loader=lambda: inventory or INVENTORY,
        token_reader=lambda config: TOKEN,
        api_factory=lambda machine: api,
        doppler_factory=lambda project, cfg, token: doppler.Doppler(
            project, cfg, token, transport=httpx.MockTransport(fake.handle)
        ),
        redeploy_factory=lambda: redeploy,
        checker_factory=lambda: check or (lambda cfg, needs: []),
        verifier_factory=lambda inventory: verify or (lambda *a: None),
        recorder_factory=lambda: lambda event: steps.append(("record", event)),
        now=lambda: NOW,
    )
    return steps


@pytest.fixture(autouse=True)
def _rotation_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(worker.SWEEP_ROTATE_VAR, "true")


@pytest.fixture
def posted(monkeypatch: pytest.MonkeyPatch) -> list[tuple]:
    sent: list[tuple] = []
    monkeypatch.setattr(
        "mini_app_polis.pipeline_status.post_run_finding",
        lambda *a, **kw: sent.append((a, kw)),
    )
    return sent


def test_a_run_rotates_the_most_overdue_key_and_keeps_the_old_one_accepted(
    posted: list,
) -> None:
    """A scheduled rotation of a due prd key leaves the old key in the
    previous slot, accepted by the API until it is retired: no 401s."""
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "old-d", "WATCHER_COG_API_KEY": "old-w"})
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=95), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=120), retired=NOW),
        ]
    )
    steps = _run(fake, api, posted)
    new = fake.secrets["WATCHER_COG_API_KEY"]
    assert new != "old-w"
    assert fake.secrets["WATCHER_COG_API_KEY_PREVIOUS"] == "old-w"
    assert fake.secrets["DEEJAY_COG_API_KEY"] == "old-d"
    # Every redeploy keeps the old key accepted by the API.
    for _, _, targets in [s for s in steps if s[0] == "redeploy"]:
        held = targets["api-kaianolevine-com"]
        assert "old-w" in held.values()
    (record,) = [s[1] for s in steps if s[0] == "record"]
    assert record.name == "WATCHER_COG_API_KEY" and record.retired is None
    # A manual entry is never rotated by the sweep.
    assert "OPENAI_API_KEY" not in fake.secrets
    assert not [w for w in fake.writes() if "OPENAI" in str(w)]


def test_a_key_the_services_are_not_ready_for_is_passed_over(posted: list) -> None:
    """The most overdue key cannot hold up the rest: it is reported, and the
    next most overdue is rotated."""
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "old-d", "WATCHER_COG_API_KEY": "old-w"})
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=95), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=120), retired=NOW),
        ]
    )
    asked: list[str] = []

    def check(cfg: str, needs: Any) -> list[str]:
        asked.append(next(iter(needs["api-kaianolevine-com"])))
        return (
            ["db-poller is not in Railway production"] if "db-poller" in needs else []
        )

    steps = _run(fake, api, posted, check)
    assert fake.secrets["WATCHER_COG_API_KEY"] == "old-w"
    assert fake.secrets["DEEJAY_COG_API_KEY"] != "old-d"
    (record,) = [s[1] for s in steps if s[0] == "record"]
    assert record.name == "DEEJAY_COG_API_KEY"
    assert asked[:2] == ["WATCHER_COG_API_KEY", "DEEJAY_COG_API_KEY"]
    ((args, kwargs),) = posted
    assert "not ready to rotate" in kwargs["text"]
    assert "WATCHER_COG_API_KEY in prd" in kwargs["text"]


def _api_without(machine: str) -> Any:
    """A verifier for an API that holds no key for ``machine`` yet."""

    def verify(name: str, entry: Any, config: str, value: str) -> str | None:
        return (
            "whoami answered HTTP 401" if worker.machine_name(name) == machine else None
        )

    return verify


def _two_due() -> tuple[FakeDoppler, FakeApi]:
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "old-d", "WATCHER_COG_API_KEY": "old-w"})
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=95), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=120), retired=NOW),
        ]
    )
    return fake, api


def test_a_machine_key_the_api_cannot_yet_authenticate_is_passed_over(
    posted: list,
) -> None:
    """Nothing is written for it, nothing is recorded, and the next most
    overdue key is rotated."""
    fake, api = _two_due()
    steps = _run(fake, api, posted, verify=_api_without("watcher-cog"))
    assert fake.secrets["WATCHER_COG_API_KEY"] == "old-w"
    assert "WATCHER_COG_API_KEY_PREVIOUS" not in fake.secrets
    assert not [w for w in fake.writes() if "WATCHER" in str(w)]
    assert not [s for s in steps if s[0] == "redeploy" and "WATCHER" in str(s[2])]
    (record,) = [s[1] for s in steps if s[0] == "record"]
    assert record.name == "DEEJAY_COG_API_KEY" and record.verification == "ok"
    ((args, kwargs),) = posted
    text = kwargs["text"]
    assert "not ready to rotate; nothing was written" in text
    assert "WATCHER_COG_API_KEY in prd" in text
    assert "old-w" not in text and "old-d" not in text


def test_the_key_rotates_once_the_api_authenticates_its_machine(posted: list) -> None:
    fake, api = _two_due()
    _run(fake, api, posted, verify=_api_without("watcher-cog"))
    fake, api = _two_due()
    steps = _run(fake, api, posted)
    assert fake.secrets["WATCHER_COG_API_KEY"] != "old-w"
    (record,) = [s[1] for s in steps if s[0] == "record"]
    assert record.name == "WATCHER_COG_API_KEY" and record.verification == "ok"


def test_a_compromised_rotation_is_never_held_back_by_the_machine_check() -> None:
    asked: list[str] = []

    def verify(*a: Any) -> str:
        asked.append(a[0])
        return "whoami answered HTTP 401"

    fake = FakeDoppler({"WATCHER_COG_API_KEY": "old-w"})
    store = doppler.Doppler(
        "p", "prd", TOKEN, transport=httpx.MockTransport(fake.handle)
    )
    job = sweep.request_for("WATCHER_COG_API_KEY", "prd").model_copy(
        update={"mode": "compromised"}
    )
    entry = INVENTORY["secrets"]["WATCHER_COG_API_KEY"]

    class Report:
        def issue(self, *a: Any, **kw: Any) -> None:
            raise AssertionError("a compromised rotation is not reported not ready")

    assert not worker._machine_not_ready(
        job, entry, store, verify, report=Report(), label="WATCHER_COG_API_KEY in prd"
    )
    assert asked == []


def test_a_run_that_retires_rotates_nothing_that_day(posted: list) -> None:
    fake = FakeDoppler(
        {
            "DEEJAY_COG_API_KEY": "new-d",
            "DEEJAY_COG_API_KEY_PREVIOUS": "old-d",
            "WATCHER_COG_API_KEY": "old-w",
        }
    )
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=2)),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=120), retired=NOW),
        ],
        last=NOW - dt.timedelta(days=2),
    )
    steps = _run(fake, api, posted)
    assert fake.secrets["DEEJAY_COG_API_KEY_PREVIOUS"] == ""
    assert fake.secrets["WATCHER_COG_API_KEY"] == "old-w"
    (redeploy,) = [s for s in steps if s[0] == "redeploy"]
    assert redeploy[2] == {
        "api-kaianolevine-com": {"DEEJAY_COG_API_KEY_PREVIOUS": None}
    }
    (record,) = [s[1] for s in steps if s[0] == "record"]
    assert record.name == "DEEJAY_COG_API_KEY" and record.retired == NOW


def test_a_forced_retirement_names_the_machine_still_on_the_old_key(
    posted: list,
) -> None:
    fake = FakeDoppler(
        {"DEEJAY_COG_API_KEY": "new-d", "DEEJAY_COG_API_KEY_PREVIOUS": "old-d"}
    )
    api = FakeApi(
        [_event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=8))],
        last=NOW - dt.timedelta(hours=2),
    )
    _run(fake, api, posted)
    ((args, kwargs),) = posted
    assert str(args[1]).endswith("WARN")
    assert "previous key retired while still in use" in kwargs["text"]
    assert "deejay-cog" in kwargs["text"]
    assert "old-d" not in kwargs["text"] and "new-d" not in kwargs["text"]


def test_drift_is_reported_by_name(posted: list) -> None:
    fake = FakeDoppler(
        {
            "DEEJAY_COG_API_KEY": "d",
            "WATCHER_COG_API_KEY": "w",
            "SOMETHING_NEW_TOKEN": "x",
        }
    )
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        ]
    )
    steps = _run(fake, api, posted)
    assert not [s for s in steps if s[0] in ("redeploy", "record")]
    ((args, kwargs),) = posted
    assert "SOMETHING_NEW_TOKEN" in kwargs["text"]
    assert "OPENAI_API_KEY" in kwargs["text"]  # held in prd, missing from Doppler


@pytest.mark.parametrize("setting", [None, "", "false", "yes"])
def test_with_rotation_off_a_due_key_is_reported_not_rotated(
    posted: list, monkeypatch: pytest.MonkeyPatch, setting: str | None
) -> None:
    if setting is None:
        monkeypatch.delenv(worker.SWEEP_ROTATE_VAR, raising=False)
    else:
        monkeypatch.setenv(worker.SWEEP_ROTATE_VAR, setting)
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "old-d", "WATCHER_COG_API_KEY": "old-w"})
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=95), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=120), retired=NOW),
        ]
    )
    steps = _run(fake, api, posted)
    assert fake.secrets["WATCHER_COG_API_KEY"] == "old-w"
    assert not [s for s in steps if s[0] in ("redeploy", "record")]


def test_with_rotation_off_retirement_still_happens(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(worker.SWEEP_ROTATE_VAR, raising=False)
    fake = FakeDoppler(
        {"DEEJAY_COG_API_KEY": "new-d", "DEEJAY_COG_API_KEY_PREVIOUS": "old-d"}
    )
    api = FakeApi(
        [_event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=2))],
        last=NOW - dt.timedelta(days=2),
    )
    _run(fake, api, posted)
    assert fake.secrets["DEEJAY_COG_API_KEY_PREVIOUS"] == ""


def test_a_consumer_not_deployed_in_a_config_is_not_checked_there(
    posted: list,
) -> None:
    """A key whose consumers run only in production is checked for readiness
    against the services its dev entry names, and raises no issue in dev."""
    inventory = {
        **INVENTORY,
        "secrets": {
            "DB_OPS_API_KEY": {
                "kind": "machine-key",
                "configs": ["prd", "dev"],
                "redeploy": {
                    "prd": ["api-kaianolevine-com", "db-poller"],
                    "dev": ["api-kaianolevine-com"],
                },
            },
        },
    }
    fake = FakeDoppler({"DB_OPS_API_KEY": "dev_old"})
    api = FakeApi(
        [
            _event(
                "DB_OPS_API_KEY",
                config="dev",
                age=dt.timedelta(days=120),
                retired=NOW,
            )
        ]
    )
    asked: list[set[str]] = []

    def check(cfg: str, needs: Any) -> list[str]:
        asked.append(set(needs))
        return [
            f"{s} is not in Railway development"
            for s in needs
            if s != "api-kaianolevine-com"
        ]

    _run(fake, api, posted, check, config="dev", inventory=inventory)
    assert asked == [{"api-kaianolevine-com"}]
    assert fake.secrets["DB_OPS_API_KEY"] != "dev_old"
    ((args, kwargs),) = posted
    assert "not ready to rotate" not in kwargs["text"]
    assert "db-poller" not in kwargs["text"]


# -- manual secrets ---------------------------------------------------------

MANUAL = {
    "cadence_days": {"manual": 365},
    "secrets": {
        "BREVO_API_KEY": {
            "kind": "manual",
            "steps": "Brevo > SMTP & API > API keys > Generate",
            "revoke": "Brevo > delete the old key",
            "can": "send email as your domains",
        },
        "DEEJAYTOOLS_CLERK_SECRET_KEY": {"kind": "manual", "configs": ["prd", "dev"]},
        "RAILWAY_TOKEN": {"kind": "manual", "configs": []},
        "TICK_SECRET": {"kind": "generated"},
    },
}


def _manual_event(name: str, *, age_days: int, verification: str = "unchecked"):
    return _event(
        name, age=dt.timedelta(days=age_days), actor=PERSON, verification=verification
    )


def test_a_manual_secret_is_due_when_never_rotated_past_cadence_or_failed() -> None:
    latest = {
        "BREVO_API_KEY": _manual_event("BREVO_API_KEY", age_days=400),
        "DEEJAYTOOLS_CLERK_SECRET_KEY": _manual_event(
            "DEEJAYTOOLS_CLERK_SECRET_KEY", age_days=5, verification="failed"
        ),
    }
    due = {d.name: d for d in sweep.manual_due(MANUAL, latest, "prd", now=NOW)}
    assert set(due) == {
        "BREVO_API_KEY",
        "DEEJAYTOOLS_CLERK_SECRET_KEY",
        "RAILWAY_TOKEN",
    }
    assert due["BREVO_API_KEY"].cycle == "after-2025-09-20"
    assert due["DEEJAYTOOLS_CLERK_SECRET_KEY"].cycle == "failed-2026-10-20"
    assert due["RAILWAY_TOKEN"].cycle == "never"


def test_a_manual_secret_inside_its_cadence_is_not_due() -> None:
    latest = {
        n: _manual_event(n, age_days=10)
        for n in ("BREVO_API_KEY", "DEEJAYTOOLS_CLERK_SECRET_KEY", "RAILWAY_TOKEN")
    }
    assert sweep.manual_due(MANUAL, latest, "prd", now=NOW) == []


def test_a_secret_held_outside_doppler_is_the_prd_sweeps() -> None:
    names = [d.name for d in sweep.manual_due(MANUAL, {}, "dev", now=NOW)]
    assert names == ["DEEJAYTOOLS_CLERK_SECRET_KEY"]


def test_a_new_secret_holding_a_value_is_issued_not_due() -> None:
    issued = sweep.issued_events(
        MANUAL,
        {},
        "prd",
        {"BREVO_API_KEY", "TICK_SECRET"},
        actor=ROTATOR,
        now=NOW,
    )
    # DEEJAYTOOLS_CLERK_SECRET_KEY holds no value yet; RAILWAY_TOKEN is held
    # outside Doppler, so it is issued when the prd sweep first sees it.
    assert [(e.name, e.kind, e.mode) for e in issued] == [
        ("BREVO_API_KEY", "manual", "issued"),
        ("RAILWAY_TOKEN", "manual", "issued"),
        ("TICK_SECRET", "generated", "issued"),
    ]
    assert {e.minted for e in issued} == {NOW}
    assert {e.verification for e in issued} == {"unchecked"}

    latest = {
        e.name: _event(e.name, age=dt.timedelta(0), mode="issued") for e in issued
    }
    assert [d.name for d in sweep.manual_due(MANUAL, latest, "prd", now=NOW)] == [
        "DEEJAYTOOLS_CLERK_SECRET_KEY"
    ]


def test_a_secret_with_an_event_or_another_configs_is_not_issued() -> None:
    latest = {"BREVO_API_KEY": _manual_event("BREVO_API_KEY", age_days=400)}
    issued = sweep.issued_events(
        MANUAL,
        latest,
        "dev",
        {"BREVO_API_KEY", "DEEJAYTOOLS_CLERK_SECRET_KEY"},
        actor=ROTATOR,
        now=NOW,
    )
    assert [e.name for e in issued] == ["DEEJAYTOOLS_CLERK_SECRET_KEY"]


def test_a_run_records_a_newly_placed_secret_as_issued(posted: list) -> None:
    fake = FakeDoppler(
        {
            "DEEJAY_COG_API_KEY": "d",
            "WATCHER_COG_API_KEY": "w",
            "OPENAI_API_KEY": "placed by hand",
        }
    )
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", retired=NOW),
            _event("WATCHER_COG_API_KEY", retired=NOW),
        ]
    )

    steps = _run(fake, api, posted)

    records = [s[1] for s in steps if s[0] == "record"]
    assert [(r.name, r.mode) for r in records] == [("OPENAI_API_KEY", "issued")]
    assert fake.secrets["OPENAI_API_KEY"] == "placed by hand"


#: Two providers: clerk with a secret in both configs and one in prd, and
#: brevo with one. A machine key naming a provider is not grouped.
GROUPED = {
    "cadence_days": {"manual": 365, "machine-key": 90},
    "secrets": {
        "CLERK_SECRET_KEY": {
            "kind": "manual",
            "provider": "clerk",
            "tier": 1,
            "configs": ["prd", "dev"],
            "steps": "Clerk > API keys > Add new key",
            "revoke": "Clerk > delete the old key",
            "can": "full backend access",
        },
        "CLERK_WEBHOOK_SECRET": {
            "kind": "manual",
            "provider": "clerk",
            "tier": 2,
            "steps": "Clerk > Webhooks > Roll secret",
            "revoke": "rolling invalidates the old one",
        },
        "BREVO_API_KEY": {
            "kind": "manual",
            "provider": "brevo",
            "tier": 1,
            "steps": "Brevo > API keys > Generate",
            "revoke": "Brevo > delete the old key",
        },
        "CLERK_MACHINE_API_KEY": {
            "kind": "machine-key",
            "provider": "clerk",
            "tier": 1,
            "configs": ["prd", "dev"],
        },
    },
}

CLERK_MEMBERS = (
    ("CLERK_SECRET_KEY", "dev"),
    ("CLERK_SECRET_KEY", "prd"),
    ("CLERK_WEBHOOK_SECRET", "prd"),
)


def _grouped_latest(prd: dict[str, int], dev: dict[str, int] | None = None) -> dict:
    return {
        "prd": {n: _manual_event(n, age_days=a) for n, a in prd.items()},
        "dev": {n: _manual_event(n, age_days=a) for n, a in (dev or {}).items()},
    }


def test_one_due_secret_makes_its_provider_due_for_every_secret_in_both_configs() -> (
    None
):
    # Only the prd CLERK_SECRET_KEY is past its cadence; the rest are fresh.
    latest = _grouped_latest(
        {"CLERK_SECRET_KEY": 400, "CLERK_WEBHOOK_SECRET": 10, "BREVO_API_KEY": 10},
        {"CLERK_SECRET_KEY": 10},
    )
    (due,) = sweep.provider_due(GROUPED, latest, "prd", now=NOW)
    assert due.name == "clerk"
    assert sorted(due.members) == sorted(CLERK_MEMBERS)
    assert due.cycle == "after-2025-09-20"


def test_a_secret_never_rotated_in_dev_makes_the_provider_due_in_prd_too() -> None:
    latest = _grouped_latest(
        {"CLERK_SECRET_KEY": 10, "CLERK_WEBHOOK_SECRET": 10, "BREVO_API_KEY": 10}
    )
    (from_dev,) = sweep.provider_due(GROUPED, latest, "dev", now=NOW)
    assert from_dev.cycle == "never"
    assert sorted(from_dev.members) == sorted(CLERK_MEMBERS)
    # prd has no due secret of its own, so its sweep asks for nothing.
    assert sweep.provider_due(GROUPED, latest, "prd", now=NOW) == []


def test_both_configs_sweeps_ask_for_the_same_one_task_per_provider() -> None:
    latest = _grouped_latest(
        {"CLERK_SECRET_KEY": 400, "CLERK_WEBHOOK_SECRET": 10, "BREVO_API_KEY": 10},
        {"CLERK_SECRET_KEY": 500},
    )
    prd = sweep.provider_due(GROUPED, latest, "prd", now=NOW)
    dev = sweep.provider_due(GROUPED, latest, "dev", now=NOW)
    assert [d.name for d in prd] == [d.name for d in dev] == ["clerk"]
    keys = {sweep.provider_task_for(d, GROUPED).external_id for d in (*prd, *dev)}
    assert keys == {"secret-rotation.provider.clerk.after-2025-06-12"}


def test_each_provider_with_a_due_secret_gets_its_own_task() -> None:
    due = sweep.provider_due(GROUPED, {}, "prd", now=NOW)
    assert [d.name for d in due] == ["brevo", "clerk"]
    assert [d.members for d in due][0] == (("BREVO_API_KEY", "prd"),)


def test_only_manual_secrets_are_grouped() -> None:
    members = {
        m for d in sweep.provider_due(GROUPED, {}, "prd", now=NOW) for m in d.members
    }
    assert ("CLERK_MACHINE_API_KEY", "prd") not in members
    assert all(
        name != "CLERK_MACHINE_API_KEY"
        for name, _ in sum(entries.manual_by_provider(GROUPED).values(), [])
    )


def test_the_task_rotates_every_secret_of_the_provider_in_one_command() -> None:
    (due,) = [
        d for d in sweep.provider_due(GROUPED, {}, "prd", now=NOW) if d.name == "clerk"
    ]
    request = sweep.provider_task_for(due, GROUPED)
    assert request.source == "secret-rotation"
    assert request.external_id == "secret-rotation.provider.clerk.never"
    draft = request.draft
    assert draft.title == "Rotate clerk's manual secrets"
    assert draft.labels == ["person"]
    assert draft.effort == "S" and draft.done_when and draft.constraints
    body = draft.body or ""
    command = (
        "doppler run --project owner-session --config prd -- "
        "uv run scripts/rotate.py rotate --provider clerk --reason scheduled"
    )
    assert f"`{command}`" in body
    assert "--config dev" not in body
    for name, config in CLERK_MEMBERS:
        assert f"{name} in {config}" in (draft.done_when or "")
    for text in ("Clerk > API keys > Add new key", "Clerk > Webhooks > Roll secret"):
        assert text in body
    assert "Clerk > delete the old key" in body
    assert "CLERK_MACHINE_API_KEY" not in body
    assert "they are minted in clerk's console" in body


def test_the_task_asks_first_whether_the_provider_now_allows_better() -> None:
    (due,) = [
        d for d in sweep.provider_due(GROUPED, {}, "prd", now=NOW) if d.name == "clerk"
    ]
    body = sweep.provider_task_for(due, GROUPED).draft.body or ""
    first = body.index("First: check whether clerk now lets rotator-cog")
    assert "offers a CLI or API to mint them" in body
    assert "offers a way to check a new value" in body
    assert first < body.index("Then run from a rotator-cog checkout")


def test_a_provider_minted_by_rotate_py_is_not_sent_to_its_console() -> None:
    minted = {
        "cadence_days": GROUPED["cadence_days"],
        "secrets": {
            "TOKEN": {
                "kind": "manual",
                "provider": "doppler",
                "tier": 0,
                "mint": {
                    "doppler-service-token": {
                        "project": "p",
                        "config": "c",
                        "name": "n",
                    }
                },
                "steps": "rotate.py creates it with the Doppler CLI",
                "verify": "true",
            }
        },
    }
    (due,) = sweep.provider_due(minted, {}, "prd", now=NOW)
    body = sweep.provider_task_for(due, minted).draft.body or ""
    assert "rotate.py mints them with doppler's CLI or API" in body
    assert "minted in doppler's console" not in body
    assert (
        "First: check whether doppler now lets rotator-cog rotate these itself" in body
    )
    assert "a way to check a new value" not in body


def test_sweeps_ask_for_one_task_per_due_secret_with_a_stable_key(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every day's sweep asks under the same key, and the task manager makes
    one task per key, so a due secret has one task until it is rotated."""
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    events = [
        _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
    ]
    first, second = FakeApi(list(events)), FakeApi(list(events))
    _run(fake, first, posted)
    _run(fake, second, posted)
    assert [r.external_id for r in first.asked] == [
        "secret-rotation.provider.openai.never"
    ]
    assert [r.external_id for r in second.asked] == [r.external_id for r in first.asked]


def test_a_manual_secret_rotated_recently_asks_for_nothing(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _manual_event("OPENAI_API_KEY", age_days=30),
        ]
    )
    _run(fake, api, posted)
    assert api.asked == []


def test_with_tasks_off_a_due_secret_is_reported_not_asked_for(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(worker.SWEEP_TASKS_VAR, raising=False)
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        ]
    )
    _run(fake, api, posted)
    assert api.asked == []
    ((args, kwargs),) = posted
    assert "manual secret due, no task asked" in kwargs["text"]
    assert worker.SWEEP_TASKS_VAR in kwargs["text"]


class ConfigApi(FakeApi):
    """A record that differs by config, as the API's does."""

    def __init__(self, by_config: dict[str, Any]) -> None:
        super().__init__([])
        self.by_config = by_config

    def latest(self, config: str) -> list[RotationEvent]:
        found = self.by_config[config]
        if isinstance(found, Exception):
            raise found
        return found


GROUPED_INVENTORY = {
    **INVENTORY,
    "secrets": {
        "DEEJAY_COG_API_KEY": INVENTORY["secrets"]["DEEJAY_COG_API_KEY"],
        **GROUPED["secrets"],
    },
}


def _machine_events(config: str) -> list[RotationEvent]:
    return [
        _event(
            "DEEJAY_COG_API_KEY", config=config, age=dt.timedelta(days=5), retired=NOW
        )
    ]


def _manual_events(config: str, **ages: int) -> list[RotationEvent]:
    return [
        _manual_event(n, age_days=a).model_copy(update={"config": config})
        for n, a in ages.items()
    ]


def _sweep_config(
    config: str, api: ConfigApi, posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    _run(
        FakeDoppler({"DEEJAY_COG_API_KEY": "d"}),
        api,
        posted,
        config=config,
        inventory=GROUPED_INVENTORY,
    )


def test_the_prd_and_dev_sweeps_ask_for_one_task_for_a_provider_due_in_both(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh = {"BREVO_API_KEY": 10}
    by_config = {
        "prd": _machine_events("prd")
        + _manual_events(
            "prd", CLERK_SECRET_KEY=400, CLERK_WEBHOOK_SECRET=400, **fresh
        ),
        "dev": _machine_events("dev") + _manual_events("dev", CLERK_SECRET_KEY=420),
    }
    prd, dev = ConfigApi(by_config), ConfigApi(by_config)
    _sweep_config("prd", prd, posted, monkeypatch)
    _sweep_config("dev", dev, posted, monkeypatch)
    # One task for the provider, covering every one of its secrets in both
    # configs, however many of them are due and whichever sweep asks.
    assert [r.external_id for r in prd.asked] == [
        "secret-rotation.provider.clerk.after-2025-08-31"
    ]
    assert [r.external_id for r in dev.asked] == [r.external_id for r in prd.asked]
    body = prd.asked[0].draft.body or ""
    assert "CLERK_SECRET_KEY in prd, CLERK_SECRET_KEY in dev" in body
    assert "CLERK_WEBHOOK_SECRET in prd" in body


def test_a_secret_due_only_in_dev_brings_the_whole_provider_with_it(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    by_config = {
        "prd": _machine_events("prd")
        + _manual_events(
            "prd", CLERK_SECRET_KEY=10, CLERK_WEBHOOK_SECRET=10, BREVO_API_KEY=10
        ),
        "dev": _machine_events("dev") + _manual_events("dev", CLERK_SECRET_KEY=400),
    }
    prd, dev = ConfigApi(by_config), ConfigApi(by_config)
    _sweep_config("prd", prd, posted, monkeypatch)
    _sweep_config("dev", dev, posted, monkeypatch)
    assert prd.asked == []
    (request,) = dev.asked
    assert request.external_id == "secret-rotation.provider.clerk.after-2025-09-20"
    assert "CLERK_WEBHOOK_SECRET in prd" in (request.draft.body or "")


def test_a_sweep_that_cannot_read_the_other_configs_record_asks_for_no_provider_task(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    by_config = {
        "prd": _machine_events("prd") + _manual_events("prd", CLERK_SECRET_KEY=400),
        "dev": RuntimeError("the API answered 503"),
    }
    api = ConfigApi(by_config)
    _sweep_config("prd", api, posted, monkeypatch)
    assert api.asked == []
    assert "rotation record not read" in posted[0][1]["text"]


def test_a_refused_task_request_is_reported_and_the_sweep_goes_on(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    fake = FakeDoppler(
        {"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w", "NEW_TOKEN": "x"}
    )
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        ]
    )

    def refuse(request: Any) -> None:
        raise RuntimeError("the API answered 503")

    api.request_task = refuse  # type: ignore[method-assign]
    _run(fake, api, posted)
    ((args, kwargs),) = posted
    assert "rotation task not asked for" in kwargs["text"]
    assert "NEW_TOKEN" in kwargs["text"]  # drift still reported after it


# -- a manual secret's rotation, sent to its task ---------------------------

#: The first line the task manager reads the rotation's time from.
ROTATED_LINE = re.compile(r"Rotated (\S+); verification (?:ok|failed|unchecked)")


@pytest.mark.parametrize("verification", ["ok", "unchecked"])
def test_an_update_names_the_secret_by_prefix_with_one_rotated_line(
    verification: str,
) -> None:
    event = _manual_event("BREVO_API_KEY", age_days=3, verification=verification)
    update = sweep.update_for(event, "prd")
    assert update.external_id == "secret-rotation.prd.BREVO_API_KEY."
    assert update.section == "Review"
    assert update.comment == (
        f"Rotated {event.minted.isoformat()}; verification {verification}"
    )
    match = ROTATED_LINE.fullmatch(update.comment)
    assert match and dt.datetime.fromisoformat(match.group(1)) == event.minted


def test_an_update_says_when_the_old_value_was_retired() -> None:
    event = _manual_event("BREVO_API_KEY", age_days=3, verification="ok")
    event = event.model_copy(update={"retired": event.minted + dt.timedelta(minutes=5)})
    update = sweep.update_for(event, "prd")
    first, second = update.comment.splitlines()
    assert ROTATED_LINE.fullmatch(first)
    assert second == f"Old value retired {event.retired.isoformat()}"


def test_a_failed_rotation_update_names_the_task_that_follows_it() -> None:
    event = _manual_event("BREVO_API_KEY", age_days=5, verification="failed")
    update = sweep.update_for(event, "dev")
    first, second = update.comment.splitlines()
    assert first == f"Rotated {event.minted.isoformat()}; verification failed"
    assert ROTATED_LINE.fullmatch(first)
    assert "secret-rotation.dev.BREVO_API_KEY.failed-2026-10-20" in second
    assert update.section == "Review"
    # The key named is the one the sweep asks for the failed rotation under.
    (due,) = [
        d
        for d in sweep.manual_due(MANUAL, {"BREVO_API_KEY": event}, "prd", now=NOW)
        if d.name == "BREVO_API_KEY"
    ]
    assert f".{due.cycle}" in second


def test_updates_are_for_the_configs_manual_secrets_with_a_new_rotation() -> None:
    latest = {
        n: _manual_event(n, age_days=2)
        for n in ("BREVO_API_KEY", "DEEJAYTOOLS_CLERK_SECRET_KEY", "TICK_SECRET")
    }
    prd = sweep.rotation_updates(MANUAL, latest, "prd", now=NOW)
    assert [(n, u.external_id) for n, u in prd] == [
        ("BREVO_API_KEY", "secret-rotation.prd.BREVO_API_KEY."),
        (
            "DEEJAYTOOLS_CLERK_SECRET_KEY",
            "secret-rotation.prd.DEEJAYTOOLS_CLERK_SECRET_KEY.",
        ),
    ]
    dev = sweep.rotation_updates(MANUAL, latest, "dev", now=NOW)
    assert [n for n, _ in dev] == ["DEEJAYTOOLS_CLERK_SECRET_KEY"]


def test_a_rotation_recorded_before_the_lookback_is_not_sent_again() -> None:
    old = _manual_event("BREVO_API_KEY", age_days=10)
    assert sweep.rotation_updates(MANUAL, {"BREVO_API_KEY": old}, "prd", now=NOW) == []
    edge = old.model_copy(update={"recorded_at": NOW - sweep.UPDATE_LOOKBACK})
    assert [
        n
        for n, _ in sweep.rotation_updates(
            MANUAL, {"BREVO_API_KEY": edge}, "prd", now=NOW
        )
    ] == ["BREVO_API_KEY"]


def test_an_old_rotation_written_again_is_sent_with_its_retirement() -> None:
    # Minted long ago, but its old value was retired (and the event written
    # again) yesterday: the task hears of the retirement.
    event = _manual_event("BREVO_API_KEY", age_days=10).model_copy(
        update={
            "retired": NOW - dt.timedelta(days=1),
            "recorded_at": NOW - dt.timedelta(days=1),
        }
    )
    ((name, update),) = sweep.rotation_updates(
        MANUAL, {"BREVO_API_KEY": event}, "prd", now=NOW
    )
    assert name == "BREVO_API_KEY"
    assert "Old value retired" in update.comment


def _together(prd: dict[str, int], dev: dict[str, int], **kw: Any) -> dict:
    return {
        cfg: {
            n: _manual_event(n, age_days=a, **kw).model_copy(update={"config": cfg})
            for n, a in ages.items()
        }
        for cfg, ages in (("prd", prd), ("dev", dev))
    }


CLERK_ALL = (
    {"CLERK_SECRET_KEY": 2, "CLERK_WEBHOOK_SECRET": 2},
    {"CLERK_SECRET_KEY": 2},
)


def test_a_provider_whose_secrets_were_all_rotated_together_updates_its_task() -> None:
    latest = _together(*CLERK_ALL, verification="ok")
    updates = dict(sweep.provider_updates(GROUPED, latest, "prd", now=NOW))
    assert list(updates) == ["clerk"]
    update = updates["clerk"]
    assert update.external_id == "secret-rotation.provider.clerk."
    assert update.section == "Review"
    first, *rest = update.comment.splitlines()
    minted = NOW - dt.timedelta(days=2)
    assert first == f"Rotated {minted.isoformat()}; verification ok"
    assert ROTATED_LINE.fullmatch(first)
    assert len(rest) == 3 and all(line.startswith("- ") for line in rest)
    assert any("CLERK_SECRET_KEY in dev" in line for line in rest)
    # Both configs' sweeps send the same update.
    assert dict(sweep.provider_updates(GROUPED, latest, "dev", now=NOW))["clerk"] == (
        update
    )


def test_a_provider_update_waits_until_every_secret_is_rotated() -> None:
    prd, dev = CLERK_ALL
    latest = _together({"CLERK_SECRET_KEY": 2}, dev, verification="ok")
    assert sweep.provider_updates(GROUPED, latest, "prd", now=NOW) == []
    # One rotated on its own, long before the others, is not a rotation together.
    latest = _together({**prd, "CLERK_WEBHOOK_SECRET": 30}, dev)
    assert sweep.provider_updates(GROUPED, latest, "prd", now=NOW) == []


def test_a_provider_update_is_not_sent_again_after_the_lookback() -> None:
    latest = _together(
        {"CLERK_SECRET_KEY": 10, "CLERK_WEBHOOK_SECRET": 10}, {"CLERK_SECRET_KEY": 10}
    )
    assert sweep.provider_updates(GROUPED, latest, "prd", now=NOW) == []


def test_a_provider_update_says_when_every_old_value_was_retired() -> None:
    latest = _together(*CLERK_ALL, verification="ok")
    for events in latest.values():
        for name, event in list(events.items()):
            events[name] = event.model_copy(
                update={"retired": event.minted + dt.timedelta(minutes=5)}
            )
    (_, update) = sweep.provider_updates(GROUPED, latest, "prd", now=NOW)[0]
    assert update.comment.splitlines()[1].startswith("Old value retired ")


def test_a_failed_provider_rotation_names_the_task_that_follows_it() -> None:
    latest = _together(*CLERK_ALL, verification="ok")
    latest["prd"]["CLERK_WEBHOOK_SECRET"] = _manual_event(
        "CLERK_WEBHOOK_SECRET", age_days=2, verification="failed"
    )
    ((_, update),) = sweep.provider_updates(GROUPED, latest, "prd", now=NOW)
    first, second, *_ = update.comment.splitlines()
    assert first.endswith("verification failed")
    day = (NOW - dt.timedelta(days=2)).date().isoformat()
    assert f"secret-rotation.provider.clerk.failed-{day}" in second
    # That is the key the sweep asks under for the failed secret.
    (due,) = [
        d
        for d in sweep.provider_due(GROUPED, latest, "prd", now=NOW)
        if d.name == "clerk"
    ]
    assert due.cycle == f"failed-{day}"


def _rotated_manual_api(**manual_ages: int) -> FakeApi:
    return FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            *(_manual_event(n, age_days=a) for n, a in manual_ages.items()),
        ]
    )


ROTATED_INVENTORY = {
    **INVENTORY,
    "secrets": {**INVENTORY["secrets"], "BREVO_API_KEY": {"kind": "manual"}},
}


def test_a_sweep_sends_only_new_rotations_and_reports_them_as_sent(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    api = _rotated_manual_api(OPENAI_API_KEY=30, BREVO_API_KEY=2)
    _run(fake, api, posted, inventory=ROTATED_INVENTORY)
    # OPENAI_API_KEY was rotated a month ago: its task has heard already.
    # Its own prefix, for an incident task, and its provider's, for the one
    # task of the provider's secrets.
    assert [u.external_id for u in api.updates] == [
        "secret-rotation.prd.BREVO_API_KEY.",
        "secret-rotation.provider.BREVO_API_KEY.",
    ]
    text = posted[0][1]["text"]
    assert "rotation update sent" in text
    assert "BREVO_API_KEY in prd" in text
    skipped = text.split("Skipped", 1)[1] if "Skipped" in text else ""
    assert "rotation" not in skipped


def test_a_sweep_with_no_new_rotations_sends_and_reports_no_updates(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    api = _rotated_manual_api(OPENAI_API_KEY=30, BREVO_API_KEY=20)
    _run(fake, api, posted, inventory=ROTATED_INVENTORY)
    assert api.updates == []
    text = posted[0][1]["text"] if posted else ""
    assert "rotation update sent" not in text
    assert "rotation update" not in text


def test_with_tasks_off_no_update_is_sent(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(worker.SWEEP_TASKS_VAR, raising=False)
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    api = _rotated_manual_api(OPENAI_API_KEY=30)
    _run(fake, api, posted)
    assert api.updates == []


@pytest.mark.parametrize("status", [403, 502])
def test_an_update_not_sent_is_reported_and_the_rest_go_on(
    posted: list, monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    fake = FakeDoppler(
        {"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w", "NEW_TOKEN": "x"}
    )
    api = _rotated_manual_api(OPENAI_API_KEY=1, BREVO_API_KEY=2)
    sent: list[Any] = []

    def refuse_brevo(request: Any) -> None:
        if ".BREVO_API_KEY." in request.external_id:
            raise RuntimeError(f"the API answered {status}")
        sent.append(request)

    api.update_task = refuse_brevo  # type: ignore[method-assign]
    _run(fake, api, posted, inventory=ROTATED_INVENTORY)
    assert [u.external_id for u in sent] == [
        "secret-rotation.prd.OPENAI_API_KEY.",
        "secret-rotation.provider.openai.",
    ]
    ((args, kwargs),) = posted
    assert "rotation update not sent" in kwargs["text"]
    assert "BREVO_API_KEY in prd" in kwargs["text"]
    assert str(status) in kwargs["text"]
    assert "NEW_TOKEN" in kwargs["text"]  # drift still reported after it


# -- the limit on manual-rotation tasks per run ----------------------------

#: Six manual secrets: two never rotated (tiers 2 and 0), one whose latest
#: rotation failed, and three past their cadence, two of them on the same
#: day in different tiers. One untiered.
CAPPED = {
    **INVENTORY,
    "secrets": {
        "DEEJAY_COG_API_KEY": INVENTORY["secrets"]["DEEJAY_COG_API_KEY"],
        "WATCHER_COG_API_KEY": INVENTORY["secrets"]["WATCHER_COG_API_KEY"],
        "A_NEVER_TIER2": {"kind": "manual", "tier": 2},
        "Z_NEVER_TIER0": {"kind": "manual", "tier": 0},
        "FAILED_RECENT": {"kind": "manual", "tier": 0},
        "OLD_TIER1": {"kind": "manual", "tier": 1},
        "OLDER_TIER1": {"kind": "manual", "tier": 1},
        "OLDER_UNTIERED": {"kind": "manual"},
    },
}


def _capped_api() -> FakeApi:
    return FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _manual_event("FAILED_RECENT", age_days=5, verification="failed"),
            _manual_event("OLD_TIER1", age_days=400),
            _manual_event("OLDER_TIER1", age_days=500),
            _manual_event("OLDER_UNTIERED", age_days=500),
        ]
    )


def _asked_names(api: FakeApi) -> list[str]:
    return [r.external_id.split(".")[2] for r in api.asked]


def test_due_secrets_come_most_overdue_then_lowest_tier_then_by_name() -> None:
    latest = {e.name: e for e in _capped_api().events_ if e.name in CAPPED["secrets"]}
    due = sweep.manual_due(CAPPED, latest, "prd", now=NOW)
    assert [d.name for d in sweep.most_overdue_first(due)] == [
        "Z_NEVER_TIER0",
        "A_NEVER_TIER2",
        "OLDER_TIER1",
        "OLDER_UNTIERED",
        "OLD_TIER1",
        "FAILED_RECENT",
    ]


def test_a_due_secret_carries_its_latest_rotation_and_tier() -> None:
    latest = {"OLD_TIER1": _manual_event("OLD_TIER1", age_days=400)}
    due = {d.name: d for d in sweep.manual_due(CAPPED, latest, "prd", now=NOW)}
    assert due["OLD_TIER1"].last == NOW - dt.timedelta(days=400)
    assert due["OLD_TIER1"].tier == 1
    assert due["A_NEVER_TIER2"].last is None
    assert due["OLDER_UNTIERED"].tier == 3


@pytest.mark.parametrize(
    ("raw", "limit"),
    [
        (None, 3),
        ("", 3),
        ("  ", 3),
        ("five", 3),
        ("0", 3),
        ("-2", 3),
        ("1.5", 3),
        ("1", 1),
        (" 5 ", 5),
    ],
)
def test_the_task_limit_defaults_to_three_unless_a_whole_number_of_at_least_one(
    raw: str | None, limit: int
) -> None:
    assert sweep.task_limit(raw) == limit
    assert sweep.TASK_LIMIT_DEFAULT == 3


def test_a_sweep_asks_for_at_most_the_limit_and_reports_the_rest(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    monkeypatch.delenv(worker.SWEEP_TASK_LIMIT_VAR, raising=False)
    api = _capped_api()
    _run(
        FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"}),
        api,
        posted,
        inventory=CAPPED,
    )
    assert _asked_names(api) == ["Z_NEVER_TIER0", "A_NEVER_TIER2", "OLDER_TIER1"]
    ((args, kwargs),) = posted
    text = kwargs["text"]
    assert "task not yet asked" in text
    assert "OLDER_UNTIERED, OLD_TIER1, FAILED_RECENT in prd" in text


def test_the_limit_comes_from_the_setting(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    monkeypatch.setenv(worker.SWEEP_TASK_LIMIT_VAR, "1")
    api = _capped_api()
    _run(
        FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"}),
        api,
        posted,
        inventory=CAPPED,
    )
    assert _asked_names(api) == ["Z_NEVER_TIER0"]


def test_with_fewer_due_than_the_limit_every_one_is_asked_and_none_held_back(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    monkeypatch.setenv(worker.SWEEP_TASK_LIMIT_VAR, "10")
    api = _capped_api()
    _run(
        FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"}),
        api,
        posted,
        inventory=CAPPED,
    )
    assert len(api.asked) == 6
    ((args, kwargs),) = posted
    assert "task not yet asked" not in kwargs["text"]


def test_a_second_run_with_nothing_rotated_asks_for_the_same_tasks(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    monkeypatch.delenv(worker.SWEEP_TASK_LIMIT_VAR, raising=False)
    first, second = _capped_api(), _capped_api()
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    _run(fake, first, posted, inventory=CAPPED)
    _run(fake, second, posted, inventory=CAPPED)
    assert [r.external_id for r in second.asked] == [r.external_id for r in first.asked]


def test_with_tasks_off_the_limit_holds_nothing_back_from_the_report(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(worker.SWEEP_TASKS_VAR, raising=False)
    monkeypatch.setenv(worker.SWEEP_TASK_LIMIT_VAR, "1")
    api = _capped_api()
    _run(
        FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"}),
        api,
        posted,
        inventory=CAPPED,
    )
    assert api.asked == []
    ((args, kwargs),) = posted
    text = kwargs["text"]
    assert "task not yet asked" not in text
    assert "6 manual secret due, no task asked" in text


# ── changes Doppler reported ─────────────────────────────────────────────

CHANGE_INVENTORY = {
    "secrets": {
        "DEEJAY_COG_API_KEY": {"kind": "machine-key"},
        "AWS_SECRET_ACCESS_KEY": {
            "kind": "aws-access-key",
            "id_var": "AWS_ACCESS_KEY_ID",
            "also": ["AWS_SECRET_ACCESS_KEY_MIRROR"],
        },
    }
}


def _change(
    name: str = "DEEJAY_COG_API_KEY",
    *,
    at: dt.datetime = NOW - dt.timedelta(hours=30),
    config: str = "prd",
    change: str = "updated",
) -> SecretChange:
    return SecretChange(
        name=name,
        config=config,  # type: ignore[arg-type]
        change=change,  # type: ignore[arg-type]
        changed_at=at,
        received_id="00000000-0000-4000-8000-0000000000aa",
    )


def _minted(name: str, at: dt.datetime) -> RotationEvent:
    return _event(name, age=NOW - at)


def test_the_sweep_judges_one_day_of_changes_a_day_old() -> None:
    since, until = sweep.change_window(NOW)
    assert until == NOW - dt.timedelta(hours=24)
    assert since == NOW - dt.timedelta(hours=48)


def test_a_change_with_its_rotation_is_explained() -> None:
    change = _change()
    events = [_minted("DEEJAY_COG_API_KEY", change.changed_at - dt.timedelta(hours=1))]
    assert sweep.unexplained([change], events, CHANGE_INVENTORY) == []


def test_a_change_just_before_its_rotation_is_minted_is_explained() -> None:
    """The two clocks differ: a few minutes either way still matches."""
    change = _change()
    events = [
        _minted("DEEJAY_COG_API_KEY", change.changed_at + dt.timedelta(minutes=3))
    ]
    assert sweep.unexplained([change], events, CHANGE_INVENTORY) == []


def test_a_change_long_after_its_last_rotation_is_not_explained() -> None:
    change = _change()
    events = [_minted("DEEJAY_COG_API_KEY", change.changed_at - dt.timedelta(hours=3))]
    assert sweep.unexplained([change], events, CHANGE_INVENTORY) == [change]


def test_a_rotation_of_another_secret_explains_nothing() -> None:
    change = _change()
    events = [_minted("AWS_SECRET_ACCESS_KEY", change.changed_at)]
    assert sweep.unexplained([change], events, CHANGE_INVENTORY) == [change]


def test_a_brand_new_secret_being_put_in_place_is_not_judged() -> None:
    """Its name was added days ago, empty or with a placeholder; setting its
    first real value is not a change to a value."""
    change = _change("AWS_SECRET_ACCESS_KEY")
    added = _change(
        "AWS_SECRET_ACCESS_KEY",
        change="added",
        at=change.changed_at - dt.timedelta(days=2),
    )
    assert sweep.unexplained([change], [], CHANGE_INVENTORY, history=[added]) == []


def test_a_secret_added_long_ago_is_judged_again() -> None:
    change = _change("AWS_SECRET_ACCESS_KEY")
    added = _change(
        "AWS_SECRET_ACCESS_KEY",
        change="added",
        at=change.changed_at - dt.timedelta(days=8),
    )
    assert sweep.unexplained([change], [], CHANGE_INVENTORY, history=[added]) == [
        change
    ]


@pytest.mark.parametrize(
    "name",
    [
        "DEEJAY_COG_API_KEY_PREVIOUS",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY_MIRROR",
    ],
)
def test_names_written_with_a_secret_are_explained_over_its_handover(
    name: str,
) -> None:
    """The previous slot is deleted days after the rotation; a key id and its
    copies move with the secret."""
    owner = (
        "DEEJAY_COG_API_KEY" if name.startswith("DEEJAY") else "AWS_SECRET_ACCESS_KEY"
    )
    change = _change(name, change="removed")
    events = [_minted(owner, change.changed_at - dt.timedelta(days=6))]
    assert sweep.unexplained([change], events, CHANGE_INVENTORY) == []
    stale = [_minted(owner, change.changed_at - dt.timedelta(days=9))]
    assert sweep.unexplained([change], stale, CHANGE_INVENTORY) == [change]


@pytest.mark.parametrize(
    "name",
    ["DEEJAY_COG_API_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY_MIRROR"],
)
def test_an_added_name_held_no_value_and_is_not_judged(name: str) -> None:
    """A secret created, or moved into a new vault, has no rotation to match."""
    change = _change(name, change="added")
    assert sweep.unexplained([change], [], CHANGE_INVENTORY) == []


def test_an_added_previous_slot_with_no_explanation_is_judged() -> None:
    """A previous slot is a second key the consumers accept."""
    change = _change("DEEJAY_COG_API_KEY_PREVIOUS", change="added")
    assert sweep.unexplained([change], [], CHANGE_INVENTORY) == [change]


def test_an_added_previous_slot_is_explained_by_its_secret_added_near_it() -> None:
    secret = _change("DEEJAY_COG_API_KEY", change="added")
    slot = _change(
        "DEEJAY_COG_API_KEY_PREVIOUS",
        change="added",
        at=secret.changed_at + dt.timedelta(minutes=4),
    )
    assert sweep.unexplained([secret, slot], [], CHANGE_INVENTORY) == []
    late = _change(
        "DEEJAY_COG_API_KEY_PREVIOUS",
        change="added",
        at=secret.changed_at + dt.timedelta(hours=3),
    )
    assert sweep.unexplained([secret, late], [], CHANGE_INVENTORY) == [late]


def test_an_added_previous_slot_is_explained_by_a_rotation_over_its_handover() -> None:
    slot = _change("DEEJAY_COG_API_KEY_PREVIOUS", change="added")
    events = [_minted("DEEJAY_COG_API_KEY", slot.changed_at - dt.timedelta(days=1))]
    assert sweep.unexplained([slot], events, CHANGE_INVENTORY) == []


def test_an_update_just_after_an_added_secret_is_it_being_put_in_place() -> None:
    added = _change("DEEJAY_COG_API_KEY", change="added")
    updated = _change(
        "DEEJAY_COG_API_KEY", at=added.changed_at + dt.timedelta(minutes=10)
    )
    assert sweep.unexplained([added, updated], [], CHANGE_INVENTORY) == []


def test_a_name_the_inventory_does_not_list_is_left_to_drift() -> None:
    assert sweep.unexplained([_change("SOME_SETTING")], [], CHANGE_INVENTORY) == []


def test_the_change_task_is_keyed_by_the_change_and_carries_no_value() -> None:
    change = _change(at=dt.datetime(2026, 10, 24, 8, 30, 15, tzinfo=dt.UTC))
    request = sweep.change_task_for(change, "dev")

    assert request.external_id == (
        "secret-rotation.dev.DEEJAY_COG_API_KEY.changed-20261024T083015Z"
    )
    assert request.draft.labels == ["person"]
    body = request.draft.body or ""
    assert "--reason recorded --config dev`" in body
    assert "revert it in Doppler" in body


def test_a_sweep_asks_for_a_task_per_unexplained_change(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(worker.SWEEP_TASKS_VAR, "true")
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    latest = [
        _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        _manual_event("OPENAI_API_KEY", age_days=30),
    ]
    explained = _change("WATCHER_COG_API_KEY")
    stray = _change("DEEJAY_COG_API_KEY")
    api = FakeApi(
        latest,
        reported=[explained, stray],
        all_events=[
            *latest,
            _minted(
                "WATCHER_COG_API_KEY", explained.changed_at - dt.timedelta(minutes=20)
            ),
        ],
    )

    _run(fake, api, posted)

    assert [r.external_id for r in api.asked] == [
        sweep.change_task_for(stray, "prd").external_id
    ]
    ((config, since, until),) = api.change_reads
    window_since, window_until = sweep.change_window(NOW)
    assert (config, since, until) == (
        "prd",
        window_since - sweep.NEW_SECRET_SETTLES,
        window_until,
    )
    ((args, kwargs),) = posted
    assert "changed outside a rotation" in kwargs["text"]
    assert "DEEJAY_COG_API_KEY in prd" in kwargs["text"]


def test_with_tasks_off_an_unexplained_change_is_only_reported(
    posted: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(worker.SWEEP_TASKS_VAR, raising=False)
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    latest = [
        _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
    ]
    api = FakeApi(latest, reported=[_change("DEEJAY_COG_API_KEY")])
    _run(fake, api, posted)
    assert api.asked == []
    ((args, kwargs),) = posted
    assert "changed outside a rotation" in kwargs["text"]


def test_changes_that_cannot_be_read_are_reported_and_the_sweep_goes_on(
    posted: list,
) -> None:
    fake = FakeDoppler(
        {"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w", "NEW_TOKEN": "x"}
    )
    api = FakeApi(
        [
            _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
            _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        ]
    )

    def unavailable(config: str, **kwargs: Any) -> list[Any]:
        raise RuntimeError("the API answered 404")

    api.changes = unavailable  # type: ignore[method-assign]
    _run(fake, api, posted)
    ((args, kwargs),) = posted
    assert "secret changes not read" in kwargs["text"]
    assert "NEW_TOKEN" in kwargs["text"]


# ── the report's sections ────────────────────────────────────────────────


def _rendered(kwargs: dict) -> str:
    """The report as it is posted: its text, then its counter sections."""
    reserved = {
        "text",
        "repo",
        "production_only",
        "source",
        "suggestion",
        "notable",
        "run_id",
        "version",
        "counter_labels",
        "counter_sections",
    }
    extras = {k: v for k, v in kwargs.items() if k not in reserved}
    return pipeline_status._merge_extras_into_text(
        kwargs["text"], extras, kwargs["counter_labels"], kwargs["counter_sections"]
    )


def test_retired_keys_are_listed_one_a_line_under_their_section(
    posted: list,
) -> None:
    fake = FakeDoppler(
        {"DEEJAY_COG_API_KEY": "new-d", "DEEJAY_COG_API_KEY_PREVIOUS": "old-d"}
    )
    api = FakeApi(
        [_event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=2))],
        last=NOW - dt.timedelta(days=2),
    )
    _run(fake, api, posted)
    ((_, kwargs),) = posted
    text = _rendered(kwargs)
    assert f"{worker.RETIRED}\n  - DEEJAY_COG_API_KEY in prd" in text
    assert "previous key:" not in text
    assert "old-d" not in text and "new-d" not in text


def test_a_forced_retirement_has_its_own_section(posted: list) -> None:
    fake = FakeDoppler(
        {"DEEJAY_COG_API_KEY": "new-d", "DEEJAY_COG_API_KEY_PREVIOUS": "old-d"}
    )
    api = FakeApi(
        [_event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=8))],
        last=NOW - dt.timedelta(hours=2),
    )
    _run(fake, api, posted)
    text = _rendered(posted[0][1])
    assert f"{worker.RETIRED_FORCED}\n  - DEEJAY_COG_API_KEY in prd" in text
    assert worker.RETIRED + "\n" not in text


def test_doppler_changes_all_explained_are_one_line(posted: list) -> None:
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    latest = [
        _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
    ]
    explained = _change("WATCHER_COG_API_KEY")
    api = FakeApi(
        latest,
        reported=[explained],
        all_events=[
            *latest,
            _minted(
                "WATCHER_COG_API_KEY", explained.changed_at - dt.timedelta(minutes=20)
            ),
        ],
    )
    _run(fake, api, posted)
    ((_, kwargs),) = posted
    text = _rendered(kwargs)
    assert "Doppler changes\n  1 in the last day, all explained by rotations" in text
    assert "changes=" not in text
    assert kwargs["changes"] == 1


def test_unexplained_doppler_changes_are_counted_and_named(posted: list) -> None:
    fake = FakeDoppler({"DEEJAY_COG_API_KEY": "d", "WATCHER_COG_API_KEY": "w"})
    latest = [
        _event("DEEJAY_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
        _event("WATCHER_COG_API_KEY", age=dt.timedelta(days=5), retired=NOW),
    ]
    api = FakeApi(
        latest, reported=[_change("DEEJAY_COG_API_KEY"), _change("WATCHER_COG_API_KEY")]
    )
    _run(fake, api, posted)
    text = _rendered(posted[0][1])
    assert "Doppler changes\n  2 in the last day\n" in text
    assert "  2 not explained by a rotation (named above)" in text
    assert "changed outside a rotation\n  DEEJAY_COG_API_KEY in prd" in text
