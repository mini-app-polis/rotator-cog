"""The daily sweep of one Doppler config: retire, rotate what is due, check drift.

Infra's schedule sends one ``rotation.sweep`` per config each day. A sweep
first records an **issued** event for each secret it looks after that has no
event yet and holds a value: a newly placed secret is not a rotation, but its
cadence starts there, so it is not reported as never rotated and overdue. A
secret held outside Doppler (``configs: []``) is issued when the sweep first
sees it. Then a sweep:

1. **Retires previous keys.** A routine rotation leaves the old key in
   NAME_PREVIOUS so callers can move over. The worker's own rotations are
   retired once nothing has used the old key for a day: in prd, from the
   API's audit trail (``GET /v1/secrets/key-use``); in dev, a day after the
   rotation, since the rotator holds no key for the development API. At
   seven days a key still in use is retired anyway, and the run reports
   which machine was still on it. Retiring empties the previous slots in
   Doppler (ADR-0005), redeploys the API once Railway shows them gone, and records
   ``retired`` on each rotation event. With a daily sweep, a key is retired
   24 to 48 hours after its last use.
2. **Rotates one due key**, the most overdue, inline, and only on a day that
   retired nothing, so a run fits the function's timeout; a backlog clears a
   key a day per config. A key whose services are not ready for it (one not
   in the config's Railway environment, a variable not referenced, or a
   machine key the config's API does not yet authenticate with the key it
   holds) is reported and passed over for the next most overdue. A key is due once its cadence has passed since its
   latest rotation, or when it has never been rotated. A key whose previous
   key is still live is not rotated again: a second handover would cut its
   callers off. A latest rotation that failed is reported, not retried: it
   needs a person.
3. **Asks for a task per provider with a manual secret due.** A manual
   secret needs a person (to mint it in a provider's console, or to run
   rotate.py, which mints it with the provider's CLI or API under their own
   login), so it cannot be rotated here. When one is due
   (never rotated, past its cadence, or its last check failed) the sweep asks
   the task manager for one task for its provider, covering all of the
   provider's manual secrets in both configs, so a person signs in to the
   console once: a check of whether the provider now allows something
   better, the one ``rotate.py rotate --provider`` command, the steps and the
   revoke of each, never a value. Rotating a secret early is fine.
   The task's key names the provider and the rotation it follows, whichever
   config's sweep asks, so a daily sweep of either asks for the same task
   until the provider's secrets are rotated. A secret held outside Doppler
   (``configs: []``) belongs to prd. One run asks for at most the task limit
   (``ROTATOR_SWEEP_TASK_LIMIT``, default 3): the most overdue first (never
   rotated, then the oldest latest rotation), then the lowest tier, then by
   name. The rest are reported as due but not yet asked. Asking again for a
   task that exists creates nothing, so at most that many are open at once,
   and the next are asked for as those are rotated.

   Once all of a provider's secrets are rotated together, the provider's
   task is sent an update, under the key prefix
   ``secret-rotation.provider.<provider>.``, in the same form as below with
   a line for each secret.

   Each manual secret it looks after that has a latest rotation is also
   sent to its task as an update, every day: under the key prefix
   ``secret-rotation.<config>.<name>.`` (where an incident task for it is),
   to Review, with the comment
   ``Rotated <ISO timestamp>; verification <ok|failed|unchecked>``, then
   ``Old value retired <ISO timestamp>`` once the old value is recorded as
   gone and, for a failed rotation, a line naming the task that follows it.
   The task manager posts it as the task's handoff, and closes the task
   itself when the rotation verified ok and the old value is retired. The
   task manager acts only on an open task created before the rotation, so
   a repeat changes nothing; an update that is not sent is reported and
   sent again by the next sweep.
4. **Reports drift**: names in Doppler that look secret and have no
   inventory entry, and inventory entries the config should hold but does
   not, as ``scripts/rotate.py check`` does.
5. **Judges the secret changes Doppler reported** (its secrets.update
   webhook, read from ``GET /v1/secrets/changes``) once they are a day old,
   so each is judged once and a rotation recorded late still counts. A
   change to an inventory secret is explained by a rotation of it minted
   from two hours before the change to five minutes after; a change to its
   ``_PREVIOUS`` slot, or to a name written with it (its key id, its
   copies), by its rotation in the eight days before. A name *added* to a
   config held no value before, so its addition changes nothing in use: an
   added secret, key id or copy is never judged. An added ``_PREVIOUS``
   slot is a second key the secret's consumers accept, so it is judged,
   and is also explained by its secret being added within two hours of it
   (the two set up together, as when a secret is created or a vault is
   moved). A change nothing explains was made outside the rotation
   process: it is reported, and one task asks a person to record it with
   rotate.py or revert it. Names only; no value is ever read.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Protocol, TypeVar

from mini_app_polis.api import KaianoApiClient
from mini_app_polis.api.contract import (
    RotationEvent,
    RotationEventCreate,
    RotationRequest,
    SecretChange,
    TaskCreateRequest,
    TaskDraft,
    TaskUpdateRequest,
)

from . import doppler as doppler_mod
from . import entries

#: A previous key is retired once nothing has used it for this long.
QUIET_BEFORE_RETIRING = timedelta(hours=24)
#: And retired anyway, with an alert, once its rotation is this old.
FORCE_RETIRE_AFTER = timedelta(days=7)

#: Doppler names that look like credentials. Settings that do not are not
#: drift: the inventory lists credentials only.
SECRETISH = (
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "DSN",
    "WEBHOOK",
    "CREDENTIALS",
    "DATABASE_URL",
    "HEALTHCHECKS_URL",
)

#: A change is judged once it is this old, so a rotation recorded after its
#: check and redeploy still explains it; the daily sweep reads one day of them.
CHANGE_JUDGED_AFTER = timedelta(hours=24)
CHANGE_READ_SPAN = timedelta(hours=24)
#: A rotation explains a change to its secret minted this long before it...
EXPLAINED_BEFORE = timedelta(hours=2)
#: ...or this long after (the two clocks are not the same clock).
EXPLAINED_AFTER = timedelta(minutes=5)
#: A rotation explains changes to its previous slot and the names written
#: with it over the whole handover: a previous key is retired within seven
#: days, then deleted.
HANDOVER_EXPLAINS = timedelta(days=8)
#: A secret's value set within this long after its name was added is the
#: secret being put in place — its first real value — not a change to one.
NEW_SECRET_SETTLES = timedelta(days=7)

#: Names Doppler adds to every config.
DOPPLER_OWN = frozenset({"DOPPLER_PROJECT", "DOPPLER_CONFIG", "DOPPLER_ENVIRONMENT"})

ROTATE = entries.ROTATE_COMMAND


class SweepApi(Protocol):
    """The API reads a sweep makes: the API, or a fake in a test."""

    def latest(self, config: str) -> list[RotationEvent]:
        """The newest rotation event per secret in ``config``."""
        ...

    def last_previous_use(self, machine: str) -> datetime | None:
        """When ``machine`` last proved itself with its previous key."""
        ...

    def request_task(self, request: TaskCreateRequest) -> None:
        """Ask the task manager for one task; asking again makes no second."""
        ...

    def update_task(self, request: TaskUpdateRequest) -> None:
        """Send the task manager an update to a task it created."""
        ...

    def events(self, config: str) -> list[RotationEvent]:
        """The rotation events in ``config``, newest minted first."""
        ...

    def changes(
        self, config: str, *, since: datetime, until: datetime
    ) -> list[SecretChange]:
        """The secret names Doppler reported changed in ``config``."""
        ...


class _Api:
    def __init__(self, machine_name: str) -> None:
        self._client = KaianoApiClient.from_env(machine_name)

    def latest(self, config: str) -> list[RotationEvent]:
        return self._client.list_rotation_events(config=config, latest=True)  # type: ignore[arg-type]

    def last_previous_use(self, machine: str) -> datetime | None:
        data = self._client.get("/v1/secrets/key-use", {"machine": machine})["data"]
        last = data.get("last_used")
        return datetime.fromisoformat(last) if last else None

    def request_task(self, request: TaskCreateRequest) -> None:
        self._client.request_task(request)

    def update_task(self, request: TaskUpdateRequest) -> None:
        self._client.post(
            "/v1/tasks/updates", request.model_dump(mode="json", exclude_unset=True)
        )

    def events(self, config: str) -> list[RotationEvent]:
        return self._client.list_rotation_events(config=config)  # type: ignore[arg-type]

    def changes(
        self, config: str, *, since: datetime, until: datetime
    ) -> list[SecretChange]:
        return self._client.list_secret_changes(
            config=config,  # type: ignore[arg-type]
            since=since,
            until=until,
        )


def api(machine_name: str) -> SweepApi:
    """The API a sweep reads, as ``machine_name``, with its own key."""
    return _Api(machine_name)


@dataclass(frozen=True)
class Retirement:
    """One previous key to retire, and why now."""

    event: RotationEvent
    machine: str
    forced: bool
    last_used: datetime | None


def retirements(
    events: Iterable[RotationEvent],
    config: str,
    *,
    actor: str,
    machine_of: Callable[[str], str],
    last_use: Callable[[str], datetime | None],
    now: datetime,
) -> list[Retirement]:
    """The worker's routine rotations whose previous key is ready to go."""
    found: list[Retirement] = []
    for event in events:
        if (
            event.actor != actor
            or event.mode != "routine"
            or event.verification != "ok"
            or event.retired is not None
        ):
            continue
        machine = machine_of(event.name)
        last = last_use(machine) if config == "prd" else None
        quiet_since = max(event.minted, last) if last else event.minted
        forced = now - event.minted >= FORCE_RETIRE_AFTER
        if forced or now - quiet_since >= QUIET_BEFORE_RETIRING:
            # Forced only when the key was in fact still in use.
            still_used = forced and now - quiet_since < QUIET_BEFORE_RETIRING
            found.append(Retirement(event, machine, still_used, last))
    return found


def due(
    names: Iterable[str],
    latest: Mapping[str, RotationEvent],
    cadence_days: Mapping[str, int],
    *,
    actor: str,
    now: datetime,
) -> tuple[list[str], list[str]]:
    """(Due names, most overdue first; names whose latest rotation failed).

    A latest rotation that is ``unchecked`` counts as rotated, as ``ok`` does.
    """
    ready: list[tuple[datetime, str]] = []
    failed: list[str] = []
    for name in names:
        last = latest.get(name)
        if last is None:
            ready.append((datetime.min.replace(tzinfo=now.tzinfo), name))
            continue
        if last.verification == "failed":
            failed.append(name)
            continue
        if last.actor == actor and last.mode == "routine" and last.retired is None:
            continue
        if now - last.minted >= timedelta(days=cadence_days[name]):
            ready.append((last.minted, name))
    return [name for _, name in sorted(ready)], sorted(failed)


@dataclass(frozen=True)
class ManualDue:
    """A manual secret that is due, and which rotation it follows."""

    name: str
    #: Names the rotation this one follows, so the task's key stays the same
    #: until the secret is rotated: ``never``, ``after-<date>`` or
    #: ``failed-<date>``.
    cycle: str
    why: str
    #: When its latest rotation was minted; None when it never was.
    last: datetime | None = None
    #: Its inventory tier; an entry that names none counts as the last tier.
    tier: int = 3


#: How many manual-rotation tasks one sweep asks for when the setting is
#: unset or not a whole number of at least 1.
TASK_LIMIT_DEFAULT = 3


def task_limit(raw: str | None) -> int:
    """How many manual-rotation tasks one sweep asks for, from the setting."""
    try:
        limit = int((raw or "").strip())
    except ValueError:
        return TASK_LIMIT_DEFAULT
    return limit if limit >= 1 else TASK_LIMIT_DEFAULT


_Due = TypeVar("_Due", "ManualDue", "ProviderDue")


def most_overdue_first(due: Iterable[_Due]) -> list[_Due]:
    """``due`` in the order the sweep asks for tasks.

    Never rotated first, then the oldest latest rotation, then the lowest
    tier, then by name.
    """

    def order(d: _Due) -> tuple[bool, float, int, str]:
        minted = d.last.timestamp() if d.last is not None else 0.0
        return (d.last is not None, minted, d.tier, d.name)

    return sorted(due, key=order)


def manual_due(
    inventory: Mapping[str, Any],
    latest: Mapping[str, RotationEvent],
    config: str,
    *,
    now: datetime,
) -> list[ManualDue]:
    """The manual secrets ``config``'s sweep should ask a person to rotate."""
    cadence = timedelta(days=int(inventory["cadence_days"]["manual"]))
    out: list[ManualDue] = []
    for name, entry in sorted(inventory["secrets"].items()):
        if entry.get("kind") != "manual" or not entries.held_in(entry, config):
            continue
        last = latest.get(name)
        tier = int(entry.get("tier", 3))
        if last is None:
            out.append(
                ManualDue(
                    name,
                    "never",
                    "It has never been recorded as rotated.",
                    tier=tier,
                )
            )
        elif last.verification == "failed":
            day = last.minted.date().isoformat()
            out.append(
                ManualDue(
                    name,
                    f"failed-{day}",
                    f"Its rotation of {day} was recorded as failed.",
                    last=last.minted,
                    tier=tier,
                )
            )
        elif now - last.minted >= cadence:
            day = last.minted.date().isoformat()
            out.append(
                ManualDue(
                    name,
                    f"after-{day}",
                    f"It was last rotated on {day}, and is due every "
                    f"{cadence.days} days.",
                    last=last.minted,
                    tier=tier,
                )
            )
    return out


@dataclass(frozen=True)
class ProviderDue:
    """A provider with a manual secret due: all its manual secrets rotate
    together, so a person signs in to its console once."""

    #: The provider, as the inventory names it.
    name: str
    #: Names the rotation this one follows: the most overdue due secret's.
    cycle: str
    why: str
    #: Every manual secret of the provider as (name, config), in both configs.
    members: tuple[tuple[str, str], ...]
    #: When the most overdue due secret was last rotated; None if never.
    last: datetime | None = None
    #: The lowest tier among the due secrets.
    tier: int = 3


def provider_key(provider: str) -> str:
    """The prefix of a provider's rotation tasks' keys, whichever config asks."""
    return f"secret-rotation.provider.{provider}."


def provider_due(
    inventory: Mapping[str, Any],
    latest_by_config: Mapping[str, Mapping[str, RotationEvent]],
    config: str,
    *,
    now: datetime,
) -> list[ProviderDue]:
    """The providers ``config``'s sweep should ask a person to rotate.

    A provider is due when any of its manual secrets is, in either config.
    The key is the same whichever config's sweep asks, so the two make one
    task. ``config``'s sweep asks for the providers it has a due secret for.
    """
    due_members: dict[tuple[str, str], ManualDue] = {}
    for cfg in entries.CONFIGS:
        for d in manual_due(inventory, latest_by_config.get(cfg, {}), cfg, now=now):
            due_members[(d.name, cfg)] = d
    out: list[ProviderDue] = []
    for provider, members in sorted(entries.manual_by_provider(inventory).items()):
        due = [due_members[m] for m in members if m in due_members]
        if not any(m in due_members and m[1] == config for m in members):
            continue
        lead = most_overdue_first(due)[0]
        out.append(
            ProviderDue(
                provider,
                lead.cycle,
                f"{lead.name}: {lead.why}",
                tuple(members),
                last=lead.last,
                tier=min(d.tier for d in due),
            )
        )
    return out


def provider_task_for(
    due: ProviderDue, inventory: Mapping[str, Any]
) -> TaskCreateRequest:
    """The task asking a person to rotate all of a provider's manual secrets
    in one rotate.py run: how, never a value."""
    command = f"{ROTATE} --provider {due.name} --reason scheduled"
    secrets = ", ".join(f"{n} in {c}" for n, c in due.members)
    names = list(dict.fromkeys(n for n, _ in due.members))
    minted = all(inventory["secrets"][n].get("mint") for n in names)
    how = (
        f"rotate.py mints them with {due.name}'s CLI or API under your own "
        "login, so no console is needed"
        if minted
        else f"they are minted in {due.name}'s console"
    )
    lines = [
        f"{due.why} rotator-cog cannot rotate them itself: {how}. They rotate "
        "together in one run.",
        "",
        f"First: check whether {due.name} now lets rotator-cog rotate these "
        "itself, or"
        + ("" if minted else " offers a CLI or API to mint them, or")
        + (
            ""
            if all(inventory["secrets"][n].get("verify") for n in names)
            else " offers a way to check a new value, or"
        )
        + " has changed what rotating them needs (docs/provider-assessment.md "
        "records what was checked). If it has, change the inventory and that "
        "document first.",
        "",
        f"Then run from a rotator-cog checkout: `{command}`",
        "It rotates every manual secret of the provider in both configs: it "
        "mints each one the inventory says it can, takes the rest at a hidden "
        "prompt, writes them where the inventory says, revokes or asks you to "
        "revoke the old values, and records the rotations. A value that "
        "arrives as a file goes in with `--value-file NAME=PATH`.",
        "",
        f"Secrets: {secrets}",
    ]
    for name in names:
        entry = inventory["secrets"][name]
        lines += [
            "",
            f"{name}",
            f"Steps: {entry.get('steps', 'see the provider console')}",
            f"Revoke: {entry.get('revoke', 'revoke the old value at the provider')}",
        ]
        if entry.get("can"):
            lines.append(f"What it can do: {entry['can']}")
    return TaskCreateRequest(
        source="secret-rotation",
        external_id=f"{provider_key(due.name)}{due.cycle}",
        draft=TaskDraft(
            title=f"Rotate {due.name}'s manual secrets",
            done_when=(
                f"`{command}` has recorded a rotation of {secrets}, and the "
                "old values are revoked."
            ),
            constraints=(
                "Values go in only at rotate.py's hidden prompt or with "
                "--value-file: never into a chat or a ticket."
            ),
            effort="S",
            body="\n".join(lines),
            labels=["person"],
        ),
    )


#: The column a rotated secret's task moves to.
ROTATED_SECTION = "Review"


def update_for(event: RotationEvent, config: str) -> TaskUpdateRequest:
    """The update telling a secret's task that ``event`` rotated it.

    The key is a prefix naming the secret, not one cycle: the task manager
    finds the secret's open task under it. The comment holds the rotation's
    time and verification, when the old value was retired (once it was),
    and, for a failed rotation, the key of the task that follows it; never a
    value. Together they answer the task's Done when: a rotation recorded,
    and the old value revoked.
    """
    prefix = f"secret-rotation.{config}.{event.name}."
    lines = [f"Rotated {event.minted.isoformat()}; verification {event.verification}"]
    if event.retired is not None:
        lines.append(f"Old value retired {event.retired.isoformat()}")
    if event.verification == "failed":
        day = event.minted.date().isoformat()
        lines.append(f"The rotation failed; {prefix}failed-{day} follows it.")
    return TaskUpdateRequest(
        external_id=prefix, comment="\n".join(lines), section=ROTATED_SECTION
    )


#: How far back a sweep looks for rotations to send to their tasks, by when
#: the API last recorded them. Sweeps run daily; three days means a rotation
#: still reaches its task when one or two sweeps in a row do not run. One
#: sent on more than one sweep is harmless: the task manager posts a comment
#: only once and never moves a task twice.
UPDATE_LOOKBACK = timedelta(days=3)


def rotation_updates(
    inventory: Mapping[str, Any],
    latest: Mapping[str, RotationEvent],
    config: str,
    *,
    now: datetime,
) -> list[tuple[str, TaskUpdateRequest]]:
    """(Name, update) for each manual secret ``config``'s sweep looks after
    whose latest rotation the API recorded within :data:`UPDATE_LOOKBACK` of
    ``now``, by name.

    ``recorded_at`` moves on whenever the event is written again, so the
    retirement of a rotation's old value, a day after it, is sent too. An
    older rotation has reached its task already and is not sent again.
    """
    since = now - UPDATE_LOOKBACK
    out: list[tuple[str, TaskUpdateRequest]] = []
    for name, entry in sorted(inventory["secrets"].items()):
        if entry.get("kind") != "manual" or not entries.held_in(entry, config):
            continue
        last = latest.get(name)
        if last is not None and last.recorded_at >= since:
            out.append((name, update_for(last, config)))
    return out


#: Secrets of one provider rotated in one run are minted within this long of
#: each other; a provider's task hears of them only then, not when one of
#: them was rotated on its own.
ROTATED_TOGETHER = timedelta(days=1)


def provider_updates(
    inventory: Mapping[str, Any],
    latest_by_config: Mapping[str, Mapping[str, RotationEvent]],
    config: str,
    *,
    now: datetime,
) -> list[tuple[str, TaskUpdateRequest]]:
    """(Provider, update) for each provider with a manual secret held in
    ``config`` whose secrets, in both configs, were all rotated together and
    the API recorded one of them within :data:`UPDATE_LOOKBACK` of ``now``.

    The key is the provider's prefix, so the task manager finds its open
    task. The first line carries the oldest rotation's time and the verdict
    over all of them; ``Old value retired`` appears once every old value is
    recorded as gone. A failed rotation names the task that follows it.
    """
    since = now - UPDATE_LOOKBACK
    out: list[tuple[str, TaskUpdateRequest]] = []
    for provider, members in sorted(entries.manual_by_provider(inventory).items()):
        if not any(cfg == config for _, cfg in members):
            continue
        events = [latest_by_config.get(cfg, {}).get(name) for name, cfg in members]
        if any(e is None for e in events):
            continue
        found: list[RotationEvent] = [e for e in events if e is not None]
        oldest = min(e.minted for e in found)
        if max(e.minted for e in found) - oldest > ROTATED_TOGETHER:
            continue
        if max(e.recorded_at for e in found) < since:
            continue
        verdicts = {e.verification for e in found}
        verdict = (
            "failed"
            if "failed" in verdicts
            else "unchecked"
            if "unchecked" in verdicts
            else "ok"
        )
        lines = [f"Rotated {oldest.isoformat()}; verification {verdict}"]
        if all(e.retired is not None for e in found):
            retired = max(e.retired for e in found if e.retired is not None)
            lines.append(f"Old value retired {retired.isoformat()}")
        if verdict == "failed":
            day = min(e.minted for e in found if e.verification == "failed").date()
            lines.append(
                f"The rotation failed; {provider_key(provider)}failed-{day.isoformat()}"
                " follows it."
            )
        for (name, cfg), e in zip(members, found, strict=True):
            lines.append(
                f"- {name} in {cfg}: rotated {e.minted.isoformat()}; verification "
                f"{e.verification}; "
                + (
                    f"old value retired {e.retired.isoformat()}"
                    if e.retired is not None
                    else "old value not yet retired"
                )
            )
        out.append(
            (
                provider,
                TaskUpdateRequest(
                    external_id=provider_key(provider),
                    comment="\n".join(lines),
                    section=ROTATED_SECTION,
                ),
            )
        )
    return out


def switch_off_lines(entry: Mapping[str, Any]) -> list[str]:
    """How to switch the secret off while the provider is still being told:
    the entry's ``switch_off`` fields, or that none is recorded."""
    off = entry.get("switch_off")
    if not off:
        return [
            "Switch-off: none is recorded for this secret; rotate it now "
            "(the command below).",
            "",
        ]
    if off["how"] == "replace":
        return [
            f"It cannot be switched off, only replaced: {off['step']}",
            f"What stops until it is replaced: {off['stops']}",
            f"What limits the damage meanwhile: {off['limits']}",
            "",
        ]
    return [
        f"Switch it off now ({off['how']}): {off['step']}",
        f"What stops while it is off: {off['stops']}",
        f"What limits the damage meanwhile: {off['limits']}",
        "",
    ]


def incident_task_for(
    name: str,
    entry: Mapping[str, Any],
    config: str,
    incident_id: str,
    *,
    why: str,
    reason: str | None = None,
) -> TaskCreateRequest:
    """The task asking a person to invalidate ``name`` in ``config`` for an
    incident: how, never a value.

    ``why`` says why a person does it (the worker does not rotate its kind,
    or the worker's job for it failed). ``reason`` is given for an incident
    that reported this secret: the task then says it was reported and why,
    and how to switch it off first. The task's key ends in the incident id,
    so asking again for the same incident makes no second task, and an
    incident task and an ordinary cycle task for the secret can both be
    open: one rotation closes both.
    """
    command = entries.compromised_command(name, config, f"incident-{incident_id}")
    if reason is None:
        lines = [f"Rotation incident {incident_id}: every secret is being invalidated."]
    else:
        lines = [
            f"{name} in {config} was reported compromised (incident "
            f"{incident_id}): {reason}",
            "",
            *switch_off_lines(entry),
        ]
    lines += [
        why,
        "",
        f"Run from a rotator-cog checkout: `{command}`",
        "It mints the new value or takes it at a hidden prompt, writes "
        "it where the inventory says, and records the rotation.",
        "",
        f"Steps: {entry.get('steps', 'see the provider console')}",
        f"Revoke: {entry.get('revoke', 'revoke the old value at the provider')}",
    ]
    if entry.get("can"):
        lines.append(f"What it can do: {entry['can']}")
    return TaskCreateRequest(
        source="secret-rotation",
        external_id=f"secret-rotation.{config}.{name}.{incident_id}",
        draft=TaskDraft(
            title=f"Incident: invalidate {name} in {config}",
            done_when=(
                f"A rotation of {name} in {config} is recorded after the "
                f"incident started, and the old value is revoked; or, for a "
                "secret that cannot be invalidated, the task says why."
            ),
            constraints=(
                "The new value goes in only at rotate.py's hidden prompt: "
                "never into a chat, a ticket or a file."
            ),
            effort="S",
            body="\n".join(lines),
            labels=["person"],
        ),
    )


def drift(
    names: set[str], inventory: Mapping[str, Any], config: str
) -> tuple[list[str], list[str]]:
    """(Secret-looking names with no inventory entry; entries not in Doppler)."""
    secrets: Mapping[str, Any] = inventory["secrets"]
    known = set(secrets)
    known |= {e["id_var"] for e in secrets.values() if e.get("id_var")}
    known |= {a for e in secrets.values() for a in e.get("also", [])}
    known |= {doppler_mod.previous_name(n) for n in secrets}
    unknown = sorted(
        n for n in names - known - DOPPLER_OWN if any(part in n for part in SECRETISH)
    )
    missing = sorted(
        n
        for n, e in secrets.items()
        if config in (e.get("configs") if e.get("configs") is not None else ["prd"])
        and n not in names
    )
    return unknown, missing


def change_window(now: datetime) -> tuple[datetime, datetime]:
    """(since, until) of the changes a sweep at ``now`` judges: one day of
    them, a day old."""
    until = now - CHANGE_JUDGED_AFTER
    return until - CHANGE_READ_SPAN, until


def owner_of(name: str, inventory: Mapping[str, Any]) -> tuple[str, bool] | None:
    """(Inventory secret ``name`` belongs to, whether it is the secret itself).

    None for a name the inventory does not list, which drift reports. A
    secret's ``_PREVIOUS`` slot, its key id variable and its copies belong to
    it but are not it.
    """
    secrets: Mapping[str, Any] = inventory["secrets"]
    if name in secrets:
        return name, True
    for secret, entry in secrets.items():
        if name == doppler_mod.previous_name(secret):
            return secret, False
        if name == entry.get("id_var") or name in entry.get("also", []):
            return secret, False
    return None


def unexplained(
    changes: Iterable[SecretChange],
    events: Iterable[RotationEvent],
    inventory: Mapping[str, Any],
    *,
    history: Iterable[SecretChange] = (),
) -> list[SecretChange]:
    """The changes to inventory names that no recorded rotation explains.

    ``changes`` are one config's. An added name held no value before, so
    only an added ``_PREVIOUS`` slot (a second accepted key) is judged, and
    its secret's own addition near it explains it as well as a rotation.
    A brand new secret is not judged either: a change to it within
    ``NEW_SECRET_SETTLES`` of its name being added is it being put in place.
    ``history`` is the config's earlier changes, read for those additions.
    """
    changes = list(changes)
    minted: dict[str, list[datetime]] = {}
    for event in events:
        minted.setdefault(event.name, []).append(event.minted)
    added: dict[str, list[datetime]] = {}
    for change in [*history, *changes]:
        if change.change == "added":
            added.setdefault(change.name, []).append(change.changed_at)
    out: list[SecretChange] = []
    for change in changes:
        owner = owner_of(change.name, inventory)
        if owner is None:
            continue
        secret, itself = owner
        previous_slot = change.name == doppler_mod.previous_name(secret)
        if change.change == "added":
            if not previous_slot:
                continue
            if any(
                abs(change.changed_at - at) <= EXPLAINED_BEFORE
                for at in added.get(secret, [])
            ):
                continue
        if itself and any(
            timedelta(0) <= change.changed_at - at <= NEW_SECRET_SETTLES
            for at in added.get(secret, [])
        ):
            continue
        before = EXPLAINED_BEFORE if itself else HANDOVER_EXPLAINS
        earliest = change.changed_at - before
        latest = change.changed_at + EXPLAINED_AFTER
        if not any(earliest <= m <= latest for m in minted.get(secret, [])):
            out.append(change)
    return out


def change_task_for(change: SecretChange, config: str) -> TaskCreateRequest:
    """The task asking a person to record or revert an unexplained change."""
    at = change.changed_at.strftime("%Y%m%dT%H%M%SZ")
    when = change.changed_at.strftime("%Y-%m-%d %H:%M UTC")
    record = f"{ROTATE} {change.name} --reason recorded"
    if config != "prd":
        record += f" --config {config}"
    lines = [
        f"Doppler reported {change.name} {change.change} in {config} at {when}, "
        "and no recorded rotation explains it: the value was changed outside "
        "the rotation process.",
        "",
        "If the change was meant, rotate the secret properly so it is "
        f"recorded: `{record}` from a rotator-cog checkout.",
        "If it was not, revert it in Doppler, then find out who changed it "
        "(Doppler's activity log).",
    ]
    return TaskCreateRequest(
        source="secret-rotation",
        external_id=f"secret-rotation.{config}.{change.name}.changed-{at}",
        draft=TaskDraft(
            title=f"Record or revert the change to {change.name} in {config}",
            done_when=(
                f"The change to {change.name} in {config} at {when} is either "
                "recorded as a rotation or reverted."
            ),
            constraints=(
                "A new value goes in only at rotate.py's hidden prompt: never "
                "into a chat, a ticket or a file."
            ),
            effort="S",
            body="\n".join(lines),
            labels=["person"],
        ),
    )


def retired_event(event: RotationEvent, at: datetime) -> RotationEventCreate:
    """The same event (same key), now with its old value retired."""
    fields = RotationEventCreate.model_fields
    kept = {k: v for k, v in event.model_dump().items() if k in fields}
    return RotationEventCreate(**{**kept, "retired": at})


def issued_events(
    inventory: Mapping[str, Any],
    latest: Mapping[str, RotationEvent],
    config: str,
    present: set[str],
    *,
    actor: str,
    now: datetime,
) -> list[RotationEventCreate]:
    """An ``issued`` event for each secret this config looks after that has
    no event yet and holds a value here (or is held outside Doppler)."""
    out: list[RotationEventCreate] = []
    for name, entry in sorted(inventory["secrets"].items()):
        if not isinstance(entry, dict) or name in latest:
            continue
        if not entries.held_in(entry, config):
            continue
        outside = entry.get("configs") == []
        if not outside and name not in present:
            continue
        out.append(
            RotationEventCreate(
                name=name,
                config=config,  # type: ignore[arg-type]
                kind=entry["kind"],
                mode="issued",
                actor=actor,
                minted=now,
                verification="unchecked",
            )
        )
    return out


def request_for(name: str, config: str) -> RotationRequest:
    """The routine rotation job a sweep runs for ``name`` in ``config``."""
    return RotationRequest(name=name, config=config, mode="routine")  # type: ignore[arg-type]
