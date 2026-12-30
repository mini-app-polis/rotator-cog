"""Inventory entries as one Doppler config sees them.

A handover keeps a key's outgoing value in NAME_PREVIOUS until it is
retired, so that slot belongs to the entry too.

An entry's ``redeploy`` lists the Railway services that read the secret at
boot. A list holds in every config the entry is held in. A mapping from
config to list says which services consume it in each config, for a
secret whose consumers are not deployed everywhere: a config the mapping
leaves out has no consumers there.

An AWS key's ``iam_user`` is one name, or a mapping from config to name for
a key that belongs to a different IAM user in each config.

Standard library only, so ``scripts/rotate.py`` can import it.
"""

from __future__ import annotations

import shlex
from collections.abc import Mapping
from typing import Any

#: The Doppler configs a secret can be held in.
CONFIGS = ("prd", "dev")

#: The slot the API also accepts a key from while callers move to the new one.
PREVIOUS_SUFFIX = "_PREVIOUS"

#: The kinds the worker rotates. The others are rotated with scripts/rotate.py:
#: a generated secret's check runs under the doppler CLI, which the function
#: does not have.
WORKER_KINDS = frozenset({"machine-key", "aws-access-key", "provider-api"})

#: The providers whose API the worker mints a provider-api secret through.
PROVIDERS = frozenset({"cloudflare-turnstile"})

#: The Railway service that accepts a machine's previous key.
ACCEPTING_SERVICE = "api-kaianolevine-com"

#: How a person runs rotate.py: it reads the owner API key from Doppler's
#: owner-session project, whichever config the secret being rotated is in.
ROTATE_COMMAND = (
    "doppler run --project owner-session --config prd -- "
    "uv run scripts/rotate.py rotate"
)

#: The secrets rotator-cog itself needs to rotate or report, each with why a
#: report cannot cover it: invalidating one at once would cut the rotator off
#: from what it needs to finish.
ROTATOR_OWN = {
    "ROTATOR_COG_API_KEY": (
        "rotator-cog records every rotation with it, so invalidating it at once "
        "would leave the rotator unable to record any"
    ),
    "OWNER_CONSOLE_API_KEY": ("this command presents it to the API to send the report"),
    "ROTATOR_RAILWAY_TOKEN_PRD": (
        "rotator-cog redeploys production services with it to finish a rotation"
    ),
    "ROTATOR_RAILWAY_TOKEN_DEV": (
        "rotator-cog redeploys development services with it to finish a rotation"
    ),
    "ROTATOR_CLOUDFLARE_TURNSTILE_TOKEN": (
        "rotator-cog mints the Turnstile secret with it"
    ),
}


#: Where each provider's switch-off is done, opened for the person. A provider
#: not listed has no page opened: the entry's step says where to go.
SWITCH_OFF_PAGES = {"brevo": "https://app.brevo.com/settings/keys/api"}

#: What a provider's answer to a switched-off value can make of it.
REFUSED, LIVE, NOT_CHECKED = "refused", "live", "not checked"

#: The only answers that prove a value is off.
REFUSING_STATUSES = frozenset({401, 403})


def classify_probe(returncode: int, status: int | None) -> str:
    """What a check of a switched-off value proved.

    ``live``: the check passed, so the value still works. ``refused``: the
    check failed and the provider's last answer was 401 or 403. Anything else
    (no answer, a timeout, 429, a 5xx, another status) proves nothing.
    """
    if returncode == 0:
        return LIVE
    if status in REFUSING_STATUSES:
        return REFUSED
    return NOT_CHECKED


def switch_off_refusal(
    name: str, entry: Mapping[str, Any], config: str, reason: str
) -> str | None:
    """Why ``name`` cannot be switched off, with the command that replaces it
    (giving ``reason``), or None when its entry says how it is switched off."""
    off = entry.get("switch_off")
    if off and off.get("how") != "replace":
        return None
    command = compromised_command(name, config, reason)
    return f"{name} can only be replaced, not switched off; rotate it: {command}"


class ReportRefused(ValueError):
    """A report that names something it cannot cover; nothing is sent."""


def compromised_command(name: str, config: str, reason: str) -> str:
    """The command that rotates ``name`` in ``config`` compromised, at once."""
    command = f"{ROTATE_COMMAND} {name} --compromised --reason {shlex.quote(reason)}"
    if config != "prd":
        command += f" --config {config}"
    return command


def worker_refusal(entry: Mapping[str, Any], config: str) -> str | None:
    """Why the worker would not rotate ``entry`` in ``config``, or None when it
    would accept a job for it."""
    kind = entry.get("kind")
    if kind not in WORKER_KINDS:
        return f"kind {kind} is not rotated by the worker"
    if config not in entry.get("configs", ["prd"]):
        return f"not held in {config}"
    if entry.get("steps"):
        return "needs a manual step: rotate it with rotate.py"
    redeploy = redeploy_for(entry, config)
    if kind == "machine-key" and ACCEPTING_SERVICE not in redeploy:
        return f"{ACCEPTING_SERVICE} is not in its redeploy list"
    if kind == "aws-access-key" and not (
        iam_user_for(entry, config) and entry.get("id_var")
    ):
        return "an AWS key entry needs iam_user and id_var"
    if kind == "provider-api" and entry.get("provider") not in PROVIDERS:
        return f"provider {entry.get('provider')} is not one the worker mints through"
    return None


def previous_name(name: str) -> str:
    """The slot that holds ``name``'s outgoing value during a handover."""
    return f"{name}{PREVIOUS_SUFFIX}"


def redeploy_for(entry: Mapping[str, Any], config: str) -> list[str]:
    """The services that consume ``entry``'s secret in ``config``."""
    services = entry.get("redeploy") or []
    if isinstance(services, Mapping):
        return list(services.get(config) or [])
    return list(services)


def iam_user_for(entry: Mapping[str, Any], config: str) -> str | None:
    """The IAM user whose access key ``entry`` is in ``config``, or None when
    the entry names none for it."""
    user = entry.get("iam_user")
    if isinstance(user, Mapping):
        user = user.get(config)
    return str(user) if user else None


def held_in(entry: Mapping[str, Any], config: str) -> bool:
    """Whether ``entry`` is looked after under ``config``.

    An entry held outside Doppler (``configs: []``) is recorded under prd, so
    prd looks after it.
    """
    configs = entry.get("configs")
    if configs is None:
        return config == "prd"
    return config in configs or (not configs and config == "prd")


def provider_of(name: str, entry: Mapping[str, Any]) -> str:
    """The provider ``entry`` is minted at; an entry that names none is its own."""
    return str(entry.get("provider") or name)


def manual_by_provider(
    inventory: Mapping[str, Any],
) -> dict[str, list[tuple[str, str]]]:
    """Every manual secret by provider, as (name, config) for each config that
    looks after it, sorted. Only manual secrets are grouped."""
    found: dict[str, list[tuple[str, str]]] = {}
    for name, entry in sorted(inventory["secrets"].items()):
        if entry.get("kind") != "manual":
            continue
        for config in CONFIGS:
            if held_in(entry, config):
                found.setdefault(provider_of(name, entry), []).append((name, config))
    return found


def report_plan(
    inventory: Mapping[str, Any], names: list[str], config: str | None = None
) -> list[tuple[str, str]]:
    """(name, config) for each secret a report covers: ``config`` alone when
    given, else every config that holds it.

    Raises :class:`ReportRefused`, naming every problem, for a name not in the
    inventory, one not held in ``config`` and one the rotator itself needs.
    """
    secrets: Mapping[str, Any] = inventory["secrets"]
    plan: list[tuple[str, str]] = []
    problems: list[str] = []
    for name in dict.fromkeys(names):
        entry = secrets.get(name)
        if entry is None:
            problems.append(f"{name} is not in the inventory")
        elif name in ROTATOR_OWN:
            problems.append(f"{name} cannot be reported: {ROTATOR_OWN[name]}")
        else:
            held = [c for c in CONFIGS if held_in(entry, c)]
            if config is not None and config not in held:
                problems.append(f"{name} is not held in {config}")
            else:
                plan.extend((name, c) for c in ([config] if config else held))
    if problems:
        raise ReportRefused("; ".join(problems))
    return plan


def for_config(entry: Mapping[str, Any], config: str) -> dict[str, Any]:
    """A copy of ``entry`` whose ``redeploy`` is the list for ``config``, and
    whose ``iam_user``, when it names one, is the user for ``config``."""
    seen = {**entry, "redeploy": redeploy_for(entry, config)}
    if "iam_user" in entry:
        seen["iam_user"] = iam_user_for(entry, config)
    return seen
