#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["miniapppolis-common-utils>=9.35.0,<10", "pyyaml>=6"]
# ///
"""Rotate the fleet's secrets and record that it happened.

    uv run scripts/rotate.py list [--due] [--tier N]
    uv run scripts/rotate.py check [--config prd]
    uv run scripts/rotate.py rotate NAME [NAME ...] --reason TEXT [--compromised] [--config prd] [--dry-run]
    uv run scripts/rotate.py rotate --tier 1 --kind machine-key --reason TEXT ...
    uv run scripts/rotate.py rotate NAME --value-file PATH --reason TEXT [--config prd]
    uv run scripts/rotate.py rotate --provider PROVIDER --reason TEXT [--value-file NAME=PATH ...]
    uv run scripts/rotate.py report NAME [NAME ...] --reason TEXT [--config prd|dev]

    uv run scripts/rotate.py switch-off NAME [--config prd|dev]

`switch-off` stops a reported secret working at its provider before it is
replaced, then proves it: the person does the step, and the value is tried
against the provider. Only a 401 or 403 is recorded as off.

`report` tells the API these secrets leaked, in every config that holds them
unless one is given: the worker rotates the ones it can at once, and one task
with the exact steps comes for each other. It prints which, and the command to
run without waiting. Never give it a value, only why it leaked.

secrets/inventory.yaml says what each secret is and how to rotate it. The
API keeps the record: one event per rotation, written here through
POST /v1/secrets/rotation-events as the machine owner-console, with
OWNER_CONSOLE_API_KEY. Neither ever holds a value. The key is read from the
environment, so the script runs under the owner's own Doppler login:

    doppler run --project owner-session --config prd -- uv run scripts/rotate.py ...

Values never pass through stdout or an argument list: a minted value goes
to Doppler on stdin, a pasted value is read with getpass, and verify
commands run under `doppler run`, so the value reaches them as an
environment variable. A value the provider hands over as a file and that
spans lines (a GitHub App's private key, a PEM) cannot be pasted at a
one-line prompt, so --value-file reads it from the file the provider gave,
for one manual secret (or NAME=PATH for each of several, with --provider);
delete the file once it is stored.

--provider rotates every manual secret of one provider, in both configs, in
one run, so a person signs in to the provider's console once.

A manual secret whose entry has ``mint`` is minted here instead, with the
provider's CLI or API under the owner's own login (rotator_cog.minting):
the new value goes straight to where it is held, and the old one is revoked
here too, picked from the provider's list. An entry held outside Doppler
names its Parameter Store ``parameter`` or its ``doppler`` project/config
outside the vault, and the value is put there.

After the values are stored, the services the entries list are redeployed
on Railway, once Railway shows the new values, as the worker does, with the
rotator's project token for the config (read from Doppler rotator-cog/prd
with the owner's login); the run waits for the deployments before it
verifies. A redeploy that fails is printed, and the run waits for a person
to redeploy by hand.

Routine rotation keeps the old credential alive until the new one verifies.
--compromised kills the old one as soon as the new one is stored, whether
or not anything has picked it up yet: an outage is the price, and overlap is
what an attacker wants.

Doppler is the only place a value is written. Everything that reads one,
GitHub Actions included, holds a reference to it that Doppler's syncs keep
current.

Needs on PATH: doppler (logged in), and as the secrets require them aws
(profile from AWS_PROFILE, default miniapppolis) and curl.
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import os
import secrets as pysecrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path

import yaml
from mini_app_polis.api import KaianoApiClient, KaianoApiError
from mini_app_polis.api.contract import (
    ReportedEntry,
    RotationEventCreate,
    RotationIncidentAccepted,
    RotationIncidentRequest,
    RotationIncidentSwitchedOff,
)
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "secrets" / "inventory.yaml"

# The repository's own package, standard library only: the events it
# writes, and entries resolved per config.
sys.path.insert(0, str(ROOT / "src"))
from rotator_cog import entries, events, minting  # noqa: E402
from rotator_cog import railway as railway_mod  # noqa: E402

AWS_PROFILE = os.environ.get("AWS_PROFILE", "miniapppolis")

#: The Railway environment each config deploys to, and the rotator's project
#: token for it, read from Doppler with the owner's own login.
RAILWAY_ENVIRONMENTS = {"prd": "production", "dev": "development"}
RAILWAY_TOKEN_PROJECT = ("rotator-cog", "prd")
RAILWAY_TOKEN_NAMES = {
    "prd": "ROTATOR_RAILWAY_TOKEN_PRD",
    "dev": "ROTATOR_RAILWAY_TOKEN_DEV",
}
#: How long Railway may take to show the new values, then to deploy.
SYNC_TIMEOUT_SECONDS = 120.0
DEPLOY_TIMEOUT_SECONDS = 240.0
USER_AGENT = "mini-app-polis-rotate/1"  # Cloudflare blocks default library UAs
DOPPLER_API = "https://api.doppler.com"


# --------------------------------------------------------------------------
# Inventory
# --------------------------------------------------------------------------


def load_inventory() -> dict:
    return yaml.safe_load(INVENTORY.read_text())


def entry(inv: dict, name: str, config: str = "prd") -> dict:
    """``name``'s inventory entry, its redeploy list resolved for ``config``."""
    try:
        e = entries.for_config(inv["secrets"][name], config)
    except KeyError:
        sys.exit(f"{name} is not in {INVENTORY.relative_to(ROOT)}; add it first")
    e.setdefault("configs", ["prd"])
    return e


#: The variable holding the key rotate.py presents to the API.
OWNER_KEY_VAR = "OWNER_CONSOLE_API_KEY"
#: The API's largest page of rotation events.
PAGE = 500


class Record:
    """The rotation record, as the machine owner-console.

    Events go in and come out as the dicts ``events`` builds and reads.
    """

    def __init__(self, client: KaianoApiClient) -> None:
        self._client = client

    def record(self, event: dict) -> None:
        """Write one event, or update the one with the same key."""
        self._client.record_rotation_event(RotationEventCreate.model_validate(event))

    def report(self, request: RotationIncidentRequest) -> RotationIncidentAccepted:
        """Start an incident over the secrets the request reports."""
        return self._client.start_rotation_incident(request)

    def compromised(self) -> list:
        """Every reported secret not yet rotated, oldest report first."""
        return self._client.list_compromised()

    def switched_off(self, incident_id: str, name: str, config: str, check: str):
        """Record a reported secret as switched off at its provider."""
        self._client.mark_rotation_incident_switched_off(
            incident_id,
            RotationIncidentSwitchedOff(name=name, config=config, check=check),
        )

    def list(
        self, *, name: str | None = None, config=None, latest: bool = False
    ) -> list[dict]:
        """Every matching event, newest minted first, across pages."""
        out: list[dict] = []
        while True:
            page = self._client.list_rotation_events(
                name=name,
                config=config,
                latest=latest or None,
                limit=PAGE,
                offset=len(out),
            )
            out.extend(e.model_dump(mode="json") for e in page)
            if len(page) < PAGE:
                return out


def owner_key() -> str:
    """OWNER_CONSOLE_API_KEY, taken out of the environment.

    Removed once read, so no command rotate.py runs inherits it.
    """
    key = os.environ.pop(OWNER_KEY_VAR, "").strip()
    if not key:
        sys.exit(
            f"{OWNER_KEY_VAR} is not set: run under "
            "`doppler run --project owner-session --config prd --`"
        )
    return key


_record: list[Record] = []


def record_api_for(args) -> Record:
    """The rotation record, one client for the whole run."""
    if not _record:
        _record.append(
            Record(
                KaianoApiClient(
                    base_url=args.api, api_key=owner_key(), user_agent=USER_AGENT
                )
            )
        )
    return _record[0]


def actor() -> str:
    return run(
        ["git", "-C", str(ROOT), "config", "user.email"]
    ).strip() or os.environ.get("USER", "")


# --------------------------------------------------------------------------
# Tools
# --------------------------------------------------------------------------


def run(cmd: list[str], *, stdin: str | None = None, capture: bool = True) -> str:
    p = subprocess.run(cmd, input=stdin, text=True, capture_output=capture, check=False)
    if p.returncode != 0:
        # Never echo stdin; stderr from these tools does not contain it.
        raise SystemExit(f"failed: {' '.join(cmd)}\n{(p.stderr or '').strip()}")
    return p.stdout if capture else ""


def doppler_set(project: str, config: str, name: str, value: str) -> None:
    run(
        [
            "doppler",
            "secrets",
            "set",
            name,
            "--project",
            project,
            "--config",
            config,
            "--silent",
        ],
        stdin=value,
    )


def doppler_get(project: str, config: str, name: str) -> str:
    """One value from Doppler, for a minter that needs the current one."""
    return run(
        [
            "doppler",
            "secrets",
            "get",
            name,
            "--project",
            project,
            "--config",
            config,
            "--plain",
        ]
    )


def doppler_names(project: str, config: str) -> set[str]:
    out = run(
        [
            "doppler",
            "secrets",
            "--project",
            project,
            "--config",
            config,
            "--only-names",
            "--json",
        ]
    )
    data = json.loads(out)
    names = set(data) if isinstance(data, (dict, list)) else set()
    return names - {"DOPPLER_PROJECT", "DOPPLER_CONFIG", "DOPPLER_ENVIRONMENT"}


def doppler_api(method: str, path: str, body: Mapping | None = None):
    """Doppler's API with the owner's own CLI login: for what the CLI has no
    command for. Errors name the request, never a body."""
    token = run(["doppler", "configure", "get", "token", "--plain"]).strip()
    request = urllib.request.Request(
        DOPPLER_API + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    del token
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"failed: Doppler API {method} {path}: {exc.code}") from None
    except urllib.error.URLError as exc:
        raise SystemExit(f"failed: Doppler API {method} {path}: {exc.reason}") from None
    return json.loads(raw) if raw.strip() else None


def ssm_put(name: str, value: str) -> None:
    """Put ``value`` in Parameter Store on stdin, never as an argument."""
    run(
        [
            "aws",
            "--profile",
            AWS_PROFILE,
            "ssm",
            "put-parameter",
            "--name",
            name,
            "--type",
            "SecureString",
            "--overwrite",
            "--value",
            "file:///dev/stdin",
        ],
        stdin=value,
    )


def revoke_old(minter: minting.Minter, keep: str) -> bool:
    """Revoke the old tokens the person picks; True once none is left to."""
    try:
        old = minter.others(keep)
    except minting.MintError as exc:
        print(f"   could not list the old tokens: {exc}")
        return False
    if not old:
        print("   no old token to revoke")
        return True
    picked = minting.choose(old, input, print, getattr(minter, "prefix", None))
    for slug in picked:
        minter.revoke(slug)
        print(f"   revoked {slug}")
    return bool(picked)


def railway_token(config: str) -> str:
    """The rotator's Railway project token for ``config``, from Doppler."""
    project, doppler_config = RAILWAY_TOKEN_PROJECT
    return run(
        [
            "doppler",
            "secrets",
            "get",
            RAILWAY_TOKEN_NAMES[config],
            "--project",
            project,
            "--config",
            doppler_config,
            "--plain",
        ]
    ).strip()


def railway_redeploy(
    config: str,
    services: Mapping[str, Mapping[str, str]],
    *,
    token_reader: Callable[[str], str] = railway_token,
    railway_factory: Callable[[str], railway_mod.Railway] = railway_mod.Railway,
) -> None:
    """Redeploy each service once Railway shows its new values, and wait.

    ``services`` maps each service to the digests (railway.digest) of the
    values just stored that it reads. Raises RailwayError, naming the
    service and never a value, when a service is missing, a value does not
    reach it in time, or a deployment fails or does not finish.
    """
    railway = railway_factory(token_reader(config))
    environment = railway.environment_name()
    if environment != RAILWAY_ENVIRONMENTS[config]:
        raise railway_mod.RailwayError(
            f"the {config} Railway token reaches {environment}, "
            f"not {RAILWAY_ENVIRONMENTS[config]}"
        )
    ids = railway.service_ids()
    unknown = sorted(set(services) - set(ids))
    if unknown:
        raise railway_mod.RailwayError(
            f"not in Railway {environment}: {', '.join(unknown)}"
        )
    for service, expected in services.items():
        if expected:
            railway.wait_for_variables(
                ids[service], dict(expected), timeout=SYNC_TIMEOUT_SECONDS
            )
    deployments = []
    for service in services:
        print(f"   redeploying {service}")
        deployments.append(railway.redeploy(ids[service]))
    railway.wait_for_deployments(deployments, timeout=DEPLOY_TIMEOUT_SECONDS)


def aws(*args: str) -> dict:
    return json.loads(
        run(["aws", "--profile", AWS_PROFILE, "--output", "json", *args]) or "{}"
    )


def verify(project: str, config: str, command: str) -> bool:
    p = subprocess.run(
        [
            "doppler",
            "run",
            "--project",
            project,
            "--config",
            config,
            "--",
            "sh",
            "-c",
            command,
        ],
        check=False,
    )
    return p.returncode == 0


#: Wraps curl so the provider's HTTP status of each call is appended to the
#: file named by SWITCH_OFF_STATUS, leaving the check's own output alone.
PROBE_PRELUDE = (
    "curl() { command curl --max-time 30 --write-out "
    '"%output{$SWITCH_OFF_STATUS}%{http_code}\\n" "$@"; }; '
)
PROBE_TIMEOUT_SECONDS = 90.0


def probe(project: str, config: str, command: str) -> tuple[int, int | None]:
    """Run an entry's check as ``verify`` does, and also return the provider's
    last HTTP status: (exit code, status). No status when the check made no
    curl call or got no answer; a check that outlives the timeout is a failure
    with no status. The value reaches it only as an environment variable."""
    with tempfile.TemporaryDirectory() as tmp:
        status_file = Path(tmp) / "status"
        try:
            p = subprocess.run(
                [
                    "doppler",
                    "run",
                    "--project",
                    project,
                    "--config",
                    config,
                    "--",
                    "sh",
                    "-c",
                    PROBE_PRELUDE + command,
                ],
                env={**os.environ, "SWITCH_OFF_STATUS": str(status_file)},
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=PROBE_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return 1, None
        lines = status_file.read_text().split() if status_file.exists() else []
    last = lines[-1] if lines else ""
    return p.returncode, int(last) if last.isdigit() and int(last) else None


def machine_name(var: str) -> str:
    return var.removesuffix("_API_KEY").lower().replace("_", "-")


def machine_verify(inv: dict, var: str, config: str) -> str:
    # From the inventory, not the environment: the check runs under the
    # secrets project, which holds no settings such as the API's URL.
    base = inv["api_base_url"] if config == "prd" else inv["api_base_url_dev"]
    return (
        f'curl -fsS -A {USER_AGENT} -H "Authorization: Bearer ${var}" '
        f'"{base}/v1/identity/whoami" | grep -q \'"{machine_name(var)}"\''
    )


def confirm(prompt: str) -> bool:
    return input(f"{prompt} [y/N] ").strip().lower() == "y"


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def cmd_list(args, inv) -> None:
    seen = events.last_minted(record_api_for(args).list(latest=True))
    today = dt.datetime.now(dt.UTC)
    reported = {(c.name, c.config): c for c in record_api_for(args).compromised()}
    rows = []
    for name in inv["secrets"]:
        e = entry(inv, name)
        if args.tier is not None and e["tier"] != args.tier:
            continue
        cadence = inv["cadence_days"].get(e["kind"])
        for cfg in e["configs"] or ["-"]:
            if e["configs"]:
                last = seen.get((name, cfg))
            else:
                # Held outside Doppler (by Railway, or placed by hand): any
                # config a rotation was recorded under counts.
                last = max(
                    (at for (n, _), at in seen.items() if n == name), default=None
                )
            if last:
                age = (today - dt.datetime.fromisoformat(last)).days
                due = cadence is not None and age >= cadence
            else:
                age, due = None, True
            if args.due and not due:
                continue
            leak = reported.get((name, "prd" if cfg == "-" else cfg))
            rows.append(
                (
                    leak is None,
                    e["tier"],
                    name,
                    cfg,
                    e["kind"],
                    last[:10] if last else "never",
                    "DUE" if due else f"{cadence - age}d",
                    switched_off_label(leak),
                )
            )
    # Reported and not yet rotated first, each with whether it is switched off.
    for r in sorted(rows):
        print(f"t{r[1]}  {r[2]:<38} {r[3]:<4} {r[4]:<15} {r[5]:<11} {r[6]}{r[7]}")


def switched_off_label(leak) -> str:
    """The list column for a reported secret: whether it is switched off."""
    if leak is None:
        return ""
    if leak.switched_off_at is None:
        return "  REPORTED, not switched off"
    return f"  REPORTED, switched off ({leak.switched_off_check})"


def cmd_switch_off(args, inv) -> int:
    """Switch a reported secret off at its provider, and prove it.

    Prints what stops and the exact step, opens the provider's page and waits
    for the person, then tries the value against the provider. Only a 401 or
    403, or the provider's own answer that it is off to the entry's
    ``refused`` command when its check gives no HTTP status, is recorded
    (``refused``); a value that still works records nothing and fails the
    command; no answer, a timeout, a 429 or a 5xx is not checked.
    An entry with no automatic check is recorded ``unchecked``, on the
    person's word. The value reaches the check only as an environment variable
    under ``doppler run``.
    """
    name, cfg = args.name, args.config
    api = record_api_for(args)
    leak = {(c.name, c.config): c for c in api.compromised()}.get((name, cfg))
    if leak is None:
        sys.exit(
            f"{name} in {cfg} is not reported, or is already rotated; "
            f"report it first: rotate.py report {name} --reason TEXT"
        )
    e = entry(inv, name, cfg)
    refusal_text = entries.switch_off_refusal(
        name, e, cfg, f"incident-{leak.incident_id}"
    )
    if refusal_text:
        sys.exit(refusal_text)
    off = e["switch_off"]
    print(f"{name} in {cfg}: switch it off ({off['how']})")
    print(f"  what stops working: {off['stops']}")
    print(f"  the step: {off['step']}")
    page = entries.SWITCH_OFF_PAGES.get(entries.provider_of(name, e))
    if page:
        print(f"  opening {page}")
        subprocess.run(["open", page], check=False)
    if not confirm("switched off at the provider?"):
        print("nothing recorded")
        return 1

    command = e.get("verify") or (
        machine_verify(inv, name, cfg) if e["kind"] == "machine-key" else None
    )
    if not command:
        api.switched_off(leak.incident_id, name, cfg, "unchecked")
        print(f"{name}: recorded switched off, not checked (no automatic check)")
        return 0

    code, status = probe(inv["doppler_project"], cfg, command)
    outcome = entries.classify_probe(code, status)
    answer = f"HTTP {status}"
    if outcome == entries.NOT_CHECKED and e.get("refused"):
        # The check gave no HTTP status: ask for the provider's own answer.
        code, _ = probe(inv["doppler_project"], cfg, e["refused"])
        if code == 0:
            outcome, answer = entries.REFUSED, "its own answer"
    if outcome == entries.REFUSED:
        api.switched_off(leak.incident_id, name, cfg, "refused")
        print(f"{name}: switched off; the provider refuses it ({answer})")
        return 0
    if outcome == entries.LIVE:
        print(f"{name}: STILL LIVE: the provider accepts the value; nothing recorded")
        return 1
    print(f"{name}: not checked: the provider gave no refusal; nothing recorded")
    limits = off["limits"].strip()
    if limits.lower().rstrip(".") == "nothing":
        print("  nothing limits the damage from our side")
    else:
        print(f"  what limits the damage from our side: {limits}")
    return 1


def cmd_check(args, inv) -> int:
    names = doppler_names(inv["doppler_project"], args.config)
    known = {n for n, e in inv["secrets"].items()}
    known |= {e["id_var"] for e in inv["secrets"].values() if e.get("id_var")}
    known |= {a for e in inv["secrets"].values() for a in e.get("also", [])}
    # A handover's outgoing value sits in NAME_PREVIOUS until it is retired.
    known |= {entries.previous_name(n) for n in inv["secrets"]}
    # Non-secret settings are fine to leave out; only report names that look secret.
    secretish = (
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
    missing = sorted(n for n in names - known if any(s in n for s in secretish))
    stale = sorted(
        n
        for n, e in inv["secrets"].items()
        # configs: [] means held outside Doppler, so it is never stale here.
        if args.config
        in (e.get("configs") if e.get("configs") is not None else ["prd"])
        and n not in names
    )
    for n in missing:
        print(f"not in inventory: {n}")
    for n in stale:
        print(f"in inventory, not in Doppler {args.config}: {n}")
    if not (missing or stale):
        print(f"inventory matches Doppler {args.config}")
    return 1 if missing else 0


def cmd_rotate(args, inv) -> int:
    named: dict[str, str] = {}
    bare: str | None = None
    for raw in args.value_file or []:
        head, sep, tail = raw.partition("=")
        if sep and head in inv["secrets"]:
            named[head] = tail
        elif bare is None:
            bare = raw
        else:
            sys.exit("--value-file without NAME= takes one secret only")
    if not args.provider:
        databases = [n for n in args.names if is_database(inv, n)]
        if databases and len(args.names) > 1:
            sys.exit(f"rotate {', '.join(databases)} on its own: it is a database")
        if databases:
            return run_pg_roles(args, inv, databases[0], ask=True)
        return rotate_config(args, inv, args.config, list(args.names), named, bare)

    if args.names or args.tier is not None or args.kind or args.railway_exposed:
        sys.exit("--provider takes no names, --tier, --kind or --railway-exposed")
    if bare is not None:
        sys.exit("with --provider, a value file is given as --value-file NAME=PATH")
    by_provider = entries.manual_by_provider(inv)
    members = by_provider.get(args.provider)
    if not members:
        sys.exit(
            f"no manual secrets for provider {args.provider}; providers: "
            f"{', '.join(sorted(by_provider))}"
        )
    for n in named:
        if n not in {m for m, _ in members}:
            sys.exit(f"{n} is not a manual secret of provider {args.provider}")
    # A Railway database is rotated by pg-roles' own flow, after the rest.
    databases = sorted({n for n, _ in members if is_database(inv, n)})
    plan = {
        cfg: [n for n, c in members if c == cfg and n not in databases]
        for cfg in entries.CONFIGS
        if any(c == cfg and n not in databases for n, c in members)
    }
    mode = "compromised" if args.compromised else "routine"
    print(f"{mode} rotation of every manual {args.provider} secret:")
    for cfg, names in plan.items():
        print(f"  {cfg}: {', '.join(names)}")
    for n in databases:
        print(f"  database: {n} (the superuser and every role behind its URLs)")
    if args.dry_run:
        for cfg, names in plan.items():
            rotate_config(
                args, inv, cfg, names, named, None, ask=False, provider_run=True
            )
        for n in databases:
            run_pg_roles(args, inv, n, ask=False)
        return 0
    if not confirm("go?"):
        return 1
    status = 0
    for cfg, names in plan.items():
        status |= rotate_config(
            args, inv, cfg, names, named, None, ask=False, provider_run=True
        )
    for n in databases:
        print(f"\n== {n}")
        status |= run_pg_roles(args, inv, n, ask=False)
    return status


def cmd_report(args, inv) -> int:
    """Report secrets compromised; say for each who rotates it and how to
    run it without waiting. Refuses, before anything is sent, a name the
    inventory does not hold in the config and one the rotator itself needs."""
    try:
        plan = entries.report_plan(inv, args.names, args.config)
    except entries.ReportRefused as exc:
        sys.exit(f"nothing was reported: {exc}")
    request = RotationIncidentRequest(
        mode="compromised",
        reported=[ReportedEntry(name=n, config=c) for n, c in plan],
        reason=args.reason,
    )
    accepted = record_api_for(args).report(request)
    incidents = {(a.name, a.config): a for a in accepted.reported or []}
    for name, config in plan:
        answer = incidents.get((name, config))
        incident_id = answer.incident_id if answer else accepted.incident_id
        if answer is not None and answer.already_reported:
            outcome = f"already reported (incident {incident_id}); nothing new is sent"
        elif entries.worker_refusal(inv["secrets"][name], config) is None:
            outcome = "rotated at once by the worker (a compromised job is queued)"
        else:
            outcome = "a task is coming with the exact steps"
        print(f"{name} in {config}: {outcome}")
        print(
            "  without waiting: "
            + entries.compromised_command(name, config, f"incident-{incident_id}")
        )
    return 0


def is_database(inv, name: str) -> bool:
    """Whether ``name`` is a Railway database, rotated by pg-roles' flow."""
    return bool(inv["secrets"].get(name, {}).get("railway_database"))


def run_pg_roles(args, inv, name: str, *, ask: bool) -> int:
    """pg-roles for ``name``, from a rotate run."""
    if getattr(args, "dry_run", False):
        print(f"{name}: would run pg-roles")
        return 0
    return cmd_pg_roles(
        argparse.Namespace(
            name=name,
            reason=args.reason,
            compromised=args.compromised,
            config="prd",
            api=args.api,
        ),
        inv,
        ask=ask,
    )


def store(project: str, cfg: str, n: str, e: Mapping, value: str, state: dict) -> None:
    """Put a new value where the entry says it is held."""
    if e["configs"]:
        doppler_set(project, cfg, n, value)
        state["digests"][n] = railway_mod.digest(value)
    elif e.get("parameter"):
        ssm_put(e["parameter"], value)
    else:
        doppler_set(*doppler_target(n, e), n, value)


def doppler_target(n: str, e: Mapping) -> tuple[str, str]:
    """The Doppler project and config an entry held outside the vault names,
    as ``project/config``. Anything else is refused before a value is written."""
    held, _, held_config = str(e["doppler"]).partition("/")
    if not held or not held_config or "/" in held_config:
        sys.exit(f"{n}: doppler must be project/config, not {e['doppler']!r}")
    return held, held_config


def holds_value(e: Mapping) -> bool:
    """Whether rotate.py writes the value itself (in the vault, Parameter
    Store or another Doppler config), rather than a person or the API."""
    return bool(e["configs"] or e.get("parameter") or e.get("doppler"))


def mint_or_take(
    args, inv, project: str, cfg: str, n: str, e: Mapping, files: Mapping, state: dict
) -> bool:
    """Get a manual secret's new value and store it; False when skipped.

    A `mint` entry is minted with the provider's CLI or API; if that fails,
    it falls back to the console steps. A `download` entry is picked up from
    ~/Downloads. A `reauth` entry is renewed through the API after the
    redeploy (see reauthorize). Anything else is pasted at a hidden prompt,
    or, held nowhere rotate.py writes, confirmed done.
    """
    if e.get("mint") and e["kind"] == "manual":
        minter = minting.for_entry(
            e,
            run,
            doppler_api,
            lambda: doppler_get(project, cfg, n),
            lambda name: doppler_get(project, cfg, name),
            http_json,
        )
        assert minter is not None
        try:
            new = minter.mint(dt.date.today())
        except minting.MintError as exc:
            print(f"   not minted: {exc}; mint it by hand instead")
        else:
            store(project, cfg, n, e, new.value, state)
            state.update(stored=True, minter=minter, new_slug=new.slug)
            del new
            print("   minted and stored")
            if args.compromised:
                print("   REVOKE NOW: the old token, from the provider's list")
                state["revoked"] = revoke_old(minter, state["new_slug"])
            return True
    if e.get("reauth"):
        # Renewed through the API once it runs with the new client secret.
        state["reauth"] = True
        return True
    # A provider-api secret is the worker's to rotate; by hand, it is minted
    # in the provider's console like a manual one.
    print(
        f"   mint: {e.get('console') or e.get('steps') or 'see the provider console'}"
    )
    if holds_value(e):
        if n in files:
            value = Path(files[n]).expanduser().read_text()
        elif e.get("download"):
            value = take_download(str(e["download"]))
        else:
            value = getpass.getpass(f"   paste new {n} (hidden, blank to skip): ")
        if not value.strip():
            print("   skipped")
            return False
        store(project, cfg, n, e, value, state)
        del value
        state["stored"] = True
    else:
        state["stored"] = confirm("   done?")
        if not state["stored"]:
            return False
    if args.compromised:
        print(
            f"   REVOKE NOW: {e.get('revoke', 'revoke the old value at the provider')}"
        )
        state["revoked"] = confirm("   old value revoked?")
    return True


#: Where a browser saves a file a provider hands over.
DOWNLOADS = Path.home() / "Downloads"
DOWNLOAD_TIMEOUT_SECONDS = 600.0


def take_download(pattern: str, *, since: float | None = None) -> str:
    """The contents of the next file matching ``pattern`` to land in
    ~/Downloads, which is then deleted. Waits up to ten minutes; a blank
    value (nothing stored) if none comes."""
    since = time.time() - 5 if since is None else since
    print(f"   waiting for a new {pattern} in {DOWNLOADS} ...")
    deadline = time.monotonic() + DOWNLOAD_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        fresh = [
            f
            for f in DOWNLOADS.glob(pattern)
            if f.is_file() and f.stat().st_mtime >= since
        ]
        if fresh:
            path = max(fresh, key=lambda f: f.stat().st_mtime)
            size = -1
            while size != path.stat().st_size:  # still being written
                size = path.stat().st_size
                time.sleep(0.5)
            value = path.read_text()
            path.unlink()
            print(f"   took {path.name} and deleted it")
            return value
        time.sleep(1)
    print("   no file came")
    return ""


REAUTH_TIMEOUT_SECONDS = 600.0


def reauthorize(e: Mapping) -> bool:
    """Renew a token through the API's sign-in link: open it and wait until
    the token's issue date changes in Doppler. True once it has."""
    spec = e["reauth"]
    held, held_config, name = str(spec["issued_at"]).split("/")
    before = doppler_get(held, held_config, name).strip()
    print(f"   opening {spec['url']}: approve the app as the owner")
    subprocess.run(["open", spec["url"]], check=False)
    deadline = time.monotonic() + REAUTH_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        time.sleep(3)
        if doppler_get(held, held_config, name).strip() != before:
            print("   renewed")
            return True
    print("   not renewed in time")
    return False


def http_json(method: str, url: str, headers: Mapping[str, str], body: Mapping | None):
    """A JSON request for a minter; errors name the request, never a body."""
    request = urllib.request.Request(
        url,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            **headers,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise minting.MintError(
            f"{method} {urllib.parse.urlsplit(url).netloc}: {exc.code}"
        ) from None
    except urllib.error.URLError as exc:
        raise minting.MintError(
            f"{method} {urllib.parse.urlsplit(url).netloc}: {exc.reason}"
        ) from None
    return json.loads(raw) if raw.strip() else None


def rotate_config(
    args,
    inv,
    cfg: str,
    names: list[str],
    named: Mapping[str, str],
    bare: str | None,
    *,
    ask: bool = True,
    provider_run: bool = False,
) -> int:
    """Rotate ``names`` (and what the selectors add) in Doppler ``cfg``.

    ``named`` maps a secret to the file its new value is read from; ``bare``
    is the file for the one secret selected, when it was not named.
    """
    project = inv["doppler_project"]
    if args.tier is not None or args.kind or args.railway_exposed:
        names += [
            n
            for n, e in inv["secrets"].items()
            if (args.tier is None or e["tier"] == args.tier)
            and (not args.kind or e["kind"] == args.kind)
            and (
                not args.railway_exposed
                or e.get("configs", ["prd"]) != []
                or e.get("railway")
            )
            and n not in names
            and (not e.get("configs", ["prd"]) or cfg in e.get("configs", ["prd"]))
        ]
    if not names:
        sys.exit("nothing selected")
    chosen = {n: entry(inv, n, cfg) for n in names}
    files = dict(named)
    if bare is not None:
        if len(chosen) != 1:
            sys.exit("--value-file takes exactly one manual or provider-api secret")
        files[next(iter(chosen))] = bare
    for n in files:
        if n in chosen and chosen[n].get("mint"):
            sys.exit(f"--value-file names {n}, which rotate.py mints itself")
        if n not in chosen and not provider_run:
            sys.exit(f"--value-file names {n}, which is not being rotated")
        if n in chosen and chosen[n]["kind"] not in ("manual", "provider-api"):
            sys.exit("--value-file takes only manual or provider-api secrets")
    for n, e in chosen.items():
        try:
            minting.for_entry(e, run, doppler_api)
        except minting.MintError as exc:
            sys.exit(f"{n}: {exc}")
        if (
            e.get("mint")
            and not e["configs"]
            and not (e.get("parameter") or e.get("doppler"))
        ):
            sys.exit(f"{n} is held outside the vault and names no parameter or doppler")
        if e["configs"] and cfg not in e["configs"]:
            sys.exit(f"{n} is not held in Doppler {cfg} (configs: {e['configs']})")
    mode = "compromised" if args.compromised else "routine"

    print(f"{mode} rotation, Doppler {project}/{cfg}:")
    redeploy: set[str] = set()
    for n, e in sorted(chosen.items(), key=lambda kv: (kv[1]["tier"], kv[0])):
        how = (
            ", minted here"
            if e.get("mint")
            else ", renewed through the API"
            if e.get("reauth")
            else ", taken from ~/Downloads"
            if e.get("download")
            else ""
        )
        print(f"  t{e['tier']} {n} ({e['kind']}{how})")
        redeploy |= set(e["redeploy"])
    if redeploy:
        print(f"  then redeploy: {', '.join(sorted(redeploy))}")
    if args.dry_run:
        return 0
    if ask and not confirm("go?"):
        return 1

    done: dict[str, dict] = {}

    # 1. mint and store -------------------------------------------------------
    for n, e in sorted(chosen.items(), key=lambda kv: (kv[1]["tier"], kv[0])):
        state = {"old_aws_keys": [], "stored": False, "digests": {}}
        kind = e["kind"]
        print(f"\n== {n}")
        if kind in ("machine-key", "generated"):
            # No dots in either part: a dotless credential routes as a machine key.
            value = inv.get("key_prefix", {}).get(cfg, "") + pysecrets.token_urlsafe(32)
            doppler_set(project, cfg, n, value)
            state["digests"][n] = railway_mod.digest(value)
            del value
            state["stored"] = True
            if e.get("steps"):
                print(f"   ALSO: {e['steps']}")
                input("   press Enter when done ")
        elif kind == "aws-access-key":
            user = e["iam_user"]
            existing = aws("iam", "list-access-keys", "--user-name", user)[
                "AccessKeyMetadata"
            ]
            if len(existing) >= 2:
                print(f"   {user} already has two keys; delete the unused one first:")
                for k in existing:
                    print(
                        f"     {k['AccessKeyId']} {k['Status']} created {k['CreateDate']}"
                    )
                continue
            created = aws("iam", "create-access-key", "--user-name", user)["AccessKey"]
            doppler_set(project, cfg, e["id_var"], created["AccessKeyId"])
            doppler_set(project, cfg, n, created["SecretAccessKey"])
            state["digests"][e["id_var"]] = railway_mod.digest(created["AccessKeyId"])
            state["digests"][n] = railway_mod.digest(created["SecretAccessKey"])
            del created["SecretAccessKey"]
            state.update(
                stored=True,
                new_key=created["AccessKeyId"],
                old_aws_keys=[k["AccessKeyId"] for k in existing],
            )
            print(f"   new key {created['AccessKeyId']} stored")
            if args.compromised:
                for old in state["old_aws_keys"]:
                    aws(
                        "iam",
                        "update-access-key",
                        "--user-name",
                        user,
                        "--access-key-id",
                        old,
                        "--status",
                        "Inactive",
                    )
                    print(f"   old key {old} deactivated")
        elif kind in ("manual", "provider-api"):
            if not mint_or_take(args, inv, project, cfg, n, e, files, state):
                continue
        state["minted"] = events.now()
        done[n] = state

    if not done:
        print("\nnothing stored")
        return 1

    # 2. redeploy -------------------------------------------------------------
    # Doppler's sync updates the shared variables; a running container keeps
    # the old ones until it restarts, so each service is redeployed once
    # Railway shows the new values.
    needed = sorted({s for n in done for s in chosen[n]["redeploy"]})
    if needed:
        print(f"\nRedeploying on Railway ({cfg}): {', '.join(needed)}")
        services = {
            s: {
                var: digest
                for n in done
                if s in chosen[n]["redeploy"]
                for var, digest in done[n]["digests"].items()
            }
            for s in needed
        }
        try:
            railway_redeploy(cfg, services)
        except (railway_mod.RailwayError, SystemExit) as exc:
            # The values are stored: the rotation still has to be verified
            # and recorded, so a person redeploys and the run goes on.
            print(f"redeploy failed: {exc}")
            print(f"Redeploy by hand on Railway ({cfg}): {', '.join(needed)}")
            input("press Enter once they are redeployed ")
        else:
            print("   redeployed")

    # 2b. renew through the API --------------------------------------------------
    # A token the API signs in for (Spotify, TIDAL) is renewed once the API
    # runs with the client secret rotated above.
    for n in [n for n, st in done.items() if st.get("reauth")]:
        print(f"\n== {n}")
        if reauthorize(chosen[n]):
            done[n].update(stored=True, minted=events.now())
        else:
            del done[n]

    # 3. verify ---------------------------------------------------------------
    for n, state in done.items():
        e = chosen[n]
        command = e.get("verify") or (
            machine_verify(inv, n, cfg) if e["kind"] == "machine-key" else None
        )
        if command:
            state["verified"] = verify(project, cfg, command)
            print(f"{n}: {'verified' if state['verified'] else 'VERIFY FAILED'}")
        else:
            state["verified"] = None
            print(f"{n}: no automatic check — confirm it by hand")

    # 4. revoke the old value (routine) ---------------------------------------
    for n, state in done.items():
        e = chosen[n]
        if e["kind"] == "aws-access-key":
            if state.get("verified") is False and not args.compromised:
                print(f"{n}: verify failed, old key left active")
                state["revoked"] = False
                continue
            for old in state["old_aws_keys"]:
                aws(
                    "iam",
                    "delete-access-key",
                    "--user-name",
                    e["iam_user"],
                    "--access-key-id",
                    old,
                )
                print(f"{n}: old key {old} deleted")
            state["revoked"] = True
        elif "minter" in state and "revoked" not in state:
            if state.get("verified") is False:
                print(f"{n}: verify failed, old token left active")
                state["revoked"] = False
                continue
            print(f"{n}: revoke the old token")
            state["revoked"] = revoke_old(state["minter"], state["new_slug"])
        elif e["kind"] in ("manual", "provider-api") and "revoked" not in state:
            print(f"{n}: revoke the old value — {e.get('revoke', 'at the provider')}")
            state["revoked"] = confirm("   revoked?")
        elif e["kind"] in ("machine-key", "generated"):
            state["revoked"] = True  # one value at a time: overwriting it is the revoke

    # 5. record ---------------------------------------------------------------
    by = actor()
    record = [
        events.event(
            name=n,
            # A secret held outside Doppler is recorded under the config it
            # was rotated for: the record has no other.
            config=cfg,
            kind=chosen[n]["kind"],
            mode=mode,
            actor=by,
            minted=state["minted"],
            retired=events.now() if state.get("revoked") else None,
            verified=state.get("verified"),
            # The last four only, as the AWS console shows it: a whole key
            # id is what secret scanners match.
            aws_key_last4=state["new_key"][-4:] if state.get("new_key") else None,
        )
        for n, state in done.items()
    ]
    if not write_events(args, record):
        return 1
    failed = [
        n for n, s in done.items() if s.get("verified") is False or not s.get("revoked")
    ]
    if failed:
        print(f"needs attention: {', '.join(failed)}")
        return 1
    return 0


def cmd_verify(args, inv) -> int:
    """Re-run the checks for secrets already rotated, and record the result.

    With --dry-run the checks run and nothing is recorded: a way to try a
    new or changed check without marking a rotation failed.
    """
    project, cfg = inv["doppler_project"], args.config
    names = list(args.names) or [
        n
        for n, e in inv["secrets"].items()
        if (not args.kind or e["kind"] == args.kind)
        and cfg in e.get("configs", ["prd"])
        and (e.get("verify") or e["kind"] == "machine-key")
    ]
    dry = getattr(args, "dry_run", False)
    api = None if dry else record_api_for(args)
    failed = []
    for n in names:
        e = entry(inv, n, cfg)
        command = e.get("verify") or (
            machine_verify(inv, n, cfg) if e["kind"] == "machine-key" else None
        )
        if not command:
            print(f"{n}: no automatic check")
            continue
        ok = verify(project, cfg, command)
        print(f"{n}: {'verified' if ok else 'VERIFY FAILED'}")
        if not ok:
            failed.append(n)
        if api is None:
            continue
        # A re-check is not a rotation: it rewrites the verification of the
        # latest one, the event with the same key.
        latest = api.list(name=n, config=cfg, latest=True)
        if latest:
            api.record(events.rechecked(latest[0], ok))
        else:
            print(f"   no rotation of {n} recorded for {cfg}; nothing to update")
    return 1 if failed else 0


def _with_password(url: str, password: str, host_from: str | None = None) -> str:
    """``url`` with its password replaced; optionally its host:port taken from ``host_from``."""
    parts = urllib.parse.urlsplit(url)
    where = urllib.parse.urlsplit(host_from) if host_from else parts
    host = where.hostname + (f":{where.port}" if where.port else "")
    return parts._replace(netloc=f"{parts.username}:{password}@{host}").geturl()


def railway_gql(document: str, variables: Mapping) -> dict:
    """Railway's GraphQL API through `railway api`, with the owner's login.
    Its answer can hold values, so it is never printed."""
    out = run(
        [*minting.RAILWAY, document, "--variables", json.dumps(variables), "--compact"]
    )
    try:
        data = json.loads(out)["data"]
    except (ValueError, KeyError, TypeError):
        raise SystemExit("failed: railway api gave no data") from None
    if not isinstance(data, dict):
        raise SystemExit("failed: railway api gave no data")
    return data


def railway_ids(project_id: str, environment: str) -> tuple[str, dict[str, str]]:
    """The environment's id and every service's id by name."""
    data = railway_gql(
        "query($id: String!) { project(id: $id) { "
        "environments { edges { node { id name } } } "
        "services { edges { node { id name } } } } }",
        {"id": project_id},
    )["project"]
    envs = [
        e["node"]["id"]
        for e in data["environments"]["edges"]
        if e["node"]["name"] == environment
    ]
    if len(envs) != 1:
        sys.exit(f"no single Railway environment {environment}")
    return envs[0], {
        e["node"]["name"]: e["node"]["id"] for e in data["services"]["edges"]
    }


PSQL_WAIT_SECONDS = 180.0


def wait_for_psql(url: str) -> bool:
    """Whether ``url`` takes a connection within a few minutes: a new proxy
    or a regenerated password can take a moment to apply."""
    deadline = time.monotonic() + PSQL_WAIT_SECONDS
    while True:
        ok = (
            subprocess.run(
                ["psql", url, "-qAtc", "select 1"],
                capture_output=True,
                text=True,
                check=False,
            ).returncode
            == 0
        )
        if ok or time.monotonic() >= deadline:
            return ok
        time.sleep(5)


def rotate_role(admin: str, current: str, password: str) -> str:
    """Set ``password`` on the role ``current`` connects as; the URL with it."""
    role = urllib.parse.urlsplit(current).username
    run(
        ["psql", admin, "-v", "ON_ERROR_STOP=1", "-q"],
        stdin=f"ALTER ROLE \"{role}\" PASSWORD '{password}';\n",
    )
    return _with_password(current, password)


def wait_for_sync(
    project_id: str, env_id: str, service_id: str, synced: Mapping[str, str]
) -> None:
    """Wait until the service shows every URL Doppler synced to it (``synced``
    maps each name to its new value, compared in memory only), so a
    redeploy picks the new ones up. A service that reads none of them, or
    that has not caught up in two minutes, is redeployed anyway."""
    deadline = time.monotonic() + SYNC_TIMEOUT_SECONDS
    while synced:
        values = railway_gql(
            "query($p: String!, $e: String!, $s: String!) { variables("
            "projectId: $p, environmentId: $e, serviceId: $s) }",
            {"p": project_id, "e": env_id, "s": service_id},
        )["variables"]
        stale = [n for n, want in synced.items() if n in values and values[n] != want]
        del values
        if not stale or time.monotonic() >= deadline:
            return
        time.sleep(5)


def cmd_pg_roles(args, inv, *, ask: bool = True) -> int:
    """Rotate a Railway Postgres database's passwords in one run.

    With the entry's `railway_database` (project_id, environment, service),
    everything goes through `railway api` with the owner's login: a TCP proxy
    is opened if the database has none, Railway regenerates the postgres
    superuser (as its dashboard's Regenerate does, redeploying what references
    it), then each role behind the entry's URLs gets a new password: the URLs
    in Doppler (`also`) and those held on a Railway service
    (`railway_also`: service and name). The proxy this run opened is removed,
    and the entry's services on Railway are redeployed.

    Without `railway_database`, the superuser is regenerated by hand and its
    DATABASE_PUBLIC_URL pasted at a hidden prompt; only the Doppler URLs'
    roles are rotated.
    """
    project, cfg = inv["doppler_project"], args.config
    e = entry(inv, args.name, cfg)
    urls = e.get("also", [])
    held_on_railway = e.get("railway_also", [])
    if not urls and not held_on_railway:
        sys.exit(f"{args.name} lists no database URLs under also:")
    db = e.get("railway_database")
    mode = "compromised" if args.compromised else "routine"
    by = actor()
    record: list[dict] = []
    oks: list[bool] = []
    first_minted = events.now()
    proxy_made: str | None = None
    # The URLs written to Doppler, held only in memory, to wait for its sync
    # to Railway.
    synced: dict[str, str] = {}
    env_id = ""
    ids: dict[str, str] = {}

    if db and db["environment"] != RAILWAY_ENVIRONMENTS[cfg]:
        sys.exit(
            f"{args.name}'s database is in Railway {db['environment']}, "
            f"not {RAILWAY_ENVIRONMENTS[cfg]} ({cfg})"
        )
    if db:
        env_id, ids = railway_ids(db["project_id"], db["environment"])
        wanted = [db["service"], *(h["service"] for h in held_on_railway)]
        missing = [s for s in wanted if s not in ids]
        if missing:
            sys.exit(f"not in Railway {db['environment']}: {', '.join(missing)}")
        db_id = ids[db["service"]]
        print(f"{mode} rotation of {args.name} ({db['service']}, {db['environment']}):")
        print("  the postgres superuser (Railway regenerates it)")
        for var in urls:
            print(f"  the role behind {var} (Doppler {cfg})")
        for h in held_on_railway:
            print(f"  the role behind {h['name']} on {h['service']}")
        if ask and not confirm("go?"):
            return 1
        proxies = [
            px
            for px in railway_gql(
                "query($e: String!, $s: String!) { tcpProxies(environmentId: $e, "
                "serviceId: $s) { id domain proxyPort deletedAt } }",
                {"e": env_id, "s": db_id},
            )["tcpProxies"]
            if not px.get("deletedAt")
        ]
        if proxies:
            proxy = proxies[0]
        else:
            proxy = railway_gql(
                "mutation($i: TCPProxyCreateInput!) { tcpProxyCreate(input: $i) "
                "{ id domain proxyPort } }",
                {
                    "i": {
                        "environmentId": env_id,
                        "serviceId": db_id,
                        "applicationPort": 5432,
                    }
                },
            )["tcpProxyCreate"]
            proxy_made = str(proxy["id"])
            print("   opened a TCP proxy for this run")
    try:
        if db:
            reset = railway_gql(
                "mutation($i: DatabasePasswordResetInput!) "
                "{ databasePasswordReset(input: $i) { rotationInProgress } }",
                {
                    "i": {
                        "serviceId": db_id,
                        "environmentId": env_id,
                        "databaseType": "postgres",
                    }
                },
            )["databasePasswordReset"]
            if reset.get("rotationInProgress"):
                sys.exit(
                    "Railway is still rotating the password across the cluster; "
                    "run this again once it is done"
                )
            first_minted = events.now()
            values = railway_gql(
                "query($p: String!, $e: String!, $s: String!) { variables("
                "projectId: $p, environmentId: $e, serviceId: $s) }",
                {"p": db["project_id"], "e": env_id, "s": db_id},
            )["variables"]
            admin = (
                f"postgresql://{urllib.parse.quote(values['PGUSER'], safe='')}:"
                f"{urllib.parse.quote(values['PGPASSWORD'], safe='')}@"
                f"{proxy['domain']}:{proxy['proxyPort']}/{values['PGDATABASE']}"
            )
            del values
            ok = wait_for_psql(admin)
            print(f"superuser: regenerated, {'verified' if ok else 'VERIFY FAILED'}")
            oks.append(ok)
            if not ok:
                sys.exit(
                    "the new superuser password does not connect; the roles were left alone"
                )
        else:
            admin = getpass.getpass(
                "paste the superuser DATABASE_PUBLIC_URL (hidden): "
            ).strip()
            run(["psql", admin, "-qAtc", "select 1"])

        # The URL variables are the entry's `also` names, not entries of their
        # own, so one event records the entry, unless a variable is an entry.
        for var in urls:
            current = doppler_get(project, cfg, var).strip()
            role = urllib.parse.urlsplit(current).username
            if not role or role == "postgres":
                print(f"{var}: connects as {role!r}, not a dedicated role; skipped")
                continue
            minted = events.now()
            new_url = rotate_role(admin, current, pysecrets.token_hex(24))
            doppler_set(project, cfg, var, new_url)
            synced[var] = new_url
            # The URL's own host is private (*.railway.internal); check over
            # the admin's public host.
            ok = wait_for_psql(
                _with_password(
                    new_url,
                    urllib.parse.urlsplit(new_url).password or "",
                    host_from=admin,
                )
            )
            del new_url
            print(
                f"{var}: role {role} rotated, {'verified' if ok else 'VERIFY FAILED'}"
            )
            var_kind = inv["secrets"].get(var, {}).get("kind")
            if var_kind in events.KINDS:
                record.append(
                    events.event(
                        name=var,
                        config=cfg,
                        kind=var_kind,
                        mode=mode,
                        actor=by,
                        minted=minted,
                        # ALTER ROLE ends the old password there and then.
                        retired=events.now(),
                        verified=ok,
                    )
                )
            else:
                oks.append(ok)

        for h in held_on_railway:
            sid = ids[h["service"]]
            current = railway_gql(
                "query($p: String!, $e: String!, $s: String!) { variables("
                "projectId: $p, environmentId: $e, serviceId: $s) }",
                {"p": db["project_id"], "e": env_id, "s": sid},
            )["variables"].get(h["name"], "")
            role = urllib.parse.urlsplit(current).username
            if not role or role == "postgres":
                print(
                    f"{h['name']}: connects as {role!r}, not a dedicated role; skipped"
                )
                continue
            new_url = rotate_role(admin, current, pysecrets.token_hex(24))
            railway_gql(
                "mutation($i: VariableUpsertInput!) { variableUpsert(input: $i) }",
                {
                    "i": {
                        "projectId": db["project_id"],
                        "environmentId": env_id,
                        "serviceId": sid,
                        "name": h["name"],
                        "value": new_url,
                        "skipDeploys": True,
                    }
                },
            )
            ok = wait_for_psql(
                _with_password(
                    new_url,
                    urllib.parse.urlsplit(new_url).password or "",
                    host_from=admin,
                )
            )
            del new_url
            print(
                f"{h['name']} on {h['service']}: role {role} rotated, "
                f"{'verified' if ok else 'VERIFY FAILED'}"
            )
            oks.append(ok)
        del admin
    finally:
        if proxy_made:
            railway_gql(
                "mutation($id: String!) { tcpProxyDelete(id: $id) }", {"id": proxy_made}
            )
            print("   removed the TCP proxy")

    if db:
        on_railway = [s for s in e["redeploy"] if s in ids]
        for s in on_railway:
            wait_for_sync(db["project_id"], env_id, ids[s], synced)
            railway_gql(
                "mutation($e: String!, $s: String!) { serviceInstanceRedeploy("
                "environmentId: $e, serviceId: $s) }",
                {"e": env_id, "s": ids[s]},
            )
            print(f"   redeploying {s}")
        rest = [s for s in e["redeploy"] if s not in ids]
        if rest:
            print(
                f"   not on Railway, they read the new value on their next run: {', '.join(rest)}"
            )
    else:
        print(f"Redeploy: {', '.join(e['redeploy'])}")
    if oks:
        record.append(
            events.event(
                name=args.name,
                config=cfg,
                kind=e["kind"],
                mode=mode,
                actor=by,
                minted=first_minted,
                retired=events.now(),
                verified=all(oks),
            )
        )
    return 0 if write_events(args, record) else 1


def write_events(args, record: list[dict]) -> bool:
    """Write each event to the API; on a failure, say which were not written."""
    api = record_api_for(args)
    for i, ev in enumerate(record):
        try:
            api.record(ev)
        except (KaianoApiError, ValidationError) as exc:
            print(f"\nthe API did not record these rotations ({refusal(exc)}):")
            for left in record[i:]:
                print(f"   {events.describe(left)}")
            return False
    print(f"\nrecorded {len(record)} rotation(s) in the API")
    return True


def main() -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument(
        "--api",
        help="the API that keeps the record (default: the inventory's api_base_url)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    pl = sub.add_parser("list", help="every secret, last rotation and when it is due")
    pl.add_argument("--due", action="store_true")
    pl.add_argument("--tier", type=int)

    pc = sub.add_parser("check", help="compare the inventory with Doppler's names")
    pc.add_argument("--config", default="prd")

    pr = sub.add_parser("rotate", help="rotate one or more secrets")
    pr.add_argument("names", nargs="*")
    pr.add_argument("--reason", required=True)
    pr.add_argument("--compromised", action="store_true")
    pr.add_argument("--config", default="prd")
    pr.add_argument("--tier", type=int)
    pr.add_argument("--kind")
    pr.add_argument(
        "--railway-exposed",
        action="store_true",
        help="only what Railway held: everything in Doppler (synced to its shared variables) "
        "and entries marked railway: true",
    )
    pr.add_argument(
        "--provider",
        help="rotate every manual secret of this provider (the inventory's own "
        "`provider` values), in every config that holds it, in this one run",
    )
    pr.add_argument("--dry-run", action="store_true")
    pr.add_argument(
        "--value-file",
        action="append",
        help="read the new value of a manual secret from this file (a multi-line "
        "value such as a PEM private key); delete it afterwards. PATH alone for "
        "the one secret selected; NAME=PATH, repeated, to give several (with "
        "--provider)",
    )

    prp = sub.add_parser(
        "report",
        help="report secrets as compromised: the worker rotates what it can at "
        "once, a task gives the steps for the rest",
    )
    prp.add_argument("names", nargs="+")
    prp.add_argument(
        "--reason", required=True, help="how they leaked, in a sentence; never a value"
    )
    prp.add_argument(
        "--config",
        choices=entries.CONFIGS,
        help="only this config (default: every config that holds them)",
    )

    pv = sub.add_parser(
        "verify",
        help="re-run checks for rotated secrets and record the result on the "
        "latest rotation",
    )
    pv.add_argument("names", nargs="*")
    pv.add_argument("--kind")
    pv.add_argument("--config", default="prd")
    pv.add_argument(
        "--dry-run",
        action="store_true",
        help="run the checks and print the results; record nothing",
    )

    ps = sub.add_parser(
        "switch-off",
        help="switch a reported secret off at its provider, and prove the "
        "provider refuses it",
    )
    ps.add_argument("name")
    ps.add_argument("--config", choices=entries.CONFIGS, default="prd")

    pp = sub.add_parser(
        "pg-roles", help="rotate the role passwords behind a Postgres entry's URLs"
    )
    pp.add_argument(
        "name", help="a Postgres entry, e.g. POSTGRES_KAIANOLEVINE_PASSWORD"
    )
    pp.add_argument("--reason", required=True)
    pp.add_argument("--compromised", action="store_true")
    pp.add_argument("--config", default="prd")

    args = p.parse_args()
    inv = load_inventory()
    args.api = args.api or inv["api_base_url"]
    try:
        return dispatch(args, inv)
    except (KaianoApiError, ValidationError) as exc:
        sys.exit(f"the API refused: {refusal(exc)}")


def refusal(exc: KaianoApiError | ValidationError) -> str:
    """Why the API said no, in one line that never quotes the key."""
    if isinstance(exc, ValidationError):
        # Where and why only, never the input it quotes.
        return "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
    if exc.status_code in (401, 403):
        return f"{OWNER_KEY_VAR} was refused (HTTP {exc.status_code})"
    if not exc.status_code:
        return "the API could not be reached"
    return f"HTTP {exc.status_code}: {exc.message}"


def dispatch(args, inv) -> int:
    if args.cmd == "check":
        return cmd_check(args, inv)
    if args.cmd == "report":
        return cmd_report(args, inv)
    if not getattr(args, "dry_run", False):
        # Every other command reads or writes the record. Take the owner key
        # before anything changes, so a run without it stops here, not after
        # a value is stored and left unrecorded.
        record_api_for(args)
    if args.cmd == "list":
        cmd_list(args, inv)
        return 0
    if args.cmd == "pg-roles":
        return cmd_pg_roles(args, inv)
    if args.cmd == "verify":
        return cmd_verify(args, inv)
    if args.cmd == "switch-off":
        return cmd_switch_off(args, inv)
    return cmd_rotate(args, inv)


if __name__ == "__main__":
    sys.exit(main())
