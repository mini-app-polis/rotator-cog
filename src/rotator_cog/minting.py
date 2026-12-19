"""Minting a manual secret with its provider's CLI or API.

A manual secret is rotated by a person running ``scripts/rotate.py``. When
the provider offers a CLI or an API that mints the value, the inventory
entry says so under ``mint`` and rotate.py does it under the person's own
login: it mints the new value, stores it, and revokes the old one, picked
by the person from the provider's own list. No console is opened, and the
rotator itself holds no credential that mints anything.

    mint:
      doppler-service-token:
        project: spotify
        config: prd
        access: read/write          # or read
        name: api-spotify-write
      doppler-service-account-token:
        service_account: infra-doppler
        name: github-infra-doppler
      railway-project-token:          # through `railway api`
        project_id: d7b67eab-...
        environment: production
        name: github-iac
      gcloud-service-account-key: {}  # the account is the current key's
      discord-webhook: {bot_token: DISCORD_BOT_TOKEN}  # in the old one's channel

``name`` is a prefix: each new token is named ``<name>-<year>-<month>``.

Standard library only, so ``scripts/rotate.py`` can import it.
"""

from __future__ import annotations

import datetime as dt
import json
import tempfile
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

#: Runs a command and returns its stdout; raises on a non-zero exit.
Run = Callable[[list[str]], str]
#: Calls Doppler's API as (method, path, JSON body or None) and returns the
#: parsed answer (None when there is none); raises on an error.
Api = Callable[[str, str, Mapping[str, Any] | None], Any]
#: A JSON request as (method, URL, headers, body or None): the parsed answer,
#: or MintError naming the request (never its body or URL path).
Http = Callable[[str, str, Mapping[str, str], Mapping[str, Any] | None], Any]

ACCESS = ("read", "read/write")


class MintError(RuntimeError):
    """A mint spec is wrong, or the provider's answer is not what was expected.

    Never carries a value or a response body.
    """


@dataclass(frozen=True)
class Token:
    """A token the provider lists: never its value."""

    slug: str
    name: str = ""
    created_at: str = ""


@dataclass(frozen=True)
class Minted:
    """A new value and the provider's id for it."""

    value: str = field(repr=False)
    slug: str


class Minter(Protocol):
    """A provider's way to make a new token for a manual secret, list the
    tokens beside it, and revoke an old one. ``for_entry`` builds one from an
    inventory entry's ``mint`` spec; rotate.py drives it."""

    def mint(self, today: dt.date) -> Minted:
        """A new token named for ``today``'s month; its value is shown once."""

    def others(self, keep: str) -> list[Token]:
        """The tokens beside the one named ``keep``: the ones a rotation may revoke."""

    def revoke(self, slug: str) -> None:
        """Revoke the token ``slug`` names."""


def token_name(prefix: str, today: dt.date) -> str:
    """A minted token's name: ``prefix`` and the month, e.g. rotator-prd-2026-12."""
    return f"{prefix}-{today:%Y-%m}"


def _require(spec: Mapping[str, Any], kind: str, keys: tuple[str, ...]) -> None:
    missing = [k for k in keys if not spec.get(k)]
    if missing:
        raise MintError(f"mint {kind} needs {', '.join(missing)}")


def _items(answer: Any) -> list[dict[str, Any]]:
    """The list in an answer: the answer itself, or its one list field."""
    if isinstance(answer, list):
        return answer
    if isinstance(answer, Mapping):
        for value in answer.values():
            if isinstance(value, list):
                return value
    raise MintError("the provider's list was not a list")


class DopplerServiceToken:
    """A config's service token, through the Doppler CLI."""

    def __init__(self, spec: Mapping[str, Any], run: Run) -> None:
        _require(spec, "doppler-service-token", ("project", "config", "name"))
        access = spec.get("access", "read")
        if access not in ACCESS:
            raise MintError(f"doppler-service-token access must be one of {ACCESS}")
        self.project = str(spec["project"])
        self.config = str(spec["config"])
        self.access = str(access)
        self.prefix = str(spec["name"])
        self.run = run

    def _where(self) -> list[str]:
        return ["--project", self.project, "--config", self.config]

    def mint(self, today: dt.date) -> Minted:
        """Mint a new token named for ``today``'s month (see Minter.mint)."""
        out = self.run(
            [
                "doppler",
                "configs",
                "tokens",
                "create",
                token_name(self.prefix, today),
                *self._where(),
                "--access",
                self.access,
                "--json",
            ]
        )
        try:
            data = json.loads(out)
            return Minted(value=data["token"], slug=data["slug"])
        except (ValueError, KeyError, TypeError):
            raise MintError("doppler configs tokens create gave no token") from None

    def others(self, keep: str) -> list[Token]:
        """The other tokens of this kind, besides ``keep`` (see Minter.others)."""
        out = self.run(["doppler", "configs", "tokens", *self._where(), "--json"])
        try:
            listed = _items(json.loads(out))
        except ValueError:
            raise MintError("doppler configs tokens gave no list") from None
        return [
            Token(t["slug"], t.get("name", ""), t.get("created_at", ""))
            for t in listed
            if t.get("slug") and t["slug"] != keep
        ]

    def revoke(self, slug: str) -> None:
        """Revoke the token ``slug`` names (see Minter.revoke)."""
        self.run(
            ["doppler", "configs", "tokens", "revoke", slug, *self._where(), "--silent"]
        )


class DopplerServiceAccountToken:
    """A service account's API token, through Doppler's API (the CLI has no
    command for these)."""

    def __init__(self, spec: Mapping[str, Any], api: Api) -> None:
        _require(spec, "doppler-service-account-token", ("service_account", "name"))
        self.account = str(spec["service_account"])
        self.prefix = str(spec["name"])
        self.api = api
        self._slug: str | None = None

    def _base(self) -> str:
        if self._slug is None:
            accounts = _items(self.api("GET", "/v3/workplace/service_accounts", None))
            found = [
                a for a in accounts if self.account in (a.get("name"), a.get("slug"))
            ]
            if len(found) != 1:
                raise MintError(
                    f"no single Doppler service account named {self.account}"
                )
            self._slug = str(found[0]["slug"])
        quoted = urllib.parse.quote(self._slug, safe="")
        return f"/v3/workplace/service_accounts/service_account/{quoted}/tokens"

    def mint(self, today: dt.date) -> Minted:
        """Mint a new token named for ``today``'s month (see Minter.mint)."""
        answer = self.api(
            "POST", self._base(), {"name": token_name(self.prefix, today)}
        )
        try:
            return Minted(value=answer["api_key"], slug=answer["api_token"]["slug"])
        except (KeyError, TypeError):
            raise MintError("Doppler's API gave no service account token") from None

    def others(self, keep: str) -> list[Token]:
        """The other tokens of this kind, besides ``keep`` (see Minter.others)."""
        listed = _items(self.api("GET", f"{self._base()}?per_page=100", None))
        return [
            Token(t["slug"], t.get("name", ""), t.get("created_at", ""))
            for t in listed
            if t.get("slug") and t["slug"] != keep
        ]

    def revoke(self, slug: str) -> None:
        """Revoke the token ``slug`` names (see Minter.revoke)."""
        quoted = urllib.parse.quote(slug, safe="")
        self.api("DELETE", f"{self._base()}/token/{quoted}", None)


#: The Railway CLI with the owner's own login: a project or API token in the
#: environment would take its place.
RAILWAY = ["env", "-u", "RAILWAY_TOKEN", "-u", "RAILWAY_API_TOKEN", "railway", "api"]


def _edges(answer: Any, *path: str) -> list[dict[str, Any]]:
    node = answer
    for key in ("data", *path, "edges"):
        node = node.get(key) if isinstance(node, Mapping) else None
    if not isinstance(node, list):
        raise MintError(f"Railway's answer had no {'.'.join(path)}")
    return [e["node"] for e in node if isinstance(e, Mapping) and "node" in e]


class RailwayProjectToken:
    """A project token for one environment, through ``railway api`` (the
    Railway CLI's GraphQL command, with the owner's own login)."""

    def __init__(self, spec: Mapping[str, Any], run: Run) -> None:
        _require(spec, "railway-project-token", ("project_id", "environment", "name"))
        self.project_id = str(spec["project_id"])
        self.environment = str(spec["environment"])
        self.prefix = str(spec["name"])
        self.run = run
        self._env_id: str | None = None

    def _call(self, document: str, variables: Mapping[str, Any]) -> Any:
        out = self.run(
            [*RAILWAY, document, "--variables", json.dumps(variables), "--compact"]
        )
        try:
            return json.loads(out)
        except ValueError:
            raise MintError("railway api gave no JSON") from None

    def _environment_id(self) -> str:
        if self._env_id is None:
            answer = self._call(
                "query($id: String!) { project(id: $id) "
                "{ environments { edges { node { id name } } } } }",
                {"id": self.project_id},
            )
            found = [
                e["id"]
                for e in _edges(answer, "project", "environments")
                if e.get("name") == self.environment
            ]
            if len(found) != 1:
                raise MintError(f"no single Railway environment {self.environment}")
            self._env_id = str(found[0])
        return self._env_id

    def _tokens(self) -> list[dict[str, Any]]:
        answer = self._call(
            "query($p: String!) { projectTokens(projectId: $p, first: 100) "
            "{ edges { node { id name createdAt environmentId } } } }",
            {"p": self.project_id},
        )
        env = self._environment_id()
        return [
            t for t in _edges(answer, "projectTokens") if t.get("environmentId") == env
        ]

    def mint(self, today: dt.date) -> Minted:
        """Mint a new token named for ``today``'s month (see Minter.mint)."""
        name = token_name(self.prefix, today)
        answer = self._call(
            "mutation($input: ProjectTokenCreateInput!) "
            "{ projectTokenCreate(input: $input) }",
            {
                "input": {
                    "projectId": self.project_id,
                    "environmentId": self._environment_id(),
                    "name": name,
                }
            },
        )
        try:
            value = answer["data"]["projectTokenCreate"]
        except (KeyError, TypeError):
            raise MintError("Railway gave no project token") from None
        if not isinstance(value, str) or not value:
            raise MintError("Railway gave no project token")
        # The mutation answers with the value alone: the new token is the
        # newest of that name.
        named = sorted(
            (t for t in self._tokens() if t.get("name") == name),
            key=lambda t: str(t.get("createdAt", "")),
        )
        if not named:
            raise MintError("the new Railway token is not in Railway's list")
        return Minted(value=value, slug=str(named[-1]["id"]))

    def others(self, keep: str) -> list[Token]:
        """The other tokens of this kind, besides ``keep`` (see Minter.others)."""
        return [
            Token(str(t["id"]), t.get("name", ""), t.get("createdAt", ""))
            for t in self._tokens()
            if t.get("id") and t["id"] != keep
        ]

    def revoke(self, slug: str) -> None:
        """Revoke the token ``slug`` names (see Minter.revoke)."""
        self._call(
            "mutation($id: String!) { projectTokenDelete(id: $id) }", {"id": slug}
        )


class GcloudServiceAccountKey:
    """A service account key, through ``gcloud`` with the owner's own login.
    The account is the one the current key belongs to."""

    def __init__(self, run: Run, current: Callable[[], str] | None) -> None:
        self.run = run
        self.current = current
        self._account: str | None = None

    def _iam_account(self) -> str:
        if self._account is None:
            if self.current is None:
                raise MintError("no current key to name the service account")
            try:
                email = json.loads(self.current())["client_email"]
            except (ValueError, KeyError, TypeError):
                raise MintError("the current key names no service account") from None
            self._account = str(email)
        return f"--iam-account={self._account}"

    def mint(self, today: dt.date) -> Minted:
        """Mint a new token named for ``today``'s month (see Minter.mint)."""
        account = self._iam_account()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "key.json"
            self.run(
                [
                    "gcloud",
                    "iam",
                    "service-accounts",
                    "keys",
                    "create",
                    str(path),
                    account,
                    "--quiet",
                ]
            )
            try:
                key = json.loads(path.read_text())
                slug = str(key["private_key_id"])
            except (OSError, ValueError, KeyError, TypeError):
                raise MintError(self._unreadable(account)) from None
        return Minted(value=json.dumps(key, separators=(",", ":")), slug=slug)

    @staticmethod
    def _unreadable(account: str) -> str:
        """gcloud said it created a key that cannot be read back: the key may
        exist on Google's side with nothing holding it, so say where to find
        and delete it rather than leave it orphaned."""
        return (
            "gcloud created a key that could not be read back; it may exist "
            "unused. Find it with: gcloud iam service-accounts keys list "
            f"{account} --managed-by=user, and delete the newest one"
        )

    def others(self, keep: str) -> list[Token]:
        """The other tokens of this kind, besides ``keep`` (see Minter.others)."""
        out = self.run(
            [
                "gcloud",
                "iam",
                "service-accounts",
                "keys",
                "list",
                self._iam_account(),
                "--managed-by=user",
                "--format=json",
            ]
        )
        try:
            listed = _items(json.loads(out))
        except ValueError:
            raise MintError("gcloud gave no list of keys") from None
        keys = [
            Token(str(k["name"]).rsplit("/", 1)[-1], "", k.get("validAfterTime", ""))
            for k in listed
            if k.get("name")
        ]
        return [k for k in keys if k.slug != keep]

    def revoke(self, slug: str) -> None:
        """Revoke the token ``slug`` names (see Minter.revoke)."""
        self.run(
            [
                "gcloud",
                "iam",
                "service-accounts",
                "keys",
                "delete",
                slug,
                self._iam_account(),
                "--quiet",
            ]
        )


DISCORD_API = "https://discord.com/api/v10"


class DiscordWebhook:
    """A channel webhook, made by the fleet's Discord bot in the channel the
    current webhook posts to, with the same name. The old one is deleted with
    its own URL, which needs no bot."""

    def __init__(
        self,
        spec: Mapping[str, Any],
        http: Http | None,
        current: Callable[[], str] | None,
        read: Callable[[str], str] | None,
    ) -> None:
        _require(spec, "discord-webhook", ("bot_token",))
        self.bot_token_name = str(spec["bot_token"])
        self.http, self.current, self.read = http, current, read
        self._old: dict[str, Any] | None = None
        self._old_url: str | None = None

    def _old_hook(self) -> dict[str, Any]:
        if self._old is None:
            if self.http is None or self.current is None:
                raise MintError("no current webhook to follow")
            self._old_url = self.current().strip()
            answer = self.http("GET", self._old_url, {}, None)
            if not isinstance(answer, Mapping) or not answer.get("channel_id"):
                raise MintError("the current webhook names no channel")
            self._old = dict(answer)
        return self._old

    def mint(self, today: dt.date) -> Minted:
        """Mint a new token named for ``today``'s month (see Minter.mint)."""
        old = self._old_hook()
        if self.read is None or self.http is None:
            raise MintError("no bot token to make a webhook with")
        token = self.read(self.bot_token_name).strip()
        answer = self.http(
            "POST",
            f"{DISCORD_API}/channels/{old['channel_id']}/webhooks",
            {"Authorization": f"Bot {token}"},
            {"name": old.get("name") or "mini-app-polis"},
        )
        del token
        try:
            hook_id, hook_token = str(answer["id"]), str(answer["token"])
        except (KeyError, TypeError):
            raise MintError("Discord made no webhook") from None
        return Minted(
            value=f"https://discord.com/api/webhooks/{hook_id}/{hook_token}",
            slug=hook_id,
        )

    def others(self, keep: str) -> list[Token]:
        """The other tokens of this kind, besides ``keep`` (see Minter.others)."""
        old = self._old_hook()
        if str(old.get("id")) == keep:
            return []
        return [Token(str(old.get("id")), str(old.get("name") or ""), "")]

    def revoke(self, slug: str) -> None:
        """Revoke the token ``slug`` names (see Minter.revoke)."""
        old = self._old_hook()
        if str(old.get("id")) != slug or self.http is None or self._old_url is None:
            raise MintError("only the webhook this one replaced can be deleted")
        self.http("DELETE", self._old_url, {}, None)


def for_entry(
    entry: Mapping[str, Any],
    run: Run,
    api: Api,
    current: Callable[[], str] | None = None,
    read: Callable[[str], str] | None = None,
    http: Http | None = None,
) -> Minter | None:
    """The minter an entry's ``mint`` names, or None when it has none.

    ``current`` reads the secret's current value, for a minter that needs
    something from it (the service account a Google key belongs to, the
    channel a webhook posts to); ``read`` reads another value from the same
    config (the bot token); ``http`` makes a JSON request. None of them is
    called until a minter is used.
    """
    spec = entry.get("mint")
    if not spec:
        return None
    if not isinstance(spec, Mapping) or len(spec) != 1:
        raise MintError("mint names exactly one way to mint")
    ((kind, args),) = spec.items()
    if kind == "doppler-service-token":
        return DopplerServiceToken(args or {}, run)
    if kind == "doppler-service-account-token":
        return DopplerServiceAccountToken(args or {}, api)
    if kind == "railway-project-token":
        return RailwayProjectToken(args or {}, run)
    if kind == "gcloud-service-account-key":
        return GcloudServiceAccountKey(run, current)
    if kind == "discord-webhook":
        return DiscordWebhook(args or {}, http, current, read)
    raise MintError(f"unknown mint {kind}")


def choose(
    tokens: list[Token],
    ask: Callable[[str], str],
    say: Callable[[str], None],
    prefix: str | None = None,
) -> list[str]:
    """The slugs of the old tokens the person picks to revoke.

    Every token but the new one is offered, numbered; the answer is the
    numbers to revoke, separated by spaces or commas, or blank for none.
    With ``prefix``, the tokens named like this secret's come first and are
    marked, since a provider's list can hold other secrets' tokens too.
    The caller talks to the person: ``say`` shows a line, ``ask`` asks one.
    """
    if not tokens:
        return []
    if prefix:
        tokens = sorted(tokens, key=lambda t: not t.name.startswith(f"{prefix}-"))
    for i, t in enumerate(tokens, 1):
        mine = (
            "  <- named like this secret's"
            if prefix and t.name.startswith(f"{prefix}-")
            else ""
        )
        say(f"     {i}. {t.name or '(no name)'}  created {t.created_at or '?'}{mine}")
    while True:
        raw = ask("   revoke which (numbers; blank for none)? ").replace(",", " ")
        picks = raw.split()
        if all(p.isdigit() and 1 <= int(p) <= len(tokens) for p in picks):
            return [tokens[int(p) - 1].slug for p in dict.fromkeys(picks)]
        say(f"   answer with numbers from 1 to {len(tokens)}")
