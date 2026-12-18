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

``name`` is a prefix: each new token is named ``<name>-<year>-<month>``.

Standard library only, so ``scripts/rotate.py`` can import it.
"""

from __future__ import annotations

import datetime as dt
import json
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

#: Runs a command and returns its stdout; raises on a non-zero exit.
Run = Callable[[list[str]], str]
#: Calls Doppler's API as (method, path, JSON body or None) and returns the
#: parsed answer (None when there is none); raises on an error.
Api = Callable[[str, str, Mapping[str, Any] | None], Any]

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
    def mint(self, today: dt.date) -> Minted: ...

    def others(self, keep: str) -> list[Token]: ...

    def revoke(self, slug: str) -> None: ...


def token_name(prefix: str, today: dt.date) -> str:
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
        answer = self.api(
            "POST", self._base(), {"name": token_name(self.prefix, today)}
        )
        try:
            return Minted(value=answer["api_key"], slug=answer["api_token"]["slug"])
        except (KeyError, TypeError):
            raise MintError("Doppler's API gave no service account token") from None

    def others(self, keep: str) -> list[Token]:
        listed = _items(self.api("GET", f"{self._base()}?per_page=100", None))
        return [
            Token(t["slug"], t.get("name", ""), t.get("created_at", ""))
            for t in listed
            if t.get("slug") and t["slug"] != keep
        ]

    def revoke(self, slug: str) -> None:
        quoted = urllib.parse.quote(slug, safe="")
        self.api("DELETE", f"{self._base()}/token/{quoted}", None)


def for_entry(entry: Mapping[str, Any], run: Run, api: Api) -> Minter | None:
    """The minter an entry's ``mint`` names, or None when it has none."""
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
    raise MintError(f"unknown mint {kind}")


def choose(tokens: list[Token], ask: Callable[[str], str]) -> list[str]:
    """The slugs of the old tokens the person picks to revoke.

    Every token but the new one is offered, numbered; the answer is the
    numbers to revoke, separated by spaces or commas, or blank for none.
    """
    if not tokens:
        return []
    for i, t in enumerate(tokens, 1):
        print(f"     {i}. {t.name or '(no name)'}  created {t.created_at or '?'}")
    while True:
        raw = ask("   revoke which (numbers; blank for none)? ").replace(",", " ")
        picks = raw.split()
        if all(p.isdigit() and 1 <= int(p) <= len(tokens) for p in picks):
            return [tokens[int(p) - 1].slug for p in dict.fromkeys(picks)]
        print(f"   answer with numbers from 1 to {len(tokens)}")
