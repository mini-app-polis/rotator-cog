"""Minting a manual secret with the provider's CLI or API, against fakes."""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

import pytest

from rotator_cog import minting

TODAY = dt.date(2026, 12, 18)
SPEC = {
    "project": "spotify",
    "config": "prd",
    "access": "read/write",
    "name": "api-spotify-write",
}


class FakeCli:
    def __init__(self, listed: Any = None, created: Any = None) -> None:
        self.calls: list[list[str]] = []
        self.listed = listed if listed is not None else []
        self.created = (
            created if created is not None else {"token": "dp.st.new", "slug": "new"}
        )

    def __call__(self, cmd: list[str]) -> str:
        self.calls.append(cmd)
        if cmd[:4] == ["doppler", "configs", "tokens", "create"]:
            return json.dumps(self.created)
        if cmd[:4] == ["doppler", "configs", "tokens", "revoke"]:
            return ""
        return json.dumps(self.listed)


class FakeApi:
    def __init__(self, accounts: list[dict] | None = None) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.accounts = (
            accounts
            if accounts is not None
            else [
                {"name": "infra-doppler", "slug": "sa-1"},
                {"name": "other", "slug": "sa-2"},
            ]
        )

    def __call__(self, method: str, path: str, body: Any) -> Any:
        self.calls.append((method, path, body))
        if path == "/v3/workplace/service_accounts":
            return {"service_accounts": self.accounts}
        if method == "POST":
            return {"api_key": "dp.sa.new", "api_token": {"slug": "tok-new"}}
        if method == "GET":
            return {
                "api_tokens": [
                    {"slug": "tok-new", "name": "github-infra-doppler-2026-12"},
                    {"slug": "tok-old", "name": "github-infra-doppler-2025-12"},
                ]
            }
        return None


def test_a_service_token_is_created_named_by_month_on_its_config() -> None:
    cli = FakeCli()
    new = minting.DopplerServiceToken(SPEC, cli).mint(TODAY)
    assert new.value == "dp.st.new" and new.slug == "new"
    assert cli.calls == [
        [
            "doppler",
            "configs",
            "tokens",
            "create",
            "api-spotify-write-2026-12",
            "--project",
            "spotify",
            "--config",
            "prd",
            "--access",
            "read/write",
            "--json",
        ]
    ]


def test_a_minted_value_is_kept_out_of_its_repr() -> None:
    new = minting.DopplerServiceToken(SPEC, FakeCli()).mint(TODAY)
    assert "dp.st.new" not in repr(new)


def test_a_service_tokens_access_defaults_to_read() -> None:
    cli = FakeCli()
    spec = {k: v for k, v in SPEC.items() if k != "access"}
    minting.DopplerServiceToken(spec, cli).mint(TODAY)
    assert cli.calls[0][cli.calls[0].index("--access") + 1] == "read"


def test_an_unknown_access_is_refused() -> None:
    with pytest.raises(minting.MintError, match="access"):
        minting.DopplerServiceToken({**SPEC, "access": "admin"}, FakeCli())


def test_a_create_answer_without_a_token_is_an_error_without_the_answer() -> None:
    cli = FakeCli(created={"slug": "new", "note": "secret-ish"})
    with pytest.raises(minting.MintError) as err:
        minting.DopplerServiceToken(SPEC, cli).mint(TODAY)
    assert "secret-ish" not in str(err.value)


def test_the_other_tokens_leave_out_the_new_one() -> None:
    cli = FakeCli(
        listed=[
            {"slug": "new", "name": "api-spotify-write-2026-12"},
            {"slug": "old", "name": "api", "created_at": "2025-10-22"},
        ]
    )
    others = minting.DopplerServiceToken(SPEC, cli).others("new")
    assert others == [minting.Token("old", "api", "2025-10-22")]
    assert cli.calls[0] == [
        "doppler",
        "configs",
        "tokens",
        "--project",
        "spotify",
        "--config",
        "prd",
        "--json",
    ]


def test_a_service_token_is_revoked_by_slug_on_its_config() -> None:
    cli = FakeCli()
    minting.DopplerServiceToken(SPEC, cli).revoke("old")
    assert cli.calls == [
        [
            "doppler",
            "configs",
            "tokens",
            "revoke",
            "old",
            "--project",
            "spotify",
            "--config",
            "prd",
            "--silent",
        ]
    ]


def test_a_service_account_token_is_minted_through_the_api() -> None:
    api = FakeApi()
    minter = minting.DopplerServiceAccountToken(
        {"service_account": "infra-doppler", "name": "github-infra-doppler"}, api
    )
    new = minter.mint(TODAY)
    assert new.value == "dp.sa.new" and new.slug == "tok-new"
    assert api.calls[-1] == (
        "POST",
        "/v3/workplace/service_accounts/service_account/sa-1/tokens",
        {"name": "github-infra-doppler-2026-12"},
    )


def test_a_service_account_tokens_others_and_revoke() -> None:
    api = FakeApi()
    minter = minting.DopplerServiceAccountToken(
        {"service_account": "infra-doppler", "name": "x"}, api
    )
    assert [t.slug for t in minter.others("tok-new")] == ["tok-old"]
    minter.revoke("tok-old")
    assert api.calls[-1] == (
        "DELETE",
        "/v3/workplace/service_accounts/service_account/sa-1/tokens/token/tok-old",
        None,
    )
    # The account is looked up once.
    assert sum(p == "/v3/workplace/service_accounts" for _, p, _ in api.calls) == 1


def test_a_service_account_that_is_not_found_is_an_error() -> None:
    minter = minting.DopplerServiceAccountToken(
        {"service_account": "missing", "name": "x"}, FakeApi()
    )
    with pytest.raises(minting.MintError, match="missing"):
        minter.mint(TODAY)


def test_for_entry_picks_the_minter_or_none() -> None:
    assert minting.for_entry({"kind": "manual"}, FakeCli(), FakeApi()) is None
    assert isinstance(
        minting.for_entry(
            {"mint": {"doppler-service-token": SPEC}}, FakeCli(), FakeApi()
        ),
        minting.DopplerServiceToken,
    )
    assert isinstance(
        minting.for_entry(
            {
                "mint": {
                    "doppler-service-account-token": {
                        "service_account": "a",
                        "name": "b",
                    }
                }
            },
            FakeCli(),
            FakeApi(),
        ),
        minting.DopplerServiceAccountToken,
    )


@pytest.mark.parametrize(
    "mint",
    [
        {"unknown-way": {}},
        {"doppler-service-token": SPEC, "doppler-service-account-token": {}},
        {"doppler-service-token": {"project": "p"}},
        "doppler",
    ],
)
def test_for_entry_refuses_a_bad_spec(mint: Any) -> None:
    with pytest.raises(minting.MintError):
        minting.for_entry({"mint": mint}, FakeCli(), FakeApi())


def test_choose_returns_the_picked_slugs(capsys: pytest.CaptureFixture[str]) -> None:
    tokens = [minting.Token("a", "one"), minting.Token("b", "two"), minting.Token("c")]
    answers = iter(["4", "x", "3, 1 1"])
    assert minting.choose(tokens, lambda prompt: next(answers)) == ["c", "a"]
    out = capsys.readouterr().out
    assert "1. one" in out and "3. (no name)" in out and "from 1 to 3" in out


def test_choose_with_a_blank_answer_revokes_nothing() -> None:
    assert minting.choose([minting.Token("a")], lambda prompt: "") == []


def test_choose_with_nothing_listed_asks_nothing() -> None:
    def never(prompt: str) -> str:
        raise AssertionError("asked")

    assert minting.choose([], never) == []
