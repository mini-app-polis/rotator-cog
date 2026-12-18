"""Minting a manual secret with the provider's CLI or API, against fakes."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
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


def test_choose_returns_the_picked_slugs() -> None:
    tokens = [minting.Token("a", "one"), minting.Token("b", "two"), minting.Token("c")]
    answers = iter(["4", "x", "3, 1 1"])
    said: list[str] = []
    assert minting.choose(tokens, lambda prompt: next(answers), said.append) == [
        "c",
        "a",
    ]
    out = "".join(f"{line}\n" for line in said)
    assert "1. one" in out and "3. (no name)" in out and "from 1 to 3" in out


def test_choose_with_a_blank_answer_revokes_nothing() -> None:
    assert minting.choose([minting.Token("a")], lambda prompt: "", print) == []


def test_choose_with_nothing_listed_asks_nothing() -> None:
    def never(prompt: str) -> str:
        raise AssertionError("asked")

    assert minting.choose([], never, print) == []


RAILWAY_SPEC = {
    "project_id": "proj-1",
    "environment": "production",
    "name": "github-iac",
}


class FakeRailway:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.tokens = [
            {
                "id": "t-old",
                "name": "github-iac-2025-12",
                "createdAt": "2025-12-01",
                "environmentId": "env-p",
            },
            {
                "id": "t-dev",
                "name": "rotator-dev-2026-01",
                "createdAt": "2026-01-01",
                "environmentId": "env-d",
            },
            {
                "id": "t-other",
                "name": "api-redeploy-2026-10",
                "createdAt": "2026-10-01",
                "environmentId": "env-p",
            },
        ]

    def __call__(self, cmd: list[str]) -> str:
        assert cmd[:7] == [
            "env",
            "-u",
            "RAILWAY_TOKEN",
            "-u",
            "RAILWAY_API_TOKEN",
            "railway",
            "api",
        ]
        document, variables = cmd[7], json.loads(cmd[cmd.index("--variables") + 1])
        self.calls.append((document, variables))
        if "environments" in document:
            nodes = [
                {"id": "env-p", "name": "production"},
                {"id": "env-d", "name": "development"},
            ]
            return json.dumps(
                {
                    "data": {
                        "project": {
                            "environments": {"edges": [{"node": n} for n in nodes]}
                        }
                    }
                }
            )
        if "projectTokenCreate" in document:
            self.tokens.append(
                {
                    **variables["input"],
                    "id": "t-new",
                    "createdAt": "2026-12-18",
                    "environmentId": variables["input"]["environmentId"],
                }
            )
            return json.dumps({"data": {"projectTokenCreate": "rw-new-value"}})
        if "projectTokens" in document:
            return json.dumps(
                {
                    "data": {
                        "projectTokens": {"edges": [{"node": t} for t in self.tokens]}
                    }
                }
            )
        if "projectTokenDelete" in document:
            return json.dumps({"data": {"projectTokenDelete": True}})
        raise AssertionError(document)


def test_a_railway_project_token_is_created_for_its_environment() -> None:
    railway = FakeRailway()
    new = minting.RailwayProjectToken(RAILWAY_SPEC, railway).mint(TODAY)
    assert new.value == "rw-new-value" and new.slug == "t-new"
    (create,) = [v for d, v in railway.calls if "projectTokenCreate" in d]
    assert create == {
        "input": {
            "projectId": "proj-1",
            "environmentId": "env-p",
            "name": "github-iac-2026-12",
        }
    }


def test_a_railway_tokens_others_are_its_environments_only() -> None:
    railway = FakeRailway()
    minter = minting.RailwayProjectToken(RAILWAY_SPEC, railway)
    assert [t.slug for t in minter.others("t-new")] == ["t-old", "t-other"]
    minter.revoke("t-old")
    assert railway.calls[-1] == (
        "mutation($id: String!) { projectTokenDelete(id: $id) }",
        {"id": "t-old"},
    )


def test_an_unknown_railway_environment_is_an_error() -> None:
    minter = minting.RailwayProjectToken(
        {**RAILWAY_SPEC, "environment": "staging"}, FakeRailway()
    )
    with pytest.raises(minting.MintError, match="staging"):
        minter.mint(TODAY)


def test_a_railway_answer_without_the_token_is_an_error() -> None:
    def no_token(cmd: list[str]) -> str:
        if "environments" in cmd[7]:
            return FakeRailway()(cmd)
        return json.dumps({"errors": [{"message": "Not Authorized"}]})

    with pytest.raises(minting.MintError, match="no project token"):
        minting.RailwayProjectToken(RAILWAY_SPEC, no_token).mint(TODAY)


CURRENT_KEY = json.dumps(
    {"client_email": "fleet@proj.iam.gserviceaccount.com", "private_key_id": "k-old"}
)


class FakeGcloud:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str]) -> str:
        self.calls.append(cmd)
        if cmd[4] == "create":
            Path(cmd[5]).write_text(
                json.dumps(
                    {
                        "private_key_id": "k-new",
                        "private_key": "x",
                        "client_email": "fleet@proj.iam.gserviceaccount.com",
                    },
                    indent=2,
                )
            )
            return ""
        if cmd[4] == "list":
            return json.dumps(
                [
                    {
                        "name": "projects/p/serviceAccounts/fleet/keys/k-old",
                        "validAfterTime": "2025-10-23",
                    },
                    {
                        "name": "projects/p/serviceAccounts/fleet/keys/k-new",
                        "validAfterTime": "2026-12-18",
                    },
                ]
            )
        return ""


def test_a_google_key_is_created_for_the_current_keys_account_and_stored_on_one_line() -> (
    None
):
    gcloud = FakeGcloud()
    new = minting.GcloudServiceAccountKey(gcloud, lambda: CURRENT_KEY).mint(TODAY)
    assert new.slug == "k-new"
    assert "\n" not in new.value and json.loads(new.value)["private_key_id"] == "k-new"
    create = gcloud.calls[0]
    assert create[:5] == ["gcloud", "iam", "service-accounts", "keys", "create"]
    assert "--iam-account=fleet@proj.iam.gserviceaccount.com" in create
    # The key file is gone once read.
    assert not Path(create[5]).exists()


def test_a_google_keys_others_and_revoke() -> None:
    gcloud = FakeGcloud()
    minter = minting.GcloudServiceAccountKey(gcloud, lambda: CURRENT_KEY)
    assert [t.slug for t in minter.others("k-new")] == ["k-old"]
    minter.revoke("k-old")
    assert gcloud.calls[-1] == [
        "gcloud",
        "iam",
        "service-accounts",
        "keys",
        "delete",
        "k-old",
        "--iam-account=fleet@proj.iam.gserviceaccount.com",
        "--quiet",
    ]


def test_a_google_key_needs_a_current_key_naming_its_account() -> None:
    with pytest.raises(minting.MintError, match="no current key"):
        minting.GcloudServiceAccountKey(FakeGcloud(), None).mint(TODAY)
    with pytest.raises(minting.MintError, match="names no service account"):
        minting.GcloudServiceAccountKey(FakeGcloud(), lambda: "{}").mint(TODAY)


class UnreadableGcloud(FakeGcloud):
    """gcloud reports a key created but leaves a file that is not a key."""

    def __init__(self, written: str) -> None:
        super().__init__()
        self.written = written

    def __call__(self, cmd: list[str]) -> str:
        self.calls.append(cmd)
        if cmd[4] == "create":
            Path(cmd[5]).write_text(self.written)
        return ""


@pytest.mark.parametrize("written", ["not json", json.dumps({"private_key": "x"})])
def test_a_google_key_that_cannot_be_read_back_says_where_to_find_and_delete_it(
    written: str,
) -> None:
    gcloud = UnreadableGcloud(written)
    with pytest.raises(minting.MintError) as err:
        minting.GcloudServiceAccountKey(gcloud, lambda: CURRENT_KEY).mint(TODAY)
    message = str(err.value)
    assert "may exist unused" in message
    assert "keys list --iam-account=fleet@proj.iam.gserviceaccount.com" in message
    # The error names where the key is, never a value.
    assert "private_key" not in message and "not json" not in message


def test_for_entry_builds_the_railway_and_google_minters() -> None:
    assert isinstance(
        minting.for_entry(
            {"mint": {"railway-project-token": RAILWAY_SPEC}}, FakeCli(), FakeApi()
        ),
        minting.RailwayProjectToken,
    )
    assert isinstance(
        minting.for_entry(
            {"mint": {"gcloud-service-account-key": {}}}, FakeCli(), FakeApi()
        ),
        minting.GcloudServiceAccountKey,
    )


def test_choose_puts_this_secrets_tokens_first_and_marks_them() -> None:
    tokens = [
        minting.Token("o", "api-redeploy-2026-10"),
        minting.Token("m", "github-iac-2025-12"),
    ]
    said: list[str] = []
    assert minting.choose(tokens, lambda prompt: "1", said.append, "github-iac") == [
        "m"
    ]
    out = "".join(f"{line}\n" for line in said)
    assert "1. github-iac-2025-12" in out and "named like this secret's" in out
    assert "2. api-redeploy-2026-10  created ?\n" in out


OLD_HOOK = "https://discord.com/api/webhooks/111/old-token"


class FakeDiscord:
    def __init__(self, create: Any = None) -> None:
        self.calls: list[tuple[str, str, dict, Any]] = []
        self.create = (
            create if create is not None else {"id": "222", "token": "new-token"}
        )

    def __call__(self, method: str, url: str, headers: dict, body: Any) -> Any:
        self.calls.append((method, url, dict(headers), body))
        if method == "GET":
            return {"id": "111", "channel_id": "c-9", "name": "errors"}
        if method == "POST":
            return self.create
        return None


def _discord(http: FakeDiscord) -> minting.DiscordWebhook:
    return minting.DiscordWebhook(
        {"bot_token": "DISCORD_BOT_TOKEN"},
        http,
        lambda: OLD_HOOK + "\n",
        lambda name: {"DISCORD_BOT_TOKEN": "bot-secret"}[name],
    )


def test_a_webhook_is_made_by_the_bot_in_the_old_ones_channel_with_its_name() -> None:
    http = FakeDiscord()
    new = _discord(http).mint(TODAY)
    assert new.value == "https://discord.com/api/webhooks/222/new-token"
    assert new.slug == "222"
    method, url, headers, body = http.calls[-1]
    assert (method, url) == (
        "POST",
        "https://discord.com/api/v10/channels/c-9/webhooks",
    )
    assert headers == {"Authorization": "Bot bot-secret"} and body == {"name": "errors"}


def test_the_old_webhook_is_offered_and_deleted_with_its_own_url() -> None:
    http = FakeDiscord()
    minter = _discord(http)
    minter.mint(TODAY)
    assert minter.others("222") == [minting.Token("111", "errors", "")]
    minter.revoke("111")
    assert http.calls[-1] == ("DELETE", OLD_HOOK, {}, None)


def test_only_the_replaced_webhook_can_be_deleted() -> None:
    minter = _discord(FakeDiscord())
    with pytest.raises(minting.MintError, match="only the webhook"):
        minter.revoke("999")


def test_a_refused_webhook_is_a_mint_error() -> None:
    with pytest.raises(minting.MintError, match="no webhook"):
        _discord(FakeDiscord(create={"message": "Missing Permissions"})).mint(TODAY)


def test_a_webhook_needs_its_bot_token_named() -> None:
    with pytest.raises(minting.MintError, match="bot_token"):
        minting.for_entry({"mint": {"discord-webhook": {}}}, FakeCli(), FakeApi())
