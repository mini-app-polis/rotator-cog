"""The STS identity token and its trade at Doppler (oidc.py), against a
mocked transport and signer: nothing reaches AWS or Doppler."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from rotator_cog import oidc

JWT = "eyJhbGciOiJFUzM4NCJ9.sts-test-jwt.sig"
DOPPLER_TOKEN = "dp.sa.rotator-test-token"
IDENTITY = "11111111-2222-3333-4444-555555555555"

STS_OK = (
    '<GetWebIdentityTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
    "<GetWebIdentityTokenResult>"
    f"<WebIdentityToken>{JWT}</WebIdentityToken>"
    "<Expiration>2026-12-18T23:59:59Z</Expiration>"
    "</GetWebIdentityTokenResult>"
    "</GetWebIdentityTokenResponse>"
)


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oidc.time, "sleep", lambda _s: None)


def _signer(calls: list[tuple[str, str, str]]) -> Any:
    def sign(url: str, body: str, region: str) -> dict[str, str]:
        calls.append((url, body, region))
        return {
            "Authorization": "AWS4-HMAC-SHA256 test",
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
        }

    return sign


def test_the_sts_request_asks_for_dopplers_audience_es384_and_five_minutes() -> None:
    signed: list[tuple[str, str, str]] = []
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text=STS_OK)

    token = oidc.sts_token(
        region="us-east-2",
        signer=_signer(signed),
        transport=httpx.MockTransport(handle),
    )

    assert token == JWT
    ((url, body, region),) = signed
    assert url == "https://sts.us-east-2.amazonaws.com/" and region == "us-east-2"
    params = parse_qs(body)
    assert params == {
        "Action": ["GetWebIdentityToken"],
        "Version": ["2011-06-15"],
        "Audience.member.1": ["https://api.doppler.com"],
        "SigningAlgorithm": ["ES384"],
        "DurationSeconds": ["300"],
    }
    (request,) = seen
    assert request.method == "POST" and str(request.url) == url
    assert request.content.decode() == body
    assert request.headers["Authorization"] == "AWS4-HMAC-SHA256 test"


def test_sts_refusing_names_the_status_and_not_the_body() -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text=f"<Error>{JWT} AccessDenied</Error>")

    with pytest.raises(oidc.OidcError) as caught:
        oidc.sts_token(
            region="us-east-2",
            signer=_signer([]),
            transport=httpx.MockTransport(handle),
        )
    assert "HTTP 403" in str(caught.value)
    assert JWT not in str(caught.value)


def test_sts_is_asked_again_when_it_is_briefly_unavailable() -> None:
    answers = iter([httpx.Response(503), httpx.Response(200, text=STS_OK)])

    token = oidc.sts_token(
        region="us-east-2",
        signer=_signer([]),
        transport=httpx.MockTransport(lambda _r: next(answers)),
    )
    assert token == JWT


def test_an_sts_answer_without_a_token_is_an_error() -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<GetWebIdentityTokenResponse/>")

    with pytest.raises(oidc.OidcError, match="no token"):
        oidc.sts_token(
            region="us-east-2",
            signer=_signer([]),
            transport=httpx.MockTransport(handle),
        )


def test_no_region_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    with pytest.raises(oidc.OidcError, match="AWS_REGION"):
        oidc.sts_token(signer=_signer([]))


def test_the_exchange_sends_the_identity_and_jwt_and_returns_dopplers_token() -> None:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200, json={"success": True, "token": DOPPLER_TOKEN, "expires_at": "x"}
        )

    assert (
        oidc.exchange(IDENTITY, JWT, transport=httpx.MockTransport(handle))
        == DOPPLER_TOKEN
    )
    (request,) = seen
    assert str(request.url) == "https://api.doppler.com/v3/auth/oidc"
    assert json.loads(request.content) == {"identity": IDENTITY, "token": JWT}


def test_doppler_refusing_names_the_status_and_no_token() -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"messages": [JWT]})

    with pytest.raises(oidc.OidcError) as caught:
        oidc.exchange(IDENTITY, JWT, transport=httpx.MockTransport(handle))
    assert "HTTP 401" in str(caught.value)
    assert JWT not in str(caught.value)
    assert caught.value.__cause__ is None


def test_a_doppler_answer_without_a_token_is_an_error() -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": True})

    with pytest.raises(oidc.OidcError, match="no token"):
        oidc.exchange(IDENTITY, JWT, transport=httpx.MockTransport(handle))


def test_doppler_token_trades_the_sts_token(monkeypatch: pytest.MonkeyPatch) -> None:
    traded: list[tuple[str, str]] = []
    monkeypatch.setattr(oidc, "sts_token", lambda: JWT)
    monkeypatch.setattr(
        oidc, "exchange", lambda i, j: traded.append((i, j)) or DOPPLER_TOKEN
    )
    assert oidc.doppler_token(IDENTITY) == DOPPLER_TOKEN
    assert traded == [(IDENTITY, JWT)]
