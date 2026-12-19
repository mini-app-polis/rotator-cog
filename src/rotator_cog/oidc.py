"""A Doppler token for the worker, traded for an AWS STS identity token.

    POST https://sts.<region>.amazonaws.com/   Action=GetWebIdentityToken
    POST https://api.doppler.com/v3/auth/oidc  {identity, token} -> {token}

STS signs a token naming the worker's role (the account's outbound identity
federation, turned on in infra), for Doppler's audience only. Doppler's
rotator identity trusts that issuer for that role alone, and gives back a
short-lived token of the rotator service account, which reads and writes the
vault's prd and dev configs. Nothing is stored: no Doppler token to rotate.

The STS call is signed with botocore, which ships in the Lambda runtime with
boto3, rather than through boto3's client: a runtime's bundled SDK may
predate GetWebIdentityToken, and the signed Query request does not depend on
its service model. botocore is imported only here, and only when called.

No error raised here carries a token, a response body or AWS's error text:
names and status codes only. Nothing here logs.
"""

from __future__ import annotations

import importlib
import os
import time
from typing import Any
from urllib.parse import urlencode
from xml.etree import ElementTree

import httpx

#: The audience both sides agree on: infra's IAM condition and the Doppler
#: identity's aud claim.
AUDIENCE = "https://api.doppler.com"
#: What the worker's role may ask for (infra's IAM conditions).
SIGNING_ALGORITHM = "ES384"
DURATION_SECONDS = 300

DOPPLER_URL = "https://api.doppler.com/v3/auth/oidc"
TIMEOUT_SECONDS = 15.0
#: Tried as often, and for the same answers, as the worker's Doppler calls.
ATTEMPTS = 3
RETRY_WAIT_SECONDS = 2.0
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})


class OidcError(RuntimeError):
    """A token could not be had. Names the step and a status, never a value."""


def _region() -> str:
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if not region:
        raise OidcError("AWS_REGION is not set")
    return region


def _signed_headers(url: str, body: str, region: str) -> dict[str, str]:
    """SigV4 headers for an STS POST, with the function role's credentials."""
    session = importlib.import_module("botocore.session").get_session()
    credentials = session.get_credentials()
    if credentials is None:
        raise OidcError("no AWS credentials to sign the STS request with")
    awsrequest = importlib.import_module("botocore.awsrequest")
    auth = importlib.import_module("botocore.auth")
    request = awsrequest.AWSRequest(
        method="POST",
        url=url,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
    )
    auth.SigV4Auth(credentials.get_frozen_credentials(), "sts", region).add_auth(
        request
    )
    return dict(request.headers.items())


def _post(client: httpx.Client, what: str, url: str, **kwargs: Any) -> httpx.Response:
    for attempt in range(1, ATTEMPTS + 1):
        last = attempt == ATTEMPTS
        try:
            response = client.post(url, **kwargs)
        except httpx.TransportError as exc:
            if last:
                raise OidcError(f"{what}: {type(exc).__name__}") from None
        except httpx.HTTPError as exc:
            raise OidcError(f"{what}: {type(exc).__name__}") from None
        else:
            if response.status_code not in RETRY_STATUSES or last:
                return response
        time.sleep(RETRY_WAIT_SECONDS)
    raise AssertionError("unreachable")  # pragma: no cover


def sts_token(
    *,
    region: str | None = None,
    signer: Any = _signed_headers,
    transport: httpx.BaseTransport | None = None,
) -> str:
    """A JWT from STS naming the worker's role, for Doppler's audience."""
    # no-retry: the request goes through _post, which tries it ATTEMPTS times.
    region = region or _region()
    url = f"https://sts.{region}.amazonaws.com/"
    body = urlencode(
        {
            "Action": "GetWebIdentityToken",
            "Version": "2011-06-15",
            "Audience.member.1": AUDIENCE,
            "SigningAlgorithm": SIGNING_ALGORITHM,
            "DurationSeconds": str(DURATION_SECONDS),
        }
    )
    what = "get an STS web identity token"
    # Signed per attempt would be needed only past the signature's 5-minute
    # validity; three tries two seconds apart stay well inside it.
    headers = signer(url, body, region)
    with httpx.Client(timeout=TIMEOUT_SECONDS, transport=transport) as client:
        response = _post(client, what, url, content=body, headers=headers)
    if response.status_code != 200:
        raise OidcError(f"{what}: HTTP {response.status_code}")
    try:
        root = ElementTree.fromstring(response.content)
    except ElementTree.ParseError:
        raise OidcError(f"{what}: unexpected response") from None
    token = next(
        (e.text or "" for e in root.iter() if str(e.tag).endswith("}WebIdentityToken")),
        "",
    )
    if not token.strip():
        raise OidcError(f"{what}: no token in the response")
    return token.strip()


def exchange(
    identity: str, jwt: str, *, transport: httpx.BaseTransport | None = None
) -> str:
    """Doppler's short-lived token for ``identity``, traded for ``jwt``."""
    # no-retry: the request goes through _post, which tries it ATTEMPTS times.
    what = "trade the STS token at Doppler"
    with httpx.Client(timeout=TIMEOUT_SECONDS, transport=transport) as client:
        response = _post(
            client,
            what,
            DOPPLER_URL,
            json={"identity": identity, "token": jwt},
            headers={"Accept": "application/json"},
        )
    if response.status_code != 200:
        raise OidcError(f"{what}: HTTP {response.status_code}")
    try:
        token = response.json().get("token")
    except (ValueError, AttributeError):
        raise OidcError(f"{what}: unexpected response") from None
    if not isinstance(token, str) or not token.strip():
        raise OidcError(f"{what}: no token in the response")
    return token.strip()


def doppler_token(identity: str) -> str:
    """A Doppler token of the rotator service account, by way of STS."""
    return exchange(identity, sts_token())
