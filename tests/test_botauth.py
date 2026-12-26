"""With WEB_BOT_AUTH_KEY, requests to sites are signed in this server's name."""

import base64
import json
import re

import httpx
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from siftdog.app import create_app
from siftdog.botauth import (
    DIRECTORY_PATH,
    DIRECTORY_TYPE,
    BotAuthError,
    Signer,
    authority,
    load_signer,
)
from siftdog.config import Settings
from siftdog.fetch import Fetcher
from siftdog.search import SearchService

AGENT = "https://search.example.com"
# The Ed25519 test key of RFC 9421 (B.1.4), which everyone has: Cloudflare's documentation signs
# its example request with it.
RFC_KEY = Ed25519PrivateKey.from_private_bytes(
    base64.urlsafe_b64decode("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU=")
)


def write_key(tmp_path, key=None) -> str:
    key = key or Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path = tmp_path / "bot-auth.pem"
    path.write_bytes(pem)
    return str(path)


def verify(signer: Signer, headers, lines: list[str]) -> dict[str, str]:
    """Check a signature over `lines` as a site would, from the headers alone and the public
    key; its parameters."""
    label, params = headers["signature-input"].split("=", 1)
    signature = base64.b64decode(headers["signature"].removeprefix(f"{label}=:").removesuffix(":"))
    base = "\n".join([*lines, f'"@signature-params": {params}'])
    signer._key.public_key().verify(signature, base.encode())  # raises if it doesn't match
    return dict(re.findall(r';(\w+)="?([^";]+)"?', params))


def test_a_request_is_signed_as_cloudflares_documentation_signs_its_example():
    signer = Signer(RFC_KEY, "https://signature-agent.test")
    assert signer.key_id == "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
    nonce = (
        "e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg=="
    )
    import siftdog.botauth as botauth

    lasts, botauth.LASTS = botauth.LASTS, 3600  # the example's signature lasts an hour
    try:
        headers = signer.headers("https://example.com/", now=1735689600, nonce=nonce)
    finally:
        botauth.LASTS = lasts
    assert headers["Signature-Agent"] == '"https://signature-agent.test"'
    assert headers["Signature-Input"] == (
        'sig1=("@authority" "signature-agent");created=1735689600'
        ';keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519"'
        f';expires=1735693200;nonce="{nonce}";tag="web-bot-auth"'
    )
    assert headers["Signature"] == (
        "sig1=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3"
        "rLWBA==:"
    )


def test_a_signature_is_for_one_host_and_one_minute():
    signer = Signer(Ed25519PrivateKey.generate(), AGENT)
    headers = {
        k.lower(): v for k, v in signer.headers("https://Docs.Example.com/a", now=1000).items()
    }
    lines = ['"@authority": docs.example.com', f'"signature-agent": "{AGENT}"']
    params = verify(signer, headers, lines)
    assert (params["created"], params["expires"], params["tag"]) == ("1000", "1060", "web-bot-auth")
    assert params["keyid"] == signer.key_id and len(base64.b64decode(params["nonce"])) == 64
    with pytest.raises(InvalidSignature):  # not another host's
        verify(signer, headers, ['"@authority": other.example.org', lines[1]])
    again = signer.headers("https://docs.example.com/a", now=1000)
    assert again["Signature"] != headers["signature"]  # a new nonce each time


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://Example.com/x", "example.com"),
        ("https://example.com:443/x", "example.com"),
        ("http://example.com:80/", "example.com"),
        ("https://example.com:8443/", "example.com:8443"),
        ("http://example.com:443/", "example.com:443"),
        ("https://[2001:DB8::1]:8443/", "[2001:db8::1]:8443"),
        ("https://user:secret@example.com/", "example.com"),
        ("https://bücher.example/x", "xn--bcher-kva.example"),
    ],
)
def test_the_host_is_signed_as_the_site_sees_it(url, host):
    assert authority(url) == host


async def test_every_hop_of_a_fetch_is_signed_for_its_own_host(tmp_path):
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.host == "docs.example.com":
            return httpx.Response(302, headers={"location": "https://other.example.org/x"})
        return httpx.Response(200, html="<p>hi</p>")

    settings = Settings(
        web_bot_auth_key=write_key(tmp_path),
        web_bot_auth_agent=AGENT,
        allow_private_networks=True,
        _env_file=None,
    )
    fetcher = Fetcher(httpx.AsyncClient(transport=httpx.MockTransport(handler)), settings)
    await fetcher.fetch("https://docs.example.com/")
    assert [r.url.host for r in seen] == ["docs.example.com", "other.example.org"]
    for request in seen:
        assert request.headers["user-agent"].startswith("siftdog/")
        lines = [f'"@authority": {request.url.host}', f'"signature-agent": "{AGENT}"']
        verify(fetcher.signer, request.headers, lines)

    # A page's script can't put its own signature on a file the browser asks for.
    seen.clear()
    forged = {"Signature": "sig1=:AAAA:", "Signature-Agent": '"https://evil.example"'}
    await fetcher.fetch_resource("https://other.example.org/app.js", headers=forged)
    assert seen[0].headers["signature-agent"] == f'"{AGENT}"'
    verify(fetcher.signer, seen[0].headers, ['"@authority": other.example.org', lines[1]])


async def test_requests_are_not_signed_unless_asked():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, html="<p>hi</p>")

    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=httpx.MockTransport(handler)), settings)
    await fetcher.fetch("https://docs.example.com/")
    assert fetcher.signer is None
    assert not {"signature", "signature-input", "signature-agent"} & set(seen[0].headers)


def client(settings: Settings) -> TestClient:
    web = httpx.MockTransport(lambda request: httpx.Response(404))
    fetcher = Fetcher(httpx.AsyncClient(transport=web), settings)
    return TestClient(create_app(settings, SearchService(None, fetcher, None)))


def test_the_server_publishes_its_key_signed_and_without_an_api_key(tmp_path):
    settings = Settings(
        web_bot_auth_key=write_key(tmp_path),
        web_bot_auth_agent=AGENT,
        api_keys=["k"],
        allow_private_networks=True,
        _env_file=None,
    )
    with client(settings) as api:
        signer = api.app.state.service.fetcher.signer
        answer = api.get(DIRECTORY_PATH, headers={"Host": "Search.Example.com"})
    assert answer.status_code == 200
    assert answer.headers["content-type"] == DIRECTORY_TYPE
    (key,) = answer.json()["keys"]
    assert key == {"kty": "OKP", "crv": "Ed25519", "x": signer.jwk["x"]}  # never the private part
    params = verify(signer, answer.headers, ['"@authority";req: search.example.com'])
    assert params["tag"] == "http-message-signatures-directory" and params["keyid"] == signer.key_id
    assert int(params["expires"]) > int(params["created"])
    assert "PRIVATE" not in answer.text and json.loads(answer.text)


def test_no_key_is_published_when_requests_are_not_signed():
    with client(Settings(allow_private_networks=True, _env_file=None)) as api:
        assert api.get(DIRECTORY_PATH).status_code == 404


def test_settings_that_cannot_sign_stop_the_server(tmp_path):
    assert load_signer("", " ") is None
    path = write_key(tmp_path)
    with pytest.raises(BotAuthError, match="go together"):
        load_signer(path, "")
    with pytest.raises(BotAuthError, match="go together"):
        load_signer("", AGENT)
    with pytest.raises(BotAuthError, match="cannot read WEB_BOT_AUTH_KEY"):
        load_signer(str(tmp_path / "missing.pem"), AGENT)
    for agent in ("http://search.example.com", "search.example.com", f"{AGENT}/dir", "https://"):
        with pytest.raises(BotAuthError, match="WEB_BOT_AUTH_AGENT must be an https address"):
            load_signer(path, agent)
    assert load_signer(path, "https://Search.Example.com/").agent == AGENT

    (tmp_path / "text.pem").write_text("not a key")
    with pytest.raises(BotAuthError, match="not an unencrypted PEM key"):
        load_signer(str(tmp_path / "text.pem"), AGENT)
    other = write_key(tmp_path, ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(BotAuthError, match="not an Ed25519 key"):
        load_signer(other, AGENT)


def test_an_agent_address_that_is_not_ascii_is_refused():
    with pytest.raises(BotAuthError, match="ASCII"):
        Signer(Ed25519PrivateKey.generate(), "https://bücher.example")
