"""Requests signed in Siftdog's name: Web Bot Auth (HTTP Message Signatures for bots).

A site can't tell from a User-Agent who is asking: anyone can send any. With WEB_BOT_AUTH_KEY
and WEB_BOT_AUTH_AGENT set, every request Siftdog makes to a site is signed with an Ed25519 key
(RFC 9421), and says where the public key is published (the `Signature-Agent` header), so a
site, or the network in front of it, can check that the request is this server's. Networks that
keep a list of signed agents let a site allow one by name rather than refuse every bot.

The headers are the ones Cloudflare's verification reads (December 2026):

    Signature-Agent: "https://search.example.com"
    Signature-Input: sig1=("@authority" "signature-agent");created=...;keyid="...";alg="ed25519"
        ;expires=...;nonce="...";tag="web-bot-auth"
    Signature: sig1=:...:

`keyid` is the key's JWK thumbprint (RFC 7638). A signature is for one host and lasts a minute.

The public key is published as a key directory at
`<WEB_BOT_AUTH_AGENT>/.well-known/http-message-signatures-directory`, and its answer is signed
too. This server serves it there itself (see app.py), so WEB_BOT_AUTH_AGENT can be the server's
own public address.

The key is this server's identity to the sites it reads: keep it as secret as AUDIT_SIGNING_KEY.
It signs nothing an agent chooses but the host name.
"""

import base64
import hashlib
import json
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
DIRECTORY_TYPE = "application/http-message-signatures-directory+json"
LASTS = 60  # seconds a request's signature is good for
DIRECTORY_LASTS = 300  # and the directory's
_PORTS = {"http": 80, "https": 443}


class BotAuthError(ValueError):
    """WEB_BOT_AUTH_KEY or WEB_BOT_AUTH_AGENT can't be used. Raised at startup."""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def authority(url: str) -> str:
    """A URL's host as it is signed: lower case, with its port unless it is the scheme's own."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host.isascii():  # as httpx sends it: an internationalized name in its ASCII form
        host = httpx.URL(url).raw_host.decode("ascii")
    host = f"[{host}]" if ":" in host else host
    port = parts.port
    return host if port is None or port == _PORTS.get(parts.scheme) else f"{host}:{port}"


class Signer:
    def __init__(self, key: Ed25519PrivateKey, agent: str) -> None:
        """`agent` is where the key directory is: an https origin."""
        parts = urlsplit(agent)
        if parts.scheme != "https" or not parts.hostname or parts.path.strip("/") or parts.query:
            raise BotAuthError(
                "WEB_BOT_AUTH_AGENT must be an https address without a path, "
                "such as https://search.example.com"
            )
        if not agent.isascii():  # it goes in a header
            raise BotAuthError(
                "WEB_BOT_AUTH_AGENT must be written in ASCII: "
                "an internationalized name in its xn-- form"
            )
        self._key = key
        self.agent = f"https://{parts.netloc.lower()}"
        self.jwk = {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": _b64url(key.public_key().public_bytes_raw()),
        }
        # RFC 7638: the SHA-256 of the key's required members, in this order, without spaces.
        canonical = json.dumps(self.jwk, sort_keys=True, separators=(",", ":"))
        self.key_id = _b64url(hashlib.sha256(canonical.encode("ascii")).digest())

    def _sign(self, lines: list[str], params: str) -> str:
        base = "\n".join([*lines, f'"@signature-params": {params}'])
        return base64.b64encode(self._key.sign(base.encode("ascii"))).decode("ascii")

    def headers(self, url: str, *, now: float | None = None, nonce: str | None = None) -> dict:
        """The three headers that sign a request to `url`. `now` and `nonce` are for tests."""
        created = int(time.time() if now is None else now)
        nonce = nonce or base64.b64encode(os.urandom(64)).decode("ascii")
        agent = f'"{self.agent}"'
        params = (
            f'("@authority" "signature-agent");created={created};keyid="{self.key_id}"'
            f';alg="ed25519";expires={created + LASTS};nonce="{nonce}";tag="web-bot-auth"'
        )
        lines = [f'"@authority": {authority(url)}', f'"signature-agent": {agent}']
        return {
            "Signature-Agent": agent,
            "Signature-Input": f"sig1={params}",
            "Signature": f"sig1=:{self._sign(lines, params)}:",
        }

    def directory(self) -> bytes:
        """The key directory: a JWK Set with the public key."""
        return json.dumps({"keys": [self.jwk]}).encode("ascii")

    def directory_headers(self, host: str, *, now: float | None = None) -> dict:
        """The headers that sign the directory, as answered to a request for `host`."""
        created = int(time.time() if now is None else now)
        params = (
            f'("@authority";req);created={created};keyid="{self.key_id}";alg="ed25519"'
            f';expires={created + DIRECTORY_LASTS};tag="http-message-signatures-directory"'
        )
        lines = [f'"@authority";req: {host.lower()}']
        return {
            "Content-Type": DIRECTORY_TYPE,
            "Signature-Input": f"sig1={params}",
            "Signature": f"sig1=:{self._sign(lines, params)}:",
            "Cache-Control": f"max-age={DIRECTORY_LASTS // 5}",
        }


def load_signer(key_path: str, agent: str) -> Signer | None:
    """The signer the settings ask for; None when neither is set. Raises BotAuthError."""
    key_path, agent = key_path.strip(), agent.strip()
    if not key_path and not agent:
        return None
    if not (key_path and agent):
        raise BotAuthError("WEB_BOT_AUTH_KEY and WEB_BOT_AUTH_AGENT go together: set both")
    try:
        data = Path(key_path).expanduser().read_bytes()
    except OSError as e:
        raise BotAuthError(f"cannot read WEB_BOT_AUTH_KEY {key_path}: {e.strerror}") from e
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as e:
        raise BotAuthError(f"WEB_BOT_AUTH_KEY {key_path} is not an unencrypted PEM key") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise BotAuthError(f"WEB_BOT_AUTH_KEY {key_path} is not an Ed25519 key")
    return Signer(key, agent)
