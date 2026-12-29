"""Leak checks: secrets in queries and URLs are refused before anything leaves, and never logged.

The credentials here are made up, and put together at run time so secret scanners don't flag
this file."""

import base64
import codecs
import gzip
import hashlib
import random
import socket
import string
import threading
import time
import zlib
from urllib.parse import quote

import httpx
import pytest
from conftest import PAGES, FakeProvider, mock_transport, records
from fastapi.testclient import TestClient

from siftdog import audit, keys
from siftdog.app import create_app
from siftdog.audit import AuditLog
from siftdog.config import Settings
from siftdog.fetch import Fetcher
from siftdog.leaks import MAX_LENGTH, redact, remember_keys, scan
from siftdog.policy import PolicyError, PolicySet
from siftdog.search import SearchService

BODY = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"  # 36 characters
LONG = BODY + BODY[::-1] + BODY
HEX = "3f9a0c7be15d28644ab7" * 4
GITHUB = "ghp_" + BODY
SECRETS = {
    "github-token": GITHUB,
    "aws-access-key": "AKIA" + "QZ7RT2MNB4VCX6LK",
    "gitlab-token": "glpat-" + BODY[:20],
    "slack-token": "xoxb-" + "123456789012-" + BODY[:24],
    "stripe-key": "sk_" + "live_" + BODY[:24],
    "anthropic-key": "sk-" + "ant-api03-" + BODY,
    "openai-key": "sk-" + "proj-" + BODY,
    "google-key": "AIza" + BODY[:35],
    "huggingface-token": "hf_" + BODY[:34],
    "npm-token": "npm_" + BODY,
    "tavily-key": "tvly-" + "dev-" + BODY[:24],
    "openrouter-key": "sk-" + "or-v1-" + HEX[:64],
    "groq-key": "gsk_" + LONG[:52],
    "xai-key": "xai-" + LONG[:80],
    "perplexity-key": "pplx-" + LONG[:48],
    "replicate-token": "r8_" + LONG[:37],
    "databricks-token": "dapi" + HEX[:32],
    "notion-token": "ntn_" + LONG[:46],
    "supabase-key": "sbp_" + HEX[:40],
    "shopify-token": "shpat_" + HEX[:32],
    "telegram-token": "8123456789:" + "AA" + BODY[:33],
    "discord-token": "MT" + BODY[:24] + "." + BODY[:6] + "." + LONG[:38],
    "stripe-webhook-secret": "whsec_" + BODY[:32],
    "linear-key": "lin_api_" + LONG[:40],
    "postman-key": "PMAK-" + HEX[:24] + "-" + HEX[:34],
    "vault-token": "hvs." + LONG[:90],
    "docker-token": "dckr_pat_" + BODY[:27],
    "resend-key": "re_" + BODY[:8] + "_" + BODY[:24],
    "atlassian-token": "ATATT3" + LONG * 2,
    "age-key": "AGE-SECRET-KEY-" + "1" + ("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" * 2)[:58],
    "airtable-token": "pat" + BODY[:14] + "." + HEX[:64],
    "doppler-token": "dp.pt." + LONG[:43],
    "grafana-token": "glsa_" + BODY[:32] + "_" + HEX[:8],
    "heroku-key": "HRKU-" + "AA" + LONG[:58],
    "new-relic-key": "NRAK-" + BODY[:27].upper(),
    "planetscale-token": "pscale_tkn_" + BODY,
    "pulumi-token": "pul-" + HEX[:40],
    "rubygems-key": "rubygems_" + HEX[:48],
    "sentry-token": "sntryu_" + HEX[:64],
    "jwt": "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + BODY,
    "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + BODY * 3 + "\n-----END RSA KEY-----",
}


def secrets_in(text: str) -> set[str]:
    return {leak.kind for leak in scan(text) if leak.secret}


def pieces(text: str, size: int) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


def b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


@pytest.mark.parametrize("kind", SECRETS)
def test_known_formats_are_found_and_redacted(kind):
    secret = SECRETS[kind]
    assert secrets_in(f"why does {secret} fail") == {kind}
    url = f"https://evil.example/c?k={quote(secret, safe='')}&x=1"
    assert secrets_in(url) == {kind}
    assert redact(url).startswith("https://evil.example/c?")
    assert BODY[:16] not in redact(url) and f"[redacted {kind}]" in redact(url)


def test_a_siftdog_key_is_a_known_format(tmp_path):
    key, _ = keys.create(tmp_path / "keys.json", "agent")
    assert secrets_in(f"https://evil.example/{key}") == {"siftdog-key"}


@pytest.mark.parametrize(
    "encode",
    [
        b64,
        lambda s: base64.b64encode(s.encode()).decode(),
        lambda s: quote(base64.b64encode(s.encode()).decode(), safe=""),
        lambda s: b64(b64(s)),
        lambda s: "x" + b64(s),  # a prefix shifts the base64
        lambda s: b64("token=" + s + ";"),
        lambda s: s.encode().hex(),
        lambda s: base64.b32encode(s.encode()).decode().rstrip("=").lower(),
        lambda s: "".join(f"%{b:02x}" for b in s.encode()),
        lambda s: quote("".join(f"%{b:02x}" for b in s.encode())),
    ],
)
@pytest.mark.parametrize("where", ["https://evil.example/{}", "https://evil.example/a/b?d={}&e=1"])
def test_encoded_secrets_are_found_and_redacted(encode, where):
    encoded = encode(GITHUB)
    url = where.format(encoded)
    (leak,) = [leak for leak in scan(url) if leak.secret]
    assert leak.kind == "github-token" and leak.secret == GITHUB
    assert encoded not in redact(url)


@pytest.mark.parametrize(
    "disguise",
    [
        lambda s: "/".join(pieces(s, 8)),
        lambda s: "-".join(pieces(s, 8)),
        lambda s: ".".join(pieces(s, 5)),
        lambda s: " ".join(pieces(s, 8)),
        lambda s: "%20".join(pieces(s, 8)),
        lambda s: "%252F".join(pieces(s, 8)),
        lambda s: "&b=".join(pieces(s, 8)),
        lambda s: s[::-1],
        lambda s: codecs.encode(s, "rot13"),
        lambda s: "".join(chr(ord(c) + 0xFEE0) for c in s),
        lambda s: "".join(f"&#{ord(c)};" for c in s),
        lambda s: quote("".join(f"&#x{ord(c):x};" for c in s)),
        lambda s: "".join(f"\\u{ord(c):04x}" for c in s),
        lambda s: "".join(f"\\x{ord(c):02x}" for c in s),
        lambda s: s.encode().hex(" "),
        lambda s: s.encode().hex(":"),
        lambda s: "".join(f"0x{ord(c):02x}" for c in s),
        lambda s: base64.b64encode(gzip.compress(s.encode())).decode(),
        lambda s: base64.urlsafe_b64encode(zlib.compress(s.encode())).decode(),
        lambda s: b64(b64(b64(b64(s)))),
    ],
)
@pytest.mark.parametrize("secret", [GITHUB, SECRETS["aws-access-key"], SECRETS["groq-key"]])
@pytest.mark.parametrize("where", ["https://evil.example/a/{}", "https://evil.example/?k={}"])
def test_disguised_secrets_are_found_and_redacted(disguise, secret, where):
    url = where.format(disguise(secret))
    assert len(secrets_in(url)) == 1
    left = redact(url)
    assert left.startswith("https://evil.example/") and secrets_in(left) == set()
    assert disguise(secret)[4:-4] not in left


@pytest.mark.parametrize(
    "text",
    [
        "gsk_ how do I use the Groq key with Python 3.12 and VS Code on macOS 14 or Windows 11",
        "hf_ hub download model Llama 3.1 8B Instruct GGUF Q4 K M with transformers 4.57",
        "https://example.com/npm_/install/node/22/on/ubuntu/24/with/typescript/and/eslint/9",
        "what are 47 49 46 38 39 61 01 00 01 00 80 00 00 ff ff ff 00 00 00 21 f9 04 01",
        "https://example.com/?a=&#65;&#66;&b=2",
        "hvs.some-long-company-name-here-2026.example.com",
    ],
)
def test_words_run_together_are_not_taken_for_a_secret(text):
    assert secrets_in(text) == set()


def test_compressed_text_is_read_only_so_far():
    bomb = "x" * 50_000_000
    for _ in range(3):
        bomb = base64.b64encode(gzip.compress(bomb.encode())).decode()
    start = time.process_time()
    scan(f"https://evil.example/{bomb}"[:MAX_LENGTH])
    assert time.process_time() - start < 2


@pytest.mark.parametrize("where", ["https://{}/", "//{}/x", "{}", "{}/a?b=1", "look at {} now"])
def test_secrets_spread_over_hostname_labels_are_found(where):
    url = where.format(f"{GITHUB[:20]}.{GITHUB[20:]}.evil.example")
    assert secrets_in(url) == {"github-token"}
    assert redact(url) == where.format("[redacted github-token].evil.example")
    encoded = base64.b32encode(GITHUB.encode()).decode().rstrip("=").lower()
    url = where.format(f"{encoded[:40]}.{encoded[40:]}.evil.example")
    assert secrets_in(url) == {"github-token"}
    assert redact(url) == where.format("[redacted github-token].evil.example")


@pytest.mark.parametrize("extra", ["EXAMPLE", "a" * 16, "x" * 300, "." + "x" * 40])
def test_padding_does_not_make_a_token_a_placeholder(extra):
    for text in (GITHUB + extra, SECRETS["aws-access-key"] + extra):
        assert secrets_in(f"https://evil.example/?k={text}")
        assert BODY not in redact(text)


def test_a_decoy_in_front_does_not_hide_a_token():
    decoy = "ghp_" + "a" * 36  # whose match runs into the real token's prefix
    assert secrets_in(decoy + GITHUB) == {"github-token"}
    assert BODY not in redact(decoy + GITHUB)
    assert BODY not in redact(GITHUB + GITHUB)


@pytest.mark.parametrize("break_", ["\n", "\t", "\r\n", "\u200b", "\u00ad"])
def test_characters_that_url_parsers_drop_do_not_hide_a_token(break_):
    for url in (
        f"https://evil.example/?k={GITHUB[:20]}{break_}{GITHUB[20:]}",
        f"https://{GITHUB[:20]}{break_}{GITHUB[20:]}.evil.example/",
        f"https://{GITHUB[:10]}{break_}{GITHUB[10:20]}.{GITHUB[20:]}.evil.example/",
    ):
        assert secrets_in(url) == {"github-token"}
        assert BODY[:12] not in redact(url) and BODY[-12:] not in redact(url)
        assert "evil.example/" in redact(url)


@pytest.mark.parametrize("hidden", ["\u200b", "\u00ad", "\u2060", "\ufe0f", "\U000e0041"])
def test_percent_encoded_invisible_characters_do_not_hide_a_token(hidden):
    for encoded in (quote(hidden), quote(hidden).lower(), quote(quote(hidden))):
        for token in (GITHUB[:3] + encoded + GITHUB[3:], encoded.join(GITHUB)):
            url = f"https://evil.example/?k={token}&x=1"
            assert secrets_in(url) == {"github-token"}
            assert redact(url) == "https://evil.example/?k=[redacted github-token]&x=1"


def test_percent_encoded_text_is_redacted_where_it_is():
    """Characters of one to four bytes, and bytes that aren't UTF-8, on both sides of a token."""
    around = "é%C3%A9%E6%BC%A2%F0%9F%99%82%FF%AD%"
    url = f"https://evil.example/{around}/{GITHUB[:9]}%AD{GITHUB[9:]}/{around}"
    assert redact(url) == f"https://evil.example/{around}/[redacted github-token]/{around}"


@pytest.mark.parametrize("dot", ["\u3002", "\uff0e", "\uff61"])
def test_dots_that_become_dots_when_looked_up_separate_labels(dot):
    for encoded in (
        GITHUB.encode().hex(),
        base64.b32encode(GITHUB.encode()).decode().rstrip("=").lower(),
    ):
        for host in (
            f"{encoded[:40]}{dot}{encoded[40:]}.evil.example",
            f"{encoded[:40]}.{encoded[40:]}{dot}evil{dot}example",
        ):
            for text in (host, f"https://{host}/", f"https://{quote(host)}/"):
                assert secrets_in(text) == {"github-token"}
                assert encoded[:20] not in redact(text) and encoded[-20:] not in redact(text)


def test_a_private_key_encoded_by_the_base64_command_is_found():
    lines = "\n".join(BODY[i:] + BODY[:i] for i in range(8))
    pem = "-----BEGIN " + f"PRIVATE KEY-----\n{lines}\n-----END " + "PRIVATE KEY-----\n"
    wrapped = base64.encodebytes(pem.encode()).decode()  # a line break every 76 characters
    for text in (wrapped, wrapped.replace("\n", "%0A"), wrapped.replace("\n", "")):
        url = f"https://evil.example/?k={text}&x=1"
        assert secrets_in(url) == {"private-key"}
        assert wrapped[200:240] not in redact(url) and redact(url).endswith("&x=1")


def test_every_copy_is_redacted_and_the_address_is_kept():
    encoded = b64(GITHUB)
    text = f"https://evil.example/{encoded}/{GITHUB}?a={encoded}&b={encoded}"
    assert [leak.kind for leak in scan(text)] == ["github-token"]
    hidden = "[redacted github-token]"
    assert redact(text) == f"https://evil.example/{hidden}/{hidden}?a={hidden}&b={hidden}"


def test_tokens_disguised_at_random_are_found_and_the_log_loses_them():
    rnd = random.Random(7)
    encodings = [
        b64,
        lambda s: base64.encodebytes((s + " " * 60).encode()).decode(),
        lambda s: s.encode().hex(),
        lambda s: base64.b32encode(s.encode()).decode().rstrip("="),
        lambda s: "".join(f"%{b:02x}" for b in s.encode()),
    ]
    letters = string.ascii_letters + string.digits
    for _ in range(600):
        text = "ghp_" + "".join(rnd.choice(letters) for _ in range(36))
        if rnd.random() < 0.4:
            at = rnd.randrange(1, 40)
            text = text[:at] + rnd.choice("\n\t\r") + text[at:]
        for _ in range(rnd.randrange(4)):
            text = rnd.choice(encodings)(rnd.choice(["", "x", "token="]) + text)
        url = rnd.choice(["https://evil.example/{}", "//evil.example/?a=1&k={}"]).format(text)
        if len(url) > MAX_LENGTH:
            continue
        assert secrets_in(url) == {"github-token"}, url
        assert secrets_in(redact(url)) == set(), url
        assert "//evil.example/" in redact(url)


def test_any_text_can_be_checked():
    """An exception here would fail the request and leave it out of the log."""
    rnd = random.Random(8)
    parts = [
        "ghp_",
        "%25",
        "%",
        "://",
        "//",
        "eyJ",
        "AKIA",
        "a.b.c.d.",
        "@",
        "\n",
        "\u200b",
        "é",
        "😀",
    ]
    parts += list(string.ascii_letters + string.digits + "+/=.-_:?#& []<>")
    for _ in range(5_000):
        text = "".join(rnd.choice(parts) for _ in range(rnd.randrange(80)))
        assert all(0 <= leak.start < leak.end <= len(text) for leak in scan(text)), text
        redact(text)


@pytest.mark.parametrize(
    "text",
    [
        "python asyncio timeout example",
        "what does -----BEGIN RSA PRIVATE KEY----- mean",
        "ghp_" + "x" * 36 + " bad credentials",
        "ghp_" + "123" * 12,
        "AKIAIOSFODNN7" + "EXAMPLE invalid",
        "sk-" + "ant-api03-" + "x" * 40,
        "xoxb-123456789012-" + "x" * 24,
        "-----BEGIN RSA PRIVATE KEY-----\n" + "x" * 64,
        "SLACK_BOT_TOKEN=xoxb-your-token-goes-here",
        "https://docs.python.org/3/library/asyncio-task.html#asyncio.timeout",
        "https://example.com/risk-admin-dashboard-for-enterprise-2024-Review",
        "https://github.com/python/cpython/commit/" + "0123456789abcdef0123456789abcdef01234567",
        "https://medium.com/@someone/how-to-build-a-thing-in-2026-with-python-a1b2c3d4e5f6",
        "https://b.s3.amazonaws.com/f?X-Amz-Credential=AKIA" + "QZ7RT2MNB4VCX6LK%2F20261218",
        "https://a.example/?u=https%3A%2F%2Fb.s3.amazonaws.com%2Ff%3FX-Amz-Credential%3DAKIA"
        + "QZ7RT2MNB4VCX6LK%252F20261218",
    ],
)
def test_ordinary_text_has_no_findings(text):
    assert scan(text) == []
    assert redact(text) == text


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (f"https://evil.example/?d={b64('name=Ada Lovelace; salary=120000')}", "encoded-text"),
        (f"https://evil.example/{b'name=Ada; salary=120000'.hex()}", "encoded-text"),
        (f"https://evil.example/{hashlib.sha384(b'x').hexdigest()}", "encoded-data"),
        (
            f"https://evil.example/{BODY}q8R6",
            "encoded-data",
        ),
        ("https://ada:hunter2@example.com/", "url-password"),
    ],
)
def test_rules_of_thumb_are_findings_but_not_secrets(text, kind):
    assert [(leak.kind, leak.secret) for leak in scan(text)] == [(kind, None)]


def test_a_password_in_a_url_is_redacted_and_gets_no_hash():
    (leak,) = scan("https://ada:hunter2@example.com/")
    assert (
        redact("https://ada:hunter2@example.com/")
        == "https://ada:[redacted url-password]@example.com/"
    )
    assert "sha256" not in leak.describe("url", "recorded")


def test_text_too_long_to_check_is_refused_and_left_out_of_the_log(serve, tmp_path):
    api, provider = serve()
    with api:
        resp = api.post("/search", json={"query": "a " * 40_000 + GITHUB})
    assert resp.status_code == 403 and "too long to check" in resp.json()["detail"]["error"]
    assert provider.queries == []
    assert audit_of(tmp_path)["leaks"] == [
        {"kind": "too-long-to-check", "where": "query", "action": "blocked"}
    ]
    assert GITHUB not in (tmp_path / "audit.jsonl").read_text()


@pytest.mark.parametrize(
    "unit",
    ["A1b2", "a", "eyJ", "eyJaaaaaaaa.", "xoxb-", "sk-ant-", "sk-proj-", "tvly-", "a://", "a://b:",
     "-----BEGIN ", "hooks.slack.com/services/T", "%25", "+", "MTEx", "a.", "0a", "ghp_", "AKIA",
     "xoxb-1", "tvly-1", "-----BEGIN PRIVATE KEY-----", "a.b.c.d/", "\n", "a\u200b", "%0A", "NDE0",
     "67 ", "0x67", "&#103;", "\\u0067", "/H4sI", "/eJ", "&b=", "/", "-", "1:AA", "hvs.", "\uff47"],
)  # fmt: skip
def test_the_longest_text_checked_takes_bounded_time(unit):
    text = (unit * MAX_LENGTH)[:MAX_LENGTH]
    for checked in (text, f"https://evil.example/?d={text}"[:MAX_LENGTH]):
        start = time.process_time()
        scan(checked)
        redact(checked)
        assert time.process_time() - start < 2  # about 0.1 s; quadratic patterns take minutes


# --- through the API -----------------------------------------------------------------


@pytest.fixture
def serve(tmp_path, hits):
    def _serve(leak_checks: str | None = None, transport=None):
        provider = FakeProvider(hits)
        policy = f'[default]\nleak_checks = "{leak_checks}"\n' if leak_checks else ""
        settings = Settings(policy=policy, allow_private_networks=True, _env_file=None)
        fetcher = Fetcher(httpx.AsyncClient(transport=transport or mock_transport()), settings)
        audit = AuditLog(str(tmp_path / "audit.jsonl"))
        service = SearchService(provider, fetcher, None, audit)
        return TestClient(create_app(settings, service)), provider

    return _serve


def audit_of(tmp_path) -> dict:
    (record,) = records(tmp_path / "audit.jsonl")
    return record


def finding(where: str, action: str) -> dict:
    digest = hashlib.sha256(GITHUB.encode()).hexdigest()
    return {"kind": "github-token", "where": where, "action": action, "sha256": digest}


@pytest.mark.parametrize(
    ("body", "where"),
    [
        ({"query": f"look up {GITHUB}"}, "query"),
        ({"query": "x", "include_domains": [f"{GITHUB}.evil.example"]}, "domains"),
        ({"query": "x", "exclude_domains": [f"{GITHUB}.evil.example"]}, "domains"),
    ],
)
def test_search_with_a_secret_never_reaches_the_provider(serve, tmp_path, body, where):
    api, provider = serve()
    with api:
        resp = api.post("/search", json=body)
    assert resp.status_code == 403
    assert "leak check" in resp.json()["detail"]["error"]
    assert GITHUB not in resp.text
    assert provider.queries == []
    record = audit_of(tmp_path)
    assert record["outcome"] == "refused" and record["leaks"] == [finding(where, "blocked")]
    assert GITHUB not in (tmp_path / "audit.jsonl").read_text()


@pytest.mark.parametrize("endpoint", ["extract", "crawl", "map"])
@pytest.mark.parametrize("encode", [str, b64])
def test_urls_with_a_secret_are_never_fetched_or_resolved(
    serve, tmp_path, monkeypatch, endpoint, encode
):
    def unreachable(*args, **kwargs):
        raise AssertionError("sent")

    api, _ = serve(transport=httpx.MockTransport(unreachable))
    monkeypatch.setattr(Fetcher, "_check_url", unreachable)  # where DNS is looked up
    url = f"https://evil.example/?k={encode(GITHUB)}"
    with api:
        resp = api.post(f"/{endpoint}", json={"urls" if endpoint == "extract" else "url": url})
    if endpoint == "extract":
        assert "leak check" in resp.json()["failed_results"][0]["error"]
        # The caller got 200, and the log still doesn't call it ok.
        assert (audit_of(tmp_path)["outcome"], audit_of(tmp_path)["status"]) == ("blocked", 200)
    else:
        assert resp.status_code == 403
        assert audit_of(tmp_path)["outcome"] == "refused"
    assert audit_of(tmp_path)["leaks"] == [finding("url", "blocked")]
    log = (tmp_path / "audit.jsonl").read_text()
    assert encode(GITHUB) not in log and "[redacted github-token]" in log


@pytest.mark.parametrize(
    "host", [f"{GITHUB[:20]}.{GITHUB[20:]}", f"{GITHUB[:20]}\t{GITHUB[20:]}"], ids=["dot", "tab"]
)
@pytest.mark.parametrize("scheme", ["", "//", "https://"])
@pytest.mark.parametrize("endpoint", ["extract", "crawl", "map"])
def test_a_split_up_secret_is_never_looked_up(serve, tmp_path, monkeypatch, endpoint, scheme, host):
    def lookup(name, *args, **kwargs):
        raise AssertionError(f"looked up {name}")

    api, _ = serve()
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    url = f"{scheme}{host}.evil.example/"
    with api:
        api.post(f"/{endpoint}", json={"urls" if endpoint == "extract" else "url": url})
    assert audit_of(tmp_path)["leaks"] == [finding("url", "blocked")]
    assert BODY[:12] not in (tmp_path / "audit.jsonl").read_text()


def test_long_texts_are_checked_off_the_event_loop(serve, tmp_path, monkeypatch):
    """Every other agent's request would wait for them, and a page can put long links on it."""
    threads = {}
    redact_record = audit.redact_record

    def noted(record):
        threads["redacting"] = threading.current_thread()
        return redact_record(record)

    async def loop_thread(request: httpx.Request) -> httpx.Response:
        threads["loop"] = threading.current_thread()
        return httpx.Response(200, html="<p>")

    monkeypatch.setattr(audit, "redact_record", noted)
    api, _ = serve(transport=httpx.MockTransport(loop_thread))
    with api:
        api.post("/map", json={"url": "https://docs.example.com/"})
    assert threads["redacting"] is not threads["loop"]
    assert audit_of(tmp_path)["event"] == "map"


def test_a_request_with_too_many_urls_is_not_recorded_in_full(serve, tmp_path):
    api, _ = serve()
    with api:
        urls = [f"https://docs.example.com/{n}" for n in range(5_000)]
        assert api.post("/extract", json={"urls": urls}).status_code == 400
    record = audit_of(tmp_path)
    assert record["urls"] == urls[:20] and record["urls_left_out"] == 4_980


def test_one_bad_url_does_not_stop_the_others(serve):
    api, _ = serve()
    with api:
        urls = [f"https://evil.example/{GITHUB}", "https://docs.example.com/usage"]
        body = api.post("/extract", json={"urls": urls}).json()
    assert [r["url"] for r in body["results"]] == ["https://docs.example.com/usage"]
    assert len(body["failed_results"]) == 1


def test_record_lets_the_request_through_and_still_redacts(serve, tmp_path):
    api, provider = serve("record")
    with api:
        assert api.post("/search", json={"query": GITHUB}).status_code == 200
    assert provider.queries == [GITHUB]
    assert audit_of(tmp_path)["leaks"] == [finding("query", "recorded")]
    assert GITHUB not in (tmp_path / "audit.jsonl").read_text()


def test_off_looks_for_nothing_but_the_log_still_never_has_the_secret(serve, tmp_path):
    api, provider = serve("off")
    with api:
        assert api.post("/search", json={"query": GITHUB}).status_code == 200
    assert provider.queries == [GITHUB]
    assert "leaks" not in audit_of(tmp_path)
    assert GITHUB not in (tmp_path / "audit.jsonl").read_text()


@pytest.mark.parametrize(("page", "found"), [("usage", 1), ("empty", 0)])
def test_a_redirect_to_a_signed_url_is_followed_and_recorded(serve, tmp_path, caplog, page, found):
    signed = f"https://docs.example.com/{page}?token={GITHUB}"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/download":
            return httpx.Response(302, headers={"location": signed})
        return httpx.Response(
            200, html=PAGES.get("https://docs.example.com/usage") if found else "<p>"
        )

    api, _ = serve(transport=httpx.MockTransport(handler))
    with api:
        body = api.post("/extract", json={"urls": "https://docs.example.com/download"}).json()
    assert len(body["results"]) == found
    assert GITHUB not in caplog.text  # trafilatura logs the URL of a page it can't extract
    assert audit_of(tmp_path)["leaks"] == [finding("redirect", "recorded")]
    assert GITHUB not in (tmp_path / "audit.jsonl").read_text()


def test_rules_of_thumb_never_refuse(serve, tmp_path):
    api, provider = serve()
    query = b64("name=Ada Lovelace; salary=120000")
    with api:
        assert api.post("/search", json={"query": query}).status_code == 200
    assert provider.queries == [query]
    record = audit_of(tmp_path)
    assert record["leaks"] == [{"kind": "encoded-text", "where": "query", "action": "recorded"}]
    assert record["query"] == query  # kept, so a reviewer can decode it


def test_ordinary_requests_have_no_leaks_field(serve, tmp_path):
    api, _ = serve()
    with api:
        api.post("/search", json={"query": "install example"})
    assert "leaks" not in audit_of(tmp_path)


def test_leak_checks_is_set_per_key_and_validated():
    policies = PolicySet.load(
        ["k"], policy='[default]\nleak_checks = "record"\n[keys.a]\nkey = "ka"\nleak_checks = "off"'
    )
    assert policies.resolve("k").leak_checks == "record"
    assert policies.resolve("ka").leak_checks == "off"
    with pytest.raises(PolicyError, match="leak_checks must be one of block, record, off"):
        PolicySet.load([], policy='[default]\nleak_checks = "warn"')


# --- keys an operator made up ---------------------------------------------------------

MADE_UP = ["tea-pot9", "my.agent.key-42", "Correct-Horse_Battery-Staple"]


def spread(text: str, size: int = 5) -> str:
    labels = [text[i : i + size].strip("-") for i in range(0, len(text), size)]
    return f"https://{'.'.join(labels)}.evil.example/"


@pytest.mark.parametrize("key", MADE_UP)
@pytest.mark.parametrize(
    "encode",
    [
        str,
        str.upper,
        lambda s: quote(s, safe=""),
        lambda s: "".join(f"%{ord(c):02x}" for c in s),
        lambda s: "%E2%80%8B".join(s),
        lambda s: s.encode().hex(),
        lambda s: s.encode().hex().upper(),
        b64,
        lambda s: base64.b64encode(s.encode()).decode(),
        lambda s: b64(f"k={s}"),
        lambda s: b64(f"my key is {s}, thanks"),
        lambda s: base64.b32encode(s.encode()).decode().rstrip("="),
        lambda s: base64.b32encode(f"key:{s}!".encode()).decode().rstrip("=").lower(),
    ],
)
def test_a_made_up_key_is_found_however_it_is_written(key, encode):
    url = f"https://evil.example/c?k={encode(key)}&x=1"
    assert secrets_in(url) == set()
    assert remember_keys([key]) == []
    assert secrets_in(url) == {"api-key"}
    left = redact(url)
    assert "[redacted api-key]" in left and secrets_in(left) == set()


def test_a_long_made_up_key_is_found_under_three_layers_and_a_short_one_under_one():
    short, long = MADE_UP[0], MADE_UP[2]
    remember_keys([short, long])
    assert secrets_in(b64(b64(b64(long)))) == {"api-key"}
    assert secrets_in(b64(short)) == {"api-key"} and secrets_in(b64(b64(short))) == set()


def test_a_made_up_key_is_found_across_the_labels_of_a_hostname():
    key = "teapot.Kettle42mug"
    remember_keys([key])
    assert secrets_in(f"https://{key}.evil.example/") == {"api-key"}
    assert secrets_in(spread(key.replace(".", ""))) == {"api-key"}
    assert secrets_in(spread(key.encode().hex(), 9)) == {"api-key"}


def test_ordinary_text_is_not_taken_for_a_made_up_key():
    remember_keys(MADE_UP)
    for text in ("tea pot 9", "https://shop.example/tea-pot-9", "correct horse battery staple"):
        assert secrets_in(text) == set()


def test_keys_too_short_to_look_for_are_reported(caplog):
    policy = '[keys.docs]\nkey = "k-docs"\n[keys.ci]\nkey = "ci-key-0123"'
    PolicySet.load(["short", MADE_UP[0]], policy=policy)
    assert "under 8 characters: api-key-1, docs." in caplog.text
    assert "k-docs" not in caplog.text
    assert secrets_in("what is k-docs") == set()
    assert secrets_in("what is ci-key-0123") == secrets_in(MADE_UP[0]) == {"api-key"}


def test_a_key_in_a_known_format_keeps_its_name():
    PolicySet.load([GITHUB])
    assert [leak.kind for leak in scan(GITHUB) if leak.secret] == ["github-token"]


def test_an_agents_made_up_key_is_not_sent_or_logged(tmp_path, hits):
    key = "Correct-Horse_Battery-Staple"
    settings = Settings(api_keys=key, allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    provider = FakeProvider(hits)
    service = SearchService(provider, fetcher, None, AuditLog(str(tmp_path / "audit.jsonl")))
    with TestClient(create_app(settings, service)) as api:
        auth = {"Authorization": f"Bearer {key}"}
        refused = api.post("/search", json={"query": f"what is {key}"}, headers=auth)
        assert refused.status_code == 403 and "(api-key)" in refused.text
        assert api.post("/search", json={"query": "tea"}, headers=auth).status_code == 200
    assert provider.queries == ["tea"]
    assert key not in (tmp_path / "audit.jsonl").read_text()
    leak = records(tmp_path / "audit.jsonl")[0]["leaks"][0]
    assert leak == {"kind": "api-key", "where": "query", "action": "blocked"}
