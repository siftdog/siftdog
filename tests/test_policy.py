"""Per-key policies: file parsing, key resolution, rate limits, and enforcement on every
endpoint over REST and MCP."""

import errno
import hashlib
import os
import re
import time
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from conftest import FakeAnswerer, FakeProvider, mock_transport, records
from fastapi.testclient import TestClient
from mcp.client import Client

from siftdog.app import create_app
from siftdog.audit import AuditLog
from siftdog.config import Settings
from siftdog.fetch import BLOCKED, Fetcher
from siftdog.keys import create, revoke, rotate
from siftdog.mcp_server import build_mcp
from siftdog.policy import (
    ENDPOINTS,
    Policy,
    PolicyError,
    PolicySet,
    RateLimiter,
    Refusal,
    parse_policy,
)
from siftdog.providers import Hit
from siftdog.search import SearchService, domain_matches

POLICY = """
[default]
blocked_domains = ["other.org"]

[keys.docs-only]
key = "k-docs"
allowed_domains = ["docs.example.com"]
endpoints = ["search", "extract", "map", "crawl"]
allow_answers = false
max_crawl_pages = 1

[keys.search-only]
key_sha256 = "{sha}"
endpoints = ["search"]
requests_per_minute = 2
"""


def policy_file(tmp_path, text: str = POLICY) -> str:
    path = tmp_path / "policy.toml"
    path.write_text(text.replace("{sha}", hashlib.sha256(b"k-search").hexdigest()))
    return str(path)


def client(
    tmp_path, hits, api_keys=(), text: str = POLICY, transport=None, provider=None
) -> TestClient:
    settings = Settings(
        api_keys=list(api_keys),
        policy_file=policy_file(tmp_path, text),
        allow_private_networks=True,
        _env_file=None,
    )
    fetcher = Fetcher(httpx.AsyncClient(transport=transport or mock_transport()), settings)
    service = SearchService(provider or FakeProvider(hits), fetcher, FakeAnswerer())
    return TestClient(create_app(settings, service))


def auth(key: str) -> dict:
    return {"Authorization": f"Bearer {key}"}


ROOT = Path(__file__).resolve().parent.parent

# Loading and resolving


@pytest.mark.parametrize("name", ["policy.example.toml", "docker/policy.toml"])
def test_shipped_policy_files_load(name):
    path = ROOT / name
    if not path.exists():  # the sdist ships the tests without the Docker files
        pytest.skip(f"{name} isn't in this checkout")
    PolicySet.load(["some-key"], str(path))


def test_compose_policy_has_no_keys_of_its_own():
    """A key written in the repository's policy file would be the same, publicly known key on
    every install: keys come from `siftdog keys create`."""
    path = ROOT / "docker/policy.toml"
    if not path.exists():
        pytest.skip("docker/policy.toml isn't in this checkout")
    assert not PolicySet.load([], str(path)).has_keys


def test_policy_can_be_given_inline():
    policies = PolicySet.load(["k1"], policy=POLICY.replace("{sha}", "ab" * 32))
    assert policies.resolve("k-docs").name == "docs-only"
    assert policies.resolve("k1").blocked_domains == ("other.org",)
    assert policies.key_counts() == {"API_KEYS": 1, "POLICY": 2}


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"policy": "not toml ["}, "POLICY is not valid TOML"),
        ({"policy": "[defaults]\n"}, "unknown section\\(s\\) in POLICY:"),
        ({"policy": "[default]\n", "policy_file": "policy.toml"}, "POLICY_FILE or POLICY"),
    ],
)
def test_invalid_inline_policy_fails_loudly(kwargs, error):
    with pytest.raises(PolicyError, match=error):
        PolicySet.load([], **kwargs)


# KEY_STORE: keys made with `siftdog keys create`, applied without a restart


def store(tmp_path) -> str:
    return str(tmp_path / "keys.json")


def live(policies: PolicySet) -> PolicySet:
    """Check KEY_STORE for changes on every request, not once a second."""
    policies.reload_every = 0
    return policies


def test_store_keys_get_their_agents_rules_or_default(tmp_path):
    path = store(tmp_path)
    docs_key, _ = create(path, "docs-only")  # its section also holds a key of its own
    other_key, _ = create(path, "other-agent")
    text = POLICY + '\n[keys.reader]\nendpoints = ["extract"]\n'
    reader_key, _ = create(path, "reader")
    policies = PolicySet.load(["k1"], policy_file(tmp_path, text), key_store=path)
    assert policies.resolve(docs_key).allowed_domains == ("docs.example.com",)
    reader = policies.resolve(reader_key)
    assert reader.name == "reader" and reader.endpoints == {"extract"}
    assert reader.blocked_domains == ("other.org",)  # inherited from [default]
    other = policies.resolve(other_key)
    assert other.name == "other-agent" and other.endpoints == ENDPOINTS
    assert policies.key_counts() == {"API_KEYS": 1, "POLICY_FILE": 2, "KEY_STORE": 3}
    assert policies.stored_names == ["docs-only", "other-agent", "reader"]


def test_a_section_without_a_key_is_rules_only(tmp_path):
    text = '[keys.reader]\nendpoints = ["extract"]\n'
    policies = PolicySet.load([], policy_file(tmp_path, text))
    assert not policies.has_keys and not policies.auth_required
    assert policies.rules["reader"].endpoints == {"extract"}


def test_a_key_store_without_keys_refuses_everyone(tmp_path):
    policies = PolicySet.load([], key_store=store(tmp_path))
    assert policies.auth_required and not policies.has_keys
    assert policies.resolve(None) is None and policies.resolve("anything") is None


def test_keys_made_and_revoked_apply_without_a_restart(tmp_path):
    path = store(tmp_path)
    policies = live(PolicySet.load([], key_store=path))
    key, stored = create(path, "claude-code")
    assert policies.resolve(key).name == "claude-code"
    revoke(path, stored.id)
    assert policies.resolve(key) is None


def test_losing_every_key_never_lets_everyone_in(tmp_path):
    """Revoking every key, or losing the store, must refuse everyone: an empty store never
    means "no key needed"."""
    path = store(tmp_path)
    key, _ = create(path, "claude-code")
    policies = live(PolicySet.load([], key_store=path))
    revoke(path, "claude-code")
    assert policies.resolve(None) is None and policies.resolve(key) is None
    os.remove(path)
    assert policies.resolve(None) is None


def test_store_is_checked_at_most_once_a_second(tmp_path):
    path = store(tmp_path)
    now = [100.0]
    policies = PolicySet.load([], key_store=path)
    policies.clock, policies._checked = (lambda: now[0]), now[0]
    key, _ = create(path, "claude-code")
    assert policies.resolve(key) is None  # not looked at again yet
    now[0] += 1
    assert policies.resolve(key).name == "claude-code"


def test_a_broken_store_keeps_the_keys_read_before(tmp_path, caplog):
    path = store(tmp_path)
    key, _ = create(path, "claude-code")
    policies = live(PolicySet.load([], key_store=path))
    Path(path).write_text("{ broken")
    assert policies.resolve(key).name == "claude-code"
    assert "is not valid JSON" in caplog.text
    assert "still using the keys read before" in caplog.text


def test_a_broken_store_at_startup_is_an_error(tmp_path):
    Path(store(tmp_path)).write_text("{ broken")
    with pytest.raises(PolicyError, match="KEY_STORE .* is not valid JSON"):
        PolicySet.load([], key_store=store(tmp_path))


def test_allow_no_auth_serves_without_keys_until_one_is_made(tmp_path):
    path = store(tmp_path)
    policies = live(PolicySet.load([], key_store=path, allow_no_auth=True))
    assert policies.resolve(None).name == "anonymous"
    key, _ = create(path, "claude-code")
    assert policies.resolve(None) is None and policies.resolve(key).name == "claude-code"
    revoke(path, "claude-code")
    assert policies.resolve(None) is None  # once keys are required, they stay required


def test_made_up_keys_in_the_store_format_are_refused(tmp_path):
    path = store(tmp_path)
    key, _ = create(path, "claude-code")
    policies = PolicySet.load([], key_store=path)
    assert policies.resolve(key[:-1] + ("a" if key[-1] != "a" else "b")) is None


def test_key_sections_inherit_default_and_api_keys_get_default(tmp_path):
    policies = PolicySet.load(["k-plain"], policy_file(tmp_path))
    docs = policies.resolve("k-docs")
    assert docs.name == "docs-only"
    assert docs.blocked_domains == ("other.org",)  # inherited
    assert docs.allowed_domains == ("docs.example.com",)
    plain = policies.resolve("k-plain")
    assert plain.name == "api-key-1" and plain.blocked_domains == ("other.org",)
    assert policies.resolve("k-search").endpoints == {"search"}
    assert policies.resolve("wrong") is None and policies.resolve(None) is None


def test_no_keys_means_anonymous_default_policy(tmp_path):
    text = '[default]\nblocked_domains = ["other.org"]\n'
    policy = PolicySet.load([], policy_file(tmp_path, text)).resolve(None)
    assert policy.name == "anonymous" and not policy.allows_url("https://x.other.org/")


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("[default]\nallowed_domain = []\n", "unknown setting"),
        ("[keys.a]\nkey = 'x'\nendpoints = ['search', 'delete']\n", "endpoints must be"),
        ("[keys.a]\nkey = 'x'\nrequests_per_minute = 0\n", "positive integer"),
        ("[keys.a]\nkey = 'x'\nkey_sha256 = 'ab'\n", "not both"),
        ("[keys.a]\nkey = ''\n", "key must be a non-empty string"),
        ("[keys.a]\nkey_sha256 = 3\n", "key_sha256 must be hex"),
        ("[keys.a]\nkey_sha256 = 'abcd'\n", "64 hex characters"),
        ("[default]\nkey = 'x'\n", "can't have a key"),
        ("[keys.a]\nkey = 'x'\n[keys.b]\nkey = 'x'\n", "more than once"),
        ("[defaults]\n", "unknown section"),
        ("not toml [", "not valid TOML"),
    ],
)
def test_invalid_policy_files_fail_loudly(tmp_path, text, error):
    with pytest.raises(PolicyError, match=error):
        PolicySet.load([], policy_file(tmp_path, text))


def test_missing_policy_file_fails(tmp_path):
    with pytest.raises(PolicyError, match="cannot read POLICY_FILE"):
        PolicySet.load([], str(tmp_path / "nope.toml"))


def test_domains_match_subdomains_and_blocked_wins():
    policy = Policy(allowed_domains=("example.com",), blocked_domains=("secret.example.com",))
    assert policy.allows_url("https://docs.example.com/a")
    assert not policy.allows_url("https://secret.example.com/")
    assert not policy.allows_url("https://a.secret.example.com/")
    assert not policy.allows_url("https://notexample.com/")


# Rate limiting


def test_rate_limiter_minute_window_and_daily_cap():
    now, today = [0.0], [date(2026, 12, 9)]
    limiter = RateLimiter(clock=lambda: now[0], today=lambda: today[0])
    per_minute = Policy(name="a", requests_per_minute=2)
    assert limiter.check(per_minute) is None and limiter.check(per_minute) is None
    assert "2 requests per minute" in limiter.check(per_minute)
    assert limiter.retry_after(per_minute) == 61
    now[0] = 60.0
    assert limiter.check(per_minute) is None

    daily = Policy(name="b", daily_requests=1)
    assert limiter.check(daily) is None
    assert "daily limit of 1" in limiter.check(daily)
    today[0] = date(2026, 12, 10)
    assert limiter.check(daily) is None


# REST enforcement


def test_unknown_key_is_401_and_endpoint_not_allowed_is_403(tmp_path, hits):
    with client(tmp_path, hits) as api:
        assert api.post("/search", json={"query": "q"}).status_code == 401
        resp = api.post(
            "/extract", json={"urls": ["https://docs.example.com/"]}, headers=auth("k-search")
        )
    assert resp.status_code == 403
    assert resp.json()["detail"]["error"] == "key 'search-only' is not allowed to use /extract"


def test_rate_limit_is_429_with_retry_after(tmp_path, hits):
    with client(tmp_path, hits) as api:
        for _ in range(2):
            assert (
                api.post("/search", json={"query": "q"}, headers=auth("k-search")).status_code
                == 200
            )
        resp = api.post("/search", json={"query": "q"}, headers=auth("k-search"))
    assert resp.status_code == 429
    assert int(resp.headers["Retry-After"]) > 0
    assert "requests per minute" in resp.json()["detail"]["error"]


def test_search_is_scoped_to_allowed_domains(tmp_path, hits):
    with client(tmp_path, hits) as api:
        resp = api.post("/search", json={"query": "usage"}, headers=auth("k-docs"))
        assert resp.status_code == 200
        assert {r["url"] for r in resp.json()["results"]} <= {
            "https://docs.example.com/usage",
            "https://docs.example.com/install",
        }
        outside = api.post(
            "/search", json={"query": "q", "include_domains": ["other.org"]}, headers=auth("k-docs")
        )
        answer = api.post(
            "/search", json={"query": "q", "include_answer": True}, headers=auth("k-docs")
        )
    assert outside.status_code == 403
    assert answer.status_code == 403 and "include_answer" in answer.json()["detail"]["error"]


def test_search_drops_blocked_domains(tmp_path, hits):
    with client(tmp_path, hits, api_keys=["k-plain"]) as api:
        resp = api.post("/search", json={"query": "something"}, headers=auth("k-plain"))
    assert "https://other.org/x" not in {r["url"] for r in resp.json()["results"]}


def test_include_domains_drop_blocked_domains_and_are_refused_when_none_is_left(tmp_path, hits):
    provider = FakeProvider(hits)
    with client(tmp_path, hits, api_keys=["k-plain"], provider=provider) as api:

        def search(include: list[str]):
            body = {"query": "usage", "include_domains": include}
            return api.post("/search", json=body, headers=auth("k-plain"))

        refused = [search(["other.org"]), search(["docs.other.org"])]  # k-plain blocks other.org
        assert provider.queries == []  # refused before the search is sent
        narrowed = search(["docs.example.com", "other.org"])
    assert [r.status_code for r in refused] == [403, 403]
    assert "include_domains are outside the domains key" in refused[0].json()["detail"]["error"]
    assert narrowed.status_code == 200
    assert provider.domains["include_domains"] == ["docs.example.com"]


def test_site_operators_in_the_query_are_left_to_the_search_backend(tmp_path, hits):
    """Whether a backend reads site: in the query, and how (`-(site:a OR site:b)`, quotes,
    `site:a.com,`), can't be told from the text, so it isn't refused: the results are filtered."""
    provider = FakeProvider(hits)
    with client(tmp_path, hits, provider=provider) as api:
        resp = api.post("/search", json={"query": "usage site:other.org"}, headers=auth("k-docs"))
    assert resp.status_code == 200
    assert provider.queries == ["usage site:other.org"]
    assert "https://other.org/x" not in {r["url"] for r in resp.json()["results"]}


def test_extract_refuses_blocked_urls_and_redirects_out(tmp_path, hits):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/hop":
            return httpx.Response(302, headers={"location": "https://other.org/x"})
        return mock_transport().handle_request(request)

    with client(tmp_path, hits, transport=httpx.MockTransport(handler)) as api:
        resp = api.post(
            "/extract",
            json={
                "urls": [
                    "https://other.org/x",
                    "https://docs.example.com/hop",
                    "https://docs.example.com/install",
                ]
            },
            headers=auth("k-docs"),
        )
    body = resp.json()
    assert [r["url"] for r in body["results"]] == ["https://docs.example.com/install"]
    assert {f["url"]: f["error"] for f in body["failed_results"]} == {
        "https://other.org/x": BLOCKED,
        "https://docs.example.com/hop": BLOCKED,  # the redirect target is outside the policy
    }


# Other ways to write other.org, all of which connect to it.
SPELLINGS = [
    "https://OTHER.org/x",
    "https://other.org./x",
    "https://other。org/x",
    "https://other．org/x",
    "https://other｡org/x",
    "https://www.other。org/x",
    "https://docs.example.com@other。org/x",
]


@pytest.mark.parametrize("url", SPELLINGS)
def test_a_blocked_domain_is_blocked_however_it_is_written(tmp_path, hits, url):
    asked = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.host)
        if request.url.path == "/hop":
            return httpx.Response(302, headers=[(b"location", url.encode())])
        return httpx.Response(200, html="<p>Something to read on this page.</p>")

    hop = "https://docs.example.com/hop"
    hits = [Hit("Other", url, "something")]
    with client(tmp_path, hits, ["k-plain"], transport=httpx.MockTransport(handler)) as api:
        key = auth("k-plain")
        read = api.post("/extract", json={"urls": [url, hop]}, headers=key).json()
        found = api.post("/search", json={"query": "something"}, headers=key).json()
        refused = [
            api.post(f"/{endpoint}", json={"url": url}, headers=key).status_code
            for endpoint in ("crawl", "map")
        ]
    assert {f["url"]: f["error"] for f in read["failed_results"]} == {url: BLOCKED, hop: BLOCKED}
    assert found["results"] == []
    assert refused == [403, 403]
    assert set(asked) == {"docs.example.com"}


@pytest.mark.parametrize("rule", ["bücher.de", "*.BÜCHER.de", "xn--bcher-kva.de"])
@pytest.mark.parametrize("host", ["bücher.de", "www.Bücher.de", "xn--bcher-kva.de"])
def test_international_domains_match_either_way(rule, host):
    blocked = parse_policy("a", {"blocked_domains": [rule]})
    only = parse_policy("a", {"allowed_domains": [rule]})
    assert not blocked.allows_url(f"https://{host}/") and blocked.allows_url("https://buecher.de/")
    assert only.allows_url(f"https://{host}/") and not only.allows_url("https://buecher.de/")
    assert domain_matches(f"https://{host}/", [rule.removeprefix("*.")])


def test_a_rule_that_could_never_match_is_an_error():
    with pytest.raises(PolicyError, match="isn't a domain name"):
        parse_policy("a", {"blocked_domains": ["ok.example", "b\u00ad\u2100.example"]})


@pytest.mark.parametrize("empty", ["", " ", ".", "*.", "*.."])
@pytest.mark.parametrize("key", ["allowed_domains", "blocked_domains"])
def test_an_empty_domain_entry_is_an_error_not_any_domain(key, empty):
    # Dropped, it left allowed_domains = () in a [keys.*] section: any domain, over [default]'s.
    with pytest.raises(PolicyError, match=re.escape(f"{key}: {empty!r} isn't a domain name")):
        parse_policy("a", {key: ["python.org", empty]})
    text = f'[default]\nallowed_domains = ["python.org"]\n[keys.a]\nkey = "k1"\n{key} = ["{empty}"]'
    with pytest.raises(PolicyError, match="isn't a domain name"):
        PolicySet.load([], policy=text)


@pytest.mark.parametrize(
    "rule",
    [
        "https://evil.example",
        "evil.example/",
        "evil.example/admin",
        "evil.example:443",
        "a b.example",
        "a..b",
        "user@evil.example",
    ],
)
@pytest.mark.parametrize("key", ["allowed_domains", "blocked_domains"])
def test_a_rule_that_is_not_a_host_name_is_an_error(key, rule):
    # Kept, it never matched: a blocked domain stayed open (an allowed one stayed shut).
    with pytest.raises(PolicyError, match=re.escape(f"{key}: {rule!r} isn't a domain name")):
        parse_policy("a", {key: [rule]})


@pytest.mark.parametrize(
    "rule, name",
    [
        (".internal.example", "internal.example"),
        ("*.Internal.Example.", "internal.example"),
        ("localhost", "localhost"),
        ("10.0.0.1", "10.0.0.1"),
        ("[::1]", "::1"),
        ("my_host.example", "my_host.example"),
    ],
)
def test_rules_are_read_however_a_host_is_written(rule, name):
    blocked = parse_policy("a", {"blocked_domains": [rule]})
    assert blocked.blocked_domains == (name,)
    host = f"[{name}]" if ":" in name else name
    assert not blocked.allows_url(f"https://{host}/") and blocked.allows_url("https://ok.example/")
    if "." in name and not name[0].isdigit():
        assert not blocked.allows_url(f"https://sub.{name}/")


def test_an_empty_list_of_domains_is_still_no_rule():
    assert parse_policy("a", {"allowed_domains": [], "blocked_domains": []}).allows_url(
        "https://any.example/"
    )


# urllib raises ValueError for the first two; httpx refuses the third.
@pytest.mark.parametrize("bad", ["http://[x", "http://a\u2100.example/", "http://\uff45.example/"])
@pytest.mark.parametrize("restricted", [True, False])
def test_an_address_that_cannot_be_read_fails_alone(tmp_path, hits, bad, restricted):
    text = POLICY if restricted else ""
    good = "https://docs.example.com/install"
    hits = [Hit("Bad", bad, "something"), Hit("Good", good, "something")]
    with client(tmp_path, hits, ["k-plain"], text) as api:
        key = auth("k-plain")
        read = api.post("/extract", json={"urls": [bad, good]}, headers=key)
        found = api.post("/search", json={"query": "something"}, headers=key)
        crawled = api.post("/crawl", json={"url": bad}, headers=key)
    assert read.status_code == found.status_code == 200
    assert [r["url"] for r in read.json()["results"]] == [good]
    assert "invalid URL" in read.json()["failed_results"][0]["error"]
    assert [r["url"] for r in found.json()["results"]] == [good]
    assert crawled.status_code == 400 and "invalid url" in crawled.json()["detail"]["error"]


def test_crawl_and_map_stay_inside_policy(tmp_path, hits):
    with client(tmp_path, hits, api_keys=["k-plain"]) as api:
        blocked_start = api.post(
            "/map", json={"url": "https://other.org/"}, headers=auth("k-plain")
        )
        mapped = api.post(
            "/map",
            json={"url": "https://docs.example.com/", "allow_external": True},
            headers=auth("k-plain"),
        )
        crawled = api.post(
            "/crawl", json={"url": "https://docs.example.com/", "limit": 10}, headers=auth("k-docs")
        )
    assert blocked_start.status_code == 403
    assert "https://other.org/x" not in mapped.json()["results"]
    assert len(crawled.json()["results"]) == 1  # max_crawl_pages = 1


# MCP enforcement


async def test_mcp_stdio_uses_default_policy(hits):
    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    svc = SearchService(FakeProvider(hits), fetcher, None)
    policies = PolicySet(default=Policy(endpoints=frozenset({"search"})))
    async with Client(build_mcp(lambda: svc, settings, policies)) as mcp:
        result = await mcp.call_tool("siftdog_extract", {"urls": ["https://docs.example.com/"]})
    assert result.is_error
    assert "not allowed to use /extract" in result.content[0].text


MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


def mcp_call(api: TestClient, key: str, tool: str, args: dict) -> str:
    """Initialize an MCP session over HTTP with `key`, then call one tool; returns the body."""
    headers = MCP_HEADERS | auth(key)
    init = api.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        },
    )
    session = (
        {"mcp-session-id": init.headers["mcp-session-id"]}
        if "mcp-session-id" in init.headers
        else {}
    )
    api.post(
        "/mcp",
        headers=headers | session,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    resp = api.post(
        "/mcp",
        headers=headers | session,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        },
    )
    return resp.text


def test_mcp_http_applies_the_callers_key_policy(tmp_path, hits):
    with TestClient(client(tmp_path, hits).app, base_url="http://localhost:8000") as api:
        refused = mcp_call(
            api, "k-search", "siftdog_extract", {"urls": ["https://docs.example.com/"]}
        )
        allowed = mcp_call(
            api, "k-docs", "siftdog_extract", {"urls": ["https://docs.example.com/install"]}
        )
    assert "not allowed to use /extract" in refused
    assert "Installation" in allowed


def test_a_locked_server_says_how_to_get_a_key_and_takes_one_without_a_restart(tmp_path, hits):
    path = store(tmp_path)
    settings = Settings(key_store=path, allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    service = SearchService(FakeProvider(hits), fetcher, FakeAnswerer())
    app = create_app(settings, service, live(PolicySet.from_settings(settings)))
    with TestClient(app, base_url="http://localhost:8000") as api:
        locked = api.post("/search", json={"query": "q"})
        locked_mcp = api.post("/mcp", json={})
        key, _ = create(path, "claude-code")
        made = api.post("/search", json={"query": "q"}, headers=auth(key))
        wrong = api.post("/search", json={"query": "q"}, headers=auth("not-a-key"))
    for refused in (locked, locked_mcp):
        assert refused.status_code == 401
        assert "siftdog keys create <agent-name>" in refused.json()["detail"]["error"]
    assert made.status_code == 200
    assert wrong.json() == {"detail": {"error": "Unauthorized: missing or invalid API key"}}


# Expiry, rotation and key events

T0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)


def at(policies: PolicySet, when: datetime) -> PolicySet:
    policies.now = lambda: when
    return policies


def test_an_expired_key_is_refused_by_name(tmp_path):
    path = store(tmp_path)
    key, stored = create(path, "ci-bot", T0 + timedelta(days=90), made=T0)
    policies = PolicySet.load([], key_store=path)
    assert at(policies, T0 + timedelta(days=89)).resolve(key).name == "ci-bot"
    refusal = at(policies, T0 + timedelta(days=90)).check(key)
    assert refusal == Refusal(refusal.error, key="ci-bot", key_id=stored.id)
    assert "expired at 2027-03-18T10:00:00Z" in refusal.error
    assert "siftdog keys rotate ci-bot" in refusal.error


def test_during_a_rotation_both_keys_work_until_the_old_one_expires(tmp_path):
    path = store(tmp_path)
    old_key, old = create(path, "claude-code", made=T0)
    policies = live(PolicySet.load([], key_store=path))
    new_key, new, _ = rotate(path, "claude-code", timedelta(hours=24), made=T0)
    at(policies, T0 + timedelta(hours=23))
    assert policies.resolve(old_key).key_id == old.id
    assert policies.resolve(new_key).key_id == new.id
    assert policies.stored_names == ["claude-code"]
    at(policies, T0 + timedelta(hours=24))
    assert policies.check(old_key).key_id == old.id  # refused, as expired
    assert policies.resolve(new_key).name == "claude-code"


def test_only_key_store_keys_have_an_id(tmp_path):
    path = store(tmp_path)
    key, stored = create(path, "claude-code")
    policies = PolicySet.load(["k1"], key_store=path)
    assert policies.resolve(key).key_id == stored.id and policies.resolve("k1").key_id is None


def test_key_store_changes_are_reported(tmp_path):
    path = store(tmp_path)
    _, a = create(path, "claude-code", made=T0)
    policies = live(PolicySet.load([], key_store=path))
    changes = []
    policies.on_keys_changed = changes.append
    _, b, _ = rotate(path, "claude-code", timedelta(hours=24), made=T0)
    policies.refresh()
    revoke(path, a.id)
    policies.refresh()
    policies.refresh()  # nothing changed: nothing reported
    entry = {"key": "claude-code", "source": "KEY_STORE"}
    assert changes == [
        {
            "added": [entry | {"key_id": b.id}],
            "removed": [],
            "changed": [entry | {"key_id": a.id, "expires": "2026-12-19T10:00:00Z"}],
        },
        {
            "added": [],
            "removed": [entry | {"key_id": a.id, "expires": "2026-12-19T10:00:00Z"}],
            "changed": [],
        },
    ]


# Long enough that no random key ID can contain it by chance.
API_KEY = "an-api-key-from-api-keys"


def test_the_audit_log_records_keys_their_changes_and_which_key_called(tmp_path, hits):
    path = store(tmp_path)
    old_key, old = create(path, "claude-code", made=T0)
    expiring_key, expiring = create(path, "ci-bot", T0 + timedelta(hours=1), made=T0)
    settings = Settings(
        key_store=path, api_keys=[API_KEY], allow_private_networks=True, _env_file=None
    )
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    service = SearchService(FakeProvider(hits), fetcher, FakeAnswerer(), audit)
    policies = live(PolicySet.from_settings(settings))
    with TestClient(create_app(settings, service, policies)) as api:
        api.post("/search", json={"query": "q"}, headers=auth(old_key))
        api.post("/search", json={"query": "q"}, headers=auth(API_KEY))
        _, new, _ = rotate(path, "claude-code", timedelta(hours=24), made=T0)
        at(policies, T0 + timedelta(hours=2))  # ci-bot's key expired an hour ago
        api.post("/search", json={"query": "q"}, headers=auth(expiring_key))
    loaded, by_old, by_api_key, changed, expired = records(tmp_path / "audit.jsonl", True)
    assert loaded["event"] == "keys.loaded" and loaded["required"] is True
    assert loaded["keys"] == [
        {"key": "api-key-1", "source": "API_KEYS"},
        {"key": "claude-code", "source": "KEY_STORE", "key_id": old.id},
        {
            "key": "ci-bot",
            "source": "KEY_STORE",
            "key_id": expiring.id,
            "expires": "2026-12-18T11:00:00Z",
        },
    ]
    assert by_old["key"] == "claude-code" and by_old["key_id"] == old.id
    assert by_api_key["key"] == "api-key-1" and "key_id" not in by_api_key
    assert changed["event"] == "keys.changed" and changed["source"] == "KEY_STORE"
    assert [k["key_id"] for k in changed["added"]] == [new.id]
    assert [k["key_id"] for k in changed["changed"]] == [old.id]
    assert expired["key"] == "ci-bot" and expired["key_id"] == expiring.id
    assert expired["outcome"] == "refused" and expired["status"] == 401
    text = (tmp_path / "audit.jsonl").read_text()
    for secret in (old_key, expiring_key, API_KEY, old.sha256):
        assert secret not in text


def test_key_changes_are_recorded_without_waiting_for_a_request(tmp_path, hits, monkeypatch):
    monkeypatch.setattr("siftdog.app.KEY_STORE_CHECK_EVERY", 0.02)
    path = store(tmp_path)
    settings = Settings(key_store=path, allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    service = SearchService(FakeProvider(hits), fetcher, FakeAnswerer(), audit)
    policies = live(PolicySet.from_settings(settings))
    with TestClient(create_app(settings, service, policies)):
        _, made = create(path, "claude-code")
        for _ in range(100):
            if len(records(tmp_path / "audit.jsonl", True)) == 2:
                break
            time.sleep(0.01)
    loaded, changed = records(tmp_path / "audit.jsonl", True)
    assert loaded["keys"] == [] and loaded["required"] is True
    assert changed["added"] == [{"key": "claude-code", "source": "KEY_STORE", "key_id": made.id}]


def test_a_failed_read_is_tried_again_so_a_revoke_still_applies(tmp_path, monkeypatch, caplog):
    path = store(tmp_path)
    key, _ = create(path, "claude-code")
    create(path, "ci-bot")
    policies = live(PolicySet.load([], key_store=path))
    revoke(path, "claude-code")

    def out_of_files(_path):
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr("siftdog.policy.read_bytes", out_of_files)
    assert policies.resolve(key).name == "claude-code"  # the keys read before, for now
    assert "cannot read KEY_STORE" in caplog.text and "Too many open files" in caplog.text
    monkeypatch.undo()
    assert policies.resolve(key) is None


def test_a_store_problem_is_logged_when_new_then_once_a_minute(tmp_path, caplog):
    path = store(tmp_path)
    create(path, "claude-code")
    policies = live(PolicySet.load([], key_store=path))
    now = [0.0]
    policies.clock, policies._checked = (lambda: now[0]), float("-inf")
    Path(path).write_text("{ broken")
    for second in range(60):
        now[0] = second
        policies.refresh()
    assert caplog.text.count("is not valid JSON") == 1
    now[0] = 60
    policies.refresh()
    assert caplog.text.count("is not valid JSON") == 2
    Path(path).write_text('{"version": 1}')
    now[0] = 61
    policies.refresh()
    assert 'must be an object with a "keys" list' in caplog.text  # a new problem, at once


def test_a_policy_set_with_keys_requires_one_however_it_was_built():
    policies = PolicySet(entries=PolicySet.load(["k1"]).entries)
    assert policies.auth_required and isinstance(policies.check(None), Refusal)
    assert policies.resolve("k1").name == "api-key-1"


def test_a_rewrite_with_the_same_size_and_times_is_noticed(tmp_path):
    """What an inode reused on a filesystem with coarse timestamps looks like: same inode, size
    and mtime, other keys. The store is compared by content, so the change still applies."""
    path = store(tmp_path)
    old_key, _ = create(path, "a", made=T0)
    policies = live(PolicySet.load([], key_store=path))
    other = str(tmp_path / "other.json")
    new_key, _ = create(other, "a", made=T0)
    before = os.stat(path)
    data = Path(other).read_bytes()
    assert len(data) == before.st_size
    with open(path, "r+b") as f:
        f.write(data)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = os.stat(path)
    assert (after.st_ino, after.st_size, after.st_mtime_ns) == (
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
    )
    assert policies.resolve(old_key) is None and policies.resolve(new_key).name == "a"


# Keys kept apart


def test_cookies_do_not_pass_between_keys(tmp_path, hits):
    """All keys share one HTTP client: a cookie a site sets for one key's fetch must not be sent
    with another key's, or the site could link them and show one key the other's session."""
    sent = []

    def handler(request):
        sent.append(request.headers.get("cookie"))
        headers = {"set-cookie": f"visitor={len(sent)}; Path=/; Max-Age=3600"}
        text = "This page sets a cookie for every visitor it hasn't seen before. " * 5
        html = f"<html><body><article><p>{text}</p></article></body></html>"
        return httpx.Response(200, html=html, headers=headers)

    transport = httpx.MockTransport(handler)
    with client(tmp_path, hits, ["k-one", "k-two"], text="", transport=transport) as api:
        for key in ("k-one", "k-two", "k-one"):
            r = api.post("/extract", json={"urls": "https://site.example/"}, headers=auth(key))
            assert r.status_code == 200 and r.json()["results"]
    assert sent == [None, None, None]
