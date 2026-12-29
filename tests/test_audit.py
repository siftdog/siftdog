"""Audit log: one JSON line per operation with the key name, request, fetches and outcome."""

import hashlib
import json

import httpx
import pytest
from conftest import PAGES, FakeProvider, mock_transport, records
from fastapi.testclient import TestClient
from mcp.client import Client

from siftdog.app import create_app
from siftdog.audit import AuditLog
from siftdog.config import Settings
from siftdog.fetch import BLOCKED, Fetcher
from siftdog.mcp_server import build_mcp
from siftdog.policy import Policy, PolicySet
from siftdog.search import SearchService

POLICY = """
[keys.docs]
key = "k-docs"
allowed_domains = ["docs.example.com"]
endpoints = ["search", "extract", "crawl", "map"]
"""


TOKEN = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"  # made up


@pytest.fixture
def audited_client(tmp_path, hits):
    def _make(policy: str = POLICY, include_queries: bool = True, transport=None) -> TestClient:
        policy_path = tmp_path / "policy.toml"
        policy_path.write_text(policy)
        settings = Settings(
            policy_file=str(policy_path), allow_private_networks=True, _env_file=None
        )
        fetcher = Fetcher(httpx.AsyncClient(transport=transport or mock_transport()), settings)
        audit = AuditLog(str(tmp_path / "audit.jsonl"), include_queries)
        service = SearchService(FakeProvider(hits), fetcher, None, audit)
        return TestClient(create_app(settings, service))

    return _make


AUTH = {"Authorization": "Bearer k-docs"}


@pytest.mark.parametrize("checks", ["record", "off"])
def test_a_password_in_a_domain_never_reaches_the_record(audited_client, tmp_path, checks):
    # Read as a domain, the URL loses its scheme, and with it what marks the password as one.
    password = "hunter" + "2-correct-horse"  # built at run time: secret scanners
    policy = f'[keys.docs]\nkey = "k-docs"\nleak_checks = "{checks}"'
    with audited_client(policy) as api:
        url = f"https://admin:{password}@docs.example.com/"
        body = {"query": "install", "include_domains": [url], "exclude_domains": [url + "x"]}
        assert api.post("/search", json=body, headers=AUTH).status_code == 200
    text = (tmp_path / "audit.jsonl").read_text()
    assert password not in text
    (rec,) = records(tmp_path / "audit.jsonl")
    assert rec["include_domains"] == rec["exclude_domains"] == ["docs.example.com"]


def test_search_record_has_key_query_scope_fetches_and_results(audited_client, tmp_path):
    with audited_client() as api:
        resp = api.post(
            "/search", json={"query": "install example", "search_depth": "advanced"}, headers=AUTH
        )
    assert resp.status_code == 200
    (rec,) = records(tmp_path / "audit.jsonl")
    assert rec["event"] == "search" and rec["key"] == "docs"
    assert rec["outcome"] == "ok" and rec["status"] == 200
    assert rec["query"] == "install example"
    assert rec["include_domains"] == ["docs.example.com"]  # effective scope after policy
    returned_urls = [r["url"] for r in rec["results"]]
    assert returned_urls == [r["url"] for r in resp.json()["results"]]
    assert {f["url"] for f in rec["fetches"]} == set(returned_urls)  # advanced read each page
    assert all(f["outcome"] == "ok" for f in rec["fetches"])
    assert rec["time"].endswith("Z") and isinstance(rec["duration_ms"], int)
    assert "k-docs" not in (tmp_path / "audit.jsonl").read_text()  # the key itself never


def test_queries_can_be_left_out(audited_client, tmp_path):
    with audited_client(include_queries=False) as api:
        api.post("/search", json={"query": "secret project name"}, headers=AUTH)
    (rec,) = records(tmp_path / "audit.jsonl")
    assert "query" not in rec
    assert "secret project name" not in (tmp_path / "audit.jsonl").read_text()


def test_extract_records_blocked_urls_and_redirects(audited_client, tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/hop":
            return httpx.Response(302, headers={"location": "https://other.org/x"})
        if request.url.path == "/moved":
            return httpx.Response(301, headers={"location": "/install"})
        return mock_transport().handle_request(request)

    urls = [
        "https://other.org/x",
        "https://docs.example.com/hop",
        "https://docs.example.com/moved",
    ]
    with audited_client(transport=httpx.MockTransport(handler)) as api:
        api.post("/extract", json={"urls": urls}, headers=AUTH)
    (rec,) = records(tmp_path / "audit.jsonl")
    assert rec["event"] == "extract" and rec["urls"] == urls
    assert [r["url"] for r in rec["results"]] == ["https://docs.example.com/moved"]
    assert {f["url"]: f["error"] for f in rec["failed"]} == {
        "https://other.org/x": BLOCKED,
        "https://docs.example.com/hop": BLOCKED,
    }
    fetches = {f["url"]: f for f in rec["fetches"]}
    assert "https://other.org/x" not in fetches  # refused before any request was made
    assert fetches["https://docs.example.com/hop"]["outcome"] == "blocked"
    assert (
        fetches["https://docs.example.com/moved"]["final_url"] == "https://docs.example.com/install"
    )


def test_every_address_on_the_way_is_recorded(audited_client, tmp_path):
    ways = {
        "/far": "https://between.example/1",
        "/1": "https://between.example/2",
        "/2": "https://docs.example.com/install",
        "/out": "https://between.example/3",
        "/3": f"https://other.org/?k={'ghp_' + 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5'}",
        "/broken": "https://between.example/4",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if to := ways.get(request.url.path):
            return httpx.Response(302, headers={"location": to})
        if request.url.path == "/4":
            return httpx.Response(500)
        return mock_transport().handle_request(request)

    policy = '[default]\nblocked_domains = ["other.org"]\n'
    urls = [f"https://docs.example.com/{page}" for page in ("far", "out", "broken", "install")]
    with audited_client(transport=httpx.MockTransport(handler), policy=policy) as api:
        api.post("/extract", json={"urls": urls}, headers=AUTH)
    (rec,) = records(tmp_path / "audit.jsonl")
    far, out, broken, install = (next(f for f in rec["fetches"] if f["url"] == url) for url in urls)
    assert far["outcome"] == "ok" and far["final_url"] == ways["/2"]
    assert far["redirects"] == [ways["/far"], ways["/1"], ways["/2"]]
    assert out["outcome"] == "blocked"
    assert out["redirects"] == [ways["/out"], "https://other.org/?k=[redacted github-token]"]
    assert broken["outcome"] == "error" and broken["redirects"] == [ways["/broken"]]
    assert "redirects" not in install


def test_a_request_is_recorded_before_anything_is_contacted(audited_client, tmp_path):
    seen = []  # the log as it was when the site was asked: all that's left if the server is killed

    def site(request: httpx.Request) -> httpx.Response:
        seen.append(records(tmp_path / "audit.jsonl", begun=True))
        return httpx.Response(200, html=PAGES["https://docs.example.com/usage"])

    with audited_client(transport=httpx.MockTransport(site)) as api:
        body = {"urls": ["https://docs.example.com/usage", f"https://docs.example.com/?k={TOKEN}"]}
        assert api.post("/extract", json=body, headers=AUTH).status_code == 200
    ((begun,),) = seen
    assert begun["event"] == "extract.started" and begun["key"] == "docs"
    assert begun["urls"][0] == "https://docs.example.com/usage"
    assert begun["urls"][1].endswith("[redacted github-token]") and "outcome" not in begun
    _, done = records(tmp_path / "audit.jsonl", begun=True)
    assert (
        done["event"] == "extract" and done["id"] == begun["id"] and done["time"] == begun["time"]
    )


def test_queries_left_out_are_left_out_at_the_start_too(audited_client, tmp_path):
    with audited_client(include_queries=False) as api:
        api.post("/search", json={"query": "private question"}, headers=AUTH)
    begun, _ = records(tmp_path / "audit.jsonl", begun=True)
    assert begun["event"] == "search.started" and "query" not in begun


def test_crawl_and_map_record_start_url_limit_and_results(audited_client, tmp_path):
    with audited_client() as api:
        api.post("/crawl", json={"url": "https://docs.example.com/", "limit": 2}, headers=AUTH)
        api.post("/map", json={"url": "https://docs.example.com/"}, headers=AUTH)
    crawl, map_ = records(tmp_path / "audit.jsonl")
    assert crawl["event"] == "crawl" and crawl["url"] == "https://docs.example.com/"
    assert crawl["limit"] == 2 and len(crawl["results"]) <= 2 and crawl["fetches"]
    assert map_["event"] == "map" and "https://docs.example.com/install" in map_["results"]


def test_refusals_are_recorded(audited_client, tmp_path):
    with audited_client() as api:
        api.post("/search", json={"query": "q"})  # no key
        api.post("/map", json={"url": "https://other.org/"}, headers=AUTH)  # outside policy
    unauthorized, outside = records(tmp_path / "audit.jsonl")
    assert unauthorized == {
        "time": unauthorized["time"],
        "event": "search",
        "key": None,
        "outcome": "refused",
        "status": 401,
        "error": "Unauthorized: missing or invalid API key",
    }
    assert outside["key"] == "docs" and outside["outcome"] == "refused"
    assert outside["status"] == 403 and "outside the domains" in outside["error"]
    assert outside["fetches"] == []


def test_asking_whether_a_key_is_accepted_is_recorded_as_that(audited_client, tmp_path):
    """`siftdog run` asks before it starts an agent: the log should say so, not show a request
    for pages that failed."""
    with audited_client() as api:
        accepted = api.get("/key", headers=AUTH)
        refused = api.get("/key", headers={"Authorization": "Bearer not-a-key"})
        missing = api.get("/key")
    assert accepted.status_code == 200 and accepted.json()["agent"] == "docs"
    assert refused.status_code == 401 and missing.status_code == 401
    ok, no, none = records(tmp_path / "audit.jsonl")
    assert {k: ok[k] for k in ("event", "key", "outcome", "status")} == {
        "event": "key.check",
        "key": "docs",
        "outcome": "ok",
        "status": 200,
    }
    assert "fetches" not in ok and "id" not in ok  # nothing was done
    for record in (no, none):
        assert record["event"] == "key.check" and record["key"] is None
        assert record["outcome"] == "refused" and record["status"] == 401


async def test_mcp_tool_calls_are_recorded(tmp_path, hits):
    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    svc = SearchService(FakeProvider(hits), fetcher, None, audit)
    policies = PolicySet(default=Policy(name="local"))
    async with Client(build_mcp(lambda: svc, settings, policies)) as mcp:
        await mcp.call_tool("siftdog_extract", {"urls": ["https://docs.example.com/install"]})
    (rec,) = records(tmp_path / "audit.jsonl")
    assert rec["event"] == "extract" and rec["key"] == "local" and rec["outcome"] == "ok"


def test_write_failure_does_not_fail_the_request(hits, tmp_path, caplog):
    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    audit = AuditLog(str(tmp_path / "missing-dir" / "audit.jsonl"))
    app = create_app(settings, SearchService(FakeProvider(hits), fetcher, None, audit))
    with TestClient(app) as api:
        assert api.post("/search", json={"query": "q"}).status_code == 200
    assert "audit log write failed" in caplog.text


def test_stdout_and_stderr_sinks(capsys):
    AuditLog("-").write({"event": "search"})
    AuditLog("stderr").write({"event": "map"})
    out = capsys.readouterr()
    assert json.loads(out.out) == {"event": "search"}
    assert json.loads(out.err) == {"event": "map"}


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_records_hash_the_exact_text_returned_for_each_page(audited_client, tmp_path):
    with audited_client() as api:
        extracted = api.post(
            "/extract", json={"urls": ["https://docs.example.com/install"]}, headers=AUTH
        ).json()
        searched = api.post(
            "/search",
            json={"query": "install", "search_depth": "advanced", "include_raw_content": True},
            headers=AUTH,
        ).json()
        crawled = api.post(
            "/crawl", json={"url": "https://docs.example.com/", "limit": 2}, headers=AUTH
        ).json()
    extract_rec, search_rec, crawl_rec = records(tmp_path / "audit.jsonl")

    (page,) = extracted["results"]
    assert extract_rec["results"] == [{"url": page["url"], "sha256": sha256(page["raw_content"])}]
    assert search_rec["results"] == [
        {
            "url": r["url"],
            "sha256": sha256(r["content"]),  # the passages the agent was given
            "raw_sha256": sha256(r["raw_content"]),
        }
        for r in searched["results"]
    ]
    assert crawl_rec["results"] == [
        {"url": r["url"], "sha256": sha256(r["raw_content"])} for r in crawled["results"]
    ]


def test_basic_search_hashes_the_snippet_without_raw_hash(audited_client, tmp_path, hits):
    with audited_client() as api:
        resp = api.post("/search", json={"query": "install"}, headers=AUTH).json()
    (rec,) = records(tmp_path / "audit.jsonl")
    assert rec["results"] == [
        {"url": r["url"], "sha256": sha256(r["content"])} for r in resp["results"]
    ]


def test_audit_log_on_by_default_to_stdout():
    audit = AuditLog.from_settings(Settings(_env_file=None))
    assert audit is not None and audit.path == "-" and audit.destination == "stdout"


@pytest.mark.parametrize(
    ("value", "path"),
    [
        ("", "-"),  # a blank AUDIT_LOG= in an older .env keeps the default
        ("  ", "-"),
        ("stdout", "-"),
        ("STDERR", "stderr"),
        ("/var/log/siftdog/audit.jsonl", "/var/log/siftdog/audit.jsonl"),
        ("off", None),
        ("Off", None),
        ("false", None),
    ],
)
def test_audit_log_destinations(value, path):
    audit = AuditLog.from_settings(Settings(audit_log=value, _env_file=None))
    assert (audit.path if audit else None) == path


def test_audit_log_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("AUDIT_LOG", "off")
    assert AuditLog.from_settings(Settings(_env_file=None)) is None
    monkeypatch.setenv("AUDIT_LOG", "")
    assert AuditLog.from_settings(Settings(_env_file=None)).path == "-"
