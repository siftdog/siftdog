import asyncio
import json

import pytest
from conftest import FakeAnswerer

from siftdog import app as app_module
from siftdog.app import MAX_BODY, LimitBody
from siftdog.policy import request_domain
from siftdog.search import domain_matches


def test_search_basic(make_client):
    with make_client() as client:
        body = client.post("/search", json={"query": "install example", "max_results": 3}).json()
    assert [r["url"] for r in body["results"]][0] == "https://docs.example.com/install"
    assert body["answer"] is None and body["images"] == []
    assert all(r["raw_content"] is None for r in body["results"])


def test_search_advanced_uses_page_chunks(make_client):
    with make_client() as client:
        body = client.post(
            "/search",
            json={"query": "pip install", "search_depth": "advanced", "include_raw_content": True},
        ).json()
    install = next(r for r in body["results"] if r["url"].endswith("/install"))
    assert "Python 3.11" in install["content"]
    assert "Installation" in install["raw_content"]
    other = next(r for r in body["results"] if r["url"] == "https://other.org/x")
    assert other["content"] == "Something unrelated."  # fetch failed -> snippet fallback


def test_search_domain_filters(make_client):
    with make_client() as client:
        body = client.post(
            "/search",
            json={
                "query": "x",
                "include_domains": ["example.com"],
                "exclude_domains": ["other.org"],
            },
        ).json()
    assert {r["url"] for r in body["results"]} == {
        "https://docs.example.com/usage",
        "https://docs.example.com/install",
    }


@pytest.mark.parametrize(
    "written",
    [
        "other.org",
        ".other.org",
        "*.other.org",
        "other.org.",
        "https://Other.org/x",
        "other.org:443",
        "//other.org/x",
        "https://user:pass@other.org/",
        "other.org/r?u=https://evil.example/",  # the domain is the one before the path
        "other.org\\x",
    ],
)
def test_domains_are_read_however_they_are_written(written):
    assert request_domain(written) == "other.org"
    assert domain_matches("https://www.other.org/page", [written])


@pytest.mark.parametrize(
    "written, name", [("[::1]:8080", "::1"), ("https://[2001:db8::1]/", "2001:db8::1")]
)
def test_ip_addresses_in_domains(written, name):
    assert request_domain(written) == name


@pytest.mark.parametrize("written", ["", " ", ".", "*.", "https://", "user@", "[]"])
def test_a_domain_with_no_name_in_it_matches_nothing(written):
    assert request_domain(written) == ""
    assert not domain_matches("https://other.org/", [written])


def test_search_domain_filters_read_every_spelling(make_client):
    with make_client() as client:
        excluded = client.post(
            "/search", json={"query": "x", "exclude_domains": ["*.other.org", "other.org."]}
        ).json()
        included = client.post(
            "/search", json={"query": "x", "include_domains": [".example.com"]}
        ).json()
        nothing = client.post("/search", json={"query": "x", "include_domains": ["", "*."]})
    assert "https://other.org/x" not in {r["url"] for r in excluded["results"]}
    assert {r["url"] for r in included["results"]} == {
        "https://docs.example.com/usage",
        "https://docs.example.com/install",
    }
    # Not a search of every site, which is what include_domains with nothing in it would be.
    assert nothing.status_code == 400
    assert nothing.json() == {"detail": {"error": "include_domains has no domain name in it"}}


def test_search_answer_and_images(make_client):
    with make_client(answerer=FakeAnswerer()) as client:
        body = client.post(
            "/search", json={"query": "q", "include_answer": True, "include_images": True}
        ).json()
    assert body["answer"] == "answer to q from 3 results"
    assert body["images"] == ["https://img.example.com/a.png"]


def test_answer_disabled_is_400(make_client):
    with make_client() as client:
        resp = client.post("/search", json={"query": "q", "include_answer": True})
    assert resp.status_code == 400


def test_auth(make_client):
    with make_client(api_keys=["tvly-good"]) as client:
        assert client.post("/search", json={"query": "q"}).status_code == 401
        ok = client.post(
            "/search", json={"query": "q"}, headers={"Authorization": "Bearer tvly-good"}
        )
        legacy = client.post("/search", json={"query": "q", "api_key": "tvly-good"})
    assert ok.status_code == 200 and legacy.status_code == 200


def test_extract(make_client):
    with make_client() as client:
        body = client.post(
            "/extract",
            json={"urls": ["https://docs.example.com/usage", "https://docs.example.com/missing"]},
        ).json()
    assert [r["url"] for r in body["results"]] == ["https://docs.example.com/usage"]
    assert "run()" in body["results"][0]["raw_content"]
    assert body["failed_results"] == [
        {"url": "https://docs.example.com/missing", "error": "HTTP 404"}
    ]


def test_extract_reports_a_malformed_url_as_failed(make_client):
    with make_client() as client:
        resp = client.post(
            "/extract",
            json={"urls": ["https://docs.example.com/usage", "http://example.com:99999/"]},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert [r["url"] for r in body["results"]] == ["https://docs.example.com/usage"]
    assert [r["url"] for r in body["failed_results"]] == ["http://example.com:99999/"]
    assert body["failed_results"][0]["error"].startswith("invalid URL")


@pytest.mark.parametrize("endpoint", ["/crawl", "/map"])
def test_unparseable_start_url_is_400(make_client, endpoint):
    with make_client() as client:
        resp = client.post(endpoint, json={"url": "http://[oops/"})
    assert resp.status_code == 400
    assert resp.json()["detail"]["error"].startswith("invalid url")


def test_map_lists_links_without_leaving_domain(make_client):
    with make_client() as client:
        body = client.post("/map", json={"url": "docs.example.com", "max_depth": 1}).json()
    assert body["base_url"] == "https://docs.example.com/"
    assert "https://docs.example.com/install" in body["results"]
    assert "https://docs.example.com/usage" in body["results"]
    assert not any("other.org" in u for u in body["results"])


def test_crawl_fetches_content_and_respects_exclude(make_client):
    with make_client() as client:
        body = client.post(
            "/crawl",
            json={"url": "https://docs.example.com/", "max_depth": 1, "exclude_paths": ["^/usage"]},
        ).json()
    urls = [r["url"] for r in body["results"]]
    assert urls == ["https://docs.example.com/", "https://docs.example.com/install"]
    assert "pip install" in body["results"][1]["raw_content"]


def test_crawl_bad_regex_is_400(make_client):
    with make_client() as client:
        resp = client.post(
            "/crawl", json={"url": "https://docs.example.com/", "select_paths": ["("]}
        )
    assert resp.status_code == 400


@pytest.mark.parametrize("path", ["/search", "/extract", "/crawl", "/map", "/mcp"])
@pytest.mark.parametrize("declared", [True, False])
def test_a_request_too_large_is_refused_without_a_key(make_client, path, declared):
    whole = b"a" * (MAX_BODY + 1)
    content = whole if declared else iter([whole[:MAX_BODY], whole[MAX_BODY:]])
    with make_client(["secret-key"]) as client:
        resp = client.post(path, content=content, headers={"Content-Type": "application/json"})
    assert resp.status_code == 413
    assert resp.json() == {"detail": {"error": "the request is over 1,000,000 bytes"}}


async def test_a_large_body_is_not_read_to_its_end():
    read, sent = 0, []

    async def receive():
        nonlocal read
        read += 100_000
        return {"type": "http.request", "body": b"a" * 100_000, "more_body": True}

    async def send(message):
        sent.append(message)

    async def app(scope, receive, send):
        raise AssertionError("the request got through")

    scope = {"type": "http", "method": "POST", "path": "/search", "headers": []}
    await LimitBody(app)(scope, receive, send)
    assert sent[0]["status"] == 413 and read <= MAX_BODY + 100_000
    read = 0
    scope["headers"] = [(b"content-length", b"300000000")]
    await LimitBody(app)(scope, receive, send)
    assert sent[2]["status"] == 413 and read == 0


def test_the_largest_extract_request_fits(make_client):
    urls = [f"https://docs.example.com/{i}?".ljust(16_384, "a") for i in range(20)]
    with make_client(["secret-key"]) as client:
        resp = client.post("/extract", json={"urls": urls, "api_key": "secret-key"})
    assert resp.status_code == 200 and len(resp.json()["failed_results"]) == 20


async def test_a_body_that_never_ends_is_given_up_on(monkeypatch):
    monkeypatch.setattr(app_module, "BODY_TIMEOUT", 0.05)
    sent = []

    async def receive():
        await asyncio.sleep(0.02)
        return {"type": "http.request", "body": b"a", "more_body": True}

    async def send(message):
        sent.append(message)

    async def app(scope, receive, send):
        raise AssertionError("the request got through")

    scope = {"type": "http", "method": "POST", "path": "/search", "headers": []}
    await LimitBody(app)(scope, receive, send)
    assert sent[0]["status"] == 408


@pytest.mark.parametrize(
    ("path", "field"),
    [
        ("/search", "include_domains"),
        ("/search", "exclude_domains"),
        ("/extract", "urls"),
        ("/crawl", "select_paths"),
        ("/map", "exclude_domains"),
    ],
)
def test_a_long_list_of_mistakes_gets_a_short_answer(make_client, path, field):
    """Bodies are checked before the key is. An error for each of these items took seconds."""
    for item in (0, "a"):
        body = json.dumps({"query": "q", "url": "https://a.example/", field: [item] * 150_000})
        with make_client(["secret-key"]) as client:
            resp = client.post(path, content=body, headers={"Content-Type": "application/json"})
        assert resp.status_code == 422 and len(resp.content) < 2_000
        assert resp.json()["detail"][0]["loc"][:2] == ["body", field]


def test_where_a_page_was_read_is_not_in_the_answer(make_client):
    with make_client() as client:
        got = client.post("/extract", json={"urls": "https://docs.example.com/install"}).json()
        found = client.post("/search", json={"query": "q", "search_depth": "advanced"}).json()
    assert set(got["results"][0]) == {"url", "raw_content", "images"}
    assert "read_from" not in found["results"][0]
