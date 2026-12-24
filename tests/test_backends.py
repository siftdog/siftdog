"""Keyed search backends (Brave, Exa, Mojeek, Parallel, Tavily), the fallback chain and its config.
All HTTP goes through httpx.MockTransport; nothing touches the network."""

import json
import logging
import traceback
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from conftest import mock_transport
from fastapi.testclient import TestClient

from siftdog.app import create_app, service_context
from siftdog.config import Settings
from siftdog.fetch import Fetcher
from siftdog.providers import (
    BraveProvider,
    ExaProvider,
    FallbackProvider,
    Hit,
    MojeekProvider,
    ParallelProvider,
    ProviderError,
    SearxngProvider,
    TavilyProvider,
    build_provider,
)
from siftdog.search import SearchService

KEY = "secret-key-123"


def recording(responder):
    """A client whose transport records each request and answers with `responder(request)`."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return responder(request)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler)), seen


def reply(status: int = 200, body: dict | None = None):
    return lambda request: httpx.Response(status, json=body or {})


async def run(provider, **overrides):
    kwargs = {"topic": "general", "time_range": None, "max_results": 5, **overrides}
    return await provider.search("rust async runtimes", **kwargs)


# Brave


async def test_brave_maps_request_and_parses_web_results():
    body = {
        "web": {
            "results": [
                {"title": "Tokio", "url": "https://tokio.rs/", "description": "An async runtime"},
                {"title": "Dup", "url": "https://tokio.rs/", "description": "duplicate"},
                {"title": "No url"},
            ]
        }
    }
    client, seen = recording(reply(body=body))
    hits = await run(BraveProvider(client, KEY), time_range="w", include_domains=["tokio.rs"])
    assert hits == [Hit("Tokio", "https://tokio.rs/", "An async runtime")]
    req = seen[0]
    assert req.method == "GET" and req.url.host == "api.search.brave.com"
    assert req.headers["X-Subscription-Token"] == KEY
    assert req.url.params["q"] == "rust async runtimes site:tokio.rs"
    assert req.url.params["freshness"] == "pw"
    assert req.url.params["offset"] == "0"


async def test_brave_pages_until_it_has_enough():
    def responder(request):
        offset = int(request.url.params["offset"])
        results = [{"title": "t", "url": f"https://x.example/{offset}/{i}"} for i in range(20)]
        return httpx.Response(200, json={"web": {"results": results}})

    client, seen = recording(responder)
    hits = await run(BraveProvider(client, KEY), max_results=30)
    assert len(hits) == 30
    assert [r.url.params["offset"] for r in seen] == ["0", "1"]


async def test_brave_keeps_the_first_page_when_the_next_is_rate_limited(caplog):
    # Plans allowing one request a second refuse the second page sent straight after the first.
    def responder(request):
        if request.url.params["offset"] != "0":
            return httpx.Response(429)
        results = [{"title": "t", "url": f"https://x.example/{i}"} for i in range(20)]
        return httpx.Response(200, json={"web": {"results": results}})

    client, _ = recording(responder)
    with caplog.at_level(logging.WARNING, logger="siftdog.providers"):
        hits = await run(BraveProvider(client, KEY), max_results=30)
    assert len(hits) == 20
    assert "Brave: page 2 failed, returning 20 results: Brave rate limit" in caplog.text
    assert "rust async" not in caplog.text  # never the query


async def test_brave_fails_when_the_first_page_does():
    client, _ = recording(reply(429))
    with pytest.raises(ProviderError, match="rate limit"):
        await run(BraveProvider(client, KEY), max_results=30)


# Exa


async def test_exa_maps_request_and_joins_highlights():
    body = {
        "results": [
            {
                "title": "Tokio",
                "url": "https://tokio.rs/",
                "highlights": ["Tokio is a runtime.", "It is fast."],
                "publishedDate": "2026-11-01T00:00:00.000Z",
            },
            {"title": "Text only", "url": "https://t.example/", "text": "x" * 900},
        ]
    }
    client, seen = recording(reply(body=body))
    hits = await run(
        ExaProvider(client, KEY),
        topic="news",
        time_range="month",
        include_domains=["tokio.rs"],
        exclude_domains=["spam.example"],
    )
    assert hits[0] == Hit(
        "Tokio", "https://tokio.rs/", "Tokio is a runtime. It is fast.", "2026-11-01T00:00:00.000Z"
    )
    assert len(hits[1].snippet) == 500
    sent = json.loads(seen[0].content)
    assert seen[0].headers["x-api-key"] == KEY
    assert sent["query"] == "rust async runtimes"
    assert sent["numResults"] == 5 and sent["category"] == "news"
    assert sent["includeDomains"] == ["tokio.rs"] and sent["excludeDomains"] == ["spam.example"]
    assert sent["startPublishedDate"].endswith("Z")


# Mojeek


def mojeek(results: list[dict], total: int | None = None, status: str = "OK") -> dict:
    head = {"results": len(results) if total is None else total, "return": len(results)}
    return {"response": {"status": status, "head": head, "results": results}}


async def test_mojeek_maps_request_and_parses_results():
    body = mojeek(
        [
            {
                "title": "Tokio",
                "url": "https://tokio.rs/",
                "desc": "An async runtime",
                "pdate": 1793491200,
            },
            {"title": "Dup", "url": "https://tokio.rs/", "desc": "duplicate"},
            {"title": "No url"},
            {"title": "Undated", "url": "https://u.example/", "desc": "d", "pdate": 0},
        ]
    )
    client, seen = recording(reply(body=body))
    hits = await run(
        MojeekProvider(client, KEY),
        time_range="m",
        include_domains=["tokio.rs", "docs.rs"],
        exclude_domains=["spam.example"],
    )
    assert hits == [
        Hit("Tokio", "https://tokio.rs/", "An async runtime", "2026-11-01T00:00:00+00:00"),
        Hit("Undated", "https://u.example/", "d"),
    ]
    assert len(seen) == 1
    params = seen[0].url.params
    assert seen[0].method == "GET" and seen[0].url.host == "api.mojeek.com"
    assert params["api_key"] == KEY and params["fmt"] == "json"
    assert params["q"] == "rust async runtimes" and params["s"] == "1" and params["t"] == "5"
    assert params["since"] == "month"
    assert params["fi"] == ".tokio.rs,.docs.rs" and params["fe"] == ".spam.example"


async def test_mojeek_week_becomes_a_date():
    client, seen = recording(reply(body=mojeek([])))
    await run(MojeekProvider(client, KEY), time_range="week")
    sent = datetime.strptime(seen[0].url.params["since"], "%Y%m%d").replace(tzinfo=UTC)
    assert timedelta(days=7) <= datetime.now(UTC) - sent < timedelta(days=9)


async def test_mojeek_pages_by_what_the_plan_returns():
    # The Startup plan returns at most 10 results whatever `t` asks for.
    def responder(request):
        start = int(request.url.params["s"])
        urls = [f"https://x.example/{i}" for i in range(start, min(start + 10, 26))]
        return httpx.Response(200, json=mojeek([{"title": "t", "url": u} for u in urls], 25))

    client, seen = recording(responder)
    hits = await run(MojeekProvider(client, KEY), max_results=40)
    assert len(hits) == 25
    assert [r.url.params["s"] for r in seen] == ["1", "11", "21"]


@pytest.mark.parametrize(
    "later",
    [httpx.Response(500), httpx.Response(200, json={"response": {"status": "ERROR: Limit"}})],
)
async def test_mojeek_keeps_earlier_pages_when_a_later_one_fails(later):
    def responder(request):
        if request.url.params["s"] != "1":
            return later
        urls = [f"https://x.example/{i}" for i in range(10)]
        return httpx.Response(200, json=mojeek([{"title": "t", "url": u} for u in urls], 40))

    client, _ = recording(responder)
    hits = await run(MojeekProvider(client, KEY), max_results=40)
    assert len(hits) == 10


@pytest.mark.parametrize(
    "status, message",
    [
        # What Mojeek sends for a bad key and for an account with no credit, with HTTP 200
        # (checked live, Dec 2026).
        ("Access Denied: invalid key/password", "Mojeek rejected the API key"),
        (
            "Access Denied: denied due to insufficient balance",
            "Mojeek account is out of credit",
        ),
        ("ERROR: Daily Limit Reached", "Mojeek rate limit or quota exceeded"),
        ("ERROR: cannot parse rust async runtimes", "Mojeek returned an error status"),
    ],
)
async def test_mojeek_errors_sent_with_http_200_are_not_empty_results(status, message):
    client, _ = recording(reply(body=mojeek([], status=status)))
    with pytest.raises(ProviderError) as exc:
        await run(MojeekProvider(client, KEY))
    assert str(exc.value) == message


async def test_mojeek_network_error_carries_neither_key_nor_query():
    def responder(request):
        raise httpx.ConnectError("boom", request=request)

    client, _ = recording(responder)
    with pytest.raises(ProviderError) as exc:
        await run(MojeekProvider(client, KEY))
    printed = "".join(traceback.format_exception(exc.value, limit=0))
    assert KEY not in printed and "rust async" not in printed


async def test_request_urls_stay_out_of_the_log_without_the_siftdog_command(caplog):
    """An app that runs create_app itself never calls the command's logging setup."""
    httpx_log = logging.getLogger("httpx")
    before = httpx_log.level
    caplog.set_level(logging.INFO)
    httpx_log.setLevel(logging.INFO)
    settings = Settings(search_providers=["mojeek"], mojeek_api_key=KEY, _env_file=None)
    try:
        async with service_context(settings) as service:
            client, seen = recording(reply(body=mojeek([])))
            service.provider._client = client
            await run(service.provider)
        assert len(seen) == 1
        assert KEY not in caplog.text and "rust async" not in caplog.text
    finally:
        httpx_log.setLevel(before)


async def test_mojeek_caps_domain_lists_and_says_so(caplog):
    client, seen = recording(reply(body=mojeek([])))
    with caplog.at_level(logging.WARNING, logger="siftdog.providers"):
        await run(MojeekProvider(client, KEY), include_domains=[f"d{i}.com" for i in range(30)])
    assert len(seen[0].url.params["fi"].split(",")) == 25
    assert "Mojeek takes 25 domains" in caplog.text


# Parallel


async def test_parallel_maps_request_into_advanced_settings():
    body = {
        "results": [
            {
                "title": "Tokio",
                "url": "https://tokio.rs/",
                "excerpts": ["one", "two"],
                "publish_date": "2026-10-01",
            }
        ]
    }
    client, seen = recording(reply(body=body))
    hits = await run(ParallelProvider(client, KEY), time_range="year", include_domains=["tokio.rs"])
    assert hits == [Hit("Tokio", "https://tokio.rs/", "one two", "2026-10-01")]
    sent = json.loads(seen[0].content)
    assert seen[0].url.path == "/v1/search" and seen[0].headers["x-api-key"] == KEY
    assert sent["search_queries"] == ["rust async runtimes"]
    # Parallel rejects these at the top level (422); they belong in advanced_settings.
    assert "max_results" not in sent and "source_policy" not in sent
    settings = sent["advanced_settings"]
    assert settings["max_results"] == 5
    assert settings["source_policy"]["include_domains"] == ["tokio.rs"]
    assert len(settings["source_policy"]["after_date"]) == 10  # YYYY-MM-DD


# Tavily


async def test_tavily_maps_request_and_parses_results():
    body = {
        "results": [
            {
                "title": "Tokio",
                "url": "https://tokio.rs/",
                "content": "runtime",
                "published_date": "Sun, 01 Nov 2026",
            }
        ]
    }
    client, seen = recording(reply(body=body))
    hits = await run(TavilyProvider(client, KEY), time_range="d", max_results=40)
    assert hits == [Hit("Tokio", "https://tokio.rs/", "runtime", "Sun, 01 Nov 2026")]
    sent = json.loads(seen[0].content)
    assert seen[0].headers["Authorization"] == f"Bearer {KEY}"
    assert sent["time_range"] == "day" and sent["max_results"] == 20  # Tavily's cap
    assert sent["topic"] == "general"


async def test_tavily_images_accept_strings_and_objects():
    body = {"images": ["https://i.example/a.png", {"url": "https://i.example/b.png"}, {}]}
    client, _ = recording(reply(body=body))
    images = await TavilyProvider(client, KEY).images("q", max_results=5)
    assert images == ["https://i.example/a.png", "https://i.example/b.png"]


# Errors


@pytest.mark.parametrize(
    ("status", "message"),
    [(401, "rejected the API key"), (429, "rate limit"), (500, "HTTP 500")],
)
async def test_http_errors_become_provider_errors_without_leaking(status, message, caplog):
    client, _ = recording(reply(status))
    with pytest.raises(ProviderError) as exc:
        await run(ExaProvider(client, KEY))
    assert message in str(exc.value)
    assert KEY not in str(exc.value) and "rust async" not in str(exc.value)


async def test_network_errors_become_provider_errors():
    def responder(request):
        raise httpx.ConnectError("boom", request=request)

    client, _ = recording(responder)
    with pytest.raises(ProviderError, match="Brave request failed"):
        await run(BraveProvider(client, KEY))


async def test_brave_invalid_key_422_reads_as_a_rejected_key():
    # What Brave actually returns for a bad X-Subscription-Token (checked live, Dec 2026).
    body = {
        "type": "ErrorResponse",
        "error": {
            "code": "SUBSCRIPTION_TOKEN_INVALID",
            "detail": "The provided subscription token is invalid.",
            "meta": {"component": "authentication"},
            "status": 422,
        },
    }
    client, _ = recording(reply(422, body))
    with pytest.raises(ProviderError) as exc:
        await run(BraveProvider(client, KEY))
    assert str(exc.value) == "Brave rejected the API key (HTTP 422)"


@pytest.mark.parametrize(
    "responder",
    [
        reply(422, {"error": {"code": "VALIDATION", "meta": {"component": "query"}}}),
        lambda request: httpx.Response(422, text="not json"),
    ],
)
async def test_brave_other_422_stays_a_plain_http_error(responder):
    client, _ = recording(responder)
    with pytest.raises(ProviderError, match="^Brave returned HTTP 422$"):
        await run(BraveProvider(client, KEY))


# Fallback


class Stub:
    def __init__(self, name, hits=None, error=None, images=None):
        self.name, self.hits, self.error, self._images = name, hits or [], error, images or []
        self.calls = 0

    async def search(self, query, **kwargs):
        self.calls += 1
        if self.error:
            raise ProviderError(self.error)
        return self.hits

    async def images(self, query, *, max_results):
        return self._images


HIT = Hit("t", "https://a.example/", "s")


async def test_fallback_moves_on_after_error_or_empty(caplog):
    broken, empty, good, unused = (
        Stub("brave", error="Brave rejected the API key (HTTP 401)"),
        Stub("exa"),
        Stub("searxng", hits=[HIT]),
        Stub("tavily", hits=[HIT]),
    )
    with caplog.at_level(logging.WARNING, logger="siftdog.providers"):
        hits = await run(FallbackProvider([broken, empty, good, unused]))
    assert hits == [HIT]
    assert unused.calls == 0
    assert "brave failed: Brave rejected the API key" in caplog.text
    assert "rust async" not in caplog.text


async def test_fallback_raises_with_every_reason_when_all_fail():
    chain = FallbackProvider([Stub("a", error="A down"), Stub("b", error="B down")])
    with pytest.raises(ProviderError, match="all search providers failed: A down; B down"):
        await run(chain)


async def test_fallback_returns_empty_when_a_provider_succeeds_with_nothing():
    assert await run(FallbackProvider([Stub("a", error="A down"), Stub("b")])) == []


async def test_fallback_images_use_first_provider_with_any():
    chain = FallbackProvider([Stub("a"), Stub("b", images=["https://i/x.png"])])
    assert await chain.images("q", max_results=3) == ["https://i/x.png"]


# Config


def test_build_provider_defaults_to_searxng():
    provider = build_provider([], {}, httpx.AsyncClient(), "http://sx")
    assert isinstance(provider, SearxngProvider)


def test_build_provider_chains_in_order():
    keys = {"brave": "k1", "tavily": "k2"}
    chain = build_provider(["brave", "searxng", "tavily"], keys, httpx.AsyncClient(), "http://sx")
    assert [type(p) for p in chain.providers] == [BraveProvider, SearxngProvider, TavilyProvider]


def test_build_provider_rejects_missing_key_and_unknown_name():
    with pytest.raises(ValueError, match="EXA_API_KEY is empty"):
        build_provider(["exa"], {"exa": ""}, httpx.AsyncClient(), "http://sx")
    with pytest.raises(ValueError, match="unknown search provider 'bing'"):
        build_provider(["bing"], {}, httpx.AsyncClient(), "http://sx")


def test_settings_parse_search_providers_from_env(monkeypatch):
    monkeypatch.setenv("SEARCH_PROVIDERS", " Brave, searxng ")
    monkeypatch.setenv("BRAVE_API_KEY", "k")
    settings = Settings(_env_file=None)
    assert settings.search_providers == ["brave", "searxng"]
    assert settings.provider_keys()["brave"] == "k"


# End to end through the API


def test_search_endpoint_uses_native_domain_filters_and_post_filters():
    body = {
        "results": [
            {"title": "In", "url": "https://docs.example.com/usage", "content": "run() usage"},
            {"title": "Out", "url": "https://elsewhere.example/", "content": "ignored"},
        ]
    }
    client, seen = recording(reply(body=body))
    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    app = create_app(settings, SearchService(TavilyProvider(client, KEY), fetcher, None))
    with TestClient(app) as api:
        resp = api.post("/search", json={"query": "usage", "include_domains": ["example.com"]})
    assert resp.status_code == 200
    assert [r["url"] for r in resp.json()["results"]] == ["https://docs.example.com/usage"]
    assert json.loads(seen[0].content)["include_domains"] == ["example.com"]


def test_search_endpoint_returns_502_naming_each_failed_provider():
    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    chain = FallbackProvider([Stub("a", error="Brave rejected the API key (HTTP 401)")])
    app = create_app(settings, SearchService(chain, fetcher, None))
    with TestClient(app) as api:
        resp = api.post("/search", json={"query": "q"})
    assert resp.status_code == 502
    assert "Brave rejected the API key" in resp.json()["detail"]["error"]


def test_search_failure_with_a_single_provider_is_logged(caplog):
    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    single = Stub("tavily", error="Tavily rejected the API key (HTTP 401)")
    app = create_app(settings, SearchService(single, fetcher, None))
    with caplog.at_level(logging.WARNING, logger="siftdog.operations"), TestClient(app) as api:
        resp = api.post("/search", json={"query": "private-query-text"})
    assert resp.status_code == 502
    assert "search failed: Tavily rejected the API key (HTTP 401)" in caplog.text
    assert "private-query-text" not in caplog.text


async def test_searxng_http_errors_do_not_include_the_query():
    client, _ = recording(reply(503))
    with pytest.raises(ProviderError) as exc:
        await run(SearxngProvider(client, "http://sx"))
    assert str(exc.value) == "SearXNG returned HTTP 503"


async def test_brave_highlights_and_entities_become_plain_text():
    result = {
        "url": "https://docs.example.com/generics",
        "title": "Rust &amp; <strong>generics</strong>",
        "description": "It&#x27;s written as <strong>Vec</strong>&lt;T&gt;.",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"web": {"results": [result]}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        hits = await BraveProvider(client, "k").search(
            "rust generics", topic="general", time_range=None, max_results=5
        )
    assert hits[0].title == "Rust & generics"
    assert hits[0].snippet == "It's written as Vec<T>."
