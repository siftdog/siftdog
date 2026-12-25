import asyncio
import logging
import traceback

import httpx
import pytest
from conftest import mock_transport
from fastapi.testclient import TestClient

from siftdog.app import create_app
from siftdog.config import Settings
from siftdog.fetch import Fetcher
from siftdog.models import SearchRequest
from siftdog.providers import FallbackProvider, ProviderError, SearxngProvider
from siftdog.search import SearchService

BLOCKED = [["brave", "Suspended: too many requests"], ["duckduckgo", "Suspended: access denied"]]


def result(n: int) -> dict:
    return {"title": f"T{n}", "url": f"https://site{n}.example/", "content": f"snippet {n}"}


def searxng(pages: dict[int, dict]) -> SearxngProvider:
    """Provider over a fake SearXNG returning `pages[pageno]` as its JSON body."""

    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params.get("pageno", 1))
        return httpx.Response(200, json=pages.get(page, {"results": []}))

    return SearxngProvider(httpx.AsyncClient(transport=httpx.MockTransport(handler)), "http://sx")


async def search(provider: SearxngProvider, query: str = "q"):
    return await provider.search(query, topic="general", time_range=None, max_results=5)


async def test_every_engine_failing_is_an_error_not_empty_results():
    provider = searxng({1: {"results": [], "unresponsive_engines": BLOCKED}})
    with pytest.raises(ProviderError) as exc:
        await search(provider)
    assert "brave (Suspended: too many requests)" in str(exc.value)
    assert "duckduckgo (Suspended: access denied)" in str(exc.value)


async def test_partial_failure_returns_results_and_logs(caplog):
    provider = searxng(
        {1: {"results": [result(i) for i in range(6)], "unresponsive_engines": BLOCKED[:1]}}
    )
    with caplog.at_level(logging.WARNING, logger="siftdog.providers"):
        hits = await search(provider, query="private-query-text")
    assert len(hits) == 6
    assert hits.failed_engines == ["brave (Suspended: too many requests)"]
    assert "brave (Suspended: too many requests)" in caplog.text
    assert "private-query-text" not in caplog.text  # engines only; user queries stay out of logs


async def test_failure_on_a_later_page_keeps_earlier_results(caplog):
    provider = searxng(
        {
            1: {"results": [result(1), result(2)]},
            2: {"results": [], "unresponsive_engines": BLOCKED},
        }
    )
    with caplog.at_level(logging.WARNING, logger="siftdog.providers"):
        hits = await search(provider)
    assert [h.url for h in hits] == ["https://site1.example/", "https://site2.example/"]
    assert "duckduckgo" in caplog.text


async def test_a_later_page_that_errors_keeps_earlier_results(caplog):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("pageno") != "1":
            return httpx.Response(504)  # or a timeout: SearXNG waits on its engines
        return httpx.Response(200, json={"results": [result(1), result(2)]})

    provider = SearxngProvider(
        httpx.AsyncClient(transport=httpx.MockTransport(handler)), "http://sx"
    )
    with caplog.at_level(logging.WARNING, logger="siftdog.providers"):
        hits = await search(provider)
    assert [h.url for h in hits] == ["https://site1.example/", "https://site2.example/"]
    assert "SearXNG: page 2 failed, returning 2 results: SearXNG returned HTTP 504" in caplog.text


async def test_no_results_without_failing_engines_is_just_empty():
    assert await search(searxng({1: {"results": [], "unresponsive_engines": []}})) == []


async def test_malformed_unresponsive_entries_are_ignored():
    body = {"results": [result(1)], "unresponsive_engines": [[], "oops", ["bing"]]}
    hits = await search(searxng({1: body}))
    assert len(hits) == 1


def test_search_endpoint_returns_502_when_engines_fail():
    settings = Settings(allow_private_networks=True, _env_file=None)
    provider = searxng({1: {"results": [], "unresponsive_engines": BLOCKED}})
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    app = create_app(settings, SearchService(provider, fetcher, None))
    with TestClient(app) as client:
        resp = client.post("/search", json={"query": "q"})
    assert resp.status_code == 502
    assert "failing engines: brave (Suspended: too many requests)" in resp.json()["detail"]["error"]


def test_search_endpoint_names_the_engines_that_failed():
    settings = Settings(allow_private_networks=True, _env_file=None)
    some = {"results": [result(i) for i in range(12)], "unresponsive_engines": BLOCKED[:1]}
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    for provider, failed in (
        (searxng({1: some}), ["brave (Suspended: too many requests)"]),
        (FallbackProvider([searxng({1: some})]), ["brave (Suspended: too many requests)"]),
        (searxng({1: {**some, "unresponsive_engines": []}}), []),
    ):
        with TestClient(create_app(settings, SearchService(provider, fetcher, None))) as client:
            body = client.post("/search", json={"query": "q"}).json()
        assert body["results"] and body["failed_engines"] == failed


def searxng_service(handler) -> SearchService:
    """SearchService over SearXNG alone, the default: a single provider is used bare, without
    FallbackProvider's error handling."""
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    return SearchService(SearxngProvider(client, "http://sx"), fetcher, None)


def failing_on_images(request: httpx.Request) -> httpx.Response:
    """A SearXNG whose web search works and whose image search returns HTTP 500."""
    if request.url.params.get("categories") == "images":
        return httpx.Response(500)
    page = int(request.url.params.get("pageno", 1))
    return httpx.Response(200, json={"results": [result(1)] if page == 1 else []})


async def test_searxng_errors_do_not_carry_the_request_url():
    # httpx's errors name the request URL, which carries the query; a traceback of the
    # ProviderError would print such an error as its cause.
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    with pytest.raises(ProviderError) as exc:
        await search(SearxngProvider(client, "http://sx"), query="private-query-text")
    printed = "".join(traceback.format_exception(exc.value))
    assert "HTTPStatusError" not in printed and "/search?q=" not in printed


async def test_failed_image_search_keeps_the_query_out_of_the_log(caplog):
    service = searxng_service(failing_on_images)
    with caplog.at_level(logging.INFO, logger="siftdog"):  # the server logs at INFO
        req = SearchRequest(query="private-query-text", include_images=True)
        results, images = await service.search(req)
    assert "private-query-text" not in caplog.text
    assert "image search failed: SearXNG returned HTTP 500" in caplog.text
    assert len(results) == 1 and images == []  # images are best-effort


async def test_a_failed_search_cancels_its_image_search():
    # Left running, the image search would fail with nothing to await it, and asyncio would log
    # "Task exception was never retrieved" with its traceback.
    cancelled = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("categories") == "images":
            try:
                await asyncio.Event().wait()  # still running when the web search fails
            except asyncio.CancelledError:
                cancelled.set()
                raise
        await asyncio.sleep(0.01)  # lets the image search start first
        return httpx.Response(500)

    with pytest.raises(ProviderError):
        await searxng_service(handler).search(SearchRequest(query="q", include_images=True))
    await asyncio.wait_for(cancelled.wait(), 1)
