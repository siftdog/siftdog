"""Site traversal for /crawl and /map: filters, redirects and agent-written patterns."""

import asyncio

import httpx
import pytest

from siftdog import crawl
from siftdog.config import Settings
from siftdog.crawl import FilterError, traverse
from siftdog.fetch import Fetcher
from siftdog.models import CrawlRequest, MapRequest

TEXT = (
    "This page has enough prose for the extractor to keep it as the main content, so that a "
    "crawl returns it with its text rather than dropping it as empty."
)


def site(pages: dict[str, str], redirects: dict[str, str] | None = None) -> Fetcher:
    """A Fetcher over `pages` (path or URL -> links on the page) and `redirects`."""
    redirects = redirects or {}

    def handler(request: httpx.Request) -> httpx.Response:
        url, path = str(request.url), request.url.path
        for key in (url, path):
            if key in redirects:
                return httpx.Response(302, headers={"location": redirects[key]})
        for key in (url, path):
            if key in pages:
                links = "".join(f'<a href="{link}">link</a> ' for link in pages[key].split())
                html = f"<html><body><article><h1>{path}</h1><p>{TEXT}</p>{links}</article>"
                return httpx.Response(200, html=html + "</body></html>")
        return httpx.Response(404)

    settings = Settings(allow_private_networks=True, _env_file=None)
    return Fetcher(httpx.AsyncClient(transport=httpx.MockTransport(handler)), settings)


def urls(docs) -> list[str]:
    return [d.url for d in docs]


async def test_a_page_reached_by_two_links_is_returned_once():
    fetcher = site({"/": "/docs /docs/", "/docs/": ""}, {"/docs": "/docs/"})
    _, _, docs = await traverse(CrawlRequest(url="https://a.example/"), fetcher, fetch_leaves=True)
    assert urls(docs) == ["https://a.example/", "https://a.example/docs/"]


async def test_a_redirect_back_to_the_start_page_is_not_returned_again():
    fetcher = site(
        {"/": "http://a.example/ /about", "/about": ""}, {"http://a.example/": "https://a.example/"}
    )
    _, _, docs = await traverse(CrawlRequest(url="https://a.example/"), fetcher, fetch_leaves=True)
    assert urls(docs) == ["https://a.example/", "https://a.example/about"]


async def test_redirects_cannot_lead_outside_the_filters():
    fetcher = site(
        {"/": "/signin /go /fine", "/fine": "", "/admin/users": "", "https://b.example/login": ""},
        {"/signin": "https://b.example/login", "/go": "/admin/users"},
    )
    req = CrawlRequest(url="https://a.example/", exclude_paths=["^/admin"])
    _, _, docs = await traverse(req, fetcher, fetch_leaves=True)
    assert urls(docs) == ["https://a.example/", "https://a.example/fine"]


async def test_the_start_page_is_kept_wherever_it_redirects():
    fetcher = site(
        {"https://www.b.example/": "/next", "/next": ""},
        {"https://a.example/": "https://www.b.example/"},
    )
    req = CrawlRequest(url="https://a.example/", allow_external=True, select_paths=["^/next"])
    _, _, docs = await traverse(req, fetcher, fetch_leaves=True)
    assert urls(docs) == ["https://www.b.example/", "https://www.b.example/next"]


async def test_links_from_a_page_redirected_outside_the_filters_are_not_followed():
    fetcher = site({"/": "/go", "/admin/": "/secret", "/secret": ""}, {"/go": "/admin/"})
    req = MapRequest(url="https://a.example/", max_depth=3, exclude_paths=["^/admin"])
    _, found, _ = await traverse(req, fetcher, fetch_leaves=False)
    assert found == ["https://a.example/", "https://a.example/go"]


SLOW = r"(.*?,){30}P"  # exponential time on a path with many commas


async def test_a_slow_pattern_is_refused_without_stalling_the_server(monkeypatch):
    monkeypatch.setattr(crawl, "MATCH_BUDGET", 0.3)
    fetcher = site({"/": "/" + "1," * 40, "/x": ""})
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    beat = asyncio.create_task(ticker())
    try:
        with pytest.raises(FilterError, match="too slow"):
            await traverse(
                CrawlRequest(url="https://a.example/", select_paths=[SLOW]),
                fetcher,
                fetch_leaves=True,
            )
    finally:
        beat.cancel()
    assert ticks >= 5  # the event loop kept running while the pattern was matched


async def test_the_budget_covers_the_whole_traversal(monkeypatch):
    monkeypatch.setattr(crawl, "MATCH_BUDGET", 0)
    fetcher = site({"/": "/a", "/a": ""})
    with pytest.raises(FilterError, match="too slow"):
        await traverse(
            CrawlRequest(url="https://a.example/", select_paths=["/a"]), fetcher, fetch_leaves=True
        )


@pytest.mark.parametrize(
    "pattern, error",
    [
        ("(", "invalid path/domain regex"),
        ("a" * 1001, "over 1000 characters"),
        # `regex` would write these out when building them: 300 MB, then more than memory holds.
        ("(?:a{1000}){1000}", "too large"),
        ("(?:(?:(?:a{1000}){1000}){1000})", "too large"),
        ("(?:a{10}|b{10}){1001}", "too large"),
        # `regex`'s parser runs out of recursion where `re`'s doesn't, and `re`'s past 400 levels.
        ("(?:" * 200 + ")" * 200, "nested too deeply"),
        ("(" * 500 + ")" * 500, "nested too deeply"),
        (r"\p{L}+", "invalid path/domain regex"),  # `regex` syntax only: `re` never took it
    ],
)
async def test_unusable_patterns_are_refused(pattern, error):
    with pytest.raises(FilterError, match=error):
        await traverse(
            MapRequest(url="https://a.example/", exclude_domains=[pattern]),
            site({"/": ""}),
            fetch_leaves=False,
        )


async def test_patterns_are_limited_in_number_and_in_size_together():
    fine = MapRequest(url="https://a.example/", select_paths=["a{5000}"] * 10)
    await traverse(fine, site({"/": ""}), fetch_leaves=False)  # 50,000 together is the most
    for req in (
        MapRequest(url="https://a.example/", select_paths=["a{5000}"] * 11),
        MapRequest(url="https://a.example/", select_paths=["/a"] * 60, exclude_paths=["/b"] * 41),
    ):
        with pytest.raises(FilterError, match="too large|too many"):
            await traverse(req, site({"/": ""}), fetch_leaves=False)


async def test_ordinary_patterns_still_work():
    fetcher = site({"/": "/en/api/v2/x.html /fr/guide /en/api/v10/y.html", "/en/api/v2/x.html": ""})
    req = MapRequest(
        url="https://a.example/",
        max_depth=2,
        select_paths=[r"^/(en|fr)/api/v[0-9]+/.*\.html$", "^/$"],
        exclude_paths=[r"(?i)/V10/"],
    )
    _, found, _ = await traverse(req, fetcher, fetch_leaves=False)
    assert found == ["https://a.example/", "https://a.example/en/api/v2/x.html"]


async def test_each_link_is_matched_once_however_many_pages_have_it(monkeypatch):
    # Links past max_breadth come up again on every page; their verdict is remembered.
    pages = {"/": " ".join(f"/p{i}" for i in range(30))}
    pages.update({f"/p{i}": " ".join(f"/q{j}" for j in range(200)) for i in range(30)})
    searched = []
    req = CrawlRequest(url="https://a.example/", max_depth=2, max_breadth=5, select_paths=["/"])
    search = crawl._UrlFilter._matches

    def counted(self, patterns, text):
        if patterns:
            searched.append(text)
        return search(self, patterns, text)

    monkeypatch.setattr(crawl._UrlFilter, "_matches", counted)
    await traverse(req, site(pages), fetch_leaves=True)
    assert len(searched) == len(set(searched)) > 200


def test_a_slow_pattern_is_a_400(make_client, monkeypatch):
    monkeypatch.setattr(crawl, "MATCH_BUDGET", 0)
    with make_client() as client:
        resp = client.post(
            "/map", json={"url": "https://docs.example.com/", "select_paths": ["/install"]}
        )
    assert resp.status_code == 400
    assert resp.json() == {"detail": {"error": "path/domain regex too slow to match: simplify it"}}


def test_a_start_page_that_fails_says_why(make_client):
    with make_client([]) as client:
        crawled = client.post("/crawl", json={"url": "https://docs.example.com/missing"}).json()
        mapped = client.post("/map", json={"url": "https://docs.example.com/missing"}).json()
    failed = [{"url": "https://docs.example.com/missing", "error": "HTTP 404"}]
    assert crawled["results"] == [] and crawled["failed_results"] == failed
    assert mapped["results"] == [] and mapped["failed_results"] == failed


def test_a_traversal_that_works_reports_no_failure(make_client):
    with make_client([]) as client:
        crawled = client.post("/crawl", json={"url": "https://docs.example.com/"}).json()
    assert crawled["results"] and crawled["failed_results"] == []


async def test_a_link_that_fails_is_left_out():
    fetcher = site({"/": "/gone /fine", "/fine": ""})
    _, _, docs = await traverse(CrawlRequest(url="https://a.example/"), fetcher, fetch_leaves=True)
    assert urls(docs) == ["https://a.example/", "https://a.example/fine"]


async def test_links_that_fail_are_replaced_by_the_next_ones():
    gone = [f"/gone{i}" for i in range(6)]
    fine = [f"/p{i}" for i in range(14)]
    fetcher = site({"/": " ".join(gone + fine), **dict.fromkeys(fine, "")})
    req = CrawlRequest(url="https://a.example/", limit=10)
    _, _, docs = await traverse(req, fetcher, fetch_leaves=True)
    assert urls(docs) == ["https://a.example/", *(f"https://a.example{path}" for path in fine[:9])]


async def test_a_site_of_broken_links_is_not_tried_without_end(monkeypatch):
    fetcher = site({"/": " ".join(f"/gone{i}" for i in range(100))})
    asked = []
    fetch = fetcher.fetch

    async def counted(url, **kwargs):
        asked.append(url)
        return await fetch(url, **kwargs)

    monkeypatch.setattr(fetcher, "fetch", counted)
    req = CrawlRequest(url="https://a.example/", limit=10, max_breadth=100)
    _, _, docs = await traverse(req, fetcher, fetch_leaves=True)
    assert urls(docs) == ["https://a.example/"]
    assert len(asked) == 20
