"""With ARCHIVE_FALLBACK, a page that is gone is read from the Internet Archive's copy."""

from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from conftest import PAGES
from fastapi.testclient import TestClient

from siftdog.app import create_app
from siftdog.archive import archived_copy
from siftdog.config import Settings
from siftdog.fetch import Fetcher
from siftdog.mcp_server import _address
from siftdog.models import ExtractRequest, ExtractResult
from siftdog.operations import run_extract
from siftdog.policy import Policy
from siftdog.search import SearchService

GONE = "https://docs.example.com/old-install"
STAMP = "20240305120000"
COPY = f"https://web.archive.org/web/{STAMP}id_/{GONE}"
SAVED = PAGES["https://docs.example.com/install"]


class Web:
    """A site whose page is gone, and an archive that may have a copy of it."""

    def __init__(self, status: int = 404, closest: dict | None = None, copy=None):
        self.status = status
        self.closest = {"available": True, "status": "200", "timestamp": STAMP, "url": "x"}
        self.closest = self.closest if closest is None else closest
        self.copy = copy or (lambda request: httpx.Response(200, html=SAVED))
        self.asked: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.asked.append(url)
        if url.startswith("https://archive.org/wayback/available?"):
            assert parse_qs(urlsplit(url).query)["url"] == [GONE]
            snapshots = {"closest": self.closest} if self.closest else {}
            return httpx.Response(200, json={"url": GONE, "archived_snapshots": snapshots})
        if request.url.host == "web.archive.org":
            return self.copy(request)
        return httpx.Response(self.status, html=SAVED if self.status == 200 else "<p>Gone.</p>")


def service(web: Web, archive: bool = True) -> SearchService:
    settings = Settings(allow_private_networks=True, archive_fallback=archive, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=httpx.MockTransport(web)), settings)
    return SearchService(None, fetcher, None)


async def extract(web: Web, policy: Policy | None = None, archive: bool = True):
    request = ExtractRequest(urls=[GONE])
    return await run_extract(service(web, archive), request, policy or Policy())


async def test_a_gone_page_is_read_from_its_copy_and_says_so():
    web = Web()
    got = await extract(web)
    assert got.failed_results == []
    (result,) = got.results
    assert result.url == GONE
    assert "pip install example" in result.raw_content
    assert (result.read_from, result.archived_at) == (COPY, "2024-03-05T12:00:00Z")
    assert result.model_dump()["archived_from"] == COPY
    assert result.model_dump()["archived_at"] == "2024-03-05T12:00:00Z"
    assert web.asked[0] == GONE and web.asked[2] == COPY


async def test_no_copy_is_asked_for_unless_turned_on():
    web = Web()
    got = await extract(web, archive=False)
    assert [(f.url, f.error) for f in got.failed_results] == [(GONE, "HTTP 404")]
    assert web.asked == [GONE]  # the archive never hears of the page


@pytest.mark.parametrize("status", [401, 403, 429, 500, 503])
async def test_a_page_that_is_not_gone_is_never_read_from_a_copy(status):
    web = Web(status)
    got = await extract(web)
    assert got.failed_results[0].error == f"HTTP {status}"
    assert web.asked == [GONE]


async def test_a_page_that_is_there_is_read_from_its_site():
    web = Web(200)
    (result,) = (await extract(web)).results
    assert result.archived_at is None and web.asked == [GONE]


@pytest.mark.parametrize(
    "closest",
    [
        {},
        {"available": False, "status": "200", "timestamp": STAMP},
        {"available": True, "status": "404", "timestamp": STAMP},
        {"available": True, "status": "200", "timestamp": "2024/../../x"},
        {"available": True, "status": "200"},
        {"available": True, "status": "200", "timestamp": 20240305120000},
    ],
)
async def test_without_a_good_copy_the_page_fails_as_gone(closest):
    web = Web(closest=closest)
    got = await extract(web)
    assert got.results == []
    assert got.failed_results[0].error == "HTTP 404"
    assert not any("web.archive.org" in url for url in web.asked)


async def test_a_copy_that_cannot_be_fetched_leaves_the_page_gone():
    got = await extract(Web(copy=lambda request: httpx.Response(503)))
    assert got.failed_results[0].error == "HTTP 404"


async def test_an_archive_that_answers_nonsense_leaves_the_page_gone():
    web = Web()
    web.closest = "<html>"
    assert (await extract(web)).failed_results[0].error == "HTTP 404"
    fetcher = service(Web(closest={"timestamp": [STAMP]})).fetcher
    assert await archived_copy(fetcher, GONE) is None


async def test_a_key_limited_to_some_domains_gets_no_copy_from_elsewhere():
    web = Web()
    got = await extract(web, Policy(name="k", allowed_domains=("example.com",)))
    assert got.failed_results[0].error == "HTTP 404"
    assert web.asked == [GONE]

    both = Policy(name="k", allowed_domains=("example.com", "archive.org"))
    assert (await extract(Web(), both)).results[0].archived_at


async def test_a_copy_cannot_lead_to_a_site_the_key_may_not_read():
    elsewhere = f"https://web.archive.org/web/{STAMP}id_/https://secret.example.net/plans"

    def copy(request):
        if str(request.url) == COPY:
            return httpx.Response(302, headers={"location": elsewhere})
        return httpx.Response(200, html=SAVED)

    web = Web(copy=copy)
    got = await extract(web, Policy(name="k", blocked_domains=("secret.example.net",)))
    assert got.failed_results[0].error == "HTTP 404"
    assert elsewhere not in web.asked

    assert (await extract(Web(copy=copy))).results[0].archived_at  # allowed without the block


def test_the_mcp_tool_says_a_page_is_a_copy():
    result = ExtractResult(
        url=GONE, raw_content="x", read_from=COPY, archived_at="2024-03-05T12:00:00Z"
    )
    assert _address(result) == (
        f"{GONE}\nThis page is gone. Below is a copy saved on 2024-03-05T12:00:00Z: {COPY}"
    )
    plain = ExtractResult(url=GONE, raw_content="x").model_dump()
    assert sorted(plain) == ["images", "raw_content", "url"]  # Tavily's fields, and no others


def test_the_rest_answer_has_the_copys_date_and_address_only_for_a_copy():
    settings = Settings(allow_private_networks=True, archive_fallback=True, _env_file=None)
    there = "https://docs.example.com/install"

    def web(request):
        return Web(200 if str(request.url) == there else 404)(request)

    fetcher = Fetcher(httpx.AsyncClient(transport=httpx.MockTransport(web)), settings)
    with TestClient(create_app(settings, SearchService(None, fetcher, None))) as api:
        body = api.post("/extract", json={"urls": [GONE, there]}).json()
    old, new = body["results"]
    assert (old["url"], old["archived_at"]) == (GONE, "2024-03-05T12:00:00Z")
    assert old["archived_from"] == COPY
    assert sorted(new) == ["images", "raw_content", "url"]
