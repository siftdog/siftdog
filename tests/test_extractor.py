"""Pages are read in processes of their own, so that a hostile one can be given up on."""

import asyncio
import os
import signal
import sys
import time

import pytest
from conftest import PAGES

from siftdog.app import service_context
from siftdog.config import Settings
from siftdog.extract import MAX_LINKS, extract
from siftdog.extractor import ExtractError, Extractor
from siftdog.fetch import Page
from siftdog.models import ExtractRequest, MapRequest, SearchRequest
from siftdog.operations import run_extract, run_map
from siftdog.rank import chunk
from siftdog.render import _imports_relative

INSTALL = "https://docs.example.com/install"
# Took trafilatura 2.4 over half a minute, in one regular expression.
ENDLESS = f"<html><body><article><p>a{' ' * 150_000}b</p></article></body></html>"
OPTIONS = {"fmt": "markdown", "advanced": False, "sanitize": True}


def page(html: str, url: str = INSTALL) -> Page:
    return Page(url=url, html=html, content_type="text/html")


@pytest.fixture
def extractor():
    extractor = Extractor(seconds=3, workers=2)
    yield extractor
    extractor.close()


async def test_a_page_reads_the_same_in_a_process_of_its_own(extractor):
    html = PAGES[INSTALL].replace("<article>", "<article><p hidden>Zebra</p><p>\ud800 \u00e9</p>")
    doc = await extractor.extract(page(html), **OPTIONS)
    assert "pip install example" in doc.content and doc.sanitized == {"hidden_elements": 1}
    assert doc == extract(page(html), note=False)


async def test_a_page_that_never_ends_is_given_up_on_while_others_are_read(extractor):
    await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)  # started
    start = time.monotonic()
    endless = asyncio.create_task(extractor.extract(page(ENDLESS), agent="a", **OPTIONS))
    # Waits behind the first, in the same agent's share.
    second = asyncio.create_task(extractor.extract(page(ENDLESS), agent="a", **OPTIONS))
    await asyncio.sleep(0.2)
    longest = 0.0
    other = asyncio.create_task(extractor.extract(page(PAGES[INSTALL]), agent="b", **OPTIONS))
    while not other.done():
        before = time.monotonic()
        await asyncio.sleep(0.01)
        longest = max(longest, time.monotonic() - before)
    assert "pip install example" in (await other).content
    assert not endless.done() and longest < 1
    with pytest.raises(ExtractError, match="took over 3s"):
        await endless
    assert time.monotonic() - start < 10
    second.cancel()
    again = await extractor.extract(page(PAGES[INSTALL]), agent="b", **OPTIONS)
    assert "pip install example" in again.content


async def test_hanging_up_does_not_free_an_agents_share_early(extractor):
    for _ in range(3):
        reading = asyncio.create_task(extractor.extract(page(ENDLESS), agent="a", **OPTIONS))
        await asyncio.sleep(0.2)
        reading.cancel()
    start = time.monotonic()
    await extractor.extract(page(PAGES[INSTALL]), agent="b", **OPTIONS)
    assert time.monotonic() - start < 2.9  # the other worker was free


async def test_a_worker_that_died_is_replaced(extractor):
    await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)
    (worker,) = extractor._idle
    worker._process.kill()
    worker._process.wait()
    assert "pip" in (await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)).content


@pytest.mark.skipif(not os.path.exists("/proc/self/environ"), reason="needs /proc")
async def test_a_worker_has_no_secrets_in_its_environment(monkeypatch):
    monkeypatch.setenv("BRAVE_API_KEY", "not-for-workers")
    extractor = Extractor(seconds=10, workers=1)
    try:
        await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)
        with open(f"/proc/{extractor._idle[0]._process.pid}/environ", "rb") as f:
            assert b"not-for-workers" not in f.read()
    finally:
        extractor.close()


@pytest.mark.skipif(sys.platform != "linux", reason="the limit is Linux's")
async def test_a_page_cannot_use_all_the_memory(monkeypatch, extractor):
    import resource

    await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)
    pid = extractor._idle[0]._process.pid
    assert resource.prlimit(pid, resource.RLIMIT_AS)[0] == 2_000_000_000


async def test_closing_stops_every_worker():
    extractor = Extractor(seconds=60, workers=2)
    await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)
    process = extractor._idle[0]._process
    reading = asyncio.create_task(extractor.extract(page(ENDLESS), **OPTIONS))
    await asyncio.sleep(0.3)
    start = time.monotonic()
    extractor.close()
    assert time.monotonic() - start < 5 and process.returncode == -signal.SIGKILL
    with pytest.raises(ExtractError):
        await reading
    with pytest.raises((ExtractError, RuntimeError)):
        await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)


async def test_the_server_reads_pages_in_other_processes_and_says_which_failed():
    settings = Settings(_env_file=None, audit_log="off", answer_enabled=False, extract_timeout=2)
    async with service_context(settings) as service:
        assert isinstance(service.extractor, Extractor)

        async def fetch(url, allow=None, agent=""):
            return page(ENDLESS if "endless" in url else PAGES[INSTALL], url)

        service.fetcher.fetch = fetch
        bad = "https://a.example/endless"
        got = await run_extract(service, ExtractRequest(urls=[INSTALL, bad]))
        assert [r.url for r in got.results] == [INSTALL]
        assert [(f.url, f.error) for f in got.failed_results] == [
            (bad, "reading the page took over 2s")
        ]
        mapped = await run_map(service, settings, MapRequest(url=bad))
        assert mapped.results == [] and "took over 2s" in mapped.failed_results[0].error

        class Provider:
            async def search(self, query, **kwargs):
                from siftdog.providers import Hit

                return [Hit("Bad", bad, "the snippet")]

        service.provider = Provider()
        results, _ = await service.search(SearchRequest(query="q", search_depth="advanced"))
        assert results[0].content == "the snippet"


def test_a_page_gives_a_limited_number_of_links():
    links = "".join(f"<a href=/{i}>x</a>" for i in range(MAX_LINKS + 50))
    assert len(extract(page(f"<html><body>{links}</body></html>")).links) == MAX_LINKS


@pytest.mark.parametrize(
    ("script", "relative"),
    [
        (b'import a from "./a.js"', True),
        (b'x;import{a,b as c}from"../a.js"', True),
        (b"export * from '/a.js'", True),
        (b'import "./a.js"', True),
        (b'import a from "https://e.com/a.js"', False),
        (b'let s = "./a.js"', False),
        (b'reimport a from "./a.js"', False),
        (b'x.import a from "./a.js"', False),
        (b'import a; x("./a.js")', False),
        (b"import " + b"a, " * 1000 + b'"./a.js"', False),
        (b"a, " * 1000 + b'import b from "./a.js"', True),
    ],
)
def test_finding_relative_imports(script, relative):
    assert _imports_relative(script) is relative


def test_finding_relative_imports_takes_no_time_on_a_hostile_script():
    start = time.monotonic()
    assert not _imports_relative(b"import " * 700_000)
    assert time.monotonic() - start < 2


def test_chunks_of_a_long_paragraph():
    text = "word another  thing " * 100
    chunks = chunk(text)
    assert all(len(c) <= 500 and c == c.strip() for c in chunks)
    assert " ".join(chunks).split() == text.split()
    assert chunk("a" * 1200) == ["a" * 500, "a" * 500, "a" * 200]
