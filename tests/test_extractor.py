"""Pages are read in processes of their own, so that a hostile one can be given up on."""

import asyncio
import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import PAGES

from siftdog.app import service_context
from siftdog.config import Settings
from siftdog.extract import MAX_LINKS, extract
from siftdog.extractor import ExtractError, Extractor, Patience, Ranking, _environment
from siftdog.fetch import Page
from siftdog.models import ExtractRequest, MapRequest, SearchRequest
from siftdog.operations import run_extract, run_map
from siftdog.rank import best_chunks, chunk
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


async def test_a_worker_finds_what_the_server_found(monkeypatch, extractor):
    """A launcher can add to the server's module path, and user site-packages depend on HOME."""
    monkeypatch.setattr(sys, "path", [*sys.path, "/added/by/a/launcher"])
    assert _environment()["PYTHONPATH"].endswith(f"{os.pathsep}/added/by/a/launcher")
    assert "pip" in (await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)).content


@pytest.mark.parametrize("path", ["", None, "/bin/false"])
async def test_a_worker_that_cannot_start_is_in_the_log(monkeypatch, caplog, extractor, path):
    monkeypatch.setattr(sys, "executable", path)
    extractor.warm_up()  # doesn't stop the server from starting
    with pytest.raises(ExtractError, match="couldn't start a page reader"):
        await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)
    assert "page reader" in caplog.text


async def test_why_a_worker_did_not_start_is_in_the_log(monkeypatch, caplog, extractor, tmp_path):
    (tmp_path / "siftdog.py").write_text("raise ImportError('a library is missing')")
    monkeypatch.setattr(sys, "path", [str(tmp_path), *sys.path])
    with pytest.raises(ExtractError):
        await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)
    assert "ImportError: a library is missing" in caplog.text


@pytest.mark.skipif(not hasattr(signal, "SIGSTOP"), reason="can't freeze a process")
def test_a_server_frozen_while_a_worker_starts_does_not_give_up_on_it():
    """As on AWS Lambda, between requests."""
    server = """
import siftdog.extractor as e
e.START_TIMEOUT = 5
extractor = e.Extractor(30)
extractor.warm_up()
while not extractor._all:
    pass
(worker,) = extractor._all
print(worker._process.pid, flush=True)
extractor._threads.shutdown(wait=True)  # until it has started, or was given up on
print(worker.ready, worker.alive, flush=True)
extractor.close()
"""
    run = [sys.executable, "-c", server]
    with subprocess.Popen(run, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as froze:
        both = [int(froze.stdout.readline()), froze.pid]
        for pid in both:
            os.kill(pid, signal.SIGSTOP)
        time.sleep(5.5)
        for pid in both:
            os.kill(pid, signal.SIGCONT)
        out, err = froze.communicate(timeout=30)
    assert (out, err) == ("True True\n", "")


async def test_a_worker_that_took_much_memory_is_replaced(monkeypatch, extractor):
    await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)
    (worker,) = extractor._idle
    monkeypatch.setattr("siftdog.extractor.RETIRE_AT", 1_000_000)
    assert "pip" in (await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)).content
    assert not worker.alive and not extractor._idle and not extractor._all


async def test_a_request_gives_up_on_a_site_of_slow_pages():
    extractor = Extractor(seconds=0.5, workers=4)
    try:
        await extractor.extract(page(PAGES[INSTALL]), **OPTIONS)
        patience = Patience()
        reading = (
            extractor.extract(page(ENDLESS), patience=patience, **OPTIONS) for _ in range(12)
        )
        errors = [str(e) for e in await asyncio.gather(*reading, return_exceptions=True)]
        # One more can be under way when the third ends.
        assert 3 <= sum("took over 0.5s" in e for e in errors) <= 4
        assert sum(e.startswith("not read: ") for e in errors) >= 8
    finally:
        extractor.close()


async def test_passages_are_chosen_where_the_page_is_read(extractor):
    text = "\n\n".join(["All about gardens. " * 20, "How to install it. " * 20, "Prices. " * 40])
    plain = Page(url=INSTALL, html=text, content_type="text/plain")
    doc = await extractor.extract(plain, ranking=Ranking("install", 1), **OPTIONS)
    assert (doc.passages, doc.relevance) == best_chunks("install", text, 1)
    assert "How to install it" in doc.passages[0]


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


def test_a_long_base_does_not_make_a_small_page_large():
    items = "".join(f"<a href={i}>x</a><img src={i}>" for i in range(5_000))
    html = f"<html><head><base href=https://a.example/{{}}/></head><body>{items}</body></html>"
    doc = extract(page(html.format("a" * 7_000)))
    assert 100 < len(doc.links) == len(doc.images) and sum(map(len, doc.links)) <= 1_000_000
    doc = extract(page(html.format("a" * 9_000)))
    assert doc.links == doc.images == []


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
