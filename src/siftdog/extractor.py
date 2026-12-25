"""Where pages are read: in processes of their own, which can be stopped.

Turning a page into text runs its author's HTML through lxml, trafilatura and many regular
expressions, and some pages take these forever: with trafilatura 2.4, 80 KB of spaces took 35
seconds, and four times that for each doubling. `re` holds the GIL while it matches, so in a
thread that froze the whole server, and nothing can stop a thread. So each page is read in a
worker process, which is killed after EXTRACT_TIMEOUT seconds or stopped at MAX_MEMORY; the page
fails, and the server and its other pages carry on.

A worker has no part in the server's secrets: it starts with few environment variables, and it
answers in JSON, so a page that took it over could send back text, not code. It isn't a sandbox,
though: it runs as the same user.

Pipes and signals only, no multiprocessing: that needs semaphores, which some hosts (AWS Lambda)
don't have, and imports the program's main module again.
"""

import asyncio
import contextlib
import json
import logging
import os
import struct
import subprocess
import sys
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict
from typing import IO, Any, Protocol
from weakref import WeakValueDictionary

from .extract import Document, extract
from .fetch import FetchError, Page

log = logging.getLogger(__name__)

MAX_MEMORY = 2_000_000_000  # bytes of address space one worker may use (Linux)
MAX_REPLY = 200_000_000  # bytes; the text and links of the largest page are far smaller
START_TIMEOUT = 60.0  # seconds a worker has to import trafilatura
# Longest first: each agent gets half of the workers, so one reading hostile pages leaves some.
WORKERS = max(2, min(4, os.cpu_count() or 2))
_LENGTH = struct.Struct(">I")
# All a worker is given of the environment: where Python and its libraries are, and the locale.
_ENVIRONMENT = {
    "PATH", "PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
    "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT",
}  # fmt: skip


class ExtractError(FetchError):
    """A page that couldn't be turned into text. The message is shown to the caller."""


class Extracts(Protocol):
    async def extract(
        self, page: Page, *, fmt: str, advanced: bool, sanitize: bool, agent: str = ""
    ) -> Document:
        """The page's text; raises ExtractError. What sanitizing found is in the Document, and
        not yet in the audit record."""


class InThread:
    """Reads pages in this process, for tests: a hostile page can freeze it."""

    async def extract(
        self, page: Page, *, fmt: str, advanced: bool, sanitize: bool, agent: str = ""
    ) -> Document:
        return await asyncio.to_thread(
            extract, page, fmt=fmt, advanced=advanced, sanitize=sanitize, note=False
        )


def _send(stream: IO[bytes], message: dict[str, Any]) -> None:
    data = json.dumps(message).encode("ascii")  # escaped, so half a surrogate pair passes too
    stream.write(_LENGTH.pack(len(data)) + data)
    stream.flush()


def _receive(stream: IO[bytes]) -> dict[str, Any] | None:
    """The next message, or None when the other side has gone."""
    header = stream.read(_LENGTH.size)
    if len(header) < _LENGTH.size:
        return None
    (size,) = _LENGTH.unpack(header)
    if size > MAX_REPLY:
        return None
    data = stream.read(size)
    return json.loads(data) if len(data) == size else None


class _Worker:
    """One process, reading one page at a time. Its methods block: call them in a thread."""

    def __init__(self) -> None:
        self.ready = False
        self.killed = False  # for taking too long, even if its answer made it out first
        self._process = subprocess.Popen(
            # -P: the current directory, which may hold anything, isn't searched for modules.
            [sys.executable, "-P", "-m", "siftdog.extractor"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            # Libraries name the pages they read there.
            stderr=subprocess.DEVNULL,
            env={k: v for k, v in os.environ.items() if k.upper() in _ENVIRONMENT},
            start_new_session=True,  # Ctrl-C is for the server, which then stops its workers
        )

    def _next(self, seconds: float) -> tuple[dict[str, Any] | None, bool]:
        """Its next message (None if it died), and whether it was killed for taking too long."""
        late = threading.Event()

        def stop() -> None:
            late.set()
            self.killed = True
            self._process.kill()  # which ends the read below

        timer = threading.Timer(seconds, stop)
        timer.daemon = True
        timer.start()
        try:
            return _receive(self._process.stdout), late.is_set()
        except (OSError, ValueError):
            return None, late.is_set()
        finally:
            timer.cancel()

    def run(self, job: dict[str, Any], seconds: float) -> dict[str, Any]:
        """The worker's answer. Raises ExtractError, after which the worker is of no more use."""
        if not self.ready:
            started, _ = self._next(START_TIMEOUT)
            if started is None:
                log.error("a page reader didn't start (exit status %s)", self._process.poll())
                raise ExtractError("the server couldn't start a page reader")
            self.ready = True
        try:
            _send(self._process.stdin, {**job, "seconds": seconds})
        except OSError:
            raise ExtractError("the page reader stopped") from None
        answer, late = self._next(seconds)
        if answer is None:
            if late:
                raise ExtractError(f"reading the page took over {seconds:g}s")
            raise ExtractError("the page reader stopped: the page may be too large or malformed")
        return answer

    @property
    def alive(self) -> bool:
        return not self.killed and self._process.poll() is None

    def stop(self) -> None:
        self._process.kill()
        with contextlib.suppress(OSError):  # what was still to be sent
            self._process.stdin.close()
        self._process.stdout.close()
        self._process.wait()


class Extractor:
    """Reads pages in up to `workers` processes, started as they're needed and kept."""

    def __init__(self, seconds: float, workers: int = WORKERS):
        self._seconds = seconds
        self._share = max(1, workers // 2)
        # Each of its threads waits for one worker.
        self._threads = ThreadPoolExecutor(workers, thread_name_prefix="extract")
        self._lock = threading.Lock()
        self._idle: list[_Worker] = []
        self._all: set[_Worker] = set()
        self._closed = False
        # By agent, each kept only while one of its pages uses it.
        self._shares: WeakValueDictionary[str, asyncio.Semaphore] = WeakValueDictionary()

    def warm_up(self) -> None:
        """Start one worker now: it takes a second or so, which the first page needn't wait."""
        worker = self._take()
        with self._lock:
            self._idle.append(worker)

    def close(self) -> None:
        """Stop every worker, those reading a page too."""
        with self._lock:
            self._closed = True
            workers = list(self._all)
        self._threads.shutdown(wait=False, cancel_futures=True)
        for worker in workers:
            worker._process.kill()
        self._threads.shutdown(wait=True)
        for worker in workers:
            worker.stop()

    async def extract(
        self, page: Page, *, fmt: str, advanced: bool, sanitize: bool, agent: str = ""
    ) -> Document:
        job = {
            "url": page.url,
            "html": page.html,
            "content_type": page.content_type,
            "fmt": fmt,
            "advanced": advanced,
            "sanitize": sanitize,
        }
        share = self._shares.get(agent)
        if share is None:
            share = self._shares[agent] = asyncio.Semaphore(self._share)
        await share.acquire()
        loop = asyncio.get_running_loop()
        try:
            reading = self._threads.submit(self._read, job)
        except BaseException:
            share.release()
            raise

        # Given back when the page is done, not when the caller stops waiting: an agent that
        # hung up on each request could otherwise fill every worker.
        def done(_: Future) -> None:
            with contextlib.suppress(RuntimeError):  # the server has stopped
                loop.call_soon_threadsafe(share.release)

        reading.add_done_callback(done)
        return await asyncio.wrap_future(reading)

    def _take(self) -> _Worker:
        with self._lock:
            if self._closed:
                raise ExtractError("the server is stopping")
            while self._idle:
                worker = self._idle.pop()
                if worker.alive:
                    return worker
                self._all.discard(worker)
                worker.stop()
            try:
                worker = _Worker()
            except OSError as e:
                log.error("can't start a page reader: %s", e.strerror)
                raise ExtractError("the server couldn't start a page reader") from None
            self._all.add(worker)
            return worker

    def _read(self, job: dict[str, Any]) -> Document:
        worker = self._take()
        try:
            answer = worker.run(job, self._seconds)
            if "error" in answer:
                raise ExtractError(str(answer["error"]))
            document = Document(**answer["document"])
        except BaseException:
            with self._lock:
                self._all.discard(worker)
            worker.stop()
            raise
        with self._lock:
            self._idle.append(worker)
        return document


def _limit_memory() -> None:
    with contextlib.suppress(ImportError, OSError, ValueError):  # Windows; macOS refuses it
        import resource

        _, most = resource.getrlimit(resource.RLIMIT_AS)
        limit = MAX_MEMORY if most == resource.RLIM_INFINITY else min(MAX_MEMORY, most)
        resource.setrlimit(resource.RLIMIT_AS, (limit, most))


def _alarm(seconds: float) -> None:
    """Have the system end this process if it's still at a page after `seconds` (0: cancel). The
    server does it sooner; this is for when the server itself was killed."""
    import signal

    if hasattr(signal, "setitimer"):
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_REAL, seconds)


def main() -> None:
    """A worker: pages come in on stdin and their text goes out on stdout."""
    jobs = sys.stdin.buffer
    answers = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())  # a stray print mustn't break an answer
    _limit_memory()
    _send(answers, {"ready": True})
    while (job := _receive(jobs)) is not None:
        _alarm(job["seconds"] + 5)
        failed = None
        try:
            page = Page(url=job["url"], html=job["html"], content_type=job["content_type"])
            options = {name: job[name] for name in ("fmt", "advanced", "sanitize")}
            answer = {"document": asdict(extract(page, note=False, **options))}
        except MemoryError:
            failed = "the page takes too much memory to read"
        except Exception as e:
            failed = f"the page couldn't be read ({type(e).__name__})"
        job = page = None
        _send(answers, answer if failed is None else {"error": failed})
        _alarm(0)


if __name__ == "__main__":
    main()
