"""Where pages are read: in processes of their own, which can be stopped.

Turning a page into text runs its author's HTML through lxml, htmlsift, trafilatura and many regular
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
import base64
import contextlib
import json
import logging
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import IO, Any, Protocol
from weakref import WeakValueDictionary

from . import mainlines
from .detector import DetectorError, Unchecked, load
from .extract import Document, extract
from .fetch import FetchError, Page
from .pdf import PdfError
from .rank import best_chunks

log = logging.getLogger(__name__)

MAX_MEMORY = 2_000_000_000  # bytes of address space one worker may use (Linux)
RETIRE_AT = 400_000_000  # bytes; Python rarely gives back what a large page took, so start afresh
MAX_REPLY = 200_000_000  # bytes; the text and links of the largest page are far smaller
MAX_WARNINGS = 5  # of one page, for the server's log
START_TIMEOUT = 60.0  # seconds a worker has to import trafilatura and load htmlsift
# Longest first: each agent gets half of the workers, so one reading hostile pages leaves some.
WORKERS = max(2, min(4, os.cpu_count() or 2))
_LENGTH = struct.Struct(">I")
PATIENCE = 3  # slow pages in one request before the rest of its pages are given up on
# All a worker is given of the environment, with the server's own module path: where Python and its
# libraries are, and the locale.
_ENVIRONMENT = {
    "PATH", "PYTHONHOME", "VIRTUAL_ENV", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
    "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT",
}  # fmt: skip


CANT_START = "the server couldn't start a page reader"


class ExtractError(FetchError):
    """A page that couldn't be turned into text. The message is shown to the caller."""


class Patience:
    """How many more slow pages one request may have: a crawl of a site made of them would
    otherwise keep its agent's workers for EXTRACT_TIMEOUT times the number of pages."""

    def __init__(self) -> None:
        self.left = PATIENCE


@dataclass(frozen=True)
class Ranking:
    """Which passages of a page to choose. Done where the page is read: it takes a while too."""

    query: str
    passages: int


class Extracts(Protocol):
    async def extract(
        self,
        page: Page,
        *,
        fmt: str,
        advanced: bool,
        sanitize: bool,
        withhold: bool = False,
        agent: str = "",
        ranking: Ranking | None = None,
        patience: Patience | None = None,
        gauge: bool = False,
        attacks: bool = False,
        withhold_score: float | None = None,
    ) -> Document:
        """The page's text; raises ExtractError. What sanitizing found is in the Document, and
        not yet in the audit record. With `ranking`, its best passages are there too. `patience`
        is the request's, the same for all its pages. `gauge` is for extract(). With `attacks`
        and ATTACK_DETECTOR, the text gets an attack score, and its parts that score
        `withhold_score` or more are withheld (see detector.py)."""


def _read(page: Page, ranking: Ranking | None, **options: Any) -> Document:
    document = extract(page, note=False, **options)
    if ranking is not None:
        document.passages, document.relevance = best_chunks(
            ranking.query, document.content, ranking.passages
        )
    return document


class InThread:
    """Reads pages in this process, for tests: a hostile page can freeze it."""

    def __init__(self, detector: str = "") -> None:
        self._detector = detector

    async def extract(
        self,
        page: Page,
        *,
        fmt: str,
        advanced: bool,
        sanitize: bool,
        withhold: bool = False,
        agent: str = "",
        ranking: Ranking | None = None,
        patience: Patience | None = None,
        gauge: bool = False,
        attacks: bool = False,
        withhold_score: float | None = None,
    ) -> Document:
        try:
            return await asyncio.to_thread(
                _read,
                page,
                ranking,
                fmt=fmt,
                advanced=advanced,
                sanitize=sanitize,
                withhold=withhold,
                gauge=gauge,
                scores=load(self._detector) if attacks and self._detector else None,
                withhold_score=withhold_score if attacks else None,
            )
        except (PdfError, Unchecked) as e:
            raise ExtractError(str(e)) from None


def _environment() -> dict[str, str]:
    kept = {k: v for k, v in os.environ.items() if k.upper() in _ENVIRONMENT}
    # For NumPy: a worker reads one page at a time, and more threads would only take memory.
    kept["OPENBLAS_NUM_THREADS"] = kept["OMP_NUM_THREADS"] = "1"
    # The modules the server found, wherever: a launcher may have added to its path, and a user's
    # own site-packages are found through variables a worker isn't given.
    kept["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p and os.pathsep not in p)
    return kept


def _scratch() -> IO[bytes] | None:
    try:
        return tempfile.TemporaryFile()
    except OSError:  # nowhere to write
        return None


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

    def __init__(self, reader: str, detector: str = "") -> None:
        self.ready = False
        self.killed = False  # for taking too long, even if its answer made it out first
        self.worn = False  # has taken much memory, which it keeps
        self._errors = _scratch()  # why it didn't start; once it has, it writes nothing there
        self._process = subprocess.Popen(
            # -P: the current directory, which may hold anything, isn't searched for modules.
            [sys.executable, "-P", "-m", "siftdog.extractor", reader, detector],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._errors or subprocess.DEVNULL,
            env=_environment(),
            start_new_session=True,  # Ctrl-C is for the server, which then stops its workers
        )

    def _next(self, seconds: float) -> tuple[dict[str, Any] | None, bool]:
        """Its next message (None if it died), and whether it was killed for taking too long."""
        late, answered = threading.Event(), threading.Event()

        def watch() -> None:
            # In short waits, not one long one: some hosts (AWS Lambda) freeze the server and its
            # workers between requests, and time that a worker couldn't use mustn't count.
            left = seconds
            while left > 0:
                if answered.wait(min(left, 1)):
                    return
                left -= 1
            late.set()
            self.killed = True
            self._process.kill()  # which ends the read below

        threading.Thread(target=watch, daemon=True).start()
        try:
            return _receive(self._process.stdout), late.is_set()
        except (OSError, ValueError):
            return None, late.is_set()
        finally:
            answered.set()

    def _why(self) -> str:
        """The last line it wrote before it died, usually an exception."""
        if self._errors is None:
            return "unknown"
        self._errors.seek(0)
        lines = self._errors.read(100_000).decode("utf-8", "replace").strip().splitlines()
        return lines[-1][:500] if lines else "unknown"

    def start(self) -> None:
        """Wait until it can read a page. Raises ExtractError."""
        if self.ready:
            return
        started, _ = self._next(START_TIMEOUT)
        if started is None:
            raise ExtractError(CANT_START)
        if problem := started.get("problem"):
            if str(problem).startswith("ATTACK_DETECTOR"):
                log.warning(
                    "pages get no attack score, and fail for keys that withhold by score: %s",
                    problem,
                )
            else:
                log.warning("htmlsift can't be used, so trafilatura reads pages alone: %s", problem)
        self.ready = True
        if self._errors is not None:
            self._errors.close()

    def run(self, job: dict[str, Any], seconds: float) -> dict[str, Any]:
        """The worker's answer. Raises ExtractError, after which the worker is of no more use."""
        self.start()
        try:
            _send(self._process.stdin, {**job, "seconds": seconds})
        except OSError:
            raise ExtractError("the page reader stopped") from None
        answer, late = self._next(seconds)
        if answer is None:
            if late:
                raise ExtractError(f"reading the page took over {seconds:g}s")
            raise ExtractError("the page reader stopped: the page may be too large or malformed")
        self.worn = answer.get("memory", 0) > RETIRE_AT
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
        if self._errors is not None:
            self._errors.close()


class Extractor:
    """Reads pages in up to `workers` processes, started as they're needed and kept."""

    def __init__(
        self,
        seconds: float,
        workers: int = WORKERS,
        reader: str = "htmlsift",
        detector: str = "",
    ):
        """`detector` is ATTACK_DETECTOR: each worker loads its model."""
        self._seconds = seconds
        self._reader = reader
        self._detector = detector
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
        """Start one worker now, in the background: it takes a second or so, which the first page
        needn't wait, and if it can't start, the log says so before anyone asks for a page."""

        def start() -> None:
            with contextlib.suppress(ExtractError), self._worker():
                pass

        self._threads.submit(start)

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
        self,
        page: Page,
        *,
        fmt: str,
        advanced: bool,
        sanitize: bool,
        withhold: bool = False,
        agent: str = "",
        ranking: Ranking | None = None,
        patience: Patience | None = None,
        gauge: bool = False,
        attacks: bool = False,
        withhold_score: float | None = None,
    ) -> Document:
        job = {
            "url": page.url,
            "html": page.html,
            "content_type": page.content_type,
            "data": base64.b64encode(page.data).decode("ascii"),
            "fmt": fmt,
            "advanced": advanced,
            "sanitize": sanitize,
            "withhold": withhold,
            "gauge": gauge,
            "attacks": attacks,
            "withhold_score": withhold_score,
            "ranking": asdict(ranking) if ranking else None,
        }
        share = self._shares.get(agent)
        if share is None:
            share = self._shares[agent] = asyncio.Semaphore(self._share)
        await share.acquire()
        if patience is not None and patience.left <= 0:
            share.release()
            raise ExtractError("not read: other pages of this request took too long to read")
        loop = asyncio.get_running_loop()
        try:
            reading = self._threads.submit(self._read, job, patience)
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
                worker = _Worker(self._reader, self._detector)
            except (OSError, TypeError, ValueError) as e:  # sys.executable can be None or ""
                log.error("can't start a page reader with %r: %s", sys.executable, e)
                raise ExtractError(CANT_START) from None
            self._all.add(worker)
            return worker

    @contextlib.contextmanager
    def _worker(self) -> Iterator[_Worker]:
        """A worker that has started, to use for one page. It's stopped if anything goes wrong."""
        worker = self._take()
        keep = False
        try:
            try:
                worker.start()
            except ExtractError:
                if not self._closed:
                    log.error(
                        "a page reader didn't start, so no page can be read: %s", worker._why()
                    )
                raise
            yield worker
            keep = not worker.worn
        finally:
            with self._lock:
                (self._idle.append if keep else self._all.discard)(worker)
            if not keep:
                worker.stop()

    def _read(self, job: dict[str, Any], patience: Patience | None) -> Document:
        with self._worker() as worker:
            began = time.monotonic()
            try:
                answer = worker.run(job, self._seconds)
            finally:
                if patience is not None and time.monotonic() - began > self._seconds / 3:
                    patience.left -= 1
            for warning in answer.get("warnings", [])[:MAX_WARNINGS]:
                log.warning("%s", " ".join(str(warning).split())[:500])
            if "error" in answer:
                raise ExtractError(str(answer["error"]))
            return Document(**answer["document"])


def _limit_memory() -> None:
    with contextlib.suppress(ImportError, OSError, ValueError):  # Windows; macOS refuses it
        import resource

        _, most = resource.getrlimit(resource.RLIMIT_AS)
        limit = MAX_MEMORY if most == resource.RLIM_INFINITY else min(MAX_MEMORY, most)
        resource.setrlimit(resource.RLIMIT_AS, (limit, most))


def _memory() -> int:
    """The most memory this process has used, in bytes; 0 where that isn't known (Windows)."""
    try:
        import resource
    except ImportError:
        return 0
    most = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return most if sys.platform == "darwin" else most * 1024


def _alarm(seconds: float) -> None:
    """Have the system end this process if it's still at a page after `seconds` (0: cancel). The
    server does it sooner; this is for when the server itself was killed."""
    import signal

    if hasattr(signal, "setitimer"):
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_REAL, seconds)


class _Kept(logging.Handler):
    """Keeps warnings, for a worker to send with its answer: it has no log of its own."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.warnings: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.warnings.append(record.getMessage())


def main() -> None:
    """A worker: pages come in on stdin and their text goes out on stdout."""
    jobs = sys.stdin.buffer
    answers = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())  # a stray print mustn't break an answer
    _limit_memory()
    reader, ready = sys.argv[1], {"ready": True}
    if reader == "htmlsift":
        try:
            mainlines.load()
        except Exception as e:  # such as a CPU that NumPy doesn't run on
            reader, ready["problem"] = "trafilatura", f"{type(e).__name__}: {e}"[:500]
    scores, before = None, _memory()
    if len(sys.argv) > 2 and sys.argv[2]:
        try:
            scores = load(sys.argv[2])
        except DetectorError as e:  # pages are read without a score, where no key needs one
            ready["problem"] = f"ATTACK_DETECTOR: {e}"[:500]
    # What the detector's model takes isn't a page's doing: a worker isn't retired for it.
    model = _memory() - before
    _send(answers, ready)
    # From here on, libraries would name the pages they read there.
    nowhere = os.open(os.devnull, os.O_WRONLY)
    os.dup2(nowhere, sys.stdout.fileno())
    os.dup2(nowhere, sys.stderr.fileno())
    kept = _Kept()
    logging.getLogger("siftdog").addHandler(kept)
    while (job := _receive(jobs)) is not None:
        _alarm(job["seconds"] + 5)
        failed = None
        try:
            page = Page(
                url=job["url"],
                html=job["html"],
                content_type=job["content_type"],
                data=base64.b64decode(job["data"]),
            )
            names = ("fmt", "advanced", "sanitize", "withhold", "gauge")
            options = {name: job[name] for name in names}
            options["scores"] = scores if job["attacks"] else None
            options["withhold_score"] = job["withhold_score"] if job["attacks"] else None
            ranking = Ranking(**job["ranking"]) if job["ranking"] else None
            answer = {
                "document": asdict(_read(page, ranking, reader=reader, **options)),
                "memory": _memory() - model,
            }
        except MemoryError:
            failed = "the page takes too much memory to read"
        except (PdfError, Unchecked) as e:
            failed = str(e)
        except Exception as e:
            failed = f"the page couldn't be read ({type(e).__name__})"
        job = page = None
        if failed is not None:
            answer = {"error": failed}
        _send(answers, {**answer, "warnings": kept.warnings[:MAX_WARNINGS]})
        kept.warnings.clear()
        answer = None
        _alarm(0)


if __name__ == "__main__":
    main()
