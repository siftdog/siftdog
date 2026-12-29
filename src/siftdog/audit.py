"""Audit log: one JSON line per API or MCP operation, recording who asked (the key's policy
name, never the key), what they asked for, every URL the server fetched on their behalf (and,
for each page rendered in the browser, a summary of the files it loaded), what came back (each
returned page's URL with a SHA-256 of the exact text handed back), and whether the request was
refused. Secrets found in a request are named by kind and hash, and
replaced in the record (see leaks.py). Before it does any of that, a line like `extract.started`
says what was asked for, so a server that is killed partway leaves that much. Also a `keys.loaded`
line when the server starts, listing its keys (names, sources, IDs and expiry, never keys), and
`keys.changed` when KEY_STORE changes.

On by default, to stdout. AUDIT_LOG chooses the destination: "-" (stdout), "stderr", or a file
path (appended; safe with logrotate, since the file is reopened for every record), so a log
shipper or OpenTelemetry collector can pick it up; "off" turns it off. `siftdog mcp` sends "-"
to stderr, since stdout carries the MCP protocol there. AUDIT_LOG_QUERIES=false leaves search
query text out of the records. With AUDIT_SIGNING_KEY, records are signed and linked to each
other, so later changes to the log show (see signing.py).

The audit log is separate from the application log, which never contains queries or keys.
A log that can't be written stops the server from starting. A write that fails later is reported
on the application log and does not fail the request.
"""

import codecs
import errno
import hashlib
import json
import logging
import os
import secrets
import stat
import sys
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

import anyio

from . import __version__
from .config import AUDIT_OFF
from .leaks import redact_record
from .signing import BEGUN, Signer, lock_file

log = logging.getLogger(__name__)

# Fetches made while an operation runs. asyncio tasks copy the context but share this list,
# so fetches from gathered tasks land in the operation's record.
_fetches: ContextVar[list[dict] | None] = ContextVar("siftdog_audit_fetches", default=None)
# Pages where sanitizing removed or flagged something (see sanitize.py).
_sanitized: ContextVar[list[dict] | None] = ContextVar("siftdog_audit_sanitized", default=None)
# Secrets and encoded data found in what the agent asked to send out (see leaks.py).
_leaks: ContextVar[list[dict] | None] = ContextVar("siftdog_audit_leaks", default=None)
# Pages given to the browser, each with what it loaded (see render.py).
_rendered: ContextVar[list[dict] | None] = ContextVar("siftdog_audit_rendered", default=None)

REFUSED = {401, 403, 429, 432}  # 432 is Tavily's status for a used-up plan; a meter's refusal


def note_fetch(
    url: str,
    *,
    outcome: str,
    final_url: str | None = None,
    error: str | None = None,
    redirects: list[str] | None = None,
):
    """Called by Fetcher for every page fetch attempt; a no-op outside an audited operation.
    `redirects` are the addresses the page was redirected to, in order: every site but the last was
    contacted, and so was the last unless the fetch was refused there."""
    fetches = _fetches.get()
    if fetches is None:
        return
    entry: dict[str, Any] = {"url": url, "outcome": outcome}
    if final_url and final_url != url:
        entry["final_url"] = final_url
    if redirects:
        entry["redirects"] = redirects
    if error:
        entry["error"] = error
    fetches.append(entry)


def note_sanitized(url: str, counts: dict[str, int]) -> None:
    """Called by extract() when a page had hidden content, invisible characters or
    instruction-like phrases; a no-op outside an audited operation."""
    sanitized = _sanitized.get()
    if sanitized is not None:
        sanitized.append({"url": url, **counts})


def note_rendered(entry: dict[str, Any]) -> None:
    """Called by Renderer.render for every page it renders; a no-op outside an audited
    operation."""
    rendered = _rendered.get()
    if rendered is not None:
        rendered.append(entry)


def note_leaks(found: list[dict[str, Any]]) -> None:
    """Called with `Leak.describe()` records; a no-op outside an audited operation."""
    leaks = _leaks.get()
    if leaks is not None:
        leaks.extend(leak for leak in found if leak not in leaks)


class AuditLog:
    def __init__(self, path: str, include_queries: bool = True, signing_key: str = ""):
        self.path = path
        self.include_queries = include_queries
        self.signer = Signer.from_path(signing_key, self.destination) if signing_key else None
        self._lock = threading.Lock()
        self._torn = False  # the stream's last line was cut short

    @classmethod
    def from_settings(cls, settings) -> "AuditLog | None":
        if settings.audit_log == AUDIT_OFF:
            return None
        return cls(settings.audit_log, settings.audit_log_queries, settings.audit_signing_key)

    @property
    def destination(self) -> str:
        return {"-": "stdout", "stderr": "stderr"}.get(self.path, self.path)

    def check(self) -> None:
        """Raise OSError if the log can't be written. Called at startup: a server that only says
        so in its own log, request after request, has no record of what its agents did."""
        if self.path in ("-", "stderr"):
            return
        path = Path(self.path)
        if path.is_file() or path.is_dir() or not path.exists():
            with open(path, "ab"):
                return
        if not os.access(path, os.W_OK):  # a pipe or device, which opening could block on
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), self.path)

    def record(self, record: dict[str, Any]) -> None:
        """Write one operation's record, without the secrets in it."""
        self.write(redact_record(record))

    def write(self, record: dict[str, Any]) -> None:
        with self._lock:
            if self.signer is None:
                self._write(record)
                return
            if not self.signer.started:
                self._write_signed(self.signer, self.signer.start_record(_now(), __version__))
            self._write_signed(self.signer, record)

    def _write_signed(self, signer: Signer, record: dict[str, Any]) -> None:
        record = signer.sign(record)
        if self._write(record):
            signer.written(record)
        else:
            signer.lost()

    def _write(self, record: dict[str, Any]) -> bool:
        try:
            if self.path in ("-", "stderr"):
                self._to_stream(sys.stdout if self.path == "-" else sys.stderr, record)
            else:
                self._to_file(_line(record))
        except OSError as e:
            log.error("audit log write failed: %s", e.strerror or type(e).__name__)
            return False
        return True

    def _to_stream(self, stream: TextIO, record: dict[str, Any]) -> None:
        # Whoever verifies the log reads it as UTF-8; escapes are the same in every encoding.
        utf8 = codecs.lookup(stream.encoding or "utf-8").name == "utf-8"
        line = _line(record, escape=not utf8)
        try:
            fd = stream.fileno()
        except (OSError, AttributeError):  # not a real file, e.g. replaced in a test
            stream.write(line.decode())
            stream.flush()
            return
        # Past the stream's own buffer, which would keep a line it couldn't write and send it
        # later, after the log has moved on.
        stream.flush()
        written = _write_all(fd, b"\n" + line if self._torn else line)
        self._torn = False
        if written is not None:
            self._torn = True
            raise written

    def _to_file(self, line: bytes) -> None:
        """Append one whole line or nothing. A full disk can leave part of one, and the next
        record would then continue that line, and neither could be read."""
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
        fd = os.open(self.path, flags, 0o666)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                if error := _write_all(fd, line):
                    raise error
                return
            lock_file(fd)  # servers can share a log; freed when it's closed
            size = os.fstat(fd).st_size
            if size and not self._ends_with_a_line(size):  # killed while it wrote
                line = b"\n" + line
            if error := _write_all(fd, line):
                with suppress(OSError):
                    os.ftruncate(fd, size)
                raise error
        finally:
            os.close(fd)

    def _ends_with_a_line(self, size: int) -> bool:
        try:
            with open(self.path, "rb") as f:
                f.seek(size - 1)
                return f.read(1) == b"\n"
        except OSError:  # may be written but not read
            return True

    def refusal(
        self,
        event: str,
        status: int,
        error: str,
        key: str | None = None,
        key_id: str | None = None,
    ) -> None:
        """A request refused before any operation ran: a missing or unknown key (`key` None), or
        an expired one (`key` and `key_id` name it)."""
        record: dict[str, Any] = {"time": _now(), "event": event, "key": key}
        if key_id:
            record["key_id"] = key_id
        self.write({**record, "outcome": "refused", "status": status, "error": error})

    def key_check(self, key: str, key_id: str | None = None) -> None:
        """A caller asked whether its key is accepted (`GET /key`), and it is. Nothing was
        searched or fetched: `siftdog run` asks this before it starts an agent."""
        record: dict[str, Any] = {"time": _now(), "event": "key.check", "key": key}
        if key_id:
            record["key_id"] = key_id
        self.write({**record, "outcome": "ok", "status": 200})

    def keys_event(self, event: str, **fields: Any) -> None:
        """`keys.loaded` or `keys.changed`: which keys the server accepts, never the keys."""
        self.write({"time": _now(), "event": event, **fields})


def _line(record: dict[str, Any], escape: bool = False) -> bytes:
    try:
        return f"{json.dumps(record, ensure_ascii=escape, default=str)}\n".encode()
    except UnicodeEncodeError:  # half of a surrogate pair, which UTF-8 has no bytes for
        return _line(record, escape=True)


def _write_all(fd: int, data: bytes) -> OSError | None:
    """Write all of `data`. The error is returned, not raised, if only a part was written."""
    left = memoryview(data)
    while left:
        try:
            left = left[os.write(fd, left) :]
        except OSError as e:
            if len(left) == len(data):
                raise
            return e
    return None


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@asynccontextmanager
async def audited(
    audit: AuditLog | None, event: str, key: str, **fields: Any
) -> AsyncIterator[dict[str, Any]]:
    """Collect one operation's audit record. The body adds result fields to the yielded dict;
    exceptions carrying a `status` (OperationError) are recorded as refused or error. The request
    is recorded when it starts too, with the same `id`: the other record comes at the end, and a
    server killed before that would leave no sign of the sites it contacted."""
    if audit is not None and not audit.include_queries:
        fields.pop("query", None)
    asked = {"id": secrets.token_hex(8), "key": key, **fields}
    record: dict[str, Any] = {"time": _now(), "event": event, **asked}
    fetches: list[dict] = []
    sanitized: list[dict] = []
    leaks: list[dict] = []
    rendered: list[dict] = []
    token = _fetches.set(fetches)
    sanitized_token = _sanitized.set(sanitized)
    leaks_token = _leaks.set(leaks)
    rendered_token = _rendered.set(rendered)
    start = time.perf_counter()
    try:
        if audit is not None:
            begun = {"time": record["time"], "event": f"{event}{BEGUN}", **asked}
            await anyio.to_thread.run_sync(audit.record, begun)
        yield record
        record.update(outcome="ok", status=200)
    except Exception as e:
        status = getattr(e, "status", 500)
        record.update(
            outcome="refused" if status in REFUSED else "error",
            status=status,
            error=getattr(e, "message", None) or type(e).__name__,
        )
        raise
    finally:
        _fetches.reset(token)
        _sanitized.reset(sanitized_token)
        _leaks.reset(leaks_token)
        _rendered.reset(rendered_token)
        record["fetches"] = fetches
        if rendered:
            record["rendered"] = rendered
        if sanitized:
            record["sanitized"] = sanitized
        if leaks:
            record["leaks"] = leaks
            # /extract answers 200 and lists a stopped URL among its failures. "ok" would hide it
            # from anyone who reads the log by outcome.
            stopped = any(leak.get("action") == "blocked" for leak in leaks)
            if stopped and record.get("outcome") == "ok":
                record["outcome"] = "blocked"
        record["duration_ms"] = round((time.perf_counter() - start) * 1000)
        if audit is not None:
            # In a thread: a page can put long URLs in the record, which take time to check.
            # Shielded, or a client that hangs up would leave no record of what it did.
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(audit.record, record)


def returned(url: str, text: str, raw_text: str | None = None) -> dict[str, str]:
    """One page handed back to the caller: its URL and the SHA-256 (hex, of the UTF-8 text) of
    exactly the text returned for it, so the record can be checked against what the agent read
    even after the page changes or serves different content to other visitors. `raw_text` is
    search's raw_content, hashed separately when the caller asked for it."""
    entry = {"url": url, "sha256": _sha256(text)}
    if raw_text is not None:
        entry["raw_sha256"] = _sha256(raw_text)
    return entry


def note_truncated(
    entry: dict[str, str | int], max_chars: int | None, shown: str, start_char: int = 0
) -> None:
    """Add to a `returned` entry that the caller got a part of the page: from `start_char`, and cut
    to `max_chars` (MCP tools' limit; None if the part went on to the end). `truncated_sha256` is
    the hash of the text it got, `sha256` still the whole page's."""
    if start_char:
        entry["start_char"] = start_char
    if max_chars is not None:
        entry["truncated_at"] = max_chars
    entry["truncated_sha256"] = _sha256(shown)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
