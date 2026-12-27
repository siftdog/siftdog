"""Signed, tamper-evident audit records.

With AUDIT_SIGNING_KEY set (the Docker image sets it), every audit record is signed with
Ed25519 and linked to the one before it, so `siftdog audit verify` shows whether any were
edited, removed, added or reordered. Each record gains:

    chain   a random ID for this run of the server; a run's records form one chain
    seq     1, 2, 3, ... within the run
    prev    SHA-256 of the record before it ("" for the first)
    sig     the signature of everything else in the record

Records are signed in a canonical form (sorted keys, no spaces, ASCII), so a log shipper may
reorder or reformat the JSON. A run begins with an `audit.started` event, which names the last
record of the runs before it: that's how cutting the end off an earlier run is noticed, and runs
put in another order. It names the log too, since several can be signed with one key. The
last records of the latest runs are kept in `<AUDIT_SIGNING_KEY>.heads.json` for the same check.

Whoever can read the signing key can write a new log that verifies. The signatures are for
records that have left the server, and for everyone who can reach the log but not the key.
"""

import base64
import binascii
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import time
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:
    import fcntl
except ImportError:  # Windows: processes sharing a signing key aren't kept apart there
    fcntl = None

log = logging.getLogger(__name__)

STARTED = "audit.started"
BEGUN = ".started"  # ends the event of the record a request gets when it starts
_PREFIX = "ed25519:"

# `docker compose logs | siftdog audit verify` reads the log of a running server a moment before
# the heads, and a log shipper lags more: records younger than this may not have arrived yet.
SETTLE_SECONDS = 30
_MARK_SECONDS = 5


class SigningKeyError(ValueError):
    """AUDIT_SIGNING_KEY can't be used. Raised at startup: a log that should be signed is never
    silently written unsigned."""


def canonical(record: dict[str, Any]) -> bytes:
    """The bytes that are signed: everything but `sig`."""
    unsigned = {k: v for k, v in record.items() if k != "sig"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), default=str).encode()


def _hash(record: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def format_public_key(key: Ed25519PublicKey) -> str:
    return _PREFIX + base64.b64encode(key.public_bytes_raw()).decode()


def parse_public_key(text: str) -> Ed25519PublicKey:
    try:
        raw = base64.b64decode(text.strip().removeprefix(_PREFIX), validate=True)
        return Ed25519PublicKey.from_public_bytes(raw)
    except (binascii.Error, ValueError) as e:
        raise SigningKeyError(
            f"{text.strip()!r} is not a public key: it should look like {_PREFIX}<44 characters>, "
            "as `siftdog audit public-key` prints it"
        ) from e


def load_key(path: str) -> Ed25519PrivateKey | None:
    """The signing key at `path`, or None if the file doesn't exist."""
    try:
        data = Path(path).expanduser().read_bytes()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise SigningKeyError(f"cannot read AUDIT_SIGNING_KEY {path}: {e.strerror}") from e
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as e:
        raise SigningKeyError(f"AUDIT_SIGNING_KEY {path} is not an unencrypted PEM key") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningKeyError(f"AUDIT_SIGNING_KEY {path} is not an Ed25519 key")
    return key


def lock_file(fd: int) -> None:
    """Keep other processes from this file until it's closed, where the file system can."""
    if fcntl is not None:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_EX)


@contextlib.contextmanager
def _locked(path: str) -> Iterator[None]:
    lock = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        lock_file(lock)
        yield
    finally:
        os.close(lock)


def load_or_make_key(path: str) -> Ed25519PrivateKey:
    if key := load_key(path):
        return key
    file = Path(path).expanduser()
    staging = file.with_name(f"{file.name}.new")
    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    try:
        file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with _locked(f"{file}.lock"):
            if not file.exists():  # or another process made it while this one waited
                staging.unlink(missing_ok=True)
                with os.fdopen(
                    os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
                ) as f:
                    f.write(pem)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(staging, file)
    except OSError as e:
        raise SigningKeyError(f"cannot write AUDIT_SIGNING_KEY {path}: {e.strerror}") from e
    key = load_key(path)
    if key is None:
        raise SigningKeyError(f"AUDIT_SIGNING_KEY {path} disappeared while it was being made")
    return key


class Heads:
    """The last record of each run no later run has named yet: {chain: {seq, hash, at, log,
    marks}}. `log` is the run's destination, since several can share a signing key. `marks` has
    earlier {seq, hash, at}, to tell which records were written over SETTLE_SECONDS ago."""

    def __init__(self, key_path: str):
        self.path = Path(f"{key_path}.heads.json").expanduser()

    def read(self) -> dict[str, dict[str, Any]]:
        try:
            heads = json.loads(self.path.read_bytes())
        except FileNotFoundError:
            return {}
        except ValueError:
            log.error("audit log: %s is damaged; starting it again", self.path)
            return {}
        return heads if isinstance(heads, dict) else {}

    @contextlib.contextmanager
    def update(self) -> Iterator[dict[str, dict[str, Any]]]:
        """The heads to change in place, saved on leaving, with other processes kept out."""
        with _locked(f"{self.path}.lock"):
            heads = self.read()
            yield heads
            staging = self.path.with_name(f"{self.path.name}.new")
            staging.write_text(json.dumps(heads))
            os.replace(staging, self.path)


class Signer:
    """Signs one run's records. Not thread-safe: AuditLog calls it under its lock."""

    def __init__(self, key: Ed25519PrivateKey, heads: Heads, destination: str):
        self._key = key
        self._heads = heads
        self._destination = destination
        self._chain = secrets.token_hex(8)
        self._seq = 0
        self._prev = ""
        self._lost = 0
        self._started = False
        self._marks: list[dict[str, Any]] = []
        self._heads_failed = False

    @classmethod
    def from_path(cls, path: str, destination: str) -> "Signer":
        return cls(load_or_make_key(path), Heads(path), destination)

    @property
    def public_key(self) -> str:
        return format_public_key(self._key.public_key())

    @property
    def started(self) -> bool:
        """Whether the run's `audit.started` is in the log."""
        return self._started

    def start_record(self, time: str, version: str) -> dict[str, Any]:
        """The run's first record (or a later one, if the first couldn't be written). It names the
        last record of every run before it."""
        previous = []
        try:
            for chain, head in self._heads.read().items():
                if chain != self._chain and head.get("log") == self._destination:
                    previous.append({"chain": chain, "seq": head["seq"], "hash": head["hash"]})
        except OSError as e:
            self._report(e)
        return {
            "time": time,
            "event": STARTED,
            "version": version,
            "log": self._destination,
            "public_key": self.public_key,
            "previous": previous,
        }

    def sign(self, record: dict[str, Any]) -> dict[str, Any]:
        """`record` with its place in the chain and signature. Call `written` or `lost` next."""
        record = {**record, "chain": self._chain, "seq": self._seq + 1, "prev": self._prev}
        if self._lost:
            record["lost"] = self._lost
        record["sig"] = base64.b64encode(self._key.sign(canonical(record))).decode()
        return record

    def written(self, record: dict[str, Any]) -> None:
        self._seq, self._prev, self._lost = record["seq"], _hash(record), 0
        head = {"seq": self._seq, "hash": self._prev, "at": round(time.time(), 3)}
        if not self._marks or head["at"] - self._marks[-1]["at"] >= _MARK_SECONDS:
            self._marks.append(head)
        while len(self._marks) > 1 and self._marks[1]["at"] <= head["at"] - SETTLE_SECONDS:
            self._marks.pop(0)
        named = []
        if record["event"] == STARTED:
            self._started = True
            named = record["previous"]
        try:
            with self._heads.update() as heads:
                # Runs named in the log need no head here. One that's still going has a newer one,
                # or puts it back with its next record.
                for run in named:
                    if heads.get(run["chain"], {}).get("seq") == run["seq"]:
                        del heads[run["chain"]]
                heads[self._chain] = {**head, "log": self._destination, "marks": self._marks}
        except OSError as e:
            self._report(e)

    def lost(self) -> None:
        """A record couldn't be written. The next one says how many before it are missing, so a
        full disk doesn't look like someone deleting records."""
        self._lost += 1

    def _report(self, error: OSError) -> None:
        if not self._heads_failed:
            self._heads_failed = True
            log.error(
                "audit log: cannot update %s (%s): `siftdog audit verify` won't notice records cut "
                "off the end of the log",
                self._heads.path,
                error.strerror or type(error).__name__,
            )


# --- verifying -----------------------------------------------------------------------


@dataclass
class Report:
    records: int = 0
    unsigned: int = 0  # records before the first signed one, with nothing to check
    other_lines: int = 0  # not audit records, such as the server's own log
    lost: int = 0  # records the server says it couldn't write
    first_time: str = ""
    last_time: str = ""
    runs: int = 0
    logs: list[str] = field(default_factory=list)  # where its runs wrote, as they say themselves
    unfinished: int = 0  # requests with a record of their start and none of their end
    end_checked: bool = False  # the end of every run was compared with a later record or head
    problems: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)  # a log that begins later, or lacks a run
    recent: list[str] = field(default_factory=list)  # too new to expect in every copy


def verify(
    lines: Iterable[str],
    public_keys: list[Ed25519PublicKey],
    heads: dict[str, dict[str, Any]] | None = None,
    now: float | None = None,
    names: Collection[str] = (),
) -> Report:
    """Check a log's signatures and chains. `heads` is `Heads.read()`, taken before the log was
    read; without it, records cut off the end of the latest run can't be noticed. `names` are the
    logs whose runs belong here; without any, all must be from the log the first run names."""
    now = time.time() if now is None else now
    report = Report()
    hashes: dict[tuple[str, int], str | None] = {}  # None: the record was there but didn't verify
    last: dict[str, int] = {}
    ends: list[tuple[str, str, int, str]] = []  # (who says so, chain, seq, hash)
    early: list[tuple[int, str, str, int]] = []  # (line, run, a run it names, seq): not seen yet
    begun: set[str] = set()  # the IDs of requests under way
    unreadable: list[int] = []  # lines since the last record

    for n, line in enumerate(lines, 1):
        try:
            record = _parse(line)
        except _Unreadable:
            unreadable.append(n)
            continue
        if record is None:
            report.other_lines += bool(line.strip())
            continue
        if unreadable:
            # A record the server couldn't finish writing is one its next record calls lost.
            told = record.get("lost", 0) if _signed_by(record, public_keys) else 0
            report.problems += map(_UNREADABLE.format, unreadable[told:])
            unreadable.clear()
        if "sig" not in record:
            if last or not record.keys().isdisjoint(("chain", "seq", "prev")):
                report.problems.append(f"line {n}: a record without a signature")
            else:
                report.unsigned += 1
            continue
        chain, seq = record.get("chain"), record.get("seq")
        if not isinstance(chain, str) or type(seq) is not int:
            report.problems.append(f"line {n}: a signed record without its place in the log")
            continue
        valid = _signed_by(record, public_keys)
        if not valid:
            report.problems.append(
                f"line {n}: the signature doesn't match: edited, or signed with another key"
            )
        if chain not in last:
            if seq != 1:
                report.missing.append(
                    f"line {n}: run {chain} starts at record {seq}; the ones before aren't here"
                )
        elif seq <= last[chain]:
            report.problems.append(
                f"line {n}: record {seq} of run {chain} is out of order or repeated"
            )
            continue
        elif seq > last[chain] + 1:
            report.problems.append(
                f"line {n}: run {chain}: {_span(last[chain] + 1, seq - 1)} missing before it"
            )
        elif hashes[chain, last[chain]] not in (None, record.get("prev")) and valid:
            report.problems.append(f"line {n}: doesn't follow from the record before it")
        last[chain] = seq
        hashes[chain, seq] = _hash(record) if valid else None
        if not valid:
            continue
        report.records += 1
        report.lost += record.get("lost", 0)
        report.first_time = report.first_time or record.get("time", "")
        report.last_time = record.get("time", "")
        if record.get("event") == STARTED:
            written_to = record["log"]
            if written_to not in report.logs:
                report.logs.append(written_to)
            if written_to not in (names or report.logs[:1]):
                report.problems.append(
                    f"line {n}: run {chain} is from another log, {written_to}, not "
                    f"{' or '.join(names or report.logs[:1])}"
                )
            for p in record["previous"]:
                ends.append((f"the run started on line {n}", p["chain"], p["seq"], p["hash"]))
                if (p["chain"], p["seq"]) not in hashes:
                    early.append((n, chain, p["chain"], p["seq"]))
        elif str(record.get("event")).endswith(BEGUN):
            begun.add(str(record.get("id")))
        else:
            begun.discard(str(record.get("id")))

    report.problems += map(_UNREADABLE.format, unreadable)
    for n, chain, before, seq in early:
        if (before, seq) in hashes:
            report.problems.append(
                f"line {n}: run {chain} is out of order: it began after record {seq} of run "
                f"{before}, which comes later here"
            )
    report.unfinished = len(begun)
    for chain, head in (heads or {}).items():
        if chain not in last and head.get("log") not in report.logs:
            continue
        settled = _settled(head, now - SETTLE_SECONDS)
        if last.get(chain, 0) < head["seq"] and last.get(chain, 0) >= settled["seq"]:
            report.recent.append(
                f"run {chain}: {_span(last.get(chain, 0) + 1, head['seq'])} not in this copy yet, "
                f"being less than {SETTLE_SECONDS} seconds old"
            )
            head = settled
        if head["seq"]:
            ends.append(("the server", chain, head["seq"], head["hash"]))
    for who, chain, seq, digest in ends:
        if chain not in last:
            report.missing.append(f"run {chain} isn't here; {who} recorded {seq} records in it")
        elif last[chain] < seq:
            report.problems.append(
                f"run {chain} ends at record {last[chain]}, but {who} recorded {seq}: "
                f"{_span(last[chain] + 1, seq)} missing from the end"
            )
        elif hashes.get((chain, seq), digest) not in (None, digest):
            report.problems.append(f"record {seq} of run {chain} isn't the one {who} recorded")
    report.runs = len(last)
    checked = {chain for _, chain, _, _ in ends} | set(heads or {})
    report.end_checked = bool(last) and checked >= set(last)
    return report


def _settled(head: dict[str, Any], before: float) -> dict[str, Any]:
    """The newest record of a run known to be written by then; seq 0 if there's none."""
    for known in (head, *reversed(head.get("marks", []))):
        if known.get("at", 0) <= before:
            return known
    return {"seq": 0, "hash": ""}


def _span(start: int, end: int) -> str:
    return f"record {start} is" if start == end else f"records {start} to {end} are"


def _signed_by(record: dict[str, Any], public_keys: list[Ed25519PublicKey]) -> bool:
    try:
        signature = base64.b64decode(record.get("sig"), validate=True)
    except (binascii.Error, TypeError, ValueError):
        return False
    signed = canonical(record)
    for key in public_keys:
        with contextlib.suppress(InvalidSignature):
            key.verify(signature, signed)
            return True
    return False


_UNREADABLE = (
    "line {}: looks like a record but can't be read: edited, or cut short by a crash or a full disk"
)
_OBJECT = re.compile(r'\{\s*"')
_LIKE_A_RECORD = re.compile(r'"(?:event|sig)"\s*:')


class _Unreadable(ValueError):
    """A line that a person would take for an audit record and a program can't read."""


def _parse(line: str) -> dict[str, Any] | None:
    """The audit record on a line, after any prefix `docker compose logs` puts in front; None for
    other lines, such as the server's own log."""
    if start := _OBJECT.search(line):
        with contextlib.suppress(ValueError, RecursionError):
            record = json.loads(line[start.start() :], object_pairs_hook=_no_duplicates)
            return record if "event" in record or "sig" in record else None
    if _LIKE_A_RECORD.search(line):
        raise _Unreadable
    return None


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Readers disagree on which of two equal keys counts, so a record with both isn't one."""
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate key")
    return record
