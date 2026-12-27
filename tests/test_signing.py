"""Signed audit logs: every way of changing one shows in `siftdog audit verify`."""

import io
import json
import os
import stat
import subprocess
import sys
import time

import httpx
import pytest
from conftest import FakeProvider, mock_transport
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from siftdog import __main__ as cli
from siftdog.app import create_app
from siftdog.audit import AuditLog
from siftdog.config import Settings
from siftdog.fetch import Fetcher
from siftdog.search import SearchService
from siftdog.signing import Heads, SigningKeyError, format_public_key, load_key, verify


@pytest.fixture
def key_path(tmp_path) -> str:
    return str(tmp_path / "data" / "signing.pem")


@pytest.fixture
def log_path(tmp_path):
    return tmp_path / "audit.jsonl"


def run(log_path, key_path, n: int) -> AuditLog:
    """One run of the server that writes `n` records, after its audit.started."""
    audit = AuditLog(str(log_path), signing_key=key_path)
    for i in range(n):
        audit.write({"time": f"2026-12-18T00:00:{i:02}Z", "event": "search", "query": f"q{i} é"})
    return audit


def check(lines, key_path, heads=True, after=60):
    """Verify `after` seconds from now: by default, when every record should have arrived."""
    key = load_key(key_path).public_key()
    read = Heads(key_path).read() if heads else None
    return verify(lines, [key], read, now=time.time() + after)


def lines_of(log_path) -> list[str]:
    return log_path.read_text().splitlines()


def test_an_untouched_log_of_several_runs_verifies(log_path, key_path):
    for n in (3, 1, 2):
        run(log_path, key_path, n)
    report = check(lines_of(log_path), key_path)
    assert report.problems == [] and report.missing == []
    assert (report.records, report.runs, report.end_checked) == (9, 3, True)


def test_reformatted_json_and_other_lines_still_verify(log_path, key_path):
    run(log_path, key_path, 2)
    shipped = ["INFO: server log line", "{not json"]
    for line in lines_of(log_path):
        reformatted = json.dumps(json.loads(line), sort_keys=True).replace('{"', '{ "', 1)
        shipped.append(f"api-1  | {reformatted}")
    report = check(shipped, key_path)
    assert report.problems == [] and report.records == 3 and report.other_lines == 2


def edited(lines):
    record = json.loads(lines[2])
    return [*lines[:2], json.dumps({**record, "query": "something else"}), *lines[3:]]


def field_added(lines):
    return [*lines[:2], json.dumps({**json.loads(lines[2]), "note": "x"}), *lines[3:]]


def unsigned_added(lines):
    return [*lines[:2], '{"time": "t", "event": "search", "query": "forged"}', *lines[2:]]


def forged_with_a_space(lines):
    return [*lines[:2], '{ "time": "t", "event": "search", "query": "forged"}', *lines[2:]]


def forged_unreadable(lines):  # to a program; a person reads it like any other
    return [*lines[:2], '{"event": "map", "key": "a", "key": "b"}', *lines[2:]]


def unreadable_at_the_end(lines):
    return [*lines, '{"time": "t", "event": "map", "key": "a"} and so on']


def signatures_removed(lines):  # from the records in front, as if signing had been off
    stripped = [{k: v for k, v in json.loads(x).items() if k != "sig"} for x in lines[:3]]
    return [*map(json.dumps, stripped), *lines[3:]]


def duplicate_key(lines):
    return [*lines[:2], '{"event": "map", ' + lines[2][1:], *lines[3:]]


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (edited, "line 3: the signature doesn't match"),
        (field_added, "line 3: the signature doesn't match"),
        (unsigned_added, "line 3: a record without a signature"),
        (forged_with_a_space, "line 3: a record without a signature"),
        (forged_unreadable, "line 3: looks like a record but can't be read"),
        (unreadable_at_the_end, "line 7: looks like a record but can't be read"),
        (signatures_removed, "line 2: a record without a signature"),
        (duplicate_key, "record 3 is missing before it"),
        (lambda x: [*x[:2], *x[3:]], "record 3 is missing before it"),
        (lambda x: [*x[:2], *x[4:]], "records 3 to 4 are missing before it"),
        (lambda x: [x[0], x[2], x[1], *x[3:]], "out of order or repeated"),
        (lambda x: [*x[:3], x[2], *x[3:]], "out of order or repeated"),
        (lambda x: x[:-1], "record 6 is missing from the end"),
    ],
)
def test_changes_are_found(log_path, key_path, change, problem):
    run(log_path, key_path, 5)
    report = check(change(lines_of(log_path)), key_path)
    assert any(problem in p for p in report.problems), report.problems


def test_cutting_the_end_off_an_earlier_run_is_found_without_the_server(log_path, key_path):
    run(log_path, key_path, 3)
    run(log_path, key_path, 1)
    lines = lines_of(log_path)
    report = check([*lines[:3], *lines[4:]], key_path, heads=False)
    assert "record 4 is missing from the end" in report.problems[0]


def test_removing_a_whole_run_is_found(log_path, key_path):
    for _ in range(3):
        run(log_path, key_path, 1)
    lines = lines_of(log_path)
    assert "isn't here" in check([*lines[:2], *lines[4:]], key_path, heads=False).missing[0]
    assert "isn't here" in check(lines[:4], key_path).missing[0]  # the latest: from the heads


@pytest.mark.parametrize("order", [(1, 0, 2), (0, 2, 1), (2, 1, 0), (1, 2, 0), (2, 0, 1)])
def test_whole_runs_in_another_order_are_found(log_path, key_path, order):
    for _ in range(3):
        run(log_path, key_path, 1)
    lines = lines_of(log_path)
    swapped = [line for i in order for line in lines[2 * i : 2 * i + 2]]
    for heads in (True, False):
        report = check(swapped, key_path, heads=heads)
        assert any("is out of order: it began after record 2" in p for p in report.problems)


def test_a_partial_log_of_two_servers_is_not_out_of_order(log_path, key_path):
    a = run(log_path, key_path, 2)
    run(log_path, key_path, 1)  # names a's third record, which this copy doesn't have
    a.write({"time": "t", "event": "map"})
    report = check(lines_of(log_path)[3:], key_path)
    assert report.problems == [] and report.missing


def test_records_from_another_log_with_the_same_key_are_found(log_path, key_path, tmp_path):
    other = tmp_path / "other.jsonl"
    run(log_path, key_path, 2)
    run(other, key_path, 2)
    both = [*lines_of(log_path), *lines_of(other)]
    report = check(both, key_path)
    assert f"is from another log, {other}, not {log_path}" in report.problems[0]
    assert report.logs == [str(log_path), str(other)]
    key = [load_key(key_path).public_key()]
    assert verify(both, key, names=[str(log_path), str(other)]).problems == []  # AUDIT_LOG changed
    assert verify(lines_of(other), key, names=[str(log_path)]).problems  # in place of this log


def test_a_log_that_begins_partway_is_incomplete_not_changed(log_path, key_path):
    run(log_path, key_path, 5)
    report = check(lines_of(log_path)[3:], key_path)
    assert report.problems == [] and "starts at record 4" in report.missing[0]


def test_without_the_heads_a_cut_end_cannot_be_ruled_out(log_path, key_path):
    run(log_path, key_path, 3)
    report = check(lines_of(log_path)[:-1], key_path, heads=False)
    assert report.problems == [] and not report.end_checked


def test_a_copy_of_a_running_servers_log_may_lack_the_newest_records(log_path, key_path):
    run(log_path, key_path, 3)
    lines = lines_of(log_path)
    for have in (lines[:-1], lines[:1], []):  # the last, when even the first hasn't arrived
        report = check([*have, "INFO: ready"], key_path, after=0)
        assert report.problems == [] and report.missing == []
    report = check(lines[:2], key_path, after=0)
    assert "records 3 to 4 are not in this copy yet" in report.recent[0] and report.end_checked
    assert check(lines, key_path, after=0).recent == []


def test_only_the_newest_records_of_a_busy_server_may_be_missing(log_path, key_path, monkeypatch):
    start, clock = time.time(), [0.0]
    monkeypatch.setattr("siftdog.signing.time.time", lambda: start + clock[0])
    audit = run(log_path, key_path, 0)
    for second in range(100):  # record n is written at second n - 2
        clock[0] = second
        audit.write({"time": "t", "event": "map"})
    lines = lines_of(log_path)
    assert len(Heads(key_path).read().popitem()[1]["marks"]) < 10
    assert check(lines[:-20], key_path, after=0).problems == []
    assert "missing from the end" in check(lines[:-40], key_path, after=0).problems[0]
    edited = json.loads(lines[30]) | {"event": "search"}
    assert check([*lines[:30], json.dumps(edited), *lines[31:-20]], key_path, after=0).problems


def test_a_record_signed_with_another_key_is_refused(log_path, key_path, tmp_path):
    run(log_path, key_path, 1)
    run(tmp_path / "other.jsonl", str(tmp_path / "other.pem"), 1)
    lines = lines_of(log_path) + lines_of(tmp_path / "other.jsonl")
    assert len(check(lines, key_path).problems) == 2


def test_two_processes_can_share_a_log_and_key(log_path, key_path):
    a, b = run(log_path, key_path, 1), run(log_path, key_path, 1)
    for i in range(4):
        (a if i % 2 else b).write({"time": "t", "event": "map", "n": i})
    c = run(log_path, key_path, 0)
    c.write({"time": "t", "event": "map"})
    a.write({"time": "t", "event": "map"})  # still running after c named its last record
    report = check(lines_of(log_path), key_path)
    assert report.problems == [] and report.missing == []
    assert (report.runs, report.end_checked) == (3, True)
    assert check(lines_of(log_path)[:-1], key_path).problems  # a's last record cut off


def test_records_that_could_not_be_written_are_counted_not_taken_for_deleted(
    log_path, key_path, caplog
):
    audit = run(log_path, key_path, 1)
    audit.path = str(log_path / "not-a-directory")
    audit.write({"time": "t", "event": "map"})
    audit.write({"time": "t", "event": "map"})
    audit.path = str(log_path)
    audit.write({"time": "t", "event": "map"})
    report = check(lines_of(log_path), key_path)
    assert report.problems == [] and report.lost == 2
    assert "audit log write failed" in caplog.text


def test_an_earlier_run_is_named_even_if_the_first_record_could_not_be_written(log_path, key_path):
    run(log_path, key_path, 3)
    audit = run(log_path, key_path, 0)
    audit.path = str(log_path / "not-a-directory")
    audit.write({"time": "t", "event": "map"})
    audit.path = str(log_path)
    audit.write({"time": "t", "event": "map"})
    lines = lines_of(log_path)
    assert [json.loads(x)["event"] for x in lines[4:]] == ["audit.started", "map"]
    report = check(lines, key_path)
    assert report.problems == [] and report.missing == [] and report.lost == 2
    cut = [*lines[:3], *lines[4:]]
    assert "record 4 is missing from the end" in check(cut, key_path, heads=False).problems[0]


def full_disk(monkeypatch, room: int):
    """os.write as on a disk with `room` bytes left."""
    write, left = os.write, [room]

    def limited(fd, data):
        if not left[0]:
            raise OSError(28, "No space left on device")
        n = write(fd, bytes(data)[: left[0]])
        left[0] -= n
        return n

    monkeypatch.setattr(os, "write", limited)


def test_a_full_disk_leaves_no_half_record(log_path, key_path, monkeypatch, caplog):
    audit = run(log_path, key_path, 1)
    before = log_path.read_bytes()
    with monkeypatch.context() as m:
        full_disk(m, 40)
        audit.write({"time": "t", "event": "map"})
    assert log_path.read_bytes() == before and "No space left" in caplog.text
    audit.write({"time": "t", "event": "map"})
    report = check(lines_of(log_path), key_path)
    assert report.problems == [] and (report.records, report.lost) == (3, 1)


@pytest.mark.parametrize("stream", [True, False])
def test_a_half_record_does_not_take_the_next_one_with_it(
    log_path, key_path, monkeypatch, stream, capfd
):
    """When it can't be taken back: on stdout, and after the server was killed."""
    if stream:
        audit = run("-", key_path, 1)
        with monkeypatch.context() as m:
            full_disk(m, 40)
            audit.write({"time": "t", "event": "map"})
        audit.write({"time": "t", "event": "map"})
        lines = capfd.readouterr().out.splitlines()
    else:
        run(log_path, key_path, 1)
        with open(log_path, "a") as f:
            f.write('{"time": "t", "event": "ma')
        run(log_path, key_path, 1)
        lines = lines_of(log_path)
    report = check(lines, key_path)
    assert report.records == (3 if stream else 4) and report.missing == []
    if stream:  # the next record says one was lost
        assert report.problems == [] and report.lost == 1
    else:
        assert "cut short by a crash" in report.problems[0] and len(report.problems) == 1


def test_stdout_in_another_encoding_still_verifies(key_path, monkeypatch, tmp_path):
    with open(tmp_path / "out", "w", encoding="cp1252") as out:
        monkeypatch.setattr(sys, "stdout", out)
        run("-", key_path, 2).write({"time": "t", "event": "map", "url": "“日本”"})
    lines = (tmp_path / "out").read_text(encoding="utf-8").splitlines()
    report = check(lines, key_path)
    assert report.problems == [] and report.records == 4


def test_losing_the_heads_file_does_not_stop_the_log(log_path, key_path, caplog):
    audit = run(log_path, key_path, 1)
    heads = Heads(key_path).path
    heads.unlink()
    heads.mkdir()  # can't be read or replaced now
    audit.write({"time": "t", "event": "map"})
    audit.write({"time": "t", "event": "map"})
    assert len(lines_of(log_path)) == 4
    assert caplog.text.count("cannot update") == 1


def test_the_key_is_made_once_and_is_private(log_path, key_path, tmp_path):
    run(log_path, key_path, 1)
    made = (tmp_path / "data" / "signing.pem").read_bytes()
    run(log_path, key_path, 1)
    file = tmp_path / "data" / "signing.pem"
    assert file.read_bytes() == made
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert b"PRIVATE" not in log_path.read_bytes()


def test_the_key_can_be_made_on_a_disk_without_hard_links(log_path, key_path, monkeypatch):
    def unsupported(*args, **kwargs):
        raise OSError(45, "Operation not supported")

    monkeypatch.setattr(os, "link", unsupported)
    run(log_path, key_path, 1)
    assert check(lines_of(log_path), key_path).records == 2


def test_an_unusable_key_is_an_error_not_an_unsigned_log(log_path, tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_text("nonsense")
    with pytest.raises(SigningKeyError, match="not an unencrypted PEM key"):
        AuditLog(str(log_path), signing_key=str(bad))


def test_without_a_signing_key_records_are_as_before(log_path):
    AuditLog(str(log_path)).write({"time": "t", "event": "map"})
    assert json.loads(log_path.read_text()) == {"time": "t", "event": "map"}


def test_the_servers_own_log_verifies(log_path, key_path, hits):
    settings = Settings(
        audit_log=str(log_path), audit_signing_key=key_path, allow_private_networks=True,
        _env_file=None,
    )  # fmt: skip
    fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
    service = SearchService(FakeProvider(hits), fetcher, None, AuditLog.from_settings(settings))
    with TestClient(create_app(settings, service)) as api:
        api.post("/search", json={"query": "install “example”", "search_depth": "advanced"})
        api.post("/extract", json={"urls": ["https://docs.example.com/usage", "nonsense"]})
        api.post("/crawl", json={"url": "https://docs.example.com/"})
        api.post("/map", json={"url": "https://docs.example.com/"})
    events = [json.loads(line)["event"] for line in lines_of(log_path)]
    requests = [
        e for name in ("search", "extract", "crawl", "map") for e in (f"{name}.started", name)
    ]
    assert events == ["audit.started", "keys.loaded", *requests]
    report = check(lines_of(log_path), key_path)
    assert report.problems == [] and report.records == 10 and report.unfinished == 0
    cut = lines_of(log_path)[:-1]  # killed while it made the map
    assert check(cut, key_path, heads=False).unfinished == 1


# --- the command ---------------------------------------------------------------------


@pytest.fixture
def audit_command(monkeypatch, capsys, key_path):
    def _run(*args: str, stdin: str = "", key: str = key_path) -> tuple[int, str]:
        settings = Settings(audit_signing_key=key, _env_file=None)
        monkeypatch.setattr(cli, "get_settings", lambda: settings)
        # Not in UTF-8, as in many Windows terminals; the log is, all the same.
        piped = io.TextIOWrapper(io.BytesIO(stdin.encode()), encoding="cp1252")
        monkeypatch.setattr(sys, "stdin", piped)
        try:
            cli.main(["audit", *args])
            code = 0
        except SystemExit as e:
            code = e.code
        out = capsys.readouterr()
        return code, out.out + out.err

    return _run


def test_verify_on_the_server_and_elsewhere(log_path, key_path, audit_command):
    run(log_path, key_path, 2)
    code, out = audit_command("verify", str(log_path))
    assert code == 0 and out.startswith("OK: 3 signed records from 1 run") and "Note" not in out
    assert audit_command("verify", stdin=log_path.read_text())[0] == 0
    code, public = audit_command("public-key")
    assert code == 0 and public.startswith("ed25519:")
    code, out = audit_command("verify", str(log_path), "--public-key", public.strip(), key="")
    assert code == 0 and "records cut off the end wouldn't show here" in out


def test_verify_fails_on_changes_gaps_and_nothing(log_path, key_path, audit_command):
    run(log_path, key_path, 3)
    text = log_path.read_text()
    code, out = audit_command("verify", stdin=text.replace("q1", "q9"))
    assert code == 1 and out.startswith("NOT VERIFIED") and "line 3" in out
    later = "".join(text.splitlines(keepends=True)[2:])
    code, out = audit_command("verify", stdin=later)
    assert code == 1 and "--partial" in out
    code, out = audit_command("verify", "--partial", stdin=later)
    assert code == 0 and "Note: line 1: run" in out
    code, out = audit_command("verify", stdin="nothing here\n")
    assert code == 1 and "no signed records" in out


def test_unsigned_records_in_front_are_accepted_only_when_asked(log_path, key_path, audit_command):
    AuditLog(str(log_path)).write({"time": "t", "event": "map", "key": "agent"})
    run(log_path, key_path, 1)
    code, out = audit_command("verify", str(log_path))
    assert code == 1 and "1 record in front of the first signed one can't be checked" in out
    assert "--allow-unsigned" in out and "--partial" not in out
    code, out = audit_command("verify", "--allow-unsigned", str(log_path))
    assert code == 0 and "Note: 1 record in front" in out


def test_this_servers_last_records_are_not_expected_in_anothers_log(
    log_path, key_path, tmp_path, audit_command
):
    other_log, other_key = tmp_path / "other.jsonl", str(tmp_path / "other.pem")
    run(log_path, key_path, 2)
    run(other_log, other_key, 2)
    log_path.rename(tmp_path / "kept.jsonl")
    other_log.rename(log_path)  # both servers log to the same path, as two containers do
    heads = Heads(key_path)
    old = json.loads(heads.path.read_text())
    for head in old.values():
        head["log"], head["at"], head["marks"] = str(other_log), 0, []
    heads.path.write_text(json.dumps(old))
    public = format_public_key(load_key(other_key).public_key())
    code, out = audit_command("verify", str(log_path), "--public-key", public)
    assert code == 0, out
    own = format_public_key(load_key(key_path).public_key())
    code, out = audit_command("verify", str(tmp_path / "kept.jsonl"), "--public-key", own)
    assert code == 0 and "wouldn't show" not in out  # its own log: the end is checked


def test_verify_names_the_log_and_can_be_told_which_it_is(
    log_path, key_path, tmp_path, audit_command
):
    other = tmp_path / "other.jsonl"
    run(log_path, key_path, 1)
    run(other, key_path, 1).write({"time": "t", "event": "map.started", "id": "1"})
    code, out = audit_command("verify", str(other))
    assert code == 0 and f"of the log {other}," in out
    assert "Note: 1 request started and didn't finish here" in out
    code, out = audit_command("verify", "--log", str(log_path), str(other))
    assert code == 1 and "from another log" in out and "name each log" not in out
    code, out = audit_command("verify", str(log_path), str(other))
    assert code == 1 and "name each log with --log" in out
    names = ("--log", str(log_path), "--log", str(other))
    assert audit_command("verify", *names, str(log_path), str(other))[0] == 0


def test_commands_without_a_key_say_what_to_do(log_path, audit_command):
    assert audit_command("public-key", key="")[0] == 2
    code, out = audit_command("verify", str(log_path), key="")
    assert code == 2 and "--public-key" in out
    code, out = audit_command("verify", str(log_path), "--public-key", "nope", key="")
    assert code == 2 and "is not a public key" in out
    other = format_public_key(Ed25519PrivateKey.generate().public_key())
    code, out = audit_command("verify", "/nowhere", "--public-key", other, key="")
    assert code == 2 and "cannot read /nowhere" in out


def test_many_processes_starting_at_once_make_one_key(log_path, key_path):
    code = (
        "import sys; from siftdog.audit import AuditLog\n"
        "a = AuditLog(sys.argv[1], signing_key=sys.argv[2])\n"
        "for i in range(10): a.write({'time': 't', 'event': 'map', 'n': i})"
    )
    args = [sys.executable, "-c", code, str(log_path), key_path]
    processes = [subprocess.Popen(args) for _ in range(4)]
    assert [p.wait(30) for p in processes] == [0] * 4
    report = check(lines_of(log_path), key_path)
    assert report.problems == [] and (report.records, report.runs) == (44, 4)
