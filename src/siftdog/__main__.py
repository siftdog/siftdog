import argparse
import copy
import importlib.util
import ipaddress
import logging
import os
import sys
from collections.abc import Collection, Iterator
from datetime import datetime, timedelta
from typing import NoReturn

import anyio
import uvicorn
from uvicorn.config import LOGGING_CONFIG

from . import __version__
from . import keys as keystore
from .app import create_app, service_context
from .audit import AuditLog
from .config import Settings, get_settings
from .keys import KeyStoreError
from .mcp_server import build_mcp
from .policy import PolicyError, PolicySet
from .providers import provider_error
from .render import LAUNCH, shown_address
from .run import main as closed_run
from .search_check import without_userinfo
from .signing import (
    Heads,
    Report,
    SigningKeyError,
    format_public_key,
    load_key,
    parse_public_key,
    verify,
)

log = logging.getLogger(__name__)

NO_KEYS = """\
siftdog: refusing to listen on {address} without API keys: anyone who can reach that address
could use this server to search and fetch pages.

Make a key for each agent that will use it, then start the server again:
  export KEY_STORE=~/.siftdog/keys.json   (or put KEY_STORE=... in .env)
  siftdog keys create <agent-name>        (prints the key: give it to that agent)
  siftdog --host {host} --port {port}
Clients send their key as "Authorization: Bearer <key>". Keys can also go in the policy
(`siftdog keys create <agent-name> --print-toml` writes the section) or in API_KEYS.

To serve only this machine, listen on localhost instead: siftdog --host 127.0.0.1
If a proxy in front of Siftdog already authenticates every request, set ALLOW_NO_AUTH=true."""


def fail(message: str) -> NoReturn:
    print(message, file=sys.stderr)
    raise SystemExit(2)


def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:  # another hostname, or "" (all interfaces)
        return False


def would_serve_open(host: str, settings: Settings, policies: PolicySet) -> bool:
    """Without keys, anyone who can reach the port could use the server (and the operator's
    search API keys), so listening beyond this machine needs keys, a KEY_STORE to make them in
    (until then every request is refused), or ALLOW_NO_AUTH when something in front already
    authenticates."""
    return not (policies.auth_required or settings.allow_no_auth or is_loopback(host))


def open_bind_error(host: str, port: int, settings: Settings, policies: PolicySet) -> str | None:
    """Fail closed (see `would_serve_open`)."""
    if not would_serve_open(host, settings, policies):
        return None
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return NO_KEYS.format(address=address, host=host, port=port)


def stdio_settings(settings: Settings) -> Settings:
    """Over stdio, stdout carries the MCP protocol: audit records bound for stdout would corrupt
    it, so they go to stderr."""
    if settings.audit_log == "-":
        return settings.model_copy(update={"audit_log": "stderr"})
    return settings


def run_mcp_stdio(settings: Settings, policies: PolicySet) -> None:
    """Serve the MCP tools over stdin/stdout for local MCP clients (Claude Desktop, Cursor, ...)."""
    settings = stdio_settings(settings)
    log_audit_destination(settings)
    holder = {}
    mcp = build_mcp(lambda: holder["service"], settings, policies)

    async def main() -> None:
        async with service_context(settings) as holder["service"]:
            await mcp.run_stdio_async()

    anyio.run(main)


def configure_logging() -> None:
    """INFO to stderr, which matters for `mcp`: stdout carries the protocol. httpx logs every
    request URL at INFO, and Brave, Mojeek and SearXNG take the query in the URL (Mojeek
    the API key too), so httpx stays at WARNING: queries and keys are never logged."""
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)


class LeaveOutQueryStrings(logging.Filter):
    """Cut the query string from the request paths uvicorn logs: HTTP access lines, and
    WebSocket handshakes on its error log. MCP clients that can't set headers send their key as
    `?api_key=`, and the server's own log must hold neither keys nor queries."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(without_query(arg) for arg in record.args)
        return True


class LeaveOutHealthChecks(logging.Filter):
    """Drop `GET /health` from the access log: Docker's healthcheck calls it every few
    seconds, which would bury everything else in `docker compose up` and `logs`."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        return not (isinstance(args, tuple) and len(args) > 2 and args[2] == "/health")


def without_query(arg: object) -> object:
    if isinstance(arg, str) and arg.startswith("/") and "?" in arg:
        return arg.split("?", 1)[0] + "?[redacted]"
    return arg


def uvicorn_log_config() -> dict:
    """Uvicorn's logging, with its access log moved from stdout to stderr: stdout then carries
    only audit records (AUDIT_LOG's default), so a log shipper can read it as JSON lines. Logged
    request paths lose their query strings (`LeaveOutQueryStrings`), and health checks aren't
    logged (`LeaveOutHealthChecks`)."""
    config = copy.deepcopy(LOGGING_CONFIG)
    config["handlers"]["access"]["stream"] = "ext://sys.stderr"
    filters = config.setdefault("filters", {})
    filters["no_query"] = {"()": LeaveOutQueryStrings}
    filters["no_health"] = {"()": LeaveOutHealthChecks}
    for name in ("uvicorn.access", "uvicorn.error"):
        config["loggers"][name].setdefault("filters", []).append("no_query")
    config["loggers"]["uvicorn.access"]["filters"].append("no_health")
    return config


def log_audit_destination(settings: Settings) -> None:
    audit = AuditLog.from_settings(settings)
    if audit is None:
        log.info("audit log: off")
    else:
        queries = "" if audit.include_queries else " (search queries left out)"
        log.info("audit log: %s%s", audit.destination, queries)


WILDCARD_HOSTS = frozenset({"0.0.0.0", "::", "[::]", ""})
MAKE_KEY = "siftdog keys create <agent-name>"
MAKE_KEY_IN_COMPOSE = f"docker compose exec api {MAKE_KEY}"
TRY_QUERY = "latest python release"


def display_host(host: str) -> str:
    """How a client on this machine reaches `host`."""
    if host in WILDCARD_HOSTS:
        return "localhost"
    bare = host.strip("[]")
    return f"[{bare}]" if ":" in bare else host


def describe_keys(host: str, settings: Settings, policies: PolicySet) -> str:
    if not policies.has_keys:
        if policies.auth_required:
            return (
                "none yet, so every request is refused. Make one for each agent that will use "
                f"it:\n  {MAKE_KEY}\n  (Docker Compose: {MAKE_KEY_IN_COMPOSE})"
            )
        if is_loopback(host):
            return "none needed: only this machine can reach the server"
        return "none, and ALLOW_NO_AUTH=true: anyone who can reach the server can use it"
    parts = []
    for source, n in policies.key_counts().items():
        if source == "KEY_STORE":
            agents = ", ".join(first_names(policies.stored_names))
            parts.append(f"{n} in KEY_STORE {settings.key_store} ({agents})")
        elif source == "POLICY_FILE":
            parts.append(f"{n} from POLICY_FILE {settings.policy_file}")
        else:
            parts.append(f"{n} from {source}")
    line = ", ".join(parts)
    if settings.key_store:
        line += "; `siftdog keys` changes apply without a restart"
    return line


def first_names(names: list[str], most: int = 5) -> list[str]:
    return names if len(names) <= most else [*names[:most], f"{len(names) - most} more"]


def describe_search(settings: Settings) -> str:
    names = settings.search_providers or ["searxng"]
    chain = ", then ".join(
        f"SearXNG at {without_userinfo(settings.searxng_url)}" if name == "searxng" else name
        for name in names
    )
    if names == ["searxng"]:
        return f"{chain} (checking it now)"
    if "searxng" in names:
        return f"{chain} (checking SearXNG now)"
    return f"{chain} (not checked at startup: a check would use your quota)"


def describe_rendering(settings: Settings) -> str:
    if not settings.browser_url:
        return "off, pages are read from their HTML (set BROWSER_URL to turn it on)"
    if settings.browser_url == LAUNCH:
        where = "a Chromium started here"
    else:
        where = f"the browser at {shown_address(settings.browser_url)}"
    return f"{where}, for pages whose HTML has little text (checking it now)"


def rendering_error(settings: Settings) -> str | None:
    """Why BROWSER_URL can't work here, if it can't: Playwright, which talks to the browser, is
    an optional dependency."""
    if not settings.browser_url or importlib.util.find_spec("playwright") is not None:
        return None
    return (
        "siftdog: BROWSER_URL is set, but Playwright isn't installed. Install it with "
        "pip install 'siftdog[browser]' (the Docker image has it), or unset BROWSER_URL."
    )


def describe_audit(settings: Settings) -> str:
    audit = AuditLog.from_settings(settings)
    if audit is None:
        return "off"
    queries = "" if audit.include_queries else ", search queries left out"
    signed = f", signed (public key {audit.signer.public_key})" if audit.signer else ""
    return f"{audit.destination}, one JSON line per request{queries}{signed}"


def startup_message(host: str, port: int, settings: Settings, policies: PolicySet) -> str:
    """What the server prints when it starts: where it is, its keys, search and audit log,
    and, when no key is needed, requests to try. It never shows a key."""
    url = f"http://{display_host(host)}:{port}"
    lines = [
        "",
        f"Siftdog {__version__} on {url} (API docs: {url}/docs)",
        f"API keys: {describe_keys(host, settings, policies)}",
        f"Search: {describe_search(settings)}",
        f"JavaScript rendering: {describe_rendering(settings)}",
        f"Audit log: {describe_audit(settings)}",
    ]
    if not policies.auth_required and is_loopback(host):
        lines += [
            "",
            "Try a search:",
            f'  curl {url}/search -H "Content-Type: application/json" \\',
            f'    -d \'{{"query": "{TRY_QUERY}"}}\'',
            "Add it to Claude Code:",
            f"  claude mcp add --transport http siftdog {url}/mcp",
        ]
    return "\n".join([*lines, ""])


EXPIRES_HELP = (
    "when the key stops working: after a length of time (30m, 12h, 90d) or at a date or time "
    "(2027-03-01, 2027-03-01T12:00:00Z, UTC); by default, never"
)


def run_keys(argv: list[str]) -> None:
    """`siftdog keys create|rotate|list|revoke`: the keys in KEY_STORE, one per agent."""
    parser = argparse.ArgumentParser(
        prog="siftdog keys",
        description="Make, rotate, list and revoke API keys in KEY_STORE, one per agent. A "
        "running server applies changes within a second, without a restart.",
    )
    actions = parser.add_subparsers(
        dest="action", required=True, metavar="{create,rotate,list,revoke}"
    )
    create = actions.add_parser(
        "create",
        help="make a key for an agent and print it; it's shown only this once",
        description="Make a key for an agent and print it alone on stdout, so "
        "`KEY=$(siftdog keys create claude-code)` works. Only its SHA-256 is kept, so it's "
        "shown only this once.",
    )
    create.add_argument(
        "name",
        help="the agent that will use the key, e.g. claude-code: its name in the audit log, "
        "and the [keys.<name>] section of the policy whose rules it gets",
    )
    create.add_argument(
        "--print-toml",
        action="store_true",
        help="save nothing: print a [keys.<name>] section with the key's SHA-256 on stdout (to "
        "keep the key in the policy instead) and the key itself on stderr",
    )
    create.add_argument("--expires", metavar="WHEN", help=EXPIRES_HELP)
    rotate = actions.add_parser(
        "rotate",
        help="give an agent a new key; its old one keeps working for a while (24h by default)",
        description="Give an agent a new key and print it, like `create`. The agent's old key "
        "keeps working for the --grace period, so the agent can be switched to the new one "
        "first; `siftdog keys list` and the audit log's key_id show which key it uses.",
    )
    rotate.add_argument("name", help="the agent")
    when_old = rotate.add_mutually_exclusive_group()
    when_old.add_argument(
        "--grace",
        metavar="TIME",
        default="24h",
        help="how long the old key keeps working: 30m, 12h, 7d, ... (default 24h)",
    )
    when_old.add_argument(
        "--now",
        action="store_true",
        help="stop accepting the agent's older keys at once, for a key that leaked",
    )
    rotate.add_argument("--expires", metavar="WHEN", help=f"for the new key: {EXPIRES_HELP}")
    actions.add_parser("list", help="the agents with a key, when it was made and expires")
    revoke = actions.add_parser("revoke", help="stop accepting an agent's key")
    revoke.add_argument("agent", help="the agent's name, or the key's ID from `keys list`")
    args = parser.parse_args(argv)
    settings = get_settings()
    try:
        policies = PolicySet.from_settings(settings)
        if args.action == "create" and args.print_toml:
            if args.expires:
                raise KeyStoreError("--expires needs KEY_STORE: a key in the policy can't expire")
            print_toml_key(args.name, policies)
        elif args.action == "create":
            create_key(args.name, args.expires, settings, policies)
        elif args.action == "rotate":
            grace = None if args.now else keystore.parse_duration(args.grace)
            rotate_key(args.name, grace, args.expires, settings, policies)
        elif args.action == "list":
            list_keys(settings, policies)
        else:
            revoke_key(args.agent, settings, policies)
    except (PolicyError, KeyStoreError) as e:
        fail(f"siftdog: {e}")


def store_path(settings: Settings) -> str:
    if not settings.key_store:
        fail(
            "siftdog: KEY_STORE is not set, so there's nowhere to keep keys. Set it to a file "
            "path, for example KEY_STORE=~/.siftdog/keys.json (in the environment or .env), or "
            "use `siftdog keys create <agent-name> --print-toml` to keep the key in the policy."
        )
    return settings.key_store


def rules_for(name: str, policies: PolicySet) -> str:
    return f"[keys.{name}]" if name in policies.rules else "[default]"


def check_new_name(name: str, policies: PolicySet) -> None:
    keystore.check_name(name)
    if any(entry.policy.name == name for entry in policies.entries):
        raise KeyStoreError(
            f"[keys.{name}] in the policy already has a key of its own: pick another name, or "
            "remove that key from the policy first"
        )


def expiry(expires: str | None, made: datetime) -> datetime | None:
    return keystore.parse_expiry(expires, made) if expires else None


def until_note(stored: keystore.StoredKey) -> str:
    return f", until {when(stored.expires)} UTC" if stored.expires else ""


def when(timestamp: str) -> str:
    return timestamp.replace("T", " ").removesuffix("Z")


def create_key(name: str, expires: str | None, settings: Settings, policies: PolicySet) -> None:
    check_new_name(name, policies)
    made = keystore.now()
    key, stored = keystore.create(store_path(settings), name, expiry(expires, made), made=made)
    print(key)  # alone on stdout, so `KEY=$(siftdog keys create <agent-name>)` works
    print(
        f"siftdog: made key {stored.id} for {name}{until_note(stored)}, with the rules in "
        f"{rules_for(name, policies)}. Only its SHA-256 is kept, so this is the one time it's "
        "shown. A running server accepts it within a second.",
        file=sys.stderr,
    )


def rotate_key(
    name: str,
    grace: timedelta | None,
    expires: str | None,
    settings: Settings,
    policies: PolicySet,
) -> None:
    made = keystore.now()
    key, stored, old = keystore.rotate(
        store_path(settings), name, grace, expiry(expires, made), made=made
    )
    print(key)
    previous = ", ".join(k.id for k in old)
    keys = f"old key ({previous}) is" if len(old) == 1 else f"old keys ({previous}) are"
    if grace is None:
        then = f"The {keys} refused from now on (within a second)."
    else:
        until = ", ".join(sorted({f"{when(k.expires or '')} UTC" for k in old}))
        then = (
            f"The {keys} accepted until {until}: give the agent the new one before then. "
            "`siftdog keys revoke <key-id>` stops one early."
        )
    print(
        f"siftdog: made key {stored.id} for {name}{until_note(stored)}. Only its SHA-256 is "
        f"kept, so this is the one time it's shown. {then}",
        file=sys.stderr,
    )


def print_toml_key(name: str, policies: PolicySet) -> None:
    """The section on stdout and the key on stderr, so `--print-toml >> policy.toml` appends
    only the hash: a policy file is often committed, and must never hold a key."""
    check_new_name(name, policies)
    key, _ = keystore.new_key()
    print(
        f"siftdog: the key for {name}, saved nowhere, so this is the one time it's shown. Give "
        f"it to that agent:\n  {key}\nAdd the section on stdout to the policy.",
        file=sys.stderr,
    )
    print(f'[keys.{name}]\nkey_sha256 = "{keystore.digest(key)}"')


def list_keys(settings: Settings, policies: PolicySet) -> None:
    path = store_path(settings)
    stored = keystore.read_store(path)
    now = keystore.now()
    if stored:
        width = max(len("AGENT"), *(len(k.name) for k in stored))
        columns = ["KEY ID".ljust(8), "MADE (UTC)".ljust(19), "EXPIRES (UTC)".ljust(27), "RULES"]
        print("  ".join(["AGENT".ljust(width), *columns]))
        for k in stored:
            expires = when(k.expires) if k.expires else "never"
            if k.expired(now):
                expires += " (expired)"
            row = [k.name.ljust(width), k.id.ljust(8), when(k.created).ljust(19)]
            print("  ".join([*row, expires.ljust(27), rules_for(k.name, policies)]))
    else:
        print(f"No keys in KEY_STORE {path} yet. Make one: {MAKE_KEY}", file=sys.stderr)
    others = [
        f"{n} from {source}" for source, n in policies.key_counts().items() if source != "KEY_STORE"
    ]
    if others:
        print(f"Also accepted, from outside KEY_STORE: {', '.join(others)}.", file=sys.stderr)


def revoke_key(agent: str, settings: Settings, policies: PolicySet) -> None:
    gone = keystore.revoke(store_path(settings), agent)
    if not gone:
        hint = (
            "That agent's key is in the policy: remove it there."
            if any(entry.policy.name == agent for entry in policies.entries)
            else "See `siftdog keys list`."
        )
        fail(f"siftdog: KEY_STORE has no key for an agent or key ID {agent!r}. {hint}")
    revoked = ", ".join(f"{k.name} ({k.id})" for k in gone)
    print(
        f"siftdog: revoked {revoked}. A running server refuses it within a second.", file=sys.stderr
    )


def run_audit(argv: list[str]) -> None:
    """`siftdog audit verify|public-key`: check a signed audit log."""
    parser = argparse.ArgumentParser(
        prog="siftdog audit",
        description="Check that a signed audit log is as Siftdog wrote it.",
    )
    actions = parser.add_subparsers(dest="action", required=True, metavar="{verify,public-key}")
    check = actions.add_parser(
        "verify",
        help="check that no record was edited, removed, added or reordered",
        description="Check the signatures and order of every record in a log. Exits with 0 if "
        "the log is whole, 1 if not. Lines that aren't audit records are skipped.",
    )
    check.add_argument(
        "files",
        nargs="*",
        default=["-"],
        metavar="FILE",
        help="the log, oldest file first if it was rotated; '-' or nothing reads stdin",
    )
    check.add_argument(
        "--public-key",
        action="append",
        metavar="KEY",
        help="what `siftdog audit public-key` printed on the server (repeat it if the key was "
        "replaced); by default, the key in AUDIT_SIGNING_KEY",
    )
    check.add_argument(
        "--partial",
        action="store_true",
        help="accept a log that begins partway or lacks earlier runs, such as one day's records",
    )
    check.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="accept records without a signature in front of the first signed one: right if the "
        "log goes back to before signing was turned on, but anyone could have written them",
    )
    check.add_argument(
        "--log",
        action="append",
        metavar="NAME",
        help="the AUDIT_LOG these records were written to (`stdout` for the default), so records "
        "from another log signed with the same key are refused; repeat it if AUDIT_LOG changed. By "
        "default, all must be from the log the first run names",
    )
    actions.add_parser("public-key", help="print the key others need to verify this log")
    args = parser.parse_args(argv)
    path = get_settings().audit_signing_key
    try:
        own = load_key(path) if path else None
        if args.action == "public-key":
            if own is None:
                fail(
                    "siftdog: there's no signing key yet. Set AUDIT_SIGNING_KEY to a file path and "
                    "start the server, which makes it."
                )
            print(format_public_key(own.public_key()))
            return
        keys = [parse_public_key(k) for k in args.public_key or []]
    except SigningKeyError as e:
        fail(f"siftdog: {e}")
    if not keys:
        if own is None:
            fail(
                "siftdog: no key to verify with. Pass --public-key with what `siftdog audit "
                "public-key` prints on the server that wrote the log."
            )
        keys = [own.public_key()]
    # This server's own last records, if it's this server's log. Read before the log, so that every
    # record they name is already in it.
    ours = own is not None and format_public_key(own.public_key()) in map(format_public_key, keys)
    heads = Heads(path).read() if ours else None
    try:
        report = verify(read_lines(args.files), keys, heads, names=args.log or ())
    except OSError as e:
        fail(f"siftdog: cannot read {e.filename}: {e.strerror}")
    raise SystemExit(print_report(report, args.partial, args.allow_unsigned, args.log or ()))


def read_lines(files: list[str]) -> Iterator[str]:
    for name in files:
        if name == "-":  # as UTF-8, which the log is, whatever the terminal uses
            for line in sys.stdin.buffer:
                yield line.decode("utf-8", errors="replace")
        else:
            with open(name, encoding="utf-8", errors="replace") as f:
                yield from f


def print_report(
    report: Report,
    partial: bool,
    allow_unsigned: bool,
    names: Collection[str] = (),
    most: int = 20,
) -> int:
    """Print what `siftdog audit verify` found; returns its exit code."""
    missing = [] if partial else report.missing
    unsigned = ""
    if report.unsigned:
        count = "1 record" if report.unsigned == 1 else f"{report.unsigned} records"
        unsigned = f"{count} in front of the first signed one can't be checked"
    failed = report.problems + missing
    if report.records and unsigned and not allow_unsigned:
        failed.append(f"{unsigned}. If signing was off then, --allow-unsigned accepts them")
    if not report.records and not failed:
        print("NOT VERIFIED: there are no signed records here")
        return 1
    runs = "1 run" if report.runs == 1 else f"{report.runs} runs"
    where = f" of the log {' and '.join(report.logs)}" if report.logs else ""
    times = f"{report.first_time} to {report.last_time}"
    what = f"{report.records} signed records from {runs}{where}, {times}"
    if failed:
        print(f"NOT VERIFIED: {what}")
        for problem in first_names(failed, most):
            print(f"  {problem}")
        if missing and not report.problems:
            print("If that's expected, --partial checks the records that are here.")
        if len(report.logs) > 1 and not names:
            print("If AUDIT_LOG was changed, name each log with --log.")
    else:
        print(f"OK: {what}. None edited, removed or reordered.")
    for gap in report.recent:
        print(f"Note: {gap}")
    if partial:
        for gap in first_names(report.missing, most):
            print(f"Note: {gap}")
    if report.lost:
        print(f"Note: the server couldn't write {report.lost} records (its own log says why).")
    if report.unfinished:
        count = "1 request" if report.unfinished == 1 else f"{report.unfinished} requests"
        print(
            f"Note: {count} started and didn't finish here: the server was stopped partway, "
            "was still at work, or couldn't write the end."
        )
    if unsigned and allow_unsigned:
        print(f"Note: {unsigned}.")
    if report.records and not report.end_checked:
        print(
            "Note: records cut off the end wouldn't show here. Run this on the server, where "
            "Siftdog keeps the last record's hash, to check that too."
        )
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["keys"]:
        run_keys(argv[1:])
        return
    if argv[:1] == ["audit"]:
        run_audit(argv[1:])
        return
    if argv[:1] == ["run"]:
        closed_run(argv[1:])
        return
    parser = argparse.ArgumentParser(
        description="Run the Siftdog API server.",
        epilog="`siftdog keys create <agent-name>` makes an API key: see `siftdog keys --help`. "
        "`siftdog audit verify` checks a signed audit log. `siftdog run` starts an agent in a "
        "container whose only way to the web is Siftdog.",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["serve", "mcp"],
        default="serve",
        help="'serve' (default) runs the HTTP API with MCP at /mcp; 'mcp' serves MCP over stdio.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Address to listen on (default 127.0.0.1). Any other address needs an API key.",
    )
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    configure_logging()
    settings = get_settings()
    try:
        policies = PolicySet.from_settings(settings)
    except PolicyError as e:
        fail(f"siftdog: {e}")
    try:
        if audit := AuditLog.from_settings(settings):  # makes the signing key, or says why not
            audit.check()
    except SigningKeyError as e:
        fail(f"siftdog: {e}")
    except OSError as e:
        user = f" for user ID {os.getuid()} (Siftdog's)" if hasattr(os, "getuid") else ""
        fail(
            f"siftdog: cannot write AUDIT_LOG {settings.audit_log}: {e.strerror}. Make it writable"
            f"{user}, or set AUDIT_LOG=- to log to stdout."
        )
    if problem := provider_error(settings.search_providers, settings.provider_keys()):
        fail(f"siftdog: {problem}")
    if problem := rendering_error(settings):
        fail(problem)
    if args.command == "mcp":
        run_mcp_stdio(settings, policies)
        return
    if problem := open_bind_error(args.host, args.port, settings, policies):
        fail(problem)
    print(startup_message(args.host, args.port, settings, policies), file=sys.stderr)
    if not policies.auth_required and not is_loopback(args.host):
        log.warning(
            "API keys: none, and ALLOW_NO_AUTH=true: anyone who can reach %s can use it",
            args.host,
        )
    uvicorn.run(
        create_app(settings, policies=policies),
        host=args.host,
        port=args.port,
        log_config=uvicorn_log_config(),
    )


if __name__ == "__main__":
    main()
