"""The `siftdog` command: logging, the listen-address check, and startup errors."""

import logging
import logging.config

import httpx
import pytest
from uvicorn.config import LOGGING_CONFIG

from siftdog import __main__ as cli
from siftdog.__main__ import configure_logging, stdio_settings, uvicorn_log_config
from siftdog.config import Settings
from siftdog.keys import KEY_PATTERN, create, read_store
from siftdog.policy import PolicySet


@pytest.fixture
def restore_httpx_level():
    logger = logging.getLogger("httpx")
    level = logger.level
    yield
    logger.setLevel(level)


def test_outgoing_request_urls_with_the_query_are_not_logged(caplog, restore_httpx_level):
    configure_logging()
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200)))
    with caplog.at_level(logging.INFO):  # the server logs at INFO
        client.get("https://api.search.brave.com/res/v1/web/search", params={"q": "private-query"})
    assert "private-query" not in caplog.text


@pytest.fixture
def serve(monkeypatch, restore_httpx_level):
    """Run `siftdog <argv>` with these settings instead of the environment's. uvicorn.run is
    replaced, so nothing listens; returns the keyword arguments it was called with."""
    calls = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    monkeypatch.setattr(cli, "run_mcp_stdio", lambda settings, policies: calls.append({}))

    def _serve(argv: list[str], **settings) -> list[dict]:
        monkeypatch.setattr(cli, "get_settings", lambda: Settings(_env_file=None, **settings))
        cli.main(argv)
        return calls

    _serve.calls = calls
    return _serve


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.20", "siftdog.internal"])
def test_refuses_to_listen_beyond_localhost_without_keys(serve, capsys, host):
    with pytest.raises(SystemExit) as exit_:
        serve(["--host", host])
    assert exit_.value.code == 2
    err = capsys.readouterr().err
    address = f"[{host}]:8000" if ":" in host else f"{host}:8000"
    assert f"refusing to listen on {address} without API keys" in err
    # The message carries the fix.
    assert "export KEY_STORE=~/.siftdog/keys.json" in err
    assert "siftdog keys create <agent-name>" in err
    assert "--print-toml" in err
    assert "ALLOW_NO_AUTH=true" in err


def test_a_log_that_cannot_be_written_stops_the_server(serve, capsys, tmp_path):
    """As after an upgrade to the image that no longer runs as root, with the log on a volume that
    root made: the server would answer requests and record none of them."""
    for path in (tmp_path / "missing" / "audit.jsonl", tmp_path):
        with pytest.raises(SystemExit) as exit_:
            serve([], audit_log=str(path))
        assert exit_.value.code == 2 and serve.calls == []
        err = capsys.readouterr().err
        assert f"cannot write AUDIT_LOG {path}" in err and "AUDIT_LOG=-" in err
    serve([], audit_log=str(tmp_path / "audit.jsonl"))
    assert len(serve.calls) == 1 and (tmp_path / "audit.jsonl").read_text() == ""


def test_refusal_starts_nothing(serve):
    with pytest.raises(SystemExit):
        serve(["--host", "0.0.0.0"])
    assert serve.calls == []


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.1.1", "localhost", "::1", "[::1]"])
def test_localhost_runs_without_keys(serve, host):
    (call,) = serve(["--host", host])
    assert call["host"] == host


def test_default_host_is_localhost(serve):
    (call,) = serve([])
    assert call["host"] == "127.0.0.1" and call["port"] == 8000


def test_api_keys_allow_any_address(serve):
    (call,) = serve(["--host", "0.0.0.0"], api_keys=["k1"])
    assert call["host"] == "0.0.0.0"


def test_keys_from_the_policy_file_count(serve, tmp_path):
    policy = tmp_path / "policy.toml"
    policy.write_text('[keys.agent]\nkey = "k-agent"\n')
    (call,) = serve(["--host", "0.0.0.0"], policy_file=str(policy))
    assert call["host"] == "0.0.0.0"


def test_allow_no_auth_runs_open_but_warns(serve, caplog):
    with caplog.at_level(logging.INFO):
        (call,) = serve(["--host", "0.0.0.0"], allow_no_auth=True)
    assert call["host"] == "0.0.0.0"
    warning = next(r for r in caplog.records if r.levelno == logging.WARNING)
    assert "ALLOW_NO_AUTH=true" in warning.getMessage()


def test_startup_message_names_keys_search_and_audit_log(serve, capsys):
    serve([], api_keys=["k1", "k2"], audit_log_queries=False)
    err = capsys.readouterr().err
    assert "on http://127.0.0.1:8000 (API docs: http://127.0.0.1:8000/docs)" in err
    assert "API keys: 2 from API_KEYS" in err
    assert "Search: SearXNG at http://localhost:8080 (checking it now)" in err
    assert "Audit log: stdout, one JSON line per request, search queries left out" in err
    # The operator's keys are never printed, and there's no request to try without one.
    assert "k1" not in err and "Try a search" not in err


def test_startup_message_offers_requests_to_try_when_no_key_is_needed(serve, capsys):
    serve([])
    err = capsys.readouterr().err
    assert "API keys: none needed: only this machine can reach the server" in err
    assert "curl http://127.0.0.1:8000/search" in err and "Authorization" not in err
    assert "claude mcp add --transport http siftdog http://127.0.0.1:8000/mcp" in err


def test_startup_message_hides_credentials_in_the_searxng_url(serve, capsys):
    serve(
        [],
        searxng_url="http://user:secret@searxng:8080",
        search_providers=["brave", "searxng"],
        brave_api_key="b",
    )
    err = capsys.readouterr().err
    assert "Search: brave, then SearXNG at http://searxng:8080 (checking SearXNG now)" in err
    assert "secret" not in err


def test_keyed_providers_are_not_checked_at_startup(serve, capsys):
    serve([], search_providers=["brave"], brave_api_key="b")
    assert "Search: brave (not checked at startup" in capsys.readouterr().err


# KEY_STORE: start locked, and make a named key per agent with `siftdog keys`


def test_with_a_key_store_it_starts_locked_instead_of_refusing(serve, capsys, tmp_path):
    path = tmp_path / "keys.json"
    (call,) = serve(["--host", "0.0.0.0"], key_store=str(path))
    assert call["host"] == "0.0.0.0"
    assert not path.exists()  # nothing is made for anyone
    err = capsys.readouterr().err
    assert "API keys: none yet, so every request is refused." in err
    assert "  siftdog keys create <agent-name>\n" in err
    assert "  (Docker Compose: docker compose exec api siftdog keys create <agent-name>)" in err
    assert "Try a search" not in err


def test_startup_names_the_agents_and_never_shows_a_key(serve, capsys, tmp_path):
    path = str(tmp_path / "keys.json")
    key, _ = create(path, "claude-code")
    serve(["--host", "0.0.0.0"], key_store=path, api_keys=["k1"])
    err = capsys.readouterr().err
    assert (
        f"API keys: 1 from API_KEYS, 1 in KEY_STORE {path} (claude-code); `siftdog keys` "
        "changes apply without a restart\n"
    ) in err
    assert key[8:] not in err


def keys(serve, argv, **settings):
    """Run `siftdog keys <argv>`: it never starts a server."""
    assert serve(["keys", *argv], **settings) == []


def test_keys_create_prints_the_key_alone_and_keeps_its_hash(serve, capsys, tmp_path):
    path = str(tmp_path / "keys.json")
    keys(serve, ["create", "claude-code"], key_store=path)
    out, err = capsys.readouterr()
    key = out.strip()
    assert out == key + "\n" and KEY_PATTERN.fullmatch(key)
    (stored,) = read_store(path)
    assert stored.name == "claude-code" and key.startswith(f"siftdog_{stored.id}_")
    assert key not in err
    assert f"made key {stored.id} for claude-code, with the rules in [default]" in err


def test_keys_create_names_the_agents_own_rules(serve, capsys, tmp_path):
    policy = tmp_path / "policy.toml"
    policy.write_text('[keys.reader]\nendpoints = ["extract"]\n')
    path = str(tmp_path / "keys.json")
    keys(serve, ["create", "reader"], key_store=path, policy_file=str(policy))
    assert "with the rules in [keys.reader]" in capsys.readouterr().err


def test_keys_create_print_toml_saves_nothing(serve, capsys, tmp_path):
    path = tmp_path / "keys.json"
    keys(serve, ["create", "docs-agent", "--print-toml"], key_store=str(path))
    out, err = capsys.readouterr()
    assert not path.exists()
    (key,) = KEY_PATTERN.findall(err)
    assert key not in out  # stdout is only the section, safe to append to a committed policy
    assert out.startswith("[keys.docs-agent]\nkey_sha256 = ")
    policies = PolicySet.load([], policy=out)
    assert policies.resolve(key).name == "docs-agent"


@pytest.mark.parametrize(
    ("argv", "settings", "error"),
    [
        (["create", "claude-code"], {}, "KEY_STORE is not set"),
        (["list"], {}, "KEY_STORE is not set"),
        (["create", "Claude Code"], {"key_store": "keys.json"}, "can't name an agent"),
        (["create", "api-key-1"], {"key_store": "keys.json"}, "reserved"),
        (["revoke", "nobody"], {"key_store": "keys.json"}, "has no key for an agent or key ID"),
    ],
)
def test_keys_errors_are_clean(serve, capsys, tmp_path, monkeypatch, argv, settings, error):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exit_:
        keys(serve, argv, **settings)
    assert exit_.value.code == 2
    err = capsys.readouterr().err
    assert err.startswith("siftdog: ") and error in err and "Traceback" not in err


def test_keys_create_refuses_a_second_key_for_an_agent(serve, capsys, tmp_path):
    path = str(tmp_path / "keys.json")
    keys(serve, ["create", "claude-code"], key_store=path)
    with pytest.raises(SystemExit):
        keys(serve, ["create", "claude-code"], key_store=path)
    assert "siftdog keys rotate claude-code" in capsys.readouterr().err


def test_keys_create_refuses_a_name_whose_section_has_its_own_key(serve, capsys, tmp_path):
    policy = tmp_path / "policy.toml"
    policy.write_text('[keys.docs-agent]\nkey = "k-docs"\n')
    with pytest.raises(SystemExit):
        keys(
            serve,
            ["create", "docs-agent"],
            key_store=str(tmp_path / "keys.json"),
            policy_file=str(policy),
        )
    assert "already has a key of its own" in capsys.readouterr().err


def test_keys_list_and_revoke(serve, capsys, tmp_path):
    path = str(tmp_path / "keys.json")
    _, a = create(path, "claude-code")
    _, b = create(path, "ci-bot")
    keys(serve, ["list"], key_store=path, api_keys=["k1"])
    out, err = capsys.readouterr()
    lines = out.splitlines()
    assert lines[0].split() == ["AGENT", "KEY", "ID", "MADE", "(UTC)", "EXPIRES", "(UTC)", "RULES"]
    assert lines[1].split()[:2] == ["claude-code", a.id]
    assert lines[1].split()[-2:] == ["never", "[default]"]
    assert lines[2].split()[:2] == ["ci-bot", b.id]
    assert "Also accepted, from outside KEY_STORE: 1 from API_KEYS." in err
    keys(serve, ["revoke", "claude-code"], key_store=path)
    assert f"revoked claude-code ({a.id})" in capsys.readouterr().err
    assert [k.name for k in read_store(path)] == ["ci-bot"]


def test_keys_create_with_an_expiry(serve, capsys, tmp_path):
    path = str(tmp_path / "keys.json")
    keys(serve, ["create", "ci-bot", "--expires", "2099-01-01"], key_store=path)
    (stored,) = read_store(path)
    assert stored.expires == "2099-01-01T00:00:00Z"
    assert "for ci-bot, until 2099-01-01 00:00:00 UTC" in capsys.readouterr().err
    keys(serve, ["list"], key_store=path)
    assert "2099-01-01 00:00:00" in capsys.readouterr().out


def test_keys_rotate_prints_the_new_key_and_when_the_old_one_stops(serve, capsys, tmp_path):
    path = str(tmp_path / "keys.json")
    _, old = create(path, "claude-code")
    keys(serve, ["rotate", "claude-code", "--grace", "2h"], key_store=path)
    out, err = capsys.readouterr()
    updated, new = read_store(path)
    assert out.strip().startswith(f"siftdog_{new.id}_") and new.expires is None
    assert updated.id == old.id and updated.expires
    assert f"The old key ({old.id}) is accepted until {updated.expires[:10]}" in err
    keys(serve, ["rotate", "claude-code", "--now"], key_store=path)
    assert "refused from now on" in capsys.readouterr().err
    (only,) = read_store(path)  # every older key stopped, the one in its grace period too
    assert only.id not in (old.id, new.id)


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["create", "a", "--expires", "soon"], "isn't a time to expire"),
        (["create", "a", "--print-toml", "--expires", "90d"], "a key in the policy can't expire"),
        (["rotate", "a", "--grace", "forever"], "isn't a length of time"),
        (["rotate", "nobody"], "has no key for nobody to rotate"),
    ],
)
def test_keys_expiry_errors_are_clean(serve, capsys, tmp_path, argv, error):
    with pytest.raises(SystemExit) as exit_:
        keys(serve, argv, key_store=str(tmp_path / "keys.json"))
    assert exit_.value.code == 2 and error in capsys.readouterr().err


def test_keys_rotate_takes_grace_or_now_not_both(serve, tmp_path):
    with pytest.raises(SystemExit):
        keys(serve, ["rotate", "a", "--now", "--grace", "1h"], key_store=str(tmp_path / "k"))


def test_the_old_key_command_is_gone(serve):
    with pytest.raises(SystemExit) as exit_:
        serve(["key"])
    assert exit_.value.code == 2 and serve.calls == []


@pytest.mark.parametrize("command", [[], ["mcp"]])
def test_invalid_policy_file_is_a_clean_error(serve, capsys, tmp_path, command):
    policy = tmp_path / "policy.toml"
    policy.write_text("[keys.agent\n")
    with pytest.raises(SystemExit) as exit_:
        serve(command, policy_file=str(policy))
    assert exit_.value.code == 2
    err = capsys.readouterr().err
    assert err.startswith(f"siftdog: POLICY_FILE {policy} is not valid TOML")
    assert "Traceback" not in err


def test_stdio_needs_no_keys(serve):
    assert serve(["mcp"]) == [{}]


@pytest.mark.parametrize(
    ("audit_log", "expected"),
    [
        ("-", "stderr"),
        ("stderr", "stderr"),
        ("/tmp/audit.jsonl", "/tmp/audit.jsonl"),
        ("off", "off"),
    ],
)
def test_stdio_keeps_audit_records_off_stdout(audit_log, expected):
    # stdout carries the MCP protocol over stdio; an audit line there would corrupt it.
    assert stdio_settings(Settings(audit_log=audit_log, _env_file=None)).audit_log == expected


def test_access_log_goes_to_stderr_so_stdout_is_only_audit_records(serve):
    (call,) = serve([])
    assert call["log_config"]["handlers"]["access"]["stream"] == "ext://sys.stderr"
    assert call["log_config"]["handlers"]["default"]["stream"] == "ext://sys.stderr"
    assert LOGGING_CONFIG["handlers"]["access"]["stream"] == "ext://sys.stdout"  # not mutated
    assert uvicorn_log_config() == call["log_config"]


@pytest.fixture
def restore_uvicorn_loggers():
    loggers = [logging.getLogger(name) for name in ("uvicorn", "uvicorn.error", "uvicorn.access")]
    saved = [(lg, lg.handlers[:], lg.filters[:], lg.level, lg.propagate) for lg in loggers]
    yield
    for lg, handlers, filters, level, propagate in saved:
        lg.handlers[:], lg.filters[:] = handlers, filters
        lg.setLevel(level)
        lg.propagate = propagate


def test_logged_request_paths_leave_out_the_query(restore_uvicorn_loggers, capsys):
    # MCP clients that can't set headers send ?api_key=<key>. uvicorn logs each request's full
    # URL, and each WebSocket handshake's on its error log; these calls mirror its own. The
    # config is applied here, as uvicorn applies it, so its stderr is this test's capture.
    logging.config.dictConfig(uvicorn_log_config())
    access, error = logging.getLogger("uvicorn.access"), logging.getLogger("uvicorn.error")
    line = '%s - "%s %s HTTP/%s" %d'
    access.info(line, "127.0.0.1:5000", "POST", "/mcp?api_key=secret-key", "1.1", 200)
    access.info(line, "127.0.0.1:5000", "POST", "/search", "1.1", 200)
    error.info('%s - "WebSocket %s" 403', "127.0.0.1:5000", "/mcp?api_key=secret-key")
    err = capsys.readouterr().err
    assert "secret-key" not in err
    assert '"POST /mcp?[redacted] HTTP/1.1" 200' in err
    assert '"POST /search HTTP/1.1" 200' in err
    assert '"WebSocket /mcp?[redacted]" 403' in err


def test_health_checks_stay_out_of_the_access_log(restore_uvicorn_loggers, capsys):
    # Docker's healthcheck calls /health every few seconds.
    logging.config.dictConfig(uvicorn_log_config())
    access = logging.getLogger("uvicorn.access")
    line = '%s - "%s %s HTTP/%s" %d'
    access.info(line, "127.0.0.1:5000", "GET", "/health", "1.1", 200)
    access.info(line, "127.0.0.1:5000", "GET", "/healthz", "1.1", 404)
    err = capsys.readouterr().err
    assert "/health " not in err and '"GET /healthz HTTP/1.1" 404' in err


@pytest.mark.parametrize(
    "providers, said",
    [
        ("brave", "SEARCH_PROVIDERS includes brave but BRAVE_API_KEY is empty"),
        ("bing", "unknown search provider 'bing'"),
    ],
)
def test_search_providers_that_cant_work_stop_the_server_with_one_line(
    serve, capsys, providers, said
):
    with pytest.raises(SystemExit) as exit_:
        serve([], search_providers=providers)
    assert exit_.value.code == 2 and serve.calls == []
    err = capsys.readouterr().err
    assert err.startswith(f"siftdog: {said}") and err.count("\n") == 1
