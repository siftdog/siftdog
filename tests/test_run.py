"""`siftdog run`: the closed network, the check before the agent starts, and what's removed
afterwards. The first tests stand in for Docker and look at the commands; the last ones start
real containers, and run only when asked: SIFTDOG_RUN_TESTS names a running Siftdog container,
and SIFTDOG_RUN_ISOLATIONS the isolations to try (default `docker`; add `gvisor` where Docker
has the runsc runtime)."""

import ast
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from siftdog import __main__ as cli
from siftdog import run

KEY = "siftdog_test_key_never_real"
CLOSED = {name: None for name in run.WAYS_OUT} | {"siftdog": "answered 200", "key": "accepted"}


class FakeDocker(run.Docker):
    """Answers like a Docker with one Siftdog container, and keeps what it was asked."""

    def __init__(self, *, version="29.1.0", runtimes=("runc",), check=CLOSED, env=(), agent=0):
        super().__init__()
        self.version, self.runtimes, self.check, self.env = version, runtimes, check, list(env)
        self.agent = agent
        self.calls: list[list[str]] = []
        self.files: list[Path] = []
        self.agent_command: list[str] = []
        self.agent_env: dict[str, str] = {}

    def env_of(self, args) -> dict[str, str]:
        """What the command's --env-file holds, read now: the run removes it afterwards."""
        file = Path(args[args.index("--env-file") + 1])
        self.files.append(file)
        assert file.stat().st_mode & 0o777 == 0o600 or os.name == "nt"
        return dict(line.split("=", 1) for line in file.read_text().splitlines())

    def __call__(self, *args, check=True):
        self.calls.append(list(args))
        out = ""
        if args[0] == "version":
            out = self.version
        elif args[0] == "info":
            out = json.dumps({name: {} for name in self.runtimes})
        elif args[0] == "ps":
            out = "siftdog-api-1\tghcr.io/siftdog/siftdog:latest\tsiftdog\n"
        elif args[:2] == ("container", "inspect"):
            out = json.dumps(
                [
                    {
                        "Name": f"/{args[2]}",
                        "Image": "sha256:siftdog",
                        "State": {"Running": True},
                        "Config": {"Env": self.env},
                    }
                ]
            )
        elif args[:2] == ("network", "inspect") and args[2] == "bridge":
            out = json.dumps([{"IPAM": {"Config": [{"Gateway": "172.17.0.1"}]}}])
        elif args[:2] == ("network", "inspect"):
            connected = [c[3] for c in self.calls if c[:2] == ["network", "connect"]]
            containers = {
                str(i): {"Name": name, "IPv4Address": f"172.30.0.{i + 1}/16"}
                for i, name in enumerate(connected)
            }
            out = json.dumps(
                [{"IPAM": {"Config": [{"Subnet": "172.30.0.0/16"}]}, "Containers": containers}]
            )
        elif args[:2] == ("exec", "siftdog-api-1") and args[3:5] == ("keys", "create"):
            out = KEY + "\n"
        elif args[0] == "run":
            self.check_env = self.env_of(args)
            out = json.dumps(self.check) if isinstance(self.check, dict) else self.check
        return subprocess.CompletedProcess(args, 0, out, "")

    def attached(self, *args, container):
        self.calls.append(list(args))
        self.agent_command, self.agent_env = list(args), self.env_of(args)
        if isinstance(self.agent, BaseException):
            raise self.agent
        return self.agent

    def made(self, *start: str) -> list[list[str]]:
        return [c for c in self.calls if c[: len(start)] == list(start)]


def closed_run(docker: FakeDocker, *argv: str) -> int:
    with pytest.raises(SystemExit) as stopped:
        run.main(["--image", "my-agent", *argv], docker)
    return stopped.value.code


@pytest.fixture(autouse=True)
def no_key_of_ours(monkeypatch):
    monkeypatch.delenv("SIFTDOG_KEY", raising=False)


def test_the_network_has_no_route_out_and_none_to_the_docker_host():
    docker = FakeDocker()
    assert closed_run(docker) == 0
    [create] = docker.made("network", "create")
    assert "--internal" in create
    assert "--opt=com.docker.network.bridge.gateway_mode_ipv4=isolated" in create
    assert "--opt=com.docker.network.bridge.gateway_mode_ipv6=isolated" in create


def test_the_agent_is_on_that_network_only_and_locked_down():
    docker = FakeDocker()
    closed_run(docker, "--", "python", "agent.py")
    network = docker.made("network", "create")[0][-1]
    check, agent = docker.made("run")
    for command in (check, agent):
        assert command[command.index("--network") + 1] == network
        assert command.count("--network") == 1
        assert "--cap-drop=ALL" in command
        assert "--security-opt=no-new-privileges:true" in command
        assert "--read-only" in command
        assert "--pids-limit=512" in command and "--memory=2g" in command
        assert "--privileged" not in command and not any("docker.sock" in a for a in command)
    assert agent[-3:] == ["my-agent", "python", "agent.py"]
    assert not any(a in ("--volume", "-v") for a in agent)  # nothing of yours unless you say


def test_the_key_is_never_on_a_command_line(capsys):
    """Other users of the machine can read command lines: values go in a file only this user
    can read, which is removed with the run."""
    docker = FakeDocker()
    closed_run(docker, "-e", "MODEL_KEY=model-secret")
    assert not any(KEY in a or "model-secret" in a for call in docker.calls for a in call)
    assert docker.files and not any(f.exists() or f.parent.exists() for f in docker.files)
    assert docker.agent_env["SIFTDOG_KEY"] == KEY
    assert docker.agent_env["MODEL_KEY"] == "model-secret"
    assert docker.agent_env["SIFTDOG_URL"] == "http://siftdog:8000"
    assert "MODEL_KEY" not in docker.check_env  # the check gets Siftdog's two, not yours
    assert KEY not in "".join(capsys.readouterr())


@pytest.mark.parametrize("open_way", list(run.WAYS_OUT))
def test_an_open_way_out_stops_the_run_before_the_agent_starts(open_way, capsys):
    docker = FakeDocker(check=CLOSED | {open_way: "it answered"})
    assert closed_run(docker) == 2
    assert len(docker.made("run")) == 1  # the check; never the agent
    err = capsys.readouterr().err
    assert f"WRONG {run.WAYS_OUT[open_way]}: reached (it answered)" in err
    assert "not started" in err


@pytest.mark.parametrize("door", list(run.DOORS))
def test_no_way_to_siftdog_stops_the_run_too(door):
    docker = FakeDocker(check=CLOSED | {door: None})
    assert closed_run(docker) == 2
    assert len(docker.made("run")) == 1


def test_a_check_that_could_not_run_stops_the_run():
    docker = FakeDocker(check="")
    assert closed_run(docker) == 2
    assert len(docker.made("run")) == 1


def test_a_check_that_leaves_a_way_out_is_not_taken_as_closed():
    """Only an answer for every way out counts: a missing one isn't `not reached`."""
    docker = FakeDocker(check={"siftdog": "answered", "key": "accepted"})
    assert closed_run(docker) == 2


def test_everything_the_run_made_is_removed_whatever_happened():
    for docker in (FakeDocker(), FakeDocker(check=CLOSED | {"host": "it answered"})):
        closed_run(docker)
        network = docker.made("network", "create")[0][-1]
        [revoke] = docker.made("exec", "siftdog-api-1", "siftdog", "keys", "revoke")
        assert revoke[-1].startswith("run-docker-")
        assert docker.made("network", "disconnect")[0][-2:] == [network, "siftdog-api-1"]
        assert docker.made("network", "rm") == [["network", "rm", network]]


def test_the_agents_variables_do_not_reach_the_docker_command(monkeypatch):
    """`docker` reads PATH, DOCKER_HOST and others itself: the agent's values for them must not
    send the agent to another daemon, where the checked network isn't."""
    seen = []

    def popen(command, **kwargs):
        seen.append(kwargs)
        raise KeyboardInterrupt  # far enough

    monkeypatch.setattr(subprocess, "Popen", popen)
    docker = FakeDocker()
    docker.attached = lambda *args, container: run.Docker.attached(
        docker, *args, container=container
    )
    closed_run(docker, "-e", "DOCKER_HOST=tcp://elsewhere:2375", "-e", "PATH=/nowhere")
    assert seen == [{}]  # this process's environment, unchanged
    assert os.environ.get("DOCKER_HOST") != "tcp://elsewhere:2375"


def test_a_value_docker_cannot_pass_on_whole_is_refused(capsys):
    docker = FakeDocker()
    assert closed_run(docker, "-e", "NOTE=two\nlines") == 2
    assert not docker.agent_command
    assert "line break" in capsys.readouterr().err


@pytest.mark.parametrize("signal_name", ["SIGTERM", "SIGHUP"])
def test_a_signal_before_the_agent_starts_still_removes_what_was_made(signal_name, capsys):
    if not hasattr(signal, signal_name):
        pytest.skip("not on this system")

    class Killed(FakeDocker):
        def __call__(self, *args, check=True):
            if args[0] == "run":  # while the check runs
                signal.raise_signal(getattr(signal, signal_name))
            return super().__call__(*args, check=check)

    docker = Killed()
    assert closed_run(docker) == 130
    assert docker.made("network", "rm") and docker.made("exec", "siftdog-api-1", "siftdog", "keys")
    assert len(docker.made("exec")) == 2  # made, and revoked
    assert not docker.agent_command


@pytest.mark.parametrize("during", [("network", "create"), ("network", "connect"), ("exec",)])
def test_a_signal_while_something_is_being_made_still_removes_it(during):
    """Docker may have made it by the time the signal lands, so it's noted before it's asked."""

    class Killed(FakeDocker):
        def __call__(self, *args, check=True):
            done = super().__call__(*args, check=check)
            if args[: len(during)] == during and len(self.made(*during)) == 1:
                raise KeyboardInterrupt
            return done

    docker = Killed()
    assert closed_run(docker) == 130
    network = docker.made("network", "create")[0][-1]
    assert docker.made("network", "rm") == [["network", "rm", network]]
    if during != ("network", "create"):
        assert docker.made("network", "disconnect")
    if during == ("exec",):
        assert docker.made("exec")[-1][3:5] == ["keys", "revoke"]


def test_an_interrupted_agent_is_given_time_then_what_was_made_is_removed():
    docker = FakeDocker(agent=KeyboardInterrupt())
    assert closed_run(docker) == 130
    assert docker.made("network", "rm") and len(docker.made("exec")) == 2


def test_the_agents_exit_code_is_the_runs():
    assert closed_run(FakeDocker(agent=7)) == 7


def test_gvisor_is_asked_for_by_name_for_the_check_and_the_agent():
    docker = FakeDocker(runtimes=("runc", "runsc"))
    assert closed_run(docker, "--isolation", "gvisor") == 0
    for command in docker.made("run"):
        assert command[command.index("--runtime") + 1] == "runsc"
    assert docker.made("exec")[0][5].startswith("run-gvisor-")  # the name in the audit log


def test_without_gvisor_the_run_stops_and_never_falls_back_to_plain_docker(capsys):
    docker = FakeDocker(runtimes=("runc",))
    assert closed_run(docker, "--isolation", "gvisor") == 2
    assert not docker.made("run") and not docker.made("network", "create")
    assert "gVisor isn't set up" in capsys.readouterr().err


def test_an_older_docker_engine_is_refused(capsys):
    """Before Engine 28 the network can't be isolated from the host, and Docker would make it
    without saying so."""
    docker = FakeDocker(version="27.5.1")
    assert closed_run(docker) == 2
    assert not docker.made("network", "create")
    assert "too old" in capsys.readouterr().err


def test_your_own_key_is_used_and_left_alone(monkeypatch):
    monkeypatch.setenv("SIFTDOG_KEY", "siftdog_mine")
    docker = FakeDocker()
    assert closed_run(docker) == 0
    assert not docker.made("exec")  # none made, none revoked
    assert docker.agent_env["SIFTDOG_KEY"] == "siftdog_mine"


def test_the_name_for_siftdog_is_one_its_mcp_endpoint_answers_to(capsys):
    docker = FakeDocker(env=["MCP_ALLOWED_HOSTS=search.example.com, api, api:*"])
    closed_run(docker)
    assert docker.agent_env["SIFTDOG_URL"] == "http://api:8000"
    assert "--add-host=api:172.30.0.1" in docker.agent_command
    assert "421" not in capsys.readouterr().err
    closed_run(FakeDocker())
    assert "MCP_ALLOWED_HOSTS=siftdog:*" in capsys.readouterr().err


@pytest.mark.parametrize("allowed", ["192.168.1.20:*", "localhost:*", "[::1]:*", "*:*", "api"])
def test_an_address_or_localhost_is_not_taken_as_siftdogs_name(allowed):
    """A hosts-file line can't point an address anywhere, and localhost is the agent itself."""
    docker = FakeDocker(env=[f"MCP_ALLOWED_HOSTS={allowed}"])
    assert closed_run(docker) == 0
    assert docker.agent_env["SIFTDOG_URL"] == "http://siftdog:8000"


def test_siftdog_on_another_port():
    docker = FakeDocker()
    closed_run(docker, "--siftdog-port", "9000")
    assert docker.agent_env["SIFTDOG_URL"] == docker.check_env["SIFTDOG_URL"]
    assert docker.agent_env["SIFTDOG_URL"] == "http://siftdog:9000"


@pytest.mark.parametrize(
    ("results", "says"),
    [
        (CLOSED | {"siftdog": None, "key": None}, "--siftdog-port"),
        (CLOSED | {"key": None}, "refused the key made for this run"),
        (CLOSED | {"dns": "answered", "key": None}, "a way out besides Siftdog"),
    ],
)
def test_the_refusal_says_what_was_wrong(results, says, capsys):
    assert closed_run(FakeDocker(check=results)) == 2
    assert says in capsys.readouterr().err


def test_a_connected_container_is_reachable_by_name_and_said_to_be(capsys):
    docker = FakeDocker()
    closed_run(docker, "--connect", "model-relay")
    assert "--add-host=model-relay:172.30.0.2" in docker.agent_command
    assert "also within reach, because you connected it: model-relay" in capsys.readouterr().err
    assert len(docker.made("network", "disconnect")) == 2


def test_the_workspace_is_the_only_folder_mounted(tmp_path):
    docker = FakeDocker()
    closed_run(docker, "--workspace", str(tmp_path))
    agent = docker.agent_command
    assert agent[agent.index("--volume") + 1] == f"{tmp_path.resolve()}:/workspace"
    assert agent.count("--volume") == 1


@pytest.mark.parametrize("folder", ["/", "~", "~/.."])
def test_the_home_folder_or_one_that_holds_it_is_not_a_workspace(folder, capsys):
    docker = FakeDocker()
    assert closed_run(docker, "--workspace", folder) == 2
    assert not docker.made("run")
    assert "one project folder" in capsys.readouterr().err


@pytest.mark.parametrize("user", [None, "image", "1234:1234"])
def test_the_agent_has_a_home_it_can_write_to_whoever_it_runs_as(user):
    docker = FakeDocker()
    closed_run(docker, *(["--user", user] if user else []))
    agent = docker.agent_command
    assert "HOME=/home/agent" in agent and "/home/agent:rw,exec,mode=1777" in agent
    assert ("--user" in agent) == (user != "image" and (user is not None or os.name != "nt"))


def test_check_only_starts_no_agent():
    docker = FakeDocker()
    assert closed_run(docker, "--check-only") == 0
    assert len(docker.made("run")) == 1
    assert docker.made("network", "rm")


def test_run_cannot_set_siftdogs_own_variables():
    assert closed_run(FakeDocker(), "-e", "SIFTDOG_URL=http://elsewhere") == 2


def test_the_siftdog_command_has_run(monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "closed_run", seen.append)
    cli.main(["run", "--image", "my-agent", "--", "sh"])
    assert seen == [["--image", "my-agent", "--", "sh"]]


def test_the_check_is_sent_whole_and_needs_nothing_but_python():
    """It runs in Siftdog's image, which may be an older release than this command."""
    source = run.check_source()
    tree = ast.parse(source)
    imported = {
        (node.module if isinstance(node, ast.ImportFrom) else alias.name).split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in node.names
    }
    assert imported <= sys.stdlib_module_names


@pytest.mark.parametrize(
    ("key_status", "extract_status", "accepted", "asked"),
    [
        (200, None, True, ["GET /key"]),
        (401, None, False, ["GET /key"]),
        # Siftdog 0.14.0 and older: no /key, so a request for no pages says it.
        (404, 400, True, ["GET /key", "POST /extract"]),
        (404, 401, False, ["GET /key", "POST /extract"]),
        (404, 422, False, ["GET /key", "POST /extract"]),  # says nothing about the key
    ],
)
def test_the_check_tells_an_accepted_key_from_a_refused_one(
    key_status, extract_status, accepted, asked, monkeypatch
):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread

    from siftdog import run_check

    seen, bodies = [], []

    class Handler(BaseHTTPRequestHandler):
        def answer(self, status):
            seen.append(f"{self.command} {self.path}")
            assert self.headers["Authorization"] == "Bearer a-key"
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            self.answer(key_status)

        def do_POST(self):
            bodies.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.answer(extract_status)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(run_check.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(run_check.time, "monotonic", iter(range(0, 1000, 4)).__next__)
    try:
        found = run_check.siftdog_key(f"http://127.0.0.1:{server.server_port}", "a-key")
    finally:
        server.shutdown()
    assert bool(found) is accepted
    assert seen[: len(asked)] == asked
    assert all(body == {"urls": []} for body in bodies)  # valid: Siftdog gets as far as the key


# With real containers.

SIFTDOG = os.environ.get("SIFTDOG_RUN_TESTS", "")
ISOLATIONS = os.environ.get("SIFTDOG_RUN_ISOLATIONS", "docker").split(",")
real = pytest.mark.skipif(not SIFTDOG, reason="needs Docker: set SIFTDOG_RUN_TESTS=<container>")
AGENT = "python:3.12-slim"
TRIES = """
import os, socket, urllib.request
def reached(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True
    except ConnectionRefusedError:
        return True
    except OSError:
        return False
print("outside", reached("1.1.1.1", 443), reached("example.com", 80))
print("siftdog", urllib.request.urlopen(os.environ["SIFTDOG_URL"] + "/health", timeout=5).status)
print("kernel", os.uname().release)
raise SystemExit(7)
"""


def siftdog_run(*argv: str, weaker: str = "", key: str = "") -> subprocess.CompletedProcess:
    """`siftdog run` in a process of its own; with `weaker`, on a network made that way."""
    program = "import sys; from siftdog import run\n"
    if weaker:
        program += (
            "def weak(docker, r):\n"
            "    r.network = f'siftdog-run-{r.id}'\n"
            f"    docker('network', 'create', *{weaker.split()!r}, r.network)\n"
            "run.make_network = weak\n"
        )
    program += "run.main(sys.argv[1:])"
    return subprocess.run(
        [sys.executable, "-c", program, "--siftdog", SIFTDOG, "--image", AGENT, *argv],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=180,
        env={**os.environ, "SIFTDOG_KEY": key} if key else None,
    )


def left_behind() -> str:
    docker = run.Docker()
    return (
        docker("network", "ls", "--filter", "name=siftdog-run-", "--format", "{{.Name}}").stdout
        + docker("ps", "--all", "--filter", "name=siftdog-run-", "--format", "{{.Names}}").stdout
        + "".join(
            line
            for line in docker("exec", SIFTDOG, "siftdog", "keys", "list").stdout.splitlines()
            if line.startswith("run-")
        )
    )


@real
@pytest.mark.parametrize("isolation", ISOLATIONS)
def test_real_agent_reaches_siftdog_and_nothing_else(isolation):
    done = siftdog_run("--isolation", isolation, "--", "python", "-c", TRIES)
    assert done.returncode == 7, done.stderr
    out = done.stdout.splitlines()
    assert out[:2] == ["outside False False", "siftdog 200"], done.stdout + done.stderr
    assert ("gvisor" in out[2]) == (isolation == "gvisor")
    assert "WRONG" not in done.stderr
    assert not left_behind()


@real
@pytest.mark.parametrize("isolation", ISOLATIONS)
@pytest.mark.parametrize(
    ("weaker", "ways"),
    [("--internal", ["host"]), ("", ["address", "dns", "host"])],
    ids=["internal-only", "open"],
)
def test_real_check_finds_the_ways_out_of_a_weaker_network(isolation, weaker, ways):
    """What stands between a slip in `make_network` and an agent with a way out."""
    done = siftdog_run("--isolation", isolation, "--", "echo", "STARTED", weaker=weaker or "--")
    assert done.returncode == 2, done.stderr
    assert "STARTED" not in done.stdout
    for way in ways:
        assert f"WRONG {run.WAYS_OUT[way]}: reached" in done.stderr
    assert not left_behind()


@real
def test_real_workspace_is_writable_and_the_image_is_not(tmp_path: Path):
    (tmp_path / "in.txt").write_text("from you")
    script = "cat in.txt > out.txt && ! touch /usr/made-by-agent 2>/dev/null && touch ~/home-ok"
    done = siftdog_run("--workspace", str(tmp_path), "--", "sh", "-c", script)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out.txt").read_text() == "from you"


@real
def test_real_key_that_siftdog_does_not_know_stops_the_run():
    done = siftdog_run("--", "echo", "STARTED", key="siftdog_not_a_key_of_this_server")
    assert done.returncode == 2, done.stderr
    assert "STARTED" not in done.stdout
    assert "WRONG Siftdog takes this run's key: no" in done.stderr
    assert "refused the key in SIFTDOG_KEY" in done.stderr
    assert not left_behind()


@real
def test_real_agent_variables_arrive_and_the_run_survives_a_path_of_its_own():
    done = siftdog_run(
        "-e", "PATH=/usr/local/bin:/usr/bin:/bin:/agent-only", "-e", "NOTE=a b=c #d",
        "--", "sh", "-c", 'echo "$PATH|$NOTE"',
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "/usr/local/bin:/usr/bin:/bin:/agent-only|a b=c #d"
