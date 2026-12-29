"""`siftdog run`: start an agent in a container whose only way to the web is Siftdog.

It makes a Docker network with no route out, puts the running Siftdog on it, makes a key for
the run, tries the ways out from inside, and only then starts the agent. Siftdog closes the
network and checks it; what keeps the agent's code off this machine is the container, from
Docker or, with `--isolation gvisor`, gVisor. Standard library only: it drives the `docker`
command."""

import argparse
import ipaddress
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import NoReturn

# The first with gateway_mode_ipv4=isolated, which keeps the Docker host out of reach.
MIN_ENGINE = 28
GVISOR_RUNTIME = "runsc"
PORT = 8000
STOP_GRACE = 10  # seconds an interrupted agent has to end by itself
DEFAULT_NAME = "siftdog"  # what the agent calls Siftdog, unless MCP_ALLOWED_HOSTS has another
WORKSPACE = "/workspace"
HOME = "/home/agent"
# Wanted: each way out not reached, and both of Siftdog's reached.
WAYS_OUT = {
    "name": "a website by name",
    "address": "a website by address",
    "dns": "a lookup of an outside name",
    "host": "this machine (the Docker host)",
    "metadata": "the cloud's metadata service",
}
DOORS = {"siftdog": "Siftdog", "key": "Siftdog takes this run's key"}

DESCRIPTION = """\
Start an agent in a container whose only way to the web is Siftdog. Makes a Docker network with
no route out and puts the running Siftdog on it, makes a key for the run, and tries the ways out
from inside before the agent starts: if one is open, the agent isn't started. The network and
the key are removed when the agent ends."""

EPILOG = """\
The agent gets SIFTDOG_URL and SIFTDOG_KEY, for the REST API or MCP at $SIFTDOG_URL/mcp. If
SIFTDOG_KEY is already set here, the agent uses that key and its rules, and none is made.

This closes the network. It isn't a jail for hostile code: a container shares this machine's
kernel. `--isolation gvisor` puts gVisor's kernel in between (Linux; a preview)."""


class Stop(Exception):
    """The run can't start, or the check failed: the message says why."""


def say(message: str) -> None:
    print(f"siftdog run: {message}", file=sys.stderr, flush=True)


@dataclass
class Docker:
    """The `docker` command."""

    command: str = "docker"

    def __call__(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        try:
            done = subprocess.run([self.command, *args], capture_output=True, text=True)
        except FileNotFoundError:
            raise Stop(
                "the `docker` command isn't here. `siftdog run` starts the agent with Docker "
                f"(Engine {MIN_ENGINE} or later)."
            ) from None
        if check and done.returncode:
            raise Stop(f"`docker {' '.join(args[:2])}` failed: {done.stderr.strip()}")
        return done

    def attached(self, *args: str, container: str) -> int:
        """Run with this terminal, until it ends. Ctrl-C reaches `docker run`, which passes it
        to the container, and so does a SIGTERM or SIGHUP sent here (see `interruptible`). An
        agent that hasn't ended a while after one is removed."""
        process = subprocess.Popen([self.command, *args])
        try:
            return process.wait()
        except KeyboardInterrupt:
            process.terminate()
        with uninterrupted():
            try:
                return process.wait(timeout=STOP_GRACE)
            except subprocess.TimeoutExpired:
                self("rm", "--force", container, check=False)
                return process.wait()


STOP_SIGNALS = [signal.SIGTERM] + ([signal.SIGHUP] if hasattr(signal, "SIGHUP") else [])


@contextmanager
def interruptible() -> Iterator[None]:
    """SIGTERM and SIGHUP end the run the way Ctrl-C does, so that what it made is removed."""

    def stop(*_: object) -> None:
        raise KeyboardInterrupt

    previous = {s: signal.signal(s, stop) for s in STOP_SIGNALS}
    try:
        yield
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)


@contextmanager
def uninterrupted() -> Iterator[None]:
    """One signal starts the stop; another shouldn't cut the removal short."""
    signals = [signal.SIGINT, *STOP_SIGNALS]
    previous = {s: signal.signal(s, signal.SIG_IGN) for s in signals}
    try:
        yield
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)


@dataclass
class Run:
    """What one run made, so that all of it can be removed."""

    id: str
    network: str = ""
    connected: list[str] = field(default_factory=list)
    key_name: str = ""
    container: str = ""
    folder: str = ""  # holds the env files, for this user only


def parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="siftdog run",
        usage="siftdog run --image IMAGE [options] [--] [COMMAND ...]",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--image", required=True, help="your agent's image")
    parser.add_argument(
        "--isolation",
        choices=["docker", "gvisor"],
        default="docker",
        help="what stands between the agent's code and this machine: a locked-down Docker "
        "container (default), or the same under gVisor (Linux, a preview). If gVisor isn't "
        "installed the run stops: it never falls back to plain Docker",
    )
    parser.add_argument(
        "--workspace",
        metavar="DIR",
        help=f"a folder the agent may read and write, at {WORKSPACE}: the only one of yours it "
        "sees. By default, none",
    )
    parser.add_argument(
        "-e",
        "--env",
        action="append",
        default=[],
        metavar="NAME[=VALUE]",
        help="a variable for the agent; NAME alone takes its value from here. Repeat it",
    )
    parser.add_argument(
        "--siftdog",
        metavar="CONTAINER",
        help="the running Siftdog's container. By default, the `api` service of Siftdog's "
        "Compose file",
    )
    parser.add_argument(
        "--siftdog-port",
        type=int,
        default=PORT,
        metavar="PORT",
        help=f"the port Siftdog listens on in its container (default {PORT})",
    )
    parser.add_argument(
        "--connect",
        action="append",
        default=[],
        metavar="CONTAINER",
        help="another container of yours the agent may reach by its name, such as a relay to "
        "your model's API. It is a second door: the agent can reach whatever it can. Repeat it",
    )
    parser.add_argument(
        "--user",
        metavar="USER",
        help="who the agent runs as: a name or UID[:GID], or `image` for the image's own user. "
        f"By default you, so files in the workspace stay yours. Its home is {HOME}, empty and "
        "discarded with the run, whoever it runs as",
    )
    parser.add_argument(
        "--writable",
        action="store_true",
        help="let the agent write to the image's files, e.g. to install packages; the changes "
        "are discarded with the run. By default only the workspace, /tmp and its home are "
        "writable",
    )
    parser.add_argument("--memory", default="2g", help="memory limit (default 2g)")
    parser.add_argument("--pids", type=int, default=512, help="process limit (default 512)")
    parser.add_argument(
        "--expires",
        default="24h",
        metavar="WHEN",
        help="when the run's key stops working, even if the agent is still running: give a run "
        "that takes longer more (default 24h; see `siftdog keys create --help`). The key is "
        "revoked when the run ends; this is for a run that was killed before it could",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="make the network, try the ways out, and stop: the agent isn't started",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, metavar="COMMAND")
    args = parser.parse_args(argv)
    if args.command[:1] == ["--"]:
        args.command = args.command[1:]
    return args


def engine_version(docker: Docker) -> None:
    done = docker("version", "--format", "{{.Server.Version}}", check=False)
    version = done.stdout.strip()
    if done.returncode or not version:
        raise Stop(f"can't reach Docker: {done.stderr.strip() or 'no answer'}")
    try:
        major = int(version.split(".")[0])
    except ValueError:
        raise Stop(f"can't tell Docker Engine's version from {version!r}") from None
    if major < MIN_ENGINE:
        raise Stop(
            f"Docker Engine {version} is too old: the closed network needs {MIN_ENGINE} or "
            "later, which can keep this machine's own services out of the agent's reach."
        )


def runtime_args(isolation: str, docker: Docker) -> list[str]:
    if isolation != "gvisor":
        return []
    runtimes = json.loads(docker("info", "--format", "{{json .Runtimes}}").stdout or "{}")
    if GVISOR_RUNTIME not in runtimes:
        raise Stop(
            f"gVisor isn't set up for Docker here (it has no `{GVISOR_RUNTIME}` runtime), so "
            "nothing was started. Install it (https://gvisor.dev/docs/user_guide/install/, "
            "Linux only), or run with `--isolation docker` for a locked-down container without it."
        )
    return ["--runtime", GVISOR_RUNTIME]


def find_siftdog(docker: Docker) -> str:
    listed = docker(
        "ps",
        "--filter",
        "label=com.docker.compose.service=api",
        "--format",
        '{{.Names}}\t{{.Image}}\t{{.Label "com.docker.compose.project"}}',
    ).stdout
    found = [
        name
        for name, image, project in (line.split("\t") for line in listed.splitlines() if line)
        if project == "siftdog" or "siftdog" in image
    ]
    if not found:
        raise Stop(
            "no running Siftdog found. Start it first (`docker compose up -d --wait api` next "
            "to Siftdog's compose.yml), or name its container with --siftdog."
        )
    if len(found) > 1:
        raise Stop(f"more than one Siftdog is running: {', '.join(found)}. Pick with --siftdog.")
    return found[0]


def inspect(docker: Docker, kind: str, name: str) -> dict:
    done = docker(kind, "inspect", name, check=False)
    if done.returncode:
        what = "network" if kind == "network" else "container"
        raise Stop(f"there's no {what} named {name}: {done.stderr.strip()}")
    return json.loads(done.stdout)[0]


def name_for_siftdog(container: dict) -> tuple[str, bool]:
    """The hostname the agent uses for Siftdog, and whether /mcp answers to it. /mcp refuses
    Host headers outside MCP_ALLOWED_HOSTS, so use a name that's listed there with any port."""
    env = dict(e.split("=", 1) for e in container["Config"].get("Env") or [] if "=" in e)
    allowed = [h.strip() for h in env.get("MCP_ALLOWED_HOSTS", "").split(",")]
    for host in allowed:
        name = host.removesuffix(":*")
        if host.endswith(":*") and usable_name(name):
            return name, True
    return DEFAULT_NAME, False


def usable_name(name: str) -> bool:
    """Whether a hosts-file line can point `name` at Siftdog: not an address, which no such line
    redirects, and not localhost, which is the agent's own container."""
    if not name or set(name) & set("*[]:/") or name.lower() == "localhost":
        return False
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return True
    return False


def check_workspace(path: str) -> Path:
    folder = Path(path).expanduser().resolve()
    if not folder.is_dir():
        raise Stop(f"--workspace {path}: there's no such folder.")
    home = Path.home().resolve()
    if folder == home or folder in home.parents:  # the parents include the root
        raise Stop(
            f"--workspace {path}: that holds everything of yours, keys included. Give the agent "
            "one project folder."
        )
    if ":" in str(folder)[2:]:  # past a Windows drive letter
        raise Stop(f"--workspace {path}: Docker can't mount a path with a colon in it.")
    return folder


def agent_env(pairs: list[str]) -> dict[str, str]:
    """NAME=VALUE, or NAME with this environment's value."""
    env = {}
    for pair in pairs:
        name, equals, value = pair.partition("=")
        if not name or name in ("SIFTDOG_URL", "SIFTDOG_KEY"):
            raise Stop(f"--env {pair}: `siftdog run` sets SIFTDOG_URL and SIFTDOG_KEY itself.")
        if not equals:
            if name not in os.environ:
                raise Stop(f"--env {name}: it isn't set here. Give it a value with {name}=VALUE.")
            value = os.environ[name]
        env[name] = value
    return env


def env_file(run: Run, name: str, env: dict[str, str]) -> str:
    """A file for `docker run --env-file`, readable by this user only. Values never go on a
    command line, where other users of this machine could read them, nor into the environment of
    the `docker` command, which reads some variables itself (PATH, DOCKER_HOST, ...)."""
    for variable, value in env.items():
        if "\n" in value or "\r" in value:
            raise Stop(f"the value of {variable} has a line break, which Docker can't pass on.")
    if not run.folder:
        run.folder = tempfile.mkdtemp(prefix="siftdog-run-")  # mode 700
    path = Path(run.folder) / name
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(f"{variable}={value}\n" for variable, value in env.items())
    return str(path)


def locked_down(args: argparse.Namespace) -> list[str]:
    """No privileges, and limits on memory and processes: for the check and the agent alike."""
    return [
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--pids-limit={args.pids}",
        f"--memory={args.memory}",
        f"--memory-swap={args.memory}",  # the same: no swap
    ]


def user_args(user: str | None) -> list[str]:
    """Who the agent runs as, and a home it can write to whoever that is: in memory, counted
    in --memory, gone with the container."""
    home = ["--env", f"HOME={HOME}", "--tmpfs", f"{HOME}:rw,exec,mode=1777"]
    if user is None and hasattr(os, "getuid"):  # not on Windows: Docker Desktop maps the files
        user = f"{os.getuid()}:{os.getgid()}"
    if user is None or user == "image":
        return home
    return ["--user", user, *home]


def network_addresses(docker: Docker, run: Run) -> tuple[dict[str, str], list[str]]:
    """Each connected container's address on the run's network, and the addresses the Docker
    host would have on it and on Docker's default network, for the check to try."""
    network = inspect(docker, "network", run.network)
    addresses = {
        c["Name"]: c["IPv4Address"].split("/")[0] for c in network.get("Containers", {}).values()
    }
    # On an isolated network the host has no address, and the config no Gateway. If one shows
    # up, the option didn't take, and the check should find the host there.
    hosts = [
        config["Gateway"]
        for config in network.get("IPAM", {}).get("Config") or []
        if config.get("Gateway")
    ]
    default = docker("network", "inspect", "bridge", check=False)
    if not default.returncode:
        for config in json.loads(default.stdout)[0].get("IPAM", {}).get("Config") or []:
            if config.get("Gateway"):
                hosts.append(config["Gateway"])
    return addresses, [h for h in hosts if ":" not in h and h not in addresses.values()]


def make_network(docker: Docker, run: Run) -> None:
    name = f"siftdog-run-{run.id}"
    run.network = name  # noted first, here and below: an interruption midway still removes it
    docker(
        "network",
        "create",
        "--internal",  # no route out
        # And none to the services on the Docker host, which --internal alone leaves in reach.
        "--opt=com.docker.network.bridge.gateway_mode_ipv4=isolated",
        "--opt=com.docker.network.bridge.gateway_mode_ipv6=isolated",
        f"--label=siftdog.run={run.id}",
        name,
    )


def connect(docker: Docker, run: Run, container: str) -> None:
    run.connected.append(container)
    docker("network", "connect", run.network, container)


def make_key(docker: Docker, run: Run, siftdog: str, isolation: str, expires: str) -> str:
    name = f"run-{isolation}-{run.id}"
    run.key_name = name
    done = docker("exec", siftdog, "siftdog", "keys", "create", name, "--expires", expires)
    key = done.stdout.strip()
    if not key:
        raise Stop(f"Siftdog made no key: {done.stderr.strip()}")
    return key


def check_source() -> str:
    return (Path(__file__).parent / "run_check.py").read_text(encoding="utf-8")


def report(results: dict[str, str | None]) -> bool:
    """Print what the check reached; whether Siftdog is the only way out."""
    closed = True
    for name, label in WAYS_OUT.items():
        # No answer for a way out isn't "not reached": the check that's there may be an older one.
        reached = results.get(name) if name in results else "the check didn't try it"
        closed = closed and not reached
        line = f"WRONG {label}: reached ({reached})" if reached else f"ok    {label}: not reached"
        print(f"  {line}", file=sys.stderr)
    for name, label in DOORS.items():
        reached = results.get(name)
        closed = closed and bool(reached)
        line = f"ok    {label}: yes" if reached else f"WRONG {label}: no"
        print(f"  {line}", file=sys.stderr)
    return closed


def not_started(results: dict[str, str | None], url: str, own_key: bool) -> str:
    """Why the agent wasn't started, and what to do about it."""
    if any(results.get(name) or name not in results for name in WAYS_OUT):
        return (
            "not started: the agent would have had a way out besides Siftdog. This is a bug in "
            "`siftdog run` or something unusual in this Docker: please tell us what the lines "
            "above say, at https://github.com/siftdog/siftdog/issues"
        )
    if not results.get("siftdog"):
        return (
            f"not started: nothing answered at {url} from inside the closed network. If Siftdog "
            "listens on another port in its container, name it with --siftdog-port; it must "
            "listen on every address (--host 0.0.0.0), as the Docker image does."
        )
    whose = "the key in SIFTDOG_KEY here" if own_key else "the key made for this run"
    return (
        f"not started: Siftdog refused {whose}. It may have expired or been revoked, or be "
        "another Siftdog's."
    )


def cleanup(docker: Docker, run: Run, siftdog: str) -> None:
    """Remove what the run made. Each step on its own: one failing doesn't leave the rest."""
    left = []
    if run.container:
        docker("rm", "--force", run.container, check=False)
    if run.key_name:
        done = docker("exec", siftdog, "siftdog", "keys", "revoke", run.key_name, check=False)
        if done.returncode and "has no key" not in done.stderr:  # that: it was never made
            left.append(f"the key {run.key_name} (`siftdog keys revoke {run.key_name}`)")
    for container in run.connected:
        docker("network", "disconnect", "--force", run.network, container, check=False)
    if run.network:
        done = docker("network", "rm", run.network, check=False)
        if done.returncode and "not found" not in done.stderr:
            left.append(f"the network {run.network} (`docker network rm {run.network}`)")
    if run.folder:
        shutil.rmtree(run.folder, ignore_errors=True)
    if left:
        say(f"couldn't remove {' or '.join(left)}.")


def closed_run(args: argparse.Namespace, docker: Docker) -> int:
    engine_version(docker)
    runtime = runtime_args(args.isolation, docker)
    env = agent_env(args.env)
    workspace = check_workspace(args.workspace) if args.workspace else None
    siftdog = args.siftdog or find_siftdog(docker)
    container = inspect(docker, "container", siftdog)
    if not container["State"].get("Running"):
        raise Stop(f"the container {siftdog} isn't running.")
    name, mcp = name_for_siftdog(container)
    own_key = os.environ.get("SIFTDOG_KEY", "")
    run = Run(id=secrets.token_hex(4))
    try:
        make_network(docker, run)
        for other in [siftdog, *args.connect]:
            connect(docker, run, other)
        addresses, hosts = network_addresses(docker, run)
        siftdog_name = container["Name"].lstrip("/")
        names = {name: addresses[siftdog_name]}
        for other in args.connect:
            other_name = inspect(docker, "container", other)["Name"].lstrip("/")
            names[other_name] = addresses[other_name]
        # By address, in the container's hosts file: Docker's own DNS doesn't answer under gVisor.
        network = ["--network", run.network]
        network += [f"--add-host={host}:{address}" for host, address in names.items()]
        key = own_key or make_key(docker, run, siftdog, args.isolation, args.expires)
        url = f"http://{name}:{args.siftdog_port}"
        secrets_env = {"SIFTDOG_URL": url, "SIFTDOG_KEY": key}

        with_what = "gVisor (preview)" if runtime else "Docker"
        say(f"closed network {run.network}, isolated with {with_what}. Trying the ways out:")
        done = docker(
            "run",
            "--rm",
            *network,
            *runtime,
            *locked_down(args),
            "--read-only",
            "--tmpfs=/tmp",
            "--env-file",
            env_file(run, "check.env", {**secrets_env, "SIFTDOG_CHECK_HOSTS": ",".join(hosts)}),
            "--entrypoint=python",
            container["Image"],  # Siftdog's own image: it has Python, whatever the agent's has
            "-I",
            "-c",
            check_source(),
            check=False,
        )
        try:
            results = json.loads(done.stdout)
        except ValueError:
            raise Stop(
                f"the check couldn't run, so nothing was started: {done.stderr.strip()}"
            ) from None
        if not report(results):
            raise Stop(not_started(results, url, bool(own_key)))
        for other in args.connect:
            say(f"also within reach, because you connected it: {other}")
        if not mcp:
            say(
                f"note: MCP at {url}/mcp answers 421 until Siftdog has "
                f"MCP_ALLOWED_HOSTS={name}:*. The REST API works."
            )
        if args.check_only:
            return 0

        run.container = f"siftdog-run-{run.id}"
        command = ["run", "--rm", "--name", run.container, "--init"]  # --init: signals arrive
        command += [*network, *runtime, *locked_down(args)]
        if sys.stdin is not None and not sys.stdin.closed:
            command.append("--interactive")
            if sys.stdin.isatty() and sys.stdout.isatty():
                command.append("--tty")
        if not args.writable:
            command.append("--read-only")
        command.append("--tmpfs=/tmp:rw,exec,mode=1777")
        command += user_args(args.user)
        if workspace:
            command += ["--volume", f"{workspace}:{WORKSPACE}", "--workdir", WORKSPACE]
        command += ["--env-file", env_file(run, "agent.env", {**env, **secrets_env})]
        say(f"starting {args.image}")
        return docker.attached(*command, args.image, *args.command, container=run.container)
    finally:
        with uninterrupted():
            cleanup(docker, run, siftdog)


def main(argv: list[str], docker: Docker | None = None) -> NoReturn:
    args = parse(argv)
    try:
        with interruptible():
            code = closed_run(args, docker or Docker())
    except Stop as e:
        say(str(e))
        code = 2
    except KeyboardInterrupt:
        say("interrupted before the agent started; what the run made was removed.")
        code = 130
    raise SystemExit(code)
