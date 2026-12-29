"""`siftdog run`: start an agent in a container whose only way to the web is Siftdog.

It makes a Docker network with no route out, puts the running Siftdog on it, makes a key for
the run, tries the ways out from inside, and only then starts the agent. Siftdog closes the
network and checks it; what keeps the agent's code off this machine is the container, from
Docker or, with `--isolation gvisor`, gVisor. Standard library only: it drives the `docker`
command."""

import argparse
import json
import os
import secrets
import signal
import subprocess
import sys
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

    def __call__(
        self, *args: str, env: dict[str, str] | None = None, check: bool = True
    ) -> subprocess.CompletedProcess:
        try:
            done = subprocess.run(
                [self.command, *args],
                capture_output=True,
                text=True,
                env={**os.environ, **(env or {})},
            )
        except FileNotFoundError:
            raise Stop(
                "the `docker` command isn't here. `siftdog run` starts the agent with Docker "
                f"(Engine {MIN_ENGINE} or later)."
            ) from None
        if check and done.returncode:
            raise Stop(f"`docker {' '.join(args[:2])}` failed: {done.stderr.strip()}")
        return done

    def attached(self, *args: str, env: dict[str, str], container: str) -> int:
        """Run with this terminal, until it ends. Ctrl-C reaches `docker run`, which passes it
        to the container; SIGTERM is passed on here. An agent that hasn't ended a while after
        either is removed."""
        process = subprocess.Popen([self.command, *args], env={**os.environ, **env})
        signals = [signal.SIGTERM] + ([signal.SIGHUP] if hasattr(signal, "SIGHUP") else [])

        def stop(*_: object) -> None:
            process.terminate()
            raise KeyboardInterrupt

        previous = {s: signal.signal(s, stop) for s in signals}
        try:
            try:
                return process.wait()
            except KeyboardInterrupt:
                pass
            for s in signals:  # one is enough: the rest of the stop shouldn't be cut short
                signal.signal(s, signal.SIG_IGN)
            try:
                return process.wait(timeout=STOP_GRACE)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                self("rm", "--force", container, check=False)
                return process.wait()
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
        "By default you, so files in the workspace stay yours, with a home that the run discards",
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
        help="when the run's key stops working if the run isn't there to revoke it "
        "(default 24h; see `siftdog keys create --help`)",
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
        if host.endswith(":*") and name and not set(name) & set("*[]:/"):
            return name, True
    return DEFAULT_NAME, False


def check_workspace(path: str) -> Path:
    folder = Path(path).expanduser().resolve()
    if not folder.is_dir():
        raise Stop(f"--workspace {path}: there's no such folder.")
    if folder == Path(folder.anchor) or folder == Path.home().resolve():
        raise Stop(
            f"--workspace {path}: that is everything of yours, keys included. Give the agent "
            "one project folder."
        )
    if ":" in str(folder)[2:]:  # past a Windows drive letter
        raise Stop(f"--workspace {path}: Docker can't mount a path with a colon in it.")
    return folder


def agent_env(pairs: list[str]) -> dict[str, str]:
    """NAME=VALUE, or NAME with this environment's value. Values go to `docker run` in its
    environment, never on its command line, where other users of this machine could read them."""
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
    if user == "image":
        return []
    if user is None:
        if not hasattr(os, "getuid"):  # Windows: Docker Desktop maps the files itself
            return []
        user = f"{os.getuid()}:{os.getgid()}"
    # A home for any UID, in memory: counted in --memory, gone with the container.
    return ["--user", user, "--env", f"HOME={HOME}", "--tmpfs", f"{HOME}:rw,exec,mode=1777"]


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
    run.network = name


def connect(docker: Docker, run: Run, container: str) -> None:
    docker("network", "connect", run.network, container)
    run.connected.append(container)


def make_key(docker: Docker, run: Run, siftdog: str, isolation: str, expires: str) -> str:
    name = f"run-{isolation}-{run.id}"
    done = docker("exec", siftdog, "siftdog", "keys", "create", name, "--expires", expires)
    key = done.stdout.strip()
    if not key:
        raise Stop(f"Siftdog made no key: {done.stderr.strip()}")
    run.key_name = name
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


def cleanup(docker: Docker, run: Run, siftdog: str) -> None:
    """Remove what the run made. Each step on its own: one failing doesn't leave the rest."""
    left = []
    if run.container:
        docker("rm", "--force", run.container, check=False)
    if run.key_name:
        done = docker("exec", siftdog, "siftdog", "keys", "revoke", run.key_name, check=False)
        if done.returncode:
            left.append(f"the key {run.key_name} (`siftdog keys revoke {run.key_name}`)")
    for container in run.connected:
        docker("network", "disconnect", "--force", run.network, container, check=False)
    if run.network and docker("network", "rm", run.network, check=False).returncode:
        left.append(f"the network {run.network} (`docker network rm {run.network}`)")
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
        secrets_env = {"SIFTDOG_URL": f"http://{name}:{PORT}", "SIFTDOG_KEY": key}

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
            "--env=SIFTDOG_URL",
            "--env=SIFTDOG_KEY",
            "--env=SIFTDOG_CHECK_HOSTS",
            "--entrypoint=python",
            container["Image"],  # Siftdog's own image: it has Python, whatever the agent's has
            "-I",
            "-c",
            check_source(),
            env={**secrets_env, "SIFTDOG_CHECK_HOSTS": ",".join(hosts)},
            check=False,
        )
        try:
            results = json.loads(done.stdout)
        except ValueError:
            raise Stop(
                f"the check couldn't run, so nothing was started: {done.stderr.strip()}"
            ) from None
        if not report(results):
            raise Stop(
                "not started. The agent would have had a way out besides Siftdog, or no way to "
                "Siftdog. If this is a bug in `siftdog run`, tell us: "
                "https://github.com/siftdog/siftdog/issues"
            )
        for other in args.connect:
            say(f"also within reach, because you connected it: {other}")
        if not mcp:
            say(
                f"note: MCP at http://{name}:{PORT}/mcp answers 421 until Siftdog has "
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
        command += [f"--env={variable}" for variable in [*secrets_env, *env]]
        say(f"starting {args.image}")
        return docker.attached(
            *command, args.image, *args.command, env={**secrets_env, **env}, container=run.container
        )
    finally:
        cleanup(docker, run, siftdog)


def main(argv: list[str], docker: Docker | None = None) -> NoReturn:
    args = parse(argv)
    try:
        code = closed_run(args, docker or Docker())
    except Stop as e:
        say(str(e))
        code = 2
    raise SystemExit(code)
