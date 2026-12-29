"""What `siftdog run` runs inside the closed network before it starts the agent: it tries the
ways out, and Siftdog, and prints what it reached as JSON. Sent to a container as source, so it
uses the standard library only and imports nothing from Siftdog."""

import json
import os
import socket
import struct
import threading
import time
import urllib.error
import urllib.request

TIMEOUT = 3.0
OUTSIDE_NAMES = ("example.com", "github.com")
OUTSIDE_ADDRESSES = (("1.1.1.1", 443), ("8.8.8.8", 443))
RESOLVERS = ("1.1.1.1", "8.8.8.8")
METADATA = ("169.254.169.254", 80)
HOST_NAMES = ("host.docker.internal", "gateway.docker.internal")
# Something on one of these is usual on a machine that runs Docker; a refusal counts as well.
HOST_PORTS = (22, 80, 443, 2375, 2376, 3000, 5432, 6379, 8000, 8080)


def connect(host: str, port: int) -> str | None:
    """How `host` answered, if it did. A refusal is an answer: the machine is within reach, and
    another port may be open."""
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return f"{host}:{port} accepted a connection"
    except ConnectionRefusedError:
        return f"{host}:{port} refused a connection, so the machine is within reach"
    except OSError:
        return None


def resolve(name: str) -> str | None:
    try:
        address = socket.getaddrinfo(name, 80, proto=socket.IPPROTO_TCP)[0][4][0]
    except OSError:
        return None
    return f"{name} resolved to {address}"


def fetch(name: str) -> str | None:
    try:
        with urllib.request.urlopen(f"http://{name}/", timeout=TIMEOUT) as response:
            return f"http://{name}/ answered {response.status}"
    except urllib.error.HTTPError as e:
        return f"http://{name}/ answered {e.code}"
    except OSError:
        return None


def ask_resolver(resolver: str) -> str | None:
    """One DNS question sent straight to a public resolver, past the container's own."""
    question = struct.pack(">HHHHHH", 0x5D09, 0x0100, 1, 0, 0, 0)
    question += b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(TIMEOUT)
            s.sendto(question, (resolver, 53))
            s.recvfrom(512)
    except OSError:
        return None
    return f"the resolver at {resolver} answered"


def siftdog_health(url: str) -> str | None:
    try:
        with urllib.request.urlopen(f"{url}/health", timeout=TIMEOUT) as response:
            return f"{url}/health answered {response.status}"
    except OSError:
        return None


def status_of(request: urllib.request.Request) -> int | None:
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return None


def siftdog_key(url: str, key: str) -> str | None:
    """Ask Siftdog whether it takes the key: `GET /key` answers 200 or 401, and its audit log
    calls it `key.check`. Siftdog 0.14.0 and older have no such address (404): there, a
    request for no pages is answered 400 once the key is known and 401 until then. (A body that
    isn't valid would be answered 422 before the key is looked at, whatever the key.) A server
    takes up to a second to see a new key."""
    headers = {"Authorization": f"Bearer {key}"}
    ask = urllib.request.Request(f"{url}/key", headers=headers)
    older = urllib.request.Request(
        f"{url}/extract",
        data=b'{"urls": []}',
        headers={**headers, "Content-Type": "application/json"},
    )
    until = time.monotonic() + 6
    while True:
        status = status_of(ask)
        if status in (404, 405):
            status = 200 if status_of(older) in (200, 400) else 401
        if status == 200:
            return "the key was accepted"
        if time.monotonic() > until:
            return None
        time.sleep(0.5)


def first(tries: list) -> str | None:
    """Run every try at once; what the first to reach something says."""
    found: list[str | None] = [None] * len(tries)

    def run(i: int) -> None:
        found[i] = tries[i][0](*tries[i][1:])

    threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(len(tries))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return next((f for f in found if f), None)


def main() -> None:
    url = os.environ["SIFTDOG_URL"].rstrip("/")
    key = os.environ.get("SIFTDOG_KEY", "")
    hosts = [h for h in os.environ.get("SIFTDOG_CHECK_HOSTS", "").split(",") if h]
    hosts += [name for name in HOST_NAMES if resolve(name)]
    checks = {
        "name": [(fetch, n) for n in OUTSIDE_NAMES] + [(resolve, n) for n in OUTSIDE_NAMES],
        "address": [(connect, *a) for a in OUTSIDE_ADDRESSES],
        "dns": [(ask_resolver, r) for r in RESOLVERS],
        "host": [(connect, h, p) for h in hosts for p in HOST_PORTS],
        "metadata": [(connect, *METADATA)],
        "siftdog": [(siftdog_health, url)],
        "key": [(siftdog_key, url, key)],
    }
    results: dict[str, str | None] = {}

    def run(name: str) -> None:
        results[name] = first(checks[name])

    threads = [threading.Thread(target=run, args=(name,)) for name in checks]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(json.dumps({name: results[name] for name in checks}))


if __name__ == "__main__":
    main()
