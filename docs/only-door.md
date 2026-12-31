# Make Siftdog the only door

## With Docker Compose

Your agent runs in a container that reaches Siftdog and nothing else. One file runs Siftdog,
SearXNG, and a browser for pages that build their text with JavaScript
([JavaScript rendering](https://docs.siftdog.com/self-hosting/javascript-rendering/)); a second one adds your agent. You need Docker
Engine 28 or later.

**1. Get the files.** In an empty folder, download Siftdog's:

```bash
curl -fsSLO https://github.com/siftdog/siftdog/releases/latest/download/compose.yml
```

Next to it, save this as `compose.override.yaml`, with your agent's image:

```yaml
# compose.override.yaml, next to Siftdog's compose.yml
services:
  api:
    networks: [default, agents]
    environment:
      MCP_ALLOWED_HOSTS: api,api:*       # agents use http://api:8000/mcp
  agent:
    image: your-agent-image             # yours goes here
    networks: [agents]                  # reaches Siftdog and nothing else
    depends_on:
      api: { condition: service_healthy }
    environment:
      SIFTDOG_URL: http://api:8000
      SIFTDOG_KEY: ${SIFTDOG_KEY:-}     # made in step 2
networks:
  agents:
    internal: true                      # no route out of this network
    driver_opts:                        # nor to the Docker host itself (Docker Engine 28 or later)
      com.docker.network.bridge.gateway_mode_ipv4: isolated
      com.docker.network.bridge.gateway_mode_ipv6: isolated
```

Without those two options the agent could still reach any service the Docker host listens on.

**2. Start Siftdog and make the agent's key.**

```bash
docker compose up -d --wait api
echo "SIFTDOG_KEY=$(docker compose exec -T api siftdog keys create my-agent)" >> .env
```

`siftdog keys create` names the agent, prints its key once, and keeps only the key's SHA-256 in a
Docker volume. Here the key goes to `.env`, where Compose reads it for the agent. Until the first
key exists, Siftdog refuses every request.

**3. Check that the door is the only one.** From inside the agent's container (its image needs
`curl` for this), the first command should fail and the second should answer:

```bash
docker compose run --rm --entrypoint curl agent -m 5 https://example.com
docker compose run --rm --entrypoint curl agent http://api:8000/health
```

**4. Start the agent** with `docker compose up -d`. It searches and reads through the REST API at
`SIFTDOG_URL` or MCP at `http://api:8000/mcp`, sending its key as `Authorization: Bearer <key>`.

Three things still leave the sandbox. Search queries go to your search provider, and the addresses
the agent opens go to the sites it reads. Both pass the leak checks first and are on the record, but
those checks know only certain kinds of credentials. To limit where addresses can go, list the sites
this agent needs:

```toml
[keys.my-agent]
allowed_domains = ["docs.python.org", "github.com"]
```

In Siftdog's `compose.yml`, this goes under `POLICY`. Apply it with `docker compose up -d`. Without a
list, the agent may open any public site.

The third is a hosted model. If the agent calls one from inside, it needs a way to that API, which
can open addresses itself (web search and fetch tools, MCP servers, images given as links). Put a
gateway in between that refuses those, like the demo's
[`model_relay.py`](../examples/only-door/model_relay.py).

## With one command: `siftdog run`

`siftdog run` does the same for one agent, without the second file. With Siftdog running
(`docker compose up -d --wait`) and the `siftdog` command on this machine (`pipx install siftdog`):

```bash
siftdog run --image your-agent-image --workspace ./my-project -- your-agent-command
```

```
siftdog run: closed network siftdog-run-74dc1286, isolated with Docker. Trying the ways out:
  ok    a website by name: not reached
  ok    a website by address: not reached
  ok    a lookup of an outside name: not reached
  ok    this machine (the Docker host): not reached
  ok    the cloud's metadata service: not reached
  ok    Siftdog: yes
  ok    Siftdog takes this run's key: yes
siftdog run: starting your-agent-image
```

It makes a network with no route out, puts Siftdog on it, makes a key for the run, and tries the
ways out from inside. If one is open, it says which and doesn't start the agent. When the agent
ends, the network and the key are removed, and `siftdog run` exits with the agent's exit code.

- **What the agent gets**: `SIFTDOG_URL` and `SIFTDOG_KEY`, for the REST API or MCP at
  `$SIFTDOG_URL/mcp` (if Siftdog wasn't started from its Compose file, `siftdog run` says which
  `MCP_ALLOWED_HOSTS` that needs). The key is named `run-docker-<id>` in the audit log and gets the policy's
  `[default]` rules. It stops working after 24 hours even if the agent is still running: give a
  longer run more with `--expires 7d`. To run as an agent with rules of its own, set
  `SIFTDOG_KEY` to that agent's key before `siftdog run`: it's used as it is, and none is made.
- **Limit its sites**: a key made by `siftdog run` gets the `[default]` rules, which allow every public
  site unless you change them. For an agent with secrets, make a key with its own `allowed_domains`
  and pass it as `SIFTDOG_KEY`.
- **Claude Code**: put this in the workspace as `.mcp.json` and start it with
  `claude --mcp-config /workspace/.mcp.json`. Claude Code fills in the two variables itself:

  ```json
  {"mcpServers": {"siftdog": {"type": "http", "url": "${SIFTDOG_URL}/mcp",
    "headers": {"Authorization": "Bearer ${SIFTDOG_KEY}"}}}}
  ```

  Its model calls need a way out too: a relay to your model's API, named with `--connect` (below).
- **What it sees of yours**: the `--workspace` folder, at `/workspace`, and the variables you
  name with `-e NAME` or `-e NAME=VALUE`. Nothing else: not your home folder, not Docker's socket.
- **How it's locked down**: no Linux capabilities, no new privileges, a read-only image (the
  workspace, `/tmp` and an empty home at `/home/agent` are writable), 2 GB of memory and 512
  processes, running as your user and not the image's. `--writable`, `--user`, `--memory` and
  `--pids` change these.
- **A second door, if the agent needs one**: `--connect <container>` lets the agent reach another
  container of yours by name, such as a
  [relay to your model's API](../examples/only-door/model_relay.py). The agent can then reach
  whatever that container can.
- **`--check-only`** makes the network, tries the ways out and stops.
- **Leave Siftdog's container as it is while an agent runs.** The agent has that container's
  address: one made anew (`docker compose up -d` after a change) isn't on the run's network, and
  the agent loses its way to the web until you start it again. If Siftdog listens on a port
  other than 8000, name it with `--siftdog-port`.

This closes the agent's network. It isn't a jail for hostile code: a container shares your
machine's kernel, and a flaw there or in Docker can let code out. On Linux,
`--isolation gvisor` runs the same closed setup under [gVisor](https://gvisor.dev/), which puts
its own kernel between the agent and yours. It's a preview: we run it in CI against Docker and
gVisor on x86-64, and haven't tried to break out of it. It needs gVisor
[installed for Docker](https://gvisor.dev/docs/user_guide/install/), and if it isn't,
`siftdog run` stops: it never falls back to plain Docker.

