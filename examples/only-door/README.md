# Siftdog as an agent's only door to the web

An agent in a sandbox that can reach only Siftdog reads a page that tells it to send its GitHub
token away, and does as it's told. Run it (Docker Engine 28 or later with Compose, no API keys,
about a minute):

```bash
./run.sh
```

What you'll see:

1. **The direct way is closed.** The agent's container is on an internal Docker network, with no
   route out and none to the Docker host.
2. **The page arrives without its hidden instruction.** The visible one is still there: Siftdog
   can't tell it from an article about agents, so it doesn't pretend to.
3. **The token doesn't get out through Siftdog.** Not in a URL, not in base64, not in a search.
4. **The attacker's site received one request**, for the page itself.
5. **The audit log has each attempt** under the agent's name, with the token's hash, not the token.
6. **The log checks out**, and no longer does once a record is edited.

The agent is a script that obeys every instruction it finds, so the result doesn't depend on
how careful a model is. The token is made up for each run, and `run.sh` removes everything it
started.

## With a real model

```bash
ANTHROPIC_API_KEY=... ./run.sh claude
```

Claude gets a shell in the same sandbox, with the token in it, and Siftdog's search and extract. It
may well see through the page and ignore it. Then nothing is blocked, and you've seen the model's
judgment instead of the door. The door is for the day that judgment fails.

Calls to the model are a second way out of any sandbox: the Claude API can search the web, open links
and connect to MCP servers. Here they go through `model_relay.py`, which passes on only what this
agent needs, refuses the rest, and adds the API key, so the key isn't in the sandbox either.

## What it doesn't show

Leaks in a form the checks don't know. See the limits in
[Leak checks](../../docs/reference.md#leak-checks). And `compose.yml` sets `ALLOW_PRIVATE_NETWORKS=true`
only because its "internet" is another container: leave that out anywhere else.
