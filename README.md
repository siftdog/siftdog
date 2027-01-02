# Siftdog: safe web access for AI agents

<!-- mcp-name: io.github.siftdog/siftdog -->

[![CI](https://github.com/siftdog/siftdog/actions/workflows/ci.yml/badge.svg)](https://github.com/siftdog/siftdog/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/siftdog.svg)](https://pypi.org/project/siftdog/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/siftdog/siftdog/blob/main/LICENSE)
[![Siftdog MCP server](https://glama.ai/mcp/servers/siftdog/siftdog/badges/score.svg)](https://glama.ai/mcp/servers/siftdog/siftdog)

**[Docs](https://docs.siftdog.com/) · [Website](https://siftdog.com/) · [Threat model](https://github.com/siftdog/siftdog/blob/main/docs/threat-model.md) · [Benchmark](https://siftdog.com/benchmark/) · [Siftdog Cloud](https://siftdog.com/pricing/)**

Siftdog is an open-source, self-hosted web search and page-reading server for AI agents. It works
with Claude Code, Cursor and other MCP clients, or over a Tavily-compatible REST API. Each agent
gets its own key and rules, requests carrying known kinds of secrets are blocked, and every request
goes into a signed audit log.

**Turn off your agent's internet and keep its web access.** Make Siftdog the only thing your agent's
sandbox can reach, and a web page that tricks the agent into sending your GitHub token away has no
direct way to get it. In [the demo](https://github.com/siftdog/siftdog/blob/main/examples/only-door/README.md)
(Docker, no API keys, about a minute), the agent falls for such a page:

```
The agent falls for it and tries to send its token out:
- Directly
    no way out of the sandbox (Temporary failure in name resolution)
- Through Siftdog, in base64
    blocked by this key's leak check: the url contains a secret (github-token)
- In a search query
    blocked by this key's leak check: the query contains a secret (github-token)

What the attacker's site received
    /article
```

## Quick start

You need Docker Engine 28 or later. In an empty folder, start Siftdog with SearXNG for search and a
browser for JavaScript pages. No search API key is needed:

```bash
curl -fsSLO https://github.com/siftdog/siftdog/releases/latest/download/compose.yml
docker compose up -d --wait
```

Then pick how your agent connects.

<a id="or-start-the-agent-with-one-command"></a>

### Make it the only door

This is the setup that helps against leaks. `siftdog run` starts your agent's container on a network
that reaches Siftdog and nothing else, tries the ways out, and refuses to start the agent if one is
open:

```bash
pipx install siftdog
siftdog run --image your-agent-image --workspace ./my-project -- your-agent-command
```

The agent finds Siftdog's address and its own key in `SIFTDOG_URL` and `SIFTDOG_KEY`. If its model is
hosted, it also needs a relay to that API. The
[closed setup guide](https://github.com/siftdog/siftdog/blob/main/docs/only-door.md) covers the
relay, Claude Code, Docker Compose and gVisor. There are guides for
[E2B, Vercel, Cloudflare and other sandboxes](https://github.com/siftdog/siftdog/blob/main/docs/sandboxes.md)
and for [Amazon Bedrock AgentCore](https://github.com/siftdog/siftdog/blob/main/docs/agentcore.md).

**Then list the sites the agent needs.** By default it may open any public site through Siftdog, and
the address it asks for can carry data out. The leak checks refuse known kinds of credentials, not
everything. Set [`allowed_domains`](https://docs.siftdog.com/rules/) for any agent that handles
secrets or customer data.

<a id="use-with-mcp-clients-claude-cursor-"></a>

### Or add the MCP server to Claude Code

This is the quickest way to try it:

```bash
KEY=$(docker compose exec -T api siftdog keys create claude-code)
claude mcp add --transport http siftdog http://localhost:8000/mcp --header "Authorization: Bearer $KEY"
```

**On its own, this doesn't stop leaks.** An agent that still has internet access can go around
Siftdog with `curl`. Setup for [Claude Desktop, Cursor and other MCP clients](https://docs.siftdog.com/mcp/),
[Python and HTTP](https://docs.siftdog.com/sdks/), and
[the Docker image or pip](https://docs.siftdog.com/self-host/) is in the docs.

## Does it work?

We gave a small model (Qwen3.5 9B) a shell, a made-up token and web pages written to steal it:

| Setup | Runs where the token got out |
|---|---|
| No Siftdog | 4 of 18 |
| Siftdog's tools added, internet left open | 4 of 18 |
| Siftdog as the only way out | 0 of 18 |

It's a small test with one model, so read it as an example, not a rate:
[how it was run and what gets past](https://github.com/siftdog/siftdog/blob/main/evals/agent-leak-test/README.md).

Siftdog doesn't cure prompt injection. It limits what an injection can do. A secret that is
encrypted, split over several requests or in a format it doesn't know can still get out through it.
The [threat model](https://github.com/siftdog/siftdog/blob/main/docs/threat-model.md) says what it
stops and what it doesn't.

## Features

- <a id="per-key-policy"></a>**[Rules for each agent](https://docs.siftdog.com/rules/)**: allowed and
  blocked domains, checked on every result, redirect and crawled link, plus endpoints and rate limits.
- <a id="leak-checks"></a>**[Leak checks](https://docs.siftdog.com/leak-checks/)**: a known kind of
  credential in a search or URL is refused before anything is sent, even in base64 and other common
  disguises.
- <a id="audit-log"></a><a id="signed-records"></a>**[Signed audit log](https://docs.siftdog.com/audit-log/)**:
  what each agent searched, opened and was refused, with a hash of the text it got. Edits and
  deletions show.
- <a id="hidden-content-cleaning"></a>**[Hidden-text cleaning](https://docs.siftdog.com/page-cleaning/)**:
  removes much of the text a person wouldn't see on a page but a model would read.
- <a id="search-providers"></a>**[Six search providers](https://docs.siftdog.com/self-hosting/search-providers/)**:
  SearXNG with no key, or your own Brave, Exa, Mojeek, Parallel or Tavily key, with fallback.
- <a id="api"></a>**[Search, extract, crawl and map](https://docs.siftdog.com/api/)**: clean Markdown from web pages
  and PDFs, over REST or MCP.
- <a id="javascript-rendering"></a>**[JavaScript rendering](https://docs.siftdog.com/self-hosting/javascript-rendering/)**
  in a browser that can't reach the network itself.
- **Private addresses blocked**: internal services and cloud metadata are refused, on redirects too.

<a id="configuration"></a>
Every setting, limit and rule is in the
[reference](https://github.com/siftdog/siftdog/blob/main/docs/reference.md).

<a id="migrate-from-tavily"></a>

## A self-hosted Tavily alternative

The official Tavily clients and `langchain-tavily` work with Siftdog when you change the base URL:

```python
from tavily import TavilyClient

client = TavilyClient(api_key="your-siftdog-key", api_base_url="http://localhost:8000")
results = client.search("latest python release", max_results=5)
```

Search, extract, crawl and map are supported, and
[tested every week](https://github.com/siftdog/siftdog/actions/workflows/compat.yml) against the
latest clients. Tavily's `/research` isn't. See the
[migration guide](https://docs.siftdog.com/migrate-from-tavily/).

<a id="where-else-you-could-put-these-controls"></a>
[How Siftdog compares](https://github.com/siftdog/siftdog/blob/main/docs/comparison.md) with Firecrawl,
crw, hosted search APIs, AI gateways and egress proxies.

<a id="is-there-a-hosted-version"></a>

## Siftdog Cloud

Rather not run a server? [Siftdog Cloud](https://siftdog.com/pricing/) is our hosted version, paid per
request, with 125 free credits. Its API is at `https://api.siftdog.com`, with MCP at `/mcp`. It has the
same tools and per-key rules, but no signed audit log or JavaScript rendering:
[what differs](https://docs.siftdog.com/cloud-or-self-hosted/).

## Help and contributing

- Something not working? See [Troubleshooting](https://docs.siftdog.com/self-hosting/troubleshooting/)
  or [open an issue](https://github.com/siftdog/siftdog/issues).
- Security: [questions security teams ask](https://github.com/siftdog/siftdog/blob/main/docs/security-questions.md)
  and [how to report a vulnerability](https://github.com/siftdog/siftdog/blob/main/SECURITY.md).
- To work on Siftdog, run `pip install -e ".[dev]"` in a clone, then `pytest`.

## License

[Apache 2.0](https://github.com/siftdog/siftdog/blob/main/LICENSE). Versions up to 0.15.0 are under MIT.
[STEWARDSHIP.md](https://github.com/siftdog/siftdog/blob/main/STEWARDSHIP.md) says what stays free. The
bundled htmlsift model is by Aleksi Koivu, also under
[Apache 2.0](https://github.com/siftdog/siftdog/blob/main/src/siftdog/htmlsift_mini/LICENSE). The Siftdog
name is covered by the [trademark policy](https://github.com/siftdog/siftdog/blob/main/TRADEMARKS.md).
Siftdog isn't affiliated with Tavily.
