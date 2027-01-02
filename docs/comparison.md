# How Siftdog compares

Siftdog isn't a search index. Hosted search APIs such as Tavily, Exa, Parallel and Brave run
their own indexes and serve them from their servers; Siftdog runs on yours and can use any of
them as its search backend, or SearXNG with no key. What it adds is the part you control: which
agent may reach what, a record of what each one fetched, and page text with hidden content
removed.

Other self-hosted tools that fetch pages for agents:

| | Siftdog | [Firecrawl](https://github.com/firecrawl/firecrawl) | [crw](https://github.com/fastcrw/crw) |
|---|---|---|---|
| License | Apache 2.0 | AGPL-3.0 | AGPL-3.0 |
| Search source | SearXNG, or your Brave, Exa, Mojeek, Parallel or Tavily key | SearXNG if configured, else DuckDuckGo | SearXNG (bundled) |
| Tavily-compatible API | Yes | No (own API) | No (Firecrawl-compatible) |
| JavaScript rendering | Yes, for pages that need it (Chromium, which can't reach the network itself) | Yes | Yes (Lightpanda, Chrome fallback) |
| MCP server | Yes (HTTP and stdio) | Yes | Yes |

Measured results: [Siftdog vs Tavily search benchmark](https://siftdog.com/benchmark/)
(reproducible with [`bench/`](../bench/)).

**When to pick something else:** if you need a scraping platform with more features, such as
screenshots, clicking through pages or structured extraction, look at Firecrawl or crw. Siftdog is for teams that want their agents' web search
and fetch under their own rules and logs, without being tied to one search provider. If you'd rather
not run a server, use our hosted version, [Siftdog Cloud](https://siftdog.com/pricing/).

## Where else you could put these controls

The rules and the record have to live where the agent can't change them. The usual places, and
where each one stops:

- **A model provider's web tools** (Anthropic web fetch, OpenAI web search): you pass allowed
  domains with each request, and they cover that provider's tool only. The fetch runs on the
  provider's side; Anthropic's web fetch isn't HIPAA-eligible.
- **A hosted search API's filters** (such as Tavily's `include_domains`): the agent sends them
  with each request, so they hold only if every agent sends them every time.
- **Hosted governance** (Nimble Web Governance, launched December 2026): per-key rules on the
  vendor's side that no team can widen, on Enterprise plans. Its audit log records rule changes.
- **An AI gateway** (LiteLLM's `/search`): routes searches across many providers and limits
  which search tools each key or team may call; domain filters are set per request.
- **An egress proxy** (Anthropic's sandbox-runtime, iron-proxy, Permit): allows or blocks hosts
  for each workload. Without TLS interception it matches HTTPS by domain, so it sees hostnames,
  not the text a model reads. Some, such as Pipelock, also scan the traffic they mediate for
  exfiltration and prompt injection.

Siftdog is the agent's web tool itself, run on your servers: it checks each key's rules on every
result, redirect and crawled link, and records what each agent searched, opened, was refused and
was given. It works alongside an egress proxy, which then needs to allow only Siftdog: see
[Make it the only door](only-door.md).

