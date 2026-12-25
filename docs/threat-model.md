# Threat model

What Siftdog protects, against whom, and where that ends. Written for whoever has to decide
whether an agent may use the web through it.

## The setup it is made for

```
agent (sandbox, no other way out)  →  Siftdog (your server)  →  search provider, public websites
                                              ↓
                                     audit log, signed
```

The agent may be a model that reads untrusted pages and has secrets within reach. Siftdog
assumes the agent can be talked into anything by a page it reads. The controls are therefore on
the server, where the agent can't change them.

If the agent has another way to the internet, everything below still holds for requests made
through Siftdog, and says nothing about the rest. [sandboxes.md](sandboxes.md) shows how to close
the other ways.

## Who might attack, and what they can do

| Attacker | Can | Can't (the assumption) |
|---|---|---|
| A website | Choose its page's content, redirects and DNS answers | Reach Siftdog's API, or your network |
| An agent under a page's influence | Send any request its key allows, as often as its limits allow | Read Siftdog's files, or other agents' keys |
| Someone who has an agent's key | Do what that agent can do | Change the policy or the log |
| Someone who can edit the log, not the signing key | Edit, delete or reorder records | Sign new ones |

Siftdog trusts whoever runs its server, the search provider you choose with your queries, and its
dependencies.

## What it stops, and how

| Threat | Control | Where it ends |
|---|---|---|
| A page makes the agent open a site it shouldn't | Each key's domain rules, checked on the URL, every redirect, every crawled link and every search result | An agent with no allowed domains set may open any public site |
| A page makes the agent reach your internal network or a cloud metadata address | Only `http(s)` to public addresses; checked again when connecting, against the address used, so DNS can't change in between | Off with `ALLOW_PRIVATE_NETWORKS=true`. Internal services on public addresses aren't recognised: block their domains |
| A page makes the agent send a credential out in a URL or a search | [Leak checks](../README.md#leak-checks) on queries, domains and URLs before anything is sent, DNS lookups included | Known credential formats and common encodings only. Not personal data, encrypted or split-up secrets |
| A page hides instructions from human readers | [Hidden-content cleaning](../README.md#hidden-content-cleaning), measured in [`evals/`](../evals/README.md) | Text hidden by a stylesheet in a file of its own, in a nearly empty page's structured data, or by scripts on a page read from its HTML |
| A page's scripts try to reach your network, or send data out, while it is [rendered](../README.md#javascript-rendering) | Siftdog fetches every file the browser asks for, `GET` only, with the checks above; the browser runs with no DNS and no way out of its own, in a container that reaches only the API | A page can still make Siftdog fetch public files the key's domain rules allow. With `ALLOW_PRIVATE_NETWORKS=true`, pages on your own network, and the scripts they load, can read private addresses; public pages can't |
| A page passes its text off as another site's, or as Siftdog's | MCP tools put each page's text between marks with a code made for that answer, and say where an address redirected; REST returns JSON | The model has to heed the marks |
| A page gives instructions in plain sight | Open orders to AI agents ("ignore all previous instructions") are replaced by a note and counted in the audit record | **Not stopped in general.** Any other wording gets through, so the model has to treat page text as data, and its other tools have to be limited |
| An agent floods a site, or runs up search costs | Rate limits per key by minute and day, crawl caps, time and size limits per page | Limits are per server process, not shared between replicas |
| A page built to take forever to read | Pages are turned into text in separate processes, stopped after `EXTRACT_TIMEOUT` seconds or 2 GB of memory (Linux); one agent gets at most half of them, and a request is cut short after 3 slow pages | It is a limit, not a sandbox: those processes run as the server's user |
| A stolen key | Keys are stored as SHA-256 only, can expire, be rotated, and be revoked within a second | Until it's revoked, the key works |
| Someone edits the record of what an agent did | [Signed, linked records](../README.md#signed-records) | Whoever has the signing key can write a new log: send copies elsewhere. Records from before signing was on can't be checked |
| A web page in a user's browser calls a local `/mcp` | Host allowlist (`421`) and Origin check (`403`) | |

## What it doesn't do

- **It can't make page text trustworthy.** An agent that obeys what it reads can still be misled
  within the sites it's allowed to open.
- **It doesn't see what the agent does elsewhere**: files, shell commands, email, other MCP
  servers, calls to the model's API. That API can open web addresses for the agent: see
  [sandboxes.md](sandboxes.md).
- **It doesn't judge the sites themselves.** There's no malware scan and no reputation list.
- **Opening a URL is itself a message.** A site learns that the page was requested, when, and which
  one. An agent that picks between links an attacker prepared can pass on a little information with
  each choice. Only an allowlist of domains closes that.
- **Search queries go to your search provider**, under its privacy terms. SearXNG passes them on to
  public search engines.

## Choosing settings

- For an agent that handles secrets or customer data, set `allowed_domains`. Everything else here
  reduces risk on the open web; an allowlist takes most of it away.
- Keep `leak_checks = "block"` and look at what was blocked: a secret in a request means the agent
  could read it and something talked it into sending it.
- Watch the audit log for `leaks`, `outcome: "refused"` and `suspicious_phrases`.
- Ship the log to a place the agent's operators can't edit.

Something missing or wrong here? See [SECURITY.md](../SECURITY.md).
