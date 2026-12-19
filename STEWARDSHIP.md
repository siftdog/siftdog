# Stewardship

Siftdog is open source under the [MIT License](LICENSE). This page says what will stay that way,
what may be paid, and how to ask about support.

## The promise

- **The server is MIT and will stay MIT.** Everything in this repository is MIT licensed, in
  every release, and won't be relicensed.
- **No limits.** The MIT server has no caps on agents, keys, requests, replicas or instances,
  and none will be added.
- **Nothing free moves to paid.** What ships in the MIT server stays in it. Anything paid can
  only add to it.
- **No phone-home.** The server contacts only the search provider you configure, the pages your
  agents ask for, and Anthropic if you turn on `include_answer` with your own credentials. There
  is no telemetry, no update check and no account, and nothing Siftdog publishes later, free or
  paid, will add them. This is about software you run. Siftdog Cloud, described below, is a
  service run for you: it needs an account, and it sees the requests you send it.
- **Security fixes reach the free server first.** They ship in the latest free release, as
  [SECURITY.md](SECURITY.md) describes, never later than in anything paid.
- **No contributor license agreement.** What you contribute is MIT, like the rest.

## What stays free, and what may be paid

The rule: **anything that protects an agent is free. Anything that helps an organization prove
what its agents did, or run Siftdog as shared infrastructure for many teams, may be paid. So may
having it run for you.**

Free in the MIT server, for good:

- search, extract, crawl and map, the Tavily-compatible API and the MCP server
- every search provider Siftdog supports
- per-key policies: domains, endpoints, answers, rate limits and crawl size
- the guards against reaching internal addresses, and the fail-closed defaults
- hidden-content cleaning, including future improvements
- the JSON audit log, with a hash of every page returned

Nothing is paid today. Two things may be.

**Siftdog Cloud**, which is being built: this server, run for you and paid by use.

- No protection is Cloud-only. Every one that Cloud has is in the MIT server too.
- It adds accounts, billing, a dashboard, and its own ranking of search results. The ranking isn't
  in the MIT server. It may move there later; nothing moves the other way.
- The API is the same, so you can move to your own server: change the URL and the key, and set
  your rules up there.

**Features for organizations**, if there is demand, such as agent keys tied to your identity
provider, audit records a third party can verify, or rate limits shared across replicas. They
will:

- be listed in this file;
- live in a separate package, built on extension points anyone can use;
- move into the free server once every user needs them.

## Support and pricing

Siftdog is built and maintained by Sarvar ([@khsarvar](https://github.com/khsarvar)). If your
organization wants support, help with a security review, or a say in what gets built for teams,
email [hello@siftdog.com](mailto:hello@siftdog.com) to ask about pricing.
