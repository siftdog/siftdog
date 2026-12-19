# Stewardship

Siftdog is open source under the [MIT License](LICENSE). This is our commitment to the people who
run it: what stays free for good, what may be paid, and how to get support.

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
  paid, will add them to software you run. [Siftdog Cloud](#siftdog-cloud-coming-soon) is a
  service we run for you, so it needs an account and handles the requests you send it.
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

We may offer features for organizations, such as agent keys tied to your identity provider, audit
records a third party can verify, or rate limits shared across replicas. They will:

- be listed in this file;
- live in a separate package, built on extension points anyone can use;
- move into the free server once every user needs them.

## Siftdog Cloud (coming soon)

The same server, run for you. Get a key, set your rules and pay for what you use.

- **Every protection is in both versions.** None will be Cloud-only.
- **Cloud adds** accounts, a dashboard and its own search ranking, which isn't part of the MIT
  server.
- **You can leave whenever you like.** The API is the same: point your agents at your own server and
  set up your rules there.

## Support and pricing

Siftdog is built and maintained by Sarvar ([@khsarvar](https://github.com/khsarvar)). If your
organization wants support, help with a security review, or a say in what gets built for teams,
email [hello@siftdog.com](mailto:hello@siftdog.com) to ask about pricing.
