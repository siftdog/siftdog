# Stewardship

The Siftdog server is free and open source under the [Apache License 2.0](LICENSE). We may
charge for advanced features, better models, hosting and support.

## What you can count on

- **Every version we've released stays free.** Versions up to 0.15.0 are under the MIT License,
  and later ones under the Apache License 2.0. Both let you keep using, changing and sharing the
  code you have.
- **The basics stay free.** Search, page reading, per-key rules, leak checks, hidden-text removal
  and the audit log stay in the free server. More advanced versions of them may be paid.
- **No tracking.** The server you run contacts only the search provider you configure, the pages
  your agents ask for, and Anthropic if you turn on `include_answer` with your own credentials. It
  has no telemetry, no update check and no account, and we won't add tracking to it.
  [Siftdog Cloud](#siftdog-cloud) is a service we run for you, so it needs an account and handles
  the requests you send it.
- **Security fixes reach the free server first.** They ship in the latest free release, as
  [SECURITY.md](SECURITY.md) describes, never later than in anything paid.
- **No contributor license agreement.** What you contribute is under the Apache License 2.0, like
  the rest.

This page used to promise more: that everything protecting an agent would always be free, and that
the server would never have limits. We shortened it in December 2026, before launch, to leave room
for paid features that fund the work.

## Siftdog Cloud

[Siftdog Cloud](https://siftdog.com/pricing/) is the Siftdog server run by us, at
`https://api.siftdog.com`. Make a key for each agent in the dashboard, give it its rules, and pay
for what your agents use with prepaid credits.

- **The basic protections are in both.** Per-key rules, leak checks, the guards against internal
  addresses and hidden-text removal work in Cloud and in the free server.
- **Cloud doesn't have everything the free server has.** It has no signed audit log, which covers a
  whole server, and no generated answers (`include_answer`). For those, run Siftdog yourself.
- **Cloud adds** accounts, a dashboard and its own search ranking: results come from Mojeek, an
  independent index, with each project's official documentation first. The ranking isn't part of
  the free server.
- **We don't keep what you search.** Cloud records what each request cost, never its query, URLs or
  results. Mojeek keeps queries, without who sent them, for up to 90 days, only to fix faults.
- **You can leave whenever you like.** The API is the same: point your agents at your own server and
  set up your rules there.

## Support and pricing

Siftdog is built and maintained by Sarvar ([@khsarvar](https://github.com/khsarvar)). If your
organization wants support, help with a security review, or a say in what gets built for teams,
email [hello@siftdog.com](mailto:hello@siftdog.com) to ask about pricing. Siftdog Cloud's prices are
at [siftdog.com/pricing](https://siftdog.com/pricing/).
