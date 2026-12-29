# Security policy

Siftdog sits between AI agents and the web. A flaw in it can let an agent reach what its key's
policy forbids, let a caller reach your internal network, or let page text past the cleaning
that should have removed it. Reports are welcome and handled with priority.

## Reporting a vulnerability

Please report privately rather than in a public issue: use
[**Report a vulnerability**](https://github.com/siftdog/siftdog/security/advisories/new) on
GitHub (the repository's Security tab). Include:

- the Siftdog version, and how you run it (pip, Docker, Docker Compose, MCP over stdio or HTTP);
- the request, policy file or page that triggers the problem;
- what happened, and what should have happened.

You'll get an acknowledgement within 3 business days and an assessment within 10. Confirmed
issues are fixed in a new release, followed by a GitHub security advisory that credits you
unless you'd rather not be named. Please give us 90 days, or until a fix is released if that is
sooner, before disclosing publicly.

## Supported versions

Security fixes go into the latest release. Upgrade to get them: `pip install -U siftdog`, or
pull `ghcr.io/siftdog/siftdog:latest`. Releases up to 0.5.3 were published as
`ghcr.io/khsarvar/siftdog`, which no longer gets updates: switch to the new name.

## Verifying a release

From 0.7.0, container images are signed by this repository's release workflow with
[Sigstore](https://www.sigstore.dev/), without a stored key. With
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
cosign verify ghcr.io/siftdog/siftdog:0.7.0 \
  --certificate-identity-regexp '^https://github\.com/siftdog/siftdog/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The browser image, `ghcr.io/siftdog/siftdog-browser`, is signed the same way. Each image carries
its build provenance and an SBOM; the SBOMs are also on the GitHub release as
`siftdog-image.spdx.json` and `siftdog-browser-image.spdx.json` (the `linux/amd64` images).

## In scope

- Getting around a key's policy: domains (including through redirects, crawled links and search
  results), endpoints, `include_answer`, crawl size or rate limits, over REST or MCP.
- Making the server fetch private, loopback, link-local or other internal addresses (SSRF),
  including through redirects or DNS rebinding.
- A page given to the browser ([JavaScript rendering](docs/reference.md#javascript-rendering)) opening a
  connection that Siftdog didn't make for it, getting a file past the key's domain rules, or
  sending a request with another method than `GET`.
- Calling the API or `/mcp` without a valid key when keys are configured or `KEY_STORE` is set
  (including after every key is revoked, or with the store missing or broken), or the server
  answering on a non-local address without keys (unless `ALLOW_NO_AUTH=true`).
- A revoked key still working more than a few seconds after `siftdog keys revoke`, or an
  expired key working at all.
- `/mcp` answering requests addressed to a host outside `MCP_ALLOWED_HOSTS`.
- API keys appearing in any log, or search queries in the server's own log.
- A credential in a format the [leak checks](docs/reference.md#leak-checks) list, written as they say
  they find it, leaving the server with `leak_checks = "block"`, or appearing in any log.
- A change to a signed audit log that `siftdog audit verify` accepts, made without the signing key
  (other than the limits in [Signed records](docs/reference.md#signed-records)).
- Audit records that are missing, wrong, or that a caller can forge or split (for example by
  injecting a line break into a field).
- Hidden text that the [cleaning](docs/reference.md#hidden-content-cleaning) claims to remove reaching
  the caller.

## Out of scope

- The documented limits of hidden-content cleaning: text hidden by a stylesheet in a file of its own, in a nearly
  empty page's structured data, or in the colour of another element's background, and content a page's scripts change on pages read from their HTML.
  Open orders to AI agents in visible text are withheld by their wording, and so are requests
  to send private information to an email address; other wordings get through.
- Vulnerabilities in Chromium itself: report those to the Chromium project. Tell us if the browser
  container, or the way Siftdog runs it, makes one worse.
- The documented limits of the leak checks: secrets that are encrypted, split over requests, spelled
  out or in no listed format.
- Prompt injection through visible page text in general: agents should treat fetched text as
  untrusted data.
- Deployments that turn protections off on purpose (`ALLOW_PRIVATE_NETWORKS=true`,
  `ALLOW_NO_AUTH=true`, `SANITIZE_CONTENT=false`, `WITHHOLD_COMMANDS=false`).
- Denial of service by request volume.
- Vulnerabilities in SearXNG, the search providers or other dependencies themselves: report
  those upstream, and tell us if Siftdog's use of them makes the problem worse.
