# Answers for a security review

Short answers to what security questionnaires usually ask, for **Siftdog run on your own
servers**. There's no vendor in the data path, so many questions about the vendor's hosting don't
apply. Copy what you need. Anything missing: [hello@siftdog.com](mailto:hello@siftdog.com).
Reviewing Siftdog Cloud, our hosted version, instead? See its
[section on the security page](https://siftdog.com/security/#cloud).

## Data

**What data does it process?** Search queries and URLs your agents send, and the public pages they
open.

**What does it store?** The audit log (queries, URLs, SHA-256 hashes of returned text, the agent's
name; not the page text), API keys as SHA-256 hashes, and the log's signing key. In Docker, the
last two are in the `siftdog-data` volume, and the log goes to the container's output. Pages are
held in memory for the length of a request.

**Can we leave queries out of the log?** Yes: `AUDIT_LOG_QUERIES=false`.

**How long is data kept?** As long as you keep the log. Siftdog never deletes or rotates it.

**Where does data go?** To the search provider you configure (queries), to the websites your
agents open (URLs), and, only if you set `ANTHROPIC_API_KEY` and a request asks for an answer, to
Anthropic (the query and the results). Nothing is sent to us: no telemetry, no update check, no
account. [STEWARDSHIP.md](../STEWARDSHIP.md) promises it stays that way.

**Is data encrypted in transit?** Siftdog calls search providers and Anthropic over HTTPS, and
opens websites with the scheme of the URL given. SearXNG is called over HTTP inside the Compose
network. Siftdog itself serves plain HTTP, and the Compose files open it to its own machine only: put
a TLS proxy in front when agents reach it over a network.

**Is data encrypted at rest?** Not by Siftdog. Use disk encryption.

## Access

**How do clients authenticate?** With an API key per agent, as a Bearer token. Siftdog
keeps only each key's SHA-256. Keys can expire, and can be rotated with a grace period or revoked within a second. The
server refuses every request until a key exists.

**Is there SSO, SCIM or a user interface?** No. Siftdog has no user accounts: whoever administers
the server edits its policy file and runs its commands.

**Can access be limited per agent?** Yes: domains, endpoints, rate limits, crawl size and leak
checks, per key. See [Per-key policy](reference.md#per-key-policy).

**Are administrative actions logged?** Keys being made, rotated, revoked or expiring are in the
audit log. Policy edits aren't: keep the policy file in version control.

## Logging

**What is logged?** Every search, extract, crawl and map, refused ones included. See
[Audit log](reference.md#audit-log).

**Can the log be changed unnoticed?** Records are signed and linked, and `siftdog audit verify`
finds edits, deletions and reordering, within the limits in
[Signed records](reference.md#signed-records).

**Can it go to our SIEM?** It's one JSON object per line, on standard output or in a file, so any
log shipper can take it.

## The software

**How is it built and released?** By GitHub Actions from a public repository, on a version tag,
after the tests pass. Packages are published to PyPI with trusted publishing, so there's no
long-lived token to steal.

**Are releases signed?** From 0.7.0, container images are signed with
[Sigstore](https://www.sigstore.dev/) and carry build provenance. [How to
verify](../SECURITY.md#verifying-a-release).

**Is there an SBOM?** Yes, from 0.7.0: in SPDX format, attached to the image and to each GitHub
release.

**What does the container need?** No root, no Linux capabilities, a read-only root file system and
one writable volume. The Compose files set this.

**How are vulnerabilities handled?** Privately, with an answer within 3 business days, a fix in the
latest release and a public advisory. See [SECURITY.md](../SECURITY.md).

**What does it protect against, and what not?** See the [threat model](threat-model.md).

**What's the license?** Apache 2.0. Versions up to 0.15.0 are under MIT.

## The organization

**Do you have SOC 2, ISO 27001 or a penetration test report?** No. Siftdog is an open-source project
maintained by one person. The code, tests and release workflow are public for you to review.

**What if the project stops?** You have the source under Apache 2.0 and images you can copy to your own
registry. Nothing in the server depends on a service of ours.

**Is there support with an SLA?** Not as a standard offer. Email
[hello@siftdog.com](mailto:hello@siftdog.com) to talk about support.
