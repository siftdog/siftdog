"""Per-key access policy: which endpoints a key may call, which domains it may reach, whether
it may request LLM answers and have pages rendered in a browser, how many pages one crawl may
fetch, how many requests it may make per minute and per day, and what happens when a request
contains a secret.

Policies come from a TOML file named by POLICY_FILE, or the same TOML inline in POLICY:

    [default]                       # every key without its own section, and anonymous callers
    blocked_domains = ["internal.example.com"]

    [keys.research-agent]           # the name shows in errors and logs; the key never does
    allowed_domains = ["python.org", "github.com"]
    endpoints = ["search", "extract"]
    requests_per_minute = 30
    daily_requests = 2000
    allow_answers = false
    allow_rendering = false         # pages are read from their HTML only (see render.py)
    max_crawl_pages = 20
    leak_checks = "block"           # or "record" or "off"; see leaks.py
    withhold_attack_score = 0.9     # with ATTACK_DETECTOR; see detector.py

A [keys.<name>] section gives its rules to the keys `siftdog keys create <name>` made (KEY_STORE,
see keys.py). It can instead hold a key of its own, `key_sha256 = "<hex sha256 of the key>"` (or
`key = "..."`), for setups that keep keys in the policy. A section inherits every field it leaves
out from [default]. KEY_STORE keys without a section get [default], and so do keys in API_KEYS,
named api-key-1, api-key-2, ... in order. Limits are counted per name.
Domains match themselves and their subdomains, however an address spells them.

Whether a key is required is decided at startup and never relaxed while the server runs: an
empty, missing or broken KEY_STORE refuses everyone, it never lets everyone in.

Rate limits are counted in memory, per server process, and reset when it restarts.
"""

import hashlib
import hmac
import ipaddress
import logging
import re
import time
import tomllib
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from .keys import KeyStoreError, StoredKey, iso, looks_made_up, parse_store, read_bytes
from .leaks import MIN_KEY_LENGTH, remember_keys

if TYPE_CHECKING:
    from .config import Settings

log = logging.getLogger(__name__)

ENDPOINTS = frozenset({"search", "extract", "crawl", "map"})
_FIELDS = {
    "allowed_domains",
    "blocked_domains",
    "endpoints",
    "allow_answers",
    "allow_rendering",
    "requests_per_minute",
    "daily_requests",
    "max_crawl_pages",
    "leak_checks",
    "withhold_attack_score",
}
LEAK_CHECKS = ("block", "record", "off")


class PolicyError(ValueError):
    """The policy file is invalid. Raised at startup so a typo never silently opens access."""


def host_of(url: str) -> str:
    """The host a request to `url` connects to, or "" when there is none or httpx can't request
    the URL. Rules are checked against this, never against the host as written: "bücher.de" is
    looked up as "xn--bcher-kva.de", and "evil。example" (with another dot) as "evil.example"."""
    try:
        host = httpx.URL(url).raw_host.decode("ascii").lower().rstrip(".")
    except (httpx.InvalidURL, ValueError):
        return ""
    return "" if "%" in host else host  # httpx escapes what can't be in a name, like "[" or " "


def as_looked_up(domain: str) -> str:
    """A domain name from a rule or a request, spelled as `host_of` spells it. "" if it can't be."""
    return domain if domain.isascii() else host_of(f"http://{domain}")


# A rule, once looked up, names a host: labels of letters, digits, "-" and "_", or an IP address.
_HOST = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://")


def _normalize_domain(domain: str) -> str:
    """A rule's domain: "*.Example.com.", ".example.com" and "example.com" are the same rule."""
    name = domain.strip().lower().removeprefix("*.").strip(".")
    return name[1:-1] if name.startswith("[") and name.endswith("]") else name  # an IPv6 address


def _is_host(name: str) -> bool:
    if _HOST.fullmatch(name):
        return True
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def request_domain(domain: str) -> str:
    """A domain from a request's include_domains or exclude_domains, however it is written
    ("*.Example.com", ".example.com", "example.com.", "https://example.com/page"), spelled as
    `host_of` spells hosts: "example.com". "" when no name is left. Policy rules stay stricter
    (parse_policy refuses what isn't a domain name): a request only narrows its own search."""
    name = _SCHEME.sub("", domain.strip().lower(), count=1).removeprefix("//")
    name = re.split(r"[/?#\\]", name, maxsplit=1)[0]
    name = name.rpartition("@")[2]  # "user:password@", which would reach the audit log unredacted
    if name.startswith("["):  # an IPv6 address, perhaps with a port
        name = name[1:].partition("]")[0]
    else:
        name = re.sub(r":\d*$", "", name)  # a port
    return as_looked_up(name.lstrip("*").strip("."))


def request_domains(domains: Iterable[str]) -> list[str]:
    """`request_domain` of each, without the empty ones and repeats."""
    return list(dict.fromkeys(name for d in domains if (name := request_domain(d))))


def domain_in(host: str, domains: Iterable[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


@dataclass(frozen=True)
class Policy:
    name: str = "default"
    allowed_domains: tuple[str, ...] = ()  # empty = any domain
    blocked_domains: tuple[str, ...] = ()
    endpoints: frozenset[str] = ENDPOINTS
    allow_answers: bool = True
    # Whether pages may go to the browser (BROWSER_URL) when their HTML has little text.
    allow_rendering: bool = True
    requests_per_minute: int | None = None
    daily_requests: int | None = None
    max_crawl_pages: int | None = None
    # A request with a known credential format in it: refuse it, only record it, or don't look.
    leak_checks: str = "block"
    # With ATTACK_DETECTOR: parts of a page that score this or more as an attack on AI agents are
    # withheld from this key (see detector.py). None withholds nothing by score.
    withhold_attack_score: float | None = None
    key_id: str | None = None  # the public ID of the KEY_STORE key that called, for the audit log

    def allows_host(self, host: str) -> bool:
        if not host or domain_in(host, self.blocked_domains):
            return False
        return not self.allowed_domains or domain_in(host, self.allowed_domains)

    def allows_url(self, url: str) -> bool:
        return self.allows_host(host_of(url))

    @property
    def restricts_domains(self) -> bool:
        return bool(self.allowed_domains or self.blocked_domains)


UNRESTRICTED = Policy()

UNAUTHORIZED = "Unauthorized: missing or invalid API key"
# A locked server (KEY_STORE set, no key made yet) says how to get one.
NO_KEYS_YET = (
    "Unauthorized: this server has no API keys yet. Its operator makes one for each agent "
    "with `siftdog keys create <agent-name>`; send it as 'Authorization: Bearer <key>'"
)


@dataclass(frozen=True)
class Refusal:
    """Why a request's key was refused. `key` and `key_id` name the agent and key when the key
    was one of ours but has expired."""

    error: str
    key: str | None = None
    key_id: str | None = None


def parse_policy(name: str, raw: dict[str, Any], base: Policy = UNRESTRICTED) -> Policy:
    """One agent's rules from their settings, as in a policy file section, on top of `base`."""
    unknown = set(raw) - _FIELDS - {"key", "key_sha256"}
    if unknown:
        raise PolicyError(f"[{name}]: unknown setting(s) {', '.join(sorted(unknown))}")
    values: dict[str, Any] = {"name": name}
    for key in ("allowed_domains", "blocked_domains"):
        if key in raw:
            domains = raw[key]
            if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
                raise PolicyError(f"[{name}]: {key} must be a list of domain names")
            # An entry that isn't a host name is an error. Skipped, an empty one ("", ".", or a
            # template variable that wasn't set) could leave allowed_domains allowing every
            # domain; kept, one with a scheme, path or port would never match, so the domain
            # wouldn't be blocked.
            names = list(map(_normalize_domain, domains))
            if wrong := [
                d for d, n in zip(domains, names, strict=True) if not _is_host(as_looked_up(n))
            ]:
                raise PolicyError(f"[{name}]: {key}: {wrong[0]!r} isn't a domain name")
            values[key] = tuple(map(as_looked_up, names))
    if "endpoints" in raw:
        endpoints = raw["endpoints"]
        if not isinstance(endpoints, list) or not set(endpoints) <= ENDPOINTS:
            raise PolicyError(
                f"[{name}]: endpoints must be a list of {', '.join(sorted(ENDPOINTS))}"
            )
        values["endpoints"] = frozenset(endpoints)
    for key in ("allow_answers", "allow_rendering"):
        if key in raw:
            if not isinstance(raw[key], bool):
                raise PolicyError(f"[{name}]: {key} must be true or false")
            values[key] = raw[key]
    if "leak_checks" in raw:
        if raw["leak_checks"] not in LEAK_CHECKS:
            raise PolicyError(f"[{name}]: leak_checks must be one of {', '.join(LEAK_CHECKS)}")
        values["leak_checks"] = raw["leak_checks"]
    if "withhold_attack_score" in raw:
        score = raw["withhold_attack_score"]
        if isinstance(score, bool) or not isinstance(score, int | float) or not 0 < score <= 1:
            raise PolicyError(f"[{name}]: withhold_attack_score must be over 0 and at most 1")
        values["withhold_attack_score"] = float(score)
    for key in ("requests_per_minute", "daily_requests", "max_crawl_pages"):
        if key in raw:
            n = raw[key]
            if isinstance(n, bool) or not isinstance(n, int) or n < 1:
                raise PolicyError(f"[{name}]: {key} must be a positive integer")
            values[key] = n
    return replace(base, **values)


@dataclass
class _KeyEntry:
    digest: bytes  # sha256 of the key; keys are compared by digest in constant time
    policy: Policy
    source: str  # where the key came from: API_KEYS, POLICY_FILE, POLICY or KEY_STORE
    key_id: str | None = None  # KEY_STORE keys only
    expires: datetime | None = None

    def describe(self) -> dict[str, Any]:
        """The key as the audit log's key events list it: never the key or its hash."""
        record: dict[str, Any] = {"key": self.policy.name, "source": self.source}
        if self.key_id:
            record["key_id"] = self.key_id
        if self.expires:
            record["expires"] = iso(self.expires)
        return record


def _digest(key: str) -> bytes:
    return hashlib.sha256(key.encode()).digest()


def _content_hash(data: bytes | None) -> bytes | None:
    return hashlib.sha256(data).digest() if data is not None else None


@dataclass
class PolicySet:
    default: Policy = UNRESTRICTED
    entries: list[_KeyEntry] = field(default_factory=list)  # from API_KEYS and the policy
    # The rules of each [keys.<name>] section, for the KEY_STORE keys of agent <name>.
    rules: dict[str, Policy] = field(default_factory=dict)
    # Set at startup when there are keys, or KEY_STORE is set (unless ALLOW_NO_AUTH). Never
    # cleared while serving: with every key revoked, or the store lost, nobody gets in.
    require_key: bool = False
    key_store: str = ""
    reload_every: float = 1.0  # seconds between checks of KEY_STORE for changes
    clock: Callable[[], float] = time.monotonic
    now: Callable[[], datetime] = lambda: datetime.now(UTC)  # for key expiry
    # Called with the keys added, removed and changed (a new expiry) when KEY_STORE changes;
    # the app writes it to the audit log.
    on_keys_changed: Callable[[dict[str, list[dict[str, Any]]]], None] | None = None
    _stored: list[_KeyEntry] = field(default_factory=list, repr=False)
    _seen: bytes | None = field(default=None, repr=False)  # SHA-256 of the store last applied
    _checked: float = field(default=float("-inf"), repr=False)
    _reported: tuple[str, float] | None = field(default=None, repr=False)  # last problem logged

    @property
    def auth_required(self) -> bool:
        return self.require_key or self.has_keys

    @property
    def has_keys(self) -> bool:
        return bool(self.entries or self._stored)

    @property
    def stored_names(self) -> list[str]:
        """The agents with a key in KEY_STORE, in the order their first key was made."""
        return list(dict.fromkeys(entry.policy.name for entry in self._stored))

    def describe_keys(self) -> list[dict[str, Any]]:
        """Every key, as the audit log lists them: name, source, ID and expiry, never the key."""
        return [entry.describe() for entry in (*self.entries, *self._stored)]

    def key_counts(self) -> dict[str, int]:
        """How many keys came from each source, in the order they were loaded."""
        counts: dict[str, int] = {}
        for entry in (*self.entries, *self._stored):
            counts[entry.source] = counts.get(entry.source, 0) + 1
        return counts

    def check(self, key: str | None) -> Policy | Refusal:
        """The caller's policy, or why its key was refused."""
        self.refresh()
        if not self.auth_required:
            return replace(self.default, name="anonymous")
        if not self.has_keys:
            return Refusal(NO_KEYS_YET)
        if not key or looks_made_up(key):
            return Refusal(UNAUTHORIZED)
        digest = _digest(key)
        match = None
        # Check every entry so timing doesn't reveal which matched.
        for entry in (*self.entries, *self._stored):
            if hmac.compare_digest(entry.digest, digest):
                match = entry
        if match is None:
            return Refusal(UNAUTHORIZED)
        if match.expires is not None and match.expires <= self.now():
            name = match.policy.name
            return Refusal(
                f"Unauthorized: this API key for {name} expired at {iso(match.expires)}. Its "
                f"operator can make a new one with `siftdog keys rotate {name}`",
                key=name,
                key_id=match.key_id,
            )
        return match.policy

    def resolve(self, key: str | None) -> Policy | None:
        """The caller's policy, or None if a key is required and this one isn't valid."""
        policy = self.check(key)
        return policy if isinstance(policy, Policy) else None

    def refresh(self) -> None:
        """Pick up keys made or revoked in KEY_STORE since the last look, checking at most once
        every `reload_every` seconds. A store that can't be read keeps the keys read before."""
        if not self.key_store:
            return
        now = self.clock()
        if now - self._checked < self.reload_every:
            return
        self._checked = now
        # The store is compared by content: it's small, and file metadata can miss a change
        # (an inode reused with the same size and a coarse mtime). A store that can't be read
        # or parsed isn't marked as seen, so it's tried again at the next check: a read that
        # failed once (EMFILE, EIO) mustn't leave a revoked key working.
        try:
            data = read_bytes(self.key_store)
        except OSError as e:
            self._report(f"cannot read KEY_STORE {self.key_store}: {e.strerror}")
            return
        seen = _content_hash(data)
        if seen == self._seen:
            self._reported = None  # readable again, and unchanged
            return
        try:
            stored = parse_store(data, self.key_store) if data is not None else []
        except KeyStoreError as e:
            self._report(str(e))
            return
        self._seen, self._reported = seen, None
        before = {entry.key_id: entry.describe() for entry in self._stored}
        self._use_stored(stored)
        after = {entry.key_id: entry.describe() for entry in self._stored}
        names = ", ".join(self.stored_names) or "none"
        log.info("API keys: KEY_STORE changed; agents with a key there now: %s", names)
        changes = {
            "added": [after[i] for i in after if i not in before],
            "removed": [before[i] for i in before if i not in after],
            "changed": [after[i] for i in after if i in before and after[i] != before[i]],
        }
        if self.on_keys_changed is not None and any(changes.values()):
            self.on_keys_changed(changes)

    def _report(self, problem: str) -> None:
        """Log a problem with the store when it's new, and then once a minute while it lasts."""
        now = self.clock()
        if self._reported and self._reported[0] == problem and now - self._reported[1] < 60:
            return
        self._reported = (problem, now)
        log.error("%s; still using the keys read before", problem)

    def _use_stored(self, stored: list[StoredKey]) -> None:
        self._stored = [
            _KeyEntry(
                bytes.fromhex(k.sha256),
                replace(self.rules.get(k.name) or replace(self.default, name=k.name), key_id=k.id),
                "KEY_STORE",
                key_id=k.id,
                expires=k.expiry(),
            )
            for k in stored
        ]
        if self._stored:
            self.require_key = True  # a key made while serving without keys applies at once

    @classmethod
    def from_settings(cls, settings: "Settings") -> "PolicySet":
        return cls.load(
            settings.api_keys,
            settings.policy_file,
            policy=settings.policy,
            key_store=settings.key_store,
            allow_no_auth=settings.allow_no_auth,
        )

    @classmethod
    def load(
        cls,
        api_keys: list[str],
        policy_file: str = "",
        *,
        policy: str = "",
        key_store: str = "",
        allow_no_auth: bool = False,
    ) -> "PolicySet":
        raw: dict[str, Any] = {}
        source = "POLICY" if policy.strip() else "POLICY_FILE"
        if policy_file and policy.strip():
            raise PolicyError("set POLICY_FILE or POLICY, not both")
        if policy_file:
            path = Path(policy_file)
            try:
                raw = tomllib.loads(path.read_text())
            except OSError as e:
                raise PolicyError(f"cannot read POLICY_FILE {policy_file}: {e.strerror}") from e
            except tomllib.TOMLDecodeError as e:
                raise PolicyError(f"POLICY_FILE {policy_file} is not valid TOML: {e}") from e
        elif policy.strip():
            try:
                raw = tomllib.loads(policy)
            except tomllib.TOMLDecodeError as e:
                raise PolicyError(f"POLICY is not valid TOML: {e}") from e
        unknown = set(raw) - {"default", "keys"}
        if unknown:
            raise PolicyError(f"unknown section(s) in {source}: {', '.join(sorted(unknown))}")
        default = parse_policy("default", raw.get("default", {}), UNRESTRICTED)
        if "key" in raw.get("default", {}) or "key_sha256" in raw.get("default", {}):
            raise PolicyError("[default] can't have a key; put keys under [keys.<name>]")
        entries = [
            _KeyEntry(_digest(k), replace(default, name=f"api-key-{i}"), "API_KEYS")
            for i, k in enumerate(api_keys, 1)
        ]
        rules: dict[str, Policy] = {}
        written = {f"api-key-{i}": k for i, k in enumerate(api_keys, 1)}  # keys we can read
        for name, section in (raw.get("keys") or {}).items():
            if not isinstance(section, dict):
                raise PolicyError(f"[keys.{name}] must be a table")
            label = f"keys.{name}"
            rules[name] = replace(parse_policy(label, section, default), name=name)
            if "key" in section and "key_sha256" in section:
                raise PolicyError(f"[{label}]: set key or key_sha256, not both")
            if "key" in section:
                if not isinstance(section["key"], str) or not section["key"]:
                    raise PolicyError(f"[{label}]: key must be a non-empty string")
                digest = _digest(section["key"])
                written[name] = section["key"]
            elif "key_sha256" in section:
                try:
                    digest = bytes.fromhex(section["key_sha256"])
                except (TypeError, ValueError) as e:
                    raise PolicyError(f"[{label}]: key_sha256 must be hex") from e
                if len(digest) != 32:
                    raise PolicyError(f"[{label}]: key_sha256 must be 64 hex characters")
            else:
                continue  # rules only, for the keys `siftdog keys create {name}` makes
            entries.append(_KeyEntry(digest, rules[name], source))
        digests = [e.digest for e in entries]
        if len(set(digests)) != len(digests):
            raise PolicyError(f"the same key appears more than once in API_KEYS / {source}")
        names = [e.policy.name for e in entries]
        if len(set(names)) != len(names):
            raise PolicyError("key names must be unique (api-key-N is used for API_KEYS)")
        # Agents have these keys too, and could be told to send them somewhere.
        if short := remember_keys(written.values()):
            log.warning(
                "leak checks can't look for keys under %d characters: %s. Use a longer key, best "
                "one made with `siftdog keys create`",
                MIN_KEY_LENGTH,
                ", ".join(list(written)[i] for i in short),
            )
        policies = cls(default=default, entries=entries, rules=rules, key_store=key_store)
        if key_store:
            try:
                data = read_bytes(key_store)
                policies._use_stored(parse_store(data, key_store) if data is not None else [])
            except KeyStoreError as e:
                raise PolicyError(str(e)) from e
            except OSError as e:
                raise PolicyError(f"cannot read KEY_STORE {key_store}: {e.strerror}") from e
            policies._seen = _content_hash(data)
            policies._checked = policies.clock()
        policies.require_key = policies.has_keys or bool(key_store and not allow_no_auth)
        return policies


class RateLimiter:
    """Per-policy request counts: a sliding one-minute window and a UTC calendar day."""

    def __init__(self, clock=time.monotonic, today=lambda: datetime.now(UTC).date()):
        self._clock = clock
        self._today = today
        self._minute: dict[str, deque[float]] = {}
        self._daily: dict[str, tuple[Any, int]] = {}

    def check(self, policy: Policy) -> str | None:
        """Count one request. Returns None if allowed, else the reason it was refused (and
        doesn't count it)."""
        now = self._clock()
        window = self._minute.setdefault(policy.name, deque())
        while window and now - window[0] >= 60:
            window.popleft()
        if policy.requests_per_minute and len(window) >= policy.requests_per_minute:
            return f"rate limit of {policy.requests_per_minute} requests per minute reached"
        today = self._today()
        day, count = self._daily.get(policy.name, (today, 0))
        if day != today:
            count = 0
        if policy.daily_requests and count >= policy.daily_requests:
            return f"daily limit of {policy.daily_requests} requests reached; resets at 00:00 UTC"
        window.append(now)
        self._daily[policy.name] = (today, count + 1)
        return None

    def retry_after(self, policy: Policy) -> int:
        window = self._minute.get(policy.name)
        if policy.requests_per_minute and window and len(window) >= policy.requests_per_minute:
            return max(1, int(60 - (self._clock() - window[0])) + 1)
        now = datetime.now(UTC)
        return 86400 - (now.hour * 3600 + now.minute * 60 + now.second)
