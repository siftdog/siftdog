"""HTTP fetching of arbitrary user-supplied URLs.

/extract and /crawl let callers make this server fetch anything, so non-public addresses
(private, loopback, link-local, ...) are refused at two points:

1. `Fetcher._check_url` rejects non-http(s) URLs and hosts that resolve to non-public
   addresses before each request and redirect hop, for a clear early error.
2. `public_only_transport()` enforces the rule at connect time: it resolves the host itself,
   refuses if any address is non-public, and connects to the address it checked. A DNS answer
   that changes between check and connect (DNS rebinding) therefore can't reach an internal
   address. TLS still verifies the certificate against the URL's hostname.

The files a page asks for while the browser renders it (render.py) come through here too, with
`fetch_resource`: the browser opens no connection of its own.
"""

import asyncio
import ipaddress
import re
import socket
import zlib
from collections.abc import Awaitable, Callable
from contextlib import aclosing
from dataclasses import dataclass, field
from functools import partial
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import TypeVar
from urllib.parse import urljoin, urlsplit
from weakref import WeakValueDictionary

import anyio
import httpcore
import httpx

from . import charsets
from .audit import note_fetch, note_leaks
from .botauth import load_signer
from .config import Settings
from .leaks import scan_all
from .pdf import PDF_TYPES, UNNAMED_TYPES, looks_like_pdf

MAX_REDIRECTS = 5
# FETCH_CONCURRENCY is what one agent may fetch at once; all agents together, this many times it.
AGENTS_AT_FULL_SPEED = 4
MAX_CONNECTIONS = 100  # of an HTTP client, at least: httpx's default
# What pages are asked for with. Some sites (crates.io) answer a client that doesn't name HTML
# with 404. A rendered page's files are asked for with the browser's own Accept instead.
ACCEPT_PAGE = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,"
    "application/pdf;q=0.7,*/*;q=0.5"
)
# What a browser sends when it opens a page, besides Accept and Accept-Language (ACCEPT_LANGUAGE).
# Some sites refuse a client that sends none of them, whatever it is. The User-Agent still says
# this is Siftdog: a site that refuses Siftdog by name still does.
NAVIGATION_HEADERS = {
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
}
TEXT_TYPES = ("text/html", "application/xhtml+xml", "text/plain", "application/xml", "text/xml")
# Read as they are, like text/plain; so are types ending in +json or +yaml (see `is_plain`).
PLAIN_TYPES = {
    "text/plain",
    "application/json", "text/json",
    "text/markdown", "text/x-markdown",
    "application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml",
}  # fmt: skip
# Compressed bodies are inflated here, not by httpx (see `_Inflater`), so only these are asked for.
ACCEPT_ENCODING = "gzip, deflate"
_WBITS = {"gzip": 16 + zlib.MAX_WBITS, "x-gzip": 16 + zlib.MAX_WBITS, "deflate": zlib.MAX_WBITS}
# Compressions this server can't read. Other values ("identity", or "UTF-8" and the like from a
# misconfigured server) are ignored, as httpx and browsers ignore them.
_UNREAD = {"br", "zstd", "compress", "x-compress"}


def is_plain(content_type: str) -> bool:
    """Whether a file of this type (lower case, without parameters) is text to hand over as it is
    written, not markup to read the text out of."""
    return content_type in PLAIN_TYPES or content_type.endswith(("+json", "+yaml"))


def is_data(content_type: str) -> bool:
    """Whether a plain file is JSON or YAML, which programs parse."""
    return is_plain(content_type) and content_type.endswith(("json", "yaml"))


BLOCKED = "blocked by this key's domain policy"
TOO_LARGE = "response too large"

T = TypeVar("T")


class FetchError(Exception):
    pass


@dataclass
class Page:
    url: str  # final URL after redirects
    html: str
    content_type: str  # lower case, without parameters
    public: bool = True  # False when it came from a private address (ALLOW_PRIVATE_NETWORKS)
    # The Set-Cookie headers for its host, its redirects' included, for the browser that renders it.
    set_cookies: list[str] = field(default_factory=list)
    # A PDF's bytes: `html` is empty then, and `content_type` is "application/pdf" (see pdf.py).
    data: bytes = b""


# Response headers a Resource leaves out: the body is given whole and already decompressed.
_BODY_HEADERS = {"content-encoding", "content-length", "transfer-encoding", "connection"}


@dataclass
class Resource:
    """A file a page asked for while being rendered (a script, data, a stylesheet), for the
    browser: the body as the server sent it, decompressed."""

    url: str  # final URL after redirects
    status: int
    headers: list[tuple[str, str]]  # lower-case names; without _BODY_HEADERS or Set-Cookie
    body: bytes
    public: bool = True  # as in Page
    redirected: bool = False
    set_cookies: list["SetCookie"] = field(default_factory=list)  # its redirects' included


@dataclass
class SetCookie:
    """A Set-Cookie header, and the URL that sent it."""

    url: str
    header: str

    def for_host(self, host: str) -> str | None:
        """The header as `host` could have sent it, or None when the cookie isn't sent there:
        only a Domain attribute shares a cookie with other hosts, and only one that covers the
        host that set it."""
        parts = urlsplit(self.url)
        attributes = {}
        for attribute in self.header.split(";")[1:]:
            name, _, value = attribute.partition("=")
            attributes[name.strip().lower()] = value.strip()
        if parts.hostname != host:
            domain = attributes.get("domain", "").removeprefix(".").lower()
            if not domain or not all(
                h == domain or h.endswith(f".{domain}") for h in (parts.hostname, host)
            ):
                return None
        if attributes.get("path", "").startswith("/"):
            return self.header
        # Without a Path, a cookie is for the folder of the URL that set it.
        return f"{self.header}; Path={parts.path.rpartition('/')[0] or '/'}"


def cookies_for(url: str, set_cookies: list[SetCookie]) -> list[str]:
    """The Set-Cookie headers to give a browser with the answer for `url`."""
    host = urlsplit(url).hostname or ""
    return [header for c in set_cookies if (header := c.for_host(host)) is not None]


# Request headers that log in to the site they were meant for, dropped when it redirects elsewhere.
_CREDENTIALS = {"authorization", "cookie"}
_PORTS = {"http": 80, "https": 443}


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or _PORTS.get(parts.scheme)


def _credentials_left(headers: dict[str, str], url: str, target: str) -> dict[str, str]:
    """`headers` for a redirect from `url` to `target`, as browsers send them: a login stays with
    its origin, and cookies with their host, but not from https to http (some are for https
    only, and the header doesn't say which)."""
    (scheme, host, _), (to_scheme, to_host, _) = _origin(url), _origin(target)
    drop = set() if _origin(url) == _origin(target) else set(_CREDENTIALS)
    if host == to_host and (scheme, to_scheme) != ("https", "http"):
        drop.discard("cookie")
    return {name: value for name, value in headers.items() if name.lower() not in drop}


def _join_cookies(browser: str, ours: str) -> str:
    """A Cookie header with the browser's cookies and those set since, during the same fetch,
    which replace the browser's of the same name."""
    new = ours.split("; ") if ours else []
    names = {cookie.partition("=")[0] for cookie in new}
    kept = [c for c in browser.split("; ") if c.partition("=")[0] not in names]
    return "; ".join(kept + new)


@dataclass
class ByteBudget:
    """What the files of one rendered page may add up to. They load in parallel and share it:
    every byte read counts as it arrives (after decompression), whether or not its file is kept."""

    limit: int
    used: int = 0

    @property
    def left(self) -> int:
        return max(0, self.limit - self.used)

    @property
    def error(self) -> str:
        return f"over {self.limit:,} bytes for the page"

    def check(self) -> None:
        """Refuse to start a file when nothing is left."""
        if self.used >= self.limit:
            raise FetchError(self.error)

    def spend(self, size: int) -> None:
        self.used += size
        if self.used > self.limit:
            raise FetchError(self.error)


class _Inflater:
    """Decompresses a body without ever making more than `room` bytes of output. httpx inflates
    each network chunk in full before the size limit can be checked, and stacks a decoder for
    each coding in `Content-Encoding: gzip, gzip`: a few hundred bytes could become gigabytes."""

    def __init__(self, coding: str):
        self._coding = coding
        self._first = True
        self._decompressor = zlib.decompressobj(_WBITS[coding])

    def feed(self, data: bytes, room: int) -> bytes:
        """Up to room + 1 bytes of output: more than `room` means the body is too large."""
        first, self._first = self._first, False
        try:
            return self._decompressor.decompress(data, room + 1)  # max_length 0 means no limit
        except zlib.error:
            if not (first and self._coding == "deflate"):
                raise FetchError("could not decompress the response") from None
        # Some servers send raw deflate data without the zlib header (as httpx also allows).
        self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
        return self.feed(data, room)

    def flush(self) -> bytes:
        try:
            return self._decompressor.flush()
        except zlib.error:
            raise FetchError("could not decompress the response") from None


# IPv6 prefixes whose last 32 bits are an IPv4 address the packet reaches: NAT64's well-known
# prefix (RFC 6052; DNS64 resolvers answer with it for every IPv4-only host), SIIT's
# IPv4-translated form (::ffff:0:a.b.c.d, RFC 6145) and the deprecated IPv4-compatible form
# (::a.b.c.d). 6to4 (2002::/16) is unwrapped by `sixtofour`.
_EMBEDS_IPV4 = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("::/96"),
)
# Local-use NAT64 (RFC 8215) puts the IPv4 address where the operator chose: refuse it.
_LOCAL_NAT64 = ipaddress.ip_network("64:ff9b:1::/48")
# Segment identifiers (RFC 9602), which steer traffic inside a network.
_SEGMENTS = ipaddress.ip_network("5f00::/16")


# Azure's WireServer, on every Azure VM: a public address by number, answered by the VM's own host
# with the VM's settings and certificates. AWS, Google, Oracle and Alibaba Cloud answer theirs on
# link-local or shared addresses, which aren't public.
_CLOUD_HOSTS = {ipaddress.ip_address("168.63.129.16")}


def _is_global_host(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # Python counts multicast addresses as global, but they are never one host on the internet.
    return addr.is_global and not addr.is_multicast and addr not in _CLOUD_HOSTS


def _is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv4Address):
        return _is_global_host(addr)
    if addr.ipv4_mapped:
        return _is_global_host(addr.ipv4_mapped)
    # Python counts these as global, but they can lead to internal hosts: NAT64 and 6to4
    # addresses through the IPv4 address inside them, deprecated site-local ones (fec0::/10)
    # through networks that still route them.
    if addr in _LOCAL_NAT64 or addr in _SEGMENTS or addr.is_site_local:
        return False
    embedded = addr.sixtofour
    if embedded is None and any(addr in net for net in _EMBEDS_IPV4):
        embedded = ipaddress.IPv4Address(int(addr) & 0xFFFF_FFFF)
    if embedded is not None and not _is_global_host(embedded):
        return False
    return _is_global_host(addr)


async def _resolve(host: str, port: int) -> list[str]:
    infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


class PublicOnlyBackend(httpcore.AsyncNetworkBackend):
    """Network backend that only opens TCP connections to public addresses, connecting to
    the exact address it validated rather than letting the socket layer resolve again."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None, resolve=_resolve):
        self._inner = inner or httpcore.AnyIOBackend()
        self._resolve = resolve

    async def connect_tcp(
        self, host, port, timeout=None, local_address=None, socket_options=None
    ) -> httpcore.AsyncNetworkStream:
        try:
            with anyio.fail_after(timeout):
                ips = await self._resolve(host, port)
        except TimeoutError as e:
            raise httpcore.ConnectTimeout(f"DNS resolution timed out for {host}") from e
        except (OSError, UnicodeError) as e:  # UnicodeError: a hostname IDNA can't encode
            raise httpcore.ConnectError(f"DNS resolution failed for {host}: {e}") from e
        if not ips or not all(_is_public(ip) for ip in ips):
            raise httpcore.ConnectError(f"{host} resolves to a non-public address")
        error: Exception | None = None
        for ip in ips:
            try:
                return await self._inner.connect_tcp(
                    ip, port, timeout=timeout, local_address=local_address,
                    socket_options=socket_options,
                )  # fmt: skip
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                error = e
        raise error

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore.ConnectError("unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def fetch_slots(settings: Settings) -> int:
    """How many pages all agents together fetch at once."""
    return settings.fetch_concurrency * AGENTS_AT_FULL_SPEED


def public_only_transport(
    backend: httpcore.AsyncNetworkBackend | None = None, max_connections: int = MAX_CONNECTIONS
):
    """httpx transport for fetching user-supplied URLs. Passing an explicit transport also
    stops httpx from routing through HTTP(S)_PROXY env vars, which would bypass the check."""
    transport = httpx.AsyncHTTPTransport()
    # httpx has no public hook for the network backend, so swap in an equivalent pool
    # (httpx's default limits, unless given more connections).
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=httpx.create_ssl_context(),
        max_connections=max_connections,
        max_keepalive_connections=20,
        keepalive_expiry=5.0,
        network_backend=backend or PublicOnlyBackend(),
    )
    return transport


class Fetcher:
    def __init__(
        self,
        client: httpx.AsyncClient,
        settings: Settings,
        public_client: httpx.AsyncClient | None = None,
    ):
        """`public_client` runs over `public_only_transport()`, for `fetch_resource`'s
        `public_only`; it is needed only when `client` doesn't (ALLOW_PRIVATE_NETWORKS)."""
        # All keys share these clients, so they must never keep a cookie: a site could link the
        # requests of different keys, and one key could be shown pages from another's session.
        # Cookies last for one fetch (see `_follow`).
        for shared in filter(None, (client, public_client)):
            shared.cookies = CookieJar(policy=DefaultCookiePolicy(allowed_domains=()))
        self._client = client
        self._public_client = public_client or client
        self._settings = settings
        # Signs each request, if the settings say so (see botauth.py); the app serves its keys.
        self.signer = load_signer(settings.web_bot_auth_key, settings.web_bot_auth_agent)
        self.sanitize = settings.sanitize_content  # read by callers of extract()
        self.withhold = settings.sanitize_content and settings.withhold_commands  # so is this
        self.archive = settings.archive_fallback  # and this (see archive.py)
        self._slots = asyncio.Semaphore(fetch_slots(settings))
        # By agent, each kept only while one of its fetches uses it.
        self._agent_slots: WeakValueDictionary[str, asyncio.Semaphore] = WeakValueDictionary()

    def _slots_of(self, agent: str) -> asyncio.Semaphore:
        slots = self._agent_slots.get(agent)
        if slots is None:
            slots = asyncio.Semaphore(self._settings.fetch_concurrency)
            self._agent_slots[agent] = slots
        return slots

    async def fetch(
        self, url: str, allow: Callable[[str], bool] | None = None, agent: str = ""
    ) -> Page:
        """Fetch a page. `allow` is the caller's domain policy, checked on every redirect hop
        like the address checks, so a redirect can't lead outside the allowed domains. `agent`
        is the caller's name: its fetches wait for each other first (FETCH_CONCURRENCY at once),
        so an agent reading slow sites doesn't take every slot from the others."""
        redirects: list[str] = []
        async with self._slots_of(agent), self._slots:
            try:
                page = await self._fetch_by_deadline(url, allow, redirects)
            except FetchError as e:
                outcome = "blocked" if str(e) == BLOCKED else "error"
                note_fetch(url, outcome=outcome, error=str(e), redirects=redirects)
                raise
            note_fetch(url, outcome="ok", final_url=page.url, redirects=redirects)
            return page

    async def _fetch_by_deadline(
        self, url: str, allow: Callable[[str], bool] | None, redirects: list[str]
    ) -> Page:
        """FETCH_TIMEOUT bounds the whole fetch, redirects and body included. httpx's timeout
        applies to each network operation, so a server sending a byte every few seconds would
        otherwise hold one of its agent's fetch slots for as long as it liked."""
        timeout = self._settings.fetch_timeout
        try:
            async with asyncio.timeout(timeout):
                return await self._fetch(url, allow, redirects)
        except TimeoutError:
            raise FetchError(f"timed out after {timeout:g}s") from None

    async def fetch_resource(
        self,
        url: str,
        allow: Callable[[str], bool] | None = None,
        headers: dict[str, str] | None = None,
        budget: ByteBudget | None = None,
        public_only: bool = False,
        visit: Callable[[str], None] | None = None,
    ) -> Resource:
        """A file a page asks for while the browser renders it (see render.py), checked like a
        page: the address on every redirect hop and at connect time, `allow`, FETCH_MAX_BYTES
        and FETCH_TIMEOUT. `budget` is what the page's files may still load between them; with
        none left, the file isn't requested. Any content type is read, and an error status is
        passed on rather than refused: the page's scripts may handle it. With `public_only`,
        private addresses are refused even with ALLOW_PRIVATE_NETWORKS. Not written to the audit
        log's `fetches`: render.py records a summary per page, with the hosts `visit` is told of
        (each hop's URL, before it is requested). `headers` are the browser's, already filtered by
        the renderer."""
        if budget is not None:
            budget.check()
        hops = 0
        set_cookies: list[SetCookie] = []

        def on_hop(hop: str) -> None:
            nonlocal hops
            hops += 1
            if visit is not None:
                visit(hop)

        timeout = self._settings.fetch_timeout
        try:
            async with asyncio.timeout(timeout):
                resource = await self._follow(
                    url,
                    allow,
                    partial(self._read_resource, budget=budget),
                    headers=headers,
                    public_only=public_only,
                    visit=on_hop,
                    set_cookies=set_cookies,
                )
                resource.redirected = hops > 1
                resource.set_cookies = set_cookies
                return resource
        except TimeoutError:
            raise FetchError(f"timed out after {timeout:g}s") from None

    async def _fetch(
        self,
        url: str,
        allow: Callable[[str], bool] | None = None,
        redirects: list[str] | None = None,
    ) -> Page:
        set_cookies: list[SetCookie] = []
        headers = {"Accept": ACCEPT_PAGE, **NAVIGATION_HEADERS}
        if language := self._settings.accept_language.strip():
            headers["Accept-Language"] = language
        page = await self._follow(
            url,
            allow,
            self._read_page,
            headers=headers,
            set_cookies=set_cookies,
            redirects=redirects,
        )
        page.set_cookies = cookies_for(page.url, set_cookies)
        return page

    async def _follow(
        self,
        url: str,
        allow: Callable[[str], bool] | None,
        read: Callable[[httpx.Response], Awaitable[T]],
        headers: dict[str, str] | None = None,
        public_only: bool = False,
        visit: Callable[[str], None] | None = None,
        set_cookies: list[SetCookie] | None = None,
        redirects: list[str] | None = None,
    ) -> T:
        """GET `url`, following redirects by hand so each hop is checked, and `read` the final
        response while it is open. `set_cookies` is filled with the Set-Cookie headers of every
        hop, and `redirects` with each address it is sent on to, before that is checked."""
        client = self._public_client if public_only else self._client
        headers = headers or {}
        cookies = httpx.Cookies()  # for this fetch only: some sites set one and redirect
        for _ in range(MAX_REDIRECTS + 1):
            await self._check_url(url, allow, public_only)
            if visit is not None:
                visit(url)
            try:
                request = client.build_request(
                    "GET",
                    url,
                    timeout=self._settings.fetch_timeout,
                    headers=httpx.Headers(
                        {
                            **headers,
                            **(self.signer.headers(url) if self.signer else {}),
                            "User-Agent": self._settings.user_agent,
                            "Accept-Encoding": ACCEPT_ENCODING,
                        },
                        encoding="utf-8",
                    ),
                )
                # Cookies can hold any text, and httpx would refuse to add one that isn't ASCII.
                request.headers.encoding = "utf-8"
                browser_cookies = request.headers.pop("cookie", "")
                cookies.set_cookie_header(request)
                if browser_cookies:
                    ours = request.headers.get("cookie", "")
                    request.headers["cookie"] = _join_cookies(browser_cookies, ours)
                resp = await client.send(request, stream=True, follow_redirects=False)
                async with aclosing(resp):
                    cookies.extract_cookies(resp)
                    if set_cookies is not None:
                        sent = resp.headers.get_list("set-cookie")
                        set_cookies += [SetCookie(str(resp.url), header) for header in sent]
                    if resp.is_redirect:
                        location = resp.headers.get("location")
                        if not location:
                            raise FetchError(f"redirect without location ({resp.status_code})")
                        try:
                            target = urljoin(url, location)
                            headers = _credentials_left(headers, url, target)
                            url = target
                        except ValueError as e:  # e.g. an unclosed IPv6 bracket: http://[x
                            raise FetchError(f"invalid redirect location: {e}") from e
                        if redirects is not None:
                            redirects.append(url)
                        # Recorded, never refused: the site wrote this URL, not the agent.
                        found = await scan_all(url)
                        note_leaks([k.describe("redirect", "recorded") for k in found if k.secret])
                        continue
                    return await read(resp)
            except (httpx.HTTPError, httpx.InvalidURL, UnicodeError) as e:
                raise FetchError(f"{type(e).__name__}: {e}") from e
        raise FetchError("too many redirects")

    async def _read_page(self, resp: httpx.Response) -> Page:
        if resp.status_code >= 400:
            raise FetchError(f"HTTP {resp.status_code}")
        content_type = resp.headers.get("content-type", "")
        content_type = content_type.split(";")[0].strip().lower()  # case-insensitive
        # A download of no named type is read when its address says it is a PDF, and it is one.
        unnamed = content_type in UNNAMED_TYPES and resp.url.path.lower().endswith(".pdf")
        if content_type in PDF_TYPES or unnamed:
            return await self._read_pdf(resp, content_type)
        if content_type and not (content_type.startswith(TEXT_TYPES) or is_plain(content_type)):
            # The site's words, which the agent reads: only what a type can look like.
            known = re.fullmatch(r"[\w.+-]{1,60}/[\w.+-]{1,100}", content_type, re.ASCII)
            raise FetchError(f"unsupported content type{f': {content_type}' if known else ''}")
        public = await self._came_from_public(resp)
        body = await self._read_limited(resp, self._settings.fetch_max_bytes)
        return Page(
            url=str(resp.url),
            html=self._decode(body, content_type, resp),
            content_type=content_type,
            public=public,
        )

    async def _read_pdf(self, resp: httpx.Response, content_type: str) -> Page:
        public = await self._came_from_public(resp)
        body = await self._read_limited(resp, self._settings.fetch_max_bytes)
        if content_type in UNNAMED_TYPES and not looks_like_pdf(body):
            raise FetchError(f"unsupported content type: {content_type}")
        return Page(url=str(resp.url), html="", content_type=PDF_TYPES[0], public=public, data=body)

    async def _came_from_public(self, resp: httpx.Response) -> bool:
        """Whether a response is a public site's. It matters with ALLOW_PRIVATE_NETWORKS, when the
        page is rendered: a public site's scripts mustn't read private ones. Private means the
        address connected to is, so a DNS answer that changes later can't make a public page pass
        for a private one, and the URL's host is too (the address may be an HTTP
        proxy's). Call it before reading the body: the connection, and its address, can be gone
        after."""
        if not (self._settings.allow_private_networks and self._settings.browser_url):
            return True  # nothing private can be fetched, or nothing is rendered
        stream = resp.extensions.get("network_stream")
        address = stream.get_extra_info("server_addr") if stream is not None else None
        if not address or _is_public(address[0]):
            return True
        try:
            ips = await _resolve(resp.url.host, resp.url.port or 0)
        except (OSError, UnicodeError):
            return True
        return all(map(_is_public, ips))

    async def _read_resource(self, resp: httpx.Response, budget: ByteBudget | None) -> Resource:
        public = await self._came_from_public(resp)
        body = await self._read_limited(resp, self._settings.fetch_max_bytes, budget)
        headers = [
            (name.lower(), value)
            for name, value in resp.headers.multi_items()
            if name.lower() not in _BODY_HEADERS and name.lower() != "set-cookie"
        ]
        return Resource(
            url=str(resp.url),
            status=resp.status_code,
            headers=headers,
            body=body,
            public=public,
        )

    async def _read_limited(
        self, resp: httpx.Response, limit: int, budget: ByteBudget | None = None
    ) -> bytes:
        """The body, refused past `limit` bytes, or once `budget` runs out: both apply to the body
        after decompression, and decompression stops as soon as either is passed."""

        def count(chunk: bytes, size: int) -> int:
            if budget is not None:
                budget.spend(len(chunk))
            if size + len(chunk) > limit:
                raise FetchError(TOO_LARGE)
            return size + len(chunk)

        encoding = resp.headers.get("content-encoding", "").lower()
        codings = [c for c in map(str.strip, encoding.split(",")) if c in _WBITS or c in _UNREAD]
        if len(codings) > 1 or (codings and codings[0] in _UNREAD):
            raise FetchError(f"unsupported content encoding: {', '.join(codings)}")
        if resp.is_stream_consumed:  # a body given in memory, as httpx.MockTransport gives it
            count(resp.content, 0)
            return resp.content
        inflater = _Inflater(codings[0]) if codings else None
        chunks, size = [], 0
        async for raw in resp.aiter_raw():
            # No await between reading what's left and spending it: other files share the budget.
            room = limit - size if budget is None else min(limit - size, budget.left)
            chunk = inflater.feed(raw, room) if inflater else raw
            size = count(chunk, size)
            chunks.append(chunk)
        if inflater and (rest := inflater.flush()):
            count(rest, size)
            chunks.append(rest)
        return b"".join(chunks)

    @staticmethod
    def _decode(body: bytes, content_type: str, resp: httpx.Response) -> str:
        try:
            return charsets.decode(body, content_type, resp.charset_encoding)
        except charsets.UnsupportedCharset as e:
            raise FetchError(str(e)) from None

    async def _check_url(
        self, url: str, allow: Callable[[str], bool] | None = None, public_only: bool = False
    ) -> None:
        try:
            parts = urlsplit(url)
            port = parts.port  # ValueError when out of range or not a number
        except ValueError as e:
            raise FetchError(f"invalid URL: {e}") from e
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise FetchError("only absolute http(s) URLs are supported")
        if allow is not None and not allow(url):
            raise FetchError(BLOCKED)
        if self._settings.allow_private_networks and not public_only:
            return
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                parts.hostname, port, type=socket.SOCK_STREAM
            )
        except socket.gaierror as e:
            raise FetchError(f"DNS resolution failed: {e}") from e
        except UnicodeError as e:  # a label IDNA refuses: empty, or over 63 characters
            raise FetchError(f"invalid hostname: {e}") from e
        if not all(_is_public(info[4][0]) for info in infos):
            raise FetchError("URL resolves to a non-public address")
