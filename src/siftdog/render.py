"""JavaScript rendering, for pages that build their text in the browser (BROWSER_URL).

/extract and /crawl read a page's HTML first. When that gives little text (under AUTO_BELOW
characters) and the page has scripts, or when the request sets render_js, the page goes to
Chromium, and its text is read from the document its scripts leave.

The browser opens no connection of its own. Every request a page makes is intercepted here and
fetched by `Fetcher`, with the checks any page gets: public addresses only, on every redirect
hop and at connect time; the key's domain rules; FETCH_MAX_BYTES and FETCH_TIMEOUT. In case
anything weren't intercepted, the browser runs with LOCKDOWN_FLAGS, which leave it no DNS, a
proxy that leads nowhere (loopback addresses included) and no UDP outside a proxy (WebRTC), and
`Renderer` refuses a browser whose command line lacks them. In Docker it runs in a container of
its own, on a network that reaches only the API.

A page may load its scripts, stylesheets and data (fetch, XHR), by GET only, at most
RENDER_MAX_REQUESTS files and MAX_PAGE_BYTES in all, within RENDER_TIMEOUT. Images, media,
fonts, frames, WebSockets and service workers are refused, and so is every method but GET: a page
can't make Siftdog send a form or write to an API. Each page gets a new browser context, so no
cookies or storage carry over from one page to the next. The audit record's `rendered` lists
each rendered page with the number of files and bytes it loaded, the hosts they came from, and
what was refused.
"""

import asyncio
import contextvars
import ipaddress
import logging
import re
import socket
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from .audit import note_rendered
from .config import Settings
from .fetch import BLOCKED, TOO_LARGE, Fetcher, FetchError, Page, Resource
from .leaks import redact
from .policy import host_of

if TYPE_CHECKING:
    from playwright.async_api import Browser, Playwright, Request, Route, WebSocketRoute

log = logging.getLogger(__name__)

# Chromium's own way out, closed. Requests are all intercepted (Renderer._handle); these are for
# anything that isn't, such as WebRTC, which interception doesn't see.
LOCKDOWN_FLAGS = (
    "--host-resolver-rules=MAP * ~NOTFOUND",  # no host name resolves
    "--proxy-server=http://127.0.0.1:9",  # every connection goes to a port nothing listens on
    "--proxy-bypass-list=<-loopback>",  # connections to loopback addresses too
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",  # and WebRTC sends no UDP
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--dns-prefetch-disable",
)
# Makes the browser show its command line (Browser.getBrowserCommandLine), so it can be checked.
AUTOMATION_FLAG = "--enable-automation"
LAUNCH = "launch"  # BROWSER_URL value: start a Chromium here, through Playwright

AUTO_BELOW = 500  # characters: a page whose HTML gives less text, and has scripts, is rendered
MAX_PAGE_BYTES = 20_000_000  # all the files one page loads
PARALLEL_PER_PAGE = 6  # files one page loads at once
LOADS = frozenset({"document", "script", "stylesheet", "xhr", "fetch"})  # resource types
MAX_LISTED = 20  # refused requests listed in a page's audit entry
CONNECT_TIMEOUT = 10.0  # seconds, to reach the browser at BROWSER_URL
WAIT_FOR_START = 30.0  # seconds the startup check waits for the browser to come up
CLOSE_TIMEOUT = 5.0  # seconds past RENDER_TIMEOUT before a stuck browser is given up on
# BROWSER_URL=launch starts Chromium with its sandbox, which pages' code runs in. It isn't
# turned off when the system won't allow it: the browser service in the Compose files runs
# without it, but in a container that holds no secrets and reaches only the API.
NO_SANDBOX = (
    "Chromium can't start its sandbox on this machine (on Ubuntu 23.10 and later, AppArmor "
    "restricts the user namespaces it needs). Run the browser service from the Compose files and "
    "set BROWSER_URL to it, or allow the namespaces (Chromium's apparmor-userns-restrictions.md)"
)

# Request headers not passed on. Fetcher sends its own User-Agent and Accept-Encoding, a new
# context has nothing cached to revalidate, and range requests are for media, which isn't loaded.
_NOT_FORWARDED = {
    "host",
    "user-agent",
    "accept-encoding",
    "connection",
    "content-length",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "range",
}
_SCRIPT = re.compile(r"<script\b", re.IGNORECASE)
_HTML_TYPES = ("text/html", "application/xhtml+xml", "")  # "" is read as HTML by Fetcher too


class RenderError(Exception):
    pass


def needs_rendering(page: Page, text: str) -> bool:
    """Whether render_js "auto" renders a page: HTML with scripts, whose HTML gave little text."""
    return (
        page.content_type in _HTML_TYPES
        and len(text) < AUTO_BELOW
        and _SCRIPT.search(page.html) is not None
    )


@dataclass
class _Load:
    """One page's rendering: what it loaded and what was refused, for the audit record."""

    page: Page
    allow: Callable[[str], bool] | None
    max_requests: int
    requests: int = 0  # files fetched for the page
    bytes: int = 0
    skipped: int = 0  # images, fonts, frames and other files a page's text doesn't need
    hosts: dict[str, None] = field(default_factory=dict)  # in the order first loaded from
    refused: list[dict[str, str]] = field(default_factory=list)
    served: bool = False  # the page itself has been given to the browser
    closed: bool = False

    def refuse(self, url: str, error: str) -> None:
        self.refused.append({"url": url, "error": error})

    def entry(self, final_url: str, error: str | None) -> dict[str, Any]:
        entry: dict[str, Any] = {"url": self.page.url, "outcome": "error" if error else "ok"}
        if final_url != self.page.url:
            entry["final_url"] = final_url
        entry.update(
            requests=self.requests, bytes=self.bytes, hosts=list(self.hosts), skipped=self.skipped
        )
        if self.refused:
            entry["refused"] = self.refused[:MAX_LISTED]
            if len(self.refused) > MAX_LISTED:
                entry["refused_more"] = len(self.refused) - MAX_LISTED
        if error:
            entry["error"] = error
        return entry


class Renderer:
    """Renders pages in one Chromium, connected on first use and again if it goes away. Made by
    `Renderer.open`, which needs Playwright (`pip install 'siftdog[browser]'`)."""

    def __init__(self, settings: Settings, fetcher: Fetcher, playwright: "Playwright"):
        self._settings = settings
        self._fetcher = fetcher
        self._playwright = playwright
        self._browser: Browser | None = None
        self._lock = asyncio.Lock()
        self._slots = asyncio.Semaphore(settings.render_concurrency)

    @classmethod
    @asynccontextmanager
    async def open(cls, settings: Settings, fetcher: Fetcher) -> AsyncIterator["Renderer"]:
        from playwright.async_api import async_playwright

        async with async_playwright() as playwright:
            renderer = cls(settings, fetcher, playwright)
            try:
                yield renderer
            finally:
                await renderer.close()

    async def close(self) -> None:
        from playwright.async_api import Error

        if self._browser is not None:
            with suppress(Error):
                await self._browser.close()  # a browser connected to is only disconnected
            self._browser = None

    @property
    def where(self) -> str:
        url = self._settings.browser_url
        return "started here" if url == LAUNCH else f"at {url}"

    async def check(self) -> str:
        """Connect now, rather than at the first page: the browser's version, or RenderError."""
        browser = await self._connected()
        return f"Chromium {browser.version} {self.where}"

    async def render(self, page: Page, allow: Callable[[str], bool] | None = None) -> Page:
        """`page` as its scripts leave it. The browser gets the HTML Fetcher read, at page.url,
        and every file it asks for is fetched by Fetcher under `allow` (the key's domain
        rules), outside Fetcher's FETCH_CONCURRENCY slots: PARALLEL_PER_PAGE files at a time
        for each of RENDER_CONCURRENCY pages. Raises RenderError. Either way, what the page
        loaded goes in the audit record."""
        load = _Load(page, allow, self._settings.render_max_requests)
        final_url, error = page.url, None
        try:
            async with self._slots:
                async with asyncio.timeout(self._settings.render_timeout + CLOSE_TIMEOUT):
                    html, final_url = await self._render(load)
        except TimeoutError:
            error = f"the browser didn't answer within {self._settings.render_timeout:g}s"
            raise RenderError(error) from None
        except RenderError as e:
            error = str(e)
            raise
        finally:
            note_rendered(load.entry(final_url, error))
        return Page(url=final_url, html=html, content_type="text/html")

    async def _connected(self) -> "Browser":
        async with self._lock:
            if self._browser is None or not self._browser.is_connected():
                self._browser = None
                self._browser = await self._connect()
            return self._browser

    async def _connect(self) -> "Browser":
        from playwright.async_api import Error

        url = self._settings.browser_url
        try:
            if url == LAUNCH:
                browser = await self._playwright.chromium.launch(
                    args=[*LOCKDOWN_FLAGS, AUTOMATION_FLAG], chromium_sandbox=True
                )
            else:
                browser = await self._playwright.chromium.connect_over_cdp(
                    await _by_address(url), timeout=CONNECT_TIMEOUT * 1000
                )
        except (Error, OSError) as e:
            if url == LAUNCH and "sandbox" in str(e).lower():
                raise RenderError(NO_SANDBOX) from None
            raise RenderError(f"can't reach the browser {self.where}: {_first_line(e)}") from None
        try:
            await check_lockdown(browser)
        except BaseException:
            with suppress(Error):
                await browser.close()
            raise
        return browser

    async def _render(self, load: _Load) -> tuple[str, str]:
        from playwright.async_api import Error
        from playwright.async_api import TimeoutError as PlaywrightTimeout

        browser = await self._connected()
        timeout = self._settings.render_timeout
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        # The audit record's lists live in this task's context; Playwright calls the route
        # handler from tasks of its own, so the fetches it makes run in a copy of this one.
        audit_context = contextvars.copy_context()
        gate = asyncio.Semaphore(PARALLEL_PER_PAGE)
        try:
            context = await browser.new_context(
                service_workers="block", user_agent=self._settings.user_agent
            )
        except Error as e:
            raise RenderError(_first_line(e)) from None
        try:
            await context.route(
                "**/*", lambda route: self._handle(route, load, gate, audit_context)
            )
            await context.route_web_socket("**/*", lambda ws: _refuse_socket(ws, load))
            tab = await context.new_page()
            context.on("page", _pop_up_closer(tab))  # only the page asked for is read
            try:
                await tab.goto(load.page.url, wait_until="load", timeout=timeout * 1000)
                left = deadline - loop.time()
                if left > 0:
                    await tab.wait_for_load_state("networkidle", timeout=left * 1000)
            except PlaywrightTimeout:
                pass  # what the page shows by then is what's read
            html = await tab.content()
            if not load.served:
                raise RenderError("the browser didn't load the page")
            return html, tab.url
        except Error as e:
            raise RenderError(_first_line(e)) from None
        finally:
            load.closed = True
            with suppress(Error, TimeoutError):  # a browser that stopped answering
                await asyncio.wait_for(context.close(), CLOSE_TIMEOUT)

    async def _handle(
        self, route: "Route", load: _Load, gate: asyncio.Semaphore, audit_context
    ) -> None:
        from playwright.async_api import Error

        request = route.request
        with suppress(Error):  # the page can close while a file is on its way
            if not load.served and request.is_navigation_request() and _in_main_frame(request):
                load.served = True
                content_type = load.page.content_type or "text/html"
                await route.fulfill(
                    status=200,
                    content_type=f"{content_type}; charset=utf-8",  # Fetcher decoded it
                    body=load.page.html.encode("utf-8", errors="replace"),
                )
                return
            refusal = self._refusal(request, load)
            if refusal is not None:
                if refusal:
                    load.refuse(redact(request.url), refusal)
                else:
                    load.skipped += 1
                await route.abort("blockedbyclient")
                return
            # Playwright answers CORS preflights for intercepted requests itself and lets the page
            # read what is fulfilled across origins. Nothing here has a user's cookies or logins,
            # which is what the same-origin rule protects, and Siftdog could read it anyway.
            load.requests += 1
            headers = _forwarded(await request.all_headers())
            async with gate:
                resource = None
                if not load.closed:
                    fetch = self._fetch(request.url, headers, load)
                    resource = await asyncio.create_task(fetch, context=audit_context)
            if resource is None:
                await route.abort("failed")
                return
            await route.fulfill(
                status=resource.status, headers=_joined(resource.headers), body=resource.body
            )

    def _refusal(self, request: "Request", load: _Load) -> str | None:
        """None to load the file; "" to skip it (a page's text doesn't need it); otherwise why
        it was refused, for the audit record."""
        if request.resource_type not in LOADS:
            return ""
        if request.resource_type == "document" and not _in_main_frame(request):
            return ""  # a frame: its text isn't part of the page's
        if request.method != "GET":
            return f"{request.method} request: a page is rendered with GET requests only"
        if load.allow is not None and not load.allow(request.url):
            return BLOCKED
        if load.requests >= load.max_requests:
            return f"over RENDER_MAX_REQUESTS ({load.max_requests} files)"
        if load.bytes >= MAX_PAGE_BYTES:
            return f"over {MAX_PAGE_BYTES:,} bytes for the page"
        return None

    async def _fetch(self, url: str, headers: dict[str, str], load: _Load) -> Resource | None:
        over = f"over {MAX_PAGE_BYTES:,} bytes for the page"
        left = MAX_PAGE_BYTES - load.bytes
        try:
            resource = await self._fetcher.fetch_resource(
                url, load.allow, headers=headers, max_bytes=left
            )
        except FetchError as e:
            # "response too large" means the page's bytes ran out when they're what stopped it.
            stopped_by_page = str(e) == TOO_LARGE and left < self._settings.fetch_max_bytes
            load.refuse(redact(url), over if stopped_by_page else str(e))
            return None
        if load.bytes + len(resource.body) > MAX_PAGE_BYTES:  # files load six at a time
            load.refuse(redact(url), over)
            return None
        load.bytes += len(resource.body)
        load.hosts.setdefault(host_of(resource.url))
        return resource


async def check_lockdown(browser: "Browser") -> None:
    """Refuse a browser that could open connections of its own: one started without
    LOCKDOWN_FLAGS, or without AUTOMATION_FLAG, which shows the command line to check."""
    from playwright.async_api import Error

    session = await browser.new_browser_cdp_session()
    try:
        arguments = (await session.send("Browser.getBrowserCommandLine"))["arguments"]
    except Error:
        raise RenderError(
            f"the browser doesn't show its command line, so Siftdog can't check that it can't open "
            f"connections of its own: start it with {AUTOMATION_FLAG} and the flags in render.py"
        ) from None
    finally:
        with suppress(Error):
            await session.detach()
    if missing := [flag for flag in LOCKDOWN_FLAGS if flag not in arguments]:
        raise RenderError(
            "the browser could open connections of its own, so Siftdog won't use it: start it "
            "with " + " ".join(f"'{flag}'" for flag in missing)
        )


async def check_browser(
    renderer: "Renderer | None", wait: float = WAIT_FOR_START, retry_every: float = 2.0
) -> None:
    """Connect to the browser at startup, and log the result. Compose starts the browser
    alongside Siftdog, so a browser that can't be reached is tried again for `wait` seconds; one
    that could open connections of its own is refused at once."""
    if renderer is None:
        return
    deadline = asyncio.get_running_loop().time() + wait
    while True:
        try:
            log.info("browser check: %s, ready for JavaScript rendering", await renderer.check())
            return
        except RenderError as e:
            unreachable = str(e).startswith("can't reach")
            if unreachable and asyncio.get_running_loop().time() + retry_every < deadline:
                await asyncio.sleep(retry_every)
                continue
            log.warning(
                "browser check: %s. Pages are read from their HTML until it can be used.", e
            )
            return
        except Exception as e:  # a startup check must never take the server down
            log.warning("browser check: failed to run (%s)", type(e).__name__)
            return


async def _by_address(url: str) -> str:
    """`url` with its host name resolved: Chromium's DevTools endpoint answers only requests
    whose Host is an IP address or localhost (its guard against DNS rebinding). BROWSER_URL is
    the operator's setting, usually a name on a Docker network, not a URL a caller sent."""
    parts = urlsplit(url)
    host = parts.hostname
    if not host or host == "localhost":
        return url
    with suppress(ValueError):
        ipaddress.ip_address(host)
        return url
    infos = await asyncio.get_running_loop().getaddrinfo(host, parts.port, type=socket.SOCK_STREAM)
    ip = str(infos[0][4][0])
    netloc = f"[{ip}]" if ":" in ip else ip
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit(parts._replace(netloc=netloc))


def _in_main_frame(request: "Request") -> bool:
    from playwright.async_api import Error

    try:
        return request.frame.parent_frame is None
    except Error:  # a service worker's request has no frame
        return False


def _forwarded(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: value
        for name, value in headers.items()
        if name.lower() not in _NOT_FORWARDED and not name.lower().startswith("proxy-")
    }


def _joined(headers: list[tuple[str, str]]) -> dict[str, str]:
    """Response headers as Playwright takes them: one value per name, Set-Cookie lines joined by
    newlines, other repeated headers by commas."""
    joined: dict[str, str] = {}
    for name, value in headers:
        if name in joined:
            joined[name] += ("\n" if name == "set-cookie" else ", ") + value
        else:
            joined[name] = value
    return joined


async def _refuse_socket(ws: "WebSocketRoute", load: _Load) -> None:
    from playwright.async_api import Error

    load.refuse(redact(ws.url), "WebSockets aren't opened for a page")
    with suppress(Error):
        await ws.close()


def _pop_up_closer(tab):
    async def close(page) -> None:
        from playwright.async_api import Error

        if page is not tab:
            with suppress(Error):
                await page.close()

    return close


def _first_line(e: BaseException) -> str:
    """Playwright's messages go on for lines (call logs); the first says what happened."""
    lines = str(e).strip().splitlines()
    return lines[0] if lines else type(e).__name__
