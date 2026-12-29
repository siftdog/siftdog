import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qs

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__
from .answer import AnswerGenerator
from .audit import AuditLog
from .botauth import DIRECTORY_PATH
from .config import Settings, get_settings
from .detector import problem as detector_problem
from .extractor import Extractor
from .fetch import MAX_CONNECTIONS, Fetcher, fetch_slots, public_only_transport
from .mcp_server import build_mcp, transport_security
from .metering import Meter
from .models import (
    ApiRequest,
    CrawlRequest,
    CrawlResponse,
    ExtractRequest,
    ExtractResponse,
    MapRequest,
    MapResponse,
    SearchRequest,
    SearchResponse,
)
from .operations import OperationError, run_crawl, run_extract, run_map, run_search
from .policy import Policy, PolicySet, Refusal
from .providers import build_provider
from .render import PARALLEL_PER_PAGE, Renderer, check_browser
from .search import SearchService
from .search_check import check_search

log = logging.getLogger(__name__)
bearer = HTTPBearer(auto_error=False)
QUERY_KEY_WARNING = (
    "%s sent its API key in the URL (/mcp?api_key=): URLs end up in proxy and browser logs, and "
    "the MCP specification forbids tokens in the URL. Send it as 'Authorization: Bearer <key>' "
    "if the client can. (Logged once per agent.)"
)


KEY_STORE_CHECK_EVERY = 1.0  # seconds


@asynccontextmanager
async def running(coro: Coroutine[Any, Any, None]) -> AsyncIterator[None]:
    """Run `coro` in the background for the context's lifetime, then cancel it."""
    task = asyncio.create_task(coro)
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


def fetch_connections(settings: Settings) -> int:
    """Connections for the clients that fetch pages: one for every fetch that can be under way. A
    fetch short of one would wait with its slot held and its FETCH_TIMEOUT running, so agents
    reading slow sites could time out the others' pages."""
    rendering = settings.render_concurrency * PARALLEL_PER_PAGE if settings.browser_url else 0
    return max(MAX_CONNECTIONS, fetch_slots(settings) + rendering)


@asynccontextmanager
async def service_context(settings: Settings) -> AsyncIterator[SearchService]:
    """The production SearchService, with its HTTP clients open for the context's lifetime.
    Used by the API server's lifespan and by `siftdog mcp` (stdio)."""
    # httpx logs every request's URL at INFO: the search query, and Mojeek's API key. The MCP SDK
    # turns INFO on, so this can't be left to the `siftdog` command: others run create_app too.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    # User-supplied URLs get their own client whose transport refuses non-public
    # addresses at connect time; SearXNG is often on a private network, so it can't share.
    connections = fetch_connections(settings)
    fetch_transport = None
    if not settings.allow_private_networks:
        fetch_transport = public_only_transport(max_connections=connections)
    # Used when there is no transport of our own; as httpx's defaults otherwise.
    limits = httpx.Limits(max_connections=connections, max_keepalive_connections=20)
    # Search APIs and SearXNG share one client: they're operator-configured endpoints, not
    # caller-supplied URLs, so they don't go through the public-only fetch transport.
    async with (
        httpx.AsyncClient() as client,
        httpx.AsyncClient(transport=fetch_transport, limits=limits) as fetch_client,
        contextlib.AsyncExitStack() as stack,
    ):
        public_client = None
        if settings.allow_private_networks and settings.browser_url:
            # A public page's scripts still get public addresses only (see render.py).
            public_client = await stack.enter_async_context(
                httpx.AsyncClient(transport=public_only_transport(max_connections=connections))
            )
        fetcher = Fetcher(fetch_client, settings, public_client)
        # The browser fetches nothing itself: every request a page makes goes through `fetcher`.
        renderer = None
        if settings.browser_url:
            renderer = await stack.enter_async_context(Renderer.open(settings, fetcher))
        detector = settings.attack_detector.strip()
        if detector and (why := detector_problem(detector)):
            raise RuntimeError(f"ATTACK_DETECTOR: {why}")
        extractor = Extractor(
            settings.extract_timeout, reader=settings.page_reader, detector=detector
        )
        stack.callback(extractor.close)
        extractor.warm_up()
        yield SearchService(
            provider=build_provider(
                settings.search_providers, settings.provider_keys(), client, settings.searxng_url
            ),
            fetcher=fetcher,
            answerer=AnswerGenerator(settings) if settings.answer_enabled else None,
            audit=AuditLog.from_settings(settings),
            renderer=renderer,
            extractor=extractor,
        )


MAX_BODY = 1_000_000  # bytes. 20 URLs of 16,384 characters, all /extract takes, are a third of it.
BODY_TIMEOUT = 30.0  # seconds for all of it to arrive
MAX_ERRORS = 5  # that a 422 lists


class LimitBody:
    """ASGI wrapper that reads a request's body, up to MAX_BODY, before anything else sees the
    request. FastAPI and the MCP SDK read all of it into memory, FastAPI before the API key is
    checked, so a caller without a key could fill the server's."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length", b"")
        size = int(declared) if declared.isdigit() and len(declared) < 20 else 0
        body = bytearray()
        more = size <= MAX_BODY
        status, error = 413, f"the request is over {MAX_BODY:,} bytes"
        try:
            async with asyncio.timeout(BODY_TIMEOUT):
                while more:
                    message = await receive()
                    if message["type"] != "http.request":  # the client hung up partway
                        return
                    body += message.get("body", b"")
                    size = len(body)
                    more = message.get("more_body", False) and size <= MAX_BODY
        except TimeoutError:
            status, error = 408, f"the request took over {BODY_TIMEOUT:g}s to arrive"
        if more or size > MAX_BODY:
            headers = {"Connection": "close"}
            response = JSONResponse({"detail": {"error": error}}, status, headers=headers)
            await response(scope, receive, send)
            return
        whole: Message | None = {"type": "http.request", "body": bytes(body), "more_body": False}

        async def replay() -> Message:
            nonlocal whole
            message, whole = whole, None
            return message if message is not None else await receive()

        await self.app(scope, replay, send)


POLICY_STATE = "siftdog_policy"


class RequireApiKey:
    """ASGI wrapper enforcing API keys on the MCP endpoint, like `authorize` does for REST.
    Accepts `Authorization: Bearer <key>` or, for clients that can't set headers, `?api_key=`.
    Puts the caller's Policy in the request state, where the MCP tools read it."""

    def __init__(self, app: ASGIApp, policies: PolicySet, get_audit: Callable[[], AuditLog | None]):
        self.app = app
        self.policies = policies
        self.get_audit = get_audit
        self._warned: set[str] = set()  # agents already warned about a key in the URL

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            key, in_url = self._key(scope)
            policy = self.policies.check(key)
            if isinstance(policy, Refusal):
                if audit := self.get_audit():
                    audit.refusal("mcp", 401, policy.error, policy.key, policy.key_id)
                response = JSONResponse({"detail": {"error": policy.error}}, status_code=401)
                await response(scope, receive, send)
                return
            if in_url and self.policies.auth_required and policy.name not in self._warned:
                self._warned.add(policy.name)
                log.warning(QUERY_KEY_WARNING, policy.name)
            scope.setdefault("state", {})[POLICY_STATE] = policy
        await self.app(scope, receive, send)

    @staticmethod
    def _key(scope: Scope) -> tuple[str | None, bool]:
        """The key, and whether it came in the URL rather than the Authorization header."""
        auth = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        if auth[:7].lower() == "bearer ":
            return auth[7:].strip(), False
        key = parse_qs(scope.get("query_string", b"").decode()).get("api_key", [None])[0]
        return key, key is not None


def create_app(
    settings: Settings | None = None,
    service: SearchService | None = None,
    policies: PolicySet | None = None,
    meter: Meter | None = None,
) -> FastAPI:
    """Build the app. Tests inject `service` (with fake provider/fetcher) to stay offline;
    `siftdog` passes the `policies` it already loaded to check the listen address. `meter`, if
    given, admits and counts every request (see metering.py)."""
    settings = settings or get_settings()
    # Loaded here so an invalid POLICY_FILE stops the server before it serves anything.
    if policies is None:
        policies = PolicySet.from_settings(settings)

    mcp = build_mcp(lambda: app.state.service, settings, policies)
    mcp_http = mcp.streamable_http_app(
        transport_security=transport_security(settings), stateless_http=settings.mcp_stateless
    )

    def keys_loaded() -> None:
        if audit := current_audit():
            audit.keys_event(
                "keys.loaded", required=policies.auth_required, keys=policies.describe_keys()
            )

    def keys_changed(changes: dict) -> None:
        if audit := current_audit():
            audit.keys_event("keys.changed", source="KEY_STORE", **changes)

    policies.on_keys_changed = keys_changed

    async def watch_keys() -> None:
        """Look at KEY_STORE every second even with no requests coming in, so a key change is
        written to the audit log when it happens, not at the next request."""
        while True:
            await asyncio.sleep(KEY_STORE_CHECK_EVERY)
            policies.refresh()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Mounted, the MCP app's own lifespan never runs, so its session manager starts here.
        async with mcp.session_manager.run(), contextlib.AsyncExitStack() as stack:
            if service is not None:
                app.state.service = service
            else:
                app.state.service = await stack.enter_async_context(service_context(settings))
                # In the background: SearXNG may still be starting, and serving mustn't wait.
                await stack.enter_async_context(running(check_search(app.state.service.provider)))
                await stack.enter_async_context(running(check_browser(app.state.service.renderer)))
            if meter is not None:
                app.state.service.meter = meter
            keys_loaded()
            if policies.key_store:
                await stack.enter_async_context(running(watch_keys()))
            yield

    app = FastAPI(title="siftdog", version=__version__, lifespan=lifespan)
    app.add_middleware(LimitBody)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, e: RequestValidationError) -> JSONResponse:
        """As FastAPI's, but for the first few errors, and without the caller's input again."""
        errors = [
            {k: error[k] for k in ("type", "loc", "msg")} for error in e.errors()[:MAX_ERRORS]
        ]
        return JSONResponse({"detail": errors}, 422)

    def current_audit() -> AuditLog | None:
        service = getattr(app.state, "service", None)
        return service.audit if service is not None else None

    # Without sessions there is nothing to send on the stream a GET opens, which would stay open
    # for as long as the client does. MCP clients take the 405 to mean there isn't one.
    methods = ["POST"] if settings.mcp_stateless else None
    guarded_mcp = RequireApiKey(mcp_http, policies, current_audit)
    app.router.routes.append(Route("/mcp", guarded_mcp, methods=methods))

    def svc(request: Request) -> SearchService:
        return request.app.state.service

    def authorize(
        body: ApiRequest, creds: HTTPAuthorizationCredentials | None, event: str
    ) -> Policy:
        policy = policies.check(creds.credentials if creds else body.api_key)
        if isinstance(policy, Refusal):
            if audit := current_audit():
                audit.refusal(event, 401, policy.error, policy.key, policy.key_id)
            raise HTTPException(401, detail={"error": policy.error})
        return policy

    def failed(e: OperationError) -> HTTPException:
        return HTTPException(e.status, detail={"error": e.message}, headers=e.headers)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok"}

    @app.get("/key")
    async def key_check(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
        """Whether the caller's key is accepted, and as which agent. Searches and fetches
        nothing, and counts towards no limit: `siftdog run` asks before it starts an agent."""
        policy = policies.check(creds.credentials if creds else None)
        audit = current_audit()
        if isinstance(policy, Refusal):
            if audit:
                audit.refusal("key.check", 401, policy.error, policy.key, policy.key_id)
            raise HTTPException(401, detail={"error": policy.error})
        if audit:
            audit.key_check(policy.name, policy.key_id)
        return {"agent": policy.name, "key_id": policy.key_id}

    @app.get(DIRECTORY_PATH, include_in_schema=False)
    async def key_directory(request: Request, service: SearchService = Depends(svc)) -> Response:
        """The public key requests are signed with (WEB_BOT_AUTH_KEY), for whoever checks them:
        no API key is asked for. 404 when requests aren't signed."""
        signer = getattr(service.fetcher, "signer", None)
        if signer is None:
            raise HTTPException(404, detail={"error": "not found"})
        host = request.headers.get("host", "")
        if not host.isascii():  # no host name is, as it is sent
            raise HTTPException(400, detail={"error": "invalid Host header"})
        return Response(signer.directory(), headers=signer.directory_headers(host))

    @app.post("/search", response_model=SearchResponse, response_model_exclude_none=False)
    async def search(
        req: SearchRequest,
        creds: HTTPAuthorizationCredentials | None = Depends(bearer),
        service: SearchService = Depends(svc),
    ) -> SearchResponse:
        policy = authorize(req, creds, "search")
        try:
            return await run_search(service, req, policy)
        except OperationError as e:
            raise failed(e) from e

    @app.post("/extract", response_model=ExtractResponse)
    async def extract_urls(
        req: ExtractRequest,
        creds: HTTPAuthorizationCredentials | None = Depends(bearer),
        service: SearchService = Depends(svc),
    ) -> ExtractResponse:
        policy = authorize(req, creds, "extract")
        try:
            return await run_extract(service, req, policy)
        except OperationError as e:
            raise failed(e) from e

    @app.post("/crawl", response_model=CrawlResponse)
    async def crawl(
        req: CrawlRequest,
        creds: HTTPAuthorizationCredentials | None = Depends(bearer),
        service: SearchService = Depends(svc),
    ) -> CrawlResponse:
        policy = authorize(req, creds, "crawl")
        try:
            return await run_crawl(service, settings, req, policy)
        except OperationError as e:
            raise failed(e) from e

    @app.post("/map", response_model=MapResponse)
    async def map_site(
        req: MapRequest,
        creds: HTTPAuthorizationCredentials | None = Depends(bearer),
        service: SearchService = Depends(svc),
    ) -> MapResponse:
        policy = authorize(req, creds, "map")
        try:
            return await run_map(service, settings, req, policy)
        except OperationError as e:
            raise failed(e) from e

    return app
