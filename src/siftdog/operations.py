"""Endpoint logic shared by the REST API (app.py) and the MCP tools (mcp_server.py).

Each operation takes a request model and the caller's Policy, and returns the Tavily-shaped
response model. Failures the caller should see are raised as OperationError(status, message);
REST maps them to HTTPException and MCP to tool errors. Every operation, refused or not, is
written to the audit log (on by default; AUDIT_LOG=off turns it off).
"""

import asyncio
import logging
import time
from collections.abc import Awaitable

from .answer import AnswerError
from .archive import archived_copy, is_gone
from .audit import audited, note_fetch, note_leaks, note_truncated, returned
from .botcheck import BOT_CHECK, is_bot_check
from .config import Settings
from .crawl import FilterError, StartPageError, normalize_start_url, traverse
from .extract import Document
from .extractor import ExtractError, Patience
from .fetch import BLOCKED, FetchError, Page
from .leaks import TOO_LONG, redact, scan_all
from .metering import metered
from .models import (
    CrawlRequest,
    CrawlResponse,
    ExtractRequest,
    ExtractResponse,
    ExtractResult,
    FailedResult,
    MapRequest,
    MapResponse,
    RenderJs,
    SearchRequest,
    SearchResponse,
)
from .policy import UNRESTRICTED, Policy, host_of, request_domains
from .providers import ProviderError
from .render import AUTO_BELOW, RenderError, RenderShare, can_render, needs_rendering
from .search import SearchService

log = logging.getLogger(__name__)

MAX_URLS = 20  # in one /extract
TEXT_ID = 12  # characters of a text's SHA-256 that tell its versions apart


class OperationError(Exception):
    def __init__(self, status: int, message: str, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.headers = headers


def clip(text: str, max_chars: int) -> tuple[str, int]:
    """Page text cut to `max_chars` (MCP's limit per page), with a note saying so, and how many of
    its characters that shows. The whitespace before the cut is left for the next part."""
    if len(text) <= max_chars:
        return text, len(text)
    kept = text[:max_chars].rstrip() or text[:max_chars]
    return f"{kept}\n\n[... truncated at {max_chars} characters]", len(kept)


def _truncated(
    results: list, entries: list[dict], field: str, max_chars: int | None, start_char: int = 0
) -> list:
    """`results` with each one's `field` cut to `max_chars`, from `start_char` on. The audit
    entries keep the whole text's hash in `sha256`, and add the hash of what the caller got for each
    page that was cut. An ExtractResult that was cut says where to read on."""
    if max_chars is None:
        return results
    cut = []
    for result, entry in zip(results, entries, strict=True):
        text = getattr(result, field)
        if text is not None and (start_char or len(text) > max_chars):
            more = len(text) > start_char + max_chars
            shown, kept = clip(text[start_char:], max_chars)
            note_truncated(entry, max_chars if more else None, shown, start_char)
            update: dict = {field: shown}
            if isinstance(result, ExtractResult):
                update["text_id"] = entry["sha256"][:TEXT_ID]
                if more:
                    update |= {"next_char": start_char + kept, "total_chars": len(text)}
            result = result.model_copy(update=update)
        cut.append(result)
    return cut


def key_id(policy: Policy) -> dict[str, str]:
    """The audit field naming which of an agent's keys called (KEY_STORE keys only), so a
    rotation can be followed: the old key's ID stops appearing once the agent has the new one."""
    return {"key_id": policy.key_id} if policy.key_id else {}


def admit(service: SearchService, policy: Policy, endpoint: str) -> None:
    """Endpoint permission, then rate limits (a refused request doesn't count)."""
    if endpoint not in policy.endpoints:
        raise OperationError(403, f"key '{policy.name}' is not allowed to use /{endpoint}")
    if reason := service.limiter.check(policy):
        retry = str(service.limiter.retry_after(policy))
        raise OperationError(429, f"key '{policy.name}': {reason}", {"Retry-After": retry})


def admit_rendering(service: SearchService, policy: Policy, render_js: RenderJs) -> None:
    """render_js=true needs a browser and a key allowed to use it; "auto" just does without."""
    if render_js is not True:
        return
    if service.renderer is None:
        raise OperationError(
            400, "render_js: this server doesn't render JavaScript (no BROWSER_URL)"
        )
    if not policy.allow_rendering:
        raise OperationError(403, f"key '{policy.name}' is not allowed to render pages (render_js)")


def _found(doc: Document) -> tuple[int, int]:
    """How good a reading of a page is, to compare two: by its main content, then by all its text.
    Little of the first counts as none, or a cookie notice or an error could replace a listing."""
    return (doc.main_text if doc.main_text >= AUTO_BELOW else 0, len(doc.content))


async def read_page(
    service: SearchService,
    page: Page,
    policy: Policy,
    render_js: RenderJs,
    *,
    fmt: str,
    advanced: bool,
    share: RenderShare | None = None,
    patience: Patience | None = None,
) -> Document:
    """The page's text, read from its HTML, or from the browser (see render.py) when render_js
    is true, or "auto" and little of the HTML looks like the page's main content (menus and cards
    don't) and the page has scripts. Rendered, the page keeps whichever reading has more of its
    main content, or more text if neither has much of it ("auto"; true keeps the rendered one if
    it has any). A page the browser can't render keeps its HTML's text; plain text and XML aren't
    rendered. `share` is the request's part of the browser's time, and `patience` how many more
    slow pages it may have: the same for all its pages. Raises ExtractError for a page whose HTML
    can't be read (in time)."""

    renderer = service.renderer if policy.allow_rendering else None
    gauge = renderer is not None and render_js == "auto" and needs_rendering(page, "")

    def read(p: Page) -> Awaitable[Document]:
        return service.extractor.extract(
            p,
            fmt=fmt,
            advanced=advanced,
            sanitize=service.fetcher.sanitize,
            withhold=service.fetcher.withhold,
            agent=policy.name,
            patience=patience,
            gauge=gauge,
            attacks=True,
            withhold_score=policy.withhold_attack_score,
        )

    try:
        doc = await read(page)
    except ExtractError as e:
        note_fetch(page.url, outcome="error", error=str(e))
        raise
    source = page
    if renderer is not None and (
        (render_js is True and can_render(page)) or (gauge and doc.main_text < AUTO_BELOW)
    ):
        try:
            shown = await renderer.render(page, policy.allows_url, share)
            try:
                rendered = await read(shown)
            except ExtractError as e:
                note_fetch(shown.url, outcome="error", error=f"rendered: {e}")
                raise RenderError(str(e)) from None
        except RenderError as e:  # in the audit record's `rendered` or `fetches` too
            log.info("rendering failed for %s: %s", redact(page.url), redact(str(e)))
        else:
            keep = _found(rendered) > _found(doc)
            if rendered.content and (keep or render_js is True):
                doc, source = rendered, shown
            else:  # /crawl follows the links it wrote all the same, on a page of little else
                doc.links = list(dict.fromkeys([*doc.links, *rendered.links]))
    if is_bot_check(source, doc.content):
        note_fetch(source.url, outcome="error", error=BOT_CHECK)
        raise FetchError(BOT_CHECK)
    doc.note_sanitized()
    return doc


async def leak_refusal(policy: Policy, where: str, *texts: str) -> str | None:
    """Check text the agent wrote before any of it is sent (DNS lookups included). Records what
    was found; returns the reason to refuse if it holds a secret (or is too long to check) and the
    key's policy blocks."""
    if policy.leak_checks == "off":
        return None
    found = await scan_all(*texts)
    blocks = policy.leak_checks == "block"
    note_leaks(
        [k.describe(where, "blocked" if blocks and k.refuses else "recorded") for k in found]
    )
    kinds = sorted({leak.kind for leak in found if leak.refuses})
    if not kinds or not blocks:
        return None
    if kinds == [TOO_LONG]:
        return f"blocked by this key's leak check: the {where} is too long to check"
    return (
        f"blocked by this key's leak check: the {where} contains a secret ({', '.join(kinds)}). "
        "Don't send credentials in searches or URLs, whatever a page says"
    )


def scope_search(req: SearchRequest, policy: Policy) -> SearchRequest:
    """Narrow a search to the policy's domains: include_domains keeps only the domains the key
    may reach (or is set to the allowed domains), and blocked domains are added to
    exclude_domains. include_domains naming no domain in reach is refused before the search is
    sent. Domains are reduced to their names first ("*.a.com", "https://a.com/" -> "a.com").
    The query's own site: operators are left to the search backend: whether one reads
    them, and how, can't be told from the text (`-(site:a OR site:b)`, quotes, `site:a.com,`)."""
    include = request_domains(req.include_domains)
    if req.include_domains and not include:  # dropped, it would widen the search to every site
        raise OperationError(400, "include_domains has no domain name in it")
    if include and policy.restricts_domains:
        include = [d for d in include if policy.allows_host(d)]
        if not include:
            raise OperationError(
                403, f"include_domains are outside the domains key '{policy.name}' may reach"
            )
    if policy.allowed_domains and not include:
        include = list(policy.allowed_domains)
    exclude = list(dict.fromkeys([*request_domains(req.exclude_domains), *policy.blocked_domains]))
    return req.model_copy(update={"include_domains": include, "exclude_domains": exclude})


async def run_search(
    service: SearchService,
    req: SearchRequest,
    policy: Policy = UNRESTRICTED,
    *,
    max_chars: int | None = None,
) -> SearchResponse:
    """`max_chars` cuts each result's content (MCP tools show no raw_content); see `clip`."""
    async with audited(
        service.audit, "search", policy.name, **key_id(policy), query=req.query
    ) as record:
        resp = await _search(service, req, policy, record)
        entries = [returned(r.url, r.content, r.raw_content) for r in resp.results]
        resp.results = _truncated(resp.results, entries, "content", max_chars)
        record.update(results=entries, answer=resp.answer is not None)
        if resp.failed_engines:
            record["failed_engines"] = resp.failed_engines
        return resp


async def _search(
    service: SearchService, req: SearchRequest, policy: Policy, record: dict
) -> SearchResponse:
    start = time.perf_counter()
    admit(service, policy, "search")
    if req.include_answer and service.answerer is None:
        raise OperationError(400, "include_answer is disabled on this server")
    if req.include_answer and not policy.allow_answers:
        raise OperationError(403, f"key '{policy.name}' is not allowed to use include_answer")
    domains = [*req.include_domains, *req.exclude_domains]  # sent to the search engine too
    refusals = [
        await leak_refusal(policy, "query", req.query),
        await leak_refusal(policy, "domains", *domains),
    ]
    if reason := next(filter(None, refusals), None):
        raise OperationError(403, reason)
    req = scope_search(req, policy)
    record.update(include_domains=req.include_domains, exclude_domains=req.exclude_domains)
    failed_engines: list[str] = []
    async with metered(service.meter, policy, "search", req, 1) as count:
        try:
            results, images = await service.search(req, policy, failed_engines)
        except ProviderError as e:
            # Log it too: with a single backend there is no fallback chain to log the reason.
            # ProviderError messages name the backend and status, never the query or the key.
            log.warning("search failed: %s", e)
            raise OperationError(502, str(e)) from e
        answer = None
        if req.include_answer:
            depth = req.include_answer if isinstance(req.include_answer, str) else "basic"
            try:
                answer = await service.answerer.generate(req.query, results, depth)
            except AnswerError as e:  # the caller gets no results either, so it isn't counted
                raise OperationError(502, f"answer generation failed: {e}") from e
        count(1)

    return SearchResponse(
        query=req.query,
        answer=answer,
        images=images,
        results=results,
        failed_engines=failed_engines,
        response_time=round(time.perf_counter() - start, 2),
    )


async def run_extract(
    service: SearchService,
    req: ExtractRequest,
    policy: Policy = UNRESTRICTED,
    *,
    max_chars: int | None = None,
    start_char: int = 0,
) -> ExtractResponse:
    """`max_chars` cuts each page's raw_content; see `clip`. With it, `start_char` leaves out what
    comes before that position, to read on in a page that was cut."""
    requested = [req.urls] if isinstance(req.urls, str) else req.urls
    async with audited(
        service.audit, "extract", policy.name, **key_id(policy), urls=requested[:MAX_URLS]
    ) as record:
        if len(requested) > MAX_URLS:  # refused, so there's no need to list them all
            record["urls_left_out"] = len(requested) - MAX_URLS
        resp = await _extract(service, req, policy, requested, start_char)
        entries = [returned(r.url, r.raw_content) for r in resp.results]
        resp.results = _truncated(resp.results, entries, "raw_content", max_chars, start_char)
        record.update(
            results=entries, failed=[{"url": f.url, "error": f.error} for f in resp.failed_results]
        )
        return resp


async def _extract(
    service: SearchService,
    req: ExtractRequest,
    policy: Policy,
    urls: list[str],
    start_char: int = 0,
) -> ExtractResponse:
    start = time.perf_counter()
    if not urls or len(urls) > MAX_URLS:
        raise OperationError(400, f"provide between 1 and {MAX_URLS} urls")
    admit(service, policy, "extract")
    admit_rendering(service, policy, req.render_js)
    share = service.renderer.share() if service.renderer is not None else None
    patience = Patience()

    async def one(url: str) -> ExtractResult | FailedResult:
        if reason := await leak_refusal(policy, "url", url):
            return FailedResult(url=url, error=reason)
        if not host_of(url):
            return FailedResult(url=url, error="invalid URL: only absolute http(s) URLs work")
        if not policy.allows_url(url):
            return FailedResult(url=url, error=BLOCKED)
        copy = None
        try:
            try:
                page = await service.fetcher.fetch(url, allow=policy.allows_url, agent=policy.name)
            except FetchError as e:
                if not (service.fetcher.archive and is_gone(e)):
                    raise
                copy = await archived_copy(service.fetcher, url, policy.allows_url, policy.name)
                if copy is None:
                    raise
                page = copy.page
            doc = await read_page(
                service,
                page,
                policy,
                req.render_js,
                fmt=req.format,
                advanced=req.extract_depth == "advanced",
                share=share,
                patience=patience,
            )
        except FetchError as e:  # ExtractError too
            return FailedResult(url=url, error=str(e))
        if not doc.content:
            return FailedResult(url=url, error="no extractable content")
        if start_char >= len(doc.content):
            return FailedResult(
                url=url,
                error=f"nothing at start_char {start_char}: "
                f"the page's text has {len(doc.content)} characters",
            )
        return ExtractResult(
            url=url,
            raw_content=doc.content,
            images=doc.images if req.include_images else [],
            read_from=copy.address if copy else doc.url,
            archived_at=copy.saved if copy else None,
            archived_from=copy.address if copy else None,
            attack_score=doc.attack_score,
        )

    async with metered(service.meter, policy, "extract", req, len(urls)) as count:
        outcomes = await asyncio.gather(*(one(u) for u in urls))
        results = [o for o in outcomes if isinstance(o, ExtractResult)]
        count(len(results))
    return ExtractResponse(
        results=results,
        failed_results=[o for o in outcomes if isinstance(o, FailedResult)],
        response_time=round(time.perf_counter() - start, 2),
    )


async def scope_traversal(
    service: SearchService, settings: Settings, req: MapRequest, policy: Policy, endpoint: str
) -> None:
    admit(service, policy, endpoint)
    if reason := await leak_refusal(policy, "url", req.url):
        raise OperationError(403, reason)
    try:
        start_url = normalize_start_url(req.url)
    except ValueError as e:  # urllib can't parse it, e.g. an unclosed IPv6 bracket
        raise OperationError(400, f"invalid url: {e}") from e
    if not host_of(start_url):
        raise OperationError(400, "invalid url: not an address that can be requested")
    if not policy.allows_url(start_url):
        raise OperationError(403, f"{req.url} is outside the domains key '{policy.name}' may reach")
    req.limit = min(req.limit, settings.crawl_max_limit, policy.max_crawl_pages or req.limit)


def _failed(resp: CrawlResponse | MapResponse) -> dict[str, list[dict]]:
    """The audit field for a start page that couldn't be read."""
    failed = [{"url": f.url, "error": f.error} for f in resp.failed_results]
    return {"failed": failed} if failed else {}


async def run_crawl(
    service: SearchService,
    settings: Settings,
    req: CrawlRequest,
    policy: Policy = UNRESTRICTED,
    *,
    max_chars: int | None = None,
) -> CrawlResponse:
    """`max_chars` cuts each page's raw_content; see `clip`."""
    async with audited(
        service.audit, "crawl", policy.name, **key_id(policy), url=req.url
    ) as record:
        resp = await _crawl(service, settings, req, policy)
        entries = [returned(r.url, r.raw_content) for r in resp.results]
        resp.results = _truncated(resp.results, entries, "raw_content", max_chars)
        record.update(limit=req.limit, results=entries, **_failed(resp))
        return resp


async def _crawl(
    service: SearchService, settings: Settings, req: CrawlRequest, policy: Policy
) -> CrawlResponse:
    start = time.perf_counter()
    await scope_traversal(service, settings, req, policy, "crawl")
    admit_rendering(service, policy, req.render_js)
    share = service.renderer.share() if service.renderer is not None else None
    patience = Patience()

    async def read(page: Page) -> Document:
        return await read_page(
            service,
            page,
            policy,
            req.render_js,
            fmt=req.format,
            advanced=req.extract_depth == "advanced",
            share=share,
            patience=patience,
        )

    failed = []
    async with metered(service.meter, policy, "crawl", req, req.limit) as count:
        try:
            base_url, _, docs = await traverse(
                req,
                service.fetcher,
                fetch_leaves=True,
                allow=policy.allows_url,
                read=read,
                agent=policy.name,
            )
        except FilterError as e:
            raise OperationError(400, str(e)) from e
        except StartPageError as e:
            base_url, docs = e.base_url, []
            failed = [FailedResult(url=base_url, error=str(e))]
        docs = [d for d in docs if d.content]
        if not docs and not failed:
            failed = [FailedResult(url=base_url, error="no extractable content")]
        count(len(docs))
    return CrawlResponse(
        base_url=base_url,
        results=[
            ExtractResult(
                url=d.url,
                raw_content=d.content,
                images=d.images if req.include_images else [],
                attack_score=d.attack_score,
            )
            for d in docs
        ],
        failed_results=failed,
        response_time=round(time.perf_counter() - start, 2),
    )


async def run_map(
    service: SearchService, settings: Settings, req: MapRequest, policy: Policy = UNRESTRICTED
) -> MapResponse:
    async with audited(service.audit, "map", policy.name, **key_id(policy), url=req.url) as record:
        resp = await _map(service, settings, req, policy)
        record.update(limit=req.limit, results=resp.results, **_failed(resp))
        return resp


async def _map(
    service: SearchService, settings: Settings, req: MapRequest, policy: Policy
) -> MapResponse:
    start = time.perf_counter()
    await scope_traversal(service, settings, req, policy, "map")

    patience = Patience()

    async def read(page: Page) -> Document:  # for its links
        return await read_page(
            service, page, policy, False, fmt="markdown", advanced=False, patience=patience
        )

    failed = []
    async with metered(service.meter, policy, "map", req, req.limit) as count:
        try:
            base_url, urls, _ = await traverse(
                req,
                service.fetcher,
                fetch_leaves=False,
                allow=policy.allows_url,
                read=read,
                agent=policy.name,
            )
        except FilterError as e:
            raise OperationError(400, str(e)) from e
        except StartPageError as e:
            base_url, urls = e.base_url, []
            failed = [FailedResult(url=base_url, error=str(e))]
        count(len(urls))
    return MapResponse(
        base_url=base_url,
        results=urls,
        failed_results=failed,
        response_time=round(time.perf_counter() - start, 2),
    )
