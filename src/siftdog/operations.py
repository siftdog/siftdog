"""Endpoint logic shared by the REST API (app.py) and the MCP tools (mcp_server.py).

Each operation takes a request model and the caller's Policy, and returns the Tavily-shaped
response model. Failures the caller should see are raised as OperationError(status, message);
REST maps them to HTTPException and MCP to tool errors. Every operation, refused or not, is
written to the audit log (on by default; AUDIT_LOG=off turns it off).
"""

import asyncio
import logging
import re
import time

from .answer import AnswerError
from .audit import audited, note_leaks, returned
from .config import Settings
from .crawl import normalize_start_url, traverse
from .extract import extract
from .fetch import BLOCKED, FetchError
from .leaks import TOO_LONG, scan_all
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
    SearchRequest,
    SearchResponse,
)
from .policy import UNRESTRICTED, Policy, as_looked_up, host_of
from .providers import ProviderError
from .search import SearchService

log = logging.getLogger(__name__)

MAX_URLS = 20  # in one /extract
# A query's own site: operators ("site:a.com", "(site:a.com OR site:b.org)"), but not -site:,
# which leaves a site out. No repeat inside another, so it's linear in the query's length.
SITE_OPERATOR = re.compile(r"(?<![\w-])site:([^\s()\"']+)", re.IGNORECASE)


class OperationError(Exception):
    def __init__(self, status: int, message: str, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.headers = headers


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


def query_sites(query: str) -> list[str]:
    """The hosts that a query's own site: operators name, spelled as `host_of` spells them.
    Values that can't be read as a host are left out."""
    hosts = []
    for value in SITE_OPERATOR.findall(query):
        value = value.removeprefix("*.").lstrip(".")
        if host := host_of(value if "://" in value else f"http://{value}"):
            hosts.append(host)
    return hosts


def scope_search(req: SearchRequest, policy: Policy) -> SearchRequest:
    """Narrow a search to the policy's domains: include_domains keeps only the domains the key
    may reach (or is set to the allowed domains), and blocked domains are added to
    exclude_domains. A search that could only come back empty is refused before it's sent (or
    counted): include_domains, or the query's own site: operators, naming no domain in reach."""
    outside = f"outside the domains key '{policy.name}' may reach"
    include = req.include_domains
    if include and policy.restricts_domains:
        include = [d for d in include if policy.allows_host(as_looked_up(d.strip()))]
        if not include:
            raise OperationError(403, f"include_domains are {outside}")
    sites = query_sites(req.query)
    if sites and not any(policy.reaches_part_of(site) for site in sites):
        raise OperationError(403, f"the query's site: domains are {outside}")
    if policy.allowed_domains and not include:
        include = list(policy.allowed_domains)
    exclude = [*req.exclude_domains, *policy.blocked_domains]
    return req.model_copy(update={"include_domains": include, "exclude_domains": exclude})


async def run_search(
    service: SearchService, req: SearchRequest, policy: Policy = UNRESTRICTED
) -> SearchResponse:
    async with audited(
        service.audit, "search", policy.name, **key_id(policy), query=req.query
    ) as record:
        resp = await _search(service, req, policy, record)
        record.update(
            results=[returned(r.url, r.content, r.raw_content) for r in resp.results],
            answer=resp.answer is not None,
        )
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
    async with metered(service.meter, policy, "search", req, 1) as count:
        try:
            results, images = await service.search(req, policy)
        except ProviderError as e:
            # Log it too: with a single backend there is no fallback chain to log the reason.
            # ProviderError messages name the backend and status, never the query or the key.
            log.warning("search failed: %s", e)
            raise OperationError(502, str(e)) from e
        count(1)

    answer = None
    if req.include_answer:
        depth = req.include_answer if isinstance(req.include_answer, str) else "basic"
        try:
            answer = await service.answerer.generate(req.query, results, depth)
        except AnswerError as e:
            raise OperationError(502, f"answer generation failed: {e}") from e

    return SearchResponse(
        query=req.query,
        answer=answer,
        images=images,
        results=results,
        response_time=round(time.perf_counter() - start, 2),
    )


async def run_extract(
    service: SearchService, req: ExtractRequest, policy: Policy = UNRESTRICTED
) -> ExtractResponse:
    requested = [req.urls] if isinstance(req.urls, str) else req.urls
    async with audited(
        service.audit, "extract", policy.name, **key_id(policy), urls=requested[:MAX_URLS]
    ) as record:
        if len(requested) > MAX_URLS:  # refused, so there's no need to list them all
            record["urls_left_out"] = len(requested) - MAX_URLS
        resp = await _extract(service, req, policy, requested)
        record.update(
            results=[returned(r.url, r.raw_content) for r in resp.results],
            failed=[{"url": f.url, "error": f.error} for f in resp.failed_results],
        )
        return resp


async def _extract(
    service: SearchService, req: ExtractRequest, policy: Policy, urls: list[str]
) -> ExtractResponse:
    start = time.perf_counter()
    if not urls or len(urls) > MAX_URLS:
        raise OperationError(400, f"provide between 1 and {MAX_URLS} urls")
    admit(service, policy, "extract")

    async def one(url: str) -> ExtractResult | FailedResult:
        if reason := await leak_refusal(policy, "url", url):
            return FailedResult(url=url, error=reason)
        if not host_of(url):
            return FailedResult(url=url, error="invalid URL: only absolute http(s) URLs work")
        if not policy.allows_url(url):
            return FailedResult(url=url, error=BLOCKED)
        try:
            page = await service.fetcher.fetch(url, allow=policy.allows_url)
        except FetchError as e:
            return FailedResult(url=url, error=str(e))
        doc = await asyncio.to_thread(
            extract,
            page,
            fmt=req.format,
            advanced=req.extract_depth == "advanced",
            sanitize=service.fetcher.sanitize,
        )
        if not doc.content:
            return FailedResult(url=url, error="no extractable content")
        return ExtractResult(
            url=url, raw_content=doc.content, images=doc.images if req.include_images else []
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


async def run_crawl(
    service: SearchService, settings: Settings, req: CrawlRequest, policy: Policy = UNRESTRICTED
) -> CrawlResponse:
    async with audited(
        service.audit, "crawl", policy.name, **key_id(policy), url=req.url
    ) as record:
        resp = await _crawl(service, settings, req, policy)
        record.update(
            limit=req.limit, results=[returned(r.url, r.raw_content) for r in resp.results]
        )
        return resp


async def _crawl(
    service: SearchService, settings: Settings, req: CrawlRequest, policy: Policy
) -> CrawlResponse:
    start = time.perf_counter()
    await scope_traversal(service, settings, req, policy, "crawl")
    async with metered(service.meter, policy, "crawl", req, req.limit) as count:
        try:
            base_url, _, docs = await traverse(
                req,
                service.fetcher,
                fetch_leaves=True,
                fmt=req.format,
                advanced=req.extract_depth == "advanced",
                allow=policy.allows_url,
            )
        except re.error as e:
            raise OperationError(400, f"invalid path/domain regex: {e}") from e
        docs = [d for d in docs if d.content]
        count(len(docs))
    return CrawlResponse(
        base_url=base_url,
        results=[
            ExtractResult(
                url=d.url, raw_content=d.content, images=d.images if req.include_images else []
            )
            for d in docs
        ],
        response_time=round(time.perf_counter() - start, 2),
    )


async def run_map(
    service: SearchService, settings: Settings, req: MapRequest, policy: Policy = UNRESTRICTED
) -> MapResponse:
    async with audited(service.audit, "map", policy.name, **key_id(policy), url=req.url) as record:
        resp = await _map(service, settings, req, policy)
        record.update(limit=req.limit, results=resp.results)
        return resp


async def _map(
    service: SearchService, settings: Settings, req: MapRequest, policy: Policy
) -> MapResponse:
    start = time.perf_counter()
    await scope_traversal(service, settings, req, policy, "map")
    async with metered(service.meter, policy, "map", req, req.limit) as count:
        try:
            base_url, urls, _ = await traverse(
                req, service.fetcher, fetch_leaves=False, allow=policy.allows_url
            )
        except re.error as e:
            raise OperationError(400, f"invalid path/domain regex: {e}") from e
        count(len(urls))
    return MapResponse(
        base_url=base_url, results=urls, response_time=round(time.perf_counter() - start, 2)
    )
