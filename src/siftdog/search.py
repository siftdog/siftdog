"""/search pipeline: provider hits -> domain filtering -> (optional) page fetch + extraction
-> BM25 chunk selection and scoring -> (optional) images and LLM answer."""

import asyncio
import logging
from dataclasses import replace
from typing import TYPE_CHECKING

from .answer import AnswerGenerator
from .audit import AuditLog, note_fetch, note_sanitized
from .botcheck import BOT_CHECK, is_bot_check
from .extract import Document
from .extractor import ExtractError, Extracts, InThread, Patience, Ranking
from .fetch import Fetcher, FetchError
from .leaks import redact
from .metering import Meter
from .models import SearchRequest, SearchResult
from .policy import UNRESTRICTED, Policy, RateLimiter, domain_in, host_of, request_domains
from .providers import Hit, Hits, ProviderError, SearchProvider
from .rank import bm25_scores, combine_scores
from .sanitize import clean_text, withhold_commands, withhold_requests

if TYPE_CHECKING:
    from .render import Renderer

log = logging.getLogger(__name__)


def domain_matches(url: str, domains: list[str]) -> bool:
    return domain_in(host_of(url), request_domains(domains))


def resolve_time_range(req: SearchRequest) -> str | None:
    if req.time_range or req.days is None:
        return req.time_range
    if req.days <= 1:
        return "day"
    if req.days <= 7:
        return "week"
    if req.days <= 31:
        return "month"
    return "year"


def _without_commands(hit: Hit) -> Hit:
    """Snippets quote pages, and what a page orders AI agents to do is withheld here too."""
    title, in_title = withhold_commands(hit.title)
    snippet, in_snippet = withhold_commands(hit.snippet)
    title, asked_in_title = withhold_requests(title)
    snippet, asked = withhold_requests(snippet)
    in_title, in_snippet = in_title + asked_in_title, in_snippet + asked
    if not (in_title or in_snippet):
        return hit
    note_sanitized(hit.url, {"withheld_passages": in_title + in_snippet})
    return replace(hit, title=title, snippet=snippet)


class SearchService:
    def __init__(
        self,
        provider: SearchProvider,
        fetcher: Fetcher,
        answerer: AnswerGenerator | None,
        audit: AuditLog | None = None,
        renderer: "Renderer | None" = None,
        extractor: Extracts | None = None,
    ):
        self.provider = provider
        self.fetcher = fetcher
        self.answerer = answerer
        self.audit = audit
        self.renderer = renderer  # JavaScript rendering for /extract and /crawl (BROWSER_URL)
        # Reads pages in processes that can be stopped (service_context gives one); without it,
        # in this one, which a hostile page can freeze.
        self.extractor = extractor or InThread()
        self.limiter = RateLimiter()
        self.meter: Meter | None = None

    async def search(
        self,
        req: SearchRequest,
        policy: Policy = UNRESTRICTED,
        failed_engines: list[str] | None = None,
    ) -> tuple[list[SearchResult], list[str]]:
        """The results and the images. Engines that failed while others answered are added to
        `failed_engines`: without them the results may be incomplete."""
        include = request_domains(req.include_domains)
        exclude = request_domains(req.exclude_domains)
        if req.include_domains and not include:
            return [], []  # no domain name in include_domains: nothing can match (see scope_search)
        images_task = (
            asyncio.create_task(self._images(req.query, req.max_results or 5))
            if req.include_images
            else None
        )
        try:
            hits = await self.provider.search(
                req.query,
                topic=req.topic,
                time_range=resolve_time_range(req),
                # Over-fetch so domain filtering and dead pages don't leave us short.
                max_results=max(req.max_results * 2, 10),
                include_domains=include,
                exclude_domains=exclude,
            )
            if failed_engines is not None and isinstance(hits, Hits):
                failed_engines += hits.failed_engines
            # Providers restrict domains natively or with site: operators; filter again regardless.
            if include:
                hits = [h for h in hits if domain_matches(h.url, include)]
            if exclude:
                hits = [h for h in hits if not domain_matches(h.url, exclude)]
            hits = [h for h in hits if policy.allows_url(h.url)][: req.max_results]

            results = await self._build_results(req, hits, policy)
        except BaseException:
            if images_task:
                images_task.cancel()  # nothing will await it now
            raise
        images = [u for u in await images_task if policy.allows_url(u)] if images_task else []
        return results, images

    async def _images(self, query: str, max_results: int) -> list[str]:
        """Images are best-effort: a failure is logged and gives no images, never a failed
        search. A provider's error is logged as its message only, which names the backend and
        never the query."""
        try:
            return await self.provider.images(query, max_results=max_results)
        except ProviderError as e:
            log.warning("image search failed: %s", e)
        except Exception:
            log.exception("image search failed")
        return []

    async def _build_results(
        self, req: SearchRequest, hits: list[Hit], policy: Policy
    ) -> list[SearchResult]:
        if self.fetcher.sanitize:  # snippets come from engines/APIs and can carry hidden text
            hits = [
                replace(
                    h,
                    title=clean_text(h.title),
                    snippet=clean_text(h.snippet),
                    published_date=clean_text(h.published_date or "") or None,
                )
                for h in hits
            ]
        if self.fetcher.withhold:
            hits = [_without_commands(h) for h in hits]
        advanced = req.search_depth == "advanced"
        raw_fmt = "text" if req.include_raw_content == "text" else "markdown"
        docs: list[Document | None] = [None] * len(hits)
        if advanced or req.include_raw_content:
            ranking = Ranking(req.query, req.chunks_per_source) if advanced else None
            patience = Patience()
            docs = await asyncio.gather(
                *(self._fetch_doc(h.url, raw_fmt, ranking, policy, patience) for h in hits)
            )

        # Snippet relevance is scored across all hits at once so BM25 has corpus statistics.
        contents = [h.snippet for h in hits]
        relevance = bm25_scores(req.query, [f"{h.title}\n{h.snippet}" for h in hits])
        if advanced:
            for i, doc in enumerate(docs):
                if doc and doc.content:
                    contents[i] = " [...] ".join(doc.passages)
                    relevance[i] = doc.relevance

        scores = combine_scores(relevance)
        results = [
            SearchResult(
                title=hit.title or (doc.title if doc else ""),
                url=hit.url,
                read_from=doc.url if advanced and doc and doc.content else hit.url,
                content=content,
                score=score,
                raw_content=(doc.content if doc else None) if req.include_raw_content else None,
                published_date=hit.published_date or (doc.published_date if doc else None),
            )
            for hit, doc, content, score in zip(hits, docs, contents, scores, strict=True)
        ]
        return sorted(results, key=lambda r: r.score, reverse=True)

    async def _fetch_doc(
        self, url: str, fmt: str, ranking: Ranking | None, policy: Policy, patience: Patience
    ) -> Document | None:
        try:
            page = await self.fetcher.fetch(url, allow=policy.allows_url, agent=policy.name)
        except FetchError as e:
            log.info("fetch failed for %s: %s", redact(url), redact(str(e)))
            return None
        try:
            doc = await self.extractor.extract(
                page,
                fmt=fmt,
                advanced=ranking is not None,
                sanitize=self.fetcher.sanitize,
                withhold=self.fetcher.withhold,
                agent=policy.name,
                ranking=ranking,
                patience=patience,
                # Scoring takes seconds a page: here only for a key that withholds by score, which
                # mustn't be handed a page's text unchecked.
                attacks=policy.withhold_attack_score is not None,
                withhold_score=policy.withhold_attack_score,
            )
        except ExtractError as e:
            log.info("reading failed for %s: %s", redact(page.url), e)
            note_fetch(page.url, outcome="error", error=str(e))
            return None
        if is_bot_check(page, doc.content):  # the result keeps its snippet
            log.info("reading failed for %s: %s", redact(page.url), BOT_CHECK)
            note_fetch(page.url, outcome="error", error=BOT_CHECK)
            return None
        doc.note_sanitized()
        return doc
