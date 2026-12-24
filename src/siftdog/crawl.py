"""Breadth-first site traversal shared by /map (URLs only) and /crawl (URLs + content)."""

import asyncio
import time
from collections.abc import Callable
from urllib.parse import urlsplit

import regex

from .extract import Document, extract
from .fetch import Fetcher, FetchError
from .models import MapRequest
from .search import domain_matches

# The agent writes the path and domain patterns, and a pattern can take exponential time to
# match ("(.*?,){30}P"). Python's `re` holds the GIL while it matches, so one request could stall
# every other. The `regex` engine (same syntax) takes a timeout and lets go of the GIL, so the
# links are filtered in a worker thread, within this much CPU time for the whole traversal: plain
# patterns match a path in microseconds.
MATCH_BUDGET = 2.0  # seconds
MAX_PATTERN = 1000  # characters in one pattern


class FilterError(ValueError):
    """A path or domain pattern that can't be used: invalid, too long, or too slow to match."""


def normalize_start_url(url: str) -> str:
    url = url if "://" in url else f"https://{url}"
    parts = urlsplit(url)
    return parts._replace(path=parts.path or "/").geturl()


def _compile(patterns: list[str]) -> list[regex.Pattern]:
    compiled = []
    for pattern in patterns:
        if len(pattern) > MAX_PATTERN:
            raise FilterError(f"invalid path/domain regex: over {MAX_PATTERN} characters")
        try:
            compiled.append(regex.compile(pattern))
        except regex.error as e:
            raise FilterError(f"invalid path/domain regex: {e}") from None
    return compiled


class _UrlFilter:
    def __init__(self, req: MapRequest, root_host: str):
        self.req = req
        self.root_host = root_host
        self.select_paths = _compile(req.select_paths)
        self.exclude_paths = _compile(req.exclude_paths)
        self.select_domains = _compile(req.select_domains)
        self.exclude_domains = _compile(req.exclude_domains)
        self._patterns = any(
            (self.select_paths, self.exclude_paths, self.select_domains, self.exclude_domains)
        )
        self._left = MATCH_BUDGET  # CPU seconds of matching left

    async def allowed(
        self, urls: list[str], allow: Callable[[str], bool] | None = None
    ) -> list[str]:
        """The URLs the filters (and `allow`, the key's domain policy) let through. Patterns are
        matched in a worker thread; one call at a time, as `traverse` awaits each."""
        if not urls:
            return []
        if self._patterns:
            return await asyncio.to_thread(self._allowed, urls, allow)
        return self._allowed(urls, allow)

    def _allowed(self, urls: list[str], allow: Callable[[str], bool] | None) -> list[str]:
        return [u for u in urls if self.allows(u) and (allow is None or allow(u))]

    def allows(self, url: str) -> bool:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if not self.req.allow_external and not (
            host == self.root_host or domain_matches(url, [self.root_host])
        ):
            return False
        if self.select_domains and not self._matches(self.select_domains, host):
            return False
        if self._matches(self.exclude_domains, host):
            return False
        path = parts.path or "/"
        if self.select_paths and not self._matches(self.select_paths, path):
            return False
        return not self._matches(self.exclude_paths, path)

    def _matches(self, patterns: list[regex.Pattern], text: str) -> bool:
        for pattern in patterns:
            if self._left <= 0:
                raise FilterError("path/domain regex too slow to match: simplify it")
            start = time.thread_time()  # CPU time: waiting for the GIL doesn't count
            try:
                found = pattern.search(text, timeout=self._left, concurrent=True)
            except TimeoutError:
                raise FilterError("path/domain regex too slow to match: simplify it") from None
            finally:
                self._left -= time.thread_time() - start
            if found:
                return True
        return False


async def traverse(
    req: MapRequest,
    fetcher: Fetcher,
    *,
    fetch_leaves: bool,
    fmt: str = "markdown",
    advanced: bool = False,
    allow: Callable[[str], bool] | None = None,
) -> tuple[str, list[str], list[Document]]:
    """Breadth-first crawl from req.url up to max_depth link hops, following at most
    max_breadth new links per page. Filters apply to discovered links; the start URL is
    always fetched.

    Returns (base_url, discovered_urls, documents). With fetch_leaves=False (/map) pages at
    max_depth are listed but never fetched, since only their URLs are needed. `allow` is the
    caller's domain policy: links outside it are neither listed nor fetched.

    A link can redirect anywhere, so a page is kept only if the filters allow the URL it ended
    up at too, and only once however many links led to it. Raises FilterError for patterns that
    can't be used."""
    base_url = normalize_start_url(req.url)
    url_filter = _UrlFilter(req, (urlsplit(base_url).hostname or "").removeprefix("www."))
    discovered = [base_url]
    seen = {base_url}
    fetched_urls: set[str] = set()  # final URLs of the pages kept, after redirects
    frontier = [base_url]
    docs: list[Document] = []

    for depth in range(req.max_depth + 1):
        if not frontier:
            break
        if fetch_leaves and len(docs) >= req.limit:
            break
        if not fetch_leaves and (depth == req.max_depth or len(discovered) >= req.limit):
            break
        batch = frontier[: req.limit - len(docs)]
        fetched = await asyncio.gather(
            *(_fetch_doc(fetcher, u, fmt, advanced, allow) for u in batch)
        )
        next_frontier: list[str] = []
        for doc in fetched:
            if doc is None or doc.url in fetched_urls:
                continue  # failed, or redirected to a page already kept
            seen.add(doc.url)  # final URL after redirects
            if depth > 0 and not await url_filter.allowed([doc.url]):
                continue  # redirected outside the filters (the start URL is always kept)
            fetched_urls.add(doc.url)
            docs.append(doc)
            if depth == req.max_depth:
                continue
            new_links = await url_filter.allowed([u for u in doc.links if u not in seen], allow)
            for link in new_links[: req.max_breadth]:
                seen.add(link)
                discovered.append(link)
                next_frontier.append(link)
        frontier = next_frontier
    return base_url, discovered[: req.limit], docs[: req.limit]


async def _fetch_doc(
    fetcher: Fetcher, url: str, fmt: str, advanced: bool, allow: Callable[[str], bool] | None
) -> Document | None:
    try:
        page = await fetcher.fetch(url, allow=allow)
    except FetchError:
        return None
    return await asyncio.to_thread(
        extract, page, fmt=fmt, advanced=advanced, sanitize=fetcher.sanitize
    )
