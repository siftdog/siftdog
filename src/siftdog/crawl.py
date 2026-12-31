"""Breadth-first site traversal shared by /map (URLs only) and /crawl (URLs + content)."""

import asyncio
import re._constants as sre
import re._parser
import time
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

import regex

from .extract import Document, extract
from .fetch import Fetcher, FetchError, Page
from .models import MapRequest
from .search import domain_matches

# The agent writes the path and domain patterns, and a pattern can take exponential time to
# match ("(.*?,){30}P"). Python's `re` holds the GIL while it matches, so one request could stall
# every other. The `regex` engine takes a timeout and lets go of the GIL, so the links are
# filtered in a worker thread, within this much CPU time for the whole traversal: plain patterns
# match a path in microseconds.
MATCH_BUDGET = 2.0  # seconds
# `regex` writes out counted repeats when it builds a pattern, about 300 bytes for each
# character they come to: "(?:a{1000}){1000}" would take 300 MB. Patterns are read with `re`'s
# parser first (so they are the `re` syntax they always were) and refused past these sizes.
MAX_PATTERN = 1000  # characters in one pattern
MAX_PATTERNS = 100  # in one request, all four lists together
MAX_SIZE = 10_000  # characters one pattern comes to with its repeats written out
MAX_TOTAL_SIZE = 50_000  # the same, for all of a request's patterns
_REPEATS = (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT)


class FilterError(ValueError):
    """A path or domain pattern that can't be used: invalid, too large, or too slow to match."""


class StartPageError(Exception):
    """The start page couldn't be fetched, so there is nothing to traverse. The message is why."""

    def __init__(self, base_url: str, reason: str):
        super().__init__(reason)
        self.base_url = base_url


def normalize_start_url(url: str) -> str:
    url = url if "://" in url else f"https://{url}"
    parts = urlsplit(url)
    return parts._replace(path=parts.path or "/").geturl()


def _size(items) -> int:
    """How many characters a parsed pattern comes to with its counted repeats written out
    (an open-ended repeat counts its least)."""
    total = 0
    for op, av in items:
        if op in _REPEATS:
            least, most, sub = av
            total += max(least if most == sre.MAXREPEAT else most, 1) * _size(sub)
        elif op is sre.SUBPATTERN:
            total += _size(av[3])
        elif op is sre.BRANCH:
            total += sum(_size(branch) for branch in av[1])
        elif op is sre.ATOMIC_GROUP:
            total += _size(av)
        elif op in (sre.ASSERT, sre.ASSERT_NOT):
            total += _size(av[1])
        elif op is sre.GROUPREF_EXISTS:
            total += _size(av[1]) + (_size(av[2]) if av[2] else 0)
        else:
            total += 1
    return total


def _compile(patterns: list[str], budget: list[int]) -> list[regex.Pattern]:
    """`budget` holds the size left for the request's other patterns."""
    compiled = []
    for pattern in patterns:
        if len(pattern) > MAX_PATTERN:
            raise FilterError(f"invalid path/domain regex: over {MAX_PATTERN} characters")
        try:
            size = _size(re._parser.parse(pattern))
            if size > MAX_SIZE or size > budget[0]:
                raise FilterError("path/domain regex too large: use smaller repeat counts")
            budget[0] -= size
            compiled.append(regex.compile(pattern, cache_pattern=False))
        except (re.error, regex.error) as e:
            raise FilterError(f"invalid path/domain regex: {e}") from None
        except (RecursionError, OverflowError, MemoryError):
            raise FilterError("invalid path/domain regex: nested too deeply") from None
    return compiled


class _UrlFilter:
    """Build with `await _UrlFilter.build(...)`: patterns are compiled in a worker thread."""

    def __init__(self, req: MapRequest, root_host: str):
        self.req = req
        self.root_host = root_host
        lists = (req.select_paths, req.exclude_paths, req.select_domains, req.exclude_domains)
        if sum(map(len, lists)) > MAX_PATTERNS:
            raise FilterError(f"too many path/domain regexes: at most {MAX_PATTERNS}")
        budget = [MAX_TOTAL_SIZE]
        self.select_paths, self.exclude_paths, self.select_domains, self.exclude_domains = (
            _compile(patterns, budget) for patterns in lists
        )
        self._patterns = any(lists)
        self._left = MATCH_BUDGET  # CPU seconds of matching left
        self._verdicts: dict[str, bool] = {}  # links come up on page after page

    @classmethod
    async def build(cls, req: MapRequest, root_host: str) -> "_UrlFilter":
        if not any((req.select_paths, req.exclude_paths, req.select_domains, req.exclude_domains)):
            return cls(req, root_host)
        return await asyncio.to_thread(cls, req, root_host)

    async def allowed(
        self, urls: list[str], allow: Callable[[str], bool] | None = None
    ) -> list[str]:
        """The URLs the filters (and `allow`, the key's domain policy) let through. Patterns are
        matched in a worker thread, as are many URLs; one call at a time, as `traverse` awaits
        each."""
        if len(urls) <= 100 and not self._patterns:
            return self._allowed(urls, allow)
        return await asyncio.to_thread(self._allowed, urls, allow)

    def _allowed(self, urls: list[str], allow: Callable[[str], bool] | None) -> list[str]:
        return [u for u in urls if self._allows(u) and (allow is None or allow(u))]

    def _allows(self, url: str) -> bool:
        if (verdict := self._verdicts.get(url)) is None:
            verdict = self._verdicts[url] = self.allows(url)
        return verdict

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
    read: Callable[[Page], Awaitable[Document]] | None = None,
    agent: str = "",
) -> tuple[str, list[str], list[Document]]:
    """Breadth-first crawl from req.url up to max_depth link hops, following at most
    max_breadth new links per page. Filters apply to discovered links; the start URL is
    always fetched.

    Returns (base_url, discovered_urls, documents). With fetch_leaves=False (/map) pages at
    max_depth are listed but never fetched, since only their URLs are needed. `allow` is the
    caller's domain policy: links outside it are neither listed nor fetched. `read` turns a
    fetched page into a Document (by default, `extract` with `fmt` and `advanced`): /crawl's
    renders pages that need it (operations.read_page).

    A link can redirect anywhere, so a page is kept only if the filters allow the URL it ended
    up at too, and only once however many links led to it. `agent` is the caller's name, for
    Fetcher. Raises FilterError for patterns that can't be used, and StartPageError when the
    start page can't be fetched. Other pages that fail are left out, and the next links take their
    place until 2 * limit pages have been asked for."""
    base_url = normalize_start_url(req.url)
    url_filter = await _UrlFilter.build(
        req, (urlsplit(base_url).hostname or "").removeprefix("www.")
    )
    discovered = [base_url]
    seen = {base_url}
    fetched_urls: set[str] = set()  # final URLs of the pages kept, after redirects
    frontier = [base_url]
    docs: list[Document] = []
    tries = 2 * req.limit  # pages that may still be asked for

    for depth in range(req.max_depth + 1):
        if not frontier:
            break
        if fetch_leaves and len(docs) >= req.limit:
            break
        if not fetch_leaves and (depth == req.max_depth or len(discovered) >= req.limit):
            break
        next_frontier: list[str] = []
        waiting = frontier
        while waiting and tries and len(docs) < req.limit:
            room = min(req.limit - len(docs), tries)
            batch, waiting = waiting[:room], waiting[room:]
            tries -= len(batch)
            fetched = await asyncio.gather(
                *(_fetch_doc(fetcher, u, fmt, advanced, allow, read, agent) for u in batch)
            )
            if depth == 0 and isinstance(fetched[0], FetchError):
                raise StartPageError(base_url, str(fetched[0]))
            for doc in fetched:
                if isinstance(doc, FetchError) or doc.url in fetched_urls:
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
    fetcher: Fetcher,
    url: str,
    fmt: str,
    advanced: bool,
    allow: Callable[[str], bool] | None,
    read: Callable[[Page], Awaitable[Document]] | None,
    agent: str,
) -> Document | FetchError:
    try:
        page = await fetcher.fetch(url, allow=allow, agent=agent)
        if read is not None:
            return await read(page)
    except FetchError as e:  # ExtractError too
        return e
    return await asyncio.to_thread(
        extract,
        page,
        fmt=fmt,
        advanced=advanced,
        sanitize=fetcher.sanitize,
        withhold=fetcher.withhold,
    )
