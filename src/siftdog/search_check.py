"""A one-off check, when the server starts, that SearXNG can search.

SearXNG's upstream engines block IPs that search a lot, cloud machines especially. Without
this check, the first sign is a 502 on someone's first search. The check sends one fixed query
(`PROBE_QUERY`, never a user's) and logs the result: INFO when SearXNG returns results, WARNING
with the fix when it can't. Only SearXNG is checked: checking a keyed provider would use the
operator's paid quota on every restart."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from urllib.parse import urlsplit, urlunsplit

from .providers import (
    FallbackProvider,
    ProviderError,
    ProviderUnreachable,
    SearchProvider,
    SearxngProvider,
)

log = logging.getLogger(__name__)

WAIT_FOR_START = 60.0  # seconds: Compose starts SearXNG alongside Siftdog, and it takes a while
RETRY_EVERY = 2.0
FIX = (
    "For search that doesn't depend on SearXNG, add a search API key as a fallback, e.g. "
    "SEARCH_PROVIDERS=searxng,brave with BRAVE_API_KEY (docs/reference.md: Search providers)."
)


def without_userinfo(url: str) -> str:
    """The URL without any user:password@, which mustn't reach the log."""
    parts = urlsplit(url)
    if "@" not in parts.netloc:
        return url
    return urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[1]))


def chain(provider: SearchProvider) -> list[SearchProvider]:
    return list(provider.providers) if isinstance(provider, FallbackProvider) else [provider]


async def check_searxng(
    provider: SearxngProvider,
    *,
    others: Sequence[str] = (),
    wait: float = WAIT_FOR_START,
    retry_every: float = RETRY_EVERY,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> tuple[bool, str]:
    """(whether search works, a sentence saying so). `others` names the other providers in the
    chain, which change the advice when SearXNG fails."""
    where = without_userinfo(provider.base_url)
    deadline = clock() + wait
    while True:
        try:
            count, answered, failed = await provider.probe()
            break
        except ProviderUnreachable as e:
            if clock() >= deadline:
                return False, (
                    f"can't reach SearXNG at {where} ({str(e).split(': ', 1)[-1]}). "
                    + after_failure(others, "/search fails until it can")
                )
            await sleep(retry_every)
        except ProviderError as e:
            hint = (
                " Is `json` listed under search.formats in its settings.yml?"
                if str(e).endswith("HTTP 403")
                else ""
            )
            problem = str(e).removeprefix("SearXNG ")
            return False, f"SearXNG at {where} {problem}.{hint} " + after_failure(
                others, "/search fails until that's fixed"
            )
    if count:
        message = f"SearXNG works: {count} results from {', '.join(answered) or 'its engines'}"
        if failed:
            message += f"; failing now: {', '.join(failed)}"
        return True, message
    if failed:
        return False, (
            f"every SearXNG engine failed from this server: {', '.join(failed)}. Engines block "
            "IPs that search a lot, cloud machines especially. "
            + after_failure(others, "/search returns 502 until one recovers")
        )
    return False, (
        "SearXNG answered a test search with no results: check the engines in its "
        "settings.yml. " + after_failure(others, "/search may come back empty meanwhile")
    )


def after_failure(others: Sequence[str], problem: str) -> str:
    """What failing SearXNG means for searches, and the fix."""
    if others:
        return f"Searches still go to {' and '.join(others)}."
    return f"{problem}; /extract, /crawl and /map work regardless. {FIX}"


async def check_search(provider: SearchProvider) -> None:
    """Check each SearXNG in the provider chain, and log the result."""
    providers = chain(provider)
    for p in providers:
        if not isinstance(p, SearxngProvider):
            continue
        others = [getattr(q, "name", type(q).__name__) for q in providers if q is not p]
        try:
            ok, message = await check_searxng(p, others=others)
        except Exception as e:  # a startup check must never take the server down
            log.warning("search check: failed to run (%s)", type(e).__name__)
            continue
        if ok:
            log.info("search check: %s", message)
        else:
            log.warning("search check: %s", message)
