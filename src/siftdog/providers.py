"""Web search backends. A provider only returns raw hits (title/url/snippet); ranking,
content extraction and answers happen in search.py so every backend gets them for free.

SearXNG needs no key. Brave, Exa, Mojeek, Parallel and Tavily use the operator's own API keys.
`SEARCH_PROVIDERS` lists the backends in order; `FallbackProvider` moves to the next one when a
backend fails or finds nothing. Queries and API keys are never logged."""

import html
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import httpx

log = logging.getLogger(__name__)


class ProviderError(Exception):
    pass


class ProviderUnreachable(ProviderError):
    """The backend couldn't be reached at all (connection refused, timeout, DNS)."""


@dataclass
class Hit:
    title: str
    url: str
    snippet: str
    published_date: str | None = None


class Hits(list[Hit]):
    """Hits from a search that some of the backend's engines had no part in."""

    def __init__(self, hits: Sequence[Hit], failed_engines: Sequence[str]):
        super().__init__(hits)
        self.failed_engines = list(failed_engines)  # each as "name (reason)"


class SearchProvider(Protocol):
    async def search(
        self,
        query: str,
        *,
        topic: str,
        time_range: str | None,
        max_results: int,
        include_domains: Sequence[str] = (),
        exclude_domains: Sequence[str] = (),
    ) -> list[Hit]: ...

    async def images(self, query: str, *, max_results: int) -> list[str]: ...


# Callers may send Tavily's short forms; providers below all take the long ones.
_TIME_RANGES = {"d": "day", "w": "week", "m": "month", "y": "year"}
_TIME_DAYS = {"day": 1, "week": 7, "month": 31, "year": 365}
TIMEOUT = 20
PROBE_QUERY = "open source software"  # fixed and harmless: `SearxngProvider.probe` sends it


def normalize_time_range(time_range: str | None) -> str | None:
    return _TIME_RANGES.get(time_range, time_range) if time_range else None


def since(time_range: str | None) -> datetime | None:
    """Earliest publish time for a time_range, or None for no limit."""
    days = _TIME_DAYS.get(normalize_time_range(time_range) or "")
    return datetime.now(UTC) - timedelta(days=days) if days else None


def site_query(query: str, include_domains: Sequence[str]) -> str:
    """Restrict a keyword query to domains with `site:` operators, for engines without a
    domain parameter. search.py also filters hits by domain, so this only improves recall."""
    if not include_domains:
        return query
    sites = " OR ".join(f"site:{d}" for d in include_domains)
    return f"{query} ({sites})" if len(include_domains) > 1 else f"{query} {sites}"


async def request_json(
    client: httpx.AsyncClient,
    name: str,
    method: str,
    url: str,
    *,
    rejects_key: Callable[[httpx.Response], bool] | None = None,
    **kwargs: Any,
) -> Any:
    """One API call; every failure becomes a ProviderError naming the backend, never the query.
    `rejects_key` spots a backend's own bad-key reply when it isn't a 401 or 403."""
    try:
        resp = await client.request(method, url, timeout=TIMEOUT, **kwargs)
    except httpx.HTTPError as e:
        raise ProviderError(f"{name} request failed: {type(e).__name__}") from e
    if resp.status_code in (401, 403) or (rejects_key is not None and rejects_key(resp)):
        raise ProviderError(f"{name} rejected the API key (HTTP {resp.status_code})")
    if resp.status_code == 429:
        raise ProviderError(f"{name} rate limit or quota exceeded (HTTP 429)")
    if resp.status_code >= 400:
        raise ProviderError(f"{name} returned HTTP {resp.status_code}")
    try:
        return resp.json()
    except ValueError as e:
        raise ProviderError(f"{name} returned invalid JSON") from e


def _keep_what_was_found(name: str, page: int, hits: list, error: ProviderError) -> None:
    """A later page of results failed (often a rate limit on back-to-back requests): the hits
    already found are returned, not thrown away with the error. Only the first page's failure
    fails the search. The message names the backend and status, never the query."""
    if not hits:
        raise error
    log.warning("%s: page %d failed, returning %d results: %s", name, page, len(hits), error)


class SearxngProvider:
    """Queries a SearXNG instance's JSON API (requires `json` in search.formats)."""

    name = "searxng"

    def __init__(self, client: httpx.AsyncClient, base_url: str):
        self._client = client
        self._base_url = base_url.rstrip("/")

    @property
    def base_url(self) -> str:
        return self._base_url

    async def probe(self) -> tuple[int, list[str], list[str]]:
        """Send PROBE_QUERY: (number of results, engines that answered, engines that failed as
        "name (reason)"). For the startup check; raises ProviderError like `search`."""
        results, failed = await self._query({"q": PROBE_QUERY, "categories": "general"})
        answered: dict[str, None] = {}
        for r in results:
            engines = r.get("engines") or [r.get("engine")]
            answered.update(dict.fromkeys(e for e in engines if isinstance(e, str) and e))
        return len(results), list(answered), failed

    async def search(
        self,
        query: str,
        *,
        topic: str,
        time_range: str | None,
        max_results: int,
        include_domains: Sequence[str] = (),
        exclude_domains: Sequence[str] = (),
    ) -> list[Hit]:
        params = {
            "q": site_query(query, include_domains),
            "categories": "news" if topic == "news" else "general",
        }
        if time_range:
            params["time_range"] = normalize_time_range(time_range)
        hits: list[Hit] = []
        seen: set[str] = set()
        failed: dict[str, None] = {}  # engines SearXNG reported as failing (ordered set)
        # SearXNG pages hold ~10 results; fetch more pages until we have enough.
        for page in range(1, 4):
            try:
                results, page_failed = await self._query({**params, "pageno": page})
            except ProviderError as e:
                _keep_what_was_found("SearXNG", page, hits, e)
                break
            failed.update(dict.fromkeys(page_failed))
            if not results:
                break
            for r in results:
                url = r.get("url")
                if not url or url in seen:
                    continue
                seen.add(url)
                hits.append(
                    Hit(
                        title=r.get("title") or "",
                        url=url,
                        snippet=r.get("content") or "",
                        published_date=r.get("publishedDate"),
                    )
                )
            if len(hits) >= max_results:
                break
        if failed:
            engines = ", ".join(failed)
            if not hits:
                # Engines rate-limit or block SearXNG's IP; without this an agent would get an
                # empty 200 and conclude nothing exists.
                raise ProviderError(f"SearXNG returned no results; failing engines: {engines}")
            log.warning("SearXNG engines failing, results may be incomplete: %s", engines)
            return Hits(hits, list(failed))
        return hits

    async def images(self, query: str, *, max_results: int) -> list[str]:
        results, failed = await self._query({"q": query, "categories": "images"})
        if failed:
            log.warning("SearXNG image engines failing: %s", ", ".join(failed))
        urls = [r["img_src"] for r in results if r.get("img_src")]
        return list(dict.fromkeys(urls))[:max_results]

    async def _query(self, params: dict) -> tuple[list[dict], list[str]]:
        """One SearXNG request: (results, failing engines as "name (reason)")."""
        try:
            resp = await self._client.get(
                f"{self._base_url}/search", params={**params, "format": "json"}, timeout=TIMEOUT
            )
            resp.raise_for_status()
            data = resp.json()
        # Not str(e), and not chained (a traceback prints the cause): httpx messages include the
        # request URL, which carries the query.
        except httpx.HTTPStatusError as e:
            raise ProviderError(f"SearXNG returned HTTP {e.response.status_code}") from None
        except httpx.TransportError as e:  # connection refused, timeout, DNS
            raise ProviderUnreachable(f"SearXNG request failed: {type(e).__name__}") from None
        except (httpx.HTTPError, ValueError) as e:
            raise ProviderError(f"SearXNG request failed: {type(e).__name__}") from None
        failed = [
            f"{entry[0]} ({entry[1]})" if len(entry) > 1 else str(entry[0])
            for entry in data.get("unresponsive_engines") or []
            if isinstance(entry, list | tuple) and entry
        ]
        return data.get("results", []), failed


class BraveProvider:
    """Brave Search API (own index). Docs: api-dashboard.search.brave.com."""

    name = "brave"
    URL = "https://api.search.brave.com/res/v1/web/search"
    _FRESHNESS = {"day": "pd", "week": "pw", "month": "pm", "year": "py"}
    _PAGE = 20  # Brave's maximum `count`
    _HIGHLIGHT = re.compile(r"</?(?:strong|b|em)>", re.I)

    def __init__(self, client: httpx.AsyncClient, api_key: str):
        self._client = client
        self._headers = {"X-Subscription-Token": api_key, "Accept": "application/json"}

    @classmethod
    def _text(cls, value: str | None) -> str:
        """Brave sends HTML: the query's words in <strong>, and characters as entities."""
        return html.unescape(cls._HIGHLIGHT.sub("", value or ""))

    async def search(
        self,
        query: str,
        *,
        topic: str,
        time_range: str | None,
        max_results: int,
        include_domains: Sequence[str] = (),
        exclude_domains: Sequence[str] = (),
    ) -> list[Hit]:
        params: dict[str, Any] = {"q": site_query(query, include_domains), "count": self._PAGE}
        if freshness := self._FRESHNESS.get(normalize_time_range(time_range) or ""):
            params["freshness"] = freshness
        hits: list[Hit] = []
        seen: set[str] = set()
        for offset in range(3):  # `offset` is a page index; 3 pages cover any request we make
            try:
                data = await request_json(
                    self._client,
                    "Brave",
                    "GET",
                    self.URL,
                    params={**params, "offset": offset},
                    headers=self._headers,
                    rejects_key=self._rejects_key,
                )
            except ProviderError as e:
                _keep_what_was_found("Brave", offset + 1, hits, e)
                break
            results = (data.get("web") or {}).get("results") or []
            for r in results:
                url = r.get("url")
                if url and url not in seen:
                    seen.add(url)
                    hits.append(
                        Hit(
                            title=self._text(r.get("title")),
                            url=url,
                            snippet=self._text(r.get("description")),
                            published_date=r.get("page_age"),
                        )
                    )
            if len(results) < self._PAGE or len(hits) >= max_results:
                break
        return hits[:max_results]

    @staticmethod
    def _rejects_key(resp: httpx.Response) -> bool:
        """Brave answers an invalid key with HTTP 422 and code SUBSCRIPTION_TOKEN_INVALID."""
        if resp.status_code != 422:
            return False
        try:
            body = resp.json()
        except ValueError:
            return False
        error = body.get("error") if isinstance(body, dict) else None
        if not isinstance(error, dict):
            return False
        meta = error.get("meta") if isinstance(error.get("meta"), dict) else {}
        return (
            error.get("code") == "SUBSCRIPTION_TOKEN_INVALID"
            or meta.get("component") == "authentication"
        )

    async def images(self, query: str, *, max_results: int) -> list[str]:
        return []  # not supported yet; images are best-effort


class ExaProvider:
    """Exa search API (own index, neural search). Docs: docs.exa.ai/reference/search."""

    name = "exa"
    URL = "https://api.exa.ai/search"

    def __init__(self, client: httpx.AsyncClient, api_key: str):
        self._client = client
        self._headers = {"x-api-key": api_key}

    async def search(
        self,
        query: str,
        *,
        topic: str,
        time_range: str | None,
        max_results: int,
        include_domains: Sequence[str] = (),
        exclude_domains: Sequence[str] = (),
    ) -> list[Hit]:
        body: dict[str, Any] = {
            "query": query,
            "numResults": min(max_results, 100),
            "contents": {"highlights": True},
        }
        if topic == "news":
            body["category"] = "news"
        if start := since(time_range):
            body["startPublishedDate"] = start.isoformat().replace("+00:00", "Z")
        if include_domains:
            body["includeDomains"] = list(include_domains)
        if exclude_domains:
            body["excludeDomains"] = list(exclude_domains)
        data = await request_json(
            self._client, "Exa", "POST", self.URL, json=body, headers=self._headers
        )
        hits = []
        for r in data.get("results") or []:
            if not r.get("url"):
                continue
            highlights = [h for h in r.get("highlights") or [] if isinstance(h, str)]
            snippet = " ".join(highlights) or (r.get("text") or "")[:500]
            hits.append(
                Hit(
                    title=r.get("title") or "",
                    url=r["url"],
                    snippet=snippet,
                    published_date=r.get("publishedDate"),
                )
            )
        return hits

    async def images(self, query: str, *, max_results: int) -> list[str]:
        return []


class MojeekProvider:
    """Mojeek Web Search API (own index). Docs: docs.mojeek.com.

    Mojeek has no news search, so `topic="news"` is an ordinary search (with the caller's
    time_range). The key travels in the query string; httpx's request log stays off for that."""

    name = "mojeek"
    URL = "https://api.mojeek.com/search"
    _PAGE = 40  # the Business plan's maximum; smaller plans return fewer, so we page by count
    _MAX_DOMAINS = 25  # per `fi` / `fe` list

    def __init__(self, client: httpx.AsyncClient, api_key: str):
        self._client = client
        self._api_key = api_key

    async def search(
        self,
        query: str,
        *,
        topic: str,
        time_range: str | None,
        max_results: int,
        include_domains: Sequence[str] = (),
        exclude_domains: Sequence[str] = (),
    ) -> list[Hit]:
        params: dict[str, Any] = {
            "api_key": self._api_key,
            "q": query,
            "fmt": "json",
            "t": min(max_results, self._PAGE),
            "tlen": 127,  # the maximum title and snippet lengths; the defaults are 56 and 160
            "dlen": 511,
        }
        time_range = normalize_time_range(time_range)
        if time_range == "week" and (start := since(time_range)):  # no keyword for a week
            params["since"] = start.strftime("%Y%m%d")
        elif time_range:
            params["since"] = time_range
        if include_domains:
            params["fi"] = self._domains(include_domains)
        if exclude_domains:
            params["fe"] = self._domains(exclude_domains)
        hits: list[Hit] = []
        seen: set[str] = set()
        position = 1  # `s`: 1-based position of the first result wanted
        for page in range(1, 5):  # 40 results, the most search.py asks for, at 10 a page
            try:
                data = await request_json(
                    self._client, "Mojeek", "GET", self.URL, params={**params, "s": position}
                )
                response = self._checked(data)
            except ProviderError as e:
                _keep_what_was_found("Mojeek", page, hits, e)
                break
            results = response.get("results") or []
            for r in results:
                url = r.get("url")
                if url and url not in seen:
                    seen.add(url)
                    hits.append(
                        Hit(
                            title=r.get("title") or "",
                            url=url,
                            snippet=r.get("desc") or "",
                            published_date=_iso_date(r.get("pdate")),
                        )
                    )
            position += len(results)
            total = (response.get("head") or {}).get("results") or 0
            if not results or len(hits) >= max_results or position > total:
                break
        return hits[:max_results]

    @classmethod
    def _domains(cls, domains: Sequence[str]) -> str:
        """A leading dot covers subdomains. search.py filters every hit by domain again, so
        domains over Mojeek's limit cost results, never let a wrong one through."""
        if len(domains) > cls._MAX_DOMAINS:
            log.warning("Mojeek takes %d domains per list; ignoring the rest", cls._MAX_DOMAINS)
        return ",".join(f".{d.strip().lstrip('.')}" for d in domains[: cls._MAX_DOMAINS])

    @staticmethod
    def _checked(data: Any) -> dict:
        """The `response` object, or a ProviderError: Mojeek reports errors with HTTP 200, no
        results and a status other than "OK". The status text isn't repeated because nothing
        documents that it never quotes the query."""
        response = data.get("response") if isinstance(data, dict) else None
        if not isinstance(response, dict):
            raise ProviderError("Mojeek returned an unexpected response")
        status = str(response.get("status") or "").lower()
        if status == "ok":
            return response
        if "balance" in status:  # also starts with "Access Denied", but the key is fine
            raise ProviderError("Mojeek account is out of credit")
        if "access denied" in status or "invalid key" in status:
            raise ProviderError("Mojeek rejected the API key")
        if "limit" in status:
            raise ProviderError("Mojeek rate limit or quota exceeded")
        raise ProviderError("Mojeek returned an error status")

    async def images(self, query: str, *, max_results: int) -> list[str]:
        return []


def _iso_date(timestamp: Any) -> str | None:
    """Unix seconds (number or string) as ISO 8601; None when missing, zero or malformed."""
    try:
        seconds = int(timestamp)
        return datetime.fromtimestamp(seconds, UTC).isoformat() if seconds > 0 else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


class ParallelProvider:
    """Parallel Search API (own index). Docs: docs.parallel.ai."""

    name = "parallel"
    URL = "https://api.parallel.ai/v1/search"

    def __init__(self, client: httpx.AsyncClient, api_key: str):
        self._client = client
        self._headers = {"x-api-key": api_key}

    async def search(
        self,
        query: str,
        *,
        topic: str,
        time_range: str | None,
        max_results: int,
        include_domains: Sequence[str] = (),
        exclude_domains: Sequence[str] = (),
    ) -> list[Hit]:
        objective = f"Recent news: {query}" if topic == "news" else query
        policy: dict[str, Any] = {}
        if include_domains:
            policy["include_domains"] = list(include_domains)
        if exclude_domains:
            policy["exclude_domains"] = list(exclude_domains)
        if start := since(time_range):
            policy["after_date"] = start.date().isoformat()
        settings: dict[str, Any] = {"max_results": max_results}
        if policy:
            settings["source_policy"] = policy
        body = {"objective": objective, "search_queries": [query], "advanced_settings": settings}
        data = await request_json(
            self._client, "Parallel", "POST", self.URL, json=body, headers=self._headers
        )
        return [
            Hit(
                title=r.get("title") or "",
                url=r["url"],
                snippet=" ".join(e for e in r.get("excerpts") or [] if isinstance(e, str)),
                published_date=r.get("publish_date"),
            )
            for r in data.get("results") or []
            if r.get("url")
        ]

    async def images(self, query: str, *, max_results: int) -> list[str]:
        return []


class TavilyProvider:
    """Tavily search API, for teams moving off Tavily gradually or keeping it as a fallback.
    Docs: docs.tavily.com."""

    name = "tavily"
    URL = "https://api.tavily.com/search"

    def __init__(self, client: httpx.AsyncClient, api_key: str):
        self._client = client
        self._headers = {"Authorization": f"Bearer {api_key}"}

    async def search(
        self,
        query: str,
        *,
        topic: str,
        time_range: str | None,
        max_results: int,
        include_domains: Sequence[str] = (),
        exclude_domains: Sequence[str] = (),
    ) -> list[Hit]:
        body: dict[str, Any] = {
            "query": query,
            "topic": "news" if topic == "news" else "general",
            "max_results": min(max_results, 20),
            "include_published_date": True,
        }
        if time_range:
            body["time_range"] = normalize_time_range(time_range)
        if include_domains:
            body["include_domains"] = list(include_domains)
        if exclude_domains:
            body["exclude_domains"] = list(exclude_domains)
        data = await self._post(body)
        return [
            Hit(
                title=r.get("title") or "",
                url=r["url"],
                snippet=r.get("content") or "",
                published_date=r.get("published_date"),
            )
            for r in data.get("results") or []
            if r.get("url")
        ]

    async def images(self, query: str, *, max_results: int) -> list[str]:
        data = await self._post({"query": query, "max_results": 5, "include_images": True})
        urls = [i if isinstance(i, str) else (i or {}).get("url") for i in data.get("images") or []]
        return list(dict.fromkeys(u for u in urls if u))[:max_results]

    async def _post(self, body: dict) -> Any:
        return await request_json(
            self._client, "Tavily", "POST", self.URL, json=body, headers=self._headers
        )


class FallbackProvider:
    """Tries backends in order. A backend that errors or finds nothing hands over to the next;
    the error says why each one failed, so an operator can tell a bad key from a blocked IP."""

    def __init__(self, providers: Sequence[SearchProvider]):
        if not providers:
            raise ValueError("FallbackProvider needs at least one provider")
        self.providers = list(providers)

    async def search(self, query: str, **kwargs: Any) -> list[Hit]:
        errors: list[str] = []
        for provider in self.providers:
            try:
                hits = await provider.search(query, **kwargs)
            except ProviderError as e:
                errors.append(str(e))
                log.warning("search provider %s failed: %s", _name(provider), e)
                continue
            if hits:
                return hits
        if errors and len(errors) == len(self.providers):
            raise ProviderError("all search providers failed: " + "; ".join(errors))
        return []

    async def images(self, query: str, *, max_results: int) -> list[str]:
        for provider in self.providers:
            try:
                if urls := await provider.images(query, max_results=max_results):
                    return urls
            except ProviderError as e:
                log.warning("image search on %s failed: %s", _name(provider), e)
        return []


def _name(provider: SearchProvider) -> str:
    return getattr(provider, "name", type(provider).__name__)


KEYED_PROVIDERS = {
    "brave": BraveProvider,
    "exa": ExaProvider,
    "mojeek": MojeekProvider,
    "parallel": ParallelProvider,
    "tavily": TavilyProvider,
}
PROVIDER_NAMES = ("searxng", *KEYED_PROVIDERS)


def provider_error(names: Sequence[str], keys: dict[str, str]) -> str | None:
    """Why SEARCH_PROVIDERS can't be used, if it can't: an unknown name or a missing key."""
    for name in names:
        if name not in PROVIDER_NAMES:
            return f"unknown search provider {name!r}; choose from {', '.join(PROVIDER_NAMES)}"
        if name in KEYED_PROVIDERS and not keys.get(name):
            return f"SEARCH_PROVIDERS includes {name} but {name.upper()}_API_KEY is empty"
    return None


def build_provider(
    names: Sequence[str], keys: dict[str, str], client: httpx.AsyncClient, searxng_url: str
) -> SearchProvider:
    """The configured backend chain. Raises ValueError on an unknown name or a missing key,
    so a misconfigured server fails at startup instead of on the first search."""
    if problem := provider_error(names, keys):
        raise ValueError(problem)
    providers: list[SearchProvider] = []
    for name in names or ["searxng"]:
        if name == "searxng":
            providers.append(SearxngProvider(client, searxng_url))
        else:
            providers.append(KEYED_PROVIDERS[name](client, keys[name]))
    return providers[0] if len(providers) == 1 else FallbackProvider(providers)
