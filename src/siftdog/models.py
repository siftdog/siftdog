"""Request/response schemas. Field names and shapes mirror the Tavily API so existing
Tavily clients (tavily-python, LangChain's TavilySearch, etc.) work by changing the base URL."""

from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, SerializerFunctionWrapHandler, model_serializer

Topic = Literal["general", "news"]
TimeRange = Literal["day", "week", "month", "year", "d", "w", "m", "y"]
Depth = Literal["basic", "advanced"]
Format = Literal["markdown", "text"]
# Siftdog's own field, not Tavily's: run the page's JavaScript in a browser, if the server has
# one (BROWSER_URL). "auto" does it for pages whose HTML has little text and has scripts.
RenderJs = bool | Literal["auto"]


# Bodies are checked before the key is, and by default each bad item of a list gets an error of its
# own: 1 MB of them took the server seconds. fail_fast stops at the first. Set in Field, because
# pydantic's FailFast() can't be hashed, which `str | Texts` needs before Python 3.11.9 and 3.12.3.
Texts = Annotated[list[str], Field(fail_fast=True, max_length=10_000)]
# Where a page's text came from in the end, when its address led elsewhere: for the MCP tools, which
# show it. Not part of the REST answer, whose fields are Tavily's.
ReadFrom = Annotated[str | None, Field(exclude=True)]
# Where to read on in a page that was cut, and how long its text is: for the MCP tools too.
NextChar = Annotated[int | None, Field(exclude=True)]


class ApiRequest(BaseModel):
    # Legacy Tavily clients send the key in the body instead of the Authorization header.
    api_key: str | None = None


# --- /search -----------------------------------------------------------------


class SearchRequest(ApiRequest):
    query: str = Field(min_length=1)
    search_depth: Depth = "basic"
    topic: Topic = "general"
    time_range: TimeRange | None = None
    days: int | None = None  # legacy news param; mapped onto time_range
    max_results: int = Field(default=5, ge=0, le=20)
    chunks_per_source: int = Field(default=3, ge=1, le=5)
    include_answer: bool | Literal["basic", "advanced"] = False
    include_raw_content: bool | Format = False
    include_images: bool = False
    include_image_descriptions: bool = False  # accepted for compatibility; not implemented
    include_domains: Texts = Field(default_factory=list)
    exclude_domains: Texts = Field(default_factory=list)


class SearchResult(BaseModel):
    title: str
    url: str
    content: str
    score: float
    raw_content: str | None = None
    published_date: str | None = None
    read_from: ReadFrom = None


class SearchResponse(BaseModel):
    query: str
    answer: str | None = None
    images: list[str] = Field(default_factory=list)
    results: list[SearchResult]
    # Siftdog's own field, not Tavily's: SearXNG engines that failed while others answered, each as
    # "name (reason)". The results may be incomplete.
    failed_engines: list[str] = Field(default_factory=list)
    response_time: float


# --- /extract ----------------------------------------------------------------


class ExtractRequest(ApiRequest):
    urls: str | Texts
    extract_depth: Depth = "basic"
    include_images: bool = False
    format: Format = "markdown"
    render_js: RenderJs = "auto"


class ExtractResult(BaseModel):
    url: str
    raw_content: str
    images: list[str] = Field(default_factory=list)
    read_from: ReadFrom = None
    next_char: NextChar = None
    total_chars: NextChar = None
    text_id: ReadFrom = None  # the start of the whole text's SHA-256, to notice that it changed
    # Only with ARCHIVE_FALLBACK, when the page is gone and the text is an archived copy's: when
    # the copy was saved, and its address. In the REST answer too, but only when they are set.
    archived_at: str | None = None
    archived_from: str | None = None

    # Only with ATTACK_DETECTOR: how much the text reads like an attack on an AI agent, 0 to 1
    # (see detector.py). Siftdog's own field, in the REST answer only when there is a score.
    attack_score: float | None = None

    @model_serializer(mode="wrap")
    def _optional_fields_when_set(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data = handler(self)
        for name in ("archived_at", "archived_from", "attack_score"):
            if data.get(name) is None:
                data.pop(name, None)
        return data


class FailedResult(BaseModel):
    url: str
    error: str


class ExtractResponse(BaseModel):
    results: list[ExtractResult]
    failed_results: list[FailedResult]
    response_time: float


# --- /crawl and /map ---------------------------------------------------------


class MapRequest(ApiRequest):
    url: str
    max_depth: int = Field(default=1, ge=1, le=5)
    max_breadth: int = Field(default=20, ge=1, le=500)
    limit: int = Field(default=50, ge=1)
    instructions: str | None = None  # accepted for compatibility; not implemented
    select_paths: Texts = Field(default_factory=list)
    select_domains: Texts = Field(default_factory=list)
    exclude_paths: Texts = Field(default_factory=list)
    exclude_domains: Texts = Field(default_factory=list)
    allow_external: bool = False


class CrawlRequest(MapRequest):
    extract_depth: Depth = "basic"
    include_images: bool = False
    format: Format = "markdown"
    render_js: RenderJs = "auto"


class MapResponse(BaseModel):
    base_url: str
    results: list[str]
    # Siftdog's own field, not Tavily's: the start page and why it couldn't be read, when that
    # left nothing to return.
    failed_results: list[FailedResult] = Field(default_factory=list)
    response_time: float


class CrawlResponse(BaseModel):
    base_url: str
    results: list[ExtractResult]
    failed_results: list[FailedResult] = Field(default_factory=list)  # as in MapResponse
    response_time: float
