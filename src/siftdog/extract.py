"""Turn fetched HTML into clean markdown/text, plus the images and links on the page."""

import json
import logging
import re
import warnings
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit

import lxml.etree

with warnings.catch_warnings():
    # trafilatura's downloader looks for SOCKS support, and urllib3 warns at every start that
    # PySocks isn't installed. Siftdog never uses that downloader: pages come from fetch.py.
    warnings.filterwarnings("ignore", message="SOCKS support in urllib3")
    import trafilatura
    import trafilatura.metadata

from .audit import note_sanitized
from .fetch import Page, is_data, is_plain
from .leaks import redact
from .sanitize import (
    Report,
    count_suspicious,
    parse_html,
    strip_hidden_html,
    strip_invisible,
    withhold_commands,
)
from .siblings import group_siblings

log = logging.getLogger(__name__)

# extract_metadata also looks for a license, which Siftdog doesn't use, in every footer, and the
# search takes the square of their number: a minute for 100,000.
trafilatura.metadata.extract_license = lambda tree: None

# Of each kind, from one page: /crawl and /map check every link against the key's rules, and a page
# can hold hundreds of thousands.
MAX_LINKS = 10_000
MAX_LINK = 8_000  # characters; browsers and servers rarely take more
# Of one kind's, together: a long <base> is repeated in every relative link of a small page.
MAX_LINK_TEXT = 1_000_000

# Blank lines a file starts with; not the first line's indent, which means something in YAML.
_BLANK_START = re.compile(r"\A(?:[ \t]*+\r?\n)++")


@dataclass
class Document:
    url: str
    title: str
    content: str
    published_date: str | None = None
    images: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    sanitized: dict[str, int] = field(default_factory=dict)  # what sanitizing found, if anything
    # The passages closest to a search's query, and how close, when asked for (see extractor.py).
    passages: list[str] = field(default_factory=list)
    relevance: float = 0.0

    def note_sanitized(self) -> None:
        """Put what sanitizing found in the audit record (`extract` does, unless told not to)."""
        if self.sanitized:
            note_sanitized(self.url, self.sanitized)


def extract(
    page: Page,
    *,
    fmt: str = "markdown",
    advanced: bool = False,
    sanitize: bool = True,
    withhold: bool = False,
    note: bool = True,
) -> Document:
    """Extract a page. With `sanitize` (SANITIZE_CONTENT), hidden elements and invisible
    characters are removed first; see sanitize.py. With `withhold` too (WITHHOLD_COMMANDS),
    passages that command an AI agent are replaced by a note, but not in JSON and YAML, which
    programs read. With `note`, what that found goes in the
    audit record now; without, it waits in `Document.sanitized`, for a caller that may read the
    page twice (from its HTML, then rendered) to note only the reading it returns."""
    report = Report()
    html = page.html
    if sanitize and not is_plain(page.content_type):
        html, report.hidden_elements = strip_hidden_html(html)
    doc = _extract(page, html, fmt=fmt, advanced=advanced)
    if sanitize:
        doc.content, n_content = strip_invisible(doc.content)
        doc.title, n_title = strip_invisible(doc.title)
        report.invisible_chars = n_content + n_title
        report.suspicious_phrases = count_suspicious(doc.content)
        if withhold and not _for_programs(page):
            doc.content, n_content = withhold_commands(
                doc.content, wrapped=is_plain(page.content_type)
            )
            doc.title, n_title = withhold_commands(doc.title)
            report.withheld_passages = n_content + n_title
        if report:
            doc.sanitized = report.as_dict()
            if note:
                doc.note_sanitized()
    return doc


def _for_programs(page: Page) -> bool:
    """Whether a page is JSON or YAML, which hosts of raw files send as plain text."""
    if not is_plain(page.content_type):
        return False
    if is_data(page.content_type):
        return True
    if urlsplit(page.url).path.lower().endswith((".json", ".yaml", ".yml")):
        return True
    if page.html.lstrip()[:1] not in ("{", "["):
        return False
    try:
        json.loads(page.html)
    except (ValueError, RecursionError):
        return False
    return True


def _extract(page: Page, html: str, *, fmt: str, advanced: bool) -> Document:
    if is_plain(page.content_type):
        return Document(url=page.url, title="", content=_BLANK_START.sub("", html).rstrip())
    html = group_siblings(html)

    url = redact(page.url)  # trafilatura logs it when a page has no content
    content = trafilatura.extract(
        html,
        url=url,
        output_format="markdown" if fmt == "markdown" else "txt",
        include_tables=True,
        include_links=False,
        include_comments=False,
        # Advanced depth trades precision for recall: keeps more borderline blocks.
        favor_recall=advanced,
        favor_precision=not advanced,
    )
    # extensive=False: take dates only from structured markup (meta tags, JSON-LD, <time>, the
    # URL). Extensive search guesses from free text and footers, which on reference pages
    # yields confident nonsense (docs.python.org's 3.14 notes came back as 2010-03-14).
    try:
        meta = trafilatura.extract_metadata(html, default_url=url, extensive=False)
    except (ValueError, OverflowError) as e:  # a date with a time zone of 30 hours, for one
        log.info("no metadata for %s: %s", url, type(e).__name__)
        meta = None
    images, links = _images_and_links(page.url, html)
    return Document(
        url=page.url,
        title=(meta.title or "") if meta else _title(html),
        content=(content or "").strip(),
        published_date=(meta.date if meta else None),
        images=images,
        links=links,
    )


def _title(html: str) -> str:
    try:
        return " ".join((parse_html(html).findtext(".//title") or "").split())
    except (ValueError, lxml.etree.ParserError):
        return ""


def _images_and_links(url: str, html: str) -> tuple[list[str], list[str]]:
    try:
        tree = parse_html(html)
    except (ValueError, lxml.etree.ParserError):
        return [], []
    base = url
    base_tag = tree.find(".//base[@href]")
    if base_tag is not None:
        base = _join(url, base_tag.get("href")) or url

    # Plain strings: lxml's default "smart" strings keep their element, and so the whole parsed
    # page, alive. urljoin caches its arguments (urlsplit's lru_cache), so the page would
    # outlive this call and be freed on whichever thread evicts it, while the thread that
    # parsed it may be inside libxml2, which isn't safe.
    images = _unique(
        _join(base, src)
        for src in tree.xpath("//img/@src", smart_strings=False)
        if src and not src.startswith("data:")
    )
    links = _unique(
        _join(base, href, fragment=False)
        for href in tree.xpath("//a/@href", smart_strings=False)
        if href and not href.startswith(("mailto:", "javascript:", "tel:", "#"))
    )
    return _limited(images), _limited(u for u in links if u.startswith(("http://", "https://")))


def _limited(urls: Iterable[str]) -> list[str]:
    kept, left = [], MAX_LINK_TEXT
    for url in urls:
        left -= len(url)
        if left < 0 or len(kept) == MAX_LINKS:
            break
        kept.append(url)
    return kept


def _join(base: str, ref: str, *, fragment: bool = True) -> str | None:
    """`ref` resolved against `base`, or None when urllib can't parse it (an unclosed IPv6
    bracket like "http://[oops" raises ValueError): one bad link mustn't fail the page."""
    try:
        url = urljoin(base, ref)
        return url if fragment else urldefrag(url)[0]
    except ValueError:
        return None


def _unique(urls: Iterable[str | None]) -> list[str]:
    return list(dict.fromkeys(u for u in urls if u and len(u) <= MAX_LINK))
