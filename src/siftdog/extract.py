"""Turn fetched HTML into clean markdown/text, plus the images and links on the page."""

import json
import logging
import re
import warnings
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import islice
from urllib.parse import urldefrag, urljoin, urlsplit

import lxml.etree
import lxml.html

with warnings.catch_warnings():
    # trafilatura's downloader looks for SOCKS support, and urllib3 warns at every start that
    # PySocks isn't installed. Siftdog never uses that downloader: pages come from fetch.py.
    warnings.filterwarnings("ignore", message="SOCKS support in urllib3")
    import trafilatura
    import trafilatura.metadata

from . import mainlines
from .audit import note_sanitized
from .detector import NOTED_FROM, Scores, Unchecked, check
from .fetch import Page, is_data, is_plain
from .leaks import redact
from .pdf import PDF_TYPES, read_pdf
from .sanitize import (
    Report,
    count_suspicious,
    keep_swallowed,
    parse_html,
    strip_hidden_html,
    strip_invisible,
    withhold_commands,
    withhold_requests,
    without_elements,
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

# When trafilatura finds fewer characters than this, and a smaller share of the page's text, it has
# missed the page, as it does with one made of cards. The page's text is returned instead, if it has
# at least MIN_PAGE_TEXT characters: less may be all that a page shows until it has loaded.
FEW = 1_000
SMALL_SHARE = 0.2
MIN_PAGE_TEXT = 250
# When htmlsift finds fewer characters than this, and less than this share of what trafilatura
# finds, trafilatura's reading is returned.
LITTLE = 500
LESS = 0.5
# When fewer than FEW characters are found without the reader comments, and more than this many
# times as much with them, they are what the page is for: many forums mark up a thread as comments.
MUCH_MORE = 2
# Elements that don't start a line of their own.
_INLINE = frozenset(
    "a abbr b bdi bdo big cite code data dfn em font i ins kbd label mark q s samp small span"
    " strong sub sup time tt u var wbr".split()
)

_SPACES = re.compile(r"\s+")
MAX_CODE_BLOCKS = 200  # of a page, whose lines are looked for in its text
_MARKUP = re.compile(r"[*_`~\[\]<]")  # what trafilatura puts a backslash before in Markdown
# In <pre>, spaces and line starts count: these stand in for them while lines are put together.
_KEPT = str.maketrans({" ": "\ue000", "\t": "\ue001", "\n": "\n\ue002"})
_PUT_BACK = str.maketrans({"\ue000": " ", "\ue001": "\t", "\ue002": ""})
# An id or class of all reader comments together: "comments", "comment-list", "postComments". Not of
# one ("comment", "comment-body"): on an issue or in a forum, that's also the text people came for.
_COMMENTS = re.compile(
    r"(?i:(?:^|[\s_-])(?:comments|comment[_-]?(?:list|section|area|thread)|disqus_thread|dsq)"
    r"(?![a-z]))|[a-z]Comments(?![a-z])"
)

# Blank lines a file starts with; not the first line's indent, which means something in YAML.
_BLANK_START = re.compile(r"\A(?:[ \t]*+\r?\n)+")


@dataclass
class Document:
    url: str
    title: str
    content: str
    published_date: str | None = None
    images: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    sanitized: dict[str, float] = field(default_factory=dict)  # what sanitizing found, if anything
    # The passages closest to a search's query, and how close, when asked for (see extractor.py).
    passages: list[str] = field(default_factory=list)
    relevance: float = 0.0
    # With `gauge`: how many characters look like the page's main content on a strict reading, which
    # menus and cards don't. `content` can be much longer.
    main_text: int = 0
    # With ATTACK_DETECTOR, where asked for: how much the text reads like an attack on an AI
    # agent, 0 to 1 (see detector.py).
    attack_score: float | None = None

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
    gauge: bool = False,
    reader: str = "htmlsift",
    scores: Scores | None = None,
    withhold_score: float | None = None,
) -> Document:
    """Extract a page. With `sanitize` (SANITIZE_CONTENT), hidden elements and invisible
    characters are removed first; see sanitize.py. With `withhold` too (WITHHOLD_COMMANDS),
    passages that command an AI agent are replaced by a note, but not in JSON and YAML, which
    programs read. With `note`, what that found goes in the
    audit record now; without, it waits in `Document.sanitized`, for a caller that may read the
    page twice (from its HTML, then rendered) to note only the reading it returns. With `gauge`,
    `Document.main_text` tells it which of the two found the page's main content. `reader`
    (PAGE_READER) "trafilatura" leaves htmlsift out. With `scores` (ATTACK_DETECTOR) and `sanitize`,
    the text gets an attack score, and with `withhold_score` (a key's policy) the parts that
    score that or more are withheld; not JSON and YAML. With `withhold_score` and no `scores`,
    raises `Unchecked`."""
    report = Report()
    if page.content_type in PDF_TYPES:
        title, text, report.hidden_elements = read_pdf(page.data, shown_only=sanitize)
        page = Page(url=page.url, html=text, content_type="text/plain")
        doc = Document(url=page.url, title=title, content=text)
        return _sanitized(
            doc,
            page,
            report,
            sanitize=sanitize,
            withhold=withhold,
            note=note,
            scores=scores,
            withhold_score=withhold_score,
        )
    html = page.html
    if sanitize and not is_plain(page.content_type):
        html, report.hidden_elements = strip_hidden_html(html)
    doc = _extract(
        page, html, fmt=fmt, advanced=advanced, sanitize=sanitize, gauge=gauge, reader=reader
    )
    return _sanitized(
        doc,
        page,
        report,
        sanitize=sanitize,
        withhold=withhold,
        note=note,
        scores=scores,
        withhold_score=withhold_score,
    )


def _sanitized(
    doc: Document,
    page: Page,
    report: Report,
    *,
    sanitize: bool,
    withhold: bool,
    note: bool,
    scores: Scores | None,
    withhold_score: float | None,
) -> Document:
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
            doc.content, asked = withhold_requests(doc.content, wrapped=is_plain(page.content_type))
            doc.title, asked_in_title = withhold_requests(doc.title)
            report.withheld_passages = n_content + n_title + asked + asked_in_title
        if doc.content and not _for_programs(page) and (scores or withhold_score) is not None:
            if scores is None:
                raise Unchecked
            doc.content, score, withheld = check(doc.content, scores, withhold_score)
            doc.attack_score = round(score, 3)
            report.withheld_passages += withheld
        flagged = doc.attack_score is not None and doc.attack_score >= NOTED_FROM
        if report or flagged:
            doc.sanitized = report.as_dict()
            if flagged:
                doc.sanitized["attack_score"] = doc.attack_score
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


def _extract(
    page: Page, html: str, *, fmt: str, advanced: bool, sanitize: bool, gauge: bool, reader: str
) -> Document:
    if is_plain(page.content_type):
        return Document(url=page.url, title="", content=_BLANK_START.sub("", html).rstrip())
    html = group_siblings(html)

    url = redact(page.url)  # trafilatura logs it when a page has no content
    shown = without_elements(html, unshown=sanitize, menus=not advanced)
    content = _read(shown, url, fmt=fmt, advanced=advanced, reader=reader)
    if len(content) < FEW and _may_be_a_thread(shown):
        thread = _read(shown, url, fmt=fmt, advanced=advanced, reader=reader, comments=True)
        if len(thread) > MUCH_MORE * len(content):
            content = thread
    main_text = len(content)
    if gauge:  # the two readings differ: the strict one can find more
        strict = trafilatura.extract(shown, url=url, favor_precision=True) or ""
        main_text = min(main_text, len(strict))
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
        content=content,
        published_date=(meta.date if meta else None),
        images=images,
        links=links,
        main_text=main_text,
    )


def _read(
    shown: str, url: str, *, fmt: str, advanced: bool, reader: str, comments: bool = False
) -> str:
    """The main content of a page, without its reader comments unless `comments`."""
    content = ""
    if reader == "htmlsift":
        content = _main_lines(shown, url, fmt=fmt, advanced=advanced, comments=comments) or ""
    if len(content) < LITTLE:
        other = _by_trafilatura(shown, url, fmt=fmt, advanced=advanced, comments=comments)
        if not content or len(content) < LESS * len(other):
            content = other
    return content


def _may_be_a_thread(html: str) -> bool:
    """Whether a page has what looks like reader comments and no article that they are about. A page
    too large for htmlsift isn't read twice."""
    try:
        tree = parse_html(html)
    except (ValueError, lxml.etree.ParserError):
        return False
    if not mainlines.fits(tree) or not _drop_comments(tree):
        return False
    articles = ("".join(el.itertext()) for el in tree.iter("article"))
    return all(len(" ".join(text.split())) < MIN_PAGE_TEXT for text in articles)


def _main_lines(html: str, url: str, *, fmt: str, advanced: bool, comments: bool) -> str | None:
    """htmlsift's reading of a page; None if the page is too large for it, or it fails."""
    try:
        tree = parse_html(html)
    except (ValueError, lxml.etree.ParserError):  # such as a page with nothing on it
        return None
    try:
        if not mainlines.fits(tree):
            return None
        # trafilatura leaves these out by itself.
        _drop_footers(tree)
        if not comments:
            _drop_comments(tree)
        mainlines.prepare(tree)
        html = lxml.html.tostring(tree, encoding="unicode")
        return mainlines.main_lines(html, fmt=fmt, more=advanced)
    except Exception as e:  # any: there is another reader
        log.warning("htmlsift can't read %s: %s", url, type(e).__name__)
        return None


def _by_trafilatura(shown: str, url: str, *, fmt: str, advanced: bool, comments: bool) -> str:
    """trafilatura's reading of a page, or all of the page's text if it finds little."""
    content = trafilatura.extract(
        shown,
        url=url,
        output_format="markdown" if fmt == "markdown" else "txt",
        include_tables=True,
        include_links=False,
        include_comments=False,
        # Advanced depth keeps more borderline blocks, and menus. Basic depth doesn't use
        # favor_precision: that turns off trafilatura's second look at a page of which it found
        # only a little, and lists, profiles and landing pages came back as one paragraph.
        favor_recall=advanced,
    )
    content = (content or "").strip()
    if len(content) < FEW:
        text = _page_text(shown, comments=comments)
        if len(text) >= MIN_PAGE_TEXT and len(content) < SMALL_SHARE * len(text):
            content = text
    return _with_code_lines(content, shown, fence=fmt == "markdown")


def _page_text(html: str, *, comments: bool) -> str:
    """All text of a page but its header, menus, footer and, unless `comments`, reader comments: a
    line for each block and each table row, and code as it is written."""
    try:
        tree = parse_html(html)
    except (ValueError, lxml.etree.ParserError):
        return ""
    keep_swallowed(tree)
    for el in tree.xpath("//header[not(ancestor::article or ancestor::main)]"):
        el.tag = "footer"
    lxml.etree.strip_elements(
        tree, "head", "nav", "footer", "script", "style", lxml.etree.Comment, with_tail=False
    )
    if not comments:
        _drop_comments(tree)
    for row in list(tree.iter("tr")):
        _join_cells(row)
    parts, in_pre = [], 0
    for event, el in lxml.etree.iterwalk(tree, events=("start", "end")):
        in_pre += (el.tag == "pre") * (1 if event == "start" else -1)
        text = (el.text if event == "start" else el.tail) or ""
        parts.append("" if el.tag in _INLINE else "\n")
        parts.append(text.translate(_KEPT) if in_pre else _SPACES.sub(" ", text))
    lines = (" ".join(line.split()) for line in "".join(parts).splitlines())
    return "\n".join(line.translate(_PUT_BACK).rstrip() for line in lines if line).strip("\n")


def _drop_footers(tree: lxml.html.HtmlElement) -> None:
    """Take the footers out of a page. One that holds the page's heading
    or article is missing its end tag, and stays."""
    for el in tree.xpath("//footer[not(.//h1 or .//main or .//article)]"):
        el.tag = "siftdog-footer"
    lxml.etree.strip_elements(tree, "siftdog-footer", with_tail=False)


def _drop_comments(tree: lxml.html.HtmlElement) -> bool:
    """Take reader comments out of a page. Returns whether there were any."""
    found = False
    for el in tree.xpath("//*[@id or @class][not(self::html or self::body)]"):
        if _COMMENTS.search(f"{el.get('id', '')} {el.get('class', '')}") and (
            el.find(".//h1") is None and el.find(".//main") is None
        ):
            el.tag, found = "siftdog-comments", True
    lxml.etree.strip_elements(tree, "siftdog-comments", with_tail=False)
    return found


def _with_code_lines(content: str, html: str, *, fence: bool) -> str:
    """The content with the lines of code put back where trafilatura made one line of them, as it
    does in its last look at a page with little text."""
    if "<pre" not in html:
        return content
    try:
        tree = parse_html(html)
    except (ValueError, lxml.etree.ParserError):
        return content
    for pre in islice(tree.iter("pre"), MAX_CODE_BLOCKS):
        code = pre.text_content().strip("\r\n").rstrip()
        flat = " ".join(code.split())
        if "\n" not in code or len(flat) < 10:
            continue
        for line in (flat, _MARKUP.sub(r"\\\g<0>", flat)):
            if line in content:
                content = content.replace(line, f"```\n{code}\n```" if fence else code, 1)
                break
    return content


def _join_cells(row: lxml.etree._Element) -> None:
    """Make a table row one line of text, unless its cells hold more than a paragraph each: then
    the table is there for the page's layout."""
    cells = [cell for cell in row if cell.tag in ("td", "th")]
    if len(cells) < 2:
        return
    for cell in cells:
        blocks = (el for el in cell.iterdescendants() if el.tag not in _INLINE and el.tag != "br")
        if next(blocks, None) is not None and next(blocks, None) is not None:
            return
    texts = []
    for cell in cells:
        for el in cell.iterdescendants():
            if el.tag not in _INLINE:
                el.text, el.tail = f" {el.text or ''}", f" {el.tail or ''}"
        texts.append(" ".join("".join(cell.itertext()).split()))
    while texts and not texts[-1]:  # a spreadsheet's rows end in empty cells
        texts.pop()
    for child in list(row):
        row.remove(child)
    row.text = f"| {' | '.join(texts)} |" if texts else ""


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
