"""A page's main content, chosen line by line with htmlsift, a small model that runs on the CPU.

htmlsift writes a page as lines of Markdown and says for each how likely it is to be main content.
It rewrites nothing. Which lines to keep is decided here, and so is how they are put together.

The model comes with Siftdog (htmlsift_mini/), so nothing is downloaded. htmlsift is imported when
it's first used: only the processes that read pages (extractor.py) need its libraries."""

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import lxml.etree
import lxml.html

MODEL = Path(__file__).parent / "htmlsift_mini"

# How sure htmlsift must be of a line. Its own default is 0.5; at 0.25, fewer pages lose something,
# and the text is as good overall. Measured with version 0.5.0: measure again for another.
KEEP = 0.25
KEEP_MORE = 0.05  # for advanced depth, and for code, which is rarely clutter
# A line htmlsift is less sure of stays when the next one does: it can be its title, as on a card.
KEEP_BEFORE = 0.05

# htmlsift judges each line by itself, so of a list of cards that are all alike it can leave out
# some. When at least this share of ALIKE or more lines from the same place in such entries stays,
# all of them do. Of 545 pages from the web, this changed 42, and the text was as good overall.
KEEP_ALIKE = 0.5
ALIKE = 5

# Larger pages aren't given to htmlsift. The time it takes grows with the square of an element's
# children (200,000 list items: over 45 seconds), and its memory with the text (1 MB of Chinese:
# 1 GB). Of 543 pages from the web, the largest had 1,744 children in one element, 8,934 elements,
# and 352,000 characters.
MAX_CHILDREN = 5_000
MAX_ELEMENTS = 20_000
MAX_TEXT = 400_000

# htmlsift puts no space between the text of these and what is next to them, nor, in the cells of a
# table, around any other element that starts a line.
_JOINED = frozenset(
    "address button center details dialog form hgroup label legend menu nav optgroup search"
    " summary".split()
)
_LINES = _JOINED | frozenset(
    "article aside blockquote br caption dd div dl dt fieldset figcaption figure footer h1 h2 h3 h4"
    " h5 h6 header hr li main ol option p pre section table td th tr ul".split()
)
# In these, it makes one line of code.
_WRAPPERS = frozenset("b code del em i s strike strong".split())

# These don't start a line.
_INLINE = _WRAPPERS | frozenset("abbr cite font label mark small span sub sup time u".split())

_LIST_ITEM = re.compile(r"\s*(?:-|\d+\.) ")
_NOT_XML = re.compile("[^\t\n\r -\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_FENCE = "```"
_BACKTICKS = re.compile(r"`{3,}")


@dataclass
class _Line:
    """A line, or a whole block of code."""

    markdown: str
    plain: str
    kind: str  # "code", "header" or "row" of a table, "list", "quote", or "" for other text


@lru_cache(maxsize=1)
def _model() -> Any:
    from htmlsift import Extractor

    return Extractor(mode="mini", bundle_dir=str(MODEL))


def load() -> None:
    """Load the model now, rather than for the first page. Raises whatever stops it."""
    _model().extract("<p>Ready</p>")


def fits(tree: lxml.html.HtmlElement) -> bool:
    """Whether a page is small enough for htmlsift."""
    text = 0
    for n, el in enumerate(tree.iter()):
        text += len(el.text or "") + len(el.tail or "")
        if n == MAX_ELEMENTS or text > MAX_TEXT or len(el) > MAX_CHILDREN:
            return False
    return True


def prepare(tree: lxml.html.HtmlElement) -> None:
    """Rewrite what htmlsift would lose or run together."""
    for pre in list(tree.iter("pre")):
        for el in pre.iterdescendants("br", "div", "li", "p", "tr"):
            if el.tag == "br" or not (el.tail or "").startswith("\n"):
                el.tail = _clean(f"\n{el.tail or ''}")
        text = _clean(pre.text_content())
        if not text.strip():
            pre.tag = "div"  # it would leave half a fence, and the rest of the page would be code
            continue
        # As text alone: htmlsift's parser drops line ends that stand between two elements.
        for el in list(pre):
            pre.remove(el)
        pre.text = text
        for el in pre.iterancestors():
            if el.tag in _WRAPPERS:
                el.tag = "span"
    for table in list(tree.iter("table")):
        _spread_code(table)
    for caption in list(tree.iter("caption")):
        table = caption.getparent()
        if table is not None and table.tag in ("table", "div") and table.getparent() is not None:
            caption.tag, caption.tail = "p", None
            table.addprevious(caption)
    cells = code = 0
    for event, el in lxml.etree.iterwalk(tree, events=("start", "end")):
        step = 1 if event == "start" else -1
        cells += step * (el.tag in ("td", "th"))
        code += step * (el.tag == "pre")
        if event == "end" and not code and el.tag in (_LINES if cells else _JOINED):
            el.text, el.tail = _apart(f" {el.text or ''} "), _apart(f" {el.tail or ''}")
            if len(el):
                el[-1].tail = _apart(f"{el[-1].tail or ''} ")


def _apart(text: str) -> str:
    """Text that starts or ends with a space. htmlsift's parser drops text of only spaces, and what
    they keep apart runs together; it keeps a no-break space, which htmlsift makes a plain one."""
    text = _clean(text)
    return text if text.strip(" \t\r\n") else "\xa0"


def _clean(text: str) -> str:
    """Text without the characters that lxml reads in a page but doesn't take back."""
    return _NOT_XML.sub("", text)


def _spread_code(table: lxml.html.HtmlElement) -> None:
    """Have a table with lines of code in its cells read cell by cell, without a column of line
    numbers: as a row, the code would be one line."""
    rows = [el for el in table if el.tag == "tr"]
    rows += [row for el in table if el.tag in ("thead", "tbody", "tfoot") for row in el.iter("tr")]
    rows = [row for row in rows if next(row.iterancestors("table")) is table]
    cells = [cell for row in rows for cell in row if cell.tag in ("td", "th")]
    code = {cell: pre.text_content() for cell in cells for pre in cell.iter("pre")}
    if not any("\n" in text.strip() for text in code.values()):
        return
    if len(code) == 2 and len(rows) == 1:
        (cell, numbers), (_, beside) = code.items()
        if _are_line_numbers(numbers, beside):
            cell.drop_tree()
    for el in (table, *(el for el in table if el.tag != "caption"), *rows, *cells):
        el.tag = "div"


def _are_line_numbers(text: str, code: str) -> bool:
    """Whether a text counts the lines of the code beside it, and isn't data of its own."""
    numbers = text.split()
    first = int(numbers[0]) if numbers and re.fullmatch(r"[0-9]{1,6}", numbers[0]) else -1
    return (
        first >= 0
        and len(numbers) > 1
        and numbers == [str(first + n) for n in range(len(numbers))]
        and numbers == [line.strip() for line in text.strip().splitlines()]
        and len(numbers) == len(code.strip("\r\n").rstrip().splitlines())
    )


def main_lines(html: str, *, fmt: str, more: bool) -> str:
    """The main content of a page that `fits`, once `prepare`d, as Markdown or plain text;
    `more` keeps lines that htmlsift is less sure of too."""
    # extract() has no way to ask for the lines both as Markdown and as plain text, or for where
    # they come from. That is why pyproject.toml pins htmlsift to one version.
    _, blocks, plain, sources, _, flags, scores = _model()._predict(html, need_plain=True)
    from htmlsift.core.render import FLAG_PRE, FLAG_ROW

    # What is kept or left out as one: a line, a table's row, or a whole block of code.
    parts: list[tuple[float, _Line]] = []
    places: list[Any] = []  # the element each part is from
    first = next((el for found in sources for el in found), None)
    tree = first.getroottree().iter() if first is not None else ()
    order = {el: n for n, el in enumerate(tree)}
    i = 0
    while i < len(blocks):
        end = i + 1
        if flags[i] & FLAG_PRE:
            while end < len(blocks) and flags[end] & FLAG_PRE and sources[end] == sources[i]:
                end += 1
            code = "".join(next(iter(sources[i])).itertext())  # as it is on the page
            parts.append((float(max(scores[i:end])), _code(code)))
        elif flags[i] & FLAG_ROW:
            starts = end < len(blocks) and not flags[end] & FLAG_ROW and _is_separator(blocks[end])
            line = f"{blocks[i]}\n{blocks[end]}" if starts else blocks[i]
            parts.append((float(scores[i]), _Line(line, blocks[i], "header" if starts else "row")))
            end += starts
        elif blocks[i].strip("> ") and not _is_fence(blocks, flags, i, FLAG_PRE):
            parts.append((float(scores[i]), _text(blocks[i], plain[i])))
        if len(parts) > len(places):
            places.append(_place(sources[i], order))
        i = end
    return _join(_kept(parts, places, KEEP_MORE if more else KEEP), fmt)


def _place(elements: set[Any], order: dict[Any, int]) -> Any:
    """The element that starts a line made of the text of these: the first, or the block it's in.
    A link is a place of its own, or the titles of cards would be the cards, but not in a list."""
    el = min(elements, key=order.__getitem__, default=None)
    while el is not None and (above := el.getparent()) is not None:
        if el.tag not in _INLINE and not (el.tag == "a" and above.tag == "li"):
            break
        el = above
    return el


def _kept(parts: list[tuple[float, _Line]], places: list[Any], bar: float) -> list[_Line]:
    keep = [score > (KEEP_MORE if line.kind == "code" else bar) for score, line in parts]
    for n in range(len(parts) - 1):
        if parts[n][0] > KEEP_BEFORE and parts[n + 1][0] > bar:
            keep[n] = True
    for alike in _alike(parts, places):
        if sum(keep[n] for n in alike) >= KEEP_ALIKE * len(alike):
            for n in alike:
                keep[n] = True
    header = None  # of the table that the next rows are in
    for n, (_, line) in enumerate(parts):
        if line.kind == "header":
            header = n
        elif line.kind == "row" and keep[n] and header is not None:
            keep[header] = True
        elif line.kind != "row":
            header = None
    return [line for (_, line), kept in zip(parts, keep, strict=True) if kept]


def _alike(parts: list[tuple[float, _Line]], places: list[Any]) -> list[list[int]]:
    """The lines that have the same place in entries that repeat, such as the titles of cards."""
    groups: dict[int, list[int]] = {}
    # A place is the tags and classes from the top of the page down. Each has a number, which the
    # places below it are told apart by.
    numbers: dict[tuple, int] = {}
    known: dict[Any, int] = {None: 0}
    for n, ((_, line), el) in enumerate(zip(parts, places, strict=True)):
        if el is None or line.kind not in ("", "list"):
            continue
        for above in [*reversed(list(el.iterancestors())), el]:
            if above not in known:
                place = (known[above.getparent()], above.tag, above.get("class"))
                known[above] = numbers.setdefault(place, len(numbers) + 1)
        groups.setdefault(known[el], []).append(n)
    lists = []
    for group in groups.values():
        by_parent: dict[Any, list[int]] = {}
        for n in group:
            by_parent.setdefault(places[n].getparent(), []).append(n)
        if len(by_parent) == len(group):  # one in each entry
            lists.append(group)
        elif places[group[0]].tag == "li":  # some lists of a page can be its menus
            lists += by_parent.values()
        # Others that share a parent are the paragraphs or headings of one text.
    return [group for group in lists if len(group) >= ALIKE]


def _is_separator(line: str) -> bool:
    return line.lstrip("> ").startswith("| ---")


def _is_fence(blocks: list[str], flags: list[int], n: int, pre: int) -> bool:
    """Whether a line is what htmlsift puts around code, which _code does here."""
    return blocks[n] == _FENCE and (
        (n > 0 and bool(flags[n - 1] & pre)) or (n + 1 < len(blocks) and bool(flags[n + 1] & pre))
    )


def _code(text: str) -> _Line:
    code = "\n".join(line.rstrip() for line in text.splitlines()).strip("\n")
    # Longer than any in the code, which could otherwise end its own block.
    fence = "`" * max([3, *(len(ticks) + 1 for ticks in _BACKTICKS.findall(code))])
    return _Line(f"{fence}\n{code}\n{fence}", code, "code")


def _text(markdown: str, plain: str) -> _Line:
    if _LIST_ITEM.match(markdown):
        return _Line(markdown, plain, "list")
    if markdown.startswith(">"):
        return _Line(markdown, plain, "quote")
    # A definition is indented, which Markdown takes for code.
    return _Line(markdown.strip(), plain.strip(), "")


def _join(lines: list[_Line], fmt: str) -> str:
    if fmt != "markdown":
        return "\n".join(line.plain for line in lines if line.plain.strip())
    parts: list[str] = []
    for n, line in enumerate(lines):
        before = lines[n - 1].kind if n else ""
        if line.kind == "quote" and before == "quote":
            parts.append("\n>\n")
        elif line.kind == "row" and before in ("header", "row"):
            parts.append("\n")
        elif line.kind == "list" and before == "list":
            parts.append("\n")
        elif n:
            parts.append("\n\n")
        parts.append(line.markdown)
    return "".join(parts)
