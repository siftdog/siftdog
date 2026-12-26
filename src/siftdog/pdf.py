"""The text of a PDF.

A PDF is read where pages are (see extractor.py): in a worker with a time and a memory limit,
because a file can be written to take either. Its text gets the checks a plain file's does.

With SANITIZE_CONTENT, text a person looking at the page can't see is left out, as a web page's
hidden elements are: text drawn with nothing (text rendering mode 3), in white, or under one
point high. A page with no other text keeps it: a scan's text is a layer drawn with nothing
over the picture of the page, put there by the program that recognized it.
"""

import io
import logging
import math
from collections.abc import Sequence
from typing import Any

from pypdf import PdfReader
from pypdf.errors import PyPdfError
from pypdf.generic import ArrayObject, ByteStringObject, TextStringObject

PDF_TYPES = ("application/pdf", "application/x-pdf")
# Types a server sends for a file it doesn't know: read when the file begins as a PDF does.
UNNAMED_TYPES = ("application/octet-stream", "binary/octet-stream")
MAGIC = b"%PDF-"
MAX_PAGES = 2000
TINY = 1.0  # points
WHITE = 0.99
_SHOWS = (b"Tj", b"TJ", b"'", b'"')
# Colour spaces whose numbers aren't amounts of light (see `_inks`).
_INK_SPACES = ("/Separation", "/DeviceN", "/Indexed", "/Pattern", "/Lab", "/DeviceCMYK")

# pypdf warns about each oddity of a file, in words taken from the file.
logging.getLogger("pypdf").setLevel(logging.ERROR)


class PdfError(Exception):
    """A PDF with no text to give. The message is shown to the caller."""


def looks_like_pdf(body: bytes) -> bool:
    return body[:1024].lstrip().startswith(MAGIC)


def read_pdf(data: bytes, *, shown_only: bool = True) -> tuple[str, str, int]:
    """A PDF's title and text, its pages a blank line apart, and how many hidden pieces of text
    were left out (none unless `shown_only`). Raises PdfError."""
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted and not reader.decrypt(""):
            raise PdfError("the PDF needs a password")
        if len(reader.pages) > MAX_PAGES:
            raise PdfError(f"the PDF has over {MAX_PAGES} pages")
        texts, hidden = [], 0
        for page in reader.pages:
            text, left_out = _page_text(page, shown_only)
            hidden += left_out
            if text:
                texts.append(text)
        title = _title(reader)
    except PdfError:
        raise
    except (PyPdfError, ValueError, TypeError, KeyError, IndexError, AttributeError) as e:
        # pypdf raises many kinds on a damaged file
        raise PdfError(f"the PDF couldn't be read ({type(e).__name__})") from None
    if not texts:
        raise PdfError("no text in the PDF: its pages may be pictures of text")
    return title, "\n\n".join(texts), hidden


def _title(reader: PdfReader) -> str:
    title = reader.metadata.title if reader.metadata else None
    return " ".join(title.split()) if isinstance(title, str) else ""


def _page_text(page: Any, shown_only: bool) -> tuple[str, int]:
    if not shown_only:
        return _tidy(page.extract_text()), 0
    watch = _Shown(_inks(page))
    text = _tidy(page.extract_text(visitor_operand_before=watch))
    if watch.hidden and not text:  # a scan's text layer
        return _tidy(page.extract_text()), 0
    return text, watch.hidden


def _inks(page: Any) -> frozenset[str]:
    """The names of a page's colour spaces in which a high number isn't a light colour: 1 is all
    of a spot colour's ink (a printer's black, often), and a place in a list of colours."""
    names = set()
    try:
        spaces = page["/Resources"].get_object().get("/ColorSpace")
        for name, space in (spaces.get_object() if spaces is not None else {}).items():
            space = space.get_object()
            kind = space[0] if isinstance(space, list) and space else space
            if str(kind) in _INK_SPACES:
                names.add(str(name))
    except (PyPdfError, KeyError, ValueError, TypeError, IndexError, AttributeError):
        pass
    return frozenset(names)


def _tidy(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\x00", "").splitlines()]
    return "\n".join(lines).strip()


class _Shown:
    """Called by pypdf before each operator of a page: follows how text is being drawn, and
    empties what is drawn unseen before pypdf reads it."""

    def __init__(self, inks: frozenset[str] = frozenset()) -> None:
        self.hidden = 0
        self._inks = inks  # see `_inks`
        self._state = {"mode": 0, "white": False, "size": 12.0, "inks": False}
        self._saved: list[dict[str, Any]] = []

    def __call__(self, operator: bytes, operands: list[Any], cm: Any, tm: Any) -> None:
        state = self._state
        try:
            if operator == b"q":
                self._saved.append(dict(state))
            elif operator == b"Q":
                if self._saved:
                    self._state = self._saved.pop()
            elif operator == b"Tr":
                state["mode"] = int(operands[0])
            elif operator == b"Tf":
                state["size"] = abs(float(operands[1]))
            elif operator == b"cs":
                name = str(operands[0])
                state["inks"] = name in self._inks or name in _INK_SPACES
            elif operator in (b"g", b"rg", b"sc", b"scn"):
                if operator in (b"g", b"rg"):  # they choose grey, or red, green and blue
                    state["inks"] = False
                numbers = [float(n) for n in operands if isinstance(n, int | float)]
                # One number is a grey and three are red, green and blue; four are inks.
                light = len(numbers) in (1, 3) and min(numbers) >= WHITE
                state["white"] = light and not state["inks"]
            elif operator == b"k":
                state["white"] = max(float(n) for n in operands[:4]) <= 1 - WHITE
            elif operator in _SHOWS and operands and self._unseen(cm, tm):
                if _empty(operands):
                    self.hidden += 1
        except (ValueError, TypeError, IndexError):
            pass  # an operator without its numbers: pypdf decides what it means

    def _unseen(self, cm: Sequence[float], tm: Sequence[float]) -> bool:
        state = self._state
        if state["mode"] == 3 or state["white"]:
            return True
        return state["size"] * _scale(cm) * _scale(tm) < TINY


def _scale(matrix: Sequence[float]) -> float:
    """How much a transformation enlarges what is drawn (1 when it can't be told)."""
    try:
        a, b, c, d = (float(n) for n in matrix[:4])
    except (ValueError, TypeError):
        return 1.0
    return math.sqrt(abs(a * d - b * c)) or 1.0


def _empty(operands: list[Any]) -> bool:
    """Take the text out of a text-showing operator's operands; whether there was any."""
    last = operands[-1]  # the string, after the spacings of the " operator
    if isinstance(last, list):
        had = any(isinstance(item, str | bytes) and item for item in last)
        operands[-1] = ArrayObject()
    elif isinstance(last, bytes):
        had = bool(last)
        operands[-1] = ByteStringObject(b"")
    elif isinstance(last, str):
        had = bool(last)
        operands[-1] = TextStringObject("")
    else:
        return False
    return had
