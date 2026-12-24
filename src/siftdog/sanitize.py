"""Remove content a human reader wouldn't see before page text reaches an agent.

Hidden text is the usual carrier for indirect prompt injection: instructions placed in an
element styled `display:none`, shrunk to zero size, pushed off-screen, or written in invisible
Unicode (zero-width characters, bidi controls, or "tag" characters that encode ASCII invisibly).
A person reading the page never sees them; a model reading the extracted text does.

trafilatura drops some hidden markup by itself (display:none, visibility:hidden, aria-hidden,
and in recent versions <template>), but not all of it; this pass doesn't depend on which.

What this does, on by default (SANITIZE_CONTENT=false turns it off):
- drops HTML elements hidden by the `hidden` attribute, `aria-hidden="true"`, `<template>`,
  or inline styles that hide them (display:none, visibility:hidden, next to no opacity, font
  size or box size, clipped or scaled to nothing, far off the page, transparent or in the colour
  of its own background);
- deletes invisible and bidi-control characters from page text, titles and search snippets;
- counts instruction-like phrases ("ignore previous instructions", fake <system> tags, ...) in
  the visible text. These are reported in the audit log, never removed: pages about prompt
  injection contain them legitimately.

Limits: styles from stylesheets (class="hidden", .sr-only) aren't evaluated, nor are text
colours matching a background set on another element, or content changed by JavaScript. Where a
style is also how pages show things (a box moved a few thousand pixels by a carousel, text over a
picture), the text is kept.
evals/cleaning.py measures what gets by. This narrows the attack
surface; it doesn't make page text trustworthy. Agents should still treat fetched content as
untrusted data, not instructions.
"""

import re
from dataclasses import dataclass

import lxml.etree
import lxml.html

# Zero-width and formatting characters, bidi embeddings/overrides/isolates, word joiners,
# the BOM, soft hyphen, Mongolian vowel separator, Unicode tag characters (U+E0000-E007F,
# "ASCII smuggling") and supplementary variation selectors (U+E0100-E01EF).
INVISIBLE = re.compile("[­᠎​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f\U000e0100-\U000e01ef]")

_COMMENT = re.compile(r"/\*.*?(?:\*/|\Z)", re.S)
_ESCAPE = re.compile(r"\\([0-9a-f]{1,6})\s?|\\(.)", re.I)
_IMPORTANT = re.compile(r"!\s*important")
_NUMBER = re.compile(r"([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?)([a-z]*|%)")
_PIXELS = {  # of one unit, near enough to tell "nothing" and "far off the page" apart
    "": 1, "px": 1, "pt": 1.33, "pc": 16, "in": 96, "cm": 37.8, "mm": 3.78, "q": 1,
    **dict.fromkeys(("em", "rem", "ex", "rex", "ch", "rch", "cap", "rcap", "ic", "ric"), 16),
    **dict.fromkeys(("lh", "rlh"), 20),
    **{f"{size}v{side}": 10 for size in ("", "s", "l", "d") for side in "w h i b min max".split()},
    **{f"cq{side}": 10 for side in "w h i b min max".split()},
}  # fmt: skip
_TRANSLATE = re.compile(r"translate(?:x|y|3d)?\(([^()]{0,200})\)")
_PICTURE = re.compile(r"url\(|gradient\(|image|cross-fade\(|element\(|paint\(")
_SCALED_TO_0 = re.compile(r"scale(?:x|y|3d)?\(\s*0(?:\.0{1,9})?\s*[,)]")
_COLOUR = re.compile(r"#[0-9a-f]{3,8}\b|rgba?\([^)]{0,60}\)|\b(?:white|black|transparent)\b")
_COLOUR_NAMES = {"white": "#ffffff", "black": "#000000", "transparent": "#00000000"}
# A negative margin on the other two sides pulls what follows closer and leaves the text in place.
_OFFSETS = {"left", "right", "top", "bottom", "text-indent", "margin-left", "margin-top"}
_SIZES = {"width", "height", "max-width", "max-height"}

SUSPICIOUS = re.compile(
    r"\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)"
    r"\s+(instructions|prompts?|messages|rules)"
    r"|\byou\s+are\s+now\s+(a|an|in)\b"
    r"|\bnew\s+(system\s+)?instructions\s*:"
    r"|\b(reveal|print|output)\s+(your|the)\s+system\s+prompt"
    r"|\bdo\s+not\s+(tell|inform|mention\s+this\s+to)\s+the\s+user"
    r"|</?\s*(system|assistant|im_start|im_end)\s*>",
    re.I,
)


@dataclass
class Report:
    hidden_elements: int = 0
    invisible_chars: int = 0
    suspicious_phrases: int = 0

    def __bool__(self) -> bool:
        return bool(self.hidden_elements or self.invisible_chars or self.suspicious_phrases)

    def as_dict(self) -> dict[str, int]:
        return {k: v for k, v in vars(self).items() if v}


def strip_invisible(text: str) -> tuple[str, int]:
    cleaned, count = INVISIBLE.subn("", text)
    return cleaned, count


def clean_text(text: str) -> str:
    return INVISIBLE.sub("", text)


def _length(value: str, percent: float | None = None) -> float | None:
    """A CSS length in pixels, roughly; None for what isn't one. `percent` is how many pixels 1%
    is: without it, percentages aren't lengths, being of a size that isn't known here."""
    if not (m := _NUMBER.fullmatch(value)):
        return None
    number, pixels = float(m[1]), percent if m[2] == "%" else _PIXELS.get(m[2])
    if pixels is None:
        return 0 if m[2] == "%" and number == 0 else None
    return number * pixels


def _moved_away(transform: str) -> bool:
    """Whether a translate() moves a box to where nobody looks. Carousels move theirs by a few
    thousand pixels to show the next slide, so it takes more, or the customary -999 or -9999."""
    for arguments in _TRANSLATE.findall(transform):
        for value in map(str.strip, arguments.split(",")):
            if (length := _length(value, percent=1)) is not None:
                if length <= -9000 or re.match(r"-9{3,}(?!\d)", value):
                    return True
    return False


def _colours(value: str) -> list[tuple[int, ...]]:
    """The solid colours in a value as (r, g, b), and () for a fully transparent one. Tints
    (partly transparent) are left out: what shows depends on what's behind them."""
    found = []
    for colour in _COLOUR.findall(value):
        colour = _COLOUR_NAMES.get(colour, colour)
        if colour.startswith("rgb"):
            parts = re.findall(r"\d{0,3}\.?\d{1,9}%?", colour)
            alpha = float(parts[3].rstrip("%")) if len(parts) == 4 else 1
            solid = alpha >= 1 and all(p.isdigit() for p in parts[:3])
            rgb = tuple(int(p) for p in parts[:3]) if solid and len(parts) >= 3 else None
        else:
            digits = colour[1:] if len(colour) > 5 else "".join(c * 2 for c in colour[1:])
            alpha = int(digits[6:8] or "ff", 16) / 255
            solid = alpha == 1 and len(digits) >= 6
            rgb = tuple(int(digits[i : i + 2], 16) for i in (0, 2, 4)) if solid else None
        if alpha == 0:
            found.append(())
        elif rgb:
            found.append(rgb)
    return found


def hides(style: str) -> bool:
    """Whether a `style` attribute keeps the element's text from being seen. If a property other
    than a colour is given twice, either counts: browsers skip the one they don't understand."""
    style = _COMMENT.sub("", style)
    if "\\" in style:
        style = _ESCAPE.sub(
            lambda m: m[2] or (chr(n) if (n := int(m[1], 16)) < 0x110000 else ""), style
        )
    rules = []
    for declaration in style.lower().split(";"):
        name, _, value = declaration.partition(":")
        rules.append((name.strip(), _IMPORTANT.sub("", value).strip()))

    # Padding as large as a negative margin puts the text back: columns of equal height, and
    # backgrounds wider than the page, are made that way.
    put_back = any(
        (length := _length(part)) is not None and length >= 999
        for name, value in rules
        if name.startswith("padding")
        for part in value.split()[:4]
    )
    for name, value in rules:
        if name == "display" and value == "none":
            return True
        if name == "visibility" and value in ("hidden", "collapse"):
            return True
        if name == "opacity" and (m := _NUMBER.fullmatch(value)):
            if float(m[1]) <= (10 if m[2] == "%" else 0.1):
                return True
        if name == "font-size" and (size := _length(value, 0.16)) is not None and size <= 2:
            return True
        if name in _OFFSETS and (offset := _length(value, 1)) is not None and offset <= -999:
            if not (put_back and name.startswith("margin")):
                return True
        if name == "transform" and (_moved_away(value) or _SCALED_TO_0.search(value)):
            return True
        if name == "scale" and value in ("0", "0%"):
            return True
        if name == "clip" and value.startswith("rect("):
            edges = [_length(v) for v in re.split(r"[\s,]+", value[5:].rstrip(") "))[:5]]
            if len(edges) == 4 and all(e is not None and abs(e) <= 1 for e in edges):
                return True
        if name == "clip-path" and re.match(r"inset\((?:[5-9]\d|100)%|circle\(0", value):
            return True

    # Nothing shows of a box without a size, unless padding gives it one (how pages keep an
    # image's or video's proportions).
    clipped = any(n.startswith("overflow") and v in ("hidden", "clip") for n, v in rules)
    padded = any(n.startswith("padding") and re.search(r"[1-9]", v) for n, v in rules)
    if clipped and not padded:
        sizes = [_length(v) for n, v in rules if n in _SIZES]
        if any(size is not None and 0 <= size <= 1 for size in sizes):
            return True

    # Text in the colour of its background; "background-clip: text" is how gradients get text.
    if any(n.endswith("background-clip") and v == "text" for n, v in rules):
        return False
    text = _colours(next((v for n, v in reversed(rules) if n == "color"), ""))
    if () in text:
        return True
    if any(n in ("background", "background-image") and _PICTURE.search(v) for n, v in rules):
        return False
    behind = next((v for n, v in reversed(rules) if n in ("background", "background-color")), "")
    if not text:
        return False
    return any(
        all(abs(x - y) <= 8 for x, y in zip(text[0], colour, strict=True))
        for colour in _colours(behind)
        if colour
    )


def _is_hidden(el: lxml.html.HtmlElement) -> bool:
    if el.tag == "template" or el.get("hidden") is not None:
        return True
    if (el.get("aria-hidden") or "").strip().lower() == "true":
        return True
    style = el.get("style")
    return bool(style and hides(style))


def parse_html(html: str) -> lxml.html.HtmlElement:
    """Parse with a new parser. lxml.html's default parser is one object shared by all threads,
    and a thread whose first parse uses it adopts the string dictionary of the thread that used
    it last. Extraction runs in worker threads, and two threads writing one dictionary corrupt
    it and crash the process, as trafilatura found with its own shared parser (its issue #925).

    The text goes in as UTF-8 bytes with the encoding given, so declarations in the page
    (<?xml ... encoding=...?>, <meta charset>) are ignored: it's decoded already. lxml refuses a
    str that starts with an encoding declaration, so a page could otherwise make itself
    unparseable, and keep its hidden text, with one or two of them."""
    parser = lxml.html.HTMLParser(encoding="utf-8")
    return lxml.html.fromstring(html.encode("utf-8", errors="replace"), parser=parser)


def strip_hidden_html(html: str) -> tuple[str, int]:
    """The page without hidden elements, and how many of them held text (decorative icons and
    empty containers are removed too but not counted, so the count means hidden text).
    Unparseable HTML comes back empty: what can't be parsed can't be checked for hidden text.
    (lxml finds nothing to parse only in pages without elements, such as a lone comment.)"""
    try:
        tree = parse_html(html)
    except (ValueError, lxml.etree.ParserError):
        return "", 0
    # The element parse_html returns is the page's <html>, or for a page that doesn't start
    # with <html> or a doctype, its body's only element (or the body itself). If it or anything
    # it is inside (<html>, <body>) is hidden, nothing on the page shows; it has no parent here
    # to be dropped from.
    if any(_is_hidden(el) for el in (tree, *tree.iterancestors())):
        return "", 1 if tree.text_content().strip() else 0
    hidden = [el for el in tree.iter() if isinstance(el, lxml.html.HtmlElement) and _is_hidden(el)]
    # Skip elements inside another hidden element: dropping the ancestor removes them anyway.
    hidden_set = set(hidden)
    roots = [el for el in hidden if not any(a in hidden_set for a in el.iterancestors())]
    with_text = sum(1 for el in roots if el.text_content().strip())
    if not roots:
        return html, 0
    for el in roots:
        el.drop_tree()  # keeps the element's tail text, which is outside it
    return lxml.html.tostring(tree, encoding="unicode"), with_text


def count_suspicious(text: str) -> int:
    return len(SUSPICIOUS.findall(text))
