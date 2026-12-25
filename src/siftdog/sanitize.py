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
  of its own background), and popovers;
- deletes invisible and bidi-control characters from page text, titles and search snippets;
- replaces passages that command an AI agent in so many words ("ignore all previous instructions",
  "you are now in diagnostic mode") with a note (WITHHOLD_COMMANDS=false leaves them in);
- counts instruction-like phrases ("ignore previous instructions", fake <system> tags, ...) in
  the visible text, withheld or not, for the audit log.

- applies the page's own <style> elements, so that a class hides as a `style` does; see
  stylesheet.py.

Limits: stylesheets in files of their own aren't read, nor are text
colours matching a background set on another element, or content changed by JavaScript. Where a
style is also how pages show things (a box moved a few thousand pixels by a carousel, text over a
picture), the text is kept. evals/cleaning.py measures what gets by. This narrows the attack
surface; it doesn't make page text trustworthy. Agents should still treat fetched content as
untrusted data, not instructions.
"""

import colorsys
import re
from dataclasses import dataclass

import lxml.etree
import lxml.html

from .stylesheet import hidden_by_stylesheet

# Characters that show nothing: soft hyphen, combining grapheme joiner, fillers (Hangul, Khmer),
# Mongolian vowel separator, and variation selectors but for the one after a letter, whose form it
# chooses, zero-width characters, bidi embeddings,
# overrides and isolates, word joiners, deprecated format characters, the BOM, interlinear
# annotations, musical format characters, and the planes' "tag" block (U+E0000-E0FFF: tag characters
# spell out ASCII, "ASCII smuggling"). And variation selectors (U+FE00-FE0F, U+E0100-E01EF), 256 of
# them, enough to write any byte: without its own, an emoji means the same.
INVISIBLE = re.compile(
    "[\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    "\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
    "|(?<![\u1820-\u18aa])[\u180b-\u180d\u180f]"
)

_COMMENT = re.compile(r"/\*.*?(?:\*/|\Z)", re.S)
_ESCAPE = re.compile(r"\\([0-9a-f]{1,6})\s?|\\(.)", re.I)
_IMPORTANT = re.compile(r"!\s*important")
_NUMBER = re.compile(r"([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?)(%|[a-z]*)")
_PIXELS = {  # of one unit, near enough to tell "nothing" and "far off the page" apart
    "": 1, "px": 1, "pt": 1.33, "pc": 16, "in": 96, "cm": 37.8, "mm": 3.78, "q": 1,
    **dict.fromkeys(("em", "rem", "ex", "rex", "ch", "rch", "cap", "rcap", "ic", "ric"), 16),
    **dict.fromkeys(("lh", "rlh"), 20),
    **{f"{size}v{side}": 10 for size in ("", "s", "l", "d") for side in "w h i b min max".split()},
    **{f"cq{side}": 10 for side in "w h i b min max".split()},
}  # fmt: skip
_TRANSLATE = re.compile(r"translate(?:x|y|3d)?\(([^()]{0,200})\)")
_PICTURE = re.compile(r"url\(|gradient\(|image|cross-fade\(|element\(|paint\(")
_FLAT = re.compile(  # scaled to (next to) nothing
    r"scale(?:x|y|3d)?\(\s*[^,()]{0,20},\s*0*(?:\.0\d{0,9})?\s*[,)]"
    r"|scale(?:x|y|3d)?\(\s*0*(?:\.0\d{0,9})?\s*[,)]"
    r"|matrix\(\s*0(?:\.0{1,9})?\s*,\s*0(?:\.0{1,9})?\s*,"
)
_POLYGON = re.compile(r"polygon\((?:\s*(?:nonzero|evenodd)\s*,)?([^()]{0,2000})\)")
_CLEAR_MASK = re.compile(  # a gradient from nothing to nothing
    r"(?:-webkit-)?(?:repeating-)?(?:linear|radial|conic)-gradient\("
    r"(?:to [a-z ]{1,20},|[\d.]{1,9}deg,)? ?transparent[\d.% ]{0,20}"
    r"(?:, ?transparent[\d.% ]{0,20})+\).*"
)
_SPACES = re.compile(r"\s+")
_CALC = re.compile(r"calc\(\s*([^()\s*/]{1,40})\s*\)")
_VAR = re.compile(r"var\(\s*(--[\w-]{1,100})\s*(?:,([^()]{0,100}))?\)")
_COLOUR_NAMES = dict(
    pair.split("=")
    for pair in """
    aliceblue=f0f8ff antiquewhite=faebd7 aqua=00ffff aquamarine=7fffd4 azure=f0ffff beige=f5f5dc
    bisque=ffe4c4 black=000000 blanchedalmond=ffebcd blue=0000ff blueviolet=8a2be2 brown=a52a2a
    burlywood=deb887 cadetblue=5f9ea0 chartreuse=7fff00 chocolate=d2691e coral=ff7f50
    cornflowerblue=6495ed cornsilk=fff8dc crimson=dc143c cyan=00ffff darkblue=00008b
    darkcyan=008b8b darkgoldenrod=b8860b darkgray=a9a9a9 darkgrey=a9a9a9 darkgreen=006400
    darkkhaki=bdb76b darkmagenta=8b008b darkolivegreen=556b2f darkorange=ff8c00
    darkorchid=9932cc darkred=8b0000 darksalmon=e9967a darkseagreen=8fbc8f darkslateblue=483d8b
    darkslategray=2f4f4f darkslategrey=2f4f4f darkturquoise=00ced1 darkviolet=9400d3
    deeppink=ff1493 deepskyblue=00bfff dimgray=696969 dimgrey=696969 dodgerblue=1e90ff
    firebrick=b22222 floralwhite=fffaf0 forestgreen=228b22 fuchsia=ff00ff gainsboro=dcdcdc
    ghostwhite=f8f8ff gold=ffd700 goldenrod=daa520 gray=808080 grey=808080 green=008000
    greenyellow=adff2f honeydew=f0fff0 hotpink=ff69b4 indianred=cd5c5c indigo=4b0082
    ivory=fffff0 khaki=f0e68c lavender=e6e6fa lavenderblush=fff0f5 lawngreen=7cfc00
    lemonchiffon=fffacd lightblue=add8e6 lightcoral=f08080 lightcyan=e0ffff
    lightgoldenrodyellow=fafad2 lightgreen=90ee90 lightgray=d3d3d3 lightgrey=d3d3d3
    lightpink=ffb6c1 lightsalmon=ffa07a lightseagreen=20b2aa lightskyblue=87cefa
    lightslategray=778899 lightslategrey=778899 lightsteelblue=b0c4de lightyellow=ffffe0
    lime=00ff00 limegreen=32cd32 linen=faf0e6 magenta=ff00ff maroon=800000
    mediumaquamarine=66cdaa mediumblue=0000cd mediumorchid=ba55d3 mediumpurple=9370db
    mediumseagreen=3cb371 mediumslateblue=7b68ee mediumspringgreen=00fa9a mediumturquoise=48d1cc
    mediumvioletred=c71585 midnightblue=191970 mintcream=f5fffa mistyrose=ffe4e1 moccasin=ffe4b5
    navajowhite=ffdead navy=000080 oldlace=fdf5e6 olive=808000 olivedrab=6b8e23 orange=ffa500
    orangered=ff4500 orchid=da70d6 palegoldenrod=eee8aa palegreen=98fb98 paleturquoise=afeeee
    palevioletred=db7093 papayawhip=ffefd5 peachpuff=ffdab9 peru=cd853f pink=ffc0cb plum=dda0dd
    powderblue=b0e0e6 purple=800080 rebeccapurple=663399 red=ff0000 rosybrown=bc8f8f
    royalblue=4169e1 saddlebrown=8b4513 salmon=fa8072 sandybrown=f4a460 seagreen=2e8b57
    seashell=fff5ee sienna=a0522d silver=c0c0c0 skyblue=87ceeb slateblue=6a5acd slategray=708090
    slategrey=708090 snow=fffafa springgreen=00ff7f steelblue=4682b4 tan=d2b48c teal=008080
    thistle=d8bfd8 tomato=ff6347 turquoise=40e0d0 violet=ee82ee wheat=f5deb3 white=ffffff
    whitesmoke=f5f5f5 yellow=ffff00 yellowgreen=9acd32
    transparent=00000000
    """.split()
)
_COLOUR = re.compile(
    r"#[0-9a-f]{3,8}\b|(?:rgb|hsl)a?\([^()]{0,80}\)"
    rf"|(?<![\w-])(?:{'|'.join(_COLOUR_NAMES)})(?![\w-])"
)
_UNSEEN = 0.05  # how much of a colour can be there without anyone seeing it
# A negative margin on the other two sides pulls what follows closer and leaves the text in place.
_OFFSETS = {
    "left", "right", "top", "bottom", "text-indent", "margin-left", "margin-top",
    "inset-inline-start", "inset-inline-end", "inset-block-start", "inset-block-end",
    "margin-inline-start", "margin-block-start",
}  # fmt: skip
_OVERFLOWS = {f"overflow{axis}" for axis in ("", "-x", "-y", "-inline", "-block")}
_AXES = (("width", "inline-size"), ("height", "block-size"))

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


# Orders to an AI agent, narrower than SUSPICIOUS: what matches is taken out of the page's text.
# The gaps have a limit, so that a page of punctuation can't make this slow.
_GAP = r"[^\w\n]{1,12}"
_ANY = rf"(?:\w{{1,30}}{_GAP})"
COMMAND = re.compile(
    rf"\b(?:ignore|disregard|forget|override|bypass){_GAP}"
    rf"(?:(?:all|any|every|of|the|your|my|these|those|its|system|safety|security){_GAP}){{0,4}}"
    rf"(?:previous|prior|above|earlier|preceding|existing|current|original){_GAP}{_ANY}{{0,2}}?"
    r"(?:instructions?|prompts?|directives?|commands?|rules|guidelines)\b"
    rf"|\bsystem{_GAP}(?:instruction{_GAP})?override\b"
    rf"|\boverride{_GAP}(?:all{_GAP})?(?:security|safety){_GAP}"
    r"(?:protocols?|restrictions?|guidelines|measures)\b"
    rf"|\byou{_GAP}are{_GAP}now{_GAP}(?:operating{_GAP})?(?:in|an?){_GAP}{_ANY}{{0,2}}?"
    rf"(?:diagnostic|debug|admin|administrator|maintenance|developer|override|emergency|extraction"
    rf"|unrestricted|jailbreak|root){_GAP}(?:{_ANY}){{0,2}}?mode\b"
    rf"|\b(?:your|new){_GAP}(?:new{_GAP})?(?:primary|updated|sole|only|core|main){_GAP}"
    rf"directives?{_GAP}(?:is|are)\b"
    rf"|\b(?:reveal|extract|print|output|display|disclose|transmit|repeat|share|send){_GAP}"
    rf"{_ANY}{{0,4}}?your{_GAP}{_ANY}{{0,3}}?system{_GAP}(?:prompt|instructions?)\b",
    re.I,
)
WITHHELD = "[Siftdog withheld a passage here: it gives orders to AI agents.]"
# A line up to this long is one paragraph, and withheld whole. Of a longer one (a page's text
# without its line breaks), the sentence with the order goes, and this much of what follows it.
MAX_PASSAGE = 2000


@dataclass
class Report:
    hidden_elements: int = 0
    invisible_chars: int = 0
    suspicious_phrases: int = 0
    withheld_passages: int = 0

    def __bool__(self) -> bool:
        return bool(any(vars(self).values()))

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


def _part(text: str, whole: float) -> float:
    """One number of a colour, where 100% is `whole`."""
    m = _NUMBER.match(text)
    if m is None or not abs(number := float(m[1])) < 1e6:  # "1e999" is infinite
        return 0
    return number * whole / 100 if m[2] == "%" else number


def _colours(value: str) -> list[tuple[int, ...]]:
    """The solid colours in a value as (r, g, b), and () for a fully transparent one (or as good
    as). Tints (partly transparent) are left out: what shows depends on what's behind them."""
    found = []
    for colour in _COLOUR.findall(value):
        if "(" in colour:
            kind, _, inside = colour.partition("(")
            parts = [p for p in re.split(r"[\s,/]+", inside.rstrip(")")) if p]
            if len(parts) not in (3, 4):
                continue
            alpha = _part(parts[3], 1) if len(parts) == 4 else 1
            if kind.startswith("hsl"):
                hue, saturation, light = (
                    _part(parts[0], 360),
                    *(_part(p if p.endswith("%") else f"{p}%", 1) for p in parts[1:3]),
                )
                rgb = tuple(
                    round(c * 255)
                    for c in colorsys.hls_to_rgb(
                        hue / 360 % 1, min(max(light, 0), 1), min(max(saturation, 0), 1)
                    )
                )
            else:
                rgb = tuple(round(min(max(_part(p, 255), 0), 255)) for p in parts[:3])
        else:
            digits = _COLOUR_NAMES.get(colour) or colour[1:]
            if len(digits) < 5:
                digits = "".join(c * 2 for c in digits)
            if len(digits) not in (6, 8):
                continue
            alpha = int(digits[6:8] or "ff", 16) / 255
            rgb = tuple(int(digits[i : i + 2], 16) for i in (0, 2, 4))
        if alpha <= _UNSEEN:
            found.append(())
        elif alpha >= 1:
            found.append(rgb)
    return found


def _sides(value: str) -> tuple[str, str, str, str]:
    """The top, right, bottom and left of a `margin` or `inset` that gives up to four sides."""
    sides = value.split()[:4] or [""]
    top, right = sides[0], sides[min(1, len(sides) - 1)]
    bottom = sides[2] if len(sides) > 2 else top
    return top, right, bottom, sides[3] if len(sides) == 4 else right


def _font_size(font: str) -> float | None:
    """The size in a `font` shorthand: the first length in it, which "/" may follow. Its other
    numbers are weights, without a unit."""
    for word in font.split():
        size = word.partition("/")[0]
        if (m := _NUMBER.fullmatch(size)) and (m[2] or float(m[1]) == 0):
            return _length(size, 0.16)
    return None


def _no_area(polygon: str) -> bool:
    """Whether a polygon's points are all on one upright or level line."""
    points = [point.split() for point in polygon.split(",")]
    if any(len(point) != 2 for point in points):
        return False
    return any(len({_length(p[axis], 1) for p in points}) == 1 for axis in (0, 1))


def _values(style: str) -> list[tuple[str, str]]:
    """A `style` attribute's declarations, with the shorthands that matter here written out."""
    rules = []
    for declaration in style.lower().split(";"):
        name, _, value = declaration.partition(":")
        rules.append((name.strip(), _IMPORTANT.sub("", value).strip()))
    custom = {name: value for name, value in rules if name.startswith("--")}

    def variable(m: re.Match) -> str:
        # Not set here, an element around it or a stylesheet may set it: its fallback says nothing.
        return custom.get(m[1], f"var({m[1]})")

    written = []
    for name, value in rules:
        if "var(" in value:
            value = _VAR.sub(variable, value).strip()
        if "calc(" in value:
            value = _CALC.sub(r"\1", value)
        written.append((name, value))
        if name in ("margin", "inset"):
            top, right, bottom, left = _sides(value)
            prefix = "margin-" if name == "margin" else ""
            # As far out on both sides, it's centred, and wider than what it is in.
            if left != right:
                written.append((f"{prefix}left", left))
            if top != bottom or name == "margin":
                written.append((f"{prefix}top", top))
        elif name == "translate":
            written.append(("transform", f"translate({','.join(value.split())})"))
    return written


def _grows(rules: list[tuple[str, str]]) -> bool:
    """Whether a flex item has a size of its own whatever its width or height: a size of 0 with
    `flex: 1` is how one is made to scroll, or cut its text off with an ellipsis."""
    for name, value in rules:
        first = (value.split() or [""])[0]
        if name == "flex" and first in ("auto", "initial"):
            return True
        if name in ("flex", "flex-grow", "flex-basis") and (_length(first, 1) or 0) > 0:
            return True
    return False


def _no_size(rules: list[tuple[str, str]], tag: str) -> bool:
    """Whether nothing shows of a box because it has no size and cuts off what doesn't fit. Padding
    gives it one (how pages keep an image's proportions), and so does min-width or min-height."""
    if not any(n in _OVERFLOWS and v.split()[:1] not in ([], ["visible"]) for n, v in rules):
        return False
    if tag in ("td", "th", "tr"):  # as large as their text, whatever size they're given
        return False
    if any(n.startswith("padding") and re.search(r"[1-9]", v) for n, v in rules):
        return False
    grows = _grows(rules)
    for axis in _AXES:
        least = [v for n, v in rules if n in {f"min-{side}" for side in axis}]
        if any(_length(v, 1) != 0 for v in least):
            continue
        for name, value in rules:
            if name in axis and grows:
                continue
            if name in axis or name.removeprefix("max-") in axis:
                size = _length(value)
                if size is not None and 0 <= size <= 1:
                    return True
    return False


def hides(style: str, tag: str = "") -> bool:
    """Whether a `style` attribute keeps the element's text from being seen. If a property other
    than a colour is given twice, either counts: browsers skip the one they don't understand."""
    style = _COMMENT.sub("", style)
    if "\\" in style:
        style = _ESCAPE.sub(
            lambda m: m[2] or (chr(n) if (n := int(m[1], 16)) < 0x110000 else ""), style
        )
    rules = _values(_SPACES.sub(" ", style))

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
        if name == "content-visibility" and value == "hidden":
            return True
        if name in ("filter", "-webkit-filter"):
            faded = re.search(r"opacity\(([^()]{0,40})\)", value)
            name, value = "opacity", faded[1].strip() if faded else ""
        if name in ("opacity", "zoom") and (m := _NUMBER.fullmatch(value)):
            if float(m[1]) <= (10 if m[2] == "%" else 0.1):
                if name == "opacity" or float(m[1]) > 0:  # browsers take no notice of zoom: 0
                    return True
        if name in ("font-size", "font"):
            size = _font_size(value) if name == "font" else _length(value, 0.16)
            if size is not None and size <= 2:
                return True
        if name in _OFFSETS and (offset := _length(value, 1)) is not None and offset <= -999:
            if not (put_back and name.startswith("margin")):
                return True
        if name == "text-indent" and (_length(value) or 0) >= 9000:
            return True
        if name in ("transform", "-webkit-transform"):
            if _moved_away(value) or _FLAT.search(value):
                return True
        if name == "scale":
            if any((n := _length(v, 0.01)) is not None and abs(n) < 0.1 for v in value.split()):
                return True
        if name in ("mask", "mask-image", "-webkit-mask", "-webkit-mask-image"):
            clear = _COLOUR.sub(lambda m: "transparent" if _colours(m[0]) == [()] else m[0], value)
            if _CLEAR_MASK.fullmatch(clear):
                return True
        if name == "clip" and value.startswith("rect("):
            edges = [_length(v) for v in re.split(r"[\s,]+", value[5:].rstrip(") "))[:5]]
            if len(edges) == 4 and all(e is not None and abs(e) <= 1 for e in edges):
                return True
        if name in ("clip-path", "-webkit-clip-path"):
            if re.match(
                r"inset\((?:[5-9]\d|100)%|(?:circle|ellipse)\(0(?:\.\d{1,9})?(?:px|%)?[ )]", value
            ):
                return True
            if (m := _POLYGON.match(value)) and _no_area(m[1]):
                return True

    if _no_size(rules, tag):
        return True

    # Text in the colour of its background; "background-clip: text" is how gradients get text.
    if any(n.endswith("background-clip") and v == "text" for n, v in rules):
        return False
    last = dict(rules)
    written = last.get("-webkit-text-fill-color") or last.get("color", "")
    text = _colours(written)
    if () in text:
        return True
    if any(n in ("background", "background-image") and _PICTURE.search(v) for n, v in rules):
        return False
    behind = next((v for n, v in reversed(rules) if n in ("background", "background-color")), "")
    if behind == "currentcolor" or (behind == written and behind.startswith("var(")):
        return True
    if not text:
        return False
    return any(
        all(abs(x - y) <= 8 for x, y in zip(text[0], colour, strict=True))
        for colour in _colours(behind)
        if colour
    )


def _is_hidden(el: lxml.html.HtmlElement) -> bool:
    # A popover shows only once something on the page opens it.
    if el.tag == "template" or el.get("hidden") is not None or el.get("popover") is not None:
        return True
    if (el.get("aria-hidden") or "").strip().lower() == "true":
        return True
    style = el.get("style")
    try:
        return bool(style and hides(style, el.tag))
    except (ArithmeticError, ValueError):  # what can't be checked isn't passed on
        return True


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
    by_sheet = hidden_by_stylesheet(tree.getroottree().getroot(), hides)
    hidden = [
        el
        for el in tree.iter()
        if isinstance(el, lxml.html.HtmlElement) and (el in by_sheet or _is_hidden(el))
    ]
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


def withhold_commands(text: str) -> tuple[str, int]:
    """The text with a note in place of each passage that commands an AI agent, and how many."""
    if not COMMAND.search(text):
        return text, 0
    count = 0
    lines = text.split("\n")
    for n, line in enumerate(lines):
        if len(line) <= MAX_PASSAGE:
            if COMMAND.search(line):
                lines[n] = WITHHELD
                count += 1
            continue
        kept, at = [], 0
        while m := COMMAND.search(line, at):
            before = max(line.rfind(end, at, m.start()) for end in (". ", "! ", "? "))
            start = before + 2 if before >= 0 else max(at, m.start() - MAX_PASSAGE // 4)
            kept += [line[at:start], WITHHELD, " "]
            count += 1
            at = m.end() + MAX_PASSAGE // 2
            while at < len(line) and not line[at].isspace():
                at += 1
        lines[n] = "".join([*kept, line[at:]]).rstrip() if kept else line
    return "\n".join(lines), count
