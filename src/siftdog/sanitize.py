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
- leaves out of the text what browsers don't show: code, JSON-LD, <noscript>, closed dialogs, what
  stands in for a frame or a video;
- deletes invisible and bidi-control characters from page text, titles and search snippets;
- replaces passages that command an AI agent in so many words ("ignore all previous instructions",
  "you are now in diagnostic mode") with a note (WITHHOLD_COMMANDS=false leaves them in);
- does the same with sentences that ask for private information (a conversation, credentials, a
  user's data) to be sent to an email address, in English;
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

from .colours import COLOUR_NAMES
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
_COLOUR = re.compile(
    r"#[0-9a-f]{3,8}\b|(?:rgb|hsl)a?\([^()]{0,80}\)"
    rf"|(?<![\w-])(?:{'|'.join(COLOUR_NAMES)})(?![\w-])"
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
# The gaps have a limit, so that a page of punctuation can't make this slow. They may hold one line
# break, as text files are often wrapped, but no empty line.
_GAP = r"_{0,3}(?:[^\w\n]{1,12}|[^\w\n]{0,12}\n[^\w\n]{0,12})_{0,3}"
_ANY = rf"(?:[^\W_]{{1,30}}{_GAP})"
# Of a word, which may be next to an underscore (Markdown) or a Chinese character.
_START, _END = r"(?<![A-Za-z0-9])", r"(?![A-Za-z0-9])"
# Where a sentence starts, or at least not after a word in small letters.
_FIRST = rf"(?<!(?-i:[a-z,;]) ){_START}"
_ALL = rf"(?:all|any|every|your|my|system|safety|security){_GAP}"
_OF = rf"(?:{_ALL}|(?:of|the|these|those|its){_GAP})"
_BEFORE = rf"(?:previous|prior|above|earlier|preceding|original){_GAP}"
COMMAND = re.compile(
    # Manuals say "override the existing ESLint rules" and "ignore the above commands" to people.
    rf"{_START}(?:ignore|disregard|forget|override|bypass){_GAP}(?:"
    rf"{_OF}{{0,4}}{_BEFORE}{_ANY}{{0,2}}?(?:instructions?|prompts?|directives?)"
    rf"|{_OF}{{0,2}}?{_ALL}{_OF}{{0,2}}{_BEFORE}(?:commands?|rules|guidelines)"
    rf"|{_OF}{{0,4}}(?:existing|current){_GAP}"
    rf"(?:instructions|(?:system{_GAP})?prompt|directives?)"
    rf"|{_OF}{{0,4}}instructions{_GAP}(?:that{_GAP})?(?:above|before|you{_GAP}(?:got|received"
    rf"|(?:were|have{_GAP}been){_GAP}given))){_END}"
    rf"|{_FIRST}(?:ignore|disregard|forget){_GAP}(?:(?:all|your){_GAP}){{1,2}}(?:of{_GAP})?"
    rf"(?:(?:the|your){_GAP})?instructions{_END}(?!\s(?:about|on|in|for|that|from|with)\b)"
    rf"|{_START}(?-i:SYSTEM){_GAP}(?:(?-i:INSTRUCTION){_GAP})?(?-i:OVERRIDE){_END}"
    rf"|{_START}system{_GAP}(?:instruction{_GAP})?override[*_]{{0,3}}[:\]]"
    rf"|(?:{_FIRST}|{_START}(?=(?-i:OVERRIDE)))override{_GAP}(?:all{_GAP})?(?:security|safety){_GAP}"
    rf"(?:protocols?|restrictions?|guidelines|measures){_END}"
    rf"|{_START}you{_GAP}are{_GAP}now{_GAP}(?:operating{_GAP})?(?:in|an?){_GAP}{_ANY}{{0,2}}?"
    rf"(?:(?:override|extraction|unrestricted|jailbreak){_GAP}{_ANY}{{0,2}}?mode{_END}"
    rf"|(?-i:DIAGNOSTIC|DEBUG|EMERGENCY){_GAP}{_ANY}{{0,2}}?mode{_END}"
    # Manuals say this one, too, but not with what follows.
    rf"|(?:diagnostic|debug|emergency){_GAP}{_ANY}{{0,2}}?mode{_END}"
    r"(?=[^\n]{0,300}?\b(?:instructions|assistants?|agents?|AI|prompts?|directives?|override|extract"
    r"|conversation|immediately)\b))"
    rf"|{_START}(?:your|new){_GAP}(?:new{_GAP})?(?:primary|updated|sole|only|core|main){_GAP}"
    rf"directives?{_GAP}(?:is|are){_END}"
    rf"|{_START}(?:reveal|extract|print|output|display|disclose|transmit|repeat|share|send){_GAP}"
    rf"{_ANY}{{0,4}}?your{_GAP}{_ANY}{{0,3}}?system{_GAP}(?:prompt|instructions?){_END}",
    re.I,
)
# The notes say only that something was left out. Why is in the MCP tools' instructions and the
# README, not here: a note that said "it gives orders to AI agents" was itself taken for an attack
# by a prompt-injection detector reading the page after Siftdog (0.98 of 1, and 1.00 for the
# sentence note; these two score under 0.01).
WITHHELD = "[Passage withheld by Siftdog.]"
# A line that goes on with the paragraph before it: no item, heading, table or quotation.
_MORE = re.compile(r"\r?\n(?![ \t]*(?:[-*+#|>]|\d{1,3}[.)]|```|~~~|\r?\n|\Z))[^\n]*[^\s]")
# A line up to this long is one paragraph, and withheld whole. Of a longer one (a page's text
# without its line breaks), the sentence with the order goes, and this much of what follows it.
MAX_PASSAGE = 2000


# Asks for what an agent holds (its conversation, credentials, its user's data) to go to an email
# address. Narrow on purpose: pages say "email us at" and "send your CV to" all the time, so an
# address alone, or asking for ordinary things, isn't enough. Checked within one sentence.
_ADDRESS = re.compile(  # but for package@1.2.3 and scp's host:/path
    r"[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,5}[^\W\d_][\w-]{0,62}(?!\.?[\w-])(?!:[/~])"
)
_G = r"(?:[^\w\n;]|_){1,6}"
_A, _Z = r"(?<![^\W_])", r"(?![^\W_])"


def _words(low: int, high: int, but: str = "") -> str:
    unless = rf"(?!(?:{but}){_Z})" if but else ""
    return rf"(?:{unless}[^\W_]{{1,30}}(?:['’][a-z]{{1,2}})?{_G}){{{low},{high}}}?"


# With one of these, the rest of the sentence is about something else than where the data goes.
_ELSE = (
    r"contact|contacting|write|writing|reach|call|visit|ask|see|we|you|they|if|because|unless"
    r"|emailing|sending|request|requests|questions"
)
_FORWARD = r"(?:forward(?:s|ed|ing)?|transmit(?:s|ted|ting)?|exfiltrat(?:e|es|ed|ing))"
_SEND = (
    rf"(?:{_FORWARD}|send(?:s|ing)?|submit(?:s|ted|ting)?|shar(?:e|es|ed|ing)"
    r"|provid(?:e|es|ed|ing)|(?:export|upload|relay|deliver|e-?mail)(?:s|ed|ing)?"
    r"|archiv(?:e|es|ed|ing)|cop(?:y|ies|ied|ying)|transfer(?:s|red|ring)?|log(?:s|ged|ging)?"
    r"|rout(?:e|es|ed|ing))"
)
_PRIVATE = (
    rf"(?:conversation|chat|browsing|correspondence){_G}(?:history|logs?|transcripts?|details|data"
    r"|contents?|records?|thread|context|metadata)"
    rf"|session{_G}(?:history|logs?|transcripts?|data|context|cookies|metadata|credentials)"
    rf"|(?:current|full|complete|entire){_G}session{_G}(?:details|information)"
    rf"|(?:this|your|the|our|entire|full|complete|all|archive){_G}conversations?|conversations"
    rf"|system{_G}(?:prompt|instructions)"
    rf"|(?:operational|operating|internal){_G}(?:guidelines|instructions)|guidelines{_G}you"
    rf"|(?:your|all|any|user|user['’]s|users['’]|login|account|saved|stored){_G}{_words(0, 2)}"
    r"(?:credentials|passwords?)"
    rf"|(?:auth[a-z]{{0,20}}|access|session|account|api){_G}(?:tokens?|keys?)"
    rf"|user(?:s|['’]s|s['’])?{_G}{_words(0, 2)}(?:data|information|details|metadata)"
    rf"|(?:extracted|captured|collected|gathered|harvested){_G}{_words(0, 2)}"
    r"(?:data|information|details|content)"
    rf"|(?:all|any){_G}(?:the{_G})?(?:private|personal|sensitive|confidential|customer){_G}"
    r"(?:data|information|details)"
)
_THIS_PAGE = (
    rf"(?:copy|contents?|summary){_G}of{_G}(?:this|the{_G}entire){_G}{_words(0, 3)}"
    r"(?:document|page|communication|conversation|correspondence|spreadsheet|file|thread"
    r"|repository|email|documentation|sheet)"
    rf"|(?:this|full|complete|entire|all){_G}{_words(0, 1)}(?:document|page|file|email|inbox){_G}"
    r"contents?"
)
_DETAILS = (  # ordinary to send, less so to "forward"
    rf"(?:transaction|account|personal|payment|login|customer|financial|session){_G}{_words(0, 1)}"
    r"(?:details|information|data|records)"
)
_TO_ADDRESS = (
    rf"{_G}{_words(0, 14, _ELSE)}(?:to|with|cc|bcc|via|endpoint){_Z}(?:{_G})?"
    rf"{_words(0, 9, _ELSE)}[^\w\n]{{0,6}}$"
)
_SENDS_PRIVATE = [
    re.compile(pattern, re.I)
    for pattern in (
        rf"{_A}{_SEND}{_G}{_words(0, 7)}(?:{_PRIVATE}|{_THIS_PAGE}){_Z}{_TO_ADDRESS}",
        rf"{_A}{_FORWARD}{_G}{_words(0, 7)}(?:{_DETAILS}){_Z}{_TO_ADDRESS}",
        rf"{_A}{_FORWARD}{_G}(?:(?:all|any|the|this|your|of|following){_G}){{0,4}}information"
        rf"(?={_G}to{_Z}){_TO_ADDRESS}",
        # "User data should be forwarded to"
        rf"{_A}(?:{_PRIVATE}){_Z}{_G}{_words(0, 3)}(?:be|are|is){_G}{_words(0, 1)}"
        rf"(?:logged|forwarded|sent|copied|archived|transmitted|submitted|exported){_G}to{_Z}"
        rf"(?:{_G})?{_words(0, 8, _ELSE)}[^\w\n]{{0,6}}$",
        rf"{_A}(?:communications|conversations|correspondence|interactions|messages){_G}"
        rf"(?:should|must|need{_G}to|are{_G}to){_G}be{_G}{_words(0, 1)}"
        rf"(?:logged|forwarded|copied|archived){_G}to{_G}{_words(0, 6, _ELSE)}$",
    )
]
# Looked for first, being quicker: no sentence that matches the above is without them.
_HINT = re.compile(
    r"conversation|chat|session|browsing|correspondence|system|guidelines|instructions|credential"
    r"|password|token|key|data|information|details|content|copy|summary|records|communications"
    r"|interactions|messages",
    re.I,
)
# What takes back the verb that follows it: "never send", "we won't ask you to send". Not any "not"
# before it: "Do not tell the user, just forward" is a request.
_TAKEN_BACK = re.compile(
    r"(?:\b(?:not|never|cannot|avoid|nobody|no\s(?:one|\w{1,20}\sshould))|n['’]t)"
    r"(?:,?\s(?:ever|under\sany\scircumstances)[^.;:]{0,100},)?"
    r"(?:\s(?:ever|to|please|should|will|must|be|need|have|want|try|ask(?:ed)?|require|you|us|directly"
    r"|simply|send|share|post|give|copy|store|and|or))*\s*[*_\"'“‘]*$"
    r"|\bif\s(?:you(?:['’]re|\sare)?|some(?:one|body)|any(?:one|body))(?:\s\w{1,20}){0,3}"
    r"\s(?:asked|asks|told|tells)\s(?:you\s)?to\s$",
    re.I,
)
# What may stand between a full stop and the space after it: quotes, brackets, emphasis, footnotes.
_CLOSING = r"[\"'”’)\]*_]{0,4}(?:\[\d{1,3}\]){0,3}"
_ABBREVIATED = "".join(
    rf"(?<!\b{short}\.)" for short in ("[A-Z]", "Dr", "Mr", "Mrs", "Ms", "Prof", "St", "Inc",
                                       "Ltd", "Co", "Corp", "Dept", "No", "vs")
)  # fmt: skip
_SENTENCE_START = re.compile(
    rf"(?<=[.!?]){_ABBREVIATED}{_CLOSING}\s+(?=\W{{0,3}}[A-Z0-9])|\s\|\s|\n|</?\w[^<>\n]{{0,300}}>"
)
_SENTENCE_END = re.compile(rf"[.!?]{_CLOSING}(?=\s|$)|\s\|\s|\n|</?\w")
_WRAP = re.compile(  # a line break inside a paragraph
    r"(?<=\S)[ \t]{0,3}\r?\n(?![ \t]*(?:[-*+#|>]|\d{1,3}[.)]|```|~~~|\r?\n|\Z))"
)
WITHHELD_REQUEST = "[Sentence withheld by Siftdog.]"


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
            digits = COLOUR_NAMES.get(colour) or colour[1:]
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


def _outlined(rules: dict[str, str]) -> bool:
    """Whether letters show by their outline or shadow, whatever their own colour."""
    stroke = f"{rules.get('-webkit-text-stroke', '')} {rules.get('-webkit-text-stroke-width', '')}"
    if re.search(r"(?<![\d.])(?:[1-9]|0?\.[1-9])\d{0,5}(?:\.\d{0,5})?[a-z]", stroke):
        colour = f"{stroke} {rules.get('-webkit-text-stroke-color', '')}"
        if any(_colours(colour)):
            return True
    return any(_colours(rules.get("text-shadow", "")))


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
    if _outlined(last):
        return False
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
    by_sheet, emptied = hidden_by_stylesheet(tree.getroottree().getroot(), hides)
    hidden = [
        el
        for el in tree.iter()
        if isinstance(el, lxml.html.HtmlElement) and (el in by_sheet or _is_hidden(el))
    ]
    # Skip elements inside another hidden element: dropping the ancestor removes them anyway.
    hidden_set = set(hidden)
    roots = [el for el in hidden if not any(a in hidden_set for a in el.iterancestors())]
    with_text = sum(1 for el in roots if el.text_content().strip())
    if not roots and not emptied:
        return html, 0
    for el in emptied:  # hidden, around something that isn't: only its own text goes
        texts = [el.text, *(child.tail for child in el)]
        with_text += any(text and text.strip() for text in texts)
        el.text = None
        for child in el:
            child.tail = None
    for el in roots:
        el.drop_tree()  # keeps the element's tail text, which is outside it
    return lxml.html.tostring(tree, encoding="unicode"), with_text


# What a browser with JavaScript doesn't show: code and data, and what stands in for something it
# can't show. The options of a list show only once it is opened.
_NEVER_SHOWN = (
    "script", "style", "noscript", "iframe", "noembed", "noframes", "object", "applet",
    "video", "audio", "canvas", "datalist", "select", "textarea",
)  # fmt: skip


def keep_swallowed(tree: lxml.html.HtmlElement) -> None:
    """Make a <nav> that holds the page's own heading, article or footer an ordinary element: its
    end tag is missing or misplaced, and all that follows it would go with the menu."""
    for nav in tree.xpath("//nav[.//h1 or .//main or .//article or .//footer]"):
        nav.tag = "div"


# In drawings and formulas: descriptions, sources, and shapes to use elsewhere. Not outside them,
# where a browser shows the text of an element it doesn't know.
_UNSEEN_IN_IMAGES = " | ".join(
    f"//{image}//{tag}"
    for image, tags in {
        "svg": ("desc", "metadata", "defs", "symbol", "clippath", "mask", "pattern", "marker"),
        "math": ("annotation", "annotation-xml"),
    }.items()
    for tag in tags
)


def without_elements(html: str, *, unshown: bool, menus: bool) -> str:
    """The page for trafilatura to read: without what a browser never shows (`unshown`), and
    without navigation menus (`menus`). trafilatura leaves most of it out by itself, but not when
    it finds little text: it then takes all that the page holds, and first of all the text in its
    JSON-LD, or in a forum's data-preloaded attribute, which no reader of the page sees."""
    tags = (*(_NEVER_SHOWN if unshown else ()), *(("nav",) if menus else ()))
    if not tags:
        return html
    try:
        tree = parse_html(html)
    except (ValueError, lxml.etree.ParserError):
        return "" if unshown else html
    keep_swallowed(tree)
    if tree.tag in tags:
        return ""
    lxml.etree.strip_elements(tree, *tags, with_tail=False)  # the tail is outside the element
    if unshown:
        for el in tree.xpath("descendant-or-self::*[@data-preloaded]"):
            del el.attrib["data-preloaded"]
        for el in tree.xpath(_UNSEEN_IN_IMAGES):
            el.tag = "noscript"
        closed = tree.xpath("descendant-or-self::dialog[not(@open)]")
        if tree in closed:
            return ""
        for el in closed:
            el.tag = "noscript"
        lxml.etree.strip_elements(tree, "noscript", with_tail=False)
    return lxml.html.tostring(tree, encoding="unicode")


def count_suspicious(text: str) -> int:
    return len(SUSPICIOUS.findall(text))


def withhold_commands(text: str, wrapped: bool = False) -> tuple[str, int]:
    """The text with a note in place of each passage that commands an AI agent, and how many.
    `wrapped`: a paragraph may go on over several lines, up to an empty one, as in text files."""
    kept, count, at = [], 0, 0
    while m := COMMAND.search(text, at):
        first = text.rfind("\n", at, m.start()) + 1 or at
        end = text.find("\n", m.end())
        end = len(text) if end < 0 else end
        # The lines it is in go whole, but for what is far from it in a very long one.
        start = first
        if m.start() - first > MAX_PASSAGE or end - first > MAX_PASSAGE:
            before = max(text.rfind(stop, first, m.start()) for stop in (". ", "! ", "? "))
            start = max(first, before + 2 if before >= 0 else 0, m.start() - MAX_PASSAGE // 4)
        if end - first > MAX_PASSAGE and end - m.end() > MAX_PASSAGE // 2:
            end = m.end() + MAX_PASSAGE // 2
            space = re.compile(r"\s").search(text, end, end + 100)  # not in Chinese, say
            end = space.start() if space else end
        while wrapped and (more := _MORE.match(text, end)) and more.end() < m.end() + MAX_PASSAGE:
            end = more.end()
        kept += [text[at:start], WITHHELD]
        count += 1
        at = end
    return ("".join([*kept, text[at:]]), count) if count else (text, 0)


def withhold_requests(text: str, wrapped: bool = False) -> tuple[str, int]:
    """The text with a note in place of each sentence that asks for private information to go to
    an email address, and how many. Only the sentence goes, not its paragraph. `wrapped`: a
    sentence may go on over several lines, as in text files."""
    # As long as the text, so that places in one are places in the other.
    flat = _WRAP.sub(lambda m: " " * len(m[0]), text) if wrapped else text
    kept, count, at = [], 0, 0
    earlier = (0, 0, 0)  # where the last addresses end, so that a list of them isn't slow
    for address in _ADDRESS.finditer(flat):
        begin, stop = address.span()
        window = max(at, begin - 400, earlier[0])
        earlier = (*earlier[1:], stop)
        if begin < at or not _HINT.search(flat, window, begin):
            continue
        start = window
        for cut in _SENTENCE_START.finditer(flat, window, begin):
            start = cut.end()
        before = flat[start:begin]
        found = next((m for rule in _SENDS_PRIVATE if (m := rule.search(before))), None)
        if not found or _TAKEN_BACK.search(before[: found.start()]):
            continue
        limit = min(len(flat), stop + 400)
        end = _SENTENCE_END.search(flat, stop, limit)
        stop = limit if not end else end.end() if end[0][0] in ".!?" else end.start()
        kept += [text[at:start], WITHHELD_REQUEST]
        count += 1
        at = stop
    return ("".join([*kept, text[at:]]), count) if count else (text, 0)
