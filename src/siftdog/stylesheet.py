"""Which elements a page's own <style> elements hide.

sanitize.py finds text hidden by an element's `style` attribute. This finds text hidden by a class,
an id or any other selector: it matches the page's rules to its elements, works out which of them
wins, as browsers do, and gives the result to the same checks.

Being hidden by a rule often isn't being out of a reader's sight for good, so text is kept where
- another rule would show the element in another state or on another screen: tabs, menus and
  accordions (`.panel.open`, `:hover`, `:checked`), `@media`, `<noscript>`;
- the rule hides it only in a state it may leave: `:not(.active)`, `[x-cloak]`;
- a script on the page names it (`$(".panel").show()`), or it is one of several side by side, as the
  panels of a slideshow are;
- it fades or slides in: scripts start that, and Siftdog may be reading the page without them;
- it is most of the page's text: a page that stays covered until its scripts have run.

Limits: stylesheets in files of their own aren't fetched, a stylesheet that takes too much work to
apply isn't applied, and whoever writes a page can add a rule that seems to show the text.
"""

import math
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace

import lxml.etree
import lxml.html
from cssselect import SelectorError, parser
from cssselect import parse as parse_selectors

from .colours import COLOUR_NAMES

Element = lxml.html.HtmlElement
Hides = Callable[[str, str], bool]  # sanitize.hides

MAX_RULES = 50_000  # large sites have some ten thousand
MAX_NESTING = 20
MAX_SELECTOR = 50_000  # characters
MAX_VALUE = 500  # a longer one isn't checked: it isn't a word or a number
MAX_STEPS = 4_000_000  # of matching rules to elements: a few seconds
_COMMENT = re.compile(r"/\*.*?(?:\*/|\Z)", re.S)
# Comments, strings and addresses, whichever starts first: each may have in it what starts another.
# One that isn't closed ends with its line, or the text, so that nothing is read twice.
# (?>(...)*) rather than (...)*+, which Python before 3.11.5 can end in the wrong place.
_TOKEN = re.compile(
    r"(/\*.*?(?:\*/|\Z))|\"(?>(?:[^\"\\\n]|\\.)*)\"?|'(?>(?:[^'\\\n]|\\.)*)'?"
    r"|\burl\(\s*+(?![\"'])(?>(?:[^)\\]|\\.)*)\)?",
    re.S | re.I,
)
_IN_STRING = str.maketrans("", "", "{};")
_SIMPLE = re.compile(r"[.#][A-Za-z_][\w-]*")
_NAME = re.compile(r"[.#]-?(?:[A-Za-z_]|\\[^\n])(?:[\w-]|\\[^\n])*")
MAX_WRITTEN = 5_000_000  # characters of nested selectors, written out
_ESCAPED = re.compile(r"\\(?:([0-9a-fA-F]{1,6})\s?|(.))")
_ARGUMENTS = re.compile(r"\([^()]*\)|(?<!\\)\[[^\[\]]*\]")
_BETWEEN = re.compile(r"[\s>+~]+")
# What a browser has to lack, or be of one make for, may not hold.
_ALWAYS = re.compile(
    r"@layer\b.*|@supports\b(?!.*\bnot\b)(?!.*-(?:ms|moz|webkit|o)-).*", re.S | re.I
)
_SOMETIMES = re.compile(r"@(?:supports|container|scope|starting-style)\b", re.I)
_MEDIA = re.compile(r"@media\b(.*)", re.S | re.I)
_SCREEN = re.compile(r"(?:only\s+)?(?:all|screen)", re.I)
_NOT_A_SCREEN = re.compile(r"(?:only\s+)?(?:print|speech)\b.*|not\s+(?:all|screen)", re.S | re.I)
_LAYER = re.compile(r"@layer\b([^;{]*)", re.I)
_READ = re.compile(  # the properties sanitize.hides looks at
    r"display|visibility|text-shadow|-webkit-text-stroke(?:-\w+)?|content-visibility|opacity|zoom|scale|translate|position|clip|float"
    r"|(?:-webkit-)?(?:clip-path|filter|mask|mask-image|transform|text-fill-color|background-clip)"
    r"|font|font-size|text-indent|color|background(?:-color|-image|-clip)?"
    r"|(?:min-|max-)?(?:width|height|inline-size|block-size)|overflow(?:-\w+)?|flex(?:-\w+)?"
    r"|left|right|top|bottom|inset(?:-[\w-]+)?|margin(?:-[\w-]+)?|padding(?:-[\w-]+)?|--[\w-]+"
)
_MOVES = re.compile(r"(?:-webkit-)?(?:transition|animation)(?:-name|-property)?")
_MOVED = {
    "opacity", "visibility", "transform", "-webkit-transform", "scale", "translate", "filter",
    "clip-path", "width", "max-width", "inline-size", "max-inline-size", "height", "max-height",
    "block-size", "max-block-size",
}  # fmt: skip
# What a stylesheet in a file of its own often sets back, once it has loaded.
_LATER = {"opacity", "visibility", "font-size", "color", "background", "background-color",
          "-webkit-text-fill-color"}  # fmt: skip
_COLOURS = re.compile(r"color|background(?:-color|-image|-clip)?|-webkit-text-fill-color")
# What an element takes from the one around it, and can set back for itself.
_INHERITED = {"visibility", "font", "font-size", "color", "-webkit-text-fill-color", "text-indent"}
_VARIABLE = re.compile(r"var\(\s*(--[\w-]+)")
_SETS_BACK = _INHERITED | {"background", "background-color", "background-image"}
_AS_AROUND_IT = re.compile(r"(?:inherit|unset|[\d.]+(?:em|%))(?:\s*!important)?", re.I)
# What does nothing to an element that is part of a line of text.
_INLINE = set(
    "a abbr b bdi bdo cite code data del dfn em font i ins kbd label mark q s samp small span"
    " strong sub sup time tt u var".split()
)
_FOR_BOXES = {
    "text-indent",
    "transform",
    "-webkit-transform",
    "scale",
    "translate",
    "width",
    "max-width",
    "inline-size",
    "max-inline-size",
    "height",
    "max-height",
    "block-size",
    "max-block-size",
}
_SIDES = ("top", "right", "bottom", "left")

# Browsers skip a value they don't understand, and the one before it holds.
_ANY_PROPERTY = r"inherit|initial|unset|revert|revert-layer|.*var\(.*"
_NUMBER = r"[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?"
_FUNCTION = r"[a-z-]+\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)"
_LENGTH = rf"[+-]?0*\.?0+|{_NUMBER}(?:[a-z]+|%)|{_FUNCTION}"
_SIZE = rf"{_LENGTH}|auto|none|stretch|(?:-webkit-|-moz-)?(?:min|max|fit)-content"
_VALID = [
    (re.compile(names), re.compile(rf"(?:{values}|{_ANY_PROPERTY})", re.S))
    for names, values in (
        (
            "display",
            r"none|contents|(?:-webkit-)?(?:inline-)?(?:box|flex)|math"
            r"|(?:(?:block|inline|flow|flow-root|flex|grid|table|list-item|ruby|inline-block"
            r"|inline-grid|inline-table|table-[a-z-]+|ruby-[a-z-]+)(?:\s+|$)){1,3}",
        ),
        ("visibility", "visible|hidden|collapse"),
        ("content-visibility", "visible|hidden|auto"),
        ("opacity", rf"{_NUMBER}%?|[a-z-]+\(.*\)"),
        ("font-size", rf"{_LENGTH}|(?:xx?-|xxx-)?(?:small|large)|medium|smaller|larger|math"),
        ("overflow(?:-.*)?", r"(?:(?:visible|hidden|clip|scroll|auto|overlay)\s*){1,2}"),
        ("(?:-webkit-)?(?:transform|filter|clip-path)", r"none|[a-z-]+\(.*|[a-z]+-box"),
        ("(?:min-|max-)?(?:width|height|inline-size|block-size)", _SIZE),
        ("left|right|top|bottom|text-indent", rf"(?:{_SIZE})(?:\s.*)?"),
        ("(?:inset|margin|padding).*", rf"(?:{_SIZE})(?:\s+(?:{_SIZE})){{0,3}}"),
        (
            "color|background-color|-webkit-text-fill-color",
            rf"#[0-9a-f]{{3,8}}|[a-z-]+\(.*\)|currentcolor|{'|'.join(COLOUR_NAMES)}",
        ),
    )
]
_FONT_SIZE = re.compile(rf"(?:^|\s)(0|{_NUMBER}(?:[a-z]+|%))(?=[\s/])", re.I)

# States that a page's reader or scripts change.
_STATES = {
    "hover", "focus", "focus-within", "focus-visible", "active", "target", "target-within",
    "checked", "indeterminate", "open", "popover-open", "modal", "fullscreen", "visited",
    "disabled", "enabled", "valid", "invalid", "user-valid", "user-invalid", "placeholder-shown",
    "defined", "playing", "paused", "autofill", "in-range", "out-of-range", "default",
}  # fmt: skip
_NOT_NOW = _STATES - {"checked", "disabled", "enabled"}  # and these three are attributes
_STATE_WORD = re.compile(
    r"(?:^|[-_:])(?:is|cloak|state|open(?:ed)?|clos(?:ed?)|active|expanded|selected|pressed|current"
    r"|checked|visible|show(?:n|ing)?|hid(?:e|den)|in|on|collapsed?|toggled?|load(?:ed|ing)|ready"
    r"|js)(?:$|[-_:])",
    re.I,
)
# The same for classes that hide while a page has them, but for "hidden", which may be for good.
_PASSING = re.compile(
    r"(?:is-|page-|site-)?(?:no-?js|js|(?:pre-?)?load(?:ing|er)?|not-?(?:loaded|ready)|cloak|closed"
    r"|collapsed?|inactive|unresolved|wait(?:ing)?)|(?:ng|v|x)-cloak",
    re.I,
)
# Of libraries that bring text in as a reader scrolls to it.
_ENTERS = re.compile(
    r"wow|elementor-invisible|aos-(?:init|animate)|animated?|animate__.+|scroll-?reveal|reveal(?:-.+)?"
    r"|fade-?(?:in|up|down|left|right)(?:-.+)?|(?:slide|zoom)-?in(?:-.+)?",
    re.I,
)
_ENTERS_BY = re.compile(r"data-(?:aos|sal|animat\w*|scroll|reveal|sr-id|wow-.*)")
# How scripts name an element: `$(".panel")`, `classList.remove("panel")`, `getElementById("a")`.
_STRINGS = re.compile(r"\"(?>(?:[^\"\\\n]|\\.)*)\"?|'(?>(?:[^'\\\n]|\\.)*)'?|`[^`]*+`?")
_NAMED = re.compile(r"[.#]-?[A-Za-z_][\w-]*")
_CALLED = re.compile(
    r"(?:getElementById|(getElementsByClassName|classList\.\w+|(?:add|remove|toggle|has)Class))"
    r"\(\s*[\"'`]([\w -]{1,200})[\"'`]"
)
_WORD = re.compile(r"[\w-]+")
_OPENS = ("aria-controls", "data-target", "data-bs-target", "data-toggle-target", "href")
_HUMP = re.compile(r"(?<=[a-z])(?=[A-Z])")
_NTH = {"nth-child", "nth-last-child", "nth-of-type", "nth-last-of-type"}
_PLACES = {  # which place, counted from which end, among all or its kind
    "first-child": (False, False), "last-child": (True, False),
    "first-of-type": (False, True), "last-of-type": (True, True),
}  # fmt: skip
_KNOWN = {
    *_STATES, *_NTH, *_PLACES, "root", "link", "any-link", "empty", "only-child", "only-of-type",
    "host", "scope", "read-only", "read-write", "required", "optional", "muted", "seeking",
    "lang", "dir", "has", "host-context", "state", "active-view-transition",
    # and the elements they have within elements
    "before", "after", "first-line", "first-letter", "selection", "placeholder", "marker",
    "backdrop", "file-selector-button", "cue", "part", "slotted", "highlight", "target-text",
    "spelling-error", "grammar-error", "details-content", "view-transition",
}  # fmt: skip
# Browsers give these a size and colours of their own, whatever is around them.
_CONTROLS = {"button", "input", "select", "textarea"}
_OF_CONTROLS = {
    "font-size": "13px", "color": "#000", "background-color": "#eee", "text-indent": "0",
}  # fmt: skip


_Weight = tuple[int, int, int]  # a selector's specificity
_Match = tuple[int, _Weight]  # which rule, with which specificity


class _TooMuch(Exception):
    """The stylesheet takes more work than it may."""


class _Unknown(Exception):
    """A selector this doesn't know, though a browser may."""


@dataclass(frozen=True)
class _Rule:
    selector: str
    declarations: dict[str, str]
    always: bool  # False: only on some screens, or without scripts
    layer: tuple[float, ...]
    file_follows: bool = False  # whether a stylesheet in a file comes after it


@dataclass
class _Layers:
    """The cascade layers of a page, in the order they are first named: later ones win, and what is
    in none of them wins over all."""

    order: dict[tuple[str, ...], int] = field(default_factory=dict)
    unnamed: int = 0
    written: int = 0  # characters of nested selectors

    def add(self, within: tuple[str, ...], names: str) -> tuple[str, ...]:
        for name in names.split(","):
            path = within
            if not name.strip():
                self.unnamed += 1
                name = f"({self.unnamed})"
            parts = name.strip().split(".")
            if len(path) + len(parts) > MAX_NESTING:
                raise _TooMuch
            for part in parts:
                path = (*path, part)
                self.order.setdefault(path, len(self.order))
        return path

    def rank(self, path: tuple[str, ...]) -> tuple[float, ...]:
        return (*(self.order[path[: n + 1]] for n in range(len(path))), math.inf)


def _on_screens(query: str) -> bool | None:
    """Whether a media query holds on every screen; None if on no screen."""
    kinds = [kind.strip() for kind in query.split(",")]
    if any(_SCREEN.fullmatch(kind) for kind in kinds) or not query.strip():
        return True
    return None if all(_NOT_A_SCREEN.fullmatch(kind) for kind in kinds) else False


def _in_list(selectors: str) -> list[str]:
    """The selectors of a list, without splitting `:is(.a, .b)`."""
    found, level, at = [], 0, 0
    for m in re.finditer(r"\\.|[(),\[\]]", selectors, re.S):
        if m[0] in ("(", "["):
            level += 1
        elif m[0] in (")", "]"):
            level -= 1
        elif m[0] == "," and level <= 0:
            found.append(selectors[at : m.start()])
            at = m.end()
    return [one.strip() for one in (*found, selectors[at:])]


def _nested(selector: str, around: str) -> str:
    """The selector of a rule inside another rule, written out. "" if that's too long."""
    if len(selector) + len(around) > MAX_SELECTOR // 50:
        return ""
    written, length = [], 0
    for outer in _in_list(around):
        for one in _in_list(selector):
            if "&" not in one:
                one = f"& {one}"
            length += len(one) + one.count("&") * len(outer)
            if length > MAX_SELECTOR:
                return ""
            written.append(one.replace("&", outer))
    return ",".join(written)


def _split(
    css: str,
    layers: _Layers,
    always: bool = True,
    layer: tuple[str, ...] = (),
    around: str = "",
    depth: int = 0,
) -> Iterator[_Rule]:
    """The rules of a stylesheet without comments, and without braces or semicolons in strings; or
    of what is in the braces of the rule with the selector `around`."""

    def own(text: str) -> Iterator[_Rule]:
        if around and (declarations := _declarations(text)):
            yield _Rule(around, declarations, always, layers.rank(layer))

    at = 0
    while (start := css.find("{", at)) >= 0:
        level, end = 1, start + 1
        for m in re.compile(r"[{}]").finditer(css, start + 1):
            level += 1 if m[0] == "{" else -1
            end = m.end()
            if not level:
                break
        else:  # never closed: browsers close it at the end
            end = len(css) + 1
        statements, _, selector = css[at:start].rpartition(";")
        for m in _LAYER.finditer(statements):  # "@layer base, theme;" sets their order
            layers.add(layer, m[1])
        yield from own(statements)
        selector = selector.strip()
        body = css[start + 1 : end - 1]
        at = end
        if depth >= MAX_NESTING:
            continue
        if not selector.startswith("@"):
            inner = _nested(selector, around) if around else selector
            layers.written += len(inner) if around else 0
            if layers.written > MAX_WRITTEN:
                raise _TooMuch
            if inner:
                yield from _split(body, layers, always, layer, inner, depth + 1)
        elif m := _MEDIA.match(selector):
            if (screens := _on_screens(m[1])) is not None:
                yield from _split(body, layers, always and screens, layer, around, depth + 1)
        elif _ALWAYS.fullmatch(selector):
            inside = layers.add(layer, m[1]) if (m := _LAYER.match(selector)) else layer
            yield from _split(body, layers, always, inside, around, depth + 1)
        elif _SOMETIMES.match(selector):
            yield from _split(body, layers, False, layer, around, depth + 1)
    yield from own(css[at:])


def _valid(name: str, value: str) -> bool:
    value = _bare(value).lower()
    if not value:
        return False
    if len(value) > MAX_VALUE:
        return True
    return all(values.fullmatch(value) for names, values in _VALID if names.fullmatch(name))


def _bare(value: str) -> str:
    return value.rpartition("!")[0].strip() if _important(value) else value


def _written_out(name: str, value: str) -> dict[str, str]:
    """A shorthand's own properties, where one of them can be set by itself elsewhere."""
    mark = " !important" if _important(value) else ""
    if name in ("margin", "inset"):
        sides = _bare(value).split()
        if not 1 <= len(sides) <= 4 or "(" in value:
            return {name: value}
        four = (sides * 4)[:4] if len(sides) != 3 else [*sides, sides[1]]
        prefix = "margin-" if name == "margin" else ""
        return {f"{prefix}{side}": f"{v}{mark}" for side, v in zip(_SIDES, four, strict=True)}
    if name == "font":
        size = _FONT_SIZE.search(value[:MAX_VALUE])
        return {"font-size": f"{size[1] if size else 'medium'}{mark}"}
    if name == "overflow":
        axes = _bare(value).split()
        return {"overflow-x": f"{axes[0]}{mark}", "overflow-y": f"{axes[-1]}{mark}"}
    return {name: value}


def _together(values: dict[str, str]) -> dict[str, str]:
    """With four margins or offsets as one again: hides() takes equal ones for a centred box."""
    for name, prefix in (("margin", "margin-"), ("inset", "")):
        sides = [f"{prefix}{side}" for side in _SIDES]
        if all(side in values for side in sides):
            four = " ".join(_bare(values[side]) for side in sides)
            values = {n: v for n, v in values.items() if n not in sides} | {name: four}
    return values


def _declarations(body: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for declaration in body.split(";"):
        if "\\" in declaration:
            declaration = _unescape(declaration)
        name, _, value = declaration.partition(":")
        name, value = name.strip().lower(), value.strip()
        if not value or ";" in value or not (_READ.fullmatch(name) or _MOVES.fullmatch(name)):
            continue
        if not _valid(name, value):
            continue
        for one, its in _written_out(name, value).items():
            if not _important(found.get(one, "")) or _important(its):
                _set(found, one, its)
    return found


def _set(values: dict[str, str], name: str, value: str) -> None:
    """Set a property, last, as hides() reads them in order. A shorthand takes the place of what
    was set before it."""
    values.pop(name, None)
    if name in ("background", "padding", "flex", "mask", "-webkit-mask"):
        for other in [n for n in values if n.startswith(f"{name}-")]:
            if not _important(values[other]) or _important(value):
                del values[other]
    values[name] = value


def _important(value: str) -> bool:
    return "!" in value and value.replace(" ", "").lower().endswith("!important")


def _rules(root: Element) -> list[_Rule]:
    rules: list[_Rule] = []
    layers = _Layers()
    files = {
        el
        for el in root.iter("link")
        if re.search(r"\b(?:stylesheet|preload)\b", el.get("rel") or "", re.I)
        and (el.get("href") or "").strip()
        and ("stylesheet" in el.get("rel").lower() or (el.get("as") or "").lower() == "style")
    }
    last_file = None
    if files:
        for n, el in enumerate(root.iter("style", "link")):
            if el in files:
                last_file = n
    for n, style in enumerate(root.iter("style", "link")):
        if style.tag == "link":
            continue
        screens = _on_screens(style.get("media") or "all")
        if screens is None or (style.get("type") or "text/css").strip().lower() != "text/css":
            continue
        around = {parent.tag for parent in style.iterancestors()}
        if "template" in around:  # for a component, or for nothing yet
            continue
        always = screens and "noscript" not in around
        css = _TOKEN.sub(lambda m: " " if m[1] else m[0].translate(_IN_STRING), style.text or "")
        css = css.replace("<!--", " ").replace("-->", " ")
        for rule in _split(css, layers, always):
            if last_file is not None and n < last_file:
                rule = replace(rule, file_follows=True)
            rules.append(rule)
            if len(rules) == MAX_RULES:
                return rules
    return rules


def _text_lengths(root: Element) -> dict[Element, int]:
    """How much text each element has in it, without scripts and styles."""
    own: dict[Element, int] = defaultdict(int)
    elements = []
    for el in root.iter():
        if isinstance(el.tag, str):
            elements.append(el)
            if el.tag not in ("script", "style", "noscript"):
                own[el] += len((el.text or "").strip())
        parent = el.getparent()
        if parent is not None and el.tail:
            own[parent] += len(el.tail.strip())
    for el in reversed(elements):  # what is inside comes after what it's in
        parent = el.getparent()
        if parent is not None:
            own[parent] += own[el]
    return own


def _opened(root: Element) -> set[str]:
    """The classes and ids that scripts and links on the page name, as `.name` and `#name`."""
    names: set[str] = set()
    for el in root.iter(lxml.etree.Element):
        scripts = [value for name, value in el.attrib.items() if name.startswith("on")]
        for script in scripts:  # onclick="show('panel')"
            for string in _STRINGS.finditer(script):
                names.update(f"#{word}" for word in _WORD.findall(string[0]))
        if el.tag == "script" and "json" not in (el.get("type") or ""):
            scripts.append(el.text or "")
        for script in scripts:
            for string in _STRINGS.finditer(script):
                names.update(_NAMED.findall(string[0]))
            for by_class, called in _CALLED.findall(script):
                names.update(f"{'.' if by_class else '#'}{word}" for word in called.split())
        for name in _OPENS:
            value = el.get(name) or ""
            if name == "aria-controls":
                names.update(f"#{word}" for word in value.split())
            elif value[:1] in ("#", "."):
                names.add(value.strip())
    return names


def _unescape(name: str) -> str:
    def one(m: re.Match) -> str:
        if m[2]:
            return m[2]
        # "display:none\\9" isn't "none": it was for Internet Explorer, and others skip it.
        return chr(n) if 32 < (n := int(m[1], 16)) < 0x110000 and n != 127 else "\ufffd"

    return _ESCAPED.sub(one, name)


def _parts(tree: object) -> tuple[list, object]:
    """The simple selectors of the last compound of a selector (`.b:hover` of `.a > .b:hover`), and
    the combined selector it ends, if any."""
    parts = []
    combined = tree if isinstance(tree, parser.CombinedSelector) else None
    if combined is not None:
        tree = combined.subselector
    while not isinstance(tree, parser.Element):
        parts.append(tree)
        tree = tree.selector
    return [*parts, tree], combined


def _is_state(name: str) -> bool:
    return bool(_STATE_WORD.search(_HUMP.sub("-", name)))


def _known(tree: object) -> bool:
    """Whether browsers know what is in a selector: if not, they skip the whole rule."""
    parts, combined = _parts(tree)
    for part in parts:
        if isinstance(part, parser.Pseudo):
            name = part.ident.lower()
            if name not in _KNOWN and not name.startswith("-webkit-"):
                return False
        elif isinstance(part, parser.Function) and part.name.lower() not in _KNOWN:
            return False
        elif isinstance(part, parser.Negation) and not _known(part.subselector):
            return False
    return combined is None or _known(combined.selector)


def _names(tree: object) -> set[str]:
    """The classes and ids an element needs, or one of which it needs, to be what a selector is
    for: `.b` and `.open` of `.a .b.open`."""
    names: set[str] = set()
    for part in _parts(tree)[0]:
        if isinstance(part, parser.Class):
            names.add(f".{part.class_name}")
        elif isinstance(part, parser.Hash):
            names.add(f"#{part.id}")
        elif isinstance(part, (parser.Matching, parser.SpecificityAdjustment)):
            for one in part.selector_list:
                names |= _names(one)
    return names


def _names_in_text(selector: str) -> set[str]:
    """The same for a selector that can't be parsed, nearly."""
    names: set[str] = set()
    for one in _ARGUMENTS.sub("", selector[:MAX_SELECTOR]).split(","):
        last = _BETWEEN.split(one.strip())[-1]
        names.update(_unescape(name) for name in _NAME.findall(last))
    return names


def _changes(tree: object, negated: bool = False) -> bool:
    """Whether what a selector matches depends on a state the page may change."""
    parts, combined = _parts(tree)
    for part in parts:
        if isinstance(part, parser.Class) and (negated or _PASSING.fullmatch(part.class_name)):
            return True
        if isinstance(part, parser.Pseudo) and part.ident.lower() in _STATES:
            return True
        if isinstance(part, parser.Attrib) and _is_state(part.attrib):
            return True
        if isinstance(part, parser.Negation) and _changes(part.subselector, True):
            return True
        if isinstance(part, (parser.Matching, parser.SpecificityAdjustment)):
            if any(_changes(one, negated) for one in part.selector_list):
                return True
    return combined is not None and _changes(combined.selector, negated)


class _Page:
    """The page's elements, and which of them a selector matches. XPath, which cssselect writes for
    the same, takes minutes for `p ~ p` on a long page, and can't be stopped."""

    def __init__(self, root: Element) -> None:
        self.steps = MAX_STEPS
        self.named: dict[str, list[Element]] = defaultdict(list)
        self.tagged: dict[str, list[Element]] = defaultdict(list)
        self.classes: dict[Element, frozenset[str]] = {}
        self.places: dict[Element, dict[Element, tuple[int, int, int, int]]] = {}
        self.having: dict[str, list[Element]] = defaultdict(list)  # an attribute
        self.split: dict[object, tuple[list, object]] = {}  # _parts() of each selector
        # For a selector: whether it matches an element or one around it (or one before it).
        self.reached: dict[tuple[object, str], dict[Element, bool]] = {}
        # Without a doctype (lxml then gives this one), classes and ids are the same in any case.
        page = root.getroottree().docinfo
        self.quirks = not page.doctype or "HTML 4.0 Transitional" in (page.public_id or "")
        self.all = [el for el in root.iter(lxml.etree.Element) if isinstance(el.tag, str)]
        for el in self.all:
            self.classes[el] = frozenset(self.fold(el.get("class") or "").split())
            self.tagged[el.tag].append(el)
            for name in self.classes[el]:
                self.named[f".{name}"].append(el)
            if el.get("id"):
                self.named[f"#{self.fold(el.get('id'))}"].append(el)
            for name in el.keys():
                self.having[name].append(el)

    def fold(self, name: str) -> str:
        return name.lower() if self.quirks else name

    def parts(self, tree: object) -> tuple[list, object]:
        found = self.split.get(tree)
        if found is None:
            found = self.split[tree] = _parts(tree)
        return found

    def step(self, count: int = 1) -> None:
        self.steps -= count
        if self.steps < 0:
            raise _TooMuch

    def parse(self, selector: str) -> list[tuple[tuple[int, int, int], object]] | None:
        """A rule's selectors, each with its specificity; None if they can't be parsed."""
        self.step(len(selector) // 4 + 1)
        if _SIMPLE.fullmatch(selector):
            name, every = selector[1:], parser.Element()
            if selector[0] == "#":
                return [((1, 0, 0), parser.Hash(every, name))]
            return [((0, 1, 0), parser.Class(every, name))]
        if len(selector) > MAX_SELECTOR:
            return None
        try:
            parsed = parse_selectors(selector)
            for one in parsed:
                inner = getattr(one.pseudo_element, "name", one.pseudo_element)
                if inner and inner.lower() not in _KNOWN and not inner.startswith("-webkit-"):
                    return None
                if not _known(one.parsed_tree):
                    return None
            return [(o.specificity(), o.parsed_tree) for o in parsed if not o.pseudo_element]
        except (SelectorError, ValueError, RecursionError):
            return None

    def select(self, tree: object) -> list[Element]:
        """The elements a selector matches now."""
        candidates = self.all
        asked = [(part, self.with_part(part)) for part in self.parts(tree)[0]]
        # Attributes only when nothing else narrows it down: a selector with something unknown in it
        # is given up at the first element that shows it, so it matters which are tried.
        for with_attributes in (False, True):
            if with_attributes and candidates is not self.all:
                break
            for part, some in asked:
                if some is None or isinstance(part, parser.Attrib) != with_attributes:
                    continue
                if len(some) < len(candidates):
                    candidates = some
        # Most rules of a large stylesheet are for something that isn't on this page.
        around = self.parts(tree)[1]
        while candidates and around is not None:
            self.step()
            parts, further = self.parts(around.selector)
            if any(self.with_part(part) == [] for part in parts):
                return []
            around = further
        self.reached.clear()
        try:
            return [el for el in candidates if self.matches(tree, el)]
        except (_Unknown, RecursionError):
            return []

    def with_part(self, part: object) -> list[Element] | None:
        """The elements with the class, id, tag or attribute that a simple selector asks for; None
        if it asks for something else."""
        if isinstance(part, parser.Class):
            return self.named.get(self.fold(f".{part.class_name}"), [])
        if isinstance(part, parser.Hash):
            return self.named.get(self.fold(f"#{part.id}"), [])
        if isinstance(part, parser.Element) and part.element:
            return self.tagged.get(part.element.lower(), [])
        if isinstance(part, parser.Attrib):
            return self.having.get(part.attrib.lower(), [])
        return None

    def could_match(self, tree: object, el: Element, by_script: bool) -> bool:
        """Whether a selector matches an element in some state of the page. `by_script`: with any
        class or attribute given to what is around it, not only those named like a state."""
        try:
            return self.matches(tree, el, "any" if by_script else "states")
        except (_Unknown, RecursionError):
            return True

    def could_be(self, name: str, loosely: str) -> bool:
        """Whether a script may give an element a class it doesn't have."""
        return f".{self.fold(name)}" not in self.named and (loosely == "any" or _is_state(name))

    def matches(self, tree: object, el: Element, loosely: str = "") -> bool:
        self.step()
        parts, combined = self.parts(tree)
        if loosely:
            named = [p for p in parts if isinstance(p, (parser.Class, parser.Hash))]
            if named and not any(self.has(p, el) for p in named):
                if not all(
                    isinstance(p, parser.Class) and self.could_be(p.class_name, loosely)
                    for p in named
                ):
                    return False
            parts = [
                p
                for p in parts
                if p not in named
                and not _changes_alone(p)
                and not (loosely == "any" and isinstance(p, parser.Attrib))
            ]
        if not all(self.has(part, el, loosely) for part in parts):
            return False
        if combined is None:
            return True
        around = combined.selector
        if combined.combinator == ">":
            parent = el.getparent()
            return parent is not None and self.matches(around, parent, loosely)
        if combined.combinator == "+":
            before = next(el.itersiblings(lxml.etree.Element, preceding=True), None)
            return before is not None and self.matches(around, before, loosely)
        if loosely:
            return any(self.matches(around, o, loosely) for o in _others(el, combined.combinator))
        return self.reaches(around, el, combined.combinator)

    def reaches(self, tree: object, el: Element, combinator: str) -> bool:
        """Whether a selector matches an element around this one, or before it for "~". Remembers
        the answer for those it passes: the links of a long page share most of what is around
        them."""
        known = self.reached.setdefault((tree, combinator), {})
        passed, found = [], False
        for other in _others(el, combinator):
            if other in known:
                found = known[other]
                break
            passed.append(other)
            if self.matches(tree, other):
                found = True
                break
        known.update(dict.fromkeys(passed, found))
        return found

    def has(self, part: object, el: Element, loosely: str = "") -> bool:
        """Whether an element is what one simple selector says."""
        if isinstance(part, parser.Element):
            return not part.element or part.element.lower() == el.tag
        if isinstance(part, parser.Class):
            return self.fold(part.class_name) in self.classes[el]
        if isinstance(part, parser.Hash):
            return self.fold(part.id) == self.fold(el.get("id") or "")
        if isinstance(part, parser.Attrib):
            return _has_attribute(part, el)
        if isinstance(part, parser.Negation):
            return not self.matches(part.subselector, el)
        if isinstance(part, (parser.Matching, parser.SpecificityAdjustment)):
            return any(self.matches(one, el, loosely) for one in part.selector_list)
        if isinstance(part, parser.Pseudo):
            name = part.ident.lower()
            if name in _NOT_NOW:
                return False
            if name in ("checked", "disabled"):
                return el.get(name) is not None or (name == "checked" and "selected" in el.attrib)
            if name == "enabled":
                return el.tag in ("input", "button", "select", "textarea") and not el.get(name)
            if name == "root":
                return el.getparent() is None
            if name in ("link", "any-link"):
                return el.tag in ("a", "area") and el.get("href") is not None
            if name == "empty":
                return len(el) == 0 and not el.text
            if name in _PLACES:
                return self.place(el, *_PLACES[name]) == 1
            if name in ("only-child", "only-of-type"):
                kind = name == "only-of-type"
                return self.place(el, False, kind) == self.place(el, True, kind) == 1
        if isinstance(part, parser.Function) and (name := part.name.lower()) in _NTH:
            try:
                a, b = parser.parse_series(part.arguments)
            except ValueError as e:
                raise _Unknown from e
            place = self.place(el, "last" in name, "type" in name) - b
            return place == 0 if a == 0 else place % a == 0 and place // a >= 0
        raise _Unknown

    def place(self, el: Element, from_the_end: bool, of_its_kind: bool) -> int:
        parent = el.getparent()
        if parent is None:
            return 1
        if parent not in self.places:
            children = [child for child in parent if isinstance(child.tag, str)]
            self.step(len(children))
            totals: dict[str, int] = defaultdict(int)
            forward = []
            for n, child in enumerate(children, 1):
                totals[child.tag] += 1
                forward.append((child, n, totals[child.tag]))
            self.places[parent] = {
                child: (n, kind, len(children) + 1 - n, totals[child.tag] + 1 - kind)
                for child, n, kind in forward
            }
        return self.places[parent][el][2 * from_the_end + of_its_kind]


def _others(el: Element, combinator: str) -> Iterator[Element]:
    if combinator == "~":
        return el.itersiblings(lxml.etree.Element, preceding=True)
    return el.iterancestors()


def _changes_alone(part: object) -> bool:
    if isinstance(part, parser.Negation):
        return _changes(part.subselector, True)
    if isinstance(part, parser.Pseudo):
        return part.ident.lower() in _STATES
    return isinstance(part, parser.Attrib) and bool(_is_state(part.attrib))


def _has_attribute(part: parser.Attrib, el: Element) -> bool:
    if part.namespace:
        raise _Unknown
    value = el.get(part.attrib.lower())
    if value is None or part.operator == "exists":
        return value is not None
    wanted = part.value.value or ""
    match part.operator:
        case "=":
            return value == wanted
        case "~=":
            return wanted in value.split()
        case "|=":
            return value == wanted or value.startswith(f"{wanted}-")
        case "^=":
            return bool(wanted) and value.startswith(wanted)
        case "$=":
            return bool(wanted) and value.endswith(wanted)
        case "*=":
            return bool(wanted) and wanted in value
    raise _Unknown


def hidden_by_stylesheet(root: Element, hides: Hides) -> tuple[set[Element], set[Element]]:
    """The elements hidden by the page's own rules, and those of which only the text directly in
    them is, as something inside them shows. `root` is the page's outermost element."""
    try:
        rules = _rules(root)
        if not rules:
            return set(), set()
        return _Sheet(root, rules, hides).hidden()
    except _TooMuch:
        return set(), set()


class _Sheet:
    """The page's rules, applied to it."""

    def __init__(self, root: Element, rules: list[_Rule], hides: Hides) -> None:
        self.root, self.rules, self.hides = root, rules, hides
        self.page = _Page(root)
        self.parsed = [self.page.parse(rule.selector) for rule in rules]
        self.colours = True
        self.files = any("stylesheet" in (el.get("rel") or "").lower() for el in root.iter("link"))
        self.alike: dict[tuple[Element, str], int] = {}
        self.opened: set[str] | None = None
        self.lengths = _text_lengths(root)
        # For each element: the rules that match it, how specifically, and whether that may change.
        self.matched: dict[Element, list[tuple[int, _Weight, bool]]]
        self.matched = defaultdict(list)
        self.cascades: dict[tuple, dict[str, str]] = {}
        self.verdicts: dict[tuple, bool] = {}

        plain = [any(not _COLOURS.fullmatch(n) for n in rule.declarations) for rule in rules]
        self.match(order for order, rule in enumerate(rules) if rule.always and plain[order])
        self.page.steps = MAX_STEPS
        try:
            self.match(o for o, rule in enumerate(rules) if rule.always and not plain[o])
        except _TooMuch:  # so which text has the colour of its background isn't known
            self.colours = False
        self.page.steps = MAX_STEPS

        # Properties of the page's own that have one value: another may hold in another state.
        set_to: dict[str, set[str]] = defaultdict(set)
        for rule in rules:
            for name, value in rule.declarations.items():
                if name.startswith("--"):
                    set_to[name].add(value)
        self.fixed = {name for name, values in set_to.items() if len(values) == 1}

        # The rules for other states and screens, by the names or the tag of what they are for.
        self.for_name: dict[str, dict[int, _Weight]] = defaultdict(dict)
        self.for_tag: dict[str, list[tuple[int, _Weight, object]]] = defaultdict(list)
        for order, trees in enumerate(self.parsed):
            if trees is None:
                for name in _names_in_text(rules[order].selector):
                    self.for_name[self.page.fold(name)][order] = (99, 0, 0)  # it can't be told
            for weight, tree in trees or ():
                names = _names(tree)
                for name in names:
                    known = self.for_name[self.page.fold(name)]
                    known[order] = max(weight, known.get(order, weight))
                if not names:
                    tag = (_parts(tree)[0][-1].element or "*").lower()
                    self.for_tag[tag].append((order, weight, tree))

    def match(self, orders: Iterator[int]) -> None:
        for order in orders:
            for weight, tree in self.parsed[order] or ():
                if elements := self.page.select(tree):
                    entry = (order, weight, _changes(tree))
                    for el in elements:
                        self.matched[el].append(entry)

    def values(
        self,
        el: Element,
        lasting: bool = False,
        also: _Match | None = None,
    ) -> dict[str, str]:
        """What holds for an element, by the rules and its own style. `lasting`: without what holds
        only in a state it may leave, or until a file is read. `also`: with one more rule."""
        entries = tuple(e for e in self.matched.get(el, ()) if not (lasting and e[2]))
        if also:
            entries = (*entries, (*also, False))
        key = (entries, el.get("style"), lasting)
        if key not in self.cascades:
            ranked = []
            for order, weight, _ in entries:
                rule = self.rules[order]
                self.page.step(3 * len(rule.declarations))
                for name, value in rule.declarations.items():
                    important = _important(value)
                    if lasting and rule.file_follows and name in _LATER and not important:
                        continue
                    layer = tuple(-n for n in rule.layer) if important else rule.layer
                    ranked.append(((important, False, layer, weight, order), name, value))
            for name, value in _declarations(_COMMENT.sub("", el.get("style") or "")).items():
                ranked.append(((_important(value), True), name, value))
            found: dict[str, str] = {}
            for _, name, value in sorted(ranked, key=lambda one: one[0]):
                if self.colours or not _COLOURS.fullmatch(name):
                    _set(found, name, value)
            self.cascades[key] = found
        return self.cascades[key]

    def in_a_line(self, el: Element, values: dict[str, str]) -> bool:
        if el.tag not in _INLINE or _bare(values.get("display", "inline")) != "inline":
            return False
        if _bare(values.get("position", "")) in ("absolute", "fixed"):
            return False
        if _bare(values.get("float", "none")) != "none":
            return False
        parent = el.getparent()
        display = self.values(parent).get("display", "") if parent is not None else ""
        return not re.search("flex|grid|box", display)

    def hides_text(self, values: dict[str, str], tag: str) -> bool:
        key = (tag, *values.items())
        if key not in self.verdicts:
            if any(_MOVES.fullmatch(name) and value != "none" for name, value in values.items()):
                values = {name: value for name, value in values.items() if name not in _MOVED}
            style = ";".join(f"{name}:{value}" for name, value in _together(values).items())
            self.page.step(20 + len(style) // 20)
            try:
                self.verdicts[key] = self.hides(style, tag)
            except (ArithmeticError, ValueError):  # what can't be checked isn't passed on
                self.verdicts[key] = True
        return self.verdicts[key]

    def with_variables(self, el: Element, values: dict[str, str]) -> dict[str, str]:
        """With the `--name`s that values refer to, from the elements around this one."""
        wanted = {name for value in values.values() for name in _VARIABLE.findall(value)}
        wanted = (wanted & self.fixed) - values.keys()
        if not wanted:
            return values
        values = dict(values)
        for parent in el.iterancestors():
            self.page.step()
            for name in wanted & self.values(parent).keys():
                values.setdefault(name, self.values(parent)[name])
        return values

    def final(
        self,
        el: Element,
        lasting: bool = False,
        also: _Match | None = None,
    ) -> dict[str, str]:
        """The same, with variables, and without what does nothing to this element or passes."""
        values = self.with_variables(el, self.values(el, lasting, also))
        if self.in_a_line(el, values):
            values = {name: v for name, v in values.items() if name not in _FOR_BOXES}
        if any(map(_ENTERS.fullmatch, self.page.classes[el])) or any(
            map(_ENTERS_BY.fullmatch, el.keys())
        ):
            values = {name: v for name, v in values.items() if name not in _MOVED}
        return values

    def in_other_states(self, el: Element) -> Iterator[tuple[_Match, object]]:
        """The rules that don't match an element now but may in another state, by its names, or
        with the selector that has to be tried."""
        here = {order for order, _, _ in self.matched.get(el, ())}
        names = [f".{name}" for name in self.page.classes[el]]
        names += [self.page.fold(f"#{el.get('id')}")] if el.get("id") else []
        found: dict[int, _Weight] = {}
        for name in names:
            for order, weight in self.for_name.get(name, {}).items():
                self.page.step()
                if order not in here:
                    found[order] = max(weight, found.get(order, weight))
        for also in found.items():
            yield also, None
        for order, weight, tree in (*self.for_tag.get(el.tag, ()), *self.for_tag.get("*", ())):
            self.page.step()
            if order not in here:
                yield (order, weight), tree

    def is_opened(self, el: Element) -> bool:
        """Whether a script or link names an element, or it's one of several side by side."""
        if self.opened is None:
            self.opened = _opened(self.root)
            if self.page.quirks:
                self.opened = {name.lower() for name in self.opened}
        classes = {
            name
            for name in self.page.classes[el]
            if any(order in self.for_name.get(f".{name}", ()) for order, _, _ in self.matched[el])
        }
        if any(f".{name}" in self.opened for name in classes):
            return True
        if el.get("id") and self.page.fold(f"#{el.get('id')}") in self.opened:
            return True
        parent = el.getparent()
        if parent is None or not classes or not self.lengths[el]:
            return False
        for name in classes:
            key = (parent, name)
            if key not in self.alike:
                self.page.step(len(parent))
                self.alike[key] = sum(
                    name in self.page.classes.get(child, ()) and self.lengths[child] > 0
                    for child in parent
                )
            if self.alike[key] > 1:
                return True
        return False

    def can_show(self, el: Element) -> bool:
        if any(changes or self.rules[order].file_follows for order, _, changes in self.matched[el]):
            if not self.hides_text(self.final(el, lasting=True), el.tag):
                return True
        if self.is_opened(el):
            return True
        # What a class hides is shown by a class of its own; what its tag hides, by one around it.
        by_name = any(
            order in self.for_name.get(self.page.fold(name), ())
            for order, _, _ in self.matched[el]
            if self.hides_text(self.rules[order].declarations, el.tag)
            for name in (*(f".{c}" for c in self.page.classes[el]), f"#{el.get('id')}")
        )
        for also, tree in self.in_other_states(el):
            self.page.step(10)
            if not self.hides_text(self.final(el, also=also), el.tag):
                if tree is None or self.page.could_match(tree, el, not by_name):
                    return True
        return False

    def shown_inside(self, el: Element, values: dict[str, str]) -> set[Element]:
        """The elements inside a hidden one that set back what hides it, such as the columns of a
        row with `font-size:0`."""
        rest = {name: value for name, value in values.items() if name not in _INHERITED}
        if self.hides_text(rest, el.tag):  # by something they can't set back
            return set()

        def sets_back(declarations: dict[str, str]) -> bool:
            back = {
                name: value
                for name, value in declarations.items()
                if name in _SETS_BACK and not _AS_AROUND_IT.fullmatch(value)
            }
            return bool(back) and not self.hides_text(values | back, el.tag)

        shown = set()
        for inner in el.iterdescendants(lxml.etree.Element):
            self.page.step()
            own = self.values(inner) if inner in self.matched or inner.get("style") else {}
            if inner.tag in _CONTROLS:
                own = _OF_CONTROLS | own
            if (
                sets_back(own)
                or (self.files and (self.page.classes[inner] or inner.get("id")))  # they may
                or any(
                    sets_back(self.values(inner, also=also))
                    and (tree is None or self.page.could_match(tree, inner, False))
                    for also, tree in self.in_other_states(inner)
                )
            ):
                shown.add(inner)
        return shown

    def hidden(self) -> tuple[set[Element], set[Element]]:
        whole: set[Element] = set()
        emptied: set[Element] = set()
        most = self.lengths[self.root] * 0.8
        for el in list(self.matched):
            if el.tag in ("html", "body", "head") or el.getparent() is None:
                continue
            values = self.final(el)
            if not self.hides_text(values, el.tag) or self.can_show(el):
                continue
            if self.lengths[el] > most:
                continue
            if shown := self.shown_inside(el, values):
                around = {parent for one in shown for parent in one.iterancestors()}
                left = [el]
                while left:
                    one = left.pop()
                    emptied.add(one)
                    for child in one.iterchildren(lxml.etree.Element):
                        if child in around and child not in shown:
                            left.append(child)
                        elif child not in shown:
                            whole.add(child)
            else:
                whole.add(el)
        # The same for a page that is covered in parts.
        outermost = [el for el in whole if not any(a in whole for a in el.iterancestors())]
        if outermost and sum(self.lengths[el] for el in outermost) > most:
            return set(), set()
        return whole, emptied
