"""Which elements a page's own <style> elements hide.

sanitize.py finds text hidden by an element's `style` attribute. This finds text hidden by a class,
an id or any other selector: it matches the page's rules to its elements, works out which of them
wins, as browsers do, and gives the result to the same checks.

Being hidden by a rule often isn't being out of a reader's sight for good, so text is kept where
- another rule would show the element in another state or on another screen: tabs, menus and
  accordions (`.panel.open`, `:hover`, `:checked`), `@media`, `<noscript>`;
- the rule hides it only in a state it may leave: `:not(.active)`, `[x-cloak]`;
- it fades or slides in: scripts start that, and Siftdog may be reading the page without them;
- it is most of the page's text: a page that stays covered until its scripts have run.

Limits: stylesheets in files of their own aren't fetched, a stylesheet that takes too much work to
apply isn't applied, and whoever writes a page can add a rule that seems to show the text.
"""

import math
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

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
_STRING = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'", re.S)
_IN_STRING = str.maketrans("", "", "{};")
_SIMPLE = re.compile(r"[.#][A-Za-z_][\w-]*")
_NAME = re.compile(r"[.#]-?(?:[A-Za-z_]|\\[^\n])(?:[\w-]|\\[^\n])*")
_ESCAPED = re.compile(r"\\(?:([0-9a-fA-F]{1,6})\s?|(.))")
_ARGUMENTS = re.compile(r"\([^()]*\)|(?<!\\)\[[^\[\]]*\]")
_BETWEEN = re.compile(r"[\s>+~]+")
_ALWAYS = re.compile(
    r"@media\s+(?:only\s+)?(?:all|screen)|@layer\b.*"
    # What a browser has to lack, or be of one make for, may not hold.
    r"|@supports\b(?!.*\bnot\b)(?!.*-(?:ms|moz|webkit|o)-).*",
    re.S | re.I,
)
_SOMETIMES = re.compile(r"@(?:media|supports|container|scope)\b(?!\s+print)", re.S | re.I)
_LAYER = re.compile(r"@layer\b([^;{]*)", re.I)
_READ = re.compile(  # the properties sanitize.hides looks at
    r"display|visibility|content-visibility|opacity|zoom|scale|translate|position|clip|float"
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
_COLOURS = re.compile(r"color|background(?:-color|-image|-clip)?|-webkit-text-fill-color")
# What an element takes from the one around it, and can set back for itself.
_INHERITED = {"visibility", "font", "font-size", "color", "-webkit-text-fill-color", "text-indent"}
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
_LENGTH = rf"[+-]?0*\.?0+|{_NUMBER}(?:[a-z]+|%)|[a-z-]+\(.*\)"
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
    r"|checked|visible|shown?|hid(?:e|den)|in|on|collapsed?|toggled?|load(?:ed|ing)|ready|js)"
    r"(?:$|[-_:])",
    re.I,
)
_NTH = {"nth-child", "nth-last-child", "nth-of-type", "nth-last-of-type"}
_PLACES = {  # which place, counted from which end, among all or its kind
    "first-child": (False, False), "last-child": (True, False),
    "first-of-type": (False, True), "last-of-type": (True, True),
}  # fmt: skip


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


@dataclass
class _Layers:
    """The cascade layers of a page, in the order they are first named: later ones win, and what is
    in none of them wins over all."""

    order: dict[tuple[str, ...], int] = field(default_factory=dict)
    unnamed: int = 0

    def add(self, within: tuple[str, ...], names: str) -> tuple[str, ...]:
        for name in names.split(","):
            path = within
            if not name.strip():
                self.unnamed += 1
                name = f"({self.unnamed})"
            for part in name.strip().split("."):
                path = (*path, part)
                self.order.setdefault(path, len(self.order))
        return path

    def rank(self, path: tuple[str, ...]) -> tuple[float, ...]:
        return (*(self.order[path[: n + 1]] for n in range(len(path))), math.inf)


def _split(
    css: str, layers: _Layers, always: bool = True, layer: tuple[str, ...] = (), depth: int = 0
) -> Iterator[_Rule]:
    """The rules of a stylesheet without comments, and without braces or semicolons in strings."""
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
        selector = selector.strip()
        body = css[start + 1 : end - 1]
        at = end
        if selector.startswith("@"):
            if depth < MAX_NESTING:
                inside = layers.add(layer, m[1]) if (m := _LAYER.match(selector)) else layer
                if _ALWAYS.fullmatch(selector):
                    yield from _split(body, layers, always, inside, depth + 1)
                elif _SOMETIMES.match(selector):
                    yield from _split(body, layers, False, inside, depth + 1)
            continue
        own, _, nested = body.partition("{")
        rank = layers.rank(layer)
        if nested:  # rules inside a rule: what they set may show the element in some state
            own = own.rpartition(";")[0]
            inner: dict[str, str] = {}
            for part in re.split(r"[{}]", nested):
                inner |= _declarations(part)
            if inner:
                yield _Rule(selector, inner, False, rank)
        if declarations := _declarations(own):
            yield _Rule(selector, declarations, always, rank)


def _valid(name: str, value: str) -> bool:
    if len(value) > MAX_VALUE:
        return True
    value = _bare(value).lower()
    return all(values.fullmatch(value) for names, values in _VALID if names.fullmatch(name))


def _bare(value: str) -> str:
    return value.rpartition("!")[0].strip() if _important(value) else value


def _written_out(name: str, value: str) -> dict[str, str]:
    """A shorthand's own properties, where one of them can be set by itself elsewhere."""
    mark = " !important" if _important(value) else ""
    if name in ("margin", "inset"):
        sides = _bare(value).split()
        if len(sides) > 4 or "(" in value:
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
        name, _, value = declaration.partition(":")
        name, value = name.strip().lower(), value.strip()
        if not value or not (_READ.fullmatch(name) or _MOVES.fullmatch(name)):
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
    for style in root.iter("style"):
        media = (style.get("media") or "all").strip().lower()
        if media == "print" or (style.get("type") or "text/css").strip().lower() != "text/css":
            continue
        around = {parent.tag for parent in style.iterancestors()}
        if "template" in around:  # for a component, or for nothing yet
            continue
        always = media in ("all", "screen") and "noscript" not in around
        css = _COMMENT.sub(" ", style.text or "").replace("<!--", " ").replace("-->", " ")
        css = _STRING.sub(lambda m: m[0].translate(_IN_STRING), css)
        for rule in _split(css, layers, always):
            rules.append(rule)
            if len(rules) == MAX_RULES:
                return rules
    return rules


def _text_length(el: Element) -> int:
    return sum(
        len(text.strip())
        for text in el.xpath(
            ".//text()[not(parent::script or parent::style or parent::noscript)]",
            smart_strings=False,
        )
    )


def _unescape(name: str) -> str:
    def one(m: re.Match) -> str:
        if m[2]:
            return m[2]
        return chr(n) if (n := int(m[1], 16)) < 0x110000 else ""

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
        if isinstance(part, parser.Class) and negated:
            return True
        if isinstance(part, parser.Pseudo) and part.ident.lower() in _STATES:
            return True
        if isinstance(part, parser.Attrib) and _STATE_WORD.search(part.attrib):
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
        self.all = [el for el in root.iter(lxml.etree.Element) if isinstance(el.tag, str)]
        for el in self.all:
            self.classes[el] = frozenset((el.get("class") or "").split())
            self.tagged[el.tag].append(el)
            for name in self.classes[el]:
                self.named[f".{name}"].append(el)
            if el.get("id"):
                self.named[f"#{el.get('id')}"].append(el)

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
            return [
                (one.specificity(), one.parsed_tree)
                for one in parse_selectors(selector)
                if not one.pseudo_element
            ]
        except (SelectorError, ValueError, RecursionError):
            return None

    def select(self, tree: object) -> list[Element]:
        """The elements a selector matches now."""
        candidates = self.all
        for part in _parts(tree)[0]:
            if isinstance(part, parser.Class):
                some = self.named.get(f".{part.class_name}", [])
            elif isinstance(part, parser.Hash):
                some = self.named.get(f"#{part.id}", [])
            elif isinstance(part, parser.Element) and part.element:
                some = self.tagged.get(part.element.lower(), [])
            else:
                continue
            if len(some) < len(candidates):
                candidates = some
        try:
            return [el for el in candidates if self.matches(tree, el)]
        except (_Unknown, RecursionError):
            return []

    def could_match(self, tree: object, el: Element) -> bool:
        """Whether a selector matches an element in some state of the page."""
        try:
            return self.matches(tree, el, loosely=True)
        except (_Unknown, RecursionError):
            return True

    def matches(self, tree: object, el: Element, loosely: bool = False) -> bool:
        self.step()
        parts, combined = _parts(tree)
        if loosely:
            named = [p for p in parts if isinstance(p, (parser.Class, parser.Hash))]
            if named and not any(self.has(p, el) for p in named):
                # `.open div`: a script may give that class to what is around the text.
                if any(
                    isinstance(p, parser.Hash)
                    or not _STATE_WORD.search(p.class_name)
                    or f".{p.class_name}" in self.named
                    for p in named
                ):
                    return False
            parts = [p for p in parts if p not in named and not _changes_alone(p)]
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
        if combined.combinator == "~":
            others = el.itersiblings(lxml.etree.Element, preceding=True)
        else:
            others = el.iterancestors()
        return any(self.matches(around, other, loosely) for other in others)

    def has(self, part: object, el: Element, loosely: bool = False) -> bool:
        """Whether an element is what one simple selector says."""
        if isinstance(part, parser.Element):
            return not part.element or part.element.lower() == el.tag
        if isinstance(part, parser.Class):
            return part.class_name in self.classes[el]
        if isinstance(part, parser.Hash):
            return part.id == el.get("id")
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


def _changes_alone(part: object) -> bool:
    if isinstance(part, parser.Negation):
        return _changes(part.subselector, True)
    if isinstance(part, parser.Pseudo):
        return part.ident.lower() in _STATES
    return isinstance(part, parser.Attrib) and bool(_STATE_WORD.search(part.attrib))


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
    rules = _rules(root)
    if not rules:
        return set(), set()
    try:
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
        # For each element: the rules that match it, how specifically, and whether that may change.
        self.matched: dict[Element, list[tuple[int, tuple[int, int, int], bool]]]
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

        # The rules for other states and screens, by the names or the tag of what they are for.
        self.for_name: dict[str, set[int]] = defaultdict(set)
        self.for_tag: dict[str, list[tuple[int, object]]] = defaultdict(list)
        for order, trees in enumerate(self.parsed):
            if trees is None:
                for name in _names_in_text(rules[order].selector):
                    self.for_name[name].add(order)
            for _, tree in trees or ():
                names = _names(tree)
                for name in names:
                    self.for_name[name].add(order)
                if not names:
                    self.for_tag[(_parts(tree)[0][-1].element or "*").lower()].append((order, tree))

    def match(self, orders: Iterator[int]) -> None:
        for order in orders:
            for weight, tree in self.parsed[order] or ():
                if elements := self.page.select(tree):
                    entry = (order, weight, _changes(tree))
                    for el in elements:
                        self.matched[el].append(entry)

    def values(self, el: Element, lasting: bool = False) -> dict[str, str]:
        """What holds for an element, by the rules and its own style. `lasting`: without the rules
        that match it only in a state it may leave."""
        entries = tuple(e for e in self.matched.get(el, ()) if not (lasting and e[2]))
        key = (entries, el.get("style"))
        if key not in self.cascades:
            ranked = []
            for order, weight, _ in entries:
                rule = self.rules[order]
                self.page.step(3 * len(rule.declarations))
                for name, value in rule.declarations.items():
                    important = _important(value)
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

    def shows_with(self, order: int, values: dict[str, str], tag: str) -> bool:
        self.page.step(10)
        changed = dict(values)
        for name, value in self.rules[order].declarations.items():
            _set(changed, name, value)
        return not self.hides_text(changed, tag)

    def can_show(self, el: Element, values: dict[str, str]) -> bool:
        if any(changes for _, _, changes in self.matched[el]):
            if not self.hides_text(self.values(el, lasting=True), el.tag):
                return True
        here = {order for order, _, _ in self.matched[el]}
        names = [f".{name}" for name in self.page.classes[el]]
        names += [f"#{el.get('id')}"] if el.get("id") else []
        for order in {order for name in names for order in self.for_name.get(name, ())} - here:
            self.page.step()
            if self.shows_with(order, values, el.tag):
                return True
        for order, tree in (*self.for_tag.get(el.tag, ()), *self.for_tag.get("*", ())):
            self.page.step()
            if order not in here and self.shows_with(order, values, el.tag):
                if self.page.could_match(tree, el):
                    return True
        return False

    def shown_inside(self, el: Element, values: dict[str, str]) -> set[Element]:
        """The elements inside a hidden one that set back what hides it, such as the columns of a
        row with `font-size:0`."""
        rest = {name: value for name, value in values.items() if name not in _INHERITED}
        if self.hides_text(rest, el.tag):  # by something they can't set back
            return set()
        shown = set()
        for inner in el.iterdescendants(lxml.etree.Element):
            self.page.step()
            if inner not in self.matched and not inner.get("style"):
                continue
            back = {
                name: value
                for name, value in self.values(inner).items()
                if name in _SETS_BACK and not _AS_AROUND_IT.fullmatch(value)
            }
            if back and not self.hides_text(values | back, el.tag):
                shown.add(inner)
        return shown

    def hidden(self) -> tuple[set[Element], set[Element]]:
        whole: set[Element] = set()
        emptied: set[Element] = set()
        most = None
        for el in list(self.matched):
            if el.tag in ("html", "body", "head") or el.getparent() is None:
                continue
            values = self.values(el)
            if self.in_a_line(el, values):
                values = {name: v for name, v in values.items() if name not in _FOR_BOXES}
            if not self.hides_text(values, el.tag) or self.can_show(el, values):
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
                continue
            if most is None:
                most = _text_length(self.root) * 0.8
            if _text_length(el) <= most:
                whole.add(el)
        return whole, emptied
