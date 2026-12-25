"""Which elements a page's own <style> elements hide.

sanitize.py finds text hidden by an element's `style` attribute. This finds text hidden by a class,
an id or any other selector: it matches the page's rules to its elements, works out which of them
wins, as browsers do, and gives the result to the same checks.

Being hidden by a rule often isn't being out of a reader's sight for good, so text is kept where
- another rule would show the element in another state or on another screen: tabs, menus and
  accordions (`.panel.open`, `:hover`, `:checked`), `@media`, `<noscript>`;
- it fades or slides in: scripts start that, and Siftdog may be reading the page without them;
- it is most of the page's text: a page that stays covered until its scripts have run.

Limits: stylesheets in files of their own aren't fetched, and whoever writes a page can add a rule
that seems to show the text.
"""

import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import lxml.etree
import lxml.html
from cssselect import SelectorError
from cssselect import parse as parse_selectors
from lxml.cssselect import CSSSelector

Hides = Callable[[str, str], bool]  # sanitize.hides

MAX_RULES = 50_000  # large sites have some ten thousand
MAX_NESTING = 20
_COMMENT = re.compile(r"/\*.*?(?:\*/|\Z)", re.S)
_STRING = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'", re.S)
_IN_STRING = str.maketrans("", "", "{};")
_SIMPLE = re.compile(r"[.#][A-Za-z_][\w-]*")
_NAME = re.compile(r"[.#][A-Za-z_][\w-]*")
_ARGUMENTS = re.compile(r"\([^()]*\)|\[[^\]]*\]")
_LAST = re.compile(r"[^\s>+~]+$")
_ALWAYS = re.compile(
    r"@media\s+(?:only\s+)?(?:all|screen)|@layer\b.*|@supports\s*(?!not\b).*", re.S
)
_SOMETIMES = re.compile(r"@(?:media|supports|container|scope)\b(?!\s+print)", re.S)
_READ = re.compile(  # the properties sanitize.hides looks at
    r"display|visibility|content-visibility|opacity|zoom|scale|translate|position|clip"
    r"|(?:-webkit-)?(?:clip-path|filter|mask|mask-image|transform|text-fill-color|background-clip)"
    r"|font|font-size|text-indent|color|background(?:-color|-image|-clip)?"
    r"|(?:min-|max-)?(?:width|height|inline-size|block-size)|overflow(?:-\w+)?|flex(?:-\w+)?"
    r"|left|right|top|bottom|inset(?:-[\w-]+)?|margin(?:-[\w-]+)?|padding(?:-[\w-]+)?|--[\w-]+"
)
_MOVES = re.compile(r"(?:-webkit-)?(?:transition|animation)(?:-name|-property)?")
_MOVED = ("opacity", "transform", "-webkit-transform", "scale", "translate", "filter", "clip-path")


@dataclass(frozen=True)
class _Rule:
    selector: str
    declarations: dict[str, str]
    always: bool  # False: only on some screens, or without scripts


def _split(css: str, always: bool = True, depth: int = 0) -> Iterator[_Rule]:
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
        selector = css[at:start].rpartition(";")[2].strip()
        body = css[start + 1 : end - 1]
        at = end
        if selector.startswith("@"):
            if depth < MAX_NESTING:
                if _ALWAYS.fullmatch(selector):
                    yield from _split(body, always, depth + 1)
                elif _SOMETIMES.match(selector):
                    yield from _split(body, False, depth + 1)
            continue
        own, _, nested = body.partition("{")
        if nested:  # rules inside a rule: what they set may show the element in some state
            own = own.rpartition(";")[0]
            inner: dict[str, str] = {}
            for part in re.split(r"[{}]", nested):
                inner |= _declarations(part)
            if inner:
                yield _Rule(selector, inner, False)
        if declarations := _declarations(own):
            yield _Rule(selector, declarations, always)


def _declarations(body: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for declaration in body.split(";"):
        name, _, value = declaration.partition(":")
        name, value = name.strip().lower(), value.strip()
        if value and (_READ.fullmatch(name) or _MOVES.fullmatch(name)):
            if not (_important(found.get(name, "")) and not _important(value)):
                found[name] = value
    return found


def _important(value: str) -> bool:
    return "!" in value and value.replace(" ", "").lower().endswith("!important")


def _rules(root: lxml.html.HtmlElement) -> list[_Rule]:
    rules: list[_Rule] = []
    for style in root.iter("style"):
        media = (style.get("media") or "all").strip().lower()
        if media == "print":
            continue
        always = media in ("all", "screen") and not any(
            parent.tag == "noscript" for parent in style.iterancestors()
        )
        css = _STRING.sub(lambda m: m[0].translate(_IN_STRING), _COMMENT.sub(" ", style.text or ""))
        for rule in _split(css, always):
            rules.append(rule)
            if len(rules) == MAX_RULES:
                return rules
    return rules


def _text_length(el: lxml.html.HtmlElement) -> int:
    return sum(
        len(text.strip())
        for text in el.xpath(
            ".//text()[not(parent::script or parent::style or parent::noscript)]",
            smart_strings=False,
        )
    )


class _Page:
    def __init__(self, root: lxml.html.HtmlElement) -> None:
        self.root = root
        self.named: dict[str, list[lxml.html.HtmlElement]] = defaultdict(list)
        for el in root.iter(lxml.etree.Element):
            for name in set((el.get("class") or "").split()):
                self.named[f".{name}"].append(el)
            if el.get("id"):
                self.named[f"#{el.get('id')}"].append(el)

    def select(self, selector: str) -> Iterator[tuple[tuple[int, int, int], list]]:
        """The elements each of a rule's selectors matches now, with its specificity."""
        if _SIMPLE.fullmatch(selector):
            weight = (1, 0, 0) if selector[0] == "#" else (0, 1, 0)
            yield weight, self.named.get(selector, [])
            return
        try:
            parsed = parse_selectors(selector)
        except SelectorError:  # a browser may know it; it isn't applied
            return
        for one in parsed:
            if one.pseudo_element:
                continue
            text = one.canonical()
            # Most rules of a large stylesheet are for other pages: a name this one doesn't have.
            if any(name not in self.named for name in _NAME.findall(_ARGUMENTS.sub("", text))):
                continue
            try:
                yield one.specificity(), CSSSelector(text)(self.root)
            except (SelectorError, lxml.etree.LxmlError):
                continue


def _last_names(selector: str) -> set[str]:
    """The classes and ids of the elements a selector is for: `.b` and `.open` of `.a .b.open`."""
    names: set[str] = set()
    plain = _ARGUMENTS.sub("", selector)
    for one in plain.split(","):
        if last := _LAST.search(one.strip()):
            names.update(_NAME.findall(last[0]))
    return names


def hidden_by_stylesheet(root: lxml.html.HtmlElement, hides: Hides) -> set[lxml.html.HtmlElement]:
    """The elements hidden by the page's own rules; `root` is its outermost element."""
    rules = _rules(root)
    if not rules:
        return set()
    page = _Page(root)
    won: dict[lxml.html.HtmlElement, dict[str, tuple[tuple, str]]] = defaultdict(dict)
    matched: dict[lxml.html.HtmlElement, set[int]] = defaultdict(set)
    for order, rule in enumerate(rules):
        if not rule.always:
            continue
        for weight, elements in page.select(rule.selector):
            for el in elements:
                matched[el].add(order)
                for name, value in rule.declarations.items():
                    rank = (_important(value), weight, order)
                    if name not in won[el] or won[el][name][0] <= rank:
                        won[el][name] = (rank, value)

    def hidden(values: dict[str, str], tag: str) -> bool:
        if any(_MOVES.fullmatch(name) and value != "none" for name, value in values.items()):
            values = {name: value for name, value in values.items() if name not in _MOVED}
        try:
            return hides(";".join(f"{name}:{value}" for name, value in values.items()), tag)
        except (ArithmeticError, ValueError):  # what can't be checked isn't passed on
            return True

    found: dict[lxml.html.HtmlElement, dict[str, str]] = {}
    for el, properties in won.items():
        if el.tag in ("html", "body", "head") or el.getparent() is None:
            continue
        own = _declarations(_COMMENT.sub("", el.get("style") or ""))
        values = {name: value for name, (_, value) in properties.items()}
        for name, value in own.items():
            if _important(value) or not _important(values.get(name, "")):
                values.pop(name, None)  # last, as hides() reads them in order
                values[name] = value
        if hidden(values, el.tag):
            found[el] = values
    if not found:
        return set()

    # Rules that would apply in another state, by the names of what they are for.
    others: dict[str, list[int]] = defaultdict(list)
    for order, rule in enumerate(rules):
        for name in _last_names(rule.selector):
            others[name].append(order)

    def can_show(el: lxml.html.HtmlElement, values: dict[str, str]) -> bool:
        names = [f".{name}" for name in (el.get("class") or "").split()]
        names += [f"#{el.get('id')}"] if el.get("id") else []
        for order in {order for name in names for order in others.get(name, ())} - matched[el]:
            if not hidden(values | rules[order].declarations, el.tag):
                return True
        return False

    # Pages repeat themselves: rows of a list have the same classes, and the same answer.
    answers: dict[tuple, bool] = {}
    shown = []
    for el, values in found.items():
        alike = (el.tag, el.get("class"), el.get("id"), *values.items(), *sorted(matched[el]))
        if alike not in answers:
            answers[alike] = can_show(el, values)
        if answers[alike]:
            shown.append(el)
    for el in shown:
        del found[el]
    if not found:
        return set()
    most = _text_length(root) * 0.8
    return {el for el in found if _text_length(el) <= most}
