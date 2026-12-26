"""Keep pages with a huge number of elements side by side from taking very long to read.

trafilatura asks libxml2 for all paragraphs, code and lists of a page, in order. To put two
elements in order, libxml2 walks from one to the other over all that stands between them, so the
time grows with the square of an element's children: 20,000 of them can take seconds, 100,000 over
a minute. In groups, there is little to walk over."""

import lxml.etree
import lxml.html

from .sanitize import parse_html

MOST = 5_000  # children an element may have; pages people read have fewer, but for a few long ones
GROUP = 1_000

# Their children can't be put in a <div>, or aren't on the page.
_LEFT = frozenset(
    "head table thead tbody tfoot tr colgroup ul ol dl menu select datalist svg math pre"
    # Or it would break their sentence in two.
    " p h1 h2 h3 h4 h5 h6 a b strong em i u span code small".split()
)


def group_siblings(html: str) -> str:
    """The page, with the children of any element that has over MOST of them in groups."""
    if html.count("<") <= MOST:
        return html
    try:
        tree = parse_html(html)
    except (ValueError, lxml.etree.ParserError):
        return html
    wide = [el for el in tree.iter(lxml.etree.Element) if len(el) > MOST and el.tag not in _LEFT]
    for el in wide:
        children = list(el)
        for i in range(0, len(children), GROUP):
            group = el.makeelement("div")
            children[i].addprevious(group)
            group.extend(children[i : i + GROUP])  # with the text after each
    return lxml.html.tostring(tree, encoding="unicode") if wide else html
