"""Pages with a huge number of elements side by side, which took a minute or more to read."""

import time

import pytest

from siftdog.extract import extract
from siftdog.fetch import Page
from siftdog.siblings import GROUP, MOST, group_siblings


def read(html: str):
    return extract(Page(url="https://x.example/", html=html, content_type="text/html"))


@pytest.mark.parametrize(
    "element",
    [
        "<footer>x</footer>",
        '<footer><a href="/x">x</a></footer>',
        '<div class="footer">x</div>',
        "<code>x</code>",
        "<ul><li>x</li></ul>",
    ],
)
def test_a_page_of_one_element_repeated_is_read_in_seconds(element):
    html = f"<html><body><p>The first paragraph.</p>{element * 30_000}</body></html>"
    start = time.process_time()
    read(html)
    # One to three seconds when this was written; all but the lists took 7 to 21 before.
    assert time.process_time() - start < 6


def test_a_long_page_keeps_all_its_text_in_order():
    said = [f"This is sentence number {i} of a long book, and it goes on." for i in range(MOST + 9)]
    doc = read(f"<html><body>{''.join(f'<p>{s}</p>' for s in said)}</body></html>")
    assert [line for line in doc.content.splitlines() if line] == said


def test_children_are_grouped_with_the_text_between_them():
    html = f"<html><body>start {'<b>x</b> y ' * (MOST + 1)}</body></html>"
    grouped = group_siblings(html)
    assert grouped.count("<div>") == MOST // GROUP + 1
    assert grouped.replace("<div>", "").replace("</div>", "") == html


@pytest.mark.parametrize(
    "html",
    [
        f"<html><body>{'<p>x</p>' * MOST}</body></html>",  # not more than MOST
        f"<html><body><table>{'<tr><td>x</td></tr>' * (MOST + 1)}</table></body></html>",
        f"<html><body><ul>{'<li>x</li>' * (MOST + 1)}</ul></body></html>",
        f"<html><body><p>{'<b>x</b> y ' * (MOST + 1)}</p></body></html>",
    ],
)
def test_other_pages_are_left_as_they_are(html):
    assert group_siblings(html) == html
