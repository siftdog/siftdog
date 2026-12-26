"""A site's bot check isn't the page: it counts as a refusal."""

import httpx
import pytest
from conftest import PAGES
from fastapi.testclient import TestClient

from siftdog.app import create_app
from siftdog.botcheck import BOT_CHECK, is_bot_check
from siftdog.config import Settings
from siftdog.fetch import Fetcher, Page
from siftdog.providers import Hit
from siftdog.search import SearchService

URL = "https://shop.example.com/item"
CLOUDFLARE = """<!DOCTYPE html><html lang="en-US"><head><title>Just a moment...</title>
    <meta http-equiv="refresh" content="390"></head><body>
    <noscript><div class="h2">Enable JavaScript and cookies to continue</div></noscript>
    <script>(function(){window._cf_chl_opt={cvId:'3',cZone:'shop.example.com'};}());</script>
    </body></html>"""
DATADOME = """<html><head><title>shop.example.com</title></head><body style="margin:0">
    <script data-cfasync="false">var dd={'rt':'c','cid':'x','host':'geo.captcha-delivery.com'}
    </script><script src="https://ct.captcha-delivery.com/c.js"></script></body></html>"""
PERIMETERX = """<html><head><title>Access to this page has been denied</title></head><body>
    <div id="px-captcha"></div><p>Press & Hold to confirm you are a human (and not a bot).</p>
    </body></html>"""
PUZZLE = """<html><head><title>Security Check</title></head><body><form>
    <p>Please complete the security check to access the site.</p>
    <div class="g-recaptcha" data-sitekey="x"></div></form></body></html>"""


def page(html: str, content_type: str = "text/html") -> Page:
    return Page(url=URL, html=html, content_type=content_type)


@pytest.mark.parametrize(
    ("html", "text"),
    [
        (CLOUDFLARE, "Enable JavaScript and cookies to continue"),
        (CLOUDFLARE, ""),
        (DATADOME, ""),
        (PERIMETERX, "Press & Hold to confirm you are a human (and not a bot)."),
        (PUZZLE, "Please complete the security check to access the site."),
    ],
)
def test_bot_checks_are_recognized(html, text):
    assert is_bot_check(page(html), text)


ARTICLE = "Cloudflare shows a page titled Just a moment... while it checks a browser. " * 20


@pytest.mark.parametrize(
    ("html", "text"),
    [
        # A page about bot checks, with one's title and markup, has a page's worth of text.
        (CLOUDFLARE.replace("</body>", f"<p>{ARTICLE}</p></body>"), ARTICLE),
        # A sign-in form with a puzzle, and a short page that names a check.
        ('<title>Sign in</title><form><div class="g-recaptcha"></div></form>', "Sign in"),
        ("<title>Opening hours</title><p>Closed on Mondays.</p>", "Closed on Mondays."),
        ("<title>Access denied</title><p>You need to sign in.</p>", "You need to sign in."),
        (PAGES["https://app.example.com/"], "Loading..."),
        ("<title>Empty</title><body></body>", ""),
    ],
)
def test_other_pages_are_not_bot_checks(html, text):
    assert not is_bot_check(page(html), text)


def test_only_html_is_a_bot_check():
    assert not is_bot_check(page(CLOUDFLARE, "text/plain"), "")


def client(pages: dict[str, str], hits: list[Hit] | None = None) -> TestClient:
    def handler(request):
        return httpx.Response(200, html=pages[str(request.url)])

    settings = Settings(allow_private_networks=True, _env_file=None)
    fetcher = Fetcher(httpx.AsyncClient(transport=httpx.MockTransport(handler)), settings)

    class Provider:
        async def search(self, query, **options):
            return hits or []

    return TestClient(create_app(settings, SearchService(Provider(), fetcher, None)))


@pytest.mark.parametrize("html", [CLOUDFLARE, DATADOME, PERIMETERX])
def test_extract_reports_a_bot_check_as_a_refusal(html):
    install = "https://docs.example.com/install"
    with client({URL: html, install: PAGES[install]}) as api:
        body = api.post("/extract", json={"urls": [URL, install]}).json()
    assert body["failed_results"] == [{"url": URL, "error": BOT_CHECK}]
    assert [r["url"] for r in body["results"]] == [install]


def test_crawl_reports_a_bot_check_at_its_start():
    with client({URL: CLOUDFLARE}) as api:
        body = api.post("/crawl", json={"url": URL}).json()
    assert body["results"] == []
    assert BOT_CHECK in body["failed_results"][0]["error"]


def test_a_search_result_keeps_its_snippet_when_its_page_is_a_bot_check():
    hit = Hit("Item", URL, "A blue kettle, 1.7 litres.")
    with client({URL: PERIMETERX}, [hit]) as api:
        body = api.post(
            "/search",
            json={"query": "kettle", "search_depth": "advanced", "include_raw_content": True},
        ).json()
    assert body["results"][0]["content"] == "A blue kettle, 1.7 litres."
    assert body["results"][0]["raw_content"] is None
