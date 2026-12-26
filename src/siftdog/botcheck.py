"""Pages that are a site's bot check, not the page asked for.

Many sites answer a client they take for a bot with a page that asks it to prove otherwise,
often with status 200. Its few words ("Just a moment...") aren't the page's, so the page counts
as refused: the agent is told why it got nothing, and never gets the check's text as if it were
the page's. A page with a real amount of text is never one, whatever its HTML has in it.
"""

import re

from .fetch import Page

BOT_CHECK = "refused by the site: it answered with a bot check, not the page"
# A check has a line or two of text. Pages that only mention one have more.
MOST_TEXT = 600
LOOKED_AT = 200_000  # characters of HTML

_TITLE = re.compile(r"<title[^>]*>\s*([^<]{0,200})", re.I)
_TITLES = re.compile(
    r"just a moment\.\.\.|attention required! \| cloudflare|access denied|"
    r"pardon our interruption|robot or human\?|are you a robot\?|human verification|"
    r"security check(?:point)?|verif(?:y|ying) (?:that )?you are (?:a )?human|"
    r"access to this page has been denied|bot verification|please wait\.\.\.|ddos-guard",
    re.I,
)
# What the checks' own HTML has, by who makes them.
_MARKS = re.compile(
    r"_cf_chl_opt|cf-chl-|challenges\.cloudflare\.com/turnstile|cf-error-details|"  # Cloudflare
    r"captcha-delivery\.com|"  # DataDome
    r"px-captcha|_pxAppId|"  # HUMAN (PerimeterX)
    r"_Incapsula_Resource|Incapsula incident ID|"  # Imperva
    r"errors\.edgesuite\.net|sec-if-cpt-container|/_sec/cp_challenge|"  # Akamai
    r"awsWafCookieDomainList|AwsWafIntegration|"  # AWS WAF
    r"/\.well-known/sgcaptcha|"  # SiteGround
    r"unusual traffic from your computer network|"
    r"enable JavaScript and cookies to continue|"
    r"checking (?:if the site connection is secure|your browser before accessing)",
    re.I,
)
# Puzzles that sign-in and contact forms have too: a check only under a check's title.
_PUZZLES = re.compile(r"g-recaptcha|h-captcha|hcaptcha\.com/1/api\.js|geetest", re.I)
_HTML_TYPES = ("text/html", "application/xhtml+xml", "")


def is_bot_check(page: Page, text: str) -> bool:
    """Whether a page, read as `text`, is a bot check: HTML with little text and a check's own
    markup, and either a check's title or no text at all."""
    if page.content_type not in _HTML_TYPES or len(text) > MOST_TEXT:
        return False
    html = page.html[:LOOKED_AT]
    title = _TITLE.search(html)
    titled = bool(title and _TITLES.search(title[1]))
    if _MARKS.search(html):
        return titled or not text.strip()
    return titled and _PUZZLES.search(html) is not None
