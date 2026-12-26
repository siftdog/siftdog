"""An archived copy of a page that is gone, from the Internet Archive's Wayback Machine.

Off unless ARCHIVE_FALLBACK is set, for two reasons. The copy is old: its text may no longer be
true, so a result read from one says so (`archived_at`) and names the copy (`archived_from`). And
asking for one tells a third party, the Internet Archive, which page was asked for.

Only /extract uses it, and only for a page its site says is gone (404 or 410): a page that is
refused, slow or broken is still there, and what it says now may differ from any copy.

Both requests go through Fetcher like any page, with the key's domain policy: a key limited to
some domains gets copies only if archive.org is one of them.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import quote

from .fetch import Fetcher, FetchError, Page

AVAILABLE = "https://archive.org/wayback/available?url="
# `id_` asks for the page as it was saved, without the archive's own header and rewritten links.
SNAPSHOT = "https://web.archive.org/web/{timestamp}id_/{url}"
_GONE = re.compile(r"HTTP (404|410)")
_COPY = re.compile(r"https?://web\.archive\.org/web/[0-9a-z_*]+/(.+)", re.I | re.S)
_TIMESTAMP = re.compile(r"(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)", re.ASCII)


@dataclass
class Copy:
    page: Page  # under the address asked for, so that its links are the page's own
    address: str  # of the copy
    saved: str  # when, as in 2024-03-05T12:00:00Z


def _allow_copies(allow: Callable[[str], bool] | None) -> Callable[[str], bool] | None:
    """`allow` for the archive's addresses: a copy can redirect to a copy of another page, which
    the key must be allowed too."""
    if allow is None:
        return None

    def allowed(hop: str) -> bool:
        copy = _COPY.fullmatch(hop)
        if copy is None:
            return allow(hop)
        of = copy[1] if "://" in copy[1][:8] else f"http://{copy[1]}"
        return allow(hop) and allow(of)

    return allowed


def is_gone(error: FetchError) -> bool:
    return _GONE.fullmatch(str(error)) is not None


async def archived_copy(
    fetcher: Fetcher, url: str, allow: Callable[[str], bool] | None = None, agent: str = ""
) -> Copy | None:
    """The latest copy of the page at `url` that was saved whole, if there is one."""
    try:
        answer = await fetcher.fetch(AVAILABLE + quote(url, safe=""), allow=allow, agent=agent)
        closest = json.loads(answer.html)["archived_snapshots"]["closest"]
        when = _TIMESTAMP.fullmatch(closest["timestamp"])
        if not when or closest.get("available") is not True or closest.get("status") != "200":
            return None
        # The address is made here, not taken from the answer.
        address = SNAPSHOT.format(timestamp=when[0], url=url)
        page = await fetcher.fetch(address, allow=_allow_copies(allow), agent=agent)
    except (FetchError, ValueError, KeyError, TypeError, RecursionError):
        return None
    page.url, page.set_cookies = url, []
    year, month, day, hour, minute, second = when.groups()
    return Copy(page, address, f"{year}-{month}-{day}T{hour}:{minute}:{second}Z")
