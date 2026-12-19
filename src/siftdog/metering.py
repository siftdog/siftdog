"""An optional hook that admits each request and counts what it used.

The server has no meter unless one is passed to `create_app(meter=...)`. It's for running Siftdog
where the limits live outside the process: rate limits shared by several replicas, or usage that
has to be paid for. Per-key rules are checked first, so a refused request never reaches it."""

import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Protocol

import anyio

from .models import ApiRequest
from .policy import Policy

log = logging.getLogger(__name__)


class Reservation(Protocol):
    async def settle(self, used: int) -> None:
        """Called once when the request ends, however it ends. `used` is what it delivered, in the
        units it was reserved in: 0 when it failed."""


class Meter(Protocol):
    async def reserve(
        self, policy: Policy, endpoint: str, req: ApiRequest, most: int
    ) -> Reservation:
        """Admit one request, or refuse it by raising `operations.OperationError`. `most` is the
        most it can deliver: 1 for a search, else pages (extract, crawl) or URLs (map)."""


@asynccontextmanager
async def metered(
    meter: Meter | None, policy: Policy, endpoint: str, req: ApiRequest, most: int
) -> AsyncIterator[Callable[[int], None]]:
    """Reserve, run the body, settle. The body calls the yielded function with what it delivered
    as soon as it knows, so that a failure after that point still counts."""
    if meter is None:
        yield lambda used: None
        return
    reservation = await meter.reserve(policy, endpoint, req, most)
    delivered = 0

    def count(used: int) -> None:
        nonlocal delivered
        delivered = used

    try:
        yield count
    finally:
        # Shielded, or a client that hangs up would leave the reservation open. A meter that
        # fails here doesn't take away results the caller already has.
        with anyio.CancelScope(shield=True):
            try:
                await reservation.settle(delivered)
            except Exception:
                log.exception("could not settle a %s request", endpoint)
