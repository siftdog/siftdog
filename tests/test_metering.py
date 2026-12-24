"""The optional meter: what it's asked, what it's told, and that its refusals reach the caller."""

import httpx
import pytest
from conftest import FakeProvider, mock_transport, records
from fastapi.testclient import TestClient

from siftdog.answer import AnswerError
from siftdog.app import create_app
from siftdog.audit import AuditLog
from siftdog.config import Settings
from siftdog.fetch import Fetcher
from siftdog.operations import OperationError
from siftdog.policy import PolicySet
from siftdog.providers import ProviderError
from siftdog.search import SearchService


class FakeMeter:
    def __init__(self, refuse: bool = False, broken: bool = False):
        self.refuse, self.broken = refuse, broken
        self.calls: list[tuple] = []

    async def reserve(self, policy, endpoint, req, most):
        if self.refuse:
            raise OperationError(432, "out of credit")
        self.calls.append((policy.name, endpoint, most))
        return self

    async def settle(self, used):
        self.calls.append(("settled", used))
        if self.broken:
            raise RuntimeError("database is down")


@pytest.fixture
def serve(hits, tmp_path):
    def _serve(meter, provider=None, policy="", answerer=None):
        settings = Settings(allow_private_networks=True, _env_file=None)
        fetcher = Fetcher(httpx.AsyncClient(transport=mock_transport()), settings)
        audit = AuditLog(str(tmp_path / "audit.jsonl"))
        service = SearchService(provider or FakeProvider(hits), fetcher, answerer, audit)
        policies = PolicySet.load([], policy=policy)
        return TestClient(create_app(settings, service, policies, meter=meter))

    return _serve


def test_each_endpoint_reserves_its_most_and_settles_what_it_delivered(serve):
    meter = FakeMeter()
    site = "https://docs.example.com/"
    with serve(meter) as api:
        assert api.post("/search", json={"query": "q"}).status_code == 200
        urls = [site, "https://docs.example.com/missing"]
        assert len(api.post("/extract", json={"urls": urls}).json()["results"]) == 1
        crawled = api.post("/crawl", json={"url": site, "limit": 7}).json()["results"]
        mapped = api.post("/map", json={"url": site, "limit": 7}).json()["results"]
    assert meter.calls == [
        *[("anonymous", "search", 1), ("settled", 1)],
        *[("anonymous", "extract", 2), ("settled", 1)],
        *[("anonymous", "crawl", 7), ("settled", len(crawled))],
        *[("anonymous", "map", 7), ("settled", len(mapped))],
    ]


def test_a_refusal_reaches_the_caller_and_the_audit_log(serve, tmp_path):
    with serve(FakeMeter(refuse=True)) as api:
        resp = api.post("/search", json={"query": "q"})
    assert (resp.status_code, resp.json()) == (432, {"detail": {"error": "out of credit"}})
    assert records(tmp_path / "audit.jsonl")[0]["outcome"] == "refused"


def test_a_failed_search_settles_at_zero(serve):
    class Down(FakeProvider):
        async def search(self, query, **kwargs):
            raise ProviderError("Mojeek request failed")

    meter = FakeMeter()
    with serve(meter, Down([])) as api:
        assert api.post("/search", json={"query": "q"}).status_code == 502
    assert meter.calls[-1] == ("settled", 0)


@pytest.mark.parametrize("answers", [True, False])
def test_a_search_whose_answer_fails_settles_at_zero(serve, answers):
    class Answerer:
        async def generate(self, query, results, depth):
            if not answers:
                raise AnswerError("Anthropic API error 529")
            return "an answer"

    meter = FakeMeter()
    with serve(meter, answerer=Answerer()) as api:
        resp = api.post("/search", json={"query": "q", "include_answer": True})
    assert resp.status_code == (200 if answers else 502)
    assert meter.calls[-1] == ("settled", 1 if answers else 0)


def test_a_request_the_rules_refuse_never_reaches_the_meter(serve):
    meter = FakeMeter()
    with serve(meter, policy='[default]\nendpoints = ["search"]') as api:
        assert api.post("/extract", json={"urls": "https://a.example/"}).status_code == 403
    assert meter.calls == []


def test_a_meter_that_cannot_settle_does_not_take_the_results_away(serve, caplog):
    with serve(FakeMeter(broken=True)) as api:
        assert api.post("/search", json={"query": "q"}).json()["results"]
    assert "could not settle a search request" in caplog.text
