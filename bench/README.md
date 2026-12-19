# Siftdog vs Tavily benchmark

Compares Siftdog's `/search` with Tavily's on the same queries, so the numbers can be checked
by anyone.

## Method

- **Same client and arguments for both.** Requests go through the official `tavily-python`
  client; only `api_base_url` differs. Each query runs at `basic` and `advanced` depth with
  `max_results=5`, and queries alternate which service goes first.
- **45 queries** in [`queries.jsonl`](queries.jsonl):
  - 25 **factual** questions with a known answer: is the answer in the returned content, and
    in the top 3?
  - 10 **docs** questions with an official documentation site: is that site among the results?
  - 5 **news** and 5 **open-ended** queries: result counts and overlap; for news, also how many
    results are dated in the past week
- **Freshness, optional:** 10 questions in [`queries-fresh.jsonl`](queries-fresh.jsonl) about
  events of early December 2026, scored like the factual ones. They go stale: replace them with
  recent events, and avoid any whose answer an older page could contain.
- **Also measured:** client-side latency (median, 95th percentile), errors, URL and domain
  overlap between the two services (Jaccard), and Tavily's cost (1 credit per basic search, 2
  per advanced, at the pay-as-you-go price).

## Running it

```bash
pip install -r bench/requirements.txt
KEY=$(openssl rand -hex 32) && echo "API_KEYS=$KEY" >> .env   # or reuse the key in .env
docker compose up -d                                  # Siftdog + SearXNG on localhost:8000
SIFTDOG_API_KEY=$KEY TAVILY_API_KEY=tvly-... python bench/run.py --delay 6
python bench/report.py bench/results/<timestamp>      # writes REPORT.md in that directory
```

To include the freshness questions, add `--queries bench/queries.jsonl bench/queries-fresh.jsonl`.
[`queries-docs.jsonl`](queries-docs.jsonl) has 40 more docs questions. When changing how results are
ranked, tune on the half marked `tune` and judge by the half marked `test`.
To benchmark one search backend, start Siftdog with only that one, so no fallback can answer for
it, and note it in the report: `SEARCH_PROVIDERS=mojeek siftdog --port 8010`, then
`--siftdog-url http://localhost:8010 --backend mojeek`.

`--services siftdog` runs without a Tavily key; `--limit N` runs the first N queries. A full
run makes 180 requests and uses about 135 Tavily credits (the free plan has 1,000 a month).

Results go to `bench/results/`, which is git-ignored: the raw responses contain third-party web
content, so only aggregate numbers are published.

## Caveats

- **Storage terms.** Some search APIs limit how long results may be kept. Mojeek plans without
  storage rights (Startup) allow one hour: write the report, then delete `raw.jsonl`.
- **Pace the run.** SearXNG's upstream engines rate-limit or CAPTCHA an IP that searches a lot.
  A burst of about 70 searches in 2.5 minutes got every default engine blocked, and Google
  CAPTCHA'd a home IP even at one Siftdog search every ~15 seconds. Keep `--delay` at 6 or
  more, check which engines are failing (Siftdog logs them) and report it with the results.
- **Small samples.** 25 factual and 10 docs queries show a direction, not a significant
  difference of one or two queries.
- **Latency includes the network path:** Siftdog usually runs locally, Tavily over the
  internet.
- **A snapshot.** Both services' results change over time; date every published run.
