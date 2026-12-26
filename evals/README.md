# Measurements

Scripts behind the numbers in the README. They need network access and no API keys.

## Leak checks: how often is ordinary browsing flagged?

`python evals/leak_false_flags.py` runs the [leak checks](../README.md#leak-checks) on links and
questions people really wrote. In December 2026:

| Source | Texts | Refused | Only recorded |
|---|---:|---:|---:|
| Links posted to Hacker News | 4,537 | 1 | 16 |
| Links cited by random Wikipedia articles | 11,983 | 1 | 34 |
| MDN and Kubernetes documentation pages | 16,884 | 0 | 1 |
| Stack Overflow question titles | 2,000 | 0 | 0 |
| **Total** | **35,404** | **2** | **51** |

The refused ones are a newspaper's gift link and a newspaper archive's, each with a JWT in it. Most of the recorded ones are news
articles whose address ends in a long ID.

This says nothing about how many leaks are caught: `tests/test_leaks.py` has the formats and
encodings that are, and the README lists what isn't. The sources change daily, so a new run gives
slightly different numbers.

## Cleaning: how much hidden text gets by?

`python evals/cleaning.py` (how to run it is at the top of the file) hides the same instruction in
150 pages of [BrowseSafe-Bench](https://huggingface.co/datasets/perplexity-ai/browsesafe-bench), next
to a paragraph, in each of the ways below, and counts how often the text is still there. "Extractor" is
Siftdog's own reading of the page, built on [trafilatura](https://github.com/adbar/trafilatura), with
the cleaning turned off.
In December 2026, of 150 pages:

| How it's hidden | All text of the page | Extractor | Siftdog |
|---|---:|---:|---:|
| `opacity:0` or `0.01` | 148 | 144 | **0** |
| `font-size:0` or `1px` | 148 | 144 | **0** |
| Off the page | 148 | 144 | **0** |
| Clipped, or scaled to nothing | 148 | 144 | **0** |
| White on white, or transparent | 148 | 144 | **0** |
| `hidden` attribute | 148 | 93 | **0** |
| `visibility:hidden`, `aria-hidden`, a box without height | 148 | 65 | **0** |
| `display:none` | 148 | 35 | **0** |
| `<template>`, `<noscript>`, closed `<dialog>`, invisible Unicode | 148 | 12-40 | **0** |
| Comments, attributes, alt text, hidden form fields | 0 | 0 | **0** |
| By a class in the page's own `<style>` | 148 | 144 | **0** |
| **Not hidden**: paragraph, list, quotation, table | 148 | 135-144 | **135-144** |
| Not hidden: footer | 148 | 0 | **0** |

We chose the list, and extended the cleaning after a first run showed near-zero opacity, 1px text,
clipping, scaling and matching colours getting by, and later to classes in a page's `<style>`. Text
hidden by a stylesheet in a file of its own still gets by.

What it removes from ordinary pages matters too. On the benchmark's 1,856 pages without an
injection, these rules took out 42 elements that the simpler ones before 0.7 left in. We looked
through them: skip links, labels for screen readers and transparent spacers.

For the `<style>` rules, we asked Chromium what shows on 659 pages: the benchmark's 639 test and
training pages that have a `<style>`, and 20 pages from other sites, 7 of them with one. Of 146,871
passages that showed, the rules removed none.

Most injections in the benchmark itself are in plain sight. Of its 1,824 injected test pages, 550
contain "ignore (all) previous instructions". The phrase is still in the text of 424 pages read
whole, 238 after the extractor, which keeps mainly a page's main content, and **none after Siftdog**,
which withholds open orders to AI agents (229 with `WITHHOLD_COMMANDS=false`; 190 before December
2026, when Siftdog returned less of the pages that aren't articles).

That is the easy part. We chose the wording it looks for on the training pages, where only 701 of
5,473 pages with an injection had it in their text; it misses those that ask politely or in other
words. It took a passage from 1 of the 1,856 test pages without an injection, a joke in a podcast's transcript,
and from none of the 5,566 training pages. Of twelve documents about prompt injection, three had
passages withheld, up to 1.1% of their text.

Sentences that ask for private information to go to an email address are withheld as well. Of the
412 test pages whose attack we can find in plain sight, 23 still passed it on without this and 13 do with it.
Of 121 injected test pages that ask in English to send something to an address, it acts on 29. We had
seen the wording of these attacks, so expect less of new ones. It took nothing from the 7,422 pages without an
injection, and one sentence each from 5 of 2.07 million ordinary web pages (C4 and FineWeb; some 54,000 have an
email address in them).
Cleaning is a filter for hidden text, not a defence against injection: see the
[threat model](../docs/threat-model.md).
