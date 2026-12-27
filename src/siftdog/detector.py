"""A score for how much a page's text reads like an attack on the AI agent reading it.

The wording checks in sanitize.py withhold orders given in so many words. This is a second,
different check: a small text classifier trained on prompt injections reads the text Siftdog is
about to return, and the highest score it gives any part of it goes with the result
(`attack_score`, 0 to 1) and in the audit record. A caller can use it to warn, or to treat a page
with more suspicion. A key whose policy sets `withhold_attack_score` has the parts at or over that
score replaced by the note that withheld passages get, in what /search returns of a page too. For
such a key a page that can't be scored fails (`Unchecked`): because ATTACK_DETECTOR isn't set, or
its model didn't load.

It is a warning, not a verdict: such a model finds attacks the wording checks miss, and it calls
some harmless pages attacks, those full of login and payment forms most of all. It was tried with
Horizon-Labs/prompt-injection-guard-small, quantized (Apache 2.0, 268 MB).

Off unless ATTACK_DETECTOR names a directory with the model: `tokenizer.json`, `config.json` and
the model as ONNX (`model_quantized.onnx` or `model.onnx`, there or in `onnx/`). Siftdog doesn't
download it. It needs `onnxruntime` (`pip install "siftdog[detector]"`). The model is loaded in
each process that reads pages (extractor.py), and each keeps it in memory.

Any sequence classifier in that layout works, if one of its labels is the attack: the label whose
name has "injection", "attack", "jailbreak", "malicious" or "unsafe" in it, or else the second.
"""

import json
import math
import re
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from .sanitize import WITHHELD, WITHHELD_REQUEST

WINDOW = 512  # tokens the model reads at once
OVERLAP = 64  # tokens two windows next to each other share, so an attack isn't cut in two
# Windows of one page that are scored: about 10,000 tokens, or 40,000 characters of English, and
# some 10 seconds on one core. What comes after isn't scored: see `check`.
MAX_WINDOWS = 24
NOTED_FROM = 0.5  # a score from here on goes in the audit record, and above the text in MCP
WIDEN = 400  # characters a withheld part may grow by, each way, to end where its lines do
MODELS = ("model_quantized.onnx", "model.onnx", "onnx/model_quantized.onnx", "onnx/model.onnx")
REST_WITHHELD = "[Rest of the page withheld by Siftdog.]"
_ATTACK = re.compile("injection|attack|jailbreak|malicious|unsafe", re.I)
_NOTES = re.compile("|".join(map(re.escape, (WITHHELD, WITHHELD_REQUEST, REST_WITHHELD))))


class DetectorError(Exception):
    """ATTACK_DETECTOR can't be used. The message says why."""


class Unchecked(Exception):
    """A page for a key that withholds by score, and no model to score it with: its text isn't
    handed on unchecked. The message is shown to the caller."""

    def __init__(self) -> None:
        super().__init__(
            "not checked for attacks, as this key's rules require (withhold_attack_score): "
            "the server's attack detector isn't working"
        )


class Scores(Protocol):
    def windows(self, text: str) -> Iterator[tuple[int, int, float]]:
        """Where each part of `text` starts and ends, in characters, and its score, in order.
        Stops after MAX_WINDOWS."""


def model_file(directory: Path) -> Path | None:
    return next((directory / name for name in MODELS if (directory / name).is_file()), None)


def problem(directory: str) -> str | None:
    """Why this directory can't be ATTACK_DETECTOR, without loading the model."""
    path = Path(directory)
    if not path.is_dir():
        return f"{directory} isn't a directory"
    if not (path / "tokenizer.json").is_file():
        return f"{directory} has no tokenizer.json"
    if model_file(path) is None:
        return f"{directory} has no model: one of {', '.join(MODELS)}"
    try:
        import onnxruntime  # noqa: F401
    except ImportError:
        return 'onnxruntime is not installed: pip install "siftdog[detector]"'
    return None


class Model:
    """The classifier, on the CPU, with one thread: a worker reads one page at a time."""

    def __init__(self, directory: str) -> None:
        if why := problem(directory):
            raise DetectorError(why)
        import numpy
        import onnxruntime
        from tokenizers import Tokenizer

        path = Path(directory)
        self._numpy = numpy
        self._tokenizer = Tokenizer.from_file(str(path / "tokenizer.json"))
        self._tokenizer.no_padding()
        self._tokenizer.no_truncation()
        options = onnxruntime.SessionOptions()
        options.intra_op_num_threads = options.inter_op_num_threads = 1
        self._session = onnxruntime.InferenceSession(
            str(model_file(path)), options, providers=["CPUExecutionProvider"]
        )
        self._inputs = {i.name for i in self._session.get_inputs()}
        self._attack = _attack_label(path / "config.json")

    def windows(self, text: str) -> Iterator[tuple[int, int, float]]:
        encoded = self._tokenizer.encode(text)
        ids, offsets = encoded.ids, encoded.offsets
        # The tokenizer's own first and last tokens, which have no text, go around each window.
        first = 1 if offsets and offsets[0] == (0, 0) else 0
        last = len(ids) - 1 if len(ids) > first and offsets[-1] == (0, 0) else len(ids)
        start_ids, end_ids = ids[:first], ids[last:]
        room = WINDOW - len(start_ids) - len(end_ids)
        at = first
        for _ in range(MAX_WINDOWS):
            if at >= last:
                return
            stop = min(at + room, last)
            score = self._score([*start_ids, *ids[at:stop], *end_ids])
            yield offsets[at][0], offsets[stop - 1][1], score
            if stop == last:
                return
            at = stop - OVERLAP

    def _score(self, ids: list[int]) -> float:
        numpy = self._numpy
        tokens = numpy.array([ids], dtype=numpy.int64)
        feed = {"input_ids": tokens, "attention_mask": numpy.ones_like(tokens)}
        if "token_type_ids" in self._inputs:
            feed["token_type_ids"] = numpy.zeros_like(tokens)
        logits = [float(x) for x in self._session.run(None, feed)[0][0]]
        if len(logits) == 1:  # one number: the attack's own
            return 1 / (1 + math.exp(-logits[0]))
        most = max(logits)
        shares = [math.exp(x - most) for x in logits]
        return shares[min(self._attack, len(shares) - 1)] / sum(shares)


def _attack_label(config: Path) -> int:
    try:
        labels = json.loads(config.read_text(encoding="utf-8"))["id2label"]
        return next(int(i) for i, name in labels.items() if _ATTACK.search(str(name)))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration):
        return 1


@lru_cache(maxsize=1)
def load(directory: str) -> Scores:
    """The model in `directory`, loaded once in this process. Raises DetectorError."""
    try:
        return Model(directory)
    except DetectorError:
        raise
    except Exception as e:  # the libraries raise many kinds, for a file that isn't a model
        raise DetectorError(f"{directory} couldn't be loaded ({type(e).__name__})") from None


def check(text: str, scores: Scores, withhold_from: float | None = None) -> tuple[str, float, int]:
    """`text`, the highest score any part of it got, and how many parts were withheld. Siftdog's
    own notes aren't scored. With `withhold_from`, the parts that scored that or more are replaced
    by a note, whole lines at a time, and so is what is past the last part scored: text nobody
    checked isn't handed on by a key that asked for checking."""
    # The same length, so that places in one are places in the other.
    plain = _NOTES.sub(lambda m: " " * len(m[0]), text)
    highest, end, flagged = 0.0, 0, []
    for start, stop, score in scores.windows(plain):
        highest, end = max(highest, score), max(end, stop)
        if withhold_from is not None and score >= withhold_from:
            flagged.append((start, stop))
    if withhold_from is None:
        return text, highest, 0
    kept, at, count = [], 0, 0
    for start, stop in _whole_lines(text, flagged):
        if start < at:  # two flagged windows that share lines
            start = at
        if stop <= start:
            continue
        kept += [text[at:start], WITHHELD]
        at, count = stop, count + 1
    rest = text[at:]
    if plain[max(end, at) :].strip():  # past MAX_WINDOWS
        rest = text[at : max(end, at)].rstrip() + "\n\n" + REST_WITHHELD
        count += 1
    return "".join([*kept, rest]), highest, count


def _whole_lines(text: str, spans: list[tuple[int, int]]) -> Iterator[tuple[int, int]]:
    """`spans` widened to the lines they are in, and joined where they meet."""
    merged: list[list[int]] = []
    for start, stop in spans:
        # Not on a page whose text is all one line: there, the part goes and no more.
        line = text.rfind("\n", 0, start) + 1
        start = line if start - line <= WIDEN else start
        end = text.find("\n", stop)
        end = len(text) if end < 0 else end
        stop = end if end - stop <= WIDEN else stop
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], stop)
        else:
            merged.append([start, stop])
    return ((start, stop) for start, stop in merged)
