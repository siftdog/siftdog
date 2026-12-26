"""What broke on the first releases of Python 3.11 and 3.12, checked on whichever runs the tests."""

import re
from pathlib import Path

import pytest
from pydantic import ValidationError

import siftdog
from siftdog.models import ExtractRequest, Texts


def test_list_limits_can_be_part_of_a_union():
    # Python before 3.11.9 and 3.12.3 hashes what `|` joins: the server didn't start there.
    hash(Texts)
    # Still only the first bad item is reported.
    with pytest.raises(ValidationError) as error:
        ExtractRequest(urls=[1, 2, 3])
    assert [e["loc"] for e in error.value.errors()] == [("urls", "str"), ("urls", "list[str]", 0)]


def test_no_pattern_repeats_a_group_possessively():
    # Python before 3.11.5 can end `(...)*+` and `(...)++` in the wrong place: it ate the indent of
    # a file's first line. `(?>(...)*)` does the same and works. (`[...]*+` is fine.)
    repeated = re.compile(r"(?<!\\)\)(?:[*+?]|\{\d*,?\d*\})\+")
    for path in Path(siftdog.__file__).parent.glob("*.py"):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.lstrip().startswith("#") and re.search(r"\br[bf]?[\"']", line):
                assert not repeated.search(line), f"{path.name}:{number}"
