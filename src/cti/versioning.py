"""Loose version comparison used to match an installed version against the
range a CVE's CPE match declares.

It is deliberately small and predictable rather than clever:

* versions are split on dots, dashes, underscores and plus signs
* every part becomes a token: a number or a word
* numbers compare as numbers, words compare as lowercase strings
* a missing part counts as lower than a present one ("1.2" < "1.2.1")

That covers the version strings that show up in CPE ranges in practice
("2.4.49", "1.0.2k", "3.11.4-rc1", "5.0"). It is not a full Debian/RPM
comparator and the README says so.
"""

from __future__ import annotations

import re
from typing import Optional

_SPLIT = re.compile(r"[._+\-~]+")


def tokenize(version: str) -> list:
    tokens = []
    for part in _SPLIT.split(str(version).strip().lower()):
        if not part:
            continue
        for chunk in re.findall(r"\d+|[a-z]+", part):
            if chunk.isdigit():
                tokens.append((1, int(chunk)))
            else:
                tokens.append((0, chunk))
    return tokens


def compare_versions(left: str, right: str) -> int:
    """-1 if left < right, 0 if equal, 1 if left > right."""
    a, b = tokenize(left), tokenize(right)
    for (kind_a, val_a), (kind_b, val_b) in zip(a, b):
        if kind_a != kind_b:
            # a number outranks a word at the same position ("1.0" > "1.0rc")
            return 1 if kind_a > kind_b else -1
        if val_a == val_b:
            continue
        return 1 if val_a > val_b else -1
    if len(a) == len(b):
        return 0
    return 1 if len(a) > len(b) else -1


def in_range(
    version: Optional[str],
    start_incl: Optional[str] = None,
    start_excl: Optional[str] = None,
    end_incl: Optional[str] = None,
    end_excl: Optional[str] = None,
) -> bool:
    """True when `version` sits inside the CPE range.

    An empty range means "all versions", which is how NVD encodes a CPE with a
    wildcard version. A missing installed version never matches a range that
    has bounds, because we cannot prove it is inside.
    """
    has_bounds = any([start_incl, start_excl, end_incl, end_excl])
    if not version:
        return not has_bounds
    if version in {"*", "-"}:
        return True

    if start_incl and compare_versions(version, start_incl) < 0:
        return False
    if start_excl and compare_versions(version, start_excl) <= 0:
        return False
    if end_incl and compare_versions(version, end_incl) > 0:
        return False
    if end_excl and compare_versions(version, end_excl) >= 0:
        return False
    return True
