"""Safe application of a rename map to a configuration.

Naive ``str.replace`` breaks on names that are prefixes of other names:
replacing ``PL-PARTNER`` would also corrupt ``PL-PARTNER-NAT``. Renames are
therefore applied longest-name-first, with boundaries that treat the hyphen as
part of a name rather than as a word separator.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable

# A name ends where the next character is neither a word character nor a hyphen.
_LEFT = r'(?<![\w-])'
_RIGHT = r'(?![\w-])'


def apply_renames(config: str, renames: Dict[str, str]) -> str:
    """Apply every rename in one pass, longest original name first."""
    if not renames:
        return config

    for original in sorted(renames, key=len, reverse=True):
        new = renames[original]
        if original == new:
            continue
        config = re.sub(
            _LEFT + re.escape(original) + _RIGHT,
            new.replace('\\', '\\\\'),
            config,
        )
    return config


def occurrences(config: str, name: str) -> int:
    """How many times a name appears as a whole object name."""
    return len(re.findall(_LEFT + re.escape(name) + _RIGHT, config))


def unique_name(candidate: str, taken: Iterable[str]) -> str:
    """Return ``candidate``, suffixed numerically if it is already in use."""
    taken = set(taken)
    if candidate not in taken:
        return candidate
    index = 2
    while f"{candidate}-{index}" in taken:
        index += 1
    return f"{candidate}-{index}"
