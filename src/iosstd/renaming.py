"""Safe application of a rename map to a configuration.

A rename is applied only where the configuration *refers to an object of that
kind*: the line that defines it and the commands that point at it. Two things
go wrong otherwise:

* IOS keeps a separate namespace per object kind, so a route-map and a
  prefix-list may share a name. Renaming one must not rename the other.
* Short names turn up as ordinary words: a keyring called ``FAB`` would also
  rewrite ``description link to FAB`` and the keyring's ``peer FAB`` label.

Each context below is a regex whose single group spans the name, or the
names, the command refers to. Some commands list several names
(``match ip address prefix-list A B``), so the group is split on whitespace.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Mapping, Tuple, Union

# One whitespace-separated name, or several up to the end of the line.
_ONE = r'(\S+)'
_MANY = r'(\S+(?:[ \t]+\S+)*)'

CONTEXTS: Dict[str, Tuple[str, ...]] = {
    "Route Map": (
        rf'^\s*route-map\s+{_ONE}',
        rf'\bneighbor\s+\S+\s+route-map\s+{_ONE}\s+(?:in|out)\b',
        rf'\bneighbor\s+\S+\s+default-originate\s+route-map\s+{_ONE}',
        rf'\bip\s+nat\s+inside\s+source\s+route-map\s+{_ONE}',
        rf'\bredistribute\s+.*?\broute-map\s+{_ONE}',
        rf'\bdefault-information\s+originate\b.*?\broute-map\s+{_ONE}',
        rf'\bip\s+policy\s+route-map\s+{_ONE}',
        rf'\btable-map\s+{_ONE}',
        rf'\b(?:import|export)\s+map\s+{_ONE}',
    ),
    "Prefix List": (
        rf'^\s*ip\s+prefix-list\s+{_ONE}',
        rf'\bmatch\s+ip\s+(?:address|next-hop|route-source)\s+prefix-list\s+{_MANY}',
        rf'\bneighbor\s+\S+\s+prefix-list\s+{_ONE}\s+(?:in|out)\b',
    ),
    "Extended ACL": (
        rf'^\s*ip\s+access-list\s+extended\s+{_ONE}',
        rf'\bip\s+nat\s+inside\s+source\s+list\s+{_ONE}',
        rf'\bmatch\s+ip\s+address\s+(?!prefix-list\b){_MANY}',
        rf'\bip\s+access-group\s+{_ONE}\s+(?:in|out)\b',
        rf'\baccess-class\s+{_ONE}\s+in\b',
        rf'\bmatch\s+access-group\s+name\s+{_ONE}',
    ),
    "NAT Pool": (
        rf'^\s*ip\s+nat\s+pool\s+{_ONE}',
        rf'\bip\s+nat\s+inside\s+source\b.*?\bpool\s+{_ONE}',
    ),
    "IPSec Profile": (
        rf'^\s*crypto\s+ipsec\s+profile\s+{_ONE}',
        rf'\btunnel\s+protection\s+ipsec\s+profile\s+{_ONE}',
    ),
    "IKEv2 Profile": (
        rf'^\s*crypto\s+ikev2\s+profile\s+{_ONE}',
        rf'\bset\s+ikev2-profile\s+{_ONE}',
    ),
    "Transform Set": (
        rf'^\s*crypto\s+ipsec\s+transform-set\s+{_ONE}',
        rf'\bset\s+transform-set\s+{_MANY}',
    ),
    "IKEv2 Keyring": (
        rf'^\s*crypto\s+ikev2\s+keyring\s+{_ONE}',
        rf'\bkeyring\s+local\s+{_ONE}',
    ),
    "VRF": (
        rf'\b[fi]?vrf\s+(?:definition\s+|forwarding\s+)?{_ONE}',
    ),
}

_COMPILED = {
    kind: tuple(re.compile(p, re.IGNORECASE) for p in patterns)
    for kind, patterns in CONTEXTS.items()
}

# A rename key is either (kind, name), applied only in that kind's contexts,
# or a bare name, applied in the contexts of every kind.
RenameKey = Union[str, Tuple[str, str]]


def _name_spans(line: str, kind: str) -> List[Tuple[int, int, str]]:
    """``(start, end, name)`` for every name of ``kind`` this line refers to."""
    spans: List[Tuple[int, int, str]] = []
    for pattern in _COMPILED[kind]:
        for match in pattern.finditer(line):
            start = match.start(1)
            for token in re.finditer(r'\S+', match.group(1)):
                spans.append((start + token.start(), start + token.end(), token.group()))
    return spans


def apply_renames(config: str, renames: Mapping[RenameKey, str]) -> str:
    """Rewrite object names wherever the config refers to that kind of object."""
    if not renames:
        return config

    typed: Dict[Tuple[str, str], str] = {}
    untyped: Dict[str, str] = {}
    for key, new in renames.items():
        if isinstance(key, tuple):
            typed[key] = new
        else:
            untyped[key] = new

    out: List[str] = []
    for line in config.splitlines(keepends=True):
        edits: Dict[Tuple[int, int], str] = {}
        for kind in _COMPILED:
            for start, end, name in _name_spans(line, kind):
                new = typed.get((kind, name), untyped.get(name))
                if new is not None and (start, end) not in edits:
                    edits[(start, end)] = new
        # Right to left, so earlier offsets stay valid.
        for (start, end), new in sorted(edits.items(), reverse=True):
            line = line[:start] + new + line[end:]
        out.append(line)
    return "".join(out)


def unique_name(candidate: str, taken: Iterable[str]) -> str:
    """Return ``candidate``, suffixed numerically if it is already in use."""
    taken = set(taken)
    if candidate not in taken:
        return candidate
    index = 2
    while f"{candidate}-{index}" in taken:
        index += 1
    return f"{candidate}-{index}"
