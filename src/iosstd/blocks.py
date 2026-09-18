"""A minimal IOS configuration block parser.

IOS config is indentation-structured: a line at column zero opens a block and
indented lines below it belong to that block, until a ``!`` or the next
column-zero line. That is enough structure to slice a config reliably without
pulling in a full parser dependency.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, List, Optional


@dataclass
class ConfigBlock:
    header: str                       # the column-zero line, stripped
    lines: List[str] = field(default_factory=list)   # header + children, verbatim
    line_numbers: List[int] = field(default_factory=list)

    @property
    def body(self) -> List[str]:
        return self.lines[1:]

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    def contains(self, needle: str) -> bool:
        return any(needle.lower() in line.lower() for line in self.lines)

    def starts_with(self, prefix: str) -> bool:
        return self.header.lower().startswith(prefix.lower())


def parse_blocks(config: str) -> List[ConfigBlock]:
    """Split a configuration into top-level blocks, preserving line numbers."""
    blocks: List[ConfigBlock] = []
    current: Optional[ConfigBlock] = None

    for index, raw in enumerate(config.splitlines()):
        stripped = raw.strip()

        is_top_level = raw[:1] not in (" ", "\t")

        if not stripped:
            continue

        if stripped == "!":
            # Only a bang at column zero ends a top-level block. An indented
            # bang is a separator *inside* a block (e.g. between the
            # address-families of a BGP process) and must not close it.
            if is_top_level:
                current = None
            elif current is not None:
                current.lines.append(raw)
                current.line_numbers.append(index)
            continue

        if is_top_level:
            current = ConfigBlock(header=stripped, lines=[raw], line_numbers=[index])
            blocks.append(current)
        elif current is not None:
            current.lines.append(raw)
            current.line_numbers.append(index)
        else:
            # Indented line with no owner — keep it as its own block rather than
            # dropping config on the floor.
            orphan = ConfigBlock(header=stripped, lines=[raw], line_numbers=[index])
            blocks.append(orphan)

    return blocks


def iter_subsections(block: ConfigBlock, header_prefix: str) -> Iterator[ConfigBlock]:
    """Yield nested sub-sections of a block whose header starts with a prefix.

    Used for ``router bgp N`` -> ``address-family ipv4 vrf X``, where the useful
    unit is the address-family, not the whole BGP process.
    """
    collecting: Optional[ConfigBlock] = None
    base_indent: Optional[int] = None

    for raw, number in zip(block.body, block.line_numbers[1:]):
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip())

        if stripped.lower().startswith(header_prefix.lower()):
            if collecting is not None:
                yield collecting
            collecting = ConfigBlock(header=stripped, lines=[raw], line_numbers=[number])
            base_indent = indent
            continue

        if collecting is not None:
            if stripped.lower().startswith("exit-address-family"):
                collecting.lines.append(raw)
                collecting.line_numbers.append(number)
                yield collecting
                collecting = None
                base_indent = None
                continue
            if base_indent is not None and indent <= base_indent:
                yield collecting
                collecting = None
                base_indent = None
                continue
            collecting.lines.append(raw)
            collecting.line_numbers.append(number)

    if collecting is not None:
        yield collecting
