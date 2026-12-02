"""Typed results. Everything the engine returns is a dataclass, not a dict."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, List, Optional, Set, Tuple

if TYPE_CHECKING:
    from .redact import Redaction


@dataclass(frozen=True)
class Replacement:
    """One object rename."""
    original: str
    new: str
    kind: str                      # "Prefix List", "Route Map", "IKEv2 Keyring", ...
    reason: str = ""               # why the engine chose this name
    vrf: Optional[str] = None

    def as_row(self) -> Dict[str, str]:
        return {
            "VRF": self.vrf or "",
            "Type": self.kind,
            "Original Name": self.original,
            "New Name": self.new,
            "Reason": self.reason,
        }


@dataclass
class BgpPeers:
    internal: List[str] = field(default_factory=list)
    external: List[str] = field(default_factory=list)

    @property
    def all(self) -> List[str]:
        return self.internal + self.external


@dataclass
class PrefixListUsage:
    external_inbound: Set[str] = field(default_factory=set)
    external_outbound: Set[str] = field(default_factory=set)
    internal_inbound: Set[str] = field(default_factory=set)
    internal_outbound: Set[str] = field(default_factory=set)

    @property
    def all(self) -> Set[str]:
        return (self.external_inbound | self.external_outbound
                | self.internal_inbound | self.internal_outbound)


@dataclass
class SharedObject:
    """An object referenced by more than one VRF.

    Renaming one of these would silently alter the other VRFs that use it, so
    the engine reports them and leaves them alone unless explicitly forced.
    """
    name: str
    kind: str
    vrfs: List[str]

    def describe(self) -> str:
        return f"{self.kind} '{self.name}' is shared by {len(self.vrfs)} VRFs: {', '.join(self.vrfs)}"


@dataclass
class VrfSlice:
    """The portion of a router config belonging to one VRF.

    Ownership is decided by ``vrf forwarding`` on an interface, not by
    ``tunnel vrf``. The latter names the VRF in which the tunnel's *outer*
    destination is resolved — a front-door or underlay VRF — and a tunnel
    routinely sits in one VRF while transiting another.
    """
    vrf_name: str
    peer_name: str
    config: str
    line_numbers: List[int] = field(default_factory=list)
    referenced: Dict[str, Set[str]] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    transport_vrfs: Set[str] = field(default_factory=set)
    carries: List[str] = field(default_factory=list)

    @property
    def is_front_door(self) -> bool:
        """True when other VRFs use this one as tunnel transport."""
        return bool(self.carries)

    @property
    def line_count(self) -> int:
        return len(self.line_numbers)


@dataclass
class ChangeScript:
    """IOS commands that move a live router from the old names to the new.

    IOS has no rename. Each object is copied under its new name, everything
    that pointed at the old name is pointed at the new one, and the old
    object is removed, in that order, so nothing ever refers to an object
    that does not exist.
    """
    vrf: str
    text: str
    disruptive: List[str] = field(default_factory=list)   # steps that drop traffic
    notes: List[str] = field(default_factory=list)        # things to do or check by hand

    @property
    def has_changes(self) -> bool:
        return any(line.strip() and not line.lstrip().startswith("!")
                   for line in self.text.splitlines())


@dataclass
class StandardizeResult:
    config: str
    replacements: List[Replacement] = field(default_factory=list)
    vrf_name: Optional[str] = None
    peer_name: Optional[str] = None
    bgp_peers: BgpPeers = field(default_factory=BgpPeers)
    nat_detected: bool = False
    warnings: List[str] = field(default_factory=list)
    skipped_shared: List[SharedObject] = field(default_factory=list)
    change_script: Optional[ChangeScript] = None

    @property
    def rename_map(self) -> Dict[str, str]:
        """``{original: new}``. Where two kinds share a name, use typed_rename_map."""
        return {r.original: r.new for r in self.replacements}

    @property
    def typed_rename_map(self) -> Dict[Tuple[str, str], str]:
        """``{(kind, original): new}``."""
        return {(r.kind, r.original): r.new for r in self.replacements}

    def by_kind(self) -> Dict[str, List[Replacement]]:
        out: Dict[str, List[Replacement]] = {}
        for r in self.replacements:
            out.setdefault(r.kind, []).append(r)
        return out


@dataclass
class WholeConfigResult:
    """Result of standardising an entire router config."""
    slices: List[VrfSlice] = field(default_factory=list)
    results: Dict[str, StandardizeResult] = field(default_factory=dict)
    shared_objects: List[SharedObject] = field(default_factory=list)
    global_config: str = ""
    warnings: List[str] = field(default_factory=list)
    redactions: List["Redaction"] = field(default_factory=list)   # secrets removed from the input

    @property
    def vrf_names(self) -> List[str]:
        return [s.vrf_name for s in self.slices]

    @property
    def total_replacements(self) -> int:
        return sum(len(r.replacements) for r in self.results.values())
