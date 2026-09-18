"""Read-only analysis of an IOS configuration.

Nothing here mutates the config. Each function answers one question about it,
which is what makes the standardisation engine testable.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

from .conventions import NamingConventions, DEFAULT_CONVENTIONS
from .models import BgpPeers, PrefixListUsage

# --------------------------------------------------------------------------
# VRF discovery
# --------------------------------------------------------------------------

_VRF_DECL_PATTERNS = (
    r'^\s*vrf\s+definition\s+(\S+)\s*$',
    r'^\s*ip\s+vrf\s+(\S+)\s*$',
)

_VRF_REFERENCE_PATTERNS = (
    r'\bvrf\s+forwarding\s+(\S+)',
    r'\baddress-family\s+ipv4\s+vrf\s+(\S+)',
    r'\baddress-family\s+ipv6\s+vrf\s+(\S+)',
    r'\bip\s+route\s+vrf\s+(\S+)',
    r'\bip\s+nat\s+inside\s+source\s+\S+\s+\S+\s+vrf\s+(\S+)',
    r'\btunnel\s+vrf\s+(\S+)',
)

_RESERVED = {"definition", "forwarding", "vrf", "ipv4", "ipv6", ""}


def discover_vrfs(config: str) -> List[str]:
    """Return every VRF name in the configuration, declaration order first.

    Declared VRFs (``vrf definition X``) come first in the order they appear,
    followed by any VRF that is only ever referenced — a real condition in
    partial configs, and one worth surfacing rather than silently dropping.
    """
    declared: List[str] = []
    for pattern in _VRF_DECL_PATTERNS:
        for match in re.finditer(pattern, config, re.IGNORECASE | re.MULTILINE):
            name = match.group(1).strip()
            if name.lower() not in _RESERVED and name not in declared:
                declared.append(name)

    referenced: List[str] = []
    for pattern in _VRF_REFERENCE_PATTERNS:
        for match in re.finditer(pattern, config, re.IGNORECASE):
            name = match.group(1).strip()
            if (name.lower() not in _RESERVED
                    and name not in declared and name not in referenced):
                referenced.append(name)

    return declared + referenced


def extract_peer_name(vrf_name: str, config: str = "") -> str:
    """Derive the third-party/peer name from a VRF name.

    Tries structured VRF naming schemes first, then falls back to the trailing
    component, then to interface and BGP neighbour descriptions.
    """
    structured = (
        r'^(?:VTI-VRF|EXTRANET|IPSEC|VRF|EXT)-(.+)$',
        r'^vti-vrf-(.+)$',
    )
    for pattern in structured:
        match = re.match(pattern, vrf_name, re.IGNORECASE)
        if match:
            peer = re.sub(r'^(?:vti-|ext-|vrf-)', '', match.group(1), flags=re.IGNORECASE)
            if peer:
                return peer

    parts = [p for p in vrf_name.split('-') if p]
    if len(parts) > 1:
        return parts[-1]

    if config:
        for pattern in (
            r'description[^\n]*\+\+\+\s*([A-Za-z0-9_-]+)\s*\+\+\+',
            r'description[^\n]*?\bto\s+([A-Za-z0-9_-]{3,})',
        ):
            for match in re.findall(pattern, config, re.IGNORECASE):
                candidate = match if isinstance(match, str) else next((g for g in match if g), "")
                if candidate and len(candidate) > 2 and not candidate.isdigit():
                    return candidate

    return vrf_name


# --------------------------------------------------------------------------
# BGP
# --------------------------------------------------------------------------

def classify_bgp_peers(
    config: str,
    conventions: NamingConventions = DEFAULT_CONVENTIONS,
) -> BgpPeers:
    """Split BGP neighbours into internal and external.

    A neighbour counts as internal when its description or an applied route-map
    contains one of ``conventions.internal_peer_markers``. Everything else is
    treated as an external (partner) peer.
    """
    peers = BgpPeers()
    markers = [m.upper() for m in conventions.internal_peer_markers]

    for neighbor, _asn in re.findall(r'neighbor\s+(\S+)\s+remote-as\s+(\d+)', config, re.IGNORECASE):
        if neighbor in peers.internal or neighbor in peers.external:
            continue

        haystack = []
        desc = re.search(rf'neighbor\s+{re.escape(neighbor)}\s+description\s+([^\n]+)',
                         config, re.IGNORECASE)
        if desc:
            haystack.append(desc.group(1))
        haystack += re.findall(rf'neighbor\s+{re.escape(neighbor)}\s+route-map\s+(\S+)',
                               config, re.IGNORECASE)

        blob = " ".join(haystack).upper()
        if any(marker in blob for marker in markers):
            peers.internal.append(neighbor)
        else:
            peers.external.append(neighbor)

    return peers


def neighbor_route_maps(config: str, neighbor: str) -> Dict[str, str]:
    """Return ``{route_map_name: direction}`` for one neighbour."""
    out: Dict[str, str] = {}
    pattern = rf'neighbor\s+{re.escape(neighbor)}\s+route-map\s+(\S+)\s+(in|out)\b'
    for name, direction in re.findall(pattern, config, re.IGNORECASE):
        out[name] = direction.lower()
    return out


# --------------------------------------------------------------------------
# Route-maps and prefix-lists
# --------------------------------------------------------------------------

def route_map_prefix_lists(config: str, route_map: str) -> Set[str]:
    """Prefix-lists matched inside a named route-map."""
    found: Set[str] = set()
    block = rf'route-map\s+{re.escape(route_map)}\s+(?:permit|deny)\s+\d+(.*?)(?=^route-map\s|\Z)'
    for body in re.findall(block, config, re.IGNORECASE | re.DOTALL | re.MULTILINE):
        found.update(re.findall(r'match\s+ip\s+address\s+prefix-list\s+([^\n]+)', body, re.IGNORECASE))
    # A single match line may list several prefix-lists.
    expanded: Set[str] = set()
    for item in found:
        expanded.update(item.split())
    return expanded


def analyse_prefix_list_usage(
    config: str,
    conventions: NamingConventions = DEFAULT_CONVENTIONS,
    peers: Optional[BgpPeers] = None,
) -> PrefixListUsage:
    """Work out which prefix-lists filter which direction of which peer type.

    This is what lets the engine name a prefix-list by meaning rather than by
    pattern: a list applied inbound from an external peer describes routes
    coming towards us, whatever it happens to be called today.
    """
    peers = peers or classify_bgp_peers(config, conventions)
    usage = PrefixListUsage()

    buckets = {
        ("external", "in"): usage.external_inbound,
        ("external", "out"): usage.external_outbound,
        ("internal", "in"): usage.internal_inbound,
        ("internal", "out"): usage.internal_outbound,
    }

    for peer_type, peer_list in (("internal", peers.internal), ("external", peers.external)):
        for neighbor in peer_list:
            for route_map, direction in neighbor_route_maps(config, neighbor).items():
                target = buckets.get((peer_type, direction))
                if target is not None:
                    target.update(route_map_prefix_lists(config, route_map))

    return usage


def prefix_list_contents(config: str, names: Set[str]) -> Dict[str, Set[str]]:
    """Return the networks permitted by each named prefix-list."""
    contents: Dict[str, Set[str]] = {}
    for name in names:
        entries = re.findall(
            rf'ip\s+prefix-list\s+{re.escape(name)}\s+(?:seq\s+\d+\s+)?permit\s+([^\n]+)',
            config, re.IGNORECASE,
        )
        contents[name] = {e.strip() for e in entries}
    return contents


def find_default_route_lists(config: str) -> Set[str]:
    """Prefix-lists that permit a default route."""
    found: Set[str] = set()
    for line in config.splitlines():
        match = re.match(r'\s*ip\s+prefix-list\s+(\S+)\s+(?:seq\s+\d+\s+)?permit\s+0\.0\.0\.0/0',
                         line, re.IGNORECASE)
        if match:
            found.add(match.group(1))
    return found


# --------------------------------------------------------------------------
# Object inventory
# --------------------------------------------------------------------------

OBJECT_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("Prefix List", r'^\s*ip\s+prefix-list\s+(\S+)\s'),
    ("Route Map", r'^\s*route-map\s+(\S+)\s+(?:permit|deny)'),
    ("Extended ACL", r'^\s*ip\s+access-list\s+extended\s+(\S+)'),
    ("NAT Pool", r'^\s*ip\s+nat\s+pool\s+(\S+)'),
    ("IKEv2 Keyring", r'^\s*crypto\s+ikev2\s+keyring\s+(\S+)'),
    ("IKEv2 Profile", r'^\s*crypto\s+ikev2\s+profile\s+(\S+)'),
    ("IPSec Profile", r'^\s*crypto\s+ipsec\s+profile\s+(\S+)'),
    ("Transform Set", r'^\s*crypto\s+ipsec\s+transform-set\s+(\S+)'),
)


def inventory_objects(config: str) -> Dict[str, Set[str]]:
    """Every named object in the config, grouped by kind."""
    found: Dict[str, Set[str]] = {kind: set() for kind, _ in OBJECT_PATTERNS}
    for kind, pattern in OBJECT_PATTERNS:
        for match in re.finditer(pattern, config, re.IGNORECASE | re.MULTILINE):
            found[kind].add(match.group(1))
    return {k: v for k, v in found.items() if v}
