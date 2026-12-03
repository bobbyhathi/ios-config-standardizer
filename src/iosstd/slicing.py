"""Slice a whole router configuration into per-VRF configurations.

The original tool accepted one VRF's configuration at a time, which meant
hand-cutting a router config before every run. This module does that cut
automatically, and — importantly — reports objects that more than one VRF
depends on, because renaming a shared object to suit one VRF silently breaks
the others.

The approach is a reachability walk. Each VRF seeds a working set (its
definition, its interfaces, its BGP address-family, its static and NAT
entries); references are followed outwards to route-maps, prefix-lists, ACLs
and the crypto chain until nothing new is found.
"""
from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

from .blocks import ConfigBlock, parse_blocks, iter_subsections
from .discovery import discover_vrfs, extract_peer_name
from .models import SharedObject, VrfSlice

# Reference patterns: kind -> regexes whose first group names a referenced object.
REFERENCE_PATTERNS: Dict[str, Tuple[str, ...]] = {
    "Route Map": (
        r'\bneighbor\s+\S+\s+route-map\s+(\S+)\s+(?:in|out)\b',
        r'\bip\s+nat\s+inside\s+source\s+route-map\s+(\S+)',
        r'\bredistribute\s+\S+(?:\s+\S+)*?\s+route-map\s+(\S+)',
        r'\bip\s+policy\s+route-map\s+(\S+)',
    ),
    "Prefix List": (
        r'\bmatch\s+ip\s+address\s+prefix-list\s+([^\n]+)',
        r'\bneighbor\s+\S+\s+prefix-list\s+(\S+)\s+(?:in|out)\b',
    ),
    "Extended ACL": (
        r'\bip\s+nat\s+inside\s+source\s+list\s+(\S+)',
        r'\bmatch\s+ip\s+address\s+(?!prefix-list)(\S+)',
        r'\baccess-group\s+(\S+)\s+(?:in|out)\b',
    ),
    # The same commands name standard and extended ACLs alike; whichever kind
    # is defined under that name is the one followed.
    "Standard ACL": (
        r'\bip\s+nat\s+inside\s+source\s+list\s+(\S+)',
        r'\bmatch\s+ip\s+address\s+(?!prefix-list)(\S+)',
        r'\baccess-group\s+(\S+)\s+(?:in|out)\b',
    ),
    "NAT Pool": (
        r'\bip\s+nat\s+inside\s+source\s+(?:list|route-map)\s+\S+\s+pool\s+(\S+)',
    ),
    "IPSec Profile": (
        r'\btunnel\s+protection\s+ipsec\s+profile\s+(\S+)',
    ),
    "IKEv2 Profile": (
        r'\bset\s+ikev2-profile\s+(\S+)',
    ),
    "Transform Set": (
        r'\bset\s+transform-set\s+(\S+)',
    ),
    "IKEv2 Keyring": (
        r'\bkeyring\s+local\s+(\S+)',
    ),
    # Policies are not named by anything: they are matched to tunnels by
    # front-door VRF and local address (see _policy_owners). Their proposals
    # are named, and follow from them.
    "IKEv2 Proposal": (
        r'(?m)^\s+proposal\s+([^\n]+)',
    ),
    # A static route, tunnel or HSRP group tracks an object, which watches an
    # IP SLA operation (or, in a track list, other tracked objects).
    "Track": (
        r'\btrack\s+(\d+)\b',
        r'(?m)^\s+object\s+(\d+)\b',
    ),
    "IP SLA": (
        r'\bip\s+sla\s+(\d+)\b',
    ),
}

# The kinds the standardiser renames. Slices also carry IKEv2 policies and
# proposals, tracks and IP SLAs, so that a VRF's config is complete, but
# their names are left as they are.
RENAMED_KINDS = frozenset({
    "Route Map", "Prefix List", "Extended ACL", "NAT Pool",
    "IPSec Profile", "IKEv2 Profile", "Transform Set", "IKEv2 Keyring",
})

# Kinds whose names are plain numbers. For other kinds a bare number in a
# reference is a sequence number or a count, not a name.
NUMBERED_KINDS = {"Extended ACL", "Standard ACL", "Track", "IP SLA", "IKEv2 Proposal"}

# Definition patterns: kind -> regex matching the block header that defines it.
DEFINITION_PATTERNS: Dict[str, str] = {
    "Route Map": r'^route-map\s+(\S+)\s+(?:permit|deny)',
    "Prefix List": r'^ip\s+prefix-list\s+(\S+)\s',
    "Extended ACL": r'^ip\s+access-list\s+extended\s+(\S+)',
    "Standard ACL": r'^ip\s+access-list\s+standard\s+(\S+)',
    "NAT Pool": r'^ip\s+nat\s+pool\s+(\S+)',
    "IPSec Profile": r'^crypto\s+ipsec\s+profile\s+(\S+)',
    "IKEv2 Profile": r'^crypto\s+ikev2\s+profile\s+(\S+)',
    "Transform Set": r'^crypto\s+ipsec\s+transform-set\s+(\S+)',
    "IKEv2 Keyring": r'^crypto\s+ikev2\s+keyring\s+(\S+)',
    "IKEv2 Policy": r'^crypto\s+ikev2\s+policy\s+(\S+)',
    "IKEv2 Proposal": r'^crypto\s+ikev2\s+proposal\s+(\S+)',
    "Track": r'^track\s+(\d+)\b',
    # The operation and its schedule are separate top-level commands.
    "IP SLA": r'^ip\s+sla\s+(?:schedule\s+)?(\d+)\b',
}


def _index_definitions(blocks: List[ConfigBlock]) -> Dict[Tuple[str, str], List[int]]:
    """Map ``(kind, name)`` to the indices of the blocks that define it."""
    index: Dict[Tuple[str, str], List[int]] = {}
    for position, block in enumerate(blocks):
        for kind, pattern in DEFINITION_PATTERNS.items():
            match = re.match(pattern, block.header, re.IGNORECASE)
            if match:
                index.setdefault((kind, match.group(1)), []).append(position)
    return index


def _extract_references(text: str) -> Dict[str, Set[str]]:
    """Find every object this text refers to, grouped by kind."""
    refs: Dict[str, Set[str]] = {}
    for kind, patterns in REFERENCE_PATTERNS.items():
        found: Set[str] = set()
        for pattern in patterns:
            for match in re.findall(pattern, text, re.IGNORECASE):
                value = match if isinstance(match, str) else match[0]
                # A match line can name several prefix-lists at once.
                for token in value.split():
                    if token and (not token.isdigit() or kind in NUMBERED_KINDS):
                        found.add(token)
        if found:
            refs[kind] = found
    return refs


def _seed_blocks(blocks: List[ConfigBlock], vrf: str) -> List[int]:
    """Blocks that belong to a VRF outright, before following references."""
    vrf_re = re.escape(vrf)
    # IOS names may contain hyphens, which \b treats as a word break: with
    # \b, VRF 'CUST' would also claim every line naming 'CUST-B'. A name
    # ends only where neither a word character nor a hyphen follows.
    end = r'(?![\w-])'
    seeds: List[int] = []

    for position, block in enumerate(blocks):
        header = block.header

        if re.match(rf'^(?:vrf\s+definition|ip\s+vrf)\s+{vrf_re}\s*$', header, re.IGNORECASE):
            seeds.append(position)
            continue

        if header.lower().startswith("interface"):
            # Ownership is 'vrf forwarding' only. 'tunnel vrf' names the VRF
            # used to resolve the tunnel's outer destination, which is a
            # transport relationship, not ownership — treating it as ownership
            # makes a front-door VRF appear to own every tunnel on the box.
            if re.search(rf'\bvrf\s+forwarding\s+{vrf_re}{end}',
                         block.text, re.IGNORECASE):
                seeds.append(position)
                continue

        if re.match(rf'^ip\s+route\s+vrf\s+{vrf_re}{end}', header, re.IGNORECASE):
            seeds.append(position)
            continue

        if re.search(rf'^ip\s+nat\s+inside\s+source\b.*\bvrf\s+{vrf_re}{end}', header, re.IGNORECASE):
            seeds.append(position)
            continue

    return seeds


def _transport_map(blocks: List[ConfigBlock]) -> Dict[str, Set[str]]:
    """Map an owning VRF to the VRFs its interfaces use for tunnel transport.

    ``tunnel vrf`` on an interface that is itself ``vrf forwarding`` elsewhere
    describes a front-door topology: the tunnel lives in the partner VRF but
    its outer destination is resolved in the underlay VRF.
    """
    transport: Dict[str, Set[str]] = {}
    for block in blocks:
        if not block.starts_with("interface"):
            continue
        owner = re.search(r'\bvrf\s+forwarding\s+(\S+)', block.text, re.IGNORECASE)
        carrier = re.search(r'\btunnel\s+vrf\s+(\S+)', block.text, re.IGNORECASE)
        if owner and carrier and owner.group(1) != carrier.group(1):
            transport.setdefault(owner.group(1), set()).add(carrier.group(1))
    return transport


def _global_table_tunnels(blocks: List[ConfigBlock]) -> List[str]:
    """Tunnel interfaces that belong to no VRF at all."""
    orphans: List[str] = []
    for block in blocks:
        if not block.starts_with("interface Tunnel"):
            continue
        if not re.search(r'\bvrf\s+forwarding\s+\S+', block.text, re.IGNORECASE):
            orphans.append(block.header.split()[-1])
    return orphans


def _interface_addresses(blocks: List[ConfigBlock]) -> Dict[str, str]:
    """Map an interface name to its primary IPv4 address."""
    addresses: Dict[str, str] = {}
    for block in blocks:
        if not block.starts_with("interface"):
            continue
        match = re.search(r'^\s+ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s*$',
                          block.text, re.IGNORECASE | re.MULTILINE)
        if match:
            addresses[block.header.split()[-1].lower()] = match.group(1)
    return addresses


def _tunnel_ike_context(block: ConfigBlock, addresses: Dict[str, str]) -> Tuple[str, str]:
    """``(front-door VRF, local address)`` IKE uses for a tunnel interface.

    The front-door VRF is ``tunnel vrf``, or "" for the global table. The
    local address is ``tunnel source``, looked up when it names an interface;
    "" when it cannot be worked out.
    """
    fvrf = re.search(r'^\s+tunnel\s+vrf\s+(\S+)', block.text, re.IGNORECASE | re.MULTILINE)
    source = re.search(r'^\s+tunnel\s+source\s+(\S+)', block.text, re.IGNORECASE | re.MULTILINE)
    local = ""
    if source:
        value = source.group(1)
        local = value if re.match(r'^\d+\.\d+\.\d+\.\d+$', value) else addresses.get(value.lower(), "")
    return (fvrf.group(1) if fvrf else ""), local


def _policy_matches(policy: ConfigBlock, fvrf: str, local: str) -> bool:
    """Whether IOS would consider this IKEv2 policy for a tunnel.

    A policy with no ``match fvrf`` applies to the global table only; with no
    ``match address local`` it applies to any local address.
    """
    fvrfs = re.findall(r'^\s+match\s+fvrf\s+(\S+)', policy.text, re.IGNORECASE | re.MULTILINE)
    locals_ = re.findall(r'^\s+match\s+address\s+local\s+(\S+)', policy.text,
                         re.IGNORECASE | re.MULTILINE)
    if fvrfs:
        if "any" not in (f.lower() for f in fvrfs) and fvrf not in fvrfs:
            return False
    elif fvrf:
        return False
    return not locals_ or local in locals_


def _matched_fvrf(block: ConfigBlock, vrfs: List[str]) -> List[str]:
    """The VRFs a crypto block names with ``match fvrf`` (``any`` excluded)."""
    named = re.findall(r'^\s+match\s+fvrf\s+(\S+)', block.text, re.IGNORECASE | re.MULTILINE)
    return [v for v in named if v in vrfs]


def _bgp_address_family(blocks: List[ConfigBlock], vrf: str) -> List[Tuple[str, ConfigBlock]]:
    """The ``address-family ipv4 vrf <vrf>`` sections of any BGP process.

    Each comes with its process's header line, e.g. ``router bgp 65000``:
    without the AS number the section is not valid IOS.
    """
    sections: List[Tuple[str, ConfigBlock]] = []
    for block in blocks:
        if not block.starts_with("router bgp"):
            continue
        for sub in iter_subsections(block, "address-family"):
            if re.match(rf'^address-family\s+ipv[46]\s+vrf\s+{re.escape(vrf)}\s*$',
                        sub.header, re.IGNORECASE):
                sections.append((block.lines[0].rstrip(), sub))
    return sections


def slice_by_vrf(config: str, include_shared: bool = True) -> Tuple[List[VrfSlice], List[SharedObject], str]:
    """Cut a whole router config into one configuration per VRF.

    Returns ``(slices, shared_objects, global_config)``.

    ``shared_objects`` lists objects reachable from more than one VRF. The
    standardisation engine refuses to rename these by default, because the new
    name would only be correct for one of the VRFs using it.
    """
    blocks = parse_blocks(config)
    definitions = _index_definitions(blocks)
    vrfs = discover_vrfs(config)
    transport = _transport_map(blocks)
    orphan_tunnels = _global_table_tunnels(blocks)

    owned: Dict[str, Set[int]] = {}
    object_owners: Dict[Tuple[str, str], Set[str]] = {}
    extra_sections: Dict[str, List[Tuple[str, ConfigBlock]]] = {}
    seen_refs: Dict[str, Set[Tuple[str, str]]] = {}

    def walk(vrf: str, pending: str) -> None:
        """Follow references from ``pending`` until the VRF's set stops growing."""
        collected = owned[vrf]
        seen = seen_refs[vrf]
        while pending:
            new_text: List[str] = []
            for kind, names in _extract_references(pending).items():
                for name in names:
                    key = (kind, name)
                    if key in seen:
                        continue
                    seen.add(key)
                    object_owners.setdefault(key, set()).add(vrf)
                    for position in definitions.get(key, []):
                        if position not in collected:
                            collected.add(position)
                            new_text.append(blocks[position].text)
            pending = "\n".join(new_text)

    def claim(vrf: str, kind: str, position: int) -> None:
        """Give a VRF a block that nothing names, and follow what it names."""
        object_owners.setdefault((kind, blocks[position].header.split()[3]), set()).add(vrf)
        if position not in owned[vrf]:
            owned[vrf].add(position)
            walk(vrf, blocks[position].text)

    for vrf in vrfs:
        owned[vrf] = set(_seed_blocks(blocks, vrf))
        seen_refs[vrf] = set()
        sections = _bgp_address_family(blocks, vrf)
        extra_sections[vrf] = sections
        walk(vrf, "\n".join(blocks[i].text for i in owned[vrf])
             + "\n" + "\n".join(s.text for _, s in sections))

    # An IKEv2 profile no tunnel reaches (one used by a crypto map, say)
    # belongs to the front-door VRF it matches, if that VRF is on this box.
    for position, block in enumerate(blocks):
        if block.starts_with("crypto ikev2 profile") and len(block.header.split()) > 3:
            if ("IKEv2 Profile", block.header.split()[3]) not in object_owners:
                for vrf in _matched_fvrf(block, vrfs):
                    claim(vrf, "IKEv2 Profile", position)

    # IKEv2 policies are chosen by front-door VRF and local address, so they
    # belong to every VRF whose tunnels they would serve, which makes a policy
    # in the global table shared by every VRF that tunnels over it. A policy
    # serving no VRF's tunnel goes to the front-door VRF it matches, as above.
    addresses = _interface_addresses(blocks)
    contexts = {
        vrf: {_tunnel_ike_context(blocks[i], addresses) for i in owned[vrf]
              if blocks[i].starts_with("interface tunnel")}
        for vrf in vrfs
    }
    for position, block in enumerate(blocks):
        if not block.starts_with("crypto ikev2 policy") or len(block.header.split()) < 4:
            continue
        served = [vrf for vrf in vrfs
                  if any(_policy_matches(block, fvrf, local) for fvrf, local in contexts[vrf])]
        for vrf in served or _matched_fvrf(block, vrfs):
            claim(vrf, "IKEv2 Policy", position)

    # The kinds carried but not renamed are reported only where the config
    # defines them: an ACL name in a NAT rule is looked for as both a standard
    # and an extended ACL, and only one of them exists.
    object_owners = {key: owners for key, owners in object_owners.items()
                     if key[0] in RENAMED_KINDS or key in definitions}

    shared: List[SharedObject] = [
        SharedObject(name=name, kind=kind, vrfs=sorted(owners))
        for (kind, name), owners in sorted(object_owners.items())
        if len(owners) > 1
    ]
    shared_keys = {(s.kind, s.name) for s in shared}

    slices: List[VrfSlice] = []
    for vrf in vrfs:
        positions = sorted(owned[vrf])
        parts: List[str] = []
        line_numbers: List[int] = []

        # Blocks that sat on consecutive lines in the original (the entries
        # of one prefix-list, a run of static routes) stay together; a '!'
        # goes only where the original had a gap between them.
        previous_end = None
        for position in positions:
            block = blocks[position]
            if parts and previous_end is not None and block.line_numbers[0] == previous_end + 1:
                parts[-1] += "\n" + block.text
            else:
                parts.append(block.text)
            previous_end = block.line_numbers[-1]
            line_numbers.extend(block.line_numbers)
        # One block per BGP process, under its real header: the IPv4 and
        # IPv6 address-families of one VRF share a process and a header.
        by_process: Dict[str, List[ConfigBlock]] = {}
        for header, section in extra_sections.get(vrf, []):
            by_process.setdefault(header, []).append(section)
        for header, sections in by_process.items():
            parts.append(header + "\n" + "\n !\n".join(s.text for s in sections))
            for section in sections:
                line_numbers.extend(section.line_numbers)

        referenced: Dict[str, Set[str]] = {}
        for (kind, name), owners in object_owners.items():
            if vrf in owners:
                referenced.setdefault(kind, set()).add(name)

        warnings: List[str] = []
        if not positions:
            warnings.append(f"No configuration blocks found for VRF '{vrf}'.")
        for kind, name in sorted(shared_keys):
            if vrf in object_owners.get((kind, name), set()):
                others = [v for v in object_owners[(kind, name)] if v != vrf]
                note = (" — left unrenamed to avoid breaking them."
                        if kind in RENAMED_KINDS else ".")
                warnings.append(
                    f"{kind} '{name}' is also used by {', '.join(sorted(others))}{note}"
                )

        carries = sorted(owner for owner, carriers in transport.items() if vrf in carriers)
        if carries:
            warnings.append(
                f"{len(carries)} VRF(s) use '{vrf}' as tunnel transport "
                f"(tunnel vrf). Their tunnels are owned by them, not by '{vrf}'."
            )

        slices.append(VrfSlice(
            vrf_name=vrf,
            peer_name=extract_peer_name(vrf, config),
            config="\n!\n".join(parts),
            line_numbers=sorted(set(line_numbers)),
            referenced=referenced,
            warnings=warnings,
            transport_vrfs=transport.get(vrf, set()),
            carries=carries,
        ))

    claimed = {n for s in slices for n in s.line_numbers}
    global_lines = [line for number, line in enumerate(config.splitlines())
                    if number not in claimed]
    global_config = "\n".join(global_lines)

    return slices, shared, global_config


def global_table_tunnels(config: str) -> List[str]:
    """Tunnel interfaces that belong to no VRF, and so appear in no slice."""
    return _global_table_tunnels(parse_blocks(config))
