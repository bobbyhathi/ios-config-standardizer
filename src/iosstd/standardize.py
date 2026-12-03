"""The standardisation engine.

Names are chosen from what an object *does*, not from what it is currently
called: a prefix-list applied inbound from an external peer describes routes
arriving from that partner, and is named accordingly regardless of its current
name. That semantic approach is the core of the tool.

No Streamlit, no printing, no file IO — the engine is pure, so it can be tested
and driven from a CLI as easily as from the UI.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple, Union

from .conventions import NamingConventions, DEFAULT_CONVENTIONS, CaseStyle
from .discovery import (
    analyse_prefix_list_usage,
    classify_bgp_peers,
    extract_peer_name,
    find_default_route_lists,
    inventory_objects,
    neighbor_route_maps,
    prefix_list_contents,
)
from .models import (
    Replacement,
    SharedObject,
    StandardizeResult,
    WholeConfigResult,
)
from .changes import build_change_script
from .redact import redact_secrets
from .renaming import apply_renames, unique_name
from .slicing import RENAMED_KINDS, global_table_tunnels, slice_by_vrf


# A protected object: (kind, name), or a bare name meaning every kind.
ProtectedKey = Union[str, Tuple[str, str]]


def existing_names(config: str) -> Dict[str, Set[str]]:
    """Every object name in the config, by kind: names a rename must not reuse."""
    return {kind: set(names) for kind, names in inventory_objects(config).items()}


def _name(conventions: NamingConventions, case_style: CaseStyle, *parts: str) -> str:
    return conventions.cased("-".join(p for p in parts if p), case_style)


def standardize_config(
    config: str,
    conventions: NamingConventions = DEFAULT_CONVENTIONS,
    case_style: CaseStyle = "upper",
    vrf_name: Optional[str] = None,
    peer_name: Optional[str] = None,
    protected: Optional[Set[ProtectedKey]] = None,
    taken: Optional[Dict[str, Set[str]]] = None,
    assigned: Optional[Dict[Tuple[str, str], str]] = None,
) -> StandardizeResult:
    """Standardise the object names in a single VRF's configuration.

    ``protected`` objects, as ``(kind, name)`` or a bare name meaning every
    kind, are reported but never renamed: used for objects that other VRFs
    also depend on.

    ``taken`` and ``assigned`` let several calls share one namespace, which is
    what a router has. ``taken`` maps a kind to the names already in use; new
    names are added to it, so two VRFs cannot both be given the same name.
    ``assigned`` maps ``(kind, original)`` to the name an earlier call chose,
    so an object renamed in one VRF keeps that name in the next. Both are
    updated in place. Left out, they start from this config alone.
    """
    protected = protected or set()
    if taken is None:
        taken = existing_names(config)
    if assigned is None:
        assigned = {}
    peers = classify_bgp_peers(config, conventions)

    if vrf_name is None:
        from .discovery import discover_vrfs
        found = discover_vrfs(config)
        vrf_name = found[0] if found else None
    if peer_name is None and vrf_name:
        peer_name = extract_peer_name(vrf_name, config)

    result = StandardizeResult(
        config=config,
        vrf_name=vrf_name,
        peer_name=peer_name,
        bgp_peers=peers,
    )

    if not vrf_name:
        result.warnings.append("No VRF definition found — nothing to standardise.")
        return result

    peer = conventions.cased(peer_name or vrf_name, case_style)
    to_org = conventions.cased(conventions.to_org(), case_style)
    from_org = conventions.cased(conventions.from_org(), case_style)
    renames: Dict[Tuple[str, str], str] = {}

    def renamed(kind: str) -> Set[str]:
        return {name for k, name in renames if k == kind}

    def record(original: str, new: str, kind: str, reason: str) -> None:
        key = (kind, original)
        if key in protected or original in protected:
            return
        if key in renames:
            return
        if key in assigned:
            # Renamed already, in another VRF that shares it: keep that name,
            # or the VRFs would disagree about what the object is called.
            new, reason = assigned[key], f"{reason}; name already chosen in another VRF"
        elif original == new:
            return
        else:
            new = unique_name(new, taken.setdefault(kind, set()) - {original})
        if new == original:
            return
        renames[key] = new
        assigned[key] = new
        taken.setdefault(kind, set()).add(new)
        result.replacements.append(
            Replacement(original=original, new=new, kind=kind, reason=reason, vrf=vrf_name)
        )

    # -- 1. Default-route prefix-lists ---------------------------------
    # The partner is part of the name. Without it, every VRF's default-route
    # list got the same name, and on one router those would merge into a
    # single list carrying every VRF's entries.
    default_name = _name(conventions, case_style, conventions.prefix_list_prefix,
                         peer, conventions.default_route_component)
    for pl in sorted(find_default_route_lists(config)):
        record(pl, default_name, "Prefix List", "permits 0.0.0.0/0")

    # -- 2. Directional analysis ---------------------------------------
    usage = analyse_prefix_list_usage(config, conventions, peers)
    contents = prefix_list_contents(config, usage.all)
    already = renamed("Prefix List")

    # A default-route list carries 0.0.0.0/0 on every peering it touches, so
    # including it in the comparison below would flag NAT on every VRF. It is
    # named in step 1 and takes no further part.
    default_lists = find_default_route_lists(config)
    ext_in = usage.external_inbound - default_lists
    ext_out = usage.external_outbound - default_lists
    int_in = usage.internal_inbound - default_lists
    int_out = usage.internal_outbound - default_lists

    inbound = (ext_in | int_out) - already
    outbound = (int_in | ext_out) - already

    # -- 3. NAT detection ----------------------------------------------
    def merged(names: Set[str]) -> Set[str]:
        out: Set[str] = set()
        for n in names:
            out |= contents.get(n, set())
        return out

    nat_inbound = bool(ext_in and int_out and merged(ext_in) != merged(int_out))
    nat_outbound = bool(int_in and ext_out and merged(int_in) != merged(ext_out))
    result.nat_detected = nat_inbound or nat_outbound

    if nat_inbound:
        for pl in sorted(int_out - already):
            record(pl, _name(conventions, case_style, conventions.prefix_list_prefix,
                             conventions.nat_component, peer, to_org),
                   "Prefix List",
                   "translated addresses: external-in and internal-out sets differ")
    if nat_outbound:
        for pl in sorted(ext_out - already):
            record(pl, _name(conventions, case_style, conventions.prefix_list_prefix,
                             conventions.nat_component, from_org, peer),
                   "Prefix List",
                   "translated addresses: internal-in and external-out sets differ")

    # -- 4. Remaining prefix-lists by direction ------------------------
    for pl in sorted(inbound - renamed("Prefix List")):
        record(pl, _name(conventions, case_style, conventions.prefix_list_prefix, peer, to_org),
               "Prefix List", "filters routes arriving from the partner")
    for pl in sorted(outbound - renamed("Prefix List")):
        record(pl, _name(conventions, case_style, conventions.prefix_list_prefix, from_org, peer),
               "Prefix List", "filters routes advertised to the partner")

    # -- 5. Route-maps, named by the peering they serve ----------------
    applied: Dict[str, List[tuple]] = {}
    for kind, peer_list in (("internal", peers.internal), ("external", peers.external)):
        for neighbor in peer_list:
            for route_map, direction in neighbor_route_maps(config, neighbor).items():
                applied.setdefault(route_map, []).append((kind, direction, neighbor))

    for route_map in sorted(set(re.findall(r'^route-map\s+(\S+)\s+(?:permit|deny)',
                                           config, re.IGNORECASE | re.MULTILINE))
                            | set(applied)):
        if ("Route Map", route_map) in renames:
            continue
        uses = applied.get(route_map)
        if uses:
            peer_kind, direction, neighbor = uses[0]
            if direction == "in":
                component = conventions.in_component if peer_kind == "external" else conventions.internal_in_component
                new = _name(conventions, case_style, conventions.route_map_prefix,
                            peer, to_org, component) if peer_kind == "external" else \
                      _name(conventions, case_style, conventions.route_map_prefix,
                            from_org, peer, component)
            else:
                component = conventions.out_component if peer_kind == "external" else conventions.internal_out_component
                new = _name(conventions, case_style, conventions.route_map_prefix,
                            from_org, peer, component) if peer_kind == "external" else \
                      _name(conventions, case_style, conventions.route_map_prefix,
                            peer, to_org, component)
            reason = f"applied {direction}bound on {peer_kind} peer {neighbor}"
        else:
            new = _name(conventions, case_style, conventions.route_map_prefix,
                        peer, conventions.generic_component)
            reason = "defined but not applied to any BGP neighbour"
        record(route_map, new, "Route Map", reason)

    # -- 6. Crypto chain ------------------------------------------------
    crypto_specs = (
        (r'^crypto\s+ikev2\s+keyring\s+(\S+)', "IKEv2 Keyring", conventions.ike_key_prefix),
        (r'^crypto\s+ikev2\s+profile\s+(\S+)', "IKEv2 Profile", conventions.ike_profile_prefix),
        (r'^crypto\s+ipsec\s+transform-set\s+(\S+)', "Transform Set", conventions.transform_set_prefix),
        (r'^crypto\s+ipsec\s+profile\s+(\S+)', "IPSec Profile", conventions.ipsec_profile_prefix),
    )
    for pattern, kind, prefix in crypto_specs:
        for original in sorted(set(re.findall(pattern, config, re.IGNORECASE | re.MULTILINE))):
            record(original, _name(conventions, case_style, prefix, peer), kind,
                   f"{kind.lower()} for the {peer_name} tunnel")

    # -- 7. ACLs and NAT pools -----------------------------------------
    objects = inventory_objects(config)
    for original in sorted(objects.get("Extended ACL", set())):
        suffix = original.split('-')[-1] if '-' in original else "ACL"
        record(original, _name(conventions, case_style, conventions.acl_prefix, peer, suffix),
               "Extended ACL", "named after the VRF's partner")
    for original in sorted(objects.get("NAT Pool", set())):
        suffix = original.split('-')[-1] if '-' in original else "POOL"
        record(original, _name(conventions, case_style, conventions.nat_pool_prefix, peer, suffix),
               "NAT Pool", "named after the VRF's partner")

    # -- 8. The VRF itself ----------------------------------------------
    for original in sorted(set(re.findall(r'^(?:vrf\s+definition|ip\s+vrf)\s+(\S+)\s*$',
                                          config, re.IGNORECASE | re.MULTILINE))):
        record(original, conventions.cased(original, case_style), "VRF",
               "case normalised; VRF names are not otherwise rewritten")

    result.config = apply_renames(config, renames)
    result.skipped_shared = [
        SharedObject(name=name, kind=kind, vrfs=[])
        for kind, names in sorted(objects.items())
        for name in sorted(names)
        if (kind, name) in protected or name in protected
    ]
    return result


def standardize_whole_config(
    config: str,
    conventions: NamingConventions = DEFAULT_CONVENTIONS,
    case_style: CaseStyle = "upper",
    rename_shared: bool = False,
    redact: bool = False,
) -> WholeConfigResult:
    """Standardise every VRF in a complete router configuration.

    Objects reachable from more than one VRF are left alone unless
    ``rename_shared`` is set, since a name that suits one VRF is wrong for the
    others that share it.

    With ``redact``, secrets are removed before anything else happens, so no
    output carries them; ``redactions`` on the result says what was removed.

    Each VRF's result carries a ``change_script``: the IOS commands that make
    its renames on a live router.
    """
    redactions = []
    if redact:
        config, redactions = redact_secrets(config)

    slices, shared, global_config = slice_by_vrf(config)
    # Only what this tool would rename is worth reporting as "left unrenamed".
    shared = [item for item in shared if item.kind in RENAMED_KINDS]
    protected: Set[ProtectedKey] = set() if rename_shared else {(s.kind, s.name) for s in shared}

    # One namespace for the whole router: a name given in one VRF is taken
    # for every other, and an object shared between VRFs gets one name.
    taken = existing_names(config)
    assigned: Dict[Tuple[str, str], str] = {}

    whole = WholeConfigResult(
        slices=slices,
        shared_objects=shared,
        global_config=global_config,
        redactions=redactions,
    )

    for piece in slices:
        whole.results[piece.vrf_name] = standardize_config(
            piece.config,
            conventions=conventions,
            case_style=case_style,
            vrf_name=piece.vrf_name,
            peer_name=piece.peer_name,
            protected=protected,
            taken=taken,
            assigned=assigned,
        )
        # Per-slice warnings about shared objects are reported once, centrally.
        whole.warnings.extend(
            w for w in piece.warnings if "is also used by" not in w
        )

    _attach_change_scripts(whole, config)

    orphans = global_table_tunnels(config)
    if orphans:
        shown = ", ".join(orphans[:6]) + (" ..." if len(orphans) > 6 else "")
        whole.warnings.append(
            f"{len(orphans)} tunnel interface(s) are in the global routing table "
            f"(no 'vrf forwarding') and so appear in no VRF slice: {shown}"
        )

    if shared and not rename_shared:
        whole.warnings.insert(0, (
            f"{len(shared)} object(s) are shared between VRFs and were left unrenamed "
            f"(pass rename_shared=True to override):"
        ))
        for item in shared:
            whole.warnings.insert(1, f"  {item.describe()}")

    return whole


def _attach_change_scripts(whole: WholeConfigResult, config: str) -> None:
    """Give every VRF result the commands that make its renames on the router.

    An object renamed in several VRFs (only with ``rename_shared``) is created
    by the first of them and removed by the last, so running the scripts in
    order never removes an object a later VRF still points at.
    """
    first: Dict[Tuple[str, str], str] = {}
    last: Dict[Tuple[str, str], str] = {}
    for piece in whole.slices:
        for key in whole.results[piece.vrf_name].typed_rename_map:
            first.setdefault(key, piece.vrf_name)
            last[key] = piece.vrf_name

    for piece in whole.slices:
        vrf = piece.vrf_name
        renames = whole.results[vrf].typed_rename_map
        notes = []
        for key in sorted(renames):
            kind, name = key
            if kind == "VRF":
                continue
            if first[key] != vrf:
                notes.append(f"{kind} '{name}' is created by the script for VRF {first[key]}; "
                             f"run that one first.")
            if last[key] != vrf:
                notes.append(f"{kind} '{name}' is removed by the script for VRF {last[key]}, "
                             f"once every VRF that uses it has moved to the new name.")
        whole.results[vrf].change_script = build_change_script(
            config, vrf, piece.line_numbers, renames,
            create={k for k in renames if first.get(k) == vrf},
            remove={k for k in renames if last.get(k) == vrf},
            notes=notes,
        )
