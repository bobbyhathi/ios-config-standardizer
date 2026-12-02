"""Turn a VRF's renames into IOS commands that apply them to a live router.

IOS cannot rename a prefix-list, route-map, ACL or crypto object. The safe
order is:

1. **Create** a copy of each object under its new name. Copies are made
   bottom-up (prefix-lists before the route-maps that match them, keyrings
   before the IKEv2 profiles that use them), and each copy already refers to
   the new names of what it uses.
2. **Repoint** every command that refers to an old name. Where IOS replaces
   the old reference when the new one is entered (``neighbor … route-map``,
   ``tunnel protection``, ``set transform-set``) only the new line is given.
   Where it adds instead (``match`` lines in a route-map) the new line comes
   first and the old is removed after it. Removing first would leave a
   ``permit`` entry with no match clause for a moment, and that permits
   everything.
3. **Remove** the old objects, top-down.

The copies are identical in content, so routing policy does not change at
any point. Two kinds of step do interrupt traffic and are marked in the
script: re-applying ``tunnel protection`` and replacing a NAT rule.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .blocks import parse_blocks
from .models import ChangeScript
from .redact import contains_redacted
from .renaming import apply_renames
from .slicing import DEFINITION_PATTERNS

Key = Tuple[str, str]

# Leaves first: everything an object refers to exists before it is created.
CREATE_ORDER = (
    "Prefix List", "Extended ACL", "NAT Pool", "Transform Set", "IKEv2 Keyring",
    "Route Map", "IKEv2 Profile", "IPSec Profile",
)

REMOVE_COMMAND = {
    "Prefix List": "no ip prefix-list {}",
    "Extended ACL": "no ip access-list extended {}",
    "NAT Pool": "no ip nat pool {}",
    "Transform Set": "no crypto ipsec transform-set {}",
    "IKEv2 Keyring": "no crypto ikev2 keyring {}",
    "Route Map": "no route-map {}",
    "IKEv2 Profile": "no crypto ikev2 profile {}",
    "IPSec Profile": "no crypto ipsec profile {}",
}


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _is_content(line: str) -> bool:
    return bool(line.strip()) and line.strip() != "!"


def _parents(lines: List[str], index: int) -> Tuple[str, ...]:
    """The lines that open the modes enclosing ``lines[index]``, outermost first."""
    chain: List[str] = []
    depth = _indent(lines[index])
    for j in range(index - 1, -1, -1):
        if depth == 0:
            break
        line = lines[j]
        if _is_content(line) and _indent(line) < depth:
            chain.insert(0, line)
            depth = _indent(line)
    return tuple(chain)


def build_change_script(
    config: str,
    vrf: str,
    line_numbers: Iterable[int],
    renames: Dict[Key, str],
    create: Optional[Set[Key]] = None,
    remove: Optional[Set[Key]] = None,
    notes: Optional[List[str]] = None,
) -> ChangeScript:
    """Write the commands that apply ``renames`` to the lines of one VRF.

    ``config`` is the whole original configuration and ``line_numbers`` the
    0-based lines of it that belong to the VRF: the slice is not used, since
    it lacks things the commands need, such as the BGP AS number.

    ``create`` and ``remove`` limit which objects this script creates and
    removes; by default, all of them. An object shared between VRFs is
    created by the first VRF's script and removed by the last one's, so no
    script removes an object another VRF still uses.
    """
    lines = config.splitlines()
    in_vrf = set(line_numbers)
    object_renames = {k: v for k, v in renames.items() if k[0] != "VRF"}
    create = set(object_renames) if create is None else create & set(object_renames)
    remove = set(object_renames) if remove is None else remove & set(object_renames)
    script = ChangeScript(vrf=vrf, text="", notes=list(notes or []))

    for (kind, original), new in sorted(renames.items()):
        if kind == "VRF":
            script.notes.append(
                f"VRF '{original}' would become '{new}'. That is not in the script: renaming "
                f"a VRF means removing it from every interface, which deletes their IP "
                f"addresses. Do it by hand in a maintenance window, if at all."
            )

    if not object_renames:
        script.text = f"! Nothing to change for VRF {vrf}.\n"
        return script

    # Where each renamed object is defined, and which lines those blocks cover.
    definitions: Dict[Key, List[str]] = {}
    definition_lines: Set[int] = set()
    for block in parse_blocks(config):
        if block.line_numbers[0] not in in_vrf:
            continue
        for kind, pattern in DEFINITION_PATTERNS.items():
            match = re.match(pattern, block.header, re.IGNORECASE)
            if match and (kind, match.group(1)) in object_renames:
                definitions.setdefault((kind, match.group(1)), []).append(block.text)
                definition_lines.update(block.line_numbers)

    out: List[str] = [
        f"! Change script for VRF {vrf}",
        "! Paste in configuration mode. Read it first: the steps marked DISRUPTIVE drop traffic.",
        "!",
    ]

    # -- 1. Create ---------------------------------------------------------
    out += ["! --- 1. Create the new objects: copies of the old, under the new names ---", "!"]
    for kind in CREATE_ORDER:
        for key in sorted(k for k in create if k[0] == kind):
            blocks = definitions.get(key)
            if not blocks:
                script.notes.append(
                    f"{kind} '{key[1]}' is referenced but not defined in this config, "
                    f"so no copy of it is made.")
                continue
            copy = "\n".join(apply_renames(text, object_renames) for text in blocks)
            if contains_redacted(copy):
                # Pasted as it is, IOS would take the placeholder as the key.
                script.notes.append(
                    f"The copy of {kind} '{key[1]}' as '{object_renames[key]}' contains secrets "
                    f"that were removed from the input. Type them in before running the script.")
                out.append("! FILL IN: secrets were removed from the input. Replace every "
                           "<REMOVED> below with the real value before running this.")
            out += [copy, "!"]

    # -- 2. Repoint --------------------------------------------------------
    out += ["! --- 2. Point everything at the new names ---", "!"]
    groups: List[Tuple[Tuple[str, ...], List[Tuple[str, str]]]] = []
    for index in sorted(in_vrf - definition_lines):
        if index >= len(lines):
            continue
        old = lines[index]
        new = apply_renames(old, object_renames)
        if new == old:
            continue
        chain = _parents(lines, index)
        if groups and groups[-1][0] == chain:
            groups[-1][1].append((old, new))
        else:
            groups.append((chain, [(old, new)]))

    for chain, changes in groups:
        out += list(chain)
        for old, new in changes:
            stripped = new.strip()
            pad = " " * _indent(new)
            if not chain:
                # A top-level command that names an object: in practice a NAT
                # rule. IOS cannot edit one in place; it is added and removed.
                reason = (f"replaces the NAT rule '{old.strip()}'. Translations using it are "
                          f"lost, and if any are active IOS asks to confirm the 'no' line, "
                          f"which a pasted script answers with its next line. Clear the "
                          f"translations first, or enter these two lines by hand.")
                script.disruptive.append(reason)
                out += [f"! DISRUPTIVE: {reason}", new, f"no {old.strip()}"]
            elif stripped.lower().startswith("match "):
                out += [new, f"{pad}no {old.strip()}"]
            elif stripped.lower().startswith("tunnel protection"):
                reason = (f"{chain[0].strip()}: re-applying tunnel protection renegotiates "
                          f"IPsec, and the tunnel drops until it comes back up.")
                script.disruptive.append(reason)
                out += [f"{pad}! DISRUPTIVE: {reason}", new]
            else:
                out.append(new)
        if any(line.strip().lower().startswith("address-family") for line in chain):
            out.append(" exit-address-family")
        out.append("!")

    # -- 3. Remove ---------------------------------------------------------
    out += ["! --- 3. Remove the old objects ---",
            "! IOS refuses to remove a crypto object that is still in use. If a line here",
            "! fails, something still points at the old name: find it before going on.",
            "!"]
    for kind in reversed(CREATE_ORDER):
        for key in sorted(k for k in remove if k[0] == kind):
            if key in definitions:
                out.append(REMOVE_COMMAND[kind].format(key[1]))
    out += ["!", "end"]

    script.text = "\n".join(out) + "\n"
    return script
