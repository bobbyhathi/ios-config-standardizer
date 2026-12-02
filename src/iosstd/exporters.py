"""Turn results into the formats people actually need to hand over."""
from __future__ import annotations

import csv
import difflib
import io
import json
import zipfile
from typing import Dict, Iterable, List

from .models import Replacement, StandardizeResult, WholeConfigResult


def replacements_to_rows(replacements: Iterable[Replacement]) -> List[Dict[str, str]]:
    return [r.as_row() for r in replacements]


def to_csv(replacements: Iterable[Replacement]) -> str:
    rows = replacements_to_rows(replacements)
    if not rows:
        return ""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def to_json(whole: WholeConfigResult) -> str:
    payload = {
        "vrfs": [
            {
                "vrf": vrf,
                "peer": result.peer_name,
                "nat_detected": result.nat_detected,
                "bgp_peers": {
                    "internal": result.bgp_peers.internal,
                    "external": result.bgp_peers.external,
                },
                "replacements": replacements_to_rows(result.replacements),
                "warnings": result.warnings,
                "change_script": {
                    "disruptive": result.change_script.disruptive,
                    "notes": result.change_script.notes,
                } if result.change_script else None,
            }
            for vrf, result in whole.results.items()
        ],
        "shared_objects": [
            {"name": s.name, "kind": s.kind, "vrfs": s.vrfs} for s in whole.shared_objects
        ],
        "warnings": whole.warnings,
        # Where secrets were and what they were; never the values.
        "redactions": [{"line": r.line, "what": r.what} for r in whole.redactions],
    }
    return json.dumps(payload, indent=2)


def to_yaml(whole: WholeConfigResult) -> str:
    """YAML without a hard dependency on PyYAML."""
    try:
        import yaml  # type: ignore
        return yaml.safe_dump(json.loads(to_json(whole)), sort_keys=False, width=100)
    except ImportError:
        return to_json(whole)


def unified_diff(original: str, standardized: str, filename: str = "config") -> str:
    return "\n".join(difflib.unified_diff(
        original.splitlines(),
        standardized.splitlines(),
        fromfile=f"{filename} (original)",
        tofile=f"{filename} (standardised)",
        lineterm="",
        n=3,
    ))


def diff_stats(original: str, standardized: str) -> Dict[str, int]:
    matcher = difflib.SequenceMatcher(None, original.splitlines(), standardized.splitlines())
    added = removed = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "delete"):
            removed += i2 - i1
        if tag in ("replace", "insert"):
            added += j2 - j1
    return {"added": added, "removed": removed}


def to_zip(whole: WholeConfigResult, source_name: str = "router") -> bytes:
    """One archive containing every VRF's standardised config plus the report."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for vrf, result in whole.results.items():
            safe = vrf.replace("/", "_")
            archive.writestr(f"{source_name}/{safe}.cfg", result.config)
            if result.change_script and result.change_script.has_changes:
                archive.writestr(f"{source_name}/{safe}-change.txt", result.change_script.text)
        archive.writestr(f"{source_name}/replacements.csv",
                         to_csv([r for res in whole.results.values() for r in res.replacements]))
        archive.writestr(f"{source_name}/report.json", to_json(whole))
        if whole.global_config.strip():
            archive.writestr(f"{source_name}/_unclaimed.cfg", whole.global_config)
    return buffer.getvalue()
