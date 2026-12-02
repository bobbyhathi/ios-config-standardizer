"""Command-line entry point.

    iosstd standardise router.cfg --org ACME --out ./standardised
    iosstd inspect router.cfg
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .conventions import NamingConventions
from .exporters import to_csv, to_json, to_zip, unified_diff
from .slicing import slice_by_vrf
from .standardize import standardize_whole_config


def _conventions(args: argparse.Namespace) -> NamingConventions:
    base = NamingConventions.load(args.conventions) if args.conventions else NamingConventions()
    return base.with_overrides(org=args.org) if args.org else base


def cmd_inspect(args: argparse.Namespace) -> int:
    config = Path(args.config).read_text(encoding="utf-8", errors="replace")
    slices, shared, global_config = slice_by_vrf(config)

    print(f"{len(slices)} VRF(s) in {args.config}\n")
    for piece in slices:
        print(f"  {piece.vrf_name}  (peer: {piece.peer_name}, {piece.line_count} lines)")
        for kind, names in sorted(piece.referenced.items()):
            print(f"      {kind}: {', '.join(sorted(names))}")
    if shared:
        print(f"\n  {len(shared)} shared object(s):")
        for item in shared:
            print(f"      {item.describe()}")
    unclaimed = [l for l in global_config.splitlines() if l.strip() and l.strip() != "!"]
    print(f"\n  {len(unclaimed)} line(s) not attributable to any VRF")
    return 0


def cmd_standardise(args: argparse.Namespace) -> int:
    source = Path(args.config)
    config = source.read_text(encoding="utf-8", errors="replace")
    whole = standardize_whole_config(
        config,
        conventions=_conventions(args),
        case_style=args.case,
        rename_shared=args.rename_shared,
        redact=args.redact,
    )

    if whole.redactions:
        print(f"removed {len(whole.redactions)} secret(s) from the input before processing",
              file=sys.stderr)
    for warning in whole.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    if args.dry_run:
        for vrf, result in whole.results.items():
            print(f"\n=== {vrf} ({len(result.replacements)} renames) ===")
            # The type goes first: IOS names are per type, so the same
            # original name can appear twice, once for each type.
            width = max((len(r.kind) for r in result.replacements), default=0)
            for replacement in result.replacements:
                print(f"  {replacement.kind:<{width}}  {replacement.original}  ->  {replacement.new}")
                if args.verbose:
                    print(f"      {replacement.reason}")
        return 0

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    for vrf, result in whole.results.items():
        target = out / f"{vrf.replace('/', '_')}.cfg"
        target.write_text(result.config, encoding="utf-8")
        print(f"wrote {target}  ({len(result.replacements)} renames)")
        script = result.change_script
        if script is not None and script.has_changes:
            target = out / f"{vrf.replace('/', '_')}-change.txt"
            target.write_text(script.text, encoding="utf-8")
            print(f"wrote {target}  ({len(script.disruptive)} disruptive step(s))")
            for note in script.notes:
                print(f"      note: {note}")

    (out / "replacements.csv").write_text(
        to_csv([r for res in whole.results.values() for r in res.replacements]), encoding="utf-8")
    (out / "report.json").write_text(to_json(whole), encoding="utf-8")

    if args.zip:
        archive = out / f"{source.stem}-standardised.zip"
        archive.write_bytes(to_zip(whole, source_name=source.stem))
        print(f"wrote {archive}")

    if args.diff:
        for vrf, result in whole.results.items():
            slice_source = next(s.config for s in whole.slices if s.vrf_name == vrf)
            (out / f"{vrf.replace('/', '_')}.diff").write_text(
                unified_diff(slice_source, result.config, vrf), encoding="utf-8")

    print(f"\n{whole.total_replacements} rename(s) across {len(whole.results)} VRF(s)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="iosstd", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    inspect = sub.add_parser("inspect", help="show the VRFs and shared objects in a config")
    inspect.add_argument("config")
    inspect.set_defaults(func=cmd_inspect)

    run = sub.add_parser("standardise", aliases=["standardize"],
                         help="rewrite object names across every VRF")
    run.add_argument("config")
    run.add_argument("--org", help="your organisation's short code, e.g. ACME")
    run.add_argument("--conventions", help="path to a conventions JSON file")
    run.add_argument("--case", choices=["upper", "lower", "original"], default="upper")
    run.add_argument("--out", default="./standardised", help="output directory")
    run.add_argument("--rename-shared", action="store_true",
                     help="also rename objects shared between VRFs (unsafe)")
    run.add_argument("--dry-run", action="store_true", help="print renames, write nothing")
    run.add_argument("--diff", action="store_true", help="also write unified diffs")
    run.add_argument("--zip", action="store_true", help="also write a zip bundle")
    run.add_argument("--redact", action="store_true",
                     help="remove secrets (keys, passwords, communities) from every output")
    run.add_argument("-v", "--verbose", action="store_true")
    run.set_defaults(func=cmd_standardise)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
