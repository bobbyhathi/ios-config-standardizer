"""Streamlit front end for iosstd.

Run with::

    streamlit run app/streamlit_app.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from iosstd import NamingConventions, standardize_whole_config  # noqa: E402
from iosstd.exporters import diff_stats, to_csv, to_json, to_zip, unified_diff  # noqa: E402

st.set_page_config(page_title="IOS Config Standardizer", page_icon="🔧", layout="wide")

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"

# One line each on what makes the file interesting. A sample config is only
# useful as a demo if you know what you are meant to notice in it.
EXAMPLE_BLURBS = {
    "multi_vrf_router.cfg": "Three VRFs with partner peerings — the ordinary case.",
    "nat_vrf_router.cfg": "A VRF doing NAT, inferred by comparing the prefix lists.",
    "front_door_router.cfg": "A front-door VRF carrying other VRFs’ tunnels — the case "
                             "that makes shared-object detection hard.",
}


def example_configs() -> dict[str, Path]:
    """The synthetic configs that ship with the tool.

    Read from disk rather than listed in code, so dropping a new one into
    examples/ is all it takes. A hosted deployment has no filesystem anyone
    can browse, so without this the empty state pointed at a folder the
    visitor had no way to reach.
    """
    if not EXAMPLES_DIR.is_dir():
        return {}
    found = {path.name: path for path in sorted(EXAMPLES_DIR.glob("*.cfg"))}
    # Ordinary case first: whoever clicks without reading wants the one that
    # shows the tool doing its everyday job, not the awkward edge case.
    order = ["multi_vrf_router.cfg", "nat_vrf_router.cfg", "front_door_router.cfg"]
    ranked = sorted(found, key=lambda n: (order.index(n) if n in order else len(order), n))
    return {n: found[n] for n in ranked}


def sidebar_conventions() -> tuple[NamingConventions, str, bool]:
    st.sidebar.header("Naming conventions")
    org = st.sidebar.text_input(
        "Organisation code", value=st.session_state.get("org", "ORG"),
        help="Used in every generated name, e.g. PL-PARTNER-TO-ACME.",
    )
    st.session_state["org"] = org

    case_style = st.sidebar.radio("Case", ["upper", "lower", "original"], horizontal=True)

    with st.sidebar.expander("Object prefixes"):
        defaults = NamingConventions()
        overrides = {
            field: st.text_input(field.replace("_", " ").title(), value=getattr(defaults, field))
            for field in (
                "route_map_prefix", "prefix_list_prefix", "acl_prefix", "nat_pool_prefix",
                "ike_profile_prefix", "ike_key_prefix", "ipsec_profile_prefix",
                "transform_set_prefix",
            )
        }

    with st.sidebar.expander("Internal peer detection"):
        markers = st.text_area(
            "Description markers (one per line)",
            value="\n".join(NamingConventions().internal_peer_markers),
            help="A BGP neighbour whose description or route-map contains one of "
                 "these is treated as internal rather than as a partner.",
        )
        overrides["internal_peer_markers"] = [m.strip() for m in markers.splitlines() if m.strip()]

    rename_shared = st.sidebar.checkbox(
        "Rename objects shared between VRFs", value=False,
        help="Unsafe: a name chosen for one VRF will be wrong for the others.",
    )

    return NamingConventions(org=org, **overrides), case_style, rename_shared


def main() -> None:
    st.title("IOS Config Standardizer")
    st.caption(
        "Give it a whole router configuration. It finds every VRF, works out what each "
        "object *does* from the peerings it serves, and renames it to your convention."
    )

    conventions, case_style, rename_shared = sidebar_conventions()

    uploads = st.file_uploader(
        "Configuration files", type=["cfg", "txt", "conf", "log"], accept_multiple_files=True,
        help="A full router config, or a single VRF's config — both work.",
    )
    st.caption(
        ":material/lock: Secrets (pre-shared keys, passwords, SNMP communities and server "
        "keys) are removed as soon as a file arrives, before anything is processed or shown, "
        "so no output contains them. The file itself still reaches the server: for a real "
        "device config, consider running the tool on your own machine."
    )

    samples = example_configs()

    # (name, text) pairs whatever the source, so everything below this point
    # is indifferent to whether it is looking at an upload or a sample.
    documents: list[tuple[str, str]] = []

    if uploads:
        st.session_state.pop("sample", None)
        documents = [(u.name, u.read().decode("utf-8", errors="replace")) for u in uploads]
    elif samples:
        st.caption("No config to hand? Try one of the synthetic ones that ship with the tool.")
        picker, button = st.columns([4, 1])
        choice = picker.selectbox(
            "Sample configuration",
            list(samples),
            format_func=lambda n: f"{n} — {EXAMPLE_BLURBS.get(n, '')}".rstrip(" —"),
            label_visibility="collapsed",
        )
        button.button(
            "Load sample",
            on_click=lambda: st.session_state.update(sample=choice),
        )
        loaded = st.session_state.get("sample")
        if loaded in samples:
            documents = [(loaded, samples[loaded].read_text(encoding="utf-8", errors="replace"))]

    if not documents:
        st.info("Upload a configuration to begin, or load one of the samples above.")
        return

    for name, source in documents:
        # Always redact here: this app may be hosted, and every output (diffs,
        # change scripts, downloads) would otherwise carry the keys.
        whole = standardize_whole_config(source, conventions, case_style, rename_shared,
                                         redact=True)

        st.header(name)

        columns = st.columns(4)
        columns[0].metric("VRFs", len(whole.results))
        columns[1].metric("Renames", whole.total_replacements)
        columns[2].metric("Shared objects", len(whole.shared_objects))
        columns[3].metric(
            "NAT detected", sum(1 for r in whole.results.values() if r.nat_detected))

        if whole.redactions:
            with st.expander(f":material/lock: {len(whole.redactions)} secret(s) removed "
                             f"before processing"):
                st.table([{"Line": r.line, "Secret": r.what} for r in whole.redactions])

        if whole.shared_objects and not rename_shared:
            with st.expander(f"⚠️ {len(whole.shared_objects)} object(s) left unrenamed", expanded=True):
                st.write(
                    "These are referenced by more than one VRF. Renaming one to suit a "
                    "single VRF would silently change the others."
                )
                for item in whole.shared_objects:
                    st.write(f"- {item.describe()}")

        if not whole.results:
            st.warning("No VRFs found in this file.")
            continue

        tabs = st.tabs(list(whole.results))
        for tab, (vrf, result) in zip(tabs, whole.results.items()):
            with tab:
                st.subheader(f"{vrf} → partner **{result.peer_name}**")
                meta = st.columns(3)
                meta[0].write(f"**External peers:** {', '.join(result.bgp_peers.external) or '—'}")
                meta[1].write(f"**Internal peers:** {', '.join(result.bgp_peers.internal) or '—'}")
                meta[2].write(f"**NAT:** {'detected' if result.nat_detected else 'not detected'}")

                if result.replacements:
                    st.dataframe(
                        [r.as_row() for r in result.replacements],
                        hide_index=True,
                    )
                else:
                    st.info("Nothing to rename in this VRF.")

                slice_source = next(
                    (s.config for s in whole.slices if s.vrf_name == vrf), source)
                stats = diff_stats(slice_source, result.config)
                with st.expander(f"Diff (+{stats['added']} / -{stats['removed']})"):
                    st.code(unified_diff(slice_source, result.config, vrf) or "(no changes)",
                            language="diff")
                with st.expander("Standardised configuration"):
                    st.code(result.config, language="text")

                script = result.change_script
                if script is not None and script.has_changes:
                    label = "Change script for the router"
                    if script.disruptive:
                        label += f" ({len(script.disruptive)} disruptive step(s))"
                    with st.expander(label):
                        st.caption(
                            "IOS cannot rename objects. This copies each one under its new "
                            "name, points everything at the copy, then removes the old one."
                        )
                        for step in script.disruptive:
                            st.warning(step, icon=":material/warning:")
                        for note in script.notes:
                            st.info(note, icon=":material/edit_note:")
                        st.code(script.text, language="text")

                with st.container(horizontal=True):
                    st.download_button(
                        f"Download {vrf}.cfg", result.config, file_name=f"{vrf}.cfg",
                        key=f"dl-{name}-{vrf}",
                    )
                    if script is not None and script.has_changes:
                        st.download_button(
                            f"Download {vrf}-change.txt", script.text,
                            file_name=f"{vrf}-change.txt", key=f"dl-change-{name}-{vrf}",
                        )

        st.divider()
        exports = st.columns(3)
        all_replacements = [r for res in whole.results.values() for r in res.replacements]
        exports[0].download_button(
            "replacements.csv", to_csv(all_replacements),
            file_name=f"{Path(name).stem}-replacements.csv", key=f"csv-{name}")
        exports[1].download_button(
            "report.json", to_json(whole),
            file_name=f"{Path(name).stem}-report.json", key=f"json-{name}")
        exports[2].download_button(
            "Everything (.zip)", to_zip(whole, Path(name).stem),
            file_name=f"{Path(name).stem}-standardised.zip", key=f"zip-{name}")


if __name__ == "__main__":
    main()
