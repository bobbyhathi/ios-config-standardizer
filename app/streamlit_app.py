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
    if not uploads:
        st.info("Upload a configuration to begin. The `examples/` folder has two synthetic ones.")
        return

    for upload in uploads:
        source = upload.read().decode("utf-8", errors="replace")
        whole = standardize_whole_config(source, conventions, case_style, rename_shared)

        st.header(upload.name)

        columns = st.columns(4)
        columns[0].metric("VRFs", len(whole.results))
        columns[1].metric("Renames", whole.total_replacements)
        columns[2].metric("Shared objects", len(whole.shared_objects))
        columns[3].metric(
            "NAT detected", sum(1 for r in whole.results.values() if r.nat_detected))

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
                        use_container_width=True, hide_index=True,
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

                st.download_button(
                    f"Download {vrf}.cfg", result.config, file_name=f"{vrf}.cfg",
                    key=f"dl-{upload.name}-{vrf}",
                )

        st.divider()
        exports = st.columns(3)
        all_replacements = [r for res in whole.results.values() for r in res.replacements]
        exports[0].download_button(
            "replacements.csv", to_csv(all_replacements),
            file_name=f"{Path(upload.name).stem}-replacements.csv", key=f"csv-{upload.name}")
        exports[1].download_button(
            "report.json", to_json(whole),
            file_name=f"{Path(upload.name).stem}-report.json", key=f"json-{upload.name}")
        exports[2].download_button(
            "Everything (.zip)", to_zip(whole, Path(upload.name).stem),
            file_name=f"{Path(upload.name).stem}-standardised.zip", key=f"zip-{upload.name}")


if __name__ == "__main__":
    main()
