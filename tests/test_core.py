"""Tests for the standardisation core.

Fixtures are entirely synthetic: fictional partner names (Northwind, Contoso,
Fabrikam) and documentation-range addressing from RFC 5737 / RFC 1918.
"""
import pytest

from iosstd import (
    NamingConventions,
    discover_vrfs,
    classify_bgp_peers,
    slice_by_vrf,
    standardize_config,
    standardize_whole_config,
)
from iosstd.blocks import parse_blocks
from iosstd.discovery import extract_peer_name, find_default_route_lists
from iosstd.renaming import apply_renames, unique_name


# ---- block parsing ----------------------------------------------------

def test_indented_bang_does_not_close_a_block():
    config = "router bgp 65000\n !\n address-family ipv4 vrf RED\n  neighbor 1.1.1.1 remote-as 2\n exit-address-family\n!\n"
    blocks = parse_blocks(config)
    assert len(blocks) == 1
    assert "neighbor 1.1.1.1" in blocks[0].text


def test_top_level_bang_closes_a_block():
    blocks = parse_blocks("interface Tunnel1\n ip address 1.1.1.1 255.255.255.255\n!\nhostname R1\n")
    assert [b.header for b in blocks] == ["interface Tunnel1", "hostname R1"]


# ---- discovery --------------------------------------------------------

def test_discovers_every_vrf(multi_vrf_config):
    assert discover_vrfs(multi_vrf_config) == ["VTI-VRF-NORTHWIND", "VTI-VRF-CONTOSO"]


@pytest.mark.parametrize("vrf,expected", [
    ("VTI-VRF-NORTHWIND", "NORTHWIND"),
    ("vti-vrf-contoso", "contoso"),
    ("EXTRANET-ACME", "ACME"),
    ("SIMPLE", "SIMPLE"),
])
def test_peer_name_extraction(vrf, expected):
    assert extract_peer_name(vrf) == expected


def test_internal_peers_identified_by_description(multi_vrf_config):
    peers = classify_bgp_peers(multi_vrf_config)
    assert "172.16.101.2" in peers.internal
    assert "10.101.0.2" in peers.external


def test_internal_markers_are_configurable(multi_vrf_config):
    none_match = NamingConventions(internal_peer_markers=["NOTHING-MATCHES"])
    peers = classify_bgp_peers(multi_vrf_config, none_match)
    assert peers.internal == []


def test_finds_default_route_lists(multi_vrf_config):
    assert find_default_route_lists(multi_vrf_config) == {"DEFAULT-ONLY"}


# ---- renaming ---------------------------------------------------------

def test_rename_does_not_corrupt_longer_names():
    config = "ip prefix-list PL-A seq 5 permit 10.0.0.0/8\nip prefix-list PL-A-NAT seq 5 permit 10.1.0.0/16\n"
    out = apply_renames(config, {"PL-A": "PL-RENAMED"})
    assert "PL-RENAMED seq" in out
    assert "PL-A-NAT" in out
    assert "PL-RENAMED-NAT" not in out


def test_unique_name_suffixes_on_collision():
    assert unique_name("PL-X", set()) == "PL-X"
    assert unique_name("PL-X", {"PL-X"}) == "PL-X-2"
    assert unique_name("PL-X", {"PL-X", "PL-X-2"}) == "PL-X-3"


# ---- slicing ----------------------------------------------------------

def test_slices_one_config_per_vrf(multi_vrf_config):
    slices, _shared, _global = slice_by_vrf(multi_vrf_config)
    assert [s.vrf_name for s in slices] == ["VTI-VRF-NORTHWIND", "VTI-VRF-CONTOSO"]
    for piece in slices:
        assert piece.line_count > 0


def test_slice_follows_the_crypto_chain(multi_vrf_config):
    slices, _, _ = slice_by_vrf(multi_vrf_config)
    northwind = slices[0]
    assert northwind.referenced["IPSec Profile"] == {"ipsec-prof-nw"}
    assert northwind.referenced["IKEv2 Keyring"] == {"nw-keys"}


def test_slices_do_not_leak_between_vrfs(multi_vrf_config):
    slices, _, _ = slice_by_vrf(multi_vrf_config)
    northwind, contoso = slices
    assert "CONTOSO" not in northwind.config.upper()
    assert "NORTHWIND" not in contoso.config.upper()


def test_shared_objects_are_detected(multi_vrf_config):
    _slices, shared, _ = slice_by_vrf(multi_vrf_config)
    names = {s.name for s in shared}
    assert names == {"DEFAULT-ONLY", "our-advertised-ranges"}


# ---- standardisation --------------------------------------------------

def test_route_maps_named_from_the_peering_they_serve(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="ACME"))
    renames = whole.results["VTI-VRF-NORTHWIND"].rename_map
    assert renames["nw-in-filter"] == "RM-NORTHWIND-TO-ACME-IN"
    assert renames["nw-out-filter"] == "RM-ACME-TO-NORTHWIND-OUT"
    assert renames["LSW-IN-NW"] == "RM-ACME-TO-NORTHWIND-INT-IN"


def test_shared_objects_are_not_renamed(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="ACME"))
    for result in whole.results.values():
        assert "our-advertised-ranges" not in result.rename_map
        assert "DEFAULT-ONLY" not in result.rename_map


def test_shared_objects_renamed_when_forced(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="ACME"),
                                     rename_shared=True)
    renamed = any("our-advertised-ranges" in r.rename_map for r in whole.results.values())
    assert renamed


def test_org_code_flows_through_every_name(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="GLOBEX"))
    all_new = [r.new for res in whole.results.values() for r in res.replacements]
    assert any("GLOBEX" in n for n in all_new)
    assert not any("ACME" in n for n in all_new)


def test_lowercase_style(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="acme"),
                                     case_style="lower")
    all_new = [r.new for res in whole.results.values() for r in res.replacements]
    assert all(n == n.lower() for n in all_new)


def test_no_nat_flagged_when_prefix_sets_match(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="ACME"))
    assert not any(r.nat_detected for r in whole.results.values())


def test_nat_detected_when_prefix_sets_differ(nat_config):
    whole = standardize_whole_config(nat_config, NamingConventions(org="ACME"))
    result = whole.results["VTI-VRF-FABRIKAM"]
    assert result.nat_detected
    assert any(r.kind == "NAT Pool" for r in result.replacements)


def test_every_replacement_carries_a_reason(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="ACME"))
    for result in whole.results.values():
        for replacement in result.replacements:
            assert replacement.reason, f"{replacement.original} has no reason"


def test_output_config_contains_no_original_names(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="ACME"))
    for result in whole.results.values():
        for replacement in result.replacements:
            assert replacement.original not in result.config


def test_empty_config_is_handled():
    result = standardize_config("", NamingConventions())
    assert result.replacements == []
    assert result.warnings


# ---- front-door / transport VRF topology ------------------------------
#
# Regression tests for a real-world shape: a partner tunnel sits in its own
# VRF (vrf forwarding) but resolves its outer destination in a shared
# underlay VRF (tunnel vrf). Treating the latter as ownership made the
# front-door VRF appear to own every tunnel's crypto chain on the box.

def test_transport_vrf_does_not_own_partner_tunnels(front_door_config):
    slices, shared, _ = slice_by_vrf(front_door_config)
    transit = next(s for s in slices if s.vrf_name == "VTI-TRANSIT")
    assert "NORTHWIND-IPSEC-PROFILE" not in transit.config
    assert "CONTOSO-IPSEC-PROFILE" not in transit.config
    assert transit.referenced.get("IPSec Profile", set()) == set()


def test_crypto_chain_belongs_to_the_owning_vrf(front_door_config):
    slices, _, _ = slice_by_vrf(front_door_config)
    northwind = next(s for s in slices if s.vrf_name == "EXTRANET-NORTHWIND")
    assert northwind.referenced["IPSec Profile"] == {"NORTHWIND-IPSEC-PROFILE"}
    assert northwind.referenced["IKEv2 Keyring"] == {"NORTHWIND-VTI"}
    assert northwind.referenced["Transform Set"] == {"NORTHWIND-TRANSFORM"}


def test_front_door_vrf_is_identified(front_door_config):
    slices, _, _ = slice_by_vrf(front_door_config)
    transit = next(s for s in slices if s.vrf_name == "VTI-TRANSIT")
    assert transit.is_front_door
    assert sorted(transit.carries) == ["EXTRANET-CONTOSO", "EXTRANET-NORTHWIND"]


def test_owning_vrf_records_its_transport(front_door_config):
    slices, _, _ = slice_by_vrf(front_door_config)
    northwind = next(s for s in slices if s.vrf_name == "EXTRANET-NORTHWIND")
    assert northwind.transport_vrfs == {"VTI-TRANSIT"}
    assert not northwind.is_front_door


def test_transport_topology_produces_no_false_sharing(front_door_config):
    _slices, shared, _ = slice_by_vrf(front_door_config)
    crypto_kinds = {"IKEv2 Keyring", "IKEv2 Profile", "IPSec Profile", "Transform Set"}
    assert [s for s in shared if s.kind in crypto_kinds] == []


def test_global_table_tunnels_are_reported(front_door_config):
    from iosstd.slicing import global_table_tunnels
    assert global_table_tunnels(front_door_config) == ["Tunnel999"]


def test_whole_config_warns_about_global_table_tunnels(front_door_config):
    whole = standardize_whole_config(front_door_config, NamingConventions(org="ACME"))
    assert any("global routing table" in w for w in whole.warnings)
