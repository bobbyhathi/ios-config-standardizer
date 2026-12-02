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


# ---- naming safety ----------------------------------------------------
#
# Regression tests for three ways a rename could change routing or misname
# objects: a VRF whose name starts another VRF's name, kinds that share a
# name, and two VRFs given the same name for different objects.

def test_vrf_name_that_prefixes_another_does_not_claim_its_config():
    config = (
        "vrf definition CUST\n!\nvrf definition CUST-B\n!\n"
        "interface Tunnel1\n vrf forwarding CUST-B\n tunnel protection ipsec profile prof-b\n!\n"
        "crypto ipsec profile prof-b\n set transform-set ts-b\n!\n"
        "ip route vrf CUST-B 10.0.0.0 255.0.0.0 192.0.2.1\n"
    )
    slices, shared, _ = slice_by_vrf(config)
    cust = next(s for s in slices if s.vrf_name == "CUST")
    assert "Tunnel1" not in cust.config
    assert "ip route" not in cust.config
    assert cust.referenced == {}
    assert shared == []


_SAME_NAME_CONFIG = (
    "vrf definition VTI-VRF-NW\n!\n"
    "router bgp 65000\n address-family ipv4 vrf VTI-VRF-NW\n"
    "  neighbor 10.0.0.2 remote-as 64500\n  neighbor 10.0.0.2 route-map NW-IN in\n"
    " exit-address-family\n!\n"
    "route-map NW-IN permit 10\n match ip address prefix-list NW-IN\n!\n"
    "ip prefix-list NW-IN seq 5 permit 203.0.113.0/24\n"
)


def test_route_map_and_prefix_list_with_one_name_are_renamed_separately():
    whole = standardize_whole_config(_SAME_NAME_CONFIG, NamingConventions(org="ACME"))
    result = whole.results["VTI-VRF-NW"]
    assert result.typed_rename_map == {
        ("Prefix List", "NW-IN"): "PL-NW-TO-ACME",
        ("Route Map", "NW-IN"): "RM-NW-TO-ACME-IN",
    }
    assert "route-map RM-NW-TO-ACME-IN permit 10" in result.config
    assert "match ip address prefix-list PL-NW-TO-ACME" in result.config
    assert "neighbor 10.0.0.2 route-map RM-NW-TO-ACME-IN in" in result.config


def test_protecting_one_kind_leaves_the_other_kind_renameable():
    result = standardize_config(_SAME_NAME_CONFIG, NamingConventions(org="ACME"),
                                protected={("Prefix List", "NW-IN")})
    assert result.typed_rename_map == {("Route Map", "NW-IN"): "RM-NW-TO-ACME-IN"}
    assert "match ip address prefix-list NW-IN" in result.config


def test_renames_touch_only_object_references():
    config = (
        "vrf definition VTI-VRF-FAB\n!\n"
        "crypto ikev2 keyring FAB\n peer FAB\n  address 198.51.100.1\n!\n"
        "interface Tunnel5\n description link to FAB\n vrf forwarding VTI-VRF-FAB\n"
        " tunnel protection ipsec profile p\n!\n"
        "crypto ipsec profile p\n set ikev2-profile ip1\n!\n"
        "crypto ikev2 profile ip1\n keyring local FAB\n"
    )
    out = standardize_config(config, NamingConventions(org="ACME")).config
    assert "crypto ikev2 keyring IKE2-KEY-FAB" in out
    assert "keyring local IKE2-KEY-FAB" in out
    assert " peer FAB\n" in out
    assert "description link to FAB" in out


def test_names_are_unique_across_the_router():
    config = (
        "vrf definition VTI-VRF-A\n!\nvrf definition VTI-VRF-B\n!\n"
        "router bgp 65000\n"
        " address-family ipv4 vrf VTI-VRF-A\n"
        "  neighbor 10.0.0.2 remote-as 64500\n  neighbor 10.0.0.2 route-map a-out out\n"
        " exit-address-family\n !\n"
        " address-family ipv4 vrf VTI-VRF-B\n"
        "  neighbor 10.1.0.2 remote-as 64501\n  neighbor 10.1.0.2 route-map b-out out\n"
        " exit-address-family\n!\n"
        "route-map a-out permit 10\n match ip address prefix-list a-default\n!\n"
        "route-map b-out permit 10\n match ip address prefix-list b-default\n!\n"
        "ip prefix-list a-default seq 5 permit 0.0.0.0/0\n"
        "ip prefix-list b-default seq 5 permit 0.0.0.0/0\n"
        "ip prefix-list b-default seq 10 permit 10.99.0.0/16\n"
    )
    whole = standardize_whole_config(config, NamingConventions(org="ACME"))
    new_names = [(r.kind, r.new) for res in whole.results.values() for r in res.replacements]
    assert len(new_names) == len(set(new_names))
    assert whole.results["VTI-VRF-A"].rename_map["a-default"] == "PL-A-DEFAULT-ROUTE"
    assert whole.results["VTI-VRF-B"].rename_map["b-default"] == "PL-B-DEFAULT-ROUTE"


def test_new_name_never_reuses_an_existing_name():
    # PL-NW-TO-ACME already exists and is not part of the VRF, so the list
    # that would be given that name must get another.
    config = _SAME_NAME_CONFIG + "ip prefix-list PL-NW-TO-ACME seq 5 permit 198.51.100.0/24\n"
    whole = standardize_whole_config(config, NamingConventions(org="ACME"))
    renames = whole.results["VTI-VRF-NW"].typed_rename_map
    assert renames[("Prefix List", "NW-IN")] == "PL-NW-TO-ACME-2"


def test_forced_shared_rename_gives_one_name_in_every_vrf(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="ACME"),
                                     rename_shared=True)
    chosen = {r.rename_map["our-advertised-ranges"] for r in whole.results.values()
              if "our-advertised-ranges" in r.rename_map}
    assert len(chosen) == 1


def test_rerun_on_standardised_config_changes_nothing(multi_vrf_config):
    conventions = NamingConventions(org="ACME")
    first = standardize_whole_config(multi_vrf_config, conventions)
    shared = {(s.kind, s.name) for s in first.shared_objects}
    for vrf, result in first.results.items():
        again = standardize_config(result.config, conventions, vrf_name=vrf, protected=shared)
        assert again.replacements == []


def test_slice_keeps_the_bgp_process_header(multi_vrf_config):
    # A bare 'router bgp' is not valid IOS: the AS number has to come along.
    slices, _, _ = slice_by_vrf(multi_vrf_config)
    for piece in slices:
        lines = piece.config.splitlines()
        assert "router bgp" not in lines
        assert "router bgp 65000" in lines


def test_ipv4_and_ipv6_families_share_one_process_header():
    config = (
        "vrf definition RED\n!\n"
        "router bgp 65000\n"
        " address-family ipv4 vrf RED\n  neighbor 10.0.0.2 remote-as 64500\n exit-address-family\n !\n"
        " address-family ipv6 vrf RED\n  neighbor 2001:db8::2 remote-as 64500\n exit-address-family\n!\n"
    )
    slices, _, _ = slice_by_vrf(config)
    text = slices[0].config
    assert text.count("router bgp 65000") == 1
    assert text.index("address-family ipv4 vrf RED") < text.index("address-family ipv6 vrf RED")


def test_entries_of_one_prefix_list_stay_together(multi_vrf_config):
    # In the original the two entries are on consecutive lines, with no '!'
    # between them; the slice keeps it that way.
    slices, _, _ = slice_by_vrf(multi_vrf_config)
    northwind = slices[0].config
    assert ("ip prefix-list northwind-networks seq 5 permit 203.0.113.0/26\n"
            "ip prefix-list northwind-networks seq 10 permit 203.0.113.64/26") in northwind


def test_a_bang_in_the_original_is_kept_between_blocks(multi_vrf_config):
    slices, _, _ = slice_by_vrf(multi_vrf_config)
    northwind = slices[0].config
    assert "permit 0.0.0.0/0\n!\nip prefix-list northwind-networks" in northwind
