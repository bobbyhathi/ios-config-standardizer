"""Tests for secret redaction and the change scripts.

Fixtures are synthetic: fictional names, documentation-range addresses and
placeholder secrets.
"""
import io
import json
import zipfile

from iosstd import NamingConventions, build_change_script, redact_secrets, standardize_whole_config
from iosstd.cli import main as cli_main
from iosstd.exporters import to_json, to_zip
from iosstd.redact import PLACEHOLDER

ACME = NamingConventions(org="ACME")


# ---- redaction --------------------------------------------------------

SECRETS_CONFIG = """enable secret 9 SECRET-ENABLE
username admin privilege 15 secret 9 SECRET-USER
crypto isakmp key 6 SECRET-ISAKMP address 198.51.100.1
crypto ikev2 keyring K
 peer P
  pre-shared-key local SECRET-PSK-LOCAL
  pre-shared-key remote 6 SECRET-PSK-REMOTE
router bgp 65000
 address-family ipv4 vrf X
  neighbor 10.0.0.1 password 7 SECRET-BGP
snmp-server community SECRET-COMMUNITY RO
snmp-server user u g v3 auth sha SECRET-AUTH priv aes 128 SECRET-PRIV
tacacs server T1
 key 7 SECRET-TACACS
key chain KC
 key 1
  key-string 7 SECRET-KEYSTRING
line vty 0 4
 password 7 SECRET-VTY
"""


def test_every_listed_secret_is_removed():
    out, removed = redact_secrets(SECRETS_CONFIG)
    assert "SECRET-" not in out
    assert len(removed) == SECRETS_CONFIG.count("SECRET-")


def test_redaction_keeps_the_commands_and_what_is_not_secret():
    out, _ = redact_secrets(SECRETS_CONFIG)
    assert f"  pre-shared-key remote 6 {PLACEHOLDER}\n" in out
    assert f"snmp-server community {PLACEHOLDER} RO\n" in out
    # A key-chain key number is not a secret, unlike a key under 'tacacs server'.
    assert "\n key 1\n" in out


def test_redaction_reports_where_but_never_the_value():
    _, removed = redact_secrets(SECRETS_CONFIG)
    assert removed[0].line == 1
    assert removed[0].what == "Enable secret"
    assert not any("SECRET-" in repr(r) for r in removed)


def test_redacted_run_carries_no_secret_in_any_output(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, ACME, redact=True)
    assert len(whole.redactions) == 4
    archive = zipfile.ZipFile(io.BytesIO(to_zip(whole)))
    texts = [archive.read(n).decode() for n in archive.namelist()]
    texts += [to_json(whole), whole.global_config]
    texts += [r.change_script.text for r in whole.results.values()]
    assert not any("EXAMPLE-NOT-A-REAL-KEY" in t for t in texts)


def test_redacted_keyring_copy_is_flagged_for_filling_in(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, ACME, redact=True)
    script = whole.results["VTI-VRF-NORTHWIND"].change_script
    assert "! FILL IN" in script.text
    assert any("Type them in" in note for note in script.notes)


# ---- change scripts ---------------------------------------------------

def _script(config, vrf):
    return standardize_whole_config(config, ACME).results[vrf].change_script


def test_objects_are_created_then_repointed_then_removed(multi_vrf_config):
    text = _script(multi_vrf_config, "VTI-VRF-NORTHWIND").text
    create_pl = text.index("ip prefix-list PL-NORTHWIND-TO-ACME seq 5")
    create_rm = text.index("route-map RM-NORTHWIND-TO-ACME-IN permit 10")
    repoint = text.index("neighbor 10.101.0.2 route-map RM-NORTHWIND-TO-ACME-IN in")
    remove_rm = text.index("no route-map nw-in-filter")
    remove_pl = text.index("no ip prefix-list northwind-networks")
    assert create_pl < create_rm < repoint < remove_rm < remove_pl


def test_crypto_chain_is_built_bottom_up_and_removed_top_down(multi_vrf_config):
    text = _script(multi_vrf_config, "VTI-VRF-NORTHWIND").text
    assert (text.index("crypto ikev2 keyring IKE2-KEY-NORTHWIND")
            < text.index("crypto ikev2 profile IKE2-PROF-NORTHWIND")
            < text.index("crypto ipsec profile IPSEC-PROF-NORTHWIND")
            < text.index("tunnel protection ipsec profile IPSEC-PROF-NORTHWIND"))
    assert (text.index("no crypto ipsec profile ipsec-prof-nw")
            < text.index("no crypto ikev2 profile ikev2-nw")
            < text.index("no crypto ikev2 keyring nw-keys"))


def test_copies_refer_to_the_new_names(multi_vrf_config):
    text = _script(multi_vrf_config, "VTI-VRF-NORTHWIND").text
    assert "crypto ipsec profile IPSEC-PROF-NORTHWIND\n set transform-set TS-NORTHWIND\n" in text
    assert " keyring local IKE2-KEY-NORTHWIND\n" in text


def test_bgp_changes_are_made_under_the_real_process(multi_vrf_config):
    text = _script(multi_vrf_config, "VTI-VRF-NORTHWIND").text
    assert ("router bgp 65000\n address-family ipv4 vrf VTI-VRF-NORTHWIND\n"
            "  neighbor 10.101.0.2 route-map RM-NORTHWIND-TO-ACME-IN in\n") in text
    assert " exit-address-family\n" in text


def test_shared_objects_are_left_out_by_default(multi_vrf_config):
    text = _script(multi_vrf_config, "VTI-VRF-NORTHWIND").text
    assert "no ip prefix-list our-advertised-ranges" not in text
    assert "match ip address prefix-list our-advertised-ranges" in text   # copied unchanged


def test_tunnel_protection_change_is_marked_disruptive(multi_vrf_config):
    script = _script(multi_vrf_config, "VTI-VRF-NORTHWIND")
    assert len(script.disruptive) == 1
    assert "Tunnel101" in script.disruptive[0]
    assert script.text.index("! DISRUPTIVE") < script.text.index("tunnel protection ipsec profile")


def test_nat_rule_is_added_before_the_old_is_removed(nat_config):
    script = _script(nat_config, "VTI-VRF-FABRIKAM")
    new = script.text.index("ip nat inside source list ACL-FABRIKAM-SOURCES pool NATPOOL-FABRIKAM-POOL")
    old = script.text.index("no ip nat inside source list NAT-SOURCES pool fab-translated-pool")
    assert new < old
    assert any("NAT rule" in d for d in script.disruptive)
    assert script.text.index("no ip nat inside source") < script.text.index("no ip nat pool fab-translated-pool")


def test_match_lines_are_added_before_the_old_is_removed():
    # A route-map that keeps its name but matches a renamed prefix-list.
    # Removing the old match first would leave a permit entry that matches
    # everything, so the new match has to go in first.
    config = (
        "route-map KEEP permit 10\n match ip address prefix-list old-pl\n!\n"
        "ip prefix-list old-pl seq 5 permit 203.0.113.0/24\n"
    )
    lines = range(len(config.splitlines()))
    script = build_change_script(config, "V", lines, {("Prefix List", "old-pl"): "PL-NEW"})
    assert ("route-map KEEP permit 10\n match ip address prefix-list PL-NEW\n"
            " no match ip address prefix-list old-pl\n") in script.text


def test_vrf_renames_are_left_to_be_done_by_hand(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, NamingConventions(org="acme"),
                                     case_style="lower")
    script = whole.results["VTI-VRF-NORTHWIND"].change_script
    assert "vrf definition" not in script.text
    assert any("renaming a VRF" in note for note in script.notes)


def test_forced_shared_rename_is_created_once_and_removed_once(multi_vrf_config):
    whole = standardize_whole_config(multi_vrf_config, ACME, rename_shared=True)
    northwind = whole.results["VTI-VRF-NORTHWIND"].change_script
    contoso = whole.results["VTI-VRF-CONTOSO"].change_script
    new = whole.results["VTI-VRF-NORTHWIND"].rename_map["our-advertised-ranges"]

    assert f"ip prefix-list {new} seq" in northwind.text
    assert f"ip prefix-list {new} seq" not in contoso.text
    assert "no ip prefix-list our-advertised-ranges" not in northwind.text
    assert "no ip prefix-list our-advertised-ranges" in contoso.text
    assert any("run that one first" in n for n in contoso.notes)


def test_nothing_to_change_gives_an_empty_script():
    whole = standardize_whole_config("vrf definition VTI-VRF-QUIET\n!\n", ACME)
    assert not whole.results["VTI-VRF-QUIET"].change_script.has_changes


def test_report_lists_disruptive_steps(multi_vrf_config):
    report = json.loads(to_json(standardize_whole_config(multi_vrf_config, ACME)))
    northwind = next(v for v in report["vrfs"] if v["vrf"] == "VTI-VRF-NORTHWIND")
    assert len(northwind["change_script"]["disruptive"]) == 1


def test_cli_writes_change_scripts_and_redacts(tmp_path, multi_vrf_config):
    source = tmp_path / "router.cfg"
    source.write_text(multi_vrf_config)
    out = tmp_path / "out"
    assert cli_main(["standardise", str(source), "--org", "ACME", "--out", str(out),
                     "--redact", "--zip"]) == 0
    change = out / "VTI-VRF-NORTHWIND-change.txt"
    assert change.exists()
    assert "IPSEC-PROF-NORTHWIND" in change.read_text()
    for path in out.iterdir():
        if path.suffix != ".zip":
            assert "EXAMPLE-NOT-A-REAL-KEY" not in path.read_text()
