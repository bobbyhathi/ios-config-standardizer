"""What a VRF slice carries beyond named references: tracks and IP SLAs,
IKEv2 policies and proposals, and IKEv2 profiles matched by front-door VRF.
Also regression cases found reviewing ios-config-parser, which will use this
slicer.

Fixtures are synthetic: fictional names, documentation-range addresses and
placeholder secrets.
"""
from iosstd import NamingConventions, slice_by_vrf, standardize_whole_config


def _slices(config):
    slices, shared, global_config = slice_by_vrf(config)
    return {s.vrf_name: s for s in slices}, shared, global_config


def _shared(shared):
    return {(s.kind, s.name): s.vrfs for s in shared}


# ---- tracks and IP SLAs -------------------------------------------------

TRACKED = """vrf definition RED
 rd 65000:1
!
vrf definition BLUE
 rd 65000:2
!
ip sla 100
 icmp-echo 192.0.2.2 source-ip 192.0.2.1
  frequency 5
ip sla schedule 100 life forever start-time now
ip sla 200
 icmp-echo 198.51.100.2
ip sla schedule 200 life forever start-time now
track 100 ip sla 100 reachability
!
track 200 ip sla 200 reachability
!
track 300 list boolean or
 object 100
 object 200
!
ip route vrf RED 0.0.0.0 0.0.0.0 192.0.2.2 track 100
ip route vrf BLUE 0.0.0.0 0.0.0.0 198.51.100.2 track 300
"""


def test_static_route_brings_its_track_and_sla():
    slices, _, global_config = _slices(TRACKED)
    red = slices["RED"].config
    assert "track 100 ip sla 100 reachability" in red
    assert "ip sla 100\n icmp-echo 192.0.2.2 source-ip 192.0.2.1\n  frequency 5" in red
    assert "ip sla schedule 100 life forever start-time now" in red
    assert "track 200" not in red and "ip sla 200" not in red
    assert "ip sla 100" not in global_config


def test_track_list_brings_the_objects_it_watches():
    slices, shared, _ = _slices(TRACKED)
    blue = slices["BLUE"].config
    for line in ("track 300 list boolean or", "track 200 ip sla 200", "track 100 ip sla 100",
                 "ip sla schedule 200", "ip sla schedule 100"):
        assert line in blue
    assert _shared(shared)[("Track", "100")] == ["BLUE", "RED"]


# ---- IKEv2 policies and proposals ---------------------------------------

POLICIES = """vrf definition INET
 rd 65000:9
!
vrf definition RED
 rd 65000:1
!
vrf definition BLUE
 rd 65000:2
!
vrf definition GREEN
 rd 65000:3
!
crypto ikev2 proposal PROP-GLOBAL
 encryption aes-cbc-256
 integrity sha256
 group 14
!
crypto ikev2 proposal PROP-INET
 encryption aes-gcm-256
 prf sha384
 group 20
!
crypto ikev2 proposal 7
 encryption aes-cbc-128
 integrity sha1
 group 14
!
crypto ikev2 policy POL-GLOBAL
 proposal PROP-GLOBAL
!
crypto ikev2 policy POL-INET
 match fvrf INET
 proposal PROP-INET 7
!
crypto ikev2 policy POL-OTHER-ADDRESS
 match address local 203.0.113.9
 proposal PROP-GLOBAL
!
interface GigabitEthernet0/0
 ip address 203.0.113.1 255.255.255.252
!
interface GigabitEthernet0/1
 vrf forwarding INET
 ip address 198.51.100.1 255.255.255.252
!
interface Tunnel1
 vrf forwarding RED
 tunnel source GigabitEthernet0/0
 tunnel destination 192.0.2.10
!
interface Tunnel2
 vrf forwarding BLUE
 tunnel source GigabitEthernet0/0
 tunnel destination 192.0.2.20
!
interface Tunnel3
 vrf forwarding GREEN
 tunnel source GigabitEthernet0/1
 tunnel vrf INET
 tunnel destination 192.0.2.30
!
"""


def test_global_table_policy_is_shared_by_every_vrf_tunnelling_there():
    slices, shared, _ = _slices(POLICIES)
    assert _shared(shared)[("IKEv2 Policy", "POL-GLOBAL")] == ["BLUE", "RED"]
    assert "crypto ikev2 proposal PROP-GLOBAL" in slices["RED"].config
    assert "crypto ikev2 policy POL-GLOBAL" not in slices["GREEN"].config


def test_front_door_policy_goes_to_the_vrf_whose_tunnel_uses_it():
    slices, _, _ = _slices(POLICIES)
    green = slices["GREEN"].config
    assert "crypto ikev2 policy POL-INET" in green
    assert "crypto ikev2 proposal PROP-INET" in green
    assert "crypto ikev2 proposal 7" in green          # a proposal named by number
    assert "POL-INET" not in slices["INET"].config  # INET only carries the tunnel


def test_policy_for_another_local_address_serves_no_one():
    slices, _, global_config = _slices(POLICIES)
    assert all("POL-OTHER-ADDRESS" not in s.config for s in slices.values())
    assert "crypto ikev2 policy POL-OTHER-ADDRESS" in global_config


# ---- IKEv2 profiles matched by front-door VRF ---------------------------

FVRF = """vrf definition INET
 rd 65000:5
!
vrf definition INET-BACKUP
 rd 65000:6
!
crypto ikev2 keyring KR-BACKUP
 peer P
  address 198.51.100.20
  pre-shared-key EXAMPLE-NOT-A-REAL-KEY
!
crypto ikev2 profile PROF-BACKUP
 match fvrf INET-BACKUP
 match identity remote address 198.51.100.20 255.255.255.255
 keyring local KR-BACKUP
!
"""


def test_unreached_profile_belongs_to_the_front_door_vrf_it_matches():
    slices, _, _ = _slices(FVRF)
    assert slices["INET-BACKUP"].referenced == {
        "IKEv2 Profile": {"PROF-BACKUP"}, "IKEv2 Keyring": {"KR-BACKUP"}}
    # INET is a prefix of INET-BACKUP and must not claim its crypto.
    assert slices["INET"].referenced == {}


def test_profile_reached_by_a_tunnel_is_not_also_given_to_its_front_door(front_door_config):
    _, shared, _ = _slices(front_door_config)
    assert not [s for s in shared if s.kind == "IKEv2 Profile"]


def test_shared_policies_are_not_reported_as_left_unrenamed():
    whole = standardize_whole_config(POLICIES, NamingConventions(org="ACME"))
    assert not whole.shared_objects
    assert not any("POL-GLOBAL" in w for w in whole.warnings)


# ---- regressions from the ios-config-parser review ----------------------

def test_other_address_families_do_not_leak_into_a_vrf():
    config = """vrf definition RED
 rd 65000:1
!
router bgp 65000.10
 address-family ipv4 vrf RED
  neighbor 192.0.2.2 remote-as 64500
 exit-address-family
 !
 address-family vpnv4
  neighbor 198.51.100.9 activate
 exit-address-family
!
"""
    slices, _, global_config = _slices(config)
    red = slices["RED"].config
    assert "router bgp 65000.10\n address-family ipv4 vrf RED" in red
    assert "vpnv4" not in red and "198.51.100.9" not in red
    assert "address-family vpnv4" in global_config


def test_every_prefix_list_a_vrf_uses_is_found():
    config = """vrf definition RED
 rd 65000:1
!
router bgp 65000
 address-family ipv4 vrf RED
  neighbor 192.0.2.2 route-map RM-IN in
  neighbor 192.0.2.2 prefix-list PL-DIRECT in
 exit-address-family
!
route-map RM-IN permit 10
 match ip address prefix-list PL-A PL-B
!
ip prefix-list PL-A seq 5 permit 192.0.2.0/24
ip prefix-list PL-B seq 5 permit 198.51.100.0/24
ip prefix-list PL-DIRECT seq 5 permit 203.0.113.0/24
"""
    slices, _, _ = _slices(config)
    assert slices["RED"].referenced["Prefix List"] == {"PL-A", "PL-B", "PL-DIRECT"}


def test_every_nat_rule_and_pool_of_a_vrf_is_kept():
    config = """vrf definition RED
 rd 65000:1
!
ip nat pool POOL-1 198.51.100.1 198.51.100.1 netmask 255.255.255.252
ip nat pool POOL-2 198.51.100.5 198.51.100.5 netmask 255.255.255.252
ip nat inside source list ACL-1 pool POOL-1 vrf RED overload
ip nat inside source list ACL-2 pool POOL-2 vrf RED overload
ip nat inside source list ACL-3 interface GigabitEthernet0/0 vrf RED overload
"""
    slices, _, _ = _slices(config)
    red = slices["RED"]
    assert red.referenced["NAT Pool"] == {"POOL-1", "POOL-2"}
    assert "ip nat inside source list ACL-3 interface GigabitEthernet0/0 vrf RED overload" in red.config


# ---- standard ACLs ---------------------------------------------------------

def test_standard_acl_named_by_a_nat_rule_is_carried():
    config = """vrf definition VTI-VRF-RED
 rd 65000:1
!
ip access-list standard ACL-RED-NAT
 10 permit 192.0.2.0 0.0.0.255
!
ip access-list extended red-nat-ext
 10 permit ip 192.0.2.0 0.0.0.255 any
!
ip nat inside source list ACL-RED-NAT interface GigabitEthernet0/0 vrf VTI-VRF-RED overload
ip nat inside source list red-nat-ext interface GigabitEthernet0/1 vrf VTI-VRF-RED overload
"""
    slices, _, global_config = _slices(config)
    red = slices["VTI-VRF-RED"]
    assert "ip access-list standard ACL-RED-NAT\n 10 permit 192.0.2.0 0.0.0.255" in red.config
    assert red.referenced["Standard ACL"] == {"ACL-RED-NAT"}
    assert "ACL-RED-NAT" not in global_config
    # The standardiser renames extended ACLs only.
    whole = standardize_whole_config(config, NamingConventions(org="ACME"))
    renamed = {r.original for r in whole.results["VTI-VRF-RED"].replacements}
    assert "red-nat-ext" in renamed and "ACL-RED-NAT" not in renamed
