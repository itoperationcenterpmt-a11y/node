"""Port details: VLAN bitmaps, configuration parsing per vendor, and finding the port behind a link."""
from app import portinfo as P, snmp


def test_ranges_and_bitmaps():
    assert P.ranges({1, 10, 11, 12, 40}) == "1,10-12,40" and P.ranges([]) == ""
    assert P.expand("1 10 to 12, 20-21") == {1, 10, 11, 12, 20, 21}
    assert P.bits("80 00 01") == {1, 24} and P.bits("") == set()


def test_long_hex_values_are_read_whole():
    out = '.1.3.6.1.9.1 "00 01 \n00 02 "\n.1.3.6.1.9.2 "HPE Comware\nRelease 1"\n.1.3.6.1.9.3 5\n'
    assert snmp._parse(out) == [("1.3.6.1.9.1", "00 01 00 02 "), ("1.3.6.1.9.2", "HPE Comware Release 1"), ("1.3.6.1.9.3", "5")]


def _walks(monkeypatch, data):
    monkeypatch.setattr(snmp, "table", lambda ip, c, oid, **k: data.get(oid, {}))


def test_comware_access_trunk_and_native(monkeypatch):
    _walks(monkeypatch, {P.BASEPORT: {"1": "101", "2": "102", "3": "103"}, P.Q + ".5.1.1": {"1": "10", "2": "1", "3": "99"},
                         P.Q + ".3.1.2": {"1": "40", "10": "C0", "20": "60", "99": "00"}, P.Q + ".3.1.4": {"1": "40", "10": "80", "20": "00", "99": "00"},
                         P.H3C_TYPE: {"101": "2", "102": "1", "103": "1"}})
    r = P.read_vlans("x", {}, "hpe_comware")
    assert r[101] == {"vlan_mode": "access", "pvid": 10, "vlans": ""}
    assert r[102] == {"vlan_mode": "trunk", "pvid": 1, "vlans": "1,10,20"}
    assert r[103] == {"vlan_mode": "trunk", "pvid": None, "vlans": "20"}  # the native VLAN is not allowed on this trunk


def test_only_the_port_vlan_known_is_not_called_access(monkeypatch):
    _walks(monkeypatch, {P.Q8 + ".5.1.1": {"1.5": "10", "1.6": "0"}})
    r = P.read_vlans("x", {}, "aruba_aoscx")
    assert r[5]["vlan_mode"] == "" and r[5]["pvid"] == 10 and r[6]["pvid"] is None


def test_addresses(monkeypatch):
    _walks(monkeypatch, {P.IP_IF: {"10.1.2.1": "7", "127.0.0.1": "1"}, P.IP_MASK: {"10.1.2.1": "255.255.255.0"}})
    assert P.read_ips("x", {}) == {7: ["10.1.2.1/24"], 1: []}


COMWARE = """#
interface Vlan-interface10
 ip address 10.1.10.1 255.255.255.0
#
interface GigabitEthernet1/0/1
 port link-mode bridge
 port access vlan 30
#
interface GigabitEthernet1/0/2
 port link-mode bridge
#
interface Ten-GigabitEthernet1/0/25
 port link-type trunk
 undo port trunk permit vlan 1
 port trunk permit vlan 10 20 to 22
 port trunk pvid vlan 99
 port link-aggregation group 1
#
interface Ten-GigabitEthernet1/0/26
 port link-type trunk
 port trunk permit vlan all
#
ip route-static 0.0.0.0 0 10.1.10.254
"""
ARUBA = """vlan 1,10,20
interface lag 1
    vlan trunk native 1
    vlan trunk allowed 1,10-12
interface 1/1/1
    no shutdown
    vlan access 10
interface 1/1/25
    lag 1
interface vlan 10
    ip address 10.1.10.2/24
snmp-server community x
"""
PAN = """config {
  devices {
    localhost.localdomain {
      network {
        interface {
          ethernet {
            ethernet1/1 {
              layer3 {
                ip {
                  36.92.105.130/29;
                }
              }
            }
            ethernet1/5 {
              layer3 {
                units {
                  ethernet1/5.100 {
                    tag 100;
                    ip {
                      10.1.100.1/24;
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
"""


def test_config_backups_fill_in_the_ports():
    c = P.parse_config(COMWARE, "hpe_comware")
    assert c["Vlan-interface10"]["addrs"] == ["10.1.10.1/24"]
    assert (c["GigabitEthernet1/0/1"]["vlan_mode"], c["GigabitEthernet1/0/1"]["pvid"]) == ("access", 30)
    assert (c["GigabitEthernet1/0/2"]["vlan_mode"], c["GigabitEthernet1/0/2"]["pvid"]) == ("access", 1)
    t = c["Ten-GigabitEthernet1/0/25"]
    assert (t["vlan_mode"], t["pvid"], t["vlans"], t["lag"]) == ("trunk", 99, "10,20-22", "Bridge-Aggregation1")
    assert c["Ten-GigabitEthernet1/0/26"]["vlans"] == "all"
    a = {P.norm(k): v for k, v in P.parse_config(ARUBA, "aruba_aoscx").items()}
    assert a["1/1/1"]["pvid"] == 10 and a["lag1"]["vlans"] == "1,10-12" and a["1/1/25"] == {"addrs": [], "lag": "lag1", "vlan_mode": "member"}
    assert a["vlan10"]["addrs"] == ["10.1.10.2/24"]
    p = P.parse_config(PAN, "paloalto")
    assert p["ethernet1/1"]["addrs"] == ["36.92.105.130/29"] and p["ethernet1/5.100"] == {"addrs": ["10.1.100.1/24"], "pvid": 100, "vlan_mode": "routed"}
    s = P.parse_config("set network interface ethernet ethernet1/2 layer3 ip 1.2.3.4/30\n", "paloalto")
    assert s["ethernet1/2"]["addrs"] == ["1.2.3.4/30"]


def test_merge_prefers_live_values_and_names():
    assert P.merge("Vlan-interface10", {}, {})["vlan_mode"] == "svi"
    m = P.merge("Gi1/0/1", {"vlan_mode": "trunk", "pvid": 1, "vlans": "1,10"}, {"vlan_mode": "trunk", "pvid": 1, "vlans": "all"})
    assert m["vlans"] == "all"
    m = P.merge("1/1/1", {"pvid": 10}, {"vlan_mode": "trunk", "pvid": 10, "vlans": "10,20"})
    assert (m["vlan_mode"], m["vlans"]) == ("trunk", "10,20")


def _port(name, alias="", up=True, addrs=()):
    return {"name": name, "alias": alias, "purpose": "", "oper_up": up, "addrs": list(addrs)}


def test_the_port_behind_a_link_is_found_only_when_certain():
    fw = [_port("ethernet1/1", "Internet"), _port("ethernet1/2", "Lintas-Arta"), _port("ethernet1/5", "TO CORE via SANGFOR"), _port("ethernet1/7", "TO REG GATE")]
    isp = lambda n, ip="203.0.113.9": {"name": n, "ip": ip, "role": "interchange", "site": "Trisakti"}
    assert P.guess(isp("ISP-LINTASARTA-TRISAKTI"), fw, set()) == ("ethernet1/2", "description")
    assert P.guess(isp("ISP-ASTINET-TRISAKTI"), fw, set(), "", ["lintasarta"]) == ("ethernet1/1", "description")
    assert P.guess({"name": "PMT-CSW-001", "ip": "10.0.0.1", "role": "core", "site": "T"}, fw, set()) == ("ethernet1/5", "description")
    lan = [_port("ethernet1/4", "LAN"), _port("ethernet1/5", "LAN")]
    assert P.guess({"name": "PMT-CSW-001", "ip": "10.0.0.1", "role": "core", "site": "T"}, lan, set()) == ("", "")
    wan = [_port("ethernet1/1", addrs=["36.92.105.130/29"]), _port("ethernet1/2", addrs=["10.0.0.1/8"])]
    assert P.guess(isp("ISP-X", "36.92.105.129"), wan, set()) == ("ethernet1/1", "address")
    assert P.guess(isp("ISP-X", "10.2.3.4"), wan, set()) == ("", "")  # a /8 says nothing
    assert P.guess(isp("ISP-X"), wan, set(), "ethernet1/2") == ("ethernet1/2", "mac")


def test_the_two_ends_of_a_cable_are_compared():
    p = lambda **k: {"speed_bps": 10**9, "oper_up": True, "vlan_mode": "trunk", "pvid": 1, "vlans": "1,10,20", **k}
    assert P.check(p(), p()) == [] and P.check(p(), None) == []
    assert P.check(p(), p(pvid=99)) == [{"code": "native"}]
    assert P.check(p(), p(vlans="1,10,30")) == [{"code": "allowed", "vlans": "20,30"}]
    assert P.check(p(), p(vlan_mode="access", vlans="")) == [{"code": "mode"}]
    assert P.check(p(vlans="all"), p()) == []


def test_model_is_the_hardware_not_the_software_line():
    d = "HPE Comware Platform Software, Software Version 7.1.070, Release 6530P03 HPE 5710 24SFP+ 6QS+/2QS28 Switch Copyright (c) 2010-2020"
    assert snmp.model_of(d) == "HPE 5710 24SFP+ 6QS+/2QS28 Switch"
    assert snmp.model_of('"HPE Comware Platform Software, Software Version 7.1.070, Release 6530P03') == ""
    assert snmp.model_of("Aruba JL677A 6100 24G") == "Aruba JL677A 6100 24G"
