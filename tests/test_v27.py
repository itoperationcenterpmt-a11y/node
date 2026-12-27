"""2.7: makers of network cards, changes on a port, the table of learned MAC addresses, the way to the firewall, agents matched with the network."""
from app import db, oui, pathfind, portinfo as P, porttrack as T, trendmicro


def test_mac_forms_and_makers():
    assert oui.clean("AA-BB-CC-DD-EE-FF") == oui.clean("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"
    assert oui.clean("PC-GRE-421") == "" and oui.clean("") == "" and oui.clean("aa:bb:cc") == ""
    assert "Cisco" in oui.vendor("00:00:0c:01:02:03") and oui.kind("00:00:0c:01:02:03") == "network"
    assert oui.private("02:11:22:33:44:55") and oui.vendor("02:11:22:33:44:55") == "" and oui.kind("02:11:22:33:44:55") == "private"


OLD = {"port_at": 1, "port_live": True, "oper_up": True, "vlan_mode": "trunk", "pvid": 1, "vlans": "1,10", "lag": "", "addrs": ["10.0.0.1/24"]}


def test_a_change_is_reported_once_per_field():
    new = {**OLD, "vlans": "1,10,20", "lag": "BAGG1", "addrs": ["10.0.0.2/24"]}
    assert T.compare(OLD, new, True, True, True) == [("vlan", "trunk native 1 allowed 1,10", "trunk native 1 allowed 1,10,20"), ("lag", "", "BAGG1"), ("ip", "10.0.0.1/24", "10.0.0.2/24")]
    assert T.compare(OLD, dict(OLD), True, True, True) == []


def test_missing_answers_are_no_change():
    empty = {"vlan_mode": "", "pvid": None, "vlans": "", "lag": "", "addrs": []}
    assert T.compare(OLD, empty, True, True, True) == []
    assert T.compare({**OLD, "lag": "BAGG1"}, empty, True, False, False) == []           # aggregates were not read
    assert T.compare(OLD, {**OLD, "pvid": 5}, False, True, True) == []                    # live values against the backup
    assert T.compare({**OLD, "port_at": None}, {**OLD, "pvid": 5}, True, True, True) == []  # read for the first time


def test_learned_addresses_carry_port_and_vlan(monkeypatch):
    data = {P.BASEPORT: {"1": "101", "2": "102"}, P.FDB_Q8: {"10.0.43.103.0.1.165": "1", "7.20.0.43.103.0.1.166": "2", "20.0.43.103.0.1.167": "0"}}
    monkeypatch.setattr(P, "_tab", lambda ip, c, oid: data.get(oid, {}))
    assert P.read_fdb("x", {}) == [("00:2b:67:00:01:a5", 101, 10), ("00:2b:67:00:01:a6", 102, 20)]
    monkeypatch.setattr(P, "_tab", lambda ip, c, oid: {})
    assert P.read_fdb("x", {}) == []


def _net(**down):
    devs = {i: {"id": i, "name": n, "role": r, "status": down.get(n, "up"), "site": "A"} for i, n, r in ((1, "asw", "access"), (2, "csw", "core"), (3, "fw", "firewall"), (4, "asw2", "access"))}
    link = lambda i, a, b, kind="data": {"id": i, "a": a, "b": b, "link_type": kind, "a_if": None, "b_if": None, "a_src": "", "b_src": "", "a_port": "", "b_port": ""}
    return devs, link


def test_the_way_to_the_firewall():
    devs, link = _net()
    fw = lambda d: d["role"] == "firewall"
    assert [i for i, _ in pathfind.route(devs, [link(1, 1, 2), link(2, 2, 3)], 1, fw)] == [1, 2, 3]
    assert [i for i, _ in pathfind.route(devs, [link(1, 1, 2), link(2, 2, 3), link(3, 1, 3, "backup")], 1, fw)] == [1, 2, 3]  # backup only when needed
    assert pathfind.route(devs, [link(1, 1, 2)], 1, fw) == []
    devs, link = _net(csw="down")
    assert [i for i, _ in pathfind.route(devs, [link(1, 1, 2), link(2, 2, 3), link(3, 1, 4), link(4, 4, 3)], 1, fw)] == [1, 4, 3]


def test_agent_keeps_every_address():
    a = trendmicro.v1_agent({"agentGuid": "g", "endpointName": "PC", "ipAddresses": ["10.1.1.5"], "lastUsedIp": "10.1.1.6", "macAddresses": ["00-2B-67-00-01-A5"], "interfaces": [{"macAddress": "002b.6700.01a6", "ipAddresses": ["10.1.1.7"]}]})
    assert a["ips"] == ["10.1.1.5", "10.1.1.6", "10.1.1.7"] and a["macs"] == ["00:2b:67:00:01:a5", "00:2b:67:00:01:a6"]


def test_computers_without_agent(monkeypatch):
    clients = [{"name": "", "ip": ip, "mac": mac, "site": "A", "iface": "vlan10", "purpose": p, "last_seen": 1, "source": "arp"} for ip, mac, p in (
        ("10.1.1.5", "00:2b:67:00:01:a5", ""), ("10.1.1.9", "00:2b:67:00:01:a9", ""), ("10.1.1.10", "00:2b:67:00:01:aa", ""), ("10.1.1.11", "00:00:0c:00:00:01", ""), ("10.1.1.12", "02:00:00:00:00:01", "Guest"))]

    def q(sql, *a):
        if "FROM ep_agents" in sql:
            return [{"name": "PC-1.corp.local", "ip": "10.1.1.99", "ips": [], "macs": ["00:2b:67:00:01:a5"]}]
        if "FROM clients" in sql:
            return [dict(c) for c in clients]
        return [{"ip": "10.1.1.10", "hostname": "pc-1"}] if "FROM ips" in sql else []
    monkeypatch.setattr(db, "q", q)
    got = {r["ip"]: r["class"] for r in trendmicro.unprotected()}
    assert got == {"10.1.1.9": "computer", "10.1.1.11": "other", "10.1.1.12": "other"}  # .5 known by its MAC address, .10 by its name
