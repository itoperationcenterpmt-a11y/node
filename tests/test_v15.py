"""Parsers and pure logic of 1.5: syslog, SNMP traps, NetFlow v5/v9/IPFIX, error codes, application probes."""
import socket, struct
from app import alerting, flow, monitor, siem


def tlv(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x81, n])) + body


def oid_bytes(s):
    p = [int(x) for x in s.split(".")]
    out = bytes([p[0] * 40 + p[1]])
    for n in p[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return out


def test_syslog_3164_and_5424():
    f, s, host, app, msg = siem.parse_syslog("<38>Nov  8 21:00:00 SW-01 sshd[123]: Failed password for root")
    assert (f, s, host, app, msg) == (4, 6, "SW-01", "sshd", "Failed password for root")
    f, s, host, app, msg = siem.parse_syslog("<165>1 2026-11-08T21:00:00Z fw-1 filterlog 99 ID47 - deny tcp 1.2.3.4")
    assert (s, host, app) == (5, "fw-1", "filterlog") and msg.endswith("deny tcp 1.2.3.4")
    assert siem.parse_syslog("just text")[4] == "just text"


def test_trap_v2c_linkdown():
    vbs = tlv(0x30, tlv(0x06, oid_bytes("1.3.6.1.2.1.1.3.0")) + tlv(0x43, b"\x01\x00")) + tlv(0x30, tlv(0x06, oid_bytes("1.3.6.1.6.3.1.1.4.1.0")) + tlv(0x06, oid_bytes("1.3.6.1.6.3.1.1.5.3"))) \
        + tlv(0x30, tlv(0x06, oid_bytes("1.3.6.1.2.1.2.2.1.1.7")) + tlv(0x02, b"\x07"))
    pdu = tlv(0xA7, tlv(0x02, b"\x01") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, vbs))
    pkt = tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, b"public") + pdu)
    sev, host, msg = siem.parse_trap(pkt)
    assert sev == 4 and "linkDown" in msg and "1.3.6.1.2.1.2.2.1.1.7=7" in msg


def test_flow_v5_counts_bytes_and_sampling():
    flow._agg.clear()
    hdr = struct.pack("!HHIIIIBBH", 5, 1, 0, 0, 0, 1, 0, 0, 10)  # sampling interval 10
    rec = struct.pack("!4s4s4sHHIIIIHHxBBBHHBBxx", socket.inet_aton("10.0.0.1"), socket.inet_aton("10.0.0.2"), b"\0" * 4, 1, 2, 5, 1000, 0, 0, 40000, 443, 0, 6, 0, 0, 0, 24, 24)
    flow.ingest(hdr + rec, "10.0.0.254")
    (k, v), = flow._agg.items()
    assert k[2:6] == ("10.0.0.1", "10.0.0.2", 443, 6) and v == [10000, 50, 1]


def test_flow_ipfix_template_then_data():
    flow._agg.clear()
    flow._tpl.clear()
    fields = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4)]
    tpl = struct.pack("!HH", 256, len(fields)) + b"".join(struct.pack("!HH", t, n) for t, n in fields)
    tset = struct.pack("!HH", 2, 4 + len(tpl)) + tpl
    rec = socket.inet_aton("10.1.1.1") + socket.inet_aton("10.1.1.2") + struct.pack("!HHBII", 5555, 53, 17, 800, 4)
    dset = struct.pack("!HH", 256, 4 + len(rec)) + rec
    body = tset + dset
    flow.ingest(struct.pack("!HHIII", 10, 16 + len(body), 0, 1, 7) + body, "10.0.0.254")
    (k, v), = flow._agg.items()
    assert k[2:6] == ("10.1.1.1", "10.1.1.2", 53, 17) and v[:2] == [800, 4]


def test_error_code_is_stable_and_typed():
    assert alerting.code_for("device_down", "network", 42) == "NET-DWN-00042"
    assert alerting.code_for("app_down", "pc", 7) == "PC-APP-00007"
    assert alerting.code_for("whatever", "cctv", 1) == "CCTV-GEN-00001"


def test_probe_tcp_and_dns(monkeypatch):
    monkeypatch.setattr(monitor, "host_ok", lambda h: h)  # the listener below lives on loopback, which real checks refuse
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    base = dict(timeout_s=2, expect="", verify_tls=True, warn_ms=1000)
    assert monitor.probe({**base, "kind": "tcp", "target": f"127.0.0.1:{port}"})[0] is True
    srv.close()
    assert monitor.probe({**base, "kind": "tcp", "target": f"127.0.0.1:{port}"})[0] is False
    assert monitor.probe({**base, "kind": "dns", "target": "localhost", "expect": "127.0.0.1"})[0] is True


def test_cmdb_has_every_route_handler():
    """Guards against a handler that calls a helper which went missing."""
    import ast, pathlib
    src = pathlib.Path(__file__).parent.parent / "app" / "cmdb.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    defined = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id.startswith("_")}
    assert called <= defined, called - defined


def test_import_device_without_address_is_an_asset_record():
    from app import importer
    ok, err = importer.check("devices", {"name": "AP-1", "ip": "", "category": "network"})
    assert err is None and ok["ip"] == ""
    assert importer.check("devices", {"name": "", "ip": "10.0.0.1"})[1]
    assert importer.check("sites", {"name": "Belawan", "region": "Sumatera"})[1] is None


def test_import_device_tags_are_split():
    from app import importer
    ok, err = importer.check("devices", {"name": "ISP-1", "ip": "36.1.1.1", "tags": "isp; astinet|wan"})
    assert err is None and ok["tags"] == ["isp", "astinet", "wan"] and ok["snmp_cred"] is None


def test_uplink_descriptions_are_flagged_and_lan_ports_are_not():
    import re
    from app import ifaces
    for d in ("Internet Astinet Primary", "LINTASARTA", "to-SDWAN-Reg1", "to>sangfor>core", "Ke Router Merger (Fiber Optic)", "B2B Mandiri"):
        assert re.search(ifaces.AUTO, d, re.I), d
    for d in ("LAN", "", "Server farm"):
        assert not re.search(ifaces.AUTO, d, re.I), d


def test_ssh_idle_is_not_a_closed_channel():
    """paramiko raises socket.timeout with an empty message when a shell is quiet for 0.4 s; the bridge used to read that as 'closed' and hang up."""
    import socket
    from app import ssh

    class Chan:
        closed = False
        def exit_status_ready(self): return False
        def recv_ready(self): return False
        def settimeout(self, t): pass
        def recv(self, n): raise socket.timeout()

    assert ssh._recv(Chan()) == b""
    Chan.closed = True
    assert ssh._recv(Chan()) is None


def test_committed_bandwidth_beats_port_speed():
    from app import ifaces
    assert ifaces.limit_of({"bw_bps": 500_000_000, "speed_bps": 1_000_000_000}) == 500e6
    assert ifaces.limit_of({"bw_bps": None, "speed_bps": 1_000_000_000}) == 1e9
    assert ifaces.limit_of({"bw_bps": None, "speed_bps": None}) == 0


def test_dashboard_widgets_are_validated_and_clamped():
    import pytest
    from fastapi import HTTPException
    from app import dashboards
    ok = dashboards.check(dashboards.DashIn(name="x", widgets=[{"type": "clock", "w": 99, "h": -3, "cfg": {}}]))
    assert ok == [{"id": 1, "type": "clock", "w": 12, "h": 0, "cfg": {}}]
    with pytest.raises(HTTPException):
        dashboards.check(dashboards.DashIn(name=" ", widgets=[]))
    with pytest.raises(HTTPException):
        dashboards.check(dashboards.DashIn(name="x", mode="weird", widgets=[]))


def test_builtin_dashboards_pass_their_own_validation():
    from app import dashboards
    for name, mode, widgets in dashboards.DEFAULTS:
        assert dashboards.check(dashboards.DashIn(name=name, mode=mode, widgets=widgets)) == widgets
