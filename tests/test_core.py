"""Pure-logic tests. They need no database. Run: python -m pytest tests -q"""
import json, pathlib, random, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app import configure, insight, snmp, i18n, netutil


def test_robust_z_flags_a_spike_and_ignores_noise():
    random.seed(1)
    base = [30 + random.uniform(-2, 2) for _ in range(120)]
    assert abs(insight.robust_z(base + [31] * 6)[0]) < 3
    z, med, m = insight.robust_z(base + [80] * 6)
    assert z > 10 and 28 < med < 32 and m == 80


def test_robust_z_needs_enough_history():
    assert insight.robust_z([1, 2, 3]) is None


def test_linfit_recovers_a_slope():
    a, b, r2 = insight.linfit(list(range(10)), [2 * x + 5 for x in range(10)])
    assert round(b, 6) == 2 and round(a, 6) == 5 and r2 > 0.999
    assert insight.linfit([1, 1, 1, 1], [1, 2, 3, 4]) is None


def test_snmp_parser_handles_quotes_and_end_markers():
    out = '.1.3.6.1.2.1.1.1.0 "Aruba CX 8325"\n.1.3.6.1.2.1.1.5.0 HO-CORE-A\n.1.3.6.1.2.1.1.9.0 No Such Object available\n'
    assert snmp._parse(out) == [("1.3.6.1.2.1.1.1.0", "Aruba CX 8325"), ("1.3.6.1.2.1.1.5.0", "HO-CORE-A")]


def test_config_normalisation_removes_volatile_lines():
    a = "Building configuration...\nhostname r1\n! Last configuration change at 10:00\nvlan 10\n"
    b = "Building configuration...\nhostname r1\n! Last configuration change at 11:30\nvlan 10\n"
    assert configure.norm(a) == configure.norm(b) == "hostname r1\nvlan 10\n"


def test_template_render_and_missing_variable():
    dev = dict(name="sw1", ip="10.0.0.1", site="HO", vendor="x", model="y")
    assert configure.render("ntp server {{ntp}} # {{name}}", dev, {"ntp": "10.0.0.251"}) == "ntp server 10.0.0.251 # sw1"
    try:
        configure.render("snmp {{community}}", dev, {})
        assert False
    except ValueError as e:
        assert "community" in str(e)


def test_dangerous_command_filter():
    for c in ("reload", "write erase", "request system reboot", "format flash:"):
        assert configure.DANGEROUS.search(c)
    assert not configure.DANGEROUS.search("ntp server 10.0.0.1")


def test_every_analysis_code_has_both_languages():
    t = i18n.table()
    assert set(t["en"]) == set(t["id"])


def test_host_validation_blocks_shell_and_flags():
    assert netutil.valid_host("10.0.0.1") and netutil.valid_host("sw1.example.com")
    for bad in ("", "a b", "1.1.1.1;ls", "$(id)", "a|b"):
        assert not netutil.valid_host(bad)


# ---- v1.1: device classes, IPAM, discovery, roster, Guacamole codec ----
import datetime as dt
from app import desktop, discovery, duty, ipam


def test_guacamole_codec_roundtrip_and_partial_tail():
    p = desktop.Parser()
    raw = desktop.enc("args", "hostname", "pässword") + desktop.enc("ready", "id-1")
    assert p.feed_raw(raw[:20]) == ""          # incomplete instruction stays buffered
    assert p.feed_raw(raw[20:]) == raw          # both complete instructions come out whole
    q = desktop.Parser()
    q.buf = raw
    assert q.next() == ["args", "hostname", "pässword"] and q.next() == ["ready", "id-1"]


def test_discovery_expands_cidr_and_ranges():
    assert len(discovery.expand("10.1.2.0/24")) == 254
    assert discovery.expand("10.1.2.10-12") == ["10.1.2.10", "10.1.2.11", "10.1.2.12"]
    assert discovery.expand("10.1.2.10-10.1.2.11") == ["10.1.2.10", "10.1.2.11"]
    assert discovery.expand("10.1.2.5") == ["10.1.2.5"]
    try:
        discovery.expand("10.1.2.9-10.1.2.1")
        assert False
    except ValueError:
        pass


def test_endpoint_classification():
    assert discovery.classify_endpoint([554, 80], "cam-lobby", "") == ("cctv", "camera")
    assert discovery.classify_endpoint([80, 8000], "hq-nvr-1", "") == ("cctv", "nvr")
    assert discovery.classify_endpoint([3389, 445], "SRV-FILE", "") == ("pc", "server")
    assert discovery.classify_endpoint([3389], "desk-12", "") == ("pc", "pc")
    assert discovery.classify_endpoint([1883], "", "Espressif") == ("iot", "sensor")
    assert discovery.classify_endpoint([502], "", "") == ("iot", "controller")
    assert discovery.classify_endpoint([], "", "") == ("other", "other")


SHIFTS = [{"code": "P", "start_hour": 8}, {"code": "S", "start_hour": 15}, {"code": "M", "start_hour": 22}]
ROT = {"pattern": "PPSSMMOO", "anchor": dt.date(2026, 10, 1), "team_step": 2, "off_code": "O"}


def test_shift_of_wraps_the_night_shift():
    assert [duty.shift_of(SHIFTS, h)["code"] for h in (3, 8, 14, 15, 21, 22, 23)] == ["M", "P", "P", "S", "S", "M", "M"]


def test_rotation_matches_itoc_dashboard():
    # itoc-engine seed: Team 1 offset 0 .. Team 4 offset 3. On any day exactly one team per shift, one team off.
    for i in range(16):
        day = dt.date(2026, 10, 1) + dt.timedelta(days=i)
        codes = sorted(duty.code_of({"rotation_offset": o}, day, ROT) for o in range(4))
        assert codes == ["M", "O", "P", "S"]
    assert duty.code_of({"rotation_offset": 0}, dt.date(2026, 10, 1), ROT) == "P"
    assert duty.code_of({"rotation_offset": 2}, dt.date(2026, 11, 8), ROT) == "S"


def test_ipam_used_in_counts_devices_over_records():
    import ipaddress
    net = ipaddress.ip_network("10.0.0.0/29")
    used = ipam.used_in(net, [{"id": 1, "name": "sw", "ip": "10.0.0.2", "mac": "", "category": "network", "status": "up"}, {"id": 2, "name": "x", "ip": "not-an-ip", "mac": "", "category": "pc", "status": "up"}],
                        [{"id": 9, "ip": "10.0.0.2", "hostname": "", "mac": "", "status": "reserved", "device_id": None, "note": ""}, {"id": 10, "ip": "10.0.0.3", "hostname": "", "mac": "", "status": "reserved", "device_id": None, "note": ""},
                         {"id": 11, "ip": "10.9.9.9", "hostname": "", "mac": "", "status": "used", "device_id": None, "note": ""}])
    assert {str(k): v["status"] for k, v in used.items()} == {"10.0.0.2": "device", "10.0.0.3": "reserved"}


def test_role_menu_and_scope_helpers_are_consistent():
    from app import people
    assert set(people.MENUS) >= {m for r in people.ROLES for m in r[4] if m != "*"}      # seed roles only use known menus
    assert next(r for r in people.ROLES if r[0] == "admin")[3:6] == ("admin", ["*"], "all")  # the admin role keeps full access
    assert {r[3] for r in people.ROLES} <= {"viewer", "operator", "admin"}


def test_outage_pairing_and_open_outage():
    from app import reports
    t = lambda h: dt.datetime(2026, 11, 8, h, 0, tzinfo=dt.timezone.utc)
    ev = [{"ts": t(1), "device_id": 1, "detail": "up -> down"}, {"ts": t(2), "device_id": 1, "detail": "down -> up"}, {"ts": t(5), "device_id": 2, "detail": "up -> down"}]
    out = reports.outages(ev, t(8))
    assert [(o[0]["device_id"], o[2]) for o in out] == [(1, 60.0), (2, 180.0)] and out[1][1] is None


def test_csv_import_checks_rows():
    from app import importer
    assert importer.parse("\ufeffname;ip\nA;10.0.0.1\n")[0] == {"name": "A", "ip": "10.0.0.1"}   # semicolon CSV from Excel, with BOM
    assert importer.check("devices", {"name": "A", "ip": "10.0.0.1", "category": "cctv"})[1] is None
    assert "category" in importer.check("devices", {"name": "A", "ip": "10.0.0.1", "category": "toaster"})[1]
    assert importer.check("vlans", {"vlan_id": "5000", "name": "x"})[1] and importer.check("ips", {"ip": "999.1.1.1"})[1]
    assert importer.check("people", {"name": "B", "active": "no"})[0]["active"] is False
