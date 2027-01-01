"""Security logic that needs no database. Run: python -m pytest tests -q"""
import os, pathlib, sys
os.environ["SECRET_KEY"] = "test-key-" + "x" * 40
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import pytest
from fastapi import HTTPException
from app import notify, security


def test_text_encryption_round_trip_and_legacy_plaintext():
    secret = "snmp-server community hunter2 RO\nusername admin password P@ss"
    sealed = security.enc_text(secret)
    assert sealed.startswith(security.ENC_PREFIX) and "hunter2" not in sealed and "P@ss" not in sealed
    assert security.dec_text(sealed) == secret
    assert security.enc_text(sealed) == sealed  # never encrypted twice
    assert security.dec_text("plain old row") == "plain old row"  # rows from before encryption still read


def test_site_scope():
    assert security.site_ok({"scope": "all"}, "HQ")
    assert security.site_ok({"scope": "own", "site": "HQ"}, "HQ")
    assert not security.site_ok({"scope": "own", "site": "HQ"}, "Branch")
    assert not security.site_ok({"scope": "own", "site": ""}, "")  # a scoped user with no site sees nothing


def test_channel_secrets_are_sealed_masked_and_restored():
    cfg = {"host": "smtp.example.id", "user": "mon", "password": "s3cret", "auth": "Bearer abc", "url": "https://hook"}
    sealed = notify.seal(cfg)
    assert sealed["password"].startswith(security.ENC_PREFIX) and sealed["auth"].startswith(security.ENC_PREFIX)
    assert sealed["host"] == "smtp.example.id" and sealed["url"] == "https://hook"
    assert notify.unseal(sealed) == cfg
    masked = notify.mask(sealed)
    assert masked["password"] == "********" and "s3cret" not in str(masked) and "abc" not in str(masked)
    assert notify.seal(sealed) == sealed


def test_password_change_invalidates_old_session_tag():
    assert security._pw_tag("scrypt$a$b") != security._pw_tag("scrypt$a$c")
    assert security._pw_tag("scrypt$a$b") == security._pw_tag("scrypt$a$b")
    c = security.make_cookie(7, "scrypt$a$b", epoch=2)
    assert security._serializer().loads(c) == {"u": 7, "p": security._pw_tag("scrypt$a$b"), "e": 2}


def test_totp_round_trip_and_rejection():
    sec = security.totp_new_secret()
    assert len(sec) >= 32
    code = security.totp_code(sec)
    assert len(code) == 6 and code.isdigit()
    assert security.totp_verify(sec, code)
    assert not security.totp_verify(sec, "000000" if code != "000000" else "999999")
    assert not security.totp_verify(sec, "abcdef")
    uri = security.totp_uri(sec, "admin", "NODE")
    assert uri.startswith("otpauth://totp/") and f"secret={sec}" in uri


def test_live_config_parser_extracts_vlans_ips_and_ports():
    from app import analyzer
    sample = """
#
vlan 102
 name MGMT
#
interface Vlan-interface102
 ip address 10.181.2.254 255.255.255.0
#
interface Ten-GigabitEthernet1/0/1
 port link-mode bridge
 port access vlan 102
 description Link-to-PaloAlto
#
"""
    p = analyzer.parse_running_config(sample)
    assert any(v["id"] == 102 and v["ip"] == "10.181.2.254/24" for v in p["vlans"])
    assert p["interfaces"]["Ten-GigabitEthernet1/0/1"]["vlan"] == "102"
    assert p["interfaces"]["Ten-GigabitEthernet1/0/1"]["description"] == "Link-to-PaloAlto"
    assert len(p["ips"]) == 1 and p["ips"][0]["network"] == "10.181.2.0/24"


class FakeReq:
    method = "GET"
    headers = {}
    state = type("S", (), {})()


def test_agent_token_is_refused_outside_agent_endpoints(monkeypatch):
    agent = {"id": 0, "username": "token:srv", "role": "viewer", "via": "token", "token_scope": "agent"}
    monkeypatch.setattr(security, "user_from_request", lambda r: agent)
    with pytest.raises(HTTPException) as e:
        security.need("viewer")(FakeReq())
    assert e.value.status_code == 403
    with pytest.raises(HTTPException):
        security.need("operator")(FakeReq())
    assert security.need("operator", agent_ok=True)(FakeReq())["username"] == "token:srv"  # /agent/report and /siem/ingest
    viewer = {**agent, "token_scope": "read"}
    monkeypatch.setattr(security, "user_from_request", lambda r: viewer)
    with pytest.raises(HTTPException):
        security.need("operator", agent_ok=True)(FakeReq())  # a read token cannot post reports


def test_host_cannot_look_like_a_command_option():
    from app import netutil
    assert netutil.valid_host("10.0.0.1") and netutil.valid_host("sw-core.example.id") and netutil.valid_host("::1") and netutil.valid_host("fe80::1")
    assert not netutil.valid_host("-f") and not netutil.valid_host("-oX") and not netutil.valid_host("") and not netutil.valid_host("a b")


def test_csv_cells_cannot_start_a_formula_and_file_names_are_clean():
    from app import netutil
    assert netutil.csv_safe("=HYPERLINK(\"http://x\")") == "'=HYPERLINK(\"http://x\")"
    assert netutil.csv_safe(" =CMD()") == "' =CMD()"
    assert netutil.csv_safe("@SUM(A1)").startswith("'") and netutil.csv_safe("normal") == "normal" and netutil.csv_safe(5) == 5
    assert netutil.file_safe('a"b\r\nc/d') == "a_b_c_d"


def test_ssh_readonly_blocks_injection_and_requires_word_boundary():
    from app import ssh
    prof = {"readonly_prefixes": "show, display, ping"}
    assert ssh.readonly("show version", prof)
    assert ssh.readonly("display", prof)
    assert not ssh.readonly("show version\rreload", prof)
    assert not ssh.readonly("show run | redirect tftp://x/a", prof)
    assert not ssh.readonly("show version > /tmp/x", prof)
    assert not ssh.readonly("showrun", prof)


def test_ssrf_host_and_url_blocking():
    from app import netutil
    assert netutil.is_blocked_host("127.0.0.1")
    assert netutil.is_blocked_host("169.254.169.254")
    assert netutil.is_blocked_host("localhost")
    assert not netutil.is_blocked_host("10.20.30.40")
    with pytest.raises(ValueError):
        netutil.check_url_safe("http://169.254.169.254/latest/meta-data/")
    netutil.check_url_safe("https://10.20.30.40/webhook")


def test_discovery_expand_rejects_huge_cidr_before_allocating():
    from app import discovery
    with pytest.raises(ValueError):
        discovery.expand("10.0.0.0/8")
    with pytest.raises(ValueError):
        discovery.expand("10.0.0.1-10.0.20.1")
    assert len(discovery.expand("10.0.0.0/29")) == 6


def test_robust_z_handles_all_zero_values_with_zero_floor():
    from app import insight
    res = insight.robust_z([0.0] * 40, recent=6, floor=0.0)
    assert res is not None and res[0] == 0.0


def test_snmp_cred_validation_and_cookie_revocation(monkeypatch):
    monkeypatch.setattr(security.settings, "get", lambda k, d=None: 12)
    from app import snmp
    snmp.validate_cred({"version": "2c", "community": "pub", "port": 161})
    with pytest.raises(ValueError):
        snmp.validate_cred({"version": "9"})
    with pytest.raises(ValueError):
        snmp.validate_cred({"version": "3", "level": "authPriv", "auth_proto": "-oX"})
    c = "dummy-cookie-token"
    assert not security._is_revoked(c)
    security.revoke_cookie(c)
    assert security._is_revoked(c)


def test_oidc_pkce_and_jwt_payload_decode():
    import base64, hashlib, json
    from app import sso
    verifier, challenge = sso._pkce_pair()
    assert len(verifier) >= 43
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    assert challenge == expected
    payload = {"sub": "user-1", "preferred_username": "alice", "email": "alice@example.com"}
    seg = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    assert sso._decode_jwt_payload(f"eyJhbGciOiJub25lIn0.{seg}.sig") == payload


def test_chatops_help_and_config_drift_count(monkeypatch):
    from app import chatops, configure, deliver
    monkeypatch.setattr(deliver, "ctx", lambda: {"lang": "en", "tz": 7.0, "url": "", "company": ""})
    res = chatops.execute_command("/help", actor="test")
    assert "/status" in res and "/alerts" in res and "/find" in res and "*" not in res
    assert configure.drift_lines_count("hostname sw1\nvlan 10\n", "hostname sw1\nvlan 20\n") == 2
    assert configure.drift_lines_count("hostname sw1\n", "hostname sw1\n") == 0


def test_parse_running_config_acl_insights_and_session_ssh_vault():
    from app import analyzer, mine
    cfg = """
telnet server enable
snmp-agent community read public
#
acl advanced 3000
 rule 0 permit tcp destination-port eq 5900
#
acl advanced 3112
 description Block_Ping
 rule 10 deny ip source 10.181.12.0 0.0.0.255 destination 10.0.0.0 0.255.255.255
 rule 100 permit ip
#
traffic classifier cls3000
 if-match acl 3000
#
interface GigabitEthernet1/0/1
 description Uplink-Core
 port link-type trunk
 packet-filter 3112 inbound
#
"""
    p = analyzer.parse_running_config(cfg)
    assert len(p["acls"]) == 2
    acl3112 = next(a for a in p["acls"] if a["id"] == "3112")
    assert acl3112["rules_count"] == 2 and "GigabitEthernet1/0/1" in acl3112["applied_on"]
    acl3000 = next(a for a in p["acls"] if a["id"] == "3000")
    assert acl3000.get("via_classifier") == "cls3000"
    titles = [i["title"] for i in p["insights"]]
    assert any("Telnet" in t for t in titles)
    assert any("SNMP" in t for t in titles)

    # Session SSH vault isolation by user & epoch
    mine.set_session_ssh(9999, 1, 77, {"username": "op1", "password": "secret"})
    assert mine.session_ssh_for(9999, 1, 77)["username"] == "op1"
    assert mine.session_ssh_for(9999, 2, 77) is None
    mine.clear_session_ssh(9999, 77)
    assert mine.session_ssh_for(9999, 1, 77) is None
