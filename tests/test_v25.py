"""2.5: audit fixes that can be checked without a database."""
import os, pathlib, sys, threading, time
os.environ.setdefault("SECRET_KEY", "test-key-" + "x" * 40)
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import pytest
from fastapi import HTTPException
from app import cache, configure, db, main, monitor, security, soc, sso

ISS, CID = "https://idp.example.id", "node"
GOOD = {"sub": "u1", "iss": ISS, "aud": CID, "exp": 2000, "nonce": "n"}


@pytest.mark.parametrize("bad", [{"sub": ""}, {"iss": "https://evil.example"}, {"aud": "other"}, {"aud": [CID, "other"]}, {"exp": 900}, {"nonce": "x"}])
def test_id_token_claims_are_checked(bad):
    sso.check_claims(GOOD, ISS + "/", CID, "n", now=1000)
    with pytest.raises(ValueError):
        sso.check_claims({**GOOD, **bad}, ISS, CID, "n", now=1000)


@pytest.mark.parametrize("acct", [{"role": "admin"}, {"totp_secret_enc": "enc1:x"}, {"oidc_sub": "someone-else"}])
def test_sso_never_takes_over_a_protected_account(monkeypatch, acct):
    row = {"id": 1, "username": "budi", "role": "viewer", "totp_secret_enc": "", "oidc_sub": "", **acct}
    monkeypatch.setattr(db, "q1", lambda sql, a=None: None if "oidc_sub=" in sql else row)
    monkeypatch.setattr(db, "ex", lambda *a: pytest.fail("must not link"))
    with pytest.raises(HTTPException) as e:
        sso.find_user("key", "budi", {})
    assert e.value.status_code == 403


def test_menus_are_enforced_by_the_server():
    u = {"role": "operator", "menus": ["devices", "ssh"]}
    assert not security.menu_allows(u, "/api/soc/dashboard") and not security.menu_allows(u, "/api/v1/siem/events") and not security.menu_allows(u, "/api/config/push")
    assert security.menu_allows(u, "/api/devices") and security.menu_allows(u, "/api/ssh/sessions") and security.menu_allows(u, "/api/config/snapshots/4")
    assert security.menu_allows({"role": "viewer", "menus": ["siem"]}, "/api/soc/dashboard")  # roles from before the SOC menu keep it
    assert security.menu_allows({"role": "operator", "menus": ["*"]}, "/api/soc/edl") and security.menu_allows({"role": "admin", "menus": []}, "/api/soc/edl")


def test_a_2fa_code_works_once():
    s = security.totp_new_secret()
    c = security.totp_code(s)
    assert security.totp_consume(990, s, c) and not security.totp_consume(990, s, c) and security.totp_consume(991, s, c)


def test_config_secrets_are_masked_for_read_only_roles():
    cfg = "snmp-server community s3cr RO\n password cipher $c$3$abc\nsnmp-agent community read Pub1\nset mgt-config users admin phash $1$zz\ninterface Vlan10\n ip address 10.1.1.1 255.255.255.0\n pre-shared-key simple hunter2"
    out = configure.redact(cfg)
    assert not any(x in out for x in ("s3cr", "$c$3$abc", "Pub1", "$1$zz", "hunter2"))
    assert "interface Vlan10" in out and "10.1.1.1 255.255.255.0" in out


def test_credential_tests_only_reach_registered_devices(monkeypatch):
    monkeypatch.setattr(db, "q", lambda sql, a=None: [{"site": "HQ"}] if a == ("10.0.0.5",) else [])
    op, branch, adm = {"role": "operator", "scope": "all"}, {"role": "operator", "scope": "own", "site": "Dumai"}, {"role": "admin", "scope": "all"}
    assert main.test_host("10.0.0.5", op) == "10.0.0.5" and main.test_host("10.9.9.9", adm) == "10.9.9.9"
    for host, u in (("10.9.9.9", op), ("10.0.0.5", branch), ("127.0.0.1", adm)):
        with pytest.raises(HTTPException):
            main.test_host(host, u)


def test_block_list_refuses_what_would_cut_the_company_off(monkeypatch):
    monkeypatch.setattr(db, "q1", lambda sql, a=None: {"name": "FW-HO"} if a[0].startswith("10.") else None)
    soc.edl_guard("203.0.113.7")
    for ip in ("0.0.0.0/0", "127.0.0.1", "10.1.0.0/16"):
        with pytest.raises(HTTPException):
            soc.edl_guard(ip)


def test_port_checks_refuse_the_server_itself():
    ok, _, detail, _ = monitor.probe({"kind": "tcp", "target": "127.0.0.1:5432", "timeout_s": 1, "expect": "", "verify_tls": True})
    assert not ok and "not allowed" in detail


def test_cache_serves_stale_and_refreshes_once():
    cache.clear()
    n, gate = [0], threading.Event()

    def slow():
        n[0] += 1
        if n[0] > 1:
            gate.wait(2)
        return n[0]
    assert cache.swr(("t",), 0.05, slow, 60) == 1 and cache.swr(("t",), 0.05, slow, 60) == 1
    time.sleep(0.06)
    assert [cache.swr(("t",), 0.05, slow, 60) for _ in range(5)] == [1] * 5  # nobody waits
    gate.set()
    time.sleep(0.05)
    assert n[0] == 2
    cache.clear("t")
    assert cache.swr(("t",), 5, slow, 60) == 3


def test_a_live_session_ends_when_access_ends():
    import asyncio

    async def go(allowed, work):
        return await security.run_while(None, allowed, work, every=0.02)

    async def forever():
        await asyncio.sleep(30)

    async def quick():
        return "done"

    def broken():
        raise RuntimeError("database away")

    assert asyncio.run(go(lambda: False, quick())) == "done"
    with pytest.raises(PermissionError):
        asyncio.run(go(lambda: False, forever()))
    with pytest.raises(asyncio.TimeoutError):  # a database hiccup does not cut a session
        asyncio.run(asyncio.wait_for(go(broken, forever()), 0.2))


def test_discovery_knows_which_addresses_are_registered(monkeypatch):
    from app import discovery
    monkeypatch.setattr(db, "q", lambda sql, a=None: [{"cidr": "10.1.0.0/24"}] if "subnets" in sql else [{"ip": "10.9.9.9"}])
    assert discovery.all_documented(["10.1.0.7", "10.9.9.9"]) and not discovery.all_documented(["10.1.0.7", "10.2.0.1"])


def test_sign_out_is_remembered_after_a_restart(monkeypatch):
    c = security.make_cookie(1, "h", 1)
    saved = []
    monkeypatch.setattr(db, "ex", lambda sql, a=None: saved.append(a) if "INSERT" in sql else None)
    monkeypatch.setattr(security.settings, "get", lambda k: 12)
    security.revoke_cookie(c)
    security._revoked.clear()
    assert not security._is_revoked(c)
    monkeypatch.setattr(db, "q", lambda sql, a=None: [{"hash": saved[0][0], "exp": time.time() + 60}])
    security.load_revoked()
    assert security._is_revoked(c)
