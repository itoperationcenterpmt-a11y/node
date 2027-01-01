"""2.8: calm alerts, new devices, tickets, the monthly report."""
import datetime as dt, json, types
import pytest
from app import backup, calm, foreign, monthly, rollup, ticketing


def test_one_lost_ping_is_not_a_problem():
    c, seen = calm.Calm(), []
    for i in range(20):  # every 30 s; one of two packets is lost once
        seen.append(c.level("d", 50 if i == 12 else 0, i * 30, 300, "mean"))
    assert seen[0] is None and seen[3] is None                      # nothing is judged before the window is filled
    assert max(x for x in seen if x is not None) < 20
    for i in range(20, 40):
        v = c.level("d", 50, i * 30, 300, "mean")
    assert v == 50


def test_old_measurements_leave_the_window():
    c = calm.Calm()
    for i in range(20):
        c.level("d", 500, i * 30, 300)
    assert c.level("d", 10, 10000, 300) is None                     # after a pause it starts again


def test_open_and_close_need_time():
    c = calm.Calm()
    assert c.seen("f", 100) == 0 and c.seen("f", 220) == 120
    assert c.clear("f", 230) == 0 and c.clear("f", 530) == 300
    assert c.seen("f", 540) == 0 and c.clear("f", 550) == 0         # it came back, so the quiet time starts again
    assert calm.hold(0, 300, 1800) == calm.hold(1, 300, 1800) == 300 and calm.hold(2, 300, 1800) == 1800


def al(i, site, role="switch", kind="packet_loss", **k):
    return {"id": i, "kind": kind, "site": site, "role": role, "opened": i, **k}


def test_shared_cause():
    same = calm.shared([al(1, "A"), al(2, "A", "firewall"), al(3, "A"), al(4, "B")], 26)
    assert same == {i: (2, "site") for i in (1, 2, 3)}               # the firewall speaks for its site, B stands alone
    net = calm.shared([al(i, f"S{i}") for i in range(1, 10)], 26)
    assert set(net) == set(range(1, 10)) and set(net.values()) == {(1, "net")}
    assert calm.shared([al(i, f"S{i}") for i in range(1, 8)], 26) == {}  # 7 of 26 sites is less than 30 %
    assert calm.shared([al(1, "A"), al(2, "A"), al(3, "A", suppressed=1)], 26) == {}
    assert calm.shared([al(i, "A", kind="high_cpu") for i in range(1, 9)], 26) == {}


@pytest.mark.parametrize("name,vlan", [("Vlan-interface10", 10), ("vlan30", 30), ("Vlan100", 100), ("ethernet1/3.210", 210), ("ethernet1/3", None), ("GigabitEthernet1/0/24", None), ("", None), (None, None), ("vlan0", None)])
def test_vlan_of(name, vlan):
    assert foreign.vlan_of(name) == vlan


class Answer:
    def __init__(self, text): self.t = text.encode()
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def read(self, n=0): return self.t


def test_ticket_number_and_login(monkeypatch):
    sent, saved = [], []
    cfg = {"ticket_webhook_url": "https://desk.test/hook", "ticket_webhook_auth": "locked"}
    monkeypatch.setattr(ticketing, "settings", types.SimpleNamespace(get=cfg.get))
    monkeypatch.setattr(ticketing, "security", types.SimpleNamespace(dec_text=lambda x: "Bearer x" if x == "locked" else x))
    monkeypatch.setattr(ticketing, "db", types.SimpleNamespace(q1=lambda *a: {"id": 7, "severity": "critical", "title": "down", "opened_at": None}, ex=lambda q, p: saved.append(p)))
    answers = iter(['{"number":"ENT-12"}', "ok", '{"id":0}'])
    monkeypatch.setattr(ticketing.netutil, "safe_urlopen", lambda r, timeout=0: sent.append(r) or Answer(next(answers)))
    assert [ticketing.create(7, "NODE") for _ in range(3)] == ["ENT-12", "TKT-7", "TKT-7"]
    assert sent[0].get_header("Authorization") == "Bearer x" and json.loads(sent[0].data)["created_by"] == "NODE" and saved[0] == ("ENT-12", 7)
    cfg["ticket_webhook_url"] = ""
    with pytest.raises(ValueError):
        ticketing.create(7, "NODE")


def test_month_bounds():
    assert monthly.bounds("2028-02") == (dt.date(2028, 2, 1), dt.date(2028, 2, 29))
    for bad in ("2026-13", "2026", "", "2026-1"):
        with pytest.raises(Exception):
            monthly.bounds(bad)


def test_interruptions(monkeypatch):
    t = lambda h, m=0: dt.datetime(2026, 11, 5, h, m, tzinfo=dt.timezone.utc)
    ev = []
    def down(dev, site, a, b):
        ev.append({"ts": a, "device_id": dev, "detail": "up -> down", "name": f"d{dev}", "site": site, "role": "switch"})
        if b:
            ev.append({"ts": b, "device_id": dev, "detail": "down -> up", "name": f"d{dev}", "site": site, "role": "switch"})
    down(1, "A", t(1), t(3)); down(2, "A", t(1, 5), t(2))       # one interruption of a site
    down(3, "B", t(5), t(5, 1))                                 # too short
    for i in range(10, 20):
        down(i, f"S{i}", t(8), t(8, 20))                        # ten sites in the same minute: NODE was cut off
    monkeypatch.setattr(monthly, "db", types.SimpleNamespace(q=lambda *a: ev, q1=lambda *a: {"n": 26}))
    monkeypatch.setattr(rollup, "tz", lambda: 7.0)
    a, b = monthly.bounds("2026-11")
    got = monthly.interruptions(a, b, "")
    assert [(g["site"], g["minutes"], g["names"]) for g in got] == [("A", 120.0, ["d1", "d2"])]
    assert monthly.interruptions(a, b, "B") == []


def test_blind_condition_uses_the_same_half_minutes():
    assert rollup.BIN.format("m.ts") in rollup.seen() and rollup.BIN.format("p.ts") in rollup.seen("p.ts")


def test_a_backup_of_an_older_version_still_loads():
    assert backup.columns("id,name", ["id", "name", "added_later"], "users") == '"id", "name"'
    for bad in ("id,gone", 'id,"x"") FROM"', ""):
        with pytest.raises(ValueError):
            backup.columns(bad, ["id", "name"], "users")


def test_an_error_does_not_quote_the_row():
    e = Exception("missing data\nCONTEXT: COPY users, line 2: secret")
    e.diag = types.SimpleNamespace(message_primary="missing data for column", context='COPY users, line 2: "1,admin,secret"')
    assert backup.reason(e) == "missing data for column (table users)"


def test_a_backup_that_is_interrupted_leaves_no_file(monkeypatch, tmp_path):
    class Boom:
        def connection(self):
            raise RuntimeError("stopped halfway")
    monkeypatch.setattr(backup, "DIR", lambda: tmp_path)
    monkeypatch.setattr(backup, "db", types.SimpleNamespace(pool=Boom()))
    with pytest.raises(RuntimeError):
        backup.make()
    assert list(tmp_path.iterdir()) == []


def test_part_of_a_log_table_ends_at_a_whole_row():
    import csv, io
    rows = [[str(i), 'line one\nline "two", ' + "x" * 300] for i in range(3000)]
    f = io.StringIO()
    csv.writer(f, lineterminator="\n").writerows([["id", "message"]] + rows)
    z = io.BytesIO(f.getvalue().encode())
    got = list(csv.reader(io.StringIO(b"".join(backup.part(z, 200_000)).decode())))[1:]
    assert got == rows[:len(got)] and 500 < len(got) < 1200
    assert z.read() == b""  # the rest was read too, so damage further on is noticed


def test_a_running_backup_does_not_hold_up_the_poller(monkeypatch):
    import threading, time
    go, ran = threading.Event(), []
    monkeypatch.setattr(backup, "_run_due", lambda: (backup._making.acquire(), ran.append(1), go.wait(5), backup._making.release()))
    t = time.time()
    backup.scheduled()
    time.sleep(0.1)
    backup.scheduled()
    assert time.time() - t < 1 and ran == [1]
    go.set()


def test_a_big_backup_of_our_own_may_be_restored(tmp_path):
    f = tmp_path / "node-x.zip"
    with open(f, "wb") as h:
        h.truncate(1_087_417_557)
    assert backup.max_size(f) > 60_000_000_000
