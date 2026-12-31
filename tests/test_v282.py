"""2.8.2: faster report, terminal sessions that close cleanly, Telnet in Session Audit."""
import asyncio, datetime as dt, json, random
from app import monthly, ssh

T0 = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)


def slow_blind(l, many):
    return [len({y["site"] for y in l if abs((y["from"] - x["from"]).total_seconds()) <= 120}) >= many for x in l]


def test_cut_off_is_found_the_same_way_but_fast(monkeypatch):
    rnd = random.Random(1)
    ev = []
    for i in range(400):
        at = T0 + dt.timedelta(seconds=rnd.randrange(86400))
        ev.append(({"ts": at, "site": f"S{rnd.randrange(12)}", "name": f"d{i}"}, at + dt.timedelta(minutes=9), 540))
    for s in range(12):  # every site at once: NODE itself was cut off
        ev.append(({"ts": T0 + dt.timedelta(hours=30, seconds=s * 5), "site": f"S{s}", "name": f"x{s}"}, T0 + dt.timedelta(hours=31), 3600))
    monkeypatch.setattr(monthly.db, "q", lambda *a, **k: [])
    monkeypatch.setattr(monthly.db, "q1", lambda *a, **k: {"n": 12})
    monkeypatch.setattr(monthly.rollup, "span", lambda d: (T0, T0 + dt.timedelta(days=3)))
    monkeypatch.setattr(monthly.reports, "outages", lambda e, end: ev)
    seen = {}
    real = sorted

    def keep(it, **k):
        r = real(it, **k)
        if r and isinstance(r[0], dict) and "to" in r[0]:
            seen["l"] = r
        return r
    monkeypatch.setattr(monthly, "sorted", keep, raising=False)
    out = monthly.interruptions(T0.date(), T0.date(), "")
    assert [x["blind"] for x in seen["l"]] == slow_blind(seen["l"], 4)
    assert not any(n.startswith("x") for g in out for n in g["names"])


class Browser:
    """A browser tab that types some lines and is then closed without a goodbye."""

    def __init__(self, typed):
        self.typed, self.shown = list(typed), []

    async def receive_text(self):
        await asyncio.sleep(0.05)
        if not self.typed:
            raise ConnectionError("tab closed")
        return json.dumps({"t": "d", "d": self.typed.pop(0)})

    async def send_text(self, s):
        self.shown.append(s)


def test_telnet_session_is_recorded_and_closes_quietly(monkeypatch):
    saved, complaints = [], []
    monkeypatch.setattr(ssh.db, "q1", lambda sql, a: saved.append(a) or {"id": 7})
    monkeypatch.setattr(ssh.db, "ex", lambda sql, a: saved.append(a))
    monkeypatch.setattr(ssh.db, "J", lambda v: v)
    monkeypatch.setattr(ssh.security, "enc_text", lambda s: s)

    async def device(r, w):
        w.write(b"Password: ")
        await r.read(100)
        w.write(b"\r\nSW1# ")
        while d := await r.read(100):
            w.write(d + b"SW1# ")

    async def main():
        asyncio.get_running_loop().set_exception_handler(lambda loop, c: complaints.append(c["message"]))
        srv = await asyncio.start_server(device, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        await ssh.telnet_bridge(Browser(["hunter2\r", "show version\r"]), {"id": 3, "ip": "127.0.0.1", "telnet_port": port, "name": "SW1"}, "budi", "10.0.0.9")
        srv.close()
        import gc
        gc.collect()
        await asyncio.sleep(0)
    asyncio.run(main())
    assert saved[0] == (3, "budi", "", "telnet", "10.0.0.9")
    n, touched, cmds, text, sid = saved[-1]
    assert (n, touched, cmds, sid) == (1, False, ["show version"], 7) and "SW1#" in text
    assert "hunter2" not in str(cmds) and not complaints
