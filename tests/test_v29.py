"""2.9: notifications. Words of messages, quiet hours, periods of reports, who gets what."""
import datetime as dt, types
import pytest
from app import brief, channels, deliver, notifytext as T, rollup

C = {"lang": "id", "tz": 7.0, "url": "", "company": ""}
U = dt.timezone.utc


def fact(**k):
    return {"id": 7, "code": "NET-DWN-00007", "kind": "device_down", "type": "device_down", "sev": "critical", "title": "SW-1 is unreachable", "dev": "SW-1", "ip": "192.0.2.1", "site": "Gresik", "role": "core", "port": "", "value": None, "key": "dev:1:device_down",
            "opened": "2027-01-01T03:00:00+00:00", "resolved": "2027-01-01T04:30:00+00:00", "many": "", "n": 1, "sites": ["Gresik"], "analysis": {}, "team": "Team 1", "shift": "Pagi", "coordinators": [], "waiting": 15, **k}


def test_alert_text_in_both_languages():
    a = T.alert("opened", [fact()], C)
    assert a["body"].startswith("🔴 *SW-1 (Gresik) down*\n") and "KRITIS" in a["subject"] and "1 Jan 2027, 10:00 WIB" in a["body"]
    r = T.alert("resolved", [fact()], {**C, "lang": "en"})
    assert "SW-1 (Gresik) is up again" in r["body"] and "1 h 30 min" in r["body"] and "On duty" not in r["body"]


def test_isp_story():
    link = dict(dev="ISP-LINTASARTA-LEMBAR", site="Lembar", role="interchange")
    slow = T.alert("opened", [fact(kind="high_latency", sev="warning", value=226.4, usual=28, **link)], C)["body"]
    assert slow.startswith("🟠 *Latensi tinggi di link ISP Lintasarta Lembar*\nSekarang: 226 ms, biasanya 28 ms")
    down = T.alert("opened", [fact(before=[{"kind": "high_latency", "value": 226, "at": "2027-01-01T01:40:00+00:00"}], **link)], C)["body"]
    assert "*Link ISP Lintasarta Lembar down*" in down and "Sebelumnya: latensi 226 ms sejak 08:40" in down
    assert T.alert("resolved", [fact(many="net", sites=["A", "B"])], C)["body"].startswith("✅ *2 cabang normal lagi*")
    assert "2 sites lose packets at the same time" in T.alert("opened", [fact(kind="packet_loss", many="net", sites=["A", "B"])], {**C, "lang": "en"})["body"]
    assert "console" not in T.alert("opened", [fact(analysis={"actions": [{"code": "act.console", "p": {}}]}, **link)], C)["body"]
    for kind in T.KEY:  # every kind, both languages, open and over
        for lang in T.WORDS:
            for event in ("opened", "resolved"):
                assert "{" not in T.alert(event, [fact(kind=kind, value=50, port="1/0/1")], {**C, "lang": lang})["body"]


def test_names_cannot_break_an_email():
    h = T.alert("opened", [fact(dev="<script>x</script>", title="<b>")], {**C, "company": "<i>"})["html"]
    assert "<script>" not in h and "&lt;script&gt;" in h and "<i>" not in h
    assert channels.to_html("*a<b* & `c*d*`") == "<b>a&lt;b</b> &amp; <code>c*d*</code>" or "<code>" in channels.to_html("`c`")


def test_every_type_has_a_group_and_every_kind_a_type():
    assert set(T.KIND.values()) | {"isp_down", "isp_quality", "device_down", "server", "hardware"} == T.KEYS
    assert T.type_of("device_down", "interchange") == "isp_down" and T.type_of("srv_disk") == "server" and T.type_of("log_anything") == "hardware"


def test_quiet_hours_over_midnight():
    r = {"quiet_from": "22:00", "quiet_to": "06:00"}
    at = lambda h: dt.datetime(2027, 1, 1, h, tzinfo=U)
    assert deliver.quiet_until(r, at(16), 7).astimezone(U) == at(23)  # 23:00 WIB until 06:00 WIB
    assert deliver.quiet_until(r, at(20), 7).astimezone(U) == at(23)  # 03:00 WIB
    assert deliver.quiet_until(r, at(3), 7) is None
    assert deliver.quiet_until({"quiet_from": "", "quiet_to": ""}, at(16), 7) is None


def test_who_gets_what():
    g = {1: ["device_down"], 2: ["vpn"]}
    p = lambda groups=(), sites=(): {"groups": list(groups), "sites": list(sites)}
    assert deliver.wants(p(), g, "vpn", []) and not deliver.wants(p([1]), g, "vpn", []) and deliver.wants(p([1, 2]), g, "vpn", [])
    assert deliver.wants(p(sites=["Gresik"]), g, "device_down", ["Dumai", "Gresik"]) and not deliver.wants(p(sites=["Gresik"]), g, "node", [])


SHIFTS = [{"no": 1, "code": "P", "name": "Pagi", "start_hour": 8}, {"no": 2, "code": "S", "name": "Sore", "start_hour": 15}, {"no": 3, "code": "M", "name": "Malam", "start_hour": 22}]


@pytest.fixture
def roster(monkeypatch):
    monkeypatch.setattr(brief.duty, "cfg", lambda: (SHIFTS, [], {"tz_offset": 7}))
    monkeypatch.setattr(rollup, "tz", lambda: 7.0)


def test_periods(roster):
    now = dt.datetime(2027, 1, 1, 1, 10, tzinfo=U)  # Friday 08:10 WIB
    s = brief.period("shift", now, 7)
    assert s["key"] == "2026-12-31/M" and s["from"].astimezone(U) == dt.datetime(2026, 12, 31, 15, tzinfo=U) and s["to"].astimezone(U) == dt.datetime(2027, 1, 1, 1, tzinfo=U)
    assert brief.period("daily", now, 7)["days"] == (dt.date(2026, 12, 31),) * 2
    assert brief.period("weekly", now, 7)["days"] == (dt.date(2026, 12, 21), dt.date(2026, 12, 27))
    assert brief.period("monthly", now, 7)["days"] == (dt.date(2026, 12, 1), dt.date(2026, 12, 31))
    assert brief.period("shift", dt.datetime(2026, 12, 31, 20, tzinfo=U), 7)["key"] == "2026-12-31/S"  # 03:00 WIB, in the night shift


def test_a_report_is_due_once_and_not_half_a_day_late(roster):
    at = lambda h, m=0, d=1: dt.datetime(2027, 1, d, h, m, tzinfo=dt.timezone(dt.timedelta(hours=7)))
    assert brief.due("daily", at(6, 59), 7, "07:00") == "" and brief.due("daily", at(7), 7, "07:00") == "2026-12-31" and brief.due("daily", at(12), 7, "07:00") == ""
    assert brief.due("weekly", at(7), 7, "07:00") == "" and brief.due("weekly", at(7, d=4), 7, "07:00") == "2026-12-28"
    assert brief.due("monthly", at(8), 7, "07:00") == "2026-12-01" and brief.due("monthly", at(8, d=2), 7, "07:00") == ""
    assert brief.due("shift", at(15, 2), 7, "07:00") == "" and brief.due("shift", at(15, 6), 7, "07:00") == "2027-01-01/P"


def test_long_text_is_split_at_lines():
    parts = channels.split_text("\n".join(f"line {i}" for i in range(2000)), 500)
    assert all(len(p) <= 500 for p in parts) and "\n".join(parts).count("line") == 2000


def test_numbers():
    assert channels.wa_number("0812-3456-7890") == "6281234567890" and channels.wa_number("120363@g.us") == "120363@g.us"
    assert T.num(13784, "id") == "13.784" and T.num(99.456, "id", 2) == "99,46" and T.dur(461, "id") == "7 jam 41 menit"


def test_tokens_stay_out_of_errors(monkeypatch):
    def boom(req, timeout=0):
        raise OSError(req.full_url)
    monkeypatch.setattr(channels.urllib.request, "urlopen", boom)
    with pytest.raises(channels.SendError) as e:
        channels.tg_call("123:SECRETTOKEN", "getMe")
    assert "SECRET" not in str(e.value)


# ---------- 2.9.1 ----------
def test_only_isp_labels_go_to_the_provider():
    from app import topology
    assert topology.is_isp({"name": "ISP-ASTINET-DUMAI", "role": "other"}) and topology.is_isp({"name": "x", "role": "interchange"}) and not topology.is_isp({"name": "CRISP-SW", "role": "core"})
    acts = {"actions": [{"code": "act.check_isp", "p": {"site": "Gresik"}}]}
    for kind in ("device_down", "packet_loss", "high_latency"):
        own = T.alert("opened", [fact(kind=kind, value=20, analysis=acts)], C)["body"]
        assert "ISP" not in own, own
        link = T.alert("opened", [fact(kind=kind, value=20, dev="ISP-LINTASARTA-LEMBAR", site="Lembar", role="interchange")], C)["body"]
        assert "Tindak lanjut: Koordinasi ke ISP Lintasarta, sebutkan ID sirkuit Lembar" in link
    assert T.type_of("packet_loss", "interchange") == "isp_quality" and T.type_of("packet_loss", "core") == "quality"


def test_every_example_reads_well_in_both_languages():
    from app import notifyapi
    for k in notifyapi.SAMPLES:
        for lang in ("id", "en"):
            a, b = (notifyapi.sample(k + x, {**C, "lang": lang})["body"] for x in ("", "_over"))
            assert "{" not in a + b and "None" not in a + b and a.split("\n")[0][2:] != b.split("\n")[0][2:], (k, a, b)
    assert "Disk D: di SERVER-01 (Gresik) terisi 91%" in notifyapi.sample("disk", C)["body"]
    assert "VLAN CORE-SW-01 1/0/3 berubah: 10 → 20" in notifyapi.sample("vlan", C)["body"]
    assert "Rincian: HTTP 502" in notifyapi.sample("app", C)["body"]


def test_fan_is_a_word():
    import re
    from app import analyzer
    rx = {c: p for c, _, p, _ in analyzer._LOG_PATTERNS}["hw_fault"]
    assert not re.search(rx, "user stefanf (failure) Authentication failed", re.I) and re.search(rx, "Fan 2 failed", re.I)


def test_view_only_role():
    from app import people, security
    k, _, _, base, menus, scope = next(r for r in people.ROLES if r[0] == "viewonly")
    u = {"menus": menus, "role": base}
    assert base == "viewer" and scope == "all" and set(menus) <= set(people.MENUS)
    for p in ("/api/ssh/sessions", "/api/desktop/session", "/api/remote/exec", "/api/config/drift", "/api/config/snapshots", "/api/v1/config/jobs", "/api/config/whatever", "/api/discovery/scan", "/api/chatops/command"):
        assert not security.menu_allows(u, p), p
    for p in ("/api/alerts", "/api/soc/dashboard", "/api/reports/sla-board", "/api/siem/events", "/api/checks"):
        assert security.menu_allows(u, p), p


def test_commands_who_may_ask(monkeypatch):
    from app import botcmd, chatops, channels
    sent, ran = [], []
    monkeypatch.setattr(channels, "tg_call", lambda t, m, d=None, timeout=0: sent.append((m, d)))
    monkeypatch.setattr(chatops, "access", lambda c: {"-100200": {"sites": ["Gresik"], "ack": False}, "5001": {"sites": [], "ack": True}}.get(c))
    monkeypatch.setattr(deliver, "rules", lambda: {"lang": "id"})
    monkeypatch.setattr(botcmd, "run", lambda *a, **k: ran.append(a) or "✅ ok")
    up = lambda text, chat=5001, kind="private", **k: {"update_id": 1, "message": {"text": text, "chat": {"id": chat, "type": kind}, "from": {"username": "ann"}, **k}}
    chatops.handle("t", up("/status", 999), "node_bot")
    chatops.handle("t", up("hello"), "node_bot")
    chatops.handle("t", up("/status@other_bot"), "node_bot")
    chatops.handle("t", up("/status", date=1000), "node_bot")
    chatops.handle("t", up("/kick", -100200, "group"), "node_bot")
    assert not ran and not sent
    chatops.handle("t", up("/status@node_bot", -100200, "group"), "node_bot")
    assert ran.pop() == ("/status@node_bot", "@ann", ["Gresik"], False) and sent.pop()[0] == "sendMessage"
    chatops.handle("t", up("/ack", reply_to_message={"text": "Link down\nKode: NET-DWN-00042"}), "node_bot")
    assert ran.pop()[0] == "/ack NET-DWN-00042"
    sent.clear()
    chatops.handle("t", {"callback_query": {"id": "1", "data": "ack:42", "from": {"username": "ann"}, "message": {"message_id": 3, "chat": {"id": 5001}}}})
    assert ran.pop()[0] == "/ack 42" and [m for m, _ in sent] == ["answerCallbackQuery", "editMessageReplyMarkup", "sendMessage"]
    chatops.handle("t", {"callback_query": {"id": "1", "data": "ack:42", "message": {"chat": {"id": 999}}}})
    assert not ran
    for _ in range(40):
        chatops.handle("t", up("/status", -100200, "group"), "node_bot")
    assert len(ran) < 21


def test_command_words():
    from app import botcmd
    assert botcmd.known("/status") and botcmd.known("/piket@x_bot") and not botcmd.known("/foo")
    assert all(hasattr(botcmd.Ask, c[0]) for c in botcmd.COMMANDS) and set(botcmd.W["id"]) == set(botcmd.W["en"]) and set(T.WORDS["id"]) == set(T.WORDS["en"])
    assert botcmd.like("isp lembar") == "%isp%lembar%" and botcmd.like("a_b") == "%a%b%"
    assert botcmd.run("/help", c=C).startswith("👋") and "/ack" not in botcmd.run("/help", c=C) and "/ack" in botcmd.run("help", can_ack=True, c=C)
    assert "hanya bisa melihat" in botcmd.run("/ack 4", c=C)
