"""The delivery queue: every message is a row in notify_messages. One thread per channel sends what is due, tries again when it failed, and the rows stay as the delivery log.
Alerts wait a few seconds, so problems that start together become one message, and one that is over before it was sent is not sent at all."""
import datetime as dt, random, threading, time, traceback
from . import channels as CH, config, db, duty, notifytext as T, security, settings

log = config.log
RETRY_MIN = (1, 5, 15, 60)  # minutes until the next attempt
EXPIRE_H = {"report": 12, "test": 1}
HOLD_S, MERGE_OVER = 20, 3
RULES = {"lang": "en", "quiet_from": "22:00", "quiet_to": "06:00", "repeat_min": 60, "report_time": "07:00", "public_url": "", "wa_hour": 20, "wa_day": 100}
CHANNELS = ("telegram", "whatsapp", "email", "webhook")
RANK = {"info": 1, "warning": 2, "critical": 3}
_started, _wa_next = False, 0.0
alive = {"at": 0.0}


# ---------- state ----------
def state(key: str) -> dict:
    r = db.q1("SELECT value FROM notify_state WHERE key=%s", (key,))
    return dict(r["value"]) if r else {}


def put(key: str, value: dict):
    db.ex("INSERT INTO notify_state(key,value) VALUES (%s,%s) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", (key, db.J(value)))


def rules() -> dict:
    return {**RULES, **state("rules")}


def ctx() -> dict:
    r = rules()
    return {"lang": r["lang"], "tz": float(duty.cfg()[2]["tz_offset"]), "url": str(r["public_url"] or "").strip().rstrip("/"), "company": str(settings.get("org_name") or "")}


def server_id() -> str:
    try:
        return str(db.q1("SELECT system_identifier::text || ':' || current_database() id FROM pg_control_system()")["id"])
    except Exception:
        return ""


def is_copy() -> bool:
    """This database came from another server."""
    s, me = state("engine"), server_id()
    return bool(s.get("server") and me and s["server"] != me)


def paused() -> str:
    """Why nothing may leave ('' = sending is on). The first database server that runs this becomes the sender; production data restored on a test machine stays silent until an admin turns it on there."""
    s = state("engine")
    if s.get("off"):
        return "off"
    me = server_id()
    if not s.get("server"):
        put("engine", {**s, "server": me})
        return ""
    return "" if not me or s["server"] == me else "copy"


def _dec(v) -> str:
    try:
        return security.dec_text(str(v or ""))
    except Exception:
        raise CH.SendError("The saved password or token cannot be read with this SECRET_KEY. Enter it again.", permanent=True) from None


def smtp() -> dict:
    c = state("smtp")
    return {**c, "password": _dec(c.get("password"))} if c else {}


def waha() -> dict:
    c = state("waha")
    return {"url": c["url"].rstrip("/"), "key": _dec(c.get("key")), "session": c.get("session") or "default", "auto": False} if c.get("url") else CH.wa_env()


def tg_token() -> str:
    return _dec(settings.get("telegram_bot_token")).strip()


# ---------- queue ----------
def quiet_until(r: dict, now: dt.datetime, tz: float):
    """End of the quiet hours when now is inside them, else None."""
    a, b = r.get("quiet_from") or "", r.get("quiet_to") or ""
    if not a or not b or a == b:
        return None
    n = T.local(now, tz)
    t = f"{n:%H:%M}"
    if not (a <= t < b if a < b else t >= a or t < b):
        return None
    h, m = map(int, b.split(":"))
    end = n.replace(hour=h, minute=m, second=0, microsecond=0)
    return end if end > n else end + dt.timedelta(days=1)


def add(kind: str, channel: str, *, to: dict | None = None, channel_id: int | None = None, name: str = "", key: str = "", sev: str = "info", msg: dict | None = None, data: dict | None = None, at=None) -> int:
    at, msg = at or dt.datetime.now(dt.timezone.utc), msg or {}
    return db.ex("""INSERT INTO notify_messages(kind,channel,recipient_id,channel_id,to_name,target,key,severity,subject,body,html,data,next_try,expires_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                 (kind, channel, to["id"] if to else None, channel_id, to["name"] if to else name, to["target"] if to else "", key, sev, msg.get("subject", ""), msg.get("body", ""), msg.get("html", ""), db.J(data or {}), at,
                  at + dt.timedelta(hours=EXPIRE_H.get(kind, 6))))["id"]


def wants(r: dict, groups: dict, typ: str, sites: list[str]) -> bool:
    """A receiver without groups gets every type; one with locations gets only what happens there."""
    if r["groups"] and not any(typ in groups.get(g, ()) for g in r["groups"]):
        return False
    return not r["sites"] or bool(set(r["sites"]) & set(sites))


def queue_alert(event: str, f: dict):
    """Put one alert (facts) in the queue of everybody it concerns."""
    now, r, tz = dt.datetime.now(dt.timezone.utc), rules(), float(duty.cfg()[2]["tz_offset"])
    groups = {g["id"]: g["types"] for g in db.q("SELECT id,types FROM notify_groups")}
    at = now + dt.timedelta(seconds=HOLD_S)
    for p in db.q("SELECT * FROM notify_recipients WHERE enabled"):
        if event == "resolved":
            last = db.q1("SELECT id,kind,status,attempts,created_at FROM notify_messages WHERE recipient_id=%s AND key=%s AND kind IN ('alert','escalation','recovery') AND status IN ('queued','sending','sent','merged') ORDER BY id DESC LIMIT 1", (p["id"], f["key"]))
            # over before it was sent: nobody needs to hear about it
            if last and db.ex("UPDATE notify_messages SET status='cancelled', detail='Over before it was sent' WHERE id=%s AND status='queued' AND attempts=0 AND kind<>'recovery' RETURNING id", (last["id"],)):
                last = db.q1("SELECT id,kind FROM notify_messages WHERE recipient_id=%s AND key=%s AND kind IN ('alert','escalation','recovery') AND status IN ('sending','sent','merged') AND created_at >= %s ORDER BY id DESC LIMIT 1", (p["id"], f["key"], f.get("opened") or now))
            if last and last["kind"] != "recovery":
                add("recovery", p["channel"], to=p, key=f["key"], sev=f["sev"], data=f, at=at if f["sev"] == "critical" else quiet_until(r, now, tz) or at)
            continue
        if not wants(p, groups, f["type"], f["sites"]):
            continue
        if event == "escalated":
            if p["escalation"]:
                add("escalation", p["channel"], to=p, key=f["key"], sev=f["sev"], data=f, at=at)
            continue
        if p["level"] == "none" or RANK[f["sev"]] < RANK[p["level"]]:
            continue
        when = at if f["sev"] == "critical" else quiet_until(r, now, tz) or at
        # the same trouble again soon after: wait and see whether it stays. Critical trouble waits ten minutes at most.
        wait = min(10, float(r["repeat_min"])) if f["sev"] == "critical" else float(r["repeat_min"])
        last = db.q1("SELECT max(sent_at) t FROM notify_messages WHERE recipient_id=%s AND key=%s AND kind='alert' AND status IN ('sent','merged') AND sent_at > now() - (%s * interval '1 minute')", (p["id"], f["key"], r["repeat_min"]))["t"] if r["repeat_min"] else None
        if last:
            when = max(when, now + dt.timedelta(minutes=wait))
        add("alert", p["channel"], to=p, key=f["key"], sev=f["sev"], data={**f, "event": event}, at=when)


EVENT = {"alert": "opened", "recovery": "resolved", "escalation": "escalated"}


def compose(rows: list[dict]) -> dict:
    fs = [r["data"] for r in rows]
    return T.alert(fs[0].get("event") or EVENT[rows[0]["kind"]] if len(fs) == 1 else EVENT[rows[0]["kind"]], fs, ctx())


def merge(channel: str):
    """Write the text of messages that are due. More than a few of one kind for one receiver become one."""
    due = db.q("SELECT * FROM notify_messages WHERE channel=%s AND status='queued' AND body='' AND kind IN ('alert','recovery','escalation') AND recipient_id IS NOT NULL AND next_try <= now() ORDER BY id LIMIT 400", (channel,))
    by: dict = {}
    for m in due:
        by.setdefault((m["recipient_id"], m["kind"], m["severity"] == "critical"), []).append(m)
    for l in by.values():
        for g in [l] if len(l) > MERGE_OVER else [[m] for m in l]:
            t = compose(g)
            if not db.ex("UPDATE notify_messages SET subject=%s, body=%s, html=%s WHERE id=%s AND status='queued' RETURNING id", (t["subject"], t["body"], t["html"] if channel == "email" else "", g[0]["id"])):
                continue
            if len(g) > 1:
                db.ex("UPDATE notify_messages SET status='merged', sent_at=now(), subject=%s, detail=%s WHERE id = ANY(%s) AND status='queued'", (t["subject"], f"Sent together in message {g[0]['id']}", [m["id"] for m in g[1:]]))


def ack_button(m: dict):
    """A button under one alert, when this chat may acknowledge and nobody did yet."""
    aid = (m["data"] or {}).get("id")
    if m["kind"] not in ("alert", "escalation") or not aid or db.q1("SELECT 1 FROM notify_messages WHERE recipient_id=%s AND status='merged' AND detail=%s LIMIT 1", (m["recipient_id"], f"Sent together in message {m['id']}",)):
        return None
    from . import chatops
    ac = chatops.access(m["target"])
    return (T.w(ctx()["lang"])["ack"], f"ack:{aid}") if ac and ac["ack"] and db.q1("SELECT 1 FROM alerts WHERE id=%s AND state='open'", (aid,)) else None


def send(m: dict):
    if m["channel"] == "webhook":
        from . import notify
        ch = db.q1("SELECT * FROM notify_channels WHERE id=%s", (m["channel_id"],))
        if not ch:
            raise CH.SendError("This channel was deleted", permanent=True)
        return notify._send(ch, m["data"])
    if m["channel"] == "email":
        return CH.mail(smtp(), m["target"], m["subject"], m["body"], m["html"])
    if m["channel"] == "whatsapp":
        return CH.wa_text(waha(), m["target"], m["body"])
    token = tg_token()
    if not token:
        raise CH.SendError("The Telegram bot is not set up", permanent=True)
    parts = CH.split_text(m["body"])
    for i, part in enumerate(parts):
        if i >= m["step"]:
            CH.tg_text(token, m["target"], part, ack_button(m) if i == len(parts) - 1 else None)
            db.ex("UPDATE notify_messages SET step=%s WHERE id=%s", (i + 1, m["id"]))


def attempt(m: dict, retry: bool = True) -> str:
    """One attempt, with its outcome stored. Returns the error ('' = accepted)."""
    # 'sending' first: when NODE stops here, the row is picked up again after five minutes
    m = db.ex("UPDATE notify_messages SET status='sending', attempts=attempts+1, next_try=now()+interval '5 minutes' WHERE id=%s AND status IN ('queued','sending') RETURNING *", (m["id"],))
    if not m:
        return ""
    try:
        send(m)
        db.ex("UPDATE notify_messages SET status='sent', sent_at=now(), detail='' WHERE id=%s", (m["id"],))
        return ""
    except Exception as e:
        perm, wait = (e.permanent, e.wait) if isinstance(e, CH.SendError) else (getattr(e, "code", 0) in (400, 401, 403, 404, 405, 410, 413, 422), 0)
        why = str(e)[:300] or type(e).__name__
        nxt = dt.datetime.now(dt.timezone.utc) + (dt.timedelta(seconds=wait + 1) if wait else dt.timedelta(minutes=RETRY_MIN[min(m["attempts"], len(RETRY_MIN)) - 1]))
        again = retry and not perm and m["attempts"] <= len(RETRY_MIN) and nxt < m["expires_at"]
        db.ex("UPDATE notify_messages SET status=%s, next_try=%s, detail=%s WHERE id=%s", ("queued" if again else "failed", nxt, why, m["id"]))
        if not again:
            db.ex("INSERT INTO audit(username,action,target,detail) VALUES ('system','notify.failed',%s,%s)", (m["to_name"], why))
        log.warning("notification %s (%s): %s", m["id"], m["channel"], why[:200])
        return why


def wa_room(r: dict) -> bool:
    """WhatsApp blocks numbers that behave like a bulk sender."""
    n = db.q1("SELECT count(*) FILTER (WHERE sent_at > now() - interval '1 hour') h, count(*) d FROM notify_messages WHERE channel='whatsapp' AND status='sent' AND sent_at > now() - interval '1 day'")
    return n["h"] < int(r["wa_hour"]) and n["d"] < int(r["wa_day"])


def tick(channel: str) -> int:
    global _wa_next
    if paused():
        return 0
    db.ex("UPDATE notify_messages SET status='failed', detail=left('Too old to send. ' || detail, 300) WHERE channel=%s AND status IN ('queued','sending') AND expires_at < now()", (channel,))
    limit = 40
    if channel == "whatsapp":  # one at a time, 8 to 20 seconds apart, and not too many
        if time.time() < _wa_next or not wa_room(rules()):
            return 0
        limit = 1
    merge(channel)
    rows = db.q("SELECT * FROM notify_messages WHERE channel=%s AND status IN ('queued','sending') AND next_try <= now() ORDER BY (severity='critical') DESC, next_try, id LIMIT %s", (channel, limit))
    for m in rows:
        if channel == "whatsapp":
            _wa_next = time.time() + random.uniform(8, 20)
        attempt(m)
    return len(rows)


def _loop(channel: str):
    while True:
        try:
            tick(channel)
        except Exception:
            log.warning("notifications (%s): %s", channel, traceback.format_exc())
            time.sleep(20)
        alive["at"] = time.time()
        time.sleep(4)


def _clock():
    """Scheduled reports, and once a day the old rows of the log."""
    from . import brief
    last = 0.0
    while True:
        time.sleep(30)
        try:
            if not paused():
                brief.scheduled()
            if time.time() - last > 86400:
                last = time.time()
                db.purge_batched("notify_messages", "created_at < now() - interval '90 days'")
        except Exception:
            log.warning("scheduled reports: %s", traceback.format_exc())


def seed():
    """The suggested groups, once. What an admin changes or deletes afterwards stays that way."""
    s = state("seeded")
    if s:
        if s.get("v", 1) < 2:  # 2.9.1: ISP links got a type of their own; who had both keeps both
            db.ex("UPDATE notify_groups SET types = array_append(types,'isp_quality') WHERE 'quality' = ANY(types) AND NOT 'isp_quality' = ANY(types)")
            put("seeded", {"v": 2})
        return
    names = list(dict.fromkeys(t[1] for t in T.TYPES))
    for i, n in enumerate(names):
        db.ex("INSERT INTO notify_groups(name,types,sort) VALUES (%s,%s,%s) ON CONFLICT (name) DO NOTHING", (n, [t[0] for t in T.TYPES if t[1] == n], i))
    put("seeded", {"v": 2})


def start():
    global _started
    if _started:
        return
    _started = True
    for c in CHANNELS:
        threading.Thread(target=_loop, args=(c,), name=f"notify-{c}", daemon=True).start()
    threading.Thread(target=_clock, name="notify-clock", daemon=True).start()
