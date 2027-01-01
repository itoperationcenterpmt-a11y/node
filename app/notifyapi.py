"""Administration > Notifications: channels, receivers, groups of alert types, rules, reports with preview, and the delivery log."""
import datetime as dt, re, time
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from . import botcmd, brief, channels as CH, chatops, db, deliver as D, netutil, notifytext as T, security, settings
from .security import audit, need

router = APIRouter(prefix="/admin/notify")
A = Depends(need("admin"))
HM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def _try(f, *a):
    try:
        return f(*a)
    except CH.SendError as e:
        raise HTTPException(400, str(e))


@router.get("")
def overview(u=A):
    """Everything the page shows, except the log."""
    chatops.discover["until"] = time.time() + 120  # new Telegram chats are looked for while this page is open
    s, w, tg = D.state("smtp"), D.state("waha"), bool(settings.get("telegram_bot_token"))
    w = w if w.get("url") else CH.wa_env()
    have = {r["target"] for r in db.q("SELECT target FROM notify_recipients WHERE channel='telegram'")}
    day = db.q1("SELECT count(*) FILTER (WHERE status='sent') sent, count(*) FILTER (WHERE status='failed') failed FROM notify_messages WHERE created_at > now() - interval '1 day'")
    return {"paused": D.paused(), "alive": time.time() - D.alive["at"] < 180, "day": {**day, "waiting": db.q1("SELECT count(*) n FROM notify_messages WHERE status IN ('queued','sending')")["n"]},
            "telegram": {"set": tg, "bot": D.state("telegram").get("bot", "") if tg else "", "error": chatops.discover["error"] if tg else "", "seen": [c for c in reversed(list(chatops.discover["chats"].values())) if c["id"] not in have]},
            "whatsapp": {"set": bool(w), "auto": bool(w.get("auto")), "url": "" if w.get("auto") else w.get("url", ""), "session": w.get("session", "default"), "key": bool(w.get("key"))},
            "email": {**{k: s.get(k) or "" for k in ("host", "port", "security", "user", "from", "from_name")}, "set": bool(s.get("host")), "password": bool(s.get("password"))},
            "types": [{"key": k, "group": g, "label": l} for k, g, l, _ in T.TYPES], "reports": [{"key": k, "label": l} for k, l in T.REPORTS.items()], "commands": [{"cmd": n, "id": i, "en": e, "ex": x} for n, _, i, e, x in botcmd.COMMANDS],
            "groups": db.q("SELECT id,name,types FROM notify_groups ORDER BY sort,id"), "recipients": db.q("SELECT * FROM notify_recipients ORDER BY name,id"), "rules": D.rules(),
            "sites": [r["site"] for r in db.q("SELECT DISTINCT site FROM devices WHERE site<>'' ORDER BY 1")]}


# ---------- channels ----------
class TgIn(BaseModel):
    token: str = Field("", max_length=200)


@router.put("/telegram")
def telegram(b: TgIn, request: Request, u=A):
    tok = b.token.strip()
    if tok:
        if not re.fullmatch(r"\d{3,20}:[\w-]{10,100}", tok):
            raise HTTPException(400, "This is not a bot token. It looks like 123456789:AA…")
        me = _try(CH.tg_call, tok, "getMe")
        D.put("telegram", {"bot": str(me.get("username") or "")[:64]})
    settings.put("telegram_bot_token", security.enc_text(tok) if tok else "")
    chatops.discover.update(chats={}, error="")
    audit(request, "notify.telegram", "connected" if tok else "disconnected")
    return {"ok": True}


class WaIn(BaseModel):
    url: str = Field("", max_length=300)
    key: str = Field("", max_length=300)
    session: str = Field("default", pattern=r"^[\w-]{1,60}$")


@router.put("/whatsapp")
def whatsapp(b: WaIn, request: Request, u=A):
    url = b.url.strip().rstrip("/")
    if not url:
        D.put("waha", {})
    else:
        try:
            netutil.check_url_safe(url)
        except ValueError as e:
            raise HTTPException(400, str(e))
        old = D.state("waha")
        if not b.key and old.get("url") and old["url"] != url:
            raise HTTPException(400, "Enter the API key again for a new address")  # the saved key never travels to another server
        D.put("waha", {"url": url, "session": b.session, "key": security.enc_text(b.key) if b.key else old.get("key", "")})
    audit(request, "notify.whatsapp", url or "removed")
    return {"ok": True}


@router.get("/whatsapp/status")
def wa_status(u=A):
    c = D.waha()
    if not c:
        return {"state": "", "qr": None}
    try:
        s = CH.wa_status(c)
        return {**s, "qr": CH.wa_qr(c) if s["state"] == "SCAN_QR_CODE" else None}
    except CH.SendError as e:
        return {"state": "ERROR", "error": str(e), "qr": None}


@router.post("/whatsapp/{act}")
def wa_act(act: str, request: Request, u=A):
    if act not in ("start", "unlink"):
        raise HTTPException(404)
    _try(CH.wa_start if act == "start" else CH.wa_logout, D.waha())
    audit(request, f"notify.whatsapp.{act}")
    return {"ok": True}


@router.get("/whatsapp/groups")
def wa_groups(u=A):
    return _try(CH.wa_groups, D.waha())


class MailIn(BaseModel):
    host: str = Field("", max_length=200)
    port: int = Field(587, ge=1, le=65535)
    security: str = Field("starttls", pattern="^(starttls|starttls_any|ssl|none)$")
    user: str = Field("", max_length=200)
    password: str = Field("", max_length=300)
    sender: str = Field("", max_length=200)
    from_name: str = Field("NODE", max_length=80)


@router.put("/email")
def email(b: MailIn, request: Request, u=A):
    host, old = b.host.strip(), D.state("smtp")
    if not host:
        D.put("smtp", {})
    else:
        if not netutil.valid_host(host) or netutil.is_blocked_host(host):
            raise HTTPException(400, "This mail server address is not allowed")
        if not CH.MAIL.match(b.sender.strip()):
            raise HTTPException(400, "The sender must be an email address")
        if b.user and not b.password and old.get("host") and old["host"] != host:
            raise HTTPException(400, "Enter the password again for a new mail server")
        D.put("smtp", {"host": host, "port": b.port, "security": b.security, "user": b.user.strip(), "from": b.sender.strip(), "from_name": b.from_name.strip() or "NODE",
                       "password": (security.enc_text(b.password) if b.password else old.get("password", "")) if b.user else ""})
    audit(request, "notify.email", host or "removed")
    return {"ok": True}


class EngineIn(BaseModel):
    on: bool


@router.put("/engine")
def engine(b: EngineIn, request: Request, u=A):
    if b.on:
        # what piled up while sending was off is old news
        db.ex("UPDATE notify_messages SET status='cancelled', detail='Waited while sending was off' WHERE status IN ('queued','sending')")
        D.put("engine", {"server": D.server_id()})
    else:
        D.put("engine", {**D.state("engine"), "off": True})
    audit(request, "notify.engine", "on" if b.on else "off")
    return {"ok": True}


# ---------- groups ----------
class GroupIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    types: list[str] = Field(max_length=60)


def _group(b: GroupIn, gid: int = 0) -> tuple:
    name, types = " ".join(b.name.split()), [k for k, *_ in T.TYPES if k in b.types]
    if not name or not types:
        raise HTTPException(400, "A group needs a name and at least one type")
    if db.q1("SELECT 1 FROM notify_groups WHERE lower(name)=lower(%s) AND id<>%s", (name, gid)):
        raise HTTPException(409, "There is a group with this name already")
    return name, types


@router.post("/groups")
def group_add(b: GroupIn, request: Request, u=A):
    name, types = _group(b)
    audit(request, "notify.group.save", name, ", ".join(types))
    return db.ex("INSERT INTO notify_groups(name,types,sort) VALUES (%s,%s,(SELECT coalesce(max(sort),0)+1 FROM notify_groups)) RETURNING id", (name, types))


@router.put("/groups/{gid}")
def group_save(gid: int, b: GroupIn, request: Request, u=A):
    name, types = _group(b, gid)
    if not db.ex("UPDATE notify_groups SET name=%s, types=%s WHERE id=%s RETURNING id", (name, types, gid)):
        raise HTTPException(404, "This group no longer exists")
    audit(request, "notify.group.save", name, ", ".join(types))
    return {"ok": True}


@router.delete("/groups/{gid}")
def group_del(gid: int, request: Request, u=A):
    # an empty list means "everything", so the last group of a receiver is not taken away unnoticed
    used = db.q("SELECT name FROM notify_recipients WHERE %s = ANY(groups)", (gid,))
    if used:
        raise HTTPException(409, f"Still used by {', '.join(r['name'] for r in used[:5])}. Choose other groups there first.")
    db.ex("DELETE FROM notify_groups WHERE id=%s", (gid,))
    audit(request, "notify.group.delete", str(gid))
    return {"ok": True}


# ---------- receivers ----------
class RecIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    channel: str = Field(pattern="^(telegram|whatsapp|email)$")
    target: str = Field(min_length=3, max_length=200)
    groups: list[int] = []
    sites: list[str] = []
    level: str = Field("critical", pattern="^(critical|warning|info|none)$")
    escalation: bool = False
    reports: list[str] = []
    enabled: bool = True
    commands: str = Field("none", pattern="^(none|read|ack)$")


def _rec(b: RecIn, rid: int = 0) -> tuple:
    t = CH.wa_number(b.target) if b.channel == "whatsapp" else b.target.strip()
    rx, why = {"telegram": (CH.TG_ID, "A Telegram chat is a number such as -1001234567890"), "whatsapp": (CH.WA_ID, "Enter a phone number such as 0812…, or choose a group"), "email": (CH.MAIL, "This is not one email address")}[b.channel]
    if not rx.match(t):
        raise HTTPException(400, why)
    ids, sites = {g["id"] for g in db.q("SELECT id FROM notify_groups")}, {r["site"] for r in db.q("SELECT DISTINCT site FROM devices")}
    if set(b.groups) - ids or set(b.sites) - sites:
        raise HTTPException(400, "A chosen group or location no longer exists. Open the page again.")
    if db.q1("SELECT 1 FROM notify_recipients WHERE channel=%s AND target=%s AND id<>%s", (b.channel, t, rid)):
        raise HTTPException(409, "This receiver exists already")
    return b.name.strip(), b.channel, t, sorted(set(b.groups)), sorted(set(b.sites)), b.level, b.escalation, [k for k in T.REPORTS if k in b.reports], b.enabled, b.commands if b.channel == "telegram" else "none"


@router.post("/recipients")
def rec_add(b: RecIn, request: Request, u=A):
    v = _rec(b)
    audit(request, "notify.receiver.save", v[0], f"{v[1]} {v[2]}")
    return db.ex("INSERT INTO notify_recipients(name,channel,target,groups,sites,level,escalation,reports,enabled,commands) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id", v)


@router.put("/recipients/{rid}")
def rec_save(rid: int, b: RecIn, request: Request, u=A):
    v = _rec(b, rid)
    if not db.ex("UPDATE notify_recipients SET name=%s,channel=%s,target=%s,groups=%s,sites=%s,level=%s,escalation=%s,reports=%s,enabled=%s,commands=%s WHERE id=%s RETURNING id", (*v, rid)):
        raise HTTPException(404, "This receiver no longer exists")
    audit(request, "notify.receiver.save", v[0], f"{v[1]} {v[2]}")
    return {"ok": True}


def _one(rid: int) -> dict:
    r = db.q1("SELECT * FROM notify_recipients WHERE id=%s", (rid,))
    if not r:
        raise HTTPException(404, "This receiver no longer exists")
    return r


@router.delete("/recipients/{rid}")
def rec_del(rid: int, request: Request, u=A):
    r = _one(rid)
    db.ex("UPDATE notify_messages SET status='cancelled', detail='The receiver was deleted' WHERE recipient_id=%s AND status='queued'", (rid,))
    db.ex("DELETE FROM notify_recipients WHERE id=%s", (rid,))
    audit(request, "notify.receiver.delete", r["name"])
    return {"ok": True}


def _now(r: dict, kind: str, msg: dict):
    """Send one message at once and say how it went."""
    if D.paused():
        raise HTTPException(409, "Sending is off on this server")
    mid = D.add(kind, r["channel"], to=r, msg={**msg, "html": msg["html"] if r["channel"] == "email" else ""}, key=kind, at=dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5))  # later, so the queue does not take it as well
    err = D.attempt({"id": mid}, retry=False)
    if err:
        raise HTTPException(400, err)
    return {"ok": True}


@router.post("/recipients/{rid}/test")
def rec_test(rid: int, request: Request, u=A):
    r = _one(rid)
    audit(request, "notify.receiver.test", r["name"])
    return _now(r, "test", T.test(D.ctx()))


# ---------- reports, preview ----------
def _kind(kind: str) -> str:
    if kind not in T.REPORTS:
        raise HTTPException(404, "Unknown report")
    return kind


@router.get("/preview/report/{kind}")
def preview_report(kind: str, rid: int = 0, lang: str = "", u=A):
    return brief.message(_kind(kind), _one(rid)["sites"] if rid else [], lang)


@router.get("/preview/alert/{event}")
def preview_alert(event: str, lang: str = "", u=A):
    """The words of an alert, with an example device."""
    if event not in ("opened", "resolved", "escalated", "many", "flapping", "slow", "slow_over") and event.removesuffix("_over") not in SAMPLES:
        raise HTTPException(404, "Unknown message")
    c = D.ctx()
    c["lang"] = lang if lang in T.WORDS else c["lang"]
    return sample(event, c)


# one example of every other type: kind, severity, title as NODE stores it, value, port, device
SAMPLES = {
    "device": ("device_down", "critical", "", None, "", "ACCESS-SW-07"), "loss": ("packet_loss", "warning", "", 20, "", "ACCESS-SW-07"), "isp_loss": ("packet_loss", "warning", "", 20, "", "ISP-PROVIDER-GRESIK"), "link_full": ("high_util", "warning", "", 91, "1/0/24", "CORE-SW-01"),
    "port": ("if_down", "warning", "", None, "1/0/3", "CORE-SW-01"), "cpu": ("high_cpu", "warning", "", 93, "", "CORE-SW-01"), "mem": ("high_mem", "warning", "", 91, "", "CORE-SW-01"), "poe": ("poe_high", "warning", "ACCESS-SW-07 uses 92% of its PoE power", 92, "", "ACCESS-SW-07"),
    "hardware": ("log_hw_fault", "critical", "Hardware / Power / Optical Sensor Fault on CORE-SW-01: Power supply 2 failed", None, "", "CORE-SW-01"), "disk": ("srv_disk", "warning", "Disk D: on SERVER-01 is 91% full", 91, "D:", "SERVER-01"), "service": ("srv_service", "critical", "Service sqlserver is not running on SERVER-01", None, "sqlserver", "SERVER-01"),
    "app": ("app_down", "critical", "Portal is not working: HTTP 502", 3, "", "SERVER-01"), "cert": ("tls_expiring", "warning", "Certificate of Portal expires in 12 day(s)", 12, "", "SERVER-01"), "drift": ("config_drift", "warning", "Config drift on CORE-SW-01 (2 line(s) from Golden baseline)", None, "", "CORE-SW-01"),
    "vlan": ("port_change", "warning", "VLAN of CORE-SW-01 1/0/3 changed: 10 → 20", None, "1/0/3", "CORE-SW-01"), "new_device": ("new_device", "warning", "New device in VLAN 20 at ACCESS-SW-07 1/0/5: Raspberry Pi", None, "1/0/5", "ACCESS-SW-07"), "warranty": ("warranty", "info", "Warranty of CORE-SW-01 ends in 30 day(s)", 30, "", "CORE-SW-01"),
    "vpn": ("vpn_attack", "critical", "VPN password attack: 240 failed logins in 10 minutes from 35 addresses (Country A, Country B)", 240, "", "VPN"), "scan": ("port_scan", "warning", "Possible port scan: 192.0.2.77 contacted 340 different ports seen by CORE-SW-01", 340, "", "CORE-SW-01"),
    "node": ("node", "critical", "NODE has not measured any device for 6 minutes. No new alerts are raised until this is fixed.", None, "", "NODE"), "backup": ("backup", "critical", "The NODE backup node-sample.zip could not be restored in the weekly test: the file is damaged", None, "", "NODE"),
}


def sample(event: str, c: dict) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    ago = lambda m: (now - dt.timedelta(minutes=m)).isoformat()
    isp = {"id": 42, "code": "NET-DWN-00042", "kind": "device_down", "type": "isp_down", "sev": "critical", "title": "", "dev": "ISP-PROVIDER-GRESIK", "ip": "192.0.2.10", "site": "Gresik", "role": "interchange", "port": "", "value": None, "key": "sample", "opened": ago(17), "resolved": now.isoformat(), "many": "", "n": 6,
           "sites": ["Gresik"], "analysis": {"cause": {"code": "cause.site_isolated", "p": {"site": "Gresik"}}, "confidence": .76, "actions": [{"code": "act.check_isp", "p": {"site": "Gresik"}}]}, "team": "Team 2", "shift": "Pagi",
           "coordinators": [{"name": "Nama Koordinator", "phone": "0812xxxxxxx"}] if event == "escalated" else [], "waiting": 15, "before": [{"kind": "high_latency", "value": 226, "at": ago(100)}]}
    slow = {**isp, "code": "NET-LAT-00043", "kind": "high_latency", "sev": "warning", "value": 226, "usual": 28, "n": 1, "analysis": {}, "before": [], "opened": ago(167)}
    s = SAMPLES.get(event.removesuffix("_over"))
    if s:
        itself, role = s[5] in ("NODE", "VPN"), "interchange" if s[5].startswith("ISP-") else "access"
        return T.alert("resolved" if event.endswith("_over") else "opened", [{**isp, "kind": s[0], "type": T.type_of(s[0], role), "sev": s[1], "title": s[2], "value": s[3], "port": s[4], "dev": s[5], "code": "" if s[5] == "NODE" else f"SAMPLE-{s[0][:3].upper()}-00042", "role": role, "site": "" if itself else isp["site"], "ip": "" if itself else isp["ip"],
                        "sites": [], "n": 1, "before": [], "analysis": {"actions": [{"code": "act.check_cable", "p": {"dev": s[5], "port": s[4]}}]} if s[0] in ("if_down", "packet_loss") else {}}], c)
    if event != "many":
        return T.alert({"slow": "opened", "slow_over": "resolved"}.get(event, event), [slow if event in ("slow", "slow_over", "flapping") else isp], c)
    sw = {**isp, "role": "access", "before": []}
    return T.alert("opened", [isp, {**sw, "dev": "CORE-SW-01"}, {**sw, "dev": "ACCESS-SW-07", "site": "Dumai"}, {**sw, "kind": "if_down", "sev": "warning", "port": "1/0/3", "dev": "CORE-SW-02", "site": "Makassar"}], c)


class SendIn(BaseModel):
    recipient: int


@router.post("/reports/{kind}/send")
def report_send(kind: str, b: SendIn, request: Request, u=A):
    r = _one(b.recipient)
    audit(request, "notify.report.send", _kind(kind), r["name"])
    return _now(r, "report", brief.message(kind, r["sites"]))


# ---------- rules, log ----------
class RulesIn(BaseModel):
    lang: str = Field(pattern="^(id|en)$")
    quiet_from: str = ""
    quiet_to: str = ""
    repeat_min: int = Field(ge=0, le=1440)
    report_time: str
    public_url: str = Field("", max_length=200)
    wa_hour: int = Field(ge=1, le=200)
    wa_day: int = Field(ge=1, le=2000)


@router.put("/rules")
def rules(b: RulesIn, request: Request, u=A):
    v = b.model_dump()
    if any(x and not HM.match(x) for x in (b.quiet_from, b.quiet_to)) or not HM.match(b.report_time):
        raise HTTPException(400, "Times use the form 07:00")
    if bool(b.quiet_from) != bool(b.quiet_to):
        raise HTTPException(400, "Quiet hours need a start and an end, or neither")
    v["public_url"] = b.public_url.strip().rstrip("/")
    if v["public_url"] and not re.fullmatch(r"https?://[^\s\"'<>*_]{3,190}", v["public_url"]):
        raise HTTPException(400, "The address of NODE starts with http:// or https://")
    D.put("rules", v)
    audit(request, "notify.rules", "; ".join(f"{k}={x}" for k, x in v.items()))
    return {"ok": True}


@router.get("/log")
def log(status: str = "", channel: str = "", q: str = "", limit: int = 100, before: int = 0, u=A):
    w, p = ["true"], []
    for cond, val in (("status = ANY(%s)", {"waiting": ["queued", "sending"]}.get(status, [status]) if status else None), ("channel=%s", channel or None), ("id < %s", before or None)):
        if val is not None:
            w.append(cond)
            p.append(val)
    if q.strip():
        w.append("(subject ILIKE %s OR to_name ILIKE %s)")
        p += [f"%{q.strip()}%"] * 2
    return db.q(f"SELECT id,created_at,kind,channel,to_name,target,severity,subject,status,attempts,next_try,sent_at,detail, coalesce(data->>'dev','') dev, coalesce(data->>'title','') title FROM notify_messages WHERE {' AND '.join(w)} ORDER BY id DESC LIMIT %s", (*p, max(1, min(limit, 300))))


@router.get("/log/{mid}")
def log_one(mid: int, u=A):
    m = db.q1("SELECT id,kind,channel,to_name,subject,body,html,status,detail,data FROM notify_messages WHERE id=%s", (mid,))
    if not m:
        raise HTTPException(404, "This message is no longer in the log")
    if not m["body"] and m["kind"] in D.EVENT and m["channel"] != "webhook":
        t = D.compose([m])
        m.update(subject=t["subject"], body=t["body"])
    m.pop("data")
    return m


@router.post("/log/{mid}/retry")
def log_retry(mid: int, request: Request, u=A):
    if not db.ex("UPDATE notify_messages SET status='queued', attempts=0, next_try=now(), expires_at=now()+interval '1 hour', detail='' WHERE id=%s AND status='failed' RETURNING id", (mid,)):
        raise HTTPException(409, "Only a failed message can be sent again")
    audit(request, "notify.retry", str(mid))
    return {"ok": True}
