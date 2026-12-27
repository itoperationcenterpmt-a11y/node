"""Watches NODE itself and the alerts nobody picked up. Runs beside the poller, so it still works when polling hangs.
- a sign of life to another system (heartbeat_url); it stops when polling stops, and that system then raises the alarm
- /api/health/polling answers 503 when polling stopped, for a monitor that asks by itself
- a critical alert nobody acknowledged goes to the escalation channels, and to the ticketing tool when that is switched on"""
import json, threading, time, traceback, urllib.request
from fastapi import APIRouter, Depends, Response
from . import config, db, duty, netutil, notify, poller, security, settings, ticketing
from .security import need

log = config.log
router = APIRouter()
_stop = threading.Event()
STATE = {"at": None, "ok": None, "detail": ""}  # last heartbeat
_mem = {"sent": 0.0, "late": 0, "told": False}


def num(key) -> float:
    try:
        return max(0.0, float(settings.get(key) or 0))
    except (TypeError, ValueError):
        return 0.0


def late_s() -> float:
    """Seconds without a finished round after which polling counts as stopped."""
    return max(300.0, 6 * float(settings.get("poll_interval")))


def polling() -> dict:
    age = time.time() - poller.beat[0]
    return {"ok": age < late_s(), "last_round_s": round(age)}


@router.get("/health/polling")
def health_polling(r: Response):
    p = polling()
    r.status_code = 200 if p["ok"] else 503
    return p


@router.get("/admin/heartbeat")
def heartbeat_state(u=Depends(need("admin"))):
    return {**STATE, "polling": polling()}


@router.post("/admin/heartbeat/test")
def heartbeat_test(u=Depends(need("admin"))):
    beat()
    return STATE


def beat():
    url = str(settings.get("heartbeat_url") or "").strip()
    if not url:
        STATE.update(at=None, ok=None, detail="")
        return
    try:
        n = db.q1("SELECT count(*) n, count(*) FILTER (WHERE status='down') down FROM devices WHERE enabled")
        c = db.q1("SELECT count(*) n FROM alerts WHERE state<>'resolved' AND severity='critical' AND suppressed_by IS NULL")
        body = {"app": "NODE", "version": ticketing.VERSION, "status": "ok", "devices": n["n"], "devices_down": n["down"], "critical_alerts": c["n"], "last_round_s": polling()["last_round_s"]}
        head = {"Content-Type": "application/json", "User-Agent": f"NODE/{ticketing.VERSION}"}
        auth = security.dec_text(str(settings.get("heartbeat_auth") or "").strip())
        if auth:
            head["Authorization"] = auth
        with netutil.safe_urlopen(urllib.request.Request(url, data=json.dumps(body).encode(), headers=head, method="POST"), timeout=10) as r:
            r.read(4096)
        STATE.update(at=time.time(), ok=True, detail="")
    except Exception as e:
        STATE.update(at=time.time(), ok=False, detail=str(e)[:200])


def self_check():
    """Tell the channels once when polling stopped, and once when it is back. Three rounds in a row, so a server that just woke up does not cry wolf."""
    p = polling()
    _mem["late"] = 0 if p["ok"] else _mem["late"] + 1
    msg = None
    if _mem["late"] >= 3 and not _mem["told"]:
        _mem["told"], msg = True, ("critical", f"NODE has not measured any device for {p['last_round_s'] // 60} minutes. No new alerts are raised until this is fixed.", "opened")
    elif p["ok"] and _mem["told"]:
        _mem["told"], msg = False, ("critical", "NODE is measuring devices again", "resolved")
    if msg:
        log.error(msg[1]) if msg[2] == "opened" else log.info(msg[1])
        notify.dispatch({"id": 0, "severity": msg[0], "title": msg[1], "kind": "node", "analysis": {}}, "NODE", msg[2])


WAITING = "a.state='open' AND a.severity='critical' AND a.suppressed_by IS NULL AND coalesce(a.last_opened,a.opened_at) < now() - (%s * interval '1 minute')"


def on_duty() -> dict:
    c = duty.current()
    team = c["team"]
    lead = db.q("SELECT name, phone FROM people WHERE active AND is_coordinator AND team_code=%s ORDER BY name", (team["code"],)) if team else []
    return {"team": team["label"] if team else "", "shift": c["shift"]["name"], "coordinators": lead}


def escalate():
    m = num("escalate_after_min")
    if not m:
        return
    rows = db.q(f"SELECT a.*, coalesce(d.name,'') dn, coalesce(d.site,'') site FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE {WAITING} AND a.escalated_at IS NULL ORDER BY a.id LIMIT 50", (m,))
    who = on_duty() if rows else {}
    for a in rows:
        if db.ex("UPDATE alerts SET escalated_at=now() WHERE id=%s AND state='open' AND escalated_at IS NULL RETURNING id", (a["id"],)):
            notify.dispatch(a, a["dn"], "escalated", extra={"site": a["site"], "waiting_min": int(m), "on_duty": who})


def auto_ticket():
    if str(settings.get("ticket_auto")).lower() != "critical" or not str(settings.get("ticket_webhook_url") or "").strip():
        return
    # an acknowledged alert is being worked on and still deserves its ticket
    where = WAITING.replace("a.state='open'", "a.state<>'resolved'")
    for a in db.q(f"SELECT a.id FROM alerts a WHERE {where} AND a.ticket_ref='' AND (a.ticket_tried IS NULL OR a.ticket_tried < now() - interval '30 minutes') ORDER BY a.id LIMIT 10", (num("ticket_auto_min"),)):
        db.ex("UPDATE alerts SET ticket_tried=now() WHERE id=%s", (a["id"],))
        try:
            ref = ticketing.create(a["id"], "NODE")
            db.ex("INSERT INTO audit(username,action,target,detail) VALUES ('system','alert.ticket.create',%s,%s)", (str(a["id"]), ref))
        except Exception as e:
            db.ex("INSERT INTO audit(username,action,target,detail) VALUES ('system','alert.ticket.failed',%s,%s)", (str(a["id"]), str(e)[:300]))


def _safe(job):
    try:
        job()
    except Exception:
        log.warning("%s failed: %s", job.__name__, traceback.format_exc())


def loop():
    while not _stop.wait(30):
        for job in (self_check, escalate, auto_ticket):
            _safe(job)
        if polling()["ok"] and time.time() - _mem["sent"] >= max(1, num("heartbeat_min")) * 60 - 5:
            _mem["sent"] = time.time()
            _safe(beat)


def start():
    threading.Thread(target=loop, name="watch", daemon=True).start()


def stop():
    _stop.set()
