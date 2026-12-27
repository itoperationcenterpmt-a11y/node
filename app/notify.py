import json, queue, smtplib, threading, urllib.parse, urllib.request
from email.message import EmailMessage
from . import config, db, netutil, security, settings
from .i18n import render

RANK = {"info": 1, "warning": 2, "critical": 3}
_q: queue.Queue = queue.Queue(maxsize=500)
_workers_started = False
_wlock = threading.Lock()


def payload(alert: dict, dev_name: str, event: str, lang: str, extra: dict | None = None):
    a = alert.get("analysis") or {}
    return {
        "event": event, "alert_id": alert["id"], "code": alert.get("code", ""), "severity": alert["severity"], "title": alert["title"], "device": dev_name,
        "kind": alert["kind"], "opened_at": alert["opened_at"].isoformat() if alert.get("opened_at") else None,
        "cause": render(a["cause"], lang) if a.get("cause") else None, "confidence": a.get("confidence"),
        "evidence": [render(x, lang) for x in a.get("evidence", [])], "actions": [render(x, lang) for x in a.get("actions", [])],
        "impact": a.get("impact"), "analysis": a, **(extra or {}),
    }


SECRET_KEYS = ("password", "auth", "token", "secret", "api_key")


def seal(cfg: dict) -> dict:
    """Encrypt the secret fields of a channel config before it is stored."""
    return {k: (security.enc_text(str(v)) if k in SECRET_KEYS and v else v) for k, v in (cfg or {}).items()}


def unseal(cfg: dict) -> dict:
    return {k: (security.dec_text(v) if k in SECRET_KEYS and isinstance(v, str) else v) for k, v in (cfg or {}).items()}


def _mask_url(u: str) -> str:
    """Keep scheme + host visible for admins while redacting webhook path/query tokens."""
    p = urllib.parse.urlparse(u)
    if not p.scheme or not p.netloc:
        return "********"
    return f"{p.scheme}://{p.netloc}/********" if (p.path not in ("", "/") or p.query) else u


def mask(cfg: dict) -> dict:
    """What the admin screen gets back: secret fields are never sent out again."""
    out = {}
    for k, v in (cfg or {}).items():
        if k in SECRET_KEYS and v:
            out[k] = "********"
        elif k == "url" and isinstance(v, str) and v:
            out[k] = _mask_url(v)
        else:
            out[k] = v
    return out


def encrypt_legacy():
    """Channels saved before encryption existed keep their secrets in plain text; seal them once at start."""
    for r in db.q("SELECT id,config FROM notify_channels"):
        sealed = seal(r["config"])
        if sealed != r["config"]:
            db.ex("UPDATE notify_channels SET config=%s WHERE id=%s", (db.J(sealed), r["id"]))


def _send(ch: dict, p: dict):
    c = unseal(ch["config"])
    if ch["kind"] == "webhook":
        req = urllib.request.Request(c["url"], data=json.dumps(p).encode(), headers={"Content-Type": "application/json", **({"Authorization": c["auth"]} if c.get("auth") else {})})
        with netutil.safe_urlopen(req, timeout=8) as resp:
            resp.read(65536)
    else:
        m = EmailMessage()
        m["Subject"] = f"[NODE] {p['event'].upper()} {p['severity']} {p['code']}: {p['title']}"
        m["From"], m["To"] = c.get("from") or c.get("user"), c["to"]
        body = [p["title"], "", f"Error code: {p['code']}", f"Device: {p['device']}"]
        if p.get("waiting_min"):
            o = p["on_duty"]
            body += [f"Nobody acknowledged this alert for {p['waiting_min']} minutes.", f"On duty: {o['team'] or '-'}, {o['shift']}"] + [f"Coordinator: {c['name']} {c['phone'] or ''}".rstrip() for c in o["coordinators"]]
        if p.get("cause"):
            body += [f"Probable cause: {p['cause']} ({int((p['confidence'] or 0) * 100)}%)", ""] + ["- " + e for e in p["evidence"]] + ["", "Actions:"] + ["- " + a for a in p["actions"]]
        m.set_content("\n".join(body))
        with smtplib.SMTP(c["host"], int(c.get("port", 587)), timeout=10) as s:
            if c.get("tls", True):
                s.starttls()
            if c.get("user"):
                s.login(c["user"], c.get("password", ""))
            s.send_message(m)


def _worker():
    while True:
        alert, p, chans, test_channel = _q.get()
        try:
            for ch in chans:
                if not test_channel and RANK[alert["severity"]] < RANK[ch["min_severity"]]:
                    continue
                try:
                    _send(ch, p)
                except Exception as e:
                    db.ex("INSERT INTO audit(username,action,target,detail) VALUES ('system','notify.failed',%s,%s)", (ch["name"], str(e)[:300]))
        finally:
            _q.task_done()


def _ensure_workers():
    global _workers_started
    if _workers_started:
        return
    with _wlock:
        if not _workers_started:
            for _ in range(2):
                threading.Thread(target=_worker, daemon=True, name="notify-worker").start()
            _workers_started = True


def dispatch(alert: dict, dev_name: str, event: str, test_channel: int | None = None, extra: dict | None = None):
    """Channels of level 1 hear about every alert. Channels of level 2 hear only about the ones nobody picked up, and when those are over."""
    _ensure_workers()
    lang = settings.get("notify_lang")
    p = payload(alert, dev_name, event, lang, extra)
    chans = db.q("SELECT * FROM notify_channels WHERE enabled" + (" AND id=%s" if test_channel else " AND level = ANY(%s)"), (test_channel or ([2] if event == "escalated" else [1, 2] if alert.get("escalated_at") else [1]),))
    if not chans:
        return
    try:
        _q.put_nowait((alert, p, chans, test_channel))
    except queue.Full:
        config.log.warning("Notification queue full; dropping %s notification for %s", event, dev_name)
