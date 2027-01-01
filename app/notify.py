import json, smtplib, traceback, urllib.parse, urllib.request
from email.message import EmailMessage
from . import config, db, deliver, netutil, notifytext, security, settings, topology
from .i18n import render

RANK = {"info": 1, "warning": 2, "critical": 3}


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


def facts(a: dict, dev_name: str, extra: dict | None = None) -> dict:
    """What a message needs to know about one alert, as plain values."""
    d = db.q1("SELECT name,ip,site,role FROM devices WHERE id=%s", (a["device_id"],)) if a.get("device_id") else None
    an, x, d = a.get("analysis") or {}, extra or {}, d or {}
    if d and topology.is_isp(d):
        d["role"] = "interchange"
    usual = before = None
    if a.get("device_id") and a["kind"] == "high_latency":  # what is normal for this link, from the days before
        usual = db.q1("SELECT percentile_cont(.5) WITHIN GROUP (ORDER BY ping_ms) v FROM avail_daily WHERE device_id=%s AND ping_ms IS NOT NULL AND day BETWEEN current_date-15 AND current_date-1", (a["device_id"],))["v"]
    if a.get("device_id") and a["kind"] == "device_down":  # the trouble that led to it
        before = [{"kind": r["kind"], "value": r["value"], "at": r["at"].isoformat()} for r in db.q("""SELECT DISTINCT ON (kind) kind, value, coalesce(last_opened,opened_at) at FROM alerts WHERE device_id=%s AND kind IN ('high_latency','packet_loss') AND coalesce(last_opened,opened_at) < %s
                   AND (state<>'resolved' OR resolved_at > now() - interval '30 minutes') ORDER BY kind, id DESC""", (a["device_id"], a.get("last_opened") or a["opened_at"]))]
    shared = {"cause.shared_net": "net", "cause.shared_site": "site", "cause.shared_isp": "site"}.get((an.get("cause") or {}).get("code"), "")
    hit, duty_ = an.get("impact") or {}, x.get("on_duty") or {}
    iso = lambda t: t.isoformat() if t else None
    return {"id": a["id"], "code": a.get("code") or "", "kind": a["kind"], "type": notifytext.type_of(a["kind"], d.get("role", "")), "sev": a["severity"], "title": a["title"], "dev": dev_name or "", "ip": d.get("ip") or "", "site": d.get("site") or "",
            "role": d.get("role") or "", "port": a.get("port") or "", "value": a.get("value"), "key": a.get("fingerprint") or f"{a['kind']}:{a['id']}", "opened": iso(a.get("last_opened") or a.get("opened_at")), "resolved": iso(a.get("resolved_at")),
            "many": shared, "n": int(hit.get("devices") or 1), "sites": sorted({s for s in [d.get("site"), *(hit.get("sites") or [])] if s}), "analysis": {k: an[k] for k in ("cause", "confidence", "actions") if k in an},
            "team": duty_.get("team") or a.get("duty_team") or "", "shift": duty_.get("shift") or a.get("duty_shift") or "", "coordinators": duty_.get("coordinators") or [], "waiting": x.get("waiting_min"), "usual": usual if usual and a.get("value") and usual < a["value"] * .8 else None, "before": before or []}


def dispatch(alert: dict, dev_name: str, event: str, test_channel: int | None = None, extra: dict | None = None):
    """Hand an alert to everybody it concerns: the receivers (Telegram, WhatsApp, email) and the channels (webhook, older email channels).
    Channels of level 1 hear about every alert; level 2 only about the ones nobody picked up, and when those are over. A problem in here never stops the measuring."""
    try:
        chans = db.q("SELECT * FROM notify_channels WHERE enabled" + (" AND id=%s" if test_channel else " AND level = ANY(%s)"), (test_channel or ([2] if event == "escalated" else [1, 2] if alert.get("escalated_at") else [1]),))
        p = json.loads(json.dumps(payload(alert, dev_name, event, settings.get("notify_lang"), extra), default=str)) if chans else {}
        for ch in chans:
            if test_channel or RANK[alert["severity"]] >= RANK[ch["min_severity"]]:
                deliver.add("test" if test_channel else {"resolved": "recovery", "escalated": "escalation"}.get(event, "alert"), "webhook", channel_id=ch["id"], name=ch["name"], sev=alert["severity"], msg={"subject": alert["title"][:240]}, data=p)
        if not test_channel and event != "sla_report":  # receivers have reports of their own
            deliver.queue_alert(event, facts(alert, dev_name, extra))
    except Exception:
        config.log.warning("notification for %s was not queued: %s", dev_name, traceback.format_exc())
