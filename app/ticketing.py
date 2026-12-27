"""Tickets in the ticketing tool through its webhook: by hand from an alert, or by NODE for a critical alert that stays open."""
import json, urllib.request
from . import db, netutil, security, settings

VERSION = ""  # set by main


def create(aid: int, by: str) -> str:
    """Returns the ticket number. Raises ValueError (not set up, or an address that is not allowed) or RuntimeError (the tool did not accept it)."""
    url = str(settings.get("ticket_webhook_url") or "").strip()
    if not url:
        raise ValueError("Ticket webhook URL is not configured (Administration > Notifications, Alert rules)")
    a = db.q1("SELECT a.*, d.name device, d.ip, d.site FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id=%s", (aid,))
    body = {"alert_id": a["id"], "code": a.get("code") or "", "severity": a["severity"], "title": a["title"], "device": a.get("device") or "", "ip": a.get("ip") or "",
            "site": a.get("site") or "", "opened_at": a["opened_at"].isoformat() if a.get("opened_at") else "", "created_by": by}
    head = {"Content-Type": "application/json", "User-Agent": f"NODE/{VERSION}"}
    auth = security.dec_text(str(settings.get("ticket_webhook_auth") or "").strip())
    if auth:
        head["Authorization"] = auth
    try:
        with netutil.safe_urlopen(urllib.request.Request(url, data=json.dumps(body).encode(), headers=head, method="POST"), timeout=10) as r:
            raw = r.read(65536).decode("utf-8", "ignore")
    except ValueError:
        raise
    except Exception as e:
        raise RuntimeError(f"Ticketing webhook failed: {str(e)[:180]}")
    ref = ""
    try:
        j = json.loads(raw)
        if isinstance(j, dict):
            ref = str(next((j[k] for k in ("number", "ticket_id", "key", "ref", "id") if j.get(k)), "")).strip()[:60]
    except ValueError:
        pass
    ref = ref or f"TKT-{aid}"
    db.ex("UPDATE alerts SET ticket_ref=%s WHERE id=%s", (ref, aid))
    return ref
