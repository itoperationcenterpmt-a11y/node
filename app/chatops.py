"""Interactive ChatOps Engine for NODE (Telegram Bot polling + Webhook command runner).
Supports: /status [device], /alerts, /ack <id>, /trace <ip|mac>, /sla [days], /help.
"""
import json, re, threading, time, urllib.parse, urllib.request
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import analyzer, channels, config, db, netutil, reports, security, settings
from .security import audit, need

router = APIRouter()
O, A = Depends(need("operator")), Depends(need("admin"))
log = config.log
_tg_offset = 0
_started = False


def execute_command(text: str, actor: str = "chatops", u: dict | None = None) -> str:
    """Parse and run a ChatOps command, returning concise plain text suitable for Telegram/Teams/WhatsApp."""
    u = u or {"scope": "all"}  # the Telegram bot: its allowed chats are chosen by an admin
    own = security.site_of(u)
    lim, la = (" AND site=%s", (own,)) if own else ("", ())
    al_lim = " AND device_id IN (SELECT id FROM devices WHERE site=%s)" if own else ""
    parts = (text or "").strip().split()
    if not parts:
        return "Send /help for available NODE commands."
    cmd = parts[0].lower().split("@")[0]
    arg = " ".join(parts[1:]).strip()

    if cmd in ("/help", "help", "/start"):
        return (
            "NODE ChatOps Commands:\n"
            "/status [device] - Overall health or 1 device detail\n"
            "/alerts - Active critical/warning alerts\n"
            "/ack <id> - Acknowledge an alert\n"
            "/trace <ip|mac> - Locate IP/MAC on switch/port/AP\n"
            "/sla [days] - Overall & worst-site SLA summary"
        )

    if cmd == "/status":
        if arg:
            d = db.q1(f"SELECT * FROM devices WHERE (name ILIKE %s OR ip=%s){lim} LIMIT 1", (f"%{arg}%", arg, *la))
            if not d:
                return f"Device not found: {arg}"
            al = db.q1("SELECT count(*) n FROM alerts WHERE device_id=%s AND state<>'resolved'", (d["id"],))["n"]
            return f"{d['name']} ({d['ip']})\nStatus: {d['status'].upper()} | Site: {d['site']} | Role: {d['role']}\nOpen alerts: {al} | Vendor: {d.get('vendor','')} {d.get('model','')}"
        st = db.q(f"SELECT status, count(*) n FROM devices WHERE enabled{lim} GROUP BY 1", la or None)
        m = {r["status"]: r["n"] for r in st}
        al = db.q1(f"SELECT count(*) FILTER (WHERE severity='critical') c, count(*) FILTER (WHERE severity='warning') w FROM alerts WHERE state<>'resolved'{al_lim}", la or None)
        return f"NODE Status Summary\nDevices: {m.get('up',0)} UP | {m.get('down',0)} DOWN | {m.get('warn',0)} WARN\nActive Alerts: {al['c']} Critical | {al['w']} Warning"

    if cmd == "/alerts":
        rows = db.q(f"""SELECT a.id, a.severity, a.state, a.title, d.name dev FROM alerts a
                       LEFT JOIN devices d ON d.id=a.device_id
                       WHERE a.state<>'resolved'{' AND d.site=%s' if own else ''} ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, a.opened_at DESC LIMIT 10""", la or None)
        if not rows:
            return "All clear: 0 active alerts."
        lines = [f"Active Alerts ({len(rows)}):"]
        for r in rows:
            lines.append(f"#{r['id']} [{r['severity'].upper()}/{r['state']}] {r['dev'] or '-'}: {r['title'][:80]}")
        return "\n".join(lines)

    if cmd == "/ack":
        if not arg.isdigit():
            return "Usage: /ack <alert_id>"
        aid = int(arg)
        a = db.q1(f"SELECT id, state, title FROM alerts WHERE id=%s{al_lim}", (aid, *la))
        if not a:
            return f"Alert #{aid} not found."
        db.ex("UPDATE alerts SET state='ack', ack_by=%s WHERE id=%s AND state='open'", (actor[:60], aid))
        db.ex("INSERT INTO audit(username,action,target,detail) VALUES (%s,'alert.ack',%s,'via chatops')", (actor[:60], str(aid)))
        return f"Alert #{aid} acknowledged by {actor}: {a['title'][:80]}"

    if cmd == "/trace":
        if len(arg) < 2:
            return "Usage: /trace <ip_or_mac>"
        res = analyzer.global_trace(arg, u)
        out = [f"Trace results for '{arg}':"]
        for d in res["devices"][:5]:
            out.append(f"[Device] {d['name']} ({d['ip']}) · {d['site']} · {d['status']}")
        for c in res["clients"][:5]:
            out.append(f"[Wired] {c['ip']} ({c['mac']}) on {c['device']} · {c['iface']} ({c['site']})")
        for w in res["wifi"][:5]:
            out.append(f"[Wi-Fi] {w['ip'] or '-'} ({w['mac']}) on AP {w['ap_name']} · SSID {w['ssid']}")
        return "\n".join(out) if len(out) > 1 else f"No matches found for '{arg}'."

    if cmd == "/sla":
        days = int(arg) if arg.isdigit() else 30
        b = reports.sla_board(days=days, site="", target=99.9, u=u)
        lines = [f"NODE SLA Summary ({b['days']}d, target {b['target']}%):"]
        lines.append(f"Overall: {b['overall_sla'] if b['overall_sla'] is not None else '-'}% | Meeting: {b['meeting_sla']}/{b['total_devices']} | Below: {b['below_sla']}")
        for s in b["sites"][:5]:
            lines.append(f"- {s['site']}: {s['avg_sla']}% ({s['devices']} devs)")
        return "\n".join(lines)

    return f"Unknown command '{cmd}'. Send /help for available commands."


class ChatOpsIn(BaseModel):
    command: str


@router.post("/chatops/command")
def chatops_command(b: ChatOpsIn, request: Request, u=O):
    """Run an interactive ChatOps command (also used by the Admin ChatOps Console & webhooks)."""
    reply = execute_command(b.command, actor=u["username"], u=u)
    audit(request, "chatops.cmd", b.command[:80])
    return {"ok": True, "reply": reply}


def _tg_call(token: str, method: str, payload: dict | None = None, timeout: int = 12):
    url = f"{channels.TG_API}/bot{token}/{method}"
    data = json.dumps(payload).encode() if payload else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(131072).decode("utf-8", "ignore"))


discover = {"until": 0.0, "chats": {}, "error": ""}


def _seen(chat: dict):
    """Chats that wrote to the bot, so an admin can pick one instead of looking up its number."""
    cid = str(chat.get("id") or "")
    if re.fullmatch(r"-?\d{3,20}", cid):
        name = chat.get("title") or " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x) or chat.get("username") or cid
        discover["chats"].pop(cid, None)
        discover["chats"][cid] = {"id": cid, "name": str(name)[:80], "type": str(chat.get("type") or "")[:20]}
        while len(discover["chats"]) > 30:
            discover["chats"].pop(next(iter(discover["chats"])))


def _tg_loop():
    global _tg_offset
    while True:
        time.sleep(3)
        try:
            s = settings.all_()
            on = str(s.get("chatops_enabled", "false")).lower() == "true"
            look = time.time() < discover["until"]  # Administration > Notifications is open and waits for new chats
            tok = security.dec_text(str(s.get("telegram_bot_token") or "").strip())
            allowed = {x.strip() for x in str(s.get("telegram_allowed_chats") or "").split(",") if x.strip()}
            if not tok or not (look or (on and allowed)):
                time.sleep(3)
                continue
            discover["error"] = ""
            res = _tg_call(tok, f"getUpdates?timeout=10&offset={_tg_offset}", timeout=16)
            for upd in res.get("result") or []:
                _tg_offset = max(_tg_offset, int(upd["update_id"]) + 1)
                msg = upd.get("message") or upd.get("my_chat_member") or {}
                _seen(msg.get("chat") or {})
                cid = str((msg.get("chat") or {}).get("id", ""))
                txt = str(msg.get("text") or "").strip()
                if not on or not txt or cid not in allowed:
                    continue
                who = (msg.get("from") or {}).get("username") or f"tg:{cid}"
                reply = execute_command(txt, actor=f"tg:{who}")
                _tg_call(tok, "sendMessage", {"chat_id": cid, "text": reply[:4000]})
        except Exception as e:
            code = getattr(e, "code", 0)
            discover["error"] = "Another application reads the messages of this bot. Use a bot of its own for NODE." if code == 409 else "Telegram refused the bot token" if code in (401, 404) else f"Telegram cannot be reached ({type(e).__name__})"
            log.debug("Telegram ChatOps poll: %s", type(e).__name__)
            time.sleep(10)


def start():
    global _started
    if _started:
        return
    _started = True
    threading.Thread(target=_tg_loop, name="chatops-tg", daemon=True).start()
