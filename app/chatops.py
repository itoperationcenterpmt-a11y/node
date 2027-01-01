"""Questions from Telegram (and from the console in Administration). Here: who may ask, and the connection to the bot. The commands themselves are in botcmd."""
import hashlib, re, threading, time, traceback
from collections import deque
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import botcmd, channels as CH, config, db, deliver, security, settings
from .security import audit, need

router = APIRouter()
O, A = Depends(need("operator")), Depends(need("admin"))
log = config.log
_tg_offset = 0
_started = False


def execute_command(text: str, actor: str = "chatops", u: dict | None = None) -> str:
    """A command from the console in Administration or from a script, as plain text."""
    own = security.site_of(u) if u else ""
    return botcmd.plain(botcmd.run(text, actor, [own] if own else [], not u or security.RANK[u["role"]] >= 2))


class ChatOpsIn(BaseModel):
    command: str


@router.post("/chatops/command")
def chatops_command(b: ChatOpsIn, request: Request, u=O):
    """Run an interactive ChatOps command (also used by the Admin ChatOps Console & webhooks)."""
    reply = execute_command(b.command, actor=u["username"], u=u)
    audit(request, "chatops.cmd", b.command[:80])
    return {"ok": True, "reply": reply}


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


PER_MIN = 20  # commands per chat; a bot that answers everything can be used to slow NODE down
_used: dict[str, deque] = {}


def access(cid: str) -> dict | None:
    """What this chat may do: {sites, ack}, or None. A receiver has its own setting; the older list of chat ids in Settings sees everything."""
    r = db.q1("SELECT sites, commands FROM notify_recipients WHERE channel='telegram' AND target=%s AND enabled", (cid,))
    if r and r["commands"] != "none":
        return {"sites": r["sites"], "ack": r["commands"] == "ack"}
    if str(settings.get("chatops_enabled")).lower() == "true" and cid in {x.strip() for x in str(settings.get("telegram_allowed_chats") or "").split(",") if x.strip()}:
        return {"sites": [], "ack": True}
    return None


def listening() -> bool:
    return bool(str(settings.get("chatops_enabled")).lower() == "true" and str(settings.get("telegram_allowed_chats") or "").strip()) or bool(db.q1("SELECT 1 FROM notify_recipients WHERE channel='telegram' AND enabled AND commands<>'none' LIMIT 1"))


def _free(cid: str) -> bool:
    q, now = _used.setdefault(cid, deque()), time.time()
    while q and q[0] < now - 60:
        q.popleft()
    q.append(now)
    return len(q) <= PER_MIN


def who(u: dict) -> str:
    n = u.get("username")
    return f"@{n}"[:60] if n else (" ".join(x for x in (u.get("first_name"), u.get("last_name")) if x) or f"tg:{u.get('id', '')}")[:60]


def _answer(tok: str, cid: str, text: str):
    for part in CH.split_text(text):
        CH.tg_text(tok, cid, part)


def handle(tok: str, upd: dict, bot: str = ""):
    """One update from Telegram: a command, or a press on the button under an alert. Unknown chats get no answer."""
    cb = upd.get("callback_query")
    if cb:
        msg = cb.get("message") or {}
        cid, m = str((msg.get("chat") or {}).get("id", "")), re.fullmatch(r"ack:(\d{1,15})", str(cb.get("data") or ""))
        ac = access(cid) if m and CH.TG_ID.match(cid) else None
        text = botcmd.run(f"/ack {m[1]}", who(cb.get("from") or {}), ac["sites"], ac["ack"]) if ac and _free(cid) else ""
        done = text.startswith("✅")
        CH.tg_call(tok, "answerCallbackQuery", {"callback_query_id": cb.get("id"), **({"text": botcmd.plain(text)[:190]} if text and not done else {})})
        if text and ac["ack"]:
            CH.tg_call(tok, "editMessageReplyMarkup", {"chat_id": cid, "message_id": msg.get("message_id")})
            if done:
                _answer(tok, cid, text)
        return
    msg = upd.get("message") or {}
    chat, txt = msg.get("chat") or {}, str(msg.get("text") or "").strip()
    cid, first = str(chat.get("id", "")), (txt.split() or [""])[0]
    if not first.startswith("/") or not CH.TG_ID.match(cid) or float(msg.get("date") or time.time()) < time.time() - 300:  # also: what was asked while NODE was off is old news
        return
    at = first.partition("@")[2]
    if at and bot and at.lower() != bot.lower():
        return  # for another bot in the group
    ac = access(cid)
    if not ac or not (at or botcmd.known(txt) or chat.get("type") == "private"):
        return
    if first.lower().split("@")[0] in ("/ack", "/tanggapi") and len(txt.split()) == 1:  # an answer to the alert itself
        m = re.search(r"\b[A-Z]{2,4}-[A-Z]{3}-\d{1,15}\b", str((msg.get("reply_to_message") or {}).get("text") or ""))
        txt += f" {m[0]}" if m else ""
    L = botcmd.W.get(deliver.rules()["lang"]) or botcmd.W["en"]
    if not _free(cid):
        if len(_used[cid]) == PER_MIN + 1:
            _answer(tok, cid, L["busy"])
        return
    try:
        reply = botcmd.run(txt, who(msg.get("from") or {}), ac["sites"], ac["ack"])
    except Exception:
        log.warning("Telegram command %s: %s", first[:30], traceback.format_exc())
        reply = L["err"]
    _answer(tok, cid, reply)


def menu(tok: str):
    """The list Telegram shows when somebody types a slash. Sent again only when something in it changed."""
    lang = deliver.rules()["lang"]
    cmds = [{"command": n, "description": i if lang == "id" else e} for n, _, i, e, _ in botcmd.COMMANDS]
    tag = hashlib.sha256(f"{tok}{cmds}".encode()).hexdigest()[:16]
    if deliver.state("tgmenu").get("tag") != tag:
        CH.tg_call(tok, "setMyCommands", {"commands": cmds})
        deliver.put("tgmenu", {"tag": tag})


def _tg_loop():
    global _tg_offset
    last = ""
    while True:
        time.sleep(3)
        try:
            look = time.time() < discover["until"]  # Administration > Notifications is open and waits for new chats
            on = listening()
            tok = deliver.tg_token() if look or on else ""
            if not tok or deliver.is_copy():  # a copy of the production database must not read the messages of the production bot
                time.sleep(3)
                continue
            if tok != last:
                last, _tg_offset = tok, 0
            if on:
                menu(tok)
            res = CH.tg_call(tok, "getUpdates", {"timeout": 10, "offset": _tg_offset, "allowed_updates": ["message", "my_chat_member", "callback_query"]}, timeout=16)
            discover["error"] = ""
            for upd in res or []:
                _tg_offset = max(_tg_offset, int(upd["update_id"]) + 1)
                _seen((upd.get("message") or upd.get("my_chat_member") or {}).get("chat") or {})
                if on:
                    try:
                        handle(tok, upd, deliver.state("telegram").get("bot", ""))
                    except CH.SendError as e:  # this chat cannot be answered; the others can
                        log.warning("Telegram answer: %s", str(e)[:200])
        except Exception as e:
            why = str(e) if isinstance(e, CH.SendError) else type(e).__name__
            low = why.lower()
            discover["error"] = "Another application reads the messages of this bot. Use a bot of its own for NODE." if "conflict" in low or "terminated by other" in low else "Telegram refused the bot token" if "unauthorized" in low or "not found" in low else "Telegram cannot be reached" if "reached" in low else why[:200]
            log.debug("Telegram poll: %s", why[:200])
            time.sleep(10)


def start():
    global _started
    if _started:
        return
    _started = True
    threading.Thread(target=_tg_loop, name="chatops-tg", daemon=True).start()
