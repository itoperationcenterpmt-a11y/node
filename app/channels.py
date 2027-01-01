"""The ways a message leaves NODE: Telegram (Bot API), WhatsApp (WAHA, self-hosted) and email (SMTP). Same approach as TERA.
Tokens and passwords never appear in an error text or a log."""
import base64, html, json, os, re, smtplib, ssl, urllib.error, urllib.request
from email.message import EmailMessage
from . import netutil

TG_API = os.getenv("TELEGRAM_API", "https://api.telegram.org").rstrip("/")
TG_TEXT = 3800  # Telegram allows 4096 characters after formatting
TG_ID = re.compile(r"^-?\d{3,20}$")
WA_ID = re.compile(r"^(\d{8,15}|[\w\-]{5,60}@g\.us)$")
MAIL = re.compile(r"^[^@\s,;<>\"]{1,64}@[^@\s,;<>\"]{1,190}$")


class SendError(Exception):
    """A failed delivery. permanent: trying again cannot help (chat not found, wrong token). wait: seconds the service asked for."""
    def __init__(self, msg: str, permanent: bool = False, wait: int = 0):
        super().__init__(msg)
        self.permanent, self.wait = permanent, wait


# ---------- text ----------
_CODE = re.compile(r"`([^`\n]+)`")
_B = re.compile(r"(?<![\w*])\*(?=\S)([^*\n]+?)(?<=\S)\*(?![\w*])")
_I = re.compile(r"(?<![\w_])_(?=\S)([^_\n]+?)(?<=\S)_(?![\w_])")


def to_html(text: str) -> str:
    """WhatsApp style (*bold*, _italic_) to the HTML of Telegram."""
    s = html.escape(text or "", quote=False)
    return _I.sub(r"<i>\1</i>", _B.sub(r"<b>\1</b>", _CODE.sub(r"<code>\1</code>", s)))


def split_text(text: str, size: int = TG_TEXT) -> list[str]:
    """Split at line ends, so no part is longer than a chat message may be."""
    out, cur = [], ""
    for line in (text or "").split("\n"):
        while len(line) > size:
            if cur:
                out.append(cur)
                cur = ""
            out.append(line[:size])
            line = line[size:]
        if cur and len(cur) + 1 + len(line) > size:
            out.append(cur)
            cur = line
        else:
            cur = cur + "\n" + line if cur else line
    return out + [cur] if cur.strip() or not out else out


# ---------- Telegram ----------
def tg_call(token: str, method: str, data: dict | None = None, timeout: float = 20):
    req = urllib.request.Request(f"{TG_API}/bot{token}/{method}", data=json.dumps(data or {}).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            j = json.loads(r.read(2_000_000))
    except urllib.error.HTTPError as e:
        try:
            j = json.loads(e.read(65536))
        except Exception:
            j = {"error_code": e.code}
    except Exception as e:  # the address holds the token, so only the kind of error is told
        raise SendError(f"Telegram cannot be reached ({type(e).__name__})") from None
    if j.get("ok"):
        return j.get("result")
    code = int(j.get("error_code") or 0)
    raise SendError(f"Telegram: {str(j.get('description') or code)[:200]}", permanent=code in (400, 401, 403, 404), wait=int((j.get("parameters") or {}).get("retry_after") or 0))


def tg_text(token: str, chat: str, text: str, button: tuple[str, str] | None = None):
    """button: (label, callback data) under the message."""
    more = {"reply_markup": {"inline_keyboard": [[{"text": button[0], "callback_data": button[1]}]]}} if button else {}
    try:
        tg_call(token, "sendMessage", {"chat_id": chat, "text": to_html(text), "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}, **more})
    except SendError as e:
        if "parse entities" not in str(e):
            raise
        tg_call(token, "sendMessage", {"chat_id": chat, "text": text, **more})  # odd characters broke the formatting: plain text then


# ---------- WhatsApp through WAHA ----------
def wa_env() -> dict:
    """The WAHA service that comes with NODE: with WAHA_API_KEY in .env there is nothing to type."""
    key = os.getenv("WAHA_API_KEY", "").strip()
    return {"url": (os.getenv("WAHA_URL", "").strip() or "http://waha:3000").rstrip("/"), "key": key, "session": os.getenv("WAHA_SESSION", "").strip() or "default", "auto": True} if key else {}


def wa_call(c: dict, method: str, path: str, body: dict | None = None, timeout: float = 20):
    """(status, json or text). Raises SendError when WAHA cannot be reached."""
    if not c.get("url"):
        raise SendError("WhatsApp is not set up", permanent=True)
    req = urllib.request.Request(c["url"] + path, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"X-Api-Key": c.get("key") or "", "Accept": "application/json", "Content-Type": "application/json"})
    try:
        with netutil.safe_urlopen(req, timeout=timeout) as r:
            code, raw = r.status, r.read(8_000_000)
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read(65536)
    except ValueError as e:
        raise SendError(f"WhatsApp gateway: {e}", permanent=True) from None
    except Exception as e:
        raise SendError("The WhatsApp service is not running on the server" if c.get("auto") else f"The WhatsApp gateway cannot be reached ({type(e).__name__})") from None
    try:
        return code, json.loads(raw)
    except ValueError:
        return code, raw[:200].decode("utf-8", "replace")


def wa_number(v: str) -> str:
    """0812…, +62 812-… -> 62812…; a group id stays as it is."""
    t = (v or "").strip()
    if t.endswith("@g.us"):
        return t
    d = re.sub(r"\D", "", t.split("@")[0])
    return "62" + d[1:] if d.startswith("0") else d


def wa_text(c: dict, target: str, text: str):
    code, j = wa_call(c, "POST", "/api/sendText", {"session": c["session"], "chatId": target if "@" in target else target + "@c.us", "text": text}, timeout=40)
    if code not in (200, 201):
        why = (j.get("message") or j.get("error")) if isinstance(j, dict) else j
        raise SendError(f"WhatsApp gateway HTTP {code}: {str(why)[:160]}", permanent=code in (400, 401, 403))


def wa_status(c: dict) -> dict:
    code, j = wa_call(c, "GET", f"/api/sessions/{c['session']}", timeout=8)
    if code == 404:
        return {"state": "STOPPED", "me": ""}
    if code != 200 or not isinstance(j, dict):
        raise SendError("The WhatsApp gateway refused the API key" if code in (401, 403) else f"WhatsApp gateway HTTP {code}")
    me = j.get("me") or {}
    return {"state": str(j.get("status") or "?"), "me": str(me.get("pushName") or me.get("id") or "")}


def wa_start(c: dict):
    code, _ = wa_call(c, "GET", f"/api/sessions/{c['session']}")
    code, _ = wa_call(c, "POST", "/api/sessions", {"name": c["session"], "start": True}) if code == 404 else wa_call(c, "POST", f"/api/sessions/{c['session']}/start", {})
    if code not in (200, 201, 422):  # 422 = already running
        raise SendError(f"WhatsApp gateway HTTP {code}")


def wa_logout(c: dict):
    code, _ = wa_call(c, "POST", f"/api/sessions/{c['session']}/logout", {})
    if code not in (200, 201, 404, 422):
        raise SendError(f"WhatsApp gateway HTTP {code}")


def wa_qr(c: dict) -> str | None:
    code, j = wa_call(c, "GET", f"/api/{c['session']}/auth/qr")
    if code != 200 or not isinstance(j, dict) or not re.fullmatch(r"[A-Za-z0-9+/=]+", str(j.get("data") or "")):
        return None
    base64.b64decode(j["data"])
    return "data:image/png;base64," + j["data"]


def wa_groups(c: dict) -> list[dict]:
    code, rows = wa_call(c, "GET", f"/api/{c['session']}/groups", timeout=40)
    out = []
    for g in rows if code == 200 and isinstance(rows, list) else []:
        gid = g.get("id") if isinstance(g, dict) else None
        gid = gid.get("_serialized") if isinstance(gid, dict) else gid
        if str(gid or "").endswith("@g.us"):
            out.append({"id": str(gid), "name": str(g.get("subject") or g.get("name") or gid)[:70]})
    return sorted(out, key=lambda x: x["name"].lower())


# ---------- email ----------
def mail(c: dict, to: str, subject: str, text: str, page: str = ""):
    """c: host, port, security (starttls, starttls_any, ssl, none), user, password, from, from_name."""
    if not c.get("host") or not c.get("from"):
        raise SendError("Email is not set up", permanent=True)
    m = EmailMessage()
    m["Subject"], m["To"] = " ".join(subject.split())[:240], to
    name = re.sub(r'["\r\n<>]', "", c.get("from_name") or "NODE")
    m["From"] = f'"{name}" <{c["from"]}>'
    m.set_content(_B.sub(r"\1", text))
    if page:
        m.add_alternative(page, subtype="html")
    port, sec = int(c.get("port") or 587), c.get("security") or "starttls"
    try:
        with (smtplib.SMTP_SSL(c["host"], port, timeout=15, context=ssl.create_default_context()) if sec == "ssl" else smtplib.SMTP(c["host"], port, timeout=15)) as s:
            if sec in ("starttls", "starttls_any"):  # _any: an internal mail server with its own certificate
                s.starttls(context=ssl.create_default_context() if sec == "starttls" else ssl._create_unverified_context())
            if c.get("user"):
                s.login(c["user"], c.get("password") or "")
            s.send_message(m)
    except smtplib.SMTPAuthenticationError:
        raise SendError("The mail server refused the user name or password", permanent=True) from None
    except smtplib.SMTPRecipientsRefused:
        raise SendError(f"The mail server refused the address {to}", permanent=True) from None
    except smtplib.SMTPNotSupportedError:
        raise SendError("The mail server does not offer the chosen encryption", permanent=True) from None
    except ssl.SSLError as e:
        raise SendError(f"No secure connection to the mail server: {(e.reason or type(e).__name__)}") from None
    except (OSError, smtplib.SMTPException) as e:
        raise SendError(f"The mail server cannot be used ({type(e).__name__}: {str(e)[:120]})") from None
