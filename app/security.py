import asyncio, base64, contextlib, hashlib, hmac, json, os, re, secrets, struct, threading, time, urllib.parse
from cryptography.fernet import Fernet
from fastapi import HTTPException, Request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from . import config, db, settings

RANK = {"viewer": 1, "operator": 2, "admin": 3}
COOKIE = "node_session"
_ser = None
_fer = None


def _serializer():
    global _ser
    if _ser is None:
        _ser = URLSafeTimedSerializer(config.secret_key(), salt="node-session")
    return _ser


def fernet() -> Fernet:
    global _fer
    if _fer is None:
        _fer = Fernet(base64.urlsafe_b64encode(hashlib.sha256(config.secret_key().encode()).digest()))
    return _fer


def enc(obj) -> str:
    return fernet().encrypt(json.dumps(obj).encode()).decode()


def dec(s: str):
    return json.loads(fernet().decrypt(s.encode()))


ENC_PREFIX = "enc1:"


def enc_text(s: str) -> str:
    """Encrypt free text for storage. Already encrypted text is returned as is."""
    if s.startswith(ENC_PREFIX):
        return s
    return ENC_PREFIX + fernet().encrypt(s.encode()).decode()


def dec_text(s: str) -> str:
    """Reverse of enc_text. Text without the prefix (rows stored before encryption existed) is returned unchanged."""
    if not s or not s.startswith(ENC_PREFIX):
        return s
    return fernet().decrypt(s[len(ENC_PREFIX):].encode()).decode()


def site_ok(u: dict, site: str) -> bool:
    """Roles with scope 'own' may only touch the site on their account."""
    return u.get("scope") != "own" or (bool(u.get("site")) and u.get("site") == site)


def site_of(u: dict) -> str:
    """Return the pinned site name for scope='own' users ('-none-' if unset), or '' for all-site users."""
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


def require_all_scope(u: dict):
    """Reject site-scoped users on global/cross-site operations."""
    if u.get("scope") == "own":
        raise HTTPException(403, "Restricted to your assigned site")


def hash_pw(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        c = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(c.hex(), h)
    except Exception:
        return False


_DUMMY_HASH = hash_pw(secrets.token_hex(8))


def burn_pw(pw: str):
    """Spend the same time as a real password check, so an unknown username cannot be told apart by response time."""
    check_pw(pw, _DUMMY_HASH)


def check_pw_strength(pw: str):
    if len(pw) < 8:
        raise HTTPException(400, "Password must be at least 8 characters")
    if not (re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)):
        raise HTTPException(400, "Password must include at least one letter and one number")


def totp_new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, step: int | None = None) -> str:
    s = secret_b32.strip().upper()
    pad = "=" * ((8 - len(s) % 8) % 8)
    key = base64.b32decode(s + pad, casefold=True)
    ctr = int(time.time() // 30) if step is None else int(step)
    digest = hmac.new(key, struct.pack(">Q", ctr), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def totp_verify(secret_b32: str, code: str, window: int = 1) -> bool:
    c = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", c):
        return False
    now_step = int(time.time() // 30)
    try:
        return any(hmac.compare_digest(totp_code(secret_b32, now_step + d), c) for d in range(-window, window + 1))
    except Exception:
        return False


_totp_used: dict[int, tuple[str, float]] = {}


def totp_consume(uid: int, secret_b32: str, code: str) -> bool:
    """Verify a code and refuse the same one a second time while it is still valid (a watched or intercepted code cannot be replayed)."""
    c = re.sub(r"\s+", "", str(code or ""))
    if not totp_verify(secret_b32, c):
        return False
    now = time.time()
    with _sec_lock:
        last = _totp_used.get(uid)
        if last and last[1] > now and hmac.compare_digest(last[0], c):
            return False
        _totp_used[uid] = (c, now + 120)
    return True


def totp_uri(secret_b32: str, username: str, issuer: str = "NODE") -> str:
    lbl = urllib.parse.quote(f"{issuer}:{username}")
    return f"otpauth://totp/{lbl}?secret={secret_b32}&issuer={urllib.parse.quote(issuer)}&digits=6&period=30"


def _pw_tag(pw_hash: str) -> str:
    return hashlib.sha256(("node-pw:" + pw_hash).encode()).hexdigest()[:16]


def make_cookie(uid: int, pw_hash: str = "", epoch: int = 1) -> str:
    """The cookie carries a password hash tag and session_epoch so password changes or session revocation end older sessions."""
    return _serializer().dumps({"u": uid, "p": _pw_tag(pw_hash), "e": int(epoch or 1)})


def token_hash(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def new_token() -> str:
    return "node_" + secrets.token_urlsafe(32)


_fails: dict = {}
_revoked: dict = {}  # cookie_hash -> expires_at
_sec_lock = threading.Lock()
_MAX_FAIL_KEYS = 10000
_MAX_REVOKED = 10000


def _prune_locked(now: float):
    if len(_fails) > _MAX_FAIL_KEYS // 2:
        for k in [k for k, (_, until) in _fails.items() if until and until <= now]:
            _fails.pop(k, None)
        while len(_fails) > _MAX_FAIL_KEYS:
            _fails.pop(next(iter(_fails)))
    if len(_revoked) > _MAX_REVOKED // 2:
        for k in [k for k, exp in _revoked.items() if exp <= now]:
            _revoked.pop(k, None)


def revoke_cookie(cookie: str | None):
    """Invalidate a signed session cookie server-side on logout until its natural expiry."""
    if not cookie:
        return
    ttl = max(3600, int(settings.get("session_hours")) * 3600)
    now = time.time()
    with _sec_lock:
        _prune_locked(now)
        _revoked[token_hash(cookie)] = now + ttl
    try:
        db.ex("DELETE FROM revoked_sessions WHERE expires_at < now()")
        db.ex("INSERT INTO revoked_sessions(hash,expires_at) VALUES (%s, now() + (%s * interval '1 second')) ON CONFLICT DO NOTHING", (token_hash(cookie), ttl))
    except Exception as e:  # signed out for this run in any case; only the memory across a restart is lost
        config.log.warning("could not store the sign-out: %s", e)


def load_revoked():
    """Sessions signed out before a restart stay signed out."""
    rows = db.q("SELECT hash, extract(epoch FROM expires_at)::float8 AS exp FROM revoked_sessions WHERE expires_at > now()")
    with _sec_lock:
        _revoked.update({r["hash"]: r["exp"] for r in rows})


async def run_while(ws, allowed, coro, every: float = 15):
    """Run a live terminal or desktop session, and end it when the account loses its access (disabled, signed out, role or site changed)."""
    task = asyncio.create_task(coro)
    try:
        while True:
            done, _ = await asyncio.wait({task}, timeout=every)
            if done:
                return task.result()
            try:
                ok = await asyncio.to_thread(allowed)
            except Exception:  # a short database hiccup must not cut every open session
                ok = True
            if not ok:
                raise PermissionError("Session closed: your access to this device has ended.")
    finally:
        if not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task


def _is_revoked(cookie: str) -> bool:
    h = token_hash(cookie)
    with _sec_lock:
        exp = _revoked.get(h)
        if not exp:
            return False
        if exp <= time.time():
            _revoked.pop(h, None)
            return False
        return True


def throttle_check(key: str):
    now = time.time()
    with _sec_lock:
        n, until = _fails.get(key, (0, 0))
        if until > now:
            raise HTTPException(429, "Too many attempts. Try again in a minute.")


def throttle_fail(key: str, limit: int = 5):
    now = time.time()
    with _sec_lock:
        _prune_locked(now)
        n, until = _fails.get(key, (0, 0))
        if until and until <= now:
            n = 0
        n += 1
        _fails[key] = (n, now + 60 if n >= limit else 0)


def throttle_ok(key: str):
    with _sec_lock:
        _fails.pop(key, None)


def user_from_request(request: Request):
    """Return the user dict for a session cookie or bearer token, or None."""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        t = auth[7:].strip()
        row = db.q1("SELECT id,name,scope FROM api_tokens WHERE token_hash=%s", (token_hash(t),))
        if row:
            db.ex("UPDATE api_tokens SET last_used=now() WHERE id=%s", (row["id"],))
            # 'agent' tokens (installed on monitored servers) may only push reports and logs; need() refuses them everywhere else
            return {"id": 0, "username": "token:" + row["name"], "role": "operator" if row["scope"] == "write" else "viewer",
                    "via": "token", "token_scope": row["scope"], "must_change": False, "menus": ["*"], "scope": "all", "site": "", "role_label": "API token"}
        return None
    c = request.cookies.get(COOKIE)
    if not c or _is_revoked(c):
        return None
    try:
        d = _serializer().loads(c, max_age=int(settings.get("session_hours")) * 3600)
    except (BadSignature, SignatureExpired):
        return None
    u = db.q1("""SELECT u.id,u.username,u.full_name,u.role,u.active,u.must_change,u.site,u.role_key,u.pw_hash,
                        coalesce(u.session_epoch,1) session_epoch, (coalesce(u.totp_secret_enc,'')<>'') totp_enabled,
                        r.label role_label, coalesce(r.menus,'{*}') menus, coalesce(r.scope,'all') scope
                 FROM users u LEFT JOIN roles r ON r.key=u.role_key WHERE u.id=%s""", (d["u"],))
    if not u or not u["active"]:
        return None
    if not hmac.compare_digest(str(d.get("p", "")), _pw_tag(u.pop("pw_hash"))):
        return None  # password changed since this session started
    if int(d.get("e", 1)) != int(u.get("session_epoch", 1)):
        return None  # user revoked all sessions
    u["via"] = "session"
    return u


# API groups that belong to a menu. A role without any of the listed menus is refused by the server too, not only hidden in the UI.
# Shared look-up data (devices, sites, alerts, ...) is used by many pages and stays open to every role.
_MENU_GUARD = (
    ("/checks", ("checks",)), ("/epp", ("epp",)),
    ("/soc/analyst", ("socanalyst", "soc", "siem")), ("/soc", ("soc", "socanalyst", "siem")), ("/siem/rules", ("siemrules", "siem")), ("/siem", ("siem", "siemrules")),
    ("/ssh/sessions", ("sshlog", "ssh")), ("/desktop", ("desktop",)), ("/remote/exec", ("remote", "ssh")), ("/config/push", ("configure",)), ("/config/search", ("configure",)),
    ("/config/snapshots", ("configure", "ssh")), ("/config/diff", ("configure", "ssh")), ("/config/templates", ("configure",)), ("/config/rules", ("configure",)), ("/config/jobs", ("configure",)),
    ("/config/compliance", ("configure",)), ("/discovery", ("discovery",)), ("/reports/sla-board", ("sla", "reports", "overview")), ("/reports", ("reports",)), ("/security/daily", ("soc", "socanalyst", "siem", "siemrules", "reports")), ("/chatops", ("remote",)),
)


def menu_allows(u: dict, path: str) -> bool:
    menus = u.get("menus") or ["*"]
    if "*" in menus or u.get("role") == "admin":
        return True
    p = re.sub(r"^/api(/v1)?(?=/)", "", path)
    for prefix, keys in _MENU_GUARD:
        if p == prefix or p.startswith(prefix + "/"):
            return any(k in menus for k in keys)
    return True


_MUST_CHANGE_ALLOW = {"/api/me", "/api/password", "/api/logout"}


def need(role: str, agent_ok: bool = False):
    def dep(request: Request):
        u = user_from_request(request)
        if not u:
            raise HTTPException(401, "Not signed in")
        if u.get("token_scope") == "agent" and not agent_ok:
            raise HTTPException(403, "This token can only send agent reports and logs")
        if u["via"] == "session" and request.method in ("POST", "PUT", "PATCH", "DELETE") and request.headers.get("x-node") != "1":
            raise HTTPException(403, "Missing request header")
        if u.get("must_change") and getattr(request, "url", None) and request.url.path not in _MUST_CHANGE_ALLOW:
            raise HTTPException(403, "Password change required before continuing")
        if u["via"] == "session" and getattr(request, "url", None) and not menu_allows(u, request.url.path):
            raise HTTPException(403, "Your role does not include this menu")
        if RANK[u["role"]] < RANK[role] and not (agent_ok and u.get("token_scope") == "agent"):
            raise HTTPException(403, f"Requires role {role}")
        request.state.user = u
        return u
    return dep


def audit(request, action: str, target: str = "", detail: str = ""):
    u = getattr(getattr(request, "state", None), "user", None) or {}
    ip = request.client.host if request and request.client else ""
    request.state.audited = True
    db.ex("INSERT INTO audit(username,action,target,detail,ip) VALUES (%s,%s,%s,%s,%s)", (u.get("username", ""), action, target, detail[:2000], ip))


def ensure_admin():
    if db.q1("SELECT 1 FROM users LIMIT 1"):
        return
    pw = config.ADMIN_PASSWORD or secrets.token_urlsafe(9)
    db.ex("INSERT INTO users(username,full_name,pw_hash,role,must_change) VALUES (%s,%s,%s,'admin',true)",
          (config.ADMIN_USER, "Administrator", hash_pw(pw)))
    config.log.warning("First start: admin user '%s' created%s", config.ADMIN_USER, "" if config.ADMIN_PASSWORD else f" with password {pw}")
