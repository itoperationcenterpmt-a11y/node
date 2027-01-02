"""NODE: HTTP API, WebSocket terminal and static UI."""
import asyncio, base64, contextlib, ipaddress, os, pathlib, re, secrets, socket, urllib.parse
import psycopg
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from . import alerting, analyzer, backup as app_backup, bulk, cache, chatops, checks, clients, cmdb, dashboards, config, configure, db, deliver, desktop, discovery, duty, feed, flow, foreign, i18n, ifaces, importer, insight, integrations, ipam, logdaily, maint, mine, monitor, monthly, pathfind, people, portinfo, porttrack, sites, reports, netutil, notify, notifyapi, poller, security, seed, settings, siem, snmp, soc, ssh, sso, ticketing, trendmicro, topology, unlock, watch
from .security import audit, need

STATIC = pathlib.Path(__file__).parent / "static"
VERSION = ticketing.VERSION = "2.10.4"
CATEGORIES = {"network", "pc", "cctv", "iot", "other"}
DEFAULT_PORT = {"pc": 3389, "cctv": 554, "iot": 1883}  # service port that proves the device is alive when it drops ping


def purge_demo():
    """One time: delete devices left over from the removed simulator (flagged simulated, with their history through ON DELETE CASCADE).
    Real devices are never flagged, so they are untouched. Runs once; the flag is kept in settings."""
    if db.q1("SELECT 1 FROM settings WHERE key='demo_purged_v232'"):
        return
    n = len(db.q("DELETE FROM devices WHERE simulated RETURNING id"))
    db.ex("INSERT INTO settings(key,value) VALUES ('demo_purged_v232','true') ON CONFLICT DO NOTHING")
    if n:
        db.ex("INSERT INTO audit(username,action,detail) VALUES ('system','demo.purge',%s)", (f"{n} simulated device(s) removed",))
        config.log.info("Removed %s leftover simulated device(s)", n)


@contextlib.asynccontextmanager
async def lifespan(app):
    db.connect()
    db.migrate()
    settings.seed()
    await asyncio.to_thread(purge_demo)
    seed.seed_reference()
    security.ensure_admin()
    await asyncio.to_thread(security.load_revoked)
    if ":node@" in config.DATABASE_URL:
        config.log.warning("The database still uses the default password. Set DB_PASSWORD (see docs/KEAMANAN.md).")
    await asyncio.to_thread(configure.encrypt_legacy)
    await asyncio.to_thread(notify.encrypt_legacy)
    duty.seed()
    checks.seed()
    people.seed()
    siem.seed()
    dashboards.seed()
    await asyncio.to_thread(sites.adopt_geo)
    await asyncio.to_thread(configure.auto_profiles)
    await asyncio.to_thread(topology.infer_links)
    await asyncio.to_thread(people.link_sites)
    await asyncio.to_thread(alerting.backfill)
    poller.start()
    watch.start()
    siem.start()
    soc.start()
    flow.start()
    monitor.start()
    ifaces.start_fast()
    integrations.start()
    chatops.start()
    await asyncio.to_thread(deliver.seed)
    deliver.start()
    await siem.start_receivers()
    await flow.start_receivers()
    yield
    poller.stop()
    watch.stop()


DOCS = os.getenv("ENABLE_API_DOCS", "false").lower() in ("1", "true", "yes")  # the interactive API docs are off unless asked for
app = FastAPI(title="NODE", version=VERSION, lifespan=lifespan, docs_url="/api/docs" if DOCS else None, openapi_url="/api/openapi.json" if DOCS else None, redoc_url=None)
if config.CORS_ORIGINS:
    safe_origins = [o for o in config.CORS_ORIGINS if o != "*"]
    if len(safe_origins) != len(config.CORS_ORIGINS):
        config.log.warning("Refusing wildcard '*' in CORS_ORIGINS with allow_credentials=True")
    if safe_origins:
        app.add_middleware(CORSMiddleware, allow_origins=safe_origins, allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                           allow_headers=["Content-Type", "Authorization", "X-NODE"], allow_credentials=True)
api = APIRouter()


CSP = ("default-src 'self'; img-src 'self' data: blob: https://*.tile.openstreetmap.org; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self' ws: wss:; "
       "font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)  # scripts, styles and JSON lists shrink to about a fifth


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    h = resp.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "same-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    h.setdefault("Content-Security-Policy", CSP)
    if config.COOKIE_SECURE:
        h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/api"):
        h.setdefault("Cache-Control", "no-store")  # API answers hold device data and must not sit in shared caches
    return resp


@app.middleware("http")
async def audit_every_change(request: Request, call_next):
    """Safety net: any successful change that its endpoint did not log itself still gets an audit row."""
    resp = await call_next(request)
    p = request.url.path
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and p.startswith("/api") and resp.status_code < 400 and not getattr(request.state, "audited", False) and p not in ("/api/login", "/api/logout"):
        await asyncio.to_thread(audit, request, f"api.{request.method.lower()}", p)
    return resp


@app.exception_handler(psycopg.errors.QueryCanceled)
async def too_slow(request: Request, e):
    return JSONResponse({"detail": "This is too much data for one request. Choose a shorter time or a smaller selection."}, 504)


R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))


def scoped(u, site: str = "") -> str:
    """Roles with scope 'own' only see the site on their account."""
    return (u.get("site") or "-none-") if u.get("scope") == "own" else site


def dev_or_404(did: int, u=None):
    """Pass the caller as `u` so a role limited to one site cannot reach devices of other sites (same 404 as a missing device)."""
    d = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
    if not d or (u is not None and not security.site_ok(u, d["site"])):
        raise HTTPException(404, "Device not found")
    return d


def devs_in_scope(ids, u):
    """Devices from `ids` that the caller may act on; refuses the whole request if one is out of scope."""
    rows = db.q("SELECT * FROM devices WHERE id = ANY(%s) ORDER BY name", (list(ids),))
    if any(not security.site_ok(u, d["site"]) for d in rows):
        raise HTTPException(404, "Device not found")
    return rows


def safe_url(url: str) -> str:
    """Only http(s) addresses may be stored as a device web link: it is rendered as a clickable link."""
    if url and not re.match(r"https?://", url.strip(), re.I):
        raise HTTPException(400, "Web URL must start with http:// or https://")
    return url


def db_error(e: Exception) -> str:
    """A message a person can act on, without the SQL detail."""
    s = str(e).lower()
    if "unique" in s:
        return "Name already exists"
    if "foreign key" in s:
        return "A linked record (credential or profile) does not exist"
    config.log.warning("rejected change: %s", e)
    return "One of the values is not valid"


# ---------- public + auth ----------
@api.get("/health")
def health():
    return {"ok": True, "version": VERSION}


_BRAND_SLOTS = {"logo_dark", "logo_light", "favicon", "login_bg"}
_BRAND_TYPES = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/svg+xml": ".svg",
    "image/webp": ".webp",
    "image/x-icon": ".ico",
    "image/vnd.microsoft.icon": ".ico",
}


def _brand_dir() -> pathlib.Path:
    d = config.DATA_DIR / "brand"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _brand_file(slot: str):
    if slot not in _BRAND_SLOTS:
        return None
    d = config.DATA_DIR / "brand"
    if not d.exists():
        return None
    for ext in (".png", ".jpg", ".svg", ".webp", ".ico"):
        p = d / f"{slot}{ext}"
        if p.is_file():
            return p
    return None


@api.get("/bootstrap")
def bootstrap():
    s = settings.all_()
    logos = {}
    for slot in _BRAND_SLOTS:
        p = _brand_file(slot)
        if p:
            logos[slot] = int(p.stat().st_mtime)
    return {
        "org_name": s["org_name"],
        "app_title": s["app_title"],
        "login_subtitle": s["login_subtitle"],
        "default_lang": s["default_lang"],
        "default_theme": s["default_theme"],
        "default_skin": s["default_skin"],
        "default_density": s["default_density"],
        "default_accent": s["default_accent"],
        "custom_accent_hex": s["custom_accent_hex"],
        "sidebar_style": s["sidebar_style"],
        "ui_radius": s["ui_radius"],
        "brand_logos": logos,
        "oidc_enabled": str(s.get("oidc_enabled", "false")).lower() == "true",
        "oidc_label": s.get("oidc_label") or "Sign in with SSO",
        "version": VERSION,
    }


@api.get("/brand/{slot}")
def brand_get(slot: str):
    p = _brand_file(slot)
    if not p:
        raise HTTPException(404, "No custom brand asset")
    hdrs = {"Cache-Control": "no-cache"}
    if p.suffix == ".svg":
        hdrs["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
    return FileResponse(p, headers=hdrs)


class BrandUpload(BaseModel):
    content_type: str
    data_b64: str


@api.post("/admin/brand/{slot}")
def brand_upload(slot: str, b: BrandUpload, request: Request, u=A):
    if slot not in _BRAND_SLOTS:
        raise HTTPException(400, "Invalid brand slot")
    ct = (b.content_type or "").split(";")[0].strip().lower()
    ext = _BRAND_TYPES.get(ct)
    if not ext:
        raise HTTPException(400, "Allowed formats: PNG, JPG, SVG, WEBP, ICO")
    try:
        raw = base64.b64decode(b.data_b64, validate=True)
    except Exception:
        raise HTTPException(400, "Invalid base64 image data")
    max_b = 2 * 1024 * 1024 if slot == "login_bg" else 512 * 1024
    if not raw or len(raw) > max_b:
        raise HTTPException(400, f"Image must be under {'2 MB' if slot == 'login_bg' else '512 KB'}")
    if ext == ".png" and not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise HTTPException(400, "Invalid PNG file")
    if ext == ".jpg" and not raw.startswith(b"\xff\xd8\xff"):
        raise HTTPException(400, "Invalid JPEG file")
    if ext == ".webp" and not (raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"):
        raise HTTPException(400, "Invalid WEBP file")
    if ext == ".ico" and not raw.startswith((b"\x00\x00\x01\x00", b"\x00\x00\x02\x00", b"\x89PNG")):
        raise HTTPException(400, "Invalid ICO file")
    if ext == ".svg":
        txt = raw.decode("utf-8", "ignore")
        if "<svg" not in txt.lower() or re.search(r"<script|javascript:|on[a-z]+\s*=", txt, re.I):
            raise HTTPException(400, "SVG must be valid and contain no scripts")
    d = _brand_dir()
    for old_ext in (".png", ".jpg", ".svg", ".webp", ".ico"):
        old = d / f"{slot}{old_ext}"
        if old.exists():
            old.unlink()
    target = d / f"{slot}{ext}"
    target.write_bytes(raw)
    audit(request, "brand.upload", slot, f"{ext} {len(raw)}B")
    return {"ok": True, "slot": slot, "v": int(target.stat().st_mtime)}


@api.delete("/admin/brand/{slot}")
def brand_delete(slot: str, request: Request, u=A):
    if slot not in _BRAND_SLOTS:
        raise HTTPException(400, "Invalid brand slot")
    p = _brand_file(slot)
    if p:
        p.unlink()
    audit(request, "brand.reset", slot)
    return {"ok": True}


@api.get("/i18n")
def i18n_table():
    return i18n.table()


class Login(BaseModel):
    username: str
    password: str
    totp: str = ""


@api.post("/login")
def login(b: Login, request: Request, response: Response):
    cip = request.client.host if request.client else ""
    key = f"{cip}:{b.username.lower()}"
    ip_key = f"ip:{cip}"
    security.throttle_check(ip_key)
    security.throttle_check(key)
    u = db.q1("SELECT * FROM users WHERE lower(username)=lower(%s)", (b.username,))
    if not u:
        security.burn_pw(b.password)
    if not u or not u["active"] or not security.check_pw(b.password, u["pw_hash"]):
        security.throttle_fail(key, limit=5)
        security.throttle_fail(ip_key, limit=20)
        db.ex("INSERT INTO audit(username,action,ip) VALUES (%s,'login.failed',%s)", (b.username[:60], cip))
        raise HTTPException(401, "Wrong username or password")
    if u.get("totp_secret_enc"):
        if not b.totp.strip():
            raise HTTPException(401, "2FA_REQUIRED")
        sec = security.dec_text(u["totp_secret_enc"])
        if not security.totp_consume(u["id"], sec, b.totp):
            security.throttle_fail(key, limit=5)
            security.throttle_fail(ip_key, limit=20)
            db.ex("INSERT INTO audit(username,action,ip) VALUES (%s,'login.2fa_failed',%s)", (u["username"], cip))
            raise HTTPException(401, "Invalid 6-digit authenticator code")
    security.throttle_ok(key)
    security.throttle_ok(ip_key)
    db.ex("UPDATE users SET last_login=now() WHERE id=%s", (u["id"],))
    response.set_cookie(security.COOKIE, security.make_cookie(u["id"], u["pw_hash"], u.get("session_epoch", 1)), httponly=True, samesite="lax", secure=config.COOKIE_SECURE,
                        max_age=int(settings.get("session_hours")) * 3600)
    db.ex("INSERT INTO audit(username,action,ip) VALUES (%s,'login',%s)", (u["username"], cip))
    return {"ok": True, "must_change": u["must_change"]}


@api.post("/logout")
def logout(request: Request, response: Response):
    c = request.cookies.get(security.COOKIE)
    if c and request.headers.get("x-node") != "1":
        raise HTTPException(403, "Missing request header")
    u = security.user_from_request(request)
    if u and u.get("id"):
        mine.clear_session_ssh(u["id"])
    security.revoke_cookie(c)
    response.delete_cookie(security.COOKIE)
    return {"ok": True}


@api.get("/me")
def me(u=R):
    return {k: u.get(k) for k in ("id", "username", "full_name", "role", "must_change", "via", "menus", "scope", "site", "role_label", "totp_enabled")}


@api.post("/me/2fa/setup")
def me_2fa_setup(u=R):
    if u["via"] != "session":
        raise HTTPException(400, "Session login required")
    if u.get("totp_enabled"):
        raise HTTPException(409, "2FA is already on. Disable it first to change the authenticator app.")
    sec = security.totp_new_secret()
    return {"secret": sec, "uri": security.totp_uri(sec, u["username"], settings.get("app_title") or "NODE")}


class TwoFaEnable(BaseModel):
    secret: str
    code: str


@api.post("/me/2fa/enable")
def me_2fa_enable(b: TwoFaEnable, request: Request, u=R):
    if u["via"] != "session":
        raise HTTPException(400, "Session login required")
    if u.get("totp_enabled"):  # otherwise anyone at an unlocked browser could swap the authenticator for their own
        raise HTTPException(409, "2FA is already on. Disable it first to change the authenticator app.")
    if not security.totp_verify(b.secret, b.code):
        raise HTTPException(400, "Invalid 6-digit code. Check your authenticator app time and try again.")
    db.ex("UPDATE users SET totp_secret_enc=%s WHERE id=%s", (security.enc_text(b.secret.strip().upper()), u["id"]))
    audit(request, "2fa.enable", u["username"])
    return {"ok": True}


class TwoFaDisable(BaseModel):
    password: str


@api.post("/me/2fa/disable")
def me_2fa_disable(b: TwoFaDisable, request: Request, u=R):
    if u["via"] != "session":
        raise HTTPException(400, "Session login required")
    pkey = f"pw:{u['id']}"
    security.throttle_check(pkey)
    row = db.q1("SELECT pw_hash FROM users WHERE id=%s", (u["id"],))
    if not row or not security.check_pw(b.password, row["pw_hash"]):
        security.throttle_fail(pkey, limit=5)
        raise HTTPException(400, "Current password is wrong")
    security.throttle_ok(pkey)
    db.ex("UPDATE users SET totp_secret_enc='' WHERE id=%s", (u["id"],))
    audit(request, "2fa.disable", u["username"])
    return {"ok": True}


@api.post("/me/revoke-sessions")
def me_revoke_sessions(request: Request, response: Response, u=R):
    if u["via"] != "session":
        raise HTTPException(400, "Session login required")
    row = db.q1("UPDATE users SET session_epoch = coalesce(session_epoch,1) + 1 WHERE id=%s RETURNING pw_hash, session_epoch", (u["id"],))
    response.set_cookie(security.COOKIE, security.make_cookie(u["id"], row["pw_hash"], row["session_epoch"]), httponly=True, samesite="lax", secure=config.COOKIE_SECURE,
                        max_age=int(settings.get("session_hours")) * 3600)
    audit(request, "session.revoke_all", u["username"])
    return {"ok": True}


class Pw(BaseModel):
    old: str
    new: str


@api.post("/password")
def change_pw(b: Pw, request: Request, response: Response, u=R):
    if u["via"] != "session":
        raise HTTPException(400, "Tokens have no password")
    pkey = f"pw:{u['id']}"
    security.throttle_check(pkey)
    row = db.q1("SELECT pw_hash, coalesce(session_epoch,1) session_epoch FROM users WHERE id=%s", (u["id"],))
    if not security.check_pw(b.old, row["pw_hash"]):
        security.throttle_fail(pkey, limit=5)
        raise HTTPException(400, "Current password is wrong")
    security.throttle_ok(pkey)
    security.check_pw_strength(b.new)
    if b.new == b.old:
        raise HTTPException(400, "The new password must differ from the current one")
    new_hash = security.hash_pw(b.new)
    db.ex("UPDATE users SET pw_hash=%s, must_change=false WHERE id=%s", (new_hash, u["id"]))
    # every other session of this user dies with the old hash; this one gets a fresh cookie
    response.set_cookie(security.COOKIE, security.make_cookie(u["id"], new_hash, row["session_epoch"]), httponly=True, samesite="lax", secure=config.COOKIE_SECURE,
                        max_age=int(settings.get("session_hours")) * 3600)
    audit(request, "password.change")
    return {"ok": True}


# ---------- overview ----------
def _load(ids) -> dict:
    """Processor, memory and traffic of these devices: the part of the overview that reads the measurements."""
    avg = lambda k: (db.q1("SELECT avg(v) a FROM (SELECT DISTINCT ON (device_id) value v FROM metrics WHERE key=%s AND device_id = ANY(%s) AND ts > now()-interval '15 minutes' ORDER BY device_id, ts DESC) x", (k, ids)) or {}).get("a")
    traffic = db.q("SELECT date_bin('30 minutes', ts, '2000-01-01') t, sum(value) v FROM metrics WHERE key='traffic_bps' AND device_id = ANY(%s) AND ts > now()-interval '24 hours' GROUP BY 1 ORDER BY 1", (ids,))
    top = db.q("""SELECT d.id, d.name, s.v FROM devices d JOIN LATERAL (SELECT max(value) v FROM metrics WHERE device_id=d.id AND key='cpu' AND ts > now()-interval '1 hour') s ON true
                  WHERE d.id = ANY(%s) AND s.v IS NOT NULL ORDER BY s.v DESC LIMIT 5""", (ids,))
    # one pass over the last 15 minutes, not one per device over its whole history
    ports = db.q("""SELECT DISTINCT ON (m.device_id, m.key) d.id device_id, d.name device, regexp_replace(substr(m.key,4), ':(util|err)$', '') iface, m.key LIKE '%%:err' err, m.value v
                    FROM metrics m JOIN devices d ON d.id=m.device_id WHERE m.ts > now()-interval '15 minutes' AND m.device_id = ANY(%s) AND m.key LIKE 'if:%%' AND (m.key LIKE '%%:util' OR m.key LIKE '%%:err')
                    ORDER BY m.device_id, m.key, m.ts DESC""", (ids,))
    ports.sort(key=lambda r: -r["v"])
    top_if = [{k: r[k] for k in ("device_id", "device", "iface", "v")} for r in ports if not r["err"]][:10]
    top_err = [{k: r[k] for k in ("device_id", "device", "iface", "v")} for r in ports if r["err"] and r["v"] > 0][:10]
    return {"cpu_avg": avg("cpu"), "mem_avg": avg("mem"), "traffic": [{"t": r["t"].isoformat(), "v": r["v"]} for r in traffic], "top_cpu": top, "top_if": top_if, "top_err": top_err}


@api.get("/overview")
def overview(site: str = "", u=R):
    site = scoped(u, site)
    w, a = ("WHERE site=%s", (site,)) if site else ("", None)
    devs = db.q(f"SELECT id,name,role,site,status,enabled,category FROM devices {w}", a)
    cats: dict = {}
    for d in devs:
        c = cats.setdefault(d["category"], {"total": 0, "up": 0, "down": 0})
        c["total"] += 1
        c["up"] += d["enabled"] and d["status"] in ("up", "warn")
        c["down"] += d["enabled"] and d["status"] == "down"
    on = duty.current()
    ids = [d["id"] for d in devs]
    cnt = {"up": 0, "down": 0, "degraded": 0, "unknown": 0}
    for d in devs:
        if d["enabled"]:
            cnt[{"warn": "degraded"}.get(d["status"], d["status"]) if {"warn": "degraded"}.get(d["status"], d["status"]) in cnt else "unknown"] += 1
    al = db.q("SELECT severity, count(*) n FROM alerts WHERE state<>'resolved' AND kind<>'siem' AND suppressed_by IS NULL AND (device_id = ANY(%s) OR device_id IS NULL) GROUP BY 1", (ids,))
    hs = insight.health_scores()
    scores = [hs[i] for i in ids if i in hs]
    load = cache.swr(("overview.load", site), 15, lambda: _load(ids))
    seen = [insight.uptime_24h()[i] for i in ids if i in insight.uptime_24h()]
    avail = sum(a * n for a, n in seen) / sum(n for _, n in seen) * 100 if seen else None
    ifs = db.q1("""SELECT count(*) FILTER (WHERE admin_up AND oper_up) up, count(*) FILTER (WHERE admin_up AND NOT oper_up) down, count(*) FILTER (WHERE NOT admin_up) admin_down FROM interfaces WHERE device_id = ANY(%s)""", (ids,))
    last_events = db.q("SELECT e.ts, e.kind, e.detail, d.id device_id, d.name device FROM device_events e JOIN devices d ON d.id=e.device_id WHERE d.id = ANY(%s) ORDER BY e.ts DESC LIMIT 10", (ids,))
    return {"interfaces": ifs, "last_events": last_events, "in_maintenance": sum(1 for i in ids if maint.covers(i)), "devices": len(devs), "status": cnt, "categories": cats, "duty": {"team": on["team"], "shift": on["shift"]}, "alerts": {r["severity"]: r["n"] for r in al}, "health": round(sum(scores) / len(scores)) if scores else None,
            "avail_24h": avail, **load, "sites": [r["site"] for r in db.q("SELECT site FROM (SELECT name AS site FROM sites WHERE name<>'' UNION SELECT site FROM devices WHERE site<>'' UNION SELECT site FROM subnets WHERE site<>'') x ORDER BY 1") if not scoped(u) or r["site"] == scoped(u)],
            "insights": db.q("SELECT i.id,i.kind,i.severity,i.title,i.device_id,i.detail,i.last_seen,d.name device FROM insights i LEFT JOIN devices d ON d.id=i.device_id WHERE i.active AND (i.device_id = ANY(%s) OR (i.device_id IS NULL AND %s)) ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, i.last_seen DESC LIMIT 5", (ids, not site)),
            "recent_alerts": db.q("SELECT a.id,a.code,a.severity,a.title,a.state,a.opened_at,a.analysis,a.suppressed_by,d.name device FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.state<>'resolved' AND a.kind<>'siem' AND a.suppressed_by IS NULL AND a.device_id = ANY(%s) ORDER BY a.opened_at DESC LIMIT 6", (ids,))}


# ---------- devices ----------
class DevIn(BaseModel):
    name: str
    ip: str
    role: str = "other"
    site: str = "Default"
    vendor: str = ""
    model: str = ""
    os_profile: str = "generic"
    snmp_cred: int | None = None
    ssh_cred: int | None = None
    ssh_port: int = 22
    telnet_port: int = 23
    web_url: str = ""
    enabled: bool = True
    notes: str = ""
    category: str = "network"
    check_port: int | None = None
    rdp_port: int = 3389
    mac: str = ""
    vlan: int | None = None


@api.get("/devices")
def devices(u=R):
    own = scoped(u)
    hs = insight.health_scores()
    rows = db.q("""SELECT d.*, (SELECT count(*) FROM alerts a WHERE a.device_id=d.id AND a.state<>'resolved' AND a.suppressed_by IS NULL) alerts,
                   (SELECT value FROM metrics m WHERE m.device_id=d.id AND m.key='cpu' ORDER BY ts DESC LIMIT 1) cpu,
                   (SELECT value FROM metrics m WHERE m.device_id=d.id AND m.key='mem' ORDER BY ts DESC LIMIT 1) mem,
                   (SELECT value FROM metrics m WHERE m.device_id=d.id AND m.key='ping_ms' ORDER BY ts DESC LIMIT 1) ping_ms,
                   coalesce((SELECT region FROM sites s WHERE s.name=d.site),'') region,
                   coalesce((SELECT name FROM credentials c WHERE c.id=d.snmp_cred),'') snmp_cred_name
                   FROM devices d ORDER BY d.site, d.name""")
    rows = [r for r in rows if not own or r["site"] == own]
    for r in rows:
        r["health"] = hs.get(r["id"])
        r["in_maint"] = maint.covers(r["id"])
    return rows


@api.post("/devices")
def add_device(b: DevIn, request: Request, u=Depends(need("admin"))):
    if not netutil.valid_host(b.ip):
        raise HTTPException(400, "Invalid address")
    safe_url(b.web_url)
    if b.category not in CATEGORIES:
        raise HTTPException(400, "Category must be one of " + ", ".join(sorted(CATEGORIES)))
    if not b.web_url and b.category in ("cctv", "iot"):
        b.web_url = f"http://{b.ip}"  # cameras and IoT boards are managed from their own web page
    try:
        r = db.q1("""INSERT INTO devices(name,ip,role,site,vendor,model,os_profile,snmp_cred,ssh_cred,ssh_port,telnet_port,web_url,enabled,notes,category,check_port,rdp_port,mac,vlan)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                  (b.name, b.ip, b.role, b.site, b.vendor, b.model, b.os_profile, b.snmp_cred, b.ssh_cred, b.ssh_port, b.telnet_port, b.web_url, b.enabled, b.notes,
                   b.category, b.check_port or DEFAULT_PORT.get(b.category), b.rdp_port, b.mac, b.vlan))
    except Exception as e:
        raise HTTPException(400, db_error(e))
    audit(request, "device.add", b.name, f"{b.category}/{b.role} {b.ip} site={b.site}")
    return r


@api.get("/devices/{did}")
def device(did: int, u=R):
    d = dev_or_404(did, u)
    d["interfaces"] = db.q("SELECT * FROM interfaces WHERE device_id=%s ORDER BY if_index", (did,))
    d["alerts"] = db.q("SELECT id,code,severity,title,state,opened_at,analysis,suppressed_by FROM alerts WHERE device_id=%s ORDER BY opened_at DESC LIMIT 20", (did,))
    d["events"] = db.q("SELECT ts,kind,detail FROM device_events WHERE device_id=%s ORDER BY ts DESC LIMIT 30", (did,))
    d["insights"] = db.q("SELECT id,severity,title,detail FROM insights WHERE device_id=%s AND active", (did,))
    d["health"] = insight.health_scores().get(did)
    peers = {p["id"]: p for p in db.q("SELECT id,name,ip,role,site,status FROM devices WHERE id=%s OR id IN (SELECT a_dev FROM links WHERE b_dev=%s UNION SELECT b_dev FROM links WHERE a_dev=%s)", (did, did, did))}
    d["links"] = []
    for l in portinfo.fill_links([{**l, "a": l["a_dev"], "b": l["b_dev"]} for l in db.q("SELECT * FROM links WHERE a_dev=%s OR b_dev=%s ORDER BY id", (did, did))], peers):
        me, o = ("a", "b") if l["a"] == did else ("b", "a")
        d["links"].append({"id": l["id"], "proto": l["proto"], "peer_id": l[o], "peer": peers[l[o]]["name"], "local_port": l[me + "_port"], "peer_port": l[o + "_port"], "local_if": l[me + "_if"], "issues": l["issues"]})
    return d


@api.patch("/devices/{did}")
def edit_device(did: int, b: dict, request: Request, u=A):
    old = dev_or_404(did)
    allowed = {"name", "ip", "role", "site", "vendor", "model", "os_profile", "snmp_cred", "ssh_cred", "ssh_port", "telnet_port", "web_url", "enabled", "notes", "category", "check_port", "rdp_port", "mac", "vlan"}
    f = {k: v for k, v in b.items() if k in allowed}
    if not f:
        raise HTTPException(400, "Nothing to change")
    if f.get("category", "network") not in CATEGORIES:
        raise HTTPException(400, "Invalid category")
    safe_url(str(f.get("web_url", "")))
    if "ip" in f and f["ip"] and not netutil.valid_host(str(f["ip"])):
        raise HTTPException(400, "Invalid address")
    try:
        db.ex(f"UPDATE devices SET {','.join(k + '=%s' for k in f)} WHERE id=%s", (*f.values(), did))
    except Exception as e:
        raise HTTPException(400, db_error(e))
    audit(request, "device.edit", old["name"], ipam.diff(old, f))
    return {"ok": True}


@api.post("/devices/{did}/reset-hostkey")
def reset_hostkey(did: int, request: Request, u=A):
    """Forget the pinned SSH host key after a device was replaced or reinstalled; the next connection pins the new one."""
    d = dev_or_404(did)
    db.ex("UPDATE devices SET ssh_host_key='' WHERE id=%s", (did,))
    audit(request, "device.hostkey_reset", d["name"], "had a pinned key" if d.get("ssh_host_key") else "no key was pinned")
    return {"ok": True, "had_key": bool(d.get("ssh_host_key"))}


@api.delete("/devices/{did}")
def del_device(did: int, request: Request, u=A):
    d = dev_or_404(did)
    db.ex("DELETE FROM devices WHERE id=%s", (did,))
    audit(request, "device.delete", d["name"], f"{d['category']}/{d['role']} {d['ip']}")
    return {"ok": True}


@api.get("/devices/{did}/metrics")
def metrics(did: int, key: str = "cpu", hours: int = 24, u=R):
    dev_or_404(did, u)
    hours = max(1, min(hours, 24 * 14))
    bucket = "1 minute" if hours <= 3 else "5 minutes" if hours <= 24 else "30 minutes"
    rows = db.q("SELECT date_bin(%s::interval, ts, '2000-01-01') t, avg(value) v, max(value) mx FROM metrics WHERE device_id=%s AND key=%s AND ts > now()-(%s * interval '1 hour') GROUP BY 1 ORDER BY 1", (bucket, did, key, hours))
    return [{"t": r["t"].isoformat(), "v": r["v"], "max": r["mx"]} for r in rows]


@api.get("/devices/{did}/metric-keys")
def metric_keys(did: int, u=R):
    dev_or_404(did, u)
    return [r["key"] for r in db.q("SELECT DISTINCT key FROM metrics WHERE device_id=%s AND ts > now()-interval '1 day' ORDER BY 1", (did,))]


@api.get("/devices/{did}/sensors")
def device_sensors(did: int, u=R):
    dev_or_404(did, u)
    return db.q("SELECT idx,kind,name,value,unit,status,updated_at FROM device_sensors WHERE device_id=%s ORDER BY kind, name", (did,))


@api.post("/devices/{did}/poll")
def poll(did: int, u=O):
    dev_or_404(did, u)
    return poller.poll_now(did) or {}


def _load_snmp_creds():
    out = []
    for r in db.q("SELECT id, name, data_enc FROM credentials WHERE kind='snmp' ORDER BY id"):
        try:
            c = security.dec(r["data_enc"])
            out.append((r["id"], r["name"], c))
        except Exception:
            continue
    return out


def _probe_device_snmp(d: dict, creds: list):
    """Test SNMP on device `d`. If SNMP answers, bind the working credential and poll via SNMP.
    Otherwise clear `snmp_cred` so the device monitors via ping / port only."""
    ordered = sorted(creds, key=lambda x: 0 if x[0] == d.get("snmp_cred") else 1)
    last_err = ""
    if not ordered:
        last_err = "No SNMP credentials configured"
    for cid, cname, cdata in ordered:
        try:
            res = snmp.get(d["ip"], cdata, ["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0"])
            db.ex("UPDATE devices SET snmp_cred=%s WHERE id=%s", (cid, d["id"]))
            s = poller.poll_now(d["id"]) or {}
            return {
                "device_id": d["id"], "name": d["name"], "ip": d["ip"],
                "mode": "snmp", "snmp_ok": True,
                "snmp_cred": cid, "snmp_cred_name": cname,
                "sys_name": res.get("1.3.6.1.2.1.1.5.0", ""),
                "sys_descr": res.get("1.3.6.1.2.1.1.1.0", ""),
                "reachable": bool(s.get("reachable", True)),
                "ping_ms": s.get("ping_ms"),
            }
        except snmp.SnmpError as e:
            last_err = str(e)
    # A device that answers nothing at all proves nothing about its credential: keep it, so a short outage does not end SNMP monitoring for good.
    alive = netutil.ping(d["ip"], 2, 1)[0]
    kept = d.get("snmp_cred") if not alive else None
    if alive:
        db.ex("UPDATE devices SET snmp_cred=NULL WHERE id=%s", (d["id"],))
    s = poller.poll_now(d["id"]) or {}
    return {
        "device_id": d["id"], "name": d["name"], "ip": d["ip"],
        "mode": "ping_port", "snmp_ok": False,
        "snmp_cred": kept, "snmp_cred_name": "",
        "reachable": bool(s.get("reachable", False)),
        "ping_ms": s.get("ping_ms"),
        "check_port": d.get("check_port"),
        "error": last_err,
    }


@api.post("/devices/{did}/test-snmp")
def device_test_snmp(did: int, request: Request, u=O):
    d = dev_or_404(did, u)
    res = _probe_device_snmp(d, _load_snmp_creds())
    audit(request, "device.snmp_test", d["name"], f"mode={res['mode']} cred={res['snmp_cred_name'] or '-'}")
    return res


class DeviceTestSnmpBulk(BaseModel):
    ids: list[int]


@api.post("/devices/test-snmp")
def devices_test_snmp_bulk(b: DeviceTestSnmpBulk, request: Request, u=O):
    if not b.ids:
        raise HTTPException(400, "No devices selected")
    devs = devs_in_scope(b.ids[:200], u)
    creds = _load_snmp_creds()
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(devs)))) as ex:
        results = list(ex.map(lambda d: _probe_device_snmp(d, creds), devs))
    n_snmp = sum(1 for r in results if r["snmp_ok"])
    n_ping = len(results) - n_snmp
    audit(request, "device.snmp_test.bulk", f"{len(results)} device(s)", f"snmp={n_snmp} ping_port={n_ping}")
    return {"results": results, "snmp": n_snmp, "ping_port": n_ping}


# ---------- topology ----------
class TopoLinkIn(BaseModel):
    a_dev: int
    b_dev: int
    a_port: str = ""
    b_port: str = ""
    link_type: str = "data"
    label: str = ""


class TopoLinkPatch(BaseModel):
    a_dev: int | None = None
    b_dev: int | None = None
    a_port: str | None = None
    b_port: str | None = None
    link_type: str | None = None
    label: str | None = None


@api.get("/topology")
def topo(site: str = "", u=R):
    site = scoped(u, site)
    devs, adj, links = topology.load()
    rts = topology.roots(devs, adj)
    depth, parent = topology.depth_parent(adj, rts) if rts else ({}, {})
    util = {}
    for r in db.q("SELECT DISTINCT ON (device_id, key) device_id, key, value FROM metrics WHERE key LIKE 'if:%%:util' AND ts > now()-interval '10 minutes' ORDER BY device_id, key, ts DESC"):
        util[(r["device_id"], r["key"][3:-5])] = r["value"]
    dev_m = {}
    for r in db.q("SELECT DISTINCT ON (device_id, key) device_id, key, value FROM metrics WHERE key IN ('cpu','mem','ping_ms','loss') AND ts > now()-interval '15 minutes' ORDER BY device_id, key, ts DESC"):
        dev_m.setdefault(r["device_id"], {})[r["key"]] = r["value"]
    if_cnt = {r["device_id"]: (r["up_n"], r["tot_n"]) for r in db.q("SELECT device_id, count(*) FILTER (WHERE oper_up) up_n, count(*) tot_n FROM interfaces GROUP BY 1")}
    hs = insight.health_scores()
    nodes = [{**d, "depth": depth.get(i), "parent": parent.get(i), "health": hs.get(i), "root": i in rts, "degree": len(adj[i]),
              "alerts": 0, "cpu": dev_m.get(i, {}).get("cpu"), "mem": dev_m.get(i, {}).get("mem"),
              "ping_ms": dev_m.get(i, {}).get("ping_ms"), "loss": dev_m.get(i, {}).get("loss"),
              "ports_up": if_cnt.get(i, (0, 0))[0], "ports_total": if_cnt.get(i, (0, 0))[1]}
             for i, d in devs.items() if not site or d["site"] == site]
    for r in db.q("SELECT device_id, count(*) n FROM alerts WHERE state<>'resolved' AND suppressed_by IS NULL GROUP BY 1"):
        for n in nodes:
            if n["id"] == r["device_id"]:
                n["alerts"] = r["n"]
    keep = {n["id"] for n in nodes}
    ls = [{"id": l["id"], "a": l["a_dev"], "b": l["b_dev"], "src": l.get("src_dev"), "a_port": l["a_port"], "b_port": l["b_port"], "proto": l["proto"],
           "label": l.get("label") or "", "link_type": l.get("link_type") or ("sdwan" if l["proto"] == "sdwan" else "data"),
           "util": max(util.get((l["a_dev"], l["a_port"]), 0), util.get((l["b_dev"], l["b_port"]), 0))}
          for l in links if l["a_dev"] in keep and l["b_dev"] in keep]
    ls = portinfo.fill_links(ls, devs)
    for l in ls:
        for e in ("a", "b"):  # traffic of a port that was only found now
            l["util"] = max(l["util"], util.get((l[e], l[e + "_port"]), 0))
        known = [l[e + "_if"]["oper_up"] for e in ("a", "b") if l[e + "_if"] and l[e + "_src"] in ("lldp", "manual", "mac")]  # a port found by its text is not proof of a broken cable
        l["up"] = devs[l["a"]]["status"] != "down" and devs[l["b"]]["status"] != "down" and all(known)
    un = db.q("SELECT * FROM unmanaged_neighbors ORDER BY device_id")
    s_devs = {k: v for k, v in devs.items() if k in keep}
    s_adj = {k: {x for x in v if x in keep} for k, v in adj.items() if k in keep}
    s_rts = [r for r in rts if r in keep]
    site_meta = {r["name"]: {"region": r["region"], "segment": r["segment"], "address": r["address"]}
                 for r in db.q("SELECT name, region, segment, address FROM sites")}
    return {"nodes": nodes, "links": ls, "unmanaged": [u_ for u_ in un if u_["device_id"] in keep],
            "spof": [{"id": s["id"] if isinstance(s, dict) else s, **(s if isinstance(s, dict) else {})} for s in topology.spof(s_devs, s_adj, s_rts)],
            "roots": s_rts, "sites": site_meta}


@api.post("/topology/links")
def topo_link_add(b: TopoLinkIn, request: Request, u=O):
    da, db_ = dev_or_404(b.a_dev, u), dev_or_404(b.b_dev, u)
    try:
        a_dev, b_dev, a_port, b_port, link_type, label = topology.normalize_link(b.a_dev, b.b_dev, b.a_port, b.b_port, b.link_type, b.label)
    except ValueError as e:
        raise HTTPException(400, str(e))
    row = db.ex("""INSERT INTO links(a_dev, a_port, b_dev, b_port, proto, label, link_type, src_dev)
                   VALUES (%s,%s,%s,%s,'manual',%s,%s,%s)
                   ON CONFLICT (a_dev, a_port, b_dev, b_port)
                   DO UPDATE SET label=EXCLUDED.label, link_type=EXCLUDED.link_type, src_dev=EXCLUDED.src_dev, last_seen=now()
                   RETURNING id, a_dev, b_dev, a_port, b_port, proto, label, link_type, src_dev""",
                (a_dev, a_port, b_dev, b_port, label, link_type, b.a_dev))
    audit(request, "topology.link.add", f"{da['name']} → {db_['name']}", f"{link_type} {label}".strip())
    return row


@api.patch("/topology/links/{lid}")
def topo_link_edit(lid: int, b: TopoLinkPatch, request: Request, u=O):
    cur = db.q1("SELECT * FROM links WHERE id=%s", (lid,))
    if not cur:
        raise HTTPException(404, "Link not found")
    dev_or_404(cur["a_dev"], u)
    dev_or_404(cur["b_dev"], u)
    na = b.a_dev if b.a_dev is not None else (cur.get("src_dev") or cur["a_dev"])
    nb = b.b_dev if b.b_dev is not None else (cur["b_dev"] if na == cur["a_dev"] else cur["a_dev"])
    da, db_ = dev_or_404(na, u), dev_or_404(nb, u)
    cur_ap, cur_bp = (cur["a_port"], cur["b_port"]) if na == cur["a_dev"] else (cur["b_port"], cur["a_port"])
    ap = b.a_port if b.a_port is not None else cur_ap
    bp = b.b_port if b.b_port is not None else cur_bp
    lt = b.link_type if b.link_type is not None else (cur.get("link_type") or "data")
    lbl = b.label if b.label is not None else (cur.get("label") or "")
    try:
        a_dev, b_dev, a_port, b_port, link_type, label = topology.normalize_link(na, nb, ap, bp, lt, lbl)
    except ValueError as e:
        raise HTTPException(400, str(e))
    try:
        row = db.ex("""UPDATE links SET a_dev=%s, b_dev=%s, a_port=%s, b_port=%s, label=%s, link_type=%s, src_dev=%s, last_seen=now()
                       WHERE id=%s RETURNING id, a_dev, b_dev, a_port, b_port, proto, label, link_type, src_dev""",
                    (a_dev, b_dev, a_port, b_port, label, link_type, na, lid))
    except Exception:
        raise HTTPException(409, "A link between these devices and ports already exists")
    audit(request, "topology.link.edit", f"{da['name']} → {db_['name']}", f"{link_type} {label}".strip())
    return row


@api.delete("/topology/links/{lid}")
def topo_link_del(lid: int, request: Request, u=O):
    cur = db.q1("SELECT * FROM links WHERE id=%s", (lid,))
    if not cur:
        raise HTTPException(404, "Link not found")
    da, db_ = dev_or_404(cur["a_dev"], u), dev_or_404(cur["b_dev"], u)
    db.ex("DELETE FROM links WHERE id=%s", (lid,))
    audit(request, "topology.link.delete", f"{da['name']} ↔ {db_['name']}")
    return {"ok": True}


class TopoAutoConnectIn(BaseModel):
    site: str = ""
    device_id: int | None = None


@api.post("/topology/auto-connect")
def topo_auto_connect(b: TopoAutoConnectIn, request: Request, u=O):
    if b.device_id is not None:
        d = dev_or_404(b.device_id, u)
        res = discovery.auto_connect_links(device_id=d["id"])
        audit(request, "topology.auto_connect", d["name"], f"links={res['links']} scanned={res['scanned']}")
        return res
    site = scoped(u, b.site)
    res = discovery.auto_connect_links(site=site)
    audit(request, "topology.auto_connect", site or "all", f"links={res['links']} scanned={res['scanned']}")
    return res


@api.post("/topology/discover")
def topo_discover(request: Request, u=O):
    security.require_all_scope(u)
    audit(request, "topology.discover")
    return {"job": discovery.start_links()}


class Scan(BaseModel):
    cidr: str = ""           # one network or range, kept for older callers
    targets: list[str] = []  # networks or ranges ("10.1.2.0/24", "10.1.2.10-50")
    vlan_id: int | None = None  # scan every IPAM subnet that carries this VLAN
    all_subnets: bool = False
    creds: list[int] = []
    record: bool = True


@api.post("/discovery/scan")
def scan(b: Scan, request: Request, u=Depends(need("operator"))):
    own = security.site_of(u)
    if own and (b.cidr or b.targets):
        raise HTTPException(403, "Site-restricted roles may only scan subnets assigned to their site")
    t = list(b.targets) + ([b.cidr] if b.cidr else [])
    if b.vlan_id is not None:
        t += [r["cidr"] for r in db.q("SELECT cidr::text cidr FROM subnets WHERE vlan_id=%s" + (" AND site=%s" if own else ""), (b.vlan_id, own) if own else (b.vlan_id,))]
    if b.all_subnets:
        t += [r["cidr"] for r in db.q("SELECT cidr::text cidr FROM subnets" + (" WHERE site=%s" if own else ""), (own,) if own else None)]
    if not t:
        raise HTTPException(400, "Give a network, a range, a VLAN with subnets, or choose all subnets")
    try:
        seen = set()
        for x in t:
            for h in discovery.expand(x):
                seen.add(h)
                if len(seen) > discovery.MAX_HOSTS:
                    raise ValueError(f"Too many addresses (>{discovery.MAX_HOSTS}, max {discovery.MAX_HOSTS}). Split the scan.")
        n = len(seen)
    except ValueError as e:
        raise HTTPException(400, f"Invalid target: {e}")
    if b.creds and u["role"] != "admin" and not discovery.all_documented(seen):
        raise HTTPException(403, "SNMP credentials may only be sent to networks that are registered in IPAM. Register the subnet first, or scan without a credential.")
    audit(request, "discovery.scan", ", ".join(t)[:200], f"{n} addresses, record={b.record}")
    return {"job": discovery.start_scan(t, b.creds, b.record, u["username"], site=own), "addresses": n}


@api.get("/jobs/{jid}")
def job(jid: str, u=R):
    j = discovery.JOBS.get(jid)
    if not j or (u.get("scope") == "own" and j.get("site") != u.get("site")):
        raise HTTPException(404, "Unknown job")
    return j


# ---------- alerts + insights ----------
@api.get("/alerts")
def alerts(state: str = "active", limit: int = 200, u=R):
    w = {"active": "a.state<>'resolved'", "resolved": "a.state='resolved'", "all": "true"}.get(state, "true")
    own = scoped(u)
    return db.q(f"SELECT a.*, d.name device, d.site FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE {w} AND a.kind<>'siem'{' AND d.site=%s' if own else ''} "
                "ORDER BY (a.state='resolved'), a.opened_at DESC LIMIT %s", ([own] if own else []) + [max(1, min(limit, 500))])


def alert_or_404(aid: int, u) -> dict:
    """The alert, unless it belongs to a device on another site than a site-limited caller's (same 404 as a missing alert)."""
    a = db.q1("SELECT a.id, a.ticket_ref, d.site FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id=%s", (aid,))
    if not a or (u.get("scope") == "own" and a["site"] != u.get("site")):
        raise HTTPException(404, "Alert not found")
    return a


@api.post("/alerts/{aid}/ack")
def ack(aid: int, request: Request, u=O):
    alert_or_404(aid, u)
    db.ex("UPDATE alerts SET state='ack', ack_by=%s WHERE id=%s AND state='open'", (u["username"], aid))
    audit(request, "alert.ack", str(aid))
    return {"ok": True}


@api.post("/alerts/{aid}/ticket")
def ticket(aid: int, b: dict, request: Request, u=O):
    ref = str(b.get("ref", "")).strip()[:60]
    old = alert_or_404(aid, u)
    db.ex("UPDATE alerts SET ticket_ref=%s WHERE id=%s", (ref, aid))
    audit(request, "alert.ticket", str(aid), f"{old['ticket_ref'] or '-'} -> {ref or '-'}")
    return {"ok": True}


@api.post("/alerts/{aid}/create-ticket")
def create_ticket(aid: int, request: Request, u=O):
    alert_or_404(aid, u)
    try:
        ref = ticketing.create(aid, u["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(502, str(e))
    audit(request, "alert.ticket.create", str(aid), ref)
    return {"ok": True, "ticket_ref": ref}


@api.post("/alerts/{aid}/resolve")
def resolve(aid: int, request: Request, u=O):
    alert_or_404(aid, u)
    db.ex("UPDATE alerts SET state='resolved', resolved_at=now() WHERE id=%s", (aid,))
    audit(request, "alert.resolve", str(aid))
    return {"ok": True}


@api.get("/insights")
def insights(u=R):
    own = scoped(u)
    return db.q("SELECT i.*, d.name device FROM insights i LEFT JOIN devices d ON d.id=i.device_id WHERE i.active" + (" AND d.site=%s" if own else "")
                + " ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, i.last_seen DESC", [own] if own else None)


@api.post("/insights/run")
def run_insights(u=O):
    return {"found": insight.run_analysis()}


@api.get("/insights/health")
def health_all(u=R):
    hs = insight.health_scores()
    own = scoped(u)
    if own:
        keep = {r["id"] for r in db.q("SELECT id FROM devices WHERE site=%s", (own,))}
        return {k: v for k, v in hs.items() if k in keep}
    return hs


# ---------- remote tools ----------
class Target(BaseModel):
    host: str = ""
    device_id: int | None = None
    port: int = 0
    oid: str = ""
    mode: str = "get"
    name: str = ""


def target_host(b: Target, u=None):
    if b.device_id:
        return dev_or_404(b.device_id, u)["ip"]
    if u is not None and u.get("scope") == "own":
        raise HTTPException(403, "Site-restricted roles must pick a device from their own site")
    if not netutil.valid_host(b.host):
        raise HTTPException(400, "Invalid host")
    if netutil.is_blocked_host(b.host):
        raise HTTPException(400, "Target host is not allowed (loopback or link-local address)")
    return b.host


@api.post("/remote/ping")
def r_ping(b: Target, request: Request, u=O):
    h = target_host(b, u)
    ok, ms, loss = netutil.ping(h, 4, 1)
    return {"host": h, "reachable": ok, "avg_ms": ms, "loss_pct": loss}


@api.post("/remote/traceroute")
def r_trace(b: Target, u=O):
    h = target_host(b, u)
    return {"output": netutil.run(["traceroute", "-n", "-w", "1", "-m", "20", "--", h], 40)}


@api.post("/remote/tcp")
def r_tcp(b: Target, u=O):
    if not 0 < b.port < 65536:
        raise HTTPException(400, "Invalid port")
    return netutil.tcp_check(target_host(b, u), b.port)


@api.post("/remote/dns")
def r_dns(b: Target, u=O):
    n = b.name or b.host
    if not netutil.valid_host(n):
        raise HTTPException(400, "Invalid name")
    try:
        return {"addresses": sorted({x[4][0] for x in socket.getaddrinfo(n, None)})}
    except socket.gaierror as e:
        return {"addresses": [], "error": str(e)}


@api.post("/remote/snmp")
def r_snmp(b: Target, u=O):
    d = dev_or_404(b.device_id, u) if b.device_id else None
    if not d or not d["snmp_cred"]:
        raise HTTPException(400, "Pick a device that has an SNMP credential")
    if not re.fullmatch(r"\.?[0-9]+(\.[0-9]+)*", b.oid):
        raise HTTPException(400, "OID must be numeric, for example 1.3.6.1.2.1.1.1.0")
    try:
        c = poller.cred(d["snmp_cred"])
        if not c:
            raise HTTPException(400, "SNMP credential not found")
        rows = snmp.walk(d["ip"], c, b.oid) if b.mode == "walk" else snmp.get(d["ip"], c, [b.oid])
    except snmp.SnmpError as e:
        raise HTTPException(502, str(e))
    items = list(rows.items()) if isinstance(rows, dict) else list(rows)
    return {"rows": [list(map(str, r)) for r in items[:500]]}


class SnmpTestIn(BaseModel):
    host: str
    cred_id: int | None = None
    cred: dict | None = None


def test_host(raw: str, u) -> str:
    """Address for a credential test. NODE signs in there with a stored secret, so below admin only registered devices of the caller's site
    qualify: with a free address anyone could point the test at their own machine and read the secret."""
    host = (raw or "").strip()
    if not netutil.valid_host(host):
        raise HTTPException(400, "Invalid address")
    if netutil.is_blocked_host(host):
        raise HTTPException(400, "Target host is not allowed (loopback or link-local address)")
    if security.RANK[u["role"]] < security.RANK["admin"] or u.get("scope") == "own":
        if not any(security.site_ok(u, d["site"]) for d in db.q("SELECT site FROM devices WHERE ip=%s", (host,))):
            raise HTTPException(403, "Only an admin may test an address that is not a registered device")
    return host


@api.post("/snmp/test")
def snmp_test(b: SnmpTestIn, request: Request, u=O):
    host = test_host(b.host, u)
    audit(request, "snmp.test", host, f"credential={b.cred_id or 'typed'}")
    if b.cred_id:
        row = db.q1("SELECT data_enc FROM credentials WHERE id=%s AND kind='snmp'", (b.cred_id,))
        if not row:
            raise HTTPException(404, "SNMP credential not found")
        try:
            c = security.dec(row["data_enc"])
        except Exception:
            raise HTTPException(400, "SNMP credential cannot be decrypted (SECRET_KEY changed?). Re-enter it in Admin > Credentials.")
    elif b.cred:
        c = snmp.normalize_cred(dict(b.cred))
        try:
            snmp.validate_cred(c)
        except ValueError as e:
            raise HTTPException(400, str(e))
    else:
        raise HTTPException(400, "Select or configure an SNMP credential first")
    try:
        res = snmp.get(host, c, ["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0"])
    except snmp.SnmpError as e:
        raise HTTPException(502, str(e))
    return {
        "ok": True,
        "sys_name": res.get("1.3.6.1.2.1.1.5.0", ""),
        "sys_descr": res.get("1.3.6.1.2.1.1.1.0", ""),
        "sys_oid": res.get("1.3.6.1.2.1.1.2.0", ""),
    }


class SshTestIn(BaseModel):
    host: str
    port: int = 22
    cred_id: int | None = None
    device_id: int | None = None


@api.post("/ssh/test")
def ssh_test(b: SshTestIn, request: Request, u=O):
    """Test an SSH credential against a host/port and report auth status, latency, and remote SSH banner."""
    import time as _t
    host = test_host(b.host, u)
    audit(request, "ssh.test", host, f"credential={b.cred_id or '-'}")
    port = int(b.port or 22)
    if not 1 <= port <= 65535:
        raise HTTPException(400, "SSH port must be between 1 and 65535")
    if not b.cred_id:
        raise HTTPException(400, "Select an SSH credential first")
    row = db.q1("SELECT name, data_enc FROM credentials WHERE id=%s AND kind='ssh'", (b.cred_id,))
    if not row:
        raise HTTPException(404, "SSH credential not found")
    try:
        c = security.dec(row["data_enc"])
    except Exception:
        raise HTTPException(400, "SSH credential cannot be decrypted (SECRET_KEY changed?). Re-enter it in Admin > Credentials.")
    # pin the host key on a device only when the test really goes to that device
    did = b.device_id if b.device_id and db.q1("SELECT 1 FROM devices WHERE id=%s AND ip=%s", (b.device_id, host)) else None
    dev = {"id": did, "ip": host, "ssh_port": port, "ssh_cred": b.cred_id}
    t0 = _t.monotonic()
    cli = None
    try:
        cli = ssh.connect(dev, manual=c)
        tr = cli.get_transport()
        banner = (getattr(tr, "remote_version", "") or "").strip()
        latency_ms = round((_t.monotonic() - t0) * 1000)
        return {
            "ok": True,
            "username": c.get("username", ""),
            "cred_name": row["name"],
            "port": port,
            "latency_ms": latency_ms,
            "banner": banner[:120],
        }
    except ssh.RemoteError as e:
        raise HTTPException(502, str(e))
    finally:
        if cli:
            with contextlib.suppress(Exception):
                cli.close()


class Exec(BaseModel):
    device_ids: list[int]
    commands: list[str]


@api.post("/remote/exec")
def r_exec(b: Exec, request: Request, u=O):
    if not b.device_ids or len(b.device_ids) > 30 or not b.commands or len(b.commands) > 10:
        raise HTTPException(400, "Choose 1 to 30 devices and 1 to 10 commands")
    out = []
    for d in devs_in_scope(b.device_ids, u):
        p = configure.profile(d)
        bad = [c for c in b.commands if not ssh.readonly(c, p)]
        if bad:
            out.append({"device": d["name"], "ok": False, "error": "Only read-only commands are allowed here: " + "; ".join(bad)})
            continue
        try:
            out.append({"device": d["name"], "ok": True, "results": [{"cmd": c, "out": o} for c, o in ssh.run_commands(d, b.commands, p)]})
        except Exception as e:
            out.append({"device": d["name"], "ok": False, "error": str(e)})
    audit(request, "remote.exec", ",".join(str(i) for i in b.device_ids), "; ".join(b.commands))
    return out


@api.get("/devices/{did}/rdp")
def rdp(did: int, request: Request, u=O):
    d = dev_or_404(did, u)
    lines = [f"full address:s:{d['ip']}:{d['rdp_port']}", "prompt for credentials:i:1", "screen mode id:i:2", "use multimon:i:0", "desktopwidth:i:1920", "desktopheight:i:1080",
             "session bpp:i:32", "smart sizing:i:1", "dynamic resolution:i:1", "redirectclipboard:i:1", "audiomode:i:0", "compression:i:1", "networkautodetect:i:1",
             "bandwidthautodetect:i:1", "connection type:i:7", "authentication level:i:2", "enablecredsspsupport:i:1", "autoreconnection enabled:i:1"]
    audit(request, "rdp.file", d["name"])
    return Response("\r\n".join(lines) + "\r\n", media_type="application/x-rdp", headers={"Content-Disposition": f'attachment; filename="{netutil.file_safe(d["name"])}.rdp"'})


@api.get("/profiles")
def profiles(u=R):
    return db.q("SELECT * FROM os_profiles ORDER BY name")


# ---------- configure ----------
@api.get("/config/snapshots")
def snaps(device_id: int | None = None, u=R):
    w, a = [], []
    if device_id:
        w.append("s.device_id=%s"), a.append(device_id)
    if u.get("scope") == "own":
        w.append("d.site=%s"), a.append(u.get("site") or "-none-")
    return db.q("SELECT s.id,s.device_id,d.name device,s.taken_at,s.taken_by,s.source,s.sha,s.size,s.is_golden FROM config_snapshots s JOIN devices d ON d.id=s.device_id "
                + ("WHERE " + " AND ".join(w) + " " if w else "") + "ORDER BY s.taken_at DESC LIMIT 300", a or None)


@api.post("/config/snapshots/{sid}/golden")
def snap_golden(sid: int, request: Request, u=O):
    r = db.q1("SELECT s.id, s.device_id, d.name device, d.site FROM config_snapshots s JOIN devices d ON d.id=s.device_id WHERE s.id=%s", (sid,))
    if not r or not security.site_ok(u, r["site"]):
        raise HTTPException(404, "Snapshot not found")
    db.ex("UPDATE config_snapshots SET is_golden=false WHERE device_id=%s AND is_golden", (r["device_id"],))
    db.ex("UPDATE config_snapshots SET is_golden=true WHERE id=%s", (sid,))
    audit(request, "config.golden", r["device"], f"snapshot={sid}")
    try:
        configure.check_drift()
    except Exception:
        pass
    return {"ok": True, "id": sid, "device_id": r["device_id"]}


@api.get("/config/drift")
def config_drift(u=R):
    return configure.drift_report(site=scoped(u))


@api.get("/config/backup-status")
def config_backup_status(u=R):
    return configure.backup_statuses(site=scoped(u))


def config_text(sealed: str, u) -> str:
    """A stored configuration, with passwords, keys and communities masked for read-only roles."""
    try:
        txt = security.dec_text(sealed)
    except Exception:
        raise HTTPException(409, "This snapshot was encrypted with another SECRET_KEY and cannot be read here")
    return txt if security.RANK[u["role"]] >= 2 else configure.redact(txt)


@api.get("/config/snapshots/{sid}")
def snap(sid: int, u=R):
    r = db.q1("SELECT s.*, d.name device, d.site device_site FROM config_snapshots s JOIN devices d ON d.id=s.device_id WHERE s.id=%s", (sid,))
    if not r or not security.site_ok(u, r.pop("device_site")):
        raise HTTPException(404, "Not found")
    r["content"] = config_text(r["content"], u)  # stored encrypted: device configs hold passwords and SNMP communities
    return r


@api.delete("/config/snapshots/{sid}")
def snap_del(sid: int, request: Request, u=O):
    r = db.q1("SELECT s.id, d.name device, d.site FROM config_snapshots s JOIN devices d ON d.id=s.device_id WHERE s.id=%s", (sid,))
    if not r or not security.site_ok(u, r["site"]):
        raise HTTPException(404, "Snapshot not found")
    db.ex("DELETE FROM config_snapshots WHERE id=%s", (sid,))
    audit(request, "config.snapshot.delete", r["device"], f"snapshot={sid}")
    return {"ok": True}


@api.get("/config/search")
def config_search(q: str = "", u=R):
    """Search inside the latest decrypted running-config snapshot of every device in scope."""
    needle = (q or "").strip()
    if len(needle) < 2:
        return []
    nl = needle.lower()
    own = scoped(u)
    w = "WHERE d.site=%s" if own else ""
    rows = db.q(f"""SELECT DISTINCT ON (s.device_id) s.id AS snapshot_id, s.device_id, d.name AS device, d.ip, d.site, s.taken_at, s.content
                    FROM config_snapshots s JOIN devices d ON d.id=s.device_id
                    {w} ORDER BY s.device_id, s.taken_at DESC""", [own] if own else None)
    out = []
    for r in rows:
        try:
            txt = config_text(r["content"], u)
        except Exception:
            continue
        matches = []
        for idx, line in enumerate(txt.splitlines(), 1):
            if nl in line.lower():
                matches.append({"line": idx, "text": line.strip()[:180]})
                if len(matches) >= 6:
                    break
        if matches:
            out.append({
                "snapshot_id": r["snapshot_id"],
                "device_id": r["device_id"],
                "device": r["device"],
                "ip": r["ip"],
                "site": r["site"],
                "taken_at": r["taken_at"],
                "matches": matches,
            })
            if len(out) >= 100:
                break
    return out


@api.get("/config/diff")
def cdiff(a: int, b: int, u=R):
    x, y = snap(a, u), snap(b, u)
    return {"a": {k: x[k] for k in ("id", "device", "taken_at")}, "b": {k: y[k] for k in ("id", "device", "taken_at")}, "lines": configure.diff(x["content"], y["content"])}


class Backup(BaseModel):
    device_ids: list[int] = []


@api.post("/config/backup")
def backup(b: Backup, request: Request, u=O):
    ids = b.device_ids
    if ids:
        ids = [d["id"] for d in devs_in_scope(ids, u)]
    elif u.get("scope") == "own":
        ids = [d["id"] for d in db.q("SELECT id FROM devices WHERE site=%s", (u.get("site") or "-none-",))] or [0]
    audit(request, "config.backup", ",".join(map(str, ids)) or "all")
    return configure.backup_all(u["username"], "manual", ids or None)


class TplIn(BaseModel):
    name: str
    os_profile: str = ""
    body: str
    notes: str = ""


@api.get("/config/templates")
def templates(u=R):
    return db.q("SELECT * FROM config_templates ORDER BY name")


@api.post("/config/templates")
def tpl_save(b: TplIn, request: Request, tid: int | None = None, u=Depends(need("admin"))):
    r = db.q1("""INSERT INTO config_templates(name,os_profile,body,notes) VALUES (%s,%s,%s,%s)
                 ON CONFLICT (name) DO UPDATE SET os_profile=EXCLUDED.os_profile, body=EXCLUDED.body, notes=EXCLUDED.notes, updated_at=now() RETURNING id""",
              (b.name, b.os_profile, b.body, b.notes))
    audit(request, "template.save", b.name)
    return r


@api.delete("/config/templates/{tid}")
def tpl_del(tid: int, request: Request, u=A):
    db.ex("DELETE FROM config_templates WHERE id=%s", (tid,))
    audit(request, "template.delete", str(tid))
    return {"ok": True}


class Push(BaseModel):
    name: str = "Config push"
    body: str
    vars: dict = {}
    device_ids: list[int]
    dry_run: bool = True
    confirm: str = ""


@api.post("/config/push")
def push(b: Push, request: Request, u=O):
    if not b.device_ids or len(b.device_ids) > 50:
        raise HTTPException(400, "Choose 1 to 50 devices")
    devs = devs_in_scope(b.device_ids, u)
    plan = []
    for d in devs:
        try:
            cmds = configure.commands_for(d, b.body, b.vars)
        except ValueError as e:
            raise HTTPException(400, f"{d['name']}: {e}")
        danger = [c for c in cmds if configure.DANGEROUS.search(c)]
        plan.append({"device": d["name"], "commands": cmds, "danger": danger})
    if b.dry_run:
        return {"dry_run": True, "plan": plan}
    if any(p["danger"] for p in plan):
        raise HTTPException(400, "The commands include a destructive keyword (reload, erase, format). Run those from the SSH terminal.")
    if b.confirm.strip() != str(len(devs)):
        raise HTTPException(400, f"Type the number of devices ({len(devs)}) to confirm")
    audit(request, "config.push", ",".join(d["name"] for d in devs), b.body[:1500])
    return {"dry_run": False, "job": configure.start_push(b.name, b.body, b.vars, [d["id"] for d in devs], u["username"]), "plan": plan}


@api.get("/config/jobs")
def jobs(u=R):
    rows = db.q("SELECT id,name,kind,status,started_by,started_at,finished_at,device_ids,commands,results FROM config_jobs ORDER BY id DESC LIMIT 50")
    own = scoped(u)
    keep = {r["id"] for r in db.q("SELECT id FROM devices WHERE site=%s", (own,))} if own else None
    out = []
    for r in rows:
        if keep is not None and (not r["device_ids"] or not all(i in keep for i in r["device_ids"])):
            continue
        res = r.pop("results", None) or []
        ok_n = sum(1 for x in res if x.get("ok"))
        fail_n = sum(1 for x in res if not x.get("ok"))
        fail_devs = [x.get("device") for x in res if not x.get("ok") and x.get("device")]
        out.append({**r, "ok_count": ok_n, "fail_count": fail_n, "failed_devices": fail_devs})
    return out


@api.get("/config/jobs/{jid}")
def job_get(jid: int, u=O):  # push output can hold device configuration text, so it is for operators
    r = db.q1("SELECT * FROM config_jobs WHERE id=%s", (jid,))
    if not r:
        raise HTTPException(404, "Not found")
    own = scoped(u)
    if own:
        keep = {x["id"] for x in db.q("SELECT id FROM devices WHERE site=%s", (own,))}
        if not r["device_ids"] or not all(i in keep for i in r["device_ids"]):
            raise HTTPException(404, "Not found")
    return r


@api.get("/config/compliance")
def compl(u=R):
    return configure.compliance(site=scoped(u))


@api.get("/config/rules")
def rules(u=R):
    return db.q("SELECT * FROM config_rules ORDER BY id")


class RuleIn(BaseModel):
    name: str
    os_profile: str = ""
    pattern: str
    must_match: bool = True
    severity: str = "warning"


@api.post("/config/rules")
def rule_add(b: RuleIn, request: Request, u=A):
    try:
        re.compile(b.pattern)
    except re.error as e:
        raise HTTPException(400, f"Pattern error: {e}")
    audit(request, "rule.add", b.name)
    return db.q1("INSERT INTO config_rules(name,os_profile,pattern,must_match,severity) VALUES (%s,%s,%s,%s,%s) RETURNING id", (b.name, b.os_profile, b.pattern, b.must_match, b.severity))


@api.delete("/config/rules/{rid}")
def rule_del(rid: int, u=A):
    db.ex("DELETE FROM config_rules WHERE id=%s", (rid,))
    return {"ok": True}


# ---------- admin ----------
class UserIn(BaseModel):
    username: str
    full_name: str = ""
    password: str = ""
    role: str = "viewer"
    active: bool = True
    role_key: str = ""
    site: str = ""


@api.get("/admin/users")
def users(u=A):
    return db.q("SELECT u.id,u.username,u.full_name,u.role,u.role_key,u.site,u.active,u.last_login,r.label role_label FROM users u LEFT JOIN roles r ON r.key=u.role_key ORDER BY u.username")


def keep_one_admin(uid: int):
    """Refuse a change that would leave nobody able to manage the system."""
    if not db.q1("SELECT 1 FROM users WHERE role='admin' AND active AND id<>%s LIMIT 1", (uid,)) and db.q1("SELECT 1 FROM users WHERE id=%s AND role='admin' AND active", (uid,)):
        raise HTTPException(400, "This is the last active admin account. Create another admin first.")


@api.post("/admin/users")
def user_save(b: UserIn, request: Request, u=A):
    r = db.q1("SELECT base,scope FROM roles WHERE key=%s", (b.role_key or b.role,))
    if not r:
        raise HTTPException(400, "Unknown role")
    b.role_key, b.role = b.role_key or b.role, r["base"]  # the role decides the permission level
    if r["scope"] == "own" and not b.site:
        raise HTTPException(400, "This role is limited to one site. Fill in the site.")
    if not b.username.strip():
        raise HTTPException(400, "A username is required")
    ex_ = db.q1("SELECT id FROM users WHERE lower(username)=lower(%s)", (b.username,))
    if b.password or not ex_:
        security.check_pw_strength(b.password)
    if ex_:
        if b.role != "admin" or not b.active:
            keep_one_admin(ex_["id"])
        db.ex("UPDATE users SET full_name=%s, role=%s, role_key=%s, site=%s, active=%s WHERE id=%s", (b.full_name, b.role, b.role_key, b.site, b.active, ex_["id"]))
        if b.password:
            db.ex("UPDATE users SET pw_hash=%s, must_change=true WHERE id=%s", (security.hash_pw(b.password), ex_["id"]))
    else:
        db.ex("INSERT INTO users(username,full_name,pw_hash,role,role_key,site,active,must_change) VALUES (%s,%s,%s,%s,%s,%s,%s,true)", (b.username, b.full_name, security.hash_pw(b.password), b.role, b.role_key, b.site, b.active))
    audit(request, "user.save", b.username, f"role={b.role_key} (level {b.role}) site={b.site or '-'} active={b.active}{' password reset' if b.password else ''}")
    return {"ok": True}


@api.delete("/admin/users/{uid}")
def user_del(uid: int, request: Request, u=A):
    if uid == u["id"]:
        raise HTTPException(400, "You cannot delete your own account")
    keep_one_admin(uid)
    r = db.q1("DELETE FROM users WHERE id=%s RETURNING username", (uid,))
    if not r:
        raise HTTPException(404, "User not found")
    mine.clear_session_ssh(uid)
    audit(request, "user.delete", r["username"], f"id={uid}")
    return {"ok": True}


class CredIn(BaseModel):
    name: str
    kind: str
    data: dict


@api.get("/admin/credentials")
def creds(u=A):
    rows = db.q("SELECT c.id,c.name,c.kind,c.created_at,c.data_enc,(SELECT count(*) FROM devices d WHERE c.id IN (d.snmp_cred,d.ssh_cred)) devices FROM credentials c ORDER BY kind,name")
    for r in rows:  # only how safe the login is, never what is in it
        enc = r.pop("data_enc")
        if r["kind"] == "snmp":
            try:
                x = security.dec(enc)
                r["version"], r["level"] = str(x.get("version", "2c")), x.get("level", "authPriv") if str(x.get("version")) == "3" else ""
            except Exception:
                r["version"] = r["level"] = ""
    return rows


@api.post("/admin/credentials")
def cred_save(b: CredIn, request: Request, u=A):
    if b.kind not in ("snmp", "ssh"):
        raise HTTPException(400, "Kind must be snmp or ssh")
    if b.kind == "snmp":
        b.data = snmp.normalize_cred(b.data)
        try:
            snmp.validate_cred(b.data)
        except ValueError as e:
            raise HTTPException(400, str(e))
    r = db.q1("""INSERT INTO credentials(name,kind,data_enc) VALUES (%s,%s,%s)
                 ON CONFLICT (name) DO UPDATE SET data_enc=EXCLUDED.data_enc, kind=EXCLUDED.kind RETURNING id""", (b.name, b.kind, security.enc(b.data)))
    audit(request, "credential.save", b.name)
    cache.clear("locked")
    if b.kind == "snmp":  # devices with this login read their ports in the next round, not in an hour
        portinfo._next.clear()
        ifaces._unreadable.discard(r["id"])
    return r


@api.delete("/admin/credentials/{cid}")
def cred_del(cid: int, request: Request, u=A):
    db.ex("DELETE FROM credentials WHERE id=%s", (cid,))
    audit(request, "credential.delete", str(cid))
    return {"ok": True}


_SECRET_SETTINGS = {"oidc_client_secret", "telegram_bot_token", "ticket_webhook_auth", "heartbeat_auth", "soc_ai_key"}


def _mask_settings(d: dict) -> dict:
    out = dict(d)
    for k in _SECRET_SETTINGS:
        if out.get(k):
            out[k] = "********"
    return out


@api.get("/admin/settings")
def get_settings(u=A):
    return _mask_settings(settings.all_())


@api.put("/admin/settings")
def put_settings(b: dict, request: Request, u=A):
    logged = []
    for k, v in b.items():
        if k not in settings.DEFAULTS:
            raise HTTPException(400, f"Unknown setting {k}")
        if k in _SECRET_SETTINGS:
            sv = str(v or "").strip()
            if sv == "********":
                continue
            settings.put(k, security.enc_text(sv) if sv else "")
            logged.append(f"{k}={'(set)' if sv else '(cleared)'}")
            continue
        d = settings.DEFAULTS[k]
        if isinstance(d, (int, float)) and not isinstance(d, bool):
            try:
                v = type(d)(v)
            except (TypeError, ValueError):
                raise HTTPException(400, f"{k} must be a number")
        settings.put(k, v)
        logged.append(f"{k}={v}")
    audit(request, "settings.save", ",".join(b), "; ".join(logged))
    return _mask_settings(settings.all_())


@api.put("/admin/profiles/{key}")
def profile_save(key: str, b: dict, request: Request, u=A):
    cols = ["name", "backup_cmd", "paging_cmd", "enter_cfg", "exit_cfg", "save_cmd", "readonly_prefixes", "quick_cmds", "cpu_oid", "mem_oid"]
    f = {k: (db.J(v) if k == "quick_cmds" else v) for k, v in b.items() if k in cols}
    db.ex("INSERT INTO os_profiles(key,name) VALUES (%s,%s) ON CONFLICT DO NOTHING", (key, b.get("name", key)))
    if f:
        db.ex(f"UPDATE os_profiles SET {','.join(k + '=%s' for k in f)} WHERE key=%s", (*f.values(), key))
    audit(request, "profile.save", key)
    return {"ok": True}


@api.get("/admin/channels")
def channels(u=A):
    return [{**r, "config": notify.mask(r["config"])} for r in db.q("SELECT * FROM notify_channels ORDER BY id")]


class ChIn(BaseModel):
    name: str
    kind: str
    config: dict
    min_severity: str = "warning"
    level: int = 1
    enabled: bool = True


@api.post("/admin/channels")
def ch_save(b: ChIn, request: Request, u=A):
    if b.kind not in ("webhook", "email"):
        raise HTTPException(400, "Kind must be webhook or email")
    if b.kind == "webhook":
        try:
            netutil.check_url_safe(str(b.config.get("url", "")).strip())
        except ValueError as e:
            raise HTTPException(400, str(e))
    audit(request, "channel.save", b.name)
    return db.q1("INSERT INTO notify_channels(name,kind,config,min_severity,level,enabled) VALUES (%s,%s,%s,%s,%s,%s) RETURNING id", (b.name, b.kind, db.J(notify.seal(b.config)), b.min_severity, 2 if b.level == 2 else 1, b.enabled))


@api.delete("/admin/channels/{cid}")
def ch_del(cid: int, u=A):
    db.ex("DELETE FROM notify_channels WHERE id=%s", (cid,))
    return {"ok": True}


@api.post("/admin/channels/{cid}/test")
def ch_test(cid: int, u=A):
    a = {"id": 0, "severity": "info", "title": "Test message from NODE", "kind": "test", "analysis": {}}
    notify.dispatch(a, "test-device", "test", test_channel=cid)
    return {"ok": True}


class TokIn(BaseModel):
    name: str
    scope: str = "read"


@api.get("/admin/tokens")
def tokens(u=A):
    return db.q("SELECT id,name,prefix,scope,created_by,created_at,last_used FROM api_tokens ORDER BY id")


@api.post("/admin/tokens")
def tok_new(b: TokIn, request: Request, u=A):
    if b.scope not in ("read", "write", "agent"):
        raise HTTPException(400, "Scope must be read, write or agent")
    t = security.new_token()
    db.ex("INSERT INTO api_tokens(name,token_hash,prefix,scope,created_by) VALUES (%s,%s,%s,%s,%s)", (b.name, security.token_hash(t), t[:10], b.scope, u["username"]))
    audit(request, "token.create", b.name, b.scope)
    return {"token": t}


@api.delete("/admin/tokens/{tid}")
def tok_del(tid: int, request: Request, u=A):
    db.ex("DELETE FROM api_tokens WHERE id=%s", (tid,))
    audit(request, "token.delete", str(tid))
    return {"ok": True}


@api.get("/admin/audit")
def audit_log(limit: int = 200, u=A):
    return db.q("SELECT * FROM audit ORDER BY ts DESC LIMIT %s", (min(limit, 1000),))


_STARTED_AT = __import__("time").time()


@api.get("/admin/system")
def admin_system(u=A):
    """Internal NODE health: DB pool, telemetry queues, and table sizes."""
    ps = db.pool.get_stats() if db.pool else {}
    tbls = db.q(
        """SELECT relname AS name, n_live_tup AS rows, n_dead_tup AS dead_rows,
                  pg_size_pretty(pg_total_relation_size(relid)) AS size,
                  GREATEST(last_analyze, last_autoanalyze) AS last_analyzed
           FROM pg_stat_user_tables WHERE relname IN ('devices','interfaces','metrics','alerts','events','soc_events','flows','config_snapshots','audit','clients')
           ORDER BY pg_total_relation_size(relid) DESC"""
    )
    high_vol = [t for t in tbls if t["name"] in ("events", "soc_events", "metrics", "flows")]
    part_needed = [t["name"] for t in high_vol if (t["rows"] or 0) > 5_000_000]
    analyze_needed = [t["name"] for t in tbls if (t["dead_rows"] or 0) > 50_000 or t["last_analyzed"] is None]
    storage_advisor = {
        "status": "partition_recommended" if part_needed else ("optimize" if analyze_needed else "healthy"),
        "partition_threshold": 5_000_000,
        "partition_candidates": part_needed,
        "analyze_candidates": analyze_needed,
        "high_volume": [{"name": t["name"], "rows": t["rows"], "size": t["size"], "dead_rows": t["dead_rows"], "last_analyzed": t["last_analyzed"]} for t in high_vol],
    }
    s = settings.all_()
    now_ts = __import__("time").time()
    jobs = [
        {"key": "analysis", "name": "Insight & Anomaly Analysis", "interval": f"Every {s['analysis_interval_min']}m", "last_ts": poller._last.get("analysis") or None},
        {"key": "log_analyzer", "name": "Advanced Log Pattern Analyzer", "interval": f"Every {s['analysis_interval_min']}m", "last_ts": poller._last.get("analysis") or None},
        {"key": "drift", "name": "Golden Config Drift Check", "interval": f"Every {s['analysis_interval_min']}m", "last_ts": poller._last.get("analysis") or None},
        {"key": "clients", "name": "ARP / Wired Clients Poll", "interval": f"Every {s['client_poll_seconds']}s", "last_ts": poller._last.get("clients") or None},
        {"key": "discovery", "name": "LLDP / CDP Topology Discovery", "interval": f"Every {s['discovery_interval_hours']}h", "last_ts": poller._last.get("discovery") or None},
        {"key": "backup", "name": "Scheduled Config Backups", "interval": f"Every {s['backup_interval_hours']}h", "last_ts": poller._last.get("backup") or None},
        {"key": "retention", "name": "Batched DB Retention & SLA", "interval": "Daily (24h)", "last_ts": poller._last.get("retention") or None},
    ]
    return {
        "version": VERSION,
        "uptime_s": int(now_ts - _STARTED_AT),
        "db_pool": {"size": ps.get("pool_size"), "available": ps.get("pool_available"), "waiting": ps.get("requests_waiting")},
        "siem": {**siem.STAT, "queue_size": siem.Q.qsize(), "queue_max": siem.Q.maxsize},
        "flow": {**flow.STAT, "active_keys": len(flow._agg), "templates": len(flow._tpl)},
        "tables": tbls,
        "storage_advisor": storage_advisor,
        "jobs": jobs,
    }


@api.post("/admin/db/optimize")
def admin_db_optimize(request: Request, u=A):
    targets = ("events", "soc_events", "metrics", "flows", "interfaces", "alerts", "config_snapshots")
    for t in targets:
        db.ex(f"ANALYZE {t}")
    audit(request, "db.optimize", ",".join(targets))
    return {"ok": True, "tables": list(targets)}


@api.post("/admin/jobs/{job}/run")
def admin_job_run(job: str, request: Request, u=A):
    import threading
    runners = {
        "analysis": lambda: insight.run_analysis(),
        "log_analyzer": lambda: analyzer.analyze_logs(),
        "drift": lambda: configure.check_drift(),
        "clients": lambda: clients.poll(),
        "discovery": lambda: discovery.discover_links(),
        "backup": lambda: configure.backup_all(user=u["username"], source="manual"),
    }
    fn = runners.get(job)
    if not fn:
        raise HTTPException(400, f"Unknown job: {job}")
    threading.Thread(target=fn, daemon=True).start()
    audit(request, "job.run", job)
    return {"ok": True, "job": job}


@api.get("/ssh/sessions")
def ssh_sessions_list(device_id: int = 0, q: str = "", limit: int = 100, u=O):
    own = scoped(u)
    w, args = ["true"], []
    if device_id:
        w.append("s.device_id=%s"); args.append(device_id)
    if own:
        w.append("d.site=%s"); args.append(own)
    if q.strip():
        like = f"%{q.strip()}%"
        w.append("(s.username ILIKE %s OR s.ssh_user ILIKE %s OR d.name ILIKE %s OR s.commands::text ILIKE %s)")
        args.extend([like, like, like, like])
    args.append(min(max(1, limit), 300))
    return db.q(f"""SELECT s.id, s.device_id, d.name device, d.ip, d.site, s.username, s.ssh_user, s.proto, s.client_ip,
                           s.started_at, s.ended_at, s.cmd_count, s.config_touched, s.commands
                    FROM ssh_sessions s JOIN devices d ON d.id=s.device_id
                    WHERE {' AND '.join(w)} ORDER BY s.started_at DESC LIMIT %s""", args)


@api.get("/ssh/sessions/{sid}")
def ssh_session_detail(sid: int, u=O):
    s = db.q1("""SELECT s.*, d.name device, d.ip, d.site FROM ssh_sessions s JOIN devices d ON d.id=s.device_id WHERE s.id=%s""", (sid,))
    if not s or (scoped(u) and s["site"] != scoped(u)):
        raise HTTPException(404, "Session not found")
    return {
        **{k: s[k] for k in ("id", "device_id", "device", "ip", "site", "username", "ssh_user", "proto", "client_ip", "started_at", "ended_at", "cmd_count", "config_touched", "commands")},
        "transcript": security.dec_text(s["transcript_enc"]) if s.get("transcript_enc") else "",
    }


# ---------- terminal ----------
@app.websocket("/ws/terminal/{did}")
async def terminal(ws: WebSocket, did: int, proto: str = "ssh"):
    origin, host = ws.headers.get("origin"), ws.headers.get("host")
    if origin and urllib.parse.urlparse(origin).netloc != host:
        return await ws.close(code=4403)

    def may_use(u):
        menus = (u or {}).get("menus") or ["*"]
        return bool(u) and security.RANK[u["role"]] >= 2 and not u.get("must_change") and ("*" in menus or "ssh" in menus)

    u = security.user_from_request(ws)
    if not may_use(u):
        return await ws.close(code=4401)
    d = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
    if not d or not security.site_ok(u, d["site"]):
        return await ws.close(code=4404)

    def still():
        n = security.user_from_request(ws)
        return may_use(n) and security.site_ok(n, d["site"])
    await ws.accept()
    cip = ws.client.host if ws.client else ""
    db.ex("INSERT INTO audit(username,action,target,detail,ip) VALUES (%s,'terminal.open',%s,%s,%s)",
          (u["username"], d["name"], proto, cip))
    try:
        if proto == "telnet":
            await security.run_while(ws, still, ssh.telnet_bridge(ws, d, u["username"], cip))
        else:
            await security.run_while(ws, still, ssh.ssh_bridge(ws, d, u["username"], u["id"] if u.get("via") == "session" else 0, cip, u.get("session_epoch", 1)))
    except Exception as e:
        with contextlib.suppress(Exception):
            await ws.send_text(f"\r\n\x1b[31m{str(e)[:200]}\x1b[0m\r\n")
    finally:
        with contextlib.suppress(Exception):
            await ws.close()


app.websocket("/ws/desktop")(desktop.ws_desktop)
for r_ in (analyzer.router, notifyapi.router, chatops.router, sso.router, ipam.router, duty.router, checks.router, watch.router, foreign.router, monthly.router, trendmicro.router, desktop.router, people.router, feed.router, reports.router, importer.router, app_backup.router, cmdb.router, siem.router, soc.router, logdaily.router, flow.router, monitor.router, maint.router, bulk.router, sites.router, ifaces.router, dashboards.router, clients.router, integrations.router, mine.router, unlock.router, porttrack.router, pathfind.router):
    api.include_router(r_)
app.include_router(api, prefix="/api")
app.include_router(api, prefix="/api/v1", include_in_schema=False)
class RevalidatedStatic(StaticFiles):
    """Browsers keep script and style files for hours when told nothing. `no-cache` makes them ask first (cheap 304), so an update shows at once. An address with a version (see page) never changes."""
    async def get_response(self, path, scope):
        r = await super().get_response(path, scope)
        r.headers["Cache-Control"] = "public, max-age=31536000, immutable" if scope.get("query_string", b"").startswith(b"v=") else "no-cache"
        return r


def page() -> str:
    """index.html with a version behind every script and style, so a browser keeps them until they really change instead of asking for each one on every visit."""
    def mark(m):
        f = STATIC / m[2]
        return f"{m[1]}/static/{m[2]}?v={int(f.stat().st_mtime)}-{f.stat().st_size}{m[3]}" if f.is_file() else m[0]
    return re.sub(r'((?:src|href)=")/static/([^"?]+\.(?:js|css))(")', mark, (STATIC / "index.html").read_text(encoding="utf-8"))


app.mount("/static", RevalidatedStatic(directory=STATIC), name="static")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if path.startswith(("api/", "ws/")):
        raise HTTPException(404)
    f = (STATIC / path).resolve()
    if path and f.is_file() and STATIC in f.parents:
        return FileResponse(f)
    return HTMLResponse(page(), headers={"Cache-Control": "no-cache"})
