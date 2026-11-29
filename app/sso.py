"""OIDC / OAuth2 Single Sign-On (Microsoft Entra ID, Google Workspace, Keycloak, Authentik, Okta).
Pure Python stdlib (PKCE S256 + state cookie); zero external dependencies.
"""
import base64, hashlib, json, secrets, urllib.parse, urllib.request
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from . import config, db, netutil, security, settings

router = APIRouter()
_STATE_COOKIE = "node_oidc_state"
_DISC_CACHE: dict = {}


def _discover(issuer: str) -> dict:
    iss = issuer.rstrip("/")
    if iss in _DISC_CACHE:
        return _DISC_CACHE[iss]
    url = iss + "/.well-known/openid-configuration"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "NODE-OIDC/1.0"})
    with netutil.safe_urlopen(req, timeout=8) as r:
        doc = json.loads(r.read(131072).decode("utf-8", "ignore"))
    if not doc.get("authorization_endpoint") or not doc.get("token_endpoint"):
        raise ValueError("Invalid OIDC discovery document")
    _DISC_CACHE[iss] = doc
    return doc


def _pkce_pair() -> tuple[str, str]:
    ver = secrets.token_urlsafe(48)
    chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).decode().rstrip("=")
    return ver, chal


def _decode_jwt_payload(tok: str) -> dict:
    parts = (tok or "").split(".")
    if len(parts) < 2:
        return {}
    p = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(p.encode()).decode("utf-8", "ignore"))
    except Exception:
        return {}


@router.get("/auth/oidc/login")
def oidc_login(request: Request):
    s = settings.all_()
    if str(s.get("oidc_enabled", "false")).lower() != "true":
        raise HTTPException(404, "SSO is not enabled")
    issuer = str(s.get("oidc_issuer_url") or "").strip()
    cid = str(s.get("oidc_client_id") or "").strip()
    if not issuer or not cid:
        raise HTTPException(400, "OIDC issuer URL and client ID must be configured in Admin -> Integrations")
    try:
        doc = _discover(issuer)
    except Exception as e:
        raise HTTPException(502, f"OIDC discovery failed: {str(e)[:140]}")

    state = secrets.token_urlsafe(24)
    ver, chal = _pkce_pair()
    base = str(request.base_url).rstrip("/")
    redir = f"{base}/api/auth/oidc/callback"
    q = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": cid,
        "redirect_uri": redir,
        "scope": "openid profile email",
        "state": state,
        "code_challenge": chal,
        "code_challenge_method": "S256",
    })
    resp = RedirectResponse(doc["authorization_endpoint"] + "?" + q, status_code=302)
    packed = security.enc({"state": state, "ver": ver, "redir": redir})
    resp.set_cookie(_STATE_COOKIE, packed, httponly=True, samesite="lax", secure=config.COOKIE_SECURE, max_age=600)
    return resp


@router.get("/auth/oidc/callback")
def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if error:
        raise HTTPException(400, f"SSO error: {error[:120]}")
    raw_st = request.cookies.get(_STATE_COOKIE)
    if not raw_st or not code or not state:
        raise HTTPException(400, "Missing OIDC state or code")
    try:
        st = security.dec(raw_st)
    except Exception:
        raise HTTPException(400, "Invalid OIDC state cookie")
    if st.get("state") != state:
        raise HTTPException(400, "OIDC state mismatch")

    s = settings.all_()
    issuer = str(s.get("oidc_issuer_url") or "").strip()
    cid = str(s.get("oidc_client_id") or "").strip()
    csec = security.dec_text(str(s.get("oidc_client_secret") or "").strip())
    doc = _discover(issuer)

    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": st["redir"],
        "client_id": cid,
        "code_verifier": st["ver"],
    }
    if csec:
        form["client_secret"] = csec
    req = urllib.request.Request(
        doc["token_endpoint"],
        data=urllib.parse.urlencode(form).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with netutil.safe_urlopen(req, timeout=10) as r:
            tok = json.loads(r.read(131072).decode("utf-8", "ignore"))
    except Exception as e:
        raise HTTPException(502, f"OIDC token exchange failed: {str(e)[:140]}")

    claims = _decode_jwt_payload(tok.get("id_token", ""))
    if tok.get("access_token") and doc.get("userinfo_endpoint"):
        try:
            ureq = urllib.request.Request(doc["userinfo_endpoint"], headers={"Authorization": "Bearer " + tok["access_token"], "Accept": "application/json"})
            with netutil.safe_urlopen(ureq, timeout=8) as r:
                claims.update(json.loads(r.read(65536).decode("utf-8", "ignore")))
        except Exception:
            pass

    uname = str(claims.get("preferred_username") or claims.get("email") or claims.get("sub") or "").strip().lower()[:60]
    fname = str(claims.get("name") or uname)[:100]
    if not uname:
        raise HTTPException(400, "OIDC provider did not return a username or email")

    u = db.q1("SELECT * FROM users WHERE lower(username)=lower(%s)", (uname,))
    if not u:
        def_role = s.get("oidc_default_role") if s.get("oidc_default_role") in ("viewer", "operator") else "viewer"
        pw_hash = security.hash_pw(secrets.token_urlsafe(24))
        u = db.q1("""INSERT INTO users(username,full_name,pw_hash,role,role_key,active,must_change)
                     VALUES (%s,%s,%s,%s,%s,true,false) RETURNING *""", (uname, fname, pw_hash, def_role, def_role))
    if not u["active"]:
        raise HTTPException(403, "User account is disabled")

    cip = request.client.host if request.client else ""
    db.ex("UPDATE users SET last_login=now() WHERE id=%s", (u["id"],))
    db.ex("INSERT INTO audit(username,action,detail,ip) VALUES (%s,'login.oidc','SSO',%s)", (u["username"], cip))
    resp = RedirectResponse("/", status_code=302)
    resp.delete_cookie(_STATE_COOKIE)
    resp.set_cookie(
        security.COOKIE,
        security.make_cookie(u["id"], u["pw_hash"], u.get("session_epoch", 1)),
        httponly=True, samesite="lax", secure=config.COOKIE_SECURE,
        max_age=int(settings.get("session_hours")) * 3600,
    )
    return resp
