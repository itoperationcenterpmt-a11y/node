"""OIDC / OAuth2 Single Sign-On (Microsoft Entra ID, Google Workspace, Keycloak, Authentik, Okta).
Pure Python stdlib (PKCE S256 + state cookie); zero external dependencies.
"""
import base64, hashlib, hmac, json, secrets, time, urllib.parse, urllib.request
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


def check_claims(claims: dict, issuer: str, client_id: str, nonce: str, now: float | None = None):
    """The ID token arrives straight from the token endpoint over TLS, which OpenID Connect Core 3.1.3.7 accepts in place of a signature check.
    Everything else the standard asks for is checked here: who issued it, for whom, until when, and for which sign-in."""
    now = time.time() if now is None else now
    if not claims.get("sub"):
        raise ValueError("the ID token has no subject")
    if str(claims.get("iss", "")).rstrip("/") != issuer.rstrip("/"):
        raise ValueError("the ID token comes from another issuer")
    aud = claims.get("aud")
    aud = aud if isinstance(aud, list) else [aud]
    if client_id not in aud or (len(aud) > 1 and claims.get("azp") != client_id):
        raise ValueError("the ID token was issued for another application")
    if float(claims.get("exp") or 0) < now - 60:
        raise ValueError("the ID token has expired")
    if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise ValueError("the ID token belongs to another sign-in")


def find_user(key: str, uname: str, claims: dict):
    """The account bound to this identity. A local account is linked on its first SSO sign-in, but never an admin and never one with local 2FA:
    a user name at the identity provider can be chosen or changed there, and must not be enough to take over such an account."""
    u = db.q1("SELECT * FROM users WHERE oidc_sub=%s", (key,))
    if u:
        return u
    u = db.q1("SELECT * FROM users WHERE lower(username)=lower(%s)", (uname,))
    if not u:
        return None
    if u.get("oidc_sub"):
        raise HTTPException(403, "This username already belongs to another SSO identity. Ask an administrator.")
    if u["role"] == "admin" or u.get("totp_secret_enc") or claims.get("email_verified") is False:
        raise HTTPException(403, "This account must sign in with its NODE password; it cannot be linked to SSO automatically.")
    db.ex("UPDATE users SET oidc_sub=%s WHERE id=%s", (key, u["id"]))
    db.ex("INSERT INTO audit(username,action,detail) VALUES (%s,'sso.link',%s)", (u["username"], "first SSO sign-in linked to this account"))
    return u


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

    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    ver, chal = _pkce_pair()
    base = str(request.base_url).rstrip("/")
    redir = f"{base}/api/auth/oidc/callback"
    q = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": cid,
        "redirect_uri": redir,
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": chal,
        "code_challenge_method": "S256",
    })
    resp = RedirectResponse(doc["authorization_endpoint"] + "?" + q, status_code=302)
    packed = security.enc({"state": state, "ver": ver, "redir": redir, "nonce": nonce})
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
    if not hmac.compare_digest(str(st.get("state", "")), state):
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
    try:
        check_claims(claims, str(doc.get("issuer") or issuer), cid, str(st.get("nonce", "")))
    except (ValueError, TypeError) as e:
        raise HTTPException(401, f"SSO sign-in refused: {e}")
    sub = str(claims["sub"])
    if tok.get("access_token") and doc.get("userinfo_endpoint"):
        try:
            ureq = urllib.request.Request(doc["userinfo_endpoint"], headers={"Authorization": "Bearer " + tok["access_token"], "Accept": "application/json"})
            with netutil.safe_urlopen(ureq, timeout=8) as r:
                info = json.loads(r.read(65536).decode("utf-8", "ignore"))
            if str(info.get("sub", "")) == sub:  # the standard: use this answer only when it is about the same person
                claims.update(info)
        except Exception:
            pass

    uname = str(claims.get("preferred_username") or claims.get("email") or claims.get("sub") or "").strip().lower()[:60]
    fname = str(claims.get("name") or uname)[:100]
    if not uname:
        raise HTTPException(400, "OIDC provider did not return a username or email")

    key = hashlib.sha256(f"{claims['iss']}|{sub}".encode()).hexdigest()
    u = find_user(key, uname, claims)
    if not u:
        def_role = s.get("oidc_default_role") if s.get("oidc_default_role") in ("viewer", "operator") else "viewer"
        pw_hash = security.hash_pw(secrets.token_urlsafe(24))
        u = db.q1("""INSERT INTO users(username,full_name,pw_hash,role,role_key,active,must_change,oidc_sub)
                     VALUES (%s,%s,%s,%s,%s,true,false,%s) RETURNING *""", (uname, fname, pw_hash, def_role, def_role, key))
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
