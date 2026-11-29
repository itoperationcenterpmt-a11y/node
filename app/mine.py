"""Things that belong to one signed-in account: its own SSH/RDP logins and its bookmarks.
A saved login is tied to the account, never to a role and never shared: only its owner can use it, list it or delete it, and its password is never sent back."""
import threading, time
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import db, security
from .security import audit, need

router = APIRouter()
R = Depends(need("viewer"))
O = Depends(need("operator"))

# Ephemeral per-session SSH credential vault (encrypted in memory, bound to user_id + session_epoch + device_id).
# Allows Visual Config & Access tools to work without re-entering passwords after SSH authentication,
# while clearing immediately on logout, session revocation, or explicit lock.
_sess_ssh: dict[tuple[int, int, int], tuple[str, float]] = {}
_sess_lock = threading.Lock()


def set_session_ssh(uid: int, epoch: int, device_id: int, cred: dict, ttl_hours: int = 12):
    if not uid or not device_id or not cred or not cred.get("username"):
        return
    enc_s = security.enc({k: cred.get(k, "") for k in ("username", "password", "private_key", "passphrase") if cred.get(k) is not None})
    now = time.time()
    with _sess_lock:
        if len(_sess_ssh) > 1000:
            for k in [k for k, (_, exp) in _sess_ssh.items() if exp <= now]:
                _sess_ssh.pop(k, None)
            while len(_sess_ssh) > 1000:
                _sess_ssh.pop(next(iter(_sess_ssh)))
        _sess_ssh[(int(uid), int(epoch or 1), int(device_id))] = (enc_s, now + ttl_hours * 3600)


def session_ssh_for(uid: int, epoch: int, device_id: int):
    if not uid or not device_id:
        return None
    key = (int(uid), int(epoch or 1), int(device_id))
    with _sess_lock:
        item = _sess_ssh.get(key)
        if not item:
            return None
        enc_s, exp = item
        if exp <= time.time():
            _sess_ssh.pop(key, None)
            return None
    try:
        return security.dec(enc_s)
    except Exception:
        return None


def clear_session_ssh(uid: int, device_id: int | None = None):
    if not uid:
        return
    with _sess_lock:
        for k in list(_sess_ssh):
            if k[0] == int(uid) and (device_id is None or k[2] == int(device_id)):
                _sess_ssh.pop(k, None)


def any_personal_ssh(uid: int, epoch: int, device_id: int):
    """Return the user's permanently saved SSH login or active session SSH credential for this device."""
    return cred_for(uid, device_id, "ssh") or session_ssh_for(uid, epoch, device_id)


def me(u) -> int:
    if u.get("via") != "session" or not u.get("id"):
        raise HTTPException(403, "Only a signed-in account has personal logins and bookmarks")
    return u["id"]


def cred_for(uid: int, device_id: int, kind: str):
    """The login this account saved for the device, otherwise its default for every device, otherwise None."""
    r = db.q1("SELECT data_enc FROM user_creds WHERE user_id=%s AND kind=%s AND (device_id=%s OR device_id IS NULL) ORDER BY device_id NULLS LAST LIMIT 1", (uid, kind, device_id))
    return security.dec(r["data_enc"]) if r else None


def dev_ok(u, device_id):
    d = db.q1("SELECT site FROM devices WHERE id=%s", (device_id,))
    if not d or not security.site_ok(u, d["site"]):
        raise HTTPException(404, "Device not found")


class CredIn(BaseModel):
    kind: str
    device_id: int | None = None  # empty = the default for every device of this kind
    username: str
    password: str


@router.get("/me/credentials")
def cred_list(u=O):
    return db.q("""SELECT c.id, c.kind, c.device_id, d.name device, c.created_at FROM user_creds c LEFT JOIN devices d ON d.id=c.device_id
                   WHERE c.user_id=%s ORDER BY c.kind, d.name NULLS FIRST""", (me(u),))


@router.post("/me/credentials")
def cred_save(b: CredIn, request: Request, u=O):
    uid = me(u)
    if b.kind not in ("ssh", "rdp"):
        raise HTTPException(400, "Kind must be ssh or rdp")
    if not b.username.strip() or len(b.username) > 120 or not b.password or len(b.password) > 256:
        raise HTTPException(400, "A username and a password are required")
    if b.device_id is not None:
        dev_ok(u, b.device_id)
    enc = security.enc({"username": b.username.strip(), "password": b.password})
    db.ex("""INSERT INTO user_creds(user_id,device_id,kind,data_enc) VALUES (%s,%s,%s,%s)
             ON CONFLICT (user_id, kind, coalesce(device_id,0)) DO UPDATE SET data_enc=EXCLUDED.data_enc, created_at=now()""", (uid, b.device_id, b.kind, enc))
    audit(request, "mycred.save", b.kind, f"device={b.device_id or 'all'}")  # never the secret
    return {"ok": True}


@router.delete("/me/credentials/{cid}")
def cred_del(cid: int, request: Request, u=O):
    r = db.q1("DELETE FROM user_creds WHERE id=%s AND user_id=%s RETURNING kind", (cid, me(u)))
    if not r:
        raise HTTPException(404, "Not found")
    audit(request, "mycred.delete", r["kind"], str(cid))
    return {"ok": True}


class MarkIn(BaseModel):
    device_id: int
    kind: str


@router.get("/me/bookmarks")
def mark_list(u=R):
    own = security.site_of(u)
    return db.q(
        "SELECT b.id, b.kind, b.device_id, d.name, d.ip, d.site FROM bookmarks b JOIN devices d ON d.id=b.device_id "
        "WHERE b.user_id=%s" + (" AND d.site=%s" if own else "") + " ORDER BY b.kind, d.name",
        (me(u), own) if own else (me(u),),
    )


@router.post("/me/bookmarks")
def mark_add(b: MarkIn, u=R):
    uid = me(u)
    if b.kind not in ("ssh", "rdp"):
        raise HTTPException(400, "Kind must be ssh or rdp")
    dev_ok(u, b.device_id)
    db.ex("INSERT INTO bookmarks(user_id,device_id,kind) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (uid, b.device_id, b.kind))
    return {"ok": True}


@router.delete("/me/bookmarks/{bid}")
def mark_del(bid: int, u=R):
    db.ex("DELETE FROM bookmarks WHERE id=%s AND user_id=%s", (bid, me(u)))
    return {"ok": True}


@router.delete("/me/session-ssh/{did}")
def session_ssh_clear(did: int, request: Request, u=O):
    clear_session_ssh(me(u), did if did > 0 else None)
    audit(request, "mycred.session_clear", str(did))
    return {"ok": True}
