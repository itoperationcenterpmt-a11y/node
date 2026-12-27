"""Data restored from another NODE server is encrypted with that server's SECRET_KEY and cannot be read here.
This module says what is locked, and re-encrypts it once an administrator types the old key. The old key is used for that one request only: it is not stored,
logged or written to the audit log."""
import base64, hashlib, re, threading
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import cache, config, db, discovery, ifaces, poller, portinfo, security, settings
from .security import audit, need

router = APIRouter()
R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))
TOKEN = re.compile(r"gAAAAA[\w\-]{60,}={0,2}")
# every column that can hold an encrypted value: table, key, column, what it is called on screen
PLACES = [("credentials", "id", "data_enc", "SNMP and SSH logins"), ("integrations", "id", "data_enc", "Data sources"), ("user_creds", "id", "data_enc", "Personal SSH logins"),
          ("users", "id", "totp_secret_enc", "2FA codes"), ("ssh_sessions", "id", "transcript_enc", "SSH recordings"), ("config_snapshots", "id", "content", "Configuration backups"),
          ("settings", "key", "value", "Settings"), ("notify_channels", "id", "config", "Notification channels")]


def fernet_of(key: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest()))


def opens(f: Fernet, token: str) -> bool:
    try:
        f.decrypt(token.encode())
        return True
    except InvalidToken:
        return False


def reencrypt(text: str, old: Fernet, new: Fernet) -> tuple[str, int, int]:
    """(text, opened, still locked): every token the new key cannot read is opened with the old one and written with the new one."""
    done = left = 0

    def swap(m):
        nonlocal done, left
        tok = m.group(0)
        if opens(new, tok):
            return tok
        try:
            plain = old.decrypt(tok.encode())
        except InvalidToken:
            left += 1
            return tok
        done += 1
        return new.encrypt(plain).decode()
    return TOKEN.sub(swap, text), done, left


def _rows(table, key, col, extra=""):
    return db.q(f"SELECT {key} k, {col}::text v{extra} FROM {table} WHERE {col}::text LIKE '%%gAAAAA%%'", ())


def locked() -> dict:
    """What this server cannot read, by kind. Decrypting a few hundred rows takes a moment, so callers go through the cache."""
    f, out = security.fernet(), {}
    for table, key, col, label in PLACES:
        n = sum(any(not opens(f, t) for t in TOKEN.findall(r["v"])) for r in _rows(table, key, col))
        if n:
            out[table] = {"label": label, "count": n}
    names = [r["name"] for r in db.q("SELECT name, kind, data_enc v FROM credentials ORDER BY name") if not opens(f, r["v"])]
    return {"places": out, "credentials": names}


def _status():
    return cache.swr(("locked",), 300, locked)


@router.get("/ports/status")
def ports_status(device: int = 0, u=R):
    """Why VLAN and IP may be missing. Everybody sees the reason; only an administrator sees which login it is."""
    x, own = _status(), ifaces.own(u)
    names, admin = x["credentials"], u["role"] == "admin" and not own
    where, args = "d.enabled AND (%s='' OR d.site=%s)", [own, own]
    if device:
        where, args = where + " AND d.id=%s", args + [device]
    r = db.q1(f"""SELECT count(*) devices, count(*) FILTER (WHERE c.id IS NULL) no_login, count(*) FILTER (WHERE c.name = ANY(%s)) locked,
                  count(*) FILTER (WHERE EXISTS (SELECT 1 FROM interfaces i WHERE i.device_id=d.id AND i.port_at IS NOT NULL)) read
                  FROM devices d LEFT JOIN credentials c ON c.id=d.snmp_cred WHERE {where}""", [names] + args)
    return {**r, "credentials": names if admin else [], "backups_locked": x["places"].get("config_snapshots", {}).get("count", 0), "can_unlock": admin}


@router.get("/admin/locked")
def admin_locked(u=A):
    security.require_all_scope(u)
    return _status()


class KeyIn(BaseModel):
    key: str


@router.post("/admin/unlock")
def unlock(b: KeyIn, request: Request, u=A):
    security.require_all_scope(u)
    key = b.key.strip()
    if not key:
        raise HTTPException(400, "Enter the SECRET_KEY of the server the backup came from")
    if key == config.secret_key():
        raise HTTPException(400, "This is the key of this server. Enter the key of the server the backup came from")
    old, new, opened, left = fernet_of(key), security.fernet(), {}, 0
    with db.tx() as t:
        for table, pk, col, label in PLACES:
            for r in _rows(table, pk, col):
                text, n, miss = reencrypt(r["v"], old, new)
                left += miss
                if n:
                    # the old value is checked again: a row that somebody saved in the meantime stays as saved
                    t.execute(f"UPDATE {table} SET {col}=%s{'::jsonb' if table in ('settings', 'notify_channels') else ''} WHERE {pk}=%s AND {col}::text=%s", (text, r["k"], r["v"]))
                    opened[label] = opened.get(label, 0) + 1
    if not opened:
        audit(request, "data.unlock", "", "key did not match")
        raise HTTPException(400, "This key opens none of the locked data. Check that it is the SECRET_KEY of the server the backup came from")
    audit(request, "data.unlock", "", ", ".join(f"{k}: {v}" for k, v in opened.items()))
    cache.clear()
    settings._at = 0  # read the settings again
    portinfo._next.clear()
    ifaces._unreadable.clear()
    return {"opened": opened, "left": left, "job": start_read()}


# ---------- read the ports of every device now ----------
def _read_all(jid: str, site: str):
    job = discovery.JOBS[jid]
    try:
        devs = db.q("SELECT * FROM devices WHERE enabled AND (%s='' OR site=%s) AND EXISTS (SELECT 1 FROM interfaces i WHERE i.device_id=devices.id) ORDER BY name", (site, site))
        job.update(total=len(devs), ip=0, vlan=0, read=0, failed=[])
        lock = threading.Lock()

        def one(d):
            err = ""
            try:
                c, err = ifaces.live_login(d)
                r = portinfo.refresh(d, c)
            except Exception as e:  # one device must not stop the others
                r, err = None, str(e)[:160]
            ok = r and (r["read"] or r["snmp"] or r["config"])
            with lock:
                job["done"] += 1
                if ok:
                    job["read"] += 1
                    job["ip"] += r["ips"]
                    job["vlan"] += r["vlans"]
                else:
                    job["failed"].append({"id": d["id"], "name": d["name"], "why": err or "No SNMP login and no readable configuration backup"})
        with ifaces.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(one, devs))
        job["state"] = "done"
    except Exception as e:
        job.update(state="error", error=str(e)[:200])


def start_read(site: str = "") -> str:
    run = next((k for k, j in list(discovery.JOBS.items()) if j["kind"] == "ports" and j["state"] == "running" and j["site"] == site), None)
    if run:
        return run
    jid = discovery._job("ports", site)
    threading.Thread(target=_read_all, args=(jid, site), daemon=True).start()
    return jid


@router.post("/ports/read")
def read_all(request: Request, site: str = "", u=O):
    site = ifaces.own(u) or site
    audit(request, "device.ports.read", site or "all devices")
    return {"job": start_read(site)}
