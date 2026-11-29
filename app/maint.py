"""Maintenance windows: while a window covers a device (by id or by site), no new alerts open for it. Existing alerts are left alone."""
import datetime as dt, threading, time
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import db, security
from .ipam import diff
from .security import audit, need

router = APIRouter()
R, O = Depends(need("viewer")), Depends(need("operator"))
_c = {"at": 0.0, "ids": set(), "sites": set(), "site_of": {}}
_lock = threading.Lock()


def _load():
    global _c
    c = _c
    if time.time() - c["at"] > 10:
        with _lock:
            if time.time() - _c["at"] > 10:
                rows = db.q("SELECT device_ids, site FROM maintenance WHERE start_at <= now() AND end_at > now()")
                _c = {"at": time.time(), "ids": {i for r in rows for i in r["device_ids"]}, "sites": {r["site"] for r in rows if r["site"]},
                      "site_of": {d["id"]: d["site"] for d in db.q("SELECT id,site FROM devices")}}
            c = _c
    return c


def covers(did: int) -> bool:
    c = _load()
    return did in c["ids"] or c["site_of"].get(did) in c["sites"]


def reset():
    with _lock:
        _c["at"] = 0.0


class MaintIn(BaseModel):
    name: str
    start_at: dt.datetime
    end_at: dt.datetime
    site: str = ""
    device_ids: list[int] = []
    note: str = ""


def check(b: MaintIn, u: dict):
    if not b.name.strip() or b.end_at <= b.start_at:
        raise HTTPException(400, "A name is required and the end must be after the start")
    if not b.site and not b.device_ids:
        raise HTTPException(400, "Choose a site or at least one device, otherwise the window would cover nothing")
    own = security.site_of(u)
    if own:
        if b.site and b.site != own:
            raise HTTPException(403, "Restricted to your assigned site")
        if b.device_ids:
            bad = db.q1("SELECT 1 FROM devices WHERE id = ANY(%s) AND site <> %s LIMIT 1", (b.device_ids, own))
            if bad:
                raise HTTPException(403, "Restricted to your assigned site")
        elif not b.site:
            b.site = own


def _in_scope(row: dict, own: str) -> bool:
    if not own:
        return True
    if row["site"]:
        return row["site"] == own
    if not row["device_ids"]:
        return False
    bad = db.q1("SELECT 1 FROM devices WHERE id = ANY(%s) AND site <> %s LIMIT 1", (row["device_ids"], own))
    return not bad


@router.get("/maintenance")
def lst(u=R):
    rows = db.q("""SELECT m.*, CASE WHEN now() < start_at THEN 'upcoming' WHEN now() >= end_at THEN 'past' ELSE 'active' END state,
                   (SELECT array_agg(name ORDER BY name) FROM devices d WHERE d.id = ANY(m.device_ids)) devices FROM maintenance m ORDER BY (end_at < now()), start_at DESC LIMIT 200""")
    own = security.site_of(u)
    return [r for r in rows if _in_scope(r, own)] if own else rows


@router.post("/maintenance")
def add(b: MaintIn, request: Request, u=O):
    check(b, u)
    r = db.q1("INSERT INTO maintenance(name,start_at,end_at,site,device_ids,note,created_by) VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id", (b.name.strip(), b.start_at, b.end_at, b.site, b.device_ids, b.note, u["username"]))
    reset()
    audit(request, "maintenance.add", b.name, f"{b.start_at:%Y-%m-%d %H:%M} to {b.end_at:%Y-%m-%d %H:%M} site={b.site or '-'} devices={len(b.device_ids)}")
    return r


@router.put("/maintenance/{mid}")
def edit(mid: int, b: MaintIn, request: Request, u=O):
    check(b, u)
    old = db.q1("SELECT * FROM maintenance WHERE id=%s", (mid,))
    if not old or not _in_scope(old, security.site_of(u)):
        raise HTTPException(404, "Unknown window")
    db.ex("UPDATE maintenance SET name=%s,start_at=%s,end_at=%s,site=%s,device_ids=%s,note=%s WHERE id=%s", (b.name.strip(), b.start_at, b.end_at, b.site, b.device_ids, b.note, mid))
    reset()
    audit(request, "maintenance.edit", old["name"], diff(old, b.model_dump()))
    return {"ok": True}


@router.delete("/maintenance/{mid}")
def delete(mid: int, request: Request, u=O):
    old = db.q1("SELECT * FROM maintenance WHERE id=%s", (mid,))
    if not old or not _in_scope(old, security.site_of(u)):
        raise HTTPException(404, "Unknown window")
    r = db.q1("DELETE FROM maintenance WHERE id=%s RETURNING name", (mid,))
    reset()
    audit(request, "maintenance.delete", r["name"])
    return {"ok": True}
