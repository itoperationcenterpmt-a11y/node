"""Bulk changes for rows ticked in a list. Every change is audited once, with the names it touched."""
import datetime as dt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import db, security
from .security import audit, need

router = APIRouter()


class DevBulk(BaseModel):
    ids: list[int]
    action: str  # enable, disable, site, tag_add, tag_remove, delete, snmp, ssh, profile
    value: str = ""


@router.post("/devices/bulk")
def devices(b: DevBulk, request: Request, u=Depends(need("admin"))):
    if not b.ids or len(b.ids) > 2000:
        raise HTTPException(400, "Select 1 to 2000 devices")
    names = [r["name"] for r in db.q("SELECT name FROM devices WHERE id = ANY(%s) ORDER BY name", (b.ids,))]
    v = b.value.strip()
    if b.action == "snmp" and not db.q1("SELECT 1 FROM credentials WHERE name=%s AND kind='snmp'", (v,)):
        raise HTTPException(400, "No SNMP credential with this name (Admin, Credentials)")
    if b.action == "ssh" and not db.q1("SELECT 1 FROM credentials WHERE name=%s AND kind='ssh'", (v,)):
        raise HTTPException(400, "No SSH credential with this name (Admin, Credentials)")
    if b.action == "profile" and not db.q1("SELECT 1 FROM os_profiles WHERE key=%s", (v,)):
        raise HTTPException(400, "No OS profile with this key (Admin, OS profiles)")
    if b.action in ("site", "tag_add", "tag_remove", "snmp", "ssh", "profile") and not v:
        raise HTTPException(400, "A value is required")
    sql = {"enable": ("UPDATE devices SET enabled=true WHERE id = ANY(%s)", ()), "disable": ("UPDATE devices SET enabled=false WHERE id = ANY(%s)", ()), "site": ("UPDATE devices SET site=%s WHERE id = ANY(%s)", (v,)),
           "tag_add": ("UPDATE devices SET tags = array_append(tags, %s) WHERE id = ANY(%s) AND NOT (%s = ANY(tags))", (v,)), "tag_remove": ("UPDATE devices SET tags = array_remove(tags, %s) WHERE id = ANY(%s)", (v,)),
           "delete": ("DELETE FROM devices WHERE id = ANY(%s)", ()),
           "snmp": ("UPDATE devices SET snmp_cred=(SELECT id FROM credentials WHERE name=%s AND kind='snmp') WHERE id = ANY(%s)", (v,)),
           "ssh": ("UPDATE devices SET ssh_cred=(SELECT id FROM credentials WHERE name=%s AND kind='ssh') WHERE id = ANY(%s)", (v,)), "profile": ("UPDATE devices SET os_profile=%s WHERE id = ANY(%s)", (v,))}.get(b.action)
    if not sql:
        raise HTTPException(400, "Unknown action")
    q, pre = sql
    db.ex(q, (*pre, b.ids, *((v,) if b.action == "tag_add" else ())))
    audit(request, "device.bulk." + b.action, f"{len(names)} device(s)", (v + ": " if v else "") + ", ".join(names)[:1500])
    return {"changed": len(names)}


class AlertBulk(BaseModel):
    ids: list[int]
    action: str  # ack, resolve


@router.post("/alerts/bulk")
def alerts(b: AlertBulk, request: Request, u=Depends(need("operator"))):
    if not b.ids or len(b.ids) > 1000 or b.action not in ("ack", "resolve"):
        raise HTTPException(400, "Select 1 to 1000 alerts and an action of ack or resolve")
    own = u.get("scope") == "own"  # a site-limited operator only touches alerts of devices on their site
    lim, la = (" AND device_id IN (SELECT id FROM devices WHERE site=%s)", (u.get("site") or "-none-",)) if own else ("", ())
    if b.action == "ack":
        n = db.q("UPDATE alerts SET state='ack', ack_by=%s WHERE id = ANY(%s) AND state='open'" + lim + " RETURNING id", (u["username"], b.ids, *la))
    else:
        n = db.q("UPDATE alerts SET state='resolved', resolved_at=now() WHERE id = ANY(%s) AND state<>'resolved'" + lim + " RETURNING id", (b.ids, *la))
    audit(request, "alert.bulk." + b.action, f"{len(n)} alert(s)", ", ".join(str(r["id"]) for r in n)[:1500])
    return {"changed": len(n)}


class CiBulk(BaseModel):
    ids: list[int]
    fields: dict  # only the non-empty keys are applied


@router.post("/cmdb/bulk")
def cmdb(b: CiBulk, request: Request, u=Depends(need("operator"))):
    allowed = {"owner", "location", "supplier", "environment", "lifecycle", "criticality", "warranty_end"}
    f = {k: str(v).strip() for k, v in b.fields.items() if k in allowed and str(v).strip()}
    if not b.ids or len(b.ids) > 2000 or not f:
        raise HTTPException(400, "Select 1 to 2000 devices and fill at least one field")
    if f.get("lifecycle", "active") not in ("planned", "active", "maintenance", "retired") or f.get("criticality", "medium") not in ("low", "medium", "high", "critical"):
        raise HTTPException(400, "Invalid lifecycle or criticality")
    if "warranty_end" in f:
        try:
            dt.date.fromisoformat(f["warranty_end"])
        except ValueError:
            raise HTTPException(400, "warranty_end must be YYYY-MM-DD")
    own = security.site_of(u)
    w = " WHERE id = ANY(%s)" + (" AND site=%s" if own else "")
    args = (*f.values(), b.ids, own) if own else (*f.values(), b.ids)
    rows = db.q(f"UPDATE devices SET {','.join(k + '=%s' for k in f)}{w} RETURNING id", args)
    audit(request, "cmdb.bulk", f"{len(rows)} device(s)", ", ".join(f"{k}={v}" for k, v in f.items()))
    return {"changed": len(rows)}
