"""CMDB: every registered device is a configuration item (CI) with an owner, location, lifecycle, warranty and criticality.
CIs depend on each other (ci_links) and form business services, so a failing device shows who and what it takes down."""
import datetime as dt, threading, time
from concurrent.futures import ThreadPoolExecutor
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import alerting, db, security, snmp
from .ipam import diff
from .security import audit, need

router = APIRouter()
R, O = Depends(need("viewer")), Depends(need("operator"))
LIFECYCLE = ("planned", "active", "maintenance", "retired")
CRIT = ("low", "medium", "high", "critical")
RELS = ("depends_on", "runs_on", "connects_to")  # from_dev is hit when to_dev fails
FIELDS = ("owner", "location", "serial", "asset_tag", "supplier", "purchase_date", "warranty_end", "lifecycle", "criticality", "environment")


def site_of(u) -> str:
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


class CiIn(BaseModel):
    owner: str = ""
    location: str = ""
    serial: str = ""
    asset_tag: str = ""
    supplier: str = ""
    purchase_date: dt.date | None = None
    warranty_end: dt.date | None = None
    lifecycle: str = "active"
    criticality: str = "medium"
    environment: str = "production"


class LinkIn(BaseModel):
    from_dev: int
    to_dev: int
    rel: str = "depends_on"
    note: str = ""


class ServiceIn(BaseModel):
    name: str
    description: str = ""
    owner: str = ""
    criticality: str = "medium"
    device_ids: list[int] = []


def impacted(did: int) -> list[int]:
    """Every CI that directly or indirectly depends on `did`."""
    seen, todo = set(), [did]
    while todo:
        rows = db.q("SELECT from_dev FROM ci_links WHERE to_dev = ANY(%s)", (todo,))
        todo = [r["from_dev"] for r in rows if r["from_dev"] not in seen and r["from_dev"] != did]
        seen.update(todo)
    return sorted(seen)


def upstream(did: int) -> list[int]:
    seen, todo = set(), [did]
    while todo:
        rows = db.q("SELECT to_dev FROM ci_links WHERE from_dev = ANY(%s)", (todo,))
        todo = [r["to_dev"] for r in rows if r["to_dev"] not in seen and r["to_dev"] != did]
        seen.update(todo)
    return sorted(seen)


def in_site(u, *ids):
    """A role limited to one site may only connect devices of that site."""
    s = site_of(u)
    if s and db.q1("SELECT count(*) n FROM devices WHERE id = ANY(%s) AND site=%s", (list(ids), s))["n"] != len(set(ids)):
        raise HTTPException(404, "Unknown device")


@router.get("/cmdb/graph")
def graph(u=R):
    """Devices that take part in a relation or a service, the relations, and the services they belong to."""
    links = db.q("SELECT id, from_dev, to_dev, rel FROM ci_links")
    mem = db.q("SELECT m.service_id, m.device_id, s.name FROM service_members m JOIN services s ON s.id=m.service_id")
    ids = {x for l in links for x in (l["from_dev"], l["to_dev"])} | {m["device_id"] for m in mem}
    s = site_of(u)
    nodes = db.q(f"SELECT id,name,category,status,criticality,site FROM devices WHERE id = ANY(%s) {'AND site=%s' if s else ''} ORDER BY name", (list(ids),) + ((s,) if s else ()))
    if s:
        keep = {n["id"] for n in nodes}
        links = [l for l in links if l["from_dev"] in keep and l["to_dev"] in keep]
        mem = [m for m in mem if m["device_id"] in keep]
    return {"nodes": nodes, "links": links, "services": mem}


@router.get("/cmdb/summary")
def summary(u=R):
    s = site_of(u)
    w, a = ("WHERE site=%s", [s]) if s else ("", [])
    r = db.q1(f"""SELECT count(*) total, count(*) FILTER (WHERE owner='') no_owner, count(*) FILTER (WHERE warranty_end < current_date AND lifecycle<>'retired') warranty_expired,
                  count(*) FILTER (WHERE warranty_end BETWEEN current_date AND current_date + 90 AND lifecycle<>'retired') warranty_90d,
                  count(*) FILTER (WHERE lifecycle='retired' AND enabled) retired_still_polled FROM devices {w}""", a)
    r["by_lifecycle"] = db.q(f"SELECT lifecycle k, count(*) n FROM devices {w} GROUP BY 1 ORDER BY 1", a)
    r["by_criticality"] = db.q(f"SELECT criticality k, count(*) n FROM devices {w} GROUP BY 1 ORDER BY 1", a)
    r["services"] = db.q1("SELECT count(*) n FROM services")["n"]
    r["links"] = db.q1("SELECT count(*) n FROM ci_links")["n"]
    return r


@router.get("/cmdb/cis")
def cis(u=R):
    s = site_of(u)
    return db.q(f"""SELECT d.id,d.name,d.ip,d.category,d.role,d.site,d.status,d.vendor,d.model,d.owner,d.location,d.serial,d.asset_tag,d.supplier,d.purchase_date,d.warranty_end,d.lifecycle,d.criticality,d.environment,d.firmware,d.inventory_at,
                    (d.warranty_end - current_date) warranty_days,
                    (SELECT count(*) FROM ci_links l WHERE l.from_dev=d.id) depends_on, (SELECT count(*) FROM ci_links l WHERE l.to_dev=d.id) dependents,
                    (SELECT count(*) FROM service_members m WHERE m.device_id=d.id) services
                    FROM devices d {"WHERE d.site=%s" if s else ""} ORDER BY d.site, d.name""", [s] if s else None)


@router.get("/cmdb/ci/{did}")
def ci(did: int, u=R):
    d = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
    if not d or (site_of(u) and d["site"] != site_of(u)):
        raise HTTPException(404, "Unknown device")
    d.pop("sim_down", None)
    ids = impacted(did)
    return {"ci": {k: d[k] for k in ("id", "name", "ip", "category", "role", "site", "status", "vendor", "model", *FIELDS)},
            "depends_on": db.q("SELECT l.id,l.rel,l.note,x.id device_id,x.name,x.status,x.category FROM ci_links l JOIN devices x ON x.id=l.to_dev WHERE l.from_dev=%s ORDER BY x.name", (did,)),
            "dependents": db.q("SELECT l.id,l.rel,l.note,x.id device_id,x.name,x.status,x.category FROM ci_links l JOIN devices x ON x.id=l.from_dev WHERE l.to_dev=%s ORDER BY x.name", (did,)),
            "impact": db.q("SELECT id,name,category,status,criticality FROM devices WHERE id = ANY(%s) ORDER BY criticality DESC, name", (ids,)),
            "services": db.q("""SELECT DISTINCT s.id,s.name,s.criticality FROM services s JOIN service_members m ON m.service_id=s.id WHERE m.device_id = ANY(%s) ORDER BY s.name""", ([did] + ids,)),
            "alerts": db.q("SELECT id,code,severity,title,state,opened_at FROM alerts WHERE device_id=%s AND state<>'resolved' ORDER BY opened_at DESC", (did,))}


@router.put("/cmdb/ci/{did}")
def ci_save(did: int, b: CiIn, request: Request, u=O):
    old = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
    if not old or (site_of(u) and old["site"] != site_of(u)):
        raise HTTPException(404, "Unknown device")
    if b.lifecycle not in LIFECYCLE or b.criticality not in CRIT:
        raise HTTPException(400, f"lifecycle is one of {LIFECYCLE}, criticality one of {CRIT}")
    new = b.model_dump()
    db.ex(f"UPDATE devices SET {','.join(k + '=%s' for k in FIELDS)} WHERE id=%s", (*[new[k] for k in FIELDS], did))
    audit(request, "cmdb.ci.edit", old["name"], diff(old, new))
    return {"ok": True}


@router.post("/cmdb/links")
def link_add(b: LinkIn, request: Request, u=O):
    if b.rel not in RELS or b.from_dev == b.to_dev:
        raise HTTPException(400, f"rel is one of {RELS} and a device cannot depend on itself")
    in_site(u, b.from_dev, b.to_dev)
    a, c = db.q1("SELECT name FROM devices WHERE id=%s", (b.from_dev,)), db.q1("SELECT name FROM devices WHERE id=%s", (b.to_dev,))
    if not a or not c:
        raise HTTPException(404, "Unknown device")
    if b.from_dev in impacted(b.from_dev) or b.to_dev in impacted(b.from_dev):
        raise HTTPException(400, "This would make a loop: the target already depends on this device")
    db.ex("INSERT INTO ci_links(from_dev,to_dev,rel,note) VALUES (%s,%s,%s,%s) ON CONFLICT (from_dev,to_dev,rel) DO UPDATE SET note=EXCLUDED.note", (b.from_dev, b.to_dev, b.rel, b.note))
    audit(request, "cmdb.link.add", f"{a['name']} -> {c['name']}", b.rel)
    return {"ok": True}


@router.delete("/cmdb/links/{lid}")
def link_del(lid: int, request: Request, u=O):
    cur = db.q1("SELECT from_dev, to_dev FROM ci_links WHERE id=%s", (lid,))
    if not cur:
        raise HTTPException(404, "Unknown link")
    in_site(u, cur["from_dev"], cur["to_dev"])
    r = db.q1("DELETE FROM ci_links WHERE id=%s RETURNING (SELECT name FROM devices WHERE id=from_dev) a, (SELECT name FROM devices WHERE id=to_dev) b, rel", (lid,))
    if not r:
        raise HTTPException(404, "Unknown link")
    audit(request, "cmdb.link.delete", f"{r['a']} -> {r['b']}", r["rel"])
    return {"ok": True}


@router.get("/cmdb/services")
def services(u=R):
    own = site_of(u)
    out = db.q("SELECT * FROM services s" + (" WHERE EXISTS (SELECT 1 FROM service_members m JOIN devices d ON d.id=m.device_id WHERE m.service_id=s.id AND d.site=%s)" if own else "") + " ORDER BY name", (own,) if own else None)
    down = {r["id"] for r in db.q("SELECT id FROM devices WHERE status='down'")}
    for s in out:
        s["members"] = db.q("SELECT d.id,d.name,d.status,d.category,d.site FROM service_members m JOIN devices d ON d.id=m.device_id WHERE m.service_id=%s ORDER BY d.name", (s["id"],))
        bad = [m for m in s["members"] if m["status"] == "down" or down & set(upstream(m["id"]))]  # a member also fails when something it depends on is down
        s["health"] = "unknown" if not s["members"] else "down" if len(bad) == len(s["members"]) else "degraded" if bad else "up"
        if own:  # health counts every member, but only the caller's own devices are listed
            s["members"] = [m for m in s["members"] if m["site"] == own]
    return out


def _svc_save(sid, b: ServiceIn, request, new):
    if b.criticality not in CRIT or not b.name.strip():
        raise HTTPException(400, "A name is required and criticality is one of " + ", ".join(CRIT))
    try:
        if new:
            sid = db.q1("INSERT INTO services(name,description,owner,criticality) VALUES (%s,%s,%s,%s) RETURNING id", (b.name.strip(), b.description, b.owner, b.criticality))["id"]
        else:
            db.ex("UPDATE services SET name=%s,description=%s,owner=%s,criticality=%s WHERE id=%s", (b.name.strip(), b.description, b.owner, b.criticality, sid))
    except Exception:
        raise HTTPException(409, "A service with this name already exists")
    db.ex("DELETE FROM service_members WHERE service_id=%s", (sid,))
    for d in set(b.device_ids):
        db.ex("INSERT INTO service_members(service_id,device_id) VALUES (%s,%s) ON CONFLICT DO NOTHING", (sid, d))
    audit(request, "cmdb.service." + ("add" if new else "edit"), b.name, f"{len(set(b.device_ids))} member(s), {b.criticality}")
    return {"id": sid}


@router.post("/cmdb/services")
def service_add(b: ServiceIn, request: Request, u=O):
    security.require_all_scope(u)
    return _svc_save(None, b, request, True)


@router.put("/cmdb/services/{sid}")
def service_edit(sid: int, b: ServiceIn, request: Request, u=O):
    security.require_all_scope(u)
    return _svc_save(sid, b, request, False)


@router.delete("/cmdb/services/{sid}")
def service_del(sid: int, request: Request, u=O):
    security.require_all_scope(u)
    r = db.q1("DELETE FROM services WHERE id=%s RETURNING name", (sid,))
    if not r:
        raise HTTPException(404, "Unknown service")
    audit(request, "cmdb.service.delete", r["name"])
    return {"ok": True}


def warranty_check():
    """Daily: a warranty that ends within 60 days (or already ended) on an active device raises an info alert; fixing the date closes it."""
    for d in db.q("SELECT * FROM devices WHERE enabled AND lifecycle<>'retired' AND warranty_end IS NOT NULL AND warranty_end < current_date + 60"):
        left = (d["warranty_end"] - dt.date.today()).days
        alerting.open_alert(d, "warranty", "warning" if left < 0 else "info", f"Warranty of {d['name']} " + (f"ended {-left} day(s) ago" if left < 0 else f"ends in {left} day(s)"), f"asset:{d['id']}:warranty", left)
    for r in db.q("""SELECT a.fingerprint FROM alerts a JOIN devices d ON d.id=a.device_id WHERE a.kind='warranty' AND a.state<>'resolved'
                     AND (d.warranty_end IS NULL OR d.warranty_end >= current_date + 60 OR d.lifecycle='retired')"""):
        alerting.resolve(r["fingerprint"])


# ---------- inventory from SNMP ----------
ENT = {"serial": "1.3.6.1.2.1.47.1.1.1.1.11", "model": "1.3.6.1.2.1.47.1.1.1.1.13", "fw": "1.3.6.1.2.1.47.1.1.1.1.10", "cls": "1.3.6.1.2.1.47.1.1.1.1.5"}  # ENTITY-MIB columns
PAN_SERIAL, PAN_SW, SYS_LOCATION = "1.3.6.1.4.1.25461.2.1.2.1.3.0", "1.3.6.1.4.1.25461.2.1.2.1.1.0", "1.3.6.1.2.1.1.6.0"
PULL = {"state": "idle", "done": 0, "total": 0, "changed": 0, "failed": 0, "started": 0}


def inventory_of(d) -> dict:
    """Serial, model, software version and location read from the device over SNMP (ENTITY-MIB, with the Palo Alto MIB as a fallback)."""
    c = security.dec(db.q1("SELECT data_enc FROM credentials WHERE id=%s", (d["snmp_cred"],))["data_enc"])
    out, cols = {}, {}
    try:
        cols = {k: snmp.table(d["ip"], c, o, 25) for k, o in ENT.items()}
    except snmp.SnmpError:
        pass
    # the chassis (class 3) describes the box; a stack or a device without classes falls back to the first entry that has a serial number
    for i in [i for i, v in cols.get("cls", {}).items() if snmp.to_int(v) == 3] + sorted(cols.get("serial", {})):
        s = (cols["serial"].get(i) or "").strip().strip('"')
        if s:
            out = {"serial": s, "model": (cols["model"].get(i) or "").strip().strip('"'), "firmware": (cols["fw"].get(i) or "").strip().strip('"')}
            break
    try:
        g = snmp.get(d["ip"], c, [SYS_LOCATION, PAN_SERIAL, PAN_SW])
        if not out.get("serial") and g.get(PAN_SERIAL):
            out["serial"] = g[PAN_SERIAL].strip().strip('"')
        if not out.get("firmware") and g.get(PAN_SW):
            out["firmware"] = "PAN-OS " + g[PAN_SW].strip().strip('"')
        out["location"] = (g.get(SYS_LOCATION) or "").strip().strip('"')
    except snmp.SnmpError:
        pass
    return {k: v for k, v in out.items() if v and "No Such" not in v}


def pull_one(d) -> bool:
    inv = inventory_of(d)
    if not inv:
        return False
    # the person's own entries win: serial, model and location are only filled when empty, the software version always follows the device
    db.ex("""UPDATE devices SET serial=CASE WHEN serial='' OR serial IS NULL THEN coalesce(%s,'') ELSE serial END, model=CASE WHEN model='' OR model IS NULL THEN coalesce(%s,'') ELSE model END,
             location=CASE WHEN location='' OR location IS NULL THEN coalesce(%s,'') ELSE location END, firmware=coalesce(%s, firmware), inventory_at=now() WHERE id=%s""",
          (inv.get("serial"), inv.get("model"), inv.get("location"), inv.get("firmware"), d["id"]))
    return True


def pull_all(ids=None, site=""):
    """Runs in the background; PULL carries the progress."""
    q = "SELECT * FROM devices WHERE enabled AND snmp_cred IS NOT NULL" + (" AND id = ANY(%s)" if ids else "") + (" AND site=%s" if site else "")
    a = ([ids] if ids else []) + ([site] if site else [])
    devs = db.q(q, a or None)
    PULL.update(state="running", done=0, total=len(devs), changed=0, failed=0, started=time.time())

    def one(d):
        try:
            ok = pull_one(d)
        except Exception:
            ok = False
        PULL["done"] += 1
        PULL["changed" if ok else "failed"] += 1
    with ThreadPoolExecutor(6) as ex:
        list(ex.map(one, devs))
    PULL["state"] = "done"


def pull_all_daily():
    if PULL["state"] != "running":
        threading.Thread(target=pull_all, daemon=True).start()  # minutes long, so not inside the daily job loop


class PullIn(BaseModel):
    ids: list[int] = []


@router.post("/cmdb/snmp-pull")
def snmp_pull(b: PullIn, request: Request, u=O):
    if PULL["state"] == "running" and time.time() - PULL["started"] < 900:
        raise HTTPException(409, "A pull is already running")
    s = site_of(u)
    ids = b.ids or None
    if ids and s:
        ids = [r["id"] for r in db.q("SELECT id FROM devices WHERE id = ANY(%s) AND site=%s", (ids, s))] or [0]
    threading.Thread(target=pull_all, args=(ids, s), daemon=True).start()
    audit(request, "cmdb.snmp_pull", f"{len(b.ids) or 'all'} device(s)")
    return {"started": True}


@router.get("/cmdb/snmp-pull")
def snmp_pull_status(u=R):
    return PULL
