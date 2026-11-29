"""Sites (branches): a site groups devices, subnets and VLANs, and belongs to a region (wilayah). A site is known when it has a record here
or when anything uses its name, so devices imported before the site list never disappear."""
import json, pathlib, re
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import db
from .ipam import diff
from .security import audit, need

router = APIRouter()
R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))


class SiteIn(BaseModel):
    name: str
    region: str = ""
    segment: str = ""
    address: str = ""
    contact: str = ""
    note: str = ""
    code: str = ""
    lat: float | None = None
    lon: float | None = None
    aliases: list[str] = []


def own(u) -> str:
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


@router.get("/sites")
def lst(u=R):
    s = own(u)
    return db.q(f"""SELECT n.name, s.id, coalesce(s.region,'') region, coalesce(s.segment,'') segment, coalesce(s.address,'') address, coalesce(s.contact,'') contact, coalesce(s.note,'') note, coalesce(s.code,'') code, s.lat, s.lon, coalesce(s.aliases, ARRAY[]::text[]) aliases,
        (SELECT count(*) FROM devices d WHERE d.site=n.name) devices, (SELECT count(*) FROM devices d WHERE d.site=n.name AND d.enabled AND d.status='down') down,
        (SELECT count(*) FROM devices d WHERE d.site=n.name AND d.ip='') assets_only,
        (SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id WHERE d.site=n.name AND a.state<>'resolved' AND a.suppressed_by IS NULL) alerts,
        (SELECT count(*) FROM subnets x WHERE x.site=n.name) subnets, (SELECT count(*) FROM vlans x WHERE x.site=n.name) vlans
        FROM (SELECT name FROM sites UNION SELECT site FROM devices WHERE site<>'' UNION SELECT site FROM subnets WHERE site<>'') n LEFT JOIN sites s ON s.name=n.name
        {"WHERE n.name=%s" if s else ""} ORDER BY coalesce(s.region,''), n.name""", [s] if s else None)


@router.get("/sites/{name}")
def detail(name: str, u=R):
    if own(u) and own(u) != name:
        raise HTTPException(404, "Unknown site")
    return {"devices": db.q("SELECT id,name,ip,category,role,status,enabled,vendor,model,serial FROM devices WHERE site=%s ORDER BY category, role, name", (name,)),
            "subnets": db.q("SELECT id,cidr::text cidr,name,vlan_id,gateway,purpose FROM subnets WHERE site=%s ORDER BY cidr", (name,)),
            "vlans": db.q("SELECT vlan_id,name FROM vlans WHERE site=%s ORDER BY vlan_id", (name,))}


def _check(b: SiteIn):
    if not b.name.strip():
        raise HTTPException(400, "A site needs a name")
    if (b.lat is None) != (b.lon is None) or not (-90 <= (b.lat or 0) <= 90 and -180 <= (b.lon or 0) <= 180):
        raise HTTPException(400, "Latitude (-90 to 90) and longitude (-180 to 180) go together")


def _al(a):
    return sorted({x.strip().lower() for x in a if x.strip()})


def _key(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", re.sub(r"^(branch|kawasan|kantor) ", "", (s or "").strip().lower()))


def adopt_geo():
    """Once: take the location (coordinates), the short codes and the AP-name aliases of each site from the ITOC Dashboard export (data/dashboard_geo.json). Only complete rows count and only empty fields are filled."""
    if db.q1("SELECT 1 FROM settings WHERE key='geo_v23'"):
        return
    src = json.loads((pathlib.Path(__file__).parent / "data" / "dashboard_geo.json").read_text(encoding="utf-8"))
    ours = db.q("SELECT name FROM sites UNION SELECT site FROM devices WHERE site<>'' UNION SELECT site FROM subnets WHERE site<>''")
    for r in ours:
        db.ex("INSERT INTO sites(name) VALUES (%s) ON CONFLICT DO NOTHING", (r["name"],))
    idx = {}
    for d in sorted(src["sites"], key=lambda d: d["lat"] is None):  # a row with coordinates wins when two rows share one key
        for k in [d["name"], *(d["aliases"] or [])]:
            idx.setdefault(_key(k), d)
    codes = {}
    for c in src["codes"]:
        codes.setdefault(_key(c["site"]), []).append(c["code"].lower())
    for s in db.q("SELECT id,name,address,lat,aliases,code FROM sites"):
        d = idx.get(_key(s["name"])) or (idx.get("headoffice") if _key(s["name"]) in ("hopmt", "ho") else None)
        m = re.match(r"^\s*(-?\d+(\.\d+)?)\s*,\s*(-?\d+(\.\d+)?)\s*$", s["address"] or "")  # the address Zabbix gave is a point, and more exact than the port's
        lat, lon = (float(m.group(1)), float(m.group(3))) if m else (d["lat"], d["lon"]) if d else (None, None)
        if not d and lat is None:
            continue
        d = d or {"name": s["name"], "aliases": []}
        al = _al([*(s["aliases"] or []), *(d["aliases"] or []), *codes.get(_key(d["name"]), [])])
        code = s["code"] or next(iter(sorted(codes.get(_key(d["name"]), []), key=lambda c: (len(c) != 3, len(c)))), "").upper()
        db.ex("UPDATE sites SET lat=coalesce(lat,%s), lon=coalesce(lon,%s), aliases=%s, code=%s WHERE id=%s", (lat if s["lat"] is None else None, lon if s["lat"] is None else None, al, code, s["id"]))
    db.ex("INSERT INTO settings(key,value) VALUES ('geo_v23','true')")


@router.post("/sites")
def add(b: SiteIn, request: Request, u=O):
    from . import security
    security.require_all_scope(u)
    _check(b)
    import psycopg
    try:
        r = db.q1("INSERT INTO sites(name,region,segment,address,contact,note,code,lat,lon,aliases) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id", (b.name.strip(), b.region, b.segment, b.address, b.contact, b.note, b.code.strip(), b.lat, b.lon, _al(b.aliases)))
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "A site with this name already exists")
    audit(request, "site.add", b.name, f"region={b.region or '-'} segment={b.segment or '-'}")
    return r


@router.put("/sites/{sid}")
def edit(sid: int, b: SiteIn, request: Request, u=O):
    from . import security
    security.require_all_scope(u)
    _check(b)
    old = db.q1("SELECT * FROM sites WHERE id=%s", (sid,))
    if not old:
        raise HTTPException(404, "Unknown site")
    name = b.name.strip()
    import psycopg
    try:
        with db.tx() as c:
            c.execute("UPDATE sites SET name=%s,region=%s,segment=%s,address=%s,contact=%s,note=%s,code=%s,lat=%s,lon=%s,aliases=%s WHERE id=%s", (name, b.region, b.segment, b.address, b.contact, b.note, b.code.strip(), b.lat, b.lon, _al(b.aliases), sid))
            if name != old["name"]:  # a rename follows everything that uses the old name, including site-scoped users
                for t in ("devices", "subnets", "vlans", "maintenance", "users", "people", "clients", "client_counts", "wifi_aps", "wifi_clients", "wifi_counts"):
                    c.execute(f"UPDATE {t} SET site=%s WHERE site=%s", (name, old["name"]))
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "A site with this name already exists")
    audit(request, "site.edit", old["name"], diff(old, b.model_dump()))
    return {"ok": True}


@router.delete("/sites")
def delete(request: Request, name: str, mode: str = "", to: str = "", u=A):
    """A site is empty, or its devices, subnets and VLANs are moved to another site (mode=move&to=) or deleted with it (mode=purge)."""
    n = db.q1("SELECT (SELECT count(*) FROM devices WHERE site=%s) devices, (SELECT count(*) FROM subnets WHERE site=%s) subnets, (SELECT count(*) FROM vlans WHERE site=%s) vlans", (name, name, name))
    if (n["devices"] or n["subnets"] or n["vlans"]) and mode not in ("move", "purge"):
        raise HTTPException(409, f"Site {name} still has {n['devices']} device(s), {n['subnets']} subnet(s) and {n['vlans']} VLAN(s): choose to move them or delete them too")
    with db.tx() as c:
        if mode == "move":
            if not to.strip() or to == name:
                raise HTTPException(400, "Choose a different site to move them to")
            c.execute("DELETE FROM vlans WHERE site=%s AND vlan_id IN (SELECT vlan_id FROM vlans WHERE site=%s)", (name, to))
            for t in ("devices", "subnets", "vlans", "maintenance", "users", "people", "clients", "client_counts", "wifi_aps", "wifi_clients", "wifi_counts"):
                c.execute(f"UPDATE {t} SET site=%s WHERE site=%s", (to, name))
            c.execute("INSERT INTO sites(name) VALUES (%s) ON CONFLICT DO NOTHING", (to,))
        elif mode == "purge":
            for t in ("devices", "subnets", "vlans", "maintenance", "clients", "wifi_aps", "wifi_clients"):
                c.execute(f"DELETE FROM {t} WHERE site=%s", (name,))
        c.execute("DELETE FROM sites WHERE name=%s", (name,))
    audit(request, "site.delete", name, f"{mode or 'empty'}{' -> ' + to if mode == 'move' else ''}: {n['devices']} device(s), {n['subnets']} subnet(s), {n['vlans']} VLAN(s)")
    return {"ok": True, **n}
