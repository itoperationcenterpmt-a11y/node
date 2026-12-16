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
                c.execute("UPDATE site_links SET a_site=LEAST(%s, b_site), b_site=GREATEST(%s, b_site) WHERE a_site=%s AND b_site<>%s", (name, name, old["name"], name))
                c.execute("UPDATE site_links SET a_site=LEAST(a_site, %s), b_site=GREATEST(a_site, %s) WHERE b_site=%s AND a_site<>%s", (name, name, old["name"], name))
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
        c.execute("DELETE FROM site_links WHERE a_site=%s OR b_site=%s", (name, name))
        c.execute("DELETE FROM sites WHERE name=%s", (name,))
    audit(request, "site.delete", name, f"{mode or 'empty'}{' -> ' + to if mode == 'move' else ''}: {n['devices']} device(s), {n['subnets']} subnet(s), {n['vlans']} VLAN(s)")
    return {"ok": True, **n}


# ---------- Indonesia branch map & site-to-site links ----------
MAP_LINK_TYPES = ("data", "mgmt", "uplink", "sdwan", "backup")


class MapSiteUpsert(BaseModel):
    name: str
    region: str = ""
    segment: str = ""
    address: str = ""
    code: str = ""
    note: str = ""
    lat: float
    lon: float


class SiteLinkIn(BaseModel):
    a_site: str
    b_site: str
    link_type: str = "sdwan"
    label: str = ""
    bandwidth: str = ""
    note: str = ""


class SiteLinkPatch(BaseModel):
    a_site: str | None = None
    b_site: str | None = None
    link_type: str | None = None
    label: str | None = None
    bandwidth: str | None = None
    note: str | None = None


def normalize_site_link(a_site: str, b_site: str, link_type: str = "sdwan", label: str = "", bandwidth: str = "", note: str = ""):
    """Validate and canonicalize a branch-to-branch link so a_site < b_site."""
    a, b = (a_site or "").strip(), (b_site or "").strip()
    if not a or not b:
        raise ValueError("Both source and target sites are required")
    if a == b:
        raise ValueError("Cannot link a site to itself")
    if a > b:
        a, b = b, a
    lt = (link_type or "sdwan").strip().lower()
    if lt not in MAP_LINK_TYPES:
        lt = "sdwan"
    return a, b, lt, (label or "").strip()[:40], (bandwidth or "").strip()[:40], (note or "").strip()[:200]


@router.get("/map/overview")
def map_overview(u=R):
    s_own = own(u)
    site_rows = db.q(f"""SELECT n.name, s.id, coalesce(s.region,'') region, coalesce(s.segment,'') segment,
        coalesce(s.address,'') address, coalesce(s.contact,'') contact, coalesce(s.note,'') note,
        coalesce(s.code,'') code, s.lat, s.lon,
        (SELECT count(*) FROM devices d WHERE d.site=n.name AND d.enabled) devices,
        (SELECT count(*) FROM devices d WHERE d.site=n.name AND d.enabled AND d.status='up') up,
        (SELECT count(*) FROM devices d WHERE d.site=n.name AND d.enabled AND d.status='degraded') degraded,
        (SELECT count(*) FROM devices d WHERE d.site=n.name AND d.enabled AND d.status='down') down,
        (SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id WHERE d.site=n.name AND a.state<>'resolved' AND a.suppressed_by IS NULL) alerts
        FROM (SELECT name FROM sites UNION SELECT site FROM devices WHERE site<>'') n
        LEFT JOIN sites s ON s.name=n.name
        {"WHERE n.name=%s" if s_own else ""} ORDER BY coalesce(s.region,''), n.name""", [s_own] if s_own else None)

    down_by_site, warn_by_site = {}, {}
    for d in db.q("SELECT id, name, ip, role, site, status FROM devices WHERE enabled AND status IN ('down','degraded','warn') ORDER BY name"):
        target = down_by_site if d["status"] == "down" else warn_by_site
        target.setdefault(d["site"], []).append({"id": d["id"], "name": d["name"], "ip": d["ip"], "role": d["role"], "status": d["status"]})

    sites_out = []
    by_name = {}
    for r in site_rows:
        st = "down" if r["down"] > 0 else "degraded" if (r["degraded"] > 0 or r["alerts"] > 0) else "up" if r["up"] > 0 else "empty"
        item = {**r, "status": st, "down_devices": down_by_site.get(r["name"], []), "warn_devices": warn_by_site.get(r["name"], [])}
        sites_out.append(item)
        by_name[r["name"]] = item

    # Manual branch links
    manual_rows = db.q("SELECT id, a_site, b_site, link_type, label, bandwidth, note FROM site_links ORDER BY id")
    links_out = []
    seen_pairs = set()
    for l in manual_rows:
        if l["a_site"] not in by_name or l["b_site"] not in by_name:
            continue
        sa, sb = by_name[l["a_site"]], by_name[l["b_site"]]
        is_down = sa["down"] > 0 or sb["down"] > 0
        seen_pairs.add((l["a_site"], l["b_site"]))
        links_out.append({
            "id": l["id"], "a": l["a_site"], "b": l["b_site"],
            "link_type": l["link_type"] or "sdwan", "label": l["label"] or "",
            "bandwidth": l["bandwidth"] or "", "note": l["note"] or "",
            "source": "manual", "up": not is_down, "down": is_down,
        })

    # Auto-derived inter-site links from device topology links
    auto_rows = db.q("""SELECT LEAST(da.site, db_.site) a_site, GREATEST(da.site, db_.site) b_site,
                               max(coalesce(l.link_type,'')) link_type, max(coalesce(l.label,'')) label,
                               max(l.proto) proto, count(*) cnt
                        FROM links l JOIN devices da ON da.id=l.a_dev JOIN devices db_ ON db_.id=l.b_dev
                        WHERE da.site<>'' AND db_.site<>'' AND da.site<>db_.site
                        GROUP BY 1, 2""")
    for r in auto_rows:
        pair = (r["a_site"], r["b_site"])
        if pair in seen_pairs or r["a_site"] not in by_name or r["b_site"] not in by_name:
            continue
        sa, sb = by_name[r["a_site"]], by_name[r["b_site"]]
        is_down = sa["down"] > 0 or sb["down"] > 0
        lt = r["link_type"] or ("sdwan" if r["proto"] == "sdwan" else "uplink")
        links_out.append({
            "id": None, "a": r["a_site"], "b": r["b_site"],
            "link_type": lt, "label": r["label"] or (r["proto"].upper() if r["proto"] else "WAN"),
            "bandwidth": "", "note": f"{r['cnt']} device link(s)",
            "source": "auto", "up": not is_down, "down": is_down,
        })

    return {"sites": sites_out, "links": links_out}


@router.post("/map/sites")
def map_site_upsert(b: MapSiteUpsert, request: Request, u=O):
    from . import security
    security.require_all_scope(u)
    name = b.name.strip()
    if not name:
        raise HTTPException(400, "A site needs a name")
    if not (-12.5 <= b.lat <= 8.0 and 94.0 <= b.lon <= 142.5):
        raise HTTPException(400, "Coordinates must be within Indonesia (lat -12.5..8.0, lon 94.0..142.5)")
    row = db.q1("""INSERT INTO sites(name, region, segment, address, code, note, lat, lon)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (name) DO UPDATE SET
                     region=CASE WHEN EXCLUDED.region<>'' THEN EXCLUDED.region ELSE sites.region END,
                     segment=CASE WHEN EXCLUDED.segment<>'' THEN EXCLUDED.segment ELSE sites.segment END,
                     address=CASE WHEN EXCLUDED.address<>'' THEN EXCLUDED.address ELSE sites.address END,
                     code=CASE WHEN EXCLUDED.code<>'' THEN EXCLUDED.code ELSE sites.code END,
                     note=CASE WHEN EXCLUDED.note<>'' THEN EXCLUDED.note ELSE sites.note END,
                     lat=EXCLUDED.lat, lon=EXCLUDED.lon
                   RETURNING id, name, lat, lon""",
                (name, b.region.strip(), b.segment.strip(), b.address.strip(), b.code.strip().upper(), b.note.strip(), b.lat, b.lon))
    audit(request, "map.site.save", name, f"lat={b.lat:.4f} lon={b.lon:.4f}")
    return row


@router.post("/map/links")
def map_link_add(b: SiteLinkIn, request: Request, u=O):
    from . import security
    security.require_all_scope(u)
    try:
        a, bb, lt, lbl, bw, note = normalize_site_link(b.a_site, b.b_site, b.link_type, b.label, b.bandwidth, b.note)
    except ValueError as e:
        raise HTTPException(400, str(e))
    row = db.ex("""INSERT INTO site_links(a_site, b_site, link_type, label, bandwidth, note)
                   VALUES (%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (a_site, b_site, link_type, label)
                   DO UPDATE SET bandwidth=EXCLUDED.bandwidth, note=EXCLUDED.note
                   RETURNING id, a_site, b_site, link_type, label, bandwidth, note""",
                (a, bb, lt, lbl, bw, note))
    audit(request, "map.link.add", f"{a} ↔ {bb}", f"{lt} {lbl}".strip())
    return row


@router.patch("/map/links/{lid}")
def map_link_edit(lid: int, b: SiteLinkPatch, request: Request, u=O):
    from . import security
    security.require_all_scope(u)
    cur = db.q1("SELECT * FROM site_links WHERE id=%s", (lid,))
    if not cur:
        raise HTTPException(404, "Site link not found")
    try:
        a, bb, lt, lbl, bw, note = normalize_site_link(
            b.a_site if b.a_site is not None else cur["a_site"],
            b.b_site if b.b_site is not None else cur["b_site"],
            b.link_type if b.link_type is not None else cur["link_type"],
            b.label if b.label is not None else cur["label"],
            b.bandwidth if b.bandwidth is not None else cur["bandwidth"],
            b.note if b.note is not None else cur["note"],
        )
    except ValueError as e:
        raise HTTPException(400, str(e))
    try:
        row = db.ex("""UPDATE site_links SET a_site=%s, b_site=%s, link_type=%s, label=%s, bandwidth=%s, note=%s
                       WHERE id=%s RETURNING id, a_site, b_site, link_type, label, bandwidth, note""",
                    (a, bb, lt, lbl, bw, note, lid))
    except Exception:
        raise HTTPException(409, "A branch link with this type and label already exists")
    audit(request, "map.link.edit", f"{a} ↔ {bb}", f"{lt} {lbl}".strip())
    return row


@router.delete("/map/links/{lid}")
def map_link_del(lid: int, request: Request, u=O):
    from . import security
    security.require_all_scope(u)
    cur = db.q1("SELECT * FROM site_links WHERE id=%s", (lid,))
    if not cur:
        raise HTTPException(404, "Site link not found")
    db.ex("DELETE FROM site_links WHERE id=%s", (lid,))
    audit(request, "map.link.delete", f"{cur['a_site']} ↔ {cur['b_site']}")
    return {"ok": True}
