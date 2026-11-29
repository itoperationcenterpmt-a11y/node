"""IP address management: VLANs, subnets and IP records. Devices count as used addresses automatically, so nothing is typed twice."""
import ipaddress
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import db
from .security import audit, need

router = APIRouter()
O, A = Depends(need("operator")), Depends(need("admin"))
R = Depends(need("viewer"))
MAP_MAX = 4096  # shortcut: no address map for networks bigger than /20, use the list view


def mine(u) -> str:
    """The one site a role with scope 'own' may see ('-none-' when its account has no site), or '' for everybody else."""
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


def ip_in_site(ip: str, site: str) -> bool:
    return bool(db.q1("SELECT 1 FROM subnets WHERE site=%s AND %s::inet <<= cidr", (site, ip)) or db.q1("SELECT 1 FROM devices WHERE site=%s AND ip=%s", (site, ip)))


def net_of(cidr: str):
    try:
        return ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        raise HTTPException(400, "Invalid network, use a form like 10.20.30.0/24")


def diff(old: dict, new: dict) -> str:
    return "; ".join(f"{k}: {old.get(k)!r} -> {v!r}" for k, v in new.items() if str(old.get(k)) != str(v)) or "no field changed"


# ---------- VLANs ----------
class VlanIn(BaseModel):
    vlan_id: int
    name: str
    site: str = ""
    note: str = ""


@router.get("/ipam/vlans")
def vlans(u=R):
    s = mine(u)
    return db.q(f"""SELECT v.*, (SELECT count(*) FROM subnets s WHERE s.vlan_id=v.vlan_id AND (v.site='' OR s.site=v.site)) subnets,
                   (SELECT count(*) FROM devices d WHERE d.vlan=v.vlan_id) devices FROM vlans v {"WHERE v.site IN ('', %s)" if s else ""} ORDER BY v.vlan_id, v.site""", [s] if s else None)


@router.post("/ipam/vlans")
def vlan_save(b: VlanIn, request: Request, u=O):
    if not 1 <= b.vlan_id <= 4094:
        raise HTTPException(400, "VLAN ID must be 1 to 4094")
    if mine(u):
        b.site = mine(u)  # a role limited to one site only works inside that site
    old = db.q1("SELECT name,note FROM vlans WHERE vlan_id=%s AND site=%s", (b.vlan_id, b.site))
    db.ex("INSERT INTO vlans(vlan_id,name,site,note) VALUES (%s,%s,%s,%s) ON CONFLICT (vlan_id,site) DO UPDATE SET name=EXCLUDED.name, note=EXCLUDED.note",
          (b.vlan_id, b.name, b.site, b.note))
    audit(request, "vlan.update" if old else "vlan.add", f"{b.vlan_id} {b.site}".strip(), diff(old, {"name": b.name, "note": b.note}) if old else b.name)
    return {"ok": True}


@router.delete("/ipam/vlans/{vid}")
def vlan_del(vid: int, request: Request, u=A):
    v = db.q1("DELETE FROM vlans WHERE id=%s RETURNING vlan_id,name,site", (vid,))
    audit(request, "vlan.delete", str(v["vlan_id"]) if v else str(vid), v["name"] if v else "")
    return {"ok": True}


# ---------- subnets ----------
class SubnetIn(BaseModel):
    cidr: str
    name: str
    vlan_id: int | None = None
    gateway: str = ""
    site: str = ""
    purpose: str = ""
    note: str = ""


def used_in(net, devs, ips):
    """address -> {status, name, ...} for one network. Devices win over IP records."""
    out = {}
    for r in ips:
        a = ipaddress.ip_address(str(r["ip"]).split("/")[0])
        if a in net:
            out[a] = {"ip": str(a), "status": r["status"], "name": r["hostname"], "mac": r["mac"], "device_id": r["device_id"], "note": r["note"], "rec": r["id"]}
    for d in devs:
        try:
            a = ipaddress.ip_address(d["ip"])
        except ValueError:
            continue
        if a in net:
            out[a] = {"ip": str(a), "status": "device", "name": d["name"], "mac": d["mac"] or "", "device_id": d["id"], "category": d["category"], "dev_status": d["status"]}
    return out


@router.get("/ipam/subnets")
def subnets(u=R):
    devs, ips = db.q("SELECT id,name,ip,mac,category,status FROM devices"), db.q("SELECT id,host(ip) ip,hostname,mac,status,device_id,note FROM ips")
    rows = db.q("SELECT id,cidr::text cidr,name,vlan_id,gateway,site,purpose,note FROM subnets ORDER BY cidr")
    if mine(u):
        rows = [r for r in rows if r["site"] == mine(u)]
    for r in rows:
        n = ipaddress.ip_network(r["cidr"])
        total = max(n.num_addresses - 2, 1) if n.num_addresses > 2 else n.num_addresses
        used = used_in(n, devs, ips)
        r["total"], r["used"] = total, len(used)
        r["by_status"] = {s: sum(1 for x in used.values() if x["status"] == s) for s in ("device", "used", "reserved", "discovered")}
    return rows


@router.post("/ipam/subnets")
def subnet_add(b: SubnetIn, request: Request, u=O):
    n = net_of(b.cidr)
    if mine(u):
        b.site = mine(u)
    try:
        r = db.q1("INSERT INTO subnets(cidr,name,vlan_id,gateway,site,purpose,note) VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id", (str(n), b.name, b.vlan_id, b.gateway, b.site, b.purpose, b.note))
    except Exception as e:
        raise HTTPException(400, "This network already exists" if "unique" in str(e).lower() else str(e)[:200])
    audit(request, "subnet.add", str(n), f"{b.name} vlan={b.vlan_id} site={b.site} purpose={b.purpose}")
    return r


@router.put("/ipam/subnets/{sid}")
def subnet_edit(sid: int, b: SubnetIn, request: Request, u=O):
    old = db.q1("SELECT cidr::text cidr,name,vlan_id,gateway,site,purpose,note FROM subnets WHERE id=%s", (sid,))
    if not old or (mine(u) and old["site"] != mine(u)):
        raise HTTPException(404, "Subnet not found")
    if mine(u):
        b.site = mine(u)
    new = {**b.model_dump(), "cidr": str(net_of(b.cidr))}
    db.ex("UPDATE subnets SET cidr=%s,name=%s,vlan_id=%s,gateway=%s,site=%s,purpose=%s,note=%s WHERE id=%s", (new["cidr"], b.name, b.vlan_id, b.gateway, b.site, b.purpose, b.note, sid))
    audit(request, "subnet.edit", old["cidr"], diff(old, new))
    return {"ok": True}


@router.delete("/ipam/subnets/{sid}")
def subnet_del(sid: int, request: Request, u=A):
    s = db.q1("DELETE FROM subnets WHERE id=%s RETURNING cidr::text cidr,name", (sid,))
    audit(request, "subnet.delete", s["cidr"] if s else str(sid), s["name"] if s else "")
    return {"ok": True}


@router.get("/ipam/subnets/{sid}/map")
def subnet_map(sid: int, u=R):
    s = db.q1("SELECT id,cidr::text cidr,name,vlan_id,gateway,site FROM subnets WHERE id=%s", (sid,))
    if not s or (mine(u) and s["site"] != mine(u)):
        raise HTTPException(404, "Subnet not found")
    n = ipaddress.ip_network(s["cidr"])
    if n.num_addresses > MAP_MAX:
        raise HTTPException(400, "This network is too large for a map. Use the IP list.")
    used = used_in(n, db.q("SELECT id,name,ip,mac,category,status FROM devices"), db.q("SELECT id,host(ip) ip,hostname,mac,status,device_id,note FROM ips"))
    hosts = list(n.hosts()) if n.num_addresses > 2 else list(n)
    cells = [used.get(h) or {"ip": str(h), "status": "free"} for h in hosts]
    free = next((c["ip"] for c in cells if c["status"] == "free" and c["ip"] != s["gateway"]), None)
    return {**s, "cells": cells, "first_free": free, "free": sum(1 for c in cells if c["status"] == "free")}


# ---------- IP records ----------
class IpIn(BaseModel):
    ip: str
    hostname: str = ""
    mac: str = ""
    status: str = "used"
    device_id: int | None = None
    note: str = ""


@router.get("/ipam/ips")
def ip_list(q: str = "", u=R):
    s = mine(u)
    return db.q(f"""SELECT i.id, host(i.ip) ip, i.hostname, i.mac, i.status, i.device_id, i.note, i.source, i.first_seen, i.last_seen, d.name device
                   FROM ips i LEFT JOIN devices d ON d.id=i.device_id WHERE (%s='' OR host(i.ip) ILIKE %s OR i.hostname ILIKE %s OR i.mac ILIKE %s OR i.note ILIKE %s)
                   {"AND (d.site=%s OR EXISTS (SELECT 1 FROM subnets n WHERE n.site=%s AND i.ip <<= n.cidr))" if s else ""} ORDER BY i.ip LIMIT 1000""",
                (q, f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%") + ((s, s) if s else ()))


@router.post("/ipam/ips")
def ip_save(b: IpIn, request: Request, u=O):
    try:
        ip = str(ipaddress.ip_address(b.ip.strip()))
    except ValueError:
        raise HTTPException(400, "Invalid IP address")
    if b.status not in ("used", "reserved", "discovered"):
        raise HTTPException(400, "Status must be used, reserved or discovered")
    if mine(u) and not ip_in_site(ip, mine(u)):
        raise HTTPException(404, "This address is outside your site")
    clash = db.q1("SELECT name FROM devices WHERE ip=%s", (ip,))
    if clash and b.device_id is None:
        raise HTTPException(400, f"{ip} already belongs to device {clash['name']}")
    old = db.q1("SELECT hostname,mac,status,device_id,note FROM ips WHERE ip=%s", (ip,))
    db.ex("""INSERT INTO ips(ip,hostname,mac,status,device_id,note,source) VALUES (%s,%s,%s,%s,%s,%s,'manual')
             ON CONFLICT (ip) DO UPDATE SET hostname=EXCLUDED.hostname, mac=EXCLUDED.mac, status=EXCLUDED.status, device_id=EXCLUDED.device_id, note=EXCLUDED.note""",
          (ip, b.hostname, b.mac, b.status, b.device_id, b.note))
    audit(request, "ip.update" if old else "ip.add", ip, diff(old, b.model_dump(exclude={"ip"})) if old else f"{b.status} {b.hostname} {b.note}".strip())
    return {"ok": True}


@router.delete("/ipam/ips/{iid}")
def ip_del(iid: int, request: Request, u=O):
    cur = db.q1("SELECT host(ip) ip FROM ips WHERE id=%s", (iid,))
    if cur and mine(u) and not ip_in_site(cur["ip"], mine(u)):
        raise HTTPException(404, "Address not found")
    r = db.q1("DELETE FROM ips WHERE id=%s RETURNING host(ip) ip,hostname,status", (iid,))
    audit(request, "ip.delete", r["ip"] if r else str(iid), f"{r['status']} {r['hostname']}" if r else "")
    return {"ok": True}


@router.get("/ipam/problems")
def problems(u=R):
    """Things that need a person: duplicate device IPs, unregistered live hosts, addresses outside every subnet, VLAN mismatches."""
    s = mine(u)
    devs = db.q("SELECT id,name,ip,category,vlan FROM devices" + (" WHERE site=%s" if s else ""), [s] if s else None)
    nets =[(ipaddress.ip_network(s["cidr"]), s) for s in db.q("SELECT cidr::text cidr,name,vlan_id FROM subnets")]
    out = []
    seen = {}
    for d in devs:
        if d["ip"]:  # asset-only records have no address
            seen.setdefault(d["ip"], []).append(d["name"])
    out += [{"kind": "duplicate", "ip": ip, "detail": ", ".join(n)} for ip, n in seen.items() if len(n) > 1]
    out += [{"kind": "unregistered", "ip": r["ip"], "detail": f"{r['hostname'] or '-'} · {r['note']}".strip(" ·"), "last_seen": r["last_seen"]}
            for r in db.q("SELECT host(ip) ip,hostname,note,last_seen FROM ips WHERE status='discovered' AND device_id IS NULL AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.ip=host(ips.ip)) ORDER BY ip") if not s or ip_in_site(r["ip"], s)]
    for d in devs:
        try:
            a = ipaddress.ip_address(d["ip"])
        except ValueError:
            continue
        hit = [s for n, s in nets if a in n]
        if nets and not hit:
            out.append({"kind": "no_subnet", "ip": d["ip"], "detail": d["name"]})
        elif hit and d["vlan"] and hit[0]["vlan_id"] and d["vlan"] != hit[0]["vlan_id"]:
            out.append({"kind": "vlan_mismatch", "ip": d["ip"], "detail": f"{d['name']}: VLAN {d['vlan']}, subnet {hit[0]['cidr']} is VLAN {hit[0]['vlan_id']}"})
    return out
