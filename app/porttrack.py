"""What happened to a port over time: the MAC addresses learned on it, changes of VLAN, speed, IP, aggregate or device, and since when it is unused.
Everything here is written while the ports are read (portinfo.refresh, once an hour) or polled; nothing is asked from the switch twice."""
import re
from fastapi import APIRouter, Depends
from . import alerting, db, i18n, ifaces, oui, portinfo, settings
from .security import need

router = APIRouter()
R = Depends(need("viewer"))
KEEP_MACS, KEEP_CHANGES = 30, 365  # days
ALERT_FIELDS = {"vlan", "speed", "lag", "neighbour"}


def uplinks(did: int) -> dict[str, str]:
    """{port: neighbour} of the ports that carry a connection to another device, and the aggregates they belong to."""
    out = {}
    for r in db.q("""SELECT CASE WHEN l.a_dev=%s THEN l.a_port ELSE l.b_port END port, d.name FROM links l JOIN devices d ON d.id = CASE WHEN l.a_dev=%s THEN l.b_dev ELSE l.a_dev END WHERE %s IN (l.a_dev, l.b_dev)
                     UNION SELECT h.port, d.name FROM port_hints h JOIN devices d ON d.id=h.peer_id WHERE h.device_id=%s""", (did,) * 4):
        if r["port"]:
            out[portinfo.norm(r["port"])] = r["name"]
    for r in db.q("SELECT name, lag FROM interfaces WHERE device_id=%s AND lag<>''", (did,)):
        a, b = portinfo.norm(r["name"]), portinfo.norm(r["lag"])
        if a in out or b in out:
            out.setdefault(b, out.get(a, ""))
            out.setdefault(a, out[b])
    return out


# ---------- changes ----------
def vlan_text(x: dict) -> str:
    m, p, v = x.get("vlan_mode") or "", x.get("pvid"), x.get("vlans") or ""
    if m in ("trunk", "hybrid"):
        return f"{m}" + (f" native {p}" if p else "") + (f" allowed {v}" if v else "")
    return f"{m} {p or ''}".strip()


def compare(old: dict, new: dict, live: bool, agg_ok: bool, ip_ok: bool) -> list[tuple[str, str, str]]:
    """[(field, old, new)]. A value that could not be read is no change, and neither is a switch between the live values and the ones of the configuration backup."""
    out = []
    if not old.get("port_at"):
        return out
    if bool(old.get("port_live")) == live:
        both = lambda k: old.get(k) and new.get(k) and old[k] != new[k]
        if both("vlan_mode") or both("pvid") or (both("vlans") and new["vlan_mode"] in ("trunk", "hybrid")):
            out.append(("vlan", vlan_text(old), vlan_text(new)))
    if agg_ok and live and old.get("port_live") and (old.get("lag") or "") != (new.get("lag") or "") and (new.get("lag") or old.get("oper_up")):
        out.append(("lag", old.get("lag") or "", new.get("lag") or ""))
    if ip_ok and old.get("addrs") and new.get("addrs") and sorted(old["addrs"]) != sorted(new["addrs"]):
        out.append(("ip", ", ".join(sorted(old["addrs"])), ", ".join(sorted(new["addrs"]))))
    return out


def save(dev: dict, changes: list[tuple], up: dict | None = None):
    """changes: (port, field, old, new). A change on an uplink or a flagged port also opens an alert."""
    if not changes:
        return
    up = uplinks(dev["id"]) if up is None else up
    flagged = {r["name"] for r in db.q("SELECT name FROM interfaces WHERE device_id=%s AND flagged", (dev["id"],))}
    for port, field, old, new in changes:
        big = portinfo.norm(port) in up or port in flagged
        db.ex("INSERT INTO port_changes(device_id,port,field,old,new,uplink) VALUES (%s,%s,%s,%s,%s,%s)", (dev["id"], port, field, old[:400], new[:400], big))
        if big and field in ALERT_FIELDS and str(settings.get("port_change_alerts")).lower() == "true":
            d = db.q1("SELECT * FROM devices WHERE id=%s", (dev["id"],))
            title = i18n.render(i18n.item("alert.port_change." + field, dev=d["name"], port=port, old=old or "-", new=new or "-"))[:300]
            aid, fresh = alerting.open_alert(d, "port_change", "warning", title, f"port:{d['id']}:{port}", None, port)
            if aid and not fresh:
                db.ex("UPDATE alerts SET title=%s WHERE id=%s", (title, aid))


def speeds(dev: dict, rows: list[tuple]):
    """rows: (ifIndex, name, speed_bps) of ports that are up. Compared with the last speed the port had while it was up."""
    was = {r["if_index"]: r["last_speed"] for r in db.q("SELECT if_index,last_speed FROM interfaces WHERE device_id=%s", (dev["id"],))}
    new = [(i, n, s) for i, n, s in rows if s and was.get(i) != s]
    ch = [(n, "speed", _bps(was[i]), _bps(s)) for i, n, s in new if was.get(i)]
    for i, _, s in new:
        db.ex("UPDATE interfaces SET last_speed=%s WHERE device_id=%s AND if_index=%s", (s, dev["id"], i))
    save(dev, ch)


def _bps(v) -> str:
    v = int(v or 0)
    return f"{v / 1e9:g} Gbps" if v >= 1e9 else f"{v / 1e6:g} Mbps"


def state(dev: dict, ports: list[dict]):
    """After each poll: remember when a port was last up, and write down when an uplink went down or came back."""
    db.ex("UPDATE interfaces SET last_up=now(), down_since=NULL WHERE device_id=%s AND oper_up AND (last_up IS NULL OR last_up < now() - interval '15 minutes')", (dev["id"],))
    if ports:
        up = uplinks(dev["id"])
        save(dev, [(p["name"], "state", "up" if not p["oper"] else "down", "up" if p["oper"] else "down") for p in ports if portinfo.norm(p["name"]) in up], up)


# ---------- MAC addresses ----------
def store_macs(dev: dict, fdb: list[tuple], names: dict[int, str]):
    """fdb: (mac, ifIndex, vlan). Finds ports whose single device was replaced by another one before the new table is written."""
    did, now = dev["id"], {}
    for mac, i, vlan in fdb:
        if names.get(i) and not int(mac[:2], 16) & 1:
            now[mac] = (names[i], vlan)
    if not now:
        return
    up, per = uplinks(did), {}
    for m, (p, _) in now.items():
        per.setdefault(p, []).append(m)
    old: dict[str, tuple] = {}
    for r in db.q("SELECT port, last_seen, array_agg(mac ORDER BY mac) macs FROM port_macs WHERE device_id=%s GROUP BY 1,2 ORDER BY 2", (did,)):
        old[r["port"]] = r["macs"]
    ch = [(p, "device", ", ".join(old[p]), ", ".join(sorted(ms))) for p, ms in sorted(per.items()) if p in old and len(ms) <= 3 and len(old[p]) <= 3 and not set(ms) & set(old[p]) and portinfo.norm(p) not in up]
    ms = list(now)
    db.ex("""INSERT INTO port_macs AS t (device_id,mac,port,vlan) SELECT %s, * FROM unnest(%s::text[],%s::text[],%s::int[])
             ON CONFLICT (device_id,mac) DO UPDATE SET since = CASE WHEN t.port=EXCLUDED.port THEN t.since ELSE now() END, port=EXCLUDED.port, vlan=EXCLUDED.vlan, last_seen=now()""",
          (did, ms, [now[m][0] for m in ms], [now[m][1] for m in ms]))
    save(dev, ch, up)


def purge():
    db.purge_batched("port_macs", "last_seen < now() - (%s * interval '1 day')", (KEEP_MACS,))
    db.purge_batched("port_changes", "at < now() - (%s * interval '1 day')", (KEEP_CHANGES,))


# ---------- API ----------
def _scope(u, site):
    s = ifaces.own(u) or site
    return (" AND d.site=%s", [s]) if s else ("", [])


@router.get("/ports/changes")
def changes(site: str = "", device: int = 0, port: str = "", field: str = "", uplink: bool = False, days: int = 30, limit: int = 500, u=R):
    w, a = _scope(u, site)
    for cond, v in ((" AND c.device_id=%s", device), (" AND c.port=%s", port), (" AND c.field=%s", field)):
        if v:
            w += cond
            a.append(v)
    rows = db.q(f"""SELECT c.id,c.device_id,d.name device,d.site,c.port,c.field,c.old,c.new,c.uplink,c.at,i.purpose,i.alias FROM port_changes c JOIN devices d ON d.id=c.device_id
                    LEFT JOIN interfaces i ON i.device_id=c.device_id AND i.name=c.port WHERE c.at > now() - (%s * interval '1 day'){w}{' AND c.uplink' if uplink else ''} ORDER BY c.at DESC, c.id DESC LIMIT %s""",
                [max(1, min(days, KEEP_CHANGES))] + a + [max(1, min(limit, 2000))])
    for r in rows:
        if r["field"] == "device":
            r["old_vendor"], r["new_vendor"] = (", ".join(dict.fromkeys(filter(None, (oui.vendor(m) for m in r[k].split(", "))))) for k in ("old", "new"))
    n = db.q1(f"SELECT count(DISTINCT i.device_id) n, min(i.port_at) FROM interfaces i JOIN devices d ON d.id=i.device_id WHERE i.port_at IS NOT NULL{_scope(u, site)[0]}", _scope(u, site)[1])
    return {"rows": rows, "watched": n["n"]}


PHYS = r"(\d/\d|^eth\d|^ether\d)"


def _physical(n: str) -> bool:
    return bool(re.search(PHYS, n, re.I)) and "." not in n.split("/")[-1] and not re.match(r"(vlan|lag|bridge|route|loop|tunnel|null)", n, re.I)


def idle_list(site: str, days: int, own: str = "") -> dict:
    s = own or site
    rows = db.q(f"""SELECT i.id,i.device_id,i.name,i.alias,i.purpose,i.oper_up,i.admin_up,i.vlan_mode,i.pvid,i.vlans,i.addrs,i.flagged,i.lag,i.last_up,i.down_since,i.first_seen,d.name device,d.site,d.role,d.status,
                    d.last_poll - (d.uptime_s * interval '1 second') boot, now() ts FROM interfaces i JOIN devices d ON d.id=i.device_id WHERE d.enabled {'AND d.site=%s' if s else ''} ORDER BY d.site, d.name, i.if_index""", [s] if s else None)
    devs, out, ups = {}, [], {}
    for r in rows:
        if not _physical(r["name"]):
            continue
        d = devs.setdefault(r["device_id"], {"id": r["device_id"], "name": r["device"], "site": r["site"], "role": r["role"], "status": r["status"], "ports": 0, "up": 0, "off": 0, "idle": 0, "recent": 0, "kept": 0})
        d["ports"] += 1
        if r["oper_up"]:
            d["up"] += 1
            continue
        if not r["admin_up"]:
            d["off"] += 1
            continue
        since = max([x for x in (r["last_up"], r["down_since"]) if x], default=r["first_seen"])
        if (r["ts"] - since).days < days:
            d["recent"] += 1
            continue
        up = ups.get(r["device_id"])
        if up is None:
            up = ups[r["device_id"]] = uplinks(r["device_id"])
        why = up.get(portinfo.norm(r["name"]), "")
        kept = bool(why or r["flagged"])
        d["kept" if kept else "idle"] += 1
        # nothing is known from before the switch started or before NODE began to look
        least = not r["last_up"] and (not r["down_since"] or bool(r["boot"]) and abs((r["down_since"] - r["boot"]).total_seconds()) < 900)
        out.append({"id": r["id"], "device_id": r["device_id"], "device": r["device"], "site": r["site"], "port": r["name"], "text": r["purpose"] or ("" if r["alias"] == f"{r['name']} Interface" else r["alias"]), "since": since, "days": (r["ts"] - since).days, "least": least,
                    "kept": kept, "leads_to": why, **{k: r[k] for k in ("vlan_mode", "pvid", "vlans", "addrs")}})
    for r in db.q("SELECT device_id, sum(power_w) w, sum(used_w) u FROM device_poe WHERE at > now() - interval '1 day' GROUP BY 1"):
        if r["device_id"] in devs:
            devs[r["device_id"]]["poe"] = {"power": round(r["w"]), "used": round(r["u"])}
    return {"devices": sorted(devs.values(), key=lambda d: -d["idle"]), "ports": out, "days": days}


@router.get("/ports/idle")
def idle(site: str = "", days: int = 30, u=R):
    return idle_list(site, max(1, min(days, 365)), ifaces.own(u))


# ---------- connections whose port is not known ----------
def gaps(site: str = "") -> list[dict]:
    from . import topology
    devs, _, links = topology.load()
    ls = [{"id": l["id"], "a": l["a_dev"], "b": l["b_dev"], "a_port": l["a_port"], "b_port": l["b_port"], "proto": l["proto"], "label": l.get("label") or "", "link_type": l.get("link_type") or "data"}
          for l in links if l["a_dev"] in devs and l["b_dev"] in devs and (not site or site in (devs[l["a_dev"]]["site"], devs[l["b_dev"]]["site"])) and l["proto"] != "sdwan"]
    ls = portinfo.fill_links(ls, devs)
    ids = list({i for l in ls for i in (l["a"], l["b"])})
    ports, taken = {}, {}
    for r in db.q("SELECT device_id,name,alias,purpose,oper_up,admin_up,speed_bps FROM interfaces WHERE device_id = ANY(%s) ORDER BY if_index", (ids,)):
        if _physical(r["name"]):
            ports.setdefault(r["device_id"], []).append(r)
    for l in ls:
        for k in ("a", "b"):
            if l[k + "_port"]:
                taken.setdefault(l[k], set()).add(portinfo.norm(l[k + "_port"]))
    out = []
    for l in ls:
        if (l["a_port"] and l["b_port"]) or l["link_type"] in ("sdwan", "mgmt"):
            continue
        ends = {}
        for k, o in (("a", "b"), ("b", "a")):
            d, free = devs[l[k]], [p for p in ports.get(l[k], []) if portinfo.norm(p["name"]) not in taken.get(l[k], ())]
            # a provider's router is not monitored itself: it has no port list, and nothing is missing on that side
            ends[k] = {"id": d["id"], "name": d["name"], "ip": d["ip"], "role": d["role"], "port": l[k + "_port"], "src": l.get(k + "_src", ""), "has_ports": bool(ports.get(l[k])),
                       "options": sorted(({"name": p["name"], "text": p["purpose"] or ("" if p["alias"] == f"{p['name']} Interface" else p["alias"]), "up": p["oper_up"] and p["admin_up"], "speed": p["speed_bps"]} for p in free), key=lambda p: (not p["up"], not p["text"]))}
        if not any(ends[k]["has_ports"] and not ends[k]["port"] for k in ends):
            if any(ends[k]["has_ports"] for k in ends) or l["proto"] in ("lldp", "cdp"):
                continue
        out.append({"id": l["id"], "site": devs[l["a"]]["site"] or devs[l["b"]]["site"], "label": l["label"], "proto": l["proto"], "a": ends["a"], "b": ends["b"], "fixable": any(ends[k]["has_ports"] and not ends[k]["port"] for k in ends)})
    return sorted(out, key=lambda x: (not x["fixable"], x["site"], x["a"]["name"]))


@router.get("/topology/gaps")
def topo_gaps(site: str = "", u=R):
    return gaps(ifaces.own(u) or site)
