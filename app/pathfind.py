"""Where is this IP address, MAC address or name? The answer is a switch port, and the way from there to the firewall and the internet provider.

IP -> MAC comes from the ARP table of the core (clients), the Wi-Fi controller, IPAM and Trend Micro; MAC -> port from the MAC tables the switches learned (port_macs).
The access port is the port that is not a connection to another switch. Nothing is read live here; what is missing is said by code."""
import heapq, ipaddress, re
from fastapi import APIRouter, Depends
from . import db, ifaces, oui, portinfo, porttrack, topology
from .security import need

router = APIRouter()
R = Depends(need("viewer"))
CLEAN = "lower(translate({}, '-.', '::'))"
FW = re.compile(r"(^|[-_ ])(NGFW|FW)([-_ ]|\d|$)", re.I)


def is_fw(d) -> bool:
    return d["role"] == "firewall" or bool(FW.search(d["name"]))


def is_isp(d) -> bool:
    return d["role"] == "interchange" or bool(re.search(r"(^|[-_ ])ISP([-_ ]|$)", d["name"], re.I))


# ---------- who is it ----------
def candidates(q: str, site: str) -> list[dict]:
    """Everything known about the search word, one entry per device: [{name, ip, mac, site, device_id, wifi, seen, source}]"""
    mac = oui.clean(q)
    try:
        ip = str(ipaddress.ip_address(q))
    except ValueError:
        ip = ""
    s = " AND site=%s" if site else ""
    sa = [site] if site else []
    like, found = "%" + q.replace("\\", r"\\").replace("%", r"\%").replace("_", r"\_") + "%", []

    def cond(ipcol, maccol, names):
        if ip:
            return f"{ipcol}=%s", [ip]
        if mac:
            return f"{CLEAN.format(maccol)}=%s", [mac]
        return "(" + " OR ".join(f"{n} ILIKE %s" for n in names) + ")", [like] * len(names)
    w, a = cond("ip", "coalesce(mac,'')", ["name"])
    found += [{**r, "source": "device"} for r in db.q(f"SELECT id device_id, name, ip, coalesce(mac,'') mac, site, last_seen seen FROM devices WHERE enabled AND {w}{s} ORDER BY name LIMIT 20", a + sa)]
    if mac and not found:
        found += [{**r, "source": "device"} for r in db.q("SELECT d.id device_id, d.name, d.ip, i.mac, d.site, d.last_seen seen FROM interfaces i JOIN devices d ON d.id=i.device_id WHERE i.mac=%s" + (" AND d.site=%s" if site else "") + " LIMIT 1", [mac] + sa)]
    w, a = cond("host(ip)", "mac", ["host(ip)", "mac"])
    found += [{"name": "", **r, "source": "arp"} for r in db.q(f"SELECT host(ip) ip, mac, site, last_seen seen, device_id gw_id, iface gw_if FROM clients WHERE {w}{s} ORDER BY last_seen DESC LIMIT 20", a + sa)]
    w, a = cond("ip", "mac", ["hostname", "username"])
    found += [{**r, "source": "wifi"} for r in db.q(f"SELECT coalesce(nullif(hostname,''), username, '') AS name, ip, mac, site, username, ssid, ap_name, ap_mac, vlan, rssi FROM wifi_clients WHERE {w}{s} LIMIT 20", a + sa)]
    w, a = ("(ip=%s OR %s = ANY(ips))", [ip, ip]) if ip else ("%s = ANY(macs)", [mac]) if mac else ("name ILIKE %s", [like])
    found += [{**r, "source": "epp"} for r in db.q(f"SELECT name, ip, coalesce(macs[1],'') mac, site, last_seen seen, os FROM ep_agents WHERE {w}{s} ORDER BY last_seen DESC NULLS LAST LIMIT 20", a + sa)]
    if not site:
        w, a = cond("host(ip)", "coalesce(mac,'')", ["hostname"])
        found += [{**r, "site": "", "source": "ipam"} for r in db.q(f"SELECT hostname AS name, host(ip) ip, coalesce(mac,'') mac, last_seen seen FROM ips WHERE {w} LIMIT 20", a)]
    if mac and not any(oui.clean(f["mac"]) == mac for f in found) and db.q1("SELECT 1 FROM port_macs p JOIN devices d ON d.id=p.device_id WHERE p.mac=%s" + (" AND d.site=%s" if site else "") + " LIMIT 1", [mac] + sa):
        found.append({"name": "", "ip": "", "mac": mac, "site": "", "source": "switch"})
    out: list[dict] = []
    for f in found:
        f["mac"], f["ip"] = oui.clean(f["mac"] or ""), f["ip"] or ""
        same = next((o for o in out if (f["mac"] and f["mac"] == o["mac"]) or (f["ip"] and f["ip"] == o["ip"] and (not f["mac"] or not o["mac"]))), None)
        if same:
            for k, v in f.items():
                if v and not same.get(k):
                    same[k] = v
            same["sources"].append(f["source"])
        else:
            out.append({**f, "sources": [f["source"]]})
    exact = [o for o in out if o["name"] and o["name"].lower() == q.lower()]
    return exact or out


def complete(t: dict, site: str) -> dict:
    """A name with only an IP address gets its MAC address from ARP or Wi-Fi, and the other way round."""
    for k, o in (("ip", "mac"), ("mac", "ip")):
        if t[k] and not t[o]:
            for r in candidates(t[k], site):
                for c, v in r.items():
                    if v and c not in ("sources", "source") and not t.get(c):
                        t[c] = v
                t["sources"] += [s for s in r["sources"] if s not in t["sources"]]
    return t


# ---------- which port ----------
def places(mac: str, site: str) -> list[dict]:
    """Every switch that learned this address, the most likely access port first."""
    rows = db.q("""SELECT p.device_id, p.port, p.vlan, p.since, p.last_seen, d.name, d.ip, d.site, d.role, (SELECT count(*) FROM port_macs o WHERE o.device_id=p.device_id AND o.port=p.port AND o.last_seen > p.last_seen - interval '2 hours') others
                   FROM port_macs p JOIN devices d ON d.id=p.device_id WHERE p.mac=%s""" + (" AND d.site=%s" if site else "") + " ORDER BY p.last_seen DESC LIMIT 60", [mac] + ([site] if site else []))
    ups: dict[int, dict] = {}
    for r in rows:
        up = ups.setdefault(r["device_id"], porttrack.uplinks(r["device_id"]) if r["device_id"] not in ups else None)
        r["to"] = up.get(portinfo.norm(r["port"]), "")
    if not rows:
        return []
    newest = max(r["last_seen"] for r in rows)
    return sorted(rows, key=lambda r: ((newest - r["last_seen"]).total_seconds() > 3 * 3600, bool(r["to"]), r["others"], -r["last_seen"].timestamp()))


# ---------- the way out ----------
def graph(site: str) -> tuple[dict, list]:
    devs, _, links = topology.load()
    devs = {i: d for i, d in devs.items() if d["site"] == site}
    ls = [{"id": l["id"], "a": l["a_dev"], "b": l["b_dev"], "a_port": l["a_port"], "b_port": l["b_port"], "proto": l["proto"], "label": l.get("label") or "", "link_type": l.get("link_type") or "data"}
          for l in links if l["a_dev"] in devs and l["b_dev"] in devs and l["proto"] != "sdwan" and (l.get("link_type") or "data") not in ("mgmt", "sdwan")]
    return devs, portinfo.fill_links(ls, devs)


def _up(l, devs):
    return devs[l["a"]]["status"] != "down" and devs[l["b"]]["status"] != "down" and all(l[e + "_if"]["oper_up"] for e in ("a", "b") if l[e + "_if"] and l[e + "_src"] in ("lldp", "manual", "mac"))


def route(devs: dict, links: list, start: int, goal) -> list[tuple[int, dict | None]]:
    """[(device, link used to get there)] with the fewest hops; a broken or backup cable only when there is no other way."""
    adj: dict[int, list] = {}
    for l in links:
        cost = 1 + (20 if not _up(l, devs) else 0) + (5 if l["link_type"] == "backup" else 0)
        adj.setdefault(l["a"], []).append((l["b"], cost, l))
        adj.setdefault(l["b"], []).append((l["a"], cost, l))
    heap, back, done = [(0, 0, start)], {start: (None, None)}, set()
    dist, n = {start: 0}, 0
    while heap:
        c, _, i = heapq.heappop(heap)
        if i in done:
            continue
        done.add(i)
        if i != start and goal(devs[i]):
            way = []
            while i is not None:
                p, l = back[i]
                way.append((i, l))
                i = p
            return way[::-1]
        if is_isp(devs[i]) and i != start:
            continue  # nobody reaches the firewall through a provider
        for j, k, l in adj.get(i, []):
            if j not in done and c + k < dist.get(j, 1e9):
                n += 1
                dist[j], back[j] = c + k, (i, l)
                heapq.heappush(heap, (c + k, n, j))
    return []


def facts(p):
    return {k: p[k] for k in ("name", "alias", "purpose", "speed_bps", "oper_up", "admin_up", "addrs", "vlan_mode", "pvid", "vlans", "lag")} if p else None


def hops(devs, way) -> list[dict]:
    out = []
    for n, (i, l) in enumerate(way):
        nxt = way[n + 1][1] if n + 1 < len(way) else None
        d = devs[i]
        side = lambda l: ("a" if l["a"] == i else "b") if l else ""
        s_in, s_out = side(l), side(nxt)
        out.append({**{k: d[k] for k in ("id", "name", "ip", "role", "status", "vendor", "model", "os_profile")}, "link": l and l["id"], "up": _up(l, devs) if l else True,
                    "in_port": l[s_in + "_port"] if l else "", "in_if": facts(l[s_in + "_if"]) if l else None, "out_port": nxt[s_out + "_port"] if nxt else "", "out_if": facts(nxt[s_out + "_if"]) if nxt else None})
    return out


@router.get("/path")
def path(q: str = "", pick: int = -1, u=R):
    q, own = q.strip()[:100], ifaces.own(u)
    base = {"query": q, "matches": [], "target": None, "access": None, "places": [], "hops": [], "isp": [], "missing": []}
    if len(q) < 2:
        return base
    cs = candidates(q, own)
    show = lambda c: {k: c.get(k) or "" for k in ("name", "ip", "mac", "site", "source")} | {"vendor": oui.vendor(c["mac"])}
    have = db.q1("SELECT (SELECT count(DISTINCT device_id) FROM port_macs WHERE last_seen > now() - interval '1 day') switches, (SELECT count(*) FROM clients) arp")
    if not cs:
        return {**base, "missing": (["not_found"] + ([] if have["switches"] else ["no_mac_tables"]) + ([] if have["arp"] else ["no_arp"]))}
    if len(cs) > 1 and not 0 <= pick < len(cs):
        return {**base, "matches": [show(c) for c in cs[:40]]}
    c = complete(cs[pick if 0 <= pick < len(cs) else 0], own)
    out = {**base, "matches": [show(x) for x in cs[:40]] if len(cs) > 1 else []}
    miss, start, access, wifi = out["missing"], None, None, None
    dev = db.q1("SELECT id,name,ip,site,role FROM devices WHERE id=%s", (c["device_id"],)) if c.get("device_id") else None
    linked = dev and db.q1("SELECT 1 FROM links WHERE %s IN (a_dev,b_dev) AND proto<>'sdwan' LIMIT 1", (dev["id"],))
    pl = [] if linked or not c["mac"] else places(c["mac"], own)
    if linked:
        start = dev["id"]
    elif c.get("ap_mac"):  # over Wi-Fi: the cable that matters is the one of the access point
        wifi = {k: c.get(k) for k in ("ssid", "ap_name", "username", "rssi", "vlan")}
        pl = places(oui.clean(c["ap_mac"]), own) or pl
    if pl:
        best = pl[0]
        start = best["device_id"]
        i = db.q1("SELECT * FROM interfaces WHERE device_id=%s AND name=%s", (best["device_id"], best["port"]))
        access = {**{k: best[k] for k in ("device_id", "name", "ip", "site", "role", "port", "vlan", "since", "last_seen", "others", "to")}, "if": facts(i), "if_id": i and i["id"]}
        if wifi and wifi["vlan"]:
            access["vlan"] = wifi["vlan"]
        if access["vlan"] is None and i and i["vlan_mode"] == "access":
            access["vlan"] = i["pvid"]
        if best["to"]:
            miss.append("behind_uplink")
        elif best["others"] > 4:
            miss.append("shared_port")
    elif not linked:
        gw = db.q1("SELECT id,name,site FROM devices WHERE id=%s", (c["gw_id"],)) if c.get("gw_id") else None
        miss.append("no_mac" if not c["mac"] else "no_mac_tables" if not have["switches"] else "mac_not_on_switch")
        if gw:
            start, access = gw["id"], None
            out["gateway"] = {"id": gw["id"], "name": gw["name"], "iface": c.get("gw_if") or "", "seen": c.get("seen")}
    site = (access or {}).get("site") or (dev or {}).get("site") or (db.q1("SELECT site FROM devices WHERE id=%s", (start,)) or {}).get("site", "") if start else c.get("site") or ""
    net = db.q1("SELECT cidr::text cidr, name, purpose, vlan_id vlan FROM subnets WHERE %s::inet <<= cidr ORDER BY masklen(cidr) DESC LIMIT 1", (c["ip"],)) if c["ip"] else None
    out["target"] = {**show(c), "site": site or c.get("site") or "", "kind": oui.kind(c["mac"]), "device_id": dev and dev["id"], "sources": c["sources"], "network": net, "seen": (access or {}).get("last_seen") or c.get("seen"), "os": c.get("os") or ""}
    out["access"], out["wifi"] = access, wifi
    out["places"] = [{k: p[k] for k in ("device_id", "name", "port", "vlan", "last_seen", "others", "to")} for p in pl[:20]]
    if start:
        devs, links = graph(site)
        if start in devs:
            d0 = devs[start]
            way = [] if is_fw(d0) or is_isp(d0) else route(devs, links, start, is_fw)
            fw = way[-1][0] if way else start if is_fw(d0) else None
            if not way:
                way = [(start, None)]
                if fw is None and not is_isp(d0):
                    miss.append("no_firewall_path" if any(is_fw(d) for d in devs.values()) else "no_firewall")
            out["hops"] = hops(devs, way)
            if fw is not None:
                for l in links:
                    if fw in (l["a"], l["b"]):
                        me, o = ("a", "b") if l["a"] == fw else ("b", "a")
                        if is_isp(devs[l[o]]):
                            d = devs[l[o]]
                            out["isp"].append({"id": d["id"], "name": d["name"], "ip": d["ip"], "status": d["status"], "up": _up(l, devs), "port": l[me + "_port"], "if": facts(l[me + "_if"])})
    return out
