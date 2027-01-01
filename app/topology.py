"""Graph helpers over the links table: roots, tree depth, single points of failure, blast radius."""
import re
from collections import deque
from . import db, settings


LINK_TYPES = ("data", "mgmt", "uplink", "sdwan", "backup")


ISP = re.compile(r"(^|[-_ ])ISP([-_ ]|$)", re.I)


def is_isp(d) -> bool:
    """Only what carries the ISP label belongs to a provider. Everything else is checked by the own technical team."""
    return d.get("role") == "interchange" or bool(ISP.search(d.get("name") or ""))


def normalize_link(a_dev: int, b_dev: int, a_port: str = "", b_port: str = "", link_type: str = "data", label: str = ""):
    """Validate and canonicalize a topology link so a_dev < b_dev with matching ports."""
    if a_dev == b_dev:
        raise ValueError("Cannot link a device to itself")
    ap, bp = (a_port or "").strip()[:64], (b_port or "").strip()[:64]
    if a_dev > b_dev:
        a_dev, b_dev = b_dev, a_dev
        ap, bp = bp, ap
    lt = (link_type or "data").strip().lower()
    if lt not in LINK_TYPES:
        lt = "data"
    lbl = (label or "").strip()[:40]
    return a_dev, b_dev, ap, bp, lt, lbl


def load():
    devs = {d["id"]: d for d in db.q("SELECT id,name,ip,role,site,status,vendor,model,os_profile,enabled,tags,(snmp_cred IS NOT NULL) AS has_snmp FROM devices")}
    adj = {i: {} for i in devs}
    links = db.q("SELECT * FROM links")
    for l in links:
        if l["a_dev"] in devs and l["b_dev"] in devs:
            adj[l["a_dev"]][l["b_dev"]] = l
            adj[l["b_dev"]][l["a_dev"]] = l
    return devs, adj, links


def roots(devs, adj):
    pan = [i for i, d in devs.items() if "panorama" in (d["model"] or "").lower() and adj[i]]
    if pan:  # SD-WAN: every firewall hangs off the Panorama at head office
        return pan[:1]
    hint = str(settings.get("topology_root_hint") or "").strip().lower()
    if hint:
        r = [i for i, d in devs.items() if d["name"].lower() == hint]
        if r:
            return r
    cores = [i for i, d in devs.items() if d["role"] == "core" and adj[i]]
    if cores:
        return cores
    ranked = sorted((i for i in devs if adj[i]), key=lambda i: -len(adj[i]))
    return ranked[:1]


def reachable(adj, start, removed=None):
    seen, dq = set(), deque([s for s in start if s != removed])
    seen.update(dq)
    while dq:
        n = dq.popleft()
        for m in adj.get(n, {}):
            if m != removed and m not in seen:
                seen.add(m)
                dq.append(m)
    return seen


def depth_parent(adj, start):
    depth, parent, dq = {s: 0 for s in start}, {s: None for s in start}, deque(start)
    while dq:
        n = dq.popleft()
        for m in adj.get(n, {}):
            if m not in depth:
                depth[m], parent[m] = depth[n] + 1, n
                dq.append(m)
    return depth, parent


def blast(adj, rts, node):
    """Devices that lose their path to every root if `node` fails (node itself excluded)."""
    if node in rts and len(rts) == 1:
        return sorted(n for n in adj if n != node)
    ok = reachable(adj, rts, removed=node)
    comp = reachable(adj, [node])
    return sorted(n for n in comp if n != node and n not in ok)


def _same_component(adj, a, b):
    return b in reachable(adj, [a])


def spof(devs, adj, rts):
    """Articulation points, ranked by how many devices they cut off."""
    out = []
    for n in adj:
        if not adj[n] or n in rts:
            continue
        cut = blast(adj, rts, n)
        if cut:
            out.append((n, cut))
    return sorted(out, key=lambda x: -len(x[1]))


def infer_links():
    """Logical links from roles and tags, for networks without LLDP: every Palo Alto firewall to the Panorama (proto sdwan), and within a site its ISP links and its core
    to the firewall (proto site). Discovery never removes them; real LLDP / CDP links are kept next to them."""
    devs = db.q("SELECT id,name,role,site,vendor,model,tags FROM devices WHERE enabled")
    pan = next((d for d in sorted(devs, key=lambda d: d["id"]) if "panorama" in (d["model"] or "").lower()), None)
    fws = [d for d in devs if d["role"] == "firewall" and "palo" in (d["vendor"] or "").lower()]
    pairs = [(f, pan, "sdwan") for f in fws if pan and f["id"] != pan["id"]]
    for f in fws:
        pairs += [(x, f, "site") for x in devs if x["site"] == f["site"] and x["id"] != f["id"] and ("isp" in (x["tags"] or []) or "core" in (x["tags"] or []))]
    n = 0
    for a, b, proto in pairs:
        lo, hi = sorted((a["id"], b["id"]))
        n += len(db.q("INSERT INTO links(a_dev,b_dev,proto) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id", (lo, hi, proto)))
    return n
