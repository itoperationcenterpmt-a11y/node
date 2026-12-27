"""What a port is for: its IP addresses, access / trunk / native VLAN, the aggregate it belongs to, and which port leads to a neighbour.

Read over SNMP once an hour (IP-MIB, Q-BRIDGE-MIB in both editions, the Comware and Cisco port tables, IEEE 802.3ad). What SNMP does not tell is filled in
from the newest configuration backup. Links that LLDP / CDP could not see get their port from the MAC table, the interface subnet or the port description."""
import ipaddress, random, re, time
from collections import defaultdict
from . import config, db, i18n, snmp

log = config.log
EVERY = 3600
_next: dict[int, float] = {}

IP_IF, IP_MASK = "1.3.6.1.2.1.4.20.1.2", "1.3.6.1.2.1.4.20.1.3"
IPADDR_IF, IPADDR_PFX = "1.3.6.1.2.1.4.34.1.3.1.4", "1.3.6.1.2.1.4.34.1.5.1.4"
BASEPORT = "1.3.6.1.2.1.17.1.4.1.2"
Q = "1.3.6.1.2.1.17.7.1.4"            # Q-BRIDGE-MIB (indexed by VLAN)
Q8 = "1.3.111.2.802.1.1.4.1.4"        # IEEE8021-Q-BRIDGE-MIB (component index in front)
H3C_TYPE = "1.3.6.1.4.1.25506.8.35.1.1.1.5"  # hh3cifVLANType: trunk 1, access 2, hybrid 3
CISCO_TRUNK, CISCO_NATIVE, CISCO_VMVLAN = "1.3.6.1.4.1.9.9.46.1.6.1.1.14", "1.3.6.1.4.1.9.9.46.1.6.1.1.5", "1.3.6.1.4.1.9.9.68.1.2.2.1.2"
CISCO_ALLOWED = ("1.3.6.1.4.1.9.9.46.1.6.1.1.4", "1.3.6.1.4.1.9.9.46.1.6.1.1.17", "1.3.6.1.4.1.9.9.46.1.6.1.1.18", "1.3.6.1.4.1.9.9.46.1.6.1.1.19")
AGG = "1.2.840.10006.300.43.1.2.1.1.13"
FDB_Q, FDB_Q8, FDB = "1.3.6.1.2.1.17.7.1.2.2.1.2", "1.3.111.2.802.1.1.4.1.2.2.1.2", "1.3.6.1.2.1.17.4.3.1.2"
IF_CHANGED, UPTIME = "1.3.6.1.2.1.2.2.1.9", "1.3.6.1.2.1.1.3.0"


# ---------- small helpers ----------
def ranges(ids) -> str:
    """{1,10,11,12} -> '1,10-12'"""
    out, run = [], []
    for v in sorted(set(ids)) + [None]:
        if run and v != run[-1] + 1 if v is not None else run:
            out.append(str(run[0]) if len(run) == 1 else f"{run[0]}-{run[-1]}")
            run = []
        if v is not None:
            run.append(v)
    return ",".join(out)


def expand(text: str) -> set[int]:
    """'1 10 to 12, 20-21' -> {1,10,11,12,20,21}"""
    s = re.sub(r"\s*(?:to|-)\s*", "-", (text or "").lower())
    out = set()
    for a, b in re.findall(r"(\d+)(?:-(\d+))?", s):
        out.update(range(int(a), min(int(b or a), 4094) + 1))
    return {v for v in out if 1 <= v <= 4094}


def bits(hexstr: str, first: int = 1) -> set[int]:
    """Bridge port / VLAN bitmap: the highest bit of the first byte is number `first`."""
    h = re.sub(r"[^0-9a-fA-F]", "", hexstr or "")
    raw = bytes.fromhex(h[: len(h) // 2 * 2])
    return {first + i * 8 + b for i, x in enumerate(raw) for b in range(8) if x & (0x80 >> b)}


def norm(name: str) -> str:
    return re.sub(r"[\s_]", "", (name or "").lower())


def classify(pvid, tagged: set, untagged: set, hint: str = "", known: bool = True) -> dict:
    """Port mode from its VLAN membership. `known` is False when only the port VLAN could be read."""
    pvid = pvid or None
    if hint == "access" or (known and not hint and untagged and not tagged):
        return {"vlan_mode": "access", "pvid": pvid or (min(untagged) if untagged else None), "vlans": ""}
    if hint in ("trunk", "hybrid") or tagged:
        return {"vlan_mode": "hybrid" if hint == "hybrid" and len(untagged) > 1 else "trunk", "pvid": pvid if not known or not (tagged | untagged) or pvid in (tagged | untagged) else None, "vlans": ranges(tagged | untagged)}
    return {"vlan_mode": "", "pvid": pvid, "vlans": ""}


# ---------- SNMP ----------
def _tab(ip, c, oid, hexa=False):
    try:
        return snmp.table(ip, c, oid, hexa=hexa)
    except snmp.SnmpError:
        return {}


def read_ips(ip, c) -> dict[int, list[str]]:
    out = defaultdict(list)
    idx, mask = _tab(ip, c, IP_IF), None
    if idx:
        mask = _tab(ip, c, IP_MASK)
        for a, i in idx.items():
            try:
                out[snmp.to_int(i)].append(str(ipaddress.ip_interface(f"{a}/{mask.get(a) or '255.255.255.255'}")))
            except ValueError:
                pass
    else:
        pfx = _tab(ip, c, IPADDR_PFX)
        for a, i in _tab(ip, c, IPADDR_IF).items():
            m = re.search(r"\.(\d+)$", str(pfx.get(a, "")))
            try:
                out[snmp.to_int(i)].append(f"{ipaddress.ip_address(a)}/{int(m.group(1)) if m and int(m.group(1)) <= 32 else 32}")
            except ValueError:
                pass
    return {i: [a for a in v if not a.startswith(("127.", "0."))] for i, v in out.items()}


def read_vlans(ip, c, vendor: str) -> dict[int, dict]:
    """{ifIndex: {vlan_mode, pvid, vlans}}"""
    base = {snmp.to_int(p): snmp.to_int(i) for p, i in _tab(ip, c, BASEPORT).items()}
    pvid = {snmp.to_int(p.split(".")[-1]): snmp.to_int(v) for p, v in (_tab(ip, c, Q + ".5.1.1") or _tab(ip, c, Q8 + ".5.1.1")).items()}
    egress = _tab(ip, c, Q + ".3.1.2", True) or _tab(ip, c, Q + ".2.1.4", True) or _tab(ip, c, Q8 + ".3.1.4", True)
    unt = (_tab(ip, c, Q + ".3.1.4", True) or _tab(ip, c, Q + ".2.1.5", True) or _tab(ip, c, Q8 + ".3.1.6", True)) if egress else {}
    if not pvid and not egress and "cisco" not in vendor:
        return {}
    tagged, untagged = defaultdict(set), defaultdict(set)
    for k, m in unt.items():
        for p in bits(m):
            untagged[p].add(int(k.split(".")[-1]))
    for k, m in egress.items():
        v = int(k.split(".")[-1])
        for p in bits(m):
            if v not in untagged[p]:
                tagged[p].add(v)
    hint = {}
    if any(w in vendor for w in ("comware", "h3c", "hpe")):
        names = {1: "trunk", 2: "access", 3: "hybrid"}
        hint = {snmp.to_int(i): names.get(snmp.to_int(v), "") for i, v in _tab(ip, c, H3C_TYPE).items()}
    out = {}
    for p in pvid.keys() | tagged.keys() | untagged.keys():
        i = base.get(p, p)
        out[i] = classify(pvid.get(p), tagged[p], untagged[p], hint.get(i, ""), bool(egress))
    if "cisco" in vendor:
        trunk = {snmp.to_int(i): snmp.to_int(v) for i, v in _tab(ip, c, CISCO_TRUNK).items()}
        native = {snmp.to_int(i): snmp.to_int(v) for i, v in _tab(ip, c, CISCO_NATIVE).items()}
        allowed = defaultdict(set)
        for n, oid in enumerate(CISCO_ALLOWED):
            for i, m in (_tab(ip, c, oid, True) if 1 in trunk.values() else {}).items():
                allowed[snmp.to_int(i)] |= {v for v in bits(m, n * 1024) if 1 <= v <= 4094}
        for i, v in _tab(ip, c, CISCO_VMVLAN).items():
            out[snmp.to_int(i)] = {"vlan_mode": "access", "pvid": snmp.to_int(v) or None, "vlans": ""}
        for i, v in trunk.items():
            if v == 1:
                a = allowed.get(i, set())
                out[i] = {"vlan_mode": "trunk", "pvid": native.get(i) or None, "vlans": "all" if len(a) >= 4000 else ranges(a)}
    return out


def read_fdb(ip, c) -> list[tuple[str, int, int | None]]:
    """[(mac, ifIndex, vlan)] for addresses learned on a port. The table index carries the VLAN on every switch we know that has one table per VLAN."""
    base = {snmp.to_int(p): snmp.to_int(i) for p, i in _tab(ip, c, BASEPORT).items()}
    if not base:
        return []  # not a switch
    out, rows = [], _tab(ip, c, FDB_Q) or _tab(ip, c, FDB_Q8) or _tab(ip, c, FDB)
    for k, p in rows.items():
        o = k.split(".")
        if len(o) >= 6 and snmp.to_int(p) > 0:
            v = int(o[-7]) if len(o) >= 7 and o[-7].isdigit() else 0
            out.append((":".join(f"{int(x):02x}" for x in o[-6:]), base.get(snmp.to_int(p), snmp.to_int(p)), v if 1 <= v <= 4094 else None))
    return out


POE = "1.3.6.1.2.1.105.1.3.1.1"


def read_poe(dev, c):
    """Power over Ethernet per switch unit: what the supply can give and what is used. A switch without PoE has no such table."""
    from . import alerting, settings
    total, state, used = (_tab(dev["ip"], c, f"{POE}.{n}") for n in (2, 3, 4))
    rows = [(snmp.to_int(i), float(snmp.to_int(w)), float(snmp.to_int(used.get(i, 0))), {1: "on", 2: "off", 3: "faulty"}.get(snmp.to_int(state.get(i, 0)), "")) for i, w in total.items() if snmp.to_int(w) > 0]
    if not rows:
        return
    for unit, w, uw, st in rows:
        db.ex("INSERT INTO device_poe(device_id,unit,power_w,used_w,state) VALUES (%s,%s,%s,%s,%s) ON CONFLICT (device_id,unit) DO UPDATE SET power_w=EXCLUDED.power_w, used_w=EXCLUDED.used_w, state=EXCLUDED.state, at=now()", (dev["id"], unit, w, uw, st))
    top = max(uw / w * 100 for _, w, uw, _ in rows)
    limit, fp = float(settings.get("poe_warn_pct")), f"poe:{dev['id']}"
    if limit and top >= limit:
        d = db.q1("SELECT * FROM devices WHERE id=%s", (dev["id"],))
        alerting.open_alert(d, "poe_high", "warning", i18n.render(i18n.item("alert.poe_high", dev=d["name"], value=f"{top:.0f}")), fp, top)
    elif top < limit - 5:
        alerting.resolve(fp)


def read_down(ip, c) -> dict[int, float]:
    """{ifIndex: seconds since its state last changed}"""
    try:
        up = snmp.to_int(snmp.get(ip, c, [UPTIME]).get(UPTIME, 0))
    except snmp.SnmpError:
        return {}
    return {snmp.to_int(i): (up - snmp.to_int(v)) / 100 for i, v in _tab(ip, c, IF_CHANGED).items() if 0 <= snmp.to_int(v) <= up}


# ---------- configuration backup ----------
def _pan(text: str) -> dict:
    """PAN-OS, both the brace form (show config running) and the set form."""
    out, path = {}, []

    def put(keys, val):
        names = [k for k in keys if re.fullmatch(r"(?:ethernet\d+/\d+|ae\d+|vlan|loopback|tunnel)(?:\.\d+)?", k)]
        if not names or "interface" not in keys or "zone" in keys or "virtual-router" in keys or "import" in keys:
            return
        x = out.setdefault(names[-1], {"addrs": []})
        if keys[-1] == "ip" and re.match(r"\d+\.\d+\.\d+\.\d+", val):
            x["addrs"].append(val if "/" in val else val + "/32")
            x["vlan_mode"] = "routed"
        elif keys[-1] == "tag" and val.isdigit():
            x["pvid"], x["vlan_mode"] = int(val), "routed"
        elif keys[-1] == "aggregate-group":
            x["lag"], x["vlan_mode"] = val, "member"

    if re.search(r"^set .*\binterface\b", text, re.M):
        for ln in text.splitlines():
            w = ln.split()
            if ln.startswith("set ") and "interface" in w and len(w) > 4:
                put(w[1:-1], w[-1].strip('"'))
        return out
    for ln in text.splitlines():
        s = ln.strip()
        if s.endswith("{"):
            path.append(s[:-1].strip().strip('"'))
        elif s.startswith("}"):
            path and path.pop()
        elif s.endswith(";"):
            k, _, val = s[:-1].partition(" ")
            keys = [w for p in path for w in p.split()]
            put(keys + [k], val.strip('" ')) if val else put(keys, k)
    return out


def parse_config(text: str, profile: str = "") -> dict[str, dict]:
    """{interface name: {addrs, vlan_mode, pvid, vlans, lag}} from a Comware, Huawei, Cisco, Aruba CX or PAN-OS configuration."""
    if "palo" in profile:
        return _pan(text)
    aruba = "aruba" in profile
    out, cur = {}, None
    allowed: dict[str, set | str] = {}
    for raw in (text or "").splitlines():
        s = raw.strip()
        m = re.match(r"interface\s+(?!range)(.+)$", s, re.I)
        if m:
            cur = m.group(1).strip()
            out.setdefault(cur, {"addrs": []})
            allowed.setdefault(cur, set())
            continue
        if not cur or s in ("#", "!") or (raw and not raw[0].isspace() and s):
            cur = None if s in ("#", "!") or (raw and not raw[0].isspace()) else cur
            continue
        x, low = out[cur], s.lower()
        if m := re.match(r"ip(?:v4)? address (\d+\.\d+\.\d+\.\d+)(?:/(\d+)|\s+(\d+(?:\.\d+\.\d+\.\d+)?))", low):
            try:
                x["addrs"].append(str(ipaddress.ip_interface(f"{m.group(1)}/{m.group(2) or m.group(3)}")))
                x["vlan_mode"] = "routed"
            except ValueError:
                pass
        elif re.match(r"(no switchport|port link-mode route|routing)$", low):
            x["vlan_mode"] = "routed"
        elif m := re.match(r"(?:port access vlan|port default vlan|switchport access vlan|vlan access) (\d+)", low):
            x["access"] = int(m.group(1))
        elif m := re.match(r"(?:port link-type|switchport mode) (access|trunk|hybrid)", low):
            x["type"] = m.group(1)
        elif m := re.match(r"(?:port trunk pvid vlan|port trunk native vlan|port hybrid pvid vlan|switchport trunk native vlan|vlan trunk native) (\d+)", low):
            x["native"] = int(m.group(1))
            if aruba:
                x["type"] = "trunk"
        elif m := re.match(r"undo port trunk (?:permit|allow-pass) vlan (.+)", low):
            x["minus"] = expand(m.group(1))
        elif m := re.match(r"(?:port trunk (?:permit|allow-pass) vlan|port hybrid vlan|switchport trunk allowed vlan|vlan trunk allowed)(?: add)? (.+)", low):
            if "all" in m.group(1).split():
                allowed[cur] = "all"
            elif m.group(1) != "none" and allowed[cur] != "all":
                allowed[cur] |= expand(re.sub(r"\b(un)?tagged\b", "", m.group(1)))
            if aruba:
                x["type"] = "trunk"
        elif m := re.match(r"(?:port link-aggregation group|channel-group|lag) (\d+)", low):
            x["lag"] = ("lag" if aruba else "Port-channel" if "cisco" in profile else "Bridge-Aggregation") + m.group(1)
    for n, x in out.items():
        a, typ = allowed[n], x.pop("type", "")
        acc, nat, minus = x.pop("access", None), x.pop("native", None), x.pop("minus", set())
        if typ in ("trunk", "hybrid"):
            # Comware: VLAN 1 is allowed unless it was taken out; Cisco without a list allows all
            if a != "all":
                a = (a | ({1} if "comware" in profile or "h3c" in profile else set())) - minus
                a = "all" if not a and "cisco" in profile else a
            x.update(vlan_mode=typ, pvid=nat or 1, vlans=a if a == "all" else ranges(a))
        elif acc:
            x.update(vlan_mode="access", pvid=acc, vlans="")
        elif not x.get("vlan_mode") and x.get("lag"):
            x["vlan_mode"] = "member"
        elif not x.get("vlan_mode") and re.search(r"\d/\d", n) and "comware" in profile:
            x.update(vlan_mode="access", pvid=1, vlans="")  # Comware leaves the default (access, VLAN 1) out of the configuration
    return out


# ---------- store ----------
SVI = re.compile(r"^(?:vlan-?interface|vlanif|vlan\.?)\s*(\d+)$", re.I)
SUB = re.compile(r"^(?:.*\d/\d+|ae\d+|(?:bridge|route)-aggregation\d+)\.(\d+)$", re.I)


def from_name(name: str) -> dict:
    """Vlan-interface10 and ethernet1/1.100 already say which VLAN they carry."""
    m = SVI.match(name or "")
    if m:
        return {"vlan_mode": "svi", "pvid": int(m.group(1))}
    m = SUB.match(name or "")
    return {"vlan_mode": "routed", "pvid": int(m.group(1))} if m and 1 <= int(m.group(1)) <= 4094 else {}


def merge(name: str, live: dict, conf: dict) -> dict:
    """Live values win; the configuration fills what is missing, and names what SNMP cannot tell apart."""
    out = {"addrs": live.get("addrs") or conf.get("addrs") or [], "vlan_mode": live.get("vlan_mode") or conf.get("vlan_mode") or "",
           "pvid": live.get("pvid") or conf.get("pvid"), "vlans": live.get("vlans") or conf.get("vlans") or "", "lag": live.get("lag") or conf.get("lag") or ""}
    if conf.get("vlans") == "all" and out["vlan_mode"] in ("trunk", "hybrid"):
        out["vlans"] = "all"
    for k, v in from_name(name).items():
        out[k] = v if k == "vlan_mode" or not out[k] else out[k]
    if out["addrs"] and out["vlan_mode"] in ("", "access") and not live.get("vlans"):
        out["vlan_mode"] = "routed"
    if out["vlan_mode"] == "access":
        out["vlans"] = ""
    return out


def _config_of(dev) -> dict:
    from . import configure
    r = db.q1("SELECT content FROM config_snapshots WHERE device_id=%s ORDER BY taken_at DESC LIMIT 1", (dev["id"],))
    text = configure.readable(r["content"]) if r else None
    prof = f"{dev.get('os_profile') or ''} {dev.get('vendor') or ''}".lower()
    return {norm(k): v for k, v in parse_config(text, prof).items()} if text else {}


def refresh(dev: dict, c: dict | None) -> dict:
    """Read one device and store what its ports are. `c` is its SNMP login, or None to use the configuration backup only."""
    from . import porttrack
    did, ip = dev["id"], dev["ip"]
    vendor = f"{dev.get('os_profile') or ''} {dev.get('vendor') or ''}".lower()
    ifs = db.q("SELECT id,if_index,name,descr,oper_up,addrs,vlan_mode,pvid,vlans,lag,port_at,port_live FROM interfaces WHERE device_id=%s", (did,))
    addrs, vl, agg, down, changed = {}, {}, {}, {}, []
    if c:
        addrs, vl = read_ips(ip, c), read_vlans(ip, c, vendor)
        names, down = {r["if_index"]: r["name"] for r in ifs}, read_down(ip, c)
        agg = {snmp.to_int(i): names.get(snmp.to_int(a), "") for i, a in _tab(ip, c, AGG).items() if snmp.to_int(a) and snmp.to_int(a) != snmp.to_int(i)}
    conf = _config_of(dev)
    n = ips = vlans = 0
    with db.tx() as t:
        for r in ifs:
            i = r["if_index"]
            x = merge(r["name"], {**vl.get(i, {}), "addrs": addrs.get(i, []), "lag": agg.get(i, "")}, conf.get(norm(r["name"])) or conf.get(norm(r["descr"])) or {})
            if x["vlan_mode"] or x["addrs"] or x["pvid"] or x["lag"]:
                n += 1
                ips += len(x["addrs"])
                vlans += bool(x["vlan_mode"] or x["pvid"])
            elif not c:
                continue  # the device did not answer: keep what is stored
            x["vlans"], x["lag"], live = x["vlans"][:2000], x["lag"][:64], bool(vl.get(i))
            if r["port_live"] and not live and dev.get("snmp_cred"):  # a switch that is silent for a moment keeps what it said last, the backup may be older
                x.update({k: r[k] for k in ("vlan_mode", "pvid", "vlans", "lag")})
                live = True
            changed += [(r["name"], *d) for d in porttrack.compare(r, x, live, bool(agg), bool(addrs) or not c)]
            t.execute("UPDATE interfaces SET addrs=%s, vlan_mode=%s, pvid=%s, vlans=%s, lag=%s, port_at=now(), port_live=%s, down_since = CASE WHEN oper_up THEN NULL WHEN %s::float8 IS NULL THEN down_since ELSE now() - (%s * interval '1 second') END WHERE id=%s",
                      (x["addrs"], x["vlan_mode"], x["pvid"], x["vlans"], x["lag"], live, down.get(i), down.get(i) or 0, r["id"]))
    porttrack.save(dev, changed)
    if c:
        fdb = read_fdb(ip, c)
        _hints(dev, fdb, ifs)
        porttrack.store_macs(dev, fdb, names)
        read_poe(dev, c)
    return {"ports": len(ifs), "read": n, "ip": sum(len(a) for a in addrs.values()), "vlan": len(vl), "ips": ips, "vlans": vlans, "snmp": bool(c), "config": bool(conf)}


def _hints(dev, fdb, ifs):
    """For links without a port on this side: find the port that learned the neighbour's MAC address."""
    did = dev["id"]
    peers = fdb and db.q("""SELECT CASE WHEN a_dev=%s THEN b_dev ELSE a_dev END id FROM links
                    WHERE (a_dev=%s AND a_port='') OR (b_dev=%s AND b_port='')""", (did, did, did))
    if not peers:
        return
    macs = db.q("SELECT device_id, mac FROM interfaces WHERE device_id = ANY(%s) AND mac <> '' UNION SELECT id, lower(mac) FROM devices WHERE id = ANY(%s) AND coalesce(mac,'') <> ''", ([p["id"] for p in peers],) * 2)
    if not macs:
        return
    fdb, names, hits = {m: i for m, i, _ in fdb}, {r["if_index"]: r["name"] for r in ifs}, defaultdict(lambda: defaultdict(int))
    for m in macs:
        nm = names.get(fdb.get(m["mac"]))
        if nm:
            hits[m["device_id"]][nm] += 1
    for peer, ports in hits.items():
        db.ex("INSERT INTO port_hints(device_id,peer_id,port,seen_at) VALUES (%s,%s,%s,now()) ON CONFLICT (device_id,peer_id) DO UPDATE SET port=EXCLUDED.port, seen_at=now()", (did, peer, max(ports, key=ports.get)))


def due(did: int) -> bool:
    """Once an hour per device, spread out so that a restart does not read every switch at the same moment."""
    now = time.time()
    if did not in _next:
        r = db.q1("SELECT max(port_at) > now() - interval '1 hour' fresh FROM interfaces WHERE device_id=%s", (did,))
        _next[did] = now + random.uniform(0, EVERY) if r and r["fresh"] else 0
    if now < _next[did]:
        return False
    _next[did] = now + EVERY
    return True


# ---------- which port leads to a neighbour ----------
STOP = {"isp", "pmt", "rsvr", "the", "link"}


def _physical(p):
    return bool(re.search(r"\d/\d|^eth\d|^ether\d", p["name"], re.I)) and "." not in p["name"].split("/")[-1]


def guess(peer: dict, ports: list[dict], taken: set, hint: str = "", others: list[dict] = ()) -> tuple[str, str]:
    """(port, how) for a link whose port is unknown. Only an unambiguous answer counts: a wrong port is worse than none.
    how: mac = its MAC was learned there, address = its IP is in the port's subnet, description = the port description names it."""
    free = [p for p in ports if p["name"] not in taken]
    if hint and any(p["name"] == hint for p in free):
        return hint, "mac"
    try:
        ip = ipaddress.ip_address(peer["ip"])
        m = [p for p in free if any(ip in ipaddress.ip_interface(a).network and ipaddress.ip_interface(a).network.prefixlen >= 24 for a in p.get("addrs") or [])]
        if len(m) == 1:
            return m[0]["name"], "address"
    except ValueError:
        pass
    phys = [p for p in free if _physical(p) and (p.get("purpose") or p.get("alias"))]
    txt = lambda p: re.sub(r"[^a-z0-9]", "", f"{p.get('alias') or ''} {p.get('purpose') or ''}".lower())
    one = lambda l: l[0]["name"] if len(l) == 1 else next((x[0]["name"] for x in [[p for p in l if p.get("oper_up")]] if len(x) == 1), "")
    role, name = peer.get("role") or "", (peer.get("name") or "").lower()
    if name and (r := one([p for p in phys if len(name) > 5 and re.sub(r"[^a-z0-9]", "", name) in txt(p)])):
        return r, "description"
    if role == "interchange" or name.startswith("isp"):
        carrier = [w for w in re.split(r"[^a-z0-9]+", name) if len(w) >= 3 and w not in STOP and w not in re.sub(r"[^a-z0-9 ]", "", (peer.get("site") or "").lower())][:1]
        if carrier and (r := one([p for p in phys if carrier[0] in txt(p)])):
            return r, "description"
        # a port that only says 'Internet' belongs to the one provider that no other port names
        if carrier and carrier[0] in ("astinet", "telkom", "indihome"):
            rest = [p for p in phys if re.search(r"internet|telkom", txt(p)) and not any(o in txt(p) for o in others)]
            if r := one(rest):
                return r, "description"
    if role == "core" and (r := one([p for p in phys if "core" in txt(p)]) or one([p for p in phys if txt(p) in ("lan", "tolan")])):
        return r, "description"
    if re.search(r"-bw-", name) and (r := one([p for p in phys if re.search(r"sangfor|bandwidth|bwm", txt(p))])):
        return r, "description"
    return "", ""


def fill_links(links: list[dict], devs: dict) -> list[dict]:
    """Drop a port-less link when the same pair also has one with ports, add the guessed ports and the facts of both ports."""
    named = {(l["a"], l["b"]) for l in links if l["a_port"] or l["b_port"]}
    links = [l for l in links if l["a_port"] or l["b_port"] or l.get("label") or (l["a"], l["b"]) not in named]
    ids = list({i for l in links for i in (l["a"], l["b"])})
    ports, hints = defaultdict(list), {}
    for r in db.q("SELECT id,device_id,name,mac,alias,purpose,speed_bps,oper_up,admin_up,addrs,vlan_mode,pvid,vlans,lag FROM interfaces WHERE device_id = ANY(%s)", (ids,)):
        ports[r["device_id"]].append(r)
    for r in db.q("SELECT device_id,peer_id,port FROM port_hints WHERE device_id = ANY(%s)", (ids,)):
        hints[(r["device_id"], r["peer_id"])] = r["port"]
    taken = defaultdict(set)
    for l in links:
        taken[l["a"]].add(l["a_port"])
        taken[l["b"]].add(l["b_port"])
    index = {d: {norm(p["name"]): p for p in ps} for d, ps in ports.items()}
    hexa = lambda v: re.sub(r"[^0-9a-f]", "", (v or "").lower())
    macs = {d: {hexa(p["mac"]): p["name"] for p in ps if p["mac"]} for d, ps in ports.items()}
    for l in links:  # some devices announce a port by its MAC address: show the port's name, or nothing rather than the address
        for me in ("a", "b"):
            if re.fullmatch(r"([0-9A-Fa-f]{2}[ :-]?){6}", l[me + "_port"] or ""):
                l[me + "_port"] = macs.get(l[me], {}).get(hexa(l[me + "_port"]), "")
    for l in links:
        for me, peer in (("a", "b"), ("b", "a")):
            pk, how = me + "_port", "lldp" if l["proto"] in ("lldp", "cdp") else "manual"
            if not l[pk] and l[me] in devs and l[peer] in devs:
                rivals = [w for o in links if l[me] in (o["a"], o["b"]) for w in re.split(r"[^a-z]+", devs[o["b"] if o["a"] == l[me] else o["a"]]["name"].lower()) if len(w) > 4 and w != "astinet"]
                l[pk], how = guess(devs[l[peer]], ports[l[me]], taken[l[me]], hints.get((l[me], l[peer]), ""), rivals)
                taken[l[me]].add(l[pk])
            l[me + "_src"] = how if l[pk] else ""
            l[me + "_if"] = index.get(l[me], {}).get(norm(l[pk])) if l[pk] else None
        l["issues"] = check(l["a_if"], l["b_if"])
    return links


def check(a, b) -> list[dict]:
    """What does not agree between the two ends of a cable."""
    if not a or not b:
        return []
    out = []
    if a["speed_bps"] and b["speed_bps"] and a["oper_up"] and b["oper_up"] and a["speed_bps"] != b["speed_bps"]:
        out.append({"code": "speed"})
    ma, mb = a["vlan_mode"], b["vlan_mode"]
    if ma in ("access", "trunk") and mb in ("access", "trunk"):
        if ma != mb:
            out.append({"code": "mode"})
        elif (a["pvid"] or 0) != (b["pvid"] or 0):
            out.append({"code": "native" if ma == "trunk" else "access"})
        if ma == mb == "trunk" and a["vlans"] and b["vlans"] and "all" not in (a["vlans"], b["vlans"]):
            diff = expand(a["vlans"]) ^ expand(b["vlans"])
            if diff:
                out.append({"code": "allowed", "vlans": ranges(diff)})
    return out
