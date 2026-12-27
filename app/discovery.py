"""Device discovery (ping sweep + SNMP probe, vendor detected from the standard sysObjectID)
and automatic topology (LLDP and CDP neighbour tables, resolved against known devices)."""
import ipaddress, re, socket, threading, time, uuid
from concurrent.futures import ThreadPoolExecutor
from . import config, db, netutil, oui, security, snmp, settings, topology

log = config.log
JOBS: dict = {}
_jobs_lock = threading.Lock()
_MAX_JOBS = 100
LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"
LLDP_ADDR = "1.0.8802.1.1.2.1.4.2.1.3"
LLDP_LOC = "1.0.8802.1.1.2.1.3.7.1"
CDP = "1.3.6.1.4.1.9.9.23.1.2.1.1"
IFNAME, IFDESCR = "1.3.6.1.2.1.31.1.1.1.1", "1.3.6.1.2.1.2.2.1.2"


def norm(n: str) -> str:
    return (n or "").strip().lower().split(".")[0]


# ---------- discovery scan ----------
def _job(kind, site: str = ""):
    jid = uuid.uuid4().hex[:10]
    now = time.time()
    with _jobs_lock:
        if len(JOBS) >= _MAX_JOBS:
            for k in [k for k, j in list(JOBS.items()) if j["state"] != "running" and now - j["started"] > 3600]:
                JOBS.pop(k, None)
            while len(JOBS) >= _MAX_JOBS:
                JOBS.pop(next(iter(JOBS)))
        JOBS[jid] = {"id": jid, "kind": kind, "site": site, "state": "running", "done": 0, "total": 0, "found": [], "error": None, "started": now}
    return jid


def classify(sysoid: str, descr: str):
    m = re.search(r"1\.3\.6\.1\.4\.1\.(\d+)", sysoid or "")
    ent = int(m.group(1)) if m else None
    row = db.q1("SELECT vendor, os_profile FROM vendor_map WHERE enterprise=%s", (ent,)) if ent else None
    return (row["vendor"], row["os_profile"] or "generic") if row else ("", "generic")


def guess_role(descr: str, services: int, nports: int):
    d = (descr or "").lower()
    if re.search(r"firewall|pan-os|fortigate|asa|palo", d):
        return "firewall"
    if re.search(r"access point|\bap[- ]?\d|wireless", d):
        return "ap"
    if services & 0x4 and nports >= 24:
        return "access"
    if services & 0x4 and nports >= 8:
        return "distribution"
    if services & 0x4:
        return "router"
    return "other"


SERVICES = {22: "ssh", 23: "telnet", 80: "http", 443: "https", 445: "smb", 554: "rtsp", 1883: "mqtt", 3389: "rdp", 5900: "vnc",
            8000: "hik-sdk", 8554: "rtsp-alt", 8883: "mqtts", 9100: "print", 502: "modbus", 37777: "dahua"}
# short names for the makers that decide the type of a found device; every other maker comes from oui.py
OUI = {"44:19:b6": "Hikvision", "bc:ad:28": "Hikvision", "c0:56:e3": "Hikvision", "3c:ef:8c": "Dahua", "90:02:a9": "Dahua", "00:40:8c": "Axis", "ac:cc:8e": "Axis",
       "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi", "24:0a:c4": "Espressif", "30:ae:a4": "Espressif"}


def arp_mac(ip: str) -> str:
    """MAC from the kernel ARP table. Only filled for hosts on the same layer-2 segment as the NODE host."""
    try:
        with open("/proc/net/arp", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()[1:]
        for line in lines:
            cols = line.split()
            if len(cols) >= 4 and cols[0] == ip and cols[3] != "00:00:00:00:00:00":
                return cols[3].lower()
    except OSError:
        pass
    return ""


def open_ports(ip: str):
    out = []
    for p in SERVICES:
        try:
            with socket.create_connection((ip, p), timeout=0.5):
                out.append(p)
        except ConnectionRefusedError:
            continue  # refused means the host is alive, but the port is closed
        except OSError:
            continue
    return out


def classify_endpoint(ports: list, hostname: str, vendor: str):
    """(category, role) from open services and names. A guess: the person confirms it when adding the device."""
    s, h, v = set(ports), (hostname or "").lower(), (vendor or "").lower()
    if s & {554, 8554, 37777, 8000} or v in ("hikvision", "dahua", "axis"):
        return "cctv", ("nvr" if re.search(r"nvr|dvr|vms|record", h) else "camera")
    if s & {3389, 445}:
        return "pc", ("server" if re.search(r"srv|svr|server|dc\d|sql|app\d", h) else "pc")
    if s & {1883, 8883, 502} or v in ("espressif", "raspberry pi"):
        return "iot", ("controller" if 502 in s else "sensor")
    if s & {22, 80, 443, 9100}:
        return "other", "other"
    return "other", "other"


def probe(ip: str, creds: list, known_ips: set | None = None):
    ok, ms, _ = netutil.ping(ip, 1, 1)
    ports = open_ports(ip)  # PCs often drop ping, so open services also count as alive
    if not ok and not ports:
        return None
    mac = arp_mac(ip)
    vendor = OUI.get(mac[:8], "") or oui.vendor(mac)
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except OSError:
        hostname = ""
    base = {"ip": ip, "ping_ms": ms, "snmp": False, "ports": ports, "services": [SERVICES[p] for p in ports], "hostname": hostname, "mac": mac, "vendor": vendor}
    for cid, c in creds:
        try:
            g = snmp.get(ip, c, ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.7.0"], timeout=8)
        except snmp.SnmpError:
            continue
        if not g:
            continue
        descr, oid, name = g.get("1.3.6.1.2.1.1.1.0", ""), g.get("1.3.6.1.2.1.1.2.0", ""), g.get("1.3.6.1.2.1.1.5.0", "")
        v, prof = classify(oid, descr)
        try:
            nports = len(snmp.table(ip, c, "1.3.6.1.2.1.2.2.1.1", 15))
        except snmp.SnmpError:
            nports = 0
        base.update(snmp=True, cred_id=cid, sys_name=name, sys_descr=descr[:300], sys_oid=oid, vendor=v or vendor, os_profile=prof, nports=nports,
                    category="network", role=guess_role(descr, snmp.to_int(g.get("1.3.6.1.2.1.1.7.0")), nports), model=snmp.model_of(descr))
        break
    if not base["snmp"]:
        base["category"], base["role"] = classify_endpoint(ports, hostname, vendor)
        base["check_port"] = next((p for p in (554, 3389, 445, 1883, 443, 80, 22) if p in ports), None)
    base["known"] = (ip in known_ips) if known_ips is not None else bool(db.q1("SELECT 1 FROM devices WHERE ip=%s", (ip,)))
    return base


MAX_HOSTS = 2048


def expand(target: str, limit: int = MAX_HOSTS):
    """'10.1.2.0/24' or '10.1.2.10-10.1.2.50' or '10.1.2.10-50' -> list of host addresses (bounded before allocation)."""
    t = target.strip()
    if "-" in t:
        a, b = [x.strip() for x in t.split("-", 1)]
        lo = ipaddress.ip_address(a)
        hi = ipaddress.ip_address(b if ("." in b or ":" in b) else a.rsplit(".", 1)[0] + "." + b)
        if hi < lo:
            raise ValueError("The range ends before it starts")
        count = int(hi) - int(lo) + 1
        if count > limit:
            raise ValueError(f"Too many addresses ({count}, max {limit}). Split the scan.")
        return [str(ipaddress.ip_address(i)) for i in range(int(lo), int(hi) + 1)]
    net = ipaddress.ip_network(t, strict=False)
    count = max(1, net.num_addresses - 2) if net.num_addresses > 2 else 1
    if count > limit:
        raise ValueError(f"Too many addresses ({count}, max {limit}). Split the scan.")
    return [str(h) for h in net.hosts()] if net.num_addresses > 2 else [str(net.network_address)]


def all_documented(hosts) -> bool:
    """True when every address is inside a registered subnet or belongs to a registered device."""
    nets = [ipaddress.ip_network(r["cidr"]) for r in db.q("SELECT cidr::text cidr FROM subnets")]
    known = {r["ip"] for r in db.q("SELECT ip FROM devices")}
    return all(h in known or any((a := ipaddress.ip_address(h)).version == n.version and a in n for n in nets) for h in hosts)


def scan(targets: list, cred_ids: list, jid: str, register: bool, user: str):
    job = JOBS[jid]
    try:
        hosts_map = {}
        for t in targets:
            for h in expand(t):
                hosts_map[h] = None
                if len(hosts_map) > MAX_HOSTS:
                    raise ValueError(f"Too many addresses (>{MAX_HOSTS}, max {MAX_HOSTS}). Split the scan.")
        hosts = list(hosts_map)
        creds = [(r["id"], security.dec(r["data_enc"])) for r in db.q("SELECT id,data_enc FROM credentials WHERE kind='snmp' AND id = ANY(%s) ORDER BY id", (cred_ids,))]
        known_ips = {r["ip"] for r in db.q("SELECT ip FROM devices")}
        job["total"] = len(hosts)
        done_lock = threading.Lock()

        def one(h):
            try:
                r = probe(h, creds, known_ips)
            finally:
                with done_lock:
                    job["done"] += 1
            if r:
                with done_lock:
                    job["found"].append(r)
        with ThreadPoolExecutor(max_workers=24) as ex:
            list(ex.map(one, hosts))
        job["found"].sort(key=lambda r: ipaddress.ip_address(r["ip"]))
        new = 0
        for r in job["found"]:
            # every live host refreshes its IPAM record; unknown ones are added as 'discovered' so nobody has to type them
            hit = db.ex("UPDATE ips SET last_seen=now(), mac=CASE WHEN %s<>'' THEN %s ELSE mac END WHERE ip=%s RETURNING id", (r["mac"], r["mac"], r["ip"]))
            if not hit and register and not r["known"]:
                db.ex("INSERT INTO ips(ip,hostname,mac,status,note,source,last_seen) VALUES (%s,%s,%s,'discovered',%s,'discovery',now()) ON CONFLICT DO NOTHING",
                      (r["ip"], r["hostname"], r["mac"], ", ".join(r["services"])[:200]))
                new += 1
        job["registered"] = new
        job["state"] = "done"
        db.ex("INSERT INTO audit(username,action,target,detail) VALUES (%s,'discovery.done',%s,%s)",
              (user, ", ".join(targets)[:200], f"{len(hosts)} addresses, {len(job['found'])} alive, {sum(1 for r in job['found'] if not r['known'])} not in inventory, {new} added to IPAM"))
    except Exception as e:
        job["state"], job["error"] = "error", str(e)


def start_scan(targets, cred_ids, register=True, user="", site: str = ""):
    jid = _job("scan", site=site)
    threading.Thread(target=scan, args=(targets, cred_ids, jid, register, user), daemon=True).start()
    return jid


# ---------- LLDP / CDP ----------
def _local_ports(ip, c, timeout=10, req_timeout=2, retries=1):
    """ifIndex -> name map, preferring ifName."""
    names = snmp.table(ip, c, IFNAME, timeout=timeout, req_timeout=req_timeout, retries=retries)
    if names:
        return names
    return snmp.table(ip, c, IFDESCR, timeout=timeout, req_timeout=req_timeout, retries=retries)


def _cached_ports_map() -> dict[int, dict[str, str]]:
    out: dict[int, dict[str, str]] = {}
    for r in db.q("SELECT device_id, if_index, name FROM interfaces WHERE name <> ''"):
        out.setdefault(r["device_id"], {})[str(r["if_index"])] = r["name"]
    return out


def _pick_remote_port(pid_val: str, pdesc_val: str) -> str:
    """Prefer the real LLDP port ID (e.g. '1/1/1', 'GigabitEthernet1/0/3') over free-text descriptions ('Link to SWCore')."""
    p, d = (pid_val or "").strip(), (pdesc_val or "").strip()
    if p and not snmp.mac(p):
        return p
    return d or p


def read_neighbors(ip, c, cached_ports: dict[str, str] | None = None, fast: bool = False):
    """Return [{local, name, port, ip, mac, proto}] from LLDP, plus CDP when present.
    Fails fast on unreachable SNMP targets and skips empty tables / redundant interface walks."""
    wt = 8 if fast else 12
    rt = 2
    ret = 0 if fast else 1
    # Quick SNMP liveness check (~2s max) so dead/blocked devices never stall 10+ walks
    snmp.get(ip, c, ["1.3.6.1.2.1.1.3.0"], timeout=5, req_timeout=2, retries=0)

    out = []
    ifn = dict(cached_ports or {})
    ifn_fetched = False

    def _port_name(lp: str, loc: dict | None = None) -> str:
        nonlocal ifn, ifn_fetched
        if lp in ifn:
            return ifn[lp]
        if loc and (loc.get(lp, {}).get("desc") or loc.get(lp, {}).get("id")):
            return loc[lp].get("desc") or loc[lp].get("id")
        if not ifn_fetched:
            ifn_fetched = True
            try:
                ifn.update(_local_ports(ip, c, timeout=wt, req_timeout=rt, retries=ret))
            except snmp.SnmpError:
                pass
        return ifn.get(lp) or (loc.get(lp, {}).get("desc") if loc else "") or (loc.get(lp, {}).get("id") if loc else "") or lp

    # LLDP: probe sysName & portId first; skip remaining 5 walks when no LLDP neighbors exist
    try:
        sname = snmp.table(ip, c, f"{LLDP_REM}.9", timeout=wt, req_timeout=rt, retries=ret)
        pid = snmp.table(ip, c, f"{LLDP_REM}.7", timeout=wt, req_timeout=rt, retries=ret)
        keys = sname.keys() | pid.keys()
        if keys:
            chassis = snmp.table(ip, c, f"{LLDP_REM}.5", timeout=wt, req_timeout=rt, retries=ret)
            pdesc = snmp.table(ip, c, f"{LLDP_REM}.8", timeout=wt, req_timeout=rt, retries=ret)
            addr = {}
            try:
                for suffix in snmp.table(ip, c, LLDP_ADDR, timeout=wt, req_timeout=rt, retries=ret):
                    parts = suffix.split(".")
                    if len(parts) >= 9 and parts[3] == "1" and parts[4] == "4":
                        addr[".".join(parts[:3])] = ".".join(parts[5:9])
            except snmp.SnmpError:
                pass
            loc = {}
            need_loc = any((idx.split(".") + ["", ""])[1] not in ifn for idx in keys)
            if need_loc:
                for col, key in ((4, "desc"), (3, "id")):
                    try:
                        for idx, v in snmp.table(ip, c, f"{LLDP_LOC}.{col}", timeout=wt, req_timeout=rt, retries=ret).items():
                            loc.setdefault(idx, {})[key] = v
                    except snmp.SnmpError:
                        pass
            for idx in keys:
                tm, lp, ri = (idx.split(".") + ["", "", ""])[:3]
                lpn = _port_name(lp, loc)
                out.append(dict(local=lpn, name=sname.get(idx, ""), port=_pick_remote_port(pid.get(idx, ""), pdesc.get(idx, "")),
                                ip=addr.get(idx, ""), mac=snmp.mac(chassis.get(idx, "")), proto="lldp"))
    except snmp.SnmpError:
        pass

    # CDP: probe deviceId first; skip port & address walks when no CDP neighbors exist
    try:
        dev_id = snmp.table(ip, c, f"{CDP}.6", timeout=wt, req_timeout=rt, retries=ret)
        if dev_id:
            port = snmp.table(ip, c, f"{CDP}.7", timeout=wt, req_timeout=rt, retries=ret)
            address = snmp.table(ip, c, f"{CDP}.4", timeout=wt, req_timeout=rt, retries=ret)
            for idx, name in dev_id.items():
                raw = re.sub(r"[^0-9a-fA-F]", "", address.get(idx, ""))
                nip = ".".join(str(int(raw[i:i + 2], 16)) for i in range(0, 8, 2)) if len(raw) == 8 else ""
                lp = idx.split(".")[0]
                out.append(dict(local=_port_name(lp), name=name, port=port.get(idx, ""), ip=nip, mac="", proto="cdp"))
    except snmp.SnmpError:
        pass

    return out


def resolve(n: dict, devs: list, macs: dict):
    if n["ip"]:
        for d in devs:
            if d["ip"] == n["ip"]:
                return d["id"]
    nm = norm(n["name"])
    if nm:
        for d in devs:
            if norm(d["name"]) == nm or norm(d["sys_name"]) == nm:
                return d["id"]
    if n["mac"] and n["mac"] in macs:
        return macs[n["mac"]]
    return None


def _looks_descr(port: str) -> bool:
    return " " in (port or "").strip()


def _moved(did: int, port: str, new: int, here: set):
    """Another device answers on a port that led somewhere else until now: write it down, uplinks do not move by themselves."""
    from . import porttrack
    old = db.q1("""SELECT d.id, d.name FROM links l JOIN devices d ON d.id = CASE WHEN l.a_dev=%s THEN l.b_dev ELSE l.a_dev END WHERE l.proto IN ('lldp','cdp') AND d.id <> %s
                   AND ((l.a_dev=%s AND l.a_port=%s) OR (l.b_dev=%s AND l.b_port=%s)) ORDER BY l.last_seen DESC LIMIT 1""", (did, new, did, port, did, port)) if port else None
    if old and old["id"] not in here:
        porttrack.save({"id": did}, [(port, "neighbour", old["name"], db.q1("SELECT name FROM devices WHERE id=%s", (new,))["name"])])


def store(did: int, nbrs: list, devs: list, macs: dict, set_src: bool = False):
    seen_links, seen_un = 0, 0
    found = [(n, resolve(n, devs, macs)) for n in nbrs]
    here: dict[str, set] = {}
    for n, other in found:
        here.setdefault((n["local"] or "").strip(), set()).add(other)
    for n, other in found:
        if other and other != did:
            a, b = (did, other) if did < other else (other, did)
            lp = (n["local"] or "").strip()
            rp = (n["port"] or "").strip()
            ap, bp = (lp, rp) if did == a else (rp, lp)
            # a link already learnt from the other side (ports swapped or description-style) is refreshed instead of duplicated
            ex = db.q1(
                """SELECT id, a_port, b_port FROM links WHERE a_dev=%s AND b_dev=%s AND (
                       (a_port<>'' AND a_port=%s) OR (b_port<>'' AND b_port=%s) OR
                       (a_port<>'' AND b_port<>'' AND a_port=%s AND b_port=%s) OR
                       (a_port='' AND b_port='' AND %s='' AND %s='') OR
                       (proto IN ('lldp','cdp') AND (a_port LIKE '%% %%' OR b_port LIKE '%% %%'))
                   ) ORDER BY id LIMIT 1""",
                (a, b, ap, bp, bp, ap, ap, bp),
            )
            if ex:
                nap = ap if (ap and (not ex["a_port"] or (_looks_descr(ex["a_port"]) and not _looks_descr(ap)))) else ex["a_port"]
                nbp = bp if (bp and (not ex["b_port"] or (_looks_descr(ex["b_port"]) and not _looks_descr(bp)))) else ex["b_port"]
                src_sql = "%s" if set_src else "COALESCE(src_dev, %s)"
                try:
                    db.ex(f"UPDATE links SET last_seen=now(), a_port=%s, b_port=%s, src_dev={src_sql} WHERE id=%s", (nap, nbp, did, ex["id"]))
                except Exception:
                    db.ex(f"UPDATE links SET last_seen=now(), src_dev={src_sql} WHERE id=%s", (did, ex["id"]))
            else:
                db.ex("INSERT INTO links(a_dev,a_port,b_dev,b_port,proto,src_dev) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", (a, ap, b, bp, n["proto"], did))
                _moved(did, lp, other, here[lp])
            seen_links += 1
        elif not other and (n["name"] or n["ip"]):
            db.ex("""INSERT INTO unmanaged_neighbors(device_id,local_port,remote_name,remote_port,remote_ip,remote_mac,proto) VALUES (%s,%s,%s,%s,%s,%s,%s)
                     ON CONFLICT (device_id,local_port,remote_name,remote_port) DO UPDATE SET last_seen=now(), remote_ip=EXCLUDED.remote_ip""",
                  (did, n["local"], n["name"], n["port"], n["ip"], n["mac"], n["proto"]))
            seen_un += 1
    return seen_links, seen_un


def _load_cred_map(cred_ids: list[int]) -> dict[int, dict]:
    cred_map = {}
    if not cred_ids:
        return cred_map
    for r in db.q("SELECT id, data_enc FROM credentials WHERE id = ANY(%s)", (cred_ids,)):
        try:
            cred_map[r["id"]] = security.dec(r["data_enc"])
        except Exception:
            pass
    return cred_map


def discover_links(jid: str | None = None):
    """Walk every reachable SNMP device in parallel and refresh its LLDP / CDP links. Logical links (proto sdwan, site) are not touched."""
    job = JOBS.get(jid) if jid else None
    devs = db.q("SELECT id,name,ip,sys_name,status,snmp_cred FROM devices WHERE enabled")
    macs = {r["mac"]: r["device_id"] for r in db.q("SELECT mac, device_id FROM interfaces WHERE mac <> ''")}
    ports_by_dev = _cached_ports_map()
    real = [d for d in devs if d["snmp_cred"] and d["status"] != "down"]
    cred_map = _load_cred_map(sorted({d["snmp_cred"] for d in real}))
    if job:
        job["total"] = len(real)
    tot_l = tot_u = 0

    def _probe(d):
        c = cred_map.get(d["snmp_cred"])
        if not c:
            return d, [], "missing_cred"
        try:
            return d, read_neighbors(d["ip"], c, cached_ports=ports_by_dev.get(d["id"]), fast=False), None
        except Exception as e:
            log.warning("neighbour discovery failed on %s: %s", d["name"], e)
            return d, [], str(e)

    if real:
        with ThreadPoolExecutor(max_workers=min(10, len(real))) as ex:
            for d, nbrs, err in ex.map(_probe, real):
                if not err and nbrs:
                    l, u = store(d["id"], nbrs, devs, macs, set_src=False)
                    tot_l, tot_u = tot_l + l, tot_u + u
                if job:
                    job["done"] += 1
    # links not seen for 3 rounds disappear; unmanaged neighbours older than 7 days too
    iv = float(settings.get("discovery_interval_hours"))
    db.ex("DELETE FROM links l USING devices a, devices b WHERE l.a_dev=a.id AND l.b_dev=b.id AND l.proto IN ('lldp','cdp') AND l.last_seen < now() - (%s * interval '1 hour')", (iv * 3,))
    db.ex("DELETE FROM unmanaged_neighbors WHERE last_seen < now() - interval '7 days'")
    inferred = topology.infer_links()
    if job:
        job.update(state="done", links=tot_l + inferred, unmanaged=tot_u)
    return tot_l + inferred, tot_u


def auto_connect_links(site: str = "", device_id: int | None = None) -> dict:
    """Directly discover LLDP/CDP links for one device, one site, or all enabled devices, plus inferred logical links."""
    devs = db.q("SELECT id,name,ip,sys_name,site,status,snmp_cred FROM devices WHERE enabled")
    macs = {r["mac"]: r["device_id"] for r in db.q("SELECT mac, device_id FROM interfaces WHERE mac <> ''")}
    ports_by_dev = _cached_ports_map()
    if device_id is not None:
        targets = [d for d in devs if d["id"] == device_id]
    elif site:
        targets = [d for d in devs if (d["site"] or "") == site]
    else:
        targets = list(devs)

    unsupported = [d for d in targets if not d["snmp_cred"]]
    # Skip devices already known DOWN during bulk scan (still probe when user explicitly picks 1 device)
    offline = [d for d in targets if d["snmp_cred"] and d["status"] == "down" and device_id is None]
    supported = [d for d in targets if d["snmp_cred"] and (d["status"] != "down" or device_id is not None)]
    cred_map = _load_cred_map(sorted({d["snmp_cred"] for d in supported}))

    def _probe(d):
        c = cred_map.get(d["snmp_cred"])
        if not c:
            return d, [], "SNMP credential invalid (re-save in Admin > Credentials)"
        try:
            return d, read_neighbors(d["ip"], c, cached_ports=ports_by_dev.get(d["id"]), fast=True), None
        except Exception as e:
            log.warning("auto-connect neighbour discovery failed on %s: %s", d["name"], e)
            return d, [], str(e)

    tot_l = tot_u = 0
    no_neighbors = []
    if supported:
        with ThreadPoolExecutor(max_workers=min(10, len(supported))) as ex:
            for d, nbrs, err in ex.map(_probe, supported):
                if err:
                    no_neighbors.append({"id": d["id"], "name": d["name"], "ip": d["ip"], "site": d["site"] or "", "error": err})
                    continue
                l, u = store(d["id"], nbrs, devs, macs, set_src=(device_id is not None))
                tot_l += l
                tot_u += u
                if l == 0:
                    no_neighbors.append({"id": d["id"], "name": d["name"], "ip": d["ip"], "site": d["site"] or ""})

    inferred = topology.infer_links()
    return {
        "ok": True,
        "links": tot_l + inferred,
        "lldp_cdp_links": tot_l,
        "inferred_links": inferred,
        "unmanaged": tot_u,
        "scanned": len(supported),
        "unsupported": [{"id": d["id"], "name": d["name"], "ip": d["ip"], "site": d["site"] or ""} for d in unsupported],
        "offline": [{"id": d["id"], "name": d["name"], "ip": d["ip"], "site": d["site"] or ""} for d in offline],
        "no_neighbors": no_neighbors,
    }


def start_links():
    jid = _job("links")
    threading.Thread(target=lambda: _guard(jid), daemon=True).start()
    return jid


def _guard(jid):
    try:
        discover_links(jid)
    except Exception as e:
        JOBS[jid].update(state="error", error=str(e))
