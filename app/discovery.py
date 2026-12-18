"""Device discovery (ping sweep + SNMP probe, vendor detected from the standard sysObjectID)
and automatic topology (LLDP and CDP neighbour tables, resolved against known devices)."""
import ipaddress, re, socket, threading, time, uuid
from concurrent.futures import ThreadPoolExecutor
from . import config, db, netutil, security, snmp, settings, topology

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
# shortcut: tiny MAC vendor hint list (first 3 bytes), only to label cameras and IoT boards. Upgrade to a full OUI file when needed.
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
    vendor = OUI.get(mac[:8], "")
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
                    category="network", role=guess_role(descr, snmp.to_int(g.get("1.3.6.1.2.1.1.7.0")), nports), model=(descr.split("\n")[0][:60]))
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
def _local_ports(ip, c):
    """ifIndex -> name map, preferring ifName."""
    names = snmp.table(ip, c, IFNAME)
    descr = snmp.table(ip, c, IFDESCR)
    return {i: names.get(i) or descr.get(i) or f"if{i}" for i in set(names) | set(descr)}


def read_neighbors(ip, c):
    """Return [{local, name, port, ip, mac, proto}] from LLDP, plus CDP when present."""
    out = []
    ifn = _local_ports(ip, c)
    try:
        loc = {}
        for col, key in ((4, "desc"), (3, "id")):
            for idx, v in snmp.table(ip, c, f"{LLDP_LOC}.{col}").items():
                loc.setdefault(idx, {})[key] = v
        cols = {k: snmp.table(ip, c, f"{LLDP_REM}.{n}") for k, n in (("chassis", 5), ("pid", 7), ("pdesc", 8), ("sname", 9))}
        addr = {}
        for suffix in snmp.table(ip, c, LLDP_ADDR):
            parts = suffix.split(".")
            if len(parts) >= 9 and parts[3] == "1" and parts[4] == "4":
                addr[".".join(parts[:3])] = ".".join(parts[5:9])
        for idx in cols["sname"].keys() | cols["pid"].keys():
            tm, lp, ri = (idx.split(".") + ["", "", ""])[:3]
            lpn = ifn.get(lp) or loc.get(lp, {}).get("desc") or loc.get(lp, {}).get("id") or lp
            out.append(dict(local=lpn, name=cols["sname"].get(idx, ""), port=cols["pdesc"].get(idx) or cols["pid"].get(idx, ""),
                            ip=addr.get(idx, ""), mac=snmp.mac(cols["chassis"].get(idx, "")), proto="lldp"))
    except snmp.SnmpError:
        pass
    try:
        dev_id, port, address = snmp.table(ip, c, f"{CDP}.6"), snmp.table(ip, c, f"{CDP}.7"), snmp.table(ip, c, f"{CDP}.4")
        for idx, name in dev_id.items():
            raw = re.sub(r"[^0-9a-fA-F]", "", address.get(idx, ""))
            nip = ".".join(str(int(raw[i:i + 2], 16)) for i in range(0, 8, 2)) if len(raw) == 8 else ""
            out.append(dict(local=ifn.get(idx.split(".")[0], idx), name=name, port=port.get(idx, ""), ip=nip, mac="", proto="cdp"))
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


def store(did: int, nbrs: list, devs: list, macs: dict):
    seen_links, seen_un = 0, 0
    for n in nbrs:
        other = resolve(n, devs, macs)
        if other and other != did:
            a, b = (did, other) if did < other else (other, did)
            lp = n["local"]
            rp = n["port"]
            ap, bp = (lp, rp) if did == a else (rp, lp)
            # a link already learnt from the other side (ports swapped) is refreshed instead of duplicated
            ex = db.q1(
                """SELECT id FROM links WHERE a_dev=%s AND b_dev=%s AND (
                       (a_port<>'' AND a_port=%s) OR (b_port<>'' AND b_port=%s) OR
                       (a_port<>'' AND b_port<>'' AND a_port=%s AND b_port=%s) OR
                       (a_port='' AND b_port='' AND %s='' AND %s='')
                   ) LIMIT 1""",
                (a, b, ap, bp, bp, ap, ap, bp),
            )
            if ex:
                db.ex("UPDATE links SET last_seen=now(), a_port=CASE WHEN a_port='' THEN %s ELSE a_port END, b_port=CASE WHEN b_port='' THEN %s ELSE b_port END WHERE id=%s", (ap, bp, ex["id"]))
            else:
                db.ex("INSERT INTO links(a_dev,a_port,b_dev,b_port,proto) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", (a, ap, b, bp, n["proto"]))
            seen_links += 1
        elif not other and (n["name"] or n["ip"]):
            db.ex("""INSERT INTO unmanaged_neighbors(device_id,local_port,remote_name,remote_port,remote_ip,remote_mac,proto) VALUES (%s,%s,%s,%s,%s,%s,%s)
                     ON CONFLICT (device_id,local_port,remote_name,remote_port) DO UPDATE SET last_seen=now(), remote_ip=EXCLUDED.remote_ip""",
                  (did, n["local"], n["name"], n["port"], n["ip"], n["mac"], n["proto"]))
            seen_un += 1
    return seen_links, seen_un


def discover_links(jid: str | None = None):
    """Walk every SNMP device and refresh its LLDP / CDP links. Logical links (proto sdwan, site) are not touched."""
    job = JOBS.get(jid) if jid else None
    devs = db.q("SELECT id,name,ip,sys_name,snmp_cred FROM devices WHERE enabled")
    macs = {r["mac"]: r["device_id"] for r in db.q("SELECT mac, device_id FROM interfaces WHERE mac <> ''")}
    real = [d for d in devs if d["snmp_cred"]]
    if job:
        job["total"] = len(real)
    t0 = time.time()
    tot_l = tot_u = 0
    for d in real:
        try:
            c = security.dec(db.q1("SELECT data_enc FROM credentials WHERE id=%s", (d["snmp_cred"],))["data_enc"])
            l, u = store(d["id"], read_neighbors(d["ip"], c), devs, macs)
            tot_l, tot_u = tot_l + l, tot_u + u
        except Exception as e:
            log.warning("neighbour discovery failed on %s: %s", d["name"], e)
        if job:
            job["done"] += 1
    # links not seen for 3 rounds disappear; unmanaged neighbours older than 7 days too
    iv = float(settings.get("discovery_interval_hours"))
    db.ex("DELETE FROM links l USING devices a, devices b WHERE l.a_dev=a.id AND l.b_dev=b.id AND l.proto IN ('lldp','cdp') AND l.last_seen < now() - (%s * interval '1 hour')", (iv * 3,))
    db.ex("DELETE FROM unmanaged_neighbors WHERE last_seen < now() - interval '7 days'")
    topology.infer_links()
    if job:
        job.update(state="done", links=tot_l, unmanaged=tot_u)
    return tot_l, tot_u


def auto_connect_links(site: str = "", device_id: int | None = None) -> dict:
    """Directly discover LLDP/CDP links for one device, one site, or all enabled devices, plus inferred logical links."""
    devs = db.q("SELECT id,name,ip,sys_name,site,snmp_cred FROM devices WHERE enabled")
    macs = {r["mac"]: r["device_id"] for r in db.q("SELECT mac, device_id FROM interfaces WHERE mac <> ''")}
    if device_id is not None:
        targets = [d for d in devs if d["id"] == device_id]
    elif site:
        targets = [d for d in devs if (d["site"] or "") == site]
    else:
        targets = list(devs)

    supported = [d for d in targets if d["snmp_cred"]]
    unsupported = [d for d in targets if not d["snmp_cred"]]
    cred_ids = sorted({d["snmp_cred"] for d in supported})
    cred_map = {}
    if cred_ids:
        for r in db.q("SELECT id, data_enc FROM credentials WHERE id = ANY(%s)", (cred_ids,)):
            try:
                cred_map[r["id"]] = security.dec(r["data_enc"])
            except Exception:
                pass

    def _probe(d):
        c = cred_map.get(d["snmp_cred"])
        if not c:
            return d, [], "missing_cred"
        try:
            return d, read_neighbors(d["ip"], c), None
        except Exception as e:
            log.warning("auto-connect neighbour discovery failed on %s: %s", d["name"], e)
            return d, [], str(e)

    tot_l = tot_u = 0
    no_neighbors = []
    if supported:
        with ThreadPoolExecutor(max_workers=min(8, len(supported))) as ex:
            for d, nbrs, err in ex.map(_probe, supported):
                if err:
                    no_neighbors.append({"id": d["id"], "name": d["name"], "ip": d["ip"], "site": d["site"] or ""})
                    continue
                l, u = store(d["id"], nbrs, devs, macs)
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
