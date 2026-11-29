"""Traffic analysis: receives NetFlow v5, NetFlow v9 and IPFIX from routers, switches and firewalls, folds flows into one-minute rows
(source, destination, destination port, protocol, interface) and answers top talkers, applications, conversations and interface load.
It also watches for traffic spikes and port scans on registered exporters."""
import asyncio, datetime as dt, ipaddress, socket, struct, threading, time, traceback
from fastapi import APIRouter, Depends
from . import alerting, config, db, settings, siem
from .security import need

log = config.log
router = APIRouter()
R = Depends(need("viewer"))
_lock = threading.Lock()
_agg: dict = {}
_tpl: dict = {}  # (exporter, domain, template id) -> [(field type, length)]
STAT = {"packets": 0, "flows": 0, "bad": 0, "no_template": 0}
PORTS = {20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 161: "SNMP", 162: "SNMP trap",
         389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 554: "RTSP (CCTV)", 587: "SMTP submit", 636: "LDAPS", 993: "IMAPS", 1433: "SQL Server",
         1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5060: "SIP", 5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP alt", 8443: "HTTPS alt", 8883: "MQTT TLS"}
PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 89: "OSPF"}


def ip4(b):
    return socket.inet_ntoa(b)


def add(exp, src, dst, dport, proto, i, o, nbytes, pkts, mult=1):
    now = int(time.time()) // 60 * 60
    k = (now, exp, src, dst, dport if proto in (6, 17) else 0, proto, i, o)
    with _lock:
        if len(_agg) > 300_000 and k not in _agg:  # protects memory during a flood: new keys are dropped until the next flush
            return
        v = _agg.setdefault(k, [0, 0, 0])
        v[0] += nbytes * mult
        v[1] += pkts * mult
        v[2] += 1
    STAT["flows"] += 1


def v5(data, exp):
    _, count = struct.unpack_from("!HH", data, 0)
    mult = (struct.unpack_from("!H", data, 22)[0] & 0x3FFF) or 1  # sampling interval
    for n in range(min(count, 30)):
        r = struct.unpack_from("!4s4s4sHHIIIIHHxBBBHHBBxx", data, 24 + n * 48)
        add(exp, ip4(r[0]), ip4(r[1]), r[10], r[12], r[3], r[4], r[6], r[5], mult)


def fields_decode(body, fields):
    ln = sum(f[1] for f in fields)
    out, pos = [], 0
    while ln and pos + ln <= len(body):
        rec, o = {}, pos
        for t, l in fields:
            v = body[o:o + l]
            o += l
            if t in (1, 85):
                rec["bytes"] = int.from_bytes(v, "big")
            elif t in (2, 86):
                rec["pkts"] = int.from_bytes(v, "big")
            elif t == 4 and l >= 1:
                rec["proto"] = v[0]
            elif t == 7:
                rec["sport"] = int.from_bytes(v, "big")
            elif t == 11:
                rec["dport"] = int.from_bytes(v, "big")
            elif t == 10:
                rec["in"] = int.from_bytes(v, "big")
            elif t == 14:
                rec["out"] = int.from_bytes(v, "big")
            elif t == 8 and l == 4:
                rec["src"] = ip4(v)
            elif t == 12 and l == 4:
                rec["dst"] = ip4(v)
            elif t == 27 and l == 16:
                rec["src"] = str(ipaddress.IPv6Address(v))
            elif t == 28 and l == 16:
                rec["dst"] = str(ipaddress.IPv6Address(v))
        out.append(rec)
        pos += ln
    return out


def templated(data, exp, off, end, domain, tpl_ids, data_min, ipfix):
    while off + 4 <= end:
        sid, ln = struct.unpack_from("!HH", data, off)
        if ln < 4:
            break
        body = data[off + 4:off + ln]
        off += ln
        if sid in tpl_ids:
            p = 0
            while p + 4 <= len(body):
                tid, cnt = struct.unpack_from("!HH", body, p)
                p += 4
                fl, ok = [], True
                for _ in range(cnt):
                    if p + 4 > len(body):
                        ok = False
                        break
                    ft, fn = struct.unpack_from("!HH", body, p)
                    p += 4
                    if ipfix and ft & 0x8000:  # enterprise specific field: skip its 4 byte enterprise number, ignore the value
                        if p + 4 > len(body):
                            ok = False
                            break
                        ft, p = -1, p + 4
                    if fn in (0, 0xFFFF):
                        ok = False  # zero or variable length fields are not supported, the template is ignored
                    fl.append((ft, fn))
                if ok:
                    if len(_tpl) >= 4096 and (exp, domain, tid) not in _tpl:
                        _tpl.pop(next(iter(_tpl)))
                    _tpl[(exp, domain, tid)] = fl
        elif sid >= data_min:
            fl = _tpl.get((exp, domain, sid))
            if not fl:
                STAT["no_template"] += 1
                continue
            for r in fields_decode(body, fl):
                if "src" in r and "dst" in r:
                    add(exp, r["src"], r["dst"], r.get("dport", 0), r.get("proto", 0), r.get("in", 0), r.get("out", 0), r.get("bytes", 0), r.get("pkts", 0))


def ingest(data: bytes, exp: str):
    STAT["packets"] += 1
    try:
        ver = struct.unpack_from("!H", data, 0)[0]
        if ver == 5:
            v5(data, exp)
        elif ver == 9:
            templated(data, exp, 20, len(data), struct.unpack_from("!I", data, 16)[0], (0,), 256, False)
        elif ver == 10:
            templated(data, exp, 16, min(len(data), struct.unpack_from("!H", data, 2)[0]), struct.unpack_from("!I", data, 12)[0], (2,), 256, True)
        else:
            STAT["bad"] += 1
    except Exception:
        STAT["bad"] += 1


class Udp(asyncio.DatagramProtocol):
    def datagram_received(self, data, addr):
        ingest(data, addr[0])


async def start_receivers():
    loop = asyncio.get_running_loop()
    for port in config.FLOW_PORTS:
        try:
            await loop.create_datagram_endpoint(Udp, local_addr=("0.0.0.0", port))
            log.info("Flow: listening on udp/%s", port)
        except OSError as e:
            log.warning("Flow: cannot listen on udp/%s (%s)", port, e)


def flush():
    global _agg
    with _lock:
        agg, _agg = _agg, {}
    if not agg:
        return
    dm = siem.devmap()["ip"]
    rows = [(dt.datetime.fromtimestamp(k[0], dt.timezone.utc), k[1], (dm.get(k[1]) or {}).get("id"), k[2], k[3], k[4], k[5], k[6], k[7], v[0], v[1], v[2]) for k, v in agg.items()]
    db.copy_rows("flows (ts,exporter,device_id,src,dst,dport,proto,in_if,out_if,bytes,pkts,flows)", rows)


def writer():
    while True:
        time.sleep(15)
        try:
            flush()
        except Exception:
            log.warning("Flow flush failed: %s", traceback.format_exc())


def start():
    threading.Thread(target=writer, name="flow", daemon=True).start()


def analyze():
    """Every few minutes: traffic far above the exporter's own normal, and one source touching very many ports."""
    k = float(settings.get("flow_spike_factor"))
    for e in db.q("""SELECT device_id, sum(bytes) FILTER (WHERE ts >= now() - interval '5 minutes') cur, sum(bytes) FILTER (WHERE ts < now() - interval '5 minutes') / 11.0 base
                     FROM flows WHERE device_id IS NOT NULL AND ts >= now() - interval '65 minutes' GROUP BY 1"""):
        cur, base = float(e["cur"] or 0), float(e["base"] or 0)
        if base > 0 and cur > k * base and cur / 300 > 125_000:  # at least 1 Mbit/s, otherwise tiny links raise noise
            d = db.q1("SELECT * FROM devices WHERE id=%s", (e["device_id"],))
            alerting.open_alert(d, "flow_spike", "warning", f"Traffic through {d['name']} is {cur / base:.1f}x its usual level ({cur * 8 / 300 / 1e6:.1f} Mbit/s)", f"flow:{d['id']}:spike", round(cur / base, 1))
    lim = int(settings.get("port_scan_ports"))
    for s in db.q("""SELECT device_id, src, count(DISTINCT dport) ports FROM flows WHERE device_id IS NOT NULL AND ts >= now() - interval '5 minutes' AND proto IN (6,17)
                     GROUP BY 1,2 HAVING count(DISTINCT dport) >= %s""", (lim,)):
        d = db.q1("SELECT * FROM devices WHERE id=%s", (s["device_id"],))
        alerting.open_alert(d, "port_scan", "warning", f"Possible port scan: {s['src']} contacted {s['ports']} different ports seen by {d['name']}", f"flow:{d['id']}:scan:{s['src']}", s["ports"])
    alerting.resolve_stale("flow:", 900)


def purge():
    db.purge_batched("flows", "ts < now() - (%s * interval '1 day')", (int(settings.get("flow_retention_days")),))


def app_name(port, proto):
    return PORTS.get(port) or (f"{PROTO.get(proto, proto)}/{port}" if port else PROTO.get(proto, f"proto {proto}"))


@router.get("/flow/summary")
def summary(minutes: int = 60, exporter: str = "", src: str = "", dst: str = "", port: int = 0, u=R):
    minutes = max(5, min(minutes, 60 * 24 * 14))
    w, a = ["ts > now() - (%s * interval '1 minute')"], [minutes]
    for col, v in (("exporter", exporter), ("src", src), ("dst", dst)):
        if v:
            w.append(f"{col}=%s")
            a.append(v)
    if port:
        w.append("dport=%s")
        a.append(port)
    if u.get("scope") == "own":
        w.append("device_id IN (SELECT id FROM devices WHERE site=%s)")
        a.append(u.get("site") or "-none-")
    where = " AND ".join(w)
    step = 1 if minutes <= 180 else 5 if minutes <= 1440 else 30 if minutes <= 10080 else 120
    tot = db.q1(f"SELECT coalesce(sum(bytes),0) bytes, coalesce(sum(pkts),0) pkts, coalesce(sum(flows),0) flows FROM flows WHERE {where}", a)

    def top(col, n=10):
        return db.q(f"""SELECT f.k ip, d.name, f.bytes, f.pkts FROM (SELECT {col} k, sum(bytes) bytes, sum(pkts) pkts FROM flows WHERE {where} GROUP BY 1 ORDER BY 3 DESC LIMIT {n}) f
                        LEFT JOIN devices d ON d.ip=f.k ORDER BY f.bytes DESC""", a)
    apps = db.q(f"SELECT dport, proto, sum(bytes) bytes, sum(flows) flows FROM flows WHERE {where} GROUP BY 1,2 ORDER BY 3 DESC LIMIT 12", a)
    return {"minutes": minutes, "step_min": step, "total": {**tot, "bps": float(tot["bytes"]) * 8 / (minutes * 60)},
            "series": db.q(f"SELECT date_bin(%s * interval '1 minute', ts, TIMESTAMPTZ '2000-01-01') t, sum(bytes) bytes FROM flows WHERE {where} GROUP BY 1 ORDER BY 1", [step] + a),
            "top_src": top("src"), "top_dst": top("dst"),
            "conversations": db.q(f"SELECT src, dst, sum(bytes) bytes, sum(pkts) pkts FROM flows WHERE {where} GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10", a),
            "apps": [{"app": app_name(r["dport"], r["proto"]), "port": r["dport"], "proto": PROTO.get(r["proto"], str(r["proto"])), "bytes": r["bytes"], "flows": r["flows"]} for r in apps],
            "protocols": [{"proto": PROTO.get(r["proto"], str(r["proto"])), "bytes": r["bytes"]} for r in db.q(f"SELECT proto, sum(bytes) bytes FROM flows WHERE {where} GROUP BY 1 ORDER BY 2 DESC LIMIT 6", a)],
            "exporters": db.q(f"""SELECT f.exporter, d.name, f.bytes, f.flows FROM (SELECT exporter, sum(bytes) bytes, sum(flows) flows FROM flows WHERE {where} GROUP BY 1) f LEFT JOIN devices d ON d.ip=f.exporter ORDER BY f.bytes DESC LIMIT 20""", a),
            "interfaces": db.q(f"""SELECT exporter, in_if, sum(bytes) bytes FROM flows WHERE {where} AND in_if > 0 GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10""", a),
            "receiver": {**STAT, "ports": config.FLOW_PORTS, "templates": len(_tpl), "pending": len(_agg)}}
