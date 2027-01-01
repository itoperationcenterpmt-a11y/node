"""SIEM: receives syslog (UDP/TCP) and SNMP traps, normalises them into one `events` table, matches them against rules (single match, severity,
or "N matches in a time window") and opens an alert with an error code when a registered device trips a rule. Searchable, exportable, retention-managed."""
import asyncio, csv, io, queue, re, threading, time, traceback
from datetime import datetime, timedelta, timezone
from collections import defaultdict, deque
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel
from . import alerting, cache, config, db, logdaily, logroll, netutil, security, settings, soc
from .security import audit, need

log = config.log
router = APIRouter()
R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))
SEV = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]
Q: queue.Queue = queue.Queue(maxsize=100_000)
STAT = {"received": 0, "dropped": 0, "bad": 0, "syslog": 0, "trap": 0, "api": 0}
_dev = {"at": 0, "ip": {}, "name": {}}
_rules = {"at": 0, "list": []}
_hist: dict = defaultdict(deque)

DEFAULT_RULES = [  # name, pattern, max_sev, threshold, window_s, alert_sev, tag, description, enabled
    ("Repeated login failures", r"(failed password|authentication fail|login failed|invalid user|bad password|logon failure|authentication failure)", None, 5, 300, "warning", "T1110 Brute force", "5 failed logins within 5 minutes", True),
    ("Brute force suspected", r"(failed password|authentication fail|login failed|invalid user|bad password|logon failure|authentication failure)", None, 20, 300, "critical", "T1110 Brute force", "20 failed logins within 5 minutes", True),
    ("Interface down", r"(%LINK-\d-UPDOWN.*down|changed state to down|link ?down|interface .*is down|link status.*down)", None, 1, 60, "warning", "Availability", "A port or link reported down", True),
    ("Interface flapping", r"(link ?(up|down)|changed state to (up|down)|UPDOWN)", None, 6, 300, "warning", "Availability", "6 link state changes within 5 minutes", True),
    ("Configuration changed", r"(configured from|config(uration)? (change|saved)|%SYS-5-CONFIG_I|commit(ted)?\b|write mem|startup-config)", None, 1, 60, "info", "Change", "Someone changed or saved a configuration", True),
    ("Device restarted", r"(%SYS-5-RESTART|system (restart|reload|booting)|cold ?start|warm ?start|reboot|power cycle)", None, 1, 60, "warning", "Availability", "The device restarted", True),
    ("Critical severity message", "", 2, 1, 60, "critical", "Severity", "Syslog severity emergency, alert or critical", True),
    ("Firewall deny flood", r"(\bdeny\b|\bdenied\b|\bdropp?(ed)?\b|\bblocked\b)", None, 300, 60, "warning", "T1046 Network scan", "300 denied packets within a minute", True),
    ("SNMP authentication failure", r"authenticationFailure", None, 3, 300, "warning", "T1078 Valid accounts", "Wrong SNMP community used 3 times", True),
    ("Spanning-tree topology change", r"(topology change|STP.*change|\bTCN\b)", None, 3, 300, "warning", "Availability", "Repeated spanning-tree changes", True),
    ("Hardware or power fault", r"(fan fail|power supply|psu.*(fail|down)|temperature.*(high|critical|exceed)|overheat|memory error)", None, 1, 60, "critical", "Hardware", "Fan, power, temperature or memory fault", True),
    ("Privileged command used", r"(sudo:.*COMMAND|su: .*session opened|added to group)", None, 1, 60, "info", "T1548 Privilege escalation", "sudo / su usage (noisy, off by default)", False),
]


def seed():
    if not db.q1("SELECT 1 FROM siem_rules LIMIT 1"):
        for n, p, ms, th, w, sev, tag, d, en in DEFAULT_RULES:
            db.ex("INSERT INTO siem_rules(name,pattern,max_sev,threshold,window_s,alert_sev,tag,description,enabled) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)", (n, p, ms, th, w, sev, tag, d, en))


# ---------- parsing ----------
PRI = re.compile(r"^<(\d{1,3})>")
R3164 = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d+\s+[\d:]{8}|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)\s+(\S+)\s+(.*)$", re.S)
TAG = re.compile(r"^([\w./-]{1,48})(?:\[\d+\])?:\s*(.*)$", re.S)


def parse_syslog(text: str):
    """-> (facility, severity, host, app, message). Understands RFC 3164, RFC 5424 and plain text."""
    text, pri = text.strip("\x00\r\n "), 14
    m = PRI.match(text)
    if m:
        pri, text = int(m[1]), text[m.end():]
    host = app = ""
    if re.match(r"^1 \S+ ", text):  # RFC 5424: VERSION TIMESTAMP HOST APP PROCID MSGID SD MSG
        p = text.split(" ", 6)
        host = p[2] if len(p) > 2 and p[2] != "-" else ""
        app = p[3] if len(p) > 3 and p[3] != "-" else ""
        text = re.sub(r"^(-|(\[[^\]]*\])+)\s?", "", p[6] if len(p) > 6 else "")
    else:
        m = R3164.match(text)
        if m:
            host, text = m[1], m[2]
            t = TAG.match(text)
            if t:
                app, text = t[1], t[2]
    return pri >> 3, pri & 7, host, app, text


GENERIC = ["coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss", "enterpriseSpecific"]
TRAPS = {"1.3.6.1.6.3.1.1.5.1": "coldStart", "1.3.6.1.6.3.1.1.5.2": "warmStart", "1.3.6.1.6.3.1.1.5.3": "linkDown", "1.3.6.1.6.3.1.1.5.4": "linkUp", "1.3.6.1.6.3.1.1.5.5": "authenticationFailure"}
TRAP_SEV = {"linkDown": 4, "authenticationFailure": 4, "coldStart": 4, "warmStart": 5}


def ber(b: bytes, i: int):
    if i + 2 > len(b):
        raise ValueError("truncated")
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln == 0x80:
        raise ValueError("indefinite length unsupported")
    if ln & 0x80:
        n = ln & 0x7F
        if n > 4 or i + n > len(b):
            raise ValueError("truncated")
        ln, i = int.from_bytes(b[i:i + n], "big"), i + n
    if i + ln > len(b):
        raise ValueError("truncated")
    return tag, b[i:i + ln], i + ln


def _oid(v: bytes) -> str:
    if not v:
        return ""
    out, n = [v[0] // 40, v[0] % 40], 0
    for c in v[1:]:
        n = (n << 7) | (c & 0x7F)
        if not c & 0x80:
            out.append(n)
            n = 0
    return ".".join(map(str, out))


def _val(tag, v):
    if tag == 0x02:
        return int.from_bytes(v, "big", signed=True)
    if tag == 0x04:
        try:
            return v.decode("utf-8")
        except UnicodeDecodeError:
            return v.hex()
    if tag == 0x06:
        return _oid(v)
    if tag == 0x40 and len(v) == 4:
        return ".".join(map(str, v))
    if tag in (0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(v, "big")
    return "" if tag == 0x05 else v.hex()


def parse_trap(data: bytes):
    """SNMP v1 / v2c trap -> (severity, host, message). Community strings are not checked: only registered devices can raise alerts."""
    _, body, _ = ber(data, 0)
    _, ver, i = ber(body, 0)
    _, comm, i = ber(body, i)
    tag, pdu, _ = ber(body, i)
    j, name, host = 0, "", ""
    if tag == 0xA4:  # v1
        _, ent, j = ber(pdu, j)
        _, addr, j = ber(pdu, j)
        _, gen, j = ber(pdu, j)
        _, spec, j = ber(pdu, j)
        _, _, j = ber(pdu, j)
        host, g = ".".join(map(str, addr)), int.from_bytes(gen, "big")
        name = GENERIC[g] if g < 6 else f"enterpriseSpecific {_oid(ent)}.{int.from_bytes(spec, 'big')}"
    elif tag in (0xA7, 0xA6):  # v2c trap, inform
        for _ in range(3):
            _, _, j = ber(pdu, j)
    else:
        raise ValueError("not a trap")
    _, vbs, _ = ber(pdu, j)
    k, parts = 0, []
    while k < len(vbs):
        _, vb, k = ber(vbs, k)
        _, o, m = ber(vb, 0)
        vt, vv, _ = ber(vb, m)
        oid, val = _oid(o), _val(vt, vv)
        if oid == "1.3.6.1.6.3.1.1.4.1.0":
            name = TRAPS.get(str(val), str(val))
        elif oid != "1.3.6.1.2.1.1.3.0":
            parts.append(f"{oid}={val}")
    return TRAP_SEV.get(name.split()[0] if name else "", 6), host, f"SNMP trap {name or 'unknown'} " + " ".join(parts)[:900]


# ---------- intake ----------
def push(src_ip, source, sev, host, app, message, facility=None, ts=None):  # ts: when the event really happened, for logs pulled later
    STAT["received"] += 1
    STAT[source] = STAT.get(source, 0) + 1
    try:
        Q.put_nowait((src_ip, source, facility, sev, host[:120], app[:60], message[:4000], ts))
    except queue.Full:
        STAT["dropped"] += 1


def handle(kind: str, data: bytes, src: str):
    try:
        if kind == "trap":
            sev, host, msg = parse_trap(data)
            push(src, "trap", sev, host, "snmptrap", msg)
        else:
            fac, sev, host, app, msg = parse_syslog(data.decode("utf-8", "replace"))
            if msg:
                push(src, "syslog", sev, host, app, msg, fac)
    except Exception:
        STAT["bad"] += 1


class Udp(asyncio.DatagramProtocol):
    def __init__(self, kind):
        self.kind = kind

    def datagram_received(self, data, addr):
        handle(self.kind, data, addr[0])


_tcp_sem: asyncio.Semaphore | None = None


async def _tcp(reader, writer):
    global _tcp_sem
    if _tcp_sem is None:
        _tcp_sem = asyncio.Semaphore(256)
    if _tcp_sem.locked():
        writer.close()
        return
    async with _tcp_sem:
        src = (writer.get_extra_info("peername") or ("",))[0]
        try:
            while True:
                line = await asyncio.wait_for(reader.readline(), 300)
                if not line:
                    break
                m = re.match(rb"^(\d{1,5}) (<.*)$", line.rstrip(b"\r\n"))  # octet counting frame: "<len> <msg>"
                handle("syslog", m[2] if m else line, src)
        except Exception:
            pass
        finally:
            writer.close()


async def start_receivers():
    loop = asyncio.get_running_loop()
    for kind, port in (("syslog", config.SYSLOG_PORT), ("trap", config.TRAP_PORT)):
        try:
            await loop.create_datagram_endpoint(lambda k=kind: Udp(k), local_addr=("0.0.0.0", port))
            log.info("SIEM: %s listening on udp/%s", kind, port)
        except OSError as e:
            log.warning("SIEM: cannot listen on udp/%s (%s)", port, e)
    try:
        await asyncio.start_server(_tcp, "0.0.0.0", config.SYSLOG_PORT)
    except OSError as e:
        log.warning("SIEM: cannot listen on tcp/%s (%s)", config.SYSLOG_PORT, e)


# ---------- rules ----------
def devmap():
    if time.time() - _dev["at"] > 15:
        rows = db.q("SELECT id,name,sys_name,ip,category FROM devices")
        _dev.update(at=time.time(), ip={r["ip"]: r for r in rows}, name={x.lower(): r for r in rows for x in (r["name"], r["sys_name"]) if x})
    return _dev


def rules():
    if time.time() - _rules["at"] > 10:
        out = []
        for r in db.q("SELECT * FROM siem_rules WHERE enabled"):
            try:
                r["rx"] = re.compile(r["pattern"], re.I) if r["pattern"] and r["is_regex"] else None
            except re.error:
                log.warning("SIEM rule %s has an invalid pattern", r["name"])
                continue
            out.append(r)
        _rules.update(at=time.time(), list=out)
    return _rules["list"]


def evaluate(ev: dict, dev, hits):
    """Count SIEM rule matches for SIEM Logs / Detection Rules without opening NOC alerts (handled in SOC)."""
    text = f"{ev['app']} {ev['message']}"
    for r in rules():
        if r["max_sev"] is not None and ev["severity"] > r["max_sev"]:
            continue
        if r["pattern"] and not ((r["rx"].search(text)) if r["rx"] else r["pattern"].lower() in text.lower()):
            continue
        hits[r["id"]] += 1  # written once per batch: a log flood must not become a database flood


def process(batch):
    dm, rows, soc_rows, hits = devmap(), [], [], defaultdict(int)
    old = datetime.now(timezone.utc) - timedelta(minutes=15)
    for src, source, fac, sev, host, app, msg, ts in batch:
        dev = dm["ip"].get(src) or dm["name"].get(host.lower()) or dm["name"].get(host.split(".")[0].lower()) if host or src else None
        ev = {"src_ip": src, "device_id": dev["id"] if dev else None, "source": source, "facility": fac, "severity": sev, "host": host, "app": app, "message": msg}
        ev_ts = ts or datetime.now(timezone.utc)
        if source == "syslog":
            try:
                p = soc.parse_pan_syslog(msg, host=host, src_ip=src, ts=ev_ts, device_id=ev["device_id"])
                if p:
                    soc_rows.append(p)
                elif ",TRAFFIC," in msg[:140]:
                    continue  # skip noisy PAN-OS TRAFFIC allow lines from events table as well
            except Exception:
                pass
        rows.append((src, ev["device_id"], source, fac, sev, host, app, msg, ev_ts))
        try:
            if not ts or ts > old:  # history pulled afterwards is stored, but must not raise alerts about the past
                evaluate(ev, dev, hits)
        except Exception:
            log.warning("SIEM rule failed: %s", traceback.format_exc())
    if rows:
        db.copy_rows("events (src_ip,device_id,source,facility,severity,host,app,message,ts)", rows)
    if soc_rows:
        try:
            soc.store_batch(soc_rows)
        except Exception:
            log.warning("SOC syslog ingest failed: %s", traceback.format_exc())
    for rid, n in hits.items():
        db.ex("UPDATE siem_rules SET hits=hits+%s, last_hit=now() WHERE id=%s", (n, rid))


def writer():
    while True:
        batch = []
        try:
            batch.append(Q.get(timeout=1))
            while len(batch) < 1000:
                batch.append(Q.get_nowait())
        except queue.Empty:
            pass
        try:
            if batch:
                process(batch)
        except Exception:
            log.warning("SIEM writer: %s", traceback.format_exc())


def volume_spikes():
    """Disabled: SIEM/security log notifications are handled in SOC rather than NOC Alerts."""
    return


def start():
    try:
        db.ex("UPDATE alerts SET state='resolved', resolved_at=now(), updated_at=now() WHERE kind='siem' AND state<>'resolved'")
    except Exception:
        log.warning("Failed to clear legacy SIEM alerts: %s", traceback.format_exc())
    threading.Thread(target=writer, name="siem", daemon=True).start()
    threading.Thread(target=_keep_groups, name="siem-groups", daemon=True).start()


def purge():
    """Summarise first, delete after. When a day cannot be summarised its logs get a few days of grace, but the disk must not fill up for ever."""
    grace = 0
    logroll.wait(7200)  # after an update the stored logs are counted first
    try:
        logdaily.run()
        logdaily.purge()
    except Exception:
        log.warning("daily log summary failed, raw logs are kept 3 days longer: %s", traceback.format_exc())
        grace = 3
    db.purge_batched("events", "ts < now() - (%s * interval '1 day')", (int(settings.get("siem_retention_days")) + grace,))
    pan = int(settings.get("siem_panorama_days") or 0)
    if pan > 0:  # the SOC tables hold the same firewall logs in full, so this copy may be kept shorter; 0 = like the rest
        db.purge_batched("events", "source='panorama' AND ts < now() - (%s * interval '1 day')", (pan + grace,))
    soc.purge(grace)
    logroll.purge()


# ---------- API ----------
def site_of(u):
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


class RuleIn(BaseModel):
    name: str
    enabled: bool = True
    pattern: str = ""
    is_regex: bool = True
    max_sev: int | None = None
    threshold: int = 1
    window_s: int = 300
    alert_sev: str = "warning"
    tag: str = ""
    description: str = ""


def check_rule(b: RuleIn):
    if not b.name.strip() or (not b.pattern and b.max_sev is None):
        raise HTTPException(400, "A name and either a pattern or a maximum severity are required")
    if b.alert_sev not in ("critical", "warning", "info") or not (1 <= b.threshold <= 100000) or not (1 <= b.window_s <= 86400) or (b.max_sev is not None and not 0 <= b.max_sev <= 7):
        raise HTTPException(400, "Check severity, threshold (1-100000), window (1-86400 s) and max severity (0-7)")
    if b.is_regex and b.pattern:
        try:
            re.compile(b.pattern)
        except re.error as e:
            raise HTTPException(400, f"Invalid regular expression: {e}")


@router.get("/siem/rules")
def rules_list(u=R):
    return db.q("SELECT * FROM siem_rules ORDER BY id")


@router.post("/siem/rules")
def rule_add(b: RuleIn, request: Request, u=A):
    check_rule(b)
    try:
        r = db.q1("""INSERT INTO siem_rules(name,enabled,pattern,is_regex,max_sev,threshold,window_s,alert_sev,tag,description) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                  (b.name.strip(), b.enabled, b.pattern, b.is_regex, b.max_sev, b.threshold, b.window_s, b.alert_sev, b.tag, b.description))
    except Exception:
        raise HTTPException(409, "A rule with this name already exists")
    _rules["at"] = 0
    audit(request, "siem.rule.add", b.name, f"{b.threshold} in {b.window_s}s -> {b.alert_sev}; pattern={b.pattern!r}")
    return r


@router.put("/siem/rules/{rid}")
def rule_edit(rid: int, b: RuleIn, request: Request, u=A):
    check_rule(b)
    old = db.q1("SELECT * FROM siem_rules WHERE id=%s", (rid,))
    if not old:
        raise HTTPException(404, "Unknown rule")
    db.ex("""UPDATE siem_rules SET name=%s,enabled=%s,pattern=%s,is_regex=%s,max_sev=%s,threshold=%s,window_s=%s,alert_sev=%s,tag=%s,description=%s WHERE id=%s""",
          (b.name.strip(), b.enabled, b.pattern, b.is_regex, b.max_sev, b.threshold, b.window_s, b.alert_sev, b.tag, b.description, rid))
    _rules["at"] = 0
    from .ipam import diff
    audit(request, "siem.rule.edit", old["name"], diff(old, b.model_dump()))
    return {"ok": True}


@router.delete("/siem/rules/{rid}")
def rule_del(rid: int, request: Request, u=A):
    r = db.q1("DELETE FROM siem_rules WHERE id=%s RETURNING name", (rid,))
    if not r:
        raise HTTPException(404, "Unknown rule")
    _rules["at"] = 0
    audit(request, "siem.rule.delete", r["name"])
    return {"ok": True}


@router.post("/siem/rules/test")
def rule_test(b: RuleIn, u=O):
    """How often would this rule have matched in the last 24 hours? Helps tune thresholds before saving."""
    security.require_all_scope(u)
    check_rule(b)
    w, a = [], []
    if b.pattern:
        w.append("(app || ' ' || message) " + ("~*" if b.is_regex else "ILIKE") + " %s")
        a.append(b.pattern if b.is_regex else f"%{b.pattern}%")
    if b.max_sev is not None:
        w.append("severity <= %s")
        a.append(b.max_sev)
    where = " AND ".join(w) + " AND ts > now() - interval '24 hours'"
    try:
        return {"matches": db.q1(f"SELECT count(*) n FROM events WHERE {where}", a)["n"], "samples": db.q(f"SELECT ts,src_ip,message FROM events WHERE {where} ORDER BY ts DESC LIMIT 5", a)}
    except Exception as e:
        raise HTTPException(400, f"Pattern rejected by the database: {str(e)[:120]}")


def _filter(u, q, regex, sev, device_id, src, source, hours, date_from, date_to):
    w, a = ["true"], []
    if q:
        w.append("(e.app || ' ' || e.message) " + ("~*" if regex else "ILIKE") + " %s")
        a.append(q if regex else f"%{q}%")
    if sev is not None:
        w.append(f"e.severity <= {int(sev)}")  # written out, so the small index of the errors always applies
    if device_id:
        w.append("e.device_id=%s")
        a.append(device_id)
    if src:
        w.append("e.src_ip=%s")
        a.append(src)
    if source:
        w.append("e.source=%s")
        a.append(source)
    if date_from:
        w.append("e.ts >= %s::timestamptz")
        a.append(date_from)
        if date_to:
            w.append("e.ts < %s::timestamptz + interval '1 day'")
            a.append(date_to)
    else:
        w.append("e.ts > now() - (%s * interval '1 hour')")
        a.append(hours)
    if site_of(u):
        w.append("d.site=%s")
        a.append(site_of(u))
    return " AND ".join(w), a


@router.get("/siem/events")
def events(q: str = "", regex: bool = False, sev: int | None = None, device_id: int = 0, src: str = "", source: str = "", hours: int = 24, date_from: str = "", date_to: str = "",
           limit: int = 200, offset: int = 0, format: str = "json", u=R):
    if regex and q:
        try:
            re.compile(q)
        except re.error as e:
            raise HTTPException(400, f"Invalid regular expression: {e}")
    where, a = _filter(u, q, regex, sev, device_id, src, source, min(hours, 24 * 90), date_from, date_to)
    lim, offset = 20000 if format == "csv" else max(1, min(limit, 1000)), max(0, offset)
    try:
        rows = db.q(f"SELECT e.id,e.ts,e.src_ip,e.source,e.severity,e.host,e.app,e.message,e.device_id,d.name device FROM events e LEFT JOIN devices d ON d.id=e.device_id WHERE {where} ORDER BY e.ts DESC, e.id DESC LIMIT %s OFFSET %s", a + [lim, offset])
    except Exception as e:
        raise HTTPException(400, f"Search rejected: {str(e)[:120]}")
    for r in rows:
        r["sev_label"] = SEV[r["severity"]]
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["time", "source_ip", "type", "severity", "host", "app", "device", "message"])
        w.writerows([[netutil.csv_safe(x) for x in (r["ts"], r["src_ip"], r["source"], r["sev_label"], r["host"], r["app"], r["device"] or "", r["message"])] for r in rows])
        return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="node-events.csv"'})
    return rows


@router.get("/siem/groups")
def groups(q: str = "", regex: bool = False, sev: int | None = None, device_id: int = 0, src: str = "", source: str = "", hours: int = 24, date_from: str = "", date_to: str = "", u=R):
    """The same filter as the event list, but events with the same type, app and text (numbers ignored) are folded into one line with a count."""
    if regex and q:
        try:
            re.compile(q)
        except re.error as e:
            raise HTTPException(400, f"Invalid regular expression: {e}")
    where, a = _filter(u, q, regex, sev, device_id, src, source, max(1, min(hours, 24 * 90)), date_from, date_to)
    key = ("siem.groups", q, regex, sev, device_id, src, source, hours, date_from, date_to, site_of(u))
    def compute():
        with db.slow(90):
            return _groups(where, a)
    return cache.swr(key, cache.window_ttl(hours) * 2, compute, max_stale=3600)


def _keep_groups():
    """The groups of the last day, all events and errors, are made ready here: on a slow disk the first look at them takes most of a minute, and nobody should wait for that."""
    time.sleep(120)
    while True:
        for sev in (None, 3):
            try:
                groups(sev=sev, u={})
            except Exception as e:
                log.warning("event groups could not be prepared: %s", getattr(e, "detail", e))
        time.sleep(600)


GROUP_CAP = 100_000  # folding rewrites every message text, so a long window is grouped over its newest events only


def _groups(where, a):
    """One pass over the newest events. Only numbers and ids are kept while grouping, so nothing large is sorted on disk; the sample text is fetched for the lines shown."""
    try:
        rows = db.q(f"""WITH w AS MATERIALIZED (SELECT e.id, e.ts, e.severity, e.source, e.app, coalesce(d.name, nullif(e.host,''), e.src_ip) src, md5(regexp_replace(e.message, '[0-9]+', '#', 'g'))::uuid k
                            FROM events e LEFT JOIN devices d ON d.id=e.device_id WHERE {where} ORDER BY e.ts DESC LIMIT {GROUP_CAP + 1}),
                        s AS (SELECT source, app, k, src, count(*) n, min(severity) worst, min(ts) first, max(ts) last, max(ARRAY[extract(epoch FROM ts)::numeric, id]) newest FROM w GROUP BY 1, 2, 3, 4),
                        g AS (SELECT source, app, k, sum(n)::bigint n, min(worst) worst, min(first) first, max(last) last, count(src) sources, max(newest) newest, (SELECT sum(n) FROM s) seen
                              FROM s GROUP BY 1, 2, 3 ORDER BY min(worst) <= 3 DESC, 4 DESC, max(last) DESC LIMIT 100)
                        SELECT g.n, g.worst, g.first, g.last, g.source, g.app, g.sources, g.seen, coalesce(d.name, nullif(e.host,''), e.src_ip) top_source, e.device_id, e.message sample
                        FROM g JOIN events e ON e.id=g.newest[2]::bigint LEFT JOIN devices d ON d.id=e.device_id
                        ORDER BY g.worst <= 3 DESC, g.n DESC, g.last DESC""", a)
        return [{**r, "capped": GROUP_CAP if r["seen"] > GROUP_CAP else 0} for r in rows]
    except Exception as e:
        raise HTTPException(400, f"Search rejected: {str(e)[:120]}")


@router.get("/siem/summary")
def summary(hours: int = 24, u=R):
    hours = max(1, min(hours, 24 * 30))
    s = site_of(u)
    return {**summary_of(hours, s),
            "receiver": {**STAT, "queue": Q.qsize(), "syslog_port": config.SYSLOG_PORT, "trap_port": config.TRAP_PORT}}


def summary_of(hours, s):
    """An answer of a while ago is shown at once while the next one is counted; a busy day has millions of lines."""
    def compute():
        with db.slow(180):
            return _summary(hours, s)
    return cache.swr(("siem.summary", hours, s or ""), cache.window_ttl(hours), compute, max_stale=3600)


def _summary(hours, s):
    slot = "1 minute" if hours <= 1 else "10 minutes" if hours <= 6 else "1 hour" if hours <= 72 else "1 day"
    if hours <= 1:  # minute by minute: short enough to read the rows themselves
        a = None
        src, p = "(SELECT ts t, severity, src_ip, device_id, host, 1 n, ts last_ts FROM events WHERE ts > now() - (%(hours)s * interval '1 hour')) e", {"hours": hours}
    else:
        step, a, _ = logroll.window("log_roll", hours)
        src, p = "(SELECT bucket t, severity, src_ip, device_id, host, n, last_ts FROM log_roll WHERE step=%(step)s AND bucket >= %(a)s) e", {"step": step, "a": a}
    # one read: the figures below are sums over this small table
    base = db.q(f"""SELECT date_bin(%(slot)s::interval, e.t, TIMESTAMPTZ '2000-01-01') t, e.severity sv, e.src_ip, d.id device_id, d.name, max(e.host) host, sum(e.n)::bigint n, max(e.last_ts) last
                    FROM {src} LEFT JOIN devices d ON d.id=e.device_id {"WHERE d.site=%(site)s" if s else ""} GROUP BY 1, 2, 3, 4, 5""", p | {"slot": slot, "site": s})
    sev, series, srcs = {}, {}, {}
    for r in base:
        sev[r["sv"]] = sev.get(r["sv"], 0) + r["n"]
        b = series.setdefault(r["t"], {"t": r["t"], "n": 0, "bad": 0})
        b["n"] += r["n"]
        b["bad"] += r["n"] if r["sv"] <= 3 else 0
        x = srcs.setdefault((r["src_ip"], r["device_id"]), {"src_ip": r["src_ip"], "device_id": r["device_id"], "device": r["name"] or "", "n": 0, "worst": 7, "last": r["last"]})
        x["device"], x["n"], x["worst"], x["last"] = r["name"] or max(x["device"], r["host"] or ""), x["n"] + r["n"], min(x["worst"], r["sv"]), max(x["last"], r["last"])
    al = " AND device_id IN (SELECT id FROM devices WHERE site=%s)" if s else ""
    top = sorted(srcs.values(), key=lambda x: -x["n"])
    since = logroll.covered("log")
    return {"hours": hours, "total": sum(sev.values()), "counting_from": since if hours > 1 and since > a else None,
            "by_severity": [{"severity": k, "n": sev[k]} for k in sorted(sev)],
            "series": [series[k] for k in sorted(series)],
            "top_sources": top[:10],
            "unregistered": [] if s else [{"src_ip": x["src_ip"], "n": x["n"], "last": x["last"], "host": x["device"]} for x in top if x["device_id"] is None][:15],
            "rules": db.q("SELECT id,name,hits,last_hit,enabled,alert_sev FROM siem_rules ORDER BY hits DESC LIMIT 8"),
            "latest": db.q1("SELECT max(ts) t FROM events WHERE ts > now() - interval '30 days'" + al, (s,) if s else None)["t"],
            "open_alerts": db.q1("SELECT count(*) n FROM alerts WHERE kind='siem' AND state<>'resolved'" + al, (s,) if s else None)["n"]}


class Ingest(BaseModel):
    events: list[dict]


@router.post("/siem/ingest")
def ingest(b: Ingest, request: Request, u=Depends(need("operator", agent_ok=True))):
    """For agents and log shippers that cannot send syslog: [{"host","app","severity" (0-7 or name),"message"}]."""
    n, agent = 0, u.get("token_scope") == "agent"
    for e in b.events[:1000]:
        sv = e.get("severity", 6)
        sv = SEV.index(sv) if sv in SEV else int(sv) if str(sv).isdigit() and 0 <= int(sv) <= 7 else 6
        if str(e.get("message", "")).strip():
            # an agent speaks for its own machine only; relays that forward for others use a write token
            push(request.client.host if agent else str(e.get("ip") or request.client.host), "api", sv, str(e.get("host", "")), str(e.get("app", "")), str(e["message"]))
            n += 1
    return {"accepted": n}
