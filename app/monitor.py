"""Application and server monitoring.
Applications: synthetic checks (HTTP with status or keyword, TCP port, DNS, TLS certificate expiry) tied to a registered device, with history and availability.
Servers: an agent (static/agent/node_agent.py, Linux and Windows) pushes CPU, memory, swap, disks, network, top processes and watched services; thresholds raise alerts with error codes."""
import socket, ssl, threading, time, traceback, urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import alerting, config, db, netutil, settings
from .ipam import diff
from .security import audit, need

log = config.log
router = APIRouter()
R, O = Depends(need("viewer")), Depends(need("operator"))
_streak: dict = {}
_mon_lock = threading.Lock()
_inflight: set = set()


def site_of(u):
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


# ---------- application checks ----------
def _hostport(target, default):
    t = target.strip()
    if "://" in t:
        p = urllib.parse.urlparse(t)
        return p.hostname, p.port or default
    h, _, p = t.rpartition(":") if t.count(":") == 1 else (t, "", "")
    return (h or t), int(p) if p.isdigit() else default


def probe(c):
    """-> (ok, ms, detail, tls_days). Never raises: a failure is the result."""
    t0, to = time.perf_counter(), c["timeout_s"]
    ms = lambda: (time.perf_counter() - t0) * 1000
    try:
        if c["kind"] == "http":
            ctx = ssl.create_default_context()
            if not c["verify_tls"]:
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            req = urllib.request.Request(c["target"], headers={"User-Agent": "NODE-Monitor"})
            try:
                with netutil.safe_urlopen(req, timeout=to, context=ctx) as r:
                    code = r.status if hasattr(r, "status") else r.code
                    body = r.read(200_000).decode("utf-8", "replace") if c["expect"] and not c["expect"].isdigit() else ""
            except urllib.error.HTTPError as e:
                try:
                    code = e.code
                    body = e.read(200_000).decode("utf-8", "replace") if c["expect"] and not c["expect"].isdigit() else ""
                finally:
                    e.close()
            e = c["expect"].strip()
            ok = (code == int(e)) if e.isdigit() else (e.lower() in body.lower() if e else code < 400)
            return ok, ms(), f"HTTP {code}" + ("" if ok or not e or e.isdigit() else f", text '{e}' not found") + (f", expected {e}" if not ok and e.isdigit() else ""), None
        if c["kind"] == "tcp":
            h, p = _hostport(c["target"], 0)
            socket.create_connection((host_ok(h), p), timeout=to).close()
            return True, ms(), f"port {p} open", None
        if c["kind"] == "dns":
            ips = sorted({x[4][0] for x in socket.getaddrinfo(c["target"].strip(), None)})
            ok = not c["expect"] or c["expect"] in ips
            return ok, ms(), ", ".join(ips[:4]) + ("" if ok else f" (expected {c['expect']})"), None
        if c["kind"] == "tls":
            from cryptography import x509
            h, p = _hostport(c["target"], 443)
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            with socket.create_connection((host_ok(h), p), timeout=to) as s, ctx.wrap_socket(s, server_hostname=h) as w:
                cert = x509.load_der_x509_certificate(w.getpeercert(True))
            end = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=__import__("datetime").timezone.utc)
            days = (end - __import__("datetime").datetime.now(__import__("datetime").timezone.utc)).days
            return days > 0, ms(), f"certificate valid for {days} more day(s)" if days > 0 else f"certificate expired {-days} day(s) ago", days
    except Exception as e:
        return False, ms(), f"{type(e).__name__}: {str(e)[:150]}", None
    return False, 0, "unknown check type", None


def run_check(c):
    try:
        ok, msec, detail, days = probe(c)
        row = db.q1(
            """UPDATE app_checks SET last_ok=%s,last_ms=%s,last_at=now(),last_detail=%s,
               fails=CASE WHEN %s THEN 0 ELSE fails + 1 END, tls_days=%s WHERE id=%s RETURNING fails""",
            (ok, msec, detail, ok, days, c["id"]),
        )
        fails = row["fails"] if row else (0 if ok else c["fails"] + 1)
        db.ex("INSERT INTO app_results(check_id,ok,ms,detail) VALUES (%s,%s,%s,%s)", (c["id"], ok, msec, detail))
        d = db.q1("SELECT * FROM devices WHERE id=%s", (c["device_id"],))
        if not d:
            return
        fp = f"app:{c['id']}:"
        if fails >= 2:  # two failures in a row: one lost request is not an outage
            alerting.open_alert(d, "app_down", "critical", f"{c['name']} is not working: {detail}", fp + "down", fails)
        elif ok:
            alerting.resolve(fp + "down")
        slow = ok and msec > c["warn_ms"] and c["kind"] in ("http", "tcp", "dns")
        if slow:
            alerting.open_alert(d, "app_slow", "warning", f"{c['name']} is slow: {msec:.0f} ms (limit {c['warn_ms']} ms)", fp + "slow", msec)
        else:
            alerting.resolve(fp + "slow")
        if days is not None and days <= int(settings.get("tls_warn_days")) and days > 0:
            alerting.open_alert(d, "tls_expiring", "critical" if days <= 3 else "warning", f"Certificate of {c['name']} expires in {days} day(s)", fp + "tls", days)
        else:
            alerting.resolve(fp + "tls")
    finally:
        with _mon_lock:
            _inflight.discard(c["id"])


def due():
    return db.q("""UPDATE app_checks SET last_at=now() WHERE enabled AND (last_at IS NULL OR last_at < now() - (interval_s * interval '1 second')) RETURNING *""")


def loop():
    pool = ThreadPoolExecutor(max_workers=16)
    n = 0
    while True:
        try:
            for c in due():
                with _mon_lock:
                    if c["id"] in _inflight:
                        continue
                    _inflight.add(c["id"])
                pool.submit(run_check, c)
            n += 1
            if n % 12 == 0:  # about once a minute
                agent_sweep()
        except Exception:
            log.warning("monitor loop: %s", traceback.format_exc())
        time.sleep(5)


def start():
    threading.Thread(target=loop, name="monitor", daemon=True).start()


def purge():
    db.ex("DELETE FROM app_results WHERE ts < now() - (%s * interval '1 day')", (int(settings.get("app_result_days")),))


class CheckIn(BaseModel):
    name: str
    device_id: int
    kind: str = "http"
    target: str
    expect: str = ""
    verify_tls: bool = True
    interval_s: int = 60
    timeout_s: int = 8
    warn_ms: int = 2000
    enabled: bool = True


def host_ok(host: str):
    """The NODE server itself and cloud metadata addresses are not something to probe from here."""
    if netutil.is_blocked_host(host):
        raise ValueError("Target host is not allowed (loopback or link-local address)")
    return host


def valid_check(b: CheckIn, u=None):
    if b.kind not in ("http", "tcp", "dns", "tls") or not b.name.strip() or not b.target.strip():
        raise HTTPException(400, "A name, a type (http, tcp, dns, tls) and a target are required")
    if b.kind == "http":
        try:
            netutil.check_url_safe(b.target)
        except ValueError as e:
            raise HTTPException(400, str(e))
    if b.kind == "tcp" and not _hostport(b.target, 0)[1]:
        raise HTTPException(400, "A TCP target looks like 10.0.0.5:3306")
    if b.kind in ("tcp", "tls"):
        try:
            host_ok(_hostport(b.target, 443)[0])
        except ValueError as e:
            raise HTTPException(400, str(e))
    if not (10 <= b.interval_s <= 86400 and 1 <= b.timeout_s <= 60 and b.timeout_s < b.interval_s and b.warn_ms >= 1):
        raise HTTPException(400, "Interval is 10-86400 s, timeout 1-60 s (must be less than interval)")
    d = db.q1("SELECT site FROM devices WHERE id=%s", (b.device_id,))
    if not d or (u is not None and site_of(u) and d["site"] != site_of(u)):
        raise HTTPException(400, "Choose a registered device that runs this application")


@router.get("/apps")
def apps(u=R):
    s = site_of(u)
    return db.q(f"""SELECT c.*, d.name device, d.site,
                    (SELECT round(100.0 * count(*) FILTER (WHERE ok) / nullif(count(*),0), 2) FROM app_results r WHERE r.check_id=c.id AND r.ts > now() - interval '24 hours') avail_24h,
                    (SELECT round(avg(ms)::numeric,0) FROM app_results r WHERE r.check_id=c.id AND r.ts > now() - interval '24 hours' AND ok) avg_ms
                    FROM app_checks c JOIN devices d ON d.id=c.device_id {"WHERE d.site=%s" if s else ""} ORDER BY (c.last_ok IS NOT DISTINCT FROM true), d.name, c.name""", [s] if s else None)


@router.post("/apps")
def app_add(b: CheckIn, request: Request, u=O):
    valid_check(b, u)
    try:
        r = db.q1("""INSERT INTO app_checks(name,device_id,kind,target,expect,verify_tls,interval_s,timeout_s,warn_ms,enabled) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                  (b.name.strip(), b.device_id, b.kind, b.target.strip(), b.expect, b.verify_tls, b.interval_s, b.timeout_s, b.warn_ms, b.enabled))
    except Exception:
        raise HTTPException(409, "A check with this name already exists")
    audit(request, "app.check.add", b.name, f"{b.kind} {b.target}")
    return r


@router.put("/apps/{cid}")
def app_edit(cid: int, b: CheckIn, request: Request, u=O):
    check_in_scope(cid, u)
    valid_check(b, u)
    old = db.q1("SELECT * FROM app_checks WHERE id=%s", (cid,))
    if not old:
        raise HTTPException(404, "Unknown check")
    new = b.model_dump()
    db.ex("""UPDATE app_checks SET name=%s,device_id=%s,kind=%s,target=%s,expect=%s,verify_tls=%s,interval_s=%s,timeout_s=%s,warn_ms=%s,enabled=%s,fails=0 WHERE id=%s""",
          (b.name.strip(), b.device_id, b.kind, b.target.strip(), b.expect, b.verify_tls, b.interval_s, b.timeout_s, b.warn_ms, b.enabled, cid))
    audit(request, "app.check.edit", old["name"], diff(old, new))
    return {"ok": True}


@router.delete("/apps/{cid}")
def app_del(cid: int, request: Request, u=O):
    check_in_scope(cid, u)
    r = db.q1("DELETE FROM app_checks WHERE id=%s RETURNING name", (cid,))
    if not r:
        raise HTTPException(404, "Unknown check")
    for a in db.q("SELECT fingerprint FROM alerts WHERE fingerprint LIKE %s AND state<>'resolved'", (f"app:{cid}:%",)):
        alerting.resolve(a["fingerprint"])
    audit(request, "app.check.delete", r["name"])
    return {"ok": True}


@router.post("/apps/{cid}/run")
def app_run(cid: int, u=O):
    check_in_scope(cid, u)
    c = db.q1("SELECT * FROM app_checks WHERE id=%s", (cid,))
    if not c:
        raise HTTPException(404, "Unknown check")
    run_check(c)
    return db.q1("SELECT last_ok, last_ms, last_detail FROM app_checks WHERE id=%s", (cid,))


def check_in_scope(cid: int, u):
    """Site-limited roles only see checks of devices on their site."""
    s = site_of(u)
    if s and not db.q1("SELECT 1 FROM app_checks c JOIN devices d ON d.id=c.device_id WHERE c.id=%s AND d.site=%s", (cid, s)):
        raise HTTPException(404, "Unknown check")


@router.get("/apps/{cid}/history")
def app_hist(cid: int, hours: int = 24, u=R):
    check_in_scope(cid, u)
    hours = max(1, min(hours, 24 * 14))
    return db.q("SELECT ts t, ok, ms v, detail FROM app_results WHERE check_id=%s AND ts > now() - (%s * interval '1 hour') ORDER BY ts", (cid, hours))


# ---------- servers (agent) ----------
class Report(BaseModel):
    hostname: str = ""
    ips: list[str] = []
    os: str = ""
    agent: str = ""
    uptime_s: int | None = None
    cpus: int | None = None
    cpu: float | None = None
    mem: float | None = None
    swap: float | None = None
    load1: float | None = None
    mem_total: int | None = None
    disks: list[dict] = []
    procs: list[dict] = []
    services: list[dict] = []
    net: dict = {}


def find_device(b: Report, src: str):
    """Match agent report to a registered device, preferring the verified TCP source IP over caller-reported IPs."""
    ips = [ip for ip in [src, *b.ips] if ip]
    if ips:
        rows = db.q("SELECT id,name,sys_name,ip,category FROM devices WHERE ip = ANY(%s)", (ips,))
        by_ip = {r["ip"]: r for r in rows}
        for ip in ips:
            if ip in by_ip:
                return by_ip[ip]
    h = b.hostname.lower().split(".")[0]
    if h:
        return db.q1("SELECT id,name,sys_name,ip,category FROM devices WHERE lower(name)=%s OR lower(split_part(coalesce(sys_name,''),'.',1))=%s LIMIT 1", (h, h))
    return None


def judge(d, b: Report, watch):
    did, s = d["id"], settings
    for key, val, warn, kind, label in (("cpu", b.cpu, float(s.get("cpu_warn")), "srv_cpu", "CPU"), ("mem", b.mem, float(s.get("mem_warn")), "srv_mem", "Memory")):
        fp = f"srv:{did}:{key}"
        with _mon_lock:
            _streak[fp] = _streak.get(fp, 0) + 1 if val is not None and val >= warn else 0
            st = _streak[fp]
        if st >= 3:  # three reports in a row, so a short burst is ignored
            alerting.open_alert(d, kind, "critical" if val >= 95 else "warning", f"{label} on {d['name']} is {val:.0f}% (limit {warn:.0f}%)", fp, val)
        elif val is not None and val < warn:
            alerting.resolve(fp)
    seen = set()
    for x in b.disks:
        m, pct = str(x.get("mount", "")), x.get("used_pct")
        if pct is None:
            continue
        fp = f"srv:{did}:disk:{m}"
        seen.add(fp)
        if pct >= float(s.get("disk_warn")):
            alerting.open_alert(d, "srv_disk", "critical" if pct >= float(s.get("disk_crit")) else "warning", f"Disk {m} on {d['name']} is {pct:.0f}% full", fp, pct, m)
        else:
            alerting.resolve(fp)
    state = {str(x.get("name", "")).lower(): bool(x.get("running")) for x in b.services}
    for name in watch:
        fp = f"srv:{did}:svc:{name}"
        if state.get(name.lower(), False):
            alerting.resolve(fp)
        else:
            alerting.open_alert(d, "srv_service", "critical", f"Service {name} is not running on {d['name']}", fp, None, name)
    alerting.resolve(f"srv:{did}:lost")


@router.post("/agent/report")
def agent_report(b: Report, request: Request, u=Depends(need("operator", agent_ok=True))):
    d = find_device(b, request.client.host)
    if not d:
        raise HTTPException(404, "This machine is not a registered device: add it (IP or name must match) and the agent reports again on its next round")
    watch = [r["name"] for r in db.q("SELECT name FROM server_watch WHERE device_id=%s ORDER BY name", (d["id"],))]
    db.ex("""INSERT INTO server_state(device_id,ts,agent,os,hostname,uptime_s,cpus,cpu,mem,swap,load1,mem_total,disks,procs,services,net) VALUES (%s,now(),%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
             ON CONFLICT (device_id) DO UPDATE SET ts=now(),agent=EXCLUDED.agent,os=EXCLUDED.os,hostname=EXCLUDED.hostname,uptime_s=EXCLUDED.uptime_s,cpus=EXCLUDED.cpus,cpu=EXCLUDED.cpu,mem=EXCLUDED.mem,swap=EXCLUDED.swap,
             load1=EXCLUDED.load1,mem_total=EXCLUDED.mem_total,disks=EXCLUDED.disks,procs=EXCLUDED.procs,services=EXCLUDED.services,net=EXCLUDED.net""",
          (d["id"], b.agent[:20], b.os[:120], b.hostname[:120], b.uptime_s, b.cpus, b.cpu, b.mem, b.swap, b.load1, b.mem_total, db.J(b.disks[:30]), db.J(b.procs[:15]), db.J(b.services[:60]), db.J(b.net)))
    now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    rows = [(now, d["id"], k, float(v)) for k, v in (("srv.cpu", b.cpu), ("srv.mem", b.mem), ("srv.swap", b.swap), ("srv.load1", b.load1), ("srv.net_rx", b.net.get("rx_bps")), ("srv.net_tx", b.net.get("tx_bps"))) if v is not None]
    rows += [(now, d["id"], f"srv.disk:{x['mount']}", float(x["used_pct"])) for x in b.disks if x.get("used_pct") is not None and x.get("mount")]
    db.copy_rows("metrics (ts,device_id,key,value)", rows)
    judge(d, b, watch)
    return {"ok": True, "device": d["name"], "watch": watch, "interval": int(settings.get("agent_interval"))}


def agent_sweep():
    """A server whose agent went quiet for three rounds gets an alert, and it clears itself when reports resume."""
    lim = int(settings.get("agent_interval")) * 3 + 30
    for r in db.q("SELECT d.*, s.ts FROM server_state s JOIN devices d ON d.id=s.device_id WHERE d.enabled AND s.ts < now() - (%s * interval '1 second')", (lim,)):
        alerting.open_alert(r, "agent_lost", "warning", f"No report from the agent on {r['name']} since {r['ts']:%Y-%m-%d %H:%M} UTC", f"srv:{r['id']}:lost", None)


@router.get("/servers")
def servers(u=R):
    s = site_of(u)
    return db.q(f"""SELECT d.id,d.name,d.ip,d.site,d.category,d.status, s.ts,s.os,s.hostname,s.uptime_s,s.cpus,s.cpu,s.mem,s.swap,s.load1,s.mem_total,s.agent,
                    (SELECT max((x->>'used_pct')::float) FROM jsonb_array_elements(s.disks) x) disk_max,
                    (SELECT count(*) FROM alerts a WHERE a.device_id=d.id AND a.state<>'resolved' AND a.fingerprint LIKE 'srv:%%') alerts,
                    (SELECT count(*) FROM server_watch w WHERE w.device_id=d.id) watched
                    FROM server_state s JOIN devices d ON d.id=s.device_id {"WHERE d.site=%s" if s else ""} ORDER BY alerts DESC, d.name""", [s] if s else None)


@router.get("/servers/{did}")
def server(did: int, hours: int = 6, u=R):
    r = db.q1("SELECT d.id,d.name,d.ip,d.site,d.status,s.* FROM server_state s JOIN devices d ON d.id=s.device_id WHERE d.id=%s", (did,))
    if not r or (site_of(u) and r["site"] != site_of(u)):
        raise HTTPException(404, "No agent data for this device yet")
    hours = max(1, min(hours, 24 * 14))
    series = {}
    for k in ("srv.cpu", "srv.mem", "srv.load1", "srv.net_rx", "srv.net_tx"):
        series[k] = db.q("SELECT ts t, value v FROM metrics WHERE device_id=%s AND key=%s AND ts > now() - (%s * interval '1 hour') ORDER BY ts", (did, k, hours))
    r["series"] = series
    r["watch"] = [x["name"] for x in db.q("SELECT name FROM server_watch WHERE device_id=%s ORDER BY name", (did,))]
    r["alerts"] = db.q("SELECT id,code,severity,title,state,opened_at FROM alerts WHERE device_id=%s AND fingerprint LIKE 'srv:%%' AND state<>'resolved' ORDER BY opened_at DESC", (did,))
    return r


class Watch(BaseModel):
    names: list[str]


@router.put("/servers/{did}/watch")
def watch_set(did: int, b: Watch, request: Request, u=O):
    d = db.q1("SELECT name, site FROM devices WHERE id=%s", (did,))
    if not d or (site_of(u) and d["site"] != site_of(u)):
        raise HTTPException(404, "Unknown device")
    names = sorted({n.strip() for n in b.names if n.strip()})[:40]
    db.ex("DELETE FROM server_watch WHERE device_id=%s", (did,))
    for n in names:
        db.ex("INSERT INTO server_watch(device_id,name) VALUES (%s,%s)", (did, n))
    audit(request, "server.watch", d["name"], ", ".join(names) or "(none)")
    return {"ok": True}
