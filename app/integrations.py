"""Outside systems that NODE reads from (and, for Wi-Fi, can act on), set up under Admin, Integrations. Passwords and API keys are stored encrypted and never shown again.
  panorama: pulls the system, config and threat logs of Panorama (or a single firewall) through the PAN-OS XML API into the SIEM. Syslog is still the better way for high volume logs.
  ruckus:   Ruckus SmartZone (vSZ) public REST API: access points and connected Wi-Fi clients, with a disconnect action.
  trend_v1, trend_apex: Trend Micro endpoint protection, see trendmicro.py."""
import datetime as dt, json, re, ssl, threading, time, traceback, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from zoneinfo import ZoneInfo
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import config, db, netutil, security, siem, soc, trendmicro
from .security import audit, need

log = config.log
router = APIRouter()
A, O, R = Depends(need("admin")), Depends(need("operator")), Depends(need("viewer"))
KINDS = ("panorama", "ruckus") + trendmicro.KINDS
PAN_LOGS = ("system", "config", "threat", "traffic", "url", "globalprotect")
SEV = {"critical": 2, "high": 3, "medium": 4, "low": 5, "informational": 6}
_run = threading.Lock()


def _open(method, url, body=None, verify=True, timeout=40, headers=None):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", "Accept": "application/json, application/xml"})
    for k, v in (headers or {}).items():
        req.add_unredirected_header(k, v)  # a key must not travel along when the server redirects elsewhere
    try:
        with netutil.safe_urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read(64 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        return e.code, e.read(1024 * 1024)
    except Exception as e:
        raise RuntimeError(f"Cannot connect to {urllib.parse.urlsplit(url).netloc}: {str(e)[:150]}")


def _base(url: str, default_port: int | None = None) -> str:
    b = (url or "").strip().rstrip("/")
    if not re.match(r"^https?://", b, re.I):
        b = "https://" + b
    p = urllib.parse.urlsplit(b)
    host = p.netloc if ":" in p.netloc or not default_port else f"{p.netloc}:{default_port}"
    return f"{p.scheme}://{host}"


def _secret_safe(src) -> tuple[dict, bool]:
    """Decrypt integration credentials safely. Returns (dict, ok); ok=False if stored data_enc cannot be decrypted."""
    if not src or not src.get("data_enc"):
        return {}, True
    try:
        return security.dec(src["data_enc"]), True
    except Exception as e:
        log.warning("integration %s: cannot decrypt stored credentials (%s)", src.get("name", src.get("id", "?")), type(e).__name__)
        return {}, False


def secret(src) -> dict:
    return _secret_safe(src)[0]


# ---------- Panorama / PAN-OS ----------
_XML_BAD = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")


_XML_UNSAFE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.I)
_MAX_RESP_BYTES = 64 * 1024 * 1024


def pan_get(src, sec, **params):
    for attempt in range(3):  # retry transient network glitches or busy management-plane HTML responses with backoff
        try:
            status, body = _open("GET", _base(src["url"]) + "/api/?" + urllib.parse.urlencode(params), verify=src["verify_tls"])
        except RuntimeError:
            if attempt == 2:
                raise
            time.sleep(2 * (attempt + 1))
            continue
        if len(body) >= _MAX_RESP_BYTES:
            raise RuntimeError(f"PAN-OS XML response reached the {_MAX_RESP_BYTES // (1024 * 1024)} MB cap and may be truncated; lower PAGE or narrow the sync window.")
        html = re.match(rb"\s*<!doctype\s+html", body[:200], re.I)  # not XML at all: handled below as "busy", and retried
        if not html and _XML_UNSAFE.search(body[:4096]):
            raise RuntimeError("Refused unsafe XML payload containing DOCTYPE/ENTITY declaration.")
        try:
            if html:
                raise ET.ParseError("HTML page")
            try:
                root = ET.fromstring(body)
            except ET.ParseError:  # threat logs can carry raw bytes (U+FFFF, control characters) that XML 1.0 forbids: drop those characters and parse again
                root = ET.fromstring(_XML_BAD.sub("", body.decode("utf-8", "replace")).encode("utf-8"))
            break
        except ET.ParseError:
            if attempt == 2:
                snip = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body[:3000].decode("utf-8", "replace")))[:120].strip()
                raise RuntimeError(f"The device did not answer with PAN-OS XML (HTTP {status}, {len(body)} bytes: {snip or 'empty'}). Check the address, or try again when the device is less busy.")
            time.sleep(2 * (attempt + 1))
    if root.get("status") == "error":
        raise RuntimeError(root.findtext(".//msg") or root.findtext(".//line") or "PAN-OS refused the request")
    return root


def pan_key(src, sec) -> str:
    if sec.get("api_key"):
        return sec["api_key"]
    root = pan_get(src, sec, type="keygen", user=sec.get("user", ""), password=sec.get("password", ""))
    key = root.findtext(".//key")
    if not key:
        raise RuntimeError("Login rejected: wrong username or password")
    return key


def pan_info(src, sec) -> str:
    key = pan_key(src, sec)
    try:
        root = pan_get(src, sec, type="op", cmd="<show><system><info/></system></show>", key=key)
    except RuntimeError as e:
        if "not authorized" not in str(e):
            raise
        # an admin role limited to the log API is enough for the SIEM feed, so the test falls back to a log query
        pan_logs(src, sec, key, "system", dt.datetime.now(pan_zone(src)).strftime("%Y/%m/%d %H:%M:%S"), 0)
        return "Login and log API work (this account may not run operational commands, which is fine)"
    g = lambda k: root.findtext(f".//{k}") or "-"
    return f"{g('hostname')} · {g('model')} · PAN-OS {g('sw-version')} · serial {g('serial')}"


PAGE = 1000  # smaller page keeps each PAN-OS XML response fast and well below the read cap


def pan_logs(src, sec, key, kind, since: str, skip: int, direction: str = "forward", extra_query: str = ""):
    q = f"(receive_time geq '{since}')"
    if extra_query:
        q = f"{q} and ({extra_query})"
    root = pan_get(src, sec, type="log", **{"log-type": kind}, query=q, nlogs=str(PAGE), skip=str(skip), dir=direction, key=key)
    job = root.findtext(".//job")
    if not job:
        return []
    for _ in range(60):
        r = pan_get(src, sec, type="log", action="get", **{"job-id": job}, key=key)
        if r.findtext(".//job/status") == "FIN":
            return [{c.tag: (c.text or "") for c in e} for e in r.iter("entry")]
        time.sleep(1)
    raise RuntimeError("Panorama did not finish the log query in 60 s")


def pan_message(kind, e) -> tuple[int, str, str]:
    sev = SEV.get((e.get("severity") or "informational").lower(), 6)
    if kind == "config":
        return 6, "panorama-config", f"Config change by {e.get('admin', '?')}: {e.get('cmd', '')} {e.get('path', '')} ({e.get('result', '')})".strip()
    if kind in ("threat", "url"):
        return sev, f"panorama-{kind}", f"{e.get('subtype', kind)} {e.get('threatid') or e.get('category') or e.get('thr_category') or ''} {e.get('src', '')} -> {e.get('dst', '')} app {e.get('app', '')} action {e.get('action', '')} rule {e.get('rule', '')}".strip()
    if kind == "traffic":
        act = (e.get("action") or "").lower()
        tsev = 4 if act in soc.DENY_ACTIONS else 6
        return tsev, "panorama-traffic", f"traffic {act} {e.get('src', '')} -> {e.get('dst', '')} app {e.get('app', '')} zone {e.get('from', '')}->{e.get('to', '')} rule {e.get('rule', '')}".strip()
    if kind == "globalprotect":
        act = (e.get("status") or e.get("action") or "").lower()
        gsev = 3 if "fail" in act or e.get("error") else 6
        return gsev, "panorama-globalprotect", f"GlobalProtect {e.get('eventid') or e.get('stage') or ''} user {e.get('srcuser') or e.get('user') or '-'} {e.get('public_ip') or e.get('src', '')} ({act or 'ok'}) {e.get('error', '')}".strip()
    return sev, "panorama-system", f"{e.get('subtype', '')} {e.get('eventid', '')}: {e.get('opaque') or e.get('description') or ''}".strip()


def pan_zone(src):
    try:
        return ZoneInfo((src["options"] or {}).get("tz") or "Asia/Jakarta")
    except Exception:
        return dt.timezone(dt.timedelta(hours=7))  # WIB, when the container has no timezone database


def pan_sync(src, sec) -> str:
    """Pulls every log type forward from its cursor. First run starts at the last 24 hours so the SOC dashboard shows live data immediately.
    Each log type gets its own time budget so a huge backlog in one type never starves the others."""
    tz, key, cur, total, more = pan_zone(src), pan_key(src, sec), dict(src["cursor"] or {}), 0, False
    logs = (src["options"] or {}).get("logs") or list(PAN_LOGS)
    per_kind_budget = max(12.0, 90.0 / max(1, len(logs)))
    if "v" not in cur:
        if cur:
            db.ex("DELETE FROM events WHERE source='panorama'")
            db.ex("DELETE FROM log_roll WHERE source='panorama'")
        cur = {"v": 2}
    now_tz = dt.datetime.now(tz)
    stale_cut = (now_tz - dt.timedelta(hours=48)).strftime("%Y/%m/%d %H:%M:%S")
    default_since = (now_tz - dt.timedelta(hours=24)).strftime("%Y/%m/%d %H:%M:%S")
    for kind in logs:
        c = cur.get(kind) or {}
        is_fresh = not c.get("t") or c.get("t", "") < stale_cut
        since = default_since if is_fresh else c["t"]
        direction = "backward" if is_fresh else "forward"
        extra_q = "action neq 'allow'" if kind in ("traffic", "url") else ""
        newest, seen, skip = ("" if is_fresh else c.get("t") or ""), ([] if is_fresh else list(c.get("seen", []))), 0
        kind_stop = time.time() + per_kind_budget
        max_pages = 2 if is_fresh else 20
        pages_done = 0
        while pages_done < max_pages:
            rows = pan_logs(src, sec, key, kind, since, skip, direction=direction, extra_query=extra_q)
            pages_done += 1
            soc_batch, parse_errs = [], 0
            for e in rows:
                t, k = e.get("receive_time", ""), f"{e.get('device_name', '')}:{e.get('seqno', '')}"
                if not is_fresh and t == c.get("t") and k in c.get("seen", []):
                    continue
                while siem.Q.qsize() > 80_000:  # let the writer catch up instead of dropping events
                    time.sleep(1)
                sev, app, msg = pan_message(kind, e)
                try:
                    ts = dt.datetime.strptime(t, "%Y/%m/%d %H:%M:%S").replace(tzinfo=tz)
                except ValueError:
                    ts = None
                siem.push("", "panorama", sev, e.get("device_name", ""), app, msg, ts=ts)
                try:
                    soc_batch.append(soc.parse_pan_xml(kind, e, ts=ts))
                except Exception as ex:
                    parse_errs += 1
                    if parse_errs <= 3:
                        log.debug("pan xml parse skip (%s): %s", kind, ex)
                total += 1
                if t > newest:
                    newest, seen = t, [k]
                elif t == newest:
                    seen.append(k)
            if soc_batch:
                soc.store_batch(soc_batch)
            if len(rows) < PAGE:
                break
            skip += PAGE
            if time.time() > kind_stop:
                more = True
                break
        if newest:
            cur[kind] = {"t": newest, "seen": seen[-500:]}
            db.ex("UPDATE integrations SET cursor=%s WHERE id=%s", (db.J(cur), src["id"]))
    cur["more"] = more
    db.ex("UPDATE integrations SET cursor=%s WHERE id=%s", (db.J(cur), src["id"]))
    return f"{total} new log entries" + (", more waiting" if more else "")


# ---------- Ruckus SmartZone ----------
FALLBACK = ["v9_1", "v9_0", "v8_2", "v8_1", "v8_0", "v7_1"]


def vsz_root(src) -> str:
    return _base(src["url"], 8443) + "/wsg/api/public"


def vsz_login(src, sec):
    rt, verify = vsz_root(src), src["verify_tls"]
    try:
        v = json.loads(_open("GET", rt + "/apiInfo", verify=verify, timeout=15)[1]).get("apiSupportVersions") or []
        vers = sorted((x for x in v if re.match(r"^v\d+_\d+$", x)), key=lambda x: tuple(int(n) for n in x[1:].split("_")), reverse=True) + FALLBACK
    except Exception:
        vers = FALLBACK
    err = "no matching API version"
    for ver in dict.fromkeys(vers):
        status, body = _open("POST", f"{rt}/{ver}/serviceTicket", {"username": sec.get("user", ""), "password": sec.get("password", "")}, verify)
        if status == 404:
            err = f"{ver} is not supported"
            continue
        if status in (401, 403):
            raise RuntimeError("vSZ login rejected (wrong username or password, or the account has no API rights)")
        if status >= 400:
            raise RuntimeError(f"vSZ answered HTTP {status}")
        return ver, json.loads(body)["serviceTicket"]
    raise RuntimeError("vSZ API not found: " + err)


def vsz_logout(src, ver, ticket):
    try:
        _open("DELETE", f"{vsz_root(src)}/{ver}/serviceTicket?serviceTicket={ticket}", verify=src["verify_tls"], timeout=10)
    except Exception:
        pass


def vsz_query(src, ver, ticket, path, limit=1000, max_rows=20000):
    out, page = [], 1
    while len(out) < max_rows:
        status, body = _open("POST", f"{vsz_root(src)}/{ver}/{path}?serviceTicket={ticket}", {"filters": [], "fullTextSearch": {"type": "AND", "value": ""}, "attributes": ["*"], "limit": limit, "page": page}, src["verify_tls"], 60)
        if status >= 400:
            raise RuntimeError(f"vSZ {path} answered HTTP {status}")
        j = json.loads(body)
        out += j.get("list") or []
        if not j.get("hasMore") or not j.get("list"):
            break
        page += 1
    return out


def pick(d, *names):
    for n in names:
        if d.get(n) not in (None, ""):
            return d[n]
    return None


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _t(ms):
    ms = _int(ms)
    return dt.datetime.fromtimestamp(ms / 1000 if ms > 1e11 else ms, dt.timezone.utc) if ms else None


def site_of_ap(name, zone, codes, names) -> str:
    """The site from the code in front of the AP name (SRG-RUANG IT), then from the zone name; the codes come from the Sites list (code and aliases)."""
    c = (name or "").split("-")[0].strip().lower()
    return codes.get(c) or names.get(re.sub(r"[^a-z0-9]", "", (zone or "").lower())) or ""


def vsz_sync(src, sec) -> str:
    ver, ticket = vsz_login(src, sec)
    try:
        aps_raw = vsz_query(src, ver, ticket, "query/ap", 500)
        cl_raw = vsz_query(src, ver, ticket, "query/client")
    finally:
        vsz_logout(src, ver, ticket)
    codes, names = {}, {}
    for s in db.q("SELECT name, code, aliases FROM sites"):
        for c in [s["code"], *(s["aliases"] or [])]:
            if c:
                codes[c.lower()] = s["name"]
        names[re.sub(r"[^a-z0-9]", "", s["name"].lower())] = s["name"]
    aps = {}
    for d in aps_raw:
        mac = (pick(d, "apMac", "mac") or "").upper()
        if mac:
            nm, zone = pick(d, "deviceName", "name"), pick(d, "zoneName")
            aps[mac] = (mac, nm, zone, pick(d, "apGroupName"), str(pick(d, "status", "connectionStatus") or ""), pick(d, "model"), pick(d, "ip"), _int(pick(d, "numClients")) or 0, pick(d, "firmwareVersion"), site_of_ap(nm, zone, codes, names))
    rows = {}
    for d in cl_raw:
        mac = (pick(d, "clientMac", "mac", "macAddress") or "").upper()
        if not mac:
            continue
        ap_mac = (pick(d, "apMac", "apMacAddress") or "").upper()
        ap = aps.get(ap_mac)
        user = pick(d, "userName", "username", "user")
        rows[mac] = (mac, pick(d, "ipAddress", "ip", "clientIp"), None if str(user).strip().upper() in ("N/A", "NA", "-") else user, pick(d, "hostname", "hostName", "deviceName"), pick(d, "ssid", "wlanName", "wlan"),
                     pick(d, "apName", "ap") or (ap[1] if ap else None), ap_mac, pick(d, "zoneName", "zone") or (ap[2] if ap else None), ap[9] if ap else "", " · ".join(dict.fromkeys(x for x in (pick(d, "deviceType"), pick(d, "osVendorType")) if x and x != "Unknown")) or pick(d, "osType", "os"),
                     _int(pick(d, "rssi", "receivedSignalStrength")), _int(pick(d, "vlan", "vlanId")), _t(pick(d, "sessionStartTime", "firstConnectTime", "connectedTime", "startTime")))
    with db.pool.connection() as c:
        c.execute("TRUNCATE wifi_aps, wifi_clients")
        with c.cursor() as cur:
            cur.executemany("INSERT INTO wifi_aps(mac,name,zone,ap_group,status,model,ip,clients,firmware,site) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", list(aps.values()))
            cur.executemany("INSERT INTO wifi_clients(mac,ip,username,hostname,ssid,ap_name,ap_mac,zone,site,os,rssi,vlan,started_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", list(rows.values()))
    db.ex("INSERT INTO wifi_counts(site,n) SELECT site, count(*) FROM wifi_clients GROUP BY site")
    db.ex("DELETE FROM wifi_counts WHERE ts < now() - interval '30 days'")
    return f"{len(rows)} Wi-Fi clients, {len(aps)} access points (vSZ API {ver})"


def vsz_disconnect(src, sec, mode, mac, ap_mac):
    ver, ticket = vsz_login(src, sec)
    try:
        status, _ = _open("POST", f"{vsz_root(src)}/{ver}/clients/{mode}?serviceTicket={ticket}", {"mac": mac, "apMac": ap_mac}, src["verify_tls"], 30)
    finally:
        vsz_logout(src, ver, ticket)
    if status == 403:
        raise RuntimeError("The vSZ account may not disconnect clients: give it a role that is allowed to")
    if status not in (200, 204):
        raise RuntimeError(f"vSZ answered HTTP {status}")


# ---------- running them ----------
def sync_one(src):
    t0 = time.time()
    try:
        sec, ok = _secret_safe(src)
        if not ok:
            raise RuntimeError("Stored credentials cannot be decrypted (APP_SECRET changed). Please re-enter the password or API key under Administration, Integrations and Save.")
        msg = pan_sync(src, sec) if src["kind"] == "panorama" else trendmicro.sync(src, sec) if src["kind"] in trendmicro.KINDS else vsz_sync(src, sec)
        detail = f"{msg} in {time.time() - t0:.1f} s".replace("\x00", "")
        db.ex("UPDATE integrations SET last_ok=true, last_at=now(), last_detail=%s WHERE id=%s", (detail, src["id"]))
        if src["kind"] == "panorama" and (db.q1("SELECT cursor FROM integrations WHERE id=%s", (src["id"],)) or {}).get("cursor", {}).get("more"):
            db.ex("UPDATE integrations SET last_at = now() - make_interval(mins => interval_min) + interval '20 seconds' WHERE id=%s", (src["id"],))  # backlog left: run again soon
    except Exception as e:
        err_msg = str(e).replace("\x00", "")[:300]
        db.ex("UPDATE integrations SET last_ok=false, last_at=now(), last_detail=%s WHERE id=%s", (err_msg, src["id"]))
        log.info("integration %s failed: %s", src["name"], err_msg[:200])


def loop():
    time.sleep(15)
    while True:
        try:
            due = db.q("""SELECT * FROM integrations WHERE enabled AND (last_at IS NULL OR last_at < now() - (interval_min * interval '1 minute'))""")
            if due and _run.acquire(blocking=False):
                try:
                    with ThreadPoolExecutor(max_workers=4) as ex:
                        list(ex.map(sync_one, due))
                finally:
                    _run.release()
        except Exception:
            log.warning("integrations loop: %s", traceback.format_exc())
        time.sleep(20)


def start():
    threading.Thread(target=loop, name="integrations", daemon=True).start()


# ---------- API ----------
class IntegIn(BaseModel):
    name: str
    kind: str
    url: str
    verify_tls: bool = True
    enabled: bool = True
    interval_min: int = 5
    user: str = ""
    password: str = ""
    api_key: str = ""
    logs: list[str] = list(PAN_LOGS)
    tz: str = "Asia/Jakarta"


def _public(r):
    sec, ok = _secret_safe(r)
    return {k: r[k] for k in ("id", "name", "kind", "url", "verify_tls", "enabled", "interval_min", "last_ok", "last_at", "last_detail")} | {
        "user": sec.get("user", ""),
        "has_secret": ok and bool(sec.get("password") or sec.get("api_key")),
        "secret_error": not ok,
        "logs": (r["options"] or {}).get("logs", list(PAN_LOGS)),
        "tz": (r["options"] or {}).get("tz", "Asia/Jakarta"),
    }


def _check(b: IntegIn):
    if b.kind not in KINDS or not b.name.strip() or not b.url.strip() or not 1 <= b.interval_min <= 1440:
        raise HTTPException(400, "A name, an address, a kind (panorama, ruckus, trend_v1 or trend_apex) and an interval of 1 to 1440 minutes are required")
    if any(x not in PAN_LOGS for x in b.logs):
        raise HTTPException(400, "Log types are system, config, threat, traffic, url, and globalprotect")


def _store(b: IntegIn, old=None):
    sec = secret(old) if old else {}
    for k, v in (("user", b.user), ("password", b.password), ("api_key", b.api_key)):
        if v:
            sec[k] = v
    return security.enc(sec), db.J({"logs": b.logs, "tz": b.tz})


@router.get("/integrations")
def lst(u=A):
    return [_public(r) for r in db.q("SELECT * FROM integrations ORDER BY id")]


@router.post("/integrations")
def add(b: IntegIn, request: Request, u=A):
    _check(b)
    enc, opt = _store(b)
    try:
        r = db.q1("INSERT INTO integrations(name,kind,url,verify_tls,enabled,interval_min,data_enc,options) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id", (b.name.strip(), b.kind, b.url.strip(), b.verify_tls, b.enabled, b.interval_min, enc, opt))
    except Exception:
        raise HTTPException(409, "An integration with this name already exists")
    audit(request, "integration.add", b.name, f"{b.kind} {b.url}")
    return r


@router.put("/integrations/{iid}")
def edit(iid: int, b: IntegIn, request: Request, u=A):
    _check(b)
    old = db.q1("SELECT * FROM integrations WHERE id=%s", (iid,))
    if not old:
        raise HTTPException(404, "Unknown integration")
    enc, opt = _store(b, old)
    db.ex("UPDATE integrations SET name=%s,kind=%s,url=%s,verify_tls=%s,enabled=%s,interval_min=%s,data_enc=%s,options=%s,last_at=NULL WHERE id=%s", (b.name.strip(), b.kind, b.url.strip(), b.verify_tls, b.enabled, b.interval_min, enc, opt, iid))
    audit(request, "integration.edit", old["name"], f"{b.kind} {b.url} enabled={b.enabled}" + (" (credentials changed)" if b.password or b.api_key else ""))
    return {"ok": True}


@router.delete("/integrations/{iid}")
def delete(iid: int, request: Request, u=A):
    r = db.q1("DELETE FROM integrations WHERE id=%s RETURNING name", (iid,))
    if not r:
        raise HTTPException(404, "Unknown integration")
    audit(request, "integration.delete", r["name"])
    return {"ok": True}


@router.post("/integrations/{iid}/test")
def test(iid: int, u=A):
    src = db.q1("SELECT * FROM integrations WHERE id=%s", (iid,))
    if not src:
        raise HTTPException(404, "Unknown integration")
    try:
        sec, ok = _secret_safe(src)
        if not ok:
            return {"ok": False, "detail": "Stored credentials cannot be decrypted (APP_SECRET changed). Please re-enter Password or API Key and Save."}
        if src["kind"] == "panorama":
            return {"ok": True, "detail": pan_info(src, sec)}
        if src["kind"] in trendmicro.KINDS:
            return {"ok": True, "detail": trendmicro.test(src, sec)}
        ver, ticket = vsz_login(src, sec)
        vsz_logout(src, ver, ticket)
        return {"ok": True, "detail": f"Logged in to the vSZ API {ver}"}
    except Exception as e:
        return {"ok": False, "detail": str(e).replace("\x00", "")[:300]}


@router.post("/integrations/{iid}/sync")
def sync_now(iid: int, request: Request, u=A):
    src = db.q1("SELECT * FROM integrations WHERE id=%s", (iid,))
    if not src:
        raise HTTPException(404, "Unknown integration")
    sync_one(src)
    audit(request, "integration.sync", src["name"])
    return db.q1("SELECT last_ok, last_detail FROM integrations WHERE id=%s", (iid,))


# ---------- Wi-Fi (from the Ruckus integration) ----------
def _own(u) -> str:
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


@router.get("/wifi/summary")
def wifi_summary(u=R):
    s = _own(u)
    w, a = (" WHERE site=%s", [s]) if s else ("", [])
    return {"configured": bool(db.q1("SELECT 1 FROM integrations WHERE kind='ruckus'")), "aps": db.q1(f"SELECT count(*) total, count(*) FILTER (WHERE lower(status) ~ '^online') online FROM wifi_aps{w}", a),
            "clients": db.q1(f"SELECT count(*) n FROM wifi_clients{w}", a)["n"], "by_site": db.q(f"SELECT site, count(*) n FROM wifi_clients{w} GROUP BY 1 ORDER BY 2 DESC", a),
            "updated": (db.q1("SELECT max(last_at) t FROM integrations WHERE kind='ruckus'") or {}).get("t")}


@router.get("/wifi/aps")
def wifi_aps(site: str = "", q: str = "", u=R):
    s = _own(u) or site
    w, a = ["true"], []
    if s:
        w.append("site=%s")
        a.append(s)
    if q:
        w.append("(coalesce(name,'') || ' ' || coalesce(zone,'') || ' ' || coalesce(ip,'') || ' ' || mac) ILIKE %s")
        a.append(f"%{q}%")
    return db.q(f"SELECT mac,name,zone,site,status,model,ip,clients,firmware FROM wifi_aps WHERE {' AND '.join(w)} ORDER BY site, name LIMIT 1000", a)


@router.get("/wifi/clients")
def wifi_clients(site: str = "", q: str = "", ap: str = "", limit: int = 300, offset: int = 0, u=R):
    s = _own(u) or site
    w, a = ["true"], []
    for cond, val in (("site=%s", s), ("ap_mac=%s", ap)):
        if val:
            w.append(cond)
            a.append(val)
    if q:
        w.append("(mac || ' ' || coalesce(ip,'') || ' ' || coalesce(username,'') || ' ' || coalesce(hostname,'') || ' ' || coalesce(ssid,'') || ' ' || coalesce(ap_name,'')) ILIKE %s")
        a.append(f"%{q}%")
    return db.q(f"SELECT mac,ip,username,hostname,ssid,ap_name,ap_mac,zone,site,os,rssi,vlan,started_at FROM wifi_clients WHERE {' AND '.join(w)} ORDER BY site, ap_name, mac LIMIT %s OFFSET %s", a + [min(limit, 1000), offset])


class Kick(BaseModel):
    mac: str
    ap_mac: str = ""
    mode: str = "disconnect"


@router.post("/wifi/disconnect")
def wifi_disconnect(b: Kick, request: Request, u=O):
    if b.mode not in ("disconnect", "deauth") or not re.fullmatch(r"[0-9A-Fa-f:\-]{12,17}", b.mac):
        raise HTTPException(400, "A client MAC address and a mode of disconnect or deauth are required")
    if u.get("scope") == "own":  # a role limited to one site may only kick the clients of that site
        c = db.q1("SELECT site FROM wifi_clients WHERE upper(replace(mac,'-',':'))=%s", (b.mac.upper().replace("-", ":"),))
        if not c or c["site"] != u.get("site"):
            raise HTTPException(404, "Client not found")
    src = db.q1("SELECT * FROM integrations WHERE kind='ruckus' AND enabled ORDER BY id LIMIT 1")
    if not src:
        raise HTTPException(400, "No Ruckus integration is set up (Admin, Integrations)")
    try:
        vsz_disconnect(src, secret(src), b.mode, b.mac.upper(), b.ap_mac.upper())
    except RuntimeError as e:
        raise HTTPException(502, str(e))
    audit(request, "wifi." + b.mode, b.mac.upper(), f"AP {b.ap_mac or '-'} through {src['name']}")
    return {"ok": True}
