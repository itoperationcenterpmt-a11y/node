"""SOC Monitoring & Palo Alto Panorama SIEM analytics:
- Parses PAN-OS XML API entries (threat, traffic, url, globalprotect, system, config)
- Parses real-time PAN-OS CSV syslog lines arriving on UDP/TCP 514
- Accepts Panorama HTTP Log Forwarding / SIEM JSON via POST /api/soc/ingest
- Provides KQL-style search & structured telemetry for the SOC Monitoring Dashboard."""
import csv, datetime as dt, io, json, random, re, threading, time
from collections import deque
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel
from . import config, db, security, settings
from .security import audit, need

log = config.log
router = APIRouter()
R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))

# Rolling ingestion timestamps for live EPS calculation
_eps_lock = threading.Lock()
_eps_ring: deque[float] = deque(maxlen=200_000)

# Country centroids (lat, lon) for the GeoIP Threat Map
COUNTRY_COORDS: dict[str, tuple[float, float]] = {
    "china": (35.8, 104.2), "cn": (35.8, 104.2),
    "russia": (61.5, 95.0), "russian federation": (61.5, 95.0), "ru": (61.5, 95.0),
    "united states": (38.0, -97.0), "usa": (38.0, -97.0), "us": (38.0, -97.0),
    "netherlands": (52.1, 5.3), "nl": (52.1, 5.3),
    "germany": (51.2, 10.4), "de": (51.2, 10.4),
    "singapore": (1.35, 103.8), "sg": (1.35, 103.8),
    "indonesia": (-2.5, 118.0), "id": (-2.5, 118.0),
    "india": (20.6, 78.9), "in": (20.6, 78.9),
    "brazil": (-14.2, -51.9), "br": (-14.2, -51.9),
    "united kingdom": (54.0, -2.5), "uk": (54.0, -2.5), "gb": (54.0, -2.5),
    "france": (46.2, 2.2), "fr": (46.2, 2.2),
    "japan": (36.2, 138.2), "jp": (36.2, 138.2),
    "south korea": (36.5, 127.8), "korea": (36.5, 127.8), "kr": (36.5, 127.8),
    "vietnam": (14.1, 108.3), "vn": (14.1, 108.3),
    "hong kong": (22.3, 114.2), "hk": (22.3, 114.2),
    "taiwan": (23.7, 121.0), "tw": (23.7, 121.0),
    "australia": (-25.3, 133.8), "au": (-25.3, 133.8),
    "canada": (56.1, -106.3), "ca": (56.1, -106.3),
    "iran": (32.4, 53.7), "ir": (32.4, 53.7),
    "north korea": (40.3, 127.5), "kp": (40.3, 127.5),
    "ukraine": (48.4, 31.2), "ua": (48.4, 31.2),
    "turkey": (39.0, 35.2), "tr": (39.0, 35.2),
    "malaysia": (4.2, 101.9), "my": (4.2, 101.9),
    "thailand": (15.9, 100.9), "th": (15.9, 100.9),
    "poland": (52.0, 19.1), "pl": (52.0, 19.1),
    "romania": (45.9, 25.0), "ro": (45.9, 25.0),
    "sweden": (60.1, 18.6), "se": (60.1, 18.6),
    "ireland": (53.4, -8.2), "ie": (53.4, -8.2),
    "south africa": (-30.5, 22.9), "za": (-30.5, 22.9),
    "mexico": (23.6, -102.5), "mx": (23.6, -102.5),
}

COUNTRY_DISPLAY: dict[str, str] = {
    "cn": "China", "ru": "Russia", "russian federation": "Russia",
    "us": "USA", "united states": "USA", "nl": "Netherlands",
    "de": "Germany", "sg": "Singapore", "id": "Indonesia",
    "in": "India", "br": "Brazil", "gb": "United Kingdom", "uk": "United Kingdom",
    "fr": "France", "jp": "Japan", "kr": "South Korea", "vn": "Vietnam",
    "hk": "Hong Kong", "tw": "Taiwan", "au": "Australia", "ca": "Canada",
    "ir": "Iran", "kp": "North Korea", "ua": "Ukraine", "tr": "Turkey",
    "my": "Malaysia", "th": "Thailand", "pl": "Poland", "ro": "Romania",
}

DENY_ACTIONS = ("deny", "drop", "drop-packet", "drop-all-packets", "reset-both", "reset-client", "reset-server", "block-url", "block-ip", "block-continue", "sinkhole")
PAN_SEV_NORM = {
    "critical": "critical", "crit": "critical", "emergency": "critical", "alert": "critical",
    "high": "high", "error": "high", "err": "high",
    "medium": "medium", "warning": "medium", "warn": "medium",
    "low": "low", "notice": "low", "informational": "low", "info": "low", "debug": "low",
}


def norm_sev(val: str | int | None) -> str:
    if isinstance(val, int):
        if val <= 2:
            return "critical"
        if val == 3:
            return "high"
        if val == 4:
            return "medium"
        return "low"
    return PAN_SEV_NORM.get((val or "").strip().lower(), "low")


def norm_country(val: str) -> str:
    s = (val or "").strip()
    if not s or s.lower() in ("10.0.0.0-10.255.255.255", "172.16.0.0-172.31.255.255", "192.168.0.0-192.168.255.255", "reserved", "unknown", "none"):
        return ""
    return COUNTRY_DISPLAY.get(s.lower(), s)


def _to_int(v) -> int | None:
    try:
        n = int(str(v).strip())
        return n if n >= 0 else None
    except Exception:
        return None


def _record_eps(n: int = 1):
    now = time.monotonic()
    with _eps_lock:
        for _ in range(min(n, 5000)):
            _eps_ring.append(now)


def current_eps() -> float:
    now = time.monotonic()
    cutoff = now - 60.0
    with _eps_lock:
        while _eps_ring and _eps_ring[0] < cutoff:
            _eps_ring.popleft()
        return round(len(_eps_ring) / 60.0, 1)


# ---------- PAN-OS Parsers ----------
def parse_pan_xml(kind: str, e: dict, ts: dt.datetime | None = None) -> dict:
    """Convert one Panorama XML API <entry> dict into a normalized soc_events row."""
    k = (kind or "threat").lower()
    subtype = (e.get("subtype") or e.get("eventid") or k).strip().lower()
    observer = (e.get("device_name") or e.get("dvc") or e.get("serial") or "Panorama").strip()
    action = (e.get("action") or e.get("status") or e.get("result") or "").strip().lower()
    app = (e.get("app") or "").strip().lower()
    if app in ("incomplete", "not-applicable", "insufficient-data"):
        app = app
    url_cat = (e.get("category") or e.get("url_category") or "").strip().lower()
    if url_cat in ("any", "unknown", "not-resolved"):
        url_cat = ""
    rule = (e.get("rule") or "").strip()
    src_ip = (e.get("src") or e.get("public_ip") or e.get("client_ip") or "").strip()
    dst_ip = (e.get("dst") or e.get("private_ip") or "").strip()
    src_zone = (e.get("from") or e.get("srczone") or "").strip()
    dst_zone = (e.get("to") or e.get("dstzone") or "").strip()
    src_country = norm_country(e.get("srcloc") or e.get("src_region") or e.get("location") or "")
    dst_country = norm_country(e.get("dstloc") or "")
    username = (e.get("srcuser") or e.get("user") or e.get("admin") or "").strip()
    sev = norm_sev(e.get("severity"))
    if k == "traffic" and action in DENY_ACTIONS and sev == "low":
        sev = "medium"
    if k == "globalprotect":
        if "fail" in action or "fail" in (e.get("error") or "").lower() or "fail" in subtype:
            action = "auth-failed"
            sev = "high"
        elif not action:
            action = "success"
        if not app:
            app = "globalprotect"
    if k == "url" or subtype == "url":
        k = "url"
        if not action:
            action = "block-url"
    threat_name = (
        e.get("threatid")
        or e.get("thr_category")
        or e.get("misc")
        or e.get("opaque")
        or e.get("description")
        or e.get("error")
        or e.get("cmd")
        or rule
        or subtype
    ).strip()
    if k == "config":
        threat_name = f"Config: {e.get('cmd', '')} {e.get('path', '')} ({e.get('result', '')})".strip()
    return {
        "ts": ts or dt.datetime.now(dt.timezone.utc),
        "source": "panorama",
        "log_type": k,
        "subtype": subtype[:60],
        "observer": observer[:120],
        "device_id": None,
        "src_ip": src_ip[:64],
        "dst_ip": dst_ip[:64],
        "src_port": _to_int(e.get("sport")),
        "dst_port": _to_int(e.get("dport")),
        "src_zone": src_zone[:64],
        "dst_zone": dst_zone[:64],
        "src_country": src_country[:64],
        "dst_country": dst_country[:64],
        "app": app[:64],
        "url_category": url_cat[:64],
        "rule": rule[:120],
        "threat_name": threat_name[:280],
        "username": username[:120],
        "severity": sev,
        "action": action[:40],
        "bytes": _to_int(e.get("bytes")) or 0,
        "raw": json.dumps(e, ensure_ascii=False)[:2000],
    }


def parse_pan_syslog(msg: str, host: str = "", src_ip: str = "", ts: dt.datetime | None = None, device_id: int | None = None) -> dict | None:
    """Parse a PAN-OS CSV syslog message (TRAFFIC, THREAT, SYSTEM, CONFIG, GLOBALPROTECT).
    Returns a normalized soc_events dict, or None if the message is not PAN-OS CSV."""
    if not msg or "," not in msg:
        return None
    # PAN-OS CSV logs have type at field index 3 (0-based): FUTURE,ReceiveTime,Serial,Type,Subtype,...
    if not any(tok in msg[:140] for tok in (",THREAT,", ",TRAFFIC,", ",SYSTEM,", ",CONFIG,", ",GLOBALPROTECT,")):
        return None
    try:
        cols = next(csv.reader(io.StringIO(msg)))
    except Exception:
        return None
    if len(cols) < 12:
        return None
    ltype = cols[3].strip().upper()
    if ltype not in ("THREAT", "TRAFFIC", "SYSTEM", "CONFIG", "GLOBALPROTECT"):
        return None
    g = lambda idx: cols[idx].strip() if idx < len(cols) else ""
    subtype = g(4).lower()
    observer = host or g(2) or src_ip or "Panorama"

    if ltype == "TRAFFIC":
        action = g(30).lower()
        sev = "medium" if action in DENY_ACTIONS else "low"
        return {
            "ts": ts or dt.datetime.now(dt.timezone.utc),
            "source": "syslog",
            "log_type": "traffic",
            "subtype": subtype[:60],
            "observer": (g(63) or observer)[:120],
            "device_id": device_id,
            "src_ip": g(7)[:64],
            "dst_ip": g(8)[:64],
            "src_port": _to_int(g(24)),
            "dst_port": _to_int(g(25)),
            "src_zone": g(16)[:64],
            "dst_zone": g(17)[:64],
            "src_country": norm_country(g(41))[:64],
            "dst_country": norm_country(g(42))[:64],
            "app": g(14).lower()[:64],
            "url_category": ("" if g(36).lower() in ("any", "unknown") else g(36).lower())[:64],
            "rule": g(11)[:120],
            "threat_name": (f"Traffic {action}: {g(11) or g(14)}" if action in DENY_ACTIONS else g(11) or g(14))[:280],
            "username": g(12)[:120],
            "severity": sev,
            "action": action[:40],
            "bytes": _to_int(g(31)) or 0,
            "raw": msg[:2000],
        }

    if ltype == "THREAT":
        is_url = subtype == "url"
        action = g(30).lower() or ("block-url" if is_url else "alert")
        url_cat = g(36).lower()
        if url_cat in ("any", "unknown"):
            url_cat = ""
        sev = norm_sev(g(34))
        threat_id = g(32) or g(31) or g(11) or subtype
        return {
            "ts": ts or dt.datetime.now(dt.timezone.utc),
            "source": "syslog",
            "log_type": "url" if is_url else "threat",
            "subtype": subtype[:60],
            "observer": (g(63) or observer)[:120],
            "device_id": device_id,
            "src_ip": g(7)[:64],
            "dst_ip": g(8)[:64],
            "src_port": _to_int(g(24)),
            "dst_port": _to_int(g(25)),
            "src_zone": g(16)[:64],
            "dst_zone": g(17)[:64],
            "src_country": norm_country(g(41))[:64],
            "dst_country": norm_country(g(42))[:64],
            "app": g(14).lower()[:64],
            "url_category": url_cat[:64],
            "rule": g(11)[:120],
            "threat_name": threat_id[:280],
            "username": g(12)[:120],
            "severity": sev,
            "action": action[:40],
            "bytes": 0,
            "raw": msg[:2000],
        }

    if ltype == "GLOBALPROTECT":
        status_s = g(21).lower() or g(12).lower()
        is_fail = "fail" in status_s or "fail" in subtype or "fail" in msg.lower()
        return {
            "ts": ts or dt.datetime.now(dt.timezone.utc),
            "source": "syslog",
            "log_type": "globalprotect",
            "subtype": (subtype or g(11) or "gateway").lower()[:60],
            "observer": (g(29) or observer)[:120],
            "device_id": device_id,
            "src_ip": (g(16) or g(13) or src_ip)[:64],
            "dst_ip": g(17)[:64],
            "src_port": None,
            "dst_port": None,
            "src_zone": "external",
            "dst_zone": "vpn",
            "src_country": norm_country(g(15))[:64],
            "dst_country": "",
            "app": "globalprotect",
            "url_category": "",
            "rule": g(10)[:120],
            "threat_name": (g(22) or f"GlobalProtect {subtype}: {status_s or 'event'}")[:280],
            "username": g(14)[:120],
            "severity": "high" if is_fail else "low",
            "action": "auth-failed" if is_fail else "allow",
            "bytes": 0,
            "raw": msg[:2000],
        }

    if ltype == "SYSTEM":
        sev = norm_sev(g(12))
        opaque = g(14) or g(7) or subtype
        is_auth_fail = bool(re.search(r"auth.*fail|failed.*login|invalid.*password|vpn.*fail|ike.*fail", opaque, re.I))
        is_vpn = subtype in ("vpn", "globalprotect") or bool(re.search(r"\b(ipsec|ike|tunnel|globalprotect|vpn)\b", opaque, re.I))
        return {
            "ts": ts or dt.datetime.now(dt.timezone.utc),
            "source": "syslog",
            "log_type": "globalprotect" if is_vpn else "system",
            "subtype": subtype[:60],
            "observer": (g(18) or observer)[:120],
            "device_id": device_id,
            "src_ip": src_ip[:64],
            "dst_ip": "",
            "src_port": None,
            "dst_port": None,
            "src_zone": "",
            "dst_zone": "",
            "src_country": "",
            "dst_country": "",
            "app": "globalprotect" if is_vpn else "panos-system",
            "url_category": "",
            "rule": g(7)[:120],
            "threat_name": opaque[:280],
            "username": "",
            "severity": "high" if is_auth_fail and sev == "low" else sev,
            "action": "auth-failed" if is_auth_fail else ("alert" if sev in ("critical", "high") else "info"),
            "bytes": 0,
            "raw": msg[:2000],
        }

    # CONFIG
    return {
        "ts": ts or dt.datetime.now(dt.timezone.utc),
        "source": "syslog",
        "log_type": "config",
        "subtype": subtype[:60],
        "observer": observer[:120],
        "device_id": device_id,
        "src_ip": g(7)[:64],
        "dst_ip": "",
        "src_port": None,
        "dst_port": None,
        "src_zone": "mgmt",
        "dst_zone": "",
        "src_country": "",
        "dst_country": "",
        "app": "panos-config",
        "url_category": "",
        "rule": g(11)[:120],
        "threat_name": f"Config {g(11)} {g(13)} ({g(12)})".strip()[:280],
        "username": g(9)[:120],
        "severity": "low",
        "action": g(12).lower()[:40] or "succeeded",
        "bytes": 0,
        "raw": msg[:2000],
    }


SOC_COLS = "ts,source,log_type,subtype,observer,device_id,src_ip,dst_ip,src_port,dst_port,src_zone,dst_zone,src_country,dst_country,app,url_category,rule,threat_name,username,severity,action,bytes,raw"


def store_batch(rows: list[dict]):
    """Bulk-insert normalized soc_events dicts using PostgreSQL COPY."""
    if not rows:
        return
    tuples = [
        (
            r["ts"], r["source"], r["log_type"], r["subtype"], r["observer"], r["device_id"],
            r["src_ip"], r["dst_ip"], r["src_port"], r["dst_port"], r["src_zone"], r["dst_zone"],
            r["src_country"], r["dst_country"], r["app"], r["url_category"], r["rule"],
            r["threat_name"], r["username"], r["severity"], r["action"], r["bytes"], r["raw"],
        )
        for r in rows
    ]
    db.copy_rows(f"soc_events ({SOC_COLS})", tuples)
    _record_eps(len(rows))


def purge():
    db.purge_batched("soc_events", "ts < now() - (%s * interval '1 day')", (int(settings.get("siem_retention_days")),))


# ---------- Safe KQL-style query compiler ----------
_KQL_FIELD_MAP = {
    "action": "action", "panw.panos.action": "action", "event.action": "action",
    "severity": "severity", "sev": "severity", "event.severity": "severity",
    "app": "app", "application": "app", "network.application": "app",
    "host": "observer", "observer": "observer", "observer.name": "observer", "device": "observer",
    "src": "src_ip", "source.ip": "src_ip", "src_ip": "src_ip",
    "dst": "dst_ip", "destination.ip": "dst_ip", "dst_ip": "dst_ip",
    "zone": "__zone__", "src_zone": "src_zone", "dst_zone": "dst_zone",
    "country": "src_country", "src_country": "src_country",
    "category": "log_type", "event.category": "__cat__", "type": "log_type", "log_type": "log_type",
    "url": "url_category", "url_category": "url_category",
    "rule": "rule", "threat": "threat_name", "user": "username", "username": "username",
}


def compile_kql(q: str) -> tuple[str, list]:
    """Translate simple KQL queries (field:value, wildcards *, OR / AND, or free text) into parameterized SQL."""
    q = (q or "").strip()
    if not q:
        return "", []
    # Strip leading "KQL:" prefix if pasted from UI placeholder
    q = re.sub(r"^kql:\s*", "", q, flags=re.I).strip()
    if not q:
        return "", []
    or_groups = re.split(r"\s+OR\s+", q, flags=re.I)
    or_sqls, params = [], []
    for grp in or_groups:
        tokens = re.findall(r'[\w.]+:"[^"]+"|[\w.]+:\S+|"[^"]+"|\S+', grp)
        and_sqls = []
        for tok in tokens:
            if tok.upper() == "AND":
                continue
            neg = tok.startswith("-") or tok.upper() == "NOT"
            if tok.upper() == "NOT":
                continue
            if neg:
                tok = tok[1:]
            if ":" in tok:
                fk, fv = tok.split(":", 1)
                col = _KQL_FIELD_MAP.get(fk.lower())
                fv = fv.strip('"')
                if not col:
                    # Unknown field: fall back to text search across main columns
                    pat = f"%{fv.replace('*', '%')}%"
                    and_sqls.append("(threat_name ILIKE %s OR rule ILIKE %s OR app ILIKE %s OR observer ILIKE %s)")
                    params.extend([pat, pat, pat, pat])
                    continue
                if fv == "*":
                    if col == "__zone__":
                        and_sqls.append("(src_zone <> '' OR dst_zone <> '')")
                    elif col == "__cat__":
                        and_sqls.append("log_type <> ''")
                    else:
                        and_sqls.append(f"{col} <> ''")
                    continue
                if col == "__cat__":
                    if fv.lower() in ("intrusion_detection", "malware", "threat"):
                        and_sqls.append("log_type IN ('threat','url')")
                    elif fv.lower() in ("authentication", "vpn", "globalprotect"):
                        and_sqls.append("log_type = 'globalprotect'")
                    elif fv.lower() in ("network", "traffic"):
                        and_sqls.append("log_type = 'traffic'")
                    else:
                        pat = f"%{fv.replace('*', '%')}%"
                        and_sqls.append("(log_type ILIKE %s OR subtype ILIKE %s)")
                        params.extend([pat, pat])
                    continue
                if col == "__zone__":
                    pat = fv.replace("*", "%") if "*" in fv else f"%{fv}%"
                    clause = "(src_zone ILIKE %s OR dst_zone ILIKE %s)"
                    and_sqls.append(f"NOT {clause}" if neg else clause)
                    params.extend([pat, pat])
                    continue
                if "*" in fv:
                    pat = fv.replace("*", "%")
                    clause = f"{col} ILIKE %s"
                else:
                    pat = fv if col in ("severity", "action", "log_type") else f"%{fv}%"
                    clause = f"lower({col}) = lower(%s)" if col in ("severity", "action", "log_type") else f"{col} ILIKE %s"
                and_sqls.append(f"NOT ({clause})" if neg else clause)
                params.append(pat)
            else:
                term = tok.strip('"').replace("*", "%")
                pat = f"%{term}%"
                clause = "(observer ILIKE %s OR src_ip ILIKE %s OR dst_ip ILIKE %s OR app ILIKE %s OR threat_name ILIKE %s OR rule ILIKE %s OR action ILIKE %s OR url_category ILIKE %s OR username ILIKE %s)"
                and_sqls.append(f"NOT {clause}" if neg else clause)
                params.extend([pat] * 9)
        if and_sqls:
            or_sqls.append("(" + " AND ".join(and_sqls) + ")")
    if not or_sqls:
        return "", []
    return "(" + " OR ".join(or_sqls) + ")", params


def _build_where(hours: int, host: str = "", zone: str = "", action: str = "", q: str = "", offset_hours: int = 0) -> tuple[str, list]:
    w = []
    a = []
    if offset_hours:
        w.append("ts >= now() - (%s * interval '1 hour') AND ts < now() - (%s * interval '1 hour')")
        a.extend([hours + offset_hours, offset_hours])
    else:
        w.append("ts >= now() - (%s * interval '1 hour')")
        a.append(hours)
    if host:
        w.append("observer = %s")
        a.append(host)
    if zone:
        w.append("(src_zone = %s OR dst_zone = %s)")
        a.extend([zone, zone])
    if action:
        w.append("lower(action) = lower(%s)")
        a.append(action)
    ksql, kp = compile_kql(q)
    if ksql:
        w.append(ksql)
        a.extend(kp)
    return " AND ".join(w), a


# ---------- API Endpoints ----------
@router.get("/soc/dashboard")
def soc_dashboard(hours: int = 24, host: str = "", zone: str = "", action: str = "", q: str = "", u=R):
    hours = max(1, min(hours, 720))
    wh, args = _build_where(hours, host, zone, action, q)
    wh_prev, args_prev = _build_where(hours, host, zone, action, q, offset_hours=hours)

    # Panorama integration status + firewall inventory count
    pan_src = db.q1("SELECT id, name, url, enabled, interval_min, last_at, last_ok, last_detail, options FROM integrations WHERE kind='panorama' ORDER BY id LIMIT 1")
    fw_total = db.q1("SELECT count(*) n FROM devices WHERE enabled AND (role IN ('firewall','edge') OR lower(vendor) LIKE '%%palo%%' OR lower(model) LIKE '%%panorama%%')")["n"]
    obs_cnt = db.q1(f"SELECT count(DISTINCT observer) n FROM soc_events WHERE ts >= now() - (%s * interval '1 hour') AND observer <> ''", (hours,))["n"]
    has_sample = bool(db.q1("SELECT 1 FROM soc_events WHERE source='sample' LIMIT 1"))

    # KPI totals (current & previous window)
    kpi = db.q1(f"""SELECT
        count(*) total_events,
        count(*) FILTER (WHERE log_type IN ('threat','url') OR severity IN ('critical','high')) threats,
        count(*) FILTER (WHERE severity='critical') crit,
        count(*) FILTER (WHERE severity='high') high,
        count(*) FILTER (WHERE lower(action) = ANY(%s)) denied,
        count(*) FILTER (WHERE log_type='globalprotect' AND (lower(action) LIKE '%%fail%%' OR severity IN ('critical','high')) OR (lower(threat_name) ~* 'auth.*fail|brute|login fail|invalid.*pass')) failed_auth
        FROM soc_events WHERE {wh}""", [list(DENY_ACTIONS)] + args)

    prev = db.q1(f"""SELECT
        count(*) FILTER (WHERE log_type IN ('threat','url') OR severity IN ('critical','high')) threats,
        count(*) FILTER (WHERE lower(action) = ANY(%s)) denied,
        count(*) FILTER (WHERE log_type='globalprotect' AND (lower(action) LIKE '%%fail%%' OR severity IN ('critical','high')) OR (lower(threat_name) ~* 'auth.*fail|brute|login fail|invalid.*pass')) failed_auth
        FROM soc_events WHERE {wh_prev}""", [list(DENY_ACTIONS)] + args_prev)

    def pct_delta(cur_v: int, prev_v: int) -> float | None:
        if not prev_v:
            return None
        return round(((cur_v - prev_v) / prev_v) * 100.0, 1)

    # Time bucket step for trends & sparklines
    bucket_sec = 300 if hours <= 2 else 1800 if hours <= 12 else 7200 if hours <= 48 else 21600 if hours <= 168 else 86400
    trends = db.q(f"""SELECT to_timestamp(floor(extract(epoch FROM ts) / %s) * %s) AS t,
        count(*) total,
        count(*) FILTER (WHERE severity='critical') critical,
        count(*) FILTER (WHERE severity='high') high,
        count(*) FILTER (WHERE severity='medium') medium,
        count(*) FILTER (WHERE severity='low') low,
        count(*) FILTER (WHERE lower(action) = ANY(%s)) denied,
        count(*) FILTER (WHERE log_type='globalprotect' AND lower(action) NOT LIKE '%%fail%%') vpn_ok,
        count(*) FILTER (WHERE (log_type='globalprotect' AND lower(action) LIKE '%%fail%%') OR lower(threat_name) ~* 'auth.*fail|brute|login fail') auth_fail
        FROM soc_events WHERE {wh} GROUP BY 1 ORDER BY 1""", [bucket_sec, bucket_sec, list(DENY_ACTIONS)] + args)

    # Top App-ID & Blocked Applications
    top_apps = db.q(f"""SELECT app, count(*) n, count(*) FILTER (WHERE lower(action) = ANY(%s)) blocked
        FROM soc_events WHERE {wh} AND app <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 8""", [list(DENY_ACTIONS)] + args)

    # Blocked URL Categories
    url_cats = db.q(f"""SELECT url_category AS category, count(*) n
        FROM soc_events WHERE {wh} AND url_category <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 7""", args)

    # GlobalProtect & IPSec VPN status
    vpn_users = db.q1(f"""SELECT count(DISTINCT username) n FROM soc_events
        WHERE {wh} AND log_type='globalprotect' AND username <> '' AND lower(action) NOT LIKE '%%fail%%'""", args)["n"]
    vpn_tunnels = db.q1(f"""SELECT
        count(DISTINCT observer) FILTER (WHERE log_type='globalprotect' AND lower(action) NOT LIKE '%%fail%%') up_n,
        count(DISTINCT src_ip) FILTER (WHERE log_type='globalprotect' AND lower(action) LIKE '%%fail%%') fail_n
        FROM soc_events WHERE {wh}""", args)

    # GeoIP Threat Map (top source countries with coords)
    geo_rows = db.q(f"""SELECT src_country AS country, count(*) n
        FROM soc_events WHERE {wh} AND src_country <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", args)
    geo_tot = sum(r["n"] for r in geo_rows) or 1
    geo = []
    for r in geo_rows:
        cname = r["country"]
        lat, lon = COUNTRY_COORDS.get(cname.lower(), (20.0, 0.0))
        geo.append({
            "country": cname,
            "n": r["n"],
            "pct": round((r["n"] / geo_tot) * 100, 1),
            "lat": lat,
            "lon": lon,
        })

    # Recent Alerts & Blocked Sessions (real-time triage)
    recent = db.q(f"""SELECT id, ts, source, log_type, subtype, observer, device_id, src_ip, dst_ip, src_port, dst_port,
        src_zone, dst_zone, src_country, app, url_category, rule, threat_name, username, severity, action, bytes
        FROM soc_events WHERE {wh} ORDER BY ts DESC LIMIT 80""", args)

    # Facets for dropdowns
    hosts = [r["observer"] for r in db.q("SELECT DISTINCT observer FROM soc_events WHERE ts >= now() - (%s * interval '1 hour') AND observer <> '' ORDER BY 1 LIMIT 80", (max(hours, 168),))]
    zones = [r["z"] for r in db.q("""SELECT DISTINCT z FROM (
        SELECT src_zone z FROM soc_events WHERE ts >= now() - (%s * interval '1 hour') AND src_zone <> ''
        UNION SELECT dst_zone z FROM soc_events WHERE ts >= now() - (%s * interval '1 hour') AND dst_zone <> ''
    ) t ORDER BY 1 LIMIT 60""", (max(hours, 168), max(hours, 168)))]
    actions = [r["action"] for r in db.q("SELECT DISTINCT lower(action) action FROM soc_events WHERE ts >= now() - (%s * interval '1 hour') AND action <> '' ORDER BY 1 LIMIT 30", (max(hours, 168),))]

    # Ingestion health & EPS average
    eps_live = current_eps()
    eps_avg = round(kpi["total_events"] / max(hours * 3600, 1), 2)
    if pan_src and pan_src["enabled"] and pan_src["last_ok"] is True:
        conn_state = "connected"
        health_pct = 100
    elif kpi["total_events"] > 0:
        conn_state = "connected" if not pan_src or pan_src["last_ok"] is not False else "degraded"
        health_pct = 100 if conn_state == "connected" else 75
    elif pan_src and pan_src["enabled"] and pan_src["last_ok"] is False:
        conn_state = "error"
        health_pct = 0
    else:
        conn_state = "standby"
        health_pct = 100 if obs_cnt > 0 else 0

    return {
        "status": {
            "state": conn_state,
            "health_pct": health_pct,
            "eps": eps_live if eps_live > 0 else eps_avg,
            "eps_avg": eps_avg,
            "firewalls_reporting": obs_cnt,
            "firewalls_total": max(fw_total, obs_cnt),
            "panorama": {
                "id": pan_src["id"],
                "name": pan_src["name"],
                "url": pan_src["url"],
                "enabled": pan_src["enabled"],
                "last_at": pan_src["last_at"],
                "last_ok": pan_src["last_ok"],
                "last_detail": pan_src["last_detail"],
            } if pan_src else None,
            "has_sample": has_sample,
        },
        "kpis": {
            "threats": kpi["threats"],
            "threats_delta": pct_delta(kpi["threats"], prev["threats"]),
            "critical": kpi["crit"],
            "high": kpi["high"],
            "denied": kpi["denied"],
            "denied_delta": pct_delta(kpi["denied"], prev["denied"]),
            "failed_auth": kpi["failed_auth"],
            "failed_auth_delta": pct_delta(kpi["failed_auth"], prev["failed_auth"]),
            "total_events": kpi["total_events"],
        },
        "trends": trends,
        "top_apps": top_apps,
        "url_categories": url_cats,
        "vpn": {
            "active_users": vpn_users,
            "tunnels_up": vpn_tunnels["up_n"],
            "tunnels_fail": vpn_tunnels["fail_n"],
        },
        "geo": geo,
        "recent": recent,
        "facets": {"hosts": hosts, "zones": zones, "actions": actions},
    }


@router.get("/soc/events")
def soc_events(hours: int = 24, host: str = "", zone: str = "", action: str = "", q: str = "", limit: int = 200, offset: int = 0, format: str = "", u=R):
    hours = max(1, min(hours, 720))
    wh, args = _build_where(hours, host, zone, action, q)
    rows = db.q(f"""SELECT id, ts, source, log_type, subtype, observer, src_ip, dst_ip, src_port, dst_port,
        src_zone, dst_zone, src_country, app, url_category, rule, threat_name, username, severity, action, bytes, raw
        FROM soc_events WHERE {wh} ORDER BY ts DESC LIMIT %s OFFSET %s""", args + [min(limit, 5000 if format == "csv" else 500), offset])
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["timestamp", "observer", "log_type", "subtype", "src_ip", "dst_ip", "src_zone", "dst_zone", "src_country", "application", "url_category", "threat_or_rule", "username", "severity", "action"])
        for r in rows:
            w.writerow([r["ts"].isoformat(), r["observer"], r["log_type"], r["subtype"], r["src_ip"], r["dst_ip"], r["src_zone"], r["dst_zone"], r["src_country"], r["app"], r["url_category"], r["threat_name"] or r["rule"], r["username"], r["severity"], r["action"]])
        return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=soc-events.csv"})
    return rows


class SocIngestIn(BaseModel):
    events: list[dict] | None = None
    syslog: str = ""
    source: str = "panorama-http"


@router.post("/soc/ingest")
def soc_ingest(b: SocIngestIn, request: Request, u=O):
    """Accept PAN-OS HTTP Log Forwarding JSON payloads or raw PAN-OS CSV syslog lines."""
    rows = []
    if b.syslog:
        for line in b.syslog.splitlines():
            p = parse_pan_syslog(line.strip())
            if p:
                p["source"] = b.source[:30]
                rows.append(p)
    for item in (b.events or [])[:2000]:
        kind = str(item.get("log_type") or item.get("type") or "threat").lower()
        r = parse_pan_xml(kind, item)
        r["source"] = b.source[:30]
        rows.append(r)
    if rows:
        store_batch(rows)
    audit(request, "soc.ingest", b.source, f"{len(rows)} event(s)")
    return {"ok": True, "ingested": len(rows)}


@router.post("/soc/panorama/sync")
def soc_panorama_sync(request: Request, u=O):
    """Trigger immediate log sync for all enabled Panorama integrations."""
    from . import integrations
    srcs = db.q("SELECT * FROM integrations WHERE kind='panorama' AND enabled ORDER BY id")
    if not srcs:
        raise HTTPException(400, "No Panorama integration is configured yet. Click 'Configure Panorama' first.")
    results = []
    for src in srcs:
        integrations.sync_one(src)
        st = db.q1("SELECT id, name, last_ok, last_detail, last_at FROM integrations WHERE id=%s", (src["id"],))
        results.append(st)
    audit(request, "soc.panorama.sync", ", ".join(s["name"] for s in srcs))
    ok_all = all(r["last_ok"] for r in results)
    return {"ok": ok_all, "results": results, "detail": "; ".join(f"{r['name']}: {r['last_detail']}" for r in results)}


@router.post("/soc/sample")
def soc_sample_seed(request: Request, u=A):
    """Generate realistic Palo Alto Panorama telemetry (24h) for SOC dashboard preview & testing. Clearly tagged source='sample' so it can be cleared anytime."""
    db.ex("DELETE FROM soc_events WHERE source='sample'")
    now = dt.datetime.now(dt.timezone.utc)
    # Use real Panorama/Firewall hostnames from DB if available, otherwise realistic defaults
    fws = [r["name"] for r in db.q("SELECT name FROM devices WHERE enabled AND (role IN ('firewall','edge','management') OR lower(name) ~* 'pan|ngfw') ORDER BY id LIMIT 6")]
    if not fws:
        fws = ["PAN-M300-HO", "PAN-BR-MDN-02", "PAN-BR-JKT-01", "PAN-BR-SBY-01", "PAN-BR-BGD-01"]
    threats = [
        ("Brute-force SSH attack detected", "ssh", "critical", "deny", "vulnerability"),
        ("DNS Tunneling / Command & Control", "dns", "high", "drop", "spyware"),
        ("Unauthorized Peer-to-Peer Traffic", "bittorrent", "medium", "drop", "vulnerability"),
        ("Malicious Domain Blocked", "web-browsing", "critical", "block-url", "url"),
        ("SSL Decryption Exception Alert", "ssl", "low", "alert", "vulnerability"),
        ("Cobalt Strike Beacon C2 Detected", "ssl", "critical", "reset-both", "spyware"),
        ("SQL Injection Attempt Blocked", "web-browsing", "high", "drop", "vulnerability"),
        ("Remote Admin Tool Unauthorized", "anydesk", "medium", "deny", "vulnerability"),
        ("Phishing Credential Harvesting", "web-browsing", "high", "block-url", "url"),
        ("Proxy Avoidance Tunnel Detected", "unauthorized-proxy", "medium", "drop", "url"),
    ]
    url_cats = ["malware", "phishing", "proxy-avoidance", "gambling", "p2p", "command-and-control"]
    countries = [("China", 28), ("Russia", 21), ("USA", 15), ("Netherlands", 11), ("Germany", 8), ("Singapore", 7), ("Brazil", 6), ("India", 4)]
    c_pool = [c for c, w in countries for _ in range(w)]
    ext_ips = ["198.51.100.42", "185.220.101.5", "203.0.113.88", "103.55.22.14", "192.0.2.115", "45.155.205.233", "91.240.118.172", "185.156.73.54", "172.245.11.67"]
    int_ips = ["10.0.4.120", "10.12.8.44", "10.0.5.15", "10.10.2.200", "10.0.1.50", "10.181.2.254", "10.184.42.1"]
    users = ["andi.wijaya", "budi.santoso", "citra.dewi", "dimas.pratama", "eka.putri", "farhan.ali", "gita.sari", "hendra.k", "irfan.m", "joko.w", "kartika.n", "lukman.h"]

    rng = random.Random(42)
    rows = []
    # 480 structured sample events across last 24 hours
    for i in range(480):
        age_sec = rng.randint(15, 24 * 3600)
        ts = now - dt.timedelta(seconds=age_sec)
        obs = rng.choice(fws)
        roll = rng.random()
        if roll < 0.42:
            tname, app, sev, act, sub = rng.choice(threats)
            is_url = sub == "url"
            rows.append({
                "ts": ts, "source": "sample", "log_type": "url" if is_url else "threat", "subtype": sub,
                "observer": obs, "device_id": None, "src_ip": rng.choice(ext_ips), "dst_ip": rng.choice(int_ips),
                "src_port": rng.randint(10000, 65000), "dst_port": 443 if app in ("ssl", "web-browsing") else 53 if app == "dns" else 22,
                "src_zone": "untrust", "dst_zone": rng.choice(["trust", "dmz", "server"]),
                "src_country": rng.choice(c_pool), "dst_country": "Indonesia",
                "app": app, "url_category": rng.choice(url_cats) if is_url else "",
                "rule": f"SEC-{sub.upper()}-POLICY", "threat_name": tname, "username": "",
                "severity": sev, "action": act, "bytes": rng.randint(400, 95000), "raw": f"SAMPLE PAN-OS {sub.upper()} {tname}",
            })
        elif roll < 0.76:
            app = rng.choice(["web-browsing", "ssl", "dns", "bittorrent", "unauthorized-proxy", "ssh", "anydesk"])
            act = rng.choice(["deny", "drop", "reset-both", "deny", "drop"])
            rows.append({
                "ts": ts, "source": "sample", "log_type": "traffic", "subtype": "deny",
                "observer": obs, "device_id": None, "src_ip": rng.choice(ext_ips), "dst_ip": rng.choice(int_ips),
                "src_port": rng.randint(10000, 65000), "dst_port": rng.choice([22, 53, 80, 443, 3389, 8080]),
                "src_zone": "untrust", "dst_zone": rng.choice(["trust", "dmz"]),
                "src_country": rng.choice(c_pool), "dst_country": "Indonesia",
                "app": app, "url_category": rng.choice(url_cats) if app == "web-browsing" and rng.random() < 0.5 else "",
                "rule": "INTERZONE-DENY-DEFAULT", "threat_name": f"Blocked {app} session", "username": "",
                "severity": rng.choice(["medium", "low", "medium"]), "action": act, "bytes": rng.randint(120, 12000), "raw": f"SAMPLE PAN-OS TRAFFIC {act} {app}",
            })
        else:
            is_fail = rng.random() < 0.35
            usr = rng.choice(users)
            rows.append({
                "ts": ts, "source": "sample", "log_type": "globalprotect", "subtype": "gateway-auth" if is_fail else "gateway-connected",
                "observer": obs, "device_id": None, "src_ip": rng.choice(ext_ips), "dst_ip": "10.181.2.1",
                "src_port": rng.randint(20000, 65000), "dst_port": 443,
                "src_zone": "untrust", "dst_zone": "vpn",
                "src_country": rng.choice(c_pool), "dst_country": "Indonesia",
                "app": "globalprotect", "url_category": "",
                "rule": "GP-PORTAL-AUTH", "threat_name": f"GlobalProtect login failed ({usr})" if is_fail else f"GlobalProtect tunnel active ({usr})",
                "username": usr, "severity": "high" if is_fail else "low",
                "action": "auth-failed" if is_fail else "allow", "bytes": rng.randint(2000, 500000), "raw": f"SAMPLE PAN-OS GLOBALPROTECT {usr}",
            })
    store_batch(rows)
    audit(request, "soc.sample.seed", f"{len(rows)} events")
    return {"ok": True, "inserted": len(rows)}


@router.delete("/soc/sample")
def soc_sample_clear(request: Request, u=A):
    db.ex("DELETE FROM soc_events WHERE source='sample'")
    audit(request, "soc.sample.clear")
    return {"ok": True}
