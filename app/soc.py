"""SOC Monitoring & Palo Alto Panorama SIEM analytics:
- Parses PAN-OS XML API entries (threat, traffic, url, globalprotect, system, config)
- Parses real-time PAN-OS CSV syslog lines arriving on UDP/TCP 514
- Accepts Panorama HTTP Log Forwarding / SIEM JSON via POST /api/soc/ingest
- Provides KQL-style search & structured telemetry for the SOC Monitoring Dashboard."""
import contextvars, csv, datetime as dt, hashlib, io, ipaddress, json, random, re, threading, time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel
from . import cache, config, db, logroll, netutil, security, settings
from .security import audit, need

log = config.log
router = APIRouter()
R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))

# Rolling ingestion timestamps for live EPS calculation
_eps_lock = threading.Lock()
_eps_ring: deque[float] = deque(maxlen=200_000)

# Short-TTL cache for expensive facet, dashboard, and queue lookups
_soc_cache_lock = threading.Lock()
_soc_meta_cache: dict[tuple, tuple[float, object]] = {}
_SOC_CACHE_TTL = 60.0


def _cache_get(key: tuple, ttl: float = _SOC_CACHE_TTL):
    now = time.monotonic()
    with _soc_cache_lock:
        hit = _soc_meta_cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    return None


def _cache_set(key: tuple, val):
    with _soc_cache_lock:
        if len(_soc_meta_cache) > 128:
            _soc_meta_cache.clear()
        _soc_meta_cache[key] = (time.monotonic(), val)
    return val


def _clear_soc_cache():
    with _soc_cache_lock:
        _soc_meta_cache.clear()
    cache.clear("soc")


def _parallel(**jobs) -> dict:
    """Run independent read queries side by side instead of one after another."""
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {k: ex.submit(contextvars.copy_context().run, f) for k, f in jobs.items()}
        return {k: f.result() for k, f in futs.items()}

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
    "czech republic": (49.8, 15.5), "czechia": (49.8, 15.5), "cz": (49.8, 15.5),
    "bulgaria": (42.7, 25.5), "bg": (42.7, 25.5),
    "lithuania": (55.2, 23.9), "lt": (55.2, 23.9),
    "latvia": (56.9, 24.6), "lv": (56.9, 24.6),
    "estonia": (58.6, 25.0), "ee": (58.6, 25.0),
    "finland": (61.9, 25.7), "fi": (61.9, 25.7),
    "norway": (60.5, 8.5), "no": (60.5, 8.5),
    "denmark": (56.3, 9.5), "dk": (56.3, 9.5),
    "belgium": (50.5, 4.5), "be": (50.5, 4.5),
    "switzerland": (46.8, 8.2), "ch": (46.8, 8.2),
    "austria": (47.5, 14.6), "at": (47.5, 14.6),
    "italy": (41.9, 12.6), "it": (41.9, 12.6),
    "spain": (40.5, -3.7), "es": (40.5, -3.7),
    "portugal": (39.4, -8.2), "pt": (39.4, -8.2),
    "greece": (39.1, 21.8), "gr": (39.1, 21.8),
    "hungary": (47.2, 19.5), "hu": (47.2, 19.5),
    "slovakia": (48.7, 19.7), "sk": (48.7, 19.7),
    "serbia": (44.0, 21.0), "rs": (44.0, 21.0),
    "moldova": (47.4, 28.4), "md": (47.4, 28.4),
    "belarus": (53.7, 27.9), "by": (53.7, 27.9),
    "kazakhstan": (48.0, 66.9), "kz": (48.0, 66.9),
    "united arab emirates": (23.4, 53.8), "ae": (23.4, 53.8),
    "saudi arabia": (23.9, 45.1), "sa": (23.9, 45.1),
    "israel": (31.0, 34.9), "il": (31.0, 34.9),
    "egypt": (26.8, 30.8), "eg": (26.8, 30.8),
    "nigeria": (9.1, 8.7), "ng": (9.1, 8.7),
    "philippines": (12.9, 121.8), "ph": (12.9, 121.8),
    "pakistan": (30.4, 69.3), "pk": (30.4, 69.3),
    "bangladesh": (23.7, 90.4), "bd": (23.7, 90.4),
    "argentina": (-38.4, -63.6), "ar": (-38.4, -63.6),
    "chile": (-35.7, -71.5), "cl": (-35.7, -71.5),
    "colombia": (4.6, -74.3), "co": (4.6, -74.3),
    "peru": (-9.2, -75.0), "pe": (-9.2, -75.0),
    "new zealand": (-40.9, 174.9), "nz": (-40.9, 174.9),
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
    "cz": "Czech Republic", "czechia": "Czech Republic", "bg": "Bulgaria",
    "lt": "Lithuania", "lv": "Latvia", "ee": "Estonia", "fi": "Finland",
    "no": "Norway", "dk": "Denmark", "be": "Belgium", "ch": "Switzerland",
    "at": "Austria", "it": "Italy", "es": "Spain", "pt": "Portugal",
    "gr": "Greece", "hu": "Hungary", "sk": "Slovakia", "rs": "Serbia",
    "md": "Moldova", "by": "Belarus", "kz": "Kazakhstan", "ae": "UAE",
    "sa": "Saudi Arabia", "il": "Israel", "eg": "Egypt", "ng": "Nigeria",
    "ph": "Philippines", "pk": "Pakistan", "bd": "Bangladesh", "ar": "Argentina",
    "cl": "Chile", "co": "Colombia", "pe": "Peru", "nz": "New Zealand",
    "ie": "Ireland", "se": "Sweden", "za": "South Africa", "mx": "Mexico",
}

DENY_ACTIONS = ("deny", "drop", "drop-packet", "drop-all-packets", "reset-both", "reset-client", "reset-server", "block-url", "block-ip", "block-continue", "sinkhole")
GP_GATEWAY_TUNNEL_SUBTYPES = (
    "gateway-auth", "gateway-connected", "gateway-register",
    "gateway-config-assigned", "gateway-tunnel-connected", "gateway-connect",
)
GP_PORTAL_AUTH_SUBTYPES = ("portal-auth",)
GP_TUNNEL_SUCCESS_SUBTYPES = GP_GATEWAY_TUNNEL_SUBTYPES + GP_PORTAL_AUTH_SUBTYPES
GP_PRELOGIN_SUBTYPES = (
    "portal-prelogin", "gateway-prelogin", "portal-getconfig",
    "portal-config-release", "gateway-hip-check", "gateway-hip-match",
    "gateway-hip-report", "gateway-agent-msg",
)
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
    if not s or s.lower() in ("10.0.0.0-10.255.255.255", "172.16.0.0-172.31.255.255", "192.168.0.0-192.168.255.255", "reserved", "unknown", "none", "0.0.0.0"):
        return ""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", s) or ":" in s:
        return ""
    return COUNTRY_DISPLAY.get(s.lower(), s)


def _extract_ip(text: str) -> str:
    """Extract an actual IPv4 address if literally present in a field (e.g. 'GP-36.92.90.130'); returns '' otherwise."""
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text or "")
    if not m or m.group(1) == "0.0.0.0":
        return ""
    return m.group(1)


def _clean_ip(v: str) -> str:
    s = (v or "").strip()
    return "" if s in ("", "0.0.0.0", "::") else s


COUNTRY_TO_ISO: dict[str, str] = {v.lower(): k.upper() for k, v in COUNTRY_DISPLAY.items() if len(k) == 2}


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
    url_cat = (e.get("category") or e.get("url_category") or "").strip().lower()
    if url_cat in ("any", "unknown", "not-resolved"):
        url_cat = ""
    rule = (e.get("rule") or "").strip()
    src_ip = _clean_ip(e.get("src") or e.get("public_ip") or e.get("client_ip") or "")
    dst_ip = _clean_ip(e.get("dst") or e.get("private_ip") or "") or _extract_ip(e.get("portal") or e.get("gateway") or e.get("machinename") or "")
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
        elif subtype in GP_PRELOGIN_SUBTYPES or "prelogin" in subtype or "hip" in subtype or "getconfig" in subtype:
            action = "prelogin"
        elif subtype in ("gateway-logout", "gateway-config-release"):
            action = "logout"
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
        "raw": "" if (k == "traffic" and sev == "low") else json.dumps(e, ensure_ascii=False)[:1500],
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
        # Drop normal allowed traffic from Syslog 514 (matches Panorama XML API filter) to prevent DB bloat
        if action in ("allow", "allowed", ""):
            return None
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
            "raw": "" if sev == "low" else msg[:1500],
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
        ev_id = g(8) or subtype or "gateway"
        gp_sub = (ev_id or "gateway").lower()
        stage = g(9)
        usr = g(12)
        srcregion = g(13)
        pub_ip = _clean_ip(g(15))
        priv_ip = _clean_ip(g(17))
        err_msg = g(26)
        status_s = (g(28) or g(21) or "").lower()
        portal = g(33) or g(10)
        dst_ip = priv_ip or _extract_ip(portal)
        dev_nm = g(47) or g(29) or observer
        is_fail = "fail" in status_s or "fail" in err_msg.lower() or "fail" in stage.lower()
        is_prelogin = (not is_fail) and (
            gp_sub in GP_PRELOGIN_SUBTYPES
            or "prelogin" in gp_sub or "prelogin" in stage.lower()
            or "hip" in gp_sub or "getconfig" in gp_sub
        )
        is_logout = (not is_fail) and (gp_sub in ("gateway-logout", "gateway-config-release") or "logout" in stage.lower())
        gp_action = "auth-failed" if is_fail else "prelogin" if is_prelogin else "logout" if is_logout else "allow"
        return {
            "ts": ts or dt.datetime.now(dt.timezone.utc),
            "source": "syslog",
            "log_type": "globalprotect",
            "subtype": gp_sub[:60],
            "observer": dev_nm[:120],
            "device_id": device_id,
            "src_ip": (pub_ip or _clean_ip(src_ip))[:64],
            "dst_ip": dst_ip[:64],
            "src_port": None,
            "dst_port": None,
            "src_zone": "external",
            "dst_zone": "vpn",
            "src_country": norm_country(srcregion)[:64],
            "dst_country": "Indonesia",
            "app": "globalprotect",
            "url_category": "",
            "rule": portal[:120],
            "threat_name": (err_msg or f"GlobalProtect {ev_id} {stage}: {status_s or 'ok'}").strip()[:280],
            "username": usr[:120],
            "severity": "high" if is_fail else "low",
            "action": gp_action,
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


LOW_DAYS = 7  # low-severity and traffic rows are the bulk and are kept shorter


def purge(grace: int = 0):
    days = max(1, int(settings.get("siem_retention_days") or 30)) + grace
    low_days = min(days, LOW_DAYS + grace)
    n1 = db.purge_batched("soc_events", "ts < now() - (%s * interval '1 day') AND (severity='low' OR log_type='traffic')", (low_days,))
    n2 = db.purge_batched("soc_events", "ts < now() - (%s * interval '1 day')", (days,))
    if n1 + n2 > 0:
        try:
            db.ex("ANALYZE soc_events")
        except Exception:
            pass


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


_MAX_KQL_LEN = 300
_MAX_KQL_TOKENS = 12


def _like_pat(val: str, wrap: bool = True) -> str:
    """Escape SQL LIKE metacharacters (\\, %, _) before translating KQL '*' wildcards into '%'."""
    esc = val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%")
    return f"%{esc}%" if wrap else esc


def compile_kql(q: str) -> tuple[str, list]:
    """Translate simple KQL queries (field:value, wildcards *, OR / AND, or free text) into parameterized SQL."""
    q = (q or "").strip()[:_MAX_KQL_LEN]
    if not q:
        return "", []
    # Strip leading "KQL:" prefix if pasted from UI placeholder
    q = re.sub(r"^kql:\s*", "", q, flags=re.I).strip()
    if not q:
        return "", []
    or_groups = re.split(r"\s+OR\s+", q, flags=re.I)
    or_sqls, params = [], []
    tok_used = 0
    for grp in or_groups:
        tokens = re.findall(r'[\w.]+:"[^"]+"|[\w.]+:\S+|"[^"]+"|\S+', grp)
        and_sqls = []
        for tok in tokens:
            if tok_used >= _MAX_KQL_TOKENS:
                break
            if tok.upper() == "AND":
                continue
            neg = tok.startswith("-") or tok.upper() == "NOT"
            if tok.upper() == "NOT":
                continue
            tok_used += 1
            if neg:
                tok = tok[1:]
            if ":" in tok:
                fk, fv = tok.split(":", 1)
                col = _KQL_FIELD_MAP.get(fk.lower())
                fv = fv.strip('"')
                if not col:
                    # Unknown field: fall back to text search across main columns
                    pat = _like_pat(fv, wrap=True)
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
                        pat = _like_pat(fv, wrap=True)
                        and_sqls.append("(log_type ILIKE %s OR subtype ILIKE %s)")
                        params.extend([pat, pat])
                    continue
                if col == "__zone__":
                    pat = _like_pat(fv, wrap="*" not in fv)
                    clause = "(src_zone ILIKE %s OR dst_zone ILIKE %s)"
                    and_sqls.append(f"NOT {clause}" if neg else clause)
                    params.extend([pat, pat])
                    continue
                if "*" in fv:
                    pat = _like_pat(fv, wrap=False)
                    clause = f"{col} ILIKE %s"
                else:
                    pat = fv if col in ("severity", "action", "log_type") else _like_pat(fv, wrap=True)
                    clause = f"lower({col}) = lower(%s)" if col in ("severity", "action", "log_type") else f"{col} ILIKE %s"
                and_sqls.append(f"NOT ({clause})" if neg else clause)
                params.append(pat)
            else:
                pat = _like_pat(tok.strip('"'), wrap=True)
                clause = "(observer ILIKE %s OR src_ip ILIKE %s OR dst_ip ILIKE %s OR app ILIKE %s OR threat_name ILIKE %s OR rule ILIKE %s OR action ILIKE %s OR url_category ILIKE %s OR username ILIKE %s)"
                and_sqls.append(f"NOT {clause}" if neg else clause)
                params.extend([pat] * 9)
        if and_sqls:
            or_sqls.append("(" + " AND ".join(and_sqls) + ")")
    if not or_sqls:
        return "", []
    return "(" + " OR ".join(or_sqls) + ")", params


def observer_sites(observers) -> dict[str, str]:
    """Site of each firewall name; names that match no site are left out."""
    devs = db.q("SELECT name, sys_name, site FROM devices WHERE enabled AND site <> ''")
    dmap: dict[str, str] = {}
    for d in devs:
        if d["name"]:
            dmap[d["name"].lower()] = d["site"]
        if d["sys_name"]:
            dmap[d["sys_name"].lower()] = d["site"]
    sites = [r["name"] for r in db.q("SELECT name FROM sites WHERE name <> '' AND lower(name) <> 'default' ORDER BY name")]
    out: dict[str, str] = {}
    for obs in observers:
        ol = obs.lower()
        site_name = dmap.get(ol, "")
        if not site_name:
            if "mdn-lt5" in ol or "pan-m300" in ol:
                site_name = "Head Office"
            else:
                for sn in sites:
                    sl = sn.lower()
                    if sl in ol or sl.replace(" ", "-") in ol or sl.replace(" ", "") in ol:
                        site_name = sn
                        break
                if not site_name:
                    for sn in sites:
                        words = [w for w in re.split(r"[\s\-_]+", sn.lower()) if len(w) >= 5]
                        if any(w in ol for w in words):
                            site_name = sn
                            break
        if site_name:
            out[obs] = site_name
    return out


def _observers(hours: int, limit: int) -> list[str]:
    """Firewall names seen in the window. Jumps from name to name through the (observer, ts) index instead of reading every log line."""
    return [r["v"] for r in db.q("""WITH RECURSIVE o(v) AS (
            SELECT min(observer) FROM soc_events WHERE observer > ''
            UNION ALL SELECT (SELECT min(observer) FROM soc_events WHERE observer > o.v) FROM o WHERE o.v IS NOT NULL)
        SELECT v FROM o WHERE v IS NOT NULL AND v <> '0' AND EXISTS (SELECT 1 FROM soc_events e WHERE e.observer = o.v AND e.ts >= now() - (%s * interval '1 hour'))
        ORDER BY 1 LIMIT %s""", (hours, limit))]


def _location_observers(hours: int = 24) -> dict[str, list[str]]:
    """Map each site/location name to its Panorama firewall/observer hostnames (cached 60s)."""
    h_win = max(hours, 24)
    ck = ("loc_obs", h_win)
    cached = _cache_get(ck)
    if cached is not None:
        return cached
    loc_obs: dict[str, list[str]] = {}
    for obs, site_name in observer_sites(_observers(h_win, 120)).items():
        loc_obs.setdefault(site_name, []).append(obs)
    return _cache_set(ck, loc_obs)


def _soc_facets(hours: int = 24) -> tuple[list[str], list[str], list[str]]:
    """The choices of the host, zone and action filters."""
    h_win = max(hours, 24)
    ck = ("facets", h_win)
    cached = _cache_get(ck, ttl=900.0)
    if cached is not None:
        return cached
    hosts, zones, actions = _observers(h_win, 80), logroll.soc_values(logroll.ZONE, h_win, 60), logroll.soc_values(logroll.ACTION, h_win, 30)
    return _cache_set(ck, (hosts, zones, actions))


def _build_where(hours: int, host: str = "", zone: str = "", action: str = "", q: str = "", offset_hours: int = 0, site: str = "", loc_obs: dict[str, list[str]] | None = None) -> tuple[str, list]:
    w = []
    a = []
    if offset_hours:
        w.append("ts >= now() - (%s * interval '1 hour') AND ts < now() - (%s * interval '1 hour')")
        a.extend([hours + offset_hours, offset_hours])
    else:
        w.append("ts >= now() - (%s * interval '1 hour')")
        a.append(hours)
    if site:
        lmap = loc_obs if loc_obs is not None else _location_observers(hours)
        obs_list = lmap.get(site) or []
        if obs_list:
            w.append("observer = ANY(%s)")
            a.append(obs_list)
        else:
            w.append("1=0")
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


_FOLD = logroll.COUNTS[:12]


def own_observers(u, hours: int = 24) -> list[str] | None:
    """Firewalls a site-limited role may see, or None when there is no limit."""
    own = security.site_of(u)
    return (_location_observers(hours).get(own) or []) if own else None


# ---------- API Endpoints ----------
@router.get("/soc/dashboard")
def soc_dashboard(hours: int = 24, site: str = "", host: str = "", zone: str = "", action: str = "", q: str = "", u=R):
    hours = max(1, min(hours, 720))
    own = security.site_of(u)
    site = own or site
    return _dashboard(hours, own, site, host, zone, action, q)


def _dashboard(hours, own, site, host="", zone="", action="", q=""):
    def compute():
        with db.slow(180):
            return _soc_dashboard_compute(hours, site, host, zone, action, q, own)
    # an answer of a while ago is shown at once while a new one is worked out; nobody should wait for a count over millions of rows
    return cache.swr(("soc.dash", hours, own or "", site or "", host, zone, action, q), cache.window_ttl(hours), compute, max_stale=3600)


WARM_S = 120


def _warm():
    from . import siem  # it imports this module
    while True:
        try:
            if db.q1("SELECT 1 FROM soc_events LIMIT 1"):
                _dashboard(24, "", "")
                _queue(24, "security", "", None, "")
            siem.summary_of(24, "")
        except Exception as e:
            config.log.warning("security figures could not be prepared: %s", e)
        time.sleep(WARM_S)


def start():
    threading.Thread(target=_warm, name="soc-warm", daemon=True).start()
    logroll.start()


def _by_set(rows) -> dict:
    """Rows of the GROUPING SETS query in the shape of logroll.soc_totals. A bit in g says that the column was folded away."""
    sets = {15: ("time", "t"), 30: ("observer", "observer"), 23: (logroll.APP, "app"), 27: (logroll.URL, "url_category"), 29: (logroll.COUNTRY, "src_country")}
    out = {k: [] for k, _ in sets.values()}
    for r in rows:
        k, col = sets[r["g"]]
        out[k].append({**r, "val": r[col]})
    return out


def _soc_dashboard_compute(hours: int, site: str, host: str, zone: str, action: str, q: str, own: str = ""):
    loc_obs = _location_observers(hours)
    wh, args = _build_where(hours, host, zone, action, q, site=site, loc_obs=loc_obs)
    wh_prev, args_prev = _build_where(hours, host, zone, action, q, offset_hours=hours, site=site, loc_obs=loc_obs)

    # Panorama integration status + firewall inventory count
    pan_src = db.q1("SELECT id, name, url, enabled, interval_min, last_at, last_ok, last_detail, options FROM integrations WHERE kind='panorama' ORDER BY id LIMIT 1")
    fw_total = db.q1("SELECT count(*) n FROM devices WHERE enabled AND (role IN ('firewall','edge') OR lower(vendor) LIKE '%%palo%%' OR lower(model) LIKE '%%panorama%%')")["n"]
    has_sample = bool(db.q1("SELECT 1 FROM soc_events WHERE source='sample' LIMIT 1"))

    # Time bucket step for trends & KPI totals (computed in a single pass over {wh}; avoid regexes on millions of rows)
    bucket_sec = 300 if hours <= 2 else 1800 if hours <= 12 else 7200 if hours <= 48 else 21600 if hours <= 168 else 86400
    deny = list(DENY_ACTIONS)
    # Without a filter on single log lines every figure comes from the counts that logroll keeps; only a filter has to read the raw rows.
    counted = not (zone or action or q)
    observers = ([host] if host else None) if not site else [o for o in loc_obs.get(site) or [] if not host or o == host]
    folded = lambda: logroll.soc_totals(hours, observers, bucket_sec) if counted else _by_set(db.q(f"""WITH agg AS MATERIALIZED (SELECT to_timestamp(floor(extract(epoch FROM ts) / %s) * %s) AS t, app, url_category, src_country, observer,
        count(*) total,
        count(*) FILTER (WHERE log_type IN ('threat','url') OR severity IN ('critical','high')) threats,
        count(*) FILTER (WHERE severity='critical') critical,
        count(*) FILTER (WHERE severity='high') high,
        count(*) FILTER (WHERE severity='medium') medium,
        count(*) FILTER (WHERE severity NOT IN ('critical','high','medium')) low,
        count(*) FILTER (WHERE action = ANY(%s)) denied,
        count(*) FILTER (WHERE lower(action) = ANY(%s)) blocked,
        count(*) FILTER (WHERE log_type='globalprotect' AND action IN ('allow','success','succeeded') AND lower(subtype) = ANY(%s)) vpn_ok,
        count(*) FILTER (WHERE action = 'auth-failed' OR (log_type='globalprotect' AND action LIKE '%%fail%%')) auth_fail,
        count(*) FILTER (WHERE action = 'auth-failed' OR (log_type='globalprotect' AND (action LIKE '%%fail%%' OR severity IN ('critical','high')))) failed_auth,
        count(*) FILTER (WHERE severity IN ('critical','high') AND log_type NOT IN ('system','config') AND action IN ('allow','allowed','alert')) allowed_crit_high
        FROM soc_events WHERE {wh} GROUP BY 1, 2, 3, 4, 5)
        SELECT GROUPING(t, app, url_category, src_country, observer) g, t, app, url_category, src_country, observer,
            {', '.join(f'sum({c})::bigint {c}' for c in _FOLD)}
        FROM agg GROUP BY GROUPING SETS ((t), (app), (url_category), (src_country), (observer))""", [bucket_sec, bucket_sec, deny, deny, list(GP_GATEWAY_TUNNEL_SUBTYPES)] + args))

    # GlobalProtect & IPSec VPN status (list & count only users whose latest real gateway/tunnel event is active, excluding portal-only, prelogin & logout)
    gp_session_subs = list(GP_GATEWAY_TUNNEL_SUBTYPES) + ["gateway-logout", "gateway-config-release"]
    pk = ("prev", hours, site, host, zone, action, q)
    got = _parallel(
        folded=folded,
        # The previous window is historical; cached for 5 minutes to avoid rescanning on every refresh
        prev=lambda: logroll.soc_before(hours, observers) if counted else _cache_get(pk, ttl=1800.0) or _cache_set(pk, db.q1(f"""SELECT
            count(*) FILTER (WHERE log_type IN ('threat','url') OR severity IN ('critical','high')) threats,
            count(*) FILTER (WHERE action = ANY(%s)) denied,
            count(*) FILTER (WHERE action = 'auth-failed' OR (log_type='globalprotect' AND (action LIKE '%%fail%%' OR severity IN ('critical','high')))) failed_auth
            FROM soc_events WHERE {wh_prev}""", [deny] + args_prev)),
        vpn_users=lambda: db.q(f"""SELECT username, src_ip, src_country, observer, dst_ip, subtype, ts FROM (
            SELECT DISTINCT ON (username) username, src_ip, src_country, observer, dst_ip, subtype, action, ts
            FROM soc_pick
            WHERE {wh} AND log_type='globalprotect' AND username <> ''
              AND lower(subtype) = ANY(%s)
            ORDER BY username, ts DESC
        ) latest
        WHERE lower(action) IN ('allow','success','succeeded')
          AND lower(subtype) NOT IN ('gateway-logout', 'gateway-config-release')
        ORDER BY ts DESC LIMIT 200""", args + [gp_session_subs]),
        vpn_tunnels=lambda: db.q1(f"""SELECT
            count(DISTINCT observer) FILTER (WHERE lower(action) IN ('allow','success','succeeded') AND lower(subtype) = ANY(%s)) up_n,
            count(DISTINCT src_ip) FILTER (WHERE lower(action) LIKE '%%fail%%') fail_n
            FROM soc_pick WHERE {wh} AND log_type='globalprotect'""", [list(GP_GATEWAY_TUNNEL_SUBTYPES)] + args),
        top_threat=lambda: logroll.soc_top_threat(hours, observers) if counted else db.q1(f"""SELECT COALESCE(NULLIF(threat_name,''), NULLIF(rule,''), app, log_type) AS name,
                COALESCE(NULLIF(src_zone,''), NULLIF(dst_zone,''), 'untrust') AS zone,
                severity, count(*) AS n
            FROM soc_pick WHERE {wh} AND severity IN ('critical','high')
            GROUP BY 1, 2, 3
            ORDER BY CASE severity WHEN 'critical' THEN 1 ELSE 2 END, n DESC LIMIT 1""", args),
        facets=lambda: _soc_facets(hours),
        obs_cnt=lambda: len([o for o in _observers(hours, 1000) if o]),
        correlations=lambda: _compute_correlations(hours),
        sla=lambda: _compute_sla(hours),
    )
    by_set, obs_cnt = got["folded"], got["obs_cnt"]
    trends = [{"t": r["t"], **{c: r[c] for c in _FOLD if c != "blocked"}} for r in sorted(by_set["time"], key=lambda r: r["t"])]
    prev = got["prev"]

    kpi = {
        "total_events": sum(r["total"] for r in trends),
        "threats": sum(r["threats"] for r in trends),
        "crit": sum(r["critical"] for r in trends),
        "high": sum(r["high"] for r in trends),
        "med": sum(r["medium"] for r in trends),
        "low": sum(r["low"] for r in trends),
        "denied": sum(r["denied"] for r in trends),
        "failed_auth": sum(r["failed_auth"] for r in trends),
        "allowed_crit_high": sum(r["allowed_crit_high"] for r in trends),
    }

    def pct_delta(cur_v: int, prev_v: int) -> float | None:
        if not prev_v:
            return None
        return round(((cur_v - prev_v) / prev_v) * 100.0, 1)

    # Top App-ID & Blocked Applications
    top = lambda dim, n: sorted((r for r in by_set[dim] if r["val"]), key=lambda r: (-r["total"], r["val"]))[:n]
    top_apps = [{"app": r["val"], "n": r["total"], "blocked": r["blocked"]} for r in top(logroll.APP, 8)]

    # Blocked URL Categories
    url_cats = [{"category": r["val"], "n": r["total"]} for r in top(logroll.URL, 7)]

    vpn_user_rows, vpn_tunnels = got["vpn_users"], got["vpn_tunnels"]
    vpn_users = len(vpn_user_rows)

    # GeoIP Threat Map (top source countries with coords & ISO code)
    geo_rows = [{"country": r["val"], "n": r["total"], "hi_n": r["critical"] + r["high"]} for r in top(logroll.COUNTRY, 12)]
    geo_tot = sum(r["n"] for r in geo_rows) or 1
    geo = []
    for r in geo_rows:
        cname = r["country"]
        lat, lon = COUNTRY_COORDS.get(cname.lower(), (20.0, 0.0))
        geo.append({
            "country": cname,
            "iso": COUNTRY_TO_ISO.get(cname.lower(), ""),
            "n": r["n"],
            "hi": r["hi_n"],
            "pct": round((r["n"] / geo_tot) * 100, 1),
            "lat": lat,
            "lon": lon,
        })

    # Recent Alerts & Blocked Sessions: ensure ALL severities (Critical, High, Medium, Low) are visible
    # while still prioritizing Critical & High at the top and preventing a single noisy app from drowning others.
    sev_ord = "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END"
    if action or q:
        recent = db.q(f"""SELECT id, ts, source, log_type, subtype, observer, device_id, src_ip, dst_ip, src_port, dst_port,
            src_zone, dst_zone, src_country, app, url_category, rule, threat_name, username, severity, action, bytes
            FROM ({" UNION ALL ".join(f"(SELECT {logroll.PICK} FROM {t} WHERE {wh} AND {w} ORDER BY ts DESC LIMIT 90)" for t, w in (("soc_pick", "severity='critical'"), ("soc_pick", "severity='high'"), ("soc_events", "severity='medium'"), ("soc_events", "severity NOT IN ('critical','high','medium')")))}) x
            ORDER BY {sev_ord}, ts DESC LIMIT 90""", args * 4)
    else:
        cols_sel = """id, ts, source, log_type, subtype, observer, device_id, src_ip, dst_ip, src_port, dst_port,
            src_zone, dst_zone, src_country, app, url_category, rule, threat_name, username, severity, action, bytes"""
        recent = db.q(f"""WITH bounded AS (
            (SELECT {cols_sel}, 1 AS sr FROM soc_pick WHERE {wh} AND severity='critical' ORDER BY ts DESC LIMIT 150)
            UNION ALL
            (SELECT {cols_sel}, 2 AS sr FROM soc_pick WHERE {wh} AND severity='high' ORDER BY ts DESC LIMIT 150)
            UNION ALL
            (SELECT {cols_sel}, 3 AS sr FROM soc_events WHERE {wh} AND severity='medium' ORDER BY ts DESC LIMIT 120)
            UNION ALL
            (SELECT {cols_sel}, 4 AS sr FROM soc_events WHERE {wh} AND severity NOT IN ('critical','high','medium') ORDER BY ts DESC LIMIT 90)
        ),
        app_ranked AS (
            SELECT *,
                ROW_NUMBER() OVER (PARTITION BY COALESCE(NULLIF(app,''), log_type), sr ORDER BY ts DESC) AS app_rn
            FROM bounded
        ),
        sev_balanced AS (
            SELECT *,
                ROW_NUMBER() OVER (PARTITION BY sr ORDER BY ts DESC) AS sev_rn
            FROM app_ranked WHERE app_rn <= 12
        )
        SELECT {cols_sel}
        FROM sev_balanced
        WHERE (sr = 1 AND sev_rn <= 30)
           OR (sr = 2 AND sev_rn <= 25)
           OR (sr = 3 AND sev_rn <= 20)
           OR (sr = 4 AND sev_rn <= 15)
        ORDER BY sr, ts DESC LIMIT 90""", args * 4)

    # Top Threat highlight & Top Firewalls for Hero topology card
    top_threat_row = got["top_threat"]
    top_fws = [{"observer": r["observer"], "n": r["total"], "crit": r["critical"]}
               for r in sorted((r for r in by_set["observer"] if r["observer"]), key=lambda r: (-r["critical"], -r["total"]))[:3]]

    # Enrich each triage row with real branch/location mapping and persistent L2 triage status
    obs_to_site = {}
    for sname, olist in loc_obs.items():
        for o in olist:
            obs_to_site[o.lower()] = sname
    enriched_recent = []
    rec_fps = []
    for r in recent:
        item = dict(r)
        fp = _incident_fp(item)
        item["fp"] = fp
        item["branch"] = obs_to_site.get((item.get("observer") or "").lower(), "")
        rec_fps.append(fp)
        enriched_recent.append(item)
    tmap = {}
    if rec_fps:
        for tr in db.q("SELECT fp, status FROM soc_triage WHERE fp = ANY(%s)", (rec_fps,)):
            tmap[tr["fp"]] = tr["status"]
    for item in enriched_recent:
        item["triage_status"] = tmap.get(item["fp"], "open")
    recent = enriched_recent

    # Facets for dropdowns (cached 60s)
    hosts, zones, actions = got["facets"]
    correlations, locations = got["correlations"], sorted(loc_obs.keys())
    if own:  # a role limited to one site sees neither the other firewalls nor the Panorama address
        mine_obs = loc_obs.get(own) or []
        hosts, locations, pan_src = [h for h in hosts if h in mine_obs], [own], None
        correlations = [c for c in correlations if c["observer"] in mine_obs]
        fw_total, obs_cnt = len(mine_obs), len(mine_obs)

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
            "counting_from": since if counted and (since := max(logroll.covered("soc"), logroll.covered("pick"))) > logroll.window("soc_roll", hours)[1] else None,  # after an update, until all stored logs are counted
        },
        "kpis": {
            "threats": kpi["threats"],
            "threats_delta": pct_delta(kpi["threats"], prev["threats"]),
            "critical": kpi["crit"],
            "high": kpi["high"],
            "medium": kpi["med"],
            "low": kpi["low"],
            "denied": kpi["denied"],
            "denied_delta": pct_delta(kpi["denied"], prev["denied"]),
            "failed_auth": kpi["failed_auth"],
            "failed_auth_delta": pct_delta(kpi["failed_auth"], prev["failed_auth"]),
            "allowed_crit_high": kpi["allowed_crit_high"],
            "total_events": kpi["total_events"],
        },
        "correlations": correlations,
        "sla": got["sla"],
        "top_threat": dict(top_threat_row) if top_threat_row else None,
        "top_firewalls": [
            {
                "observer": r["observer"],
                "branch": obs_to_site.get((r["observer"] or "").lower(), ""),
                "n": r["n"],
                "crit": r["crit"],
            }
            for r in top_fws
        ],
        "firewalls": [{"observer": r["observer"], "branch": obs_to_site.get(r["observer"].lower(), ""), "n": r["total"], "crit": r["critical"], "high": r["high"], "denied": r["denied"], "through": r["allowed_crit_high"]}
                      for r in sorted((r for r in by_set["observer"] if r["observer"]), key=lambda r: (-r["critical"], -r["total"]))],
        "trends": trends,
        "top_apps": top_apps,
        "url_categories": url_cats,
        "vpn": {
            "active_users": vpn_users,
            "users": vpn_user_rows,
            "tunnels_up": vpn_tunnels["up_n"],
            "tunnels_fail": vpn_tunnels["fail_n"],
        },
        "geo": geo,
        "recent": recent,
        "facets": {"locations": locations, "hosts": hosts, "zones": zones, "actions": actions},
    }


@router.get("/soc/events")
def soc_events(hours: int = 24, site: str = "", host: str = "", zone: str = "", action: str = "", q: str = "", limit: int = 200, offset: int = 0, format: str = "", u=R):
    hours = max(1, min(hours, 720))
    wh, args = _build_where(hours, host, zone, action, q, site=security.site_of(u) or site)
    rows = db.q(f"""SELECT id, ts, source, log_type, subtype, observer, src_ip, dst_ip, src_port, dst_port,
        src_zone, dst_zone, src_country, app, url_category, rule, threat_name, username, severity, action, bytes, raw
        FROM soc_events WHERE {wh} ORDER BY ts DESC LIMIT %s OFFSET %s""", args + [max(1, min(limit, 5000 if format == "csv" else 500)), max(0, offset)])
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["timestamp", "observer", "log_type", "subtype", "src_ip", "dst_ip", "src_zone", "dst_zone", "src_country", "application", "url_category", "threat_or_rule", "username", "severity", "action"])
        for r in rows:
            w.writerow([netutil.csv_safe(x) for x in [r["ts"].isoformat(), r["observer"], r["log_type"], r["subtype"], r["src_ip"], r["dst_ip"], r["src_zone"], r["dst_zone"], r["src_country"], r["app"], r["url_category"], r["threat_name"] or r["rule"], r["username"], r["severity"], r["action"]]])
        return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=soc-events.csv"})
    return rows


class SocIngestIn(BaseModel):
    events: list[dict] | None = None
    syslog: str = ""
    source: str = "panorama-http"


@router.post("/soc/ingest")
def soc_ingest(b: SocIngestIn, request: Request, u=O):
    """Accept PAN-OS HTTP Log Forwarding JSON payloads or raw PAN-OS CSV syslog lines."""
    security.require_all_scope(u)
    rows = []
    if b.syslog:
        for line in b.syslog.splitlines()[:5000]:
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
    security.require_all_scope(u)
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


def _drop_sample():
    with logroll.held():  # not while a round is counting those rows
        db.ex("DELETE FROM soc_events WHERE source='sample'")
        logroll.forget_sample()
    cache.clear("scans")


@router.post("/soc/sample")
def soc_sample_seed(request: Request, u=A):
    """Generate realistic Palo Alto Panorama telemetry (24h) for SOC dashboard preview & testing. Clearly tagged source='sample' so it can be cleared anytime."""
    _drop_sample()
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
    logroll.catch_up()
    cache.clear("scans")
    _clear_soc_cache()
    audit(request, "soc.sample.seed", f"{len(rows)} events")
    return {"ok": True, "inserted": len(rows)}


@router.delete("/soc/sample")
def soc_sample_clear(request: Request, u=A):
    _drop_sample()
    _clear_soc_cache()
    audit(request, "soc.sample.clear")
    return {"ok": True}


# ---------- SOC Analyst L2 Engine (5W + 1H Triage & Validation) ----------
SOC_ANALYST_SYSTEM_PROMPT = """Anda adalah seorang SOC Analyst L2 yang ahli menganalisis log Palo Alto Panorama dan Elastic Security (SIEM).

Tugas Anda adalah menganalisis data alert/log berikut, memvalidasi apakah berpotensi True Positive atau False Positive, lalu menyusun ringkasan alur keputusan cepat (5W + 1H) yang ringkas, jelas, dan langsung dapat ditindaklanjuti.

Data Log/Alert:
{{DATA_LOG_JSON_ATAU_TEKS}}

Instruksi Analisis:
1. Prioritaskan alert dengan severity Critical/High terutama yang berstatus action "allow".
2. Periksa konteks aset (source.ip -> destination.ip), port/aplikasi, serta waktu kejadian (apakah di luar jam kerja).
3. Evaluasi indikasi anomali seperti brute force/failed auth beruntun, DNS tunneling/outbound C2, unauthorized VPN/proxy, atau anomali log.
4. Gunakan bahasa Indonesia yang profesional, padat, dan objektif tanpa basa-basi.

Format Output Wajib:
- **Verdict:** [True Positive / Suspicious / Likely False Positive] | **Prioritas:** [Critical / High / Medium / Low]
- **What:** [Jenis serangan/event, nama threat/rule, dan aplikasi terkait]
- **Who & Where:** [Source IP/user/cabang] → [Destination IP:Port / host tujuan]
- **When:** [Waktu mulai/terdeteksi dan apakah masih berlangsung]
- **Action:** [Status aksi sistem: Blocked/Dropped/Allowed]
- **Next Step:** [1-2 langkah teknis konkret yang harus dilakukan analis, mis. blokir IP/URL, isolasi host, reset password, cek korelasi EDR/SIEM, atau tutup sebagai False Positive]"""


def _wib_info(ts_val) -> tuple[str, bool, str]:
    """Return (formatted WIB timestamp string, is_outside_business_hours, human Indonesian context label)."""
    wib = dt.timezone(dt.timedelta(hours=7))
    days = ["Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu", "Minggu"]
    if isinstance(ts_val, str):
        try:
            t = dt.datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
        except Exception:
            t = dt.datetime.now(dt.timezone.utc)
    elif isinstance(ts_val, dt.datetime):
        t = ts_val if ts_val.tzinfo else ts_val.replace(tzinfo=dt.timezone.utc)
    else:
        t = dt.datetime.now(dt.timezone.utc)
    loc = t.astimezone(wib)
    day_nm = days[loc.weekday()]
    is_weekend = loc.weekday() >= 5
    is_after = loc.hour < 8 or loc.hour >= 17
    off_hours = is_weekend or is_after
    if is_weekend:
        ctx_lbl = f"di luar jam kerja (Akhir Pekan — {day_nm})"
    elif is_after:
        ctx_lbl = f"di luar jam kerja ({day_nm} malam/dini hari)"
    else:
        ctx_lbl = f"jam kerja ({day_nm} 08:00–17:00 WIB)"
    return loc.strftime("%Y-%m-%d %H:%M:%S WIB"), off_hours, ctx_lbl


def _parse_arbitrary_log(raw_text: str) -> dict:
    """Parse pasted JSON, PAN-OS CSV syslog, or plain text log into a normalized event dict."""
    s = (raw_text or "").strip()
    if not s:
        raise HTTPException(400, "Masukkan data log atau pilih alert terlebih dahulu")
    # 1. Try JSON (Panorama / Elastic ECS / custom)
    if s.startswith("{") or s.startswith("["):
        try:
            obj = json.loads(s)
            if isinstance(obj, list) and obj:
                obj = obj[0]
            if isinstance(obj, dict):
                # Flatten nested Elastic ECS keys (source.ip, destination.ip, panw.panos.action, etc.)
                def _dig(d, *paths):
                    for p in paths:
                        cur = d
                        for part in p.split("."):
                            if isinstance(cur, dict) and part in cur:
                                cur = cur[part]
                            else:
                                cur = None
                                break
                        if isinstance(cur, list) and cur:
                            cur = cur[0]
                        if cur not in (None, "") and not isinstance(cur, dict):
                            return cur
                    return ""
                src_ip = _clean_ip(str(_dig(obj, "source.ip", "src_ip", "src", "public_ip", "client.ip")))
                dst_ip = _clean_ip(str(_dig(obj, "destination.ip", "dst_ip", "dst", "private_ip", "server.ip")))
                app = str(_dig(obj, "network.application", "panw.panos.application", "app", "application")).lower()
                action = str(_dig(obj, "panw.panos.action", "event.action", "action", "status")).lower()
                sev = norm_sev(_dig(obj, "event.severity", "alert.severity", "severity", "log.level") or "medium")
                obs = str(_dig(obj, "observer.name", "host.name", "device_name", "observer", "host"))
                rule = str(_dig(obj, "rule.name", "panw.panos.rule", "rule"))
                threat = str(_dig(obj, "threat.indicator.description", "threat_name", "threatid", "message", "event.reason", "rule.name"))
                ltype = str(_dig(obj, "log_type", "event.category", "type") or "threat").lower()
                if isinstance(ltype, list):
                    ltype = str(ltype[0]).lower()
                return {
                    "ts": _dig(obj, "ts", "@timestamp", "timestamp", "receive_time") or dt.datetime.now(dt.timezone.utc).isoformat(),
                    "source": str(_dig(obj, "source") or "manual-input"),
                    "log_type": ltype,
                    "subtype": str(_dig(obj, "subtype", "event.type") or ""),
                    "observer": obs or "Unknown Observer",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": _to_int(_dig(obj, "src_port", "sport", "source.port")),
                    "dst_port": _to_int(_dig(obj, "dst_port", "dport", "destination.port")),
                    "src_zone": str(_dig(obj, "src_zone", "from", "panw.panos.source.zone")),
                    "dst_zone": str(_dig(obj, "dst_zone", "to", "panw.panos.destination.zone")),
                    "src_country": norm_country(str(_dig(obj, "src_country", "srcloc", "source.geo.country_name"))),
                    "app": app,
                    "url_category": str(_dig(obj, "url_category", "category", "url.category")).lower(),
                    "rule": rule,
                    "threat_name": threat or rule or s[:180],
                    "username": str(_dig(obj, "username", "user.name", "srcuser", "user")),
                    "severity": sev,
                    "action": action,
                    "raw": s[:3000],
                }
        except Exception:
            pass
    # 2. Try PAN-OS CSV Syslog
    pan = parse_pan_syslog(s)
    if pan:
        return pan
    # 3. Fallback: regex extraction from free-text syslog / SIEM alert
    ips = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", s)
    src_ip = ips[0] if len(ips) >= 1 else ""
    dst_ip = ips[1] if len(ips) >= 2 else ""
    m_act = re.search(r"\b(allow(?:ed)?|deny|denied|drop(?:ped|-packet)?|block(?:-url|-ip)?|reset-both|auth-failed|alert)\b", s, re.I)
    m_sev = re.search(r"\b(critical|high|medium|low|warning|error)\b", s, re.I)
    m_app = re.search(r"\b(globalprotect|ssh|dns(?:-base)?|web-browsing|ssl|bittorrent|anydesk|rdp|smb|http|https|icmp)\b", s, re.I)
    return {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": "manual-input",
        "log_type": "threat",
        "subtype": "",
        "observer": "Manual Log Input",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": None,
        "dst_port": None,
        "src_zone": "",
        "dst_zone": "",
        "src_country": "",
        "app": (m_app.group(1).lower() if m_app else ""),
        "url_category": "",
        "rule": "",
        "threat_name": s[:240],
        "username": "",
        "severity": norm_sev(m_sev.group(1) if m_sev else "medium"),
        "action": (m_act.group(1).lower() if m_act else ""),
        "raw": s[:3000],
    }


def _correlate_event(ev: dict) -> dict:
    """Enrich an event with 24h database correlation (by src_ip or observer+threat for system events), EDL status & internal asset lookup."""
    ctx = {
        "src_hits_24h": 0, "src_fail_24h": 0, "src_targets_24h": 0, "src_users_24h": 0,
        "src_sigs_24h": 0, "src_allowed_24h": 0, "src_allowed_threat_24h": 0,
        "gp_tunnel_ok_24h": 0, "edl_blocked": False,
        "first_seen": None, "last_seen": None, "ongoing": False,
        "src_asset": None, "dst_asset": None, "obs_asset": None,
    }
    src_ip, dst_ip, obs = ev.get("src_ip") or "", ev.get("dst_ip") or "", ev.get("observer") or ""
    if src_ip:
        st = db.q1("""SELECT count(*) n,
            count(*) FILTER (WHERE lower(action) LIKE '%%fail%%' OR lower(threat_name) ~* 'auth.*fail|brute|invalid') fn,
            count(*) FILTER (WHERE lower(action) IN ('allow','allowed','alert') AND NOT (log_type='globalprotect' AND lower(subtype) = ANY(%s))) alw_n,
            count(*) FILTER (WHERE lower(action) IN ('allow','allowed','alert') AND (log_type IN ('threat','url') OR severity IN ('critical','high')) AND NOT (log_type='globalprotect' AND lower(subtype) = ANY(%s))) alw_thr,
            count(*) FILTER (WHERE log_type='globalprotect' AND username <> '' AND lower(action) IN ('allow','success','succeeded') AND lower(subtype) = ANY(%s)) gp_tun,
            count(DISTINCT NULLIF(dst_ip,'')) dst_n,
            count(DISTINCT NULLIF(username,'')) usr_n,
            count(DISTINCT NULLIF(threat_name,'')) sig_n,
            min(ts) first_t, max(ts) last_t
            FROM soc_events WHERE src_ip=%s AND ts >= now() - interval '24 hours'""",
            (list(GP_PRELOGIN_SUBTYPES), list(GP_PRELOGIN_SUBTYPES), list(GP_GATEWAY_TUNNEL_SUBTYPES), src_ip))
        if st and st["n"]:
            ctx["src_hits_24h"] = st["n"]
            ctx["src_fail_24h"] = st["fn"]
            ctx["src_allowed_24h"] = st["alw_n"]
            ctx["src_allowed_threat_24h"] = st["alw_thr"]
            ctx["gp_tunnel_ok_24h"] = st["gp_tun"]
            ctx["src_targets_24h"] = st["dst_n"]
            ctx["src_users_24h"] = st["usr_n"]
            ctx["src_sigs_24h"] = st["sig_n"]
            ctx["first_seen"] = st["first_t"]
            ctx["last_seen"] = st["last_t"]
            if st["last_t"]:
                ctx["ongoing"] = (dt.datetime.now(dt.timezone.utc) - st["last_t"]).total_seconds() <= 900
        try:
            ctx["edl_blocked"] = bool(db.q1("SELECT 1 FROM soc_edl WHERE ip=%s AND (expires_at IS NULL OR expires_at > now()) LIMIT 1", (src_ip,)))
        except Exception:
            ctx["edl_blocked"] = False
        d = db.q1("SELECT id, name, site, role FROM devices WHERE ip=%s LIMIT 1", (src_ip,))
        if d:
            ctx["src_asset"] = dict(d)
    elif obs and ev.get("threat_name"):
        st = db.q1("""SELECT count(*) n, min(ts) first_t, max(ts) last_t
            FROM soc_events WHERE observer=%s AND threat_name=%s AND ts >= now() - interval '24 hours'""", (obs, ev["threat_name"]))
        if st and st["n"]:
            ctx["src_hits_24h"] = st["n"]
            ctx["first_seen"] = st["first_t"]
            ctx["last_seen"] = st["last_t"]
            if st["last_t"]:
                ctx["ongoing"] = (dt.datetime.now(dt.timezone.utc) - st["last_t"]).total_seconds() <= 900
    if dst_ip:
        d = db.q1("SELECT id, name, site, role FROM devices WHERE ip=%s LIMIT 1", (dst_ip,))
        if d:
            ctx["dst_asset"] = dict(d)
    if obs:
        d = db.q1("SELECT id, name, site, role FROM devices WHERE lower(name)=lower(%s) OR lower(sys_name)=lower(%s) LIMIT 1", (obs, obs))
        if d:
            ctx["obs_asset"] = dict(d)
    return ctx


def _is_private_ip(ip: str) -> bool:
    return bool(re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)", ip or ""))


def _analyze_l2_rules(ev: dict, ctx: dict) -> dict:
    """Deterministic SOC Analyst L2 5W+1H decision engine with PAN-OS enforcement-aware scoring & MITRE ATT&CK mapping."""
    sev = norm_sev(ev.get("severity"))
    act = (ev.get("action") or "").lower()
    sub = (ev.get("subtype") or "").lower()
    app = (ev.get("app") or "").lower()
    ltype = (ev.get("log_type") or "").lower()
    url_cat = (ev.get("url_category") or "").lower()
    threat = (ev.get("threat_name") or ev.get("rule") or ev.get("subtype") or "Security Event").strip()
    rule = (ev.get("rule") or "").strip()
    blob = f"{ltype} {sub} {app} {url_cat} {threat} {rule} {act}".lower()

    is_sys_op = ltype in ("system", "config")
    is_gp_prelogin = ltype == "globalprotect" and (act == "prelogin" or sub in GP_PRELOGIN_SUBTYPES or "prelogin" in sub or "hip" in sub or "getconfig" in sub)
    is_gp_logout = ltype == "globalprotect" and (act == "logout" or sub in ("gateway-logout", "gateway-config-release"))
    is_gp_tunnel = ltype == "globalprotect" and act in ("allow", "success", "succeeded") and sub in GP_GATEWAY_TUNNEL_SUBTYPES
    is_blocked = act in DENY_ACTIONS or any(w in act for w in ("block", "drop", "deny", "reset"))
    is_auth_fail = (act == "auth-failed") or ("fail" in act) or (
        (not is_gp_prelogin) and (not is_gp_logout) and bool(re.search(r"auth.*fail|invalid username|brute|login fail|bad password", blob))
    )
    is_allowed = (not is_sys_op) and (not is_gp_prelogin) and (not is_gp_logout) and (not is_blocked) and (not is_auth_fail) and (act in ("allow", "allowed", "success", "succeeded", "alert"))
    is_alert_only = is_allowed and act == "alert"
    is_allowed_pass = is_allowed and act != "alert"

    is_c2_dns = (not is_gp_prelogin) and bool(re.search(r"c2|command.?and.?control|beacon|cobalt|dns.?tunnel|spyware|malware|botnet|ransomware|backdoor|newly-registered-domain", blob))
    is_exploit = (not is_gp_prelogin) and bool(re.search(r"sql.?inj|xss|rce|remote code|remote command|command injection|exploit|overflow|shellcode|vulnerability|cve-|scanner|port.?scan", blob))
    is_panos_cve = is_exploit and bool(re.search(r"palo alto|globalprotect.*command injection|pan-?os", blob))
    is_unauth_tool = bool(re.search(r"bittorrent|p2p|proxy-avoidance|unauthorized-proxy|anydesk|teamviewer|tor\b|ultrasurf", blob))
    is_phishing = bool(re.search(r"phishing|credential|malicious|high-risk", blob))
    is_infra_down = bool(re.search(r"tunnel.*down|sdwan.*down|bgp.*down|link.*down|ha.*fail", blob))
    is_config = ltype == "config" or "config:" in blob

    ts_str, off_hours, time_ctx_lbl = _wib_info(ev.get("ts"))
    first_str = _wib_info(ctx["first_seen"])[0] if ctx["first_seen"] else ts_str
    hits = ctx["src_hits_24h"]
    fails = ctx["src_fail_24h"]
    sigs = ctx["src_sigs_24h"]
    alw_thr = ctx["src_allowed_threat_24h"]
    gp_tun_ok = ctx["gp_tunnel_ok_24h"]
    edl_blocked = bool(ctx.get("edl_blocked"))

    # MITRE ATT&CK tactic & technique mapping
    if is_gp_prelogin or is_gp_logout:
        mitre_tags = ["GlobalProtect Operational", "Non-Tunnel Session Event"]
    elif is_exploit:
        mitre_tags = ["TA0001 Initial Access", "T1190 Exploit Public-Facing Application"]
    elif is_c2_dns:
        mitre_tags = ["TA0011 Command & Control", "T1071 Application Layer Protocol"]
    elif is_auth_fail:
        mitre_tags = ["TA0006 Credential Access", "T1110 Brute Force"]
    elif is_unauth_tool:
        mitre_tags = ["TA0011 Command & Control", "T1090 Proxy / Unauthorized Remote Tool"]
    elif is_phishing:
        mitre_tags = ["TA0001 Initial Access", "T1566 Phishing / Malicious URL"]
    elif is_infra_down:
        mitre_tags = ["TA0040 Impact", "Network / SD-WAN Availability"]
    elif is_config:
        mitre_tags = ["Audit / Change Management", "PAN-OS Configuration"]
    else:
        mitre_tags = ["TA0007 Discovery", "Policy Enforcement"]
    mitre = " · ".join(mitre_tags)

    # Evaluate anomalies accurately
    anomalies = []
    if is_exploit and sigs >= 3:
        anomalies.append(f"Multi-exploit scanning ({sigs} signature berbeda dalam 24 jam)")
    elif is_exploit:
        anomalies.append("Percobaan eksploitasi kerentanan (RCE / Command Injection)")
    if is_auth_fail and (fails >= 5 or hits >= 10):
        anomalies.append(f"Brute-force / failed auth beruntun ({fails or hits}× dalam 24 jam)")
    elif is_auth_fail:
        anomalies.append("Percobaan autentikasi gagal")
    if is_auth_fail and gp_tun_ok > 0:
        anomalies.append(f"TERDETEKSI {gp_tun_ok} sesi tunnel GlobalProtect aktif dari IP sumber ini")
    if is_c2_dns:
        anomalies.append("Indikasi DNS tunneling / outbound C2 / malware")
    if is_unauth_tool:
        anomalies.append("Penggunaan VPN/proxy/remote tool tidak sah")
    if is_phishing:
        anomalies.append("Akses URL berisiko tinggi / phishing")
    if is_infra_down:
        anomalies.append(f"Gangguan ketersediaan tunnel SD-WAN ({hits}× dalam 24 jam)" if hits > 1 else "Gangguan ketersediaan tunnel SD-WAN")
    if sev in ("critical", "high") and is_allowed and not is_blocked:
        anomalies.append("Severity tinggi namun tidak diblokir (ALLOW/ALERT)")
    elif alw_thr > 0 and is_blocked:
        anomalies.append(f"{alw_thr} sesi threat lain dari IP ini berstatus ALLOW/ALERT (24j)")
    if off_hours and not (is_gp_prelogin or is_gp_logout):
        anomalies.append(time_ctx_lbl)

    # Consistent Verdict, Priority, Confidence, Risk Score & Rationale (Enforcement-Aware)
    if is_gp_prelogin or is_gp_logout:
        verdict = "Likely False Positive"
        priority = "Low"
        confidence = "High"
        risk_score = 16
        rationale = "Event operasional/parsial GlobalProtect (prelogin/HIP/logout) — bukan autentikasi sukses maupun pembentukan tunnel VPN."
    elif is_infra_down:
        verdict = "True Positive"
        priority = "Critical" if hits >= 5 else "High"
        confidence = "High"
        risk_score = 88 if hits >= 5 else 78
        rationale = f"Gangguan ketersediaan tunnel/link perangkat terkonfirmasi ({hits or 1}× dalam 24 jam)."
    elif (is_panos_cve and is_allowed) or ((is_c2_dns or is_exploit) and is_allowed and not is_sys_op) or (is_auth_fail and gp_tun_ok > 0):
        verdict = "True Positive"
        priority = "Critical"
        confidence = "High"
        risk_score = 98 if (is_allowed_pass or gp_tun_ok > 0) else 93
        if is_auth_fail and gp_tun_ok > 0:
            rationale = f"Potensi kompromi akun: brute-force ({fails or hits}× gagal) disertai {gp_tun_ok} sesi tunnel GlobalProtect aktif dari IP yang sama."
        else:
            rationale = f"Serangan {sev.upper()} lolos tanpa pemblokiran ({act.upper() or 'ALLOW'}) — butuh isolasi dan containment segera."
    elif is_panos_cve or (is_c2_dns and not is_sys_op) or (is_exploit and (hits >= 2 or sev == "critical")) or (is_auth_fail and (fails >= 5 or hits >= 10)):
        verdict = "True Positive"
        confidence = "High"
        if is_panos_cve or alw_thr > 0:
            priority = "Critical"
            risk_score = 92 if alw_thr > 0 else 90
            rationale = (
                f"Serangan terkonfirmasi (event ini dicegah, tetapi terdapat {alw_thr} sesi threat ALLOW/ALERT lain dari IP yang sama dalam 24 jam)."
                if alw_thr > 0 else
                f"Percobaan eksploitasi CVE PAN-OS/GlobalProtect ({hits or 1}×) berhasil dicegah firewall — perlu verifikasi patch & blokir EDL."
            )
        elif sev == "critical" or hits >= 10 or sigs >= 3 or fails >= 20:
            priority = "High"
            risk_score = min(87, 78 + min(9, (hits // 5) + sigs))
            rationale = f"Serangan terkonfirmasi ({hits or 1}× dalam 24 jam, {sigs or 1} signature), berhasil dicegah oleh PAN-OS ({act.upper() or 'BLOCKED'}) tanpa sesi lolos."
        else:
            priority = "Medium"
            risk_score = 68 + min(6, hits)
            rationale = f"Aktivitas serangan terdeteksi dan telah dicegah oleh firewall ({act.upper() or 'BLOCKED'}), 0 sesi lolos."
    elif is_exploit or is_phishing or is_unauth_tool or is_auth_fail or sev in ("high", "medium"):
        verdict = "Suspicious"
        confidence = "Medium"
        if is_allowed and sev in ("critical", "high"):
            priority = "High"
            risk_score = 74
            rationale = f"Aktivitas mencurigakan dengan severity {sev.upper()} yang masih berstatus {act.upper()} — perlu verifikasi pemilik aset."
        elif sev in ("critical", "high") or is_allowed:
            priority = "Medium"
            risk_score = 58
            rationale = f"Indikator mencurigakan ({hits or 1}× dalam 24 jam) — perlu korelasi tambahan sebelum eskalasi."
        else:
            priority = "Low"
            risk_score = 42
            rationale = "Aktivitas anomali berisiko rendah dan telah dicegah/tercatat oleh policy."
    elif is_config and "fail" not in act:
        verdict = "Likely False Positive"
        priority = "Low"
        confidence = "High"
        risk_score = 20
        rationale = "Event perubahan konfigurasi PAN-OS — cocokkan dengan tiket Change Request operasional."
    elif is_gp_tunnel and sev == "low" and not anomalies:
        verdict = "Likely False Positive"
        priority = "Low"
        confidence = "High"
        risk_score = 18
        rationale = "Sesi tunnel GlobalProtect normal tanpa indikator anomali."
    else:
        verdict = "Likely False Positive" if sev == "low" and not anomalies else "Suspicious"
        priority = "Medium" if anomalies else "Low"
        confidence = "Medium"
        risk_score = 46 if anomalies else 22
        rationale = "Tidak ditemukan indikator kompromi kritis pada korelasi 24 jam." if not anomalies else f"Terdapat {len(anomalies)} indikator anomali yang perlu diverifikasi."

    # Semantic Enforcement Status (consistent dot color & badge in UI)
    if is_allowed_pass and (sev in ("critical", "high") or is_c2_dns or is_exploit):
        action_status = "allowed_risk"
        action_badge = f"ALLOWED ({act.upper()})"
        action_txt = f"Allowed ({act.upper()}) — PERHATIAN: trafik/sesi berbahaya diizinkan lewat!"
    elif is_auth_fail and gp_tun_ok > 0:
        action_status = "allowed_risk"
        action_badge = "AUTH FAILED · TUNNEL ACTIVE"
        action_txt = f"Auth-Failed ditolak, tetapi IP ini memiliki {gp_tun_ok} sesi tunnel GlobalProtect aktif dalam 24 jam!"
    elif is_blocked:
        action_status = "blocked"
        action_badge = f"BLOCKED ({act.upper()})"
        action_txt = f"Blocked / Mitigated ({act.upper()}) — dicegah otomatis oleh PAN-OS firewall"
    elif is_auth_fail:
        action_status = "blocked"
        action_badge = "AUTH REJECTED"
        action_txt = "Auth-Failed — autentikasi ditolak oleh GlobalProtect Portal/Gateway"
    elif is_alert_only:
        action_status = "alert_only"
        action_badge = "ALERT ONLY"
        action_txt = "Alert-Only — terdeteksi oleh sensor tetapi tidak diblokir otomatis (cek Security Profile)"
    elif is_gp_prelogin:
        action_status = "neutral"
        action_badge = "PRELOGIN / INFO"
        action_txt = f"GlobalProtect Pre-Login / Parsial ({sub or 'prelogin'}) — belum membentuk tunnel VPN"
    elif is_gp_logout:
        action_status = "neutral"
        action_badge = "SESSION LOGOUT"
        action_txt = f"GlobalProtect Logout / Release ({sub or 'logout'})"
    elif is_allowed:
        action_status = "neutral"
        action_badge = f"ALLOWED ({act.upper()})"
        action_txt = f"Allowed ({act.upper()})"
    elif is_sys_op:
        action_status = "neutral"
        action_badge = "SYSTEM EVENT"
        action_txt = f"System Event ({act.upper()})" if act else "System Notification (Event operasional perangkat)"
    else:
        action_status = "neutral"
        action_badge = act.upper() if act else "LOGGED"
        action_txt = act.upper() if act else "Logged"

    # Compose clean, executive 5W + 1H fields
    anom_txt = f" — indikasi: {', '.join(anomalies)}" if anomalies else ""
    what_txt = f"[{ltype.upper() or 'EVENT'}] {threat}"
    if rule and rule.lower() not in threat.lower():
        what_txt += f" (Rule: {rule})"
    if app:
        what_txt += f" · Aplikasi: {app}"
    if url_cat:
        what_txt += f" · Kategori URL: {url_cat}"
    what_txt += anom_txt

    obs_site = f" ({ctx['obs_asset']['site']})" if ctx["obs_asset"] and ctx["obs_asset"].get("site") else ""
    if is_sys_op and not ev.get("src_ip") and not ev.get("dst_ip"):
        who_where = f"Perangkat {ev.get('observer') or 'Panorama'}{obs_site}"
        if ev.get("username"):
            who_where += f" · User: {ev['username']}"
    else:
        src_parts = [ev.get("src_ip") or "Tidak ada IP sumber"]
        if ev.get("src_country"):
            src_parts.append(ev["src_country"])
        if ev.get("username"):
            src_parts.append(f"user:{ev['username']}")
        if ctx["src_asset"]:
            src_parts.append(f"aset:{ctx['src_asset']['name']} ({ctx['src_asset']['site']})")
        elif _is_private_ip(ev.get("src_ip", "")):
            src_parts.append("IP Internal")
        dst_ip_p = ev.get("dst_ip") or "Tidak ada IP tujuan"
        if ev.get("dst_port") and ev.get("dst_ip"):
            dst_ip_p = f"{dst_ip_p}:{ev['dst_port']}"
        dst_parts = [dst_ip_p]
        if ctx["dst_asset"]:
            dst_parts.append(f"{ctx['dst_asset']['name']} ({ctx['dst_asset']['site']})")
        if ev.get("observer"):
            dst_parts.append(f"via {ev['observer']}{obs_site}")
        if ev.get("src_zone") or ev.get("dst_zone"):
            dst_parts.append(f"zona {ev.get('src_zone') or '-'}→{ev.get('dst_zone') or '-'}")
        who_where = f"{' / '.join(src_parts)} → {' · '.join(dst_parts)}"

    when_parts = [f"Terdeteksi {ts_str}"]
    if hits > 1 and first_str != ts_str:
        when_parts.append(f"awal terlihat {first_str} ({hits}× event dalam 24 jam)")
    elif hits > 1:
        when_parts.append(f"{hits}× event dalam 24 jam")
    when_parts.append(time_ctx_lbl)
    when_parts.append("MASIH BERLANGSUNG (<15 menit terakhir)" if ctx["ongoing"] else "tidak ada aktivitas baru dalam 15 menit terakhir")
    when_txt = " · ".join(when_parts)

    # Concrete 1-2 actionable technical next steps (EDL-aware, NAT/RFC1918-aware & enforcement-aware)
    steps = []
    src_ip_v = ev.get("src_ip") or "-"
    internal_ip = (ev.get("internal_ip") or "").strip()
    src_ip_raw = (ev.get("src_ip") or "").strip()
    dst_ip_raw = (ev.get("dst_ip") or "").strip()
    if _is_private_ip(internal_ip):
        target_lbl = f"host internal ({internal_ip})"
    elif _is_private_ip(src_ip_raw):
        target_lbl = f"host internal ({src_ip_raw})"
    elif _is_private_ip(dst_ip_raw):
        target_lbl = f"host internal ({dst_ip_raw})"
    elif dst_ip_raw:
        target_lbl = f"Target NAT/Public IP ({dst_ip_raw} — perlu mapping LAN/VMS)"
    else:
        target_lbl = "host tujuan terkait"

    edl_clause = (
        f"IP {src_ip_v} sudah terdaftar di Panorama EDL blocklist — pastikan policy deny EDL berada di urutan paling atas pada zona external."
        if edl_blocked and ev.get("src_ip") else
        f"Tambahkan IP sumber ({src_ip_v}) ke Panorama External Dynamic List (EDL) blocklist."
    )
    if is_gp_prelogin or is_gp_logout:
        steps.append("Tidak diperlukan containment — event ini hanya tahap pre-login/logout GlobalProtect tanpa pembentukan tunnel VPN.")
        steps.append("Jika berasal dari IP scanner berulang, verifikasi apakah terdapat event auth-failed atau gateway-auth pada IP yang sama.")
    elif is_panos_cve:
        steps.append(f"Verifikasi versi patch PAN-OS pada {ev.get('observer') or 'firewall'} untuk mitigasi GlobalProtect Command Injection. {edl_clause}")
        steps.append(f"Audit seluruh {hits or 1} sesi dari {src_ip_v} ({alw_thr} sesi threat allow/alert dalam 24 jam) serta periksa integritas file sistem GlobalProtect.")
    elif is_c2_dns or is_exploit:
        if is_allowed or alw_thr > 0:
            steps.append(f"SEGERA verifikasi & isolasi {target_lbl} untuk investigasi EDR/SIEM karena terdapat sesi tidak terblokir ({alw_thr or 1}×).")
            steps.append(edl_clause)
        else:
            steps.append(f"{edl_clause} Tercatat {hits or 1}× percobaan ({sigs or 1} signature), seluruhnya berhasil dicegah firewall (0 sesi threat allow).")
            steps.append(f"Lakukan pengecekan cepat pada {target_lbl} di SIEM/EDR untuk memastikan tidak ada anomali lanjutan atau bypass di port lain.")
    elif is_auth_fail:
        if gp_tun_ok > 0:
            steps.append(f"SEGERA cabut sesi GlobalProtect aktif untuk user '{ev.get('username') or 'terkait'}', paksa reset password & MFA, serta blokir {src_ip_v} di Panorama EDL.")
            steps.append("Audit aktivitas internal setelah tunnel VPN terbentuk untuk mendeteksi lateral movement.")
        else:
            steps.append(f"{edl_clause} Terapkan Geo-Blocking / account lockout pada GlobalProtect Portal & Gateway.")
            if ev.get("username"):
                steps.append(f"Konfirmasi tidak ada tunnel aktif untuk akun '{ev['username']}' (tercatat 0 gateway tunnel sukses dari IP ini dalam 24 jam) dan pastikan MFA aktif.")
            else:
                steps.append("Pastikan tidak ada sesi gateway-connected dari IP penyerang dalam 24 jam terakhir (saat ini: 0 tunnel sukses).")
    elif is_unauth_tool or is_phishing:
        steps.append(f"Perketat Security Policy App-ID / URL Filtering pada rule '{rule or 'terkait'}' agar '{app or url_cat or 'aplikasi ini'}' berstatus Deny/Block-URL.")
        steps.append(f"Konfirmasi aktivitas host ({src_ip_v}) ke pemilik aset dan cek potensi bypass proxy/VPN lainnya.")
    elif is_infra_down:
        steps.append(f"Periksa status interface dan tunnel SD-WAN pada {ev.get('observer') or 'firewall'} melalui menu Topologi / Perangkat NODE.")
        steps.append("Jika terjadi flapping berulang, eskalasi ke tim teknis internal.")
    elif is_config:
        steps.append(f"Validasi perubahan konfigurasi oleh '{ev.get('username') or 'admin'}' terhadap tiket Change Request resmi.")
        steps.append("Jika sesuai tiket perubahan yang disetujui, tutup alert sebagai operasional normal (False Positive).")
    else:
        steps.append(f"Periksa korelasi trafik IP {src_ip_v} → {ev.get('dst_ip') or '-'} dalam 24 jam terakhir di menu SOC Live Monitoring.")
        steps.append("Jika termasuk trafik bisnis sah tanpa anomali lanjutan, tutup alert sebagai False Positive.")
    steps = steps[:2]
    next_step = " ".join(f"{i+1}) {st}" for i, st in enumerate(steps))

    markdown = (
        f"- **Verdict:** {verdict} | **Prioritas:** {priority} | **Risk Score:** {risk_score}/100 ({confidence} confidence)\n"
        f"- **Enforcement:** {action_badge}\n"
        f"- **Rationale:** {rationale}\n"
        f"- **MITRE:** {mitre}\n"
        f"- **What:** {what_txt}\n"
        f"- **Who & Where:** {who_where}\n"
        f"- **When:** {when_txt}\n"
        f"- **Action:** {action_txt}\n"
        f"- **Next Step:** {next_step}"
    )
    return {
        "engine": "SOC L2 Engine",
        "verdict": verdict,
        "priority": priority,
        "confidence": confidence,
        "risk_score": risk_score,
        "rationale": rationale,
        "action_status": action_status,
        "action_badge": action_badge,
        "mitre": mitre,
        "mitre_tags": mitre_tags,
        "what": what_txt,
        "who_where": who_where,
        "when": when_txt,
        "when_info": {
            "detected": ts_str,
            "first_seen": first_str if (hits > 1 and first_str != ts_str) else "",
            "time_ctx": time_ctx_lbl,
            "ongoing": ctx["ongoing"],
        },
        "action": action_txt,
        "next_step": next_step,
        "next_steps": steps,
        "markdown": markdown,
        "off_hours": off_hours,
        "time_ctx": time_ctx_lbl,
        "anomalies": anomalies,
        "correlation": {
            "src_hits_24h": ctx["src_hits_24h"],
            "src_fail_24h": ctx["src_fail_24h"],
            "src_sigs_24h": ctx["src_sigs_24h"],
            "src_allowed_24h": ctx["src_allowed_24h"],
            "src_allowed_threat_24h": ctx["src_allowed_threat_24h"],
            "gp_tunnel_ok_24h": ctx["gp_tunnel_ok_24h"],
            "edl_blocked": edl_blocked,
            "src_targets_24h": ctx["src_targets_24h"],
            "src_users_24h": ctx["src_users_24h"],
            "ongoing": ctx["ongoing"],
            "src_asset": ctx["src_asset"],
            "dst_asset": ctx["dst_asset"],
            "obs_asset": ctx["obs_asset"],
        },
        "event": ev,
    }


def _call_optional_llm(ev: dict, ctx: dict) -> str | None:
    """If an AI LLM endpoint & API key are configured in settings (soc_ai_url, soc_ai_key, soc_ai_model), call it with the exact SOC L2 prompt."""
    import urllib.request
    ai_url = str(settings.get("soc_ai_url") or "").strip()
    ai_key_enc = str(settings.get("soc_ai_key") or "").strip()
    ai_model = str(settings.get("soc_ai_model") or "").strip()
    if not ai_url or not ai_key_enc:
        return None
    try:
        api_key = security.dec_text(ai_key_enc)
    except Exception:
        return None
    payload_data = json.dumps({"event": ev, "correlation_24h": {k: (v.isoformat() if isinstance(v, dt.datetime) else v) for k, v in ctx.items()}}, ensure_ascii=False, indent=2)
    prompt = SOC_ANALYST_SYSTEM_PROMPT.replace("{{DATA_LOG_JSON_ATAU_TEKS}}", payload_data)
    try:
        if "generativelanguage.googleapis.com" in ai_url:
            sep = "&" if "?" in ai_url else "?"
            req = urllib.request.Request(
                f"{ai_url}{sep}key={api_key}",
                data=json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=25) as r:
                j = json.loads(r.read())
                return j["candidates"][0]["content"]["parts"][0]["text"].strip()
        else:
            # OpenAI-compatible /chat/completions (OpenAI, Ollama, vLLM, Groq, OpenRouter)
            req = urllib.request.Request(
                ai_url,
                data=json.dumps({"model": ai_model or "gpt-4o-mini", "temperature": 0.1, "messages": [{"role": "user", "content": prompt}]}).encode(),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=25) as r:
                j = json.loads(r.read())
                return j["choices"][0]["message"]["content"].strip()
    except Exception as e:
        log.warning("SOC AI LLM fallback to built-in L2 engine: %s", e)
        return None


def _incident_fp(ev: dict) -> str:
    """Deterministic fingerprint for a deduplicated SOC incident group so L2 triage status persists across refreshes & shifts."""
    parts = [
        str(ev.get("log_type") or "").lower(),
        str(ev.get("observer") or "").lower(),
        str(ev.get("src_ip") or ""),
        str(ev.get("dst_ip") or ""),
        str(ev.get("app") or "").lower(),
        str(ev.get("threat_name") or ev.get("rule") or "").lower(),
        str(ev.get("action") or "").lower(),
    ]
    return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:24]


@router.get("/soc/analyst/queue")
def soc_analyst_queue(hours: int = 24, category: str = "security", q: str = "", limit: int = 45, u=R):
    """Prioritized deduplicated security incident queue for SOC Analyst L2.
    Default category='security' focuses on real security threats/blocks/auth failures (excluding operational system/config noise)."""
    hours = max(1, min(hours, 720))
    obs = own_observers(u, hours)
    out = _queue(hours, category, q, obs, security.site_of(u))
    return {**out, "items": out["items"][:max(1, min(limit, 100))]}


def _queue(hours, category, q, obs, own):
    def compute():
        with db.slow(120):
            return _soc_analyst_queue_compute(hours, category, q, 100, obs)
    return cache.swr(("soc.queue", hours, (category or "security").lower(), q.strip()[:120], own or ""), cache.window_ttl(hours), compute, max_stale=3600)


def _soc_analyst_queue_compute(hours: int, category: str, q: str, limit: int, observers: list[str] | None = None):
    cat_map = {
        "security": ("threat", "url", "globalprotect", "traffic"),
        "threat": ("threat",),
        "auth": ("globalprotect",),
        "blocked": ("url", "traffic"),
        "system": ("system", "config"),
        "all": ("threat", "url", "globalprotect", "traffic", "system", "config"),
    }
    types = list(cat_map.get((category or "security").lower(), cat_map["security"]))
    extra_w, extra_p = [], []
    if observers is not None:
        extra_w.append("observer = ANY(%s)")
        extra_p.append(observers)
    if q.strip():
        pat = _like_pat(q.strip()[:120], wrap=True)
        extra_w.append("(observer ILIKE %s OR src_ip ILIKE %s OR dst_ip ILIKE %s OR app ILIKE %s OR threat_name ILIKE %s OR rule ILIKE %s)")
        extra_p.extend([pat] * 6)
    extra_sql = (" AND " + " AND ".join(extra_w)) if extra_w else ""
    q_cols = """id, ts, log_type, subtype, observer, src_ip, dst_ip, dst_port, src_zone, dst_zone, src_country,
        app, url_category, rule, threat_name, username, severity, action"""
    # Each part walks one index from the newest row back and stops at its limit, instead of reading and sorting every row of the day
    since = "ts >= now() - (%s * interval '1 hour')"
    serious = " UNION ALL ".join(f"(SELECT {q_cols} FROM soc_pick WHERE {since} AND severity='{sev}' AND log_type = ANY(%s){extra_sql} ORDER BY ts DESC LIMIT 2500)" for sev in ("critical", "high"))
    other = " UNION ALL ".join(f"""(SELECT {q_cols} FROM {'soc_events' if t in ('threat', 'url', 'traffic') else 'soc_pick'} WHERE {since} AND log_type=%s AND severity NOT IN ('critical','high')
        {"" if t in ("threat", "url") else "AND (severity = 'medium' OR lower(action) = ANY(%s) OR lower(action) LIKE '%%fail%%')"}{extra_sql} ORDER BY ts DESC LIMIT 2000)""" for t in types)
    other_p = [x for t in types for x in [hours, t, *([] if t in ("threat", "url") else [list(DENY_ACTIONS)]), *extra_p]]
    rows = db.q(f"""WITH candidate_pool AS (
        (SELECT * FROM ({serious}) s ORDER BY ts DESC LIMIT 2500) UNION ALL (SELECT * FROM ({other}) o ORDER BY ts DESC LIMIT 2000)
    ),
    grouped AS (
        SELECT
            max(id) AS id,
            min(ts) AS first_ts,
            max(ts) AS last_ts,
            count(*) AS hits,
            count(DISTINCT NULLIF(src_ip, '')) AS distinct_ips,
            (ARRAY_REMOVE(ARRAY_AGG(DISTINCT src_ip), ''))[1:5] AS sample_ips,
            count(DISTINCT NULLIF(observer, '')) AS distinct_observers,
            log_type,
            threat_name,
            severity,
            action,
            CASE
              WHEN log_type='threat' AND severity='critical' AND lower(action) IN ('allow','allowed','alert') THEN 1
              WHEN log_type='threat' AND severity='critical' THEN 2
              WHEN severity='critical' AND lower(action) IN ('allow','allowed','alert') THEN 3
              WHEN severity='critical' THEN 4
              WHEN severity='high' AND lower(action) IN ('allow','allowed','alert') THEN 5
              WHEN severity='high' THEN 6
              WHEN severity='medium' AND lower(action) IN ('allow','allowed','alert') THEN 7
              WHEN severity='medium' THEN 8
              ELSE 9
            END AS prio_rank
        FROM candidate_pool
        GROUP BY log_type, threat_name, severity, action
    )
    SELECT g.id, g.first_ts, g.last_ts, g.hits, g.distinct_ips, g.sample_ips, g.distinct_observers,
        g.log_type, p.subtype, p.observer, p.src_ip, p.dst_ip, p.dst_port, p.src_zone, p.dst_zone,
        p.src_country, p.app, p.url_category, p.rule, g.threat_name, p.username, g.severity, g.action, g.prio_rank
    FROM grouped g
    JOIN candidate_pool p ON p.id = g.id
    ORDER BY g.prio_rank ASC, g.hits DESC, g.last_ts DESC
    LIMIT %s""", ([hours, types] + extra_p) * 2 + other_p + [max(1, min(limit, 100))])
    items = []
    fps = []
    for r in rows:
        it = dict(r)
        fp = _incident_fp(it)
        it["fp"] = fp
        fps.append(fp)
        items.append(it)
    tmap = {}
    if fps:
        for tr in db.q("SELECT fp, status, note, updated_by, updated_at FROM soc_triage WHERE fp = ANY(%s)", (fps,)):
            tmap[tr["fp"]] = tr
    for it in items:
        tr = tmap.get(it["fp"])
        it["triage_status"] = tr["status"] if tr else "open"
        it["triage_note"] = tr["note"] if tr else ""
        it["triage_by"] = tr["updated_by"] if tr else ""
        it["triage_at"] = tr["updated_at"] if tr else None
    ai_on = bool(str(settings.get("soc_ai_url") or "").strip() and str(settings.get("soc_ai_key") or "").strip())
    return {
        "items": items,
        "ai_configured": ai_on,
        "ai_model": str(settings.get("soc_ai_model") or "") if ai_on else "",
        "prompt_template": SOC_ANALYST_SYSTEM_PROMPT,
    }


class SocAnalyzeIn(BaseModel):
    event_id: int | None = None
    raw_log: str = ""
    use_ai: bool = True


@router.post("/soc/analyst/analyze")
def soc_analyst_analyze(b: SocAnalyzeIn, u=R):
    """Run SOC Analyst L2 5W+1H validation on an existing soc_events ID or pasted JSON/syslog text."""
    if b.event_id is not None:
        ev = db.q1("""SELECT id, ts, source, log_type, subtype, observer, device_id, src_ip, dst_ip, src_port, dst_port,
            src_zone, dst_zone, src_country, app, url_category, rule, threat_name, username, severity, action, bytes, raw
            FROM soc_events WHERE id=%s""", (b.event_id,))
        obs = own_observers(u, 720)
        if not ev or (obs is not None and ev["observer"] not in obs):
            raise HTTPException(404, "Event tidak ditemukan")
        ev = dict(ev)
        if isinstance(ev.get("ts"), dt.datetime):
            ev["ts"] = ev["ts"].isoformat()
    else:
        security.require_all_scope(u)  # the correlation of a pasted log looks at every site
        ev = _parse_arbitrary_log(b.raw_log[:20000])
    ctx = _correlate_event(ev)
    res = _analyze_l2_rules(ev, ctx)
    fp = _incident_fp(ev)
    tr = db.q1("SELECT status, note, updated_by, updated_at FROM soc_triage WHERE fp=%s", (fp,))
    res["fp"] = fp
    res["triage"] = {
        "status": tr["status"] if tr else "open",
        "note": tr["note"] if tr else "",
        "updated_by": tr["updated_by"] if tr else "",
        "updated_at": tr["updated_at"].isoformat() if tr and tr.get("updated_at") else None,
    }
    if b.use_ai and security.RANK[u["role"]] >= 2:  # sends event data to an outside service, so not for read-only accounts
        llm_txt = _call_optional_llm(ev, ctx)
        if llm_txt:
            res["engine"] = f"ai-llm ({settings.get('soc_ai_model') or 'custom'})"
            res["ai_markdown"] = llm_txt
            res["markdown"] = llm_txt
    return res


class SocTriageIn(BaseModel):
    fp: str
    status: str = "reviewed"
    note: str = ""


@router.post("/soc/analyst/triage")
def soc_analyst_triage(b: SocTriageIn, request: Request, u=O):
    """Record L2 analyst incident triage disposition (reviewed, escalated, false_positive, or open)."""
    security.require_all_scope(u)
    st = (b.status or "open").strip().lower()
    if st not in ("open", "reviewed", "escalated", "false_positive"):
        raise HTTPException(400, "Invalid triage status")
    fp = (b.fp or "").strip()[:64]
    if not fp:
        raise HTTPException(400, "Incident fingerprint is required")
    who = (u.get("full_name") or u.get("username") or "analyst")[:80]
    note = (b.note or "").strip()[:500]
    db.ex("""INSERT INTO soc_triage(fp, status, note, updated_by, updated_at)
        VALUES (%s, %s, %s, %s, now())
        ON CONFLICT (fp) DO UPDATE SET status=EXCLUDED.status, note=EXCLUDED.note, updated_by=EXCLUDED.updated_by, updated_at=now()""",
          (fp, st, note, who))
    _clear_soc_cache()
    audit(request, "soc.triage", fp, f"{st}: {note[:120]}")
    return {"ok": True, "fp": fp, "status": st, "note": note, "updated_by": who, "updated_at": dt.datetime.now(dt.timezone.utc).isoformat()}


class SocAiConfigIn(BaseModel):
    url: str = ""
    model: str = ""
    api_key: str = ""


@router.get("/soc/analyst/ai-config")
def soc_ai_cfg_get(u=A):
    return {
        "url": str(settings.get("soc_ai_url") or ""),
        "model": str(settings.get("soc_ai_model") or ""),
        "has_key": bool(str(settings.get("soc_ai_key") or "").strip()),
    }


@router.post("/soc/analyst/ai-config")
def soc_ai_cfg_save(b: SocAiConfigIn, request: Request, u=A):
    for k, v in (("soc_ai_url", b.url.strip()), ("soc_ai_model", b.model.strip())):
        db.ex("INSERT INTO settings(key,value) VALUES (%s,%s) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", (k, db.J(v)))
    if b.api_key.strip():
        db.ex("INSERT INTO settings(key,value) VALUES ('soc_ai_key',%s) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", (db.J(security.enc_text(b.api_key.strip())),))
    elif not b.url.strip():
        db.ex("DELETE FROM settings WHERE key='soc_ai_key'")
    settings._at = 0
    audit(request, "soc.analyst.ai_config", b.url.strip() or "disabled")
    return {"ok": True}


# ---------- High-Fidelity Correlations, Silent Firewalls, SLA & Panorama EDL ----------
def _compute_correlations(hours: int = 24) -> list[dict]:
    """High-fidelity multi-event detections (cached 30s):
    1. Brute-Force -> Login Success (Compromise Detection)
    2. Foreign / Multi-Country GlobalProtect VPN Login
    3. Internal East-West Port/Host Scanning"""
    ck = ("corr", hours)
    cached = _cache_get(ck, ttl=30.0)
    if cached is not None:
        return cached
    out: list[dict] = []
    # 1. Brute-Force -> Verified VPN Login/Tunnel Success on GlobalProtect
    # Strictly requires:
    # - SAME single src_ip AND SAME username (prevents NAT/CGNAT false positives across different users)
    # - >= 5 auth failures occurring within the 60 minutes immediately preceding a verified login/tunnel success
    # - Differentiates Gateway Tunnel Established (critical) vs Portal Auth Only (high, no tunnel confirmed)
    gp_ok_subs = list(GP_TUNNEL_SUCCESS_SUBTYPES)
    gp_gw_subs = list(GP_GATEWAY_TUNNEL_SUBTYPES)
    try:
        bf_ok = db.q("""WITH bad AS MATERIALIZED (SELECT src_ip, lower(username) uname, ts FROM soc_pick WHERE ts >= now() - ((%s + 1) * interval '1 hour')
                AND log_type='globalprotect' AND src_ip <> '' AND username <> '' AND (action='auth-failed' OR action LIKE '%%fail%%')),
            gp_ok AS (
                SELECT src_ip, lower(username) AS uname, max(username) AS username,
                    max(observer) AS observer, max(src_country) AS country,
                    max(ts) AS ok_ts,
                    count(*) AS oks,
                    count(*) FILTER (WHERE lower(subtype) = ANY(%s)) AS gw_oks,
                    max(subtype) FILTER (WHERE lower(subtype) = ANY(%s)) AS gw_stage,
                    max(subtype) AS any_stage
                FROM soc_pick
                WHERE ts >= now() - (%s * interval '1 hour')
                  AND log_type='globalprotect' AND src_ip <> '' AND username <> ''
                  AND action IN ('allow','success','succeeded')
                  AND lower(subtype) = ANY(%s)
                GROUP BY src_ip, lower(username)
            )
            SELECT o.src_ip, o.username, o.observer, o.country, o.ok_ts, o.oks, o.gw_oks, COALESCE(o.gw_stage, o.any_stage) AS ok_stage, count(*) AS fails
            FROM gp_ok o JOIN bad f ON f.src_ip = o.src_ip AND f.uname = o.uname AND f.ts <= o.ok_ts AND f.ts >= o.ok_ts - interval '60 minutes'
            GROUP BY 1, 2, 3, 4, 5, 6, 7, 8 HAVING count(*) >= 5
            ORDER BY (o.gw_oks > 0) DESC, fails DESC LIMIT 10""", (hours, gp_gw_subs, gp_gw_subs, hours, gp_ok_subs))
        for r in bf_ok:
            has_tunnel = (r.get("gw_oks") or 0) > 0
            stage_s = f" [{r['ok_stage']}]" if r.get("ok_stage") else ""
            out.append({
                "kind": "bf_success",
                "severity": "critical" if has_tunnel else "high",
                "title": (
                    f"Compromise Risk: Brute-Force → VPN Tunnel Established ({r['src_ip']})"
                    if has_tunnel else
                    f"Brute-Force → Portal Auth Only ({r['src_ip']})"
                ),
                "detail": (
                    f"{r['fails']} failed logins (≤60m prior) followed by {r['gw_oks']} gateway tunnel event(s){stage_s}"
                    if has_tunnel else
                    f"{r['fails']} failed logins (≤60m prior) followed by {r['oks']} portal auth{stage_s} (no VPN tunnel confirmed)"
                ) + f" · user: {r['username'] or '-'} · {r['country'] or 'Unknown'} · via {r['observer']}",
                "src_ip": r["src_ip"],
                "username": r["username"] or "",
                "observer": r["observer"] or "",
                "ts": r["ok_ts"].isoformat() if r.get("ok_ts") else None,
                "kql": f"src:{r['src_ip']} AND user:{r['username']} AND app:globalprotect",
            })
    except Exception:
        pass

    # 2. Foreign / Multi-Country Successful VPN Login (verified gateway tunnel events only)
    try:
        f_vpn = db.q("""SELECT username, src_ip, src_country, max(observer) AS observer, count(*) AS n, max(ts) AS last_ts
            FROM soc_pick
            WHERE ts >= now() - (%s * interval '1 hour')
              AND log_type='globalprotect'
              AND username <> ''
              AND action IN ('allow','success','succeeded')
              AND lower(subtype) = ANY(%s)
              AND src_country <> '' AND lower(src_country) <> 'indonesia'
            GROUP BY username, src_ip, src_country
            ORDER BY last_ts DESC LIMIT 10""", (hours, gp_gw_subs))
        for r in f_vpn:
            out.append({
                "kind": "foreign_vpn",
                "severity": "high",
                "title": f"Foreign VPN Login: {r['username']} from {r['src_country']}",
                "detail": f"Client IP {r['src_ip'] or '-'} · {r['n']} session event(s) · via {r['observer']}",
                "src_ip": r["src_ip"] or "",
                "username": r["username"] or "",
                "observer": r["observer"] or "",
                "ts": r["last_ts"].isoformat() if r.get("last_ts") else None,
                "kql": f"user:{r['username']} AND app:globalprotect",
            })
    except Exception:
        pass

    # 3. Internal East-West Scanning (private src_ip hitting >=15 distinct targets/ports with deny/threat)
    try:
        ew = cache.swr(("scans", hours), 300, lambda: logroll.scans(hours), max_stale=3600)
        for r in ew:
            out.append({
                "kind": "east_west_scan",
                "severity": "high",
                "title": f"Internal East-West Scan Detected ({r['src_ip']})",
                "detail": f"Probed {r['dsts']} destination IPs & {r['ports']} ports ({r['hits']} blocked/threat hits) · via {r['observer']}",
                "src_ip": r["src_ip"],
                "username": "",
                "observer": r["observer"] or "",
                "ts": r["last_ts"].isoformat() if r.get("last_ts") else None,
                "kql": f"src:{r['src_ip']}",
            })
    except Exception:
        pass

    return _cache_set(ck, out)


def _compute_sla(hours: int = 24) -> dict:
    """Compute SOC L2 triage SLA summary (open aging >15m, disposition counts, active EDL count), cached 30s."""
    ck = ("sla", hours)
    cached = _cache_get(ck, ttl=30.0)
    if cached is not None:
        return cached
    tr_counts = {"reviewed": 0, "escalated": 0, "false_positive": 0}
    try:
        for r in db.q("SELECT status, count(*) n FROM soc_triage WHERE updated_at >= now() - (%s * interval '1 hour') GROUP BY 1", (hours,)):
            if r["status"] in tr_counts:
                tr_counts[r["status"]] = r["n"]
    except Exception:
        pass
    edl_cnt = 0
    try:
        r_edl = db.q1("SELECT count(*) n FROM soc_edl WHERE expires_at IS NULL OR expires_at > now()")
        edl_cnt = r_edl["n"] if r_edl else 0
    except Exception:
        pass
    aging_15m = 0
    try:
        aging_15m = max(0, logroll.soc_open(hours) - (tr_counts["reviewed"] + tr_counts["false_positive"]))
    except Exception:
        pass
    return _cache_set(ck, {
        "open_aging_15m": aging_15m,
        "reviewed": tr_counts["reviewed"],
        "escalated": tr_counts["escalated"],
        "false_positive": tr_counts["false_positive"],
        "triaged_total": sum(tr_counts.values()),
        "edl_count": edl_cnt,
    })


@router.get("/soc/correlations")
def soc_correlations(hours: int = 24, u=R):
    items, obs = _compute_correlations(max(1, min(hours, 720))), own_observers(u, hours)
    return {"items": items if obs is None else [c for c in items if c["observer"] in obs]}


@router.get("/soc/firewalls")
def soc_firewalls(hours: int = 24, u=R):
    """Compare firewall/Panorama inventory against actively reporting observers to expose telemetry blind spots."""
    hours = max(1, min(hours, 720))
    inv = db.q("""SELECT id, name, sys_name, ip, site, vendor, model, status
        FROM devices
        WHERE enabled AND (role IN ('firewall','edge') OR lower(vendor) LIKE '%%palo%%' OR lower(model) LIKE '%%panorama%%')
        ORDER BY site, name""")
    # the counts come from the dashboard's scan (kept and refreshed in the background); only the last log line of each firewall is looked up
    counted = _dashboard(hours, "", "")["firewalls"]
    last = {r["o"]: r["ts"] for r in db.q("SELECT o, (SELECT max(ts) FROM soc_events WHERE observer = o) ts FROM unnest(%s::text[]) o", ([r["observer"] for r in counted],))} if counted else {}
    rep_rows = [{"observer": r["observer"], "events_n": r["n"], "hi_n": r["crit"] + r["high"], "last_seen": last.get(r["observer"])} for r in counted]
    own, obs = security.site_of(u), own_observers(u, hours)
    if own:
        inv, rep_rows = [d for d in inv if d["site"] == own], [r for r in rep_rows if r["observer"] in obs]
    rep_by_low = {r["observer"].lower(): dict(r) for r in rep_rows}
    matched_obs = set()
    reporting, silent = [], []
    for d in inv:
        nm_l = (d["name"] or "").lower()
        sn_l = (d["sys_name"] or "").lower()
        hit = rep_by_low.get(nm_l) or (rep_by_low.get(sn_l) if sn_l else None)
        if not hit:
            for ol, rv in rep_by_low.items():
                if (nm_l and (nm_l in ol or ol in nm_l)) or (sn_l and (sn_l in ol or ol in sn_l)):
                    hit = rv
                    break
        if hit:
            matched_obs.add(hit["observer"].lower())
            reporting.append({
                "id": d["id"], "name": d["name"], "observer": hit["observer"],
                "ip": d["ip"], "site": d["site"], "status": d["status"],
                "events_n": hit["events_n"], "hi_n": hit["hi_n"], "last_seen": hit["last_seen"],
            })
        else:
            silent.append({
                "id": d["id"], "name": d["name"], "ip": d["ip"], "site": d["site"],
                "vendor": d["vendor"], "model": d["model"], "status": d["status"],
            })
    # Also include reporting observers not yet linked to a device in inventory
    for ol, rv in rep_by_low.items():
        if ol not in matched_obs:
            reporting.append({
                "id": None, "name": rv["observer"], "observer": rv["observer"],
                "ip": "", "site": "", "status": "up",
                "events_n": rv["events_n"], "hi_n": rv["hi_n"], "last_seen": rv["last_seen"],
            })
    reporting.sort(key=lambda x: x["events_n"], reverse=True)
    return {
        "reporting": reporting,
        "silent": silent,
        "reporting_count": len(reporting),
        "silent_count": len(silent),
        "total": len(reporting) + len(silent),
    }


class SocEdlIn(BaseModel):
    ip: str
    reason: str = ""
    ttl_hours: int = 0


def _norm_edl_ip(raw_ip: str) -> str:
    s = (raw_ip or "").strip()
    if not s:
        raise HTTPException(400, "IP address or CIDR is required")
    try:
        net = ipaddress.ip_network(s, strict=False)
        return str(net.network_address) if net.prefixlen in (32, 128) else str(net)
    except ValueError:
        raise HTTPException(400, f"Invalid IP address or CIDR: {s}")


def edl_guard(ip: str):
    """Firewalls obey this list without asking, so an entry that would cut off the company itself is refused."""
    net = ipaddress.ip_network(ip, strict=False)
    if net.prefixlen < (8 if net.version == 4 else 32):
        raise HTTPException(400, "This range is too wide for a block list (IPv4 /8 or IPv6 /32 is the widest)")
    if net.is_loopback or net.is_unspecified or net.is_multicast or net.is_link_local:
        raise HTTPException(400, "This address cannot be blocked")
    hit = db.q1("SELECT name FROM devices WHERE CASE WHEN ip ~ '^[0-9]+([.][0-9]+){3}$' THEN ip::inet <<= %s::inet ELSE false END LIMIT 1", (str(net),))
    if hit:
        raise HTTPException(400, f"This would block a registered device: {hit['name']}")


@router.get("/soc/edl")
def soc_edl_list(u=R):
    if security.site_of(u):
        return {"items": [], "count": 0}
    rows = db.q("SELECT ip, reason, added_by, added_at, expires_at FROM soc_edl WHERE expires_at IS NULL OR expires_at > now() ORDER BY added_at DESC LIMIT 1000")
    return {"items": rows, "count": len(rows)}


@router.post("/soc/edl")
def soc_edl_add(b: SocEdlIn, request: Request, u=O):
    security.require_all_scope(u)  # the list blocks traffic on every firewall that reads it
    ip_str = _norm_edl_ip(b.ip)
    edl_guard(ip_str)
    who = (u.get("full_name") or u.get("username") or "analyst")[:80]
    reason = (b.reason or "Blocked via SOC Threat Analyst").strip()[:300]
    exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=b.ttl_hours)) if b.ttl_hours and b.ttl_hours > 0 else None
    db.ex("""INSERT INTO soc_edl(ip, reason, added_by, added_at, expires_at)
        VALUES (%s, %s, %s, now(), %s)
        ON CONFLICT (ip) DO UPDATE SET reason=EXCLUDED.reason, added_by=EXCLUDED.added_by, added_at=now(), expires_at=EXCLUDED.expires_at""",
          (ip_str, reason, who, exp))
    _clear_soc_cache()
    audit(request, "soc.edl.add", ip_str, reason[:120])
    return {"ok": True, "ip": ip_str, "reason": reason, "added_by": who}


@router.delete("/soc/edl/{ip:path}")
def soc_edl_delete(ip: str, request: Request, u=O):
    security.require_all_scope(u)
    ip_str = _norm_edl_ip(ip)
    db.ex("DELETE FROM soc_edl WHERE ip=%s", (ip_str,))
    _clear_soc_cache()
    audit(request, "soc.edl.delete", ip_str)
    return {"ok": True, "ip": ip_str}


@router.get("/soc/edl/blocklist.txt")
def soc_edl_txt(auto_bf: int = 0, u=R):
    """Plain-text IP blocklist formatted for Palo Alto Panorama External Dynamic List (EDL)."""
    security.require_all_scope(u)
    ips = [r["ip"] for r in db.q("SELECT ip FROM soc_edl WHERE expires_at IS NULL OR expires_at > now() ORDER BY added_at DESC LIMIT 5000")]
    seen = set(ips)
    if auto_bf:
        bf_rows = db.q("""SELECT src_ip FROM soc_pick
            WHERE ts >= now() - interval '24 hours'
              AND (action='auth-failed' OR (log_type='globalprotect' AND action LIKE '%%fail%%'))
              AND src_ip <> ''
            GROUP BY src_ip HAVING count(*) >= 10
            ORDER BY count(*) DESC LIMIT 500""")
        for r in bf_rows:
            if r["src_ip"] not in seen and not _is_private_ip(r["src_ip"]):
                ips.append(r["src_ip"])
                seen.add(r["src_ip"])
    body = "\n".join(ips) + ("\n" if ips else "")
    return Response(body, media_type="text/plain; charset=utf-8")

