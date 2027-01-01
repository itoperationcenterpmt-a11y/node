"""Trend Micro endpoint protection, read only: which computers are protected, which are not reporting or out of date, and the open alerts.
  trend_v1:   Trend Vision One (cloud), API v3.0 with a Bearer key. Endpoints and Workbench alerts; new alerts also enter the event log so detection rules and the daily summary see them.
  trend_apex: Apex Central (on premises), Automation API with an Application ID and API key. Registered agents.
Set up under Administration, Integrations. NODE never isolates an endpoint or changes a policy."""
import base64, datetime as dt, hashlib, hmac, json, re, time, urllib.parse, uuid
from fastapi import APIRouter, Depends
from . import cache, db, oui, siem
from .security import need, site_of

router = APIRouter()
R = Depends(need("viewer"))
KINDS = ("trend_v1", "trend_apex")
SEV = {"critical": 2, "high": 3, "medium": 4, "low": 5}
SILENT_DAYS = 3
_b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _get(src, path, headers, timeout=40):
    from .integrations import _open
    status, body = _open("GET", path, verify=src["verify_tls"], timeout=timeout, headers=headers)
    if status in (401, 403):
        raise RuntimeError("Trend Micro refused the key: check that it is valid, not expired, and that its role may read endpoints and alerts")
    if 300 <= status < 400:
        raise RuntimeError("The address answers with a redirect; enter the final address of the API")
    if status == 429:
        raise RuntimeError("Trend Micro asks to slow down (HTTP 429); NODE tries again at the next run")
    if status >= 400:
        raise RuntimeError(f"Trend Micro answered HTTP {status}: {re.sub(r'<[^>]+>|[{}]', ' ', body[:300].decode('utf-8', 'replace')).strip()[:160]}")
    try:
        return json.loads(body)
    except ValueError:
        raise RuntimeError("The address did not answer with JSON; is it the API address and not the console?")


def _ts(v):
    try:
        t = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


# ---------- Vision One ----------
def v1_pages(src, sec, path, params, limit=20000):
    """Follow nextLink, but only on the same host (the key goes along) and never to a page that was already read."""
    from .integrations import _base
    base = _base(src["url"])
    url, seen, out = f"{base}{path}?{urllib.parse.urlencode(params)}", set(), []
    while url and url not in seen and len(out) < limit:
        seen.add(url)
        if urllib.parse.urlsplit(url).netloc != urllib.parse.urlsplit(base).netloc:
            raise RuntimeError("Trend Micro points to a page on another host; stopped")
        j = _get(src, url, {"Authorization": "Bearer " + sec.get("api_key", "")})
        out += j.get("items") or []
        url = j.get("nextLink")
    return out


def v1_agent(e: dict) -> dict:
    a, s, o = e.get("eppAgent") or {}, e.get("edrSensor") or {}, e.get("os") or {}
    has = bool(a.get("version") or a.get("protectionManager"))
    ips = e.get("lastUsedIp") or e.get("ipAddresses") or ""
    cards = [i for i in e.get("interfaces") or [] if isinstance(i, dict)]
    many = lambda v: [x for x in (v if isinstance(v, list) else str(v or "").split(",")) if x]
    return {"id": e.get("agentGuid") or e.get("endpointName") or "", "name": e.get("displayName") or e.get("endpointName") or "", "ip": (ips[0] if isinstance(ips, list) and ips else ips) or "",
            "os": o.get("name") or o.get("platform") or "" if isinstance(o, dict) else str(o), "type": e.get("type") or "", "protection": (a.get("status") or "unknown").lower() if has else "none",
            "sensor": (s.get("status") or s.get("connectivity") or "").lower(), "version": a.get("version") or "", "update_state": a.get("componentUpdateStatus") or "", "policy": a.get("policyName") or "",
            "grp": a.get("endpointGroup") or "", "last_seen": _ts(a.get("lastConnectedDateTime") or s.get("lastConnectedDateTime")), "isolated": (e.get("isolationStatus") or "").lower() in ("on", "isolated", "pending"),
            "manager": a.get("protectionManager") or "", "ips": sorted({str(x).strip() for x in many(e.get("ipAddresses")) + many(e.get("lastUsedIp")) + [y for i in cards for y in many(i.get("ipAddresses"))]}),
            "macs": sorted({m for m in map(oui.clean, many(e.get("macAddress")) + many(e.get("macAddresses")) + [i.get("macAddress") or "" for i in cards]) if m})}


def v1_alert(a: dict) -> dict:
    ends = []
    for e in (a.get("impactScope") or {}).get("entities") or []:
        v = e.get("entityValue")
        if e.get("entityType") == "host" and v:
            ends.append({"name": v.get("name") or "", "ip": (v.get("ips") or [""])[0]} if isinstance(v, dict) else {"name": str(v), "ip": ""})
    state = f"{a.get('status') or ''} {a.get('investigationStatus') or ''}".lower()
    return {"id": str(a.get("id") or ""), "title": a.get("model") or a.get("name") or "Trend Micro alert", "severity": (a.get("severity") or "low").lower(), "score": a.get("score"),
            "status": a.get("investigationStatus") or a.get("status") or "", "open": not re.search(r"closed|true positive|false positive|benign", state), "link": a.get("workbenchLink") or "",
            "description": (a.get("description") or "")[:2000], "created_at": _ts(a.get("createdDateTime")), "updated_at": _ts(a.get("updatedDateTime")), "endpoints": ends[:50]}


# ---------- Apex Central ----------
def apex_token(app_id: str, key: str, method: str, path_query: str, body: str = "") -> str:
    """The signed JWT of the Apex Central Automation API: HS256 over the claims, with a checksum over the request."""
    base = f"{method.upper()}|{path_query.lower()}||{body}"
    claims = {"appid": app_id, "iat": time.time(), "version": "V1", "checksum": base64.b64encode(hashlib.sha256(base.encode()).digest()).decode()}
    head = ".".join(_b64(json.dumps(x, separators=(",", ":")).encode()) for x in ({"alg": "HS256", "typ": "JWT"}, claims))
    return head + "." + _b64(hmac.new(key.encode(), head.encode(), hashlib.sha256).digest())


def apex_agents(src, sec) -> list[dict]:
    from .integrations import _base
    path = "/WebApp/API/AgentResource/ProductAgents"
    j = _get(src, _base(src["url"]) + path, {"Authorization": "Bearer " + apex_token(sec.get("user", ""), sec.get("api_key", ""), "GET", path)}, 60)
    if j.get("result_code") not in (1, "1"):
        raise RuntimeError(f"Apex Central: {j.get('result_description') or 'request refused'}")
    first = lambda v: str(v or "").split(",")[0].strip()
    return [{"id": x.get("entity_id") or str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{x.get('host_name')}{x.get('product')}")), "name": x.get("host_name") or "", "ip": first(x.get("ip_address_list")), "os": "", "type": "", "protection": "unknown", "sensor": "", "version": "",
             "update_state": "", "policy": "", "grp": x.get("folder_path") or "", "last_seen": None, "isolated": False, "manager": x.get("product") or ""} for x in j.get("result_content") or []]


# ---------- store ----------
AGENT_COLS = ("id", "name", "ip", "os", "type", "protection", "sensor", "version", "update_state", "policy", "grp", "last_seen", "isolated", "manager", "ips", "macs")


def _sites():
    """Site of an address: a registered device first, then the smallest IPAM subnet it falls in."""
    import ipaddress
    dev = {r["ip"]: r["site"] for r in db.q("SELECT ip,site FROM devices WHERE ip<>''")}
    nets = [(ipaddress.ip_network(str(r["cidr"])), r["site"]) for r in db.q("SELECT cidr,site FROM subnets WHERE coalesce(site,'')<>'' ORDER BY masklen(cidr) DESC")]

    def find(ip):
        if ip in dev:
            return dev[ip]
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        return next((s for n, s in nets if a.version == n.version and a in n), "")
    return find


def store_agents(sid: int, agents: list[dict]):
    site = _sites()
    rows = list({a["id"]: (sid, *[a.get(c, []) if c in ("ips", "macs") else a[c] for c in AGENT_COLS], site(a["ip"])) for a in agents if a["id"]}.values())
    with db.tx() as c:
        c.execute("DELETE FROM ep_agents WHERE src_id=%s", (sid,))
        with c.cursor() as cur:
            cur.executemany(f"INSERT INTO ep_agents(src_id,{','.join(AGENT_COLS)},site) VALUES ({','.join(['%s'] * (len(AGENT_COLS) + 2))})", rows)
    return len(rows)


def store_alerts(sid: int, alerts: list[dict]) -> int:
    site, new = _sites(), 0
    for a in alerts:
        if not a["id"]:
            continue
        ends = a["endpoints"]
        s = next((x for x in (site(e["ip"]) for e in ends if e["ip"]) if x), "") or next((r["site"] for e in ends if e["name"] for r in db.q("SELECT site FROM ep_agents WHERE lower(name)=lower(%s) AND site<>'' LIMIT 1", (e["name"],))), "")
        r = db.ex("""INSERT INTO ep_alerts(src_id,id,title,severity,score,status,open,link,description,created_at,updated_at,endpoints,site) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                     ON CONFLICT (src_id,id) DO UPDATE SET title=EXCLUDED.title,severity=EXCLUDED.severity,score=EXCLUDED.score,status=EXCLUDED.status,open=EXCLUDED.open,link=EXCLUDED.link,description=EXCLUDED.description,updated_at=EXCLUDED.updated_at,endpoints=EXCLUDED.endpoints,site=EXCLUDED.site
                     RETURNING (xmax=0) fresh""", (sid, a["id"], a["title"], a["severity"], a["score"], a["status"], a["open"], a["link"], a["description"], a["created_at"], a["updated_at"], db.J(ends), s))
        if r and r["fresh"]:
            new += 1
            if a["created_at"] and a["created_at"] < dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1):
                continue  # the first run reads a month back; old alerts must not set off detection rules today
            who = ", ".join(e["name"] or e["ip"] for e in ends[:3])
            siem.push(ends[0]["ip"] if ends else "", "trendmicro", SEV.get(a["severity"], 6), ends[0]["name"] if ends else "", "trend-alert", f"Trend Micro {a['severity']} alert: {a['title']}" + (f" on {who}" if who else "") + f" ({a['id']})", ts=a["created_at"])
    return new


def sync(src, sec) -> str:
    if src["kind"] == "trend_apex":
        return f"{store_agents(src['id'], apex_agents(src, sec))} agents"
    n = store_agents(src["id"], [v1_agent(e) for e in v1_pages(src, sec, "/v3.0/endpointSecurity/endpoints", {"top": 100})])
    # alerts of the last 30 days: an older one that is still open was already stored when it was younger
    now = dt.datetime.now(dt.timezone.utc)
    span = {"startDateTime": (now - dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"), "endDateTime": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "orderBy": "createdDateTime desc"}
    al = [v1_alert(a) for a in v1_pages(src, sec, "/v3.0/workbench/alerts", span, 5000)]
    new = store_alerts(src["id"], al)
    db.ex("DELETE FROM ep_alerts WHERE src_id=%s AND NOT open AND created_at < now() - interval '180 days'", (src["id"],))
    return f"{n} endpoints, {len(al)} alerts in 30 days, {new} new"


def test(src, sec) -> str:
    if not sec.get("api_key"):
        raise RuntimeError("An API key is required")
    if src["kind"] == "trend_apex":
        return f"Connected to Apex Central, {len(apex_agents(src, sec))} agents registered"
    from .integrations import _base
    got, bad, base, now = {}, [], _base(src["url"]), dt.datetime.now(dt.timezone.utc)
    for what, path in (("endpoints", "/v3.0/endpointSecurity/endpoints?top=50"), ("alerts of the last 7 days", f"/v3.0/workbench/alerts?startDateTime={now - dt.timedelta(days=7):%Y-%m-%dT%H:%M:%SZ}")):
        try:
            j = _get(src, base + path, {"Authorization": "Bearer " + sec["api_key"]})
            got[what] = f"{len(j.get('items') or [])}{'+' if j.get('nextLink') else ''} {what}"
        except RuntimeError as e:  # the role of the key may allow one and not the other: say which
            bad.append((what, str(e)))
    if bad:
        same = len(bad) == 2 and bad[0][1] == bad[1][1]
        raise RuntimeError(bad[0][1] if same else "; ".join(f"{w}: {e}" for w, e in bad) + (f" (readable: {', '.join(got.values())})" if got else ""))
    return "Connected to Vision One, readable: " + ", ".join(got.values())


# ---------- API ----------
STATE = f"""CASE WHEN protection='none' THEN 'none' WHEN protection='off' OR last_seen < now() - interval '{SILENT_DAYS} days' THEN 'off'
            WHEN update_state ~* '(out|old|fail|not)' THEN 'old' WHEN protection='on' OR last_seen IS NOT NULL THEN 'ok' ELSE 'unknown' END"""


def _w(u, site):
    s = site_of(u) or site
    return (" AND site=%s", [s]) if s else ("", [])


def summary(site: str = "") -> dict:
    w, a = (" AND site=%s", [site]) if site else ("", [])
    st = {r["s"]: r["n"] for r in db.q(f"SELECT {STATE} s, count(*) n FROM ep_agents WHERE true{w} GROUP BY 1", a)}
    al = {r["severity"]: r["n"] for r in db.q(f"SELECT severity, count(*) n FROM ep_alerts WHERE open{w} GROUP BY 1", a)}
    return {"agents": sum(st.values()), "states": st, "isolated": db.q1(f"SELECT count(*) n FROM ep_agents WHERE isolated{w}", a)["n"], "alerts": al, "open_alerts": sum(al.values())}


@router.get("/epp/summary")
def epp_summary(site: str = "", u=R):
    src = db.q("SELECT id,name,kind,enabled,last_ok,last_at FROM integrations WHERE kind = ANY(%s) ORDER BY id", (list(KINDS),))
    w, a = _w(u, site)
    seen = missing(site_of(u) or site) if src else []
    return {**summary(site_of(u) or site), "sources": src, "found": {k: sum(r["class"] == k for r in seen) for k in ("computer", "unknown", "other")}, "sites": db.q(f"SELECT site, count(*) n, count(*) FILTER (WHERE {STATE} IN ('off','none','old')) bad FROM ep_agents WHERE true{w} GROUP BY 1 ORDER BY 3 DESC, 2 DESC", a)}


PC_NAME = re.compile(r"^(desktop|laptop|win|pc|nb|lt|ws|srv|server)[-_ ]?|[-_](pc|nb|lt|ws|laptop|desktop)([-_]|\d|$)", re.I)


def unprotected(site: str = "") -> list[dict]:
    """Devices seen in the network in the last day that no Trend Micro agent reports, matched by MAC address, IP address and computer name.
    class: computer = most likely one that should have an agent, other = a printer, camera, phone or network device, unknown = the maker does not tell."""
    ag = db.q("SELECT name, ip, ips, macs FROM ep_agents")
    if not ag:
        return []
    short = lambda n: (n or "").split(".")[0].strip().upper()
    ips, macs, names = {i for a in ag for i in [a["ip"], *a["ips"]] if i}, {m for a in ag for m in a["macs"]}, {short(a["name"]) for a in ag} - {""}
    w, a = (" AND site=%s", [site]) if site else ("", [])
    rows = db.q(f"SELECT id device_id, name, ip, coalesce(mac,'') mac, site, '' purpose, last_seen, 'device' source, role FROM devices WHERE enabled AND role IN ('pc','server') AND status<>'down'{w}", a)
    rows += db.q(f"SELECT coalesce(nullif(hostname,''),'') AS name, ip, mac, site, ssid purpose, now() last_seen, 'wifi' source, coalesce(os,'') os FROM wifi_clients WHERE true{w}", a)
    rows += db.q(f"SELECT '' AS name, host(ip) ip, mac, site, iface, purpose, last_seen, 'arp' source FROM clients WHERE last_seen > now() - interval '1 day'{w} ORDER BY last_seen DESC", a)
    host = {str(r["ip"]): r["hostname"] for r in db.q("SELECT host(ip) ip, hostname FROM ips WHERE coalesce(hostname,'')<>''")}
    out, seen = [], set()
    for r in rows:
        r["mac"] = oui.clean(r["mac"])
        r["name"] = r["name"] or host.get(r["ip"], "")
        key = r["mac"] or r["ip"]
        if not key or key in seen:
            continue
        seen.add(key)
        if r["mac"] in macs or r["ip"] in ips or short(r["name"]) in names:
            continue
        kind, net = oui.kind(r["mac"]), (r["purpose"] or "").lower()
        if r["source"] == "device" or PC_NAME.search(r["name"]) or re.search(r"windows|mac ?os|linux|chrome", r.get("os") or "", re.I):
            cls = "computer"
        elif kind in ("camera", "printer", "phone", "network", "iot", "mobile") or re.search(r"android|ios|iphone|ipad", r.get("os") or "", re.I) or re.search(r"cctv|camera|printer|voip|phone|iot|access door|guest|tamu", net):
            cls = "other"
        else:
            cls = "computer" if kind == "computer" else "unknown"
        out.append({"name": r["name"], "ip": r["ip"], "mac": r["mac"], "vendor": oui.vendor(r["mac"]), "kind": kind, "site": r["site"], "network": r["purpose"] or r.get("iface") or "", "source": r["source"],
                    "last_seen": r["last_seen"], "device_id": r.get("device_id"), "class": cls})
    return sorted(out, key=lambda r: (r["site"], r["name"] or "~", r["ip"]))


def missing(site: str = "") -> list[dict]:
    """unprotected(), worked out once a minute: it compares every address in the network with every agent."""
    return cache.swr(("epp.missing", site or ""), 60, lambda: unprotected(site), max_stale=900)


@router.get("/epp/unprotected")
def epp_unprotected(site: str = "", show: str = "computer", u=R):
    return [r for r in missing(site_of(u) or site) if show == "all" or r["class"] == show][:3000]


@router.get("/epp/agents")
def epp_agents(site: str = "", state: str = "", q: str = "", u=R):
    w, a = _w(u, site)
    if state == "isolated":
        w += " AND isolated"
    elif state:
        w += f" AND {STATE}=%s"
        a.append(state)
    if q:
        w += " AND (name || ' ' || ip || ' ' || os || ' ' || policy || ' ' || grp) ILIKE %s"
        a.append(f"%{q}%")
    return db.q(f"""SELECT {','.join('e.' + c for c in AGENT_COLS)}, e.site, {STATE} state, (SELECT d.id FROM devices d WHERE d.ip=e.ip AND e.ip<>'' LIMIT 1) device_id FROM ep_agents e WHERE true{w}
                    ORDER BY array_position(ARRAY['none','off','old','unknown','ok'], {STATE}), name LIMIT 2000""", a)


@router.get("/epp/alerts")
def epp_alerts(site: str = "", show: str = "open", u=R):
    w, a = _w(u, site)
    return db.q(f"SELECT id,title,severity,score,status,open,link,description,created_at,updated_at,endpoints,site FROM ep_alerts WHERE {'open' if show == 'open' else 'true'}{w} ORDER BY open DESC, array_position(ARRAY['critical','high','medium','low'], severity), created_at DESC LIMIT 500", a)
