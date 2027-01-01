"""Interfaces you care about. Every port is inventoried, but traffic history is kept only for flagged ports (the ones that carry an ISP link, a B2B
connection, an uplink), so the database holds what bandwidth analysis needs and not 200 sub-interfaces per firewall."""
import re, threading, time, traceback
from concurrent.futures import ThreadPoolExecutor
from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import cache, config, configure, db, mine, security, settings, snmp, ssh
from .security import audit, need

router = APIRouter()
R, O = Depends(need("viewer")), Depends(need("operator"))
# first sight of a physical port that is up and described like an uplink: flag it once, the person can change it afterwards
AUTO = r"internet|astinet|lintas|jlm|telkom|isp|wan|regional|b2b|uplink|trunk|backbone|merger|sdwan|to-core|to>"


def autoflag():
    """New ports, once: flag uplink-looking descriptions, and ethernet1/1 + 1/2 of every Palo Alto firewall (the ISP ports). Later choices are never overridden."""
    if not db.q1("SELECT 1 FROM settings WHERE key='ifaces_pa_v19'"):  # catch up the ports that were looked at before this rule existed
        db.ex("""UPDATE interfaces i SET flagged=true, purpose=CASE WHEN i.purpose='' THEN 'ISP (default port)' ELSE i.purpose END FROM devices d
                 WHERE d.id=i.device_id AND d.role='firewall' AND d.vendor ILIKE 'palo%%' AND i.name IN ('ethernet1/1','ethernet1/2') AND NOT i.flagged""")
        db.ex("INSERT INTO settings(key,value) VALUES ('ifaces_pa_v19','true')")
    up = "(i.name !~ '[.]' AND i.oper_up AND i.alias ~* %s)"
    pa = "(d.role='firewall' AND d.vendor ILIKE 'palo%%' AND i.name IN ('ethernet1/1','ethernet1/2'))"
    db.ex(f"""UPDATE interfaces i SET auto_checked=true, flagged=({up} OR {pa}),
              purpose=CASE WHEN {up} THEN i.alias WHEN {pa} AND i.purpose='' THEN 'ISP (default port)' ELSE i.purpose END
              FROM devices d WHERE d.id=i.device_id AND NOT i.auto_checked""", (AUTO, AUTO))


def own(u) -> str:
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


PORT_COLS = "addrs,vlan_mode,pvid,vlans,lag,port_at"


def with_vlan_names(ports, site):
    """Name the port VLAN from IPAM: the site's own entry first, then the one for all sites."""
    names = {r["vlan_id"]: r["name"] for r in db.q("SELECT vlan_id, name FROM vlans WHERE site IN (%s,'') ORDER BY site", (site,))}
    for p in ports:
        p["vlan_name"] = names.get(p["pvid"], "")
    return ports


def live_login(d) -> tuple[dict | None, str]:
    """(SNMP login that answers right now, or None and the reason)"""
    from . import poller
    try:
        c = poller.cred(d["snmp_cred"])
        if c:
            snmp.get(d["ip"], c, ["1.3.6.1.2.1.1.3.0"], timeout=8)
        return c, "" if c else "No SNMP login is set for this device"
    except snmp.SnmpError as e:
        return None, str(e)


@router.post("/devices/{did}/ports/read")
def read_ports(did: int, request: Request, u=O):
    """Read IP addresses, VLANs and aggregates of every port now."""
    d = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
    if not d or (own(u) and d["site"] != own(u)):
        raise HTTPException(404, "Unknown device")
    from . import portinfo
    c, err = live_login(d)
    r = portinfo.refresh(d, c)
    audit(request, "device.ports.read", d["name"], f"ports={r['read']}/{r['ports']} snmp={'yes' if c else 'no'}")
    if not c and not r["config"]:
        raise HTTPException(409, err or "This device has no SNMP login and no readable configuration backup")
    return {**r, "detail": err}


@router.get("/devices/{did}/interfaces")
def of_device(did: int, u=R):
    d = db.q1("SELECT site FROM devices WHERE id=%s", (did,))
    if not d or (own(u) and d["site"] != own(u)):
        raise HTTPException(404, "Unknown device")
    return with_vlan_names(db.q(f"SELECT id,if_index,name,alias,purpose,speed_bps,bw_bps,oper_up,admin_up,flagged,mac,{PORT_COLS} FROM interfaces WHERE device_id=%s ORDER BY if_index", (did,)), d["site"])


_LOGICAL_RE = re.compile(r"(^vlan|^in?lo(opback)?|^null|^register-?tun|^tun(nel)?|^ae\d|^po(rt-?channel)?|^lag|^bond|^bridge|^br[-.]|^bvi|^irb|^veth|^docker|^wg\d|^ppp|^gre|^sit|^dummy|^mgmt|^aux|^console|^stack|^cpu|^inband|\.\d+$)", re.I)
_SFP_RE = re.compile(r"(sfp|xfp|qsfp|fiber|optic|ten-?gig|twe|forty|hundred|^te\d|^xe-|^et-|^xg|^xge|^25ge|^40ge|^100ge|^hu\d|^fo\d)", re.I)


def _port_media(name: str, speed_bps: int | None) -> str:
    n = (name or "").strip()
    if _LOGICAL_RE.search(n):
        return "logical"
    if _SFP_RE.search(n) or (speed_bps or 0) >= 10_000_000_000:
        return "sfp"
    return "rj45"


@router.get("/devices/{did}/faceplate")
def faceplate(did: int, u=R):
    d = db.q1("SELECT id,name,ip,site,vendor,model,role,category,os_profile,status,ssh_cred FROM devices WHERE id=%s", (did,))
    if not d or (own(u) and d["site"] != own(u)):
        raise HTTPException(404, "Unknown device")
    has_ro_ssh = bool(d["ssh_cred"])
    pers = mine.any_personal_ssh(u["id"], u.get("session_epoch", 1), did) if (u.get("via") == "session" and u.get("id")) else None
    has_personal_ssh = bool(pers)
    has_ssh = has_personal_ssh or has_ro_ssh
    ports = with_vlan_names(db.q(f"SELECT id,if_index,name,descr,alias,purpose,speed_bps,bw_bps,mac,oper_up,admin_up,flagged,{PORT_COLS} FROM interfaces WHERE device_id=%s ORDER BY if_index", (did,)), d["site"])
    links = db.q("""SELECT l.a_dev, l.a_port, l.b_dev, l.b_port, a.name aname, b.name bname
                    FROM links l JOIN devices a ON a.id=l.a_dev JOIN devices b ON b.id=l.b_dev
                    WHERE l.a_dev=%s OR l.b_dev=%s""", (did, did))
    peers = {}
    for l in links:
        if l["a_dev"] == did:
            peers[l["a_port"]] = {"device_id": l["b_dev"], "device": l["bname"], "port": l["b_port"]}
        else:
            peers[l["b_port"]] = {"device_id": l["a_dev"], "device": l["aname"], "port": l["a_port"]}
    mets = {r["key"]: r["v"] for r in db.q("""SELECT DISTINCT ON (key) key, value v FROM metrics
                                               WHERE device_id=%s AND key LIKE 'if:%%' AND ts > now() - interval '15 minutes'
                                               ORDER BY key, ts DESC""", (did,))}
    out = []
    for p in ports:
        nm = p["name"]
        in_b, out_b, ut = mets.get(f"if:{nm}:in"), mets.get(f"if:{nm}:out"), mets.get(f"if:{nm}:util")
        out.append({
            **p,
            "media": _port_media(nm, p.get("speed_bps")),
            "peer": peers.get(nm),
            "in_bps": in_b,
            "out_bps": out_b,
            "util_pct": ut,
        })
    return {
        "device": {k: d[k] for k in ("id", "name", "ip", "site", "vendor", "model", "role", "category", "os_profile", "status")},
        "has_ssh": has_ssh,
        "has_personal_ssh": has_personal_ssh,
        "personal_ssh_user": (pers or {}).get("username", ""),
        "has_ro_ssh": has_ro_ssh,
        "ports": out,
    }


def _vendor_family(dev: dict) -> str:
    s = f"{dev.get('os_profile','')} {dev.get('vendor','')} {dev.get('model','')}".lower()
    if any(k in s for k in ("comware", "h3c", "hpe")):
        return "comware"
    if any(k in s for k in ("huawei", "vrp")):
        return "huawei"
    if any(k in s for k in ("mikrotik", "routeros")):
        return "mikrotik"
    if "forti" in s:
        return "fortinet"
    if any(k in s for k in ("palo", "panos", "pan-os")):
        return "paloalto"
    if "juniper" in s or "junos" in s:
        return "juniper"
    if "aruba" in s or "aoscx" in s:
        return "aruba"
    return "cisco"


def _port_cmds(dev: dict, ifname: str, action: str, value: str = "") -> tuple[list[str], bool]:
    """Return (commands, is_write) tailored for the device OS family."""
    fam = _vendor_family(dev)
    safe_if = re.sub(r"[\r\n\"';|`$&<>]", "", ifname).strip()
    safe_val = re.sub(r"[\r\n\"';|`$&<>]", "", value or "").strip()[:120]
    if not safe_if:
        raise HTTPException(400, "Invalid interface name")

    if action == "show":
        if fam in ("comware", "huawei"):
            return [f"display interface {safe_if}"], False
        if fam == "mikrotik":
            return [f'/interface print detail where name="{safe_if}"'], False
        if fam == "fortinet":
            return [f"get system interface physical {safe_if}"], False
        if fam == "paloalto":
            return [f"show interface {safe_if}"], False
        if fam == "juniper":
            return [f"show interfaces {safe_if} extensive"], False
        return [f"show interface {safe_if}"], False

    if action == "custom":
        lines = [l.strip() for l in (value or "").splitlines() if l.strip()]
        if not lines or len(lines) > 20:
            raise HTTPException(400, "Provide 1 to 20 CLI lines")
        if any(configure.DANGEROUS.search(l) for l in lines):
            raise HTTPException(400, "Destructive command blocked")
        return lines, True

    if action == "vlan":
        if not safe_val.isdigit() or not 1 <= int(safe_val) <= 4094:
            raise HTTPException(400, "VLAN ID must be between 1 and 4094")
        vid = int(safe_val)
        if fam in ("comware", "huawei"):
            return [f"interface {safe_if}", "port link-type access", f"port access vlan {vid}" if fam == "comware" else f"port default vlan {vid}", "quit"], True
        if fam == "aruba":
            return [f"interface {safe_if}", f"vlan access {vid}", "exit"], True
        if fam == "mikrotik":
            return [f'/interface bridge port set [find interface="{safe_if}"] pvid={vid}'], True
        return [f"interface {safe_if}", "switchport mode access", f"switchport access vlan {vid}", "exit"], True

    if action == "description":
        if fam == "mikrotik":
            return [f'/interface set [find name="{safe_if}"] comment="{safe_val}"'], True
        if fam == "fortinet":
            return ["config system interface", f'edit "{safe_if}"', f'set alias "{safe_val}"', "next", "end"], True
        if fam == "paloalto":
            return [f'set network interface ethernet {safe_if} comment "{safe_val}"'], True
        if fam == "juniper":
            return [f'set interfaces {safe_if} description "{safe_val}"'], True
        if fam in ("comware", "huawei"):
            return [f"interface {safe_if}", f"description {safe_val}" if safe_val else "undo description", "quit"], True
        return [f"interface {safe_if}", f"description {safe_val}" if safe_val else "no description", "exit"], True

    if action in ("admin_up", "admin_down", "bounce"):
        if fam == "mikrotik":
            if action == "admin_up":
                return [f'/interface enable [find name="{safe_if}"]'], True
            if action == "admin_down":
                return [f'/interface disable [find name="{safe_if}"]'], True
            return [f'/interface disable [find name="{safe_if}"]', ":delay 2s", f'/interface enable [find name="{safe_if}"]'], True
        if fam == "fortinet":
            st = "up" if action == "admin_up" else "down"
            if action == "bounce":
                return ["config system interface", f'edit "{safe_if}"', "set status down", "next", f'edit "{safe_if}"', "set status up", "next", "end"], True
            return ["config system interface", f'edit "{safe_if}"', f"set status {st}", "next", "end"], True
        if fam == "paloalto":
            st = "up" if action == "admin_up" else "down"
            return [f"set network interface ethernet {safe_if} link-state {st}"], True
        if fam == "juniper":
            if action == "admin_up":
                return [f"delete interfaces {safe_if} disable"], True
            if action == "admin_down":
                return [f"set interfaces {safe_if} disable"], True
            return [f"set interfaces {safe_if} disable", "commit", f"delete interfaces {safe_if} disable"], True
        if fam in ("comware", "huawei"):
            if action == "admin_up":
                return [f"interface {safe_if}", "undo shutdown", "quit"], True
            if action == "admin_down":
                return [f"interface {safe_if}", "shutdown", "quit"], True
            return [f"interface {safe_if}", "shutdown", "undo shutdown", "quit"], True
        # cisco / aruba
        if action == "admin_up":
            return [f"interface {safe_if}", "no shutdown", "exit"], True
        if action == "admin_down":
            return [f"interface {safe_if}", "shutdown", "exit"], True
        return [f"interface {safe_if}", "shutdown", "no shutdown", "exit"], True

    raise HTTPException(400, f"Unknown port action: {action}")


class PortActionIn(BaseModel):
    action: str  # show | admin_up | admin_down | bounce | description | vlan | custom
    value: str = ""
    dry_run: bool = False
    username: str = ""
    password: str = ""
    save_login: bool = False


@router.post("/devices/{did}/interfaces/{iid}/action")
def port_action(did: int, iid: int, b: PortActionIn, request: Request, u=O):
    d = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
    if not d or (own(u) and d["site"] != own(u)):
        raise HTTPException(404, "Unknown device")
    iface = db.q1("SELECT * FROM interfaces WHERE id=%s AND device_id=%s", (iid, did))
    if not iface:
        raise HTTPException(404, "Unknown interface")
    raw_cmds, is_write = _port_cmds(d, iface["name"], b.action, b.value)
    prof = configure.profile(d)
    if is_write:
        pre = [prof["enter_cfg"]] if prof and prof.get("enter_cfg") else []
        post = [x for x in ((prof or {}).get("exit_cfg"), (prof or {}).get("save_cmd")) if x]
        full_cmds = pre + raw_cmds + post
    else:
        full_cmds = raw_cmds
    if b.dry_run:
        return {"ok": True, "dry_run": True, "vendor_family": _vendor_family(d), "commands": full_cmds}

    # Strict Access + Personal Account enforcement:
    # - Read-only diagnostics (`show`) may use the device's Read-Only service account OR personal login.
    # - Write / config changes REQUIRE Access/SSH role permission AND a personal account (saved or active session SSH), never the shared Read-Only service account.
    if is_write:
        menus = u.get("menus") or ["*"]
        if "*" not in menus and "ssh" not in menus:
            raise HTTPException(403, "Visual Config changes require Access (SSH) permission on your role")
    manual = None
    if b.username.strip():
        manual = {"username": b.username.strip(), "password": b.password}
    elif u.get("via") == "session" and u.get("id"):
        manual = mine.any_personal_ssh(u["id"], u.get("session_epoch", 1), did)
    if is_write and not manual:
        raise HTTPException(428, "Personal SSH login required for configuration changes (Read-Only service account cannot modify devices)")
    if not manual and not d.get("ssh_cred"):
        raise HTTPException(428, "SSH login required for this device")

    try:
        out = ssh.run_commands(d, full_cmds, prof, limit=30, manual=manual)
    except ssh.RemoteError as e:
        raise HTTPException(502, str(e))

    if b.username.strip() and u.get("via") == "session" and u.get("id"):
        mine.set_session_ssh(u["id"], u.get("session_epoch", 1), did, manual)
        if b.save_login and b.password:
            enc = security.enc({"username": b.username.strip(), "password": b.password})
            db.ex("""INSERT INTO user_creds(user_id,device_id,kind,data_enc) VALUES (%s,%s,'ssh',%s)
                     ON CONFLICT (user_id, kind, coalesce(device_id,0)) DO UPDATE SET data_enc=EXCLUDED.data_enc, created_at=now()""",
                  (u["id"], did, enc))

    text = "\n".join(f"$ {c}\n{o}" for c, o in out)
    # Record every visual SSH action into ssh_sessions for unified audit & trace
    try:
        ssh_user = (manual or {}).get("username") or "service-ro"
        cip = request.client.host if request.client else ""
        db.ex("""INSERT INTO ssh_sessions(device_id,username,ssh_user,proto,client_ip,ended_at,cmd_count,config_touched,commands,transcript_enc)
                 VALUES (%s,%s,%s,'visual',%s,now(),%s,%s,%s,%s)""",
              (did, u["username"], ssh_user[:80], cip[:64], len(full_cmds), is_write, db.J(full_cmds), security.enc_text(text[:262144])))
    except Exception:
        pass

    if is_write:
        if b.action == "admin_down":
            db.ex("UPDATE interfaces SET admin_up=false, oper_up=false, updated_at=now() WHERE id=%s", (iid,))
        elif b.action in ("admin_up", "bounce"):
            db.ex("UPDATE interfaces SET admin_up=true, updated_at=now() WHERE id=%s", (iid,))
        elif b.action == "description":
            db.ex("UPDATE interfaces SET alias=%s, updated_at=now() WHERE id=%s", (b.value.strip()[:200], iid))
        db.ex("INSERT INTO device_events(device_id,kind,detail,data) VALUES (%s,'port_config',%s,%s)",
              (did, f"{iface['name']}: {b.action} by {u['username']}" + (f" ({b.value.strip()[:60]})" if b.value.strip() else ""), db.J({"by": u["username"], "ssh_user": (manual or {}).get("username", ""), "action": b.action})))
        audit(request, "interface.config", f"{d['name']} {iface['name']}", f"{b.action} {b.value.strip()[:80]}")

    return {"ok": True, "commands": full_cmds, "output": text}


def limit_of(r) -> float:
    """What 100 % means for a port: the bandwidth you pay for when you entered it, otherwise the port speed.
    It is per direction (500 Mbit/s means 500 up and 500 down), so use is max(in, out) / limit, never in + out."""
    return float(r.get("bw_bps") or r.get("speed_bps") or 0)


def port_stats(hours: int, site: str = "") -> dict:
    """Average, highest and 95th percentile of every watched port. The longer the time, the less one minute changes it."""
    def compute():
        with db.slow(60):
            return {(r["device_id"], r["key"]): r for r in db.q(f"""SELECT m.device_id, m.key, avg(m.value) a, max(m.value) mx, percentile_cont(0.95) WITHIN GROUP (ORDER BY m.value) p95, (array_agg(m.value ORDER BY m.ts DESC))[1] last
                FROM interfaces i JOIN devices d ON d.id=i.device_id JOIN metrics m ON m.device_id=i.device_id AND m.key = ANY(ARRAY['if:'||i.name||':in', 'if:'||i.name||':out'])
                WHERE i.flagged AND m.ts > now() - (%s * interval '1 hour') {"AND d.site=%s" if site else ""} GROUP BY 1,2""", [hours] + ([site] if site else []))}
    return cache.swr(("ports", hours, site), 15 if hours <= 1 else 60, compute, max_stale=600)


@router.get("/interfaces")
def flagged(hours: int = 24, u=R):
    hours, s = max(1, min(hours, 24 * 30)), own(u)
    rows = db.q(f"""SELECT i.id,i.device_id,d.name device,d.site,i.name,i.alias,i.purpose,i.speed_bps,i.bw_bps,i.oper_up,{", ".join("i." + c for c in PORT_COLS.split(","))}
                    FROM interfaces i JOIN devices d ON d.id=i.device_id WHERE i.flagged {"AND d.site=%s" if s else ""} ORDER BY d.site, d.name, i.if_index""", [s] if s else None)
    if not rows:
        return []
    for site in {r["site"] for r in rows}:
        with_vlan_names([r for r in rows if r["site"] == site], site)
    st, now = port_stats(hours, s), {(r["device_id"], r["key"]): r["value"] for r in db.q("""SELECT DISTINCT ON (device_id, key) device_id, key, value FROM metrics
        WHERE ts > now() - interval '10 minutes' AND key LIKE 'if:%%' AND device_id = ANY(%s) ORDER BY device_id, key, ts DESC""", (list({r["device_id"] for r in rows}),))}
    for r in rows:
        for k in ("in", "out"):
            key = (r["device_id"], f"if:{r['name']}:{k}")
            m = st.get(key) or {}
            r[k + "_now"], r[k + "_avg"], r[k + "_max"], r[k + "_p95"] = now.get(key, m.get("last")), m.get("a"), m.get("mx"), m.get("p95")
        lim = r["limit_bps"] = limit_of(r)
        pct = lambda a, b: max(a or 0, b or 0) / lim * 100 if lim else None
        r["util_now"], r["util_max"], r["util_p95"] = pct(r["in_now"], r["out_now"]), pct(r["in_max"], r["out_max"]), pct(r["in_p95"], r["out_p95"])
    return rows


@router.get("/interfaces/{iid}/traffic")
def traffic(iid: int, hours: int = 24, u=R):
    i = db.q1("SELECT i.*, d.name device, d.site FROM interfaces i JOIN devices d ON d.id=i.device_id WHERE i.id=%s", (iid,))
    if not i or (own(u) and i["site"] != own(u)):
        raise HTTPException(404, "Unknown interface")
    hours = max(1, min(hours, 24 * 30))
    step = 15 if hours <= 1 else 60 if hours <= 3 else 300 if hours <= 24 else 1800 if hours <= 168 else 7200
    keys = {k: f"if:{i['name']}:{k}" for k in ("in", "out")}
    pts = db.q("""SELECT key, date_bin(%s * interval '1 second', ts, TIMESTAMPTZ '2000-01-01') t, avg(value) v, max(value) mx FROM metrics
                  WHERE device_id=%s AND key = ANY(%s) AND ts > now() - (%s * interval '1 hour') GROUP BY 1,2 ORDER BY 2""", (step, i["device_id"], list(keys.values()), hours))
    st = {r["key"]: r for r in db.q("""SELECT key, avg(value) a, max(value) mx, percentile_cont(0.95) WITHIN GROUP (ORDER BY value) p95, count(*) n FROM metrics
                  WHERE device_id=%s AND key = ANY(%s) AND ts > now() - (%s * interval '1 hour') GROUP BY 1""", (i["device_id"], list(keys.values()), hours))}
    lim = limit_of(i)
    out = {"iface": {k: i[k] for k in ("id", "device_id", "device", "site", "name", "alias", "purpose", "speed_bps", "bw_bps", "oper_up", "flagged")}, "limit_bps": lim, "step_s": step, "hours": hours, "stats": {}}
    for k, key in keys.items():
        out[k] = [{"t": p["t"].isoformat(), "v": p["v"], "max": p["mx"]} for p in pts if p["key"] == key]
        m = st.get(key) or {}
        out["stats"][k] = {"avg": m.get("a"), "max": m.get("mx"), "p95": m.get("p95"), "samples": m.get("n", 0),
                           "bytes": sum(p["v"] * step / 8 for p in pts if p["key"] == key)}  # every bucket average (bit/s) over the bucket length
    both = {}
    for k in ("in", "out"):
        for p in out[k]:
            both[p["t"]] = max(both.get(p["t"], 0), p["max"] or 0)
    out["util"] = [{"t": t, "v": v / lim * 100} for t, v in sorted(both.items())] if lim else []
    peak = lambda f: max((out["stats"][k][f] or 0) for k in ("in", "out"))
    out["stats"]["util"] = {"max": peak("max") / lim * 100 if lim else None, "p95": peak("p95") / lim * 100 if lim else None}
    return out


class FlagIn(BaseModel):
    ids: list[int]
    flagged: bool
    purpose: str | None = None
    bw_mbps: float | None = None  # committed bandwidth; 0 clears it, None leaves it as it is


@router.post("/interfaces/flag")
def flag(b: FlagIn, request: Request, u=O):
    if not b.ids or len(b.ids) > 1000:
        raise HTTPException(400, "Select 1 to 1000 interfaces")
    if b.bw_mbps is not None and not 0 <= b.bw_mbps <= 1_000_000:
        raise HTTPException(400, "Bandwidth is 0 to 1000000 Mbit/s")
    sql, args = "UPDATE interfaces SET flagged=%s, auto_checked=true", [b.flagged]
    if b.purpose is not None:
        sql, args = sql + ", purpose=%s", args + [b.purpose.strip()[:120]]
    if b.bw_mbps is not None:
        sql, args = sql + ", bw_bps=%s", args + [int(b.bw_mbps * 1_000_000) or None]
    s = own(u)
    w = " WHERE id = ANY(%s)" + (" AND device_id IN (SELECT id FROM devices WHERE site=%s)" if s else "")
    rows = db.q(sql + w + " RETURNING (SELECT name FROM devices d WHERE d.id=device_id) device, name", args + ([b.ids, s] if s else [b.ids]))
    audit(request, "interface.flag" if b.flagged else "interface.unflag", f"{len(rows)} interface(s)",
          ", ".join(f"{r['device']} {r['name']}" for r in rows)[:1500] + (f" purpose={b.purpose}" if b.purpose else "") + (f" bandwidth={b.bw_mbps} Mbit/s" if b.bw_mbps is not None else ""))
    return {"changed": len(rows)}


@router.get("/overview/sites")
def sites_summary(u=R):
    """One row per site for the all-sites overview: health counts and the bandwidth of its flagged ports right now."""
    from . import sites as _sites
    per = {}
    for r in flagged(1, u):
        p = per.setdefault(r["site"], {"flagged": 0, "in_now": 0.0, "out_now": 0.0, "util_max": 0.0})
        p["flagged"] += 1
        p["in_now"] += r["in_now"] or 0
        p["out_now"] += r["out_now"] or 0
        p["util_max"] = max(p["util_max"], r["util_now"] or 0)
    return [{**s, **per.get(s["name"], {"flagged": 0, "in_now": 0.0, "out_now": 0.0, "util_max": 0.0})} for s in _sites.lst(u)]


@router.get("/interfaces/series")
def series(site: str = "", hours: int = 24, u=R):
    """Inbound and outbound bit/s of every flagged port added together, for one site or all of them."""
    hours = max(1, min(hours, 24 * 30))
    step = 60 if hours <= 3 else 300 if hours <= 24 else 1800 if hours <= 168 else 7200
    site = own(u) or site
    return cache.swr(("ports.series", hours, site), 15 if step == 60 else 60, lambda: _series(hours, step, site), max_stale=600)


def _series(hours, step, site):
    with db.slow(60):
        rows = db.q(f"""SELECT t, dir, sum(v) v FROM (SELECT m.device_id, m.key, CASE WHEN m.key LIKE '%%:in' THEN 'in' ELSE 'out' END dir,
                     date_bin(%s * interval '1 second', m.ts, TIMESTAMPTZ '2000-01-01') t, avg(m.value) v FROM metrics m
                     JOIN interfaces i ON i.device_id=m.device_id AND i.flagged AND m.key IN ('if:'||i.name||':in', 'if:'||i.name||':out') JOIN devices d ON d.id=i.device_id
                     WHERE m.ts > now() - (%s * interval '1 hour') {"AND d.site=%s" if site else ""} GROUP BY 1,2,3,4) x GROUP BY t, dir ORDER BY t""", [step, hours] + ([site] if site else []))
    return {"step_s": step, "in": [{"t": r["t"].isoformat(), "v": r["v"]} for r in rows if r["dir"] == "in"], "out": [{"t": r["t"].isoformat(), "v": r["v"]} for r in rows if r["dir"] == "out"]}


# ---------- near real time: the flagged ports have their own, faster loop ----------
HC_IN, HC_OUT, ERR_IN, ERR_OUT = "1.3.6.1.2.1.31.1.1.1.6", "1.3.6.1.2.1.31.1.1.1.10", "1.3.6.1.2.1.2.2.1.14", "1.3.6.1.2.1.2.2.1.20"
_prev: dict = {}
_prev_lock = threading.Lock()


def fast_on() -> bool:
    return float(settings.get("flag_poll_seconds")) > 0


def _poll_device(did, ip, cred_id, ports):
    c = security.dec(db.q1("SELECT data_enc FROM credentials WHERE id=%s", (cred_id,))["data_enc"])
    res, rows = {}, []
    for k in range(0, len(ports), 8):
        oids = [f"{o}.{p['if_index']}" for p in ports[k:k + 8] for o in (HC_IN, HC_OUT, ERR_IN, ERR_OUT)]
        res.update(snmp.get(ip, c, oids, timeout=8))
    now, ts = time.time(), __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    for p in ports:
        v = [snmp.to_int(res.get(f"{o}.{p['if_index']}"), -1) for o in (HC_IN, HC_OUT, ERR_IN, ERR_OUT)]
        if min(v[:2]) < 0:
            continue
        with _prev_lock:
            prev = _prev.get((did, p["if_index"]))
            _prev[(did, p["if_index"])] = (now, v)
        if not prev or now - prev[0] < 1:
            continue
        if v[0] < prev[1][0] or v[1] < prev[1][1]:  # device reboot / counter reset: skip spike
            continue
        dt = now - prev[0]
        ra, rb = (v[0] - prev[1][0]) * 8 / dt, (v[1] - prev[1][1]) * 8 / dt
        lim = float(p["bw_bps"] or p["speed_bps"] or 0)
        k = "if:" + p["name"]
        rows += [(ts, did, k + ":in", ra), (ts, did, k + ":out", rb), (ts, did, k + ":util", max(ra, rb) / lim * 100 if lim else 0.0),
                 (ts, did, k + ":err", max(0, (max(v[2], 0) - max(prev[1][2], 0)) + (max(v[3], 0) - max(prev[1][3], 0))) / dt)]
    if rows:
        db.copy_rows("metrics (ts,device_id,key,value)", rows)


_unreadable: set = set()


def fast_cycle():
    rows = db.q("""SELECT i.device_id, i.if_index, i.name, i.speed_bps, i.bw_bps, d.ip, d.snmp_cred FROM interfaces i JOIN devices d ON d.id=i.device_id
                   WHERE i.flagged AND d.enabled AND d.snmp_cred IS NOT NULL AND d.status <> 'down'""")
    by = {}
    for r in rows:
        by.setdefault((r["device_id"], r["ip"], r["snmp_cred"]), []).append(r)

    def one(item):
        try:
            _poll_device(item[0][0], item[0][1], item[0][2], item[1])
        except snmp.SnmpError:
            pass  # unreachable right now; the normal poller raises the alert
        except InvalidToken:
            if item[0][2] not in _unreadable:  # restored from a server with another SECRET_KEY; say it once
                _unreadable.add(item[0][2])
                config.log.warning("SNMP login %s was stored with another SECRET_KEY; enter it again in Administration > Credentials", item[0][2])
        except Exception:
            config.log.warning("fast poll failed: %s", traceback.format_exc())
    with ThreadPoolExecutor(max_workers=12) as ex:
        list(ex.map(one, by.items()))


def _loop():
    time.sleep(8)
    while True:
        t0 = time.time()
        try:
            if fast_on():
                fast_cycle()
        except Exception:
            config.log.warning("fast poll cycle failed: %s", traceback.format_exc())
        time.sleep(max(2.0, (float(settings.get("flag_poll_seconds")) or 15) - (time.time() - t0)))


def start_fast():
    threading.Thread(target=_loop, name="ifpoll", daemon=True).start()
