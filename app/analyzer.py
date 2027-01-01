"""NODE Advanced Analyzer:
- Auto-Capture Device Facts (SNMP + Read-Only SSH -> Devices, CMDB, IPAM VLANs)
- Auto-Diagnostics on Alert Trigger (Read-Only Service Account forensic snapshot)
- Advanced Log Pattern Detector (MAC flap, BGP/OSPF flap, STP storm, Hardware fault, Shadow Config Change)
- Change-to-Incident Correlation & Unified Incident Timeline
- Global IP / MAC / Host Tracer
"""
import datetime as dt, hashlib, ipaddress, re, threading
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import alerting, config, configure, db, ifaces, mine, security, settings, snmp, ssh
from .security import audit, need

router = APIRouter()
R, O = Depends(need("viewer")), Depends(need("operator"))
log = config.log


def _site(u) -> str:
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


def _dev_or_404(did: int, u):
    d = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
    if not d or (_site(u) and d["site"] != _site(u)):
        raise HTTPException(404, "Device not found")
    return d


# ---------- 1. Auto-Capture Device Facts (Read-Only SNMP / SSH) ----------
_ENT_MODEL = "1.3.6.1.2.1.47.1.1.1.1.13"
_ENT_SERIAL = "1.3.6.1.2.1.47.1.1.1.1.11"
_ENT_SW = "1.3.6.1.2.1.47.1.1.1.1.10"


def _first_nonempty(tbl: dict) -> str:
    for v in (tbl or {}).values():
        s = str(v or "").strip()
        if s and s.lower() not in ("none", "n/a", "null", "0"):
            return s[:120]
    return ""


@router.post("/devices/{did}/capture-facts")
def capture_facts(did: int, request: Request, u=O):
    """Read-only auto-capture of Serial, Model, Firmware, and VLANs into Devices, CMDB, and IPAM."""
    d = _dev_or_404(did, u)
    updated, vlans_added, sources = {}, 0, []
    serial, model, fw = "", "", ""

    # 1) SNMP ENTITY-MIB capture
    if d.get("snmp_cred"):
        try:
            c = security.dec(db.q1("SELECT data_enc FROM credentials WHERE id=%s", (d["snmp_cred"],))["data_enc"])
            serial = _first_nonempty(snmp.table(d["ip"], c, _ENT_SERIAL))
            model = _first_nonempty(snmp.table(d["ip"], c, _ENT_MODEL))
            fw = _first_nonempty(snmp.table(d["ip"], c, _ENT_SW))
            if serial or model or fw:
                sources.append("snmp")
        except Exception:
            pass

    # 2) Read-Only SSH capture (strictly read-only commands using device's RO service account)
    vlans_found = []
    if d.get("ssh_cred"):
        fam = ifaces._vendor_family(d)
        ver_cmd = "display version" if fam in ("comware", "huawei") else "/system resource print" if fam == "mikrotik" else "get system status" if fam == "fortinet" else "show system info" if fam == "paloalto" else "show version"
        vlan_cmd = "display vlan" if fam in ("comware", "huawei") else "/interface vlan print" if fam == "mikrotik" else "show vlan brief"
        try:
            res = ssh.run_commands(d, [ver_cmd, vlan_cmd], configure.profile(d), limit=20)
            sources.append("ssh-ro")
            vtxt = res[0][1] if len(res) > 0 else ""
            ltxt = res[1][1] if len(res) > 1 else ""
            if not serial:
                m = re.search(r"(?:serial(?:\s+number)?|processor board id|device_serial_number)\s*[:=#]?\s*([A-Z0-9-]{5,40})", vtxt, re.I)
                if m:
                    serial = m.group(1).strip()
            if not fw:
                m = re.search(r"(?:version|software|sw-version|release)\s*[:=]?\s*([0-9][^\s,;]{2,40})", vtxt, re.I)
                if m:
                    fw = m.group(1).strip()
            for line in ltxt.splitlines():
                mv = re.match(r"^\s*(\d{1,4})\s+([A-Za-z0-9_./-]{1,40})\b", line)
                if mv:
                    vid = int(mv.group(1))
                    if 1 <= vid <= 4094:
                        vlans_found.append((vid, mv.group(2)))
        except Exception:
            pass

    # Apply to devices table (CMDB fields live directly on devices)
    if fw and fw != (d.get("firmware") or ""):
        db.ex("UPDATE devices SET firmware=%s, inventory_at=now() WHERE id=%s", (fw[:120], did))
        updated["firmware"] = fw[:120]
    if model and not (d.get("model") or "").strip():
        db.ex("UPDATE devices SET model=%s, inventory_at=now() WHERE id=%s", (model[:120], did))
        updated["model"] = model[:120]
    if serial and not (d.get("serial") or "").strip():
        db.ex("UPDATE devices SET serial=%s, inventory_at=now() WHERE id=%s", (serial[:80], did))
        updated["serial"] = serial[:80]
    if not updated:
        db.ex("UPDATE devices SET inventory_at=now() WHERE id=%s", (did,))

    # Auto-register discovered VLANs in IPAM
    for vid, vname in vlans_found[:100]:
        r = db.q1("SELECT id FROM vlans WHERE vlan_id=%s AND site=%s", (vid, d["site"]))
        if not r:
            try:
                db.ex("INSERT INTO vlans(vlan_id,name,site) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (vid, vname[:60], d["site"]))
                vlans_added += 1
            except Exception:
                pass

    audit(request, "device.capture_facts", d["name"], f"src={','.join(sources) or 'none'} updated={list(updated)} vlans=+{vlans_added}")
    return {"ok": True, "sources": sources, "updated": updated, "vlans_added": vlans_added}


# ---------- 2. Auto-Diagnostics on Alert Trigger (Read-Only Service Account) ----------
def capture_alert_diagnostics(aid: int) -> str:
    """Capture read-only forensic snapshot (SSH RO + recent syslog + recent SSH changes) and attach to alerts.diagnostics."""
    a = db.q1("SELECT a.*, d.name dn, d.ip, d.site, d.ssh_cred, d.os_profile, d.vendor, d.model FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id=%s", (aid,))
    if not a:
        return ""
    sections = [f"=== NODE Auto-Diagnostics (Alert #{aid} · {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}) ==="]

    # Recent SSH sessions / config changes within 60 min
    if a.get("device_id"):
        sess = db.q("""SELECT id, username, ssh_user, proto, started_at, config_touched, cmd_count
                       FROM ssh_sessions WHERE device_id=%s AND started_at > now() - interval '60 minutes'
                       ORDER BY started_at DESC LIMIT 5""", (a["device_id"],))
        if sess:
            sections.append("\n[Recent SSH / Config Activity (last 60m)]")
            for s in sess:
                sections.append(f"- Session #{s['id']} by {s['username']} ({s['ssh_user']}, {s['proto']}) at {s['started_at'].strftime('%H:%M:%S UTC')} · {s['cmd_count']} cmds · config_touched={s['config_touched']}")

        evs = db.q("""SELECT ts, severity, app, message FROM events
                      WHERE device_id=%s AND ts > now() - interval '20 minutes' AND severity <= 5
                      ORDER BY ts DESC LIMIT 12""", (a["device_id"],))
        if evs:
            sections.append("\n[Recent Syslog / Trap Events (last 20m)]")
            for e in evs:
                sections.append(f"- {e['ts'].strftime('%H:%M:%S')} [sev={e['severity']}] {e['app']}: {e['message'][:160]}")

        # Read-Only SSH snapshot if RO service account is attached
        if a.get("ssh_cred") and a.get("ip"):
            dev = db.q1("SELECT * FROM devices WHERE id=%s", (a["device_id"],))
            fam = ifaces._vendor_family(dev)
            kind = a.get("kind") or ""
            port = (a.get("port") or "").strip()
            if kind in ("if_down", "high_util") and port:
                cmds = [f"display interface {port}" if fam in ("comware", "huawei") else f"show interface {port}"]
            elif kind in ("high_cpu", "high_mem"):
                cmds = ["display cpu-usage", "display memory"] if fam in ("comware", "huawei") else ["show processes cpu | head 15"]
            else:
                cmds = ["display interface brief"] if fam in ("comware", "huawei") else ["show interface all"] if fam == "paloalto" else ["show ip interface brief"]
            try:
                out = ssh.run_commands(dev, cmds, configure.profile(dev), limit=15)
                sections.append("\n[Live Read-Only SSH Snapshot]")
                for c, o in out:
                    sections.append(f"$ {c}\n{o[:2500]}")
            except Exception as e:
                sections.append(f"\n[Live Read-Only SSH Snapshot skipped: {str(e)[:120]}]")

    diag = "\n".join(sections)[:16000]
    db.ex("UPDATE alerts SET diagnostics=%s WHERE id=%s", (diag, aid))
    return diag


def trigger_alert_diagnostics_async(aid: int):
    if str(settings.get("auto_diag_on_alert") or "true").lower() != "true":
        return
    threading.Thread(target=capture_alert_diagnostics, args=(aid,), daemon=True).start()


@router.post("/alerts/{aid}/diagnose")
def run_alert_diag(aid: int, request: Request, u=O):
    a = db.q1("SELECT a.id, d.site FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id=%s", (aid,))
    if not a or (_site(u) and a["site"] != _site(u)):
        raise HTTPException(404, "Alert not found")
    diag = capture_alert_diagnostics(aid)
    audit(request, "alert.diagnose", str(aid))
    return {"ok": True, "diagnostics": diag}


# ---------- 3. Advanced Log Pattern Detector ----------
_LOG_PATTERNS = [
    ("mac_flap", "warning", r"(MACFLAP|mac.{0,12}flap|moved between|duplicate mac)", "MAC Flapping / L2 Loop detected"),
    ("routing_flap", "critical", r"(BGP.{0,20}(DOWN|NOTIFICATION|ADJCHANGE)|OSPF.{0,20}(DOWN|EXPIRED|ADJCHG))", "Routing Neighbour Flap (BGP/OSPF)"),
    ("stp_storm", "warning", r"(\bM?STP\b.{0,16}(TCN|TOPOLOGY|ROOT)|BPDU.{0,12}(GUARD|ERR))", "Spanning-Tree Topology Change / BPDU Event"),
    ("hw_fault", "critical", r"(power supply.{0,16}fail|\bfan\b.{0,16}fail|\btemperature.{0,16}(high|exceed|critical)|transceiver.{0,16}(low|fault|alarm))", "Hardware / Power / Optical Sensor Fault"),
    ("shadow_cfg", "warning", r"(CONFIG_I|configured from|commit succeeded|configuration changed|SYS-5-CONFIG)", "Unrecorded Configuration Change (Shadow Change)"),
]


def analyze_logs():
    """Scan recent SIEM events for high-signal network fault & shadow-change patterns."""
    rows = db.q("""SELECT e.device_id, d.name, d.ip, d.site, e.message, e.ts
                   FROM events e JOIN devices d ON d.id=e.device_id
                   WHERE e.ts > now() - interval '15 minutes' AND e.severity <= 5
                   ORDER BY e.ts DESC LIMIT 2000""")
    seen = set()
    for r in rows:
        did, msg = r["device_id"], r["message"] or ""
        for code, sev, pat, label in _LOG_PATTERNS:
            if (did, code) in seen or not re.search(pat, msg, re.I):
                continue
            if code == "shadow_cfg":
                # Ignore if a recorded NODE SSH/visual config session happened within +-15 min
                rec = db.q1("""SELECT 1 FROM ssh_sessions WHERE device_id=%s AND config_touched
                               AND started_at > now() - interval '25 minutes' LIMIT 1""", (did,))
                if rec:
                    continue
            seen.add((did, code))
            dev = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
            if dev:
                aid, created = alerting.open_alert(
                    dev, f"log_{code}", sev,
                    f"{label} on {dev['name']}: {msg[:110]}",
                    f"log:{did}:{code}",
                )
                if created and aid:
                    trigger_alert_diagnostics_async(aid)
    alerting.resolve_stale("log:", 3600)


# ---------- 4. Unified Incident Timeline & Change-to-Incident Correlation ----------
@router.get("/devices/{did}/timeline")
def device_timeline(did: int, hours: int = 24, u=R):
    d = _dev_or_404(did, u)
    hours = max(1, min(hours, 168))
    items = []
    for s in [] if not security.menu_allows(u, "/api/ssh/sessions") else db.q("""SELECT id, username, ssh_user, proto, started_at, ended_at, cmd_count, config_touched
                     FROM ssh_sessions WHERE device_id=%s AND started_at > now() - (%s * interval '1 hour') ORDER BY started_at DESC LIMIT 30""", (did, hours)):
        items.append({"ts": s["started_at"], "kind": "ssh", "severity": "warning" if s["config_touched"] else "info",
                      "title": f"SSH ({s['proto']}) by {s['username']} ({s['ssh_user']}) · {s['cmd_count']} cmds" + (" · CONFIG CHANGED" if s["config_touched"] else ""),
                      "ref_id": s["id"]})
    for a in db.q("""SELECT id, severity, title, state, opened_at FROM alerts
                     WHERE device_id=%s AND opened_at > now() - (%s * interval '1 hour') ORDER BY opened_at DESC LIMIT 30""", (did, hours)):
        items.append({"ts": a["opened_at"], "kind": "alert", "severity": a["severity"], "title": f"[{a['state']}] {a['title']}", "ref_id": a["id"]})
    for e in db.q("""SELECT ts, kind, detail FROM device_events
                     WHERE device_id=%s AND ts > now() - (%s * interval '1 hour') ORDER BY ts DESC LIMIT 40""", (did, hours)):
        items.append({"ts": e["ts"], "kind": e["kind"], "severity": "warning" if "down" in (e["detail"] or "").lower() else "info", "title": e["detail"] or e["kind"]})
    for ev in db.q("""SELECT ts, severity, app, message FROM events
                      WHERE device_id=%s AND severity <= 3 AND ts > now() - (%s * interval '1 hour') ORDER BY ts DESC LIMIT 25""", (did, hours)):
        items.append({"ts": ev["ts"], "kind": "siem", "severity": "critical" if ev["severity"] <= 2 else "warning", "title": f"{ev['app']}: {ev['message'][:150]}"})
    items.sort(key=lambda x: x["ts"], reverse=True)
    return {"device": d["name"], "hours": hours, "items": [{**x, "ts": x["ts"].isoformat()} for x in items[:80]]}


@router.get("/alerts/{aid}/correlate")
def alert_correlate(aid: int, u=R):
    a = db.q1("SELECT a.*, d.name device, d.site FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id=%s", (aid,))
    if not a or (_site(u) and a["site"] != _site(u)):
        raise HTTPException(404, "Alert not found")
    changes = []
    if a.get("device_id") and a.get("opened_at"):
        changes = db.q("""SELECT id, username, ssh_user, proto, started_at, cmd_count, config_touched, commands
                          FROM ssh_sessions
                          WHERE device_id=%s AND started_at BETWEEN %s - interval '45 minutes' AND %s + interval '10 minutes'
                          ORDER BY started_at DESC LIMIT 10""", (a["device_id"], a["opened_at"], a["opened_at"]))
    return {"alert_id": aid, "diagnostics": a.get("diagnostics") or "", "correlated_sessions": changes}


# ---------- 5. Global IP / MAC / Host Tracer ----------
@router.get("/trace")
def global_trace(q: str = "", u=R):
    """Locate any IP, MAC, or hostname across Devices, Wired ARP Clients, Wi-Fi Clients, Interfaces, and IPAM."""
    s = q.strip()
    if len(s) < 2:
        return {"query": s, "devices": [], "clients": [], "wifi": [], "interfaces": [], "ipam": []}
    like = f"%{s}%"
    own = _site(u)
    w_site = " AND site=%s" if own else ""
    sa = [own] if own else []
    return {
        "query": s,
        "devices": db.q(f"SELECT id,name,ip,mac,site,role,status,vendor,model,vlan FROM devices WHERE (name ILIKE %s OR ip ILIKE %s OR mac ILIKE %s){w_site} LIMIT 20", [like, like, like] + sa),
        "clients": db.q(f"""SELECT host(c.ip) ip, c.mac, c.site, c.purpose, d.name device, c.device_id, c.iface, c.last_seen
                            FROM clients c JOIN devices d ON d.id=c.device_id
                            WHERE (host(c.ip) ILIKE %s OR c.mac ILIKE %s OR c.purpose ILIKE %s) {'AND c.site=%s' if own else ''}
                            ORDER BY c.last_seen DESC LIMIT 30""", [like, like, like] + sa),
        "wifi": db.q(f"SELECT mac,ip,username,hostname,ssid,ap_name,site,rssi,vlan FROM wifi_clients WHERE (ip ILIKE %s OR mac ILIKE %s OR hostname ILIKE %s OR username ILIKE %s){w_site} LIMIT 20", [like, like, like, like] + sa),
        "interfaces": db.q(f"""SELECT i.id, i.device_id, d.name device, d.site, i.name, i.mac, i.alias, i.purpose, i.oper_up
                               FROM interfaces i JOIN devices d ON d.id=i.device_id
                               WHERE (i.mac ILIKE %s OR i.alias ILIKE %s OR i.purpose ILIKE %s) {'AND d.site=%s' if own else ''} LIMIT 20""", [like, like, like] + sa),
        "ipam": db.q(f"""SELECT host(i.ip) ip, i.hostname, i.mac, i.status, i.note FROM ips i WHERE (host(i.ip) ILIKE %s OR i.hostname ILIKE %s OR i.mac ILIKE %s)
                         {"AND (EXISTS (SELECT 1 FROM subnets n WHERE n.site=%s AND i.ip <<= n.cidr) OR EXISTS (SELECT 1 FROM devices d WHERE d.id=i.device_id AND d.site=%s))" if own else ""} LIMIT 20""",
                     [like, like, like] + sa * 2),
    }


# ---------- 6. Live SSH Config Parser, Insights & Side-Panel Read-Only Quick Exec ----------
def parse_running_config(text: str) -> dict:
    """Parse multi-vendor running-config / CLI output (HPE Comware, Cisco IOS, Aruba, Huawei) into structured interfaces, VLANs, IPs, ACLs, routes, and security/ops insights."""
    ifaces_map: dict[str, dict] = {}
    vlans_map: dict[int, dict] = {}
    ips_list: list[dict] = []
    acls_map: dict[str, dict] = {}
    routes_list: list[dict] = []
    classifiers: dict[str, list[str]] = {}
    policies: dict[str, list[str]] = {}

    cur_if, cur_vlan, cur_acl, cur_cls, cur_pol = None, None, None, None, None
    cur_if_lines: list[str] = []
    cur_acl_lines: list[str] = []
    telnet_on, ssh_on, ntp_on, syslog_on, weak_snmp = False, False, False, False, []
    total_lines = 0

    def _flush_blocks():
        nonlocal cur_if, cur_acl, cur_cls, cur_pol, cur_if_lines, cur_acl_lines
        if cur_if and cur_if in ifaces_map:
            ifaces_map[cur_if]["raw_block"] = "\n".join(cur_if_lines).strip()
        if cur_acl and cur_acl in acls_map:
            acls_map[cur_acl]["raw_block"] = "\n".join(cur_acl_lines).strip()
        cur_if, cur_acl, cur_cls, cur_pol = None, None, None, None
        cur_if_lines, cur_acl_lines = [], []

    for raw in (text or "").splitlines():
        line = raw.rstrip()
        s = line.strip()
        if not s:
            continue
        total_lines += 1
        if s in ("#", "!", "quit", "return"):
            _flush_blocks()
            cur_vlan = None
            continue

        # Global service/security signals
        if re.match(r"^(?:telnet\s+server\s+enable|transport\s+input.*\btelnet\b)", s, re.I):
            telnet_on = True
        elif re.match(r"^(?:ssh\s+server\s+enable|ip\s+ssh\s+version|transport\s+input.*\bssh\b)", s, re.I):
            ssh_on = True
        elif re.match(r"^(?:ntp-service|ntp\s+server)", s, re.I):
            ntp_on = True
        elif re.match(r"^(?:info-center\s+loghost|logging\s+(?:host\s+)?\d)", s, re.I):
            syslog_on = True
        ms_snmp = re.match(r"^(?:snmp-agent\s+community\s+(?:read|write)\s+(?:simple|cipher)?\s*|snmp-server\s+community\s+)(\S+)", s, re.I)
        if ms_snmp and ms_snmp.group(1).lower() in ("public", "private"):
            weak_snmp.append(ms_snmp.group(1))

        # Static routes
        mrt = re.match(r"^(?:ip\s+route-static|ip\s+route)\s+(\d+\.\d+\.\d+\.\d+\s+\S+)\s+(\S+)", s, re.I)
        if mrt and not cur_if:
            routes_list.append({"dst": mrt.group(1), "gw": mrt.group(2), "raw": s})

        # ACL header (Comware/Huawei `acl advanced 3112` / `acl number 2000` / `acl basic name X`, Cisco `ip access-list extended X`)
        m_acl = re.match(r"^(?:acl\s+(?:advanced|basic|number|ipv6(?:\s+number)?)\s+(\S+)|ip\s+access-list\s+(?:extended|standard)\s+(\S+))", s, re.I)
        if m_acl and not cur_if:
            _flush_blocks()
            cur_vlan = None
            aid = (m_acl.group(1) or m_acl.group(2)).strip()
            cur_acl = aid
            acls_map.setdefault(aid, {
                "id": aid, "kind": s.split()[1] if len(s.split()) > 1 else "acl",
                "description": "", "rules_count": 0, "permit_count": 0, "deny_count": 0,
                "has_any_permit": False, "applied_on": [], "raw_block": "",
            })
            cur_acl_lines = [line]
            continue

        # QoS classifier / policy (to correlate `if-match acl <id>` -> interface)
        m_cls = re.match(r"^traffic\s+classifier\s+(\S+)", s, re.I)
        if m_cls and not cur_if:
            _flush_blocks(); cur_vlan = None; cur_cls = m_cls.group(1); classifiers.setdefault(cur_cls, []); continue
        m_pol = re.match(r"^qos\s+policy\s+(\S+)", s, re.I)
        if m_pol and not cur_if:
            _flush_blocks(); cur_vlan = None; cur_pol = m_pol.group(1); policies.setdefault(cur_pol, []); continue

        if cur_cls:
            m_ima = re.match(r"^if-match\s+acl\s+(?:ipv6\s+)?(\S+)", s, re.I)
            if m_ima:
                classifiers[cur_cls].append(m_ima.group(1))
            continue
        if cur_pol:
            m_pc = re.match(r"^classifier\s+(\S+)", s, re.I)
            if m_pc:
                policies[cur_pol].append(m_pc.group(1))
            continue

        if cur_acl:
            cur_acl_lines.append(line)
            ao = acls_map[cur_acl]
            if re.match(r"^(?:description|remark)\s+(.+)$", s, re.I):
                ao["description"] = re.match(r"^(?:description|remark)\s+(.+)$", s, re.I).group(1).strip()[:140]
            elif re.match(r"^(?:rule\b|\d+\s+(?:permit|deny)|permit\b|deny\b)", s, re.I):
                ao["rules_count"] += 1
                if re.search(r"\bpermit\b", s, re.I):
                    ao["permit_count"] += 1
                    if re.fullmatch(r"(?:rule\s+\d+\s+)?permit\s+(?:ip|any)(?:\s+any)*", s, re.I):
                        ao["has_any_permit"] = True
                elif re.search(r"\bdeny\b", s, re.I):
                    ao["deny_count"] += 1
            continue

        m_if = re.match(r"^interface\s+(\S+)", s, re.I)
        if m_if:
            _flush_blocks()
            cur_vlan = None
            cur_if = m_if.group(1)
            ifaces_map.setdefault(cur_if, {"name": cur_if, "mode": "", "vlan": "", "trunk_vlans": "", "description": "", "ip": "", "lag": "", "filters": [], "shutdown": False, "raw_block": ""})
            cur_if_lines = [line]
            continue

        m_vl = re.match(r"^vlan\s+(\d{1,4})(?:\s+to\s+(\d{1,4}))?$", s, re.I)
        if m_vl and not cur_if:
            _flush_blocks()
            v1 = int(m_vl.group(1))
            if 1 <= v1 <= 4094:
                cur_vlan = v1
                vlans_map.setdefault(v1, {"id": v1, "name": f"VLAN{v1}", "ip": ""})
            continue
        if cur_vlan and re.match(r"^(?:name|description)\s+(.+)$", s, re.I):
            vlans_map[cur_vlan]["name"] = re.match(r"^(?:name|description)\s+(.+)$", s, re.I).group(1).strip()[:60]
            continue

        if cur_if:
            cur_if_lines.append(line)
            info = ifaces_map[cur_if]
            if re.match(r"^description\s+(.+)$", s, re.I):
                info["description"] = re.match(r"^description\s+(.+)$", s, re.I).group(1).strip()[:160]
            elif re.match(r"^(?:port\s+access\s+vlan|port\s+default\s+vlan|switchport\s+access\s+vlan|vlan\s+access)\s+(\d+)", s, re.I):
                vid = int(re.search(r"(\d+)", s).group(1))
                info["mode"] = "access"
                info["vlan"] = str(vid)
                if 1 <= vid <= 4094:
                    vlans_map.setdefault(vid, {"id": vid, "name": f"VLAN{vid}", "ip": ""})
            elif re.match(r"^(?:port\s+link-type\s+trunk|switchport\s+mode\s+trunk)", s, re.I):
                info["mode"] = "trunk"
            elif re.match(r"^(?:port\s+trunk\s+permit\s+vlan|switchport\s+trunk\s+allowed\s+vlan|vlan\s+trunk\s+allowed)\s+(.+)$", s, re.I):
                info["mode"] = "trunk"
                tv = re.match(r"^(?:port\s+trunk\s+permit\s+vlan|switchport\s+trunk\s+allowed\s+vlan|vlan\s+trunk\s+allowed)\s+(.+)$", s, re.I).group(1).strip()
                info["trunk_vlans"] = (info["trunk_vlans"] + " " + tv).strip()[:120]
            elif re.match(r"^(?:port\s+link-aggregation\s+group|channel-group)\s+(\d+)", s, re.I):
                info["lag"] = re.search(r"(\d+)", s).group(1)
            elif re.match(r"^(?:packet-filter\s+(?:ipv6\s+)?(\S+)|ip\s+access-group\s+(\S+)|qos\s+apply\s+policy\s+(\S+))", s, re.I):
                mf = re.match(r"^(?:packet-filter\s+(?:ipv6\s+)?(\S+)|ip\s+access-group\s+(\S+)|qos\s+apply\s+policy\s+(\S+))", s, re.I)
                ref = (mf.group(1) or mf.group(2) or mf.group(3)).strip()
                info["filters"].append(s)
                if mf.group(3):
                    for cls_nm in policies.get(ref, []):
                        for aid in classifiers.get(cls_nm, []):
                            if aid in acls_map and cur_if not in acls_map[aid]["applied_on"]:
                                acls_map[aid]["applied_on"].append(cur_if)
                elif ref in acls_map and cur_if not in acls_map[ref]["applied_on"]:
                    acls_map[ref]["applied_on"].append(cur_if)
            elif re.match(r"^shutdown$", s, re.I):
                info["shutdown"] = True
            elif re.match(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+|\d{1,2})", s, re.I):
                mip = re.match(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+|\d{1,2})", s, re.I)
                ip_s, mk_s = mip.group(1), mip.group(2)
                try:
                    iface_net = ipaddress.IPv4Interface(f"{ip_s}/{mk_s}")
                    cidr = str(iface_net)
                    info["ip"] = cidr
                    if not info["mode"]:
                        info["mode"] = "routed"
                    ips_list.append({"iface": cur_if, "ip": ip_s, "cidr": cidr, "network": str(iface_net.network)})
                    mv_if = re.match(r"^vlan(?:-?interface)?(\d+)$", cur_if, re.I)
                    if mv_if:
                        vid = int(mv_if.group(1))
                        if 1 <= vid <= 4094:
                            vlans_map.setdefault(vid, {"id": vid, "name": f"VLAN{vid}", "ip": ""})
                            vlans_map[vid]["ip"] = cidr
                except ValueError:
                    pass
    _flush_blocks()

    # Cross-link ACL usage inside classifiers if defined after policy
    acl_to_cls = {aid: cls_nm for cls_nm, aids in classifiers.items() for aid in aids}
    for aid, ao in acls_map.items():
        if not ao["applied_on"] and aid in acl_to_cls:
            ao["via_classifier"] = acl_to_cls[aid]

    # Build Security & Ops Insights
    insights: list[dict] = []
    if telnet_on:
        insights.append({"severity": "warning", "category": "security", "title": "Telnet management is enabled", "detail": "Plaintext Telnet increases credential exposure risk. Prefer SSHv2 only."})
    if weak_snmp:
        insights.append({"severity": "critical", "category": "security", "title": f"Weak SNMP community ({', '.join(sorted(set(weak_snmp)))})", "detail": "Replace default 'public'/'private' SNMP communities with a complex string or SNMPv3."})
    if total_lines >= 20 and not (ntp_on and syslog_on):
        missing = [x for x, ok in (("NTP", ntp_on), ("Syslog", syslog_on)) if not ok]
        insights.append({"severity": "info", "category": "ops", "title": f"Missing {' & '.join(missing)} configuration", "detail": "Use Config Assistant to point NTP and Syslog directly to NODE for accurate logs & timeline correlation."})
    unlabelled = [nm for nm, inf in ifaces_map.items() if not inf["shutdown"] and not inf["description"] and not re.match(r"^(null|inloop|loop)", nm, re.I)]
    if unlabelled:
        insights.append({"severity": "info", "category": "ops", "title": f"{len(unlabelled)} active interface(s) have no description", "detail": ", ".join(unlabelled[:6]) + ("…" if len(unlabelled) > 6 else "")})
    unused_acls = [ao["id"] for ao in acls_map.values() if not ao["applied_on"] and not ao.get("via_classifier")]
    if unused_acls:
        insights.append({"severity": "info", "category": "acl", "title": f"{len(unused_acls)} ACL(s) appear unreferenced by packet-filter / QoS", "detail": f"ACL {', '.join(unused_acls[:6])} — check if used by routing/NAT or stale."})
    broad_acls = [ao["id"] for ao in acls_map.values() if ao["has_any_permit"] and ao["deny_count"] == 0]
    if broad_acls:
        insights.append({"severity": "warning", "category": "security", "title": f"Permissive ACL with open 'permit any' ({', '.join(broad_acls[:4])})", "detail": "No explicit deny rule alongside open permit rule."})

    return {
        "interfaces": ifaces_map,
        "vlans": sorted(vlans_map.values(), key=lambda x: x["id"]),
        "ips": ips_list,
        "acls": list(acls_map.values()),
        "routes": routes_list[:100],
        "insights": insights,
        "services": {"telnet": telnet_on, "ssh": ssh_on, "ntp": ntp_on, "syslog": syslog_on},
    }


class LiveParseIn(BaseModel):
    text: str = ""
    save_snapshot: bool = False
    sync_ipam: bool = False


@router.post("/devices/{did}/live-parse")
def live_parse(did: int, b: LiveParseIn, request: Request, u=O):
    """Parse live SSH output or latest config snapshot to auto-detect VLANs, IPs, and per-port config blocks."""
    d = _dev_or_404(did, u)
    src_text = (b.text or "").strip()
    source = "live"
    if not src_text:
        snap = db.q1("SELECT content FROM config_snapshots WHERE device_id=%s ORDER BY taken_at DESC LIMIT 1", (did,))
        if snap and snap.get("content"):
            src_text = security.dec_text(snap["content"])
            source = "snapshot"
    parsed = parse_running_config(src_text)
    saved_snap, vlans_added, subnets_added, aliases_updated = False, 0, 0, 0

    if b.save_snapshot and len(src_text) >= 40:
        body = configure.norm(src_text)
        sha = hashlib.sha256(body.encode()).hexdigest()[:16]
        last = db.q1("SELECT id,sha FROM config_snapshots WHERE device_id=%s ORDER BY taken_at DESC LIMIT 1", (did,))
        if not last or last["sha"] != sha:
            db.ex("INSERT INTO config_snapshots(device_id,taken_by,source,sha,size,content) VALUES (%s,%s,'live-ssh',%s,%s,%s)",
                  (did, u["username"], sha, len(body), security.enc_text(body)))
            saved_snap = True
            audit(request, "config.snapshot.live", d["name"], f"sha={sha} source={source}")

    if b.sync_ipam:
        for v in parsed["vlans"]:
            if not db.q1("SELECT 1 FROM vlans WHERE vlan_id=%s AND site=%s", (v["id"], d["site"])):
                db.ex("INSERT INTO vlans(vlan_id,name,site) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (v["id"], v["name"][:60], d["site"]))
                vlans_added += 1
        for ipr in parsed["ips"]:
            try:
                net = ipaddress.IPv4Network(ipr["network"], strict=False)
                if net.prefixlen < 31 and not db.q1("SELECT 1 FROM subnets WHERE cidr=%s", (str(net),)):
                    mv = re.match(r"^vlan(?:-?interface)?(\d+)$", ipr["iface"], re.I)
                    vid = int(mv.group(1)) if mv else None
                    db.ex("INSERT INTO subnets(cidr,name,vlan_id,gateway,site,purpose) VALUES (%s,%s,%s,%s,%s,'Auto-captured') ON CONFLICT DO NOTHING",
                          (str(net), f"{d['name']} {ipr['iface']}"[:80], vid, ipr["ip"], d["site"]))
                    subnets_added += 1
            except Exception:
                pass
        for nm, info in parsed["interfaces"].items():
            if info.get("description"):
                r = db.q("UPDATE interfaces SET alias=%s WHERE device_id=%s AND name=%s AND coalesce(alias,'')='' RETURNING id",
                         (info["description"][:200], did, nm))
                aliases_updated += len(r)
        audit(request, "device.live_sync", d["name"], f"vlans=+{vlans_added} subnets=+{subnets_added} aliases=+{aliases_updated}")

    return {
        "source": source,
        "parsed": parsed,
        "saved_snapshot": saved_snap,
        "vlans_added": vlans_added,
        "subnets_added": subnets_added,
        "aliases_updated": aliases_updated,
    }


class QuickExecIn(BaseModel):
    command: str


@router.post("/devices/{did}/quick-exec")
def quick_exec(did: int, b: QuickExecIn, u=O):
    """Run a single read-only diagnostic command and return clean output for the SSH Workbench side panel."""
    d = _dev_or_404(did, u)
    cmd = (b.command or "").strip()
    prof = configure.profile(d)
    if not cmd or not ssh.readonly(cmd, prof):
        raise HTTPException(400, "Only read-only diagnostic commands (show/display/get/print) are allowed here")
    manual = mine.any_personal_ssh(u["id"], u.get("session_epoch", 1), did) if (u.get("via") == "session" and u.get("id")) else None
    if not manual and not d.get("ssh_cred"):
        raise HTTPException(428, "No saved SSH login or Read-Only service account on this device")
    try:
        res = ssh.run_commands(d, [cmd], prof, limit=20, manual=manual)
    except ssh.RemoteError as e:
        raise HTTPException(502, str(e))
    out = res[0][1] if res else ""
    return {"ok": True, "command": cmd, "output": out}


@router.post("/devices/{did}/sync-context")
def sync_context(did: int, request: Request, u=O):
    """Pull live running-config via read-only/session SSH without cluttering the interactive terminal and return parsed config + insights."""
    d = _dev_or_404(did, u)
    prof = configure.profile(d)
    cmd = (prof or {}).get("backup_cmd") or ""
    if not cmd:
        fam = ifaces._vendor_family(d)
        cmd = "display current-configuration" if fam in ("comware", "huawei") else "/export" if fam == "mikrotik" else "show full-configuration" if fam == "fortinet" else "show running-config"
    manual = mine.any_personal_ssh(u["id"], u.get("session_epoch", 1), did) if (u.get("via") == "session" and u.get("id")) else None
    if not manual and not d.get("ssh_cred"):
        raise HTTPException(428, "No saved SSH login or Read-Only service account on this device")
    try:
        res = ssh.run_commands(d, [cmd], prof, limit=60, manual=manual)
    except ssh.RemoteError as e:
        raise HTTPException(502, str(e))
    raw_cfg = res[0][1] if res else ""
    parsed = parse_running_config(raw_cfg)
    audit(request, "device.sync_context", d["name"], f"lines={len(raw_cfg.splitlines())}")
    return {"ok": True, "command": cmd, "raw_config": raw_cfg, "parsed": parsed}


# ---------- 7. Shift Handover & Runbook Log ----------
@router.get("/handovers")
def handovers_list(site: str = "", limit: int = 50, u=R):
    own = _site(u)
    s = own or site.strip()
    w = "WHERE site=%s" if s else ""
    args = ([s] if s else []) + [min(max(1, limit), 200)]
    return db.q(f"SELECT * FROM shift_handovers {w} ORDER BY created_at DESC LIMIT %s", args)


class HandoverIn(BaseModel):
    site: str = ""
    shift: str = ""
    summary: str
    ongoing: str = ""
    actions: str = ""
    priority: str = "normal"
    alert_ids: list[int] = []


@router.post("/handovers")
def handover_add(b: HandoverIn, request: Request, u=O):
    if not b.summary.strip():
        raise HTTPException(400, "Summary is required")
    pri = b.priority if b.priority in ("normal", "urgent") else "normal"
    s = _site(u) or b.site.strip()[:80]
    # the alerts are copied as they are now: the note must still make sense after they are resolved
    items = db.q("""SELECT a.id, a.title, a.severity, coalesce(d.name,'') device, coalesce(d.site,'') site, coalesce(a.ack_by,'') ack_by, a.opened_at::text opened_at
                    FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id = ANY(%s) AND a.state<>'resolved' AND (%s='' OR d.site=%s) ORDER BY a.id LIMIT 200""", (b.alert_ids[:200], s, s))
    r = db.q1("""INSERT INTO shift_handovers(site,shift,author,summary,ongoing,actions,priority,items)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
              (s, b.shift.strip()[:40], u["username"], b.summary.strip()[:500], b.ongoing.strip()[:2000], b.actions.strip()[:2000], pri, db.J(items)))
    audit(request, "handover.add", s or "all", b.summary.strip()[:120])
    return r


@router.post("/handovers/{hid}/read")
def handover_read(hid: int, request: Request, u=O):
    h = db.q1("SELECT site, author, read_by FROM shift_handovers WHERE id=%s", (hid,))
    if not h or (_site(u) and h["site"] != _site(u)):
        raise HTTPException(404, "Handover not found")
    if h["author"] == u["username"]:
        raise HTTPException(400, "Someone of the next shift confirms this note, not its author")
    if not h["read_by"]:
        db.ex("UPDATE shift_handovers SET read_by=%s, read_at=now() WHERE id=%s AND read_by=''", (u["username"], hid))
        audit(request, "handover.read", str(hid))
    return {"ok": True}


@router.delete("/handovers/{hid}")
def handover_del(hid: int, request: Request, u=O):
    h = db.q1("SELECT * FROM shift_handovers WHERE id=%s", (hid,))
    if not h or (_site(u) and h["site"] != _site(u)):
        raise HTTPException(404, "Handover not found")
    if u["role"] != "admin" and h["author"] != u["username"]:
        raise HTTPException(403, "Only admin or the author can delete this handover note")
    db.ex("DELETE FROM shift_handovers WHERE id=%s", (hid,))
    audit(request, "handover.delete", str(hid))
    return {"ok": True}
