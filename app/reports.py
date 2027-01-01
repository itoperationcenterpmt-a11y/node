"""Reports: one generic runner. A report returns (columns, rows); the UI shows it and downloads it as CSV (opens in Excel)."""
import csv, datetime as dt, io
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from . import cache, db, duty, logdaily, logroll, netutil, rollup
from .security import audit, need

router = APIRouter()


def _site(site, col="d.site"):
    return (f" AND {col}=%s", [site]) if site else ("", [])


def _cat(cat):
    return (" AND d.category=%s", [cat]) if cat else ("", [])


def _hours(shift):
    """Hours (UTC) that belong to a shift code, so metric reports can be cut per shift."""
    if not shift:
        return None
    shifts, _, rot = duty.cfg()
    tz = int(rot["tz_offset"])
    return [(h - tz) % 24 for h in range(24) if duty.shift_of(shifts, h)["code"] == shift]


def _dur(a, b):
    return round((b - a).total_seconds() / 60, 1) if a and b else None


def outages(events, end):
    """Pair 'x -> down' with the next 'down -> x' per device. An open outage runs until `end`."""
    open_, out = {}, []
    for e in sorted(events, key=lambda e: e["ts"]):
        if e["detail"].endswith("-> down"):
            open_.setdefault(e["device_id"], e)
        elif e["detail"].startswith("down ->") and e["device_id"] in open_:
            s = open_.pop(e["device_id"])
            out.append((s, e["ts"]))
    out += [(s, None) for s in open_.values()]
    return [(s, t, _dur(s["ts"], t or end)) for s, t in out]


def rep_summary(f):
    w, a = _site(f["site"]); c, ca = _cat(f["category"])
    rows = db.q(f"SELECT category, count(*) n, count(*) FILTER (WHERE status='down') down FROM devices d WHERE enabled {w}{c} GROUP BY 1 ORDER BY 1", a + ca)
    out = [["Devices total", sum(r["n"] for r in rows)], ["Devices down now", sum(r["down"] for r in rows)]] + [[f"Devices {r['category']}", r["n"]] for r in rows]
    cols, av = rep_availability(f)
    ok = [r[6] for r in av if r[6] is not None]
    out.append(["Average availability %", round(sum(ok) / len(ok), 3) if ok else None])
    out.append(["Devices below 99% availability", sum(1 for x in ok if x < 99)])
    al = db.q(f"SELECT a.severity, count(*) n FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.opened_at >= %s AND a.opened_at < %s {w}{c} GROUP BY 1", [f["from"], f["to"], *a, *ca])
    out += [[f"Alerts opened ({r['severity']})", r["n"]] for r in al]
    out.append(["Outages", len(rep_outages(f)[1])])
    return ["Metric", "Value"], out


def rep_inventory(f):
    w, a = _site(f["site"]); c, ca = _cat(f["category"])
    rows = db.q(f"SELECT name,ip,category,role,site,vendor,model,vlan,mac,status,enabled,last_seen,web_url,notes FROM devices d WHERE true {w}{c} ORDER BY site,category,name", a + ca)
    cols = ["name", "ip", "category", "role", "site", "vendor", "model", "vlan", "mac", "status", "enabled", "last_seen", "web_url", "notes"]
    return cols, [[r[k] for k in cols] for r in rows]


def rep_availability(f):
    w, a = _site(f["site"]); c, ca = _cat(f["category"])
    hrs = _hours(f["shift"])
    h = " AND floor(extract(hour from m.ts))::int = ANY(%s)" if hrs else ""
    hp = " AND floor(extract(hour from p.ts))::int = ANY(%s)" if hrs else ""
    rows = db.q(f"""SELECT d.name,d.ip,d.site,d.category,d.role,count(*) polls, avg(m.value)*100 av,
                    (SELECT avg(value) FROM metrics p WHERE p.device_id=d.id AND p.key='ping_ms' AND p.ts >= %s AND p.ts < %s{hp}) ping
                    FROM devices d JOIN metrics m ON m.device_id=d.id AND m.key='up' AND m.ts >= %s AND m.ts < %s{h}{rollup.seen()}
                    WHERE d.enabled {w}{c} GROUP BY d.id ORDER BY av, d.name""",
                [f["from"], f["to"], *([hrs] if hrs else []), f["from"], f["to"], *([hrs] if hrs else []), *a, *ca])
    return ["device", "ip", "site", "category", "role", "polls", "availability_%", "avg_ping_ms"], [[r["name"], r["ip"], r["site"], r["category"], r["role"], r["polls"], round(r["av"], 3), round(r["ping"], 1) if r["ping"] is not None else None] for r in rows]


def rep_outages(f):
    w, a = _site(f["site"]); c, ca = _cat(f["category"])
    ev = db.q(f"SELECT e.ts,e.device_id,e.detail,d.name,d.ip,d.site,d.category FROM device_events e JOIN devices d ON d.id=e.device_id WHERE e.kind='status' AND e.ts >= %s::timestamptz - interval '30 days' AND e.ts < %s {w}{c}", [f["from"], f["to"], *a, *ca])
    rows = [[s["name"], s["ip"], s["site"], s["category"], s["ts"], t, mins] for s, t, mins in outages(ev, f["to"]) if s["ts"] >= f["from"]]
    return ["device", "ip", "site", "category", "down_since", "recovered_at", "minutes"], sorted(rows, key=lambda r: r[4])


def rep_alerts(f):
    w, a = _site(f["site"]); c, ca = _cat(f["category"])
    rows = db.q(f"""SELECT a.code,a.opened_at,a.resolved_at,a.severity,a.state,a.title,d.name,d.site,d.category,a.duty_team,a.duty_shift,a.ack_by,a.ticket_ref
                    FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.opened_at >= %s AND a.opened_at < %s {w}{c} ORDER BY a.opened_at""", [f["from"], f["to"], *a, *ca])
    if f["shift"]:
        sname = next((s["name"] for s in duty.cfg()[0] if s["code"] == f["shift"]), None)
        rows = [r for r in rows if r["duty_shift"] == sname]
    return ["code", "opened_at", "resolved_at", "minutes", "severity", "state", "alert", "device", "site", "category", "team", "shift", "acknowledged_by", "ticket"], \
        [[r["code"], r["opened_at"], r["resolved_at"], _dur(r["opened_at"], r["resolved_at"]), r["severity"], r["state"], r["title"], r["name"], r["site"], r["category"], r["duty_team"], r["duty_shift"], r["ack_by"], r["ticket_ref"]] for r in rows]


def rep_ipam(f):
    from . import ipam
    rows = ipam.subnets(f.get("user") or {})
    return ["network", "name", "vlan", "site", "purpose", "gateway", "used", "total", "used_%"], \
        [[r["cidr"], r["name"], r["vlan_id"], r["site"], r["purpose"], r["gateway"], r["used"], r["total"], round(r["used"] / r["total"] * 100, 1)] for r in rows if not f["site"] or r["site"] == f["site"]]


def rep_ip_register(f):
    rows = db.q("""SELECT ip, name, 'device' kind, category, site, mac, status FROM (SELECT ip,name,category,site,mac,status FROM devices) x
                   UNION ALL SELECT host(ip), hostname, 'ip record', '', '', mac, status FROM ips i WHERE NOT EXISTS (SELECT 1 FROM devices d WHERE d.ip=host(i.ip)) ORDER BY 1""")
    import ipaddress

    def _ipk(r):
        try:
            return (0, int(ipaddress.ip_address(r["ip"])))
        except ValueError:
            return (1, r["ip"])
    return ["ip", "name", "source", "category", "site", "mac", "status"], [[r["ip"], r["name"], r["kind"], r["category"], r["site"], r["mac"], r["status"]] for r in sorted(rows, key=_ipk) if not f["site"] or r["site"] == f["site"]]


def rep_backups(f):
    w, a = _site(f["site"])
    rows = db.q(f"""SELECT d.name,d.ip,d.site,(SELECT max(taken_at) FROM config_snapshots s WHERE s.device_id=d.id) last, (SELECT count(*) FROM config_snapshots s WHERE s.device_id=d.id) n
                    FROM devices d WHERE d.enabled AND d.category='network' {w} ORDER BY last NULLS FIRST""", a)
    return ["device", "ip", "site", "last_backup", "snapshots"], [[r["name"], r["ip"], r["site"], r["last"], r["n"]] for r in rows]


def rep_people(f):
    if f["site"]:
        rows = db.q("SELECT name,unit,job,team_code,branch,phone,is_coordinator,is_shared,active FROM people WHERE site=%s ORDER BY unit,team_code,name", (f["site"],))
    else:
        rows = db.q("SELECT name,unit,job,team_code,branch,phone,is_coordinator,is_shared,active FROM people ORDER BY unit,team_code,name")
    return ["name", "unit", "job", "team", "branch", "phone", "coordinator", "shared_account", "active"], [list(r.values()) for r in rows]


def rep_roster(f):
    shifts, teams, rot = duty.cfg()
    d0, d1 = f["from"].date(), (f["to"] - dt.timedelta(days=1)).date()
    rows = []
    for i in range((d1 - d0).days + 1):
        day = d0 + dt.timedelta(days=i)
        rows.append([str(day)] + [next((s["name"] for s in shifts if s["code"] == duty.code_of(t, day, rot)), "Off") for t in teams])
    return ["date"] + [t["label"] for t in teams], rows


def rep_audit(f):
    rows = db.q("SELECT ts,username,action,target,detail,ip FROM audit WHERE ts >= %s AND ts < %s ORDER BY ts DESC LIMIT 20000", [f["from"], f["to"]])
    return ["time", "user", "action", "target", "detail", "ip"], [list(r.values()) for r in rows]


def rep_insights(f):
    w, a = _site(f["site"])
    rows = db.q(f"SELECT i.severity,i.kind,i.title,d.name,d.site,i.first_seen,i.last_seen FROM insights i LEFT JOIN devices d ON d.id=i.device_id WHERE i.active {w} ORDER BY i.severity, i.last_seen DESC", a)
    return ["severity", "kind", "title", "device", "site", "first_seen", "last_seen"], [list(r.values()) for r in rows]



def rep_cmdb(f):
    w, a = _site(f["site"]); c, ca = _cat(f["category"])
    cols = ["name", "ip", "category", "role", "site", "owner", "location", "serial", "asset_tag", "supplier", "purchase_date", "warranty_end", "lifecycle", "criticality", "environment", "status"]
    rows = db.q(f"SELECT {','.join(cols)} FROM devices d WHERE true {w}{c} ORDER BY site, name", a + ca)
    return cols, [[r[k] for k in cols] for r in rows]


def rep_warranty(f):
    w, a = _site(f["site"]); c, ca = _cat(f["category"])
    rows = db.q(f"SELECT name,ip,site,category,vendor,model,serial,supplier,warranty_end,(warranty_end - current_date) days,lifecycle FROM devices d WHERE warranty_end IS NOT NULL {w}{c} ORDER BY warranty_end", a + ca)
    return ["name", "ip", "site", "category", "vendor", "model", "serial", "supplier", "warranty_end", "days_left", "lifecycle"], [list(r.values()) for r in rows]


def rep_siem(f):
    w, a = _site(f["site"])
    rows = db.q(f"""SELECT coalesce(d.name,'(not registered)') device, e.src_ip, sum(e.n)::bigint total, coalesce(sum(e.n) FILTER (WHERE e.severity<=3), 0)::bigint serious, coalesce(sum(e.n) FILTER (WHERE e.severity=4), 0)::bigint warnings, max(e.last_ts) last_event
                    FROM log_roll e LEFT JOIN devices d ON d.id=e.device_id WHERE e.step={logroll.STEP} AND e.bucket >= %s AND e.bucket < %s {w} GROUP BY 1,2 ORDER BY serious DESC, total DESC""", [f["from"], f["to"], *a])
    return ["device", "source_ip", "events", "critical_or_worse", "warnings", "last_event"], [list(r.values()) for r in rows]


def rep_apps(f):
    w, a = _site(f["site"])
    rows = db.q(f"""SELECT c.name,c.kind,c.target,d.name device,count(r.*) checks, round(100.0*count(*) FILTER (WHERE r.ok)/nullif(count(r.*),0),3) av, round(avg(r.ms) FILTER (WHERE r.ok)::numeric,0) ms, c.last_detail
                    FROM app_checks c JOIN devices d ON d.id=c.device_id LEFT JOIN app_results r ON r.check_id=c.id AND r.ts >= %s AND r.ts < %s WHERE true {w} GROUP BY c.id,d.name ORDER BY av NULLS LAST, c.name""", [f["from"], f["to"], *a])
    return ["application", "type", "target", "device", "checks", "availability_%", "avg_ms", "last_result"], [list(r.values()) for r in rows]


def rep_servers(f):
    w, a = _site(f["site"])
    rows = db.q(f"""SELECT d.name,d.ip,d.site,s.os,s.ts,s.cpu,s.mem,s.swap,s.load1,(SELECT max((x->>'used_pct')::float) FROM jsonb_array_elements(s.disks) x) disk
                    FROM server_state s JOIN devices d ON d.id=s.device_id WHERE true {w} ORDER BY d.name""", a)
    return ["server", "ip", "site", "os", "last_report", "cpu_%", "memory_%", "swap_%", "load1", "fullest_disk_%"], [list(r.values()) for r in rows]


def rep_flow(f):
    if f["site"]:
        rows = db.q("""SELECT x.src, d.name, x.bytes, x.pkts FROM (
                           SELECT fl.src, sum(fl.bytes) bytes, sum(fl.pkts) pkts FROM flows fl
                           JOIN devices e ON e.id=fl.device_id AND e.site=%s
                           WHERE fl.ts >= %s AND fl.ts < %s GROUP BY 1 ORDER BY 2 DESC LIMIT 200
                       ) x LEFT JOIN devices d ON d.ip=x.src ORDER BY x.bytes DESC""", [f["site"], f["from"], f["to"]])
    else:
        rows = db.q("""SELECT x.src, d.name, x.bytes, x.pkts FROM (SELECT src, sum(bytes) bytes, sum(pkts) pkts FROM flows WHERE ts >= %s AND ts < %s GROUP BY 1 ORDER BY 3 DESC LIMIT 200) x
                       LEFT JOIN devices d ON d.ip=x.src ORDER BY x.bytes DESC""", [f["from"], f["to"]])
    return ["source_ip", "device", "bytes", "packets"], [list(r.values()) for r in rows]


def rep_interfaces(f):
    w, a = _site(f["site"])
    rows = db.q(f"""SELECT d.name device, d.site, i.name port, i.purpose, i.speed_bps, i.bw_bps,
        avg(m.value) FILTER (WHERE m.key='if:'||i.name||':in') in_avg, percentile_cont(0.95) WITHIN GROUP (ORDER BY m.value) FILTER (WHERE m.key='if:'||i.name||':in') in_p95, max(m.value) FILTER (WHERE m.key='if:'||i.name||':in') in_max,
        avg(m.value) FILTER (WHERE m.key='if:'||i.name||':out') out_avg, percentile_cont(0.95) WITHIN GROUP (ORDER BY m.value) FILTER (WHERE m.key='if:'||i.name||':out') out_p95, max(m.value) FILTER (WHERE m.key='if:'||i.name||':out') out_max,
        max(m.value) FILTER (WHERE m.key='if:'||i.name||':util') util_max
        FROM interfaces i JOIN devices d ON d.id=i.device_id LEFT JOIN metrics m ON m.device_id=i.device_id AND m.ts >= %s AND m.ts < %s AND m.key = ANY(ARRAY['if:'||i.name||':in','if:'||i.name||':out','if:'||i.name||':util'])
        WHERE i.flagged {w} GROUP BY d.name, d.site, i.name, i.purpose, i.speed_bps, i.bw_bps, i.if_index ORDER BY d.site, d.name, i.if_index""", [f["from"], f["to"], *a])
    r0 = lambda v: None if v is None else round(v / 1e6, 2)
    return ["device", "site", "port", "purpose", "committed_mbps", "in_avg_mbps", "in_p95_mbps", "in_max_mbps", "out_avg_mbps", "out_p95_mbps", "out_max_mbps", "util_max_%"], \
        [[r["device"], r["site"], r["port"], r["purpose"], (r["bw_bps"] or r["speed_bps"] or 0) // 1_000_000, r0(r["in_avg"]), r0(r["in_p95"]), r0(r["in_max"]), r0(r["out_avg"]), r0(r["out_p95"]), r0(r["out_max"]), (round(max(r["in_max"] or 0, r["out_max"] or 0) / (r["bw_bps"] or r["speed_bps"]) * 100, 1) if (r["bw_bps"] or r["speed_bps"]) and (r["in_max"] or r["out_max"]) else None)] for r in rows]


def rep_clients(f):
    if f["site"]:
        rows = db.q("""SELECT site, count(DISTINCT mac) clients, count(DISTINCT device_id) sources, max(last_seen) last FROM clients WHERE last_seen > now() - interval '15 minutes' AND site=%s GROUP BY site ORDER BY site""", (f["site"],))
    else:
        rows = db.q("""SELECT site, count(DISTINCT mac) clients, count(DISTINCT device_id) sources, max(last_seen) last FROM clients WHERE last_seen > now() - interval '15 minutes' GROUP BY site ORDER BY site""")
    return ["site", "clients_online", "source_devices", "last_seen"], [[r["site"], r["clients"], r["sources"], r["last"]] for r in rows]


REPORTS = {  # key: (title, runner, needs period, admin only)
    "summary": ("Summary for the period", rep_summary, True, False), "availability": ("Availability per device", rep_availability, True, False),
    "outages": ("Outage log (downtime)", rep_outages, True, False), "alerts": ("Alerts with team, shift and ticket", rep_alerts, True, False),
    "inventory": ("Device inventory", rep_inventory, False, False), "ip_register": ("IP address register", rep_ip_register, False, False), "ipam": ("IPAM utilization per subnet", rep_ipam, False, False),
    "backups": ("Configuration backup status", rep_backups, False, False), "insights": ("Active insights", rep_insights, False, False),
    "people": ("Personnel list", rep_people, False, False), "roster": ("Team and shift roster", rep_roster, True, False), "audit": ("Audit log (all changes)", rep_audit, True, True),
    "clients": ("Clients online per site", rep_clients, False, False), "interfaces": ("Bandwidth per flagged interface", rep_interfaces, True, False), "cmdb": ("CMDB: configuration items", rep_cmdb, False, False), "warranty": ("Warranty and lifecycle", rep_warranty, False, False), "siem": ("Security events per source", rep_siem, True, False),
    "apps": ("Application availability", rep_apps, True, False), "servers": ("Server health (latest)", rep_servers, False, False), "flow": ("Top talkers (NetFlow)", rep_flow, True, False),
    "security_daily": ("Security summary per day", logdaily.rep_daily, True, False), "security_monthly": ("Security summary per month and site", logdaily.rep_monthly, True, False),
    "security_top": ("Top threats, sources and applications", logdaily.rep_top, True, False),
}


@router.get("/reports")
def catalog(u=Depends(need("viewer"))):
    return [{"key": k, "title": v[0], "period": v[2]} for k, v in REPORTS.items() if not v[3] or u["role"] == "admin"]


@router.get("/reports/sla-board")
def sla_board(days: int = 30, site: str = "", target: float = 99.9, u=Depends(need("viewer"))):
    """Executive SLA & Uptime board: per-site and per-device availability vs SLA target."""
    days = max(1, min(days, 90))
    if u.get("scope") == "own":
        site = u.get("site") or "-none-"
    return cache.swr(("sla", days, site, target), 60, lambda: _sla_board(days, site, target), max_stale=900)


def _sla_board(days: int, site: str, target: float) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    w, a = _site(site)
    # full days come from the daily lines, only today is read from the measurements
    first, t0 = rollup.today() - dt.timedelta(days=days), rollup.span(rollup.today())[0]
    rows = db.q(f"""SELECT d.id, d.name, d.ip, d.site, d.role, d.status, sum(x.polls)::bigint polls, sum(x.up)*100.0/sum(x.polls) av
                    FROM devices d JOIN (SELECT device_id, polls, up::float8 up FROM avail_daily WHERE day >= %s AND day < %s
                        UNION ALL SELECT device_id, count(*), sum(value) FROM metrics m WHERE m.key='up' AND m.ts >= %s{rollup.seen()} GROUP BY 1) x ON x.device_id=d.id
                    WHERE d.enabled AND x.polls > 0 {w} GROUP BY d.id ORDER BY av ASC, d.name""", [first, rollup.today(), t0, *a])
    by_site: dict[str, list] = {}
    for r in rows:
        by_site.setdefault(r["site"] or "-", []).append(r["av"])
    sites = sorted(
        [{"site": s, "devices": len(vs), "avg_sla": round(sum(vs) / len(vs), 3), "below": sum(1 for x in vs if x < target)} for s, vs in by_site.items()],
        key=lambda x: x["avg_sla"],
    )
    vals = [r["av"] for r in rows]
    overall = round(sum(vals) / len(vals), 3) if vals else None
    return {
        "days": days, "target": target, "overall_sla": overall, "blind_minutes": round(rollup.blind_minutes(rollup.span(first)[0], now)),
        "total_devices": len(rows), "meeting_sla": sum(1 for x in vals if x >= target),
        "below_sla": sum(1 for x in vals if x < target),
        "sites": sites,
        "devices": [{"id": r["id"], "name": r["name"], "ip": r["ip"], "site": r["site"], "role": r["role"], "status": r["status"], "polls": r["polls"], "sla": round(r["av"], 3)} for r in rows[:100]],
    }


@router.get("/reports/{key}")
def run(key: str, request: Request, date_from: str = "", date_to: str = "", site: str = "", category: str = "", shift: str = "", format: str = "json", u=Depends(need("viewer"))):
    if key not in REPORTS or (REPORTS[key][3] and u["role"] != "admin"):
        raise HTTPException(404, "Unknown report")
    try:
        now = dt.datetime.now(dt.timezone.utc)

        def _parse_utc(s: str) -> dt.datetime:
            d = dt.datetime.fromisoformat(s)
            return d.astimezone(dt.timezone.utc) if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)

        to = _parse_utc(date_to) + dt.timedelta(days=1) if date_to else now
        frm = _parse_utc(date_from) if date_from else to - dt.timedelta(days=7)
    except ValueError:
        raise HTTPException(400, "Dates use the form 2026-11-01")
    limit = 1100 if key.startswith("security_") else 400  # daily summaries reach back years
    if frm >= to or (to - frm).days > limit:
        raise HTTPException(400, f"The period must be 1 to {limit} days")
    if u.get("scope") == "own":
        site = u.get("site") or "-none-"
    cols, rows = REPORTS[key][1]({"from": frm, "to": to, "site": site, "category": category, "shift": shift, "user": u})
    audit(request, "report.run", key, f"{frm.date()}..{to.date()} site={site or '-'} category={category or '-'} shift={shift or '-'} rows={len(rows)} format={format}")
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        w.writerows([["" if v is None else netutil.csv_safe(v) for v in r] for r in rows])
        return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="node-{key}-{frm.date()}_{to.date()}.csv"'})
    return {"title": REPORTS[key][0], "from": str(frm.date()), "to": str((to - dt.timedelta(days=1)).date()), "columns": cols, "rows": rows[:2000], "total": len(rows)}


def scheduled_sla():
    """Dispatch a weekly (Monday) or monthly (1st) executive SLA summary via configured notification channels."""
    from . import notify, settings
    sched = str(settings.get("sla_report_schedule") or "off").lower()
    if sched not in ("weekly", "monthly"):
        return
    now = dt.datetime.now(dt.timezone.utc)
    if sched == "weekly":
        if now.weekday() != 0:
            return
        stamp, days = now.strftime("%Y-W%W"), 7
    else:
        if now.day != 1:
            return
        stamp, days = now.strftime("%Y-%m"), 30
    if settings.get("sla_last_sent") == stamp:
        return
    _, rows = rep_summary({"from": now - dt.timedelta(days=days), "to": now, "site": "", "category": "", "shift": ""})
    kv = {r[0]: r[1] for r in rows}
    avail = kv.get("Average availability %")
    title = (f"Executive SLA Summary ({sched}, {days}d): "
             f"Avg Availability {avail if avail is not None else '-'}%, "
             f"Devices {kv.get('Devices total', 0)} (down {kv.get('Devices down now', 0)}), "
             f"Outages {kv.get('Outages', 0)}, "
             f"Critical alerts {kv.get('Alerts opened (critical)', 0)}")
    notify.dispatch({"id": 0, "severity": "info", "title": title, "kind": "sla_report", "analysis": {}}, "All sites", "sla_report")
    settings.put("sla_last_sent", stamp)
