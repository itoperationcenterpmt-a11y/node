"""Data feed for ITOC Dashboard. One read-only call that returns what the Dashboard's Devices, Network, Insight and Personnel
pages can show, so the Dashboard does not need to know NODE's tables. Bump `schema` when a field changes meaning."""
import datetime as dt
from fastapi import APIRouter, Depends
from . import db, duty, insight, ipam, settings
from .security import need

router = APIRouter()


def _avail(rows):
    n = sum(r["n"] for r in rows)
    return round(sum(r["a"] * r["n"] for r in rows) / n * 100, 3) if n else None


@router.get("/dashboard/feed")
def feed(site: str = "", u=Depends(need("viewer"))):
    if u.get("scope") == "own":
        site = u.get("site") or "-none-"
    w, a = ("WHERE d.site=%s", (site,)) if site else ("WHERE true", ())
    devs = db.q(f"SELECT d.id,d.name,d.ip,d.site,d.category,d.role,d.vlan,d.status,d.enabled,d.last_seen FROM devices d {w}", a)
    ids = [d["id"] for d in devs]
    up = db.q("""SELECT d.site, d.category, floor(extract(hour from m.ts))::int hr, avg(m.value) a, count(*) n FROM metrics m JOIN devices d ON d.id=m.device_id
                 WHERE m.key='up' AND m.ts > now()-interval '24 hours' AND m.device_id = ANY(%s) GROUP BY 1,2,3""", (ids,))
    shifts, _, rot = duty.cfg()
    tz = int(rot["tz_offset"])
    by_shift: dict = {}
    for r in up:
        s = duty.shift_of(shifts, (r["hr"] + tz) % 24)
        by_shift.setdefault(s["code"], {"code": s["code"], "name": s["name"], "rows": []})["rows"].append(r)
    cat: dict = {}
    sit: dict = {}
    for d in devs:
        if not d["enabled"]:
            continue
        for tbl, k in ((cat, d["category"]), (sit, d["site"])):
            x = tbl.setdefault(k, {"total": 0, "up": 0, "down": 0, "warn": 0})
            x["total"] += 1
            x[d["status"] if d["status"] in ("up", "down", "warn") else "up"] += d["status"] in ("up", "down", "warn")
    for tbl, col in ((cat, "category"), (sit, "site")):
        for k, x in tbl.items():
            x["availability_24h"] = _avail([r for r in up if r[col] == k])
    opened = db.q("""SELECT duty_team team, duty_shift shift, severity, count(*) n FROM alerts a LEFT JOIN devices d ON d.id=a.device_id
                     WHERE a.opened_at > now()-interval '24 hours' AND (%s='' OR d.site=%s) GROUP BY 1,2,3""", (site, site))
    open_ = db.q("""SELECT a.id,a.severity,a.title,a.state,a.opened_at,a.duty_team,a.duty_shift,d.name device,d.site,d.category FROM alerts a LEFT JOIN devices d ON d.id=a.device_id
                    WHERE a.state<>'resolved' AND a.suppressed_by IS NULL AND (%s='' OR d.site=%s) ORDER BY a.opened_at DESC LIMIT 50""", (site, site))
    nets = []
    for s in ipam.subnets(u):
        if not site or s["site"] in ("", site):
            nets.append({k: s[k] for k in ("cidr", "name", "vlan_id", "site", "purpose", "used", "total")} | {"used_pct": round(s["used"] / s["total"] * 100, 1)})
    c = duty.current()
    team = {r["team_code"]: r["n"] for r in db.q("SELECT team_code, count(*) n FROM people WHERE active AND team_code<>''" + (" AND site=%s" if site else "") + " GROUP BY 1", (site,) if site else None)}
    stale = int(settings.get("backup_stale_days"))
    sw, sa = (" AND d.site=%s", (site,)) if site else ("", ())
    return {
        "schema": 1, "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "site": site or None,
        "totals": {"devices": sum(1 for d in devs if d["enabled"]), "up": sum(x["up"] for x in cat.values()), "down": sum(x["down"] for x in cat.values()), "warn": sum(x["warn"] for x in cat.values()), "availability_24h": _avail(up)},
        "by_category": [{"category": k, **v} for k, v in sorted(cat.items())],
        "by_site": [{"site": k, **v} for k, v in sorted(sit.items())],
        "by_shift": [{"code": v["code"], "name": v["name"], "availability_24h": _avail(v["rows"])} for v in by_shift.values()],
        "down_devices": [{k: d[k] for k in ("id", "name", "ip", "site", "category", "role", "last_seen")} for d in devs if d["enabled"] and d["status"] == "down"],
        "alerts": {"opened_24h": opened, "open": open_},
        "insights": [{k: i[k] for k in ("kind", "severity", "title", "device")} for i in db.q(f"SELECT i.kind,i.severity,i.title,d.name device FROM insights i LEFT JOIN devices d ON d.id=i.device_id WHERE i.active{sw} ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END LIMIT 10", sa or None)],
        "ipam": {"subnets": nets, "unregistered_hosts": 0 if site else db.q1("SELECT count(*) n FROM ips WHERE status='discovered' AND device_id IS NULL AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.ip=host(ips.ip))")["n"]},
        "config": {"devices_without_recent_backup": db.q1(f"SELECT count(*) n FROM devices d WHERE d.enabled AND d.category='network' AND d.ssh_cred IS NOT NULL{sw} AND NOT EXISTS (SELECT 1 FROM config_snapshots s WHERE s.device_id=d.id AND s.taken_at > now() - (%s * interval '1 day'))", (*sa, stale))["n"],
                   "devices_without_login": db.q1(f"SELECT count(*) n FROM devices d WHERE d.enabled AND d.category='network' AND d.ssh_cred IS NULL{sw}", sa or None)["n"]},
        "duty": {"date": str(c["date"]), "shift": c["shift"]["name"], "team": c["team"]["label"] if c["team"] else None},
        "cmdb": db.q1(f"""SELECT count(*) total, count(*) FILTER (WHERE owner='') no_owner, count(*) FILTER (WHERE warranty_end < current_date AND lifecycle<>'retired') warranty_expired,
                         (SELECT count(*) FROM services) services FROM devices d WHERE true{sw}""", sa or None),
        "security": {"events_24h": db.q1(f"SELECT count(*) n FROM events e LEFT JOIN devices d ON d.id=e.device_id WHERE e.ts > now() - interval '24 hours'{sw}", sa or None)["n"],
                     "serious_24h": db.q1(f"SELECT count(*) n FROM events e LEFT JOIN devices d ON d.id=e.device_id WHERE e.ts > now() - interval '24 hours' AND e.severity<=3{sw}", sa or None)["n"],
                     "open_alerts": db.q1(f"SELECT count(*) n FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.kind='siem' AND a.state<>'resolved'{sw}", sa or None)["n"]},
        "applications": db.q1(f"SELECT count(*) total, count(*) FILTER (WHERE c.enabled AND c.last_ok IS FALSE) failing FROM app_checks c JOIN devices d ON d.id=c.device_id WHERE true{sw}", sa or None),
        "servers": db.q1(f"SELECT count(*) reporting, count(*) FILTER (WHERE s.ts < now() - interval '5 minutes') silent FROM server_state s JOIN devices d ON d.id=s.device_id WHERE true{sw}", sa or None),
        "people": {"total": db.q1("SELECT count(*) n FROM people WHERE active" + (" AND site=%s" if site else ""), (site,) if site else None)["n"], "by_team": team},
    }
