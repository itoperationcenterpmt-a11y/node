"""The monthly report for management: how available the sites were, what went wrong, how full the links are, and the state of protection and backups. Figures only; the page that prints it is monthly.js."""
import calendar, datetime as dt, re
from fastapi import APIRouter, Depends, HTTPException, Request
from . import cache, db, ifaces, logdaily, reports, rollup, settings, trendmicro
from .security import audit, need

router = APIRouter()


def bounds(month: str) -> tuple[dt.date, dt.date]:
    if not re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", month or ""):
        raise HTTPException(400, "Month uses the form 2026-11")
    y, m = map(int, month.split("-"))
    return dt.date(y, m, 1), dt.date(y, m, calendar.monthrange(y, m)[1])


def pct(up, polls):
    return round(up / polls * 100, 3) if polls else None


def available(a: dt.date, b: dt.date, site: str) -> dict:
    w, p = (" AND d.site=%s", [site]) if site else ("", [])
    rows = db.q(f"""SELECT v.day, d.site, d.role='interchange' isp, sum(v.polls) polls, sum(v.up) up, count(DISTINCT d.id) n, sum(v.ping_ms*v.up)/nullif(sum(v.up) FILTER (WHERE v.ping_ms IS NOT NULL),0) ms
                    FROM avail_daily v JOIN devices d ON d.id=v.device_id WHERE d.enabled AND v.day BETWEEN %s AND %s{w} GROUP BY 1,2,3""", [a, b] + p)
    def tot(l):
        return pct(sum(r["up"] for r in l), sum(r["polls"] for r in l))
    days, sites = {}, {}
    for r in rows:
        days.setdefault(r["day"], []).append(r)
        sites.setdefault(r["site"] or "-", []).append(r)
    return {"overall": tot(rows), "links": tot([r for r in rows if r["isp"]]), "devices": tot([r for r in rows if not r["isp"]]), "measured": len(days),
            "days": [{"day": str(d), "v": tot(l)} for d, l in sorted(days.items())],
            "sites": sorted(({"site": s, "v": tot(l), "links": tot([r for r in l if r["isp"]]), "devices": max(sum(r["n"] for r in l if r["day"] == d) for d in {r["day"] for r in l}),
                              "ms": round(sum(r["ms"] or 0 for r in l) / max(1, sum(r["ms"] is not None for r in l)), 1)} for s, l in sites.items()), key=lambda x: (x["v"] if x["v"] is not None else 101, x["site"]))}


def interruptions(a: dt.date, b: dt.date, site: str) -> list[dict]:
    return cuts(rollup.span(a)[0], rollup.span(b)[1], site)


def cuts(t0: dt.datetime, t1: dt.datetime, site: str = "") -> list[dict]:
    """Every time a device did not answer for at least two minutes. Devices of one site that went down together count as one interruption."""
    t1 = min(t1, dt.datetime.now(dt.timezone.utc))
    ev = db.q(f"SELECT e.ts,e.device_id,e.detail,d.name,d.site,d.role FROM device_events e JOIN devices d ON d.id=e.device_id WHERE d.enabled AND e.kind='status' AND e.ts >= %s::timestamptz - interval '7 days' AND e.ts < %s", [t0, t1])
    l = sorted(({"site": s["site"], "name": s["name"], "from": max(s["ts"], t0), "to": t, "end": t or t1} for s, t, _ in reports.outages(ev, t1) if (t or t1) > t0), key=lambda x: x["from"])
    many = max(4, db.q1("SELECT count(DISTINCT site) n FROM devices WHERE enabled AND site<>''")["n"] * .3)
    # so many sites within the same two minutes: NODE was cut off, the sites were not down. l is sorted, so a sliding window counts the sites around each one
    near, lo, hi, two = {}, 0, 0, dt.timedelta(seconds=120)
    for x in l:
        while hi < len(l) and l[hi]["from"] - x["from"] <= two:
            near[l[hi]["site"]] = near.get(l[hi]["site"], 0) + 1
            hi += 1
        while x["from"] - l[lo]["from"] > two:
            near[l[lo]["site"]] -= 1
            if not near[l[lo]["site"]]:
                del near[l[lo]["site"]]
            lo += 1
        x["blind"] = len(near) >= many
    out = []
    for x in l:
        if x["blind"] or (site and x["site"] != site):
            continue
        if (x["end"] - x["from"]).total_seconds() < 120:
            continue
        g = next((g for g in reversed(out) if g["site"] == x["site"] and x["site"] and x["from"] <= g["end"] and (x["from"] - g["from"]).total_seconds() <= 600), None)
        if g:
            g["end"], g["open"] = max(g["end"], x["end"]), g["open"] or x["to"] is None
            g["names"].append(x["name"])
        else:
            out.append({"site": x["site"], "from": x["from"], "end": x["end"], "open": x["to"] is None, "names": [x["name"]]})
    for g in out:
        g["minutes"], g["names"] = round((g["end"] - g["from"]).total_seconds() / 60, 1), sorted(set(g["names"]))
    return out


def build(month: str, site: str) -> dict:
    a, b = bounds(month)
    prev_b = a - dt.timedelta(days=1)
    prev_a = prev_b.replace(day=1)
    if a > rollup.today():
        raise HTTPException(400, "This month has not started yet")
    t0, t1 = rollup.span(a)[0], rollup.span(b)[1]
    w, p = (" AND d.site=%s", [site]) if site else ("", [])
    av, before, cut = available(a, b, site), available(prev_a, prev_b, site), interruptions(a, b, site)
    old = interruptions(prev_a, prev_b, site) if before["measured"] else []
    al = db.q(f"SELECT a.kind, a.severity, count(*) n FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.opened_at >= %s AND a.opened_at < %s AND a.suppressed_by IS NULL{w} GROUP BY 1,2", [t0, t1] + p)
    links = db.q(f"""SELECT d.name device, d.site, l.port, max(nullif(i.purpose,'')) purpose, max(coalesce(nullif(i.bw_bps,0),i.speed_bps)) cap, percentile_cont(.5) WITHIN GROUP (ORDER BY l.util_p95) util, max(l.util_max) peak,
                     percentile_cont(.5) WITHIN GROUP (ORDER BY greatest(l.in_p95,l.out_p95)) bps FROM link_daily l JOIN devices d ON d.id=l.device_id LEFT JOIN interfaces i ON i.device_id=l.device_id AND i.name=l.port
                     WHERE l.day BETWEEN %s AND %s AND l.util_p95 IS NOT NULL{w} GROUP BY 1,2,3 ORDER BY util DESC, bps DESC LIMIT 10""", [a, b] + p)
    grow = db.q(f"SELECT x.title, d.site FROM insights x JOIN devices d ON d.id=x.device_id WHERE x.active AND x.kind='capacity'{w} ORDER BY x.severity DESC, x.title LIMIT 5", p)
    sec = {r["kind"]: r["n"] for r in db.q("SELECT kind, sum(total)::bigint n FROM log_daily WHERE day BETWEEN %s AND %s AND site=%s GROUP BY 1", (a, b, site or logdaily.ALL))}
    ep = trendmicro.summary(site)
    bk = db.q1(f"SELECT count(*) n, count(*) FILTER (WHERE (SELECT max(taken_at) FROM config_snapshots s WHERE s.device_id=d.id) > now() - (%s * interval '1 day')) ok FROM devices d WHERE d.enabled AND d.category='network' AND d.ssh_cred IS NOT NULL{w}",
               [float(settings.get("backup_stale_days"))] + p)
    chg = db.q1(f"SELECT count(*) n, count(*) FILTER (WHERE c.uplink) up FROM port_changes c JOIN devices d ON d.id=c.device_id WHERE c.at >= %s AND c.at < %s{w}", [t0, t1] + p)
    cfg = db.q1(f"SELECT count(*) n FROM device_events e JOIN devices d ON d.id=e.device_id WHERE e.kind='config_changed' AND e.ts >= %s AND e.ts < %s{w}", [t0, t1] + p)["n"]
    test = None if site else db.q1("SELECT at,ok,rows FROM restore_tests WHERE at < %s ORDER BY at DESC LIMIT 1", (t1,))
    mins = [c["minutes"] for c in cut]
    return {"month": month, "site": site, "target": float(settings.get("sla_target")), "days_in_month": b.day, "closed": b < rollup.today(), "availability": av, "blind_minutes": round(rollup.blind_minutes(t0, t1)),
            "before": {k: before[k] for k in ("overall", "links", "devices", "measured")} | {"interruptions": len(old) if before["measured"] else None},
            "interruptions": {"n": len(cut), "minutes": round(sum(mins)), "typical": round(sorted(mins)[len(mins) // 2], 1) if mins else None, "longest": [{**c, "names": c["names"][:6], "count": len(c["names"])} for c in sorted(cut, key=lambda c: -c["minutes"])[:10]]},
            "alerts": {"total": sum(r["n"] for r in al), "critical": sum(r["n"] for r in al if r["severity"] == "critical"), "kinds": sorted(({"kind": k, "n": sum(r["n"] for r in al if r["kind"] == k)} for k in {r["kind"] for r in al}), key=lambda x: -x["n"])[:8]},
            "links": links, "growing": grow, "security": {"events": sec.get("firewall"), "logs": sec.get("logs")},
            "endpoints": {"agents": ep["agents"], "states": ep["states"], "open_alerts": ep["open_alerts"], "no_agent": (ep.get("found") or {}).get("computer")} if ep["agents"] else None,
            "backups": {"devices": bk["n"], "ok": bk["ok"], "restore_test": test}, "changes": {"config": cfg, "ports": chg["n"], "uplinks": chg["up"]}}


@router.get("/reports/monthly")
def monthly(request: Request, month: str = "", site: str = "", u=Depends(need("viewer"))):
    if not month:
        month = rollup.today().strftime("%Y-%m")
    s = ifaces.own(u) or site
    def compute():
        with db.slow(60):
            return build(month, s)
    bounds(month)  # a wrong month is refused before anything is kept under its name
    out = cache.swr(("monthly", month, s or ""), 120, compute, max_stale=3600)
    audit(request, "report.run", "monthly", f"{month} site={s or '-'}")
    return out


@router.get("/reports/months")
def months(u=Depends(need("viewer"))):
    return [r["m"] for r in db.q("SELECT DISTINCT to_char(day,'YYYY-MM') m FROM avail_daily ORDER BY 1 DESC LIMIT 36")]
