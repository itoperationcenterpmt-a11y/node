"""Daily security summary: what stays when the raw logs are purged.

One row per local day, kind and site ('*' = all sites together). kind 'firewall' comes from soc_events, kind 'logs' from events; Panorama logs are in both,
so the two must not be added up. Days are recomputed while late logs may still arrive, and a day is never replaced by a smaller count:
low-severity firewall rows are purged after a week, and recounting such a day would lose them."""
import datetime as dt, logging, threading
from collections import defaultdict
from fastapi import APIRouter, Depends, HTTPException
from . import db, duty, settings, soc
from .security import need, site_of

log = logging.getLogger("node")
router = APIRouter()
SCHEMA, ALL, TOP, RECENT = 1, "*", 20, 3
SEV_NAMES = ("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug")
_lock = threading.Lock()


def tz_hours() -> float:
    return float(duty.cfg()[2]["tz_offset"])


def today(tz=None) -> dt.date:
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=tz_hours() if tz is None else tz)).date()


def bounds(day: dt.date, tz: float):
    a = dt.datetime.combine(day, dt.time(), dt.timezone.utc) - dt.timedelta(hours=tz)
    return a, a + dt.timedelta(days=1)


def keep_days() -> dict:
    """Days for which the raw rows of a kind are still complete."""
    n = max(1, int(settings.get("siem_retention_days") or 30))
    pan = int(settings.get("siem_panorama_days") or 0)
    return {"firewall": min(n, soc.LOW_DAYS), "logs": min(n, pan) if pan > 0 else n}


def _tops(rows, dims):
    """Rows of a GROUPING SETS query -> {site: {dimension: [{name, n, blocked}]}}."""
    out = defaultdict(lambda: defaultdict(list))
    for r in sorted(rows, key=lambda r: (-r["n"], str(r["name"]))):
        out[r["site"]][dims[r["dim"]]].append({"name": r["name"], "n": r["n"], "blocked": r["blocked"]})
    return out


def _top_sql(cols, where):
    """Top values of each column, per site and for all sites, in one scan."""
    sets = ", ".join(f"(site, {c}), ({c})" for c in cols)
    dim = "CASE " + " ".join(f"WHEN GROUPING({c})=0 THEN {i}" for i, c in enumerate(cols)) + " END"
    name = "CASE " + " ".join(f"WHEN GROUPING({c})=0 THEN {c}" for c in cols) + " END"
    return f"""WITH g AS (SELECT CASE WHEN GROUPING(site)=1 THEN '*' ELSE site END site, {dim} dim, {name} AS name, count(*) n, count(*) FILTER (WHERE denied) blocked
                 FROM (SELECT coalesce(m.site,'') site, {', '.join('e.' + c for c in cols)}, lower(e.action) = ANY(%(deny)s) denied
                       FROM soc_events e LEFT JOIN _obs_site m ON m.observer=e.observer WHERE e.ts >= %(a)s AND e.ts < %(b)s AND e.source <> 'sample' AND {where}) x
                 GROUP BY GROUPING SETS ({sets}))
               SELECT site, dim, name, n, blocked FROM (SELECT g.*, row_number() OVER (PARTITION BY site, dim ORDER BY n DESC, name) rn FROM g WHERE name <> '') r WHERE rn <= {TOP}"""


def _firewall(c, a, b) -> dict:
    p = {"a": a, "b": b, "deny": list(soc.DENY_ACTIONS)}
    seen = [r["observer"] for r in c.execute("SELECT DISTINCT observer FROM soc_events WHERE ts >= %(a)s AND ts < %(b)s AND source <> 'sample'", p)]
    if not seen:
        return {}
    c.execute("CREATE TEMP TABLE IF NOT EXISTS _obs_site (observer text PRIMARY KEY, site text NOT NULL) ON COMMIT DROP")
    c.execute("TRUNCATE _obs_site")
    for o, s in soc.observer_sites([o for o in seen if o]).items():
        c.execute("INSERT INTO _obs_site VALUES (%s,%s)", (o, s))
    rows = c.execute("""SELECT CASE WHEN GROUPING(m.site)=1 THEN '*' ELSE coalesce(m.site,'') END site, count(*) total,
        count(*) FILTER (WHERE severity='critical') critical, count(*) FILTER (WHERE severity='high') high, count(*) FILTER (WHERE severity='medium') medium,
        count(*) FILTER (WHERE severity NOT IN ('critical','high','medium')) low,
        count(*) FILTER (WHERE lower(action) = ANY(%(deny)s)) blocked,
        count(*) FILTER (WHERE severity IN ('critical','high') AND log_type NOT IN ('system','config') AND action IN ('allow','allowed','alert')) let_through,
        count(*) FILTER (WHERE action='auth-failed' OR (log_type='globalprotect' AND action LIKE '%%fail%%')) failed_signins,
        count(DISTINCT e.observer) FILTER (WHERE e.observer <> '') firewalls
        FROM soc_events e LEFT JOIN _obs_site m ON m.observer=e.observer WHERE e.ts >= %(a)s AND e.ts < %(b)s AND e.source <> 'sample' GROUP BY GROUPING SETS ((m.site), ())""", p).fetchall()
    tops = _tops(c.execute(_top_sql(("src_ip", "src_country"), "e.severity IN ('critical','high','medium') AND e.log_type NOT IN ('system','config')"), p), ("source_ips", "countries"))
    for extra in (_tops(c.execute(_top_sql(("threat_name",), "e.log_type='threat'"), p), ("threats",)), _tops(c.execute(_top_sql(("app", "url_category"), "true"), p), ("applications", "url_categories"))):
        for s, d in extra.items():
            tops[s].update(d)
    return {r["site"]: (r["total"], {**{k: v for k, v in r.items() if k not in ("site", "total")}, "top": {k: tops[r["site"]].get(k, []) for k in ("threats", "source_ips", "countries", "applications", "url_categories")}}) for r in rows}


def _logs(c, a, b) -> dict:
    out = {}
    for r in c.execute("""SELECT coalesce(d.site,'') site, e.source, e.severity, e.app, coalesce(d.name, nullif(e.host,''), e.src_ip) host, count(*) n
                          FROM (SELECT device_id, source, severity, CASE WHEN source='panorama' THEN app ELSE '' END app, CASE WHEN device_id IS NULL THEN host ELSE '' END host,
                                       CASE WHEN device_id IS NULL AND host='' THEN src_ip ELSE '' END src_ip
                                FROM events WHERE ts >= %s AND ts < %s) e LEFT JOIN devices d ON d.id=e.device_id GROUP BY 1,2,3,4,5""", (a, b)):
        for s in (ALL, r["site"]):
            x = out.setdefault(s, {"severity": defaultdict(int), "source": defaultdict(int), "panorama": defaultdict(int), "hosts": defaultdict(int)})
            x["severity"][SEV_NAMES[min(7, max(0, r["severity"]))]] += r["n"]
            x["source"][r["source"]] += r["n"]
            x["hosts"][r["host"]] += r["n"]
            if r["app"]:
                x["panorama"][r["app"].removeprefix("panorama-")] += r["n"]
    return {s: (sum(x["source"].values()), {"severity": dict(x["severity"]), "source": dict(x["source"]), "panorama": dict(x["panorama"]),
                                            "top": {"hosts": [{"name": k, "n": n} for k, n in sorted(x["hosts"].items(), key=lambda i: (-i[1], i[0]))[:TOP]]}}) for s, x in out.items()}


KINDS = {"firewall": (_firewall, "soc_events", "AND source <> 'sample'"), "logs": (_logs, "events", "")}


def summarise(day: dt.date, kind: str, tz: float) -> bool:
    """Count one day again. Returns True when the stored summary changed."""
    a, b = bounds(day, tz)
    complete = a >= dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=keep_days()[kind])
    with db.tx() as c:
        c.execute("SET LOCAL statement_timeout = 0")  # a busy day holds more than a million rows
        rows = KINDS[kind][0](c, a, b)
        if not rows:
            return False
        old = c.execute("SELECT total, complete FROM log_daily WHERE day=%s AND kind=%s AND site=%s", (day, kind, ALL)).fetchone()
        if old and old["total"] > rows[ALL][0]:
            return False
        complete = complete or bool(old and old["complete"])
        c.execute("DELETE FROM log_daily WHERE day=%s AND kind=%s", (day, kind))
        for site, (total, data) in rows.items():
            c.execute("INSERT INTO log_daily(day,kind,site,total,data,complete) VALUES (%s,%s,%s,%s,%s,%s)", (day, kind, site, total, db.J(data), complete))
    return True


def run(recent: int = RECENT, backfill: bool = True):
    """Recount the last `recent` days and, with backfill, every older day that still has raw logs but no summary. Raises when a day could not be counted."""
    with _lock:
        tz = tz_hours()
        now, errors = today(tz), []
        last = max(1, int(settings.get("siem_retention_days") or 30)) + 1 if backfill else 0
        have = {(r["day"], r["kind"]) for r in db.q("SELECT DISTINCT day, kind FROM log_daily WHERE day >= %s", (now - dt.timedelta(days=last),))}
        for kind, (_, table, extra) in KINDS.items():
            for n in range(max(recent, last + 1)):
                day = now - dt.timedelta(days=n)
                if n >= recent and ((day, kind) in have or not db.q1(f"SELECT 1 FROM {table} WHERE ts >= %s AND ts < %s {extra} LIMIT 1", bounds(day, tz))):
                    continue
                try:
                    summarise(day, kind, tz)
                except Exception as e:
                    log.warning("daily log summary of %s (%s) failed: %s", day, kind, e)
                    errors.append(e)
        if errors:
            raise errors[0]


def purge():
    days = int(settings.get("log_summary_days") or 0)
    if days > 0:  # 0 = keep for ever
        db.ex("DELETE FROM log_daily WHERE day < %s", (today() - dt.timedelta(days=days),))


def rows(date_from: dt.date, date_to: dt.date, site: str = ALL, by_site: bool = False):
    w, a = ("site <> %s", [ALL]) if by_site else ("site = %s", [site])
    return db.q(f"SELECT day, kind, site, total, data, complete, updated_at FROM log_daily WHERE day BETWEEN %s AND %s AND {w} ORDER BY day, site, kind", [date_from, date_to, *a])


@router.get("/security/daily")
def daily(date_from: dt.date | None = None, date_to: dt.date | None = None, site: str = "", by_site: bool = False, top: bool = True, u=Depends(need("viewer"))):
    """Daily security summary for reports and other systems (ITOC Dashboard / TERA). Survives the purge of the raw logs."""
    tz = tz_hours()
    now = today(tz)
    to = date_to or now
    frm = date_from or to - dt.timedelta(days=29)
    limit = 100 if by_site else 1100
    if frm > to or (to - frm).days >= limit:
        raise HTTPException(400, f"The period must be 1 to {limit} days")
    own = site_of(u)
    if own or site:
        site, by_site = own or site, False
    out = {}
    for r in rows(frm, to, site or ALL, by_site):
        x = out.setdefault((r["day"], r["site"]), {"day": r["day"].isoformat(), "site": "" if r["site"] == ALL else r["site"] or "(unassigned)", "final": r["day"] < now, "firewall": None, "logs": None})
        d = dict(r["data"])
        if not top:
            d.pop("top", None)
        x[r["kind"]] = {"total": r["total"], "complete": r["complete"], "updated_at": r["updated_at"], **d}
    return {"schema": SCHEMA, "from": frm.isoformat(), "to": to.isoformat(), "tz_offset": tz, "site": site, "by_site": by_site, "days": list(out.values())}


# ---------- Reports ----------
COLS = ["Firewall events", "Critical", "High", "Medium", "Blocked", "Critical/high let through", "Failed sign-ins", "Firewalls", "Top threat", "Top source IP", "Event log lines", "Event log errors", "Complete"]


def _period(f):
    """The report runner passes [from, to) as UTC midnights of the chosen dates."""
    return f["from"].date(), (f["to"] - dt.timedelta(microseconds=1)).date()


def _add_top(acc, items):
    for i in items:
        acc[i["name"]] += i["n"]


def fold(rs, key):
    """Add up summary rows per key(row). Peaks (firewalls reporting) take the highest day, not the sum."""
    out = {}
    for r in rs:
        x = out.setdefault(key(r), {"n": defaultdict(int), "fw": 0, "threats": defaultdict(int), "ips": defaultdict(int), "complete": True, "kinds": set()})
        d, n = r["data"], x["n"]
        x["complete"] &= r["complete"]
        x["kinds"].add(r["kind"])
        if r["kind"] == "firewall":
            n["total"] += r["total"]
            for k in ("critical", "high", "medium", "blocked", "let_through", "failed_signins"):
                n[k] += d.get(k, 0)
            x["fw"] = max(x["fw"], d.get("firewalls", 0))
            _add_top(x["threats"], d["top"]["threats"])
            _add_top(x["ips"], d["top"]["source_ips"])
        else:
            n["lines"] += r["total"]
            n["errors"] += sum(d["severity"].get(k, 0) for k in SEV_NAMES[:4])
    return out


def _cells(x):
    n, best = x["n"], lambda d: max(d.items(), key=lambda i: i[1])[0] if d else ""
    fw = [n["total"], n["critical"], n["high"], n["medium"], n["blocked"], n["let_through"], n["failed_signins"], x["fw"], best(x["threats"]), best(x["ips"])] if "firewall" in x["kinds"] else [None] * 10
    return fw + ([n["lines"], n["errors"]] if "logs" in x["kinds"] else [None] * 2) + ["yes" if x["complete"] else "partly"]


def rep_daily(f):
    out = fold(rows(*_period(f), f["site"] or ALL), lambda r: r["day"])
    return ["Day", *COLS], [[str(k), *_cells(x)] for k, x in sorted(out.items(), reverse=True)]


def rep_monthly(f):
    rs = rows(*_period(f), f["site"], not f["site"])
    out = fold(rs, lambda r: (r["day"].strftime("%Y-%m"), r["site"] or "(unassigned)"))
    return ["Month", "Site", *COLS], [[*k, *_cells(x)] for k, x in sorted(out.items(), key=lambda i: (-int(i[0][0].replace("-", "")), i[0][1]))]


def rep_top(f):
    names = {"threats": "Threat", "source_ips": "Source IP", "countries": "Source country", "applications": "Application", "url_categories": "URL category"}
    acc = {k: defaultdict(lambda: [0, 0, 0]) for k in names}
    for r in rows(*_period(f), f["site"] or ALL):
        for k in names if r["kind"] == "firewall" else ():
            for i in r["data"]["top"][k]:
                x = acc[k][i["name"]]
                x[0] += i["n"]; x[1] += i["blocked"]; x[2] += 1
    return ["Type", "Name", "Events", "Blocked", f"Days in the daily top {TOP}"], [[names[k], n, *x] for k in names for n, x in sorted(acc[k].items(), key=lambda i: -i[1][0])[:50]]
