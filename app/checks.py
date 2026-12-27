"""Daily checks: what the shift looks at before it can say that everything is fine. Half of the list NODE works out by itself,
the other half (rounds, room, UPS) is ticked by a person. Every tick is kept with who, when and the figures of that moment."""
import datetime as dt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from . import backup, db, duty, maint, settings, trendmicro
from .security import audit, need, require_all_scope, site_of

router = APIRouter()
R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))
MANUAL = [("Server room", "Temperature, UPS and power show no alarm"), ("CCTV recording", "Every site records and yesterday can be played back"),
          ("Monitoring wall", "Displays on, dashboards refresh"), ("Open tickets", "Every open ticket has an owner and a next step"), ("Handover read", "Notes of the previous shift are read and followed up")]


def seed():
    if not db.q1("SELECT 1 FROM settings WHERE key='check_items_v1'"):
        for i, (t, h) in enumerate(MANUAL):
            db.ex("INSERT INTO check_items(title,hint,sort) VALUES (%s,%s,%s)", (t, h, i))
        db.ex("INSERT INTO settings(key,value) VALUES ('check_items_v1','true')")


def _item(key, title, bad, total, problem, fine, link, names=(), severe=False):
    """One automatic check. No registered object means there is nothing to check, which is not the same as healthy."""
    return {"key": key, "title": title, "state": "none" if not total else "bad" if bad and severe else "warn" if bad else "ok", "bad": bad, "total": total,
            "text": (problem if bad else fine), "link": link, "names": list(names)[:8]}


def automatic(site: str = "") -> list[dict]:
    w, a = (" AND d.site=%s", (site,)) if site else ("", ())
    devs = [d for d in db.q(f"SELECT d.id,d.name,d.site,d.role,d.status FROM devices d WHERE d.enabled{w} ORDER BY d.name", a) if not maint.covers(d["id"])]
    isp = [d for d in devs if d["role"] == "interchange"]
    net = [d for d in devs if d["role"] != "interchange"]
    down = lambda l: [d["name"] for d in l if d["status"] == "down"]
    out = [_item("links", "Internet links", len(down(isp)), len(isp), "down", "all up", "geomap", down(isp), True),
           _item("devices", "Devices reachable", len(down(net)), len(net), "down", "all reachable", "devices", down(net), True)]
    al = db.q(f"SELECT a.title,a.state FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.state<>'resolved' AND a.suppressed_by IS NULL AND a.severity='critical'{w} ORDER BY a.opened_at", a)
    new = [x["title"] for x in al if x["state"] != "ack"]
    out.append({**_item("alerts", "Critical alerts taken", len(new), 1, "without an owner", "none waiting", "alerts", new, True), "total": len(al)})
    days = int(settings.get("backup_stale_days") or 7)
    bk = db.q(f"SELECT d.name, (SELECT max(taken_at) FROM config_snapshots s WHERE s.device_id=d.id) > now() - %s * interval '1 day' fresh FROM devices d WHERE d.enabled AND d.category='network' AND d.ssh_cred IS NOT NULL{w} ORDER BY 1", (days, *a))
    out.append({**_item("configs", "Configuration backups", sum(not x["fresh"] for x in bk), len(bk), "older than the limit", "up to date", "configure", [x["name"] for x in bk if not x["fresh"]]), "days": days})
    ap = db.q(f"SELECT c.name,c.last_ok,c.tls_days FROM app_checks c JOIN devices d ON d.id=c.device_id WHERE c.enabled{w}", a)
    out.append(_item("apps", "Applications answering", sum(x["last_ok"] is False for x in ap), len(ap), "failing", "all answering", "apps", [x["name"] for x in ap if x["last_ok"] is False], True))
    tls = [x for x in ap if x["tls_days"] is not None]
    out.append(_item("tls", "Certificates", sum(x["tls_days"] < 30 for x in tls), len(tls), "expire within 30 days", "valid for 30 days or more", "apps", [f"{x['name']} ({x['tls_days']} d)" for x in tls if x["tls_days"] < 30]))
    sv = db.q(f"""SELECT d.name, s.ts < now() - interval '10 minutes' silent, (SELECT max((x->>'used_pct')::float) FROM jsonb_array_elements(s.disks) x) disk FROM server_state s JOIN devices d ON d.id=s.device_id WHERE d.enabled{w} ORDER BY 1""", a)
    bad = [f"{x['name']} ({x['disk']:.0f}%)" if (x["disk"] or 0) > 85 else x["name"] for x in sv if x["silent"] or (x["disk"] or 0) > 85]
    out.append(_item("servers", "Servers and disks", len(bad), len(sv), "silent or disk above 85%", "reporting, disks below 85%", "servers", bad))
    ep = trendmicro.summary(site)
    gap = [f"{ep['states'].get(k, 0)} {n}" for k, n in (("off", "not reporting"), ("none", "without agent"), ("old", "out of date")) if ep["states"].get(k)] + ([f"{ep['open_alerts']} open alerts"] if ep["open_alerts"] else [])
    out.append(_item("epp", "Endpoint protection", len(gap), ep["agents"], "points to look at", "all protected, no open alerts", "epp", gap, bool(ep["alerts"].get("critical"))) | {"total": min(ep["agents"], 1)})
    if not site:  # these belong to NODE as a whole
        ig = db.q("SELECT name,last_ok FROM integrations WHERE enabled ORDER BY 1")
        out.append(_item("integrations", "Integrations", sum(x["last_ok"] is False for x in ig), len(ig), "not syncing", "all syncing", "admin?tab=integration", [x["name"] for x in ig if x["last_ok"] is False]))
        ev = db.q1("SELECT extract(epoch FROM now()-ts) s FROM events ORDER BY ts DESC LIMIT 1")
        out.append(_item("logs", "Log intake", int(not ev or ev["s"] > 900), int(bool(ev)), "Nothing received for 15 minutes", "logs are coming in", "siem"))
        f = max((p.stat().st_mtime for p in backup.DIR().glob("node-*.zip")), default=0) if backup.DIR().exists() else 0
        late = dt.datetime.now().timestamp() - f > float(settings.get("db_backup_interval_hours")) * 3600 * 1.5
        out.append(_item("node", "NODE database backup", int(late), 1, "No recent backup", "recent backup present", "admin?tab=backup"))
        rt = db.q1("SELECT ok, at FROM restore_tests ORDER BY at DESC LIMIT 1")
        out.append(_item("restore", "Backup restore test", int(bool(rt) and not rt["ok"]), int(bool(rt)), "The last test failed", "last test passed", "admin?tab=backup", [], True))
    return out


def _now():
    c = duty.current()
    return c["date"], c["shift"]["code"], c


def _who(u):
    return u.get("full_name") or u["username"]


@router.get("/checks")
def view(date: dt.date | None = None, shift: str = "", u=R):
    today, code, c = _now()
    day, sh = date or today, shift or code
    site = site_of(u)
    if site:  # signed checks cover every site, so an account that is limited to one sees only its own measurements
        day, sh = today, code
    live = day == today and sh == code
    done = {} if site else {r["item"]: r for r in db.q("SELECT item,title,status,note,by_user,at,figures FROM check_results WHERE day=%s AND shift=%s ORDER BY at", (day, sh))}
    if live:
        auto = [{**x, "result": done.get(x["key"])} for x in automatic(site)]
        manual = [{"key": f"m{r['id']}", "title": r["title"], "hint": r["hint"], "result": done.get(f"m{r['id']}")} for r in db.q("SELECT * FROM check_items WHERE active ORDER BY sort,id")]
    else:  # an earlier shift is shown as it was signed off
        auto = [{"key": k, "title": r["title"], "state": (r["figures"] or {}).get("state", "ok"), "bad": (r["figures"] or {}).get("bad", 0), "total": (r["figures"] or {}).get("total", 0), "text": (r["figures"] or {}).get("text", ""), "names": (r["figures"] or {}).get("names", []), "result": r} for k, r in done.items() if not k.startswith("m")]
        manual = [{"key": k, "title": r["title"], "hint": "", "result": r} for k, r in done.items() if k.startswith("m")]
    names = {s["code"]: s["name"] for s in duty.cfg()[0]}
    hist = [] if site else db.q("SELECT day,shift,count(*) done,count(*) FILTER (WHERE status='issue') issues,array_agg(DISTINCT by_user) people,max(at) at FROM check_results WHERE day > current_date - 31 GROUP BY 1,2 ORDER BY max(at) DESC LIMIT 60")
    return {"date": str(day), "shift": sh, "shift_name": names.get(sh, sh), "team": c["team"]["label"] if live and c["team"] else "", "live": live,
            "editable": live and not site and u["role"] != "viewer", "auto": auto, "manual": manual, "history": [{**h, "day": str(h["day"]), "shift_name": names.get(h["shift"], h["shift"])} for h in hist]}


class Tick(BaseModel):
    status: str = Field(pattern="^(ok|issue|clear)$")
    note: str = Field("", max_length=500)


def _save(key, title, status, note, figures, u):
    day, sh, _ = _now()
    db.ex("""INSERT INTO check_results(day,shift,item,title,status,note,by_user,figures) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
             ON CONFLICT (day,shift,item) DO UPDATE SET status=EXCLUDED.status, note=EXCLUDED.note, by_user=EXCLUDED.by_user, figures=EXCLUDED.figures, title=EXCLUDED.title, at=now()""",
          (day, sh, key, title, status, note, _who(u), db.J(figures)))


@router.post("/checks/healthy")
def sign_healthy(request: Request, u=O):
    """Sign every automatic check that is green, in one go. Anything that needs attention still has to be looked at."""
    require_all_scope(u)
    l = [x for x in automatic() if x["state"] == "ok"]
    for x in l:
        _save(x["key"], x["title"], "ok", "", x, u)
    audit(request, "checks.healthy", "", f"{len(l)} items")
    return {"signed": len(l)}


@router.post("/checks/{key}")
def tick(key: str, b: Tick, request: Request, u=O):
    require_all_scope(u)
    if key.startswith("m") and key[1:].isdigit():
        r = db.q1("SELECT title FROM check_items WHERE id=%s AND active", (int(key[1:]),))
        title, fig = (r["title"], {}) if r else ("", {})
    else:
        fig = next((x for x in automatic() if x["key"] == key), None)
        title = fig["title"] if fig else ""
    if not title:
        raise HTTPException(404, "Unknown check")
    if b.status == "issue" and not b.note.strip():
        raise HTTPException(400, "Describe the issue, so the next shift knows what is going on")
    if b.status == "clear":
        day, sh, _ = _now()
        db.ex("DELETE FROM check_results WHERE day=%s AND shift=%s AND item=%s", (day, sh, key))
    else:
        _save(key, title, b.status, b.note.strip(), fig, u)
    audit(request, "checks." + b.status, title, b.note[:200])
    return {"ok": True}


class Item(BaseModel):
    id: int | None = None
    title: str = Field(min_length=1, max_length=120)
    hint: str = Field("", max_length=300)


@router.put("/checks/items")
def items(l: list[Item], request: Request, u=A):
    """The whole list of manual checks, in order. One that is left out is retired; what was signed before stays readable."""
    if len(l) > 60:
        raise HTTPException(400, "At most 60 checks")
    with db.tx() as c:
        c.execute("UPDATE check_items SET active=false")
        for i, x in enumerate(l):
            if x.id and c.execute("UPDATE check_items SET title=%s,hint=%s,sort=%s,active=true WHERE id=%s", (x.title.strip(), x.hint.strip(), i, x.id)).rowcount:
                continue
            c.execute("INSERT INTO check_items(title,hint,sort) VALUES (%s,%s,%s)", (x.title.strip(), x.hint.strip(), i))
    audit(request, "checks.items", "", f"{len(l)} items")
    return {"ok": True}
