"""Dashboards are lists of widgets that anyone with the operator role can rearrange. The widget types and their drawing live in the browser (p13.js);
the server keeps the layout and answers the one question no other endpoint answers: who is on duty and who to escalate to."""
import json
import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import db, duty, security
from .security import audit, need

router = APIRouter()
R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))


def _w(*rows):
    return [{"id": i + 1, "type": t, "w": w, "h": h, "cfg": {}} for i, (t, w, h) in enumerate(rows)]


DEFAULTS = [
    ("Site overview", "site", _w(
        ("ops_kpi", 12, 0),
        ("host_avail", 6, 2), ("problems_sev", 6, 2),
        ("problems", 6, 4), ("clients_online", 3, 4), ("devices_online", 3, 4),
        ("security_pulse", 4, 0), ("apps_servers", 4, 0), ("config_backup", 4, 0),
        ("port_faceplate", 12, 0),
        ("site_bandwidth", 12, 0),
        ("top_if", 6, 0), ("top_cpu", 6, 0),
        ("top_err", 6, 0), ("by_type", 6, 0),
        ("escalation", 12, 0),
        ("insights", 6, 0), ("events", 6, 0),
    )),
    ("All sites", "all", _w(
        ("ops_kpi", 12, 0),
        ("host_avail", 6, 2), ("problems_sev", 6, 2),
        ("security_pulse", 4, 0), ("apps_servers", 4, 0), ("config_backup", 4, 0),
        ("clients_online", 3, 5), ("total_bw", 9, 5),
        ("sites_table", 12, 0), ("site_map", 12, 6),
        ("problems", 6, 4), ("top_if", 6, 0),
        ("clients_sites", 6, 0), ("top_cpu", 6, 0),
        ("escalation", 12, 0),
        ("events", 6, 0), ("insights", 6, 0),
    )),
]

SUMMARY_COVERS = ("ops_kpi", "host_avail", "problems_sev", "problems")


def seed():
    if not db.q1("SELECT 1 FROM dashboards LIMIT 1"):
        for n, m, w in DEFAULTS:
            db.ex("INSERT INTO dashboards(name,mode,widgets) VALUES (%s,%s,%s)", (n, m, db.J(w)))
    if not db.q1("SELECT 1 FROM settings WHERE key='dash_v22'"):  # the two built-in dashboards get the new widgets unless a person already edited them
        for n, m, w in DEFAULTS:
            db.ex("UPDATE dashboards SET widgets=%s, mode=%s WHERE name=%s AND updated_by=''", (db.J(w), m, n))
        db.ex("INSERT INTO settings(key,value) VALUES ('dash_v22','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='dash_v23'"):  # the site map is added to every all-sites dashboard, edited or not; nothing else changes
        for d in db.q("SELECT id,widgets FROM dashboards WHERE mode='all'"):
            if not any(w.get("type") == "site_map" for w in d["widgets"]):
                db.ex("UPDATE dashboards SET widgets=%s WHERE id=%s", (db.J(d["widgets"] + [{"id": len(d["widgets"]) + 1, "type": "site_map", "w": 12, "h": 6, "cfg": {}}]), d["id"]))
        db.ex("INSERT INTO settings(key,value) VALUES ('dash_v23','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='dash_v25'"):  # upgrade default operational dashboards with rich NOC widgets
        for n, m, w in DEFAULTS:
            db.ex("UPDATE dashboards SET widgets=%s, mode=%s WHERE name=%s AND updated_by=''", (db.J(w), m, n))
        db.ex("INSERT INTO settings(key,value) VALUES ('dash_v25','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='dash_v26'"):  # add interactive switch/router port faceplate widget to Site overview
        for n, m, w in DEFAULTS:
            if n == "Site overview":
                db.ex("UPDATE dashboards SET widgets=%s, mode=%s WHERE name=%s AND updated_by=''", (db.J(w), m, n))
        db.ex("INSERT INTO settings(key,value) VALUES ('dash_v26','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='dash_no_onduty_v1'"):  # remove On duty widget from all dashboards
        for d in db.q("SELECT id, widgets FROM dashboards"):
            ws = [w for w in (d["widgets"] or []) if w.get("type") != "on_duty"]
            if len(ws) != len(d["widgets"] or []):
                db.ex("UPDATE dashboards SET widgets=%s WHERE id=%s", (db.J(ws), d["id"]))
        db.ex("INSERT INTO settings(key,value) VALUES ('dash_no_onduty_v1','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='dash_v27'"):
        # The dashboard now opens with a summary (devices, alerts, branches, duty). The widgets that repeat it leave the two built-in dashboards.
        # The layouts from before are kept in the setting dash_before_v27; every widget can still be added again with Edit dashboard.
        old = db.q("SELECT id,name,widgets FROM dashboards WHERE name = ANY(%s)", ([n for n, _, _ in DEFAULTS],))
        db.ex("INSERT INTO settings(key,value) VALUES ('dash_before_v27',%s) ON CONFLICT (key) DO NOTHING", (db.J(old),))
        for x in old:
            db.ex("UPDATE dashboards SET widgets=%s WHERE id=%s", (db.J([w for w in x["widgets"] if w.get("type") not in SUMMARY_COVERS]), x["id"]))
        db.ex("INSERT INTO settings(key,value) VALUES ('dash_v27','true')")


class DashIn(BaseModel):
    name: str
    mode: str = "any"
    widgets: list[dict]


def check(b: DashIn):
    if not b.name.strip() or b.mode not in ("site", "all", "any") or len(b.widgets) > 60:
        raise HTTPException(400, "A name is required, mode is site, all or any, and a dashboard holds at most 60 widgets")
    out = []
    for i, w in enumerate(b.widgets):
        if not isinstance(w.get("type"), str) or len(w["type"]) > 30 or len(json.dumps(w.get("cfg", {}))) > 2000:
            raise HTTPException(400, "A widget needs a type and a small configuration")
        try:
            ww, wh = int(w.get("w", 6)), int(w.get("h", 3))
        except (TypeError, ValueError):
            raise HTTPException(400, "Widget width and height must be integers")
        out.append({"id": i + 1, "type": w["type"], "w": max(1, min(12, ww)), "h": max(0, min(12, wh)), "cfg": w.get("cfg", {})})
    return out


@router.get("/dashboards")
def lst(u=R):
    return db.q("SELECT id,name,mode,widgets,updated_by,updated_at FROM dashboards ORDER BY id")


@router.post("/dashboards")
def add(b: DashIn, request: Request, u=O):
    security.require_all_scope(u)
    w = check(b)
    try:
        r = db.q1("INSERT INTO dashboards(name,mode,widgets,updated_by) VALUES (%s,%s,%s,%s) RETURNING id", (b.name.strip(), b.mode, db.J(w), u["username"]))
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "A dashboard with this name already exists")
    audit(request, "dashboard.add", b.name, f"{len(w)} widget(s)")
    return r


@router.put("/dashboards/{did}")
def edit(did: int, b: DashIn, request: Request, u=O):
    security.require_all_scope(u)
    w = check(b)
    old = db.q1("SELECT name FROM dashboards WHERE id=%s", (did,))
    if not old:
        raise HTTPException(404, "Unknown dashboard")
    try:
        db.ex("UPDATE dashboards SET name=%s,mode=%s,widgets=%s,updated_by=%s,updated_at=now() WHERE id=%s", (b.name.strip(), b.mode, db.J(w), u["username"], did))
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "A dashboard with this name already exists")
    audit(request, "dashboard.edit", old["name"], f"{len(w)} widget(s): " + ", ".join(x["type"] for x in w))
    return {"ok": True}


@router.delete("/dashboards/{did}")
def delete(did: int, request: Request, u=O):
    security.require_all_scope(u)
    if db.q1("SELECT count(*) n FROM dashboards")["n"] < 2:
        raise HTTPException(400, "Keep at least one dashboard")
    r = db.q1("DELETE FROM dashboards WHERE id=%s RETURNING name", (did,))
    if not r:
        raise HTTPException(404, "Unknown dashboard")
    audit(request, "dashboard.delete", r["name"])
    return {"ok": True}


@router.get("/overview/duty")
def duty_view(site: str = "", u=R):
    """Head office (and the all-sites view) show the ITOC shift team on duty; any other site shows the EOS people stationed there."""
    own = security.site_of(u)
    if own:
        site = own
    cur = duty.current()
    ho = (not site) or db.q1("SELECT 1 FROM sites WHERE name=%s AND region='HO'", (site,))
    lead = "unit='ITOC' AND team_code='' AND job ~* 'lead|supervisor|manager|head' AND active"
    if ho:
        members = db.q("SELECT name,job,phone,is_coordinator FROM people WHERE unit='ITOC' AND team_code=%s AND active ORDER BY is_coordinator DESC, name", (cur["team"]["code"] if cur["team"] else "-",))
    else:
        members = db.q("SELECT name,job,phone,false is_coordinator FROM people WHERE unit='EOS' AND site=%s AND active ORDER BY name", (site,))
    return {"kind": "shift" if ho else "eos", "site": site, "team": cur["team"]["label"] if cur["team"] else None, "shift": cur["shift"]["name"], "members": members,
            "itoc": db.q(f"SELECT name,job,phone FROM people WHERE {lead} ORDER BY job ~* 'supervisor' DESC, name"),
            "itcare": db.q("SELECT name,job,phone FROM people WHERE unit='IT Care' AND active ORDER BY job ~* 'lead' DESC, name")}
