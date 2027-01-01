"""Personnel and custom roles, adopted from ITOC Dashboard (itoc-engine): person, person groups (shift / office / branch), role.
Everything is data in tables, so the groups, the people and the roles can all be edited from the UI."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import db
from .security import audit, need

router = APIRouter()
R, O, A = Depends(need("viewer")), Depends(need("operator")), Depends(need("admin"))
# Menu keys a role can open. Same keys as the tabs in the UI (static/core.js), "*" = all.
MENUS = ["overview", "devices", "topology", "discovery", "alerts", "insights", "checks", "people", "ipam", "ssh", "desktop", "remote", "configure", "reports", "import", "backup", "cmdb", "services", "apps", "servers", "traffic", "siem", "siemrules", "maintenance", "map", "sites", "ifaces", "reference", "utilities", "clients", "wifi", "soc", "socanalyst", "geomap", "sla", "sshlog", "handover", "epp"]
VIEW_ONLY = ["overview", "alerts", "insights", "maintenance", "devices", "servers", "apps", "map", "geomap", "topology", "ifaces", "traffic", "clients", "wifi", "soc", "socanalyst", "epp", "siem", "siemrules", "people", "handover", "checks", "sites", "ipam", "cmdb", "services", "reports", "sla"]
ROLES = [  # key, label, description, base, menus, scope. Adapted from the itoc-engine seed.
    ("admin", "Super Admin", "System administrator. Every menu, settings, roles and users.", "admin", ["*"], "all"),
    ("coordinator", "ITOC Coordinator", "Shift coordinator. Every menu except Admin; may change devices, IPAM and push configuration.", "operator", ["*"], "all"),
    ("operator", "ITOC Shift", "Operator per shift. Monitoring, alerts, remote access and tools.", "operator", ["overview", "devices", "topology", "discovery", "alerts", "insights", "checks", "people", "ipam", "ssh", "desktop", "remote", "reports"], "all"),
    ("viewonly", "View Only", "Sees all monitoring, security and inventory. No SSH, remote desktop, network tools, configuration or changes.", "viewer", VIEW_ONLY, "all"),
    ("viewer", "Management", "Read-only summaries: overview, devices, alerts, roster.", "viewer", ["overview", "devices", "topology", "alerts", "insights", "checks", "people", "ipam", "reports"], "all"),
    ("branch", "Branch (own site)", "Read-only, limited to the site on the account.", "viewer", ["overview", "devices", "alerts"], "own"),
]
GROUPS = [("itoc", "ITOC", "ITOC", "shift", [], "", "", ""), ("itcare", "IT Care", "IT Care", "office", [1, 2, 3, 4, 5], "Mon-Fri", "08.00", "17.00"), ("eos", "EOS", "EOS", "branch", [], "", "", "")]


def seed():
    told = db.q1("SELECT 1 FROM settings WHERE key='role_viewonly'")
    for i, (k, l, d, b, m, s) in enumerate(ROLES):
        if k == "viewonly" and told:  # offered once: deleted or changed by an admin, it stays that way
            continue
        db.ex("INSERT INTO roles(key,label,description,base,menus,scope,sort) VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", (k, l, d, b, m, s, i + 1))
    db.ex("INSERT INTO settings(key,value) VALUES ('role_viewonly','true') ON CONFLICT DO NOTHING")
    db.ex("UPDATE users SET role_key=role WHERE role_key IS NULL")
    if not db.q1("SELECT 1 FROM settings WHERE key='menus_v26'"):  # Duty Roster made room for Daily Checks
        db.ex("UPDATE roles SET menus = array_replace(menus,'duty','checks') WHERE 'duty' = ANY(menus)")
        db.ex("UPDATE roles SET menus = array_append(menus,'epp') WHERE menus && ARRAY['soc','socanalyst','siem'] AND NOT menus && ARRAY['epp','*']")
        db.ex("INSERT INTO settings(key,value) VALUES ('menus_v26','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='menus_v15'"):  # once: give the built-in roles the new menus, later edits stay
        db.ex("UPDATE roles SET menus = (SELECT array_agg(DISTINCT x) FROM unnest(menus || ARRAY['cmdb','services','apps','servers','traffic','siem','siemrules']) x) WHERE key IN ('operator','viewer','coordinator') AND NOT ('*' = ANY(menus))")
        db.ex("INSERT INTO settings(key,value) VALUES ('menus_v15','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='menus_v16'"):
        db.ex("UPDATE roles SET menus = (SELECT array_agg(DISTINCT x) FROM unnest(menus || ARRAY['maintenance','map']) x) WHERE key IN ('operator','viewer','coordinator') AND NOT ('*' = ANY(menus))")
        db.ex("INSERT INTO settings(key,value) VALUES ('menus_v16','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='menus_v17'"):
        db.ex("UPDATE roles SET menus = (SELECT array_agg(DISTINCT x) FROM unnest(menus || ARRAY['sites']) x) WHERE key IN ('operator','viewer','coordinator') AND NOT ('*' = ANY(menus))")
        db.ex("INSERT INTO settings(key,value) VALUES ('menus_v17','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='menus_v18'"):
        db.ex("UPDATE roles SET menus = (SELECT array_agg(DISTINCT x) FROM unnest(menus || ARRAY['ifaces']) x) WHERE key IN ('operator','viewer','coordinator') AND NOT ('*' = ANY(menus))")
        db.ex("INSERT INTO settings(key,value) VALUES ('menus_v18','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='menus_v19'"):
        db.ex("UPDATE roles SET menus = (SELECT array_agg(DISTINCT x) FROM unnest(menus || ARRAY['reference','utilities','clients']) x) WHERE key IN ('operator','viewer','coordinator') AND NOT ('*' = ANY(menus))")
        db.ex("INSERT INTO settings(key,value) VALUES ('menus_v19','true')")
    if not db.q1("SELECT 1 FROM settings WHERE key='menus_v23'"):
        db.ex("UPDATE roles SET menus = (SELECT array_agg(DISTINCT x) FROM unnest(menus || ARRAY['wifi']) x) WHERE key IN ('operator','viewer','coordinator') AND NOT ('*' = ANY(menus))")
        db.ex("INSERT INTO settings(key,value) VALUES ('menus_v23','true')")
    db.ex("UPDATE roles SET menus = menus || ARRAY['reports'] WHERE key IN ('operator','viewer') AND NOT ('*' = ANY(menus)) AND NOT ('reports' = ANY(menus))")
    if not db.q1("SELECT 1 FROM person_groups LIMIT 1"):
        for i, g in enumerate(GROUPS):
            db.ex("INSERT INTO person_groups(key,label,unit,kind,days,day_text,start_time,end_time,sort) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)", (*g, i + 1))


# ---------- roles ----------
class RoleIn(BaseModel):
    key: str
    label: str
    description: str = ""
    base: str = "viewer"
    menus: list[str] = ["*"]
    scope: str = "all"


@router.get("/admin/roles")
def roles(u=A):
    return db.q("SELECT r.*, (SELECT count(*) FROM users x WHERE x.role_key=r.key) users FROM roles r ORDER BY sort, key")


@router.get("/menus")
def menus(u=R):
    return MENUS


@router.post("/admin/roles")
def role_save(b: RoleIn, request: Request, u=A):
    import re
    if not re.fullmatch(r"[a-z0-9_]{2,30}", b.key):
        raise HTTPException(400, "Role key: 2 to 30 lowercase letters, digits or underscore")
    if b.base not in ("viewer", "operator", "admin") or b.scope not in ("all", "own"):
        raise HTTPException(400, "Invalid base level or scope")
    m = ["*"] if "*" in b.menus else [x for x in b.menus if x in MENUS]
    if not m:
        raise HTTPException(400, "Pick at least one menu")
    if b.key == "admin" and (b.base != "admin" or m != ["*"] or b.scope != "all"):
        raise HTTPException(400, "The admin role keeps full access, or nobody could manage the system")
    old = db.q1("SELECT label,description,base,menus,scope FROM roles WHERE key=%s", (b.key,))
    db.ex("""INSERT INTO roles(key,label,description,base,menus,scope,sort) VALUES (%s,%s,%s,%s,%s,%s,(SELECT coalesce(max(sort),0)+1 FROM roles))
             ON CONFLICT (key) DO UPDATE SET label=EXCLUDED.label, description=EXCLUDED.description, base=EXCLUDED.base, menus=EXCLUDED.menus, scope=EXCLUDED.scope""",
          (b.key, b.label, b.description, b.base, m, b.scope))
    db.ex("UPDATE users SET role=%s WHERE role_key=%s", (b.base, b.key))  # users follow the role's base level
    audit(request, "role.update" if old else "role.add", b.key, f"before={dict(old)} after={dict(label=b.label, base=b.base, menus=m, scope=b.scope)}" if old else f"{b.label} base={b.base} menus={m} scope={b.scope}")
    return {"ok": True}


@router.delete("/admin/roles/{key}")
def role_del(key: str, request: Request, u=A):
    if key == "admin":
        raise HTTPException(400, "The admin role cannot be deleted")
    n = db.q1("SELECT count(*) n FROM users WHERE role_key=%s", (key,))["n"]
    if n:
        raise HTTPException(400, f"{n} user(s) still use this role. Move them first.")
    db.ex("DELETE FROM roles WHERE key=%s", (key,))
    audit(request, "role.delete", key)
    return {"ok": True}


# ---------- people and groups ----------
class PersonIn(BaseModel):
    name: str
    unit: str = ""
    job: str = ""
    team_code: str = ""
    branch: str = ""
    phone: str = ""
    username: str = ""
    is_coordinator: bool = False
    is_shared: bool = False
    exclude_rank: bool = False
    active: bool = True
    note: str = ""
    site: str = ""  # the site (branch) this person is stationed at; EOS people show as on duty there
    sys_name: str = ""  # the technician's name in the ticketing tool when it differs


F = "name,unit,job,team_code,branch,phone,username,is_coordinator,is_shared,exclude_rank,active,note,sys_name,site"


@router.get("/people")
def people(u=R):
    own = (u.get("site") or "-none-") if u.get("scope") == "own" else ""  # a role limited to one site sees that site's people and the central teams (no site)
    return {"people": db.q(f"SELECT id,{F} FROM people {'WHERE site IN (%s, %s)' if own else ''} ORDER BY unit, team_code, is_coordinator DESC, name", (own, "") if own else None),
            "groups": db.q("SELECT * FROM person_groups ORDER BY sort, key")}


def _mine(u, site: str) -> bool:
    """A role limited to one site may only change people of that site."""
    return u.get("scope") != "own" or (bool(u.get("site")) and u.get("site") == site)


@router.post("/people")
def person_add(b: PersonIn, request: Request, u=O):
    if not _mine(u, b.site):
        raise HTTPException(403, "Your role may only add people of its own site")
    r = db.q1(f"INSERT INTO people({F}) VALUES ({','.join(['%s'] * len(F.split(',')))}) RETURNING id", tuple(getattr(b, k) for k in F.split(",")))
    audit(request, "person.add", b.name, f"{b.unit} {b.job} team={b.team_code or '-'} branch={b.branch or '-'}")
    return r


@router.put("/people/{pid}")
def person_edit(pid: int, b: PersonIn, request: Request, u=O):
    old = db.q1(f"SELECT {F} FROM people WHERE id=%s", (pid,))
    if not old or not _mine(u, old["site"]) or not _mine(u, b.site):
        raise HTTPException(404, "Person not found")
    new = b.model_dump()
    db.ex(f"UPDATE people SET {','.join(k + '=%s' for k in F.split(','))} WHERE id=%s", (*[new[k] for k in F.split(",")], pid))
    audit(request, "person.edit", old["name"], "; ".join(f"{k}: {old[k]!r} -> {new[k]!r}" for k in new if old[k] != new[k]) or "no field changed")
    return {"ok": True}


@router.delete("/people/{pid}")
def person_del(pid: int, request: Request, u=O):
    cur = db.q1("SELECT site FROM people WHERE id=%s", (pid,))
    if cur and not _mine(u, cur["site"]):
        raise HTTPException(404, "Person not found")
    p = db.q1("DELETE FROM people WHERE id=%s RETURNING name,unit", (pid,))
    audit(request, "person.delete", p["name"] if p else str(pid), p["unit"] if p else "")
    return {"ok": True}


class GroupsIn(BaseModel):
    groups: list[dict]


@router.put("/person-groups")
def groups_save(b: GroupsIn, request: Request, u=A):
    rows = []
    for i, g in enumerate(b.groups):
        try:
            if g["kind"] not in ("shift", "office", "branch") or not str(g["key"]).strip():
                raise ValueError
            rows.append((str(g["key"]).strip(), str(g["label"]).strip(), str(g["unit"]).strip(), g["kind"], [int(x) for x in g.get("days", [])], g.get("day_text", ""), g.get("start_time", ""), g.get("end_time", ""), i + 1))
        except (KeyError, ValueError, TypeError):
            raise HTTPException(400, "Each group needs key, label, unit and kind (shift, office or branch)")
    if len({r[0] for r in rows}) != len(rows):
        raise HTTPException(400, "Group keys must be unique")
    old = [r["key"] for r in db.q("SELECT key FROM person_groups")]
    with db.tx() as c:
        c.execute("DELETE FROM person_groups")
        for r in rows:
            c.execute("INSERT INTO person_groups(key,label,unit,kind,days,day_text,start_time,end_time,sort) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)", r)
    audit(request, "people.groups", "", f"before={old} after={[r[0] for r in rows]}")
    return {"ok": True}


def link_sites():
    """Once: give each EOS person the site that matches the branch text written in the personnel list (Tanjung = Tj, Parepare = Pare Pare, head office = the HO site)."""
    import re
    if db.q1("SELECT 1 FROM settings WHERE key='people_site_v21'"):
        return
    key = lambda x: re.sub(r"[^a-z0-9]", "", re.sub(r"\btanjung\b", "tj", x.lower().replace("branch ", "")).replace("parepare", "pare pare").replace("tj balai karimun", "tb karimun"))
    sites = {key(s["name"]): s["name"] for s in db.q("SELECT name FROM sites")}
    ho = db.q1("SELECT name FROM sites WHERE region='HO' ORDER BY id LIMIT 1")
    for p in db.q("SELECT id, branch FROM people WHERE site='' AND branch<>''"):
        k = key(p["branch"])
        site = sites.get(k) or (ho["name"] if ho and k in ("headoffice", "hospmt", "ho") else "")
        if site:
            db.ex("UPDATE people SET site=%s WHERE id=%s", (site, p["id"]))
    db.ex("INSERT INTO settings(key,value) VALUES ('people_site_v21','true')")
