"""Team and shift roster. Same model as ITOC Dashboard (itoc-engine): shifts by start hour, teams with a rotation offset,
one repeating pattern (O = off day). Defaults are the itoc-engine seed so both apps agree out of the box."""
import datetime as dt
from fastapi import APIRouter, Depends, HTTPException, Request
from . import db
from .security import audit, need

router = APIRouter()
SHIFTS = [(1, "P", "Pagi", 8), (2, "S", "Sore", 15), (3, "M", "Malam", 22)]
TEAMS = [("1", "Team 1", 0), ("2", "Team 2", 1), ("3", "Team 3", 2), ("4", "Team 4", 3)]
ROT = ("PPSSMMOO", "2026-10-01", 2, "O", 7)


def seed():
    if not db.q1("SELECT 1 FROM shifts LIMIT 1"):
        for no, code, name, h in SHIFTS:
            db.ex("INSERT INTO shifts VALUES (%s,%s,%s,%s)", (no, code, name, h))
    if not db.q1("SELECT 1 FROM teams LIMIT 1"):
        for i, (c, l, o) in enumerate(TEAMS):
            db.ex("INSERT INTO teams VALUES (%s,%s,%s,%s)", (c, l, o, i + 1))
    db.ex("INSERT INTO duty_cfg VALUES (1,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", ROT)


def cfg():
    return db.q("SELECT * FROM shifts ORDER BY start_hour"), db.q("SELECT * FROM teams ORDER BY sort"), db.q1("SELECT * FROM duty_cfg")


def shift_of(shifts, hour):
    cur = shifts[-1]  # before the first start hour we are still in the last (night) shift
    for s in shifts:
        if hour >= s["start_hour"]:
            cur = s
    return cur


def code_of(team, day, rot):
    p = rot["pattern"]
    return p[((day - rot["anchor"]).days + team["rotation_offset"] * rot["team_step"]) % len(p)] if p else rot["off_code"]


def current():
    """Shift, team on duty and duty date. The night shift after midnight belongs to the previous date."""
    shifts, teams, rot = cfg()
    n = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(hours=rot["tz_offset"])
    day = (n - dt.timedelta(hours=shifts[0]["start_hour"])).date()
    s = shift_of(shifts, n.hour)
    return {"shift": s, "team": next((t for t in teams if code_of(t, day, rot) == s["code"]), None), "date": day, "now": n}


def stamp():
    c = current()
    return (c["team"]["label"] if c["team"] else ""), c["shift"]["name"]


def _view():
    shifts, teams, rot = cfg()
    c = current()
    d0 = c["date"]
    sched = [{"date": str(d0 + dt.timedelta(days=i)), "codes": {t["code"]: code_of(t, d0 + dt.timedelta(days=i), rot) for t in teams}} for i in range(-1, 14)]
    return {"now": c["now"].isoformat(timespec="minutes"), "date": str(d0), "shift": c["shift"], "team": c["team"], "shifts": shifts, "teams": teams,
            "rotation": {**rot, "anchor": str(rot["anchor"])}, "schedule": sched,
            "members": db.q("SELECT name, job, is_coordinator, team_code FROM people WHERE active AND team_code <> '' ORDER BY is_coordinator DESC, name")}


@router.get("/duty")
def duty(u=Depends(need("viewer"))):
    return _view()


@router.put("/duty/config")
def duty_save(b: dict, request: Request, u=Depends(need("admin"))):
    old = _view()
    try:
        sh = [(int(s["no"]), str(s["code"]).strip()[:1].upper(), str(s["name"]).strip(), int(s["start_hour"])) for s in b["shifts"]]
        tm = [(str(t["code"]).strip(), str(t["label"]).strip(), int(t["rotation_offset"]), i + 1) for i, t in enumerate(b["teams"])]
        r = b["rotation"]
        rot = (str(r["pattern"]).strip().upper(), dt.date.fromisoformat(r["anchor"]), int(r["team_step"]), str(r.get("off_code") or "O")[:1].upper(), float(r["tz_offset"]))
    except (KeyError, ValueError, TypeError) as e:
        raise HTTPException(400, f"Invalid roster: {e}")
    if not sh or not tm or any(not 0 <= s[3] <= 23 for s in sh) or len({s[0] for s in sh}) != len(sh) or len({s[1] for s in sh}) != len(sh) or len({t[0] for t in tm}) != len(tm):
        raise HTTPException(400, "Shifts and teams need unique numbers/codes, and start hours between 0 and 23")
    if not (-12 <= rot[4] <= 14):
        raise HTTPException(400, "Timezone offset must be between -12 and +14")
    if not set(rot[0]) <= {s[1] for s in sh} | {rot[3]}:
        raise HTTPException(400, "The pattern may only use shift codes and the off code")
    with db.tx() as c:
        c.execute("DELETE FROM shifts")
        c.execute("DELETE FROM teams")
        for s in sh:
            c.execute("INSERT INTO shifts VALUES (%s,%s,%s,%s)", s)
        for t in tm:
            c.execute("INSERT INTO teams VALUES (%s,%s,%s,%s)", t)
        c.execute("UPDATE duty_cfg SET pattern=%s, anchor=%s, team_step=%s, off_code=%s, tz_offset=%s WHERE id=1", rot)
    audit(request, "duty.config", "", f"before: shifts={[(s['code'], s['start_hour']) for s in old['shifts']]} pattern={old['rotation']['pattern']} anchor={old['rotation']['anchor']} step={old['rotation']['team_step']} tz={old['rotation']['tz_offset']} teams={[t['code'] for t in old['teams']]}"
          f" | after: shifts={[(s[1], s[3]) for s in sh]} pattern={rot[0]} anchor={rot[1]} step={rot[2]} tz={rot[4]} teams={[t[0] for t in tm]}")
    return _view()
