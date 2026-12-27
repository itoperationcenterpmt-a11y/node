"""New devices: network cards that show up at a site NODE already knows. During the first days everything seen at a site counts as known;
after that a card that was never seen anywhere is new until someone confirms it. In a watched VLAN it also opens an alert that names the switch and port."""
import re
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from . import alerting, config, db, i18n, ifaces, oui, pathfind, portinfo, settings
from .security import audit, need

router = APIRouter()
R, O = Depends(need("viewer")), Depends(need("operator"))
MAX_ALERTS = 15  # per round; a new building full of computers is not fifteen hundred separate problems


def vlan_of(iface: str) -> int | None:
    """'Vlan-interface10', 'vlan10', 'ethernet1/3.10' -> 10"""
    m = re.search(r"(?:vlan\D{0,12}|\.)(\d{1,4})$", iface or "", re.I)
    return int(m[1]) if m and 1 <= int(m[1]) <= 4094 else None


def learn():
    """Compare what is in the network now with what was seen before. Runs after every reading of the ARP tables."""
    own = {r["mac"] for r in db.q("SELECT mac FROM interfaces WHERE mac<>'' UNION SELECT lower(mac) FROM devices WHERE coalesce(mac,'')<>''")}
    seen: dict[str, dict] = {}
    for r in db.q("SELECT p.mac, p.port, p.vlan, p.device_id, d.site FROM port_macs p JOIN devices d ON d.id=p.device_id WHERE p.last_seen > now() - interval '70 minutes' AND d.site<>''"):
        x = seen.setdefault(r["mac"], {"site": r["site"], "ip": "", "vlan": r["vlan"], "network": ""})
        x["vlan"] = x["vlan"] or r["vlan"]
    for r in db.q("SELECT mac, host(ip) ip, site, iface, purpose, device_id FROM clients WHERE last_seen > now() - interval '15 minutes' AND site<>''"):
        x = seen.setdefault(oui.clean(r["mac"]) or r["mac"], {"site": r["site"], "ip": "", "vlan": None, "network": ""})
        x.update(site=r["site"], ip=r["ip"], vlan=x["vlan"] or vlan_of(r["iface"]), network=r["purpose"], gw=r["device_id"])
    seen = {m: x for m, x in seen.items() if m not in own and not oui.private(m)}  # phones invent an address per Wi-Fi network
    if not seen:
        return []
    for s in {x["site"] for x in seen.values()}:
        db.ex("INSERT INTO known_sites(site) VALUES (%s) ON CONFLICT DO NOTHING", (s,))
    learning = {r["site"] for r in db.q("SELECT site FROM known_sites WHERE since > now() - (%s * interval '1 day')", (float(settings.get("foreign_learn_days")),))}
    ms = list(seen)
    fresh = db.q("""INSERT INTO known_macs AS k (mac,site,ip,vlan,network,status) SELECT * FROM unnest(%s::text[],%s::text[],%s::text[],%s::int[],%s::text[],%s::text[])
                    ON CONFLICT (mac) DO UPDATE SET last_seen=now(), site=EXCLUDED.site, ip=coalesce(nullif(EXCLUDED.ip,''),k.ip), vlan=coalesce(EXCLUDED.vlan,k.vlan), network=coalesce(nullif(EXCLUDED.network,''),k.network)
                    RETURNING mac, status, (xmax = 0) created""",
                 (ms, [seen[m]["site"] for m in ms], [seen[m]["ip"] for m in ms], [seen[m]["vlan"] for m in ms], [seen[m]["network"] or "" for m in ms], ["known" if seen[m]["site"] in learning else "new" for m in ms]))
    new = [r["mac"] for r in fresh if r["created"] and r["status"] == "new"]
    # where it is plugged in is read from the switches once an hour, so it often becomes known only after the card itself
    todo = db.q("SELECT mac, site, vlan FROM known_macs WHERE status='new' AND port='' AND last_seen > now() - interval '1 hour' ORDER BY first_seen DESC LIMIT 200")
    for r in todo:
        p = next((x for x in pathfind.places(r["mac"], r["site"]) if not x.get("to")), None)
        if p:
            if r["vlan"] is None and p["vlan"]:
                new.append(r["mac"])
            db.ex("UPDATE known_macs SET device_id=%s, port=%s, vlan=coalesce(%s,vlan) WHERE mac=%s", (p["device_id"], p["port"], p["vlan"], r["mac"]))
    warn(list(dict.fromkeys(new)))
    return new


def watched() -> set[int]:
    return set(portinfo.expand(str(settings.get("foreign_vlans") or "")))


def warn(new: list[str]):
    vl = watched()
    if not vl or not new:
        return
    rows = db.q("""SELECT k.*, d.name sw FROM known_macs k LEFT JOIN devices d ON d.id=k.device_id WHERE k.mac = ANY(%s) AND k.vlan = ANY(%s) ORDER BY k.first_seen""", (new, list(vl)))
    for k in rows[:MAX_ALERTS]:
        did = k["device_id"] or (db.q1("SELECT device_id FROM clients WHERE mac=%s ORDER BY last_seen DESC LIMIT 1", (k["mac"],)) or {}).get("device_id")
        dev = did and db.q1("SELECT * FROM devices WHERE id=%s", (did,))
        if dev:
            who = f"{oui.vendor(k['mac']) or 'unknown maker'}, {k['ip'] or k['mac']}"
            where = f"{dev['name']} {k['port']}".strip()
            alerting.open_alert(dev, "new_device", "warning", i18n.render(i18n.item("alert.new_device", who=who, vlan=k["vlan"], where=where))[:300], f"new:{k['mac']}", None, k["port"])
    if len(rows) > MAX_ALERTS:
        config.log.warning("%d new devices in watched VLANs at once, %d alerts opened; see Network > Clients > New devices", len(rows), MAX_ALERTS)


def purge():
    """A card that stayed away for half a year has to be confirmed again when it returns."""
    db.purge_batched("known_macs", "last_seen < now() - interval '180 days'")


@router.get("/clients/new")
def lst(site: str = "", status: str = "new", u=R):
    s = ifaces.own(u) or site
    w, a = (" AND k.site=%s", [s]) if s else ("", [])
    vl = watched()
    rows = db.q(f"""SELECT k.*, d.name device FROM known_macs k LEFT JOIN devices d ON d.id=k.device_id WHERE k.status=%s{w} {"AND k.by_user<>''" if status == "known" else ''} ORDER BY {'k.at' if status == 'known' else 'k.first_seen'} DESC LIMIT 1000""", ["known" if status == "known" else "new"] + a)
    for r in rows:
        r["vendor"], r["kind"], r["watched"] = oui.vendor(r["mac"]), oui.kind(r["mac"]), r["vlan"] in vl
    days = float(settings.get("foreign_learn_days"))
    sites = db.q(f"SELECT site, since, since > now() - (%s * interval '1 day') learning FROM known_sites{' WHERE site=%s' if s else ''} ORDER BY site", [days] + ([s] if s else []))
    n = db.q1(f"SELECT count(*) FILTER (WHERE status='new') new, count(*) FILTER (WHERE status='known') known FROM known_macs k WHERE true{w}", a)
    return {"rows": rows, "new": n["new"], "known": n["known"], "learning": [x["site"] for x in sites if x["learning"]], "sites": len(sites), "learn_days": days, "vlans": str(settings.get("foreign_vlans") or "")}


class Confirm(BaseModel):
    macs: list[str] = Field(min_length=1, max_length=1000)
    note: str = Field("", max_length=200)
    known: bool = True


@router.post("/clients/new/confirm")
def confirm(b: Confirm, request: Request, u=O):
    s = ifaces.own(u)
    rows = db.q("""UPDATE known_macs SET status=%s, note=%s, by_user=%s, at=now() WHERE mac = ANY(%s) AND (%s='' OR site=%s) RETURNING mac""",
                ("known" if b.known else "new", b.note.strip(), (u.get("full_name") or u["username"]) if b.known else "", [oui.clean(m) for m in b.macs], s, s))
    if not rows:
        raise HTTPException(404, "Device not found")
    if b.known:
        for r in rows:
            alerting.resolve(f"new:{r['mac']}")
    audit(request, "client.confirm" if b.known else "client.unconfirm", ", ".join(r["mac"] for r in rows)[:200], b.note[:200])
    return {"changed": len(rows)}


class Watch(BaseModel):
    vlans: str = Field("", max_length=300)


@router.put("/clients/new/watch")
def watch_vlans(b: Watch, request: Request, u=Depends(need("admin"))):
    t = b.vlans.strip()
    if t and (not re.fullmatch(r"[\d,\-\s]+", t) or not portinfo.expand(t) or max(portinfo.expand(t)) > 4094):
        raise HTTPException(400, "Write VLAN numbers like 10,20 or 10-15")
    settings.put("foreign_vlans", t)
    audit(request, "client.watch", "", t or "(none)")
    return {"vlans": t}
