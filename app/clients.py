"""Clients: the end devices (PCs, phones, cameras, printers) connected to each site, counted from the ARP table of the site's core switch or router over SNMP.
A client is counted once per MAC address and stays "online" while its ARP entry was seen in the last 15 minutes. Infrastructure (devices registered here, gateways) is left out."""
import ipaddress, re, threading, traceback
from concurrent.futures import ThreadPoolExecutor
from fastapi import APIRouter, Depends
from . import config, db, discovery, security, settings, snmp
from .security import need

log = config.log
router = APIRouter()
R = Depends(need("viewer"))
ARP_MAC, ARP_TYPE = "1.3.6.1.2.1.4.22.1.2", "1.3.6.1.2.1.4.22.1.4"
FRESH = "interval '15 minutes'"
_busy = threading.Lock()


def _own(u) -> str:
    return (u.get("site") or "-none-") if u.get("scope") == "own" else ""


def poll_one(d, known, gws):
    c = security.dec(db.q1("SELECT data_enc FROM credentials WHERE id=%s", (d["snmp_cred"],))["data_enc"])
    macs, kinds = snmp.table(d["ip"], c, ARP_MAC), snmp.table(d["ip"], c, ARP_TYPE)
    names = {r["if_index"]: r["name"] for r in db.q("SELECT if_index,name FROM interfaces WHERE device_id=%s", (d["id"],))}
    # only addresses inside the site's own client networks count: transit links, servers and the network VLAN are not clients
    skip = {x.strip().lower() for x in str(settings.get("client_exclude_purposes")).split(",") if x.strip()}
    nets = db.q("SELECT cidr::text cidr, purpose FROM subnets WHERE site=%s", (d["site"],))
    keep = [(ipaddress.ip_network(x["cidr"]), x["purpose"]) for x in nets if (x["purpose"] or "").strip().lower() not in skip]
    n = 0
    for suffix, val in macs.items():
        idx, _, ip = suffix.partition(".")
        mac = snmp.mac(val)
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if kinds.get(suffix, "3").split()[0] in ("2", "invalid") or not mac or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or a.is_multicast or a.is_link_local or ip in known or ip in gws:
            continue
        net = next((p for n_, p in keep if a in n_), None)
        if nets and net is None:
            continue
        db.ex("""INSERT INTO clients(device_id,site,ip,mac,iface,purpose) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (device_id, ip) DO UPDATE SET mac=EXCLUDED.mac, iface=EXCLUDED.iface, site=EXCLUDED.site, purpose=EXCLUDED.purpose, last_seen=now()""",
              (d["id"], d["site"], ip, mac, names.get(int(idx) if idx.isdigit() else -1, ""), net or ""))
        n += 1
    return n


def poll():
    """One pass over every core, distribution and router that answers SNMP. Counts per site are written to the history afterwards."""
    if not _busy.acquire(blocking=False):
        return
    try:
        devs = db.q("SELECT id,name,ip,site,snmp_cred FROM devices WHERE enabled AND snmp_cred IS NOT NULL AND role IN ('core','distribution','router') AND status<>'down'")
        known = {r["ip"] for r in db.q("SELECT ip FROM devices WHERE ip<>''")}
        gws = {r["gateway"] for r in db.q("SELECT gateway FROM subnets WHERE gateway<>''")}

        def one(d):
            try:
                return poll_one(d, known, gws)
            except Exception as e:
                log.info("clients: %s did not answer (%s)", d["name"], str(e)[:80])
        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(one, devs))
        db.ex(f"""INSERT INTO client_counts(site,n) SELECT site, count(DISTINCT mac) FROM clients WHERE last_seen > now() - {FRESH} GROUP BY site""")
        db.ex("DELETE FROM clients WHERE last_seen < now() - interval '7 days'")
        db.ex("DELETE FROM client_counts WHERE ts < now() - interval '30 days'")
    except Exception:
        log.warning("clients poll failed: %s", traceback.format_exc())
    finally:
        _busy.release()


@router.get("/clients/summary")
def summary(u=R):
    s = _own(u)
    w, a = (" AND site=%s", [s]) if s else ("", [])
    rows = db.q(f"SELECT site, count(DISTINCT mac) clients, count(DISTINCT device_id) sources, max(last_seen) last FROM clients WHERE last_seen > now() - {FRESH}{w} GROUP BY site ORDER BY clients DESC", a)
    total = db.q1(f"SELECT count(DISTINCT mac) n FROM clients WHERE last_seen > now() - {FRESH}{w}", a)["n"]
    covered = {r["site"] for r in rows}
    sites = db.q(f"SELECT DISTINCT site FROM devices WHERE role IN ('core','distribution','router') AND enabled {'AND site=%s' if s else ''}", [s] if s else None)
    kinds = db.q(f"SELECT coalesce(nullif(purpose, ''), '-') purpose, count(DISTINCT mac) n FROM clients WHERE last_seen > now() - {FRESH}{w} GROUP BY 1 ORDER BY 2 DESC", a)
    return {"total": total, "sites": rows, "kinds": kinds, "no_source": sorted(r["site"] for r in sites if r["site"] not in covered)}


@router.get("/clients")
def lst(site: str = "", q: str = "", limit: int = 300, offset: int = 0, u=R):
    s = _own(u) or site
    w, a = ["c.last_seen > now() - " + FRESH], []
    if s:
        w.append("c.site=%s")
        a.append(s)
    if q:
        w.append("(host(c.ip) || ' ' || c.mac) ILIKE %s")
        a.append(f"%{q}%")
    # w.mac / w.ap_mac: the same MAC seen by the Wi-Fi controller, so the row can offer a disconnect
    rows = db.q(f"""SELECT host(c.ip) ip, c.mac, c.site, c.iface, c.purpose, c.device_id, d.name device, c.first_seen, c.last_seen, w.ap_mac, w.ap_name FROM clients c JOIN devices d ON d.id=c.device_id
                    LEFT JOIN wifi_clients w ON lower(replace(w.mac,'-',':'))=lower(c.mac) WHERE {' AND '.join(w)}
                    ORDER BY c.site, c.ip LIMIT %s OFFSET %s""", a + [max(1, min(limit, 1000)), max(0, offset)])
    for r in rows:
        r["vendor"] = discovery.OUI.get(r["mac"][:8], "")
    return rows


@router.get("/clients/series")
def series(site: str = "", hours: int = 24, u=R):
    s = _own(u) or site
    hours = max(1, min(hours, 24 * 30))
    step = 300 if hours <= 24 else 1800 if hours <= 168 else 7200
    rows = db.q(f"""SELECT t, sum(v) v FROM (SELECT date_bin(%s * interval '1 second', ts, TIMESTAMPTZ '2000-01-01') t, site, avg(n) v FROM client_counts
                    WHERE ts > now() - (%s * interval '1 hour') {'AND site=%s' if s else ''} GROUP BY 1,2) x GROUP BY t ORDER BY t""", [step, hours] + ([s] if s else []))
    return [{"t": r["t"].isoformat(), "v": float(r["v"])} for r in rows]
