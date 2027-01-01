"""More insights, all computed from what is already stored: security events, flagged links, site health, clients, alerts nobody picked up, configuration churn, Wi-Fi.
Each returns the same dicts as insight.py (fp, kind, dev, sev, code, p, detail)."""
from . import db, logroll, topology
from .i18n import item


def mk(fp, kind, dev, sev, code, p, ev=(), acts=(), conf=0.8, names=(), sites=()):
    return dict(fp=fp, kind=kind, dev=dev, sev=sev, code=code, p=p, detail={"evidence": list(ev), "actions": list(acts), "confidence": conf,
                                                                            "impact": {"devices": len(names), "names": list(names)[:15], "sites": sorted({s for s in sites if s})}})


def txt(s):
    return item("ev.text", text=s)


def security(devs):
    out = []
    (fine, hour, _), (slot, day, _) = logroll.window("log_roll", 1), logroll.window("log_roll", 24)
    for r in db.q("""SELECT device_id, coalesce(sum(n) FILTER (WHERE step=%(fine)s), 0)::int cur, greatest(0, coalesce(sum(n) FILTER (WHERE step=%(slot)s), 0) - coalesce(sum(n) FILTER (WHERE step=%(fine)s), 0)) / 23.0 base
                     FROM log_roll WHERE device_id > 0 AND severity <= 2 AND ((step=%(fine)s AND bucket >= %(hour)s) OR (step=%(slot)s AND bucket >= %(day)s)) GROUP BY 1""", {"fine": fine, "hour": hour, "slot": slot, "day": day}):
        d = devs.get(r["device_id"])
        if d and r["cur"] >= 50 and r["cur"] > 3 * max(float(r["base"]), 1):
            x = r["cur"] / max(float(r["base"]), 1)
            out.append(mk(f"sec_burst:{d['id']}", "security", d["id"], "warning", "ins.sec_burst", {"dev": d["name"], "n": r["cur"], "x": f"{x:.0f}"},
                          [txt(f"{r['cur']} critical events in the last hour, about {float(r['base']):.0f} per hour before")], [item("act.read_events")], 0.85, [d["name"]], [d["site"]]))
    for r in db.q("""SELECT device_id, count(*) n FROM events WHERE device_id IS NOT NULL AND ts > now() - interval '1 hour'
                     AND message ~* '(fail|invalid|denied|unauthori|incorrect)' AND message ~* '(login|logon|auth|password|ssh|user)' GROUP BY 1 HAVING count(*) >= 10"""):
        d = devs.get(r["device_id"])
        if d:
            out.append(mk(f"sec_auth:{d['id']}", "security", d["id"], "warning" if r["n"] >= 30 else "info", "ins.sec_auth", {"dev": d["name"], "n": r["n"]},
                          [txt(f"{r['n']} failed sign-in messages in one hour")], [item("act.check_auth")], 0.8, [d["name"]], [d["site"]]))
    for r in db.q("""SELECT host, count(*) n, array_to_string(array_agg(DISTINCT substring(message from 'by ([^:]+):')), ', ') who FROM events
                     WHERE source='panorama' AND app='panorama-config' AND ts > now() - interval '24 hours' GROUP BY 1"""):
        d = next((x for x in devs.values() if x["name"].lower() == (r["host"] or "").lower()), None)
        out.append(mk(f"sec_change:{r['host']}", "change", d["id"] if d else None, "info", "ins.sec_change", {"dev": r["host"] or "Panorama", "n": r["n"], "who": r["who"] or "?"},
                      [txt(f"Pulled from the Panorama configuration log: {r['n']} changes by {r['who'] or '?'}")], [item("act.review_change")], 0.95, [r["host"]] if r["host"] else [], [d["site"]] if d else []))
    r = db.q1("SELECT count(DISTINCT src_ip) n, coalesce(sum(n), 0)::bigint m FROM log_roll WHERE step=%s AND device_id=0 AND source IN ('syslog','trap') AND bucket >= %s", (slot, day))
    if r and r["m"] >= 100:
        out.append(mk("sec_unreg", "security", None, "info", "ins.sec_unreg", {"n": r["n"], "m": r["m"]}, [], [item("act.review_sources")], 0.9))
    for r in db.q("SELECT src_ip src, sum(n)::bigint n FROM soc_src WHERE kind='t' AND bucket >= %s AND NOT sample GROUP BY 1 HAVING sum(n) >= 20 ORDER BY 2 DESC LIMIT 3", (day,)):
        out.append(mk(f"sec_threat:{r['src']}", "security", None, "warning" if r["n"] >= 200 else "info", "ins.sec_threat", {"src": r["src"], "n": r["n"]}, [], [item("act.block_threat")], 0.8))
    return out


def links(devs):
    out = []
    for r in db.q("""SELECT i.device_id, i.name, i.purpose, i.bw_bps, i.oper_up,
        (SELECT avg(value) FROM metrics m WHERE m.device_id=i.device_id AND m.key='if:'||i.name||':in' AND m.ts > now() - interval '30 minutes') in30,
        (SELECT avg(value) FROM metrics m WHERE m.device_id=i.device_id AND m.key='if:'||i.name||':out' AND m.ts > now() - interval '30 minutes') out30,
        (SELECT avg(value) FROM metrics m WHERE m.device_id=i.device_id AND m.key='if:'||i.name||':in' AND m.ts > now() - interval '24 hours') in24,
        (SELECT avg(value) FROM metrics m WHERE m.device_id=i.device_id AND m.key='if:'||i.name||':out' AND m.ts > now() - interval '24 hours') out24,
        (SELECT avg(value) FROM metrics m WHERE m.device_id=i.device_id AND m.key='if:'||i.name||':err' AND m.ts > now() - interval '30 minutes') err30
        FROM interfaces i WHERE i.flagged"""):
        d = devs.get(r["device_id"])
        if not d or not d["enabled"] or d["status"] == "down":
            continue
        tag = r["purpose"] or r["name"]
        a, b = r["in30"], r["out30"]
        if r["bw_bps"] and a is not None and b is not None and max(a, b) / r["bw_bps"] >= 0.85:
            u = max(a, b) / r["bw_bps"] * 100
            out.append(mk(f"link_sat:{d['id']}:{r['name']}", "link", d["id"], "warning", "ins.link_sat", {"dev": d["name"], "port": r["name"], "util": f"{u:.0f}", "purpose": tag},
                          [txt(f"Average of the last 30 minutes: in {a / 1e6:.0f} Mbps, out {b / 1e6:.0f} Mbps, committed {r['bw_bps'] / 1e6:.0f} Mbps")], [item("act.find_talker"), item("act.add_capacity")], 0.85, [d["name"]], [d["site"]]))
        elif r["oper_up"] and a is not None and b is not None and a + b < 2000 and (r["in24"] or 0) + (r["out24"] or 0) > 100_000:
            out.append(mk(f"link_silent:{d['id']}:{r['name']}", "link", d["id"], "warning", "ins.link_silent", {"dev": d["name"], "port": r["name"], "purpose": tag},
                          [txt(f"Now {(a + b) / 1e3:.1f} kbps, over the last 24 hours {((r['in24'] or 0) + (r['out24'] or 0)) / 1e6:.1f} Mbps on average")], [item("act.check_isp", site=d["site"])] if topology.is_isp(d) else [item("act.check_cable", dev=d["name"], port=r["name"])], 0.75, [d["name"]], [d["site"]]))
        if r["err30"] and r["err30"] >= 1:
            out.append(mk(f"link_err:{d['id']}:{r['name']}", "link", d["id"], "warning" if r["err30"] >= 10 else "info", "ins.link_err", {"dev": d["name"], "port": r["name"], "rate": f"{r['err30']:.1f}"},
                          [], [item("act.check_loop"), item("act.check_cable", dev=d["name"], port=r["name"])], 0.8, [d["name"]], [d["site"]]))
    for r in db.q("""SELECT device_id, avg(value) l, count(*) n
                     FROM metrics WHERE key='loss' AND ts > now() - interval '1 hour'
                     GROUP BY 1 HAVING count(*) >= 10 AND avg(value) >= 5"""):
        d = devs.get(r["device_id"])
        if d and d["enabled"] and d["status"] != "down":
            out.append(mk(f"loss:{d['id']}", "loss", d["id"], "warning" if r["l"] >= 20 else "info", "ins.loss", {"dev": d["name"], "pct": f"{r['l']:.0f}"}, [],
                          [item("act.check_isp", site=d["site"]), item("act.open_isp_ticket")] if topology.is_isp(d) else [item("act.check_cable", dev=d["name"], port="")], 0.8, [d["name"]], [d["site"]]))
    return out


def sites(devs):
    out, by = [], {}
    for d in devs.values():
        if d["enabled"] and d["ip"] and d["site"]:
            by.setdefault(d["site"], []).append(d)
    for s, ds in by.items():
        down = [d for d in ds if d["status"] == "down"]
        if len(ds) >= 2 and len(down) * 2 >= len(ds):
            out.append(mk(f"site_down:{s}", "site", None, "critical" if len(down) == len(ds) else "warning", "ins.site_down", {"site": s, "n": len(down), "m": len(ds)},
                          [txt(", ".join(d["name"] for d in down[:8]))], [item("act.check_power", site=s)] + [item("act.check_isp", site=s)] * any(topology.is_isp(d) for d in down), 0.9, [d["name"] for d in down], [s]))
    for r in db.q("""SELECT site, (array_agg(n ORDER BY ts DESC))[1] now, percentile_cont(0.5) WITHIN GROUP (ORDER BY n) med FROM client_counts WHERE ts > now() - interval '24 hours' GROUP BY 1"""):
        if r["med"] >= 10 and r["now"] < 0.5 * r["med"]:
            out.append(mk(f"clients_drop:{r['site']}", "site", None, "warning", "ins.clients_drop", {"site": r["site"], "now": r["now"], "base": f"{r['med']:.0f}"}, [], [item("act.check_power", site=r["site"])], 0.7, [], [r["site"]]))
    for r in db.q("SELECT site, count(*) FILTER (WHERE lower(status) !~ '^online') off, count(*) tot FROM wifi_aps WHERE site<>'' GROUP BY 1 HAVING count(*) FILTER (WHERE lower(status) !~ '^online') > 0"):
        out.append(mk(f"ap_down:{r['site']}", "wifi", None, "warning" if r["off"] * 2 >= r["tot"] else "info", "ins.ap_down", {"n": r["off"], "m": r["tot"], "site": r["site"]}, [], [item("act.check_ap")], 0.9, [], [r["site"]]))
    return out


def operations(devs):
    out = []
    r = db.q1("SELECT count(*) n FROM alerts WHERE severity='critical' AND state='open' AND suppressed_by IS NULL AND opened_at < now() - interval '1 hour'")
    if r and r["n"]:
        names = [x["name"] for x in db.q("SELECT DISTINCT d.name FROM alerts a JOIN devices d ON d.id=a.device_id WHERE a.severity='critical' AND a.state='open' AND a.suppressed_by IS NULL AND a.opened_at < now() - interval '1 hour' LIMIT 15")]
        out.append(mk("unacked", "alert", None, "warning", "ins.unacked", {"n": r["n"]}, [txt(", ".join(names))], [item("act.ack_alerts")], 1.0, names))
    for r in db.q("SELECT device_id, count(*) n FROM device_events WHERE kind='config_changed' AND ts > now() - interval '24 hours' GROUP BY 1 HAVING count(*) >= 3"):
        d = devs.get(r["device_id"])
        if d:
            out.append(mk(f"churn:{d['id']}", "change", d["id"], "info", "ins.churn", {"dev": d["name"], "n": r["n"]}, [], [item("act.compare_config"), item("act.review_change")], 0.9, [d["name"]], [d["site"]]))
    return out


def all_deep(devs):
    found = []
    for f in (security, links, sites, operations):
        try:
            found += f(devs)
        except Exception as e:  # one failing check must not hide the others
            from . import config
            config.log.warning("insight %s failed: %s", f.__name__, e)
    return found
