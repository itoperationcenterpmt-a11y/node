"""Insight and analysis. Every number here is computed from stored metrics, topology and events:
robust anomaly detection, least-squares capacity forecast, single points of failure,
flap detection, change correlation and root-cause analysis for alerts."""
import math, statistics, time
from . import db, insight_deep, settings, topology
from .i18n import item, render


# ---------- statistics ----------
def robust_z(vals, recent=6, floor=0.5):
    """z-score of the recent mean against median/MAD of the preceding values."""
    if len(vals) < recent + 24:
        return None
    base, rec = vals[:-recent], vals[-recent:]
    med = statistics.median(base)
    mad = statistics.median([abs(x - med) for x in base])
    scale = max(1.4826 * mad, abs(med) * 0.05, floor, 1e-9)
    m = sum(rec) / len(rec)
    return (m - med) / scale, med, m


def linfit(xs, ys):
    n = len(xs)
    if n < 4:
        return None
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return None
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    a = my - b * mx
    sst = sum((y - my) ** 2 for y in ys)
    sse = sum((y - (a + b * x)) ** 2 for x, y in zip(xs, ys))
    return a, b, (1 - sse / sst) if sst > 0 else 0.0


def series(dev_id, key, hours=24, bucket="5 minutes"):
    rows = db.q("""SELECT extract(epoch FROM date_bin(%s::interval, ts, '2000-01-01'::timestamptz)) AS t, avg(value) AS v
                   FROM metrics WHERE device_id=%s AND key=%s AND ts > now() - (%s * interval '1 hour')
                   GROUP BY 1 ORDER BY 1""", (bucket, dev_id, key, hours))
    return [(r["t"], r["v"]) for r in rows]


def latest(dev_id, key):
    r = db.q1("SELECT value FROM metrics WHERE device_id=%s AND key=%s ORDER BY ts DESC LIMIT 1", (dev_id, key))
    return r["value"] if r else None


def fmt_speed(bps):
    for u, d in (("Gbps", 1e9), ("Mbps", 1e6), ("kbps", 1e3)):
        if bps >= d:
            return f"{bps / d:g} {u}"
    return f"{bps} bps"


# ---------- insight generation ----------
ANOM = [("cpu", "CPU", 2.0, 8, "%"), ("mem", "Memory", 2.0, 8, "%"), ("ping_ms", "Latency", 1.0, 4, " ms"), ("traffic_bps", "Traffic", 0, 0, "")]


def anomaly_insights(devs):
    out, k = [], float(settings.get("anomaly_k"))
    for did, d in devs.items():
        if not d["enabled"] or d["status"] == "down":
            continue
        for key, label, floor, material, unit in ANOM:
            s = series(did, key, 26)
            vals = [v for _, v in s]
            if key == "traffic_bps" and vals:
                floor = max(max(vals) * 0.04, 1.0)
            r = robust_z(vals, 6, floor)
            if not r:
                continue
            z, med, cur = r
            up_only = key != "traffic_bps"
            if (z < k if up_only else abs(z) < k):
                continue
            if key == "traffic_bps":
                if abs(cur - med) < 0.5 * max(med, 1):
                    continue
            elif cur - med < material:
                continue
            base_vals = vals[:-6]
            mad = statistics.median([abs(x - med) for x in base_vals]) if base_vals else 0.0
            conf = round(min(0.97, 0.55 + min(abs(z), 12) * 0.035), 2)
            sc = (lambda v: v / 1e6) if key == "traffic_bps" else (lambda v: v)
            u = " Mbps" if key == "traffic_bps" else unit
            ev = [item("ev.metric_vs_baseline", metric=label, value=f"{sc(cur):.1f}{u}", base=f"{sc(med):.1f}{u}")]
            recent = db.q1("SELECT ts, detail FROM device_events WHERE device_id=%s AND kind='config_changed' AND ts > now() - interval '3 hours' ORDER BY ts DESC LIMIT 1", (did,))
            acts = [item("act.inspect_logs")]
            if recent:
                mins = int((time.time() - recent["ts"].timestamp()) / 60)
                ev.append(item("ev.recent_change", min=mins))
                acts = [item("act.compare_config"), item("act.review_change")]
                conf = min(0.97, conf + 0.08)
            elif key == "traffic_bps":
                acts = [item("act.find_talker")]
            out.append(dict(fp=f"anomaly:{did}:{key}", kind="anomaly", dev=did, sev="warning" if abs(z) > k * 1.8 else "info",
                            code="ins.anomaly", p={"metric": label, "dev": d["name"], "z": f"{abs(z):.1f}"},
                            detail={"evidence": ev, "actions": acts, "confidence": conf, "impact": {"devices": 1, "names": [d["name"]], "sites": [d["site"]]},
                                    "chart": {"points": [[round(t), round(v, 2)] for t, v in s[-300:]], "base": round(med, 2), "band": round(k * max(1.4826 * mad, abs(med) * 0.05, floor), 2), "unit": u.strip(), "scale": 1e6 if key == "traffic_bps" else 1}}))
    return out


def capacity_insights(devs):
    thr = float(settings.get("forecast_threshold_pct"))
    hor = float(settings.get("forecast_horizon_days"))
    rows = db.q("""SELECT device_id, key, date_trunc('day', ts) AS d, max(value) AS v FROM metrics
                   WHERE key LIKE 'if:%%:util' AND ts > now() - interval '14 days' GROUP BY 1,2,3 ORDER BY 1,2,3""")
    by = {}
    for r in rows:
        by.setdefault((r["device_id"], r["key"]), []).append((r["d"].timestamp() / 86400, r["v"]))
    out = []
    for (did, key), pts in by.items():
        if did not in devs or len(pts) < 7:
            continue
        pts = pts[:-1] if len(pts) > 8 else pts  # drop the partial current day
        xs = [p[0] - pts[0][0] for p in pts]
        ys = [p[1] for p in pts]
        f = linfit(xs, ys)
        if not f:
            continue
        a, b, r2 = f
        cur = a + b * xs[-1]
        if b < 0.15 or r2 < 0.6 or cur >= thr or cur < 5:
            continue
        days = (thr - cur) / b
        if days > hor:
            continue
        port = key[3:-5]
        d = devs[did]
        conf = round(min(0.95, 0.4 + r2 * 0.5), 2)
        out.append(dict(fp=f"capacity:{did}:{port}", kind="capacity", dev=did, sev="warning" if days < 21 else "info", code="ins.capacity",
                        p={"dev": d["name"], "port": port, "thr": int(thr), "days": int(days)},
                        detail={"evidence": [item("ev.growth", slope=f"{b:.2f}", days=len(pts), r2=f"{r2:.2f}")], "confidence": conf,
                                "actions": [item("act.add_capacity")], "impact": {"devices": 1, "names": [d["name"]], "sites": [d["site"]]},
                                "chart": {"points": [[round(x, 2), round(y, 1)] for x, y in zip(xs, ys)], "fit": [round(a, 2), round(b, 3)], "thr": thr, "days_to": round(days, 1), "unit": "%"}}))
    return out


def structure_insights(devs, adj, rts):
    out = []
    for n, cut in topology.spof(devs, adj, rts)[:8]:
        d = devs[n]
        names = ", ".join(devs[c]["name"] for c in cut[:8]) + (" ..." if len(cut) > 8 else "")
        out.append(dict(fp=f"spof:{n}", kind="spof", dev=n, sev="warning" if len(cut) >= 5 else "info", code="ins.spof",
                        p={"dev": d["name"], "n": len(cut)},
                        detail={"evidence": [item("ev.neighbors_list", names=names)], "confidence": 0.95, "actions": [item("act.add_redundancy")],
                                "impact": {"devices": len(cut), "names": [devs[c]["name"] for c in cut], "sites": sorted({devs[c]["site"] for c in cut})}}))
    return out


def event_insights(devs):
    out = []
    for r in db.q("SELECT device_id, count(*) n FROM device_events WHERE kind='status' AND ts > now() - interval '1 hour' GROUP BY 1 HAVING count(*) >= 4"):
        d = devs.get(r["device_id"])
        if d:
            out.append(dict(fp=f"flap:{r['device_id']}", kind="flapping", dev=r["device_id"], sev="warning", code="ins.flap", p={"dev": d["name"], "n": r["n"]},
                            detail={"evidence": [item("ev.state_changes", n=r["n"])], "confidence": 0.9, "actions": [item("act.check_loop")], "impact": {"devices": 1, "names": [d["name"]], "sites": [d["site"]]}}))
    for r in db.q("SELECT device_id, count(*) n, max(kind) k FROM alerts WHERE opened_at > now() - interval '7 days' GROUP BY device_id, kind HAVING count(*) >= 5"):
        d = devs.get(r["device_id"])
        if d:
            out.append(dict(fp=f"noisy:{r['device_id']}:{r['k']}", kind="noisy", dev=r["device_id"], sev="info", code="ins.noisy",
                            p={"dev": d["name"], "n": r["n"], "kind": r["k"].replace("_", " ")}, detail={"evidence": [], "confidence": 0.85, "actions": [item("act.compare_config")], "impact": {"devices": 1, "names": [d["name"]], "sites": [d["site"]]}}))
    n = db.q1("SELECT count(*) n FROM unmanaged_neighbors")["n"]
    if n:
        out.append(dict(fp="unmanaged", kind="discovery", dev=None, sev="info", code="ins.unmanaged", p={"n": n}, detail={"evidence": [], "confidence": 1.0, "actions": [], "impact": {}}))
    days = int(settings.get("backup_stale_days"))
    miss = db.q("""SELECT d.id, d.name FROM devices d WHERE d.enabled AND d.ssh_cred IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM config_snapshots s WHERE s.device_id=d.id AND s.taken_at > now() - (%s * interval '1 day'))""", (days,))
    if miss:
        out.append(dict(fp="backup_missing", kind="backup", dev=None, sev="info", code="ins.backup_missing", p={"n": len(miss), "days": days},
                        detail={"evidence": [item("ev.neighbors_list", names=", ".join(m["name"] for m in miss[:10]))], "confidence": 1.0, "actions": [item("act.compare_config")], "impact": {"devices": len(miss), "names": [m["name"] for m in miss[:20]]}}))
    return out


def run_analysis():
    t0 = db.q1("SELECT now() t")["t"]
    devs, adj, links = topology.load()
    rts = topology.roots(devs, adj)
    found = []
    for fn in (lambda: anomaly_insights(devs), lambda: capacity_insights(devs), lambda: structure_insights(devs, adj, rts), lambda: event_insights(devs), lambda: insight_deep.all_deep(devs)):
        try:
            found.extend(fn())
        except Exception as e:
            from . import config
            config.log.warning("insight generator failed: %s", e)
    for f in found:
        title = render(item(f["code"], **f["p"]))
        det = {**f["detail"], "code": f["code"], "p": f["p"]}
        db.ex("""INSERT INTO insights(fingerprint,kind,device_id,severity,title,detail) VALUES (%s,%s,%s,%s,%s,%s)
                 ON CONFLICT (fingerprint) DO UPDATE SET severity=EXCLUDED.severity,title=EXCLUDED.title,detail=EXCLUDED.detail,last_seen=now(),active=true""",
              (f["fp"], f["kind"], f["dev"], f["sev"], title, db.J(det)))
    db.ex("UPDATE insights SET active=false WHERE active AND last_seen < %s", (t0,))
    db.ex("DELETE FROM insights WHERE NOT active AND last_seen < now() - interval '3 days'")
    return len(found)


# ---------- health score ----------
_up24: dict = {"at": 0.0, "rows": {}}


def uptime_24h() -> dict[int, tuple[float, int]]:
    """Per device: the share of polls it answered in 24 hours and how many polls. Kept for a minute: half a million rows, asked for by almost every page, and a day's average hardly moves."""
    if time.monotonic() - _up24["at"] > 60 or not _up24["rows"]:
        _up24["rows"] = {r["device_id"]: (r["a"], r["n"]) for r in db.q("SELECT device_id, avg(value) a, count(*) n FROM metrics WHERE key='up' AND ts > now() - interval '24 hours' GROUP BY 1")}
        _up24["at"] = time.monotonic()
    return _up24["rows"]


def health_scores():
    av = {i: a for i, (a, _) in uptime_24h().items()}
    cpu = {r["device_id"]: r["value"] for r in db.q("SELECT DISTINCT ON (device_id) device_id, value FROM metrics WHERE key='cpu' AND ts > now() - interval '1 hour' ORDER BY device_id, ts DESC")}
    mem = {r["device_id"]: r["value"] for r in db.q("SELECT DISTINCT ON (device_id) device_id, value FROM metrics WHERE key='mem' AND ts > now() - interval '1 hour' ORDER BY device_id, ts DESC")}
    al = {}
    for r in db.q("SELECT device_id, severity, count(*) n FROM alerts WHERE state<>'resolved' AND suppressed_by IS NULL GROUP BY 1,2"):
        al.setdefault(r["device_id"], {})[r["severity"]] = r["n"]
    out = {}
    for d in db.q("SELECT id, status FROM devices WHERE enabled"):
        i = d["id"]
        s = 100.0
        s -= (1 - av.get(i, 1.0)) * 100 * 0.9
        if d["status"] == "down":
            s -= 35
        s -= max(0, (cpu.get(i, 0) - 70)) * 0.5 + max(0, (mem.get(i, 0) - 80)) * 0.5
        a = al.get(i, {})
        s -= a.get("critical", 0) * 20 + a.get("warning", 0) * 8 + a.get("info", 0) * 2
        out[i] = max(0, round(s))
    return out


# ---------- alert analysis ----------
def _minutes_since(ts):
    return int((time.time() - ts.timestamp()) / 60)


def _neighbor_port_state(adj, devs, did):
    res = []
    for nb, l in adj.get(did, {}).items():
        port = l["a_port"] if l["a_dev"] == nb else l["b_port"]
        r = db.q1("SELECT oper_up FROM interfaces WHERE device_id=%s AND name=%s", (nb, port))
        res.append((nb, port, None if not r else r["oper_up"]))
    return res


def analyze_alert(kind: str, did: int, port: str = "", value=None):
    devs, adj, links = topology.load()
    d = devs[did]
    rts = topology.roots(devs, adj)
    depth, parent = topology.depth_parent(adj, rts) if rts else ({}, {})
    ev, acts, impact, corr, sup = [], [], {"devices": 1, "names": [d["name"]], "sites": [d["site"]]}, [], None
    cause, conf = item("cause.generic"), 0.4
    chg = db.q1("SELECT ts FROM device_events WHERE device_id=%s AND kind='config_changed' AND ts > now() - interval '3 hours' ORDER BY ts DESC LIMIT 1", (did,))
    mins = _minutes_since(chg["ts"]) if chg else None
    if kind == "device_down":
        # 1. climb the tree: is something above this device already down?
        up, cur = None, parent.get(did)
        while cur is not None:
            if devs[cur]["status"] == "down":
                up = cur
            cur = parent.get(cur)
        if up is not None:
            a = db.q1("SELECT id FROM alerts WHERE device_id=%s AND kind='device_down' AND state<>'resolved' ORDER BY id LIMIT 1", (up,))
            cause, conf = item("cause.upstream_down", dev=devs[up]["name"]), 0.93
            if a:
                ev.append(item("ev.upstream_alert", id=a["id"], dev=devs[up]["name"]))
                corr, sup = [a["id"]], a["id"]
            acts.append(item("act.wait_upstream", dev=devs[up]["name"]))
        else:
            nbs = _neighbor_port_state(adj, devs, did)
            down_nb = [x for x in nbs if x[2] is False]
            up_nb = [x for x in nbs if x[2] is True]
            site_down = [x for x in devs.values() if x["site"] == d["site"] and x["enabled"] and x["status"] == "down"]
            site_all = [x for x in devs.values() if x["site"] == d["site"] and x["enabled"]]
            if down_nb:
                nb, p, _ = down_nb[0]
                cause, conf = item("cause.link_down", dev=devs[nb]["name"], port=p), 0.82
                ev.append(item("ev.neighbor_port_down", dev=devs[nb]["name"], port=p))
                acts += [item("act.check_power", site=d["site"]), item("act.check_cable", dev=devs[nb]["name"], port=p)]
            elif len(site_all) >= 2 and len(site_down) == len(site_all):
                cause, conf = item("cause.site_isolated", site=d["site"]), 0.76
                acts += [item("act.check_power", site=d["site"])]
            elif up_nb:
                nb, p, _ = up_nb[0]
                cause, conf = item("cause.link_up_no_response", dev=devs[nb]["name"]), 0.6
                ev.append(item("ev.neighbor_port_up", dev=devs[nb]["name"], port=p))
                acts += [item("act.console"), item("act.review_acl")]
            else:
                cause, conf = item("cause.unknown_down"), 0.35
                ev.append(item("ev.no_neighbors"))
                acts += [item("act.console"), item("act.check_power", site=d["site"])]
            if len(site_down) >= 2 and not (len(site_all) >= 2 and len(site_down) == len(site_all) and not down_nb):
                ev.append(item("ev.site_all_down", n=len(site_down), site=d["site"]))
        if up is None and topology.is_isp(d):  # the far end is the provider's: our team has no cable, rack or console there
            acts = [item("act.check_isp", site=d["site"])]
        cut = topology.blast(adj, rts, did) if rts else []
        if cut:
            ev.append(item("ev.blast", n=len(cut)))
            impact = {"devices": 1 + len(cut), "names": [d["name"]] + [devs[c]["name"] for c in cut[:15]], "sites": sorted({d["site"]} | {devs[c]["site"] for c in cut})}
        if chg:
            ev.append(item("ev.recent_change", min=mins))
            acts.append(item("act.review_change"))
            conf = min(0.95, conf + 0.05)
    elif kind in ("high_cpu", "high_latency", "high_mem"):
        key = {"high_cpu": "cpu", "high_latency": "ping_ms", "high_mem": "mem"}[kind]
        s = [v for _, v in series(did, key, 26)]
        z = robust_z(s, 6, 1.0)
        if z:
            ev.append(item("ev.metric_vs_baseline", metric={"cpu": "CPU", "ping_ms": "Latency", "mem": "Memory"}[key], value=f"{z[2]:.0f}" + (" ms" if key == "ping_ms" else "%"), base=f"{z[1]:.0f}" + (" ms" if key == "ping_ms" else "%")))
        top = db.q1("SELECT key, value FROM metrics WHERE device_id=%s AND key LIKE 'if:%%:util' AND ts > now() - interval '10 minutes' ORDER BY value DESC LIMIT 1", (did,))
        tz = robust_z([v for _, v in series(did, "traffic_bps", 26)], 6, 1.0)
        if top:
            ev.append(item("ev.top_port", port=top["key"][3:-5], util=f"{top['value']:.0f}"))
        if kind == "high_cpu":
            if chg:
                cause, conf = item("cause.cpu_change", min=mins), 0.8
                ev.append(item("ev.recent_change", min=mins))
                acts += [item("act.compare_config"), item("act.review_change")]
            elif tz and tz[0] > 3:
                cause, conf = item("cause.cpu_traffic"), 0.72
                acts += [item("act.find_talker")]
            else:
                cause, conf = item("cause.cpu_unknown"), 0.5
                acts += [item("act.check_process")]
        elif kind == "high_latency":
            if top and top["value"] > float(settings.get("util_warn_pct")):
                cause, conf = item("cause.latency_congestion", port=top["key"][3:-5], util=f"{top['value']:.0f}"), 0.78
                acts += [item("act.find_talker"), item("act.add_capacity")]
            elif chg:
                cause, conf = item("cause.latency_change", min=mins), 0.75
                ev.append(item("ev.recent_change", min=mins))
                acts += [item("act.compare_config"), item("act.review_change")]
            else:
                cause, conf = item("cause.latency_unknown"), 0.4
                acts += [item("act.check_isp", site=d["site"]) if topology.is_isp(d) else item("act.inspect_logs")]
            loss = latest(did, "loss")
            if loss:
                ev.append(item("ev.loss", value=f"{loss:.0f}"))
        else:
            cause, conf = item("cause.mem_high"), 0.55
            acts += [item("act.check_process")]
    elif kind in ("if_down", "high_util"):
        if kind == "if_down":
            cause, conf = item("cause.if_down", port=port), 0.7
            acts += [item("act.check_cable", dev=d["name"], port=port)]
            for nb, l in adj.get(did, {}).items():
                lp = l["a_port"] if l["a_dev"] == did else l["b_port"]
                if lp == port:
                    ev.append(item("ev.neighbor_port_down", dev=devs[nb]["name"], port=port))
                    impact = {"devices": 2, "names": [d["name"], devs[nb]["name"]], "sites": sorted({d["site"], devs[nb]["site"]})}
        else:
            cause, conf = item("cause.util_high", port=port, util=f"{float(value or 0):.0f}"), 0.8
            acts += [item("act.find_talker"), item("act.add_capacity")]
    elif kind == "packet_loss":
        top = db.q1(
            """SELECT name, bw_bps, bps FROM (
                   SELECT i.name, i.bw_bps,
                          greatest(
                              coalesce((SELECT avg(value) FROM metrics m WHERE m.device_id=i.device_id AND m.key='if:'||i.name||':in' AND m.ts > now() - interval '15 minutes'), 0),
                              coalesce((SELECT avg(value) FROM metrics m WHERE m.device_id=i.device_id AND m.key='if:'||i.name||':out' AND m.ts > now() - interval '15 minutes'), 0)
                          ) AS bps
                   FROM interfaces i WHERE i.device_id=%s AND i.flagged AND i.bw_bps > 0
               ) x ORDER BY x.bps / x.bw_bps DESC LIMIT 1""",
            (did,),
        )
        if top and top["bps"] / top["bw_bps"] * 100 >= float(settings.get("util_warn_pct")):
            u = top["bps"] / top["bw_bps"] * 100
            cause, conf = item("cause.loss_congestion", port=top["name"]), 0.8
            ev.append(item("ev.flagged_busy", port=top["name"], util=f"{u:.0f}"))
            acts += [item("act.find_talker"), item("act.add_capacity")]
        else:
            isp = topology.is_isp(d)
            cause, conf = item("cause.loss_line" if isp else "cause.loss_lan"), 0.6
            acts += [item("act.check_isp", site=d["site"]), item("act.open_isp_ticket")] if isp else [item("act.check_cable", dev=d["name"], port=top["name"] if top else "")]
        if value:
            ev.append(item("ev.loss", value=f"{float(value):.0f}"))
        if chg:
            ev.append(item("ev.recent_change", min=mins))
            acts.append(item("act.review_change"))
    peers = db.q1("SELECT count(*) n FROM alerts a JOIN devices x ON x.id=a.device_id WHERE x.site=%s AND a.device_id<>%s AND a.state<>'resolved' AND a.suppressed_by IS NULL", (d["site"], did))
    if peers and peers["n"] and d["site"]:
        ev.append(item("ev.site_peers", n=peers["n"], site=d["site"]))
    lg = db.q1("SELECT count(*) n, count(*) FILTER (WHERE severity <= 2) c FROM events WHERE device_id=%s AND ts > now() - interval '30 minutes'", (did,))
    if lg and lg["n"]:
        ev.append(item("ev.recent_events", n=lg["n"], c=lg["c"]))
    if not acts:
        acts.append(item("act.inspect_logs"))
    return {"cause": cause, "confidence": round(conf, 2), "evidence": ev, "impact": impact, "actions": acts, "correlated": corr}, sup
