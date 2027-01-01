"""Polling loop: ICMP + SNMP, alert rules,
and the scheduled jobs (analysis, backups, topology discovery, retention)."""
import threading, time, traceback, datetime as dt
from concurrent.futures import ThreadPoolExecutor
from . import alerting, backup, calm, clients, config, i18n, ifaces, db, duty, insight, logdaily, netutil, notify, portinfo, porttrack, settings, snmp, security, topology

log = config.log
_prev: dict = {}
_calm = calm.Calm()
beat = [time.time()]  # when the last round of polling finished
_state_lock = threading.Lock()
_stop = threading.Event()
_last = {"analysis": 0, "backup": 0, "discovery": 0, "retention": 0}
OID = dict(sysdescr="1.3.6.1.2.1.1.1.0", sysoid="1.3.6.1.2.1.1.2.0", uptime="1.3.6.1.2.1.1.3.0", sysname="1.3.6.1.2.1.1.5.0",
           ifname="1.3.6.1.2.1.31.1.1.1.1", ifdescr="1.3.6.1.2.1.2.2.1.2", ifalias="1.3.6.1.2.1.31.1.1.1.18", ifhs="1.3.6.1.2.1.31.1.1.1.15",
           ifmac="1.3.6.1.2.1.2.2.1.6", ifadmin="1.3.6.1.2.1.2.2.1.7", ifoper="1.3.6.1.2.1.2.2.1.8", hcin="1.3.6.1.2.1.31.1.1.1.6",
           hcout="1.3.6.1.2.1.31.1.1.1.10", inerr="1.3.6.1.2.1.2.2.1.14", outerr="1.3.6.1.2.1.2.2.1.20",
           hrcpu="1.3.6.1.2.1.25.3.3.1.2", hrtype="1.3.6.1.2.1.25.2.3.1.2", hrsize="1.3.6.1.2.1.25.2.3.1.5", hrused="1.3.6.1.2.1.25.2.3.1.6",
           ucdidle="1.3.6.1.4.1.2021.11.11.0",
           entname="1.3.6.1.2.1.47.1.1.1.1.7", sentype="1.3.6.1.2.1.99.1.1.1.1", senscale="1.3.6.1.2.1.99.1.1.1.2",
           senprec="1.3.6.1.2.1.99.1.1.1.3", senval="1.3.6.1.2.1.99.1.1.1.4", senstat="1.3.6.1.2.1.99.1.1.1.5")
RAM = "1.3.6.1.2.1.25.2.1.2"
_SEN_SCALE = {1: 1e-24, 2: 1e-21, 3: 1e-18, 4: 1e-15, 5: 1e-12, 6: 1e-9, 7: 1e-6, 8: 1e-3, 9: 1.0, 10: 1e3, 11: 1e6, 12: 1e9}
_SEN_TYPE = {3: ("power", "V"), 4: ("power", "V"), 5: ("power", "A"), 6: ("power", "W"), 8: ("temp", "°C"), 9: ("humidity", "%"), 10: ("fan", "RPM")}


def collect_sensors(dev, c):
    """Poll RFC 3433 ENTITY-SENSOR-MIB for temperature, fan, power/PSU and SFP optical DOM."""
    try:
        vals = snmp.table(dev["ip"], c, OID["senval"])
        if not vals:
            return
        types = snmp.table(dev["ip"], c, OID["sentype"]) or {}
        scales = snmp.table(dev["ip"], c, OID["senscale"]) or {}
        precs = snmp.table(dev["ip"], c, OID["senprec"]) or {}
        stats = snmp.table(dev["ip"], c, OID["senstat"]) or {}
        names = snmp.table(dev["ip"], c, OID["entname"]) or {}
        for idx, raw_v in vals.items():
            tcode = snmp.to_int(types.get(idx), 0)
            kind, unit = _SEN_TYPE.get(tcode, ("other", ""))
            nm = (names.get(idx) or f"Sensor {idx}").strip()[:120]
            if any(k in nm.lower() for k in ("sfp", "xfp", "qsfp", "optic", "rx power", "tx power", "dom", "bias", "transceiver")):
                kind = "optical"
                if tcode == 6 and not unit:
                    unit = "W"
            if kind == "other":
                continue
            sc = _SEN_SCALE.get(snmp.to_int(scales.get(idx), 9), 1.0)
            pr = snmp.to_int(precs.get(idx), 0)
            val = float(snmp.to_int(raw_v, 0)) * sc * (10.0 ** (-pr) if -8 <= pr <= 8 else 1.0)
            if kind == "optical" and unit == "W" and val > 0:
                import math
                val = round(10.0 * math.log10(val * 1000.0), 2)
                unit = "dBm"
            else:
                val = round(val, 2)
            st_code = snmp.to_int(stats.get(idx), 1)
            st = "ok" if st_code == 1 else "down" if st_code == 3 else "unknown"
            if kind == "temp" and val >= 75:
                st = "down"
            elif kind == "temp" and val >= 60:
                st = "warn"
            elif kind == "optical" and unit == "dBm" and (val < -25 or val > 3):
                st = "warn"
            db.ex("""INSERT INTO device_sensors(device_id,idx,kind,name,value,unit,status,updated_at)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,now())
                     ON CONFLICT (device_id,idx) DO UPDATE SET kind=EXCLUDED.kind,name=EXCLUDED.name,value=EXCLUDED.value,unit=EXCLUDED.unit,status=EXCLUDED.status,updated_at=now()""",
                  (dev["id"], str(idx), kind, nm, val, unit, st))
    except snmp.SnmpError:
        pass


def event(did, kind, detail, data=None):
    db.ex("INSERT INTO device_events(device_id,kind,detail,data) VALUES (%s,%s,%s,%s)", (did, kind, detail, db.J(data or {})))


def cred(cid):
    if not cid:
        return None
    r = db.q1("SELECT data_enc FROM credentials WHERE id=%s", (cid,))
    if not r:
        return None
    try:
        return security.dec(r["data_enc"])
    except Exception:
        raise snmp.SnmpError("SNMP credential cannot be decrypted (SECRET_KEY changed?). Re-enter it in Admin > Credentials.")


# ---------- real devices ----------
def snmp_collect(dev, c, profile, tick):
    ip, out = dev["ip"], {}
    info = snmp.get(ip, c, [OID["uptime"], OID["sysname"]] + ([OID["sysdescr"], OID["sysoid"]] if tick % 20 == 0 or not dev["sys_descr"] else []))
    out["uptime_s"] = snmp.to_int(info.get(OID["uptime"], 0)) // 100
    for k, v in info.items():
        if k == OID["sysname"]:
            out["sys_name"] = v
        elif k == OID["sysdescr"]:
            out["sys_descr"] = v[:500]
            if snmp.model_of(v) and (not dev.get("model") or "Platform Software" in dev["model"]):
                out["model"] = snmp.model_of(v)
        elif k == OID["sysoid"]:
            out["sys_oid"] = v
    oper = snmp.table(ip, c, OID["ifoper"])
    inv = tick % 10 == 0 or not db.q1("SELECT 1 FROM interfaces WHERE device_id=%s LIMIT 1", (dev["id"],))
    if inv:
        names = snmp.table(ip, c, OID["ifname"]) or {}
        descr = snmp.table(ip, c, OID["ifdescr"]) or {}
        alias = snmp.table(ip, c, OID["ifalias"]) or {}
        hs = snmp.table(ip, c, OID["ifhs"]) or {}
        macs = snmp.table(ip, c, OID["ifmac"]) or {}
        admin = snmp.table(ip, c, OID["ifadmin"]) or {}
        for idx in oper:
            nm = names.get(idx) or descr.get(idx) or f"if{idx}"
            db.ex("""INSERT INTO interfaces(device_id,if_index,name,descr,alias,speed_bps,mac,admin_up,oper_up,updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,now())
                     ON CONFLICT (device_id,if_index) DO UPDATE SET name=EXCLUDED.name,descr=EXCLUDED.descr,alias=EXCLUDED.alias,speed_bps=EXCLUDED.speed_bps,mac=EXCLUDED.mac,admin_up=EXCLUDED.admin_up,oper_up=EXCLUDED.oper_up,updated_at=now()""",
                  (dev["id"], int(idx), nm, descr.get(idx, ""), alias.get(idx, "")[:200], snmp.to_int(hs.get(idx)) * 1_000_000, snmp.mac(macs.get(idx, "")), admin.get(idx, "1").startswith("up") or admin.get(idx, "1").startswith("1"), oper[idx].startswith("up") or oper[idx].startswith("1")))
        porttrack.speeds(dev, [(int(i), names.get(i) or descr.get(i) or f"if{i}", snmp.to_int(hs.get(i)) * 1_000_000) for i in oper if oper[i].startswith(("up", "1"))])
        collect_sensors(dev, c)
    if portinfo.due(dev["id"]):
        try:
            portinfo.refresh(dev, c)
        except Exception as e:  # extra knowledge about ports must never cost a poll
            log.warning("port details of %s: %s", dev["name"], e)
    hin, hout = snmp.table(ip, c, OID["hcin"]), snmp.table(ip, c, OID["hcout"])
    ierr = snmp.table(ip, c, OID["inerr"])
    now = time.time()
    ifs = {r["if_index"]: r for r in db.q("SELECT if_index,name,speed_bps,bw_bps,admin_up,flagged FROM interfaces WHERE device_id=%s", (dev["id"],))}
    ports, total = [], 0.0
    for idx, st in oper.items():
        i = int(idx)
        up = st.startswith("up") or st.startswith("1")
        r = ifs.get(i)
        if not r:
            continue
        o = {"name": r["name"], "oper": up, "admin": r["admin_up"], "flagged": r["flagged"]}
        if idx in hin and idx in hout:
            a, b = snmp.to_int(hin[idx]), snmp.to_int(hout[idx])
            with _state_lock:
                p = _prev.get((dev["id"], i))
                _prev[(dev["id"], i)] = (now, a, b)
            if p and now > p[0] and a >= p[1] and b >= p[2]:  # skip delta on reboot / counter reset
                dtm = now - p[0]
                ra, rb = (a - p[1]) * 8 / dtm, (b - p[2]) * 8 / dtm
                o.update(inb=ra, outb=rb, util=(max(ra, rb) / (r["bw_bps"] or r["speed_bps"]) * 100) if (r["bw_bps"] or r["speed_bps"]) else 0.0, err=float(snmp.to_int(ierr.get(idx, 0))))
                total += ra + rb
        ports.append(o)
    out["ports"] = ports
    out["traffic_bps"] = total
    cpu_oid = profile.get("cpu_oid") if profile else ""
    vals = []
    for oid in ([cpu_oid] if cpu_oid else []) + [OID["hrcpu"]]:
        try:
            vals = [snmp.to_int(v, -1) for _, v in snmp.walk(ip, c, oid)]
            vals = [v for v in vals if 0 <= v <= 100]
        except snmp.SnmpError:
            vals = []
        if vals:
            break
    if not vals:
        try:
            idle = snmp.get(ip, c, [OID["ucdidle"]]).get(OID["ucdidle"])
            vals = [100 - snmp.to_int(idle)] if idle else []
        except snmp.SnmpError:
            pass
    if vals:
        out["cpu"] = sum(vals) / len(vals)
    try:
        types, size, used = snmp.table(ip, c, OID["hrtype"]), snmp.table(ip, c, OID["hrsize"]), snmp.table(ip, c, OID["hrused"])
        for idx, t in types.items():
            if t.strip(".") == RAM and snmp.to_int(size.get(idx)) > 0:
                out["mem"] = snmp.to_int(used.get(idx)) / snmp.to_int(size[idx]) * 100
                break
    except snmp.SnmpError:
        pass
    return out


def poll_real(dev, tick):
    ok, ms, loss = netutil.ping(dev["ip"])
    if not ok and dev.get("check_port"):  # PCs and cameras often drop ICMP, so the service port decides
        r = netutil.tcp_check(dev["ip"], dev["check_port"])
        if r["open"]:
            ok, ms, loss = True, r["ms"], 0.0
    s = {"reachable": ok, "ping_ms": ms, "loss": loss}
    try:
        c = cred(dev["snmp_cred"])
    except snmp.SnmpError as e:
        s["snmp_error"] = str(e)
        return s
    if ok and c:
        prof = db.q1("SELECT cpu_oid FROM os_profiles WHERE key=%s", (dev["os_profile"],))
        try:
            s.update(snmp_collect(dev, c, prof, tick))
        except snmp.SnmpError as e:
            s["snmp_error"] = str(e)
    return s


# ---------- one device ----------
def apply(dev, s):
    """Store a sample, derive status, return (status, rows)."""
    st_old = dev["status"]
    fails = 0 if s["reachable"] else dev["fail_count"] + 1
    thr = int(settings.get("fail_threshold"))
    if s["reachable"]:
        warn = (s.get("cpu") or 0) > float(settings.get("cpu_warn")) or (s.get("mem") or 0) > float(settings.get("mem_warn")) or (s.get("ping_ms") or 0) > float(settings.get("latency_warn_ms"))
        status = "warn" if warn else "up"
    else:
        status = "down" if fails >= thr else st_old if st_old != "unknown" else "unknown"
    now = dt.datetime.now(dt.timezone.utc)
    rows = [(now, dev["id"], "up", 1.0 if s["reachable"] else 0.0)]
    if s["reachable"]:
        for k in ("ping_ms", "loss", "cpu", "mem", "traffic_bps"):
            if s.get(k) is not None:
                rows.append((now, dev["id"], k, float(s[k])))
        for p in s.get("ports", []):
            if "inb" in p and p["flagged"] and not ifaces.fast_on():  # history only for flagged ports; the fast loop records them while it is on
                k = "if:" + p["name"]
                rows += [(now, dev["id"], k + ":in", float(p["inb"])), (now, dev["id"], k + ":out", float(p["outb"])), (now, dev["id"], k + ":util", float(p["util"])), (now, dev["id"], k + ":err", float(p.get("err", 0)))]
    upd = dict(status=status, fail_count=fails, last_poll=now)
    if s["reachable"]:
        upd["last_seen"] = now
    for k in ("uptime_s", "sys_name", "sys_descr", "sys_oid", "model"):
        if s.get(k) not in (None, ""):
            upd[k] = s[k]
    sets = ",".join(f"{k}=%s" for k in upd)
    db.ex(f"UPDATE devices SET {sets} WHERE id=%s", list(upd.values()) + [dev["id"]])
    if (st_old == "down") != (status == "down") and st_old != "unknown":
        event(dev["id"], "status", f"{st_old} -> {status}")
    if s.get("ports"):
        porttrack.state(dev, [p for p in s["ports"] if db.q("UPDATE interfaces SET oper_up=%s WHERE device_id=%s AND name=%s AND oper_up IS DISTINCT FROM %s RETURNING id", (p["oper"], dev["id"], p["name"], p["oper"]))])
    return status, rows


# ---------- alerts ----------
def _alert_title(kind, d, port="", value=None):
    from .i18n import item, render
    return render(item("alert." + kind, dev=d["name"], port=port, value=f"{value:.0f}" if isinstance(value, (int, float)) else value))


def minutes(key: str) -> float:
    return max(0.0, float(settings.get(key))) * 60


def want(dev, s, status, now=None):
    """What is wrong with this device right now: [(fingerprint, kind, port, severity, value, seconds it has to last before an alert opens)].
    Measurements are judged over a few minutes (calm.py): one lost ping or one slow answer is not a problem."""
    did, w, now = dev["id"], [], now or time.time()
    if not s["reachable"]:
        return [(f"dev:{did}:device_down", "device_down", "", "critical", None, minutes("alert_down_min"))]
    win = max(60.0, minutes("alert_window_min"))
    lvl = lambda key, val, how="median": _calm.level((did, key), val, now, win, how) or 0
    cpu, mem, ms, loss = lvl("cpu", s.get("cpu")), lvl("mem", s.get("mem")), lvl("ping_ms", s.get("ping_ms")), lvl("loss", s.get("loss"), "mean")
    if cpu >= float(settings.get("cpu_warn")):
        w.append((f"dev:{did}:high_cpu", "high_cpu", "", "critical" if cpu >= float(settings.get("cpu_crit")) else "warning", cpu, 0))
    if mem >= float(settings.get("mem_warn")):
        w.append((f"dev:{did}:high_mem", "high_mem", "", "warning", mem, 0))
    if ms >= float(settings.get("latency_warn_ms")):
        w.append((f"dev:{did}:high_latency", "high_latency", "", "warning", ms, 0))
    if loss >= float(settings.get("loss_warn_pct")):
        w.append((f"dev:{did}:packet_loss", "packet_loss", "", "warning", loss, 0))
    linked = None
    for p in s.get("ports", []):
        if linked is None:
            linked = {x for l in db.q("SELECT a_dev,a_port,b_port FROM links WHERE a_dev=%s OR b_dev=%s", (did, did)) for x in ((l["a_port"],) if l["a_dev"] == did else (l["b_port"],))}
        if p["name"] in linked and p["admin"] and not p["oper"]:
            w.append((f"dev:{did}:if_down:{p['name']}", "if_down", p["name"], "warning", None, minutes("alert_down_min")))
        u = lvl("util:" + p["name"], p.get("util")) if p.get("util") is not None else 0
        if u >= float(settings.get("util_warn_pct")):
            w.append((f"dev:{did}:high_util:{p['name']}", "high_util", p["name"], "critical" if u >= float(settings.get("util_crit_pct")) else "warning", u, 0))
    return w


def reconcile(dev, w, now=None):
    """Open, refresh and close the alerts of one device. Who gets told is decided in announce(), once the cause is known."""
    now, regroup = now or time.time(), minutes("alert_regroup_min")
    rows = {r["fingerprint"]: r for r in db.q("SELECT id,fingerprint,port,reopened FROM alerts WHERE device_id=%s AND state<>'resolved' AND fingerprint LIKE 'dev:%%'", (dev["id"],))}
    active = {x[0] for x in w}
    for fp, kind, port, sev, val, after in w:
        lasted = _calm.seen(fp, now)
        if fp in rows:
            db.ex("UPDATE alerts SET updated_at=now(), value=%s, severity=%s, title=%s WHERE id=%s", (val, sev, _alert_title(kind, dev, port, val), rows[fp]["id"]))
        elif lasted >= after:
            alerting.open_alert(dev, kind, sev, _alert_title(kind, dev, port, val), fp, val, port, notify_now=False, regroup_s=regroup)
    for fp, r in rows.items():
        if fp not in active and _calm.clear(fp, now) >= calm.hold(r["reopened"], max(minutes("alert_close_min"), 0), regroup):
            _calm.forget(fp)
            db.ex("UPDATE alerts SET state='resolved', resolved_at=now(), updated_at=now() WHERE id=%s", (r["id"],))
            a = db.q1("SELECT a.*, d.name dn FROM alerts a JOIN devices d ON d.id=a.device_id WHERE a.id=%s", (r["id"],))
            if a["suppressed_by"] is None and a["notified"]:
                notify.dispatch(a, a["dn"], "resolved")
    for fp in [f for f in list(_calm.bad) if f.startswith(f"dev:{dev['id']}:") and f not in active]:
        _calm.clear(fp, now)


def announce():
    """Tell the channels about alerts nobody was told about yet. One that is explained by another alert stays quiet, and is told later if that explanation falls away while it is still wrong.
    Loss and latency wait a minute, because the same trouble often shows up on many devices one after the other."""
    from . import analyzer
    for a in db.q("""SELECT a.*, d.name dn FROM alerts a JOIN devices d ON d.id=a.device_id WHERE a.state<>'resolved' AND NOT a.notified AND a.suppressed_by IS NULL AND a.fingerprint LIKE 'dev:%'
                     AND (a.kind NOT IN ('packet_loss','high_latency') OR coalesce(a.last_opened,a.opened_at) < now() - interval '1 minute') ORDER BY a.id"""):
        if a["fingerprint"] not in _calm.bad:
            continue  # it is already over and only waits to be closed
        db.ex("UPDATE alerts SET notified=true WHERE id=%s", (a["id"],))
        notify.dispatch(a, a["dn"], "flapping" if a["reopened"] >= calm.FLAPS else "opened")
        try:
            analyzer.trigger_alert_diagnostics_async(a["id"])
        except Exception:
            log.info("diagnostics did not start for alert %s", a["id"])


def analyze_open():
    """Run root-cause analysis on open alerts. Done after the whole cycle so every device status is current."""
    out = []
    for a in db.q("SELECT * FROM alerts WHERE state<>'resolved' AND fingerprint LIKE 'dev:%' ORDER BY id"):
        try:
            an, sup = insight.analyze_alert(a["kind"], a["device_id"], a["port"], a["value"])
        except Exception:
            log.warning("analysis failed: %s", traceback.format_exc())
            continue
        out.append((a, an, sup))
    n = db.q1("SELECT count(DISTINCT site) n FROM devices WHERE enabled AND site<>''")["n"]
    at = {d["id"]: d for d in db.q("SELECT id,site,role,name FROM devices WHERE id = ANY(%s)", (list({a["device_id"] for a, _, _ in out}),))}
    grp = calm.shared([{"id": a["id"], "kind": a["kind"], "site": at[a["device_id"]]["site"], "role": at[a["device_id"]]["role"], "suppressed": sup, "opened": a["last_opened"] or a["opened_at"]} for a, _, sup in out if a["device_id"] in at], n)
    who: dict = {}
    for a, _, _ in out:
        if a["id"] in grp:
            who.setdefault(grp[a["id"]][0], []).append(at[a["device_id"]])
    for a, an, sup in out:
        head, why = grp.get(a["id"], (None, ""))
        if head and head != a["id"]:
            sup = head
        elif head:  # this one speaks for all of them
            sites = sorted({d["site"] for d in who[head]})
            isp = topology.is_isp(at[a["device_id"]])
            own = [x for x in an.get("actions", []) if x["code"] not in ("act.check_isp", "act.open_isp_ticket")] or [i18n.item("act.check_power", site=sites[0])]
            an = {**an, "cause": i18n.item("cause.shared_net", n=len(sites)) if why == "net" else i18n.item("cause.shared_isp" if isp else "cause.shared_site", n=len(who[head]), site=sites[0]), "confidence": .8,
                  "actions": [i18n.item("act.check_node_path")] if why == "net" else [i18n.item("act.check_isp", site=sites[0])] if isp else own,
                  "impact": {"devices": len(who[head]), "names": [d["name"] for d in who[head]], "sites": sites}}
        db.ex("UPDATE alerts SET analysis=%s, suppressed_by=%s WHERE id=%s", (db.J(an), sup, a["id"]))
    return [a["id"] for a, _, _ in out]


def poll_one(dev, tick):
    try:
        s = poll_real(dev, tick)
        status, rows = apply(dev, s)
        db.copy_rows("metrics (ts,device_id,key,value)", rows)
        return dev, s, status
    except Exception:
        log.warning("poll %s failed: %s", dev["name"], traceback.format_exc())
        return None


_tick = [0]


def cycle():
    _tick[0] += 1
    devs = db.q("SELECT * FROM devices WHERE enabled ORDER BY id")
    with ThreadPoolExecutor(max_workers=24) as ex:
        results = [r for r in ex.map(lambda d: poll_one(d, _tick[0]), devs) if r]
    for dev, s, status in results:
        reconcile(dev, want(dev, s, status))
    try:
        ifaces.autoflag()
    except Exception:
        log.warning("autoflag failed: %s", traceback.format_exc())
    analyze_open()
    announce()


def maybe_jobs():
    from . import analyzer, cmdb, configure, discovery, flow, foreign, monitor, rollup, siem
    now = time.time()
    if now - _last["analysis"] > float(settings.get("analysis_interval_min")) * 60:
        _last["analysis"] = now
        insight.run_analysis()
        try:
            analyzer.analyze_logs()
        except Exception:
            log.warning("log analyzer failed: %s", traceback.format_exc())
        try:
            configure.check_drift()
        except Exception:
            log.warning("config drift check failed: %s", traceback.format_exc())
    if now - _last["backup"] > float(settings.get("backup_interval_hours")) * 3600:
        _last["backup"] = now
        threading.Thread(target=configure.backup_all, kwargs=dict(user="scheduler", source="scheduled"), daemon=True).start()
    if now - _last["discovery"] > float(settings.get("discovery_interval_hours")) * 3600:
        _last["discovery"] = now
        threading.Thread(target=discovery.discover_links, daemon=True).start()
    try:
        backup.scheduled()
    except Exception:
        log.warning("scheduled backup failed: %s", traceback.format_exc())
    if now - _last.get("clients", 0) > float(settings.get("client_poll_seconds")):
        _last["clients"] = now
        threading.Thread(target=_quiet, args=("clients", lambda: (clients.poll(), foreign.learn())), daemon=True).start()
    if now - _last.get("flow", 0) > 300:
        _last["flow"] = now
        try:
            flow.analyze()
        except Exception:
            log.warning("flow analysis failed: %s", traceback.format_exc())
    if now - _last.get("siem_purge", 0) > 21600:  # every 6 hours: keep events & soc_events lean without waiting 24h
        _last["siem_purge"] = _last["log_today"] = now
        threading.Thread(target=_quiet, args=("log summary and purge", siem.purge), daemon=True).start()  # counting millions of rows must not hold up polling
    if now - _last.get("log_today", 0) > 3600:
        _last["log_today"] = now
        alerting.resolve_stale("port:", 86400)  # a changed port has no all clear of its own; it stays in the port history
        threading.Thread(target=_quiet, args=("log summary of today", lambda: logdaily.run(1, False)), daemon=True).start()
        alerting.resolve_stale("new:", 86400)
    if now - _last.get("rollup", 0) > 3600:
        _last["rollup"] = now
        threading.Thread(target=_quiet, args=("daily availability", rollup.run), daemon=True).start()
    if now - _last["retention"] > 86400:
        _last["retention"] = now
        from . import reports
        for job in (flow.purge, monitor.purge, cmdb.warranty_check, topology.infer_links, cmdb.pull_all_daily, reports.scheduled_sla):
            try:
                job()
            except Exception:
                log.warning("daily job %s failed: %s", job.__name__, traceback.format_exc())
        days = int(settings.get("retention_days"))
        db.purge_batched("metrics", "ts < now() - (%s * interval '1 day')", (days,))
        db.purge_batched("metrics", "NOT EXISTS (SELECT 1 FROM devices d WHERE d.id = metrics.device_id)")
        db.purge_batched("device_events", "ts < now() - interval '90 days'")
        porttrack.purge()
        foreign.purge()
        rollup.purge()
        db.purge_batched("client_counts", "ts < now() - interval '90 days'")
        db.purge_batched("wifi_counts", "ts < now() - interval '90 days'")
        db.purge_batched("config_jobs", "started_at < now() - interval '180 days'")
        db.purge_batched("alerts", "state = 'resolved' AND resolved_at < now() - interval '180 days'")
        db.purge_batched("audit", "ts < now() - interval '400 days'")


def _quiet(name, job):
    try:
        job()
    except Exception:
        log.warning("%s failed: %s", name, traceback.format_exc())


def loop():
    time.sleep(3)
    _last["analysis"] = time.time() - 10**6  # first analysis right after the first cycle
    _last["backup"] = time.time()
    _last["discovery"] = time.time() - float(settings.get("discovery_interval_hours")) * 3600 + 120
    while not _stop.is_set():
        t0 = time.time()
        try:
            cycle()
            beat[0] = time.time()
            maybe_jobs()
        except Exception:
            log.error("poll cycle failed: %s", traceback.format_exc())
        _stop.wait(max(5, float(settings.get("poll_interval")) - (time.time() - t0)))


def start():
    threading.Thread(target=loop, name="poller", daemon=True).start()


def stop():
    _stop.set()


def poll_now(did: int):
    dev = db.q1("SELECT * FROM devices WHERE id=%s", (did,))
    if not dev:
        return None
    r = poll_one(dev, 0)
    if r:
        reconcile(r[0], want(r[0], r[1], r[2]))
        analyze_open()
        announce()
    return r[1] if r else None
