"""The short reports sent to chat and email: shift, daily, weekly, monthly. Figures come from the same places as the pages of NODE; the words are made in notifytext.report."""
import datetime as dt
from . import db, deliver, duty, monthly, notifytext as T, reports, rollup, settings, topology

W = {
    "id": {"shift": "Laporan Shift Jaringan", "daily": "Laporan Harian Jaringan", "weekly": "Laporan Mingguan Jaringan", "monthly": "Laporan Bulanan Jaringan", "sum": "Ringkasan", "team": "Tim", "next": "Berikutnya", "loc": "Lokasi", "all": "Semua cabang",
           "good": "🟢 Kondisi normal. Semua perangkat merespons.", "mid": "🟡 Perlu perhatian. {x}", "bad": "🔴 Ada gangguan yang belum selesai. {x}", "stilldown": "{n} perangkat masih down.", "unacked": "{n} alert kritis belum ditanggapi.", "below": "Ketersediaan di bawah target.",
           "online": "Perangkat online", "avail": "Ketersediaan", "target": "target {v}%", "isp": "Ketersediaan link ISP", "cuts": "Gangguan", "times": "{n} kali", "total": "total {t}", "none": "Tidak ada", "alerts": "Alert baru", "crit": "{n} kritis", "open": "Alert masih terbuka", "unack": "{n} kritis belum ditanggapi",
           "s_down": "Masih down", "s_long": "Gangguan terlama", "s_sites": "Cabang di bawah target", "s_links": "Link terpadat", "s_again": "Paling sering terganggu", "s_sec": "Keamanan", "s_prot": "Backup dan perubahan", "s_todo": "Perlu ditindaklanjuti", "s_note": "Catatan serah terima", "since": "sejak", "going": "belum pulih",
           "more": "{n} lagi", "normal": "{v}% beban normal, puncak {p}%", "vpn": "Login VPN gagal: {n}", "fw": "Event firewall tercatat: {n}", "ep": "Alert endpoint (Trend Micro) terbuka: {n}", "backup": "Konfigurasi tercadangkan: {a} dari {n} perangkat", "cfg": "Perubahan konfigurasi: {n}", "ports": "Perubahan port: {n}", "newdev": "Perangkat baru terlihat: {n}",
           "checks": "Daily check: {n} butir diisi, {i} bermasalah", "nochecks": "Daily check shift ini belum diisi", "t_ack": "Tanggapi {n} alert kritis yang masih terbuka", "t_down": "Lanjutkan pengecekan {n} perangkat yang masih down", "t_isp": "Koordinasi ke ISP: {x}", "t_bk": "Periksa backup konfigurasi {n} perangkat", "pp": "{d} poin dari periode sebelumnya", "same": "sama dengan periode sebelumnya", "prev": "periode sebelumnya {n}",
           "blind": "NODE sendiri terputus selama {t}; waktu itu tidak dihitung.", "partial": "Ketersediaan dihitung dari data {a} hari, periodenya {n} hari.", "nodata": "Belum ada pengukuran untuk periode ini.", "and": "{a} dan {n} lainnya", "mail": "Berikut ringkasan kondisi jaringan untuk periode {p}. {x}", "times2": "{n} kali, total {t}", "nosite": "Tanpa lokasi", "nolinkdata": "Belum terukur"},
    "en": {"shift": "Network Shift Report", "daily": "Daily Network Report", "weekly": "Weekly Network Report", "monthly": "Monthly Network Report", "sum": "Summary", "team": "Team", "next": "Next", "loc": "Location", "all": "All sites",
           "good": "🟢 Normal. Every device responds.", "mid": "🟡 Needs attention. {x}", "bad": "🔴 There are problems still open. {x}", "stilldown": "{n} devices still down.", "unacked": "{n} critical alerts not acknowledged.", "below": "Availability is below target.",
           "online": "Devices online", "avail": "Availability", "target": "target {v}%", "isp": "ISP link availability", "cuts": "Interruptions", "times": "{n}", "total": "{t} in total", "none": "None", "alerts": "New alerts", "crit": "{n} critical", "open": "Alerts still open", "unack": "{n} critical not acknowledged",
           "s_down": "Still down", "s_long": "Longest interruptions", "s_sites": "Sites below target", "s_links": "Busiest links", "s_again": "Most often interrupted", "s_sec": "Security", "s_prot": "Backups and changes", "s_todo": "To follow up", "s_note": "Handover notes", "since": "since", "going": "not solved",
           "more": "{n} more", "normal": "{v}% normal load, peak {p}%", "vpn": "Failed VPN logins: {n}", "fw": "Firewall events recorded: {n}", "ep": "Open endpoint alerts (Trend Micro): {n}", "backup": "Configurations backed up: {a} of {n} devices", "cfg": "Configuration changes: {n}", "ports": "Port changes: {n}", "newdev": "New devices seen: {n}",
           "checks": "Daily checks: {n} items filled in, {i} with a problem", "nochecks": "The daily checks of this shift were not filled in", "t_ack": "Acknowledge {n} critical alerts that are still open", "t_down": "Keep working on {n} devices that are still down", "t_isp": "Coordinate with the ISP: {x}", "t_bk": "Look at the configuration backup of {n} devices", "pp": "{d} points against the period before", "same": "same as the period before", "prev": "period before {n}",
           "blind": "NODE itself was cut off for {t}; that time is not counted.", "partial": "Availability comes from {a} days of data, the period has {n}.", "nodata": "Nothing was measured in this period.", "and": "{a} and {n} more", "mail": "This is the state of the network for {p}. {x}", "times2": "{n} times, {t} in total", "nosite": "No location", "nolinkdata": "Not measured"},
}


def period(kind: str, now: dt.datetime, tz: float) -> dict:
    """The last period of this kind that is over. from, to (UTC), days (first, last) for everything but a shift."""
    n = T.local(now, tz)
    if kind == "shift":
        shifts = sorted(duty.cfg()[0], key=lambda s: s["start_hour"])
        starts = sorted((n.replace(hour=s["start_hour"], minute=0, second=0, microsecond=0) + dt.timedelta(days=d), s) for d in (-2, -1, 0) for s in shifts) if len({s["start_hour"] for s in shifts}) == len(shifts) else []
        past = [x for x in starts if x[0] <= n]
        (a, s), (b, nx) = past[-2], past[-1]
        return {"from": a, "to": b, "shift": s, "next": nx, "key": f"{a:%Y-%m-%d}/{s['code']}"}
    d = n.date()
    if kind == "daily":
        x = y = d - dt.timedelta(days=1)
    elif kind == "weekly":
        y = d - dt.timedelta(days=d.weekday() + 1)
        x = y - dt.timedelta(days=6)
    else:
        y = d.replace(day=1) - dt.timedelta(days=1)
        x = y.replace(day=1)
    return {"from": rollup.span(x)[0], "to": rollup.span(y)[1], "days": (x, y), "key": str(x)}


def _avail(p: dict, sites: list[str]) -> dict:
    """Availability of everything, of the ISP links, and per site."""
    s, a = ((" AND d.site = ANY(%s)", [sites]) if sites else ("", []))
    if "days" in p:
        rows = db.q(f"SELECT d.site, d.role='interchange' isp, sum(v.polls) n, sum(v.up) up, count(DISTINCT v.day) days FROM avail_daily v JOIN devices d ON d.id=v.device_id WHERE d.enabled AND v.day BETWEEN %s AND %s{s} GROUP BY 1,2", [*p["days"], *a])
    else:
        with db.slow(90):
            rows = db.q(f"SELECT d.site, d.role='interchange' isp, count(*) n, sum(m.value) up, 1 days FROM metrics m JOIN devices d ON d.id=m.device_id WHERE d.enabled AND m.key='up' AND m.ts >= %s AND m.ts < %s{s}{rollup.seen()} GROUP BY 1,2", [p["from"], p["to"], *a])
    tot = lambda l: monthly.pct(float(sum(r["up"] for r in l)), float(sum(r["n"] for r in l)))
    by: dict = {}
    for r in rows:
        by.setdefault(r["site"] or "", []).append(r)
    return {"all": tot(rows), "isp": tot([r for r in rows if r["isp"]]), "days": max((r["days"] for r in rows), default=0), "sites": sorted(((k, tot(l)) for k, l in by.items()), key=lambda x: x[1] if x[1] is not None else 101)}


def _cuts(p: dict, sites: list[str]) -> list[dict]:
    return [c for c in monthly.cuts(p["from"], p["to"]) if not sites or c["site"] in sites]


def _before(kind: str, p: dict) -> dict | None:
    if kind == "shift":
        return None
    a, b = p["days"]
    y = a - dt.timedelta(days=1)
    x = y.replace(day=1) if kind == "monthly" else y - (b - a)
    return {"from": rollup.span(x)[0], "to": rollup.span(y)[1], "days": (x, y)}


def build(kind: str, sites: list[str] | None = None, c: dict | None = None, now: dt.datetime | None = None) -> dict:
    """The model of one report, for everything or for a few sites."""
    c, sites, now = c or deliver.ctx(), list(sites or []), now or dt.datetime.now(dt.timezone.utc)
    lang, tz = c["lang"], c["tz"]
    L, p = W.get(lang) or W["en"], period(kind, now, tz)
    N = lambda v, d=0: T.num(v, lang, d)
    a, b = p["from"], p["to"]
    where, arg = (" AND d.site = ANY(%s)", [sites]) if sites else ("", [])
    la, lb = T.local(a, tz), T.local(b, tz)
    if kind == "shift":
        same = la.date() == lb.date()
        span = f"{T.DAYS[lang][la.weekday()] if lang in T.DAYS else ''} {T.day(la, lang)}, {T.hm(la)} – {'' if same else T.day(lb, lang, False) + ' '}{T.hm(lb)} {T.zone(tz)}"
    elif p["days"][0] == p["days"][1]:
        span = f"{T.DAYS[lang][p['days'][0].weekday()]}, {T.day(p['days'][0], lang)}"
    else:
        span = f"{T.day(p['days'][0], lang, p['days'][0].year != p['days'][1].year)} – {T.day(p['days'][1], lang)}"
    av, cut, pre = _avail(p, sites), _cuts(p, sites), _before(kind, p)
    old = _avail(pre, sites) if pre else None
    # a comparison needs about the same number of measured days
    if old and old["days"] < (p["days"][1] - p["days"][0]).days * .8:
        old = None
    dev = db.q1(f"SELECT count(*) n, count(*) FILTER (WHERE status<>'down') up FROM devices d WHERE enabled{where}", arg)
    down = db.q(f"""SELECT d.name, d.site, d.role, (SELECT max(ts) FROM device_events e WHERE e.device_id=d.id AND e.kind='status' AND e.detail LIKE '%%-> down') since FROM devices d WHERE enabled AND status='down'{where}""", arg)
    down.sort(key=lambda r: r["since"] or a)
    al = db.q1(f"SELECT count(*) n, count(*) FILTER (WHERE a.severity='critical') crit FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.opened_at >= %s AND a.opened_at < %s AND a.suppressed_by IS NULL{where}", [a, b, *arg])
    op = db.q1(f"SELECT count(*) n, count(*) FILTER (WHERE a.severity='critical' AND a.state='open') crit FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.state<>'resolved' AND a.suppressed_by IS NULL{where}", arg)
    target = float(settings.get("sla_target"))
    low = av["all"] is not None and av["all"] < target
    why = " ".join(x for x in (L["stilldown"].format(n=len(down)) if down else "", L["unacked"].format(n=op["crit"]) if op["crit"] else "", L["below"] if low else "") if x)
    state = L["bad"].format(x=why) if down else L["mid"].format(x=why) if why else L["good"]
    mins, pc = sum(x["minutes"] for x in cut), lambda v: "-" if v is None else f"{N(v, 2)}%"
    diff = None if not old or old["all"] is None or av["all"] is None else round(av["all"] - old["all"], 2)
    cmp_ = "" if diff is None else L["same"] if not diff else L["pp"].format(d=("+" if diff > 0 else "−") + N(abs(diff), 2))
    fig = [(L["online"], f"{dev['up']}/{dev['n']}", ""), (L["avail"], pc(av["all"]), ", ".join(x for x in (L["target"].format(v=N(target, 1)), cmp_) if x))]
    if av["isp"] is not None:
        fig.append((L["isp"], pc(av["isp"]), ""))
    fig += [(L["cuts"], L["times"].format(n=len(cut)) if cut else L["none"], L["total"].format(t=T.dur(mins, lang)) if cut else ""),
            (L["alerts"], N(al["n"]), L["crit"].format(n=N(al["crit"])) if al["crit"] else ""), (L["open"], N(op["n"]), L["unack"].format(n=N(op["crit"])) if op["crit"] else "")]

    def more(rows, n):
        return rows[:n] + ([L["more"].format(n=len(rows) - n)] if len(rows) > n else [])

    when = lambda t: f"{T.day(T.local(t, tz), lang, False)} {T.hm(T.local(t, tz))}"
    names = lambda l: l[0] if len(l) == 1 else L["and"].format(a=l[0], n=len(l) - 1)
    sec = [("🔻", L["s_down"], more([f"{r['name']} ({r['site'] or L['nosite']})" + (f", {L['since']} {when(r['since'])} ({T.dur((now - r['since']).total_seconds() / 60, lang)})" if r["since"] else "") for r in down], 10))]

    def cutline(x):
        f, t = T.local(x["from"], tz), T.local(x["end"], tz)
        head = T.hm(f) if kind == "daily" else when(x["from"])
        return f"{x['site'] or L['nosite']}, {head}–{'' if f.date() == t.date() else T.day(t, lang, False) + ' '}{T.hm(t)} ({T.dur(x['minutes'], lang)}{', ' + L['going'] if x['open'] else ''}): {names(x['names'])}"
    sec.append(("⏱️", L["s_long"], [cutline(x) for x in sorted(cut, key=lambda x: -x["minutes"])[:5]]))
    if kind in ("weekly", "monthly"):
        by: dict = {}
        for x in cut:
            by.setdefault(x["site"] or L["nosite"], []).append(x["minutes"])
        sec.append(("🔁", L["s_again"], [f"{k}: {L['times2'].format(n=len(v), t=T.dur(sum(v), lang))}" for k, v in sorted(by.items(), key=lambda x: -len(x[1]))[:5] if len(v) > 1]))
    if not sites or len(sites) > 1:
        sec.append(("📍", L["s_sites"], more([f"{k or L['nosite']}: {pc(v)}" for k, v in av["sites"] if v is not None and v < target], 10)))
    links = []
    if kind != "shift":
        links = db.q(f"""SELECT d.name, l.port, percentile_cont(.5) WITHIN GROUP (ORDER BY l.util_p95) u, max(l.util_max) peak FROM link_daily l JOIN devices d ON d.id=l.device_id WHERE l.day BETWEEN %s AND %s AND l.util_p95 IS NOT NULL{where}
                        GROUP BY 1,2 HAVING percentile_cont(.5) WITHIN GROUP (ORDER BY l.util_p95) >= 50 ORDER BY u DESC LIMIT 5""", [*p["days"], *arg])
        sec.append(("🚦", L["s_links"], [f"{r['name']} {r['port']}: {L['normal'].format(v=N(r['u']), p=N(r['peak']))}" for r in links]))
    s = []
    if not sites:
        vpn = db.q1("SELECT count(*) n FROM soc_events WHERE log_type='globalprotect' AND (action='auth-failed' OR action LIKE '%%fail%%') AND ts >= %s AND ts < %s", (a, b))["n"] if kind in ("shift", "daily") else 0  # raw logs are kept for a short time only
        fw = db.q1("SELECT sum(total)::bigint n FROM log_daily WHERE kind='firewall' AND site='*' AND day BETWEEN %s AND %s", p["days"])["n"] if "days" in p else None
        ep = db.q1("SELECT count(*) n FROM ep_alerts WHERE open")["n"]
        s = [L[k].format(n=N(v)) for k, v in (("vpn", vpn), ("fw", fw), ("ep", ep)) if v]
    sec.append(("🛡️", L["s_sec"], s))
    cnt = lambda sql: db.q1(sql + where, [a, b, *arg])["n"]
    cfg = cnt("SELECT count(*) n FROM device_events e JOIN devices d ON d.id=e.device_id WHERE e.kind='config_changed' AND e.ts >= %s AND e.ts < %s")
    ports = cnt("SELECT count(*) n FROM port_changes c JOIN devices d ON d.id=c.device_id WHERE c.at >= %s AND c.at < %s")
    new = db.q1("SELECT count(*) n FROM known_macs k WHERE status='new' AND first_seen >= %s AND first_seen < %s" + (" AND site = ANY(%s)" if sites else ""), [a, b, *arg])["n"]
    bk = db.q1(f"SELECT count(*) n, count(*) FILTER (WHERE (SELECT max(taken_at) FROM config_snapshots s WHERE s.device_id=d.id) > now() - (%s * interval '1 day')) ok FROM devices d WHERE d.enabled AND d.category='network' AND d.ssh_cred IS NOT NULL{where}",
               [float(settings.get("backup_stale_days")), *arg])
    sec.append(("💾", L["s_prot"], ([L["backup"].format(a=bk["ok"], n=bk["n"])] if bk["n"] and kind != "shift" else []) + [L[k].format(n=N(v)) for k, v in (("cfg", cfg), ("ports", ports), ("newdev", new)) if v]))
    theirs = [r for r in down if topology.is_isp(r)]
    todo = ([L["t_ack"].format(n=op["crit"])] if op["crit"] else []) + ([L["t_isp"].format(x=", ".join(more([r["name"] for r in theirs], 5)))] if theirs else []) + ([L["t_down"].format(n=len(down) - len(theirs))] if len(down) > len(theirs) else []) + ([L["t_bk"].format(n=bk["n"] - bk["ok"])] if kind != "shift" and bk["n"] > bk["ok"] else [])
    meta = [span]
    if kind == "shift":
        shifts, teams, rot = duty.cfg()  # the night shift after midnight belongs to the day before
        duty_day = lambda t0: (t0 - dt.timedelta(hours=shifts[0]["start_hour"])).date()
        team = lambda t0: next((t["label"] for t in teams if duty.code_of(t, duty_day(t0), rot) == duty.shift_of(shifts, t0.hour)["code"]), "-")
        meta = [f"{T.shift_label(p['shift']['name'], lang)}: {span}", f"{L['team']}: {team(la)}. {L['next']}: {team(lb)} ({T.shift_name(p['next']['name'], lang)})"]
        if not sites:
            r = db.q("SELECT status FROM check_results WHERE day=%s AND shift IN (%s,%s)", (duty_day(la), p["shift"]["code"], p["shift"]["name"]))
            todo.append(L["checks"].format(n=len(r), i=sum(x["status"] == "issue" for x in r)) if r else L["nochecks"])
        ho = db.q("SELECT author,summary,actions,site FROM shift_handovers WHERE created_at >= %s AND created_at < %s" + (" AND site = ANY(%s)" if sites else "") + " ORDER BY (priority='high') DESC, created_at DESC LIMIT 5", [a, b + dt.timedelta(minutes=10), *arg])
        sec.append(("📝", L["s_note"], [f"{' '.join(h['summary'].split())[:240]} ({h['author']})" for h in ho]))
    sec.insert(1, ("⚠️", L["s_todo"], todo))
    meta.append(f"{L['loc']}: {', '.join(sites) if sites else L['all']}")
    days = (p["days"][1] - p["days"][0]).days + 1 if "days" in p else 1
    if av["all"] is None:
        meta.append(L["nodata"])
    elif av["days"] < days:
        meta.append(L["partial"].format(a=av["days"], n=days))
    blind = rollup.blind_minutes(a, b)
    if blind >= 1:
        meta.append(L["blind"].format(t=T.dur(float(blind), lang)))
    plain = state.split(" ", 1)[1]
    return {"kind": kind, "title": L[kind], "fig_title": L["sum"], "period": span, "key": p["key"], "meta": meta, "lead": state, "lead_mail": L["mail"].format(p=span, x=plain), "figures": fig, "sections": sec}


def message(kind: str, sites: list[str] | None = None, lang: str = "") -> dict:
    c = deliver.ctx()
    c["lang"] = lang if lang in W else c["lang"]
    return T.report(build(kind, sites, c), c)


GRACE_H = 4  # NODE was off at the planned time: a report is still sent this much later, not half a day


def due(kind: str, now: dt.datetime, tz: float, at: str) -> str:
    """The key of the report that is due now, or ''. A shift report follows five minutes after the shift, so the last handover note is in it."""
    n = T.local(now, tz)
    if kind == "shift":
        p = period(kind, now, tz)
        start = p["to"] + dt.timedelta(minutes=5)
    else:
        h, m = map(int, at.split(":"))
        start = n.replace(hour=h, minute=m, second=0, microsecond=0)
        if (kind == "weekly" and n.weekday() != 0) or (kind == "monthly" and n.day != 1):
            return ""
        p = period(kind, now, tz)
    return p["key"] if start <= n < start + dt.timedelta(hours=GRACE_H) else ""


def scheduled(now: dt.datetime | None = None) -> int:
    now, n = now or dt.datetime.now(dt.timezone.utc), 0
    r, c, done = deliver.rules(), deliver.ctx(), deliver.state("reports")
    who = db.q("SELECT * FROM notify_recipients WHERE enabled AND reports <> '{}'")
    for kind in T.REPORTS:
        want = [p for p in who if kind in p["reports"]]
        key = due(kind, now, c["tz"], r["report_time"]) if want else ""
        if not key or done.get(kind) == key:
            continue
        if kind != "shift":
            rollup.run()  # yesterday was last counted before it was over
        made: dict = {}
        for p in want:
            s = tuple(sorted(p["sites"]))
            made[s] = made.get(s) or T.report(build(kind, list(s), c, now), c)
            deliver.add("report", p["channel"], to=p, key=f"report:{kind}:{key}", msg={**made[s], "html": made[s]["html"] if p["channel"] == "email" else ""})
            n += 1
        done = {**deliver.state("reports"), kind: key}
        deliver.put("reports", done)
    return n
