"""What people can ask NODE from a chat, and the answers. Every command only reads, except /ack.
sites: the locations a chat may see ([] = all). Text uses *bold* like the other messages."""
import datetime as dt, re
from . import analyzer, brief, db, deliver, duty, netutil, notify, notifytext as T, topology

# name, other spellings, what it does (id, en), example
COMMANDS = [
    ("status", ("device", "perangkat"), "Kondisi jaringan, atau satu perangkat", "State of the network, or of one device", "status lembar"),
    ("alerts", ("alert",), "Alert yang masih terbuka", "Alerts that are still open", "alerts gresik"),
    ("down", ("mati",), "Perangkat yang sedang down", "Devices that are down", ""),
    ("isp", ("link",), "Kondisi link ISP", "State of the ISP links", "isp lintasarta"),
    ("site", ("cabang",), "Ringkasan satu cabang", "Summary of one site", "site makassar"),
    ("find", ("trace", "cari"), "Cari IP, MAC, atau nama", "Find an IP, MAC or name", "find 10.0.0.1"),
    ("ping", (), "Ping perangkat sekarang", "Ping a device now", "ping lembar"),
    ("ack", ("tanggapi",), "Tandai alert sedang ditangani", "Mark an alert as being handled", "ack NET-DWN-00042"),
    ("sla", (), "Ketersediaan beberapa hari terakhir", "Availability of the last days", "sla 7"),
    ("report", ("laporan",), "Laporan shift, harian, mingguan, bulanan", "Shift, daily, weekly or monthly report", "report daily"),
    ("duty", ("piket",), "Tim yang bertugas", "The team on duty", ""),
    ("help", ("start", "bantuan"), "Daftar perintah", "List of commands", ""),
]
ALIAS = {a: c[0] for c in COMMANDS for a in (c[0], *c[1])}
KINDS = {"shift": "shift", "daily": "daily", "harian": "daily", "weekly": "weekly", "mingguan": "weekly", "monthly": "monthly", "bulanan": "monthly"}
W = {
    "id": {"net": "Kondisi jaringan", "online": "Perangkat online", "isp": "Link ISP up", "open": "Alert terbuka", "crit": "{n} kritis", "none": "Tidak ada", "downs": "Sedang down", "more": "{n} lagi", "noalerts": "✅ Tidak ada alert yang terbuka.", "nodown": "✅ Semua perangkat merespons.", "allisp": "✅ Semua link ISP up.",
           "alerts": "Alert terbuka: {n}", "since": "sejak", "by": "ditangani {u}", "nf": "Tidak ditemukan: {q}", "which": "Ada {n} yang cocok dengan \"{q}\". Tulis lebih lengkap:", "up": "up", "down": "down", "warn": "perlu perhatian", "unknown": "belum terukur", "latency": "Latensi", "usual": "biasanya {v} ms", "mem": "Memori", "site": "Lokasi", "ip": "IP", "model": "Model", "last": "Terakhir menjawab",
           "need": "Contoh: /{x}", "acked": "✅ *{t}*\nDitangani oleh {u}.", "already": "Alert ini sudah ditangani oleh {u}.", "over": "Alert ini sudah selesai.", "noack": "Chat ini hanya bisa melihat, tidak bisa menandai alert.", "unk": "Perintah tidak dikenal. Kirim /help untuk daftarnya.", "busy": "Terlalu banyak permintaan. Coba lagi sebentar.", "err": "Perintah ini gagal dijalankan. Coba lagi.",
           "pingok": "🟢 *{o} menjawab*\nLatensi: {v} ms\nPacket loss: {l}%", "pingno": "🔴 *{o} tidak menjawab*", "pingmon": "Hanya perangkat yang dipantau NODE yang bisa di-ping.", "sla": "Ketersediaan {n} hari terakhir", "all": "Semua perangkat", "ispa": "Link ISP", "low": "Terendah", "nodata": "Belum ada data.", "duty": "Petugas sekarang", "team": "Tim", "shift": "Shift", "next": "Berikutnya", "hello": "NODE siap membantu", "ex": "Contoh", "port": "port", "ap": "access point",
           "slow": "Link yang lambat", "devs": "Perangkat", "clean": "Semua baik", "found": "Hasil untuk {q}"},
    "en": {"net": "State of the network", "online": "Devices online", "isp": "ISP links up", "open": "Open alerts", "crit": "{n} critical", "none": "None", "downs": "Down now", "more": "{n} more", "noalerts": "✅ No open alerts.", "nodown": "✅ Every device responds.", "allisp": "✅ Every ISP link is up.",
           "alerts": "Open alerts: {n}", "since": "since", "by": "handled by {u}", "nf": "Not found: {q}", "which": "{n} match \"{q}\". Write more of the name:", "up": "up", "down": "down", "warn": "needs attention", "unknown": "not measured", "latency": "Latency", "usual": "usually {v} ms", "mem": "Memory", "site": "Location", "ip": "IP", "model": "Model", "last": "Last answer",
           "need": "Example: /{x}", "acked": "✅ *{t}*\nHandled by {u}.", "already": "This alert is already handled by {u}.", "over": "This alert is over.", "noack": "This chat can only look, not acknowledge alerts.", "unk": "Unknown command. Send /help for the list.", "busy": "Too many requests. Try again shortly.", "err": "This command failed. Try again.",
           "pingok": "🟢 *{o} answers*\nLatency: {v} ms\nPacket loss: {l}%", "pingno": "🔴 *{o} does not answer*", "pingmon": "Only devices monitored by NODE can be pinged.", "sla": "Availability of the last {n} days", "all": "All devices", "ispa": "ISP links", "low": "Lowest", "nodata": "No data yet.", "duty": "On duty now", "team": "Team", "shift": "Shift", "next": "Next", "hello": "NODE is ready to help", "ex": "Example", "port": "port", "ap": "access point",
           "slow": "Slow links", "devs": "Devices", "clean": "All good", "found": "Results for {q}"},
}
DOT = {"up": "🟢", "down": "🔴", "warn": "🟡"}


def plain(s: str) -> str:
    return re.sub(r"(?<![\w*])\*(?=\S)([^*\n]+?)(?<=\S)\*(?![\w*])", r"\1", s)


def like(q: str) -> str:
    return "%" + re.sub(r"([\\%_])", r"\\\1", "%".join(re.split(r"[\s\-_]+", q.strip()))).replace(r"\%", "%") + "%"


class Ask:
    def __init__(self, actor: str, sites: list[str], can_ack: bool, c: dict):
        self.actor, self.sites, self.can_ack, self.c, self.lang = actor[:60], list(sites), can_ack, c, c["lang"]
        self.W = W.get(self.lang) or W["en"]
        self.w, self.a = (" AND d.site = ANY(%s)", [self.sites]) if self.sites else ("", [])

    def who(self, d) -> str:
        n = T.name({"dev": d["name"], "site": d["site"], "role": "interchange" if topology.is_isp(d) else d["role"]}, self.lang)
        return n[:1].upper() + n[1:]

    def when(self, t) -> str:
        t, now = T.local(t, self.c["tz"]), T.local(dt.datetime.now(dt.timezone.utc), self.c["tz"])
        return T.hm(t) if t.date() == now.date() else f"{T.day(t, self.lang, False)} {T.hm(t)}"

    def num(self, v, d=0) -> str:
        return T.num(v, self.lang, d)

    def cut(self, rows: list[str], n: int) -> list[str]:
        return rows[:n] + ([self.W["more"].format(n=len(rows) - n)] if len(rows) > n else [])

    def downs(self, extra="", args=()) -> list[dict]:
        return db.q(f"""SELECT d.id, d.name, d.site, d.role, (SELECT max(ts) FROM device_events e WHERE e.device_id=d.id AND e.kind='status' AND e.detail LIKE '%%-> down') since
                        FROM devices d WHERE d.enabled AND d.status='down'{self.w}{extra} ORDER BY since DESC NULLS LAST""", [*self.a, *args])

    def downline(self, r) -> str:
        return f"🔴 {self.who(r)}" + (f", {self.W['since']} {self.when(r['since'])}" if r["since"] else "")

    def alert_rows(self, extra="", args=()) -> list[dict]:
        return db.q(f"""SELECT a.*, coalesce(d.name,'') dn FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.state<>'resolved' AND a.suppressed_by IS NULL{self.w}{extra}
                        ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, coalesce(a.last_opened,a.opened_at) DESC LIMIT 60""", [*self.a, *args])

    def alert_line(self, a) -> str:
        tail = f"{a['code']}" + (f", {self.W['by'].format(u=a['ack_by'])}" if a["state"] == "ack" and a["ack_by"] else "")
        return f"{T.ICON.get(a['severity'], '🔵')} {T.line(notify.facts(a, a['dn']), self.lang)}, {self.when(a['last_opened'] or a['opened_at'])}\n     {tail}"

    def find_device(self, q: str):
        """(device, text): the one device that is meant, or what to say when it is not clear."""
        cols = "d.id,d.name,d.ip,d.site,d.role,d.status,d.vendor,d.model,d.last_seen,d.enabled"
        r = db.q(f"SELECT {cols} FROM devices d WHERE (lower(d.name)=lower(%s) OR d.ip=%s){self.w}", [q, q, *self.a])
        r = r or db.q(f"SELECT {cols} FROM devices d WHERE (d.name ILIKE %s OR d.site ILIKE %s){self.w} ORDER BY (d.role='interchange') DESC, d.name LIMIT 40", [like(q), like(q), *self.a])
        if len(r) == 1:
            return r[0], ""
        return None, self.W["which"].format(n=len(r), q=q) + "\n" + "\n".join(self.cut([f"- {d['name']}" for d in r], 10)) if r else self.W["nf"].format(q=q)

    # ---------- commands ----------
    def help(self, q):
        L = [f"👋 *{self.W['hello']}*", ""]
        L += [f"/{n}: {i if self.lang == 'id' else e}" for n, _, i, e, _ in COMMANDS if n != "help" and (n != "ack" or self.can_ack)]
        return "\n".join(L + ["", f"{self.W['ex']}: " + ", ".join("/" + x[4] for x in COMMANDS if x[0] in ("status", "isp", "report"))])

    def status(self, q):
        if q:
            return self.site(q) if db.q1(f"SELECT 1 FROM devices d WHERE d.enabled AND lower(d.site)=lower(%s){self.w} LIMIT 1", [q, *self.a]) else self.device(q)
        d = db.q1(f"SELECT count(*) n, count(*) FILTER (WHERE d.status<>'down') up, count(*) FILTER (WHERE d.role='interchange') i, count(*) FILTER (WHERE d.role='interchange' AND d.status<>'down') iu FROM devices d WHERE d.enabled{self.w}", self.a)
        al, down = self.alert_rows(), self.downs()
        crit = sum(a["severity"] == "critical" for a in al)
        L = [f"{'🔴' if down else '🟡' if al else '🟢'} *{self.W['net']}*", f"{self.W['online']}: *{d['up']}/{d['n']}*"]
        if d["i"]:
            L.append(f"{self.W['isp']}: *{d['iu']}/{d['i']}*")
        L.append(f"{self.W['open']}: *{len(al)}*" + (f" ({self.W['crit'].format(n=crit)})" if crit else ""))
        if down:
            L += ["", f"*{self.W['downs']}*"] + self.cut([self.downline(r) for r in down], 8)
        return "\n".join(L)

    def device(self, q):
        d, say = self.find_device(q)
        if not d:
            return say
        m = {r["key"]: r["value"] for r in db.q("SELECT DISTINCT ON (key) key, value FROM metrics WHERE device_id=%s AND key IN ('cpu','mem','ping_ms','loss') AND ts > now() - interval '15 minutes' ORDER BY key, ts DESC", (d["id"],))}
        usual = db.q1("SELECT percentile_cont(.5) WITHIN GROUP (ORDER BY ping_ms) v FROM avail_daily WHERE device_id=%s AND ping_ms IS NOT NULL AND day BETWEEN current_date-15 AND current_date-1", (d["id"],))["v"]
        st = d["status"] if d["status"] in DOT else "unknown"
        L = [f"{DOT.get(st, '⚪')} *{self.who(d)} {self.W[st]}*"]
        if st == "down":
            L.append(f"{self.W['last']}: {self.when(d['last_seen'])}" if d["last_seen"] else "")
        elif m.get("ping_ms") is not None:
            L.append(f"{self.W['latency']}: {self.num(m['ping_ms'])} ms" + (f", {self.W['usual'].format(v=self.num(usual))}" if usual else ""))
            if m.get("loss"):
                L.append(f"Packet loss: {self.num(m['loss'])}%")
            if m.get("cpu") is not None:
                L.append(f"CPU: {self.num(m['cpu'])}%" + (f", {self.W['mem'].lower()}: {self.num(m['mem'])}%" if m.get("mem") is not None else ""))
        L.append(f"{d['name']}, {d['ip'] or '-'}")
        mod = f"{d['vendor'] or ''} {d['model'] or ''}".strip()
        L.append(f"{self.W['model']}: {mod}" if mod and not topology.is_isp(d) else "")
        al = self.alert_rows(" AND a.device_id=%s", (d["id"],))
        L += [""] + [self.alert_line(a) for a in al[:5]] if al else []
        return "\n".join(x for i, x in enumerate(L) if x or (al and i > 2)).strip()

    def alerts(self, q):
        al = self.alert_rows(" AND (d.site ILIKE %s OR d.name ILIKE %s)", (like(q), like(q))) if q else self.alert_rows()
        return "\n".join([f"🔔 *{self.W['alerts'].format(n=len(al))}*"] + self.cut([self.alert_line(a) for a in al], 12)) if al else self.W["noalerts"]

    def down(self, q):
        r = self.downs()
        return "\n".join([f"*{self.W['downs']}: {len(r)}*"] + self.cut([self.downline(x) for x in r], 25)) if r else self.W["nodown"]

    def isp(self, q):
        w, a = (" AND (d.name ILIKE %s OR d.site ILIKE %s)", [like(q), like(q)]) if q else ("", [])
        r = [x for x in db.q(f"""SELECT d.id,d.name,d.site,d.role,d.status, (SELECT value FROM metrics m WHERE m.device_id=d.id AND m.key='ping_ms' AND m.ts > now() - interval '15 minutes' ORDER BY ts DESC LIMIT 1) ms,
                  (SELECT percentile_cont(.5) WITHIN GROUP (ORDER BY ping_ms) FROM avail_daily v WHERE v.device_id=d.id AND v.day BETWEEN current_date-15 AND current_date-1) usual
                  FROM devices d WHERE d.enabled AND (d.role='interchange' OR d.name ~* '(^|[-_ ])isp([-_ ]|$)'){self.w}{w} ORDER BY d.site, d.name""", [*self.a, *a])]
        if not r:
            return self.W["nf"].format(q=q or "ISP")
        down = [x for x in r if x["status"] == "down"]
        slow = [x for x in r if x["status"] != "down" and x["ms"] and x["usual"] and x["ms"] > max(x["usual"] * 1.8, x["usual"] + 40)]
        row = lambda x: f"{DOT['down' if x['status'] == 'down' else 'warn' if x in slow else 'up']} {self.who(x)}: " + (self.W["down"] if x["status"] == "down" else f"{self.num(x['ms'])} ms" + (f", {self.W['usual'].format(v=self.num(x['usual']))}" if x in slow else "") if x["ms"] is not None else self.W["unknown"])
        L = [f"🌐 *{self.W['isp']}: {len(r) - len(down)}/{len(r)}*"]
        if q:
            return "\n".join(L + self.cut([row(x) for x in r], 30))
        return "\n".join(L + (self.cut([row(x) for x in down + slow], 25) or [self.W["clean"]]))

    def site(self, q):
        names = [r["site"] for r in db.q(f"SELECT DISTINCT d.site FROM devices d WHERE d.enabled AND d.site<>''{self.w}{' AND d.site ILIKE %s' if q else ''} ORDER BY 1", [*self.a, *([like(q)] if q else [])])]
        names = [n for n in names if n.lower() == q.lower()] or names
        if not q:
            return self.W["need"].format(x="site makassar") + "\n" + "\n".join(f"- {n}" for n in names)
        if len(names) != 1:
            return self.W["which"].format(n=len(names), q=q) + "\n" + "\n".join(f"- {n}" for n in names) if names else self.W["nf"].format(q=q)
        return Ask(self.actor, names, self.can_ack, self.c).status("").replace(f"*{self.W['net']}*", f"*{names[0]}*", 1)

    def find(self, q):
        if len(q) < 2:
            return self.W["need"].format(x="find 10.0.0.1")
        r, ok = analyzer.global_trace(q, {"scope": "all"}), lambda x: not self.sites or x.get("site") in self.sites
        L = [f"{DOT.get(d['status'], '⚪')} {d['name']}, {d['ip'] or '-'} ({d['site'] or '-'})" for d in r["devices"] if ok(d)][:5]
        L += [f"💻 {c['ip']}, {c['mac']}: {c['device']} {self.W['port']} {c['iface'] or '-'} ({c['site'] or '-'})" for c in r["clients"] if ok(c)][:5]
        L += [f"📶 {w['hostname'] or w['ip'] or '-'}, {w['mac']}: {self.W['ap']} {w['ap_name']}, {w['ssid']} ({w['site'] or '-'})" for w in r["wifi"] if ok(w)][:5]
        return "\n".join([f"🔎 *{self.W['found'].format(q=q)}*"] + L) if L else self.W["nf"].format(q=q)

    def ping(self, q):
        if not q:
            return self.W["need"].format(x="ping lembar")
        d, say = self.find_device(q)
        if not d:
            return say if "\n" in say else say + "\n" + self.W["pingmon"]
        ok, ms, loss = netutil.ping(d["ip"], 4, 1) if d["ip"] else (False, None, 100)
        return self.W["pingok"].format(o=self.who(d), v=self.num(ms) if ms is not None else "-", l=self.num(loss or 0)) if ok else self.W["pingno"].format(o=self.who(d))

    def ack(self, q):
        if not self.can_ack:
            return self.W["noack"]
        m = re.search(r"(\d+)\s*$", q)
        a = db.q1(f"SELECT a.*, coalesce(d.name,'') dn FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id=%s{self.w}", [int(m[1][:15]), *self.a]) if m else None
        if not a:
            return self.W["nf"].format(q=q) if m else self.W["need"].format(x="ack NET-DWN-00042")
        if a["state"] == "resolved":
            return self.W["over"]
        if not db.ex("UPDATE alerts SET state='ack', ack_by=%s WHERE id=%s AND state='open' RETURNING id", (self.actor, a["id"])):
            return self.W["already"].format(u=a["ack_by"] or "-")
        db.ex("INSERT INTO audit(username,action,target,detail) VALUES (%s,'alert.ack',%s,'via chatops')", (self.actor, str(a["id"])))
        return self.W["acked"].format(t=T.line(notify.facts(a, a["dn"]), self.lang), u=self.actor)

    def sla(self, q):
        n = max(1, min(int(q) if q.isdigit() and len(q) < 4 else 30, 365))
        y = T.local(dt.datetime.now(dt.timezone.utc), self.c["tz"]).date()
        av = brief._avail({"days": (y - dt.timedelta(days=n - 1), y)}, self.sites)
        if av["all"] is None:
            return self.W["nodata"]
        pc = lambda v: f"{self.num(v, 2)}%"
        L = [f"📈 *{self.W['sla'].format(n=n)}*", f"{self.W['all']}: *{pc(av['all'])}*"] + ([f"{self.W['ispa']}: *{pc(av['isp'])}*"] if av["isp"] is not None else [])
        low = [f"- {k or '-'}: {pc(v)}" for k, v in av["sites"] if v is not None and v < 100][:8]
        return "\n".join(L + (["", f"*{self.W['low']}*"] + low if low and len(av["sites"]) > 1 else []))

    def report(self, q):
        k = KINDS.get((q or "daily").lower())
        return T.report(brief.build(k, self.sites, self.c), self.c)["body"] if k else self.W["need"].format(x="report daily")

    def duty(self, q):
        c = duty.current()
        shifts = sorted(duty.cfg()[0], key=lambda s: s["start_hour"])
        nx = shifts[(next((i for i, s in enumerate(shifts) if s["code"] == c["shift"]["code"]), 0) + 1) % len(shifts)]
        lead = db.q("SELECT name, phone FROM people WHERE active AND is_coordinator AND team_code=%s ORDER BY name", (c["team"]["code"],)) if c["team"] else []
        return "\n".join([f"👥 *{self.W['duty']}*", f"{self.W['team']}: {c['team']['label'] if c['team'] else '-'}", f"{self.W['shift']}: {T.shift_name(c['shift']['name'], self.lang)}"] +
                         [f"{T.w(self.lang)['coord']}: {p['name']} {p['phone'] or ''}".strip() for p in lead] + [f"{self.W['next']}: {T.shift_name(nx['name'], self.lang)}, {nx['start_hour']:02d}:00"])


def known(text: str) -> bool:
    return ((text or "").strip().split() or [""])[0].lower().lstrip("/").split("@")[0] in ALIAS


def run(text: str, actor: str = "chatops", sites: list[str] | None = None, can_ack: bool = False, c: dict | None = None) -> str:
    c = c or deliver.ctx()
    p = (text or "").strip().split(None, 1)
    a = Ask(actor, sites or [], can_ack, c)
    cmd = ALIAS.get(p[0].lower().lstrip("/").split("@")[0]) if p else "help"
    return getattr(a, cmd)(p[1].strip()[:80] if len(p) > 1 else "") if cmd else a.W["unk"]
