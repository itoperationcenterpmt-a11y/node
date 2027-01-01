"""What NODE says: the kinds of notification, and the words of every message. One model per message gives the chat text and the email, so both always say the same."""
import datetime as dt, html
from . import config, i18n

# key, suggested group, label in the interface, label in a message
TYPES = [
    ("isp_down", "Internet & Links", "ISP link down", "Link ISP"),
    ("quality", "Internet & Links", "Packet loss or high latency", "Kualitas link"),
    ("link_full", "Internet & Links", "Link nearly full", "Link hampir penuh"),
    ("link_down", "Internet & Links", "Uplink or port down", "Uplink atau port"),
    ("device_down", "Devices", "Device down", "Perangkat"),
    ("load", "Devices", "High CPU or memory", "Beban perangkat"),
    ("power", "Devices", "PoE power nearly used up", "Daya PoE"),
    ("hardware", "Devices", "Faults found in device logs", "Log perangkat"),
    ("server", "Servers & Apps", "Server: disk, service, CPU, memory", "Server"),
    ("app", "Servers & Apps", "Application down, slow, or certificate expiring", "Aplikasi"),
    ("config", "Changes", "Configuration or uplink changed", "Perubahan"),
    ("new_device", "Changes", "New device on a watched VLAN", "Perangkat baru"),
    ("warranty", "Changes", "Warranty ending", "Garansi"),
    ("vpn", "Security", "VPN password attack", "VPN"),
    ("attack", "Security", "Port scan or unusual traffic", "Keamanan"),
    ("node", "NODE itself", "NODE stopped measuring", "NODE"),
    ("backup", "NODE itself", "Backup failed its restore test", "Backup NODE"),
]
KEYS = {t[0] for t in TYPES}
KIND = {"packet_loss": "quality", "high_latency": "quality", "high_util": "link_full", "if_down": "link_down", "high_cpu": "load", "high_mem": "load", "poe_high": "power", "log_hw_fault": "hardware", "app_down": "app", "app_slow": "app",
        "tls_expiring": "app", "agent_lost": "server", "port_change": "config", "config_drift": "config", "new_device": "new_device", "warranty": "warranty", "vpn_attack": "vpn", "port_scan": "attack", "flow_spike": "attack", "siem": "attack",
        "node": "node", "backup": "backup"}
REPORTS = {"shift": "Shift report", "daily": "Daily report", "weekly": "Weekly report", "monthly": "Monthly report"}
ICON = {"critical": "🔴", "warning": "🟠", "info": "🔵"}
MONTHS = {"id": "Jan Feb Mar Apr Mei Jun Jul Agu Sep Okt Nov Des".split(), "en": "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()}
DAYS = {"id": "Senin Selasa Rabu Kamis Jumat Sabtu Minggu".split(), "en": "Monday Tuesday Wednesday Thursday Friday Saturday Sunday".split()}
SHIFT = {"Pagi": "Morning", "Sore": "Afternoon", "Malam": "Night"}

WORDS = {
    "id": {"critical": "KRITIS", "warning": "PERINGATAN", "info": "INFO", "ok": "PULIH", "esc": "ESKALASI", "since": "Sejak", "cause": "Dugaan sebab", "check": "Periksa", "impact": "Dampak", "devices": "perangkat", "duty": "Petugas", "coord": "Koordinator",
           "code": "Kode", "shift": "Shift", "lasted": "Lama gangguan", "new": "gangguan baru", "back": "gangguan pulih", "more": "lagi", "flap": "HILANG TIMBUL", "flapline": "Gangguan ini sudah beberapa kali kembali.", "wait": "belum ditanggapi selama {n} menit",
           "min": "menit", "h": "jam", "d": "hari", "open": "Buka NODE", "test": "Tes notifikasi NODE", "testbody": "Penerima ini sudah terhubung. Notifikasi dari NODE akan masuk ke sini.", "foot": "Dikirim otomatis oleh NODE. Penerima diatur oleh administrator.", "dear": "Yth. Bapak/Ibu,",
           "site": "Lokasi", "allsites": "Semua cabang", "down_isp": "Link ISP tidak merespons", "down": "Perangkat tidak merespons", "loss": "Packet loss {v}%", "latency": "Latensi {v} ms", "util": "Port {p} terpakai {v}%", "if_down": "Port {p} down", "cpu": "CPU {v}%", "mem": "Memori {v}%",
           "many_site": "{n} perangkat bermasalah bersamaan", "many_net": "NODE kehilangan jawaban dari {n} cabang",
           "ok_isp": "Link ISP merespons lagi", "ok_down": "Perangkat merespons lagi", "ok_loss": "Packet loss sudah normal", "ok_latency": "Latensi sudah normal", "ok_util": "Beban port {p} sudah turun", "ok_if_down": "Port {p} up lagi", "ok_cpu": "CPU sudah normal", "ok_mem": "Memori sudah normal"},
    "en": {"critical": "CRITICAL", "warning": "WARNING", "info": "INFO", "ok": "RECOVERED", "esc": "ESCALATION", "since": "Since", "cause": "Probable cause", "check": "Check", "impact": "Impact", "devices": "devices", "duty": "On duty", "coord": "Coordinator",
           "code": "Code", "shift": "Shift", "lasted": "Lasted", "new": "new problems", "back": "problems solved", "more": "more", "flap": "COMES AND GOES", "flapline": "This problem has come back several times.", "wait": "not acknowledged for {n} minutes",
           "min": "min", "h": "h", "d": "days", "open": "Open NODE", "test": "NODE notification test", "testbody": "This receiver is connected. Notifications from NODE will arrive here.", "foot": "Sent automatically by NODE. Receivers are managed by the administrator.", "dear": "Dear Sir/Madam,",
           "site": "Location", "allsites": "All sites", "down_isp": "ISP link does not respond", "down": "Device does not respond", "loss": "Packet loss {v}%", "latency": "Latency {v} ms", "util": "Port {p} at {v}%", "if_down": "Port {p} is down", "cpu": "CPU {v}%", "mem": "Memory {v}%",
           "many_site": "{n} devices in trouble together", "many_net": "NODE gets no answer from {n} sites",
           "ok_isp": "ISP link responds again", "ok_down": "Device responds again", "ok_loss": "Packet loss is over", "ok_latency": "Latency is normal again", "ok_util": "Port {p} is less busy again", "ok_if_down": "Port {p} is up again", "ok_cpu": "CPU is normal again", "ok_mem": "Memory is normal again"},
}


def w(lang: str) -> dict:
    return WORDS.get(lang) or WORDS["en"]


def type_of(kind: str, role: str = "") -> str:
    if kind == "device_down":
        return "isp_down" if role == "interchange" else "device_down"
    return KIND.get(kind) or ("server" if kind.startswith("srv_") else "hardware" if kind.startswith("log_") else "node")


# ---------- dates and numbers ----------
def zone(tz: float) -> str:
    return {7: "WIB", 8: "WITA", 9: "WIT"}.get(tz) or f"UTC{tz:+g}"


def local(t, tz: float) -> dt.datetime:
    t = dt.datetime.fromisoformat(t) if isinstance(t, str) else t
    return t.astimezone(dt.timezone(dt.timedelta(hours=tz)))


def day(d, lang: str, year: bool = True) -> str:
    return f"{d.day} {MONTHS.get(lang, MONTHS['en'])[d.month - 1]}" + (f" {d.year}" if year else "")


def hm(t) -> str:
    return f"{t:%H:%M}"


def dur(minutes: float, lang: str) -> str:
    W, m = w(lang), max(1, round(minutes))
    if m < 60:
        return f"{m} {W['min']}"
    if m < 2880:
        return f"{m // 60} {W['h']}" + (f" {m % 60} {W['min']}" if m % 60 else "")
    return f"{m // 1440} {W['d']}" + (f" {m % 1440 // 60} {W['h']}" if m % 1440 // 60 else "")


def num(v, lang: str, dec: int = 0) -> str:
    if v is None:
        return "-"
    s = f"{v:,.{dec}f}"
    return s.translate(str.maketrans(",.", ".,")) if lang == "id" else s


def shift_name(n: str, lang: str) -> str:
    return SHIFT.get(n, n) if lang == "en" else n


# ---------- alerts ----------
def what(f: dict, lang: str, over: bool = False) -> str:
    """The problem in a few words, without the name of the device."""
    W, v, k = w(lang), num(f.get("value"), lang), f["kind"]
    key = {"device_down": "isp" if over and f.get("role") == "interchange" else "down", "packet_loss": "loss", "high_latency": "latency", "high_util": "util", "if_down": "if_down", "high_cpu": "cpu", "high_mem": "mem"}.get(k)
    if over and key and not f.get("many"):
        return W["ok_" + key].format(p=f.get("port") or "-")
    if f.get("many") == "net":
        return W["many_net"].format(n=len(f["sites"]))
    if f.get("many") == "site":
        return W["many_site"].format(n=f["n"])
    if k == "device_down":
        return W["down_isp"] if f.get("role") == "interchange" else W["down"]
    return W[key].format(v=v, p=f.get("port") or "-") if key else f["title"]


def where(f: dict) -> str:
    if f.get("many") == "net":
        return ""
    if f.get("many") == "site":
        return f.get("site") or ""
    if f["title"] == what(f, "en") and f["dev"] in f["title"]:  # the title names the device already
        return f.get("site") or ""
    return f"{f['dev']} ({f['site']})" if f.get("site") and f["dev"] else f["dev"] or ""


def line(f: dict, lang: str, over: bool = False) -> str:
    return ": ".join(x for x in (what(f, lang, over), where(f)) if x)


def _btn(url: str, lang: str) -> str:
    return f'<p style="margin:22px 0 4px"><a href="{html.escape(url, quote=True)}" style="display:inline-block;padding:11px 20px;border-radius:8px;background:#1F5FBF;color:#FFFFFF;font-size:14px;font-weight:600;text-decoration:none">{w(lang)["open"]}</a></p>' if url.startswith(("http://", "https://")) else ""


def page(title: str, meta: list[str], body: str, lang: str, url: str = "", company: str = "", tone: str = "#0F2A4A") -> str:
    e = html.escape
    m = "".join(f'<div style="font-size:13px;line-height:1.5;color:#D5E1F2">{e(x)}</div>' for x in meta if x)
    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)}</title></head>
<body style="margin:0;padding:0;background:#EEF2F7"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#EEF2F7;font-family:Segoe UI,Arial,sans-serif;color:#1B2738"><tr><td align="center" style="padding:16px 8px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:660px;background:#FFFFFF;border:1px solid #D9E1EC;border-radius:10px;border-collapse:separate;overflow:hidden">
<tr><td style="background:{tone};padding:20px 24px"><div style="font-size:12px;font-weight:600;color:#C4D3EA">NODE{" · " + e(company) if company else ""}</div><h1 style="margin:4px 0 6px;font-size:20px;line-height:1.3;color:#FFFFFF">{e(title)}</h1>{m}</td></tr>
<tr><td style="padding:20px 24px 24px;font-size:14px;line-height:1.55">{body}{_btn(url, lang)}</td></tr>
<tr><td style="padding:12px 24px;border-top:1px solid #D9E1EC;font-size:12px;line-height:1.5;color:#5B6B80">{w(lang)["foot"]}</td></tr></table></td></tr></table></body></html>"""


def _rows(rows: list[tuple[str, str]]) -> str:
    c = "padding:7px 0;border-bottom:1px solid #E8EDF4;vertical-align:top;font-size:14px;line-height:1.5"
    return '<table role="presentation" width="100%" cellpadding="0" cellspacing="0">' + "".join(f'<tr><td style="{c};width:130px;color:#5B6B80">{html.escape(a)}</td><td style="{c}">{html.escape(b)}</td></tr>' for a, b in rows) + "</table>"


TONE = {"critical": "#9B1C2C", "warning": "#8A4B08", "info": "#0F2A4A", "ok": "#17603A"}


def alert(event: str, fs: list[dict], c: dict) -> dict:
    """event: opened, flapping, resolved, escalated. fs: one or more alerts (facts from notify.facts). c: lang, tz, url, company. Returns subject, body, html."""
    lang, tz = c["lang"], c["tz"]
    W, f = w(lang), fs[0]
    top = "critical" if any(x["sev"] == "critical" for x in fs) else "warning" if any(x["sev"] == "warning" for x in fs) else "info"
    icon, word = ("✅", W["ok"]) if event == "resolved" else ("⏫", W["esc"]) if event == "escalated" else (ICON[top], W[top])
    at = lambda t: f"{day(local(t, tz), lang)}, {hm(local(t, tz))} {zone(tz)}"
    tone, url = TONE["ok" if event == "resolved" else top], c.get("url") or ""
    if len(fs) > 1:
        head = f"{word}: {len(fs)} " + (W["back"] if event == "resolved" else W["new"])
        fs = sorted(fs, key=lambda x: (x["sev"] != "critical", x.get("site") or "", x["dev"]))
        over = event == "resolved"
        t = "resolved" if over else "opened"
        items = [f"{line(x, lang, over)}, {hm(local(x[t], tz))}" if x.get(t) else line(x, lang, over) for x in fs]
        rest = [f"{len(items) - 15} {W['more']}"] if len(items) > 15 else []
        lead = W["wait"].format(n=f.get("waiting") or 0).capitalize() + "." if event == "escalated" else ""
        body = [f"{icon} *{head}*"] + ([lead] if lead else []) + [f"- {x}" for x in items[:15] + rest]
        mail = (f"<p>{html.escape(lead)}</p>" if lead else "") + '<ul style="margin:0;padding-left:18px">' + "".join(f'<li style="margin:0 0 6px">{html.escape(x)}</li>' for x in items[:40]) + "</ul>"
        return {"subject": f"[NODE] {head}", "body": "\n".join(body + ([url] if url else [])), "html": page(head, [], mail, lang, url, c.get("company", ""), tone)}
    rows = []
    if event == "resolved" and f.get("opened") and f.get("resolved"):
        a, b = local(f["opened"], tz), local(f["resolved"], tz)
        rows.append((W["lasted"], f"{dur((b - a).total_seconds() / 60, lang)} ({day(a, lang, False)} {hm(a)} – {(day(b, lang, False) + ' ') if b.date() != a.date() else ''}{hm(b)} {zone(tz)})"))
    elif f.get("opened"):
        rows.append((W["since"], at(f["opened"])))
    if f.get("ip") and not f.get("many"):
        rows.append(("IP", f["ip"]))
    if event != "resolved":
        an = f.get("analysis") or {}
        if an.get("cause") and an["cause"].get("code") != "cause.generic" and float(an.get("confidence") or 0) >= .5:
            rows.append((W["cause"], i18n.render(an["cause"], lang)))
        if f["n"] > 1:
            rows.append((W["impact"], f"{f['n']} {W['devices']}" + (f" ({', '.join(f['sites'][:4])}{', …' if len(f['sites']) > 4 else ''})" if len(f["sites"]) > 1 else "")))
        if an.get("actions"):
            rows.append((W["check"], i18n.render(an["actions"][0], lang)))
        if f.get("team") or f.get("shift"):
            rows.append((W["duty"], ", ".join(x for x in (f.get("team"), f"{W['shift']} {shift_name(f['shift'], lang)}" if f.get("shift") else "") if x)))
        for p in f.get("coordinators") or []:
            rows.append((W["coord"], f"{p['name']} {p.get('phone') or ''}".strip()))
    if f.get("code"):
        rows.append((W["code"], f["code"]))
    head = f"{word}: {what(f, lang, event == 'resolved')}"
    place = where(f)
    extra = W["wait"].format(n=f.get("waiting") or 0).capitalize() + "." if event == "escalated" else W["flapline"] if event == "flapping" else ""
    body = [f"{icon} *{head}*"] + ([place] if place else []) + ([extra] if extra else []) + ([""] if rows else []) + [f"{a}: {b}" for a, b in rows] + ([url] if url else [])
    return {"subject": f"[NODE] {head}" + (f", {place}" if place else ""), "body": "\n".join(body), "html": page(head, [place, extra], _rows(rows), lang, url, c.get("company", ""), tone)}


def test(c: dict) -> dict:
    W = w(c["lang"])
    return {"subject": f"[NODE] {W['test']}", "body": f"🔔 *{W['test']}*\n{W['testbody']}", "html": page(W["test"], [], f"<p>{W['testbody']}</p>", c["lang"], c.get("url") or "", c.get("company", ""))}


# ---------- reports ----------
def report(m: dict, c: dict) -> dict:
    """m: title, meta [lines], lead, figures [(label, value, note)], sections [(icon, title, [lines])]. Empty sections are left out."""
    lang, url = c["lang"], c.get("url") or ""
    secs = [s for s in m["sections"] if s[2]]
    L = [f"📋 *{m['title'].upper()}*"] + [x for x in m["meta"] if x] + ["", m["lead"], "", f"📊 *{m['fig_title'].upper()}*"]
    L += [f"{a}: *{b}*" + (f" ({n})" if n else "") for a, b, n in m["figures"]]
    for icon, title, lines in secs:
        L += ["", f"{icon} *{title.upper()}*"] + [f"- {x}" for x in lines]
    if url:
        L += ["", url]
    e, cell = html.escape, "padding:8px 0;border-bottom:1px solid #E8EDF4;font-size:14px;line-height:1.45;vertical-align:top"
    fig = '<table role="presentation" width="100%" cellpadding="0" cellspacing="0">' + "".join(
        f'<tr><td style="{cell};color:#5B6B80">{e(a)}</td><td style="{cell};text-align:right"><b>{e(b)}</b>{f"<div style=color:#5B6B80;font-size:12px>{e(n)}</div>" if n else ""}</td></tr>' for a, b, n in m["figures"]) + "</table>"
    body = f'<p style="margin:0 0 10px">{w(lang)["dear"]}</p><p style="margin:0 0 16px">{e(m["lead_mail"])}</p>{fig}'
    for _, title, lines in secs:
        body += f'<h2 style="margin:22px 0 8px;font-size:15px;color:#0F2A4A">{e(title)}</h2><ul style="margin:0;padding-left:18px">' + "".join(f'<li style="margin:0 0 5px">{e(x)}</li>' for x in lines) + "</ul>"
    return {"subject": f"[NODE] {m['title']}, {m['period']}", "body": "\n".join(L), "html": page(m["title"], m["meta"], body, lang, url, c.get("company", ""))}
