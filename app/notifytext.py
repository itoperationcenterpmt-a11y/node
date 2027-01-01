"""What NODE says: the kinds of notification, and the words of every message. One model per message gives the chat text and the email, so both always say the same."""
import datetime as dt, html, re
from . import config, i18n

# key, suggested group, label in the interface, label in a message
TYPES = [
    ("isp_down", "Internet & Links", "ISP link down", "Link ISP"),
    ("isp_quality", "Internet & Links", "ISP link slow or losing packets", "Kualitas link ISP"),
    ("link_full", "Internet & Links", "Link nearly full", "Link hampir penuh"),
    ("link_down", "Internet & Links", "Uplink or port down", "Uplink atau port"),
    ("device_down", "Devices", "Device down", "Perangkat"),
    ("quality", "Devices", "Device slow or losing packets", "Kualitas jaringan internal"),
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
        "node": "node", "backup": "backup", "log_shadow_cfg": "config"}
REPORTS = {"shift": "Shift report", "daily": "Daily report", "weekly": "Weekly report", "monthly": "Monthly report"}
ICON = {"critical": "🔴", "warning": "🟠", "info": "🔵"}
MONTHS = {"id": "Jan Feb Mar Apr Mei Jun Jul Agu Sep Okt Nov Des".split(), "en": "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()}
DAYS = {"id": "Senin Selasa Rabu Kamis Jumat Sabtu Minggu".split(), "en": "Monday Tuesday Wednesday Thursday Friday Saturday Sunday".split()}
SHIFT = {"Pagi": "Morning", "Sore": "Afternoon", "Malam": "Night"}

WORDS = {
    "id": {"critical": "KRITIS", "warning": "PERINGATAN", "info": "INFO", "ok": "PULIH", "esc": "ESKALASI", "since": "Sejak", "cause": "Dugaan sebab", "check": "Periksa", "impact": "Dampak", "devices": "perangkat", "duty": "Petugas", "coord": "Koordinator",
           "code": "Kode", "shift": "Shift", "lasted": "Lama gangguan", "new": "gangguan baru", "back": "gangguan pulih", "more": "lagi", "flap": "HILANG TIMBUL", "flapline": "Gangguan ini sudah beberapa kali kembali.", "wait": "belum ditanggapi selama {n} menit",
           "min": "menit", "h": "jam", "d": "hari", "open": "Buka NODE", "test": "Tes notifikasi NODE", "testbody": "Penerima ini sudah terhubung. Notifikasi dari NODE akan masuk ke sini.", "foot": "Dikirim otomatis oleh NODE. Penerima diatur oleh administrator.", "dear": "Yth. Bapak/Ibu,",
           "down": "{O} down", "loss": "Packet loss {v}% di {o}", "latency": "Latensi tinggi di {o}", "util": "Port {p} di {o} hampir penuh ({v}%)", "if_down": "Port {p} di {o} down", "cpu": "CPU {o} tinggi ({v}%)", "mem": "Memori {o} hampir penuh ({v}%)",
           "ok_many_site": "{n} perangkat di {s} normal lagi", "ok_many_net": "{n} cabang normal lagi", "ok_down": "{O} up lagi", "ok_loss": "Packet loss di {o} sudah hilang", "ok_latency": "Latensi {o} normal lagi", "ok_util": "Port {p} di {o} sudah lega", "ok_if_down": "Port {p} di {o} up lagi", "ok_cpu": "CPU {o} normal lagi", "ok_mem": "Memori {o} normal lagi",
           "drift": "Konfigurasi {o} tidak sama dengan baseline", "ok_drift": "Konfigurasi {o} sudah sama dengan baseline", "app": "Aplikasi {x} tidak bisa diakses", "ok_app": "Aplikasi {x} bisa diakses lagi", "slow": "Aplikasi {x} lambat ({v} ms)", "ok_slow": "Aplikasi {x} normal lagi",
           "tls": "Sertifikat {x} habis dalam {v} hari", "tls_0": "Sertifikat {x} sudah habis masa berlakunya", "ok_tls": "Sertifikat {x} sudah diperbarui", "srv_cpu": "CPU server {o} tinggi ({v}%)", "ok_srv_cpu": "CPU server {o} normal lagi", "srv_mem": "Memori server {o} hampir penuh ({v}%)", "ok_srv_mem": "Memori server {o} normal lagi",
           "disk": "Disk {p} di {o} terisi {v}%", "ok_disk": "Disk {p} di {o} sudah lega", "svc": "Service {p} di {o} tidak berjalan", "ok_svc": "Service {p} di {o} berjalan lagi", "agent": "Agent di {o} berhenti melapor", "ok_agent": "Agent di {o} melapor lagi",
           "warranty": "Garansi {o} habis dalam {v} hari", "warranty_0": "Garansi {o} sudah habis", "ok_warranty": "Garansi {o} sudah diperpanjang", "scan": "{x} memindai {v} port, terlihat di {o}", "ok_scan": "Pemindaian port dari {x} sudah berhenti", "spike": "Trafik di {o} {v} kali dari biasanya", "ok_spike": "Trafik di {o} normal lagi",
           "poe": "Daya PoE {o} hampir habis ({v}%)", "ok_poe": "Daya PoE {o} sudah cukup lagi", "ok_vpn": "Serangan password VPN sudah berhenti", "siem": "{l} di {o}", "hw": "Gangguan hardware tercatat di log {o}", "flap_mac": "Alamat MAC berpindah-pindah di {o}, kemungkinan ada loop", "route": "Tetangga routing {o} putus", "stp": "Spanning tree {o} berubah", "shadow": "Konfigurasi {o} diubah di luar NODE",
           "node": "NODE berhenti mengukur perangkat", "ok_node": "NODE mengukur perangkat lagi", "backup": "Backup NODE gagal saat diuji pulih", "over": "Selesai: {t}", "detail": "Rincian", "blind": "Alert baru tidak muncul sampai ini diperbaiki", "ispdo": "Tindak lanjut", "isptxt": "Koordinasi ke ISP {x}, sebutkan ID sirkuit {s}", "isptxt0": "Koordinasi ke ISP dengan ID sirkuit {s}", "ack": "Tanggapi",
           "isp": "link ISP {x}", "at": "{d} ({s})", "many_site": "{n} perangkat di {s} {k}", "many_net": "{n} cabang {k}", "mk_down": "down bersamaan", "mk_loss": "packet loss bersamaan", "mk_latency": "latensinya tinggi bersamaan", "now": "Sekarang", "usual": "{v} ms, biasanya {u} ms", "ms": "{v} ms", "before": "Sebelumnya", "b_loss": "packet loss {v}% sejak {t}", "b_latency": "latensi {v} ms sejak {t}", "dev": "Perangkat"},
    "en": {"critical": "CRITICAL", "warning": "WARNING", "info": "INFO", "ok": "RECOVERED", "esc": "ESCALATION", "since": "Since", "cause": "Probable cause", "check": "Check", "impact": "Impact", "devices": "devices", "duty": "On duty", "coord": "Coordinator",
           "code": "Code", "shift": "Shift", "lasted": "Lasted", "new": "new problems", "back": "problems solved", "more": "more", "flap": "COMES AND GOES", "flapline": "This problem has come back several times.", "wait": "not acknowledged for {n} minutes",
           "min": "min", "h": "h", "d": "days", "open": "Open NODE", "test": "NODE notification test", "testbody": "This receiver is connected. Notifications from NODE will arrive here.", "foot": "Sent automatically by NODE. Receivers are managed by the administrator.", "dear": "Dear Sir/Madam,",
           "down": "{O} is down", "loss": "Packet loss {v}% on {o}", "latency": "High latency on {o}", "util": "Port {p} on {o} is nearly full ({v}%)", "if_down": "Port {p} on {o} is down", "cpu": "High CPU on {o} ({v}%)", "mem": "Memory of {o} is nearly full ({v}%)",
           "ok_many_site": "{n} devices at {s} are fine again", "ok_many_net": "{n} sites are fine again", "ok_down": "{O} is up again", "ok_loss": "Packet loss on {o} is over", "ok_latency": "Latency on {o} is normal again", "ok_util": "Port {p} on {o} has room again", "ok_if_down": "Port {p} on {o} is up again", "ok_cpu": "CPU of {o} is normal again", "ok_mem": "Memory of {o} is normal again",
           "drift": "Configuration of {o} differs from the baseline", "ok_drift": "Configuration of {o} matches the baseline again", "app": "Application {x} cannot be reached", "ok_app": "Application {x} can be reached again", "slow": "Application {x} is slow ({v} ms)", "ok_slow": "Application {x} is normal again",
           "tls": "Certificate of {x} expires in {v} days", "tls_0": "Certificate of {x} has expired", "ok_tls": "Certificate of {x} was renewed", "srv_cpu": "High CPU on server {o} ({v}%)", "ok_srv_cpu": "CPU of server {o} is normal again", "srv_mem": "Memory of server {o} is nearly full ({v}%)", "ok_srv_mem": "Memory of server {o} is normal again",
           "disk": "Disk {p} on {o} is {v}% full", "ok_disk": "Disk {p} on {o} has room again", "svc": "Service {p} on {o} is not running", "ok_svc": "Service {p} on {o} is running again", "agent": "The agent on {o} stopped reporting", "ok_agent": "The agent on {o} reports again",
           "warranty": "Warranty of {o} ends in {v} days", "warranty_0": "Warranty of {o} has ended", "ok_warranty": "Warranty of {o} was extended", "scan": "{x} scanned {v} ports, seen by {o}", "ok_scan": "The port scan from {x} stopped", "spike": "Traffic on {o} is {v} times the usual", "ok_spike": "Traffic on {o} is normal again",
           "poe": "PoE power of {o} is nearly used up ({v}%)", "ok_poe": "{o} has enough PoE power again", "ok_vpn": "The VPN password attack stopped", "siem": "{l} on {o}", "hw": "Hardware fault in the log of {o}", "flap_mac": "MAC addresses keep moving on {o}, possibly a loop", "route": "{O} lost a routing neighbour", "stp": "Spanning tree of {o} changed", "shadow": "Configuration of {o} was changed outside NODE",
           "node": "NODE stopped measuring devices", "ok_node": "NODE is measuring devices again", "backup": "The NODE backup failed its restore test", "over": "Over: {t}", "detail": "Detail", "blind": "No new alerts are raised until this is fixed", "ispdo": "Follow-up", "isptxt": "Coordinate with ISP {x}, circuit ID of {s}", "isptxt0": "Coordinate with the ISP, circuit ID of {s}", "ack": "Acknowledge",
           "isp": "ISP link {x}", "at": "{d} ({s})", "many_site": "{n} devices at {s} {k}", "many_net": "{n} sites {k}", "mk_down": "are down at the same time", "mk_loss": "lose packets at the same time", "mk_latency": "have high latency at the same time", "now": "Now", "usual": "{v} ms, usually {u} ms", "ms": "{v} ms", "before": "Before that", "b_loss": "packet loss {v}% since {t}", "b_latency": "latency {v} ms since {t}", "dev": "Device"},
}


def w(lang: str) -> dict:
    return WORDS.get(lang) or WORDS["en"]


def type_of(kind: str, role: str = "") -> str:
    if kind == "device_down":
        return "isp_down" if role == "interchange" else "device_down"
    if role == "interchange" and KIND.get(kind) == "quality":
        return "isp_quality"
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


def shift_label(n: str, lang: str) -> str:
    return f"{shift_name(n, lang)} shift" if lang == "en" else f"{w(lang)['shift']} {n}"


# ---------- alerts ----------
def name(f: dict, lang: str) -> str:
    """What people call it: "link ISP Lintasarta Lembar" for ISP-LINTASARTA-LEMBAR, otherwise the device with its site."""
    W, x = w(lang), provider(f)
    if x:
        return W["isp"].format(x=f"{x} {f['site']}" if f.get("site") else x)
    return W["at"].format(d=f["dev"], s=f["site"]) if f.get("site") and f["dev"] else f["dev"]


KEY = {"device_down": "down", "packet_loss": "loss", "high_latency": "latency", "high_util": "util", "if_down": "if_down", "high_cpu": "cpu", "high_mem": "mem", "config_drift": "drift", "app_down": "app", "app_slow": "slow", "tls_expiring": "tls", "srv_cpu": "srv_cpu", "srv_mem": "srv_mem", "srv_disk": "disk",
       "srv_service": "svc", "agent_lost": "agent", "warranty": "warranty", "port_scan": "scan", "flow_spike": "spike", "poe_high": "poe", "siem": "siem", "log_hw_fault": "hw", "log_mac_flap": "flap_mac", "log_routing_flap": "route", "log_stp_storm": "stp", "log_shadow_cfg": "shadow", "node": "node", "backup": "backup"}
# what the title knows and the alert has no field for. x: who, l: rule, d: the raw line behind it
PARTS = {"app_down": r"(?P<x>.+?) is not working(?:: (?P<d>.*))?", "app_slow": r"(?P<x>.+?) is slow.*", "tls_expiring": r"Certificate of (?P<x>.+?) expires.*", "port_scan": r"Possible port scan: (?P<x>\S+) .*", "siem": r"(?P<l>[^:]+): (?P<d>.*)", "backup": r".*?weekly test: (?P<d>.*)", "log_": r".+? on \S+: (?P<d>.*)"}
STORED = {"new_device": "alert.new_device", "port_change": "alert.port_change", "vpn_attack": "alert.vpn_attack"}  # the title is the sentence, made from one of our templates
ISP_ACTS = ("act.check_isp", "act.open_isp_ticket")
CHECK = {"config_drift": "act.compare_config", "log_shadow_cfg": "act.compare_config", "log_mac_flap": "act.check_loop", "log_hw_fault": "act.inspect_logs", "siem": "act.block_threat", "port_scan": "act.block_threat", "flow_spike": "act.find_talker"}  # for alerts that come without an analysis
SAID = ("cause.generic", "cause.util_high", "cause.if_down", "cause.mem_high", "cause.vpn_attack")  # would only repeat the headline


def parts(f: dict) -> dict:
    rx = PARTS.get(f["kind"]) or (PARTS["log_"] if f["kind"].startswith("log_") else "")
    m = re.fullmatch(rx, f["title"], re.S) if rx else None
    return {k: " ".join((v or "").split()) for k, v in m.groupdict().items()} if m else {}


def provider(f: dict) -> str:
    """LINTASARTA in ISP-LINTASARTA-LEMBAR."""
    part = f["dev"].split("-")
    return part[1].title() if f.get("role") == "interchange" and len(part) >= 3 and part[0].upper() == "ISP" else ""


def line(f: dict, lang: str, over: bool = False) -> str:
    """The whole event in one short sentence; it is the headline of a message and one line of a combined message."""
    W, k = w(lang), KEY.get(f["kind"])
    if f.get("many") == "net":
        return W["ok_many_net" if over else "many_net"].format(n=len(f["sites"]), k=W.get(f"mk_{k}", ""))
    if f.get("many") == "site":
        return W["ok_many_site" if over else "many_site"].format(n=f["n"], s=f.get("site") or "-", k=W.get(f"mk_{k}", ""))
    if f["kind"] == "vpn_attack" and over:
        return W["ok_vpn"]
    p = parts(f)
    if not k or (f["kind"] in PARTS and f["kind"] not in ("siem", "backup") and not p):  # a kind without words of its own: the title says it
        s = i18n.retell(f["title"], STORED[f["kind"]], lang) if f["kind"] in STORED else ""
        return W["over"].format(t=s or f["title"]) if over else s or f["title"]
    if f["kind"] == "siem" and not p:
        p = {"l": f["title"]}
    o, key = name(f, lang), ("ok_" if over else "") + k
    if key in ("tls", "warranty") and (f.get("value") or 0) <= 0:
        key += "_0"
    if over and key not in W:
        return W["over"].format(t=line(f, lang))
    return W[key].format(x=p.get("x", ""), l=p.get("l", ""), o=o, O=o[:1].upper() + o[1:], v=num(f.get("value"), lang), p=f.get("port") or "-")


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
    rows, over = [], event == "resolved"
    if f["kind"] == "high_latency" and not over and not f.get("many") and f.get("value") is not None:
        rows.append((W["now"], W["usual" if f.get("usual") else "ms"].format(v=num(f["value"], lang), u=num(f.get("usual"), lang))))
    if event == "resolved" and f.get("opened") and f.get("resolved"):
        a, b = local(f["opened"], tz), local(f["resolved"], tz)
        rows.append((W["lasted"], f"{dur((b - a).total_seconds() / 60, lang)} ({day(a, lang, False)} {hm(a)} – {(day(b, lang, False) + ' ') if b.date() != a.date() else ''}{hm(b)} {zone(tz)})"))
    elif f.get("opened"):
        rows.append((W["since"], at(f["opened"])))
    if f.get("before") and not over:
        when = lambda t: ("" if f.get("opened") and local(f["opened"], tz).date() == t.date() else day(t, lang, False) + " ") + hm(t)
        rows.append((W["before"], ", ".join(W["b_" + KEY[b["kind"]]].format(v=num(b["value"], lang), t=when(local(b["at"], tz))) for b in sorted(f["before"], key=lambda b: b["at"]))))
    if event != "resolved":
        an = f.get("analysis") or {}
        if f["kind"] == "node":
            rows.append((W["detail"], W["blind"]))
        elif parts(f).get("d"):
            d = parts(f)["d"]
            rows.append((W["detail"], d if len(d) <= 160 else d[:157].rstrip() + "…"))
        if an.get("cause") and an["cause"].get("code") not in SAID and float(an.get("confidence") or 0) >= .5:
            rows.append((W["cause"], i18n.render(an["cause"], lang)))
        if f["n"] > 1:
            rows.append((W["impact"], f"{f['n']} {W['devices']}" + (f" ({', '.join(f['sites'][:4])}{', …' if len(f['sites']) > 4 else ''})" if len(f["sites"]) > 1 else "")))
        # only what carries the ISP label is coordinated with the provider; the rest is for the own technical team
        if f.get("role") == "interchange" and f["kind"] in ("device_down", "packet_loss", "high_latency") and f.get("many") != "net":
            x = provider(f)
            rows.append((W["ispdo"], W["isptxt" if x else "isptxt0"].format(x=x, s=f.get("site") or f["dev"])))
        else:
            acts = [x for x in an.get("actions") or [] if x["code"] not in ISP_ACTS]
            do = acts[0] if acts else i18n.item(CHECK[f["kind"]]) if f["kind"] in CHECK else None
            if not do and f["kind"] in ("device_down", "packet_loss") and f.get("site"):
                do = i18n.item("act.check_power", site=f["site"])
            if do:
                rows.append((W["check"], i18n.render(do, lang)))
        if f.get("team") or f.get("shift"):
            rows.append((W["duty"], ", ".join(x for x in (f.get("team"), shift_label(f["shift"], lang) if f.get("shift") else "") if x)))
        for p in f.get("coordinators") or []:
            rows.append((W["coord"], f"{p['name']} {p.get('phone') or ''}".strip()))
    if f["dev"] and not f.get("many") and f["kind"] not in ("node", "backup"):
        rows.append((W["dev"], f["dev"] + (f", {f['ip']}" if f.get("ip") else "")))
    if f.get("code"):
        rows.append((W["code"], f["code"]))
    head = line(f, lang, over)
    extra = W["wait"].format(n=f.get("waiting") or 0).capitalize() + "." if event == "escalated" else W["flapline"] if event == "flapping" else ""
    body = [f"{icon} *{head}*"] + ([extra] if extra else []) + [f"{a}: {b}" for a, b in rows] + ([url] if url else [])
    return {"subject": f"[NODE] {word}: {head}", "body": "\n".join(body), "html": page(head, [word, extra], _rows(rows), lang, url, c.get("company", ""), tone)}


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
