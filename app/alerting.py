"""One place that opens and closes alerts for everything except the classic device poller rules, so every issue on a registered device gets the same
fields: the team and shift on duty, an error code, and the notification."""
from . import db, duty, maint, notify

CAT = {"network": "NET", "pc": "PC", "cctv": "CCTV", "iot": "IOT"}
KIND = {"device_down": "DWN", "high_cpu": "CPU", "high_mem": "MEM", "high_latency": "LAT", "packet_loss": "LOS", "if_down": "IFD", "high_util": "UTL",
        "siem": "SEC", "app_down": "APP", "app_slow": "APS", "tls_expiring": "TLS", "srv_cpu": "SCP", "srv_mem": "SMM", "srv_disk": "DSK", "srv_service": "SVC",
        "agent_lost": "AGT", "port_change": "PCH", "new_device": "NEW", "poe_high": "POE", "vpn_attack": "VPN", "flow_spike": "FLW", "port_scan": "SCN", "warranty": "AST"}


def code_for(kind: str, category: str, aid: int) -> str:
    """Error code: <device type>-<problem>-<alert number>, e.g. NET-DWN-00042. The number is the alert id, so a code never repeats."""
    return f"{CAT.get(category, 'OTH')}-{KIND.get(kind, 'GEN')}-{aid:05d}"


def open_alert(dev: dict, kind: str, severity: str, title: str, fp: str, value=None, port: str = "", analysis: dict | None = None, notify_now: bool = True, regroup_s: float = 0):
    """Open the alert for `fp`, or refresh it when already open (race-safe atomic upsert). Returns (alert id, created).
    One that closed less than `regroup_s` ago is opened again instead of adding another line to the list."""
    if maint.covers(dev["id"]):  # planned work: do not open new alerts (still refresh if already open)
        r = db.q1("UPDATE alerts SET updated_at=now(), value=%s, severity=%s WHERE fingerprint=%s AND state<>'resolved' RETURNING id", (value, severity, fp))
        return (r["id"], False) if r else (None, False)
    if regroup_s:
        r = db.q1("""UPDATE alerts SET state = CASE WHEN ack_by IS NULL THEN 'open' ELSE 'ack' END, resolved_at=NULL, updated_at=now(), last_opened=now(), value=%s, severity=%s, title=%s, reopened=reopened+1, notified=false, suppressed_by=NULL, escalated_at=NULL
                     WHERE id = (SELECT id FROM alerts WHERE fingerprint=%s AND state='resolved' AND resolved_at > now() - (%s * interval '1 second') ORDER BY resolved_at DESC LIMIT 1)
                     AND NOT EXISTS (SELECT 1 FROM alerts WHERE fingerprint=%s AND state<>'resolved') RETURNING id""", (value, severity, title, fp, regroup_s, fp))
        if r:
            return r["id"], True
    team, shift = duty.stamp()
    r = db.q1(
        """INSERT INTO alerts(device_id,kind,port,severity,title,fingerprint,value,analysis,duty_team,duty_shift,notified)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (fingerprint) WHERE state <> 'resolved'
           DO UPDATE SET updated_at=now(), value=EXCLUDED.value, severity=EXCLUDED.severity
           RETURNING id, (xmax = 0) AS created""",
        (dev["id"], kind, port, severity, title, fp, value, db.J(analysis or {}), team, shift, notify_now),
    )
    created = bool(r["created"])
    if created:
        db.ex("UPDATE alerts SET code=%s WHERE id=%s", (code_for(kind, dev.get("category", ""), r["id"]), r["id"]))
        if notify_now:
            a = db.q1("SELECT * FROM alerts WHERE id=%s", (r["id"],))
            notify.dispatch(a, dev["name"], "opened")
    return r["id"], created


def resolve(fp: str):
    for r in db.q("UPDATE alerts SET state='resolved', resolved_at=now(), updated_at=now() WHERE fingerprint=%s AND state<>'resolved' RETURNING id", (fp,)):
        a = db.q1("SELECT a.*, d.name dn FROM alerts a JOIN devices d ON d.id=a.device_id WHERE a.id=%s", (r["id"],))
        if a and a.get("suppressed_by") is None and a.get("notified"):
            notify.dispatch(a, a["dn"], "resolved")


def resolve_stale(prefix: str, older_s: int):
    """Close alerts of one source that stopped being refreshed (event driven sources have no 'all clear' of their own)."""
    for r in db.q("SELECT fingerprint FROM alerts WHERE fingerprint LIKE %s AND state<>'resolved' AND updated_at < now() - (%s * interval '1 second')", (prefix + "%", older_s)):
        resolve(r["fingerprint"])


def backfill():
    for a in db.q("SELECT a.id, a.kind, coalesce(d.category,'') cat FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.code=''"):
        db.ex("UPDATE alerts SET code=%s WHERE id=%s", (code_for(a["kind"], a["cat"], a["id"]), a["id"]))
