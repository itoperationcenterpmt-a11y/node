"""Configuration management: backup, diff, templates, safe push and compliance rules."""
import difflib, hashlib, re, threading, time, traceback
from concurrent.futures import ThreadPoolExecutor
from . import config, db, security, ssh

log = config.log


def encrypt_legacy():
    """Snapshots stored before encryption existed hold device passwords and SNMP communities in plain text; encrypt them once at start."""
    n = 0
    while rows := db.q("SELECT id,content FROM config_snapshots WHERE content NOT LIKE %s LIMIT 200", (security.ENC_PREFIX + "%",)):
        for r in rows:
            db.ex("UPDATE config_snapshots SET content=%s WHERE id=%s", (security.enc_text(r["content"]), r["id"]))
        n += len(rows)
    if n:
        log.info("Encrypted %s stored configuration snapshot(s)", n)
VOLATILE = [re.compile(p, re.M) for p in (r"^Building configuration.*$", r"^Current configuration\s*:.*$", r"^! (Last|NVRAM|Time).*$", r"^ntp clock-period.*$", r"^\s*#\s*\d{4}-\d{2}-\d{2}.*$")]
DANGEROUS = re.compile(r"\b(reload|reboot|erase|format|factory|delete\s+/|write\s+erase|request\s+system\s+(reboot|zeroize)|reset\s+saved-configuration)\b", re.I)


def norm(text: str) -> str:
    for p in VOLATILE:
        text = p.sub("", text)
    return "\n".join(l.rstrip() for l in text.splitlines() if l.strip()) + "\n"


_SECRET_CFG = re.compile(r"(?im)\b((?:password|passwd|secret|passphrase|pre-shared-key|psk|auth-key|priv-key|authentication-key|private-key|phash|api-key|community(?:\s+(?:read|write|ro|rw))?|key-string|"
                         r"(?:authentication|privacy)-(?:password|mode\s+\S+)|snmp-server\s+community)(?:\s+(?:cipher|simple|hash|irreversible-cipher|encrypted|sha\d*|md5|\d))*\s*[=:]?\s+)(\S+)")


def redact(text: str) -> str:
    """Mask the value after any keyword that introduces a secret."""
    return _SECRET_CFG.sub(r"\1********", text or "")


def readable(sealed: str):
    """Decrypted snapshot, or None when it was written with another SECRET_KEY (a restored backup)."""
    try:
        return security.dec_text(sealed)
    except Exception:
        return None


def profile(dev):
    return db.q1("SELECT * FROM os_profiles WHERE key=%s", (dev["os_profile"],)) or db.q1("SELECT * FROM os_profiles WHERE key='generic'")


def fetch(dev) -> str:
    p = profile(dev)
    if not p["backup_cmd"]:
        raise ssh.RemoteError("This OS profile has no backup command. Set one under Admin > Profiles.")
    out = ssh.run_commands(dev, [p["backup_cmd"]], p, limit=90)
    return out[0][1]


def _record_backup_status(device_id: int, ok: bool, error: str = "", user: str = "system", source: str = "manual"):
    """Persist the latest backup attempt outcome per device so failures remain visible."""
    try:
        db.ex(
            """INSERT INTO config_backup_status(device_id, ok, error, source, taken_by, at)
               VALUES (%s, %s, %s, %s, %s, now())
               ON CONFLICT (device_id) DO UPDATE SET
                 ok = EXCLUDED.ok,
                 error = EXCLUDED.error,
                 source = EXCLUDED.source,
                 taken_by = EXCLUDED.taken_by,
                 at = now()""",
            (device_id, ok, (error or "")[:500], source or "manual", user or "system"),
        )
    except Exception:
        log.warning("could not store backup status for device %s: %s", device_id, traceback.format_exc())


def backup_statuses(site: str = ""):
    """Latest configuration backup status per device (failures first)."""
    sql = (
        "SELECT s.device_id, d.name AS device, d.ip, d.site, d.os_profile, s.ok, s.error, s.source, s.taken_by, s.at "
        "FROM config_backup_status s JOIN devices d ON d.id = s.device_id"
        + (" WHERE d.site=%s" if site else "")
        + " ORDER BY s.ok ASC, s.at DESC"
    )
    return db.q(sql, (site,) if site else None)


def take(dev, user="system", source="manual"):
    """Store a snapshot when the content changed. Returns {changed, id, lines}."""
    text = fetch(dev)
    body = norm(text)
    if not body.strip():
        raise ssh.RemoteError("Empty configuration output returned by device (check OS profile, paging command, or SSH login banner)")
    sha = hashlib.sha256(body.encode()).hexdigest()[:16]
    last = db.q1("SELECT id,sha,content FROM config_snapshots WHERE device_id=%s ORDER BY taken_at DESC LIMIT 1", (dev["id"],))
    if last and last["sha"] == sha:
        _record_backup_status(dev["id"], True, "", user, source)
        return {"changed": False, "id": last["id"], "lines": 0}
    r = db.q1("INSERT INTO config_snapshots(device_id,taken_by,source,sha,size,content) VALUES (%s,%s,%s,%s,%s,%s) RETURNING id", (dev["id"], user, source, sha, len(body), security.enc_text(body)))
    n = 0
    if last:
        n = sum(1 for l in difflib.unified_diff((readable(last["content"]) or "").splitlines(), body.splitlines(), lineterm="", n=0) if l[:1] in "+-" and l[:3] not in ("+++", "---"))
        if source not in ("pre-push",):
            db.ex("INSERT INTO device_events(device_id,kind,detail,data) VALUES (%s,'config_changed',%s,%s)", (dev["id"], f"Running configuration changed ({n} lines)", db.J({"lines": n, "snapshot": r["id"]})))
    _record_backup_status(dev["id"], True, "", user, source)
    return {"changed": True, "id": r["id"], "lines": n}


def backup_all(user="system", source="scheduled", ids=None):
    if ids:
        devs = db.q("SELECT * FROM devices WHERE id = ANY(%s) ORDER BY name", (ids,))
    else:
        devs = db.q("SELECT * FROM devices WHERE enabled AND ssh_cred IS NOT NULL ORDER BY name")

    def one(d):
        base = {
            "device_id": d["id"],
            "device": d["name"],
            "ip": d.get("ip") or "",
            "site": d.get("site") or "",
            "os_profile": d.get("os_profile") or "",
        }
        if not d.get("enabled", True):
            err = "Device is disabled"
            _record_backup_status(d["id"], False, err, user, source)
            return {**base, "ok": False, "error": err}
        if not d.get("ssh_cred"):
            err = "No SSH credential is set on this device"
            _record_backup_status(d["id"], False, err, user, source)
            return {**base, "ok": False, "error": err}
        try:
            return {**base, "ok": True, **take(d, user, source)}
        except Exception as e:
            err = str(e).strip()[:500] or type(e).__name__
            _record_backup_status(d["id"], False, err, user, source)
            return {**base, "ok": False, "error": err}
    with ThreadPoolExecutor(max_workers=8) as ex:
        return list(ex.map(one, devs))


PROFILE_BY_VENDOR = [(r"palo ?alto", "paloalto"), (r"h3c|comware", "hpe_comware"), (r"cisco", "cisco_ios"), (r"aruba", "aruba_aoscx"), (r"mikrotik", "mikrotik"), (r"forti", "fortinet"), (r"juniper", "juniper")]


def auto_profiles():
    """Devices still on the generic profile get the one that fits their vendor, so the scheduled backup knows which command to send."""
    for pat, key in PROFILE_BY_VENDOR:
        db.ex("UPDATE devices SET os_profile=%s WHERE os_profile='generic' AND (vendor ~* %s OR model ~* %s) AND EXISTS (SELECT 1 FROM os_profiles WHERE key=%s)", (key, pat, pat, key))
    # the core switches of this network are HPE Comware; the vendor is often empty until SNMP discovery runs
    db.ex("UPDATE devices SET os_profile='hpe_comware' WHERE os_profile='generic' AND role='core' AND coalesce(vendor,'')='' AND ip<>''")


def diff(a: str, b: str):
    out = []
    for l in difflib.unified_diff(a.splitlines(), b.splitlines(), "before", "after", lineterm="", n=3):
        out.append(l)
    return out


def render(body: str, dev: dict, vars: dict):
    for k, v in (vars or {}).items():
        if re.search(r"[\r\n]", str(v)):
            raise ValueError(f"Variable '{k}' must not contain newlines")
    ctx = {"name": dev["name"], "ip": dev["ip"], "site": dev["site"], "vendor": dev["vendor"], "model": dev["model"], **(vars or {})}
    missing = sorted({m for m in re.findall(r"\{\{\s*(\w+)\s*\}\}", body) if m not in ctx})
    if missing:
        raise ValueError("Missing variable(s): " + ", ".join(missing))
    return re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: str(ctx[m.group(1)]), body)


def commands_for(dev, body: str, vars: dict):
    p = profile(dev)
    lines = [l for l in render(body, dev, vars).splitlines() if l.strip()]
    pre = [p["enter_cfg"]] if p["enter_cfg"] else []
    post = [x for x in (p["exit_cfg"], p["save_cmd"]) if x]
    return pre + lines + post


_dev_locks: dict[int, threading.Lock] = {}
_dev_locks_guard = threading.Lock()


def _dev_lock(did: int) -> threading.Lock:
    with _dev_locks_guard:
        return _dev_locks.setdefault(did, threading.Lock())


def run_push(job_id: int, body: str, vars: dict, ids: list, user: str):
    devs = db.q("SELECT * FROM devices WHERE id = ANY(%s) ORDER BY id", (ids,))
    results = []

    def one(d):
        r = {"device": d["name"], "ok": False, "output": "", "diff": []}
        try:
            with _dev_lock(d["id"]):
                before = take(d, user, "pre-push")
                cmds = commands_for(d, body, vars)
                out = ssh.run_commands(d, cmds, profile(d), limit=40)
                r["output"] = "\n".join(f"{c}\n{o}" for c, o in out)
                after = take(d, user, "post-push")
                if after["changed"] and before.get("id") and after.get("id"):
                    rows = {x["id"]: x["content"] for x in db.q("SELECT id,content FROM config_snapshots WHERE id = ANY(%s)", ([before["id"], after["id"]],))}
                    if before["id"] in rows and after["id"] in rows:
                        r["diff"] = diff(security.dec_text(rows[before["id"]]), security.dec_text(rows[after["id"]]))
            r["ok"] = True
        except Exception as e:
            r["output"] += f"\nERROR: {e}"
        return r
    try:
        with ThreadPoolExecutor(max_workers=4) as ex:
            results = list(ex.map(one, devs))
        status = "done" if all(r["ok"] for r in results) else "failed"
    except Exception:
        log.error(traceback.format_exc())
        status = "failed"
    db.ex("UPDATE config_jobs SET status=%s, finished_at=now(), results=%s WHERE id=%s", (status, db.J(results), job_id))


def start_push(name, body, vars, ids, user):
    cmds_preview = body
    j = db.q1("INSERT INTO config_jobs(name,kind,commands,device_ids,started_by) VALUES (%s,'push',%s,%s,%s) RETURNING id", (name, cmds_preview, ids, user))
    threading.Thread(target=run_push, args=(j["id"], body, vars, ids, user), daemon=True).start()
    return j["id"]


def compliance(site: str = ""):
    rules = db.q("SELECT * FROM config_rules ORDER BY id")
    out = []
    sql = ("SELECT d.id,d.name,d.os_profile,s.content,s.taken_at FROM devices d "
           "JOIN LATERAL (SELECT content,taken_at FROM config_snapshots WHERE device_id=d.id ORDER BY taken_at DESC LIMIT 1) s ON true"
           + (" WHERE d.site=%s" if site else ""))
    for d in db.q(sql, (site,) if site else None):
        text = readable(d["content"])
        if text is None:
            continue
        for r in rules:
            if r["os_profile"] and r["os_profile"] != d["os_profile"]:
                continue
            try:
                found = bool(re.search(r["pattern"], text, re.M | re.I))
            except re.error:
                continue
            out.append({"device": d["name"], "device_id": d["id"], "rule": r["name"], "rule_id": r["id"], "severity": r["severity"], "pass": found == r["must_match"], "taken_at": d["taken_at"]})
    return out


def drift_lines_count(a: str, b: str) -> int:
    """Count added/removed lines between two normalized configs."""
    return sum(
        1 for l in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=0)
        if l[:1] in "+-" and l[:3] not in ("+++", "---")
    )


def drift_report(site: str = ""):
    """Compare each device's Golden baseline snapshot against its latest snapshot."""
    sql = (
        "SELECT d.id, d.name, d.site, "
        "g.id AS golden_id, g.sha AS golden_sha, g.taken_at AS golden_at, g.content AS golden_content, "
        "l.id AS latest_id, l.sha AS latest_sha, l.taken_at AS latest_at, l.content AS latest_content "
        "FROM devices d "
        "JOIN LATERAL (SELECT id, sha, taken_at, content FROM config_snapshots WHERE device_id=d.id AND is_golden ORDER BY taken_at DESC LIMIT 1) g ON true "
        "JOIN LATERAL (SELECT id, sha, taken_at, content FROM config_snapshots WHERE device_id=d.id ORDER BY taken_at DESC LIMIT 1) l ON true"
        + (" WHERE d.site=%s" if site else "")
        + " ORDER BY d.name"
    )
    out = []
    for r in db.q(sql, (site,) if site else None):
        drifted = r["golden_sha"] != r["latest_sha"]
        lines = 0
        if drifted:
            a, b = readable(r["golden_content"]), readable(r["latest_content"])
            lines = drift_lines_count(a, b) if a is not None and b is not None else 0
        out.append({
            "device_id": r["id"],
            "device": r["name"],
            "site": r["site"],
            "golden_id": r["golden_id"],
            "golden_at": r["golden_at"],
            "latest_id": r["latest_id"],
            "latest_at": r["latest_at"],
            "drifted": drifted,
            "drift_lines": lines,
        })
    out.sort(key=lambda x: (not x["drifted"], x["device"]))
    return out


def check_drift():
    """Open or resolve config_drift alerts based on Golden baseline comparison."""
    from . import alerting
    rep = drift_report()
    drifted_ids = set()
    for r in rep:
        if r["drifted"]:
            drifted_ids.add(r["device_id"])
            dev = db.q1("SELECT * FROM devices WHERE id=%s", (r["device_id"],))
            if dev:
                alerting.open_alert(
                    dev,
                    "config_drift",
                    "warning",
                    f"Config drift on {dev['name']} ({r['drift_lines']} line(s) from Golden baseline)",
                    f"drift:{dev['id']}",
                )
    for a in db.q("SELECT id, device_id FROM alerts WHERE state<>'resolved' AND fingerprint LIKE 'drift:%'"):
        if a["device_id"] not in drifted_ids:
            alerting.resolve(f"drift:{a['device_id']}")
    return {"checked": len(rep), "drifted": len(drifted_ids)}
