"""Counts of the raw logs, kept up to date as the logs arrive.

soc_events and events grow by millions of rows a day, so a page that counts them when it opens waits for minutes and slows down everything else on the disk.
Here every row is counted once: a worker reads only the rows that are new since its last round (by id) and adds them to small tables, one line per time slot and value.
Pages read those tables. After an update the worker also counts the logs that are already there, newest first, until all of them are in.

    soc_roll   firewall logs per slot, firewall and one dimension (DIMS)
    soc_src    firewall logs per hour and source address: alarming lines (h), threats (t), and the targets (d) and ports (p) an internal address was stopped at
    soc_pick   the serious, VPN and failed sign-in logs themselves, which pages list one by one
    log_roll   event log lines per slot, device, source and severity

Everything here can be worked out again from the raw logs, so backups leave it out."""
import contextlib, datetime as dt, logging, threading, time
from . import db, settings

log = logging.getLogger("node")
UTC = dt.timezone.utc
TABLES = ("soc_roll", "soc_src", "soc_pick", "log_roll", "log_roll_state")
TICK, SETTLE = 20, 20  # seconds. An id is handed out a moment before its row can be read, so ids are counted only when they are SETTLE seconds old
CHUNK, WORK_S = 100_000, 3.0  # rows per step at first; afterwards as many as fit in about WORK_S seconds
STEP = 1800
FINE = {"soc_roll": (300, 2), "log_roll": (600, 6)}  # table: (shorter slot in seconds, longest view in hours that uses it)
SRC_DAYS = 8
ALL_TIME = dt.datetime(2000, 1, 1, tzinfo=UTC)
TOTAL, APP, URL, COUNTRY, ZONE, ACTION, TOP, OPEN, THREAT = range(9)  # dimensions of soc_roll
COUNTS = ("total", "threats", "critical", "high", "medium", "low", "denied", "blocked", "vpn_ok", "auth_fail", "failed_auth", "allowed_crit_high", "hot", "hot_blocked")
SEP = "\x1f"


def _soc_sql() -> tuple[str, dict]:
    from . import soc
    alarming = "severity IN ('critical','high','medium')"
    sums = {
        "total": "true", "threats": "log_type IN ('threat','url') OR severity IN ('critical','high')", "critical": "severity='critical'", "high": "severity='high'", "medium": "severity='medium'",
        "low": "severity NOT IN ('critical','high','medium')", "denied": "action = ANY(%(deny)s)", "blocked": "lower(action) = ANY(%(deny)s)",
        "vpn_ok": "log_type='globalprotect' AND action IN ('allow','success','succeeded') AND lower(subtype) = ANY(%(tunnel)s)",
        "auth_fail": "action='auth-failed' OR (log_type='globalprotect' AND action LIKE '%%fail%%')",
        "failed_auth": "action='auth-failed' OR (log_type='globalprotect' AND (action LIKE '%%fail%%' OR severity IN ('critical','high')))",
        "allowed_crit_high": "severity IN ('critical','high') AND log_type NOT IN ('system','config') AND action IN ('allow','allowed','alert')",
        "hot": f"{alarming} AND log_type NOT IN ('system','config')", "hot_blocked": f"{alarming} AND log_type NOT IN ('system','config') AND lower(action) = ANY(%(deny)s)"}
    fine, hours = FINE["soc_roll"]
    return f"""WITH r AS MATERIALIZED (SELECT ts, source='sample' sample, observer, log_type, severity, action, app, url_category, src_country, src_zone, dst_zone, src_ip, dst_ip, dst_port, threat_name, rule,
                 {', '.join(f'({v}) is_{k}' for k, v in sums.items() if k != 'total')}
                 FROM soc_events WHERE id > %(a)s AND id <= %(b)s),
        one AS (INSERT INTO soc_roll(step,dim,bucket,observer,val,sample,first_ts,{','.join(COUNTS)})
            SELECT s.step, d.dim, date_bin(s.step * interval '1 second', r.ts, TIMESTAMPTZ '2000-01-01'), r.observer, left(d.val, 300), r.sample, min(r.ts), count(*), {', '.join(f'count(*) FILTER (WHERE is_{k})' for k in COUNTS[1:])}
            FROM r CROSS JOIN (VALUES ({STEP}),({fine})) s(step) CROSS JOIN LATERAL (VALUES ({TOTAL}, ''), ({APP}, r.app), ({URL}, r.url_category), ({COUNTRY}, r.src_country),
                ({ZONE}, r.src_zone), ({ZONE}, CASE WHEN r.dst_zone <> r.src_zone THEN r.dst_zone ELSE '' END), ({ACTION}, lower(r.action)),
                ({TOP}, CASE WHEN r.severity IN ('critical','high') THEN concat_ws('{SEP}', r.severity, coalesce(nullif(r.src_zone,''), nullif(r.dst_zone,''), 'untrust'), coalesce(nullif(r.threat_name,''), nullif(r.rule,''), r.app, r.log_type)) ELSE '' END),
                ({OPEN}, CASE WHEN r.severity IN ('critical','high') AND r.log_type NOT IN ('system','config') THEN md5(concat_ws('{SEP}', r.log_type, r.threat_name, r.severity, r.action)) ELSE '' END),
                ({THREAT}, CASE WHEN r.log_type='threat' THEN r.threat_name ELSE '' END)) d(dim, val)
            WHERE (d.dim = {TOTAL} OR d.val <> '') AND (s.step = {STEP} OR r.ts > now() - interval '{hours + 2} hours') GROUP BY 1, 2, 3, 4, 5, 6
            ON CONFLICT (step,dim,bucket,observer,val,sample) DO UPDATE SET first_ts=least(soc_roll.first_ts, EXCLUDED.first_ts), {', '.join(f'{k}=soc_roll.{k}+EXCLUDED.{k}' for k in COUNTS)}),
        two AS (INSERT INTO soc_src(kind,bucket,src_ip,observer,val,sample,n,blocked,last_ts)
            SELECT k.kind, date_bin('1 hour', r.ts, TIMESTAMPTZ '2000-01-01'), r.src_ip, r.observer, k.val, r.sample, count(*), count(*) FILTER (WHERE r.is_blocked), max(r.ts)
            FROM (SELECT ts, sample, observer, src_ip, dst_ip, dst_port, log_type, is_hot, is_blocked, is_denied OR {alarming} stopped, src_ip ~ '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)' inside FROM r WHERE src_ip <> '' AND ts > now() - interval '{SRC_DAYS} days') r
            CROSS JOIN LATERAL (VALUES ('h', '', r.is_hot), ('t', '', r.log_type='threat'), ('d', r.dst_ip, r.inside AND r.stopped), ('p', coalesce(r.dst_port::text, ''), r.inside AND r.stopped)) k(kind, val, want) WHERE k.want GROUP BY 1, 2, 3, 4, 5, 6
            ON CONFLICT (kind,bucket,src_ip,observer,val,sample) DO UPDATE SET n=soc_src.n+EXCLUDED.n, blocked=soc_src.blocked+EXCLUDED.blocked, last_ts=greatest(soc_src.last_ts, EXCLUDED.last_ts))
        SELECT max(ts) t FROM r""", {"deny": list(soc.DENY_ACTIONS), "tunnel": list(soc.GP_GATEWAY_TUNNEL_SUBTYPES)}


def _log_sql() -> tuple[str, dict]:
    fine, hours = FINE["log_roll"]
    return f"""WITH r AS MATERIALIZED (SELECT ts, coalesce(device_id, 0) device_id, source, severity, CASE WHEN source='panorama' THEN coalesce(app,'') ELSE '' END app, src_ip, CASE WHEN device_id IS NULL THEN left(coalesce(host,''), 200) ELSE '' END host
                 FROM events WHERE id > %(a)s AND id <= %(b)s),
        one AS (INSERT INTO log_roll(step,bucket,device_id,source,severity,app,src_ip,host,n,last_ts)
            SELECT s.step, date_bin(s.step * interval '1 second', r.ts, TIMESTAMPTZ '2000-01-01'), r.device_id, r.source, r.severity, r.app, r.src_ip, r.host, count(*), max(r.ts)
            FROM r CROSS JOIN (VALUES ({STEP}),({fine})) s(step) WHERE s.step = {STEP} OR r.ts > now() - interval '{hours + 2} hours' GROUP BY 1, 2, 3, 4, 5, 6, 7, 8
            ON CONFLICT (step,bucket,device_id,source,severity,app,src_ip,host) DO UPDATE SET n=log_roll.n+EXCLUDED.n, last_ts=greatest(log_roll.last_ts, EXCLUDED.last_ts))
        SELECT max(ts) t FROM r""", {}


PICK = "id, ts, source, log_type, subtype, observer, device_id, src_ip, dst_ip, src_port, dst_port, src_zone, dst_zone, src_country, app, url_category, rule, threat_name, username, severity, action, bytes"


def _pick_sql() -> tuple[str, dict]:
    from . import soc
    return f"""WITH r AS MATERIALIZED (SELECT {PICK}, severity IN ('critical','high') OR log_type='globalprotect' OR action='auth-failed'
                    OR (log_type IN ('system','config') AND (severity='medium' OR lower(action) = ANY(%(deny)s) OR lower(action) LIKE '%%fail%%')) keep FROM soc_events WHERE id > %(a)s AND id <= %(b)s),
        one AS (INSERT INTO soc_pick({PICK}) SELECT {PICK} FROM r WHERE keep ON CONFLICT DO NOTHING)
        SELECT max(ts) t FROM r""", {"deny": list(soc.DENY_ACTIONS)}


STREAMS = {"pick": ("soc_events", _pick_sql), "soc": ("soc_events", _soc_sql), "log": ("events", _log_sql)}
_locks = {k: threading.Lock() for k in STREAMS}
_disk = threading.Lock()  # one stream at a time reads old logs


# ---------- counting ----------
def _top(stream) -> int:
    return db.q1(f"SELECT coalesce(max(id), 0) m FROM {STREAMS[stream][0]}")["m"]


def _count(stream, a: int, b: int, col: str) -> float:
    """Add the rows with a < id <= b and move the mark `col` (hi: new logs, lo: logs from before) in the same transaction, so no row is ever counted twice. Returns the seconds it took."""
    t0 = time.monotonic()
    sql, args = STREAMS[stream][1]()
    with db.tx() as c:
        c.execute("SET LOCAL statement_timeout = '600s'")
        c.execute("SET LOCAL work_mem = '64MB'")
        was, now = (a, b) if col == "hi" else (b, a)
        if not c.execute(f"UPDATE log_roll_state SET {col}=%s WHERE stream=%s AND {col}=%s", (now, stream, was)).rowcount:
            return 0.0  # the logs were replaced by a restore in the meantime
        last = c.execute(sql, {**args, "a": a, "b": b}).fetchone()["t"]
        if col == "lo" and last:  # rows that came in before these happened before these, give or take late delivery
            c.execute("UPDATE log_roll_state SET covered=least(covered, %s) WHERE stream=%s", (min(last, dt.datetime.now(UTC)) + dt.timedelta(hours=1), stream))
    return time.monotonic() - t0


def _state(stream) -> dict:
    r = db.q1("SELECT * FROM log_roll_state WHERE stream=%s", (stream,))
    if r:
        return r
    top = _top(stream)
    time.sleep(SETTLE if top else 0)
    db.ex("INSERT INTO log_roll_state(stream,lo,hi,covered,done) VALUES (%s,%s,%s,now() + interval '1 hour',false) ON CONFLICT DO NOTHING", (stream, top, top))
    return db.q1("SELECT * FROM log_roll_state WHERE stream=%s", (stream,))


def _live(stream, top: int):
    s = _state(stream)
    top = min(top, _top(stream))  # after a restore the ids may start lower again
    while s["hi"] < top:
        b = min(s["hi"] + CHUNK, top)
        _count(stream, s["hi"], b, "hi")
        s = _state(stream)


def _back(stream, size: int) -> tuple[bool, int, float]:
    """One step into the logs that were there before. Returns (finished, size of the next step, seconds)."""
    s = _state(stream)
    if s["done"]:
        return True, size, 0
    first = db.q1(f"SELECT min(id) m FROM {STREAMS[stream][0]}")["m"]
    if first is None or s["lo"] < first:
        db.ex("UPDATE log_roll_state SET done=true, covered=%s WHERE stream=%s AND lo=%s", (ALL_TIME, stream, s["lo"]))
        log.info("all stored %s logs are counted", stream)
        return True, size, 0
    a = max(s["lo"] - size, first - 1)
    took = _count(stream, a, s["lo"], "lo")
    return False, int(min(500_000, max(20_000, size * min(2.0, WORK_S / max(took, .1))))), took


def _run(stream):
    mark, seen, size, done, due = 0, 0.0, CHUNK, False, 0.0
    while True:
        try:
            with _locks[stream]:
                now = time.monotonic()
                if now >= due:
                    if mark and now - seen >= SETTLE:
                        _live(stream, mark)
                    mark, seen, due = _top(stream), time.monotonic(), time.monotonic() + TICK
            # the picked logs of the last two days come first: without them the security pages have little to show
            if not done and (stream == "pick" or covered("pick") < dt.datetime.now(UTC) - dt.timedelta(hours=48)):
                with _disk:
                    with _locks[stream]:
                        done, size, took = _back(stream, size)
                    time.sleep(max(.2, took))  # the disk is busy at most half of the time
                time.sleep(.1)  # let another stream have its turn
            else:
                time.sleep(TICK if done else 5)
        except Exception as e:
            log.warning("counting the %s logs failed, trying again in a minute: %s", stream, e)
            time.sleep(60)


def catch_up():
    """Count the firewall logs that were just stored, without waiting for the next round."""
    top = _top("soc")
    time.sleep(1)
    for k in ("pick", "soc"):
        with _locks[k]:
            _live(k, top)


@contextlib.contextmanager
def held():
    """Keeps the counting of firewall logs still inside a `with` block."""
    with _locks["pick"], _locks["soc"]:
        yield


def _late():
    try:
        wait(7200)
        db.late_indexes()
    except Exception as e:
        log.warning("an index could not be built, next try at the next start: %s", e)


def start():
    threading.Thread(target=_late, name="late-indexes", daemon=True).start()
    for k in STREAMS:
        threading.Thread(target=_run, args=(k,), name=f"logroll-{k}", daemon=True).start()


def wait(seconds: float) -> bool:
    """Wait until all stored logs are counted."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if all(covered(k) == ALL_TIME for k in STREAMS):
            return True
        time.sleep(15)
    return False


def reset(c):
    """The raw logs were replaced: forget the counts and start over."""
    c.execute("TRUNCATE " + ", ".join(TABLES))


def forget_sample():
    for t in ("soc_roll", "soc_src"):
        db.ex(f"DELETE FROM {t} WHERE sample")
    db.ex("DELETE FROM soc_pick WHERE source='sample'")


def purge():
    days = int(settings.get("siem_retention_days") or 30) + 3
    for t, (fine, hours) in FINE.items():
        db.purge_batched(t, "step=%s AND bucket < now() - (%s * interval '1 day')", (STEP, days))
        db.purge_batched(t, "step=%s AND bucket < now() - (%s * interval '1 hour')", (fine, hours + 2))
    db.purge_batched("soc_pick", "ts < now() - (%s * interval '1 day')", (days,))
    db.purge_batched("soc_src", f"bucket < now() - interval '{SRC_DAYS} days'")


# ---------- reading ----------
def covered(stream) -> dt.datetime:
    """From this moment on every log is counted."""
    r = db.q1("SELECT covered FROM log_roll_state WHERE stream=%s", (stream,))
    return r["covered"] if r else dt.datetime.now(UTC)


def window(table: str, hours: float, offset: float = 0) -> tuple[int, dt.datetime, dt.datetime]:
    """(slot length, from, to) for the last `hours`, from and to rounded to the nearest slot. With offset, the same length that many hours earlier."""
    fine, most = FINE[table]
    step = fine if hours + offset <= most else STEP
    t = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).timestamp()
    a = dt.datetime.fromtimestamp((t + step / 2) // step * step, UTC)
    return step, a - dt.timedelta(hours=offset), a + dt.timedelta(hours=hours - offset) if offset else dt.datetime.now(UTC) + dt.timedelta(days=2)


def _obs(observers):
    return (" AND observer = ANY(%(obs)s)", {"obs": list(observers)}) if observers is not None else ("", {})


SUMS = ", ".join(f"sum({k})::bigint {k}" for k in COUNTS[:12])


def soc_totals(hours, observers, bucket_s: int) -> dict:
    """The figures of the security page in one read: {"time": [...], "observer": [...], APP: [...], URL: [...], COUNTRY: [...]}."""
    step, a, b = window("soc_roll", hours)
    w, p = _obs(observers)
    p |= {"step": step, "a": a, "b": b, "s": bucket_s}
    out = {"time": [], "observer": [], APP: [], URL: [], COUNTRY: []}
    for r in db.q(f"""SELECT GROUPING(observer) g, to_timestamp(floor(extract(epoch FROM bucket) / %(s)s) * %(s)s) t, observer, {SUMS} FROM soc_roll
                      WHERE step=%(step)s AND dim={TOTAL} AND bucket >= %(a)s AND bucket < %(b)s{w} GROUP BY GROUPING SETS ((2), (observer))""", p):
        out["time" if r["g"] else "observer"].append(r)
    for r in db.q(f"SELECT dim, val, {SUMS} FROM soc_roll WHERE step=%(step)s AND dim IN ({APP},{URL},{COUNTRY}) AND bucket >= %(a)s AND bucket < %(b)s{w} GROUP BY 1, 2", p):
        out[r["dim"]].append(r)
    return out


def soc_before(hours, observers) -> dict:
    """The same length of time just before the window, for the comparison."""
    step, a, b = window("soc_roll", hours, hours)
    if covered("soc") > a:
        return {"threats": 0, "denied": 0, "failed_auth": 0}
    w, p = _obs(observers)
    return db.q1(f"SELECT coalesce(sum(threats),0)::bigint threats, coalesce(sum(denied),0)::bigint denied, coalesce(sum(failed_auth),0)::bigint failed_auth FROM soc_roll WHERE step=%(step)s AND dim={TOTAL} AND bucket >= %(a)s AND bucket < %(b)s{w}",
                 p | {"step": step, "a": a, "b": b})


def soc_top_threat(hours, observers) -> dict | None:
    step, a, b = window("soc_roll", hours)
    w, p = _obs(observers)
    r = db.q1(f"SELECT val, sum(total)::bigint n FROM soc_roll WHERE step=%(step)s AND dim={TOP} AND bucket >= %(a)s AND bucket < %(b)s{w} GROUP BY 1 ORDER BY val LIKE 'critical%%' DESC, 2 DESC, 1 LIMIT 1", p | {"step": step, "a": a, "b": b})
    if not r:
        return None
    sev, zone, name = (r["val"].split(SEP, 2) + ["", ""])[:3]
    return {"name": name, "zone": zone, "severity": sev, "n": r["n"]}


def soc_values(dim: int, hours, limit: int) -> list[str]:
    step, a, b = window("soc_roll", hours)
    return [r["val"] for r in db.q("SELECT DISTINCT val FROM soc_roll WHERE step=%s AND dim=%s AND bucket >= %s AND bucket < %s ORDER BY 1 LIMIT %s", (step, dim, a, b, limit))]


def soc_open(hours) -> int:
    """Different serious events first seen more than 15 minutes ago."""
    step, a, b = window("soc_roll", hours)
    return db.q1(f"SELECT count(*) n FROM (SELECT 1 FROM soc_roll WHERE step=%s AND dim={OPEN} AND bucket >= %s AND bucket < %s GROUP BY val HAVING min(first_ts) <= now() - interval '15 minutes') x", (step, a, b))["n"]


def scans(hours) -> list[dict]:
    """Internal addresses that were stopped at, or alarmed on, 15 or more different targets or ports."""
    return db.q("""SELECT src_ip, max(observer) observer, count(DISTINCT val) FILTER (WHERE kind='d' AND val<>'') dsts, count(DISTINCT val) FILTER (WHERE kind='p' AND val<>'') ports,
                          (sum(n) FILTER (WHERE kind='d'))::bigint hits, max(last_ts) last_ts
                   FROM soc_src WHERE kind IN ('d','p') AND bucket >= date_bin('1 hour', now() - (%s * interval '1 hour') + interval '30 minutes', TIMESTAMPTZ '2000-01-01') GROUP BY 1
                   HAVING count(DISTINCT val) FILTER (WHERE kind='d' AND val<>'') >= 15 OR count(DISTINCT val) FILTER (WHERE kind='p' AND val<>'') >= 15 ORDER BY hits DESC LIMIT 8""", (hours,))
