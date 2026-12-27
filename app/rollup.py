"""One line per device and day: how often it answered, how fast, and how full its watched links were. Measurements are kept for a month, these lines for years, so a monthly report always has the whole month."""
import datetime as dt
from . import db, settings

MIN_POLLS = 10
BIN = "date_bin('30 seconds', {}, '2026-01-01+00')"
BLIND_SHARE, BLIND_MIN = .3, 10  # a third of at least this many devices silent in the same half minute: NODE could not see, so nothing is known about the sites


def seen(col: str = "m.ts") -> str:
    """SQL condition: leave out the moments in which NODE itself was cut off."""
    return f" AND NOT EXISTS (SELECT 1 FROM blind_rounds z WHERE z.at = {BIN.format(col)})"


def blind_minutes(a: dt.datetime, b: dt.datetime) -> float:
    return db.q1("SELECT count(*)*0.5 m FROM blind_rounds WHERE at >= %s AND at < %s", (a, b))["m"]


def tz() -> float:
    return float((db.q1("SELECT tz_offset FROM duty_cfg") or {"tz_offset": 7})["tz_offset"])


def today() -> dt.date:
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=tz())).date()


def span(day: dt.date) -> tuple[dt.datetime, dt.datetime]:
    a = dt.datetime.combine(day, dt.time(), dt.timezone.utc) - dt.timedelta(hours=tz())
    return a, a + dt.timedelta(days=1)


def day(d: dt.date):
    a, b = span(d)
    with db.tx() as c:
        c.execute("SET LOCAL statement_timeout = '300s'")
        c.execute("DELETE FROM blind_rounds WHERE at >= %s AND at < %s", (a, b))
        c.execute(f"""INSERT INTO blind_rounds(at) SELECT {BIN.format('ts')} FROM metrics WHERE key='up' AND ts >= %s AND ts < %s
                      GROUP BY 1 HAVING count(DISTINCT device_id) >= %s AND avg(1-value) >= %s ON CONFLICT DO NOTHING""", (a, b, BLIND_MIN, BLIND_SHARE))
        c.execute(f"""INSERT INTO avail_daily(day,device_id,polls,up,ping_ms,loss)
                     SELECT %s, m.device_id, count(*) FILTER (WHERE key='up'), coalesce(sum(value) FILTER (WHERE key='up'),0), avg(value) FILTER (WHERE key='ping_ms'), avg(value) FILTER (WHERE key='loss')
                     FROM metrics m JOIN devices d ON d.id=m.device_id WHERE ts >= %s AND ts < %s AND key IN ('up','ping_ms','loss'){seen()} GROUP BY 2 HAVING count(*) FILTER (WHERE key='up') > 0
                     ON CONFLICT (day,device_id) DO UPDATE SET polls=EXCLUDED.polls, up=EXCLUDED.up, ping_ms=EXCLUDED.ping_ms, loss=EXCLUDED.loss""", (d, a, b))
        c.execute("""INSERT INTO link_daily(day,device_id,port,in_p95,out_p95,util_p95,util_max)
                     SELECT %s, m.device_id, regexp_replace(key, '^if:(.*):(in|out|util)$', '\\1') port, percentile_cont(.95) WITHIN GROUP (ORDER BY value) FILTER (WHERE key LIKE '%%:in'),
                            percentile_cont(.95) WITHIN GROUP (ORDER BY value) FILTER (WHERE key LIKE '%%:out'), percentile_cont(.95) WITHIN GROUP (ORDER BY value) FILTER (WHERE key LIKE '%%:util'), max(value) FILTER (WHERE key LIKE '%%:util')
                     FROM metrics m JOIN devices d ON d.id=m.device_id WHERE ts >= %s AND ts < %s AND key ~ '^if:.*:(in|out|util)$' GROUP BY 2,3
                     ON CONFLICT (day,device_id,port) DO UPDATE SET in_p95=EXCLUDED.in_p95, out_p95=EXCLUDED.out_p95, util_p95=EXCLUDED.util_p95, util_max=EXCLUDED.util_max""", (d, a, b))


def run():
    """Every full day that still has measurements and no line yet, yesterday, and today so far."""
    first = db.q1("SELECT min(ts) t FROM metrics")["t"]
    if not first:
        return 0
    t, d, n = today(), (first + dt.timedelta(hours=tz())).date(), 0
    have = {r["day"] for r in db.q("SELECT DISTINCT day FROM avail_daily")}
    while d < t:
        if d not in have or d == t - dt.timedelta(days=1):  # yesterday was last written before it was over
            day(d)
            n += 1
        d += dt.timedelta(days=1)
    day(t)  # the running day, so this month's report is never a day behind
    return n


def purge():
    days = int(settings.get("log_summary_days"))
    for tbl in ("avail_daily", "link_daily"):
        db.purge_batched(tbl, "day < current_date - %s::int", (days,))
    db.ex("DELETE FROM blind_rounds WHERE at < now() - (%s * interval '1 day')", (days,))
