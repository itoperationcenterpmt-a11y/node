"""2.10.1: logs are counted once when they arrive, and pages no longer read the raw rows."""
import contextlib, datetime as dt, pathlib, re

import pytest

from app import backup, db, logroll, main, reports, soc

APP = pathlib.Path(logroll.__file__).parent
UTC = dt.timezone.utc


@pytest.mark.parametrize("hours,step", [(1, 300), (2, 300), (3, 1800), (24, 1800), (720, 1800)])
def test_window_starts_on_the_nearest_slot(hours, step):
    s, a, b = logroll.window("soc_roll", hours)
    want = dt.datetime.now(UTC) - dt.timedelta(hours=hours)
    assert s == step and a.timestamp() % step == 0 and abs((a - want).total_seconds()) <= step / 2 + 1 and b > dt.datetime.now(UTC)


def test_the_window_before_ends_where_the_window_starts():
    _, a, _ = logroll.window("soc_roll", 24)
    _, a0, b0 = logroll.window("soc_roll", 24, 24)
    assert b0 == a and a - a0 == dt.timedelta(hours=24)


def test_every_count_has_a_column_and_a_rule():
    schema = re.search(r"CREATE TABLE IF NOT EXISTS soc_roll \((.*?)\) WITH", (APP / "schema.sql").read_text(encoding="utf-8"), re.S)[1]
    sql, args = logroll._soc_sql()
    for k in logroll.COUNTS:
        assert f" {k} int NOT NULL" in schema and f"{k}=soc_roll.{k}+EXCLUDED.{k}" in sql
    assert set(re.findall(r"%\((\w+)\)s", sql)) == {"a", "b"} | set(args)


class FakeDb:
    """Keeps the marks of one stream and notes which ids were counted."""
    def __init__(self, top, first=1):
        self.top, self.first, self.row, self.ranges = top, first, None, []

    def q1(self, sql, args=None):
        if "max(id)" in sql:
            return {"m": self.top}
        if "min(id)" in sql:
            return {"m": self.first}
        return dict(self.row) if self.row else None

    def ex(self, sql, args=None):
        if sql.startswith("INSERT"):
            self.row = {"stream": args[0], "lo": args[1], "hi": args[2], "done": False}
        else:
            self.row["done"] = True

    @contextlib.contextmanager
    def tx(self):
        yield self

    def execute(self, sql, args=None):
        if sql.startswith("UPDATE log_roll_state SET hi") or sql.startswith("UPDATE log_roll_state SET lo"):
            col = sql.split("SET ")[1][:2]
            self.rowcount = int(self.row[col] == args[2])
            if self.rowcount:
                self.row[col] = args[0]
        elif isinstance(args, dict):
            self.ranges.append((args["a"], args["b"]))
        return self

    def fetchone(self):
        return {"t": None}


@pytest.fixture
def fake(monkeypatch):
    f = FakeDb(1000)
    for k in ("q1", "ex", "tx"):
        monkeypatch.setattr(db, k, getattr(f, k))
    monkeypatch.setattr(logroll, "SETTLE", 0)
    return f


def test_every_row_is_counted_exactly_once(fake, monkeypatch):
    monkeypatch.setattr(logroll, "CHUNK", 70)
    while not (r := logroll._back("log", 300))[0]:
        fake.top += 50  # logs keep coming in while the old ones are counted
        logroll._live("log", fake.top)
    ids = sorted(i for a, b in fake.ranges for i in range(a + 1, b + 1))
    assert ids == list(range(1, fake.top + 1))


def test_after_a_restore_new_logs_are_not_skipped(fake):
    logroll._live("log", 1000)
    fake.row, fake.top = None, 40  # the restored table starts at lower ids
    logroll._live("log", 1000)
    assert fake.row["hi"] == 40


def test_insights_read_no_day_of_raw_messages():
    src = (APP / "insight_deep.py").read_text(encoding="utf-8")
    raw = re.findall(r"FROM events\b(.*?)\"\"\"", src, re.S)
    assert raw and all("interval '24 hours'" not in x or "app='panorama-config'" in x for x in raw) and "app='panorama-config'" in db.LATE_INDEXES["events_panorama"]


def test_backups_leave_the_counts_out():
    src = (APP / "backup.py").read_text(encoding="utf-8")
    assert "*logroll.TABLES" in src and "logroll.reset(c)" in src and set(logroll.TABLES) <= set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", (APP / "schema.sql").read_text(encoding="utf-8")))
    assert backup.LOGS == ("events", "soc_events")


def test_queue_search_passes_as_many_values_as_it_asks_for(monkeypatch):
    seen = []
    monkeypatch.setattr(db, "q", lambda sql, args=None: seen.append((sql, args)) or [])
    for cat in ("security", "auth", "system", "all"):
        for q, obs in (("", None), ("10.1.2.3", ["FW-1"])):
            soc._soc_analyst_queue_compute(24, cat, q, 45, obs)
            sql, args = next(x for x in reversed(seen) if "candidate_pool" in x[0])
            assert len(re.findall(r"(?<!%)%s", sql)) == len(args)


def test_scripts_carry_a_version_and_are_kept():
    html = main.page()
    links = re.findall(r'(?:src|href)="(/static/[^"]+\.(?:js|css)[^"]*)"', html)
    assert len(links) > 30 and all(re.search(r"\?v=\d+-\d+$", x) for x in links)


def test_a_change_never_joins_an_older_read():
    js = (APP / "static" / "core.js").read_text(encoding="utf-8")
    assert js.count("flying.clear()") == 2


def test_sla_board_reads_full_days_from_the_daily_lines():
    src = (APP / "reports.py").read_text(encoding="utf-8")
    body = src[src.index("def _sla_board"):src.index('@router.get("/reports/{key}")')]
    assert "avail_daily" in body and "rollup.span(rollup.today())[0]" in body and callable(reports.sla_board)


def test_backup_blocks_hold_every_byte():
    rows = [bytes([65 + i % 26]) * (i % 50) for i in range(5000)]
    out = list(backup.blocks(iter(map(memoryview, rows)), 4096))
    assert b"".join(out) == b"".join(rows) and all(len(x) >= 4096 for x in out[:-1]) and list(backup.blocks(iter([]))) == []


def test_pages_pick_single_vpn_and_serious_logs_from_the_small_copy():
    src = (APP / "soc.py").read_text(encoding="utf-8")
    for x in re.findall(r"FROM soc_events\b([^()]{0,260})", src):
        assert "'globalprotect'" not in x and "severity='critical'" not in x and "severity='high'" not in x, x
    cols = re.search(r"CREATE TABLE IF NOT EXISTS soc_pick \((.*?)\);", (APP / "schema.sql").read_text(encoding="utf-8"), re.S)[1]
    assert all(re.search(rf"\b{c} (text|int|bigint|timestamptz)", cols) for c in logroll.PICK.split(", "))


def test_event_groups_read_the_log_once():
    """Grouping read the newest events twice and sorted their texts on disk; a large server never answered."""
    src = open("app/siem.py", encoding="utf-8").read()
    body = src[src.index("def _groups("):src.index('@router.get("/siem/summary")')]
    assert body.count("FROM events e") == 1 and "array_agg" not in body
    assert "GROUP_CAP + 1" in body and '"seen"' in body


def test_errors_and_rare_sources_have_their_own_index():
    from app import db, siem
    assert "severity <= 3" in db.LATE_INDEXES["events_errors"] and "source <> 'syslog'" in db.LATE_INDEXES["events_rare"]
    where, args = siem._filter({}, "", False, 3, 0, "", "", 24, "", "")
    assert "e.severity <= 3" in where and args == [24]
    assert "severity" not in siem._filter({}, "", False, None, 0, "", "", 24, "", "")[0]


def test_event_groups_are_kept_ready(monkeypatch):
    from app import siem
    seen, naps = [], []

    def nap(s):
        naps.append(s)
        if len(naps) == 2:
            raise SystemExit
    monkeypatch.setattr(siem, "groups", lambda **k: seen.append(k) or (_ for _ in ()).throw(RuntimeError("db away")))
    monkeypatch.setattr(siem.time, "sleep", nap)
    try:
        siem._keep_groups()
    except SystemExit:
        pass
    assert [k["sev"] for k in seen] == [None, 3] and naps == [120, 600]  # one failure does not stop the next
