import contextlib, contextvars, os, pathlib, time
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from . import config

pool: ConnectionPool | None = None
J = Jsonb


def connect(retries: int = 30):
    global pool
    max_sz = max(20, int(os.getenv("DB_POOL_MAX", "40")))
    pool = ConnectionPool(config.DATABASE_URL, min_size=4, max_size=max_sz, kwargs={"row_factory": dict_row}, open=False)
    for i in range(retries):
        try:
            pool.open(wait=True, timeout=5)
            return
        except Exception as e:  # database may still be starting
            config.log.warning("waiting for database (%s)", e)
            time.sleep(2)
    raise RuntimeError("database not reachable")


def migrate():
    sql = (pathlib.Path(__file__).parent / "schema.sql").read_text(encoding="utf-8")
    with pool.connection() as c:
        c.execute(sql)


@contextlib.contextmanager
def tx():
    """Run multiple statements in one atomic PostgreSQL transaction."""
    with pool.connection() as c, c.transaction():
        yield c


_slow = contextvars.ContextVar("slow_s", default=0)


@contextlib.contextmanager
def slow(seconds: int):
    """Reads inside this block may run longer than the server's per-statement limit. For reports over millions of rows."""
    token = _slow.set(seconds)
    try:
        yield
    finally:
        _slow.reset(token)


def _read(sql, args, one: bool):
    with pool.connection() as c:
        if not _slow.get():
            cur = c.execute(sql, args)
            return cur.fetchone() if one else cur.fetchall()
        with c.transaction():
            c.execute("SELECT set_config('statement_timeout', %s, true)", (f"{_slow.get()}s",))
            cur = c.execute(sql, args)
            return cur.fetchone() if one else cur.fetchall()


def q(sql, args=None):
    return _read(sql, args, False)


def q1(sql, args=None):
    return _read(sql, args, True)


def ex(sql, args=None):
    with pool.connection() as c:
        cur = c.execute(sql, args)
        return cur.fetchone() if cur.description else None


LATE_INDEXES = {"events_panorama": "ON events(ts DESC) WHERE app='panorama-config'",
                # errors and the quiet sources are a few lines in a thousand: without these a page reads the whole day to find them
                "events_errors": "ON events(ts DESC) WHERE severity <= 3",
                "events_rare": "ON events(source, ts DESC) WHERE source <> 'syslog' AND source <> 'panorama'"}


def late_indexes():
    """Indexes on tables that may already hold millions of rows. Built beside the running system, so a start after an update is not held up and logs keep coming in."""
    import psycopg
    with psycopg.connect(config.DATABASE_URL, autocommit=True) as c:
        c.execute("SET statement_timeout = 0")
        for name, body in LATE_INDEXES.items():
            r = c.execute("SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(%s)", (name,)).fetchone()
            if r and r[0]:
                continue
            if r:  # left half built by a restart
                c.execute(f"DROP INDEX {name}")
            c.execute(f"CREATE INDEX CONCURRENTLY {name} {body}")
            config.log.info("index %s is ready", name)


def copy_rows(table_cols: str, rows):
    with pool.connection() as c, c.cursor() as cur:
        with cur.copy(f"COPY {table_cols} FROM STDIN") as cp:
            for r in rows:
                cp.write_row(r)


def purge_batched(table: str, where_sql: str, args=None, batch: int = 50000) -> int:
    """Delete rows in bounded ctid batches to avoid long table locks on large time-series tables."""
    total = 0
    sql = f"DELETE FROM {table} WHERE ctid IN (SELECT ctid FROM {table} WHERE {where_sql} LIMIT %s)"
    params = tuple(args or ()) + (batch,)
    while True:
        with pool.connection() as c:
            cur = c.execute(sql, params)
            n = cur.rowcount or 0
            total += n
            if n < batch:
                return total
