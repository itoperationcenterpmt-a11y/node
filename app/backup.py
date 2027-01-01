"""Backup and restore of NODE itself: every table as CSV inside one zip (excluding SECRET_KEY / data/secret.key for security).
Scheduled (settings: db_backup_interval_hours, db_backup_keep) and on demand. Restore replaces the data, and takes a safety backup first.
shortcut: logical backup through COPY, fine up to a few GB. For a very large metrics table switch to pg_dump and WAL archiving."""
import csv, datetime as dt, pathlib, re, threading, time, traceback, zipfile
import psycopg
from psycopg.rows import dict_row
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from . import config, db, logroll, notify, security, settings
from .security import audit, need

router = APIRouter()
DIR = lambda: (config.DATA_DIR / "backups")
LAST = {"failed": 0.0}
TEST_DB = "node_restore_test"
_test = threading.Lock()
_making = threading.Lock()  # one backup at a time
LOGS = ("events", "soc_events")  # the raw logs, by far the largest tables
SAMPLE = 32_000_000  # bytes of each raw log table that the restore test really loads
MAX_UPLOAD = 5_000_000_000


def tables():
    return [r["tablename"] for r in db.q("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1")]


def make(label: str = "manual", with_metrics: bool = False) -> dict:
    with _making:
        return _make(label, with_metrics)


def blocks(rows, size: int = 1 << 20):
    """COPY hands over one row at a time. Written one by one, millions of rows keep the interpreter busy and every page waits; in blocks the compression runs beside the rest."""
    buf = bytearray()
    for r in rows:
        buf += r
        if len(buf) >= size:
            yield bytes(buf)
            buf.clear()
    if buf:
        yield bytes(buf)


def _make(label: str, with_metrics: bool) -> dict:
    DIR().mkdir(parents=True, exist_ok=True)
    name = f"node-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}-{re.sub(r'[^a-z]', '', label.lower())[:14] or 'manual'}.zip"
    skip = {*logroll.TABLES, *(() if with_metrics else ("metrics",))}
    part = DIR() / (name + ".part")  # it gets its real name only when complete, so a restart halfway leaves no file that looks like a backup
    for old in DIR().glob("*.part"):
        if time.time() - old.stat().st_mtime > 86400:
            old.unlink(missing_ok=True)
    try:
        with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED) as z, db.pool.connection() as c:
            z.writestr("manifest.txt", f"NODE backup\ncreated={dt.datetime.now(dt.timezone.utc).isoformat()}\nmetrics={'yes' if with_metrics else 'no'}\ntables={','.join(t for t in tables() if t not in skip)}\n")
            c.execute("SET LOCAL statement_timeout = 0")  # large tables take longer than the server's per-statement limit
            for t in tables():
                if t in skip:
                    continue
                # written straight into the zip: holding a multi-GB table in memory runs past the container limit
                with z.open(f"{t}.csv", "w", force_zip64=True) as out, c.cursor() as cur, cur.copy(f'COPY "{t}" TO STDOUT WITH (FORMAT csv, HEADER)') as cp:
                    for chunk in blocks(cp):
                        out.write(chunk)
            # The encryption key is deliberately NOT in the zip. Credentials, configuration snapshots and channel secrets inside are encrypted with it,
            # so a stolen backup is useless alone. Keep SECRET_KEY (or data/secret.key) somewhere safe and separate: restoring needs the same key.
        part.replace(DIR() / name)
    finally:
        part.unlink(missing_ok=True)
    _private(DIR() / name)
    prune()
    return info(DIR() / name)


def _private(p):
    try:
        p.chmod(0o600)
    except OSError:
        pass


def info(p):
    return {"name": p.name, "size": p.stat().st_size, "at": dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc).isoformat(timespec="seconds")}


def prune():
    keep = int(settings.get("db_backup_keep"))
    files = sorted(DIR().glob("node-*.zip"), key=lambda p: p.stat().st_mtime, reverse=True)
    for p in [p for p in files if not p.name.endswith("-beforerestore.zip")][keep:]:
        p.unlink(missing_ok=True)


def max_size(path) -> int:
    """How far a zip may expand. Logs shrink to about a fifteenth; a file made to fill the disk shrinks a thousandfold."""
    return max(8_000_000_000, pathlib.Path(path).stat().st_size * 100)


COPY_IN = 'COPY "{t}" ({cols}) FROM STDIN WITH (FORMAT csv, HEADER)'


def columns(header: str, have: list[str], table: str) -> str:
    """The columns a file brings, in its own order. A backup of an older version has fewer; the missing ones keep their default."""
    cols = next(csv.reader([header]), [])
    extra = [x for x in cols if x not in have]
    if not cols or extra:
        raise ValueError(f"Table {table} has columns this version does not know ({', '.join(extra)[:80]}). Update NODE first, then restore.")
    return ", ".join(f'"{x}"' for x in cols)


def reason(e: Exception) -> str:
    """Why the database refused a file, without the row it quotes: that row can hold a password hash."""
    d = getattr(e, "diag", None)
    if d and d.message_primary:
        return d.message_primary + (f" (table {t[1]})" if (t := re.search(r"COPY (\w+)", d.context or "")) else "")
    return str(e).strip()[:300] or type(e).__name__


def part(zf, size: int):
    """The first rows of a CSV, about size bytes, cut at the end of a row. The rest is still read, which proves that it is not damaged."""
    sent, quotes, done = 0, 0, False
    while chunk := zf.read(65536):
        if done:
            continue
        if sent >= size:
            at = -1
            while (at := chunk.find(b"\n", at + 1)) >= 0:
                if (quotes + chunk.count(b'"', 0, at)) % 2 == 0:  # a line break inside quotes belongs to a value
                    chunk, done = chunk[:at + 1], True
                    break
        sent, quotes = sent + len(chunk), quotes + chunk.count(b'"')
        yield chunk


def _load(c, z, names, limit: int, sample: int = 0):
    """Fill every table from the zip, inside the caller's transaction. With sample, only the first part of the raw logs."""
    total_read = 0
    c.execute("SET LOCAL session_replication_role = replica")
    c.execute("SET LOCAL statement_timeout = 0")  # COPY of the events table alone can take several minutes
    for t in names:
        c.execute(f'TRUNCATE "{t}" RESTART IDENTITY CASCADE')
    for t in names:
        have = [r["column_name"] for r in c.execute("SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name=%s", (t,)).fetchall()]
        with z.open(f"{t}.csv") as zf:
            cols = columns(zf.readline(65536).decode("utf-8").rstrip("\r\n"), have, t)
        with z.open(f"{t}.csv") as zf, c.cursor() as cur, cur.copy(COPY_IN.format(t=t, cols=cols)) as cp:
            for chunk in part(zf, sample) if sample and t in LOGS else iter(lambda: zf.read(65536), b""):
                total_read += len(chunk)
                if total_read > limit:
                    raise ValueError("Decompressed backup exceeded maximum allowed size")
                cp.write(chunk)


def restore(path):
    """Replace all data with the backup atomically, streaming CSVs with a real decompressed byte cap."""
    with zipfile.ZipFile(path) as z:
        if sum(i.file_size for i in z.infolist()) > max_size(path):
            raise ValueError("This zip expands to an unreasonable size")
        names = {n[:-4] for n in z.namelist() if n.endswith(".csv")}
        have = set(tables())
        if not names or not names <= have:
            raise ValueError("This zip is not a NODE backup for this version")
        with db.tx() as c:
            _load(c, z, names, max_size(path))
            for r in c.execute("SELECT s.relname seq, t.relname tbl, a.attname col FROM pg_class s JOIN pg_depend d ON d.objid=s.oid JOIN pg_class t ON d.refobjid=t.oid JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=d.refobjsubid WHERE s.relkind='S'").fetchall():
                c.execute(f"SELECT setval('\"{r['seq']}\"', coalesce((SELECT max(\"{r['col']}\") FROM \"{r['tbl']}\"),0)+1, false)")
            logroll.reset(c)
    settings._at = 0


def scheduled():
    """Called by the poller loop, which must not wait: a backup of a busy server takes minutes."""
    if not _making.locked() and time.time() - LAST["failed"] > 3600:  # a full disk is not tried again every few seconds
        threading.Thread(target=_due, name="backup", daemon=True).start()


def _due():
    try:
        _run_due()
    except Exception:
        LAST["failed"] = time.time()
        config.log.warning("scheduled backup failed: %s", traceback.format_exc())


def _run_due():
    """The newest file on disk decides, so a restart does not skip or repeat a backup."""
    DIR().mkdir(parents=True, exist_ok=True)
    own = lambda: [p for p in DIR().glob("node-*.zip") if not p.stem.endswith(("-uploaded", "-beforerestore"))]  # files from elsewhere say nothing about the backups made here
    if time.time() - max((p.stat().st_mtime for p in own()), default=0) > float(settings.get("db_backup_interval_hours")) * 3600:
        make("scheduled")
    every = float(settings.get("db_restore_test_days"))
    if every > 0 and not _test.locked() and own():
        last = max(own(), key=lambda p: p.stat().st_mtime)
        # after a failure the next backup is tested at once, not a week later
        if not db.q1("SELECT count(*) n FROM restore_tests WHERE at > now() - (%s * interval '1 day') AND (ok OR file=%s)", (every, last.name))["n"]:
            threading.Thread(target=verify, args=(last,), name="restore-test", daemon=True).start()


def verify(path) -> dict | None:
    """Prove that a backup can be restored: load it into a database of its own, look at what arrived, and drop that database again. The live data is never touched.
    Of the raw logs only a part is loaded: a second copy of tens of gigabytes could fill the disk of the live database."""
    if not _test.acquire(blocking=False):
        return None
    t0, admin, r = time.time(), None, {"file": pathlib.Path(path).name, "ok": False, "tables": 0, "rows": 0, "detail": ""}
    try:
        admin = psycopg.connect(config.DATABASE_URL, autocommit=True, row_factory=dict_row)
        admin.execute("SET statement_timeout = 0")
        admin.execute(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)")
        admin.execute(f"CREATE DATABASE {TEST_DB} TEMPLATE template0")
        with psycopg.connect(psycopg.conninfo.make_conninfo(config.DATABASE_URL, dbname=TEST_DB), row_factory=dict_row) as c, zipfile.ZipFile(path) as z:
            c.execute("SET statement_timeout = 0")
            c.execute((pathlib.Path(__file__).parent / "schema.sql").read_text(encoding="utf-8"))
            names = {n[:-4] for n in z.namelist() if n.endswith(".csv")}
            if not {"users", "devices", "settings"} <= names:
                raise ValueError("The file does not hold a complete NODE backup")
            with c.transaction():
                _load(c, z, names, max_size(path), SAMPLE)
            n = {t: c.execute(f'SELECT count(*) n FROM "{t}"').fetchone()["n"] for t in names}
            if not n["users"] or not n["settings"]:
                raise ValueError("No users or settings arrived")
            locked = 0
            for x in c.execute("SELECT data_enc FROM credentials WHERE data_enc<>''").fetchall():
                try:
                    security.dec(x["data_enc"])
                except Exception:
                    locked += 1
            r.update(ok=True, tables=len(n), rows=sum(n.values()), detail=f"Logins inside that need another SECRET_KEY: {locked}" if locked else "")
    except Exception as e:
        r["detail"] = reason(e)[:300]
    finally:
        try:
            if admin:
                admin.execute(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)")
                admin.close()
        except Exception as e:
            config.log.warning("restore test: could not remove its database: %s", e)
        try:
            r["seconds"] = round(time.time() - t0, 1)
            db.ex("INSERT INTO restore_tests(file,ok,seconds,tables,rows,detail) VALUES (%s,%s,%s,%s,%s,%s)", (r["file"], r["ok"], r["seconds"], r["tables"], r["rows"], r["detail"]))
            if not r["ok"]:
                notify.dispatch({"id": 0, "severity": "critical", "title": f"The NODE backup {r['file']} could not be restored in the weekly test: {r['detail']}", "kind": "backup", "analysis": {}}, "NODE", "opened")
        finally:
            _test.release()
    return r


@router.get("/admin/backups")
def listing(u=Depends(need("admin"))):
    DIR().mkdir(parents=True, exist_ok=True)
    return {"files": [info(p) for p in sorted(DIR().glob("node-*.zip"), key=lambda p: p.stat().st_mtime, reverse=True)], "keep": settings.get("db_backup_keep"), "every_hours": settings.get("db_backup_interval_hours"),
            "test_days": settings.get("db_restore_test_days"), "testing": _test.locked(), "tests": db.q("SELECT at,file,ok,seconds,tables,rows,detail FROM restore_tests ORDER BY at DESC LIMIT 6")}


@router.post("/admin/backups")
def create(request: Request, with_metrics: bool = False, u=Depends(need("admin"))):
    if _making.locked():
        raise HTTPException(409, "A backup is already being made")
    r = make("manual", with_metrics)
    audit(request, "backup.create", r["name"], f"{r['size']} bytes, metrics={with_metrics}")
    return r


def _file(name):
    p = DIR() / name
    if not re.fullmatch(r"node-[\w-]+\.zip", name) or not p.is_file():
        raise HTTPException(404, "Backup not found")
    return p


@router.get("/admin/backups/{name}")
def download(name: str, request: Request, u=Depends(need("admin"))):
    audit(request, "backup.download", name)
    return FileResponse(_file(name), filename=name, media_type="application/zip")


@router.delete("/admin/backups/{name}")
def delete(name: str, request: Request, u=Depends(need("admin"))):
    _file(name).unlink()
    audit(request, "backup.delete", name)
    return {"ok": True}


@router.post("/admin/backups/upload")
async def upload(request: Request, u=Depends(need("admin"))):
    DIR().mkdir(parents=True, exist_ok=True)
    p = DIR() / f"node-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}-uploaded.zip"
    size = 0
    first = True
    try:
        with open(p, "wb") as f:
            async for chunk in request.stream():
                if not chunk:
                    continue
                if first:
                    first = False
                    if not chunk.startswith(b"PK"):
                        raise HTTPException(400, "Send a NODE backup .zip (max 5 GB)")
                size += len(chunk)
                if size > MAX_UPLOAD:
                    raise HTTPException(400, "Send a NODE backup .zip (max 5 GB)")
                f.write(chunk)
        if size == 0:
            raise HTTPException(400, "Send a NODE backup .zip (max 5 GB)")
    except Exception:
        p.unlink(missing_ok=True)
        raise
    _private(p)
    audit(request, "backup.upload", p.name, f"{size} bytes")
    return info(p)


@router.post("/admin/backups/{name}/test")
def test_restore(name: str, request: Request, u=Depends(need("admin"))):
    p = _file(name)
    if _test.locked():
        raise HTTPException(409, "A restore test is already running")
    audit(request, "backup.test", name)
    threading.Thread(target=verify, args=(p,), name="restore-test", daemon=True).start()
    return {"ok": True}


@router.post("/admin/backups/{name}/restore")
def do_restore(name: str, body: dict, request: Request, u=Depends(need("admin"))):
    if body.get("confirm") != "RESTORE":
        raise HTTPException(400, 'Type RESTORE to confirm')
    p = _file(name)
    safety = make("beforerestore")
    audit(request, "backup.restore.start", name, f"safety backup {safety['name']}")
    try:
        restore(p)
    except Exception as e:
        audit(request, "backup.restore.failed", name, reason(e)[:300])
        raise HTTPException(400, f"Restore failed: {reason(e)[:200]}. Your data was backed up first as {safety['name']}.")
    audit(request, "backup.restore.done", name)
    return {"ok": True, "safety": safety["name"]}
