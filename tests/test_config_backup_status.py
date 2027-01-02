"""Tests for per-device configuration backup status persistence and detailed error reporting."""
import pathlib

from app import configure, db, ssh

APP = pathlib.Path(configure.__file__).parent


def test_schema_defines_config_backup_status_table():
    schema = (APP / "schema.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS config_backup_status" in schema
    assert "device_id int PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE" in schema
    assert "error text NOT NULL DEFAULT ''" in schema


def test_backup_all_records_success_and_failure_statuses(monkeypatch):
    devs = [
        {"id": 1, "name": "SW-OK", "ip": "10.0.0.1", "site": "HQ", "os_profile": "cisco_ios", "enabled": True, "ssh_cred": 10},
        {"id": 2, "name": "SW-FAIL", "ip": "10.0.0.2", "site": "HQ", "os_profile": "cisco_ios", "enabled": True, "ssh_cred": 10},
        {"id": 3, "name": "SW-NOCRED", "ip": "10.0.0.3", "site": "HQ", "os_profile": "cisco_ios", "enabled": True, "ssh_cred": None},
        {"id": 4, "name": "SW-OFF", "ip": "10.0.0.4", "site": "HQ", "os_profile": "cisco_ios", "enabled": False, "ssh_cred": 10},
    ]
    recorded = {}

    monkeypatch.setattr(db, "q", lambda sql, args=None: devs)
    monkeypatch.setattr(
        configure,
        "_record_backup_status",
        lambda did, ok, error="", user="system", source="manual": recorded.__setitem__(
            did, {"ok": ok, "error": error, "user": user, "source": source}
        ),
    )

    def fake_take(d, user="system", source="manual"):
        if d["id"] == 1:
            configure._record_backup_status(d["id"], True, "", user, source)
            return {"changed": True, "id": 99, "lines": 5}
        raise ssh.RemoteError("Authentication failed")

    monkeypatch.setattr(configure, "take", fake_take)

    res = configure.backup_all(user="alice", source="manual", ids=[1, 2, 3, 4])
    by_id = {r["device_id"]: r for r in res}

    assert by_id[1]["ok"] is True
    assert by_id[1]["changed"] is True
    assert recorded[1] == {"ok": True, "error": "", "user": "alice", "source": "manual"}

    assert by_id[2]["ok"] is False
    assert "Authentication failed" in by_id[2]["error"]
    assert recorded[2]["ok"] is False and "Authentication failed" in recorded[2]["error"]

    assert by_id[3]["ok"] is False
    assert "No SSH credential" in by_id[3]["error"]
    assert recorded[3]["ok"] is False and "No SSH credential" in recorded[3]["error"]

    assert by_id[4]["ok"] is False
    assert "disabled" in by_id[4]["error"].lower()
    assert recorded[4]["ok"] is False and "disabled" in recorded[4]["error"].lower()


def test_backup_statuses_respects_site_scope(monkeypatch):
    seen = []
    monkeypatch.setattr(db, "q", lambda sql, args=None: seen.append((sql, args)) or [])

    configure.backup_statuses()
    assert "WHERE d.site=%s" not in seen[-1][0] and seen[-1][1] is None

    configure.backup_statuses(site="Branch-A")
    assert "WHERE d.site=%s" in seen[-1][0] and seen[-1][1] == ("Branch-A",)


def test_frontend_has_backup_result_modal_and_per_device_button():
    p3 = (APP / "static" / "p3.js").read_text(encoding="utf-8")
    assert "/config/backup-status" in p3
    assert "openBackupResultModal" in p3
    assert "data-bk1" in p3
    assert "bkRetryAll" in p3
