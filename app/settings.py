"""Runtime settings stored in the database. Defaults are written once and never overwrite edits."""
import threading, time
from . import db

DEFAULTS = {
    "poll_interval": 30, "fail_threshold": 2, "cpu_warn": 80, "cpu_crit": 92, "mem_warn": 85,
    "latency_warn_ms": 150, "loss_warn_pct": 20, "util_warn_pct": 80, "util_crit_pct": 95,
    "anomaly_k": 3.5, "forecast_threshold_pct": 80, "forecast_horizon_days": 90,
    "retention_days": 30, "backup_interval_hours": 24, "backup_stale_days": 7, "discovery_interval_hours": 6,
    "analysis_interval_min": 5, "db_backup_interval_hours": 24, "db_backup_keep": 14, "session_hours": 12, "notify_lang": "en",
    "snmp_timeout": 2, "snmp_retries": 1, "ssh_timeout": 10, "org_name": "",
    "siem_retention_days": 30, "siem_panorama_days": 0, "log_summary_days": 1095, "flow_retention_days": 7, "app_result_days": 14, "disk_warn": 85, "disk_crit": 95, "tls_warn_days": 14, "flow_spike_factor": 4, "port_scan_ports": 100, "agent_interval": 60,
    "client_poll_seconds": 300, "client_exclude_purposes": "P2P Palo Core,Server,Network & Ap", "flag_poll_seconds": 15,
    "default_lang": "en", "default_theme": "dark", "default_skin": "default", "topology_root_hint": "",
    "app_title": "NODE", "login_subtitle": "", "default_density": "normal",
    "default_accent": "blue", "custom_accent_hex": "", "sidebar_style": "dark", "ui_radius": "10",
    "ticket_webhook_url": "", "ticket_webhook_auth": "", "sla_report_schedule": "off", "sla_last_sent": "",
    "ticket_auto": "off", "ticket_auto_min": 10,
    "alert_window_min": 5, "alert_down_min": 2, "alert_close_min": 5, "alert_regroup_min": 30, "escalate_after_min": 15, "heartbeat_url": "", "heartbeat_auth": "", "heartbeat_min": 5,
    "foreign_vlans": "", "foreign_learn_days": 7, "db_restore_test_days": 7, "poe_warn_pct": 85, "vpn_fail_alert": 500, "sla_target": 99.5,
    "auto_diag_on_alert": "true", "port_change_alerts": "true",
    "oidc_enabled": "false", "oidc_label": "Sign in with SSO", "oidc_issuer_url": "", "oidc_client_id": "", "oidc_client_secret": "", "oidc_default_role": "viewer",
    "chatops_enabled": "false", "telegram_bot_token": "", "telegram_allowed_chats": "",
}
_cache: dict = {}
_at = 0.0
_lock = threading.Lock()


def seed():
    for k, v in DEFAULTS.items():
        db.ex("INSERT INTO settings(key,value) VALUES (%s,%s) ON CONFLICT DO NOTHING", (k, db.J(v)))
    if not db.q1("SELECT 1 FROM settings WHERE key='rebrand_node_v1'"):
        db.ex("UPDATE settings SET value=%s WHERE key='app_title' AND value=%s", (db.J("NODE"), db.J("NODE")))
        db.ex("INSERT INTO settings(key,value) VALUES ('rebrand_node_v1','true') ON CONFLICT DO NOTHING")


def all_() -> dict:
    global _cache, _at
    if time.time() - _at > 3:
        with _lock:
            if time.time() - _at > 3:
                _cache = {r["key"]: r["value"] for r in db.q("SELECT key,value FROM settings")}
                _at = time.time()
    return {**DEFAULTS, **_cache}


def get(key, default=None):
    return all_().get(key, DEFAULTS.get(key, default))


def put(key, value):
    global _at
    db.ex("INSERT INTO settings(key,value) VALUES (%s,%s) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", (key, db.J(value)))
    with _lock:
        _at = 0.0
