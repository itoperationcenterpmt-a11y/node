"""Daily security summary: day limits in local time, what adds up and what does not, purge order."""
import datetime as dt

import pytest

from app import db, logdaily, siem, soc


def test_a_day_is_a_local_day():
    a, b = logdaily.bounds(dt.date(2026, 12, 26), 7)
    assert a == dt.datetime(2026, 12, 25, 17, tzinfo=dt.timezone.utc) and b - a == dt.timedelta(days=1)


def _fw(day, total, firewalls, threat, complete=True, site="*"):
    top = {k: [] for k in ("source_ips", "countries", "applications", "url_categories")} | {"threats": [{"name": threat, "n": total, "blocked": 1}]}
    return {"day": day, "kind": "firewall", "site": site, "total": total, "complete": complete,
            "data": {"critical": 1, "high": 2, "medium": 3, "low": 0, "blocked": 4, "let_through": 0, "failed_signins": 5, "firewalls": firewalls, "top": top}}


def test_months_add_events_but_not_firewalls(monkeypatch):
    rs = [_fw(dt.date(2026, 11, 1), 10, 3, "A", site="X"), _fw(dt.date(2026, 11, 2), 30, 2, "B", False, "X"), _fw(dt.date(2026, 12, 1), 7, 1, "A", site="X")]
    monkeypatch.setattr(logdaily, "rows", lambda *a: rs)
    cols, out = logdaily.rep_monthly({"from": dt.datetime(2026, 11, 1), "to": dt.datetime(2027, 1, 1), "site": ""})
    assert [r[0] for r in out] == ["2026-12", "2026-11"]
    nov = dict(zip(cols, out[1]))
    assert (nov["Firewall events"], nov["Firewalls"], nov["Top threat"], nov["Complete"], nov["Event log lines"]) == (40, 3, "B", "partly", None)


@pytest.mark.parametrize("fails,days", [(False, 30), (True, 33)])
def test_logs_are_summarised_before_they_are_deleted(monkeypatch, fails, days):
    done = []

    def run():
        done.append("summary")
        if fails:
            raise RuntimeError("count failed")
    monkeypatch.setattr(logdaily, "run", run)
    monkeypatch.setattr(siem.logroll, "wait", lambda s: done.clear())
    monkeypatch.setattr(siem.logroll, "purge", lambda: None)
    monkeypatch.setattr(logdaily, "purge", lambda: None)
    monkeypatch.setattr(siem.settings, "get", lambda k, d=None: {"siem_retention_days": 30}.get(k, 0))
    monkeypatch.setattr(db, "purge_batched", lambda t, w, a: done.append(a[0]) or 0)
    siem.purge()
    assert done == ["summary", days, soc.LOW_DAYS + (3 if fails else 0), days]
