"""Keeps alerts calm. A measurement is judged over a few minutes instead of by one sample, an alert closes only after the trouble stayed away for a while,
one that keeps coming back is kept open, and trouble that many devices share is reported once.
Nothing in here touches the database, so the same rules can be replayed over stored measurements."""
import statistics, threading
from collections import deque

COVER = .7  # a window has to be filled this far before it is trusted (the first minutes after a start)
FLAPS = 2   # after coming back this often an alert stays open until it was quiet for the whole regroup time
SHARED = ("packet_loss", "high_latency", "device_down")
SITE_MIN = 3


class Calm:
    def __init__(self):
        self.win: dict = {}
        self.bad: dict = {}  # fingerprint -> since when the condition holds
        self.ok: dict = {}
        self._lock = threading.Lock()

    def level(self, key, value, now: float, window_s: float, how: str = "median"):
        """The value over the window, or None while there is not enough to judge."""
        with self._lock:
            q = self.win.setdefault(key, deque())
            if value is not None:
                q.append((now, float(value)))
            while q and q[0][0] < now - window_s:
                q.popleft()
            if len(q) < 3 or q[-1][0] - q[0][0] < window_s * COVER:
                return None
            v = [x[1] for x in q]
        return statistics.fmean(v) if how == "mean" else statistics.median(v)

    def seen(self, fp: str, now: float) -> float:
        """The condition holds. Returns for how many seconds."""
        self.ok.pop(fp, None)
        return now - self.bad.setdefault(fp, now)

    def clear(self, fp: str, now: float) -> float:
        """The condition does not hold. Returns for how many seconds."""
        self.bad.pop(fp, None)
        return now - self.ok.setdefault(fp, now)

    def forget(self, fp: str):
        self.ok.pop(fp, None)
        self.bad.pop(fp, None)


def hold(reopened: int, close_s: float, regroup_s: float) -> float:
    return max(close_s, regroup_s) if reopened >= FLAPS else close_s


def shared(alerts: list[dict], sites: int) -> dict[int, tuple[int, str]]:
    """{alert id: (id of the alert that stands for it, 'site' or 'net')} for open alerts of one kind that share a cause.
    alerts: id, kind, site, role, suppressed (already explained by a device above it), opened (sortable). sites: how many sites there are."""
    out = {}
    for kind in SHARED:
        l = sorted((a for a in alerts if a["kind"] == kind and not a.get("suppressed")), key=lambda a: (a["opened"], a["id"]))
        by: dict[str, list] = {}
        for a in l:
            by.setdefault(a["site"], []).append(a)
        if len(by) >= max(4, sites * .3):  # so many sites at once: the way from NODE to them, not the sites
            out |= {a["id"]: (l[0]["id"], "net") for a in l}
            continue
        for site, xs in by.items():
            if site and len(xs) >= SITE_MIN:
                head = next((a for a in xs if a["role"] in ("interchange", "firewall", "router")), xs[0])
                out |= {a["id"]: (head["id"], "site") for a in xs}
    return out
