"""Small in-process cache for heavy read-only analytics.

`swr` = stale while revalidate: a fresh result is returned as is; an ageing one is returned at once while ONE background thread recomputes it;
only a missing or very old result makes the caller wait. Each key has its own lock, so a slow 30-day view never blocks somebody else's 1-hour view."""
import logging, threading, time

log = logging.getLogger("node")
_guard = threading.Lock()
_store: dict[tuple, tuple[float, object]] = {}
_locks: dict[tuple, threading.Lock] = {}
_gen = 0  # raised by clear(): a result computed from older data must not be stored afterwards
MAX_KEYS = 256


def _put(key, val, gen):
    with _guard:
        if gen != _gen:
            return
        if len(_store) >= MAX_KEYS:
            for k in sorted(_store, key=lambda k: _store[k][0])[: MAX_KEYS // 4]:
                _store.pop(k, None)
                _locks.pop(k, None)
        _store[key] = (time.monotonic(), val)


def swr(key: tuple, ttl: float, compute, max_stale: float | None = None):
    max_stale = ttl * 10 if max_stale is None else max_stale
    now = time.monotonic()
    with _guard:
        hit, gen = _store.get(key), _gen
        lock = _locks.setdefault(key, threading.Lock())
    age = now - hit[0] if hit else None
    if hit and age < ttl:
        return hit[1]
    if hit and age < max_stale:
        if lock.acquire(blocking=False):
            def refresh():
                try:
                    _put(key, compute(), gen)
                except Exception as e:
                    log.warning("background refresh of %s failed: %s", key[0], e)
                finally:
                    lock.release()
            threading.Thread(target=refresh, daemon=True).start()
        return hit[1]
    with lock:
        with _guard:
            again, gen = _store.get(key), _gen
        if again and (not hit or again[0] > hit[0]) and time.monotonic() - again[0] < ttl:
            return again[1]
        val = compute()
        _put(key, val, gen)
        return val


def clear(prefix: str = ""):
    """Forget every result, or those whose key starts with `prefix`."""
    global _gen
    with _guard:
        _gen += 1
        for k in [k for k in _store if not prefix or str(k[0]).startswith(prefix)]:
            _store.pop(k, None)


def window_ttl(hours: float) -> float:
    """Longer windows cost more and change less, so they may be a little older."""
    return 10 if hours <= 6 else 20 if hours <= 24 else 60 if hours <= 168 else 180
