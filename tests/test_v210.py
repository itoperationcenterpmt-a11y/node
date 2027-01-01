"""2.10: themes. The four themes say every word in both languages, and the security figures are counted once for all pages."""
import pathlib, re
from app import settings, siem

ST = pathlib.Path(siem.__file__).parent / "static"
JS = {p.name: p.read_text(encoding="utf8") for p in ST.glob("*.js")}


def test_default_theme_is_kept_for_everybody():
    assert settings.DEFAULTS["default_skin"] == "default"
    assert re.findall(r'\{ k: "(\w+)", n: "', JS["skins.js"]) == ["default", "signature", "deck", "wall", "floors"]


def test_every_word_of_the_themes_has_an_indonesian_one():
    known = {m for s in JS.values() for m in re.findall(r'"((?:[^"\\]|\\.)*)": "', s)}
    used = set()
    for f in ("skins.js", "skinhome.js"):
        used |= set(re.findall(r'\bt\("((?:[^"\\]|\\.)*)"\)', JS[f]))
    used |= set(re.findall(r'^  \w+: \["([^"]+)", "', JS["skinhome.js"], re.M))
    assert len(used) > 150 and not {w for w in used - known if not re.fullmatch(r"(IPAM|CMDB|SLA|SSH|VPN|NODE)", w)}


def test_log_summary_is_counted_once(monkeypatch):
    n, kept = [], {}
    monkeypatch.setattr(siem, "_summary", lambda h, s: n.append((h, s)) or {"total": 5, "by_severity": []})
    monkeypatch.setattr(siem.db, "slow", lambda s: __import__("contextlib").nullcontext())
    monkeypatch.setattr(siem.cache, "swr", lambda key, ttl, f, **k: kept[key] if key in kept else kept.setdefault(key, f()))
    assert siem.summary_of(24, None) is siem.summary_of(24, "") and n == [(24, "")] or n == [(24, None)]
