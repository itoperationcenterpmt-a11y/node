import json, pathlib

_T = json.loads((pathlib.Path(__file__).parent / "i18n" / "analysis.json").read_text(encoding="utf-8"))


def tx(code: str, params: dict | None = None, lang: str = "en") -> str:
    s = _T.get(lang, {}).get(code) or _T["en"].get(code, code)
    try:
        return s.format(**(params or {}))
    except (KeyError, IndexError):
        return s


def item(code: str, **p):
    return {"code": code, "p": p}


def render(it: dict, lang: str = "en") -> str:
    return tx(it["code"], it.get("p"), lang)


def table() -> dict:
    return _T
