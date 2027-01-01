import json, pathlib, re

_T = json.loads((pathlib.Path(__file__).parent / "i18n" / "analysis.json").read_text(encoding="utf-8"))


def tx(code: str, params: dict | None = None, lang: str = "en") -> str:
    s = _T.get(lang, {}).get(code) or _T["en"].get(code, code)
    try:
        return s.format(**(params or {})).rstrip()
    except (KeyError, IndexError):
        return s


def item(code: str, **p):
    return {"code": code, "p": p}


def render(it: dict, lang: str = "en") -> str:
    return tx(it["code"], it.get("p"), lang)


def retell(text: str, prefix: str, lang: str) -> str:
    """A stored sentence again in another language, when one of the templates that start with prefix made it. Otherwise ''."""
    for codes in _T.values():
        for code, tpl in codes.items():
            if code.startswith(prefix):
                m = re.fullmatch(re.sub(r"\\\{(\w+)\\\}", r"(?P<\1>.*?)", re.escape(tpl)), text, re.S)
                if m:
                    return tx(code, m.groupdict(), lang)
    return ""


def table() -> dict:
    return _T
