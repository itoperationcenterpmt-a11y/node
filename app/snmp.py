"""SNMP through the net-snmp command line tools. One code path for v1, v2c and v3,
and no vendor MIBs needed: everything is read by numeric OID."""
import re, subprocess
from . import netutil, settings


class SnmpError(Exception):
    pass


VALID_VERSIONS = {"1", "2c", "3"}
VALID_LEVELS = {"noAuthNoPriv", "authNoPriv", "authPriv"}
VALID_AUTH = {"MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512"}
VALID_PRIV = {"DES", "AES", "AES-192", "AES-256"}


_VER_ALIAS = {"1": "1", "v1": "1", "2": "2c", "2c": "2c", "v2": "2c", "v2c": "2c", "3": "3", "v3": "3"}
_LEVEL_ALIAS = {l.lower(): l for l in VALID_LEVELS}
_AUTH_ALIAS = {"SHA1": "SHA", "SHA-1": "SHA", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512"}
_PRIV_ALIAS = {"AES128": "AES", "AES-128": "AES", "AES192": "AES-192", "AES256": "AES-256", "3DES": "DES"}


def normalize_cred(cred: dict) -> dict:
    """Return a cleaned copy: version '2'/'v2c'/2 -> '2c', case-insensitive level and protocols, empty port dropped."""
    c = dict(cred or {})
    v = str(c.get("version", "2c") or "2c").strip().lower()
    c["version"] = _VER_ALIAS.get(v, v)
    port = c.get("port")
    if port in (None, "") or (isinstance(port, str) and not port.strip()):
        c.pop("port", None)
    elif isinstance(port, str):
        c["port"] = port.strip()
    for k in ("community", "user"):
        if isinstance(c.get(k), str):
            c[k] = c[k].strip()
    if c["version"] == "3":
        lvl = str(c.get("level") or "authPriv").strip()
        c["level"] = _LEVEL_ALIAS.get(lvl.lower(), lvl)
        ap = str(c.get("auth_proto") or "SHA").strip().upper()
        c["auth_proto"] = _AUTH_ALIAS.get(ap, ap)
        pp = str(c.get("priv_proto") or "AES").strip().upper()
        c["priv_proto"] = _PRIV_ALIAS.get(pp, pp)
    return c


def validate_cred(cred: dict):
    """Validate SNMP credential fields against strict allowlists before saving or executing."""
    cred = normalize_cred(cred)
    v = str(cred.get("version", "2c"))
    if v not in VALID_VERSIONS:
        raise ValueError("SNMP version must be 1, 2c, or 3")
    if cred.get("port") not in (None, ""):
        try:
            p = int(cred["port"])
        except (TypeError, ValueError):
            raise ValueError("SNMP port must be an integer")
        if not 1 <= p <= 65535:
            raise ValueError("SNMP port must be between 1 and 65535")
    if v == "3":
        lvl = cred.get("level", "authPriv")
        if lvl not in VALID_LEVELS:
            raise ValueError("Invalid SNMPv3 security level")
        if lvl != "noAuthNoPriv" and str(cred.get("auth_proto", "SHA")).upper() not in VALID_AUTH:
            raise ValueError("Invalid SNMPv3 auth protocol")
        if lvl == "authPriv" and str(cred.get("priv_proto", "AES")).upper() not in VALID_PRIV:
            raise ValueError("Invalid SNMPv3 priv protocol")
        if not cred.get("user"):
            raise ValueError("SNMPv3 user is required")
        if lvl != "noAuthNoPriv" and len(str(cred.get("auth_pass") or "")) < 8:
            raise ValueError("SNMPv3 auth password must be at least 8 characters")
        if lvl == "authPriv" and len(str(cred.get("priv_pass") or "")) < 8:
            raise ValueError("SNMPv3 priv password must be at least 8 characters")


def _target(host: str, cred: dict) -> str:
    if not netutil.valid_host(host):
        raise SnmpError("Invalid SNMP target host")
    port = cred.get("port")
    return f"udp:{host}:{int(port)}" if port else host


def _base(cred: dict, host: str, tool: str, req_timeout: int | None = None, retries: int | None = None):
    cred = normalize_cred(cred)
    try:
        validate_cred(cred)
    except ValueError as e:
        raise SnmpError(str(e))
    t = str(req_timeout if req_timeout is not None else settings.get("snmp_timeout"))
    r = str(retries if retries is not None else settings.get("snmp_retries"))
    v = str(cred.get("version", "2c"))
    a = [tool, "-v", v, "-t", t, "-r", r, "-On", "-Oq", "-OU", "-Ot", "-Cc"] if tool != "snmpget" else [tool, "-v", v, "-t", t, "-r", r, "-On", "-Oq", "-OU", "-Ot"]
    if v == "3":
        lvl = cred.get("level", "authPriv")
        a += ["-u", str(cred.get("user", "")), "-l", lvl]
        if lvl != "noAuthNoPriv":
            a += ["-a", str(cred.get("auth_proto", "SHA")).upper(), "-A", str(cred.get("auth_pass", ""))]
        if lvl == "authPriv":
            a += ["-x", str(cred.get("priv_proto", "AES")).upper(), "-X", str(cred.get("priv_pass", ""))]
    else:
        a += ["-c", str(cred.get("community", "public"))]
    return a + ["--", _target(host, cred)]


_LINE = re.compile(r"^\.?(\d+(?:\.\d+)*)\s+(.*)$")


def model_of(descr: str) -> str:
    """The model out of a system description. Comware puts its software first and the hardware on the next line."""
    d = (descr or "").strip().strip('"').strip()
    m = re.search(r"(?:Release|Feature|Version)\s+\S+[\s,]+((?:HPE?|H3C|Aruba)\s.+?)\s*(?:Copyright|$)", d, re.S) if "Platform Software" in d else None
    if m:
        return m.group(1).strip()[:60]
    return "" if "Platform Software" in d else d.split("\n")[0][:60].strip()


def _parse(out: str):
    rows = []
    lines: list[str] = []
    for ln in out.splitlines():  # a long hex string or a multi-line description continues on the next lines, which do not start with an OID
        if lines and lines[-1].count('"') % 2 and not re.match(r"^\.\d+(\.\d+)+\s", ln):
            lines[-1] = lines[-1].rstrip() + " " + ln.strip()
        else:
            lines.append(ln)
    for ln in lines:
        m = _LINE.match(ln.strip())
        if not m:
            continue
        val = m.group(2).strip()
        if val.startswith('"') and val.endswith('"') and len(val) >= 2:
            val = val[1:-1]
        if val.startswith("No Such") or val.startswith("No more") or val == "End of MIB" or val.startswith("Wrong Type"):
            continue
        rows.append((m.group(1), val))
    return rows


def _run(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise SnmpError("net-snmp tools are not installed (package 'snmp')")
    except subprocess.TimeoutExpired:
        raise SnmpError("SNMP timeout")
    if p.returncode != 0 and not p.stdout.strip():
        lines = [ln.strip() for ln in (p.stderr or "").splitlines() if ln.strip()]
        msg = lines[-1] if lines else f"SNMP error (exit code {p.returncode})"
        if "Timeout" in msg or "No Response" in msg:
            msg = "SNMP timeout: no response (check IP, community/user, UDP port 161 and the device's SNMP ACL)"
        raise SnmpError(msg[:200])
    return p.stdout


def get(host, cred, oids, timeout=15, req_timeout=None, retries=None):
    out = _run(_base(cred, host, "snmpget", req_timeout=req_timeout, retries=retries) + [o.lstrip(".") for o in oids], timeout)
    return dict(_parse(out))


def walk(host, cred, oid, timeout=40, req_timeout=None, retries=None, hexa=False):
    tool = "snmpbulkwalk" if str(cred.get("version", "2c")) != "1" else "snmpwalk"
    base = _base(cred, host, tool, req_timeout=req_timeout, retries=retries)
    if tool == "snmpbulkwalk":
        base = base[:1] + ["-Cr20"] + base[1:]
    if hexa:  # bitmaps: without this a printable byte would come back as a letter
        base = base[:1] + ["-Ox"] + base[1:]
    return _parse(_run(base + [oid.lstrip(".")], timeout))


def table(host, cred, oid, timeout=40, req_timeout=None, retries=None, hexa=False):
    """Walk a column and return {index_suffix: value}."""
    pre = oid.strip(".") + "."
    return {o[len(pre):]: v for o, v in walk(host, cred, oid, timeout=timeout, req_timeout=req_timeout, retries=retries, hexa=hexa) if o.startswith(pre)}


def to_int(v, default=0):
    try:
        return int(float(str(v).split()[0]))
    except Exception:
        return default


def mac(v: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", v or "")
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2)).lower() if len(h) == 12 else ""
