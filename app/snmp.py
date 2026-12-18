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


def validate_cred(cred: dict):
    """Validate SNMP credential fields against strict allowlists before saving or executing."""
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


def _target(host: str, cred: dict) -> str:
    if not netutil.valid_host(host):
        raise SnmpError("Invalid SNMP target host")
    port = cred.get("port")
    return f"udp:{host}:{int(port)}" if port else host


def _base(cred: dict, host: str, tool: str):
    try:
        validate_cred(cred)
    except ValueError as e:
        raise SnmpError(str(e))
    t, r = str(settings.get("snmp_timeout")), str(settings.get("snmp_retries"))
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


def _parse(out: str):
    rows = []
    for ln in out.splitlines():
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
        raise SnmpError((p.stderr or "SNMP error").strip().splitlines()[-1][:200])
    return p.stdout


def get(host, cred, oids, timeout=15):
    out = _run(_base(cred, host, "snmpget") + [o.lstrip(".") for o in oids], timeout)
    return dict(_parse(out))


def walk(host, cred, oid, timeout=40):
    tool = "snmpbulkwalk" if str(cred.get("version", "2c")) != "1" else "snmpwalk"
    base = _base(cred, host, tool)
    if tool == "snmpbulkwalk":
        base = base[:1] + ["-Cr20"] + base[1:]
    return _parse(_run(base + [oid.lstrip(".")], timeout))


def table(host, cred, oid, timeout=40):
    """Walk a column and return {index_suffix: value}."""
    pre = oid.strip(".") + "."
    return {o[len(pre):]: v for o, v in walk(host, cred, oid, timeout) if o.startswith(pre)}


def to_int(v, default=0):
    try:
        return int(float(str(v).split()[0]))
    except Exception:
        return default


def mac(v: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", v or "")
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2)).lower() if len(h) == 12 else ""
