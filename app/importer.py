"""CSV import. The browser sends the file text; `dry_run` checks every row and reports problems, nothing is written until it is clean enough to apply.
Existing rows are updated (matched by name, network, VLAN id or IP) so the same file can be imported again."""
import csv, io, ipaddress, re
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from . import db, netutil
from .security import audit, need

router = APIRouter()
CATS = {"network", "pc", "cctv", "iot", "other"}
b = lambda v: str(v).strip().lower() in ("1", "true", "yes", "y", "ya")
n = lambda v: int(v) if str(v).strip() else None
KINDS = {  # kind: (columns, example row)
    "devices": (["name", "ip", "category", "role", "site", "vendor", "model", "vlan", "mac", "check_port", "rdp_port", "web_url", "notes", "serial", "location", "owner", "tags", "snmp"], ["CAM-LOBBY-01", "10.20.20.11", "cctv", "camera", "Head Office", "Hikvision", "DS-2CD", "20", "", "554", "3389", "", "", "SN123", "Lobby", "Security", "cctv;lobby", ""]),
    "sites": (["name", "region", "segment", "address", "contact", "note"], ["Belawan", "Sumatera", "10.182.0.0/16", "", "", ""]),
    "subnets": (["cidr", "name", "vlan_id", "gateway", "site", "purpose"], ["10.20.20.0/24", "Head Office CCTV", "20", "10.20.20.1", "Head Office", "CCTV"]),
    "vlans": (["vlan_id", "name", "site"], ["20", "CCTV", ""]),
    "ips": (["ip", "hostname", "mac", "status", "note"], ["10.20.20.50", "", "", "reserved", "spare camera"]),
    "cmdb": (["name", "owner", "location", "serial", "asset_tag", "supplier", "purchase_date", "warranty_end", "lifecycle", "criticality", "environment"], ["CAM-LOBBY-01", "Security team", "Lobby, rack A1", "SN12345", "AST-0042", "PT Vendor", "2024-01-15", "2027-01-15", "active", "high", "production"]),
    "cilinks": (["from_name", "to_name", "rel", "note"], ["ERP-APP-01", "DB-SERVER-01", "depends_on", ""]),
    "people": (["name", "unit", "job", "team_code", "branch", "phone", "sys_name", "is_coordinator", "is_shared", "exclude_rank", "active", "site"], ["Full Name", "ITOC", "NOC Analyst", "1", "Head Office", "", "", "no", "no", "no", "yes", "HO-PMT"]),
}


def parse(text: str):
    text = text.lstrip("﻿")
    dialect = csv.Sniffer().sniff(text[:2000], delimiters=",;\t") if text.strip() else csv.excel
    return [{(k or "").strip().lower(): (v or "").strip() for k, v in r.items()} for r in csv.DictReader(io.StringIO(text), dialect=dialect)]


def check(kind, r):
    """-> (clean row dict, error or None)"""
    try:
        if kind == "devices":
            if not r.get("name") or (r.get("ip") and not netutil.valid_host(r["ip"])):
                return None, "name is required, and ip must be an address or empty (an empty ip makes an asset record that is not monitored)"
            if r.get("web_url") and not str(r["web_url"]).strip().lower().startswith(("http://", "https://")):
                return None, "web_url must start with http:// or https://"
            cat = r.get("category") or "network"
            if cat not in CATS:
                return None, f"category must be one of {sorted(CATS)}"
            snmp = None
            if r.get("snmp"):
                snmp = db.q1("SELECT id FROM credentials WHERE name=%s AND kind='snmp'", (r["snmp"],))
                if not snmp:
                    return None, f"SNMP credential '{r['snmp']}' does not exist (Admin, Credentials)"
            tags = [x.strip() for x in re.split(r"[;|]", r.get("tags", "")) if x.strip()]
            return {**r, "category": cat, "role": r.get("role") or "other", "site": r.get("site") or "Default", "vlan": n(r.get("vlan", "")), "check_port": n(r.get("check_port", "")), "rdp_port": n(r.get("rdp_port", "")) or 3389,
                    "tags": tags, "snmp_cred": snmp["id"] if snmp else None}, None
        if kind == "sites":
            return r, (None if r.get("name") else "name is required")
        if kind == "subnets":
            return {**r, "cidr": str(ipaddress.ip_network(r["cidr"], strict=False)), "vlan_id": n(r.get("vlan_id", ""))}, (None if r.get("name") else "name is required")
        if kind == "vlans":
            v = int(r["vlan_id"])
            return {**r, "vlan_id": v}, (None if 1 <= v <= 4094 and r.get("name") else "VLAN id 1-4094 and a name are required")
        if kind == "ips":
            st = r.get("status") or "used"
            return {**r, "ip": str(ipaddress.ip_address(r["ip"])), "status": st}, (None if st in ("used", "reserved", "discovered") else "status must be used, reserved or discovered")
        if kind == "cmdb":
            import datetime as dt
            for k in ("purchase_date", "warranty_end"):
                if r.get(k):
                    dt.date.fromisoformat(r[k])
            if (r.get("lifecycle") or "active") not in ("planned", "active", "maintenance", "retired") or (r.get("criticality") or "medium") not in ("low", "medium", "high", "critical"):
                return None, "lifecycle is planned, active, maintenance or retired; criticality is low, medium, high or critical"
            return {**r, "lifecycle": r.get("lifecycle") or "active", "criticality": r.get("criticality") or "medium", "environment": r.get("environment") or "production",
                    "purchase_date": r.get("purchase_date") or None, "warranty_end": r.get("warranty_end") or None}, (None if r.get("name") else "name is required")
        if kind == "cilinks":
            return r, (None if r.get("from_name") and r.get("to_name") and (r.get("rel") or "depends_on") in ("depends_on", "runs_on", "connects_to") else "from_name, to_name and rel (depends_on, runs_on, connects_to) are required")
        if kind == "people":
            return {**r, **{k: b(r.get(k, "")) for k in ("is_coordinator", "is_shared", "exclude_rank")}, "active": b(r.get("active", "yes") or "yes")}, (None if r.get("name") else "name is required")
    except (KeyError, ValueError) as e:
        return None, f"invalid value ({e})"
    return None, "unknown kind"


def apply(kind, r):
    if kind == "devices":
        if r.get("web_url") and not str(r["web_url"]).strip().lower().startswith(("http://", "https://")):
            raise ValueError("web_url must start with http:// or https://")
        if r.get("ip") and not re.fullmatch(r"[A-Za-z0-9:][A-Za-z0-9._:-]{0,252}", str(r["ip"])):
            raise ValueError("invalid ip or host name")
        db.ex("""INSERT INTO devices(name,ip,category,role,site,vendor,model,vlan,mac,check_port,rdp_port,web_url,notes,serial,location,owner,tags,snmp_cred,enabled) VALUES (%(name)s,%(ip)s,%(category)s,%(role)s,%(site)s,%(vendor)s,%(model)s,%(vlan)s,%(mac)s,%(check_port)s,%(rdp_port)s,%(web_url)s,%(notes)s,%(serial)s,%(location)s,%(owner)s,%(tags)s,%(snmp_cred)s,%(ip)s <> '')
                 ON CONFLICT (name) DO UPDATE SET ip=EXCLUDED.ip,category=EXCLUDED.category,role=EXCLUDED.role,site=EXCLUDED.site,vendor=EXCLUDED.vendor,model=EXCLUDED.model,vlan=EXCLUDED.vlan,mac=EXCLUDED.mac,check_port=EXCLUDED.check_port,rdp_port=EXCLUDED.rdp_port,web_url=EXCLUDED.web_url,notes=EXCLUDED.notes,serial=EXCLUDED.serial,location=EXCLUDED.location,owner=EXCLUDED.owner,tags=EXCLUDED.tags,snmp_cred=EXCLUDED.snmp_cred,enabled=CASE WHEN EXCLUDED.ip='' THEN false ELSE devices.enabled END""",
              {k: r.get(k, "") if k not in ("vlan", "check_port", "rdp_port", "tags", "snmp_cred") else r.get(k) for k in ("name", "ip", "category", "role", "site", "vendor", "model", "vlan", "mac", "check_port", "rdp_port", "web_url", "notes", "serial", "location", "owner", "tags", "snmp_cred")})
    elif kind == "sites":
        db.ex("""INSERT INTO sites(name,region,segment,address,contact,note) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (name) DO UPDATE SET region=EXCLUDED.region,segment=EXCLUDED.segment,address=EXCLUDED.address,contact=EXCLUDED.contact,note=EXCLUDED.note""",
              tuple(r.get(k, "") for k in ("name", "region", "segment", "address", "contact", "note")))
    elif kind == "subnets":
        db.ex("""INSERT INTO subnets(cidr,name,vlan_id,gateway,site,purpose) VALUES (%(cidr)s,%(name)s,%(vlan_id)s,%(gateway)s,%(site)s,%(purpose)s)
                 ON CONFLICT (cidr) DO UPDATE SET name=EXCLUDED.name,vlan_id=EXCLUDED.vlan_id,gateway=EXCLUDED.gateway,site=EXCLUDED.site,purpose=EXCLUDED.purpose""", {k: r.get(k) if k == "vlan_id" else r.get(k, "") for k in ("cidr", "name", "vlan_id", "gateway", "site", "purpose")})
    elif kind == "vlans":
        db.ex("INSERT INTO vlans(vlan_id,name,site) VALUES (%s,%s,%s) ON CONFLICT (vlan_id,site) DO UPDATE SET name=EXCLUDED.name", (r["vlan_id"], r["name"], r.get("site", "")))
    elif kind == "ips":
        db.ex("""INSERT INTO ips(ip,hostname,mac,status,note,source) VALUES (%s,%s,%s,%s,%s,'import') ON CONFLICT (ip) DO UPDATE SET hostname=EXCLUDED.hostname,mac=EXCLUDED.mac,status=EXCLUDED.status,note=EXCLUDED.note""",
              (r["ip"], r.get("hostname", ""), r.get("mac", ""), r["status"], r.get("note", "")))
    elif kind == "cmdb":
        f = ("owner", "location", "serial", "asset_tag", "supplier", "purchase_date", "warranty_end", "lifecycle", "criticality", "environment")
        if not db.q1(f"UPDATE devices SET {','.join(k + '=%s' for k in f)} WHERE name=%s RETURNING id", (*[r.get(k) for k in f], r["name"])):
            raise ValueError("no registered device with this name")
    elif kind == "cilinks":
        a, b = (db.q1("SELECT id FROM devices WHERE name=%s", (r[k],)) for k in ("from_name", "to_name"))
        if not a or not b or a["id"] == b["id"]:
            raise ValueError("both names must be different registered devices")
        db.ex("INSERT INTO ci_links(from_dev,to_dev,rel,note) VALUES (%s,%s,%s,%s) ON CONFLICT (from_dev,to_dev,rel) DO UPDATE SET note=EXCLUDED.note", (a["id"], b["id"], r.get("rel") or "depends_on", r.get("note", "")))
    elif kind == "people":
        cols = ("name", "unit", "job", "team_code", "branch", "phone", "sys_name", "is_coordinator", "is_shared", "exclude_rank", "active", "site")
        v = [r.get(k, "") if k not in ("is_coordinator", "is_shared", "exclude_rank", "active") else r[k] for k in cols]
        ex = db.q1("SELECT id FROM people WHERE lower(name)=lower(%s) AND unit=%s", (r["name"], r.get("unit", "")))
        if ex:
            db.ex(f"UPDATE people SET {','.join(c + '=%s' for c in cols)} WHERE id=%s", (*v, ex["id"]))
        else:
            db.ex(f"INSERT INTO people({','.join(cols)}) VALUES ({','.join(['%s'] * len(cols))})", v)


@router.get("/import/{kind}/template")
def template(kind: str, u=Depends(need("admin"))):
    if kind not in KINDS:
        raise HTTPException(404, "Unknown kind")
    cols, ex = KINDS[kind]
    return Response("﻿" + ",".join(cols) + "\r\n" + ",".join(ex) + "\r\n", media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="node-{kind}-template.csv"'})


@router.post("/import/{kind}")
def do_import(kind: str, body: dict, request: Request, dry_run: bool = True, u=Depends(need("admin"))):
    if kind not in KINDS:
        raise HTTPException(404, "Unknown kind")
    raw_text = str(body.get("text", ""))
    if len(raw_text) > 10_000_000:
        raise HTTPException(400, "CSV payload is too large (max 10 MB)")
    try:
        rows = parse(raw_text)
    except csv.Error:
        raise HTTPException(400, "This does not look like a CSV file")
    if not rows or len(rows) > 5000:
        raise HTTPException(400, "The file needs 1 to 5000 data rows and a header line")
    need_cols = set(KINDS[kind][0][:2] if kind in ("devices", "people", "ips", "cilinks") else KINDS[kind][0][:1])
    if not need_cols <= set(rows[0]):
        raise HTTPException(400, f"Missing column(s): {', '.join(sorted(need_cols - set(rows[0])))}. Download the template.")
    ok, errors = [], []
    for i, r in enumerate(rows, start=2):  # line 1 is the header
        c, e = check(kind, r)
        (errors.append({"line": i, "error": e, "row": r}) if e else ok.append(c))
    if not dry_run:
        for i, c in enumerate(ok):
            try:
                apply(kind, c)
            except Exception as e:  # one bad row must not stop the rest
                errors.append({"line": i + 2, "error": str(e)[:160], "row": c})
        audit(request, "import.apply", kind, f"{len(ok)} valid row(s) of {len(rows)}, {len(errors)} problem(s)")
    return {"rows": len(rows), "valid": len(ok), "errors": errors[:50], "applied": not dry_run}
