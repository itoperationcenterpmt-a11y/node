"""Reference data: command profiles per OS family and the SNMP enterprise-number to vendor map.
Rows are inserted once. Edit them from Admin > Profiles; edits survive restarts."""
from . import db

PROFILES = [
    # key, name, backup, paging, enter, exit, save, quick commands, cpu_oid
    ("generic", "Generic", "", "", "", "", "", ["show version"], ""),
    ("cisco_ios", "Cisco IOS / IOS-XE", "show running-config", "terminal length 0", "configure terminal", "end", "write memory",
     ["show version", "show ip interface brief", "show interfaces status", "show lldp neighbors", "show cdp neighbors", "show logging"], "1.3.6.1.4.1.9.9.109.1.1.1.1.6"),
    ("hpe_comware", "HPE Comware (H3C)", "display current-configuration", "screen-length disable", "system-view", "return", "save force",
     ["display version", "display interface brief", "display lldp neighbor-information list", "display logbuffer", "display cpu-usage"], "1.3.6.1.4.1.25506.2.6.1.1.1.1.6"),
    ("aruba_aoscx", "Aruba AOS-CX", "show running-config", "no page", "configure terminal", "end", "write memory",
     ["show version", "show interface brief", "show lldp neighbor-info", "show logging -r", "show system resource-utilization"], ""),
    ("mikrotik", "MikroTik RouterOS", "/export", "", "", "", "", ["/system resource print", "/interface print", "/ip neighbor print", "/log print"], ""),
    ("paloalto", "Palo Alto PAN-OS", "show config running", "set cli pager off", "configure", "commit", "",
     ["show system info", "show interface all", "show high-availability state", "show session info"], ""),
    ("fortinet", "Fortinet FortiOS", "show full-configuration", "", "config global", "end", "", ["get system status", "get system performance status"], ""),
    ("juniper", "Juniper Junos", "show configuration", "set cli screen-length 0", "configure", "commit and-quit", "",
     ["show version", "show interfaces terse", "show lldp neighbors"], ""),
    ("linux", "Linux / Net-SNMP", "cat /etc/os-release", "", "", "", "", ["uname -a", "uptime", "df -h", "free -m"], ""),
]
VENDORS = [(9, "Cisco", "cisco_ios"), (25506, "HPE (H3C Comware)", "hpe_comware"), (47196, "Aruba", "aruba_aoscx"), (11, "HPE ProCurve", "generic"),
           (14988, "MikroTik", "mikrotik"), (25461, "Palo Alto Networks", "paloalto"), (12356, "Fortinet", "fortinet"),
           (2636, "Juniper", "juniper"), (41112, "Ubiquiti", "generic"), (2011, "Huawei", "generic"), (674, "Dell", "generic"),
           (8072, "Net-SNMP (Linux)", "linux"), (3375, "F5", "generic"), (890, "Zyxel", "generic"), (4526, "Netgear", "generic"),
           (1916, "Extreme Networks", "generic"), (6486, "Nokia / Alcatel-Lucent", "generic"), (30065, "Arista", "generic"), (6527, "Nokia", "generic")]
READONLY_DEFAULT = "show,display,get,print,ping,traceroute,/system resource,/interface print,/ip neighbor,/log print,uname,uptime,df,free"
TEMPLATES = [
    ("Set NTP server", "", "ntp server {{ntp_ip}}", "Replace the NTP address. Check the syntax for your OS family before pushing."),
    ("Set syslog target", "", "logging host {{syslog_ip}}", "Cisco style. Comware uses 'info-center loghost'."),
]
RULES = [("SNMP community is not public", "", r"community\s+public\b", False, "critical"), ("Telnet server is off", "", r"telnet\s+server\s+enable|^\s*transport input .*telnet", False, "warning")]


def seed_reference():
    for key, name, bk, pg, en, exi, sv, qc, cpu in PROFILES:
        db.ex("""INSERT INTO os_profiles(key,name,backup_cmd,paging_cmd,enter_cfg,exit_cfg,save_cmd,readonly_prefixes,quick_cmds,cpu_oid)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""", (key, name, bk, pg, en, exi, sv, READONLY_DEFAULT, db.J(qc), cpu))
    for ent, vendor, prof in VENDORS:
        db.ex("INSERT INTO vendor_map VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (ent, vendor, prof))
    if not db.q1("SELECT 1 FROM config_templates LIMIT 1"):
        for n, p, b, no in TEMPLATES:
            db.ex("INSERT INTO config_templates(name,os_profile,body,notes) VALUES (%s,%s,%s,%s)", (n, p, b, no))
    if not db.q1("SELECT 1 FROM config_rules LIMIT 1"):
        for n, p, pat, mm, sev in RULES:
            db.ex("INSERT INTO config_rules(name,os_profile,pattern,must_match,severity) VALUES (%s,%s,%s,%s,%s)", (n, p, pat, mm, sev))
