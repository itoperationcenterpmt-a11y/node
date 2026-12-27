/* Monitor, Clients; Access, Reference (config and commands per brand / OS); Access, Utilities (IP calculator, password generator and more). */

/* ================= Clients ================= */
NODE.pages.clients = async v => {
  const st = NODE.F.clients ||= {}; let off = 0, rows = [];
  const draw = async () => {
    if (st.view === "new") return NODE.newDevices(v, st, draw);
    const q = `site=${encodeURIComponent(st.site || S.site || "")}&q=${encodeURIComponent(st.q || "")}`, [s, l] = await Promise.all([api("/clients/summary"), api(`/clients?${q}&limit=300`)]); rows = l; off = 0;
    const F = [{ k: "q", label: t("IP, MAC or vendor"), type: "text" }, { k: "site", label: t("Site"), type: "select", opts: [["", t("All sites")], ...(S.sites || []).map(x => [x, x])] }];
    v.innerHTML = html`<div class="bar">${NODE.clientSeg(st, 0)}</div><div class="card" style="margin-bottom:14px"><p class="sm" style="margin:0">${t("Clients are the end devices (PCs, phones, cameras, printers) connected to a site. NODE counts them from the ARP table of the site's core switch or router over SNMP, once per MAC address, and keeps a client online for 15 minutes after its last sighting. Your own registered devices and gateways are left out.")}</p></div>
      <div class="grid g4"><div class="card tile"><span class="k">${t("Clients online")}</span><span class="v">${num(s.total)}</span></div><div class="card tile"><span class="k">${t("Sites with a source")}</span><span class="v">${s.sites.length}</span></div>
        <div class="card tile ${s.no_source.length ? "warn" : "ok"}"><span class="k">${t("Sites without a source")}</span><span class="v">${s.no_source.length}</span><span class="s">${s.no_source.slice(0, 4).join(", ")}${s.no_source.length > 4 ? "…" : ""}</span></div>
        <div class="card tile"><span class="k">${t("Last update")}</span><span class="v" style="font-size:20px">${s.sites[0] ? ago(s.sites.map(x => x.last).sort().at(-1)) : "-"}</span><span class="s">${t("every 5 minutes")}</span></div></div>
      <div class="row sm" style="margin-top:12px;flex-wrap:wrap">${s.kinds.map(k => html`<span class="chip c-unknown">${k.purpose} ${num(k.n)}</span>`)}</div>
      <div class="grid g2" style="margin-top:14px"><div class="card"><div class="hd"><h3>${t("Per site")}</h3></div>${s.sites.length ? html`<div class="tw"><table class="dtab"><thead><tr><th>${t("Site")}</th><th>${t("Clients")}</th><th class="c2">${t("Sources")}</th><th class="c2">${t("Last seen")}</th></tr></thead><tbody>${s.sites.map(r => html`<tr class="click" data-s="${r.site}"><td><b>${r.site}</b></td><td>${r.clients}</td><td class="c2">${r.sources}</td><td class="c2">${ago(r.last)}</td></tr>`)}</tbody></table></div>` : html`<div class="empty">${t("No client data yet. Give the core switches an SNMP credential (Devices, tick them, Set SNMP credential).")}</div>`}</div>
        <div class="card"><div class="hd"><h3>${t("Over time")}</h3></div><div id="cser"></div></div></div>
      <div class="hd" style="margin:16px 0 8px"><h3>${t("Clients")}</h3></div>${fpanel(st, F)}
      <div class="tw"><table class="dtab"><thead><tr><th>IP</th><th>MAC</th><th class="c2">${t("Vendor")}</th><th>${t("Site")}</th><th class="c2">${t("Network")}</th><th class="c2">${t("Seen on")}</th><th class="c3">${t("First seen")}</th><th>${t("Last seen")}</th>${canOp() ? html`<th></th>` : ""}</tr></thead><tbody id="cb">${rows.map(row)}</tbody></table></div>
      ${rows.length ? "" : html`<div class="empty">${t("No clients match")}</div>`}${rows.length >= 300 ? html`<div class="row" style="justify-content:center;margin-top:10px"><button class="btn" id="more">${t("Load more")}</button></div>` : ""}`.s;
    const ser = await api(`/clients/series?hours=${Math.max(24, Math.ceil(NODE.range / 60))}&site=${encodeURIComponent(st.site || S.site || "")}`); $("#cser", v).innerHTML = ser.length > 1 ? bwChart(ser, null, { h: 150, fmt: x => num(x, 0) }).s : `<div class="empty">${esc(t("History builds up every 5 minutes"))}</div>`;
    NODE.clientSegBind(v, st, draw); fbind(v, st, F, draw); $$("[data-s]", v).forEach(r => r.onclick = () => { st.site = r.dataset.s; draw() });
    $("#more", v)?.addEventListener("click", async e => { off += 300; const r = await api(`/clients?${q}&limit=300&offset=${off}`); $("#cb", v).insertAdjacentHTML("beforeend", r.map(x => row(x).s).join("")); if (r.length < 300) e.target.remove(); acts() });
    acts();
  };
  // Wi-Fi clients can be kicked through the controller. A wired client's lease or ARP entry lives on the switch or the DHCP server, so those get a ping and a shortcut to the terminal of the switch that sees them.
  const row = r => html`<tr><td class="mono">${r.ip}</td><td class="mono sm">${r.mac}</td><td class="c2">${r.vendor}</td><td>${r.site}</td><td class="c2">${r.purpose}${r.ap_name ? html` <span class="chip c-up">Wi-Fi</span>` : ""}</td><td class="c2 sm">${r.device} · ${r.iface}</td><td class="c3 sm">${ago(r.first_seen)}</td><td class="sm">${ago(r.last_seen)}</td>
    ${canOp() ? html`<td class="nowrap"><button class="btn sm" data-pg="${r.ip}">Ping</button>${r.ap_name ? html` <button class="btn sm" data-kick="${r.mac}" data-ap="${r.ap_mac || ""}">${t("Disconnect")}</button>` : ""} <a class="btn sm" href="#/ssh/${r.device_id}" title="${t("Open the terminal of the switch that sees this client")}">SSH</a></td>` : ""}</tr>`;
  const acts = () => {
    $$("[data-pg]", v).forEach(b => b.onclick = async () => { b.disabled = true; try { const x = await post("/remote/ping", { host: b.dataset.pg }); toast(`${b.dataset.pg}: ${x.reachable ? t("answers") + " " + (x.avg_ms ?? "-") + " ms" : t("no answer")}`, !x.reachable) } catch (e) { fail(e) } b.disabled = false });
    $$("[data-kick]", v).forEach(b => b.onclick = () => confirmBox(t("Disconnect this client from the Wi-Fi? It may reconnect by itself."), async () => { try { await post("/wifi/disconnect", { mac: b.dataset.kick, ap_mac: b.dataset.ap, mode: "disconnect" }); toast(t("Client disconnected")) } catch (e) { fail(e) } }));
  };
  await draw(); every(60, async () => { if (!pageBusy(v)) await draw() });
};

/* ================= Reference: config and commands per brand / OS ================= */
const REF = {
  "Palo Alto PAN-OS": { match: /palo|pan-?os|panorama/i, note: "CLI: operational mode first; type `configure` for the config mode, then `commit`. Panorama manages the firewalls: push from Panorama, do not edit the managed firewall by hand.", groups: [
    ["System", [["show system info", "Model, serial, PAN-OS version, uptime"], ["show system resources", "CPU, memory and top processes"], ["show system disk-space", "Disk use"], ["show clock", "Date and time"], ["show jobs all", "Commit and other jobs"], ["show high-availability state", "HA role and sync"], ["show running resource-monitor", "Dataplane CPU history"], ["show system software status", "Software component state"]]],
    ["Interfaces and L2/L3", [["show interface all", "All interfaces, state, zone"], ["show interface ethernet1/1", "One interface"], ["show counter interface ethernet1/1", "Counters and errors"], ["show arp all", "ARP table"], ["show mac all", "MAC table"], ["show lldp neighbors all", "LLDP neighbours"], ["show routing route", "Routing table"], ["show routing summary", "Route counts per protocol"]]],
    ["Sessions", [["show session info", "Session table size"], ["show session all", "All sessions"], ["show session all filter source <ip>", "Sessions of one client"], ["show session all filter destination <ip> destination-port 443", "Sessions to a service"], ["show session id <id>", "One session in detail"], ["clear session all filter source <ip>", "Drop the sessions of one client"]]],
    ["Policy tests", [["test security-policy-match source <ip> destination <ip> destination-port 443 protocol 6", "Which rule matches"], ["test nat-policy-match source <ip> destination <ip> destination-port 443 protocol 6 from <zone> to <zone>", "Which NAT rule matches"], ["test routing fib-lookup virtual-router default ip <ip>", "Route lookup"], ["show running security-policy", "Active rulebase"], ["show running nat-policy", "Active NAT"]]],
    ["VPN and SD-WAN", [["show vpn ike-sa", "IKE phase 1"], ["show vpn ipsec-sa", "IPsec phase 2"], ["show vpn flow", "Tunnel traffic"], ["show sdwan connection all", "SD-WAN links (PAN-OS 10.x)"], ["show global-protect-gateway current-user", "GlobalProtect users"]]],
    ["Logs and counters", [["show log system direction equal backward", "System log, newest first"], ["show log traffic direction equal backward", "Traffic log"], ["show counter global filter delta yes severity drop", "Why packets are dropped"], ["less mp-log ms.log", "Management plane log"]]],
    ["Tools", [["ping source <ip> host <ip>", "Ping from an interface address"], ["traceroute source <ip> host <ip>", "Traceroute"], ["show admins", "Logged in admins"], ["request restart system", "Reboot (careful)"]]],
    ["Config mode", [["configure", "Enter config mode"], ["show", "Show the candidate config"], ["commit", "Apply the candidate config"], ["save config to <name>.xml", "Save a backup file"], ["load config from <name>.xml", "Load a saved file"], ["exit", "Leave config mode"]]],
  ], config: [
    ["SNMP v2c (so NODE can poll)", "configure\nset deviceconfig system snmp-setting access-setting version v2c snmp-community-string <community>\nset deviceconfig system permitted-ip <NODE_IP>\ncommit\n# Also allow SNMP on the interface: Network > Interface Mgmt profile > SNMP, assign it to the interface."],
    ["Syslog to NODE (UDP 514)", "# Device > Server Profiles > Syslog: add server <NODE_IP>, transport UDP, port 514, format BSD\n# Then Device > Log Settings: add a match list for System, Config and Traffic with that profile.\nconfigure\nset shared server-profile syslog NODE server NODE transport UDP port 514 server <NODE_IP> format BSD facility LOG_USER"],
    ["NetFlow to NODE (UDP 2055)", "configure\nset shared server-profile netflow NODE server NODE host <NODE_IP> port 2055\nset network interface ethernet ethernet1/1 layer3 netflow-profile NODE\ncommit"],
    ["NTP", "configure\nset deviceconfig system ntp-servers primary-ntp-server ntp-server-address <ntp_ip>\ncommit"],
  ] },
  "Cisco IOS / IOS-XE": { match: /cisco|ios/i, note: "Privileged mode: `enable`. Avoid paging with `terminal length 0`. Save with `write memory`.", groups: [
    ["System", [["show version", "Model, IOS, uptime"], ["show running-config", "Active config"], ["show startup-config", "Saved config"], ["show inventory", "Modules and serials"], ["show processes cpu sorted | exclude 0.00", "Busiest processes"], ["show memory statistics", "Memory"], ["show environment all", "Fans, power, temperature"], ["show clock", "Time"]]],
    ["Interfaces", [["show ip interface brief", "Addresses and state"], ["show interfaces status", "Switch port state, speed, VLAN"], ["show interfaces <if>", "Counters and errors"], ["show interfaces <if> transceiver detail", "Optical levels"], ["show etherchannel summary", "Port-channels"], ["show interfaces counters errors", "Error counters"]]],
    ["Layer 2", [["show vlan brief", "VLANs"], ["show mac address-table", "MAC table"], ["show mac address-table address <mac>", "Where is this MAC"], ["show spanning-tree", "STP state"], ["show cdp neighbors detail", "CDP neighbours"], ["show lldp neighbors detail", "LLDP neighbours"], ["show interfaces trunk", "Trunks"]]],
    ["Layer 3", [["show ip route", "Routing table"], ["show ip arp", "ARP table"], ["show ip ospf neighbor", "OSPF neighbours"], ["show ip bgp summary", "BGP peers"], ["show ip protocols", "Routing protocols"], ["show ip dhcp binding", "DHCP leases"]]],
    ["Logs and tools", [["show logging", "Log buffer"], ["ping <ip> source <if>", "Ping"], ["traceroute <ip>", "Traceroute"], ["terminal length 0", "No paging"], ["show tech-support", "Everything for TAC"]]],
    ["Config mode", [["configure terminal", "Enter config"], ["interface <if>", "Select interface"], ["description <text>", "Describe a port"], ["shutdown / no shutdown", "Disable / enable a port"], ["end", "Back to privileged mode"], ["write memory", "Save"]]],
  ], config: [
    ["SNMP v2c", "configure terminal\nsnmp-server community <community> RO\nsnmp-server location <site>\nsnmp-server host <NODE_IP> version 2c <community>\nend\nwrite memory"],
    ["Syslog", "configure terminal\nlogging host <NODE_IP>\nlogging trap informational\nservice timestamps log datetime msec\nend"],
    ["NetFlow v9", "configure terminal\nip flow-export version 9\nip flow-export destination <NODE_IP> 2055\ninterface <if>\n ip flow ingress\n ip flow egress\nend"],
    ["NTP and LLDP", "configure terminal\nntp server <ntp_ip>\nlldp run\nend"],
    ["SSH", "configure terminal\nip domain-name <domain>\ncrypto key generate rsa modulus 2048\nip ssh version 2\nline vty 0 15\n transport input ssh\n login local\nend"],
  ] },
  "HPE Comware (5710, 6530, ...)": { match: /comware|hpe|h3c|5710|6530|2612|6652/i, note: "User view `<name>`; `system-view` to configure; `save` to keep the config. Commands start with `display` instead of `show`.", groups: [
    ["System", [["display version", "Model, software, uptime"], ["display current-configuration", "Active config"], ["display device", "Boards and state"], ["display cpu-usage", "CPU"], ["display memory", "Memory"], ["display environment", "Temperature"], ["display fan", "Fans"], ["display power", "Power supplies"], ["display clock", "Time"]]],
    ["Interfaces", [["display interface brief", "State and speed of all ports"], ["display ip interface brief", "Addresses"], ["display interface <if>", "Counters and errors"], ["display transceiver interface <if>", "Optical levels"], ["display link-aggregation summary", "Aggregations"]]],
    ["Layer 2", [["display vlan", "VLANs"], ["display mac-address", "MAC table"], ["display mac-address <mac>", "Where is this MAC"], ["display stp brief", "Spanning tree"], ["display lldp neighbor-information list", "LLDP neighbours"], ["display irf", "IRF stack"]]],
    ["Layer 3", [["display ip routing-table", "Routes"], ["display arp", "ARP table (this is what Clients counts)"], ["display ospf peer", "OSPF neighbours"], ["display bgp peer ipv4", "BGP peers"], ["display dhcp server ip-in-use", "DHCP leases"]]],
    ["Logs and tools", [["display logbuffer", "Log"], ["ping <ip>", "Ping"], ["tracert <ip>", "Traceroute"], ["screen-length disable", "No paging"], ["display diagnostic-information", "Everything for support"]]],
    ["Config mode", [["system-view", "Enter config"], ["interface <if>", "Select interface"], ["description <text>", "Describe a port"], ["shutdown / undo shutdown", "Disable / enable"], ["quit", "One level up"], ["return", "Back to user view"], ["save force", "Save"]]],
  ], config: [
    ["SNMP v2c", "system-view\nsnmp-agent\nsnmp-agent sys-info version v2c\nsnmp-agent community read <community>\nsnmp-agent trap enable\nsnmp-agent target-host trap address udp-domain <NODE_IP> params securityname <community> v2c\nreturn\nsave force"],
    ["Syslog", "system-view\ninfo-center enable\ninfo-center loghost <NODE_IP>\nreturn"],
    ["NetStream (NetFlow v9)", "system-view\nip netstream export version 9\nip netstream export host <NODE_IP> 2055\ninterface <if>\n ip netstream inbound\n ip netstream outbound\nreturn"],
    ["NTP and LLDP", "system-view\nntp-service unicast-server <ntp_ip>\nlldp global enable\nreturn"],
  ] },
  "Aruba AOS-CX": { match: /aruba|aos-?cx|6100|6200|8325/i, note: "Similar to Cisco: `show` commands, `configure terminal`, `write memory`.", groups: [
    ["System", [["show version", "Model and software"], ["show system", "Uptime, serial"], ["show system resource-utilization", "CPU and memory"], ["show environment fan", "Fans"], ["show environment temperature", "Temperature"], ["show running-config", "Active config"]]],
    ["Interfaces", [["show interface brief", "State and speed"], ["show interface <if>", "Counters"], ["show interface <if> transceiver", "Optics"], ["show lag", "Link aggregation"]]],
    ["Layer 2/3", [["show vlan", "VLANs"], ["show mac-address-table", "MAC table"], ["show lldp neighbor-info", "LLDP neighbours"], ["show spanning-tree", "STP"], ["show ip route", "Routes"], ["show arp", "ARP"]]],
    ["Logs and tools", [["show logging", "Log"], ["ping <ip>", "Ping"], ["traceroute <ip>", "Traceroute"], ["write memory", "Save"]]],
  ], config: [
    ["SNMP v2c", "configure terminal\nsnmp-server vrf default\nsnmp-server community <community>\nexit\nwrite memory"],
    ["Syslog and NTP", "configure terminal\nlogging <NODE_IP>\nntp server <ntp_ip>\nntp enable\nexit"],
  ] },
  "Huawei VRP": { match: /huawei|vrp|s57|s67|ce\d/i, note: "User view `<name>`; `system-view` to configure; `save` to keep the config.", groups: [
    ["System", [["display version", "Model, VRP version, uptime"], ["display current-configuration", "Active config"], ["display device", "Boards"], ["display cpu-usage", "CPU"], ["display memory-usage", "Memory"], ["display temperature all", "Temperature"], ["display fan", "Fans"], ["display power", "Power"]]],
    ["Interfaces", [["display interface brief", "State"], ["display ip interface brief", "Addresses"], ["display interface <if>", "Counters"], ["display transceiver interface <if>", "Optics"], ["display eth-trunk", "Aggregations"]]],
    ["Layer 2/3", [["display vlan", "VLANs"], ["display mac-address", "MAC table"], ["display stp brief", "STP"], ["display lldp neighbor brief", "LLDP"], ["display ip routing-table", "Routes"], ["display arp", "ARP"], ["display ospf peer", "OSPF"]]],
    ["Logs and tools", [["display logbuffer", "Log"], ["ping <ip>", "Ping"], ["tracert <ip>", "Traceroute"], ["screen-length 0 temporary", "No paging"], ["save", "Save"]]],
  ], config: [
    ["SNMP v2c", "system-view\nsnmp-agent\nsnmp-agent sys-info version v2c\nsnmp-agent community read cipher <community>\nsnmp-agent target-host trap address udp-domain <NODE_IP> params securityname cipher <community> v2c\nreturn\nsave"],
    ["Syslog, NTP, LLDP", "system-view\ninfo-center loghost <NODE_IP>\nntp-service unicast-server <ntp_ip>\nlldp enable\nreturn"],
  ] },
  "MikroTik RouterOS": { match: /mikrotik|routeros/i, note: "Terminal commands use `/menu command`; add `print` to list; `export` shows the config.", groups: [
    ["System", [["/system resource print", "CPU, memory, uptime, version"], ["/system routerboard print", "Model and firmware"], ["/system health print", "Voltage and temperature"], ["/system identity print", "Name"], ["/system clock print", "Time"], ["/export", "Whole config as text"]]],
    ["Interfaces and L3", [["/interface print", "Ports and state"], ["/interface monitor-traffic <if>", "Live traffic"], ["/ip address print", "Addresses"], ["/ip route print", "Routes"], ["/ip arp print", "ARP"], ["/ip neighbor print", "Neighbours (MNDP, LLDP)"], ["/ip dhcp-server lease print", "DHCP leases"]]],
    ["Logs and tools", [["/log print", "Log"], ["/tool ping <ip>", "Ping"], ["/tool traceroute <ip>", "Traceroute"], ["/tool torch interface=<if>", "Live flows"], ["/system backup save name=<n>", "Binary backup"]]],
  ], config: [
    ["SNMP v2c", "/snmp set enabled=yes contact=<contact> location=<site>\n/snmp community add name=<community> addresses=<NODE_IP>/32 read-access=yes write-access=no"],
    ["Syslog", "/system logging action add name=node target=remote remote=<NODE_IP> remote-port=514\n/system logging add topics=info action=node"],
    ["NetFlow (Traffic-Flow v9)", "/ip traffic-flow set enabled=yes interfaces=all\n/ip traffic-flow target add dst-address=<NODE_IP> port=2055 version=9"],
    ["NTP", "/system ntp client set enabled=yes servers=<ntp_ip>"],
  ] },
  "Fortinet FortiOS": { match: /forti/i, note: "`config` blocks end with `end`; `get` and `diagnose` are read-only.", groups: [
    ["System", [["get system status", "Model, version, serial, uptime"], ["get system performance status", "CPU, memory, sessions"], ["diagnose hardware sysinfo memory", "Memory detail"], ["get system ha status", "HA"], ["execute date", "Time"]]],
    ["Network", [["get system interface physical", "Ports and state"], ["get system arp", "ARP"], ["get router info routing-table all", "Routes"], ["diagnose ip arp list", "ARP (diagnose)"], ["get system session list", "Sessions"], ["diagnose sys session stat", "Session counts"]]],
    ["VPN", [["get vpn ipsec tunnel summary", "IPsec tunnels"], ["diagnose vpn ike gateway list", "IKE gateways"]]],
    ["Tools", [["execute ping <ip>", "Ping"], ["execute traceroute <ip>", "Traceroute"], ["execute log display", "Log"], ["show full-configuration", "Whole config"]]],
  ], config: [
    ["SNMP v2c", "config system snmp sysinfo\n set status enable\nend\nconfig system snmp community\n edit 1\n set name <community>\n config hosts\n edit 1\n set ip <NODE_IP> 255.255.255.255\n next\n end\n next\nend"],
    ["Syslog", "config log syslogd setting\n set status enable\n set server <NODE_IP>\n set port 514\nend"],
    ["NetFlow", "config system netflow\n set collector-ip <NODE_IP>\n set collector-port 2055\nend\nconfig system interface\n edit <if>\n set netflow-sampler both\n next\nend"],
  ] },
  "Linux server": { match: /linux|ubuntu|debian|centos|rhel/i, note: "Install the NODE agent (Monitor, Servers) for CPU, memory, disks and services.", groups: [
    ["System", [["uname -a", "Kernel"], ["uptime", "Uptime and load"], ["top -bn1 | head -20", "Busiest processes"], ["free -h", "Memory"], ["df -h", "Disks"], ["lsblk", "Block devices"], ["journalctl -p err -n 100", "Recent errors"], ["systemctl --failed", "Failed services"]]],
    ["Network", [["ip -br address", "Addresses"], ["ip route", "Routes"], ["ip neigh", "ARP"], ["ss -tulpn", "Listening ports"], ["ping -c 4 <ip>", "Ping"], ["traceroute <ip>", "Traceroute"], ["dig <name>", "DNS"], ["tcpdump -ni any port 514", "Capture syslog traffic"]]],
    ["Services", [["systemctl status <service>", "State"], ["systemctl restart <service>", "Restart"], ["journalctl -u <service> -n 100", "Service log"]]],
  ], config: [
    ["SNMP (snmpd)", "# /etc/snmp/snmpd.conf\nrocommunity <community> <NODE_IP>\nsysLocation <site>\n# then: systemctl restart snmpd"],
    ["Send logs to NODE", "# /etc/rsyslog.d/node.conf\n*.* @<NODE_IP>:514\n# then: systemctl restart rsyslog"],
    ["Time (chrony)", "# /etc/chrony/chrony.conf\nserver <ntp_ip> iburst\n# then: systemctl restart chrony"],
  ] },
  "Windows server / PC": { match: /windows|win/i, note: "PowerShell as administrator. RDP: Desktop menu.", groups: [
    ["System", [["systeminfo", "OS, uptime, hotfixes"], ["Get-ComputerInfo | Select OsName,OsVersion,CsName", "Version"], ["Get-Counter '\\Processor(_Total)\\% Processor Time'", "CPU"], ["Get-PSDrive -PSProvider FileSystem", "Disks"], ["Get-Service | Where Status -eq Stopped", "Stopped services"], ["Get-WinEvent -LogName System -MaxEvents 50", "System log"]]],
    ["Network", [["ipconfig /all", "Addresses and DNS"], ["Get-NetAdapter", "Adapters"], ["arp -a", "ARP"], ["netstat -ano", "Connections"], ["Test-NetConnection <host> -Port 443", "Port test"], ["nslookup <name>", "DNS"], ["tracert <ip>", "Traceroute"], ["route print", "Routes"]]],
  ], config: [
    ["Send events to NODE", "Use the NODE agent or a forwarder such as NXLog / Winlogbeat posting to /api/siem/ingest, or Windows Event Forwarding to a collector that relays syslog (UDP 514)."],
    ["SNMP service", "Install-WindowsFeature SNMP-Service -IncludeManagementTools\n# Services > SNMP Service > Security: add community <community> (read only) and accept from <NODE_IP>"],
  ] },
};

NODE.pages.reference = async (v, r) => {
  const devs = await api("/devices").catch(() => []), prof = await api("/profiles").catch(() => []); let key = Object.keys(REF)[0], q = "";
  const guess = d => Object.keys(REF).find(k => REF[k].match.test(`${d.vendor} ${d.model} ${d.os_profile} ${d.sys_descr || ""}`)) || key;
  const pre = devs.find(d => d.id == r.q.get("device")); if (pre) key = guess(pre);
  const copy = txt => { navigator.clipboard?.writeText(txt).then(() => toast(t("Copied"))).catch(() => toast(t("Select the text and copy it"), true)) };
  const draw = () => {
    const R = REF[key], f = q.toLowerCase(), dv = $("#rd", v) ? devFind($("#rd", v).value, devs)?.dev : pre, p = dv && prof.find(x => x.key === dv.os_profile);
    const groups = R.groups.map(([n, cs]) => [n, cs.filter(([c, d]) => !f || (c + " " + d + " " + n).toLowerCase().includes(f))]).filter(([, cs]) => cs.length);
    v.innerHTML = html`<div class="card" style="margin-bottom:14px"><p class="sm" style="margin:0">${t("Commands and configuration recipes for the brands in the network. Pick a device to jump to its brand, or choose the brand. Replace the <…> parts. This is a reference: check it against the software version of the device before you change anything.")}</p></div>
      <div class="bar"><input id="rd" list="rdl" autocomplete="off" placeholder="${t("Type a device name, IP or site")}" value="${esc(dv ? devLabel(dv) : "")}" style="min-width:300px">${devList("rdl", devs)}<select id="rb">${Object.keys(REF).map(k => html`<option ${k === key ? "selected" : ""}>${k}</option>`)}</select><input id="rq" placeholder="${t("Search commands")}" value="${esc(q)}" style="max-width:240px"></div>
      ${dv ? html`<div class="card" style="margin-bottom:14px"><div class="hd"><h3>${dv.name}</h3><span class="mute sm">${dv.vendor} ${dv.model} · ${dv.ip}</span><a class="btn sm right" href="#/ssh/${dv.id}">SSH</a></div>${p ? html`<div class="sm">${t("OS profile")}: <b>${p.name}</b></div>${p.backup_cmd ? html`<div class="sm mute">${t("Config backup command")}: <span class="mono">${p.backup_cmd}</span></div>` : ""}${(p.quick_cmds || []).length ? html`<div class="row sm" style="flex-wrap:wrap;margin-top:6px">${p.quick_cmds.map(c => html`<button class="btn sm" data-c="${c}">${c}</button>`)}</div>` : ""}` : html`<div class="mute sm">${t("No OS profile is set on this device")}</div>`}</div>` : ""}
      <p class="mute sm">${R.note}</p>
      <div class="grid g2">${groups.map(([n, cs]) => html`<div class="card"><div class="hd"><h3>${n}</h3></div>${cs.map(([c, d]) => html`<div class="refc"><button class="btn sm ghost" data-c="${c}" title="${t("Copy")}">${ic("copy")}</button><div><code>${c}</code><div class="mute sm">${d}</div></div></div>`)}</div>`)}</div>
      ${groups.length ? "" : html`<div class="empty">${t("No command matches")}</div>`}
      <h3 style="margin:18px 0 8px;font-size:15px">${t("Configuration recipes")}</h3>
      <div class="grid g2">${R.config.map(([n, c]) => html`<div class="card"><div class="hd"><h3>${n}</h3><button class="btn sm right" data-c="${c}">${t("Copy")}</button></div><pre class="out" style="white-space:pre-wrap;margin:0">${c}</pre></div>`)}</div>`.s;
    $("#rb", v).onchange = e => { key = e.target.value; draw() }; $("#rd", v).onchange = e => { const d = devFind(e.target.value, devs)?.dev; if (d) key = guess(d); draw() };
    const i = $("#rq", v); i.oninput = () => { q = i.value; const p0 = i.selectionStart; draw(); const n = $("#rq", v); n.focus(); n.setSelectionRange(p0, p0) };
    $$("[data-c]", v).forEach(b => b.onclick = () => copy(b.dataset.c));
  };
  draw();
};

NODE.openRefDrawer = (dev, onSend) => {
  const keys = Object.keys(REF);
  const guess = d => d && keys.find(k => REF[k].match.test(`${d.vendor || ""} ${d.model || ""} ${d.os_profile || ""} ${d.sys_descr || ""}`)) || keys[0];
  let key = guess(dev) || keys[0], q = "";
  const m = NODE.drawer(html`<div id="refDrw"></div>`);
  const draw = () => {
    const R = REF[key], f = q.toLowerCase();
    const groups = R.groups.map(([n, cs]) => [n, cs.filter(([c, d]) => !f || (c + " " + d + " " + n).toLowerCase().includes(f))]).filter(([, cs]) => cs.length);
    $("#refDrw", m).innerHTML = html`
      <div class="row" style="margin-bottom:10px">
        <div><h3 style="font-size:calc(16px*var(--fs))">📖 ${t("CLI Reference")}${dev ? " · " + dev.name : ""}</h3>
          <div class="mute sm">${t("Commands appear alongside your live SSH session without disconnecting.")}</div></div>
        <button type="button" class="btn sm right" data-act="closeModal">${t("Close")}</button>
      </div>
      <div class="row sm" style="margin-bottom:10px">
        <select id="drB" style="flex:1">${keys.map(k => html`<option ${k === key ? "selected" : ""}>${k}</option>`)}</select>
        <input id="drQ" placeholder="${t("Search commands")}" value="${q}" style="flex:1">
      </div>
      <p class="mute sm" style="margin:0 0 10px">${R.note}</p>
      <div class="grid g2" style="gap:10px">${groups.map(([n, cs]) => html`<div class="card" style="padding:10px"><div class="hd" style="margin-bottom:6px"><h3>${n}</h3></div>${cs.map(([c, d]) => html`<div class="refc" style="margin:5px 0;align-items:flex-start"><div class="row sm" style="gap:4px;flex-wrap:nowrap">${onSend && !c.includes("<") ? html`<button type="button" class="btn sm pri" data-snd="${c}" title="${t("Send to active SSH terminal")}">▶</button>` : ""}<button type="button" class="btn sm ghost" data-cp="${c}" title="${t("Copy")}">${ic("copy")}</button></div><div style="min-width:0"><code class="mono sm" style="word-break:break-all">${c}</code><div class="mute sm">${d}</div></div></div>`)}</div>`)}</div>
      <h4 style="margin:14px 0 6px">${t("Configuration recipes")}</h4>
      <div class="grid g2" style="gap:10px">${R.config.map(([n, c]) => html`<div class="card" style="padding:10px"><div class="hd" style="margin-bottom:6px"><h3>${n}</h3><button type="button" class="btn sm right" data-cp="${c}">${t("Copy")}</button></div><pre class="out mono" style="white-space:pre-wrap;margin:0;font-size:11px">${c}</pre></div>`)}</div>`.s;
    $("#drB", m).onchange = e => { key = e.target.value; draw() };
    const iq = $("#drQ", m);
    iq.oninput = () => { q = iq.value; const p0 = iq.selectionStart; draw(); const n = $("#drQ", m); n?.focus(); n?.setSelectionRange(p0, p0) };
    $$("[data-cp]", m).forEach(b => b.onclick = () => navigator.clipboard?.writeText(b.dataset.cp).then(() => toast(t("Copied"))));
    $$("[data-snd]", m).forEach(b => b.onclick = () => { onSend(b.dataset.snd); toast(`${t("Sent")}: ${b.dataset.snd}`) });
  };
  draw();
};

/* ================= Utilities ================= */
const ip2n = s => { const p = String(s).trim().split("."); if (p.length !== 4 || p.some(x => !/^\d{1,3}$/.test(x) || +x > 255)) return null; return ((+p[0] << 24) >>> 0) + (+p[1] << 16) + (+p[2] << 8) + +p[3] };
const n2ip = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
function subnetInfo(text) {
  const m = String(text).trim().match(/^(\d+\.\d+\.\d+\.\d+)\s*(?:\/\s*(\d{1,2})|[\s,]+(\d+\.\d+\.\d+\.\d+))?$/); if (!m) return null;
  const ip = ip2n(m[1]); if (ip == null) return null; let pre = m[2] != null ? +m[2] : 32;
  if (m[3]) { const mk = ip2n(m[3]); if (mk == null) return null; const b = (mk >>> 0).toString(2); if (!/^1*0*$/.test(b.padStart(32, "0"))) return null; pre = b.split("1").length - 1 }
  if (pre > 32) return null; const mask = pre === 0 ? 0 : (0xFFFFFFFF << (32 - pre)) >>> 0, net = (ip & mask) >>> 0, bc = (net | ~mask) >>> 0, size = 2 ** (32 - pre);
  const priv = (ip >>> 24 === 10) || (ip >>> 20 === 0xAC1) || (ip >>> 16 === 0xC0A8) ? "private (RFC 1918)" : ip >>> 24 === 127 ? "loopback" : ip >>> 16 === 0xA9FE ? "link-local" : ip >>> 28 === 0xE ? "multicast" : "public";
  return { ip, pre, mask, net, bc, size, first: pre >= 31 ? net : net + 1, last: pre >= 31 ? bc : bc - 1, hosts: pre >= 31 ? size : size - 2, priv };
}
const PORTS = [[20, "FTP data"], [21, "FTP"], [22, "SSH"], [23, "Telnet"], [25, "SMTP"], [53, "DNS"], [67, "DHCP server"], [68, "DHCP client"], [69, "TFTP"], [80, "HTTP"], [110, "POP3"], [123, "NTP"], [137, "NetBIOS"], [143, "IMAP"], [161, "SNMP"], [162, "SNMP trap"], [179, "BGP"], [389, "LDAP"], [443, "HTTPS"], [445, "SMB"],
  [465, "SMTPS"], [500, "IKE / IPsec"], [514, "Syslog"], [554, "RTSP (CCTV)"], [587, "SMTP submission"], [636, "LDAPS"], [993, "IMAPS"], [1194, "OpenVPN"], [1433, "SQL Server"], [1521, "Oracle"], [1812, "RADIUS auth"], [1813, "RADIUS accounting"], [1883, "MQTT"], [2055, "NetFlow"], [3306, "MySQL"],
  [3389, "RDP"], [4500, "IPsec NAT-T"], [4739, "IPFIX"], [5060, "SIP"], [5432, "PostgreSQL"], [5900, "VNC"], [6343, "sFlow"], [8080, "HTTP alternate"], [8443, "HTTPS alternate"], [8883, "MQTT over TLS"], [9100, "Printer (JetDirect)"]];
const SIZES = { B: 1, KB: 1e3, MB: 1e6, GB: 1e9, TB: 1e12 };
NODE.pages.utilities = async v => {
  v.innerHTML = html`
    <div class="card" style="margin-bottom:14px">
      <div class="hd"><h3>🔍 ${t("Global IP / MAC / Host Tracer")}</h3><span class="mute sm right">${t("Find which Switch, Port, VLAN, or Wi-Fi AP any IP or MAC is connected to")}</span></div>
      <div class="row"><input id="trQ" placeholder="${t("Type IP, MAC address, or hostname (e.g. 10.181.2. or aa:bb:cc)")}" style="max-width:420px"><button class="btn pri" id="trGo">${t("Trace")}</button></div>
      <div id="trOut" style="margin-top:10px"></div>
    </div>
    <div class="grid g2">
    <div class="card" id="u1"><div class="hd"><h3>${t("IP calculator")}</h3></div><label class="f"><span>${t("Address with prefix or mask, for example 10.182.12.0/24 or 10.182.12.7 255.255.255.0")}</span><input id="ic" value="10.181.2.254/24" autocomplete="off"></label><div id="io" class="sm"></div>
      <div class="row" style="margin-top:8px"><label class="f" style="margin:0"><span>${t("Split into /")}</span><input id="isp" type="number" min="1" max="32" style="width:90px" placeholder="26"></label></div><div id="is" class="sm mono" style="margin-top:6px;max-height:160px;overflow:auto"></div>
      <label class="f" style="margin-top:10px"><span>${t("Is this address inside the network above?")}</span><input id="ik" placeholder="10.181.2.30" autocomplete="off"></label><div id="ikr" class="sm"></div></div>
    <div class="card"><div class="hd"><h3>${t("Password generator")}</h3></div><div class="row" style="flex-wrap:wrap"><label class="f" style="margin:0"><span>${t("Length")}</span><input id="pl" type="number" min="8" max="128" value="20" style="width:90px"></label><label class="f" style="margin:0"><span>${t("How many")}</span><input id="pn" type="number" min="1" max="20" value="5" style="width:90px"></label></div>
      <div class="row sm" style="flex-wrap:wrap;margin:8px 0">${[["pu", "A-Z", 1], ["pw", "a-z", 1], ["pd", "0-9", 1], ["ps", "!@#$%…", 1], ["pa", t("avoid look-alikes (O 0 l 1 I)"), 1]].map(([id, l, on]) => html`<label class="row"><input type="checkbox" id="${id}" ${on ? "checked" : ""} style="width:auto;min-height:auto"> ${l}</label>`)}</div>
      <button class="btn pri" id="pg">${t("Generate")}</button><div id="po" style="margin-top:10px"></div><p class="mute sm">${t("Made in your browser with the system random generator. Nothing is sent or stored.")}</p></div>
    <div class="card"><div class="hd"><h3>${t("Bandwidth and transfer time")}</h3></div><div class="row" style="flex-wrap:wrap"><label class="f" style="margin:0"><span>${t("Link speed (Mbit/s)")}</span><input id="bs" type="number" value="100" style="width:120px"></label>
      <label class="f" style="margin:0"><span>${t("File size")}</span><input id="bz" type="number" value="10" style="width:100px"></label><label class="f" style="margin:0"><span>&nbsp;</span><select id="bu"><option>MB</option><option selected>GB</option><option>TB</option></select></label></div><div id="bo" class="sm" style="margin-top:10px"></div></div>
    <div class="card"><div class="hd"><h3>${t("Well-known ports")}</h3></div><input id="pq" placeholder="${t("Port number or service")}" style="max-width:260px"><div class="tw" style="max-height:260px;overflow:auto;margin-top:8px"><table class="dtab"><tbody id="pt"></tbody></table></div></div></div>`.s;
  const calc = () => {
    const i = subnetInfo($("#ic", v).value), o = $("#io", v), row = (k, x) => `<tr><td class="mute">${k}</td><td class="mono">${x}</td></tr>`;
    if (!i) { o.innerHTML = `<span style="color:var(--red)">${esc(t("Not a valid IPv4 address with prefix or mask"))}</span>`; $("#is", v).textContent = ""; return }
    o.innerHTML = `<table class="dtab"><tbody>${row(t("Network"), n2ip(i.net) + "/" + i.pre)}${row(t("Subnet mask"), n2ip(i.mask))}${row(t("Wildcard"), n2ip(~i.mask >>> 0))}${row(t("Broadcast"), n2ip(i.bc))}${row(t("Usable hosts"), i.hosts.toLocaleString())}${row(t("First host"), n2ip(i.first))}${row(t("Last host"), n2ip(i.last))}${row(t("Type"), i.priv)}${row(t("Mask in binary"), (i.mask >>> 0).toString(2).padStart(32, "0").replace(/(.{8})(?!$)/g, "$1."))}</tbody></table>`;
    const sp = +$("#isp", v).value; const out = $("#is", v);
    if (sp > i.pre && sp <= 32) { const n = 2 ** (sp - i.pre), step = 2 ** (32 - sp); out.innerHTML = `${n} ${esc(t("subnets"))} /${sp}:<br>` + Array.from({ length: Math.min(n, 128) }, (_, k) => n2ip((i.net + k * step) >>> 0) + "/" + sp).join("<br>") + (n > 128 ? "<br>…" : "") } else out.textContent = "";
    const k = ip2n($("#ik", v).value), kr = $("#ikr", v); kr.innerHTML = $("#ik", v).value.trim() ? (k == null ? `<span style="color:var(--red)">${esc(t("Not a valid address"))}</span>` : (k & i.mask) >>> 0 === i.net ? `<span style="color:var(--green)">${esc(t("Yes, inside"))}</span>` : `<span style="color:var(--amber)">${esc(t("No, outside"))}</span>`) : "";
  };
  ["ic", "isp", "ik"].forEach(id => $("#" + id, v).oninput = calc); calc();
  $("#pg", v).onclick = () => {
    const on = id => $("#" + id, v).checked, amb = on("pa"), strip = s => amb ? s.replace(/[O0lI1|]/g, "") : s;
    const sets = [on("pu") && strip("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), on("pw") && strip("abcdefghijklmnopqrstuvwxyz"), on("pd") && strip("0123456789"), on("ps") && "!@#$%^&*()-_=+[]{}:,.?"].filter(Boolean);
    if (!sets.length) return toast(t("Pick at least one kind of character"), true);
    const len = Math.max(8, Math.min(128, +$("#pl", v).value || 20)), n = Math.max(1, Math.min(20, +$("#pn", v).value || 1)), all = sets.join(""), rnd = m => { const a = new Uint32Array(1), lim = 2 ** 32 - 2 ** 32 % m; do crypto.getRandomValues(a); while (a[0] >= lim); return a[0] % m };
    const mk = () => { const c = sets.map(s => s[rnd(s.length)]); while (c.length < len) c.push(all[rnd(all.length)]); for (let i = c.length - 1; i > 0; i--) { const j = rnd(i + 1);[c[i], c[j]] = [c[j], c[i]] } return c.join("") };
    const bits = Math.round(len * Math.log2(all.length));
    $("#po", v).innerHTML = Array.from({ length: n }, () => mk()).map(p => `<div class="row" style="margin:4px 0;flex-wrap:nowrap"><code class="mono" style="flex:1;word-break:break-all">${esc(p)}</code><button class="btn sm" data-p="${esc(p)}">${esc(t("Copy"))}</button></div>`).join("") + `<div class="mute sm">≈ ${bits} bit</div>`;
    $$("[data-p]", v).forEach(b => b.onclick = () => navigator.clipboard?.writeText(b.dataset.p).then(() => toast(t("Copied"))).catch(() => toast(t("Select the text and copy it"), true)));
  };
  const bw = () => { const mb = +$("#bs", v).value, sz = +$("#bz", v).value * SIZES[$("#bu", v).value], sec = mb > 0 ? sz * 8 / (mb * 1e6) : 0, f = s => s < 90 ? s.toFixed(1) + " s" : s < 5400 ? (s / 60).toFixed(1) + " min" : s < 172800 ? (s / 3600).toFixed(1) + " h" : (s / 86400).toFixed(1) + " d";
    $("#bo", v).innerHTML = mb > 0 ? `${esc(t("Real speed"))}: <b>${(mb / 8).toFixed(2)} MB/s</b> (${esc(t("about"))} ${(mb / 8 * 0.9).toFixed(2)} MB/s ${esc(t("after protocol overhead"))})<br>${esc(t("Transfer time"))}: <b>${f(sec)}</b> · ${esc(t("at 90 % efficiency"))}: <b>${f(sec / .9)}</b><br>${esc(t("Full speed for a month moves"))}: <b>${(mb * 1e6 / 8 * 86400 * 30 / 1e12).toFixed(1)} TB</b>` : "" };
  ["bs", "bz", "bu"].forEach(id => $("#" + id, v).oninput = bw); bw();
  const pt = () => { const q = $("#pq", v).value.toLowerCase(); $("#pt", v).innerHTML = PORTS.filter(([p, n]) => !q || String(p).includes(q) || n.toLowerCase().includes(q)).map(([p, n]) => `<tr><td class="mono" style="width:80px">${p}</td><td>${esc(n)}</td></tr>`).join("") }; $("#pq", v).oninput = pt; pt();
  const runTrace = async () => {
    const q = ($("#trQ", v).value || "").trim(); if (q.length < 2) return;
    const out = $("#trOut", v); out.innerHTML = `<div class="loading"><i class="spin"></i></div>`;
    try {
      const r = await api("/trace?q=" + encodeURIComponent(q));
      const parts = [];
      if (r.devices?.length) parts.push(html`<div class="sm" style="font-weight:600;margin:6px 0">${t("Registered Devices")} (${r.devices.length})</div><div class="tw"><table class="dtab"><thead><tr><th>${t("Device")}</th><th>IP</th><th>MAC</th><th>${t("Site")}</th><th>VLAN</th><th>${t("Status")}</th></tr></thead><tbody>${r.devices.map(d => html`<tr><td><a href="#/device/${d.id}"><b>${d.name}</b></a></td><td class="mono">${d.ip}</td><td class="mono sm">${d.mac || "-"}</td><td>${d.site}</td><td>${d.vlan || "-"}</td><td>${chip(d.status)}</td></tr>`)}</tbody></table></div>`);
      if (r.clients?.length) parts.push(html`<div class="sm" style="font-weight:600;margin:10px 0 6px">${t("Wired Clients (Switch ARP)")} (${r.clients.length})</div><div class="tw"><table class="dtab"><thead><tr><th>IP</th><th>MAC</th><th>${t("Vendor")}</th><th>${t("Site")}</th><th>${t("Seen on Switch · Port")}</th><th>${t("Last seen")}</th></tr></thead><tbody>${r.clients.map(c => html`<tr><td class="mono">${c.ip}</td><td class="mono sm">${c.mac}</td><td>${c.vendor || "-"}</td><td>${c.site}</td><td><a href="#/device/${c.device_id}"><b>${c.device}</b></a> · <span class="mono">${c.iface}</span></td><td class="sm">${ago(c.last_seen)}</td></tr>`)}</tbody></table></div>`);
      if (r.wifi?.length) parts.push(html`<div class="sm" style="font-weight:600;margin:10px 0 6px">${t("Wi-Fi Clients")} (${r.wifi.length})</div><div class="tw"><table class="dtab"><thead><tr><th>IP</th><th>MAC</th><th>${t("User / Host")}</th><th>SSID</th><th>AP</th><th>VLAN</th><th>RSSI</th></tr></thead><tbody>${r.wifi.map(w => html`<tr><td class="mono">${w.ip || "-"}</td><td class="mono sm">${w.mac}</td><td>${w.username || w.hostname || "-"}</td><td>${w.ssid || "-"}</td><td><b>${w.ap_name || "-"}</b></td><td>${w.vlan || "-"}</td><td class="mono">${w.rssi ?? "-"}</td></tr>`)}</tbody></table></div>`);
      if (r.interfaces?.length) parts.push(html`<div class="sm" style="font-weight:600;margin:10px 0 6px">${t("Switch / Router Interfaces")} (${r.interfaces.length})</div><div class="tw"><table class="dtab"><thead><tr><th>${t("Device")}</th><th>${t("Port")}</th><th>MAC</th><th>${t("Description")}</th><th>${t("Status")}</th></tr></thead><tbody>${r.interfaces.map(i => html`<tr><td><a href="#/device/${i.device_id}"><b>${i.device}</b></a></td><td class="mono">${i.name}</td><td class="mono sm">${i.mac || "-"}</td><td>${i.purpose || i.alias || "-"}</td><td>${chip(i.oper_up ? "up" : "down")}</td></tr>`)}</tbody></table></div>`);
      out.innerHTML = parts.length ? parts.map(x => x.s).join("") : `<div class="empty">${esc(t("No matches found across Devices, Wired Clients, Wi-Fi, or Interfaces"))}</div>`;
    } catch (er) { out.innerHTML = ""; fail(er) }
  };
  $("#trGo", v).onclick = runTrace;
  $("#trQ", v).onkeydown = e => { if (e.key === "Enter") runTrace() };
};

/* ================= Shift Handover & Runbook Log ================= */
NODE.pages.handover = async v => {
  const op = canOp(), me = S.user.username, q = S.site ? "?site=" + encodeURIComponent(S.site) : "";
  const draw = async () => {
    const [rows, al, dy] = await Promise.all([api("/handovers" + q), op ? api("/alerts?state=active").catch(() => []) : [], api("/duty").catch(() => null)]);
    const open = al.filter(a => !a.suppressed_by && (!S.site || a.site === S.site)).slice(0, 50), wait = rows.find(h => !h.read_by && h.author !== me);
    const items = h => (h.items || []).length ? html`<ul class="ev">${h.items.map(x => html`<li>${x.title}${x.site ? html` <span class="mute">${x.site}</span>` : ""}</li>`)}</ul>` : "";
    const note = h => html`<article class="hn"><div class="row"><b>${h.summary}</b>${h.priority === "urgent" ? chip("critical", t("Urgent")) : ""}</div>
      <p class="mute sm">${[h.author, h.shift, h.site || t("All sites"), dt(h.created_at)].filter(Boolean).join(" · ")}</p>${items(h)}
      ${h.ongoing ? html`<p><span class="mute">${t("Watch")}:</span> ${h.ongoing}</p>` : ""}${h.actions ? html`<p><span class="mute">${t("To do")}:</span> ${h.actions}</p>` : ""}
      <div class="row">${h.read_by ? html`<span class="tx-good sm">${t("Read by")} ${h.read_by}, ${dt(h.read_at)}</span>` : op && h.author !== me ? html`<button class="btn sm pri" data-hr="${h.id}">${t("I have read this")}</button>` : html`<span class="mute sm">${t("Not read yet")}</span>`}${S.user.role === "admin" || me === h.author ? html`<button class="btn sm ghost right" data-hd="${h.id}">${t("Delete")}</button>` : ""}</div></article>`;
    v.innerHTML = html`${wait && op ? html`<p class="note warn" role="status">${ic("bell")}<span><b>${wait.author}</b> ${t("left a note you have not confirmed")}: ${wait.summary}</span><button class="btn sm right" data-hr="${wait.id}">${t("I have read this")}</button></p>` : ""}
      <div class="ho2 ${op ? "" : "one"}">${op ? html`<form id="hof" class="card"><div class="hd"><h3>${t("Hand over to the next shift")}</h3></div>
        <fieldset class="hal"><legend>${t("Open alerts to pass on")} (${open.length})</legend>${open.length ? open.map(a => html`<label><input type="checkbox" name="al" value="${a.id}" checked><i class="sevd ${a.severity}"></i><span class="lt"><b>${a.title}</b><small>${[a.site, ago(a.opened_at)].filter(Boolean).join(" · ")}</small></span></label>`) : html`<p class="mute">${t("No open alerts.")}</p>`}</fieldset>
        <label class="f"><span>${t("What the next shift must know")}</span><input name="summary" required maxlength="500" placeholder="${t("Example: LINTASARTA link in Bumiharjo is still down, provider informed at 16:30")}"></label>
        <label class="f"><span>${t("To do")}</span><textarea name="actions" maxlength="2000"></textarea></label>
        <details class="f"><summary>${t("More")}</summary><label class="f"><span>${t("Watch")}</span><textarea name="ongoing" maxlength="2000"></textarea></label></details>
        <div class="grid g3">${S.user.scope === "own" ? "" : html`<label class="f"><span>${t("Site")}</span><select name="site" style="width:100%"><option value="">${t("All sites")}</option>${(S.sites || []).map(x => html`<option ${x === S.site ? "selected" : ""}>${x}</option>`)}</select></label>`}
          <label class="f"><span>${t("Shift")}</span><input name="shift" maxlength="40" value="${dy ? [dy.team?.label, dy.shift?.name].filter(Boolean).join(", ") : ""}"></label>
          <label class="f"><span>${t("Priority")}</span><select name="priority" style="width:100%"><option value="normal">${t("Normal")}</option><option value="urgent">${t("Urgent")}</option></select></label></div>
        <button class="btn pri">${t("Send handover")}</button></form>` : ""}
      <section class="card"><div class="hd"><h3>${t("Earlier notes")}</h3><span class="mute right">${rows.length}</span></div>${rows.length ? rows.map(note) : html`<p class="mute">${t("No shift handover notes yet.")}</p>`}</section></div>`.s;
    $("#hof", v)?.addEventListener("submit", async e => {
      e.preventDefault(); const f = new FormData(e.target), b = Object.fromEntries(f), btn = $("button.pri", e.target); delete b.al; b.alert_ids = f.getAll("al").map(Number); btn.disabled = true;
      try { await post("/handovers", b); toast(t("Handover sent")); draw() } catch (er) { fail(er); btn.disabled = false }
    });
    $$("[data-hr]", v).forEach(b => b.onclick = async () => { b.disabled = true; try { await post(`/handovers/${b.dataset.hr}/read`); draw() } catch (e) { fail(e); b.disabled = false } });
    $$("[data-hd]", v).forEach(b => b.onclick = () => confirmBox(t("Delete this handover note?"), async () => { await api("/handovers/" + b.dataset.hd, { method: "DELETE" }).catch(fail); draw() }));
  };
  await draw();
};
Object.assign(NODE.ID, { "No shift handover notes yet.": "Belum ada catatan serah terima.", "Delete this handover note?": "Hapus catatan ini?", "Watch": "Perlu dipantau", "To do": "Yang harus dikerjakan", "Read by": "Dibaca oleh", "I have read this": "Sudah saya baca", "Not read yet": "Belum dibaca", "left a note you have not confirmed": "meninggalkan catatan yang belum Anda konfirmasi", "Hand over to the next shift": "Serah terima ke shift berikutnya", "Open alerts to pass on": "Alert terbuka yang diteruskan", "What the next shift must know": "Yang harus diketahui shift berikutnya",
  "Example: LINTASARTA link in Bumiharjo is still down, provider informed at 16:30": "Contoh: link LINTASARTA di Bumiharjo masih mati, penyedia sudah diberi tahu pukul 16.30", "More": "Lainnya", "Send handover": "Kirim serah terima", "Handover sent": "Serah terima terkirim", "Earlier notes": "Catatan sebelumnya", "Urgent": "Mendesak", "Priority": "Prioritas", "Normal": "Normal" });

Object.assign(NODE.ID, { "answers": "menjawab", "no answer": "tidak menjawab", "Open the terminal of the switch that sees this client": "Buka terminal switch yang melihat klien ini", "Clients": "Klien", "IP, MAC or vendor": "IP, MAC atau vendor", "Sites with a source": "Lokasi dengan sumber data", "Sites without a source": "Lokasi tanpa sumber data", "Last update": "Pembaruan terakhir", "every 5 minutes": "tiap 5 menit", "Per site": "Per lokasi", "Over time": "Dari waktu ke waktu", "Sources": "Sumber",
  "Seen on": "Terlihat di", "First seen": "Pertama terlihat", "No clients match": "Tidak ada klien yang cocok", "Reference": "Referensi", "Utilities": "Utilitas", "Search commands": "Cari perintah", "Configuration recipes": "Contoh konfigurasi", "Copy": "Salin", "Copied": "Tersalin", "No command matches": "Tidak ada perintah yang cocok",
  "IP calculator": "Kalkulator IP", "Password generator": "Pembuat kata sandi", "Generate": "Buat", "Length": "Panjang", "How many": "Jumlah", "Bandwidth and transfer time": "Bandwidth dan waktu transfer", "Well-known ports": "Port umum", "Subnet mask": "Subnet mask", "Wildcard": "Wildcard", "Broadcast": "Broadcast",
  "Usable hosts": "Host yang bisa dipakai", "First host": "Host pertama", "Last host": "Host terakhir", "Type": "Tipe", "Mask in binary": "Mask dalam biner", "Link speed (Mbit/s)": "Kecepatan link (Mbit/s)", "File size": "Ukuran berkas", "Transfer time": "Waktu transfer" });
