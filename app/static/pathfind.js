/* Network > Find a Device: type an IP address, MAC address or name, get the switch port and the way to the firewall */
const PF_KIND = { camera: "Camera", printer: "Printer", phone: "IP phone", network: "Network device", iot: "Controller or sensor", mobile: "Phone or tablet", computer: "Computer", private: "Random address (phone or laptop on Wi-Fi)" };
const PF_ICON = { camera: "M4 8h11v8H4zM15 11l5-3v8l-5-3", printer: "M7 9V4h10v5M5 9h14v8H5zM8 14h8v6H8z", phone: "M6 4h5l1 5-3 2a12 12 0 0 0 4 4l2-3 5 1v5a14 14 0 0 1-14-14z", mobile: "M8 3h8v18H8zM11 18h2", network: ICON.net, iot: ICON.radar, wifi: ICON.remote };
const PF_WHY = {
  not_found: ["Nothing is known about this yet", "NODE looks in the devices, the ARP and MAC tables of the switches, Wi-Fi, IPAM and Trend Micro. A device that is switched off or has not sent anything in the last days does not show up."],
  no_mac_tables: ["No switch has been read yet", "The port is known once the MAC tables of the switches are read over SNMP. This happens every hour, or now with the button."],
  no_arp: ["No ARP table has been read yet", "An IP address turns into a MAC address through the ARP table of the core switch. It is read every 5 minutes when the core answers SNMP."],
  no_mac: ["The MAC address is not known", "Only the network of this address is known. The core switch has not seen it in the last days."],
  mac_not_on_switch: ["No switch port has learned this MAC address", "The switch in front of it may not be read by SNMP, or the device has been silent for a while."],
  behind_uplink: ["It is behind this port, on a switch that NODE cannot read", "This port leads to another switch. Read that switch by SNMP to see the exact port."],
  shared_port: ["More devices share this port", "An unmanaged switch, an access point or a virtual machine host is connected here."],
  no_firewall_path: ["The way to the firewall is not complete", "A connection between two devices of this site is missing in Topology."],
  no_firewall: ["No firewall is registered at this site", ""],
};
NODE.pages.path = async (v, r) => {
  const st = NODE.F.path ||= { q: "" }, given = r?.q?.get("q"); if (given) st.q = given;
  const last = () => { try { return JSON.parse(lsGet("node.path.last")) || [] } catch { return [] } };
  v.innerHTML = html`<form class="pf-s" id="pfs"><label>${ic("search")}<input type="search" id="pfq" autocomplete="off" spellcheck="false" placeholder="${t("IP address, MAC address or name")}" aria-label="${t("IP address, MAC address or name")}" value="${st.q}"></label><button class="btn pri">${t("Find")}</button></form><div id="pfr"></div>`.s;
  const out = $("#pfr", v), inp = $("#pfq", v);
  const start = async () => {
    const l = last();
    out.innerHTML = html`<div class="pf-0"><div class="pf-ic">${ic("search")}</div><h3>${t("Which port is this device on?")}</h3><p class="mute">${t("NODE shows the switch, the port, the VLAN and the way to the firewall.")}</p>
      ${l.length ? html`<div class="row pf-l"><span class="mute sm">${t("Last searches")}</span>${l.map(x => html`<button class="btn sm" data-q="${x}">${x}</button>`)}</div>` : ""}</div><div id="pfn"></div>`.s;
    $$("[data-q]", out).forEach(b => b.onclick = () => { inp.value = b.dataset.q; go() }); NODE.portNote($("#pfn", v));
  };
  const go = async (pick = -1) => {
    const q = st.q = inp.value.trim(); if (q.length < 2) return start();
    out.innerHTML = `<div class="loading"><i class="spin"></i></div>`; let x;
    try { x = await api(`/path?q=${encodeURIComponent(q)}&pick=${pick}`) } catch (e) { out.innerHTML = ""; return fail(e) }
    if (!v.isConnected || inp.value.trim() !== q) return;
    if (x.target || x.matches.length) lsSet("node.path.last", JSON.stringify([q, ...last().filter(y => y !== q)].slice(0, 6)));
    draw(x);
  };
  const why = (codes, x) => codes.length ? html`<div class="pf-w">${codes.map(c => { const [h, d] = PF_WHY[c] || [c, ""]; return html`<div class="note ${c === "shared_port" ? "" : "warn"}">${ic("info")}<span><b>${t(h)}</b> ${d ? t(d) : ""}</span></div>` })}
    ${canOp() && codes.some(c => /mac|behind/.test(c)) ? html`<button class="btn" id="pfread">${ic("refresh")}${x.target?.site ? `${t("Read the switches of")} ${x.target.site}` : t("Read all ports")}</button>` : ""}</div>` : "";
  const draw = x => {
    if (!x.target && x.matches.length) {
      const S0 = { device: "Registered device", arp: "Wired", wifi: "Wi-Fi", epp: "Trend Micro", ipam: "IPAM", switch: "Switch" };
      out.innerHTML = html`<h3 class="pf-h">${x.matches.length} ${t("devices match. Which one?")}</h3><div class="tw"><table class="dtab"><thead><tr><th>${t("Name")}</th><th>IP</th><th class="c2">MAC</th><th class="c3">${t("Maker")}</th><th>${t("Site")}</th><th class="c2">${t("Known from")}</th></tr></thead><tbody>${x.matches.map((m, i) => html`<tr class="click" data-p="${i}" tabindex="0"><td><b>${m.name || "–"}</b></td><td class="mono">${m.ip || "–"}</td><td class="mono sm c2">${m.mac || "–"}</td><td class="c3">${m.vendor || "–"}</td><td>${m.site || "–"}</td><td class="c2">${t(S0[m.source] || m.source)}</td></tr>`)}</tbody></table></div>`.s;
      $$("[data-p]", out).forEach(e => { e.onclick = () => go(+e.dataset.p); e.onkeydown = k => k.key === "Enter" && go(+e.dataset.p) }); return;
    }
    if (!x.target) { out.innerHTML = why(x.missing, x).s || ""; bind(x); return }
    const T = x.target, a = x.access, port = a && portMode(a.if || {}), dev = T.device_id && !a, name = T.name || T.ip || T.mac;
    const head = a ? html`${t("On port")} <b class="mono">${shortPort(a.port)}</b> ${t("of")} <a href="#/device/${a.device_id}">${a.name}</a>` : dev ? t("A device registered in NODE") : x.gateway ? html`${t("Known only at the gateway")} <a href="#/device/${x.gateway.id}">${x.gateway.name}</a>` : t("The port is not known");
    const facts = [["IP", T.ip, 1], ["MAC", T.mac, 1], [t("Maker"), T.vendor], [t("Type"), PF_KIND[T.kind] ? t(PF_KIND[T.kind]) : ""], [t("Site"), T.site], [t("System"), T.os], ["VLAN", a?.vlan ?? T.network?.vlan], [t("Network"), T.network ? [T.network.name || T.network.purpose, T.network.cidr].filter(Boolean).join(" · ") : ""],
      ["Wi-Fi", x.wifi ? [x.wifi.ssid, x.wifi.ap_name, x.wifi.rssi != null && x.wifi.rssi !== "" ? x.wifi.rssi + " dBm" : ""].filter(Boolean).join(" · ") : ""], [t("User"), x.wifi?.username], [t("On this port since"), a ? dt(a.since) : ""], [t("Last seen"), T.seen ? ago(T.seen) : ""]].filter(f => f[1]);
    const cable = (from, to, l) => html`<div class="pf-c ${l.up === false ? "dn" : ""}"><i></i>${!from && !to ? html`<em>${t("port not known")}</em>` : html`<span class="mono" title="${l.fromText || ""}">${l.end ? "" : from || "?"}</span><span class="mono" title="${l.toText || ""}">${to || "?"}</span>`}</div>`;
    const txt = p => p ? [bps(p.speed_bps), portMode(p).text, (p.addrs || []).join(", ")].filter(Boolean).join(" · ") : "";
    const hop = (h, i) => html`<a class="pf-n ${h.status === "down" ? "dn" : ""}" href="#/device/${h.id}"><span class="pf-i" style="color:${stCol(h.status)}"><svg viewBox="0 0 24 24"><path d="${topoDeviceIcon(h)}"/></svg></span><b>${h.name}</b><span class="mono sm">${h.ip}</span>${brandChip(h)}</a>`;
    const first = !dev ? html`<div class="pf-n me"><span class="pf-i"><svg viewBox="0 0 24 24"><path d="${x.wifi ? PF_ICON.wifi : PF_ICON[T.kind] || ICON.dev}"/></svg></span><b>${name}</b><span class="mono sm">${T.name ? T.ip || T.mac : T.mac && T.ip ? T.mac : ""}</span>${T.vendor ? html`<span class="mute sm">${T.vendor}</span>` : ""}</div>` : "";
    const flow = x.hops.length ? html`<section class="card pf-f"><div class="hd"><h3>${t("The way to the internet")}</h3><a class="btn sm right" href="#/topology?site=${encodeURIComponent(T.site)}&sel=${(a || {}).device_id || T.device_id || x.hops[0].id}">${ic("map")}${t("Show in Topology")}</a></div><div class="pf-p">
      ${first}${first ? cable("", a ? shortPort(a.port) : x.gateway ? x.gateway.iface : "", { toText: txt(a?.if), end: true }) : ""}
      ${x.hops.map((h, i) => html`${i ? cable(shortPort(x.hops[i - 1].out_port), shortPort(h.in_port), { up: h.up, fromText: txt(x.hops[i - 1].out_if), toText: txt(h.in_if) }) : ""}${hop(h, i)}`)}
      ${x.isp.length ? html`<div class="pf-c" aria-hidden="true"><i></i></div><div class="pf-isp">${x.isp.map(p => html`<a class="pf-n ${p.up ? "" : "dn"}" href="#/device/${p.id}"><b>${brandChip({ name: p.name, role: "interchange" }) || p.name}</b><span class="mono sm">${p.port ? shortPort(p.port) + " · " : ""}${p.ip}</span></a>`)}</div>` : ""}</div></section>` : "";
    out.innerHTML = html`${x.matches.length ? html`<button class="btn sm ghost" id="pfb">${ic("prev")}${t("Back to the list")}</button>` : ""}
      <section class="card pf-t"><div class="pf-a"><p class="mute sm">${name}${T.kind && PF_KIND[T.kind] ? ` · ${t(PF_KIND[T.kind])}` : ""}</p><h2>${head}</h2>${port?.text ? html`<p>${port.text}${a.if?.speed_bps ? ` · ${bps(a.if.speed_bps)}` : ""}${a.if?.purpose || a.if?.alias ? ` · ${a.if.purpose || a.if.alias}` : ""}</p>` : ""}</div>
        <dl class="kv">${facts.map(([k, val2, m]) => html`<div><dt>${k}</dt><dd class="${m ? "mono" : ""}">${val2}</dd></div>`)}</dl></section>
      ${why(x.missing, x)}${flow}<div id="pfch"></div>
      ${x.places.length > 1 ? html`<details class="card pf-d"><summary>${t("Every switch that has seen this MAC address")} (${x.places.length})</summary><div class="tw"><table><thead><tr><th>${t("Switch")}</th><th>${t("Port")}</th><th>VLAN</th><th class="c2">${t("Leads to")}</th><th>${t("Last seen")}</th></tr></thead><tbody>${x.places.map(p => html`<tr><td><a href="#/device/${p.device_id}">${p.name}</a></td><td class="mono">${shortPort(p.port)}</td><td>${p.vlan || "–"}</td><td class="c2">${p.to || t("the device itself")}</td><td class="sm">${ago(p.last_seen)}</td></tr>`)}</tbody></table></div></details>` : ""}`.s;
    bind(x);
    if (a) api(`/ports/changes?days=90&device=${a.device_id}&port=${encodeURIComponent(a.port)}`).then(c => { const el = $("#pfch", v); if (el && c.rows.length) el.innerHTML = html`<section class="card"><div class="hd"><h3>${t("What changed on this port")}</h3></div>${changeList(c.rows.slice(0, 8), false)}</section>`.s }).catch(() => { });
  };
  const bind = x => {
    $("#pfb", v)?.addEventListener("click", () => go());
    $("#pfread", v)?.addEventListener("click", e => { const s = x.target?.site || ""; const b = e.currentTarget; b.disabled = true; post("/ports/read" + (s ? "?site=" + encodeURIComponent(s) : "")).then(({ job }) => NODE.readPorts(b, () => go(), job)).catch(er => { b.disabled = false; fail(er) }) });
  };
  $("#pfs", v).onsubmit = e => { e.preventDefault(); go() };
  if (st.q) await go(); else await start(); inp.focus({ preventScroll: true });
};

/* ---- what changed on ports: one line per change ---- */
const CH_FIELD = { vlan: "VLAN", speed: "Speed", lag: "Link aggregation", ip: "IP address", device: "Connected device", neighbour: "Neighbour", state: "Link" };
const chVal = (r, k) => r.field === "device" ? html`${r[k + "_vendor"] || t("Unknown maker")} <span class="mono mute sm">${r[k]}</span>` : r.field === "state" ? (r[k] === "up" ? t("Up") : t("Down")) : r[k] || t("none");
const changeList = (rows, where = true) => html`<ul class="ch">${rows.map(r => html`<li class="${r.uplink ? "up" : ""}"><time title="${dt(r.at)}">${ago(r.at)}</time><div><b>${t(CH_FIELD[r.field] || r.field)}</b>${where ? html` <a href="#/device/${r.device_id}">${r.device}</a> <span class="mono">${shortPort(r.port)}</span>` : ""}${r.uplink ? html` <span class="chip c-warning">${t("Uplink")}</span>` : ""}<div class="ch-v">${chVal(r, "old")} <span class="mute">→</span> ${chVal(r, "new")}</div></div></li>`)}</ul>`;

/* ---- Interfaces: the three views of that page ---- */
const IF_VIEWS = [["", "Monitored"], ["idle", "Unused ports"], ["changes", "Changes"]];
NODE.ifaceSeg = st => html`<div class="seg" role="group" aria-label="${t("View")}">${IF_VIEWS.map(([k, l]) => html`<label><input type="radio" name="ifv" value="${k}" ${(st.view || "") === k ? "checked" : ""}><i>${t(l)}</i></label>`)}</div>`;
NODE.ifaceSegBind = (v, st, draw) => $$("[name=ifv]", v).forEach(r => r.onchange = () => { st.view = r.value; draw() });
NODE.ifaceViews = {
  async idle(v, st, redraw) {
    const days = st.days || "30", d = await api(`/ports/idle?days=${days}${S.site ? "&site=" + encodeURIComponent(S.site) : ""}`); if (!v.isConnected) return;
    const sum = k => d.devices.reduce((a, x) => a + x[k], 0), list = d.ports.filter(p => !p.kept && (!st.dev || p.device_id === st.dev)), devs = d.devices.filter(x => x.idle || x.poe || x.id === st.dev);
    const cur = d.devices.find(x => x.id === st.dev);
    v.innerHTML = html`<div class="bar">${NODE.ifaceSeg(st)}<label class="row sm"><span class="mute">${t("Unused for at least")}</span><select id="idd">${[7, 30, 90, 180].map(n => html`<option value="${n}" ${String(n) === days ? "selected" : ""}>${n} ${t("days")}</option>`)}</select></label>${list.length ? html`<button class="btn right" id="idcsv">${ic("dl")}CSV</button>` : ""}</div><div id="ipn"></div>
      <div class="strip still f4"><div><span class="mute sm">${t("Switch ports")}</span><strong>${num(sum("ports"))}</strong></div><div><span class="mute sm">${t("In use")}</span><strong>${num(sum("up"))}</strong></div><div><span class="mute sm">${t("Unused")}</span><strong class="${sum("idle") ? "tx-warn" : ""}">${num(sum("idle"))}</strong></div><div><span class="mute sm">${t("Shut down")}</span><strong>${num(sum("off"))}</strong></div></div>
      <p class="mute sm" style="margin:10px 0 14px">${t("A port without a link for this long can be shut down or given to a new device. Ports that lead to another device or are monitored are left out.")}${sum("kept") ? ` (${sum("kept")})` : ""}</p>
      ${!d.devices.length ? html`<div class="empty">${t("No ports have been read yet")}</div>` : !devs.length ? html`<div class="empty">${t("No port has been unused for this long.")}</div>` : html`<div class="idl"><div class="tw"><table class="dtab"><thead><tr><th>${t("Device")}</th><th>${t("Unused")}</th><th>${t("In use")}</th>${devs.some(x => x.poe) ? html`<th class="c2">${t("PoE power")}</th>` : ""}</tr></thead><tbody>${devs.map(x => html`<tr class="click ${x.id === st.dev ? "sel" : ""}" data-d="${x.id}" tabindex="0"><td><b>${x.name}</b><div class="mute sm">${x.site}</div></td><td><b>${x.idle}</b></td><td style="min-width:110px">${meter(x.ports ? x.up / x.ports * 100 : 0, 75, 92)}<span class="mute sm">${x.up}/${x.ports}</span></td>${devs.some(y => y.poe) ? html`<td class="c2 nowrap">${x.poe ? html`${x.poe.used / x.poe.power >= .85 ? chip("down", num(x.poe.used / x.poe.power * 100) + "%") : x.poe.used / x.poe.power >= .75 ? chip("warning", num(x.poe.used / x.poe.power * 100) + "%") : html`<b>${num(x.poe.used / x.poe.power * 100)}%</b>`}<div class="mute sm">${num(x.poe.used)} / ${num(x.poe.power)} W</div>` : html`<span class="mute">–</span>`}</td>` : ""}</tr>`)}</tbody></table></div>
        <div><div class="row" style="min-height:34px"><h3>${cur ? cur.name : t("All devices")}</h3><span class="mute sm">${list.length} ${t("ports")}</span>${cur ? html`<button class="btn sm right" id="idall">${t("All devices")}</button>` : ""}</div>${!list.length ? html`<div class="empty">${t("No port has been unused for this long.")}</div>` : html`<div class="tw"><table class="dtab" id="idt"><thead><tr>${cur ? "" : html`<th>${t("Device")}</th>`}<th>${t("Port")}</th><th class="c2">VLAN</th><th>${t("Description")}</th><th>${t("Unused for")}</th></tr></thead><tbody>${list.map(p => html`<tr>${cur ? "" : html`<td><a href="#/device/${p.device_id}">${p.device}</a></td>`}<td class="mono">${shortPort(p.port)}</td><td class="c2 sm">${portMode(p).text || "–"}</td><td class="wrap">${p.text || html`<span class="mute">–</span>`}</td><td title="${dt(p.since)}">${p.least ? t("at least") + " " : ""}${p.days} ${t("days")}</td></tr>`)}</tbody></table></div>`}</div></div>`}`.s;
    NODE.ifaceSegBind(v, st, redraw); NODE.portNote($("#ipn", v), { done: redraw });
    $("#idd", v).onchange = e => { st.days = e.target.value; redraw() };
    $$("[data-d]", v).forEach(e => { const f = () => { st.dev = st.dev === +e.dataset.d ? 0 : +e.dataset.d; redraw() }; e.onclick = f; e.onkeydown = k => k.key === "Enter" && f() });
    $("#idall", v)?.addEventListener("click", () => { st.dev = 0; redraw() });
    if ($("#idt", v)) NODE.enhanceTable($("#idt", v), { id: "idle", pageSize: 50 });
    $("#idcsv", v)?.addEventListener("click", () => NODE.saveCsv("node-unused-ports", [["site", "device", "port", "vlan", "description", "unused_since", "days", "at_least"], ...list.map(p => [p.site, p.device, p.port, portMode(p).text, p.text, p.since, p.days, p.least ? "yes" : ""])]));
  },
  async changes(v, st, redraw) {
    const only = st.up ?? "1", f = st.field || "", d = await api(`/ports/changes?days=${st.cdays || 30}&uplink=${only === "1"}&field=${f}${S.site ? "&site=" + encodeURIComponent(S.site) : ""}`); if (!v.isConnected) return;
    v.innerHTML = html`<div class="bar">${NODE.ifaceSeg(st)}<select id="chu" aria-label="${t("Ports")}"><option value="1" ${only === "1" ? "selected" : ""}>${t("Uplinks and monitored ports")}</option><option value="0" ${only === "0" ? "selected" : ""}>${t("All ports")}</option></select><select id="chf" aria-label="${t("What changed")}"><option value="">${t("Every change")}</option>${Object.entries(CH_FIELD).map(([k, l]) => html`<option value="${k}" ${k === f ? "selected" : ""}>${t(l)}</option>`)}</select>
      <select id="chd" aria-label="${t("Period")}">${[7, 30, 90, 365].map(n => html`<option value="${n}" ${String(n) === String(st.cdays || 30) ? "selected" : ""}>${n} ${t("days")}</option>`)}</select><span class="mute sm right">${num(d.rows.length)} ${t("changes")}</span></div><div id="ipn"></div>
      ${d.rows.length ? html`<section class="card">${changeList(d.rows)}</section>` : html`<div class="empty">${d.watched ? html`${t("No change in this period.")}<div class="sm mute" style="margin-top:6px">${t("NODE compares the ports of")} ${d.watched} ${t("devices every hour. A change on an uplink also opens an alert.")}</div>` : t("Changes appear once the ports have been read at least twice.")}</div>`}`.s;
    NODE.ifaceSegBind(v, st, redraw); NODE.portNote($("#ipn", v), { done: redraw });
    $("#chu", v).onchange = e => { st.up = e.target.value; redraw() }; $("#chf", v).onchange = e => { st.field = e.target.value; redraw() }; $("#chd", v).onchange = e => { st.cdays = e.target.value; redraw() };
  },
};
NODE.saveCsv = (name, rows) => {
  const cell = x => { let s = String(x ?? ""); if (/^[=+\-@\t]/.test(s) && !/^-?\d/.test(s)) s = "'" + s; return /[",\n;]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s };
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob(["\ufeff" + rows.map(r => r.map(cell).join(",")).join("\r\n")], { type: "text/csv;charset=utf-8" })); a.download = `${name}-${new Date().toISOString().slice(0, 10)}.csv`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
};

/* ---- connections whose port is not known: fill them in one list ---- */
NODE.topoGaps = async (site, done) => {
  const all = await api("/topology/gaps" + (site ? "?site=" + encodeURIComponent(site) : "")), rows = all.filter(g => g.fixable), rest = all.length - rows.length;
  const side = (g, k) => { const e = g[k];
    if (e.port) return html`<div class="gp-e"><b>${e.name}</b><span class="mono">${shortPort(e.port)}</span></div>`;
    if (!e.has_ports) return html`<div class="gp-e"><b>${e.name}</b><span class="mute sm">${t("not read by NODE")}</span></div>`;
    return html`<div class="gp-e"><b>${e.name}</b><select data-g="${g.id}" data-k="${k}" aria-label="${t("Port of")} ${e.name}"><option value="">${t("Choose the port")}</option>${e.options.map(o => html`<option value="${o.name}">${shortPort(o.name)}${o.text ? " · " + o.text : ""}${o.up ? "" : " (" + t("No link") + ")"}</option>`)}</select></div>` };
  const m = NODE.drawer(html`<div class="dp"><div class="row"><h2>${t("Connections without a port")}</h2><button class="btn sm" data-act="closeModal">${t("Close")}</button></div>
    ${rows.length ? html`<p class="mute">${t("NODE could not find these ports on its own. Choose them once; ports with a link come first.")}</p><div class="gp">${rows.map(g => html`<div class="gp-r" data-r="${g.id}">${site ? "" : html`<span class="mute sm">${g.site}</span>`}${side(g, "a")}${side(g, "b")}</div>`)}</div>` : html`<div class="empty">${t("Every port that can be known is known.")}</div>`}
    ${rest ? html`<p class="mute sm">${rest} ${t("more connections have no port because neither side is read by NODE.")}</p>` : ""}</div>`);
  let dirty = false; $$("select[data-g]", m).forEach(s => s.onchange = async () => {
    const g = rows.find(x => x.id === +s.dataset.g), pick = k => $(`select[data-g="${g.id}"][data-k="${k}"]`, m)?.value || g[k].port; s.disabled = true;
    try { await api("/topology/links/" + g.id, { method: "PATCH", body: { a_dev: g.a.id, b_dev: g.b.id, a_port: pick("a"), b_port: pick("b") } }); dirty = true; $(`[data-r="${g.id}"]`, m).classList.add("ok"); toast(t("Saved")) } catch (e) { fail(e); s.value = "" } s.disabled = false;
  });
  new MutationObserver((_, o) => { if (!m.isConnected) { o.disconnect(); if (dirty) done?.() } }).observe(document.body, { childList: true });
};

Object.assign(NODE.ID, {
  "Find a Device": "Cari Perangkat", "IP address, MAC address or name": "Alamat IP, alamat MAC atau nama", "Find": "Cari", "Which port is this device on?": "Perangkat ini di port mana?", "NODE shows the switch, the port, the VLAN and the way to the firewall.": "NODE menunjukkan switch, port, VLAN dan jalurnya sampai firewall.", "Last searches": "Pencarian terakhir",
  "devices match. Which one?": "perangkat cocok. Yang mana?", "Maker": "Pembuat", "Known from": "Diketahui dari", "Registered device": "Perangkat terdaftar", "Wired": "Kabel", "On port": "Di port", "A device registered in NODE": "Perangkat yang terdaftar di NODE", "Known only at the gateway": "Baru diketahui di gateway", "The port is not known": "Port belum diketahui",
  "On this port since": "Di port ini sejak", "Show in Topology": "Lihat di Topology", "The way to the internet": "Jalur ke internet", "Back to the list": "Kembali ke daftar", "Every switch that has seen this MAC address": "Semua switch yang melihat alamat MAC ini", "Leads to": "Menuju", "the device itself": "perangkat itu sendiri", "What changed on this port": "Yang berubah di port ini", "Read the switches of": "Baca switch di",
  "Camera": "Kamera", "Printer": "Printer", "IP phone": "Telepon IP", "Network device": "Perangkat jaringan", "Controller or sensor": "Kontroler atau sensor", "Phone or tablet": "Ponsel atau tablet", "Computer": "Komputer", "Random address (phone or laptop on Wi-Fi)": "Alamat acak (ponsel atau laptop di Wi-Fi)",
  "Nothing is known about this yet": "Belum ada data tentang ini", "NODE looks in the devices, the ARP and MAC tables of the switches, Wi-Fi, IPAM and Trend Micro. A device that is switched off or has not sent anything in the last days does not show up.": "NODE mencari di daftar perangkat, tabel ARP dan MAC switch, Wi-Fi, IPAM dan Trend Micro. Perangkat yang mati atau tidak mengirim apa pun beberapa hari ini tidak muncul.",
  "No switch has been read yet": "Belum ada switch yang terbaca", "The port is known once the MAC tables of the switches are read over SNMP. This happens every hour, or now with the button.": "Port diketahui setelah tabel MAC switch dibaca lewat SNMP. Ini berjalan tiap jam, atau sekarang lewat tombol.",
  "No ARP table has been read yet": "Belum ada tabel ARP yang terbaca", "An IP address turns into a MAC address through the ARP table of the core switch. It is read every 5 minutes when the core answers SNMP.": "Alamat IP diterjemahkan ke alamat MAC lewat tabel ARP switch core. Dibaca tiap 5 menit bila core menjawab SNMP.",
  "The MAC address is not known": "Alamat MAC belum diketahui", "Only the network of this address is known. The core switch has not seen it in the last days.": "Hanya jaringan alamat ini yang diketahui. Switch core tidak melihatnya beberapa hari ini.",
  "No switch port has learned this MAC address": "Belum ada port switch yang mengenal alamat MAC ini", "The switch in front of it may not be read by SNMP, or the device has been silent for a while.": "Switch di depannya mungkin tidak terbaca lewat SNMP, atau perangkatnya sudah lama diam.",
  "It is behind this port, on a switch that NODE cannot read": "Ada di balik port ini, di switch yang tidak bisa dibaca NODE", "This port leads to another switch. Read that switch by SNMP to see the exact port.": "Port ini menuju switch lain. Baca switch itu lewat SNMP untuk melihat port tepatnya.",
  "More devices share this port": "Port ini dipakai beberapa perangkat", "An unmanaged switch, an access point or a virtual machine host is connected here.": "Ada switch tanpa manajemen, access point atau host mesin virtual yang tersambung di sini.",
  "The way to the firewall is not complete": "Jalur ke firewall belum lengkap", "A connection between two devices of this site is missing in Topology.": "Ada koneksi antar perangkat di lokasi ini yang belum tercatat di Topology.", "No firewall is registered at this site": "Belum ada firewall terdaftar di lokasi ini",
  "Neighbour": "Tetangga", "port not known": "port belum diketahui", "Internet link": "Jalur internet", "Connected device": "Perangkat tersambung", "Unknown maker": "Pembuat tidak dikenal", "none": "tidak ada", "Uplink": "Uplink", "Link": "Link", "Monitored": "Dipantau", "Unused ports": "Port menganggur", "Changes": "Perubahan", 
  "Unused for at least": "Menganggur minimal", "Switch ports": "Port switch", "In use": "Terpakai", "Unused": "Menganggur", "Unused for": "Menganggur selama", "at least": "minimal", "All devices": "Semua perangkat",
  "A port without a link for this long can be shut down or given to a new device. Ports that lead to another device or are monitored are left out.": "Port tanpa link selama ini bisa dimatikan atau dipakai perangkat baru. Port yang menuju perangkat lain atau yang dipantau tidak dihitung.", "No ports have been read yet": "Belum ada port yang terbaca", "No port has been unused for this long.": "Tidak ada port yang menganggur selama itu.",
  "Uplinks and monitored ports": "Uplink dan port yang dipantau", "All ports": "Semua port", "Every change": "Semua perubahan", "What changed": "Yang berubah", "Period": "Periode", "changes": "perubahan", "No change in this period.": "Tidak ada perubahan pada periode ini.", "NODE compares the ports of": "NODE membandingkan port dari", "devices every hour. A change on an uplink also opens an alert.": "perangkat tiap jam. Perubahan pada uplink juga membuka alert.", "Changes appear once the ports have been read at least twice.": "Perubahan muncul setelah port terbaca minimal dua kali.",
  "Connections without a port": "Koneksi tanpa port", "without a port": "tanpa port", "not read by NODE": "tidak dibaca NODE", "Port of": "Port dari", "Choose the port": "Pilih port", "NODE could not find these ports on its own. Choose them once; ports with a link come first.": "NODE tidak bisa menemukan port ini sendiri. Pilih sekali saja; port yang punya link ada di atas.", "Every port that can be known is known.": "Semua port yang bisa diketahui sudah lengkap.", "more connections have no port because neither side is read by NODE.": "koneksi lain tanpa port karena kedua sisinya tidak dibaca NODE.",
});
