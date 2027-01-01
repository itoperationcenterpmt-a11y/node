/* IPAM, Discovery, Remote Desktop, Team & Shift */
const IPST = { device: "up", used: "up", reserved: "degraded", discovered: "warn", free: "unknown" };
const catChip = c => html`<span class="chip c-unknown">${t("cat_" + c)}</span>`;
const fld = (n, label, v = "", type = "text", extra = "") => html`<label class="f"><span>${label}</span><input name="${n}" type="${type}" value="${v ?? ""}" ${raw(extra)}></label>`;
const canOp = () => S.user.role !== "viewer";

/* ================= IPAM ================= */
async function subnetForm(s, vlans, done, siteList) {
  s = s || {};
  const sites = siteList || await loadSites();
  const m = modal(html`<h3>${s.id ? t("Edit subnet") : t("Add subnet")}</h3><form id="sf" class="grid g2" style="margin-top:12px">${fld("cidr", t("Network"), s.cidr, "text", 'required placeholder="10.20.30.0/24"')}${fld("name", t("Name"), s.name, "text", "required")}
    <label class="f"><span>VLAN</span><input name="vlan_id" type="number" min="1" max="4094" list="vl" value="${s.vlan_id ?? ""}"><datalist id="vl">${vlans.map(x => html`<option value="${x.vlan_id}">${x.name}</option>`)}</datalist></label>${fld("gateway", t("Gateway"), s.gateway)}${siteField(s.id ? s.site : (s.site || S.site || ""), { list: sites, optional: true })}${fld("purpose", t("Purpose"), s.purpose, "text", 'placeholder="CCTV / PC / IOT / NETWORK"')}
    <div class="row" style="grid-column:1/-1;justify-content:flex-end">${s.id && S.user.role === "admin" ? html`<button type="button" class="btn dng" id="sdl" style="margin-right:auto">${t("Delete")}</button>` : ""}<button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
  bindSiteField(m);
  $("#sdl", m)?.addEventListener("click", () => confirmBox(t("Delete this subnet record? Devices and IP records stay."), async () => { await api("/ipam/subnets/" + s.id, { method: "DELETE" }).catch(fail); m.remove(); done() }));
  $("#sf", m).onsubmit = async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); b.site = (b.site || "").trim(); b.vlan_id = b.vlan_id ? +b.vlan_id : null; b.note = s.note || ""; try { s.id ? await api("/ipam/subnets/" + s.id, { method: "PUT", body: b }) : await post("/ipam/subnets", b); S.metaAt = 0; m.remove(); toast(t("Saved")); done() } catch (er) { fail(er) } };
}
function ipForm(r, done, preset) {
  r = r || preset || {};
  const m = modal(html`<h3>${r.id ? t("Edit IP record") : t("Add or reserve IP")}</h3><form id="ipf" class="grid g2" style="margin-top:12px">${fld("ip", "IP", r.ip, "text", "required")}${fld("hostname", t("Host"), r.hostname)}${fld("mac", "MAC", r.mac)}
    <label class="f"><span>${t("Status")}</span><select name="status" style="width:100%">${["used", "reserved"].map(x => html`<option value="${x}" ${r.status === x ? "selected" : ""}>${t("ip_" + x)}</option>`)}${r.status === "discovered" ? html`<option value="discovered" selected>${t("ip_discovered")}</option>` : ""}</select></label>${fld("note", t("Note"), r.note)}
    <div class="row" style="grid-column:1/-1;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
  $("#ipf", m).onsubmit = async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); b.device_id = r.device_id || null; try { await post("/ipam/ips", b); m.remove(); toast(t("Saved")); done() } catch (er) { fail(er) } };
}
async function subnetMap(id, done) {
  const s = await api(`/ipam/subnets/${id}/map`);
  const m = modal(html`<h3>${s.cidr} · ${s.name}</h3><div class="mute sm">${s.free} ${t("free")}${s.first_free ? " · " + t("first free") + ": " : ""}<b class="mono">${s.first_free || ""}</b>${s.vlan_id ? " · VLAN " + s.vlan_id : ""}</div>
    <div class="row sm" style="margin:10px 0">${["device", "used", "reserved", "discovered", "free"].map(k => html`<span class="row" style="gap:5px"><i class="ipc ${k}"></i>${t("ip_" + k)}</span>`)}</div>
    <div class="ipmap">${s.cells.map(c => html`<button class="ipc ${c.status}" data-ip="${c.ip}" title="${c.ip}${c.name ? " · " + c.name : ""}${c.note ? " · " + c.note : ""}">${c.ip.split(".").pop()}</button>`)}</div>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" data-act="closeModal">${t("Close")}</button></div>`);
  $$("[data-ip]", m).forEach(b => b.onclick = () => { const c = s.cells.find(x => x.ip === b.dataset.ip); if (c.status === "device") return location.hash = "#/device/" + c.device_id; if (!canOp()) return; m.remove(); ipForm(c.status === "free" ? null : { ...c, id: c.rec }, done, c.status === "free" ? { ip: c.ip, status: "reserved" } : null) });
}

/* ================= Discovery ================= */
/* give a discovered address to a device that already exists (for example an asset record with no IP) */
NODE.assignIp = async (f, onDone) => {
  const devs = (await api("/devices")).sort((a, b) => !a.ip - !b.ip || a.name.localeCompare(b.name));
  const m = modal(html`<h3>${t("Assign address to a device")}</h3><p class="mute sm">${t("Sets the IP of an existing device. Devices without an address are listed first.")}</p><form id="as" style="margin-top:12px"><label class="f"><span>IP</span><input value="${f.ip}" disabled style="width:100%"></label>
    <label class="f"><span>${t("Device")}</span><input id="asd" list="asl" autocomplete="off" required placeholder="${t("Type a name, IP or site")}" style="width:100%">${devList("asl", devs)}</label>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Assign")}</button></div></form>`);
  $("#as", m).onsubmit = async e => {
    e.preventDefault(); const r = devFind($("#asd", m).value, devs);
    if (!r || !r.dev) return toast(t(r ? "Several devices match, type more of the name" : "No such device"));
    const d = r.dev; if (d.ip && d.ip !== f.ip && !confirm(`${d.name}: ${d.ip} → ${f.ip}?`)) return;
    try { await api("/devices/" + d.id, { method: "PATCH", body: { ip: f.ip, ...(f.mac && !d.mac ? { mac: f.mac } : {}) } }); m.remove(); toast(t("Saved")); onDone ? onDone(d) : NODE.route() } catch (er) { fail(er) }
  };
};
NODE.addDeviceFrom = async (f, onDone) => {
  const [cr, vl, sites] = await Promise.all([api("/admin/credentials").catch(() => []), api("/ipam/vlans").catch(() => []), loadSites()]);
  const cat = f.category || "other", role = f.role || NODE.CATS[cat][0];
  const m = modal(html`<h3>${t("Add device")}</h3><form id="af" class="grid g2" style="margin-top:12px">${fld("name", t("Name"), f.sys_name || f.hostname || f.ip, "text", "required")}${fld("ip", "IP", f.ip, "text", "required")}
    <label class="f"><span>${t("Device type")}</span><select name="category" id="acat" style="width:100%">${Object.keys(NODE.CATS).map(c => html`<option value="${c}" ${c === cat ? "selected" : ""}>${t("cat_" + c)}</option>`)}</select></label>
    <label class="f"><span>${t("Role")}</span><select name="role" id="arole" style="width:100%"></select></label>${siteField(f.site || S.site || "", { list: sites })}${fld("vendor", t("Vendor"), f.vendor)}${fld("check_port", t("Alive check port"), f.check_port ?? NODE.CAT_PORT[cat] ?? "", "number")}${fld("mac", "MAC", f.mac)}
    ${NODE.snmpField ? NODE.snmpField(f.cred_id || "", cr) : ""}
    <div class="row" style="grid-column:1/-1;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Add")}</button></div></form>`);
  bindSiteField(m);
  const snmpCtrl = NODE.bindSnmpField ? NODE.bindSnmpField(m) : { resolve: async () => f.cred_id || null };
  const roles = () => { const c = $("#acat", m).value; $("#arole", m).innerHTML = NODE.CATS[c].map(x => `<option value="${x}" ${x === role ? "selected" : ""}>${esc(t("role_" + x))}</option>`).join("") };
  $("#acat", m).onchange = e => { roles(); $("[name=check_port]", m).value = NODE.CAT_PORT[e.target.value] ?? "" }; roles();
  $("#af", m).onsubmit = async e => {
    e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); b.site = (b.site || "").trim(); b.check_port = b.check_port ? +b.check_port : null;
    if (f.os_profile) b.os_profile = f.os_profile;
    if (f.model) b.model = f.model;
    const sn = (await api("/ipam/subnets")).find(s => s.cidr && ipIn(f.ip, s.cidr)); if (sn && sn.vlan_id) b.vlan = sn.vlan_id;
    try {
      b.snmp_cred = await snmpCtrl.resolve();
      const saved = await post("/devices", b);
      if (saved?.id && b.snmp_cred) post("/devices/" + saved.id + "/poll").catch(() => { });
      S.metaAt = 0; loadSites().catch(() => { }); m.remove(); toast(t("Added")); onDone ? onDone(b) : NODE.route();
    } catch (er) { fail(er) }
  };
};
function ipIn(ip, cidr) { const [n, l] = cidr.split("/"), a = x => x.split(".").reduce((s, o) => s * 256 + +o, 0), mask = l == 0 ? 0 : (0xffffffff << (32 - l)) >>> 0; return ((a(ip) & mask) >>> 0) === ((a(n) & mask) >>> 0) }

NODE.pages.discovery = async (v, r) => {
  if (!canOp()) { v.innerHTML = html`<div class="empty">${t("Requires the operator role")}</div>`.s; return }
  const st = NODE.F.discovery ||= { job: null, data: null, added: new Set(), target: "", vlan: "", all: "", lastSite: "" };
  const [vl, nets] = await Promise.all([api("/ipam/vlans"), api("/ipam/subnets")]);
  const cr = S.user.role === "admin" ? (await api("/admin/credentials")).filter(c => c.kind === "snmp") : [];
  const vids = [...new Set(vl.map(x => x.vlan_id))];
  const qTarget = r.q.get("target");
  v.innerHTML = html`<div class="card"><div class="hd"><h3>${t("Auto discovery")}</h3></div><p class="mute sm">${t("Finds live hosts by ping and by open services (PCs often drop ping), guesses the device type, and records unknown addresses in IPAM.")}</p>
    <div class="grid g3"><label class="f"><span>${t("Network or range")}</span><input id="tg" placeholder="10.20.0.0/24  or  10.20.0.10-10.20.0.80" value="${qTarget ?? st.target ?? ""}"></label>
    <label class="f"><span>${t("or a VLAN from IPAM")}</span><select id="vl" style="width:100%"><option value="">-</option>${vids.map(x => html`<option value="${x}" ${String(x) === String(st.vlan) ? "selected" : ""}>VLAN ${x} (${vl.find(y => y.vlan_id === x).name})</option>`)}</select></label>
    <label class="f"><span>${t("or")}</span><select id="al" style="width:100%"><option value="">-</option><option value="1" ${st.all === "1" ? "selected" : ""}>${t("Every IPAM subnet")} (${nets.length})</option></select></label></div>
    ${cr.length ? html`<label class="f"><span>${t("SNMP credentials to try (network devices)")}</span><select id="cr" multiple style="width:100%;height:70px">${cr.map(c => html`<option value="${c.id}" selected>${c.name}</option>`)}</select></label>` : ""}
    <label class="row sm"><input type="checkbox" id="rg" checked style="width:auto;min-height:auto"> ${t("Record unknown live addresses in IPAM")}</label>
    <div class="row" style="margin-top:12px"><button class="btn pri" id="go">${ic("radar")}${t("Start scan")}</button><span class="mute sm">${t("Max 2048 addresses per scan. In Docker, only the container network is visible unless the host network is used.")}</span></div><div id="res" style="margin-top:14px"></div></div>`.s;
  let tm;
  NODE.cleanup = () => clearInterval(tm);
  const renderRes = j => {
    if (!v.isConnected) return;
    if (!j) { $("#res", v).innerHTML = ""; return }
    $("#res", v).innerHTML = html`<div class="row sm"><div class="meter" style="flex:1"><i style="width:${j.total ? Math.round(j.done / j.total * 100) : 0}%"></i></div>${j.done}/${j.total} · ${j.found.length} ${t("alive")}${j.state === "done" ? " · " + t("added to IPAM") + ": " + j.registered : ""}${j.state !== "running" ? html`<button class="btn sm" id="dclr">${t("Clear")}</button>` : ""}</div>${j.error ? html`<div class="empty">${j.error}</div>` : ""}
      ${j.found.length ? html`<div class="tw" style="margin-top:10px"><table><thead><tr><th>IP</th><th>${t("Type")}</th><th>${t("Host")}</th><th class="hide-sm">${t("Services")}</th><th class="hide-sm">MAC</th><th></th></tr></thead><tbody>${j.found.map(f => {
        const known = f.known || st.added.has(f.ip);
        return html`<tr><td class="mono">${f.ip}</td><td>${catChip(f.category)} ${t("role_" + f.role)}</td><td>${f.sys_name || f.hostname || "-"}<div class="mute sm">${f.vendor || ""}</div></td><td class="hide-sm sm">${f.services.join(", ")}${f.snmp ? " snmp" : ""}</td><td class="mono hide-sm">${f.mac || ""}</td>
          <td>${known ? html`<span class="mute">${t("already added")}</span>` : html`<button class="btn sm" data-add='${JSON.stringify({ ip: f.ip, sys_name: f.sys_name, hostname: f.hostname, category: f.category, role: f.role, vendor: f.vendor, mac: f.mac, check_port: f.check_port, os_profile: f.os_profile, cred_id: f.cred_id, model: f.model })}'>${t("Add device")}</button>${S.user.role === "admin" ? html` <button class="btn sm" data-asg='${JSON.stringify({ ip: f.ip, mac: f.mac })}'>${t("Assign to device")}</button>` : ""}`}</td></tr>`;
      })}</tbody></table></div>` : ""}`.s;
    $("#dclr", v)?.addEventListener("click", () => { clearInterval(tm); st.job = null; st.data = null; st.added = new Set(); renderRes(null) });
    $$("[data-add]", v).forEach(x => x.onclick = () => {
      const item = JSON.parse(x.dataset.add);
      NODE.addDeviceFrom({ ...item, site: st.lastSite || S.site || "" }, saved => {
        st.added.add(item.ip);
        if (saved?.site) st.lastSite = saved.site;
        renderRes(st.data);
      });
    });
    $$("[data-asg]", v).forEach(x => x.onclick = () => {
      const item = JSON.parse(x.dataset.asg);
      NODE.assignIp(item, () => {
        st.added.add(item.ip);
        renderRes(st.data);
      });
    });
  };
  const poll = job => {
    const draw = async () => {
      try {
        const j = await api("/jobs/" + job);
        st.data = j;
        renderRes(j);
        if (j.state !== "running") clearInterval(tm);
      } catch {
        clearInterval(tm);
        if (st.data) renderRes(st.data);
      }
    };
    clearInterval(tm); tm = setInterval(() => draw().catch(() => { }), 1500); draw();
  };
  if (st.data) renderRes(st.data);
  if (st.job && (!st.data || st.data.state === "running")) poll(st.job);
  $("#go", v).onclick = async () => {
    st.target = $("#tg", v).value; st.vlan = $("#vl", v).value; st.all = $("#al", v).value;
    const b = { targets: st.target.split(/[,\s]+/).filter(Boolean), creds: $("#cr", v) ? [...$("#cr", v).selectedOptions].map(o => +o.value) : [], record: $("#rg", v).checked, all_subnets: !!st.all };
    if (st.vlan) b.vlan_id = +st.vlan;
    try {
      const { job, addresses } = await post("/discovery/scan", b); toast(t("Scanning") + " " + addresses + " " + t("addresses"));
      st.job = job; st.data = null; st.added = new Set();
      poll(job);
    } catch (e) { fail(e) }
  };
};

/* ================= Remote Desktop (RDP / VNC through guacd) ================= */
const desk = { list: [], cur: null, seq: 0, lib: null, form: false };
const deskHold = () => { let h = $("#deskHold"); if (!h) { h = document.createElement("div"); h.id = "deskHold"; h.hidden = true; document.body.append(h) } return h };
NODE.onLogout.push(() => {
  desk.list.forEach(s => { try { s.client?.disconnect() } catch { } try { s.ro?.disconnect() } catch { } try { s.wrap?.remove() } catch { } });
  desk.list = []; desk.cur = null; desk.form = false;
  $("#deskHold")?.remove();
});
window.addEventListener("beforeunload", e => { if (desk.list.some(s => s.state === "connected")) { e.preventDefault(); e.returnValue = "" } });
const dkState = s => ({ connecting: ["warn", t("Connecting…")], connected: ["up", t("Connected")], closed: ["unknown", t("Disconnected")], error: ["down", t("Error")] }[s.state]);

NODE.pages.desktop = async (v, r) => {
  if (!canOp()) { v.innerHTML = html`<div class="empty">${t("Requires the operator role")}</div>`.s; return }
  desk.list.forEach(s => { if (s.wrap.parentNode !== deskHold()) deskHold().append(s.wrap) }); // sessions survive page changes
  const devs = (await api("/devices")).filter(d => d.category !== "network" || d.role === "server" || true);
  const pre = devs.find(d => d.id == r.q.get("device"));
  const showForm = !desk.list.length || desk.form || pre;
  const cur = desk.list.find(s => s.id === desk.cur);
  v.innerHTML = html`<div class="card"><div class="hd"><h3>${t("Remote desktop")}</h3><span class="mute sm right">RDP · VNC</span></div>
    <p class="mute sm">${t("NODE connects to the machine through guacd. Username and password are asked for every connection and never stored. Sessions stay connected while you open other pages.")}</p>
    <div class="tabs" id="dtabs" ${desk.list.length ? "" : "hidden"}></div>
    <div id="dform" ${showForm ? "" : "hidden"}><div id="bmk" class="row bmbar"></div><form class="grid g3" id="df2">
      <label class="f"><span>${t("Device")}</span><input name="devtext" id="ddev" list="ddl" autocomplete="off" placeholder="${t("Type a name, IP or site")}" value="${pre ? devLabel(pre) : ""}" style="width:100%">${devList("ddl", devs)}</label>${fld("host", t("or IP address"), "", "text", 'placeholder="10.11.30.21"')}
      <label class="f"><span>${t("Protocol")}</span><select name="proto" id="dpr" style="width:100%"><option value="rdp">RDP (Windows)</option><option value="vnc">VNC</option></select></label>
      ${fld("port", t("Port"), "", "number", 'placeholder="3389"')}${fld("username", t("Username"), "", "text", 'autocomplete="off" placeholder="DOMAIN\\user"')}${fld("password", t("Password"), "", "password", 'autocomplete="new-password"')}
      <label class="f"><span>${t("Quality")}</span><select name="quality" style="width:100%"><option value="fast">${t("Fast (slow links)")}</option><option value="balanced" selected>${t("Balanced")}</option><option value="best">${t("Best (LAN)")}</option></select></label>
      <label class="f"><span>${t("Keyboard layout")}</span><select name="layout" style="width:100%"><option value="en-us-qwerty">English (US)</option><option value="en-gb-qwerty">English (UK)</option><option value="de-de-qwertz">Deutsch</option><option value="fr-fr-azerty">Français</option><option value="failsafe">Failsafe</option></select></label>
      <label class="row sm" style="align-self:end"><input type="checkbox" name="ignore_cert" style="width:auto;min-height:auto"> ${t("Accept the server certificate")}</label>
      <div class="row" style="grid-column:1/-1"><button class="btn pri" id="dgo">${t("Connect")}</button>${desk.list.length ? html`<button type="button" class="btn" id="dback">${t("Back to sessions")}</button>` : ""}<span class="err" id="derr" style="color:var(--red)"></span></div></form></div>
    <div id="dsess" ${cur && !showForm ? "" : "hidden"}><div class="row" id="dbar" style="margin:8px 0"></div><div id="dstage"></div></div></div>`.s;
  const tabs = () => { const el = $("#dtabs", v); if (!el) return; el.hidden = !desk.list.length; if (!desk.list.length) { el.innerHTML = ""; return } el.innerHTML = desk.list.map(s => html`<button data-id="${s.id}" class="${s.id === desk.cur && !desk.form ? "on" : ""}">${s.title} <span class="chip c-${dkState(s)[0]}" style="padding:0 6px">${dkState(s)[1]}</span> <span data-x="${s.id}" title="${t("Disconnect")}">×</span></button>`).join("") + `<button id="dnew">+ ${esc(t("New connection"))}</button>`;
    $$("[data-id]", el).forEach(b => b.onclick = e => { if (e.target.dataset.x) return close(+e.target.dataset.x); desk.cur = +b.dataset.id; desk.form = false; NODE.route() }); $("#dnew", el).onclick = () => { desk.form = true; NODE.route() } };
  const bar = s => { const b = $("#dbar", v); if (!b || s.id !== desk.cur) return; const [c, l] = dkState(s), up = s.state === "connected";
    b.innerHTML = html`<span class="chip c-${c}">${l}</span>${s.error ? html`<span style="color:var(--red)" class="sm">${s.error}</span>` : ""}<span class="right row"><button class="btn sm" id="cad" ${up ? "" : "disabled"}>Ctrl+Alt+Del</button><button class="btn sm" id="pst" ${up ? "" : "disabled"}>${t("Paste text")}</button><button class="btn sm" id="cpy" ${up ? "" : "disabled"}>${t("Copy from remote")}</button><button class="btn sm" id="fs">${t("Full screen")}</button>${up ? "" : html`<button class="btn sm pri" id="rec">${t("Reconnect")}</button>`}<button class="btn sm dng" id="dis">${t("Disconnect")}</button></span>`.s;
    const k = (list, d) => list.forEach(x => s.client.sendKeyEvent(d ? 1 : 0, x));
    $("#cad", b).onclick = () => { const x = [0xffe3, 0xffe9, 0xffff]; k(x, true); k([...x].reverse(), false); s.wrap.focus() };
    $("#pst", b).onclick = async () => { try { const st = s.client.createClipboardStream("text/plain"), w = new s.lib.StringWriter(st); w.sendText(await navigator.clipboard.readText()); w.sendEnd(); toast(t("Text pasted to the remote machine")) } catch { toast(t("Browser clipboard permission denied"), true) } };
    $("#cpy", b).onclick = async () => { try { await navigator.clipboard.writeText(s.clip || ""); toast(s.clip ? t("Copied from the remote machine") : t("The remote clipboard is empty")) } catch { toast(t("Browser clipboard permission denied"), true) } };
    $("#fs", b).onclick = () => s.wrap.requestFullscreen?.(); $("#dis", b).onclick = () => close(s.id); $("#rec", b)?.addEventListener("click", () => { desk.form = true; NODE.route() }) };
  const redraw = s => { if (s.id === desk.cur && $("#dbar", v)) bar(s); tabs() };
  const close = id => { const i = desk.list.findIndex(x => x.id === id); if (i < 0) return; const s = desk.list[i]; try { s.client?.disconnect() } catch { } s.ro?.disconnect(); s.wrap.remove(); desk.list.splice(i, 1); desk.cur = desk.list.at(-1)?.id ?? null; desk.form = !desk.list.length; NODE.route() };
  const show = s => { $("#dstage", v).innerHTML = ""; $("#dstage", v).append(s.wrap); bar(s); setTimeout(() => { s.fit?.(); s.wrap.focus() }, 50) };
  async function connect(body, prev) {
    const err = m => { const e = $("#derr", v); if (e) e.textContent = m || "" };
    err("");
    if (!body.device_id && !body.host) return err(t("Pick a device or enter an IP address"));
    if (!desk.lib) { try { desk.lib = (await import("/static/vendor/guacamole-common.js")).default } catch { return err(t("The Guacamole client library could not be loaded.")) } }
    const G = desk.lib, s = prev || { id: ++desk.seq, body: { ...body, password: "" }, lib: G, state: "connecting", error: "", clip: "", title: (devs.find(d => d.id == body.device_id)?.name || body.host) + " (" + body.proto.toUpperCase() + ")" };
    if (!prev) { s.wrap = document.createElement("div"); s.wrap.className = "gwrap"; s.wrap.tabIndex = 0; desk.list.push(s); desk.cur = s.id; desk.form = false; deskHold().append(s.wrap) } else { s.state = "connecting"; s.error = ""; s.wrap.innerHTML = "" }
    const stage = $("#dstage", v), cssW = Math.max(640, Math.floor(stage?.clientWidth || window.innerWidth - 80)), cssH = Math.max(480, Math.floor(window.innerHeight - (stage?.getBoundingClientRect().top || 260) - 16));
    const dpr = body.proto === "rdp" ? Math.min(Math.max(window.devicePixelRatio || 1, 1), 2) : 1; s.dpr = dpr; s.wrap.style.height = cssH + "px";
    let sid;
    try { ({ sid } = await post("/desktop/session", { ...body, width: Math.min(Math.floor(cssW * dpr), 3840), height: Math.min(Math.floor(cssH * dpr), 2160), dpi: Math.round(96 * dpr) })) }
    catch (e) { if (!prev) { desk.list.pop(); s.wrap.remove(); desk.cur = desk.list.at(-1)?.id ?? null } else { s.state = "error"; s.error = e.message } return prev ? redraw(s) : err(e.message) }
    const tunnel = new G.WebSocketTunnel(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/desktop`), client = new G.Client(tunnel), display = client.getDisplay(), el = display.getElement();
    s.client = client; s.wrap.innerHTML = ""; s.wrap.append(el);
    s.fit = () => { const w = display.getWidth(), h = display.getHeight(); if (!w || !h || !s.wrap.clientWidth) return; const k = Math.min(s.wrap.clientWidth / w, s.wrap.clientHeight / h); display.scale(k); el.style.marginLeft = Math.max(0, (s.wrap.clientWidth - w * k) / 2) + "px" };
    display.onresize = s.fit;
    client.onclipboard = (stream, mime) => { if (mime !== "text/plain") return; const rd = new G.StringReader(stream); let d = ""; rd.ontext = x => { d += x }; rd.onend = () => { s.clip = d } };
    client.onstatechange = st => { if (st === 3) { s.state = "connected"; s.error = "" } else if (st === 5 && s.state !== "error") s.state = "closed"; redraw(s) };
    client.onerror = e => { s.state = "error"; s.error = e.message || t("The connection failed"); redraw(s) };
    tunnel.onerror = e => { if (e?.message && !s.error) { s.error = e.message; redraw(s) } };
    const mouse = new G.Mouse(el); mouse.onmousedown = mouse.onmouseup = mouse.onmousemove = m => client.sendMouseState(m, true);
    const kb = new G.Keyboard(s.wrap); kb.onkeydown = k => client.sendKeyEvent(1, k); kb.onkeyup = k => client.sendKeyEvent(0, k); s.wrap.onmousedown = () => s.wrap.focus();
    s.ro?.disconnect(); let rt; s.ro = new ResizeObserver(() => { s.fit(); clearTimeout(rt); rt = setTimeout(() => { if (s.state === "connected" && s.body.proto === "rdp" && s.wrap.clientWidth > 300) try { client.sendSize(Math.min(Math.floor(s.wrap.clientWidth * s.dpr), 3840), Math.min(Math.floor(s.wrap.clientHeight * s.dpr), 2160)) } catch { } }, 500) }); s.ro.observe(s.wrap);
    client.connect("sid=" + encodeURIComponent(sid)); history.replaceState(null, "", "#/desktop"); NODE.route();
  }
  $("#ddev", v).onchange = e => { const d = devFind(e.target.value, devs)?.dev; if (d) { $("#dpr", v).value = d.role === "camera" || d.category === "iot" ? "vnc" : "rdp"; $("[name=port]", v).placeholder = $("#dpr", v).value === "rdp" ? String(d.rdp_port || 3389) : "5900" } };
  $("#dpr", v).onchange = e => { $("[name=port]", v).placeholder = e.target.value === "rdp" ? "3389" : "5900" };
  $("#df2", v).onsubmit = e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)); const fd = f.devtext ? devFind(f.devtext, devs) : null; if (fd?.many) return toast(fd.many + " " + t("devices match, type a little more"), true);
    connect({ device_id: fd?.dev?.id || null, host: f.host || (f.devtext && !fd ? f.devtext.trim() : ""), proto: f.proto, port: f.port ? +f.port : null, username: f.username, password: f.password, quality: f.quality, layout: f.layout, ignore_cert: !!f.ignore_cert }) };
  $("#dback", v)?.addEventListener("click", () => { desk.form = false; NODE.route() });
  NODE.bookmarks($("#bmk", v), "rdp", devs, () => devFind($("#ddev", v).value, devs)?.dev, id => { const d = devs.find(x => x.id === id); if (!d) return; $("#ddev", v).value = devLabel(d); $("#ddev", v).onchange({ target: $("#ddev", v) }); $("#df2", v).requestSubmit() });
  tabs(); if (cur && !showForm) show(cur);
};

/* ================= Team & Shift ================= */
NODE.pages.duty = async v => {
  const d = await api("/duty"), admin = S.user.role === "admin", sc = Object.fromEntries(d.shifts.map(s => [s.code, s]));
  const cell = (c, today) => c === d.rotation.off_code ? html`<td class="mute" style="text-align:center">${c}</td>` : html`<td style="text-align:center"><span class="chip c-${today && c === d.shift.code ? "up" : "unknown"}" title="${sc[c]?.name}">${c}</span></td>`;
  v.innerHTML = html`<div class="bar"><a class="btn" href="#/checks">${ic("prev")}${t("Daily Checks")}</a></div>
    ${admin ? html`<form id="dc" class="card" style="margin-top:14px"><div class="hd"><h3>${t("Shift setup")}</h3></div><p class="mute sm">${t("Same model as ITOC Dashboard: shifts by start hour, teams with a rotation offset, one repeating pattern.")}</p>
      <label class="f"><span>${t("Shifts, one per line: no,code,name,start hour")}</span><textarea name="shifts" class="mono" style="min-height:70px">${d.shifts.map(s => [s.no, s.code, s.name, s.start_hour].join(",")).join("\n")}</textarea></label>
      <label class="f"><span>${t("Teams, one per line: code,label,rotation offset")}</span><textarea name="teams" class="mono" style="min-height:90px">${d.teams.map(x => [x.code, x.label, x.rotation_offset].join(",")).join("\n")}</textarea></label>
      <div class="grid g3">${fld("pattern", t("Pattern"), d.rotation.pattern)}${fld("anchor", t("Anchor date"), d.rotation.anchor, "date")}${fld("team_step", t("Days shifted per offset"), d.rotation.team_step, "number")}${fld("off_code", t("Off code"), d.rotation.off_code)}${fld("tz_offset", t("Time zone (hours from UTC)"), d.rotation.tz_offset, "number", 'step="0.5"')}</div><button class="btn pri">${t("Save")}</button></form>` : ""}`.s;
  $("#dc", v)?.addEventListener("submit", async e => {
    e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)), lines = x => x.split("\n").map(l => l.trim()).filter(Boolean).map(l => l.split(",").map(p => p.trim()));
    try { await api("/duty/config", { method: "PUT", body: { shifts: lines(f.shifts).map(([no, code, name, start_hour]) => ({ no, code, name, start_hour })), teams: lines(f.teams).map(([code, label, rotation_offset]) => ({ code, label, rotation_offset })), rotation: { pattern: f.pattern, anchor: f.anchor, team_step: f.team_step, off_code: f.off_code, tz_offset: f.tz_offset } } }); toast(t("Saved")); NODE.route() } catch (er) { fail(er) }
  });
};

/* ================= Personnel (adopted from ITOC Dashboard: groups are shift, office or branch) ================= */
NODE.pages.people = async v => {
  const [{ people, groups }, d] = await Promise.all([api("/people"), api("/duty")]), op = canOp(), admin = S.user.role === "admin";
  const rot = d.rotation, off = rot.off_code, sh = Object.fromEntries(d.shifts.map(x => [x.code, x])), shIdx = Object.fromEntries(d.shifts.map((x, i) => [x.code, i]));
  const U = (y, m, dd) => Date.UTC(y, m, dd), A = rot.anchor.split("-").map(Number), anchor = U(A[0], A[1] - 1, A[2]);
  const codeOn = (tm, ms) => { const p = rot.pattern; return p ? p[(((Math.round((ms - anchor) / 864e5) + tm.rotation_offset * rot.team_step) % p.length) + p.length) % p.length] : off };
  const T = d.date.split("-").map(Number), today = U(T[0], T[1] - 1, T[2]), loc = S.lang === "id" ? "id-ID" : "en-GB";
  const fmt = (ms, o) => new Date(ms).toLocaleDateString(loc, { timeZone: "UTC", ...o });
  const hh = n => String(n).padStart(2, "0") + ".00", range = (x, i) => hh(x.start_hour) + "–" + hh(d.shifts[(i + 1) % d.shifts.length].start_hour);
  const lead = p => !p.team_code && /lead|supervisor|manager|head/i.test(p.job), role = p => (p.job || "").replace(/^ITOC\s+/i, "");
  const ini = n => (n || "?").split(/\s+/).filter(Boolean).slice(0, 2).map(w => w[0]).join("").toUpperCase();
  const edit = p => op ? html`<button class="btn sm ghost" data-pe="${p.id}" title="${t("Edit")}" aria-label="${t("Edit")}">${ic("edit")}</button>` : "";
  const row = p => html`<li class="pr"><span class="pn">${p.name}</span><span class="pj">${role(p)}${p.phone ? " · " + p.phone : ""}</span>${p.is_shared ? html`<span class="tag">${t("Shared account")}</span>` : ""}${p.active ? "" : html`<span class="tag">${t("inactive")}</span>`}${edit(p)}</li>`;
  const leads = m => m.length ? html`<section class="card"><div class="hd"><h3>${t("Lead & Supervisor")}</h3></div><div class="leads">${m.map(p => html`<div class="lead"><span class="av">${ini(p.name)}</span><div><b>${p.name}</b><span class="mute sm">${role(p)}</span></div>${edit(p)}</div>`)}</div></section>` : "";
  const nextWork = tm => { for (let i = 1; i <= Math.max(rot.pattern.length, 1); i++) { const c = codeOn(tm, today + i * 864e5); if (c !== off) return { ms: today + i * 864e5, c } } return null };
  const teamCard = (tm, m) => { const c = codeOn(tm, today), isOn = d.team && d.team.code === tm.code && c === d.shift.code, w = c === off ? nextWork(tm) : null;
    return html`<section class="card tcard ${isOn ? "on" : ""}"><div class="hd"><h3>${tm.label}</h3><span class="pill2 ${c === off ? "off" : "s" + (shIdx[c] ?? 0)}">${c === off ? t("Off") + (w ? " · " + t("back") + " " + fmt(w.ms, { weekday: "short", day: "numeric", month: "short" }) + " · " + NODE.shiftName(sh[w.c]?.name) : "") : NODE.shiftName(sh[c]?.name)}</span></div>
      ${m.length ? html`<ul class="plist">${m.map(row)}</ul>` : html`<p class="mute sm">${t("No members")}</p>`}</section>` };
  const onDuty = () => { const i = d.shifts.findIndex(x => x.code === d.shift.code), nx = d.shifts[(i + 1) % d.shifts.length], nms = today + (i + 1 >= d.shifts.length ? 864e5 : 0), nt = d.teams.find(x => codeOn(x, nms) === nx.code);
    return html`<section class="card"><div class="hd"><h3>${t("On duty now")}</h3><span class="mute sm right">${fmt(today, { weekday: "short", day: "numeric", month: "short", year: "numeric" })}</span></div>
      <div class="od"><span class="av lg">${d.shift.code}</span><div><b class="big">${t("Shift")} ${NODE.shiftName(d.shift.name)} · ${d.team ? d.team.label : "-"}</b><div class="mute sm">${hh(d.shift.start_hour)}–${hh(d.shifts[(i + 1) % d.shifts.length].start_hour)} · ${t("Next")}: ${NODE.shiftName(nx.name)}${nt ? " · " + nt.label : ""}</div></div></div>
      ${d.team ? html`<ul class="plist">${people.filter(p => p.team_code === d.team.code && p.active).map(row)}</ul>` : ""}</section>` };
  let mon = new Date(Date.UTC(T[0], T[1] - 1, 1));
  const grid = () => { const y = mon.getUTCFullYear(), mo = mon.getUTCMonth(), n = new Date(Date.UTC(y, mo + 1, 0)).getUTCDate(), days = Array.from({ length: n }, (_, k) => U(y, mo, k + 1));
    return html`<section class="card"><div class="hd"><h3>${t("Shift schedule")}</h3><span class="mnav right"><button class="btn sm" data-mm="-1" aria-label="${t("Previous month")}">‹</button><b>${fmt(U(y, mo, 1), { month: "short", year: "numeric" })}</b><button class="btn sm" data-mm="1" aria-label="${t("Next month")}">›</button></span></div>
      <div class="tw sg"><table><thead><tr><th></th>${days.map(ms => html`<th class="${ms === today ? "td" : ""}">${new Date(ms).getUTCDate()}<small>${fmt(ms, { weekday: "short" })}</small></th>`)}</tr></thead>
      <tbody>${d.teams.map(tm => html`<tr><th class="tn">${tm.label}</th>${days.map(ms => { const c = codeOn(tm, ms); return html`<td><span class="sc ${c === off ? "off" : "s" + (shIdx[c] ?? 0)} ${ms === today && d.team && d.team.code === tm.code ? "now" : ""}" title="${NODE.shiftName(sh[c]?.name) || t("off")}">${c}</span></td>` })}</tr>`)}</tbody></table></div>
      <div class="lgd">${d.shifts.map((x, i) => html`<span><i class="sc s${i}"></i>${x.name} ${range(x, i)}</span>`)}<span><i class="sc off"></i>${t("Off")}</span></div></section>` };
  let cur = NODE.peG, clock;
  const draw = () => {
    const gs = groups.map(g => ({ ...g, m: people.filter(p => p.unit === g.unit) }));
    if (!gs.some(g => g.key === cur)) cur = (gs.find(g => g.m.length) || gs[0] || {}).key; NODE.peG = cur;
    const g = gs.find(x => x.key === cur), m = g ? g.m : [];
    let main = "";
    if (g && g.kind === "shift") main = html`${leads(m.filter(lead))}${grid()}<div class="grid g4 teams">${d.teams.map(tm => teamCard(tm, m.filter(p => p.team_code === tm.code && !lead(p))))}</div>${m.some(p => !p.team_code && !lead(p)) ? html`<section class="card" style="margin-top:14px"><div class="hd"><h3>${t("No team")}</h3></div><ul class="plist">${m.filter(p => !p.team_code && !lead(p)).map(row)}</ul></section>` : ""}`;
    else if (g) { const ls = [], rest = m, br = [...new Set(rest.map(p => p.branch || ""))].sort();
      main = html`${leads(ls)}${g.kind === "office" ? html`<p class="mute sm">${g.day_text} ${g.start_time}${g.end_time ? " – " + g.end_time : ""}</p>` : ""}<div class="grid g3">${rest.length ? (g.kind === "branch" ? br : [""]).map(b => html`<section class="card"><div class="hd"><h3>${b || g.label}</h3><span class="mute sm right">${rest.filter(p => g.kind !== "branch" || (p.branch || "") === b).length}</span></div><ul class="plist">${rest.filter(p => g.kind !== "branch" || (p.branch || "") === b).map(row)}</ul></section>`) : html`<section class="card"><p class="mute sm">${t("No members")}</p></section>`}</div>` }
    v.innerHTML = html`<div class="pbar"><div class="pills" role="tablist">${gs.map(x => html`<button class="pill ${x.key === cur ? "on" : ""}" role="tab" aria-selected="${x.key === cur}" data-g="${x.key}">${x.label}<small>${x.m.length}</small></button>`)}</div>
      <div class="pact">${op ? html`<button class="btn pri" data-pe="">${ic("plus")}${t("Add person")}</button>` : ""}${admin ? html`<button class="btn" id="pg">${t("Edit groups")}</button><a class="btn" href="#/duty">${t("Edit roster")}</a>` : ""}</div><span class="duty-pill"><i class="pulse"></i><b>${t("On duty")}: ${d.team ? d.team.label : "-"} · ${d.shift.name}</b><span class="mono" id="pclk"></span></span></div>
      ${main}`.s;
    $$("[data-g]", v).forEach(b => b.onclick = () => { cur = b.dataset.g; draw() });
    $$("[data-mm]", v).forEach(b => b.onclick = () => { mon = new Date(Date.UTC(mon.getUTCFullYear(), mon.getUTCMonth() + +b.dataset.mm, 1)); draw() });
    $$("[data-pe]", v).forEach(b => b.onclick = () => form(people.find(p => p.id == b.dataset.pe)));
    $("#pg", v)?.addEventListener("click", editGroups); tick();
  };
  const tick = () => { const e = $("#pclk"); if (e) e.textContent = new Date(Date.now() + rot.tz_offset * 36e5).toISOString().slice(11, 19) + " WIB" };
  const form = p => { p = p || {}; const m = modal(html`<h3>${p.id ? t("Edit person") : t("Add person")}</h3><form id="pf" class="grid g2" style="margin-top:12px">${fld("name", t("Name"), p.name, "text", "required")}
    <label class="f"><span>${t("Unit")}</span><select name="unit" style="width:100%">${[...new Set(groups.map(g => g.unit))].map(u => html`<option ${u === p.unit ? "selected" : ""}>${u}</option>`)}</select></label>${fld("job", t("Job"), p.job)}
    <label class="f"><span>${t("Team")}</span><select name="team_code" style="width:100%"><option value="">-</option>${d.teams.map(x => html`<option value="${x.code}" ${x.code === p.team_code ? "selected" : ""}>${x.label}</option>`)}</select></label>${fld("branch", t("Branch / site"), p.branch)}<label class="f"><span>${t("Site (for the on-duty widget)")}</span><select name="site" style="width:100%"><option value="">-</option>${(S.sites || []).map(x => html`<option ${x === p.site ? "selected" : ""}>${x}</option>`)}</select></label>${fld("phone", t("Phone"), p.phone)}${fld("username", t("Login user (optional)"), p.username)}${fld("sys_name", t("Ticketing name (if different)"), p.sys_name)}
    <label class="row sm"><input type="checkbox" name="is_coordinator" ${p.is_coordinator ? "checked" : ""} style="width:auto;min-height:auto"> ${t("Coordinator")}</label><label class="row sm"><input type="checkbox" name="is_shared" ${p.is_shared ? "checked" : ""} style="width:auto;min-height:auto"> ${t("Shared account")}</label>
    <label class="row sm"><input type="checkbox" name="exclude_rank" ${p.exclude_rank ? "checked" : ""} style="width:auto;min-height:auto"> ${t("Leave out of rankings")}</label><label class="row sm"><input type="checkbox" name="active" ${p.active !== false ? "checked" : ""} style="width:auto;min-height:auto"> ${t("Active")}</label>
    <div class="row" style="grid-column:1/-1;justify-content:flex-end">${p.id ? html`<button type="button" class="btn dng" id="pdel" style="margin-right:auto">${t("Delete")}</button>` : ""}<button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
    $("#pf", m).onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target), b = Object.fromEntries(f); ["is_coordinator", "is_shared", "exclude_rank", "active"].forEach(k => b[k] = f.has(k)); b.note = p.note || "";
      try { p.id ? await api("/people/" + p.id, { method: "PUT", body: b }) : await post("/people", b); m.remove(); toast(t("Saved")); NODE.route() } catch (er) { fail(er) } };
    $("#pdel", m)?.addEventListener("click", () => confirmBox(t("Delete this person?"), async () => { await api("/people/" + p.id, { method: "DELETE" }).catch(fail); m.remove(); NODE.route() })) };
  const editGroups = () => { const m = modal(html`<h3>${t("Edit groups")}</h3><p class="mute sm">${t("One group per line: key, label, unit, kind (shift, office, branch), days (1-5, 0 = Sunday), day text, start, end")}</p><form id="gf"><textarea name="g" class="mono" style="min-height:140px;width:100%">${groups.map(g => [g.key, g.label, g.unit, g.kind, (g.days || []).join("-").replace(/(\d)-(\d)(-\d)*-(\d)$/, "$1-$4"), g.day_text, g.start_time, g.end_time].join(", ")).join("\n")}</textarea>
    <div class="row" style="justify-content:flex-end;margin-top:10px"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
    $("#gf", m).onsubmit = async e => { e.preventDefault(); const gs = new FormData(e.target).get("g").split("\n").map(l => l.trim()).filter(Boolean).map(l => { const [key, label, unit, kind, days = "", day_text = "", start_time = "", end_time = ""] = l.split(",").map(x => x.trim()), r = days.split("-").map(Number).filter(n => !isNaN(n) && days); return { key, label, unit, kind, days: r.length === 2 ? Array.from({ length: r[1] - r[0] + 1 }, (_, i) => r[0] + i) : r, day_text, start_time, end_time } });
      try { await api("/person-groups", { method: "PUT", body: { groups: gs } }); m.remove(); toast(t("Saved")); NODE.route() } catch (er) { fail(er) } } };
  draw(); NODE.timer = setInterval(tick, 1000);
};

/* ================= Indonesian ================= */
Object.assign(NODE.ID, {
  "Lead & Supervisor": "Lead & Supervisor", "Shift schedule": "Jadwal shift", "Previous month": "Bulan sebelumnya", "Next month": "Bulan berikutnya", "Off": "Libur", "back": "kembali", "Next": "Berikutnya", "On duty": "Bertugas",
  "Loading": "Memuat", "Other": "Lainnya", "Ticket": "Tiket", "Reports": "Laporan", "Import": "Impor", "Backup": "Cadangan", "Ticketing name (if different)": "Nama di aplikasi tiket (bila beda)", "Leave out of rankings": "Tidak ikut peringkat", "Ticket number in your ticketing tool (empty removes it)": "Nomor tiket di aplikasi tiket (kosong = hapus)",
  "Personnel": "Personel", "Add person": "Tambah personel", "Edit person": "Ubah personel", "Edit groups": "Ubah grup", "Coordinator": "Koordinator", "Shared account": "Akun bersama", "No members": "Belum ada anggota", "No team": "Tanpa tim", "inactive": "nonaktif", "Unit": "Unit", "Job": "Jabatan", "Phone": "Telepon", "Branch / site": "Cabang / lokasi", "Login user (optional)": "Pengguna login (opsional)", "Active": "Aktif", "Delete this person?": "Hapus personel ini?",
  kind_shift: "Rotasi shift", kind_office: "Jam kantor", kind_branch: "Per cabang", "Groups, people and teams are all editable. Unit links a person to a group.": "Grup, personel, dan tim bisa diubah. Unit menghubungkan personel ke grup.",
  "Roles": "Peran", "New role": "Peran baru", "Edit role": "Ubah peran", "Level": "Tingkat", "Menus": "Menu", "Scope": "Cakupan", "All": "Semua", "All sites": "Semua lokasi", "Own site": "Lokasi sendiri", "Own site (set on the user)": "Lokasi sendiri (diisi pada pengguna)", "Menus this role can open": "Menu yang boleh dibuka peran ini", "Key": "Kunci", "Description": "Deskripsi", "Delete this role?": "Hapus peran ini?", "only for roles limited to one site": "hanya untuk peran satu lokasi",
  "On duty": "Bertugas", "Access": "Akses", cat_network: "Jaringan", cat_pc: "PC & Server", cat_cctv: "CCTV", cat_iot: "IoT", cat_other: "Lainnya", "All types": "Semua jenis", "Type": "Jenis", "Device type": "Jenis perangkat", "Devices by type": "Perangkat per jenis",
  role_camera: "Kamera", role_nvr: "NVR / DVR", role_pc: "PC", role_sensor: "Sensor", role_gateway: "Gateway", role_controller: "Kontroler",
  "Alive check port": "Port cek hidup", "for devices that drop ping": "untuk perangkat yang menolak ping", "Remote desktop": "Remote desktop", "RDP file": "Berkas RDP",
  "IPAM": "IPAM", "Team & Shift": "Tim & Shift", "Discovery": "Penemuan", "Desktop": "Desktop", "On duty now": "Bertugas sekarang", "Roster": "Jadwal", "Shift": "Shift", "No team scheduled right now": "Tidak ada tim terjadwal saat ini",
  "Subnets": "Subnet", "IP addresses": "Alamat IP", "VLANs": "VLAN", "Problems": "Masalah", "Network": "Jaringan", "Used": "Terpakai", "Address map": "Peta alamat", "Scan": "Pindai", "Add subnet": "Tambah subnet", "Edit subnet": "Ubah subnet",
  "Devices count as used addresses automatically.": "Perangkat otomatis dihitung sebagai alamat terpakai.", "No subnets yet": "Belum ada subnet", "Gateway": "Gateway", "Purpose": "Peruntukan", "Host": "Host", "Note": "Catatan",
  "Search IP, host, MAC, note": "Cari IP, host, MAC, catatan", "Add or reserve IP": "Tambah atau pesan IP", "Edit IP record": "Ubah catatan IP", "No IP records": "Belum ada catatan IP", "Add or rename VLAN": "Tambah atau ubah nama VLAN",
  ip_device: "Perangkat", ip_used: "Terpakai", ip_reserved: "Dipesan", ip_discovered: "Ditemukan", ip_free: "Kosong", free: "kosong", "first free": "kosong pertama",
  prob_duplicate: "IP ganda", prob_unregistered: "Belum terdaftar", prob_no_subnet: "Di luar subnet", prob_vlan_mismatch: "VLAN tidak cocok", "No IP problems": "Tidak ada masalah IP", "Add as device": "Tambah sebagai perangkat",
  "Auto discovery": "Penemuan otomatis", "Network or range": "Jaringan atau rentang", "or a VLAN from IPAM": "atau VLAN dari IPAM", "Every IPAM subnet": "Semua subnet IPAM", "Start scan": "Mulai pindai", "alive": "hidup", "addresses": "alamat", "Scanning": "Memindai",
  "Record unknown live addresses in IPAM": "Catat alamat hidup yang belum dikenal ke IPAM", "Services": "Layanan", "added to IPAM": "ditambahkan ke IPAM", "Find live hosts": "Cari host hidup",
  "Finds live hosts by ping and by open services (PCs often drop ping), guesses the device type, and records unknown addresses in IPAM.": "Mencari host hidup lewat ping dan layanan terbuka (PC sering menolak ping), menebak jenis perangkat, dan mencatat alamat yang belum dikenal ke IPAM.",
  "Connect": "Hubungkan", "Disconnect": "Putuskan", "Reconnect": "Sambung ulang", "Connected": "Terhubung", "Disconnected": "Terputus", "Connecting…": "Menghubungkan…", "Quality": "Kualitas", "Protocol": "Protokol", "Port": "Port", "Username": "Nama pengguna", "Keyboard layout": "Tata letak keyboard",
  "Fast (slow links)": "Cepat (jaringan lambat)", "Balanced": "Seimbang", "Best (LAN)": "Terbaik (LAN)", "Full screen": "Layar penuh", "Paste text": "Tempel teks", "Copy from remote": "Salin dari remote", "New connection": "Koneksi baru", "Back to sessions": "Kembali ke sesi",
  "Accept the server certificate": "Terima sertifikat server", "or IP address": "atau alamat IP", "Pick a device or enter an IP address": "Pilih perangkat atau isi alamat IP",
  "NODE connects to the machine through guacd. Username and password are asked for every connection and never stored. Sessions stay connected while you open other pages.": "NODE terhubung ke mesin lewat guacd. Nama pengguna dan kata sandi diminta tiap koneksi dan tidak disimpan. Sesi tetap tersambung saat Anda membuka halaman lain.",
  "Roster, next 14 days": "Jadwal 14 hari ke depan", "Pattern": "Pola", "starts": "mulai", "today": "hari ini", "off": "libur", "Members": "Anggota", "Edit roster": "Ubah jadwal", "Team": "Tim", "Team code": "Kode tim", "Date": "Tanggal",
  "The night shift after midnight belongs to the previous date.": "Shift malam setelah tengah malam milik tanggal sebelumnya.", "No members. Set a team code on the user in Admin.": "Belum ada anggota. Isi kode tim pada pengguna di Admin.",
  "Anchor date": "Tanggal awal", "Days shifted per offset": "Geser hari per offset", "Off code": "Kode libur", "Time zone (hours from UTC)": "Zona waktu (jam dari UTC)", "Requires the operator role": "Butuh peran operator"
});
