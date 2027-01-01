/* CMDB (assets, dependencies, services) and Security (SIEM events and rules) */
const LIFE = { planned: "unknown", active: "up", maintenance: "degraded", retired: "down" }, CRITS = ["low", "medium", "high", "critical"], SEVN = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"];
const sevChip = n => chip(n <= 2 ? "critical" : n <= 4 ? "warning" : "info", SEVN[n]);
const optList = (arr, cur, lab = x => t(x)) => arr.map(x => html`<option value="${x}" ${x === cur ? "selected" : ""}>${lab(x)}</option>`);
const fmtDay = d => d ? String(d).slice(0, 10) : "-";
const warr = d => d == null ? html`<span class="mute">-</span>` : d < 0 ? chip("down", t("expired") + " " + (-d) + " d") : d <= 90 ? chip("degraded", d + " d") : html`<span class="mute sm">${d} d</span>`;

/* ================= CMDB ================= */
NODE.pages.cmdb = async v => {
  let rows = [], ui; const f = NODE.F.cmdb ||= {}, op = canOp();
  const load = async () => { const [s, r] = await Promise.all([api("/cmdb/summary"), api("/cmdb/cis")]); rows = r; draw(s) };
  const fields = () => [{ k: "q", label: t("Name, IP, owner, location, serial, asset tag"), type: "text" }, { k: "site", label: t("Site"), type: "select", opts: [["", t("All sites")], ...[...new Set(rows.map(r => r.site))].sort().map(x => [x, x])] },
    { k: "cat", label: t("Type"), type: "select", opts: [["", t("All types")], ...Object.keys(NODE.CATS).map(c => [c, t("cat_" + c)])] }, { k: "env", label: t("Environment"), type: "text" },
    { k: "life", label: t("Lifecycle"), type: "seg", opts: [ANY, ...Object.keys(LIFE).map(x => [x, t(x)])] }, { k: "crit", label: t("Criticality"), type: "seg", opts: [ANY, ...CRITS.map(x => [x, t(x)])] },
    { k: "own", label: t("Owner"), type: "seg", opts: [ANY, ["0", t("Without owner")]] }, { k: "war", label: t("Warranty"), type: "seg", opts: [ANY, ["x", t("Expired")], ["90", "≤ 90 d"]] }];
  const draw = s => {
    s = s || draw.s; draw.s = s; const F = fields(), q = (f.q || "").toLowerCase();
    const m = rows.filter(r => (!S.site || r.site === S.site) && (!f.site || r.site === f.site) && (!f.cat || r.category === f.cat) && (!f.life || r.lifecycle === f.life) && (!f.crit || r.criticality === f.crit) && (!f.env || (r.environment || "").toLowerCase().includes(f.env.toLowerCase()))
      && (f.own !== "0" || !r.owner) && (f.war !== "x" || (r.warranty_days != null && r.warranty_days < 0)) && (f.war !== "90" || (r.warranty_days != null && r.warranty_days >= 0 && r.warranty_days <= 90)) && (!q || (r.name + r.ip + r.owner + r.location + r.serial + r.asset_tag).toLowerCase().includes(q)));
    v.innerHTML = html`<div class="grid g4"><div class="card tile"><span class="k">${t("Configuration items")}</span><span class="v">${s.total}</span></div>
      <div class="card tile ${s.no_owner ? "warn" : "ok"}"><span class="k">${t("Without owner")}</span><span class="v">${s.no_owner}</span></div>
      <div class="card tile ${s.warranty_expired ? "bad" : "ok"}"><span class="k">${t("Warranty expired")}</span><span class="v">${s.warranty_expired}</span><span class="s">${s.warranty_90d} ${t("end within 90 days")}</span></div>
      <div class="card tile"><span class="k">${t("Relations")} · ${t("Services")}</span><span class="v">${s.links} · ${s.services}</span></div></div>
      <div class="bar" style="margin:14px 0 10px"><span class="mute sm">${m.length} / ${rows.length}</span><span class="right row">${op ? html`<button class="btn" id="cpl" title="${t("Reads serial number, model, software version and location from the devices over SNMP. Only empty fields are filled, the software version always follows the device. Runs by itself once a day.")}">${t("Pull from SNMP")}</button>` : ""}${S.user.role === "admin" ? html`<a class="btn" href="#/import?kind=cmdb">${t("Import CSV")}</a>` : ""}</span></div>
      ${fpanel(f, F)}${op ? selbar(html`<button class="btn sm" id="cbe">${t("Edit selected")}…</button>`) : ""}
      <div class="tw"><table class="dtab"><thead><tr>${op ? html`<th class="chk"><input type="checkbox" class="allchk" aria-label="${t("Select all")}"></th>` : ""}<th>${t("Device")}</th><th class="c2">${t("Type")}</th><th>${t("Owner")}</th><th class="c3">${t("Location")}</th><th class="c3">${t("Serial")}</th><th class="c3">${t("Software")}</th><th>${t("Lifecycle")}</th><th class="c2">${t("Criticality")}</th><th class="c2">${t("Warranty")}</th><th class="c3">${t("Depends on")}/${t("Dependents")}</th></tr></thead><tbody>
      ${m.map(r => html`<tr class="click" data-ci="${r.id}">${op ? html`<td class="chk"><input type="checkbox" class="rowchk" value="${r.id}" aria-label="${r.name}"></td>` : ""}<td><b>${r.name}</b><div class="mute sm mono">${r.ip}</div></td><td class="c2">${catChip(r.category)}</td><td>${r.owner || html`<span class="mute">-</span>`}</td><td class="c3">${r.location}</td><td class="c3 mono sm">${r.serial || ""}</td><td class="c3 sm">${r.firmware || ""}</td>
        <td>${chip(LIFE[r.lifecycle], t(r.lifecycle))}</td><td class="c2">${t(r.criticality)}</td><td class="c2">${warr(r.warranty_days)}</td><td class="c3 mono">${r.depends_on} / ${r.dependents}</td></tr>`)}</tbody></table></div>
      ${m.length ? "" : html`<div class="empty">${t("No devices match")}</div>`}`.s;
    fbind(v, f, F, draw); ui = selUI(v);
    $("#cpl", v)?.addEventListener("click", async e => {
      const ids = ui.pick(true) || []; e.target.disabled = true;
      try { await post("/cmdb/snmp-pull", { ids }); toast(t("Reading the devices over SNMP…"));
        for (let i = 0; i < 300; i++) { await new Promise(r => setTimeout(r, 3000)); const p = await api("/cmdb/snmp-pull"); e.target.textContent = `${p.done}/${p.total}`; if (p.state === "done") { toast(`${p.changed} ${t("devices read")}, ${p.failed} ${t("without answer")}`); break } }
        load() } catch (er) { fail(er); e.target.disabled = false }
    });
    $$("[data-ci]", v).forEach(r => r.onclick = e => { if (!stopRow(e)) ciModal(+r.dataset.ci) });
    $("#cbe", v)?.addEventListener("click", () => { const ids = ui.pick(); if (!ids.length) return;
      const mm = modal(html`<h3>${t("Edit selected")} (${ids.length})</h3><p class="mute sm">${t("Only the fields you fill in are changed.")}</p><form id="bf" class="grid g2" style="margin-top:10px">${fld("owner", t("Owner"))}${fld("location", t("Location (room, rack)"))}${fld("supplier", t("Supplier"))}${fld("environment", t("Environment"))}${fld("warranty_end", t("Warranty ends"), "", "date")}
        <label class="f"><span>${t("Lifecycle")}</span><select name="lifecycle" style="width:100%"><option value="">-</option>${optList(Object.keys(LIFE), "")}</select></label><label class="f"><span>${t("Criticality")}</span><select name="criticality" style="width:100%"><option value="">-</option>${optList(CRITS, "")}</select></label>
        <div class="row" style="grid-column:1/-1;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
      $("#bf", mm).onsubmit = async e => { e.preventDefault(); try { await post("/cmdb/bulk", { ids, fields: Object.fromEntries(new FormData(e.target)) }); mm.remove(); toast(t("Saved")); load() } catch (er) { fail(er) } } });
  };
  const ciModal = async id => {
    const d = await api("/cmdb/ci/" + id).catch(fail); if (!d) return; const c = d.ci, op = canOp(), all = rows.filter(x => x.id !== id);
    const rel = (l, up) => html`<div class="row sm" style="margin:4px 0"><a href="#/device/${l.device_id}">${l.name}</a>${chip(l.status === "up" ? "up" : l.status === "down" ? "down" : "unknown", t(l.status))}<span class="mute">${t("rel_" + l.rel)}</span>${op && up ? html`<button class="btn sm right" data-ld="${l.id}">${ic("x")}</button>` : ""}</div>`;
    const m = modal(html`<div class="row"><h3>${c.name}</h3><span class="mute mono">${c.ip}</span>${chip(LIFE[c.lifecycle], t(c.lifecycle))}<button class="btn sm right" data-act="closeModal">${t("Close")}</button></div>
      ${d.alerts.length ? html`<div style="margin:8px 0">${d.alerts.map(a => html`<div class="row sm"><span class="mono">${a.code}</span>${chip(a.severity)}<span>${a.title}</span></div>`)}</div>` : ""}
      <form id="cf" class="grid g2" style="margin-top:10px">${fld("owner", t("Owner"), c.owner)}${fld("location", t("Location (room, rack)"), c.location)}${fld("serial", t("Serial number"), c.serial)}${fld("asset_tag", t("Asset tag"), c.asset_tag)}${fld("supplier", t("Supplier"), c.supplier)}
        ${fld("environment", t("Environment"), c.environment)}${fld("purchase_date", t("Purchase date"), fmtDay(c.purchase_date) === "-" ? "" : fmtDay(c.purchase_date), "date")}${fld("warranty_end", t("Warranty ends"), fmtDay(c.warranty_end) === "-" ? "" : fmtDay(c.warranty_end), "date")}
        <label class="f"><span>${t("Lifecycle")}</span><select name="lifecycle" style="width:100%">${optList(Object.keys(LIFE), c.lifecycle)}</select></label><label class="f"><span>${t("Criticality")}</span><select name="criticality" style="width:100%">${optList(CRITS, c.criticality)}</select></label>
        ${op ? html`<div class="row" style="grid-column:1/-1;justify-content:flex-end"><button class="btn pri">${t("Save")}</button></div>` : ""}</form>
      <div class="grid g2" style="margin-top:8px"><div><h4 class="mute sm">${t("Depends on")}</h4>${d.depends_on.length ? d.depends_on.map(l => rel(l, true)) : html`<div class="mute sm">-</div>`}
        ${op ? html`<form id="lf" class="row" style="margin-top:6px"><select name="rel">${optList(["depends_on", "runs_on", "connects_to"], "depends_on", x => t("rel_" + x))}</select><input name="to" list="cml" autocomplete="off" placeholder="${t("Type a name, IP or site")}" required style="max-width:230px">${devList("cml", all)}<button class="btn sm">${t("Add")}</button></form>` : ""}</div>
        <div><h4 class="mute sm">${t("Dependents")}</h4>${d.dependents.length ? d.dependents.map(l => rel(l, false)) : html`<div class="mute sm">-</div>`}</div></div>
      <h4 class="mute sm" style="margin-top:12px">${t("If this device fails")}</h4>
      ${d.impact.length || d.services.length ? html`<div class="row sm" style="flex-wrap:wrap">${d.impact.map(x => html`<span class="chip c-${x.criticality === "critical" || x.criticality === "high" ? "degraded" : "unknown"}">${x.name}</span>`)}${d.services.map(x => html`<span class="chip c-down">${t("Service")}: ${x.name}</span>`)}</div>` : html`<div class="mute sm">${t("Nothing else depends on this device")}</div>`}`);
    $("#cf", m)?.addEventListener("submit", async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); b.purchase_date ||= null; b.warranty_end ||= null;
      try { await api("/cmdb/ci/" + id, { method: "PUT", body: b }); toast(t("Saved")); m.remove(); load() } catch (er) { fail(er) } });
    $("#lf", m)?.addEventListener("submit", async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target));
      try { const tg = devFind(b.to, all)?.dev; if (!tg) return toast(t("No device matches"), true); await post("/cmdb/links", { from_dev: id, to_dev: tg.id, rel: b.rel }); m.remove(); await load(); ciModal(id) } catch (er) { fail(er) } });
    $$("[data-ld]", m).forEach(b => b.onclick = async () => { await api("/cmdb/links/" + b.dataset.ld, { method: "DELETE" }).catch(fail); m.remove(); await load(); ciModal(id) });
  };
  await load();
};

NODE.pages.services = async v => {
  const draw = async () => {
    const [list, cis] = await Promise.all([api("/cmdb/services"), api("/cmdb/cis")]), op = canOp(), H = { up: "up", degraded: "degraded", down: "down", unknown: "unknown" };
    v.innerHTML = html`<div class="bar">${op ? html`<button class="btn pri" data-sv="">${ic("plus")}${t("Add service")}</button>` : ""}<span class="mute sm">${t("A service is what users depend on, made of devices. Its health follows its devices and what they depend on.")}</span></div>
      <div class="grid g3">${list.map(s => html`<div class="card"><div class="hd"><h3>${s.name}</h3>${chip(H[s.health], t("health_" + s.health))}</div>
        <div class="mute sm">${s.owner ? t("Owner") + ": " + s.owner + " · " : ""}${t("Criticality")}: ${t(s.criticality)}</div>${s.description ? html`<p class="sm">${s.description}</p>` : ""}
        <div class="row sm" style="flex-wrap:wrap;margin-top:8px">${s.members.map(m => html`<a class="chip c-${m.status === "down" ? "down" : m.status === "up" ? "up" : "unknown"}" href="#/device/${m.id}">${m.name}</a>`)}</div>
        ${op ? html`<div class="row" style="margin-top:10px"><button class="btn sm" data-sv="${s.id}">${t("Edit")}</button></div>` : ""}</div>`)}</div>${list.length ? "" : html`<div class="empty">${t("No services yet")}</div>`}`.s;
    $$("[data-sv]", v).forEach(b => b.onclick = () => form(list.find(s => s.id == b.dataset.sv), cis));
  };
  const form = (s, cis) => { s = s || { members: [], criticality: "medium" }; const ids = new Set(s.members.map(m => m.id));
    const m = modal(html`<h3>${s.id ? t("Edit service") : t("Add service")}</h3><form id="sf" style="margin-top:10px">${fld("name", t("Name"), s.name, "text", "required")}${fld("owner", t("Owner"), s.owner)}${fld("description", t("Description"), s.description)}
      <label class="f"><span>${t("Criticality")}</span><select name="criticality" style="width:100%">${optList(CRITS, s.criticality)}</select></label>
      <label class="f"><span>${t("Devices that make up this service")}</span><select name="dev" multiple size="9" style="width:100%">${cis.map(c => html`<option value="${c.id}" ${ids.has(c.id) ? "selected" : ""}>${c.name} (${c.ip})</option>`)}</select></label>
      <div class="row" style="justify-content:flex-end">${s.id ? html`<button type="button" class="btn dng" id="sdel" style="margin-right:auto">${t("Delete")}</button>` : ""}<button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
    $("#sf", m).onsubmit = async e => { e.preventDefault(); const fd = new FormData(e.target), b = { name: fd.get("name"), owner: fd.get("owner"), description: fd.get("description"), criticality: fd.get("criticality"), device_ids: fd.getAll("dev").map(Number) };
      try { s.id ? await api("/cmdb/services/" + s.id, { method: "PUT", body: b }) : await post("/cmdb/services", b); m.remove(); toast(t("Saved")); draw() } catch (er) { fail(er) } };
    $("#sdel", m)?.addEventListener("click", () => confirmBox(t("Delete this service? Devices stay."), async () => { await api("/cmdb/services/" + s.id, { method: "DELETE" }).catch(fail); m.remove(); draw() })) };
  await draw();
};

/* ================= Security: events ================= */
NODE.pages.siem = async v => {
  const f = { q: "", regex: false, sev: "", hours: 24, source: "", src: "", device_id: "", view: "events" }; let off = 0, rows = [], grp = [];
  const qs = () => `q=${encodeURIComponent(f.q)}&regex=${f.regex}${f.sev !== "" ? "&sev=" + f.sev : ""}&hours=${f.hours}&source=${f.source}${f.src ? "&src=" + encodeURIComponent(f.src) : ""}${f.device_id ? "&device_id=" + f.device_id : ""}`;
  const draw = async () => {
    f.hours = Math.max(1, Math.ceil(NODE.range / 60));
    const grouped = f.view === "groups";
    const [s, ev, gr] = await Promise.all([api("/siem/summary?hours=" + f.hours), grouped ? [] : api(`/siem/events?${qs()}&limit=200&offset=0`), grouped ? api(`/siem/groups?${qs()}`) : []]); rows = ev; grp = gr; off = 0; const sev = Object.fromEntries(s.by_severity.map(x => [x.severity, x.n])), rc = s.receiver;
    v.innerHTML = html`${countNote(s.counting_from)}<div class="grid g4"><div class="card tile click" data-k="all"><span class="k">${t("Events")}</span><span class="v">${num(s.total)}</span><span class="s">${t("last")} ${f.hours} h</span></div>
      <div class="card tile click ${(sev[0] || 0) + (sev[1] || 0) + (sev[2] || 0) ? "bad" : "ok"}" data-k="crit"><span class="k">${t("Critical or worse")}</span><span class="v">${num((sev[0] || 0) + (sev[1] || 0) + (sev[2] || 0))}</span></div>
      <div class="card tile click ${sev[3] ? "warn" : "ok"}" data-k="err"><span class="k">${t("Errors")}</span><span class="v">${num(sev[3] || 0)}</span></div>
      <div class="card tile click ${s.open_alerts ? "warn" : "ok"}" data-k="alerts"><span class="k">${t("Open security alerts")}</span><span class="v">${s.open_alerts}</span></div></div>
      ${!s.total && s.latest ? html`<div class="card" style="margin-top:14px"><span class="mute">${t("No events in this range. Newest event")}: <b class="mono">${new Date(s.latest).toLocaleString([], { hour12: false })} (${ago(s.latest)})</b> — ${t("pick a longer range at the top, or wait while the source is still catching up")}.</span></div>` : ""}
      <div class="grid g2" style="margin-top:14px"><div class="card"><div class="hd"><h3>${t("Events over time")}</h3></div>${chartSvg(s.series.map(x => ({ t: x.t, v: x.n })), { h: 150, fmt: v => num(v) })}</div>
        <div class="card"><div class="hd"><h3>${t("Busiest sources")}</h3></div>${s.top_sources.length ? s.top_sources.map(x => html`<div class="row sm click" data-src="${x.src_ip}" data-dev="${x.device_id || ""}" data-q="${x.device || ""}" style="margin:0;padding:5px 4px;cursor:pointer"><b style="min-width:120px">${x.device || x.src_ip}</b>${sevChip(x.worst)}<span class="mono right">${num(x.n)}</span></div>`) : html`<div class="empty">${t("No events yet")}</div>`}
        ${s.unregistered.length ? html`<h4 class="mute sm" style="margin-top:12px">${t("Sources that are not registered devices")}</h4>${s.unregistered.map(x => html`<div class="row sm" style="margin:4px 0"><span class="mono">${x.src_ip}</span><span class="mute">${x.host || ""}</span><span class="mono">${x.n}</span>${canOp() ? html`<button class="btn sm right" data-reg="${x.src_ip}" data-host="${x.host || ""}">${t("Register")}</button>` : ""}</div>`)}` : ""}</div></div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Search events")}</h3><span class="mute sm right">syslog udp/tcp ${location.hostname}:514 · SNMP trap udp ${location.hostname}:162 · ${rc.syslog} syslog, ${rc.trap} ${t("traps")}, ${rc.dropped} ${t("dropped")}</span></div>
        ${f.src || f.device_id || f.sev !== "" || f.source || f.q ? html`<div class="row sm" style="flex-wrap:wrap;margin-bottom:8px"><span class="mute">${t("Filter")}:</span>${f.src ? html`<button class="btn sm" data-x="src">${f.src} ✕</button>` : ""}${f.device_id ? html`<button class="btn sm" data-x="device_id">${t("device")} ✕</button>` : ""}${f.sev !== "" ? html`<button class="btn sm" data-x="sev">${SEVN[f.sev]} ${t("or worse")} ✕</button>` : ""}${f.source ? html`<button class="btn sm" data-x="source">${f.source} ✕</button>` : ""}${f.q ? html`<button class="btn sm" data-x="q">“${f.q}” ✕</button>` : ""}</div>` : ""}
        <form id="sf" class="bar"><input name="q" placeholder="${t("Text or regular expression")}" value="${f.q}" style="max-width:300px"><label class="row sm"><input type="checkbox" name="regex" style="width:auto;min-height:auto" ${f.regex ? "checked" : ""}>regex</label>
          <select name="sev"><option value="">${t("Any severity")}</option>${[2, 3, 4, 5, 6].map(n => html`<option value="${n}" ${String(n) === String(f.sev) ? "selected" : ""}>${SEVN[n]} ${t("or worse")}</option>`)}</select>
          <select name="source"><option value="">${t("All types")}</option>${["syslog", "trap", "api", "panorama", "trendmicro"].map(x => html`<option ${x === f.source ? "selected" : ""}>${x}</option>`)}</select><button class="btn pri">${t("Search")}</button><a class="btn right" id="csv" href="/api/siem/events?${qs()}&format=csv">CSV</a></form>
        <div class="seg" style="margin:0 0 10px">${[["events", t("Events")], ["groups", t("Grouped")]].map(([k, l]) => html`<label><input type="radio" name="sview" value="${k}" ${f.view === k ? "checked" : ""}><i>${l}</i></label>`)}</div>
        ${grouped ? html`<p class="mute sm" style="margin:0 0 8px">${t("Events with the same type, application and text (numbers ignored) are folded into one line. Worst first, then the most frequent.")}</p>
          <div class="tw"><table><thead><tr><th class="c2">${t("Count")}</th><th>${t("Severity")}</th><th>${t("Message")}</th><th class="c2">${t("Sources")}</th><th class="c3">${t("First seen")}</th><th>${t("Last seen")}</th></tr></thead><tbody id="gpb">${grp.map((g, i) => html`<tr class="click" data-g="${i}"><td class="mono"><b>${num(g.n)}</b></td><td>${sevChip(g.worst)}</td><td class="mono sm" style="word-break:break-word">${g.sample}<div class="mute">${g.app || g.source}</div></td><td class="c2 sm">${g.sources > 1 ? g.sources + " " + t("sources") : g.top_source}</td><td class="c3 sm">${ago(g.first)}</td><td class="sm">${ago(g.last)}</td></tr>`)}</tbody></table></div>
          ${grp[0]?.capped ? html`<p class="mute sm">${t("Many events match: the groups cover the newest")} ${num(grp[0].capped)}.</p>` : ""}${grp.length ? "" : html`<div class="empty">${t("No events match")}</div>`}` : html`<div class="tw"><table><thead><tr><th>${t("Time")}</th><th>${t("Severity")}</th><th>${t("Source")}</th><th>${t("Message")}</th></tr></thead><tbody id="evb">${rows.map(row)}</tbody></table></div>
        ${rows.length ? "" : html`<div class="empty">${t("No events match")}</div>`}${rows.length >= 200 ? html`<div class="row" style="justify-content:center;margin-top:10px"><button class="btn" id="more">${t("Load more")}</button></div>` : ""}`}</div>`.s;
    $$("[name=sview]", v).forEach(r => r.onchange = () => { f.view = r.value; draw().catch(fail) });
    $("#gpb", v)?.addEventListener("click", e => { const tr = e.target.closest("tr[data-g]"); if (tr) detail(grp[+tr.dataset.g], true) });
    $("#sf", v).onsubmit = e => { e.preventDefault(); const d = new FormData(e.target); Object.assign(f, { q: d.get("q"), regex: d.has("regex"), sev: d.get("sev"), source: d.get("source") }); draw().catch(fail) };
    $("#more", v)?.addEventListener("click", async e => { off += 200; const r = await api(`/siem/events?${qs()}&limit=200&offset=${off}`).catch(fail); if (!r) return; rows.push(...r); $("#evb", v).insertAdjacentHTML("beforeend", r.map(x => row(x).s).join("")); if (r.length < 200) e.target.remove() });
    $$("[data-reg]", v).forEach(b => b.onclick = e => { e.stopPropagation(); NODE.addDeviceFrom({ ip: b.dataset.reg, name: b.dataset.host }) });
    const set = o => { Object.assign(f, { q: "", regex: false, sev: "", source: "", src: "", device_id: "" }, o); draw().catch(fail) }, jump = () => v.querySelector("#sf")?.scrollIntoView({ behavior: "smooth", block: "start" });
    $$("[data-k]", v).forEach(c => c.onclick = () => { const k = c.dataset.k; if (k === "alerts") { NODE.F.alerts = { state: "active", q: "siem" }; location.hash = "#/alerts"; return } set(k === "crit" ? { sev: "2" } : k === "err" ? { sev: "3" } : {}); setTimeout(jump, 50) });
    $$("[data-src]", v).forEach(c => c.onclick = () => { set(c.dataset.src ? { src: c.dataset.src } : c.dataset.dev ? { device_id: c.dataset.dev } : { q: c.dataset.q }); setTimeout(jump, 50) });
    $$("[data-x]", v).forEach(b => b.onclick = () => { f[b.dataset.x] = ""; draw().catch(fail) });
    $("#evb", v)?.addEventListener("click", e => { const tr = e.target.closest("tr[data-i]"); if (tr) detail(rows[+tr.dataset.i]) });
  };
  const detail = (e, group) => { if (!e) return; if (group) e = { ...e, severity: e.worst, ts: e.last, message: e.sample, device: e.top_source, host: e.top_source, src_ip: "" };
    const m = modal(html`<div class="row"><h3>${t("Event")}</h3>${sevChip(e.severity)}<button class="btn sm right" data-act="closeModal">${t("Close")}</button></div>
      <p class="mono sm">${new Date(e.ts).toLocaleString([], { hour12: false })} · ${e.source} · ${e.app || "-"}</p><p class="sm"><b>${e.device || e.host || "-"}</b> <span class="mono mute">${e.src_ip || ""}</span></p><pre class="mono sm" style="white-space:pre-wrap;word-break:break-word;margin:8px 0">${e.message}</pre>
      ${group ? html`<p class="sm mute">${num(e.n)} ${t("events")} · ${e.sources} ${t("sources")}</p>` : ""}
      <div class="row" style="flex-wrap:wrap">${e.src_ip ? html`<button class="btn" id="o1">${t("Only this source")}</button>` : ""}<button class="btn" id="o2">${t("Only this severity")}</button><button class="btn" id="o3">${t("Same text")}</button>
        ${e.device_id ? html`<a class="btn" href="#/device/${e.device_id}" id="o4">${t("Open device")}</a>` : e.src_ip && canOp() ? html`<button class="btn" id="o5">${t("Register source")}</button>` : ""}${S.user.role === "admin" ? html`<button class="btn pri" id="o6">${t("Create alert rule")}</button>` : ""}</div>`);
    $("#o4", m)?.addEventListener("click", () => m.remove()); $("#o5", m)?.addEventListener("click", () => { m.remove(); NODE.addDeviceFrom({ ip: e.src_ip, name: e.host }) });
    $("#o6", m)?.addEventListener("click", () => { m.remove(); ruleFrom(e) });
    const go = o => { m.remove(); Object.assign(f, { q: "", regex: false, sev: "", source: "", src: "", device_id: "" }, o); draw().catch(fail) };
    $("#o1", m)?.addEventListener("click", () => go({ src: e.src_ip })); $("#o2", m).onclick = () => go({ sev: String(e.severity) }); $("#o3", m).onclick = () => go({ q: e.message.slice(0, 60) }) };
  /* a rule that watches for this kind of message: the text becomes a regular expression with the numbers left open */
  const ruleFrom = e => {
    const pat = String(e.message || "").slice(0, 100).replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\d+/g, "\\d+");
    const m = modal(html`<h3>${t("Create alert rule")}</h3><form id="rr" class="grid g2" style="margin-top:10px">${fld("name", t("Name"), (e.app || e.source) + ": " + String(e.message || "").slice(0, 40), "text", "required")}
      <label class="f"><span>${t("Alert level")}</span><select name="alert_sev" style="width:100%"><option>warning</option><option>critical</option></select></label>
      <label class="f" style="grid-column:1/-1"><span>${t("Text or regular expression to find")}</span><input name="pattern" value="${pat}" class="mono" required></label>
      ${fld("threshold", t("Alert after this many matches"), 5, "number", 'min="1"')}${fld("window_s", t("within seconds"), 300, "number", 'min="10"')}
      <div class="row" style="grid-column:1/-1;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
    $("#rr", m).onsubmit = async ev => { ev.preventDefault(); const d = Object.fromEntries(new FormData(ev.target)); try { await post("/siem/rules", { name: d.name, pattern: d.pattern, is_regex: true, threshold: +d.threshold, window_s: +d.window_s, alert_sev: d.alert_sev, enabled: true }); m.remove(); toast(t("Saved")) } catch (er) { fail(er) } };
  };
  const row = e => html`<tr class="click" data-i="${rows.indexOf(e)}"><td class="nowrap mono sm">${new Date(e.ts).toLocaleString([], { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })}</td><td>${sevChip(e.severity)}</td>
    <td class="sm">${e.device ? html`<b>${e.device}</b>` : html`<span class="mono">${e.src_ip}</span>`}<div class="mute">${e.app || e.source}</div></td><td class="mono sm" style="word-break:break-word">${e.message}</td></tr>`;
  await draw();
};

NODE.pages.siemrules = async v => {
  const admin = S.user.role === "admin";
  const draw = async () => {
    const rows = await api("/siem/rules");
    v.innerHTML = html`<div class="bar">${admin ? html`<button class="btn pri" data-r="">${ic("plus")}${t("Add rule")}</button>` : ""}<span class="mute sm">${t("A rule counts the incoming events that match it. These security matches are read here and in Security; they do not open alerts in the Alerts list or send notifications. Only a wave of failed VPN logins does, set under Administration, Notifications.")}</span></div>
      <div class="tw"><table><thead><tr><th>${t("Rule")}</th><th class="hide-sm">${t("Match")}</th><th>${t("Trigger")}</th><th>${t("Alert")}</th><th class="hide-sm">${t("Matches")}</th><th></th></tr></thead><tbody>
      ${rows.map(r => html`<tr class="${r.enabled ? "" : "mute"}"><td><b>${r.name}</b><div class="mute sm">${r.tag}</div></td><td class="hide-sm"><code class="pat">${r.pattern || ""}${r.max_sev != null ? " severity ≤ " + r.max_sev : ""}</code></td>
        <td class="sm">${r.threshold}× / ${r.window_s}s</td><td>${chip(r.alert_sev)}</td><td class="hide-sm sm">${num(r.hits)}${r.last_hit ? html`<div class="mute">${ago(r.last_hit)}</div>` : ""}</td><td>${admin ? html`<button class="btn sm" data-r="${r.id}">${t("Edit")}</button>` : ""}</td></tr>`)}</tbody></table></div>`.s;
    $$("[data-r]", v).forEach(b => b.onclick = () => form(rows.find(r => r.id == b.dataset.r)));
  };
  const form = r => { r = r || { enabled: true, is_regex: true, threshold: 1, window_s: 300, alert_sev: "warning", pattern: "" };
    const m = modal(html`<h3>${r.id ? t("Edit rule") : t("Add rule")}</h3><form id="rf" class="grid g2" style="margin-top:10px">${fld("name", t("Name"), r.name, "text", "required")}${fld("tag", t("Tag (for example a MITRE technique)"), r.tag)}
      <label class="f" style="grid-column:1/-1"><span>${t("Text or regular expression to find")}</span><input name="pattern" value="${r.pattern}" class="mono"></label>
      ${fld("max_sev", t("Or: syslog severity at most (0-7)"), r.max_sev ?? "", "number", 'min="0" max="7"')}${fld("threshold", t("Matches needed"), r.threshold, "number", 'min="1" required')}${fld("window_s", t("Within seconds"), r.window_s, "number", 'min="1" required')}
      <label class="f"><span>${t("Alert severity")}</span><select name="alert_sev" style="width:100%">${optList(["info", "warning", "critical"], r.alert_sev)}</select></label>
      <label class="row sm"><input type="checkbox" name="is_regex" style="width:auto;min-height:auto" ${r.is_regex ? "checked" : ""}> regex</label><label class="row sm"><input type="checkbox" name="enabled" style="width:auto;min-height:auto" ${r.enabled ? "checked" : ""}> ${t("Active")}</label>
      <div id="tr" class="mute sm" style="grid-column:1/-1"></div>
      <div class="row" style="grid-column:1/-1;justify-content:flex-end">${r.id ? html`<button type="button" class="btn dng" id="rdel" style="margin-right:auto">${t("Delete")}</button>` : ""}<button type="button" class="btn" id="rtest">${t("Test on last 24 h")}</button><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
    const body = () => { const d = new FormData($("#rf", m)); return { name: d.get("name"), tag: d.get("tag"), pattern: d.get("pattern"), max_sev: d.get("max_sev") === "" ? null : +d.get("max_sev"), threshold: +d.get("threshold"), window_s: +d.get("window_s"), alert_sev: d.get("alert_sev"), is_regex: d.has("is_regex"), enabled: d.has("enabled"), description: r.description || "" } };
    $("#rtest", m).onclick = async () => { try { const x = await post("/siem/rules/test", body()); $("#tr", m).textContent = x.matches + " " + t("matches in the last 24 hours") + (x.samples.length ? ": " + x.samples.map(s => s.message.slice(0, 60)).join(" | ") : "") } catch (er) { fail(er) } };
    $("#rf", m).onsubmit = async e => { e.preventDefault(); try { r.id ? await api("/siem/rules/" + r.id, { method: "PUT", body: body() }) : await post("/siem/rules", body()); m.remove(); toast(t("Saved")); draw() } catch (er) { fail(er) } };
    $("#rdel", m)?.addEventListener("click", () => confirmBox(t("Delete this rule?"), async () => { await api("/siem/rules/" + r.id, { method: "DELETE" }).catch(fail); m.remove(); draw() })) };
  await draw();
};

Object.assign(NODE.ID, { "Pull from SNMP": "Tarik dari SNMP", "Reads serial number, model, software version and location from the devices over SNMP. Only empty fields are filled, the software version always follows the device. Runs by itself once a day.": "Membaca serial, model, versi software, dan lokasi dari perangkat lewat SNMP. Hanya kolom kosong yang diisi, versi software selalu mengikuti perangkat. Berjalan otomatis sekali sehari.", "Software": "Software", "Reading the devices over SNMP…": "Membaca perangkat lewat SNMP…", "devices read": "perangkat terbaca", "without answer": "tanpa jawaban", "Grouped": "Dikelompokkan", "Count": "Jumlah", "Open device": "Buka perangkat", "Register source": "Daftarkan sumber", "Create alert rule": "Buat aturan alert", "Alert level": "Level alert", "Alert after this many matches": "Alert setelah sekian kecocokan", "within seconds": "dalam (detik)", "sources": "sumber", "events": "event", "Events with the same type, application and text (numbers ignored) are folded into one line. Worst first, then the most frequent.": "Event dengan tipe, aplikasi, dan teks yang sama (angka diabaikan) digabung jadi satu baris. Yang terparah dulu, lalu yang paling sering.",
  "Edit selected": "Ubah yang dipilih", "Only the fields you fill in are changed.": "Hanya kolom yang diisi yang diubah.", "Expired": "Habis", "Environment": "Lingkungan",
  "CMDB": "CMDB", "Security": "Keamanan", "Monitor": "Pantau", "Assets": "Aset", "Services": "Layanan", "Events": "Event", "Rules": "Aturan", "Applications": "Aplikasi", "Servers": "Server", "Traffic": "Lalu lintas",
  "Configuration items": "Item konfigurasi", "Without owner": "Tanpa pemilik", "Warranty expired": "Garansi habis", "end within 90 days": "berakhir <90 hari", "Relations": "Relasi", "Owner": "Pemilik", "Location": "Lokasi",
  "Lifecycle": "Siklus hidup", "Criticality": "Kritikalitas", "Warranty": "Garansi", "Depends on": "Bergantung pada", "Dependents": "Yang bergantung", "If this device fails": "Jika perangkat ini gagal",
  "Nothing else depends on this device": "Tidak ada yang bergantung pada perangkat ini", "Serial number": "Nomor seri", "Asset tag": "Label aset", "Supplier": "Pemasok", "Environment": "Lingkungan", "Purchase date": "Tanggal beli",
  "Warranty ends": "Garansi berakhir", "Location (room, rack)": "Lokasi (ruang, rak)", "Add service": "Tambah layanan", "Edit service": "Ubah layanan", "Critical or worse": "Kritis atau lebih parah", "Errors": "Error",
  "Open security alerts": "Alert keamanan terbuka", "Events over time": "Event dari waktu ke waktu", "Filter": "Filter", "Event": "Event", "Only this source": "Hanya sumber ini", "Only this severity": "Hanya tingkat ini", "Same text": "Teks serupa", "device": "perangkat", "Busiest sources": "Sumber tersibuk", "Search events": "Cari event", "Any severity": "Semua tingkat", "or worse": "atau lebih parah",
  "Message": "Pesan", "Source": "Sumber", "Severity": "Tingkat", "Add rule": "Tambah aturan", "Edit rule": "Ubah aturan", "Rule": "Aturan", "Match": "Cocok", "Trigger": "Pemicu", "Matches": "Kecocokan", "Test on last 24 h": "Uji pada 24 jam terakhir",
  "No events yet": "Belum ada event", "No events in this range. Newest event": "Tidak ada event pada rentang ini. Event terbaru", "pick a longer range at the top, or wait while the source is still catching up": "pilih rentang waktu lebih panjang di atas, atau tunggu sumber data selesai menarik data lama", "No events match": "Tidak ada event yang cocok", "Load more": "Muat lagi", "Register": "Daftarkan", "health_up": "Normal", "health_degraded": "Terganggu", "health_down": "Mati", "health_unknown": "Belum diketahui",
  "rel_depends_on": "bergantung pada", "rel_runs_on": "berjalan di", "rel_connects_to": "terhubung ke", "expired": "habis",
});
