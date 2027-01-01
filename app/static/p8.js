/* Shared list tooling (Zabbix style filter panel, tick boxes and bulk bar) and the pages built on it: Devices, Alerts, Maintenance, Service map */
NODE.F = {}; // filter state per page, kept while you move around

/* One row of filters that work at once. A field with more:1 sits under "More filters"; def is the value a field has when nothing is chosen. */
function fpanel(st, fields) {
  const isOn = f => (st[f.k] || "") !== (f.def || ""), more = fields.filter(f => f.more), on = fields.filter(isOn).length, moreOn = more.filter(isOn).length;
  const ctl = f => f.type === "seg" ? html`<div class="seg" role="group" aria-label="${f.label}">${f.opts.map(([v, l]) => html`<label><input type="radio" name="${f.k}" value="${v}" ${(st[f.k] || "") === v ? "checked" : ""}><i>${l === "Any" ? f.label + ": " + t("Any") : l}</i></label>`)}</div>`
    : f.type === "select" ? html`<select name="${f.k}" aria-label="${f.label}" class="${isOn(f) ? "is-set" : ""}">${f.opts.map(([v, l]) => html`<option value="${v}" ${(st[f.k] || "") === v ? "selected" : ""}>${v === "" && (l === "Any" || l === t("Any") || l === "-") ? f.label + ": " + t("Any") : l}</option>`)}</select>`
      : html`<label class="fq">${ic("search")}<input name="${f.k}" value="${st[f.k] || ""}" placeholder="${f.label}" aria-label="${f.label}" autocomplete="off"></label>`;
  return html`<form class="fpanel">${fields.filter(f => !f.more).map(ctl)}
    ${more.length ? html`<button type="button" class="btn" data-fmore aria-expanded="${!!st._more}">${t("More filters")}${moreOn ? " (" + moreOn + ")" : ""}</button>` : ""}
    ${on ? html`<button type="button" class="btn ghost" data-freset>${t("Reset")}</button>` : ""}
    ${more.length ? html`<div class="fmore" ${st._more ? "" : "hidden"}>${more.map(ctl)}</div>` : ""}</form>`;
}
function fbind(v, st, fields, apply) {
  const f = $("form.fpanel", v); if (!f) return;
  let timer;
  const read = () => { const d = new FormData(f); fields.forEach(x => { if (d.has(x.k)) st[x.k] = String(d.get(x.k)).trim() }) };
  const go = async k => {
    if (st._run) { st._again = true; return }
    st._run = true;
    try { do { st._again = false; await apply() } while (st._again) } catch (e) { fail(e) } finally { st._run = false }
    /* the page was drawn again: put the cursor back, with anything typed in the meantime */
    const old = k && f.elements[k], now = k && $(`form.fpanel [name="${k}"]`, v);
    if (!now || now.type === "radio" || now === old || !(document.activeElement === document.body || document.activeElement === old)) return;
    now.focus();
    if (now.tagName === "INPUT") { const typed = old.value; if (typed !== now.value) { now.value = typed; now.dispatchEvent(new Event("input", { bubbles: true })) } now.setSelectionRange(typed.length, typed.length) }
  };
  f.onsubmit = e => { e.preventDefault(); clearTimeout(timer); read(); go() };
  f.oninput = e => { if (e.target.tagName !== "INPUT" || e.target.type === "radio") return; clearTimeout(timer); timer = setTimeout(() => { if (!f.isConnected) return; read(); go(e.target.name) }, 300) };
  f.onchange = e => { e.stopPropagation(); if (e.target.tagName === "INPUT" && e.target.type !== "radio") return; clearTimeout(timer); read(); go(e.target.name) };
  $("[data-freset]", f)?.addEventListener("click", () => { clearTimeout(timer); fields.forEach(x => st[x.k] = x.def || ""); go() });
  $("[data-fmore]", f)?.addEventListener("click", e => { st._more = !st._more; $(".fmore", f).hidden = !st._more; e.currentTarget.setAttribute("aria-expanded", st._more) });
}
/* true while someone is typing in the filter or has ticked rows: the page then waits with its automatic refresh */
const pageBusy = v => !!($(".selbar:not([hidden])", v) || v.contains(document.activeElement) && /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName) || $(".modal"));
const ANY = ["", "Any"];

/* tick boxes: rows carry <input class="rowchk" value=id>, the header <input class="allchk">, and a .selbar. pick() = ticked rows that are still on screen */
function selUI(v) {
  const sel = new Set(), shown = () => $$(".rowchk", v).map(c => +c.value);
  const sync = () => { const vis = shown(); $$(".rowchk", v).forEach(c => c.checked = sel.has(+c.value)); const a = $(".allchk", v);
    if (a) { a.checked = vis.length > 0 && vis.every(i => sel.has(i)); a.indeterminate = !a.checked && vis.some(i => sel.has(i)) }
    const b = $(".selbar", v), n = vis.filter(i => sel.has(i)).length; if (b) { b.hidden = !n; $(".selN", b).textContent = n } };
  v.onchange = e => { const c = e.target; if (c.classList.contains("rowchk")) c.checked ? sel.add(+c.value) : sel.delete(+c.value); else if (c.classList.contains("allchk")) shown().forEach(i => c.checked ? sel.add(i) : sel.delete(i)); else return; sync() };
  return { sync, add(ids) { ids.forEach(i => sel.add(i)); sync() }, pick: () => shown().filter(i => sel.has(i)), clear() { sel.clear(); sync() } };
}
const selbar = (...btns) => html`<div class="selbar" hidden><b><span class="selN">0</span> ${t("selected")}</b>${btns}</div>`;
const stopRow = e => e.target.closest(".chk, a, button");

const pickOne = (title, label, opts) => new Promise(res => { const m = modal(html`<h3>${title}</h3><form id="pc"><label class="f"><span>${label}</span><select name="c" style="width:100%">${opts.map(([k, l]) => html`<option value="${k}">${l}</option>`)}</select></label><div class="row" style="justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">OK</button></div></form>`);
  let done = false; $("#pc", m).onsubmit = e => { e.preventDefault(); done = true; const x = new FormData(e.target).get("c"); m.remove(); res(x) }; new MutationObserver((_, o) => { if (!m.isConnected) { o.disconnect(); if (!done) res(null) } }).observe(document.body, { childList: true }) });
const pickCred = async (kind = "snmp") => {
  const cr = (await api("/admin/credentials")).filter(c => c.kind === kind), K = kind.toUpperCase(); if (!cr.length) { toast(t("Create a credential of this type first (Admin, Credentials)") + ": " + K, true); return null }
  return pickOne(t("Set " + K + " credential"), K + " " + t("credential"), cr.map(c => [c.name, c.name]));
};
const pickProfile = async () => pickOne(t("Set OS profile"), t("OS profile"), (await api("/profiles")).map(p => [p.key, p.name]));
const pickSite = async () => {
  const sites = await loadSites();
  return new Promise(res => {
    const m = modal(html`<h3>${t("Set site")}</h3><form id="ps" style="margin-top:10px">${siteField(S.site || "", { list: sites })}<div class="row" style="justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">OK</button></div></form>`);
    bindSiteField(m);
    let done = false;
    $("#ps", m).onsubmit = e => { e.preventDefault(); done = true; const x = String(new FormData(e.target).get("site") || "").trim(); m.remove(); res(x || null) };
    new MutationObserver((_, o) => { if (!m.isConnected) { o.disconnect(); if (!done) res(null) } }).observe(document.body, { childList: true });
  });
};

/* ================= Devices ================= */
/* A quick look at one device without leaving the page. Used by Devices, Dashboard and Network. */
NODE.devPanel = async (id, done) => {
  let d; try { d = await api("/devices/" + id) } catch (e) { return fail(e) }
  const op = canOp(), up = d.status === "up", ssh = op && menuOk("ssh") && d.enabled;
  const m = drawer(html`<div class="dp">
    <div class="row"><h2>${d.name}</h2><button class="btn sm right" data-act="closeModal" aria-label="${t("Close")}">${ic("close")}</button></div>
    <div class="row">${dstat(d)}<span class="mute">${d.status === "down" ? t("Last seen") + " " + ago(d.last_seen) : t("Checked") + " " + ago(d.last_poll)}</span></div>
    <div class="row">${ssh ? html`<a class="btn pri" href="#/ssh/${d.id}?proto=ssh">${ic("term")}${t("Open terminal")}</a>` : ""}${op && d.enabled ? html`<button class="btn" id="dpT">${ic("pulse")}${t("Test connection")}</button>` : ""}<a class="btn" href="#/device/${d.id}">${t("Full page")}</a></div>
    <p class="mute sm" id="dpR" role="status" hidden></p>
    <dl class="kv"><div><dt>IP</dt><dd class="mono">${d.ip}</dd></div><div><dt>${t("Site")}</dt><dd>${d.site || "-"}</dd></div><div><dt>${t("Type")}</dt><dd>${t("cat_" + d.category)}, ${t("role_" + d.role)}</dd></div>
      <div><dt>${t("Checked with")}</dt><dd>${d.snmp_cred ? "SNMP" : d.check_port ? "Ping, port " + d.check_port : "Ping"}</dd></div>${d.vendor || d.model ? html`<div><dt>${t("Model")}</dt><dd>${d.vendor} ${d.model}</dd></div>` : ""}<div><dt>${t("Health")}</dt><dd>${score(d.health)}</dd></div></dl>
    <section><h3>${t("Open alerts")}</h3>${(d.alerts || []).filter(a => a.state !== "resolved").length ? d.alerts.filter(a => a.state !== "resolved").map(a => html`<button class="lrow" data-al="${a.id}"><i class="sevd ${a.severity}"></i><span class="lt"><b>${a.title}</b><small>${ago(a.opened_at)}</small></span></button>`) : html`<p class="mute">${t("None")}</p>`}</section>
    <section><h3>${t("Recent changes")}</h3>${(d.events || []).length ? html`<ul class="tml">${d.events.slice(0, 8).map(e => html`<li><time>${dt(e.ts)}</time><span>${e.detail}</span></li>`)}</ul>` : html`<p class="mute">${t("None")}</p>`}</section></div>`);
  $$("a", m).forEach(a => a.addEventListener("click", () => m.remove()));
  $$("[data-al]", m).forEach(b => b.onclick = () => { m.remove(); NODE.F.alerts = { state: "active", id: +b.dataset.al, show: 1 }; location.hash === "#/alerts" ? NODE.route() : location.hash = "#/alerts" });
  $("#dpT", m)?.addEventListener("click", async e => {
    const b = e.currentTarget, out = $("#dpR", m); b.disabled = true; out.hidden = false; out.textContent = t("Testing") + "…";
    try { const r = await post(`/devices/${id}/test-snmp`); out.textContent = !r.reachable && !r.snmp_ok ? t("No answer from this device") : r.snmp_ok ? t("Reachable") + ", SNMP" : t("Reachable") + (r.ping_ms != null ? ", " + Math.round(r.ping_ms) + " ms" : "") + ". " + t("SNMP does not answer, so only ping is used"); done && done() } catch (er) { out.textContent = er.message }
    b.disabled = false;
  });
};
NODE.pages.devices = async v => {
  const st = NODE.F.devices ||= {}, admin = S.user.role === "admin", op = canOp(); let allRows = [], rows = [], ui;
  const ownScope = S.user?.scope === "own";
  if (!ownScope && st.site === undefined && NODE.F.topology?.site !== undefined) st.site = NODE.F.topology.site;
  const syncSite = s => {
    st.site = s || "";
    (NODE.F.topology ||= {}).site = st.site;
  };
  const load = async () => { allRows = await api("/devices"); rows = allRows.filter(d => !S.site || d.site === S.site); draw() };
  const uniq = (k, all) => [["", all], ...[...new Set([...rows.map(d => d[k]), ...(st[k] ? [st[k]] : [])])].filter(Boolean).sort().map(s => [s, s])];
  const fields = () => { const n = {}; rows.forEach(d => { const k = ["up", "down"].includes(d.status) ? d.status : "warn"; n[k] = (n[k] || 0) + 1 });
    return [{ k: "q", label: t("Name, IP, vendor, model"), type: "text" },
      { k: "status", label: t("Status"), type: "seg", opts: [["", t("All") + " " + rows.length], ["down", t("Down") + " " + (n.down || 0)], ["warn", t("Warning") + " " + (n.warn || 0)], ["up", t("Up") + " " + (n.up || 0)]] },
      { k: "cat", label: t("Type"), type: "select", opts: [["", t("All types")], ...Object.keys(NODE.CATS).map(c => [c, t("cat_" + c)])] },
      ...(ownScope || S.site ? [] : [{ k: "site", label: t("Site"), type: "select", opts: uniq("site", t("All sites")) }]),
      { k: "region", label: t("Region"), type: "select", opts: uniq("region", t("All regions")), more: 1 }, { k: "tag", label: t("Tag"), type: "text", more: 1 },
      { k: "en", label: t("Monitoring"), type: "seg", opts: [["", t("Monitored or not")], ["1", t("Enabled")], ["0", t("Disabled")]], more: 1 }, { k: "al", label: t("Alerts"), type: "seg", opts: [["", t("With or without alerts")], ["1", t("With alerts")]], more: 1 }] };
  const RANK = { down: 0, warn: 1, degraded: 1, unknown: 2 };
  const draw = () => {
    const F = fields(), q = (st.q || "").toLowerCase();
    const curSite = ownScope ? (S.user.site || "") : (st.site || "");
    const l = rows.filter(d => (!st.cat || d.category === st.cat) && (!curSite || d.site === curSite) && (!st.region || d.region === st.region) && (!st.status || d.status === st.status || (st.status === "warn" && !["up", "down"].includes(d.status))) && (!st.en || String(+d.enabled) === st.en) && (!st.al || d.alerts > 0)
      && (!st.tag || (d.tags || []).some(x => x.toLowerCase().includes(st.tag.toLowerCase()))) && (!q || (d.name + " " + d.ip + " " + d.vendor + " " + d.model).toLowerCase().includes(q)))
      .sort((a, b) => (RANK[a.status] ?? 3) - (RANK[b.status] ?? 3) || a.name.localeCompare(b.name));
    v.innerHTML = html`${fpanel(st, F)}
      <div class="bar listbar"><span class="mute">${l.length === rows.length ? l.length + " " + t("devices") : `${l.length} ${t("of")} ${rows.length} ${t("devices")}`}</span>
        <div class="row right">${admin ? html`<a class="btn" href="#/import?kind=devices">${t("Import CSV")}</a><button class="btn" data-act="scan">${t("Discover")}</button>` : ""}${op && l.length ? html`<button class="btn" id="testSnmpAll" title="${t("Test SNMP on visible devices; fallback to Ping / Port only if unavailable")}">${t("Test SNMP")}</button>` : ""}${admin ? html`<button class="btn pri" data-act="addDev">${ic("plus")}${t("Add device")}</button>` : ""}</div></div>
      ${op ? selbar(html`<button class="btn sm" data-b="test_snmp">${ic("radar")}${t("Test SNMP")}</button>`, admin ? html`<button class="btn sm" data-b="enable">${t("Enable")}</button><button class="btn sm" data-b="disable">${t("Disable")}</button><button class="btn sm" data-b="site">${t("Set site")}…</button><button class="btn sm" data-b="snmp">${t("Set SNMP credential")}…</button><button class="btn sm" data-b="ssh">${t("Set SSH credential")}…</button><button class="btn sm" data-b="profile">${t("Set OS profile")}…</button><button class="btn sm" data-b="tag_add">${t("Add tag")}…</button><button class="btn sm" data-b="tag_remove">${t("Remove tag")}…</button>` : "", html`<button class="btn sm" data-b="maint">${t("Maintenance")}…</button>`, admin ? html`<button class="btn sm dng" data-b="delete">${t("Delete")}</button>` : "") : ""}
      <div class="tw"><table class="dtab" id="devtab"><thead><tr>${op ? html`<th class="chk"><input type="checkbox" class="allchk" aria-label="${t("Select all")}"></th>` : ""}<th>${t("Status")}</th><th>${t("Name")}</th><th>IP</th><th class="c2">${t("Type")}</th><th>${t("Site")}</th><th class="n">Ping</th><th class="c3 n">CPU</th><th class="c3 n">${t("Memory")}</th><th class="c3">${t("Tags")}</th><th class="n">${t("Health")}</th><th class="n">${t("Alerts")}</th><th class="c2">${t("Last seen")}</th></tr></thead><tbody>
      ${l.map(d => { const pc = (v, w, c) => v == null ? "-" : html`<span class="${v >= c ? "tx-bad" : v >= w ? "tx-warn" : ""}">${Math.round(v)}%</span>`;
        return html`<tr class="click" data-dev="${d.id}">${op ? html`<td class="chk"><input type="checkbox" class="rowchk" value="${d.id}" aria-label="${d.name}"></td>` : ""}<td>${dstat(d)}${d.in_maint ? html` <span class="chip c-unknown">${t("Maintenance")}</span>` : ""}</td><td><a class="nm" href="#/device/${d.id}">${d.name}</a>${d.vendor || d.model ? html`<small>${d.vendor} ${d.model}</small>` : ""}</td><td class="mono">${d.ip}</td>
        <td class="c2">${t("role_" + d.role)}</td><td>${d.site}</td><td class="n">${d.status === "down" || d.ping_ms == null ? "-" : num(d.ping_ms, d.ping_ms < 10 ? 1 : 0) + " ms"}</td><td class="c3 n">${pc(d.cpu, 80, 92)}</td><td class="c3 n">${pc(d.mem, 85, 95)}</td><td class="c3">${(d.tags || []).map(x => html`<span class="tag">${x}</span> `)}</td><td class="n">${score(d.health)}</td><td class="n">${d.alerts || "-"}</td><td class="c2 mute">${ago(d.last_seen)}</td></tr>` })}</tbody></table></div>
      ${l.length ? "" : html`<div class="empty">${(S.site || curSite) && allRows.length && !rows.some(d => !curSite || d.site === curSite)
        ? html`<div>${t("No devices in site")} <b>${curSite || S.site}</b> (${allRows.length} ${t("devices in other sites")}).</div>${!ownScope ? html`<button class="btn sm pri" id="devAllSites" style="margin-top:10px">${t("Show all sites")}</button>` : ""}`
        : t("No devices match")}</div>`}`.s;
    $("#devAllSites", v)?.addEventListener("click", () => { S.site = ""; lsSet("node.site", ""); const selEl = $("#site"); if (selEl) selEl.value = ""; syncSite(""); load() });
    fbind(v, st, F, () => { syncSite(st.site); draw() }); ui = selUI(v);
    $$("[data-dev]", v).forEach(r => r.onclick = e => { if (!stopRow(e)) NODE.devPanel(r.dataset.dev, load) });
    NODE.enhanceTable($("#devtab", v), { id: "devices3", columns: true, pageSize: 50 });
    const cols = $(".ttools", v); if (cols) $(".listbar .right", v).prepend(cols);
    const runBulkSnmp = async (ids, btn) => {
      if (!ids.length) return;
      const orig = btn ? btn.innerHTML : "";
      if (btn) { btn.disabled = true; btn.textContent = t("Testing SNMP") + "…" }
      try {
        const r = await post("/devices/test-snmp", { ids });
        toast(`${t("SNMP test done")}: ${r.snmp} SNMP · ${r.ping_port} ${t("Ping / Port only")}`);
        await load();
      } catch (e) { fail(e); if (btn) { btn.disabled = false; btn.innerHTML = orig } }
    };
    $("#testSnmpAll", v)?.addEventListener("click", e => runBulkSnmp(l.map(d => d.id), e.currentTarget));
    $$("[data-b]", v).forEach(b => b.onclick = async () => {
      const ids = ui.pick(), a = b.dataset.b; if (!ids.length) return;
      if (a === "test_snmp") return runBulkSnmp(ids, b);
      if (a === "maint") return NODE.maintForm({ device_ids: ids }, () => ui.clear());
      let val = ""; if (a === "site") { val = await pickSite(); if (!val) return }
      if (["tag_add", "tag_remove"].includes(a)) { val = await ask(t("Tag")); if (!val) return }
      if (a === "snmp" || a === "ssh") { val = await pickCred(a); if (!val) return }
      if (a === "profile") { val = await pickProfile(); if (!val) return }
      const run = async () => { try { const r = await post("/devices/bulk", { ids, action: a, value: val }); if (a === "site") S.metaAt = 0; toast(r.changed + " " + t("devices changed")); load() } catch (e) { fail(e) } };
      a === "delete" ? confirmBox(t("Delete the selected devices with their history? This cannot be undone.") + " (" + ids.length + ")", run) : run();
    });
  };
  await load();
};

/* ================= Alerts ================= */
NODE.pages.alerts = async v => {
  const st = NODE.F.alerts ||= { state: "active" }, op = canOp(), devc = {}; let ui;
  const SEV = { critical: 0, warning: 1, info: 2 };
  const fields = [{ k: "q", label: t("Alert, device or error code"), type: "text" }, { k: "state", def: "active", label: t("State"), type: "seg", opts: [["active", t("Active")], ["resolved", t("Resolved")], ["all", t("All")]] },
    { k: "sev", label: t("Severity"), type: "select", opts: [["", t("All severities")], ["critical", t("Critical")], ["warning", t("Warning")], ["info", t("Info")]] }, { k: "tk", label: t("Ticket"), type: "select", opts: [["", t("With or without ticket")], ["1", t("With ticket")], ["0", t("Without ticket")]] }];
  const sure = c => c >= .7 ? t("High certainty") : c >= .4 ? t("Medium certainty") : t("Low certainty, check on site");
  const detail = (a, kids, parent) => {
    const an = a.analysis || {}, imp = an.impact || {}, live = a.state !== "resolved";
    return html`<div class="row dhead"><button class="btn sm back" id="alBack">${ic("prev")}${t("All alerts")}</button>${chip(a.severity)}<span class="chip c-${a.state}">${t({ open: "Open", ack: "Acknowledged", resolved: "Resolved" }[a.state] || a.state)}</span>${live && a.escalated_at ? chip("down", t("Escalated")) : ""}${live && a.reopened >= 2 ? chip("warning", t("Comes and goes")) : ""}${a.code ? html`<span class="mono mute right" title="${t("Error code")}">${a.code}</span>` : ""}</div>
      <h2>${a.title}</h2>
      <div class="row">${op && live ? html`${a.state === "open" ? html`<button class="btn pri" data-ack="${a.id}">${t("Acknowledge")}</button>` : ""}<button class="btn ${a.state === "open" ? "" : "pri"}" data-res="${a.id}">${t("Resolve")}</button>` : ""}${op && live && a.device_id && menuOk("ssh") ? html`<a class="btn" href="#/ssh/${a.device_id}?proto=ssh">${ic("term")}${t("Open terminal")}</a>` : ""}<button class="btn" data-diag="${a.id}">${t("Diagnostics")}</button>${op && live ? html`${!a.ticket_ref ? html`<button class="btn" data-ctk="${a.id}">${t("Create ticket")}</button>` : ""}<button class="btn" data-tk="${a.id}" data-ref="${a.ticket_ref || ""}">${a.ticket_ref ? t("Edit ticket") : t("Set ticket #")}</button>` : ""}</div>
      <section><h3>${t("Probable cause")}</h3>${an.cause ? html`<p>${ax(an.cause)}</p><p class="mute sm">${sure(an.confidence || 0)} (${Math.round((an.confidence || 0) * 100)}%)</p>` : html`<p class="mute">${t("No analysis yet. It appears after the next poll.")}</p>`}${(an.evidence || []).length ? html`<ul class="ev">${an.evidence.map(e => html`<li>${ax(e)}</li>`)}</ul>` : ""}</section>
      ${(an.actions || []).length ? html`<section><h3>${t("What to do")}</h3><ol class="steps">${an.actions.map(e => html`<li>${ax(e)}</li>`)}</ol></section>` : ""}
      <dl class="kv">${a.device ? html`<div><dt>${t("Device")}</dt><dd><button class="lnk" data-dp="${a.device_id}">${a.device}</button></dd></div>` : ""}${a.site ? html`<div><dt>${t("Site")}</dt><dd>${a.site}</dd></div>` : ""}<div><dt>${t("Started")}</dt><dd>${dt(a.opened_at)}</dd></div>${a.reopened ? html`<div><dt>${t("Came back")}</dt><dd>${a.reopened} ${t("times")}</dd></div>` : ""}${a.resolved_at ? html`<div><dt>${t("Resolved")}</dt><dd>${dt(a.resolved_at)}</dd></div>` : ""}
        ${imp.devices ? html`<div><dt>${t("Affected")}</dt><dd>${imp.devices} ${t("device(s)")}</dd></div>` : ""}${a.duty_team ? html`<div><dt>${t("On duty")}</dt><dd>${a.duty_team}, ${a.duty_shift}</dd></div>` : ""}${a.ack_by ? html`<div><dt>${t("Acknowledged by")}</dt><dd>${a.ack_by}</dd></div>` : ""}${a.ticket_ref ? html`<div><dt>${t("Ticket")}</dt><dd>${a.ticket_ref}</dd></div>` : ""}</dl>
      ${imp.names && imp.names.length > 1 ? html`<section><h3>${t("Affected devices")}</h3><p>${imp.names.slice(0, 20).join(", ")}${imp.names.length > 20 ? " +" + (imp.names.length - 20) : ""}</p></section>` : ""}
      ${parent || kids.length ? html`<section><h3>${t("Related alerts")}</h3>${parent ? html`<button class="lrow" data-id="${parent.id}"><i class="sevd ${parent.severity}"></i><span class="lt"><b>${parent.title}</b><small>${t("Caused this alert")}</small></span></button>` : a.suppressed_by ? html`<p class="mute">${t("caused by alert")} #${a.suppressed_by}</p>` : ""}${kids.map(k => html`<button class="lrow" data-id="${k.id}"><i class="sevd ${k.severity}"></i><span class="lt"><b>${k.title}</b><small>${t("Caused by this alert")}</small></span></button>`)}</section>` : ""}
      ${a.device_id ? html`<section><h3>${t("Recent changes on this device")}</h3><div id="alEv" class="mute">…</div></section>` : ""}`;
  };
  const evs = async a => {
    const box = $("#alEv", v); if (!box) return;
    const d = await (devc[a.device_id] ||= api("/devices/" + a.device_id).catch(() => null));
    if (box.isConnected) box.innerHTML = d?.events?.length ? html`<ul class="tml">${d.events.slice(0, 6).map(e => html`<li><time>${dt(e.ts)}</time><span>${e.detail}</span></li>`)}</ul>`.s : esc(t("None"));
  };
  const draw = async () => {
    st.state ||= "active";
    const all = await api("/alerts?state=" + st.state), kids = {}, q = (st.q || "").toLowerCase();
    const rows = all.filter(a => (!st.sev || a.severity === st.sev) && (!st.tk || (st.tk === "1") === !!a.ticket_ref) && (!q || ((a.title || "") + " " + (a.device || "") + " " + (a.code || "")).toLowerCase().includes(q)) && (!S.site || a.site === S.site));
    rows.forEach(a => a.suppressed_by && (kids[a.suppressed_by] = kids[a.suppressed_by] || []).push(a));
    const top = rows.filter(a => !a.suppressed_by || !rows.some(x => x.id === a.suppressed_by) || st.state !== "active");
    if (st.state === "active") top.sort((a, b) => (SEV[a.severity] ?? 3) - (SEV[b.severity] ?? 3) || new Date(b.opened_at) - new Date(a.opened_at));
    const cur = rows.find(a => a.id === st.id) || top[0], keep = ui ? ui.pick() : [], scr = $(".spl-l", v)?.scrollTop || 0;
    if (cur && cur.id !== st.id) st.show = 0;
    v.innerHTML = html`${fpanel(st, fields)}${op ? selbar(html`<button class="btn sm" data-ba="ack">${t("Acknowledge")}</button><button class="btn sm" data-ba="resolve">${t("Resolve")}</button>`) : ""}
      ${top.length ? html`<div class="split ${st.show ? "show" : ""}"><div class="spl-l"><div class="lhd">${op ? html`<label class="row"><input type="checkbox" class="allchk"> ${t("Select all")}</label>` : ""}<span class="mute right">${top.length} ${t("alerts")}</span></div>
        ${top.map(a => html`<div class="lit ${cur && a.id === cur.id ? "on" : ""}">${op && a.state !== "resolved" ? html`<label class="chk"><input type="checkbox" class="rowchk" value="${a.id}" aria-label="${a.title}"></label>` : ""}<button class="lrow" data-id="${a.id}" ${cur && a.id === cur.id ? raw('aria-current="true"') : ""}><i class="sevd ${a.severity}"></i><span class="lt"><b>${a.title}</b><small>${[t({ critical: "Critical", warning: "Warning", info: "Info" }[a.severity] || a.severity), a.site, ago(a.opened_at), a.escalated_at && a.state === "open" ? t("Escalated") : a.state === "ack" ? t("Acknowledged") : a.state === "resolved" ? t("Resolved") : "", (kids[a.id] || []).length ? "+" + kids[a.id].length + " " + t("related") : ""].filter(Boolean).join(" · ")}</small></span></button></div>`)}</div>
        <div class="spl-d">${cur ? detail(cur, kids[cur.id] || [], rows.find(x => x.id === cur.suppressed_by)) : ""}</div></div>`
        : html`<div class="card empty good">${ic("admin")}<b>${st.state === "active" && !q && !st.sev && !st.tk ? t("No active alerts") : t("No alerts match these filters")}</b></div>`}`.s;
    $(".spl-l", v) && ($(".spl-l", v).scrollTop = scr);
    fbind(v, st, fields, draw); ui = selUI(v); ui.add(keep);
    if (cur) evs(cur);
    $$("[data-id]", v).forEach(b => b.onclick = async () => { st.id = +b.dataset.id; st.show = 1; await draw(); if (innerWidth < 900) scrollTo(0, 0) });
    $("#alBack", v)?.addEventListener("click", () => { st.show = 0; $(".split", v).classList.remove("show") });
    $$("[data-dp]", v).forEach(b => b.onclick = () => NODE.devPanel(b.dataset.dp));
    $$("[data-ba]", v).forEach(b => b.onclick = async () => { const ids = ui.pick(); if (!ids.length) return; try { const r = await post("/alerts/bulk", { ids, action: b.dataset.ba }); toast(r.changed + " " + t("alerts changed")); ui.clear(); draw() } catch (e) { fail(e) } });
    $$("[data-ack]", v).forEach(b => b.onclick = async () => { await post(`/alerts/${b.dataset.ack}/ack`).catch(fail); draw() });
    $$("[data-diag]", v).forEach(b => b.onclick = async () => {
      const aid = b.dataset.diag, c = await api(`/alerts/${aid}/correlate`).catch(fail); if (!c) return;
      const m = NODE.drawer(html`<div class="row"><h3>${t("Alert Trace & Auto-Diagnostics")} #${aid}</h3>
        ${op ? html`<button class="btn sm pri right" id="rDiag">${ic("refresh")} ${t("Run Live RO Diagnostics")}</button>` : ""}
        <button class="btn sm" data-act="closeModal">${t("Close")}</button></div>
        <h4 class="mute sm" style="margin:12px 0 6px">${t("Correlated SSH & Config Changes (±45m)")}</h4>
        ${(c.correlated_sessions || []).length ? c.correlated_sessions.map(s => html`<div class="card" style="padding:8px 10px;margin-bottom:6px;background:var(--bg3)">
          <div class="row sm"><b>${s.username}</b> <span class="mono mute">(${s.ssh_user} · ${s.proto})</span> ${s.config_touched ? chip("warning", t("Config Changed")) : chip("unknown", t("Read-only"))} <span class="mute right">${dt(s.started_at)}</span></div>
          ${(s.commands || []).length ? html`<pre class="out mono" style="font-size:11px;max-height:90px;overflow:auto;margin:6px 0 0">${s.commands.join("\n")}</pre>` : ""}</div>`)
          : html`<div class="mute sm">${t("No SSH or visual config changes recorded near this alert.")}</div>`}
        <h4 class="mute sm" style="margin:12px 0 6px">${t("Forensic Diagnostics Snapshot (Read-Only)")}</h4>
        <pre class="out mono" id="diagPre" style="max-height:300px;overflow:auto;font-size:11.5px;margin:0">${c.diagnostics || t("No snapshot captured yet. Click Run Live RO Diagnostics above.")}</pre>`);
      $("#rDiag", m)?.addEventListener("click", async e => {
        e.target.disabled = true; $("#diagPre", m).textContent = t("Running Read-Only diagnostics…");
        try { const r = await post(`/alerts/${aid}/diagnose`); $("#diagPre", m).textContent = r.diagnostics || t("(empty)"); toast(t("Diagnostics updated")) } catch (er) { fail(er) }
        e.target.disabled = false;
      });
    });
    $$("[data-ctk]", v).forEach(b => b.onclick = async () => { b.disabled = true; try { const r = await post(`/alerts/${b.dataset.ctk}/create-ticket`); toast(`${t("Ticket created")}: ${r.ticket_ref}`); draw() } catch (er) { fail(er); b.disabled = false } });
    $$("[data-tk]", v).forEach(b => b.onclick = async () => { const r = await ask(t("Ticket number in your ticketing tool (empty removes it)"), b.dataset.ref); if (r === null) return; await post(`/alerts/${b.dataset.tk}/ticket`, { ref: r }).catch(fail); draw() });
    $$("[data-res]", v).forEach(b => b.onclick = async () => { await post(`/alerts/${b.dataset.res}/resolve`).catch(fail); draw() });
  };
  await draw(); every(20, async () => { if (!pageBusy(v)) await draw() });
};

/* ================= Maintenance windows ================= */
const localInput = d => { const x = new Date(d.getTime() - d.getTimezoneOffset() * 60000); return x.toISOString().slice(0, 16) };
NODE.maintForm = async (m0, done) => {
  const devs = await api("/devices"); m0 = m0 || {}; const now = new Date(), sel = new Set(m0.device_ids || []);
  const m = modal(html`<h3>${m0.id ? t("Edit maintenance window") : t("New maintenance window")}</h3><p class="mute sm">${t("No new alerts open for the chosen devices or site during the window.")}</p>
    <form id="mf" class="grid g2" style="margin-top:10px">${fld("name", t("Name"), m0.name, "text", "required")}${fld("note", t("Note"), m0.note)}
      ${fld("start_at", t("From"), localInput(m0.start_at ? new Date(m0.start_at) : now), "datetime-local", "required")}${fld("end_at", t("Until"), localInput(m0.end_at ? new Date(m0.end_at) : new Date(now.getTime() + 2 * 3600e3)), "datetime-local", "required")}
      <label class="f"><span>${t("Whole site")}</span><select name="site" style="width:100%"><option value="">-</option>${[...new Set(devs.map(d => d.site))].sort().map(s => html`<option ${s === m0.site ? "selected" : ""}>${s}</option>`)}</select></label>
      <label class="f"><span>${t("Devices")}</span><input id="mflt" placeholder="${t("Type to narrow the list: name, IP or site")}" autocomplete="off" style="margin-bottom:6px"><select name="dev" multiple size="7" style="width:100%">${devs.map(d => html`<option value="${d.id}" ${sel.has(d.id) ? "selected" : ""}>${d.name} · ${d.ip} · ${d.site}</option>`)}</select></label>
      <div class="row" style="grid-column:1/-1;justify-content:flex-end">${m0.id ? html`<button type="button" class="btn dng" id="mdel" style="margin-right:auto">${t("Delete")}</button>` : ""}<button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
  $("#mflt", m).oninput = e => { const q = e.target.value.toLowerCase(); $$("#mf select[name=dev] option", m).forEach(o => o.hidden = !!q && !o.textContent.toLowerCase().includes(q)) };
  $("#mf", m).onsubmit = async e => { e.preventDefault(); const d = new FormData(e.target), b = { name: d.get("name"), note: d.get("note"), site: d.get("site"), start_at: new Date(d.get("start_at")).toISOString(), end_at: new Date(d.get("end_at")).toISOString(), device_ids: d.getAll("dev").map(Number) };
    try { m0.id ? await api("/maintenance/" + m0.id, { method: "PUT", body: b }) : await post("/maintenance", b); m.remove(); toast(t("Saved")); done ? done() : NODE.route() } catch (er) { fail(er) } };
  $("#mdel", m)?.addEventListener("click", () => confirmBox(t("Delete this window?"), async () => { await api("/maintenance/" + m0.id, { method: "DELETE" }).catch(fail); m.remove(); NODE.route() }));
};
NODE.pages.maintenance = async v => {
  const rows = await api("/maintenance"), op = canOp(), C = { active: "degraded", upcoming: "unknown", past: "unknown" };
  v.innerHTML = html`<div class="bar">${op ? html`<button class="btn pri" data-mw="">${ic("plus")}${t("New maintenance window")}</button>` : ""}<span class="mute sm">${t("During a window, no new alerts open for its devices or site. Plan upgrades and reboots here.")}</span></div>
    <div class="tw"><table class="dtab"><thead><tr><th>${t("State")}</th><th>${t("Name")}</th><th>${t("Scope")}</th><th>${t("From")}</th><th>${t("Until")}</th><th class="hide-sm">${t("Note")}</th><th></th></tr></thead><tbody>
    ${rows.map(r => html`<tr class="${r.state === "past" ? "mute" : ""}"><td>${chip(C[r.state], t("mw_" + r.state))}</td><td><b>${r.name}</b><div class="mute sm">${r.created_by}</div></td><td class="sm">${r.site ? t("Site") + ": " + r.site : ""} ${(r.devices || []).slice(0, 6).join(", ")}${(r.devices || []).length > 6 ? " +" + (r.devices.length - 6) : ""}</td>
      <td class="sm nowrap">${new Date(r.start_at).toLocaleString([], { dateStyle: "short", timeStyle: "short", hour12: false })}</td><td class="sm nowrap">${new Date(r.end_at).toLocaleString([], { dateStyle: "short", timeStyle: "short", hour12: false })}</td><td class="hide-sm sm">${r.note}</td>
      <td>${op ? html`<button class="btn sm" data-mw="${r.id}">${t("Edit")}</button>` : ""}</td></tr>`)}</tbody></table></div>${rows.length ? "" : html`<div class="empty">${t("No maintenance windows")}</div>`}`.s;
  $$("[data-mw]", v).forEach(b => b.onclick = () => NODE.maintForm(rows.find(r => r.id == b.dataset.mw)));
};

/* ================= Service map ================= */
NODE.pages.map = async v => {
  const g = await api("/cmdb/graph"), N = Object.fromEntries(g.nodes.map(n => [n.id, n]));
  if (!g.nodes.length) { v.innerHTML = html`<div class="empty">${t("No relations or services yet. Add them in CMDB, Assets.")}</div>`.s; return }
  const cons = {}; g.links.forEach(l => (cons[l.to_dev] = cons[l.to_dev] || []).push(l.from_dev));
  const memo = {}, layer = (id, d = 0) => d > 40 ? 0 : memo[id] ??= (cons[id] || []).reduce((m, c) => Math.max(m, layer(c, d + 1) + 1), 0), cols = {};
  g.nodes.forEach(n => (cols[layer(n.id) + 1] = cols[layer(n.id) + 1] || []).push(n));
  const svcs = [...new Map(g.services.map(s => [s.service_id, s.name]))], W = 190, H = 50, GX = 90, GY = 22, pos = {};
  svcs.forEach(([id], i) => pos["s" + id] = { x: 0, y: i * (H + GY) });
  Object.entries(cols).forEach(([c, ns]) => ns.forEach((n, i) => pos[n.id] = { x: c * (W + GX), y: i * (H + GY) }));
  const w = (Math.max(...Object.keys(cols)) + 1) * (W + GX), h = Math.max(svcs.length, ...Object.values(cols).map(c => c.length)) * (H + GY), col = s => s === "down" ? "var(--red)" : s === "up" ? "var(--green)" : s === "warn" ? "var(--amber)" : "var(--mute)";
  const edge = (a, b, bad, dash) => { const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2, c = (x2 - x1) / 2; return `<path d="M${x1} ${y1}C${x1 + c} ${y1} ${x2 - c} ${y2} ${x2} ${y2}" fill="none" stroke="${bad ? "var(--red)" : "var(--line)"}" stroke-width="${bad ? 2 : 1.5}" ${dash ? 'stroke-dasharray="5 4"' : ""}/>` };
  const svg = `<svg viewBox="-10 -10 ${w + 20} ${h + 20}" width="${w + 20}" height="${h + 20}" role="img" aria-label="${esc(t("Service map"))}">
    ${g.links.map(l => edge(pos[l.from_dev], pos[l.to_dev], N[l.to_dev]?.status === "down")).join("")}${g.services.map(s => edge(pos["s" + s.service_id], pos[s.device_id], N[s.device_id]?.status === "down", true)).join("")}
    ${svcs.map(([id, name]) => `<g transform="translate(${pos["s" + id].x} ${pos["s" + id].y})"><rect width="${W}" height="${H}" rx="25" fill="var(--bg3)" stroke="var(--teal)" stroke-width="1.5"/><text x="${W / 2}" y="${H / 2 + 4}" text-anchor="middle" font-size="13" font-weight="600" fill="var(--ink)">${esc(name.slice(0, 22))}</text></g>`).join("")}
    ${g.nodes.map(n => `<g transform="translate(${pos[n.id].x} ${pos[n.id].y})" class="mapn" data-n="${n.id}" tabindex="0" role="link" aria-label="${esc(n.name)}"><rect width="${W}" height="${H}" rx="10" fill="var(--bg2)" stroke="${col(n.status)}" stroke-width="${n.status === "down" ? 2.5 : 1.5}"/><circle cx="16" cy="${H / 2}" r="6" fill="${col(n.status)}"/>
      <text x="30" y="21" font-size="13" font-weight="600" fill="var(--ink)">${esc(n.name.slice(0, 20))}</text><text x="30" y="38" font-size="11" fill="var(--mute)">${esc(t("cat_" + n.category))} · ${esc(t(n.criticality))}</text></g>`).join("")}</svg>`;
  v.innerHTML = html`<div class="bar"><span class="mute sm">${t("Left to right: services, then the devices that serve them, then what those devices depend on. A red line means the device on its right is down.")}</span></div><div class="card" style="overflow:auto">${raw(svg)}</div>`.s;
  $$("[data-n]", v).forEach(n => { n.style.cursor = "pointer"; n.onclick = () => location.hash = "#/device/" + n.dataset.n; n.onkeydown = e => { if (e.key === "Enter") n.onclick() } });
};

/* Merge Services List + Service Map under Inventory -> Services */
if (NODE.pages.services) {
  const _origServices = NODE.pages.services;
  NODE.pages.services = async (v, r) => {
    let mode = r?.q?.get("view") === "map" ? "map" : "list";
    const draw = async () => {
      v.innerHTML = html`<div class="bar"><div class="seg"><label><input type="radio" name="svm" value="list" ${mode === "list" ? "checked" : ""}><i>${t("Services List")}</i></label><label><input type="radio" name="svm" value="map" ${mode === "map" ? "checked" : ""}><i>${t("Service Map")}</i></label></div></div><div id="svb"></div>`.s;
      $$("[name=svm]", v).forEach(x => x.onchange = () => { mode = x.value; draw() });
      const box = $("#svb", v);
      await (mode === "map" ? NODE.pages.map(box, r) : _origServices(box, r));
    };
    await draw();
  };
}

Object.assign(NODE.ID, {
  "Filter": "Filter", "Apply": "Terapkan", "Reset": "Atur ulang", "selected": "dipilih", "Select all": "Pilih semua", "Enable": "Aktifkan", "Disable": "Nonaktifkan", "Set site": "Ubah lokasi", "Add tag": "Tambah tag", "Remove tag": "Hapus tag",
  "Maintenance": "Pemeliharaan", "Delete": "Hapus", "New site name": "Nama lokasi baru", "Tag": "Tag", "Tags": "Tag", "Monitoring": "Pemantauan", "With alerts": "Ada alert", "Name, IP, vendor, model": "Nama, IP, vendor, model", "devices changed": "perangkat diubah",
  "alerts changed": "alert diubah", "State": "Status", "Active": "Aktif", "Resolved": "Selesai", "All": "Semua", "With ticket": "Ada tiket", "Without ticket": "Tanpa tiket", "Alert, device or error code": "Alert, perangkat atau kode error",
  "New maintenance window": "Jendela pemeliharaan baru", "Edit maintenance window": "Ubah jendela pemeliharaan", "From": "Dari", "Until": "Sampai", "Whole site": "Seluruh lokasi", "Scope": "Cakupan", "mw_active": "Berjalan", "mw_upcoming": "Akan datang", "mw_past": "Selesai",
  "No maintenance windows": "Belum ada jendela pemeliharaan", "Service map": "Peta layanan", "Map": "Peta", "Delete this window?": "Hapus jendela ini?", "Import CSV": "Impor CSV", "Select": "Pilih",
  "No new alerts open for the chosen devices or site during the window.": "Tidak ada alert baru untuk perangkat atau lokasi terpilih selama jendela ini.",
  "During a window, no new alerts open for its devices or site. Plan upgrades and reboots here.": "Selama jendela berjalan, alert baru tidak dibuka untuk perangkat atau lokasinya. Rencanakan upgrade dan reboot di sini.",
  "Interfaces up": "Interface aktif", "Interfaces down": "Interface mati", "Interfaces off": "Interface dimatikan", "In maintenance": "Sedang dipelihara", "Busiest interfaces": "Interface tersibuk", "Interfaces with errors": "Interface dengan error", "Latest events": "Event terbaru",
});
Object.assign(NODE.ID, { "Set SNMP credential": "Atur kredensial SNMP", "SNMP credential": "Kredensial SNMP", "Set SSH credential": "Atur kredensial SSH", "SSH credential": "Kredensial SSH", "Set OS profile": "Atur profil OS", "OS profile": "Profil OS", "credential": "kredensial", "Create a credential of this type first (Admin, Credentials)": "Buat kredensial jenis ini dulu (Admin, Credentials)", "Create an SNMP credential first (Admin, Credentials)": "Buat kredensial SNMP dulu (Admin, Credentials)", "Type to narrow the list: name, IP or site": "Ketik untuk mempersempit daftar: nama, IP atau lokasi" });
Object.assign(NODE.ID, {
  "More filters": "Filter lain", "All severities": "Semua tingkat", "With or without ticket": "Dengan atau tanpa tiket", "Monitored or not": "Dipantau atau tidak", "With or without alerts": "Dengan atau tanpa alert", "All types": "Semua jenis", "of": "dari",
  "Down": "Mati", "Up": "Aktif", "Warning": "Peringatan", "Critical": "Kritis", "Info": "Info", "Open": "Terbuka", "Open terminal": "Buka terminal", "Test connection": "Tes koneksi", "Full page": "Halaman lengkap", "Checked": "Dicek", "Checked with": "Dicek dengan",
  "Open alerts": "Alert terbuka", "None": "Tidak ada", "Recent changes": "Perubahan terakhir", "Recent changes on this device": "Perubahan terakhir di perangkat ini", "Testing": "Mengetes", "No answer from this device": "Perangkat tidak menjawab", "Reachable": "Terjangkau", "SNMP does not answer, so only ping is used": "SNMP tidak menjawab, jadi hanya ping yang dipakai",
  "High certainty": "Kepastian tinggi", "Medium certainty": "Kepastian sedang", "Low certainty, check on site": "Kepastian rendah, cek di lokasi", "All alerts": "Semua alert", "What to do": "Yang perlu dilakukan", "Affected": "Terdampak", "Affected devices": "Perangkat terdampak", "Acknowledged by": "Diakui oleh", "Related alerts": "Alert terkait", "related": "terkait",
  "Caused this alert": "Penyebab alert ini", "Caused by this alert": "Akibat alert ini", "No active alerts": "Tidak ada alert aktif", "No alerts match these filters": "Tidak ada alert yang cocok dengan filter", "Diagnostics": "Diagnostik", "Acknowledged": "Diakui", "Started": "Mulai",
});
