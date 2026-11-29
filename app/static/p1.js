/* Overview, devices, device detail, alerts, insights */
const sevOrder = { critical: 0, warning: 1, info: 2 };
const dstat = d => d.enabled ? chip(d.status) : chip("unknown", t("disabled"));
const siteQ = () => S.site ? "?site=" + encodeURIComponent(S.site) : "";

function insightRow(i, compact) {
  const d = i.detail || {};
  return html`<div class="item"><span class="sev ${i.severity}"></span><div class="bd"><div class="ti">${d.code ? ax({ code: d.code, p: d.p }) : i.title}</div>
    <div class="me">${i.device ? html`<a href="#/device/${i.device_id}">${i.device}</a> · ` : ""}${t("kind_" + i.kind)} · ${ago(i.last_seen)}</div>
    ${compact ? "" : html`<div class="an"><div class="cause">${t("Confidence")}: ${Math.round((d.confidence || 0) * 100)}%</div>
      ${(d.evidence || []).length ? html`<h4>${t("Evidence")}</h4><ul>${d.evidence.map(e => html`<li>${ax(e)}</li>`)}</ul>` : ""}
      ${(d.actions || []).length ? html`<h4>${t("Suggested actions")}</h4><ul>${d.actions.map(e => html`<li>${ax(e)}</li>`)}</ul>` : ""}
      ${d.impact?.names ? html`<h4>${t("Impact")}</h4><div class="sm">${d.impact.names.slice(0, 12).join(", ")}${d.impact.names.length > 12 ? "…" : ""}</div>` : ""}</div>`}</div></div>`;
}

NODE.pages.insights = async v => {
  const rows = (await api("/insights")).sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);
  const kinds = ["all", ...new Set(rows.map(r => r.kind))]; let f = "all";
  const draw = () => {
    const list = rows.filter(r => f === "all" || r.kind === f);
    v.innerHTML = html`<div class="bar"><div class="tabs" style="margin:0;border:0">${kinds.map(k => html`<button class="${k === f ? "on" : ""}" data-k="${k}">${k === "all" ? t("All") : t("kind_" + k)}</button>`)}</div>
      <button class="btn sm right" id="rn">${ic("refresh")}${t("Analyze now")}</button></div>
      <div class="card">${list.length ? list.map(r => insightRow(r)) : html`<div class="empty">${t("Nothing stands out right now")}</div>`}</div>`.s;
    $$("[data-k]", v).forEach(b => b.onclick = () => { f = b.dataset.k; draw() });
    $("#rn", v).onclick = async () => { try { await post("/insights/run"); toast(t("Analysis finished")); NODE.route() } catch (e) { fail(e) } };
  };
  draw();
};

async function deviceForm(d) {
  const [cr, pr] = await Promise.all([api("/admin/credentials"), api("/profiles")]); d = d || {};
  const opt = (arr, cur, f = x => x) => arr.map(x => html`<option value="${f(x)[0]}" ${String(f(x)[0]) === String(cur) ? "selected" : ""}>${f(x)[1]}</option>`);
  const m = modal(html`<h3>${d.id ? t("Edit device") : t("Add device")}</h3><form id="df" style="margin-top:12px" class="grid g2">
    <label class="f"><span>${t("Name")}</span><input name="name" required value="${d.name || ""}"></label><label class="f"><span>IP / ${t("host")}</span><input name="ip" required value="${d.ip || ""}"></label>
    <label class="f"><span>${t("Device type")}</span><select name="category" id="dcat" style="width:100%">${opt(Object.keys(NODE.CATS), d.category || "network", x => [x, t("cat_" + x)])}</select></label>
    <label class="f"><span>${t("Role")}</span><select name="role" id="drole" style="width:100%"></select></label>
    <label class="f"><span>${t("Alive check port")} <small class="mute">(${t("for devices that drop ping")})</small></span><input name="check_port" type="number" value="${d.check_port ?? ""}" placeholder="3389 / 554 / 1883"></label>
    <label class="f"><span>RDP port</span><input name="rdp_port" type="number" value="${d.rdp_port || 3389}"></label>
    <label class="f"><span>VLAN</span><input name="vlan" type="number" min="1" max="4094" value="${d.vlan ?? ""}"></label><label class="f"><span>MAC</span><input name="mac" value="${d.mac || ""}"></label>
    <label class="f"><span>${t("Site")}</span><input name="site" list="dsites" value="${d.site || "Default"}"><datalist id="dsites">${(S.sites || []).map(x => html`<option value="${x}"></option>`)}</datalist></label>
    <label class="f"><span>${t("OS profile")}</span><select name="os_profile" style="width:100%">${opt(pr, d.os_profile || "generic", x => [x.key, x.name])}</select></label>
    <label class="f"><span>${t("Vendor")} / ${t("Model")}</span><input name="vendor" value="${d.vendor || ""}"></label>
    <label class="f"><span>SNMP</span><select name="snmp_cred" style="width:100%"><option value="">-</option>${opt(cr.filter(c => c.kind === "snmp"), d.snmp_cred, x => [x.id, x.name])}</select></label>
    <label class="f"><span>SSH</span><select name="ssh_cred" style="width:100%"><option value="">-</option>${opt(cr.filter(c => c.kind === "ssh"), d.ssh_cred, x => [x.id, x.name])}</select></label>
    <label class="f"><span>SSH port</span><input name="ssh_port" type="number" value="${d.ssh_port || 22}"></label><label class="f"><span>Telnet port</span><input name="telnet_port" type="number" value="${d.telnet_port || 23}"></label>
    <label class="f"><span>Web URL</span><input name="web_url" value="${d.web_url || ""}"></label><label class="f"><span>${t("Notes")}</span><input name="notes" value="${d.notes || ""}"></label>
    <div class="row" style="grid-column:1/-1;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
  const roles = () => { const c = $("#dcat", m).value; $("#drole", m).innerHTML = NODE.CATS[c].map(x => `<option value="${x}" ${x === d.role ? "selected" : ""}>${esc(t("role_" + x))}</option>`).join("") };
  $("#dcat", m).onchange = roles; roles();
  $("#df", m).onsubmit = async e => {
    e.preventDefault(); const b = Object.fromEntries(new FormData(e.target));
    ["snmp_cred", "ssh_cred", "check_port", "vlan"].forEach(k => b[k] = b[k] ? +b[k] : null); ["ssh_port", "telnet_port", "rdp_port"].forEach(k => b[k] = +b[k]);
    try { d.id ? await api("/devices/" + d.id, { method: "PATCH", body: b }) : await post("/devices", b); m.remove(); toast(t("Saved")); NODE.route() } catch (er) { fail(er) }
  };
}
NODE.deviceForm = deviceForm;
NODE.ACT.addDev = () => deviceForm();
NODE.ACT.scan = () => { location.hash = "#/discovery" };

NODE.pages.device = async (v, r) => {
  const id = +r.arg[0]; let key = "cpu", hrs = 24;
  const draw = async () => {
    const [d, keys, series, cpuS, memS, pingS, sensors, timeline, peers] = await Promise.all([
      api("/devices/" + id), api(`/devices/${id}/metric-keys`),
      api(`/devices/${id}/metrics?key=${encodeURIComponent(key)}&hours=${hrs}`),
      api(`/devices/${id}/metrics?key=cpu&hours=1`), api(`/devices/${id}/metrics?key=mem&hours=1`), api(`/devices/${id}/metrics?key=ping_ms&hours=1`),
      api(`/devices/${id}/sensors`).catch(() => []),
      api(`/devices/${id}/timeline?hours=24`).catch(() => ({ items: [] })),
      api("/devices").catch(() => []),
    ]);
    if (!v.isConnected) return;
    const cpu = cpuS.at(-1)?.v, mem = memS.at(-1)?.v, ping = pingS.at(-1)?.v;
    const isBps = /:(in|out)$|bps/.test(key), isPct = /cpu|mem|util|up$/.test(key);
    const op = S.user.role !== "viewer", web = NODE.safeHref(d.web_url);
    const ttl = $("#ttl"); if (ttl) ttl.textContent = `${t("Devices")} › ${d.name}`;
    const sibs = (peers || []).filter(x => x.site === d.site).sort((a, b) => a.name.localeCompare(b.name));
    v.innerHTML = html`<div class="bar"><a class="btn sm" href="#/devices">← ${t("Devices")}</a>
      ${sibs.length > 1 ? html`<select id="dsw" aria-label="${t("Switch device")}" style="max-width:260px">${sibs.map(x => html`<option value="${x.id}" ${x.id === id ? "selected" : ""}>${x.name} (${x.ip})</option>`)}</select>` : ""}<span class="sp"></span>
      ${op && menuOk("ssh") ? html`<a class="btn sm pri" href="#/ssh/${id}?proto=ssh">SSH</a>` : ""}
      ${op && menuOk("desktop") ? html`<a class="btn sm" href="#/desktop?device=${id}">${t("Remote desktop")}</a>` : ""}
      ${op ? html`<div class="dd"><button class="btn sm" id="dact" type="button">${t("Actions")} ▾</button><div class="ddm" id="dam" hidden>
        <button type="button" data-poll>${ic("refresh")} ${t("Poll now")}</button>
        <button type="button" data-facts>${ic("inv")} ${t("Capture Facts (RO)")}</button>
        ${menuOk("ssh") ? html`<a href="#/ssh/${id}?proto=telnet">Telnet</a>` : ""}
        ${menuOk("remote") ? html`<a href="#/remote?device=${id}">${t("Tools")}</a>` : ""}
        <a href="/api/devices/${id}/rdp">${t("RDP file")}</a>
        ${web ? html`<a href="${web}" target="_blank" rel="noopener">Web UI ↗</a>` : ""}
        ${S.user.role === "admin" ? html`<div class="sep"></div><button type="button" data-edit>${t("Edit")}</button><button type="button" data-del style="color:var(--red)">${t("Delete")}</button>` : ""}
      </div></div>` : ""}</div>
    <div class="card"><div class="row"><h2>${d.name}</h2>${dstat(d)}${score(d.health)}<span class="mute">${t("cat_" + d.category)} · ${t("role_" + d.role)} · <span class="mono">${d.ip}</span>${d.vlan ? " · VLAN " + d.vlan : ""} · ${d.vendor} ${d.model} · ${d.site}</span></div>
    <div class="grid g4" style="margin-top:14px"><div class="card">${NODE.dialGauge(cpu, "CPU", { max: 100, unit: "%", warn: 80, crit: 92 })}</div>
      <div class="card">${NODE.dialGauge(mem, t("Memory"), { max: 100, unit: "%", warn: 85, crit: 95 })}</div>
      <div class="card">${NODE.dialGauge(ping, t("Latency"), { max: 200, unit: "ms", warn: 80, crit: 150 })}</div>
      <div class="card tile"><span class="k">${t("Uptime")}</span><span class="v" style="font-size:calc(22px*var(--fs))">${d.uptime_s ? Math.floor(d.uptime_s / 86400) + " " + t("days") : "-"}</span><span class="s">${t("Last seen")} ${ago(d.last_seen)}</span><span class="s mono" style="word-break:break-all">${d.sys_descr || ""}</span></div></div></div>
    <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Metrics")}</h3><select id="mk" class="right">${keys.map(k => html`<option ${k === key ? "selected" : ""}>${k}</option>`)}</select>
      <select id="hr">${[[1, "1h"], [6, "6h"], [24, "24h"], [168, "7d"], [336, "14d"]].map(([h, l]) => html`<option value="${h}" ${h === hrs ? "selected" : ""}>${l}</option>`)}</select></div>
      ${chartSvg(series, isBps ? { bps: true, fmt: bps } : isPct ? { max: 100, unit: "%" } : {})}</div>
    ${sensors.length ? (() => {
      const dials = sensors.filter(s => s.kind === "temp" || s.kind === "fan").slice(0, 4);
      const others = sensors.filter(s => !dials.includes(s));
      return html`<div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Hardware & Optical Sensors")}</h3><span class="mute sm right">${sensors.length} ${t("sensors")}</span></div>
        ${dials.length ? html`<div class="grid g4" style="margin-bottom:${others.length ? "12px" : "0"}">${dials.map(s => html`<div class="card">${NODE.dialGauge(s.value, s.name, s.kind === "temp" ? { max: 90, unit: s.unit || "°C", warn: 60, crit: 75 } : { max: 10000, unit: s.unit || "RPM", warn: 7500, crit: 9000 })}</div>`)}</div>` : ""}
        ${others.length ? html`<div class="tw"><table><thead><tr><th>${t("Sensor")}</th><th>${t("Type")}</th><th>${t("Value")}</th><th>${t("Status")}</th><th>${t("Updated")}</th></tr></thead><tbody>
          ${others.map(s => html`<tr><td><b>${s.name}</b></td><td class="mute">${s.kind}</td><td class="mono">${s.value != null ? num(s.value, 2) + " " + s.unit : "-"}</td><td>${chip(s.status === "ok" ? "up" : s.status === "warn" ? "warning" : "down", s.status)}</td><td class="mute sm">${ago(s.updated_at)}</td></tr>`)}
        </tbody></table></div>` : ""}</div>`;
    })() : ""}
    ${d.alerts.length || d.insights.length ? html`<div class="grid g2" style="margin-top:14px"><div class="card"><div class="hd"><h3>${t("Alerts")}</h3></div>${d.alerts.filter(a => a.state !== "resolved").map(a => html`<div class="item"><span class="sev ${a.severity}"></span><div class="bd"><div class="ti">${a.title}</div><div class="me">${ago(a.opened_at)}</div>${analysis(a.analysis)}</div></div>`)}${d.alerts.every(a => a.state === "resolved") ? html`<div class="empty">${t("All clear")}</div>` : ""}</div>
    <div class="card"><div class="hd"><h3>${t("Insights")}</h3></div>${d.insights.length ? d.insights.map(i => insightRow({ ...i, device_id: id, device: "", kind: "", last_seen: null }, true)) : html`<div class="empty">${t("Nothing stands out right now")}</div>`}</div></div>` : ""}
    <div class="grid g2" style="margin-top:14px"><div class="card"><div class="hd"><h3>${t("Neighbours")}</h3></div><div class="tw"><table><thead><tr><th>${t("Local port")}</th><th>${t("Neighbour")}</th><th>${t("Remote port")}</th></tr></thead><tbody>${d.links.map(l => html`<tr><td>${l.local_port}</td><td>${l.peer}</td><td>${l.peer_port}</td></tr>`)}</tbody></table></div></div>
      <div class="card"><div class="hd"><h3>${t("Incident & Change Timeline (24h)")}</h3><span class="mute sm right">${(timeline.items || []).length} ${t("events")}</span></div>
        ${(timeline.items || []).length ? html`<div style="max-height:240px;overflow:auto">${timeline.items.slice(0, 20).map(e => html`<div class="row sm" style="margin:5px 0;align-items:flex-start"><span class="chip c-${e.severity === "critical" ? "down" : e.severity === "warning" ? "warning" : "unknown"}" style="min-width:54px;justify-content:center">${e.kind}</span><span class="mute nowrap">${ago(e.ts)}</span><span style="flex:1">${e.title}</span></div>`)}</div>` : html`<div class="empty">${t("No recent events")}</div>`}</div></div>
    <div id="ifc"></div>`.s;
    NODE.ifCard($("#ifc", v), d);
    $("#mk", v).onchange = e => { key = e.target.value; draw() }; $("#hr", v).onchange = e => { hrs = +e.target.value; draw() };
    $("#dsw", v)?.addEventListener("change", e => { location.hash = "#/device/" + e.target.value });
    $("#dact", v)?.addEventListener("click", e => { e.stopPropagation(); $("#dam", v).hidden = !$("#dam", v).hidden });
    document.addEventListener("click", () => { const dm = $("#dam", v); if (dm) dm.hidden = true }, { once: true });
    $("[data-poll]", v)?.addEventListener("click", async () => { await post(`/devices/${id}/poll`).catch(fail); draw() });
    $("[data-facts]", v)?.addEventListener("click", async () => {
      try {
        const r = await post(`/devices/${id}/capture-facts`);
        const flds = Object.keys(r.updated || {});
        toast(`${t("Facts captured")} (${(r.sources || []).join(", ") || "none"}): ${flds.length ? flds.join(", ") : "no new fields"}, +${r.vlans_added || 0} VLANs`);
        draw();
      } catch (er) { fail(er) }
    });
    $("[data-edit]", v)?.addEventListener("click", () => deviceForm(d));
    $("[data-del]", v)?.addEventListener("click", () => confirmBox(t("Delete this device and its history?"), async () => { await api("/devices/" + id, { method: "DELETE" }).catch(fail); location.hash = "#/devices" }));
  };
  await draw(); every(30, draw);
};
