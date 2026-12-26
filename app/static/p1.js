/* Overview, devices, device detail, alerts, insights */
const sevOrder = { critical: 0, warning: 1, info: 2 };
const dstat = d => d.enabled ? chip(d.status) : chip("unknown", t("disabled"));
const siteQ = () => S.site ? "?site=" + encodeURIComponent(S.site) : "";

function insightRow(i, compact) {
  const d = i.detail || {};
  return html`<div class="item"><span class="sev ${i.severity}"></span><div class="bd"><div class="ti">${d.code ? ax({ code: d.code, p: d.p }) : i.title}</div>
    ${i.device || i.kind || i.last_seen ? html`<div class="me">${i.device ? html`<a href="#/device/${i.device_id}">${i.device}</a> · ` : ""}${[i.kind ? t("kind_" + i.kind) : "", i.last_seen ? ago(i.last_seen) : ""].filter(Boolean).join(" · ")}</div>` : ""}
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

function snmpField(curId, creds) {
  const snmpCreds = (creds || []).filter(c => c.kind === "snmp");
  const isAdmin = S.user?.role === "admin";
  return html`<div class="snmp-box" data-snmp-wrap>
    <div class="snmp-top">
      <label class="f" style="flex:1;margin:0">
        <span>SNMP <small class="mute">(${t("CPU, memory, interfaces & topology")})</small></span>
        <select name="snmp_cred" data-snmp-sel style="width:100%">
          <option value="">— ${t("No SNMP (ping / port only)")} —</option>
          ${snmpCreds.map(c => html`<option value="${c.id}" ${String(c.id) === String(curId || "") ? "selected" : ""}>${c.name}</option>`)}
          ${isAdmin ? html`<option value="__new__">${t("+ Create new SNMP credential…")}</option>` : ""}
        </select>
      </label>
      <button type="button" class="btn sm" data-snmp-test style="align-self:flex-end;min-height:36px">${ic("radar")}${t("Test SNMP")}</button>
    </div>
    <div class="snmp-res hide" data-snmp-res></div>
    ${isAdmin ? html`<div class="snmp-new hide" data-snmp-new>
      <div class="snmp-grid">
        <label class="f"><span>${t("SNMP version")}</span>
          <select data-sf="version" style="width:100%"><option value="2c" selected>v2c</option><option value="1">v1</option><option value="3">v3</option></select>
        </label>
        <label class="f"><span>${t("SNMP port")}</span><input data-sf="port" type="number" min="1" max="65535" value="161" placeholder="161"></label>
        <label class="f"><span>${t("Credential name")} <small class="mute">(${t("optional")})</small></span><input data-sf="cred_name" placeholder="SNMP v2c (public)"></label>
      </div>
      <div class="snmp-v2" data-snmp-v2>
        <label class="f"><span>${t("Community string")}</span><input data-sf="community" placeholder="public" autocomplete="off"></label>
      </div>
      <div class="snmp-v3 hide" data-snmp-v3>
        <div class="snmp-grid2">
          <label class="f"><span>${t("SNMPv3 user")}</span><input data-sf="user" placeholder="snmpuser" autocomplete="off"></label>
          <label class="f"><span>${t("Security level")}</span>
            <select data-sf="level" style="width:100%"><option value="authPriv">authPriv</option><option value="authNoPriv">authNoPriv</option><option value="noAuthNoPriv">noAuthNoPriv</option></select>
          </label>
        </div>
        <div class="snmp-grid2" data-snmp-auth>
          <label class="f"><span>${t("Auth protocol")}</span>
            <select data-sf="auth_proto" style="width:100%"><option value="SHA">SHA</option><option value="SHA-256">SHA-256</option><option value="SHA-512">SHA-512</option><option value="MD5">MD5</option></select>
          </label>
          <label class="f"><span>${t("Auth password")}</span><input data-sf="auth_pass" type="password" autocomplete="new-password"></label>
        </div>
        <div class="snmp-grid2" data-snmp-priv>
          <label class="f"><span>${t("Priv protocol")}</span>
            <select data-sf="priv_proto" style="width:100%"><option value="AES">AES</option><option value="AES-256">AES-256</option><option value="AES-192">AES-192</option><option value="DES">DES</option></select>
          </label>
          <label class="f"><span>${t("Priv password")}</span><input data-sf="priv_pass" type="password" autocomplete="new-password"></label>
        </div>
      </div>
    </div>` : ""}
  </div>`;
}

function bindSnmpField(root) {
  const wrap = $("[data-snmp-wrap]", root);
  if (!wrap) return { resolve: async () => null };
  const sel = $("[data-snmp-sel]", wrap), box = $("[data-snmp-new]", wrap), resEl = $("[data-snmp-res]", wrap), testBtn = $("[data-snmp-test]", wrap);
  const gf = k => $(`[data-sf="${k}"]`, wrap);

  const readNewCred = () => {
    const version = gf("version")?.value || "2c";
    const portVal = (gf("port")?.value || "").trim();
    const cred = { version };
    if (portVal && +portVal !== 161) cred.port = +portVal;
    if (version === "3") {
      cred.user = (gf("user")?.value || "").trim();
      cred.level = gf("level")?.value || "authPriv";
      if (cred.level !== "noAuthNoPriv") {
        cred.auth_proto = gf("auth_proto")?.value || "SHA";
        cred.auth_pass = gf("auth_pass")?.value || "";
      }
      if (cred.level === "authPriv") {
        cred.priv_proto = gf("priv_proto")?.value || "AES";
        cred.priv_pass = gf("priv_pass")?.value || "";
      }
    } else {
      cred.community = (gf("community")?.value || "").trim();
    }
    return cred;
  };

  const sync = () => {
    const isNew = sel.value === "__new__";
    if (box) box.classList.toggle("hide", !isNew);
    if (isNew && box) {
      const v3 = gf("version").value === "3";
      $("[data-snmp-v2]", box).classList.toggle("hide", v3);
      $("[data-snmp-v3]", box).classList.toggle("hide", !v3);
      if (v3) {
        const lvl = gf("level").value;
        $("[data-snmp-auth]", box).classList.toggle("hide", lvl === "noAuthNoPriv");
        $("[data-snmp-priv]", box).classList.toggle("hide", lvl !== "authPriv");
      }
    }
    testBtn.disabled = !sel.value;
  };
  sel.addEventListener("change", () => { resEl.classList.add("hide"); sync() });
  gf("version")?.addEventListener("change", sync);
  gf("level")?.addEventListener("change", sync);
  sync();

  testBtn.onclick = async () => {
    const host = ($("[name=ip]", root)?.value || "").trim();
    if (!host) return toast(t("Enter IP / host first"), true);
    const body = { host };
    if (sel.value === "__new__") {
      const cred = readNewCred();
      if (cred.version !== "3" && !cred.community) return toast(t("Enter SNMP community string"), true);
      if (cred.version === "3" && !cred.user) return toast(t("Enter SNMPv3 username"), true);
      body.cred = cred;
    } else if (sel.value) {
      body.cred_id = +sel.value;
    } else {
      return;
    }
    testBtn.disabled = true;
    resEl.className = "snmp-res";
    resEl.textContent = t("Testing SNMP") + "…";
    try {
      const r = await post("/snmp/test", body);
      resEl.className = "snmp-res ok";
      const info = [r.sys_name, (r.sys_descr || "").slice(0, 90)].filter(Boolean).join(" · ");
      resEl.textContent = `✓ ${t("SNMP connected")}${info ? " — " + info : ""}`;
      const nameInp = $("[name=name]", root);
      if (nameInp && !nameInp.value.trim() && r.sys_name) nameInp.value = r.sys_name;
    } catch (er) {
      resEl.className = "snmp-res err";
      resEl.textContent = `✕ ${er.message}`;
    } finally {
      testBtn.disabled = !sel.value;
    }
  };

  return {
    async resolve() {
      if (!sel.value) return null;
      if (sel.value !== "__new__") return +sel.value;
      const cred = readNewCred();
      if (cred.version !== "3" && !cred.community) throw new Error(t("Enter SNMP community string"));
      if (cred.version === "3" && !cred.user) throw new Error(t("Enter SNMPv3 username"));
      const customName = (gf("cred_name")?.value || "").trim();
      const autoName = cred.version === "3"
        ? `SNMP v3 (${cred.user}${cred.port ? ":" + cred.port : ""})`
        : `SNMP v${cred.version} (${cred.community}${cred.port ? ":" + cred.port : ""})`;
      const saved = await post("/admin/credentials", { name: customName || autoName, kind: "snmp", data: cred });
      return saved.id;
    },
  };
}
NODE.snmpField = snmpField;
NODE.bindSnmpField = bindSnmpField;

async function deviceForm(d) {
  const [cr, pr, sites] = await Promise.all([api("/admin/credentials"), api("/profiles"), loadSites()]); d = d || {};
  const opt = (arr, cur, f = x => x) => arr.map(x => html`<option value="${f(x)[0]}" ${String(f(x)[0]) === String(cur) ? "selected" : ""}>${f(x)[1]}</option>`);
  const m = modal(html`<h3>${d.id ? t("Edit device") : t("Add device")}</h3><form id="df" style="margin-top:12px" class="grid g2">
    <label class="f"><span>${t("Name")}</span><input name="name" required value="${d.name || ""}"></label><label class="f"><span>IP / ${t("host")}</span><input name="ip" required value="${d.ip || ""}"></label>
    <label class="f"><span>${t("Device type")}</span><select name="category" id="dcat" style="width:100%">${opt(Object.keys(NODE.CATS), d.category || "network", x => [x, t("cat_" + x)])}</select></label>
    <label class="f"><span>${t("Role")}</span><select name="role" id="drole" style="width:100%"></select></label>
    <label class="f"><span>${t("Alive check port")} <small class="mute">(${t("for devices that drop ping")})</small></span><input name="check_port" type="number" value="${d.check_port ?? ""}" placeholder="3389 / 554 / 1883"></label>
    <label class="f"><span>RDP port</span><input name="rdp_port" type="number" value="${d.rdp_port || 3389}"></label>
    <label class="f"><span>VLAN</span><input name="vlan" type="number" min="1" max="4094" value="${d.vlan ?? ""}"></label><label class="f"><span>MAC</span><input name="mac" value="${d.mac || ""}"></label>
    ${siteField(d.id ? d.site : (S.site || ""), { list: sites })}
    <label class="f"><span>${t("OS profile")}</span><select name="os_profile" style="width:100%">${opt(pr, d.os_profile || "generic", x => [x.key, x.name])}</select></label>
    <label class="f"><span>${t("Vendor")} / ${t("Model")}</span><input name="vendor" value="${d.vendor || ""}"></label>
    <div class="f" style="grid-column:1/-1">
      <span>SSH</span>
      <div class="row" style="gap:8px;flex-wrap:nowrap">
        <select name="ssh_cred" id="dssh" style="flex:1;min-width:0"><option value="">-</option>${opt(cr.filter(c => c.kind === "ssh"), d.ssh_cred, x => [x.id, x.name])}</select>
        <button type="button" class="btn sm" id="dsshTest" style="flex:none" ${d.ssh_cred ? "" : "disabled"}>${t("Test SSH")}</button>
        ${d.id && S.user.role === "admin" ? html`<button type="button" class="btn sm" id="dhkReset" style="flex:none" title="${t("Use this after the device was replaced or reinstalled")}">${t("Reset host key")}</button>` : ""}
      </div>
      <div class="snmp-res hide" id="dsshRes"></div>
    </div>
    ${snmpField(d.snmp_cred, cr)}
    <label class="f"><span>SSH port</span><input name="ssh_port" type="number" value="${d.ssh_port || 22}"></label><label class="f"><span>Telnet port</span><input name="telnet_port" type="number" value="${d.telnet_port || 23}"></label>
    <label class="f"><span>Web URL</span><input name="web_url" value="${d.web_url || ""}"></label><label class="f"><span>${t("Notes")}</span><input name="notes" value="${d.notes || ""}"></label>
    <div class="row" style="grid-column:1/-1;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
  bindSiteField(m);
  const snmpCtrl = bindSnmpField(m);
  const sshSel = $("#dssh", m), sshTestBtn = $("#dsshTest", m), sshResEl = $("#dsshRes", m);
  if (sshSel && sshTestBtn && sshResEl) {
    sshSel.addEventListener("change", () => { sshResEl.classList.add("hide"); sshTestBtn.disabled = !sshSel.value });
    sshTestBtn.onclick = async () => {
      const host = ($("[name=ip]", m)?.value || "").trim();
      const port = +($("[name=ssh_port]", m)?.value || 22);
      if (!host) return toast(t("Enter IP / host first"), true);
      if (!sshSel.value) return;
      sshTestBtn.disabled = true;
      sshResEl.className = "snmp-res";
      sshResEl.textContent = t("Testing SSH") + "…";
      try {
        const r = await post("/ssh/test", { host, port, cred_id: +sshSel.value, device_id: d.id || null });
        sshResEl.className = "snmp-res ok";
        const info = [r.username ? `user: ${r.username}` : "", r.latency_ms != null ? `${r.latency_ms} ms` : "", r.banner || ""].filter(Boolean).join(" · ");
        sshResEl.textContent = `✓ ${t("SSH connected")}${info ? " — " + info : ""}`;
      } catch (er) {
        sshResEl.className = "snmp-res err";
        sshResEl.textContent = `✕ ${er.message}`;
      } finally {
        sshTestBtn.disabled = !sshSel.value;
      }
    };
  }
  if ($("#dhkReset", m)) $("#dhkReset", m).onclick = () => confirmBox(t("Forget the saved SSH host key of this device? The next connection will trust the key it presents."), async () => {
    const r = await post(`/devices/${d.id}/reset-hostkey`); toast(r.had_key ? t("Host key reset") : t("No host key was saved"));
  });
  const roles = () => { const c = $("#dcat", m).value; $("#drole", m).innerHTML = NODE.CATS[c].map(x => `<option value="${x}" ${x === d.role ? "selected" : ""}>${esc(t("role_" + x))}</option>`).join("") };
  $("#dcat", m).onchange = roles; roles();
  $("#df", m).onsubmit = async e => {
    e.preventDefault(); const b = Object.fromEntries(new FormData(e.target));
    b.site = (b.site || "").trim();
    ["ssh_cred", "check_port", "vlan"].forEach(k => b[k] = b[k] ? +b[k] : null); ["ssh_port", "telnet_port", "rdp_port"].forEach(k => b[k] = +b[k]);
    try {
      b.snmp_cred = await snmpCtrl.resolve();
      const saved = d.id ? await api("/devices/" + d.id, { method: "PATCH", body: b }) : await post("/devices", b);
      const devId = d.id || saved?.id;
      if (devId && b.snmp_cred) post("/devices/" + devId + "/poll").catch(() => { });
      S.metaAt = 0; m.remove(); toast(t("Saved")); NODE.route();
    } catch (er) { fail(er) }
  };
}
NODE.deviceForm = deviceForm;
NODE.ACT.addDev = () => deviceForm();
NODE.ACT.scan = () => { location.hash = "#/discovery" };

NODE.pages.device = async (v, r) => {
  const id = +r.arg[0]; let key = "", hrs = 24;
  const KEYS = { cpu: "CPU", mem: t("Memory"), ping_ms: t("Latency"), loss: t("Packet loss"), up: t("Availability") }, keyName = k => KEYS[k] || k.replace(/^if:(.+):(in|out|util)$/, (_, p, d) => `${shortPort(p)} · ${{ in: t("In"), out: t("Out"), util: t("Utilisation") }[d]}`);
  const draw = async () => {
    const keys = (await api(`/devices/${id}/metric-keys`)).filter(k => !/^nic:|^if:.*:(err|disc)/.test(k)).sort((a, b) => (b in KEYS) - (a in KEYS) || a.localeCompare(b, undefined, { numeric: true }));
    if (!keys.includes(key)) key = ["cpu", "ping_ms", "loss"].find(k => keys.includes(k)) || keys[0] || "ping_ms";
    const [d, series, cpuS, memS, pingS, sensors, timeline, peers] = await Promise.all([
      api("/devices/" + id),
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
    <div class="card"><div class="row"><h2>${d.name}</h2>${dstat(d)}${score(d.health)}<span class="mute">${t("cat_" + d.category)} · ${t("role_" + d.role)} · <span class="mono">${d.ip}</span>${d.vlan ? " · VLAN " + d.vlan : ""} · ${[`${d.vendor || ""} ${d.model || ""}`.trim(), d.site].filter(Boolean).join(" · ")}</span></div>
    <div class="grid g4" style="margin-top:14px">${cpu == null && mem == null ? html`<div class="card tile" style="grid-column:span 2"><span class="k">CPU · ${t("Memory")}</span><span class="s">${d.snmp_cred ? t("The device has not answered SNMP in the last hour, so there are no CPU and memory figures.") : t("CPU and memory need an SNMP login. Add one with Actions, Edit.")}</span></div>` : html`<div class="card">${NODE.dialGauge(cpu, "CPU", { max: 100, unit: "%", warn: 80, crit: 92 })}</div>
      <div class="card">${NODE.dialGauge(mem, t("Memory"), { max: 100, unit: "%", warn: 85, crit: 95 })}</div>`}
      <div class="card">${NODE.dialGauge(ping, t("Latency"), { max: 200, unit: "ms", warn: 80, crit: 150 })}</div>
      <div class="card tile"><span class="k">${t("Uptime")}</span><span class="v" style="font-size:calc(22px*var(--fs))">${!d.uptime_s ? t("Not known") : d.uptime_s < 86400 ? Math.floor(d.uptime_s / 3600) + " " + t("hours") : Math.floor(d.uptime_s / 86400) + " " + t("days")}</span><span class="s">${t("Last seen")} ${ago(d.last_seen)}</span><span class="s mono" style="word-break:break-all">${d.sys_descr || ""}</span></div></div></div>
    <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Metrics")}</h3><select id="mk" class="right">${keys.map(k => html`<option value="${k}" ${k === key ? "selected" : ""}>${keyName(k)}</option>`)}</select>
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
    <div class="card"><div class="hd"><h3>${t("Insights")}</h3></div>${d.insights.length ? d.insights.map(i => insightRow({ ...i, device_id: id, device: "" }, true)) : html`<div class="empty">${t("Nothing stands out right now")}</div>`}</div></div>` : ""}
    <div class="grid g2" style="margin-top:14px"><div class="card"><div class="hd"><h3>${t("Neighbours")}</h3></div><div class="tw"><table><thead><tr><th>${t("Local port")}</th><th>${t("Neighbour")}</th><th>${t("Remote port")}</th></tr></thead><tbody>${d.links.map(l => html`<tr><td>${l.local_port ? html`<b>${l.local_port}</b>` : html`<span class="mute">${t("Not known")}</span>`}${portMode(l.local_if || {}).text ? html`<div class="mute sm">${portMode(l.local_if).text}</div>` : ""}</td><td><a href="#/device/${l.peer_id}">${l.peer}</a></td><td>${l.peer_port || html`<span class="mute">${t("Not known")}</span>`}</td></tr>`)}</tbody></table></div>${d.links.length ? "" : html`<div class="empty">${t("No connections yet.")}</div>`}</div>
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
