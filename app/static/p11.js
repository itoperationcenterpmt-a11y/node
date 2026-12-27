/* Interfaces (flag the ports that matter, graph them, report bandwidth), type-to-find device pickers, and the site delete dialog */

/* ---- type-to-find device picker: type a name, an IP or a site; the list narrows as you type ---- */
const devLabel = d => `${d.name} · ${d.ip || "-"} · ${d.site}`;
const devList = (id, devs) => html`<datalist id="${id}">${devs.map(d => html`<option value="${devLabel(d)}"></option>`)}</datalist>`;
/* -> {dev} for one device, {many: n} when the text fits several, null when it fits none */
function devFind(text, devs) {
  const q = String(text || "").trim().toLowerCase(); if (!q) return null;
  const one = devs.find(d => devLabel(d).toLowerCase() === q || d.name.toLowerCase() === q || d.ip === q); if (one) return { dev: one };
  const l = devs.filter(d => (d.name + " " + d.ip + " " + d.site).toLowerCase().includes(q));
  return l.length === 1 ? { dev: l[0] } : l.length ? { many: l.length } : null;
}
function pickDev(input, devs, quiet) {
  const r = devFind(input.value, devs);
  if (r?.dev) return r.dev;
  if (!quiet) toast(r ? `${r.many} ${t("devices match, type a little more")}` : t("No device matches"), true);
  return null;
}

/* ---- flag ports and say what they are for and how much bandwidth you buy on them ---- */
function ifEdit(ids, r0, done) {
  r0 = r0 || {};
  const m = modal(html`<h3>${t("Flag for monitoring")} (${ids.length})</h3><p class="mute sm">${t("History and graphs are kept for flagged ports. Percentages are calculated against the committed bandwidth, not the port speed.")}</p>
    <form id="ie" class="grid g2" style="margin-top:10px">${fld("purpose", t("Used for (for example ISP Astinet, B2B, uplink)"), r0.purpose || r0.alias || "")}${fld("bw", t("Committed bandwidth (Mbit/s)"), r0.bw_bps ? r0.bw_bps / 1e6 : "", "number", 'min="0" step="any" placeholder="500"')}
      <p class="mute sm" style="grid-column:1/-1">${r0.speed_bps ? t("Port speed") + ": " + bps(r0.speed_bps) + ". " : ""}${t("Leave the bandwidth empty to keep what is set, 0 to fall back to the port speed.")} ${t("The bandwidth applies to upload and download separately, not added together.")}</p>
      <div class="row" style="grid-column:1/-1;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
  $("#ie", m).onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target), bw = String(f.get("bw")).trim();
    try { await post("/interfaces/flag", { ids, flagged: true, purpose: String(f.get("purpose")).trim(), bw_mbps: bw === "" ? null : +bw }); m.remove(); toast(t("Saved")); done() } catch (er) { fail(er) } };
}

/* ---- Interactive Port Inspector & Visual Configurator Drawer ---- */
const shortPort = n => String(n || "")
  .replace(/^M-GigabitEthernet/i, "MGE").replace(/^Ten-?GigabitEthernet/i, "Te").replace(/^(Twenty-?FiveGigE|Twenty-?FiveGigabitEthernet)/i, "25G").replace(/^(Forty-?GigE|FortyGigabitEthernet)/i, "40G").replace(/^(Hundred-?GigE|HundredGigabitEthernet)/i, "100G")
  .replace(/^GigabitEthernet/i, "Gi").replace(/^FastEthernet/i, "Fa").replace(/^Bridge-Aggregation/i, "BAGG").replace(/^Route-Aggregation/i, "RAGG").replace(/^Port-channel/i, "Po").replace(/^Vlan-?interface/i, "Vlan")
  .replace(/^Ethernet/i, "Eth").replace(/^ether/i, "eth").replace(/^sfp-sfpplus/i, "sfp+");
/* What kind of port it is, in words an engineer uses: access 10, trunk native 1 allowed 10,20, routed, SVI */
const faceNo = n => { const m = /(\d+)\/(\d+)\/(\d+)$/.exec(n); return /^M-/i.test(n) ? "MGMT" : m ? (m[1] === "1" && m[2] === "0" ? m[3] : m[1] === "1" && m[2] === "1" ? m[3] : m[0]) : shortPort(n) }; // the number printed next to the socket
const portMode = p => {
  const v = p.pvid ? `${p.pvid}${p.vlan_name ? " " + p.vlan_name : ""}` : "", long = s => s === "all" ? t("all") : s.length > 60 ? s.slice(0, 57) + "…" : s;
  const type = { access: "Access", trunk: "Trunk", hybrid: "Hybrid", routed: t("Routed (IP)"), svi: t("VLAN interface"), member: `${t("Member of")} ${shortPort(p.lag)}` }[p.vlan_mode] || "";
  const vlan = p.vlan_mode === "trunk" || p.vlan_mode === "hybrid" ? [`${t("native")} ${v || "–"}`, p.vlans ? `${t("allowed")} ${long(p.vlans)}` : ""].filter(Boolean).join(" · ") : p.vlan_mode === "routed" && v ? `tag ${v}` : v ? `VLAN ${v}` : "";
  const badge = p.vlan_mode === "access" && p.pvid ? "V" + p.pvid : { trunk: "TRUNK", hybrid: "HYB", routed: "L3", svi: "L3", member: "LAG" }[p.vlan_mode] || "";
  return { type, vlan, badge, text: [type, vlan].filter(Boolean).join(" · ") };
};
const shortSpd = s => !s ? "" : s >= 1e11 ? Math.round(s / 1e9) + "G" : s >= 1e9 ? (s / 1e9).toFixed(s % 1e9 ? 1 : 0) + "G" : s >= 1e6 ? Math.round(s / 1e6) + "M" : "";

const RJ45_SVG = `<svg class="fp-jack" viewBox="0 0 32 22" fill="none"><rect x="1.5" y="1.5" width="29" height="19" rx="2.5" fill="#070b10" stroke="currentColor" stroke-opacity=".45" stroke-width="1.3"/><path d="M9 17.5h14v2.5H9z" fill="#070b10"/><rect x="7" y="4.5" width="18" height="9" rx="1" fill="#0f172a" stroke="currentColor" stroke-opacity=".28"/><path d="M9.5 5.5v4M12 5.5v4M14.5 5.5v4M17 5.5v4M19.5 5.5v4M22 5.5v4" stroke="#eab308" stroke-opacity=".7" stroke-width="1"/></svg>`;
const SFP_SVG = `<svg class="fp-jack" viewBox="0 0 38 22" fill="none"><rect x="1.5" y="1.5" width="35" height="19" rx="2" fill="#070b10" stroke="currentColor" stroke-opacity=".55" stroke-width="1.4"/><rect x="5" y="5" width="12" height="12" rx="1.5" fill="#0f172a" stroke="#38bdf8" stroke-opacity=".55"/><rect x="21" y="5" width="12" height="12" rx="1.5" fill="#0f172a" stroke="#38bdf8" stroke-opacity=".55"/><circle cx="11" cy="11" r="2.2" fill="#38bdf8" fill-opacity=".65"/><circle cx="27" cy="11" r="2.2" fill="#38bdf8" fill-opacity=".65"/></svg>`;

NODE.portDrawer = (dev, port, hasSsh, onChanged, opts = {}) => {
  const op = canOp() && menuOk("ssh");
  const allowEdit = op && !!opts.allowEdit;
  const stChip = !port.admin_up ? chip("down", "Admin Down") : port.oper_up ? chip("up", "Link Up") : chip("unknown", "Link Down");
  const m = NODE.drawer(html`
    <div class="row" style="gap:8px;align-items:flex-start">
      <div>
        <div class="row sm" style="gap:6px">
          <h3 style="font-size:calc(16px*var(--fs))">${dev.name} · <span class="mono">${port.name}</span></h3>
          ${stChip}
          <span class="chip c-unknown">${port.media === "sfp" ? "SFP / Fiber" : port.media === "logical" ? "Logical" : "RJ45 Copper"}</span>
        </div>
        <div class="mute sm" style="margin-top:3px">
          ${dev.vendor || ""} ${dev.model || ""} · <span class="mono">${dev.ip}</span> · ${dev.site}
          ${port.mac ? html` · MAC <span class="mono">${port.mac}</span>` : ""}
        </div>
      </div>
      <button class="btn sm right" data-act="closeModal">${t("Close")}</button>
    </div>

    <div class="grid g4" style="margin-top:12px">
      <div class="kcard"><span>${t("Speed")}</span><b>${port.bw_bps ? bps(port.bw_bps) : bps(port.speed_bps)}</b><div class="mute sm">${port.bw_bps ? t("Committed") : t("Port speed")}</div></div>
      <div class="kcard"><span>${t("In / Out (now)")}</span><b style="font-size:calc(13.5px*var(--fs))">${port.in_bps != null ? bps(port.in_bps) : "-"} / ${port.out_bps != null ? bps(port.out_bps) : "-"}</b><div class="mute sm">${port.util_pct != null ? num(port.util_pct, 1) + "% util" : t("Flag port for history")}</div></div>
      <div class="kcard"><span>${t("Description")}</span><b style="font-size:calc(13px*var(--fs));word-break:break-word">${port.purpose || port.alias || "-"}</b></div>
      <div class="kcard"><span>${t("LLDP / CDP Neighbour")}</span><b style="font-size:calc(13px*var(--fs))">${port.peer ? html`<a href="#/device/${port.peer.device_id}" id="pPeer">${port.peer.device}</a>` : "-"}</b><div class="mute sm mono">${port.peer ? port.peer.port : ""}</div></div>
    </div>

    ${(() => { const pm = portMode(port), f = [[t("Port type"), pm.type], ["VLAN", port.vlan_mode === "trunk" && port.vlans ? `${t("native")} ${port.pvid || "–"} · ${t("allowed")} ${port.vlans === "all" ? t("all") : port.vlans}` : pm.vlan], [t("IP address"), (port.addrs || []).join(", ")], [t("Link aggregation"), port.lag]].filter(x => x[1]);
      return f.length ? html`<dl class="kv" style="margin-top:12px">${f.map(([k, v2]) => html`<div><dt>${k}</dt><dd class="mono">${v2}</dd></div>`)}</dl>` : html`<p class="mute sm" style="margin:12px 0 0">${t("IP and VLAN are not read yet. Press Read ports on the device page.")}</p>` })()}

    <div id="pHist"></div>
    <div class="row sm" style="margin-top:12px;padding-bottom:12px;border-bottom:1px solid var(--line)">
      ${port.flagged ? html`<button class="btn sm pri" id="pGr">${t("MRTG Graph")}</button><button class="btn sm" id="pFl">Live Monitor</button>` : ""}
      ${canOp() ? html`<button class="btn sm" id="pEd">${port.flagged ? t("Edit Monitoring / Bandwidth") : t("Flag for Monitoring")}</button>` : ""}
      ${op && !allowEdit ? html`<a class="btn sm pri right" href="#/ssh/${dev.id}?port=${encodeURIComponent(port.name)}" id="pSsh">${ic("cfg")}${t("Visual Config in Access")}</a>` : ""}
      ${op && allowEdit ? html`<button class="btn sm" id="pRoShow">${ic("search")}${t("Show Live Status")}</button>` : ""}
    </div>

    ${!allowEdit && op ? html`<div class="card" style="margin-top:12px;padding:10px;background:var(--bg3)">
      <div class="row sm">
        <span class="mute sm">${t("Configuration changes via Visual Config must be executed inside Access with your verified SSH account.")}</span>
        <button class="btn sm" id="pRoShow">${ic("search")}${t("Show Live Status (RO)")}</button>
      </div>
      <div id="pOutBox" style="margin-top:10px;display:none"><div class="row sm" style="margin-bottom:4px"><b id="pOutLbl" class="sm">CLI Output</b></div><pre class="out mono" id="pOut" style="max-height:200px;overflow:auto;font-size:11.5px;margin:0"></pre></div>
    </div>` : ""}

    ${allowEdit ? html`
    <div style="margin-top:12px">
      <div class="row" style="margin-bottom:8px">
        <h3 style="font-size:calc(13px*var(--fs));text-transform:uppercase;letter-spacing:.6px;color:var(--mute)">${t("Configure Port via SSH")}</h3>
        <span class="chip ${hasSsh ? "c-up" : "c-warning"} right" id="sshBadge">${hasSsh ? `✓ ${t("SSH Verified")}${opts.sshUser ? " (" + opts.sshUser + ")" : ""}` : t("Personal SSH Login Required")}</span>
        ${hasSsh ? html`<button type="button" class="btn sm" id="sshLock" title="${t("Clear active session SSH credential")}">${ic("lock")}${t("Forget login")}</button>` : ""}
      </div>

      <div id="sshCredBox" class="card" style="margin-bottom:10px;padding:10px;background:var(--bg3);${hasSsh ? "display:none" : ""}">
        <div class="mute sm" style="margin-bottom:6px">${t("Authenticate once with your personal SSH account (kept active in this Access session so you don't need to log in repeatedly).")}</div>
        <div class="grid g3">
          <input id="su" placeholder="${t("SSH Username")}" autocomplete="off">
          <input id="sp" type="password" placeholder="${t("SSH Password")}" autocomplete="off">
          <label class="row sm" style="margin:0"><input type="checkbox" id="ssave" checked style="width:auto;min-height:auto"> ${t("Save to My SSH Logins")}</label>
        </div>
      </div>

      <div class="grid g2" style="gap:10px">
        <div class="card" style="padding:10px;background:var(--bg3)">
          <div class="mute sm" style="margin-bottom:6px">${t("Port State & Diagnostics")}</div>
          <div class="row sm">
            <button class="btn sm" data-pa="admin_up">${t("Enable (No Shut)")}</button>
            <button class="btn sm dng" data-pa="admin_down">${t("Disable (Shut)")}</button>
            <button class="btn sm" data-pa="bounce">${ic("refresh")}${t("Bounce Port")}</button>
            <button class="btn sm" data-pa="show">${ic("search")}${t("Show Live Status")}</button>
          </div>
        </div>
        <div class="card" style="padding:10px;background:var(--bg3)">
          <div class="mute sm" style="margin-bottom:6px">${t("Description & Access VLAN")}</div>
          <div class="row sm" style="flex-wrap:nowrap;margin-bottom:6px">
            <input id="pDesc" placeholder="${t("Port description / alias")}" value="${port.alias || port.purpose || ""}">
            <button class="btn sm pri" id="bDesc">${t("Set")}</button>
          </div>
          <div class="row sm" style="flex-wrap:nowrap">
            <input id="pVlan" type="number" min="1" max="4094" placeholder="Access VLAN ID (1-4094)">
            <button class="btn sm pri" id="bVlan">${t("Set VLAN")}</button>
          </div>
        </div>
      </div>

      <details style="margin-top:8px">
        <summary class="sm mute" style="cursor:pointer">${t("Custom CLI commands (advanced)")}</summary>
        <div class="row sm" style="margin-top:6px;align-items:flex-end">
          <textarea id="pCust" class="mono" style="min-height:64px;flex:1" placeholder="interface ${port.name}&#10;spanning-tree portfast"></textarea>
          <button class="btn sm" id="bCustPrev">${t("Preview")}</button>
          <button class="btn sm pri" id="bCustRun">${t("Run")}</button>
        </div>
      </details>

      <div id="pOutBox" style="margin-top:10px;display:none">
        <div class="row sm" style="margin-bottom:4px"><b id="pOutLbl" class="sm">CLI Output</b><button class="btn sm pri right" id="pExec" style="display:none">${t("Confirm & Push to Device")}</button></div>
        <pre class="out mono" id="pOut" style="max-height:200px;overflow:auto;font-size:11.5px;margin:0"></pre>
      </div>
    </div>` : ""}`);
  api(`/ports/changes?days=365&limit=6&device=${dev.id}&port=${encodeURIComponent(port.name)}`).then(c => { const el = $("#pHist", m); if (el && c.rows.length) el.innerHTML = html`<details class="pf-d" style="margin-top:12px" open><summary>${t("What changed on this port")} (${c.rows.length})</summary>${changeList(c.rows, false)}</details>`.s }).catch(() => { });

  $("#pPeer", m)?.addEventListener("click", () => m.remove());
  $("#pSsh", m)?.addEventListener("click", () => m.remove());
  $("#pGr", m)?.addEventListener("click", () => { m.remove(); NODE.ifGraph(port.id) });
  $("#pFl", m)?.addEventListener("click", () => { m.remove(); NODE.liveTraffic([port.id]) });
  $("#pEd", m)?.addEventListener("click", () => { m.remove(); ifEdit([port.id], port, () => onChanged?.()) });

  if (!op) return;
  let pendingAct = null;
  const runAct = async (action, value, dry_run) => {
    const outBox = $("#pOutBox", m), outPre = $("#pOut", m), outLbl = $("#pOutLbl", m), execBtn = $("#pExec", m);
    if (!outBox) return;
    outBox.style.display = "block";
    outLbl.textContent = dry_run ? t("CLI Preview (not sent yet)") : t("Running on device…");
    outPre.textContent = dry_run ? "…" : t("Connecting via SSH…");
    if (execBtn) execBtn.style.display = "none";
    const body = {
      action, value: value || "", dry_run,
      username: $("#su", m)?.value?.trim() || "",
      password: $("#sp", m)?.value || "",
      save_login: !!$("#ssave", m)?.checked,
    };
    try {
      const r = await post(`/devices/${dev.id}/interfaces/${port.id}/action`, body);
      if (dry_run) {
        pendingAct = { action, value };
        outLbl.textContent = `${t("CLI Preview")} (${r.vendor_family})`;
        outPre.textContent = (r.commands || []).join("\n");
        if (execBtn) execBtn.style.display = "inline-flex";
      } else {
        pendingAct = null;
        outLbl.textContent = t("Executed successfully");
        outPre.textContent = r.output || (r.commands || []).join("\n");
        if (body.username && $("#sshCredBox", m)) {
          hasSsh = true;
          $("#sshCredBox", m).style.display = "none";
          const bdg = $("#sshBadge", m); bdg.className = "chip c-up right"; bdg.textContent = `✓ ${t("SSH Verified")} (${body.username})`;
        }
        toast(t("Port command completed"));
        if (action !== "show") onChanged?.();
      }
    } catch (er) {
      if (String(er.message || "").includes("SSH login required") && $("#sshCredBox", m)) {
        $("#sshCredBox", m).style.display = "block";
        $("#su", m).focus();
        outLbl.textContent = t("SSH Login Required");
        outPre.textContent = t("Enter SSH username & password above, then click Confirm & Push.");
        pendingAct = { action, value };
        if (execBtn) execBtn.style.display = "inline-flex";
      } else {
        outLbl.textContent = t("Error");
        outPre.textContent = er.message || String(er);
        fail(er);
      }
    }
  };
  $("#pRoShow", m)?.addEventListener("click", () => runAct("show", "", false));
  if (!allowEdit) return;
  $("#sshLock", m)?.addEventListener("click", async () => {
    await api(`/me/session-ssh/${dev.id}`, { method: "DELETE" }).catch(() => {});
    hasSsh = false;
    $("#sshCredBox", m).style.display = "block";
    const bdg = $("#sshBadge", m); bdg.className = "chip c-warning right"; bdg.textContent = t("Personal SSH Login Required");
    toast(t("Session SSH credential cleared"));
  });
  $("#pExec", m).onclick = () => { if (pendingAct) runAct(pendingAct.action, pendingAct.value, false) };
  $$("[data-pa]", m).forEach(b => b.onclick = () => {
    const a = b.dataset.pa;
    runAct(a, "", a !== "show");
  });
  $("#bDesc", m).onclick = () => runAct("description", $("#pDesc", m).value, true);
  $("#bVlan", m).onclick = () => runAct("vlan", $("#pVlan", m).value, true);
  $("#bCustPrev", m).onclick = () => runAct("custom", $("#pCust", m).value, true);
  $("#bCustRun", m).onclick = () => runAct("custom", $("#pCust", m).value, false);
};

/* ---- Reusable Switch / Router Visual Faceplate Component ---- */
NODE.faceplate = async (container, did, opts = {}) => {
  const draw = async () => {
    const data = await api(`/devices/${did}/faceplate`);
    if (!container.isConnected) return;
    const d = data.device, ports = data.ports || [];
    const rj = ports.filter(p => p.media === "rj45"), sfp = ports.filter(p => p.media === "sfp"), logi = ports.filter(p => p.media === "logical");
    const upN = ports.filter(p => p.media !== "logical" && p.oper_up).length;
    const dnN = ports.filter(p => p.media !== "logical" && p.admin_up && !p.oper_up).length;
    const admN = ports.filter(p => p.media !== "logical" && !p.admin_up).length;
    const pcfgs = opts.portConfigs || {};
    const portBtn = p => {
      const cls = !p.admin_up ? "adm" : p.oper_up ? ((p.util_pct || 0) >= 80 ? "warn" : "up") : "dn";
      const pc = pcfgs[p.name] || {}, pm = portMode(p);
      const vBadge = pc.vlan ? "V" + pc.vlan : pc.mode === "trunk" ? "TRUNK" : pc.ip ? "L3" : pm.badge;
      const tip = [p.name, !p.admin_up ? "Admin Down" : p.oper_up ? "Up" : "Down", pc.vlan ? "VLAN " + pc.vlan : pc.mode || pm.text, (p.addrs || []).join(", "), shortSpd(p.bw_bps || p.speed_bps), pc.description || p.purpose || p.alias, p.peer ? "↔ " + p.peer.device + " " + p.peer.port : ""].filter(Boolean).join(" · ");
      return html`<button type="button" class="fp-port ${p.media} ${cls} ${p.flagged ? "fl" : ""}" data-pid="${p.id}" title="${tip}">
        ${p.flagged ? html`<span class="fp-star">★</span>` : ""}<i class="fp-pled"></i>
        ${raw(p.media === "sfp" ? SFP_SVG : RJ45_SVG)}
        <span class="fp-pnm">${faceNo(p.name)}</span>
        ${vBadge ? html`<span class="fp-vlan">${vBadge}</span>` : html`<span class="fp-pspd">${shortSpd(p.bw_bps || p.speed_bps) || (p.oper_up ? "UP" : "DN")}</span>`}
      </button>`;
    };
    container.innerHTML = html`
      <div class="fp-chassis${opts.compact ? " compact" : ""}">
        <div class="fp-hdr">
          <div class="fp-leds">
            <span><i></i>PWR</span>
            <span><i class="${d.status === "down" ? "bad" : d.status === "warn" ? "warn" : ""}"></i>SYS</span>
            <span><i class="${data.has_ssh ? "" : "off"}"></i>SSH</span>
          </div>
          <div>
            <b>${opts.linkDevice ? html`<a href="#/device/${d.id}" style="color:inherit">${d.name}</a>` : d.name}</b>
            <span class="sm" style="color:var(--mute);margin-left:6px">${d.vendor || ""} ${d.model || ""} · <span class="mono">${d.ip}</span></span>
          </div>
          <div class="row sm right" style="gap:6px">
            <span class="chip c-up">${upN} Up</span>
            <span class="chip c-unknown">${dnN} Down</span>
            ${admN ? html`<span class="chip c-down">${admN} Shut</span>` : ""}
            <button type="button" class="btn sm" id="fpRef" title="${t("Refresh")}">${ic("refresh")}</button>
          </div>
        </div>
        ${rj.length || sfp.length ? html`
        <div class="fp-banks">
          ${rj.length ? html`<div class="fp-bank" style="flex:${Math.max(1, rj.length)} 1 ${Math.min(320, Math.max(150, rj.length * 64))}px"><div class="fp-bttl"><span>Ethernet / Copper Ports</span><span class="mono">${rj.length} ports</span></div><div class="fp-grid">${rj.map(portBtn)}</div></div>` : ""}
          ${sfp.length ? html`<div class="fp-bank sfp" style="flex:${Math.max(1, sfp.length)} 1 ${Math.min(360, Math.max(160, sfp.length * 74))}px"><div class="fp-bttl"><span>SFP / Fiber Uplinks</span><span class="mono">${sfp.length} ports</span></div><div class="fp-grid">${sfp.map(portBtn)}</div></div>` : ""}
        </div>` : html`<div class="empty">${t("No physical ports inventoried yet. Poll this device with SNMP.")}</div>`}
        ${logi.length ? html`<details class="fp-log" ${!rj.length && !sfp.length ? "open" : ""}><summary>${t("Logical / Virtual / Sub-interfaces")} (${logi.length})</summary>
          <div class="fp-chips">${logi.map(p => html`<button type="button" class="fp-lchip ${!p.admin_up ? "adm" : p.oper_up ? "up" : ""}" data-pid="${p.id}" title="${p.purpose || p.alias || p.name}"><i></i>${p.flagged ? "★ " : ""}${p.name}</button>`)}</div></details>` : ""}
        <div class="fp-leg">
          <span><i style="background:var(--green)"></i>Link Up</span>
          <span><i style="background:var(--amber)"></i>High Util (≥80%)</span>
          <span><i style="background:var(--mute)"></i>Link Down</span>
          <span><i style="background:var(--red)"></i>Admin Shut</span>
          <span><b style="color:var(--teal)">★</b>Monitored</span>
          <span class="right" style="color:var(--mute)">${t("Click any port to inspect traffic or configure via SSH")}</span>
        </div>
      </div>`.s;
    $("#fpRef", container)?.addEventListener("click", () => draw().catch(fail));
    $$("[data-pid]", container).forEach(b => b.onclick = () => {
      const p = ports.find(x => x.id == b.dataset.pid);
      if (!p) return;
      if (opts.onPortClick) return opts.onPortClick(d, p, data.has_personal_ssh, data.personal_ssh_user);
      NODE.portDrawer(d, p, data.has_personal_ssh, () => { draw(); opts.onChanged?.() }, { allowEdit: !!opts.allowEdit, sshUser: data.personal_ssh_user });
    });
  };
  await draw();
};

/* ---- interfaces card on the device page (Visual Faceplate + Port Matrix + Table) ---- */
NODE.ifCard = async (el, d) => {
  const isNet = !d.category || d.category === "network";
  const st = { q: "", show: "flagged", view: isNet ? "faceplate" : "table" }, op = canOp(); let rows = await api(`/devices/${d.id}/interfaces`), ui;
  if (!rows.some(r => r.flagged)) st.show = "up";
  const readAt = () => rows.map(r => r.port_at).filter(Boolean).sort().at(-1);
  const draw = async () => {
    const q = st.q.toLowerCase(), l = rows.filter(r => (st.show === "all" || (st.show === "flagged" ? r.flagged : r.oper_up)) && (!q || (r.name + " " + r.alias + " " + r.purpose + " " + portMode(r).text + " " + (r.addrs || []).join(" ")).toLowerCase().includes(q)));
        el.innerHTML = html`<div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Interfaces")}</h3><span class="mute sm">${rows.filter(r => r.flagged).length} ${t("flagged")} · ${rows.length} ${t("ports")}${readAt() ? html` · ${t("IP and VLAN read")} ${ago(readAt())}` : ""}</span>${op ? html`<button class="btn sm" id="iread">${ic("refresh")}${t("Read ports")}</button>` : ""}
        <div class="seg right">${[["faceplate", t("Faceplate")], ["matrix", t("Port matrix")], ["table", t("Table")]].map(([k, l2]) => html`<label><input type="radio" name="ivw" value="${k}" ${st.view === k ? "checked" : ""}><i>${l2}</i></label>`)}</div></div>
      <div id="ipn"></div>${st.view === "faceplate" ? html`<div id="fpHost"></div>` : html`
      <div class="bar"><input id="iq" placeholder="${t("Find a port or description")}" value="${st.q}" style="max-width:260px"><div class="seg">${[["flagged", t("Flagged")], ["up", t("Up")], ["all", t("All")]].map(([k, l2]) => html`<label><input type="radio" name="ish" value="${k}" ${st.show === k ? "checked" : ""}><i>${l2}</i></label>`)}</div>
        <span class="mute sm">${l.length} ${t("shown")}</span></div>
      ${op && st.view === "table" ? selbar(html`<button class="btn sm" data-fl="1">${t("Flag for monitoring")}…</button><button class="btn sm" data-fl="0">${t("Unflag")}</button><button class="btn sm pri" id="ilive">Live Monitor</button>`) : ""}
      ${st.view === "matrix" ? html`<div class="pmat">${l.map(r => html`<div class="pcell ${r.oper_up ? "up" : "dn"}" data-mg="${r.id}" title="${[r.name, r.purpose || r.alias, portMode(r).text, (r.addrs || []).join(", ")].filter(Boolean).join(" · ")}">
        <div class="ph"><i class="led"></i><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${r.flagged ? "★ " : ""}${r.name}</span></div>
        <div class="ps">${r.purpose || r.alias || (r.oper_up ? "Up" : "Down")}</div>
        <div class="ps mono">${r.bw_bps ? bps(r.bw_bps) : bps(r.speed_bps)}</div>${portMode(r).text || r.addrs?.length ? html`<div class="ps">${r.addrs?.length ? r.addrs[0] : portMode(r).text}</div>` : ""}</div>`)}</div>`
      : html`<div class="tw" style="max-height:420px;overflow:auto"><table class="dtab"><thead><tr>${op ? html`<th class="chk"><input type="checkbox" class="allchk" aria-label="${t("Select all")}"></th>` : ""}<th>${t("Port")}</th><th>${t("Status")}</th><th class="c2">${t("Speed")}</th><th>${t("IP address")}</th><th>${t("Port type")}</th><th>${t("Description")}</th><th></th></tr></thead><tbody>
      ${l.map(r => html`<tr>${op ? html`<td class="chk"><input type="checkbox" class="rowchk" value="${r.id}" aria-label="${r.name}"></td>` : ""}<td><b>${r.flagged ? "★ " : ""}${r.name}</b></td><td>${chip(r.oper_up ? "up" : "down")}</td><td class="c2">${r.bw_bps ? bps(r.bw_bps) + " " + t("committed") : bps(r.speed_bps)}</td>
        <td class="mono sm">${(r.addrs || []).join(", ") || "–"}</td><td class="pmode"><b>${portMode(r).type || "–"}</b><div class="mute sm">${portMode(r).vlan}</div></td>
        <td>${r.purpose ? html`<b>${r.purpose}</b>` : r.alias}${r.purpose && r.alias && r.purpose !== r.alias ? html`<div class="mute sm">${r.alias}</div>` : ""}</td><td class="nowrap">${r.flagged ? html`<button class="btn sm" data-g="${r.id}">${t("Graph")}</button>${op ? html`<button class="btn sm" data-ed="${r.id}">${t("Edit")}</button>` : ""}` : ""}</td></tr>`)}</tbody></table></div>`}
      ${l.length ? "" : html`<div class="empty">${st.show === "flagged" ? t("Nothing flagged yet. Show All or Up, tick the ports that carry an ISP link or other crucial traffic, then Flag.") : t("No ports match")}</div>`}`}</div>`.s;
    $$("[name=ivw]", el).forEach(r => r.onchange = () => { st.view = r.value; draw() });
    $("#iread", el)?.addEventListener("click", async e => {
      e.target.closest("button").disabled = true;
      try { const x = await post(`/devices/${d.id}/ports/read`); toast(`${t("Ports read")}: ${x.ips} IP, ${x.vlans} ${t("ports with VLAN")}${x.snmp ? "" : " · " + t("from the configuration backup")}${x.detail ? " · " + x.detail : ""}`); await reload() } catch (er) { fail(er); draw() }
    });
    const reload = async () => { rows = await api(`/devices/${d.id}/interfaces`); ui = null; draw() };
    NODE.portNote($("#ipn", el), { device: d.id, done: reload });
    if (st.view === "faceplate") {
      await NODE.faceplate($("#fpHost", el), d.id, { onChanged: reload });
      return;
    }
    ui = st.view === "table" ? selUI(el) : null;
    const i = $("#iq", el); i.oninput = () => { st.q = i.value; const p = i.selectionStart; draw(); const n = $("#iq", el); n.focus(); n.setSelectionRange(p, p) };
    $$("[name=ish]", el).forEach(r => r.onchange = () => { st.show = r.value; draw() });
    $$("[data-g]", el).forEach(b => b.onclick = () => NODE.ifGraph(+b.dataset.g));
    $$("[data-mg]", el).forEach(c => c.onclick = () => { const r = rows.find(x => x.id == c.dataset.mg); if (r?.flagged) NODE.ifGraph(r.id); else if (op && r) ifEdit([r.id], r, reload) });
    $("#ilive", el)?.addEventListener("click", () => { const ids = ui.pick().slice(0, 4); if (ids.length) NODE.liveTraffic(ids) });
    $$("[data-ed]", el).forEach(b => b.onclick = () => ifEdit([+b.dataset.ed], rows.find(r => r.id == b.dataset.ed), reload));
    $$("[data-fl]", el).forEach(b => b.onclick = async () => {
      const ids = ui.pick(); if (!ids.length) return;
      if (b.dataset.fl === "1") return ifEdit(ids, ids.length === 1 ? rows.find(r => r.id === ids[0]) : null, reload);
      try { await post("/interfaces/flag", { ids, flagged: false }); toast(t("Saved")); reload() } catch (e) { fail(e) }
    });
  };
  await draw();
};

/* ---- Floating Multi-Interface Live Traffic Monitor Window (Winbox-style) ---- */
let _fwinTm = null;
NODE.onLogout.push(() => { clearInterval(_fwinTm); _fwinTm = null; $("#fwin")?.remove() });
NODE.liveTraffic = async (ids) => {
  ids = [...new Set(ids)].slice(0, 4);
  if (!ids.length) return;
  $("#fwin")?.remove(); clearInterval(_fwinTm);
  let mrtg = true, swap = false;
  const w = document.createElement("div"); w.id = "fwin"; w.className = "fwin";
  w.innerHTML = `<div class="fwin-h" id="fwh"><span>Traffic Monitor (${ids.length} ${ids.length > 1 ? "Interfaces" : "Interface"})</span>
    <span class="livepill" style="margin-left:auto"><i></i>LIVE</span>
    <button type="button" id="fwSw" title="Swap TX/RX">TX↔RX</button>
    <button type="button" id="fwSt" title="Modern / Classic MRTG">MRTG</button>
    <button type="button" id="fwMn" title="Minimize">_</button>
    <button type="button" id="fwCl" title="Close">✕</button></div><div class="fwin-b" id="fwb"><div class="loading"><i class="spin"></i></div></div>`;
  document.body.append(w);
  const draw = async () => {
    if (!w.isConnected || w.classList.contains("min") || document.hidden) return;
    const gs = await Promise.all(ids.map(id => api(`/interfaces/${id}/traffic?hours=1`).catch(() => null)));
    const b = $("#fwb", w); if (!b) return;
    b.innerHTML = gs.filter(Boolean).map(g => {
      const i = g.iface, s = g.stats, a = swap ? g.out : g.in, bv = swap ? g.in : g.out;
      const sa = swap ? s.out : s.in, sb = swap ? s.in : s.out;
      const curA = a.at(-1)?.v ?? 0, curB = bv.at(-1)?.v ?? 0;
      return html`<div class="fwin-c"><div class="row sm" style="margin-bottom:4px"><b>${i.device} · ${i.name}</b><span class="mute">${i.purpose || ""}</span><span class="right mono">${swap ? "TX as In" : "RX as In"}</span></div>
        ${bwChart(a, bv, { limit: g.limit_bps, h: 155, mrtg, step: g.step_s })}
        <div class="row sm mono" style="margin-top:6px;justify-content:space-between">
          <span><b style="color:var(--green)">In</b> ${bps(curA)} · avg ${bps(sa.avg)} · max ${bps(sa.max)}</span>
          <span><b style="color:var(--cyan)">Out</b> ${bps(curB)} · avg ${bps(sb.avg)} · max ${bps(sb.max)}</span>
        </div></div>`;
    }).map(x => x.s).join("") || `<div class="empty">${t("No data yet")}</div>`;
  };
  $("#fwSw", w).onclick = () => { swap = !swap; draw() };
  $("#fwSt", w).onclick = e => { mrtg = !mrtg; e.target.textContent = mrtg ? "MRTG" : "Modern"; draw() };
  $("#fwMn", w).onclick = () => w.classList.toggle("min");
  $("#fwCl", w).onclick = () => { clearInterval(_fwinTm); _fwinTm = null; w.remove() };
  // Draggable header
  const hd = $("#fwh", w);
  hd.onpointerdown = e => {
    if (e.target.closest("button")) return;
    const r = w.getBoundingClientRect(), dx = e.clientX - r.left, dy = e.clientY - r.top;
    w.style.right = "auto"; w.style.bottom = "auto"; w.style.left = r.left + "px"; w.style.top = r.top + "px";
    const mv = ev => { w.style.left = Math.max(0, Math.min(window.innerWidth - 160, ev.clientX - dx)) + "px"; w.style.top = Math.max(0, Math.min(window.innerHeight - 44, ev.clientY - dy)) + "px" };
    const up = () => { window.removeEventListener("pointermove", mv); window.removeEventListener("pointerup", up) };
    window.addEventListener("pointermove", mv); window.addEventListener("pointerup", up);
  };
  await draw();
  _fwinTm = setInterval(draw, 10000);
};

/* ---- Multi-Horizon MRTG Traffic View (1h | 24h | 7d | 30d + KPI strip + Modern/MRTG toggle + Live) ---- */
NODE.ifGraph = async (iid, hours) => {
  hours = hours || Math.max(1, Math.ceil(NODE.range / 60));
  let mrtg = true, swap = false, live = false, tm = null;
  const HORIZONS = [[720, "Last 1 Month"], [168, "Last 1 Week"], [24, "Last 24 Hour"], [1, "Last 1 Hour"]];
  const m = modal(html`<div class="loading"><i class="spin"></i> ${t("Loading")}…</div>`);
  m.classList.add("mh-modal");
  const stopLive = () => { clearInterval(tm); tm = null };
  new MutationObserver((_, o) => { if (!m.isConnected) { stopLive(); o.disconnect() } }).observe(document.body, { childList: true });
  const renderModal = async () => {
    const [main, ...minis] = await Promise.all([
      api(`/interfaces/${iid}/traffic?hours=${hours}`),
      ...HORIZONS.map(([h]) => api(`/interfaces/${iid}/traffic?hours=${h}`).catch(() => null)),
    ]).catch(e => { fail(e); return [] });
    if (!main || !m.isConnected) return;
    const i = main.iface, s = main.stats, a = swap ? main.out : main.in, b = swap ? main.in : main.out;
    const sa = swap ? s.out : s.in, sb = swap ? s.in : s.out;
    const latA = a.at(-1)?.v ?? 0, latB = b.at(-1)?.v ?? 0;
    const box = $(".box", m);
    box.innerHTML = html`<div class="row" style="gap:8px">
        <div><h3 style="font-size:calc(16px*var(--fs))">${i.purpose || i.alias || i.name}</h3>
          <div class="mute sm"><a href="#/device/${i.device_id}" id="igd">${i.device}</a> · ${i.name} · ${i.site} ${main.limit_bps ? "· " + t("Committed") + " " + bps(main.limit_bps) : ""}</div></div>
        <div class="row sm right" style="gap:6px">
          <span class="chip c-${sa.samples >= 10 ? "up" : "warn"}">${sa.samples >= 10 ? "Good sampling" : "Low sampling"} · ${sa.samples}</span>
          <div class="seg"><label><input type="radio" name="mst" value="0" ${!mrtg ? "checked" : ""}><i>Modern</i></label><label><input type="radio" name="mst" value="1" ${mrtg ? "checked" : ""}><i>Classic MRTG</i></label></div>
          <button class="btn sm ${live ? "pri" : ""}" id="glv">${live ? "● LIVE" : "Live"}</button>
          <button class="btn sm" id="gsw">${swap ? "TX as In" : "RX as In"}</button>
          <button class="btn sm" id="gfw" title="Open in Floating Monitor">Float</button>
          ${canOp() ? html`<button class="btn sm" id="ied">${t("Edit")}</button>` : ""}
          <button class="btn sm" data-act="closeModal">${t("Close")}</button>
        </div></div>
      <div style="margin-top:10px">${bwLegend(main.limit_bps)}${bwChart(a, b, { limit: main.limit_bps, h: 240, mrtg, step: main.step_s })}</div>
      <div class="kpi6">
        <div class="kcard"><span>Latest In</span><b style="color:var(--green)">${bps(latA)}</b></div>
        <div class="kcard"><span>Latest Out</span><b style="color:var(--cyan)">${bps(latB)}</b></div>
        <div class="kcard"><span>P95 In</span><b>${bps(sa.p95)}</b></div>
        <div class="kcard"><span>P95 Out</span><b>${bps(sb.p95)}</b></div>
        <div class="kcard"><span>Peak In</span><b>${bps(sa.max)}</b></div>
        <div class="kcard"><span>Peak Out</span><b>${bps(sb.max)}</b></div>
      </div>
      <div class="mh-grid">${HORIZONS.map(([h, lbl], idx) => {
        const g = minis[idx]; if (!g) return "";
        const ma = swap ? g.out : g.in, mb = swap ? g.in : g.out;
        return html`<div class="mh-card ${hours === h ? "on" : ""}" data-mh="${h}">
          <div class="mht"><span>${lbl}</span><span class="mute">${g.stats.in.samples} pts</span></div>
          ${bwChart(ma, mb, { limit: g.limit_bps, h: 86, mrtg, step: g.step_s })}
          <div class="row sm mono" style="margin-top:4px;justify-content:space-between"><span>In ${bps((swap ? g.stats.out : g.stats.in).avg)}</span><span>Out ${bps((swap ? g.stats.in : g.stats.out).avg)}</span></div>
        </div>`;
      })}</div>`.s;
    $("#igd", box).onclick = () => m.remove();
    $$("[name=mst]", box).forEach(r => r.onchange = () => { mrtg = r.value === "1"; renderModal() });
    $("#gsw", box).onclick = () => { swap = !swap; renderModal() };
    $("#glv", box).onclick = () => { live = !live; stopLive(); if (live) tm = setInterval(renderModal, 10000); renderModal() };
    $("#gfw", box).onclick = () => { m.remove(); NODE.liveTraffic([iid]) };
    $("#ied", box)?.addEventListener("click", () => { m.remove(); ifEdit([iid], i, () => NODE.ifGraph(iid, hours)) });
    $$("[data-mh]", box).forEach(c => c.onclick = () => { hours = +c.dataset.mh; renderModal() });
  };
  await renderModal();
};

/* ---- Monitor, Interfaces: every flagged port of every site ---- */
NODE.pages.ifaces = async v => {
  const st = NODE.F.ifaces ||= { sort: "site" };
  const draw = async () => {
    if (st.view) return NODE.ifaceViews[st.view](v, st, draw);
    const hours = Math.max(1, Math.ceil(NODE.range / 60)), rows = (await api("/interfaces?hours=" + hours)).filter(r => !S.site || r.site === S.site), q = (st.q || "").toLowerCase();
    const F = [{ k: "q", label: t("Device, port, IP, VLAN or purpose"), type: "text" }, { k: "site", label: t("Site"), type: "select", opts: siteOpts(rows) },
      { k: "sort", label: t("Order"), type: "seg", opts: [["site", t("By site")], ["busy", t("Busiest first")], ["quiet", t("Quietest first")]] }];
    const l = rows.filter(r => (!st.site || r.site === st.site) && (!q || [r.device, r.name, r.purpose, r.alias, portMode(r).text, ...(r.addrs || [])].join(" ").toLowerCase().includes(q)));
    const peak = r => Math.max(r.in_p95 || 0, r.out_p95 || 0); if (st.sort === "busy") l.sort((a, b) => peak(b) - peak(a)); else if (st.sort === "quiet") l.sort((a, b) => peak(a) - peak(b));
    const d1 = new Date(), d0 = new Date(d1 - NODE.range * 60000), day = x => x.toISOString().slice(0, 10);
    v.innerHTML = html`<div class="bar">${NODE.ifaceSeg(st)}<span class="mute sm">${l.length} ${t("flagged ports")} · ${t("figures cover the last")} ${hours < 48 ? hours + " h" : Math.round(hours / 24) + " d"}</span>
        <button class="btn sm pri right" id="flive">Live Monitor</button>
        ${canOp() ? html`<button class="btn sm" id="frd">${ic("refresh")}${t("Read all ports")}</button>` : ""}<a class="btn sm" href="/api/reports/interfaces?date_from=${day(d0)}&date_to=${day(d1)}&format=csv" download>${t("Download bandwidth report (CSV)")}</a></div>
      <div id="ipn"></div>${fpanel(st, F)}
      <div class="tw"><table class="dtab" id="iftab"><thead><tr><th class="chk"><input type="checkbox" class="allchk" aria-label="${t("Select all")}"></th><th>${t("Site")}</th><th>${t("Device")} · ${t("Port")}</th><th>${t("Purpose")}</th><th>IP / VLAN</th><th class="c2">${t("Committed")}</th><th>${t("In now")}</th><th>${t("Out now")}</th><th class="c2">${t("95th, in / out")}</th><th>${t("Used at peak")}</th></tr></thead><tbody>
      ${l.map(r => html`<tr class="click" data-i="${r.id}"><td class="chk"><input type="checkbox" class="rowchk" value="${r.id}" aria-label="${r.name}"></td><td>${r.site}</td><td><a href="#/device/${r.device_id}"><b>${r.device}</b></a><div class="mute sm">${r.name} ${r.oper_up ? "" : chip("down")}</div></td><td>${r.purpose || r.alias}</td><td class="pmode">${r.addrs?.length ? html`<b class="mono">${r.addrs.join(", ")}</b>` : ""}${portMode(r).text ? html`<div class="${r.addrs?.length ? "mute sm" : ""}">${portMode(r).type}</div><div class="mute sm">${portMode(r).vlan}</div>` : r.addrs?.length ? "" : "–"}</td><td class="c2">${bps(r.limit_bps)}</td><td class="mono">${bps(r.in_now)}</td><td class="mono">${bps(r.out_now)}</td><td class="mono c2 nowrap">${bps(r.in_p95)} / ${bps(r.out_p95)}</td><td style="min-width:110px">${meter(r.util_max, 70, 90)}</td></tr>`)}</tbody></table></div>
      ${l.length ? "" : html`<div class="empty">${rows.length ? t("No ports match") : t("No port is flagged yet. Open a device, tick the ports that carry an ISP link, a B2B connection or an uplink, and press Flag for monitoring.")}</div>`}`.s;
    NODE.ifaceSegBind(v, st, draw); const ui = selUI(v);
    $$("[data-i]", v).forEach(r => r.onclick = e => { if (!e.target.closest("a,input,.chk")) NODE.ifGraph(+r.dataset.i) });
    NODE.enhanceTable($("#iftab", v), { id: "ifaces", columns: true, pageSize: 50 });
    NODE.portNote($("#ipn", v), { done: draw });
    $("#frd", v)?.addEventListener("click", e => NODE.readPorts(e.currentTarget, draw));
    $("#flive", v).onclick = () => { const ids = ui.pick(); if (!ids.length) return toast(t("Tick 1 to 4 ports first"), true); NODE.liveTraffic(ids) };
    fbind(v, st, F, draw);
  };
  await draw(); every(60, () => { if (!document.activeElement?.closest("select,input")) return draw() });
};

/* ---- site delete: an empty site goes at once, otherwise move its things or delete them too ---- */
NODE.siteDelete = async (name, done) => {
  const [d, all] = await Promise.all([api("/sites/" + encodeURIComponent(name)), api("/sites")]), n = d.devices.length + d.subnets.length + d.vlans.length;
  const run = async q => { try { await api("/sites?name=" + encodeURIComponent(name) + q, { method: "DELETE" }); S.metaAt = 0; loadSites().catch(() => { }); toast(t("Deleted")); done() } catch (e) { fail(e) } };
  if (!n) return confirmBox(t("Delete this site?"), () => run(""));
  const m = modal(html`<h3>${t("Delete site")} ${name}</h3><p class="sm">${d.devices.length} ${t("devices")}, ${d.subnets.length} ${t("subnets")}, ${d.vlans.length} VLAN ${t("still use this site.")}</p>
    <form id="sd" class="grid" style="gap:10px"><label class="row"><input type="radio" name="mode" value="move" checked style="width:auto;min-height:auto"> ${t("Move them to another site")}</label>
      <select name="to" style="width:100%">${all.filter(s => s.name !== name).map(s => html`<option>${s.name}</option>`)}</select>
      <label class="row"><input type="radio" name="mode" value="purge" style="width:auto;min-height:auto"> ${t("Delete the devices, subnets and VLANs too (cannot be undone)")}</label>
      <div class="row" style="justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn dng">${t("Delete site")}</button></div></form>`);
  $("#sd", m).onsubmit = e => { e.preventDefault(); const f = new FormData(e.target); m.remove(); run("&mode=" + f.get("mode") + (f.get("mode") === "move" ? "&to=" + encodeURIComponent(f.get("to")) : "")) };
};

Object.assign(NODE.ID, {
  "per direction": "per arah", "The bandwidth applies to upload and download separately, not added together.": "Bandwidth berlaku untuk upload dan download masing-masing, tidak dijumlahkan.",
  "Interfaces": "Interface", "flagged": "ditandai", "ports": "port", "Flagged": "Ditandai", "Up": "Aktif", "shown": "tampil", "Flag for monitoring": "Tandai untuk dipantau", "Unflag": "Lepas tanda", "Graph": "Grafik", "Port": "Port",
  "Find a port or description": "Cari port atau deskripsi", "No ports match": "Tidak ada port yang cocok", "Inbound": "Masuk", "Outbound": "Keluar", "Inbound average": "Rata-rata masuk", "Outbound average": "Rata-rata keluar", "Inbound 95th percentile": "Persentil 95 masuk",
  "Outbound 95th percentile": "Persentil 95 keluar", "peak": "puncak", "moved": "berpindah", "Utilisation": "Pemakaian", "flagged ports": "port ditandai", "figures cover the last": "angka mencakup", "Download bandwidth report (CSV)": "Unduh laporan bandwidth (CSV)",
  "In now": "Masuk kini", "Out now": "Keluar kini", "In 95th": "Masuk P95", "Out 95th": "Keluar P95", "Peak use": "Pemakaian puncak", "By site": "Per lokasi", "Busiest first": "Tersibuk dulu", "Quietest first": "Tersepi dulu", "Order": "Urutan",
  "Device, port or purpose": "Perangkat, port atau fungsi", "Delete site": "Hapus lokasi", "Move them to another site": "Pindahkan ke lokasi lain", "still use this site.": "masih memakai lokasi ini.", "Delete this site?": "Hapus lokasi ini?", "Deleted": "Terhapus",
  "Delete the devices, subnets and VLANs too (cannot be undone)": "Hapus juga perangkat, subnet dan VLAN-nya (tidak bisa dibatalkan)", "devices match, type a little more": "perangkat cocok, ketik sedikit lagi", "No device matches": "Tidak ada perangkat yang cocok",
  "What is this port used for? (for example ISP Astinet, B2B, uplink to core). Empty keeps the description.": "Port ini dipakai untuk apa? (misal ISP Astinet, B2B, uplink ke core). Kosong = pakai deskripsi.",
  "Nothing flagged yet. Show All or Up, tick the ports that carry an ISP link or other crucial traffic, then Flag.": "Belum ada yang ditandai. Tampilkan Semua atau Aktif, centang port untuk ISP atau trafik penting lain, lalu Tandai.",
  "No port is flagged yet. Open a device, tick the ports that carry an ISP link, a B2B connection or an uplink, and press Flag for monitoring.": "Belum ada port yang ditandai. Buka perangkat, centang port untuk ISP, B2B atau uplink, lalu Tandai untuk dipantau.",
  "No history yet. A port records only after it is flagged, and the first rate needs two polls.": "Belum ada riwayat. Port baru merekam setelah ditandai dan rate pertama butuh dua kali polling.",
});
Object.assign(NODE.ID, { "committed": "komitmen", "Committed bandwidth (Mbit/s)": "Bandwidth komitmen (Mbit/s)", "Used for (for example ISP Astinet, B2B, uplink)": "Dipakai untuk (misal ISP Astinet, B2B, uplink)", "In, average": "Masuk, rata-rata", "Out, average": "Keluar, rata-rata",
  "Moved in": "Data masuk", "Moved out": "Data keluar", "Highest use": "Pemakaian tertinggi", "95th percentile": "Persentil 95", "of the committed bandwidth": "dari bandwidth komitmen", "95th": "P95", "No bandwidth known": "Bandwidth belum diketahui",
  "port speed; set the real bandwidth with Edit": "kecepatan port; isi bandwidth sebenarnya dengan Edit", "Port speed": "Kecepatan port", "Site (for the on-duty widget)": "Lokasi (untuk widget bertugas)",
  "History and graphs are kept for flagged ports. Percentages are calculated against the committed bandwidth, not the port speed.": "Riwayat dan grafik disimpan untuk port yang ditandai. Persentase dihitung terhadap bandwidth komitmen, bukan kecepatan port.",
  "Leave the bandwidth empty to keep what is set, 0 to fall back to the port speed.": "Kosongkan untuk mempertahankan nilai sekarang, 0 untuk kembali ke kecepatan port." });
Object.assign(NODE.ID, { "all": "semua", "Routed (IP)": "Routed (IP)", "VLAN interface": "Interface VLAN", "Member of": "Anggota", "native": "native", "allowed": "allowed", "IP and VLAN are not read yet. Press Read ports on the device page.": "IP dan VLAN belum dibaca. Tekan Baca port di halaman perangkat.", "Forget login": "Lupakan login", "95th, in / out": "Persentil 95, masuk / keluar", "from the configuration backup": "dari backup konfigurasi", "Device, port, IP, VLAN or purpose": "Perangkat, port, IP, VLAN, atau kegunaan", "Read ports": "Baca port", "Ports read": "Port terbaca", "IP and VLAN read": "IP dan VLAN dibaca",
  "devices up": "perangkat aktif", "Links up": "Link aktif", "Ports known": "Port diketahui", "with settings that do not match": "dengan setelan tidak cocok", "80% used or more": "Terpakai 80% atau lebih", "Down or full": "Putus atau penuh", "10 Gbps or more": "10 Gbps atau lebih", "port found by NODE, not yet confirmed": "port hasil temuan NODE, belum dipastikan", "Click to compare both ports": "Klik untuk membandingkan kedua port", "Port not known": "Port belum diketahui" });
