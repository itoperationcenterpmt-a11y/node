const intro = txt => html`<div class="card" style="margin-bottom:14px"><p class="sm" style="margin:0">${txt}</p></div>`;
/* Monitor: applications, servers (agent) and traffic (NetFlow) */
const SIZE = n => { if (n == null) return "-"; n = +n; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++ } return num(n, n < 10 ? 1 : 0) + " " + u[i] };
const meter = (p, w = 80, c = 92) => p == null ? html`<span class="mute">-</span>` : html`<div class="row sm" style="gap:6px;flex-wrap:nowrap"><div class="meter" style="flex:1;min-width:54px"><i style="width:${Math.min(100, p)}%;${p >= c ? "background:var(--red)" : p >= w ? "background:var(--amber)" : ""}"></i></div><span class="mono">${num(p, 0)}%</span></div>`;
const upt = s => s == null ? "-" : s >= 86400 ? Math.floor(s / 86400) + " d " + Math.floor(s % 86400 / 3600) + " h" : Math.floor(s / 3600) + " h " + Math.floor(s % 3600 / 60) + " m";
const AK = { http: "HTTP", tcp: "TCP", dns: "DNS", tls: "TLS" };

/* ================= Applications ================= */
NODE.pages.apps = async v => {
  const draw = async () => {
    const rows = await api("/apps"), devs = await api("/devices"), op = canOp(), bad = rows.filter(r => r.enabled && r.last_ok === false).length;
    v.innerHTML = html`${intro(t("Application checks answer a different question than ping: does the service itself work? NODE opens a web page, a TCP port, a DNS name or a certificate on a schedule, keeps the history, and opens an alert after two failed checks. Example: https://erp.example.com/health must answer 200, and its certificate must be valid for more than 14 days."))}<div class="grid g4"><div class="card tile"><span class="k">${t("Checks")}</span><span class="v">${rows.length}</span></div><div class="card tile ${bad ? "bad" : "ok"}"><span class="k">${t("Failing")}</span><span class="v">${bad}</span></div></div>
      <div class="bar" style="margin-top:14px">${op ? html`<button class="btn pri" data-ap="">${ic("plus")}${t("Add check")}</button>` : ""}<span class="mute sm">${t("Checks run from this server: a web page, a TCP port, a DNS name or a certificate. Two failures in a row open an alert.")}</span></div>
      <div class="tw"><table><thead><tr><th>${t("Status")}</th><th>${t("Check")}</th><th class="hide-sm">${t("Device")}</th><th class="hide-sm">${t("Result")}</th><th>${t("Time")}</th><th class="hide-sm">24 h</th><th></th></tr></thead><tbody>
      ${rows.map(r => html`<tr class="click" data-h="${r.id}"><td>${!r.enabled ? chip("unknown", t("paused")) : r.last_ok == null ? chip("unknown", "…") : r.last_ok ? chip("up", "OK") : chip("down", t("Failing"))}</td><td><b>${r.name}</b><div class="mute sm mono" style="word-break:break-all">${AK[r.kind]} ${r.target}</div></td>
        <td class="hide-sm">${r.device}</td><td class="hide-sm sm">${r.last_detail}${r.tls_days != null ? " · " + r.tls_days + " d" : ""}</td><td class="mono">${r.last_ms != null ? num(r.last_ms, 0) + " ms" : "-"}</td><td class="hide-sm">${r.avail_24h != null ? num(r.avail_24h, 1) + "%" : "-"}</td>
        <td class="nowrap">${op ? html`<button class="btn sm" data-run="${r.id}">${t("Run now")}</button><button class="btn sm" data-ap="${r.id}">${t("Edit")}</button>` : ""}</td></tr>`)}</tbody></table></div>${rows.length ? "" : html`<div class="empty">${t("No checks yet")}</div>`}`.s;
    $$("[data-ap]", v).forEach(b => b.onclick = e => { e.stopPropagation(); form(rows.find(r => r.id == b.dataset.ap), devs) });
    $$("[data-run]", v).forEach(b => b.onclick = async e => { e.stopPropagation(); b.disabled = true; await post(`/apps/${b.dataset.run}/run`).catch(fail); draw() });
    $$("[data-h]", v).forEach(r => r.onclick = () => hist(rows.find(x => x.id == r.dataset.h)));
  };
  const hist = async r => { const h = await api(`/apps/${r.id}/history?hours=24`), m = modal(html`<div class="row"><h3>${r.name}</h3><button class="btn sm right" data-act="closeModal">${t("Close")}</button></div><p class="mute sm">${r.last_detail}</p>
    ${chartSvg(h.filter(x => x.ok).map(x => ({ t: x.t, v: x.v })), { unit: " ms", h: 160 })}<div class="mute sm">${h.filter(x => !x.ok).length} ${t("failures in the last 24 hours")}</div>`) };
  const form = (r, devs) => { r = r || { kind: "http", interval_s: 60, timeout_s: 8, warn_ms: 2000, verify_tls: true, enabled: true, target: "https://" };
    const m = modal(html`<h3>${r.id ? t("Edit check") : t("Add check")}</h3><form id="af" class="grid g2" style="margin-top:10px">${fld("name", t("Name"), r.name, "text", "required")}
      <label class="f"><span>${t("Runs on device")}</span><input name="devtext" list="adl" autocomplete="off" required placeholder="${t("Type a name, IP or site")}" value="${esc(((d0) => d0 ? devLabel(d0) : "")(devs.find(d => d.id === r.device_id)))}" style="width:100%">${devList("adl", devs)}</label>
      <label class="f"><span>${t("Type")}</span><select name="kind" style="width:100%">${Object.keys(AK).map(k => html`<option value="${k}" ${k === r.kind ? "selected" : ""}>${AK[k]}</option>`)}</select></label>
      ${fld("target", t("Target (URL, host:port or name)"), r.target, "text", "required")}<p class="mute sm" id="ah" style="grid-column:1/-1;margin:0"></p>${fld("expect", t("Expected (HTTP status or text, DNS address)"), r.expect)}${fld("warn_ms", t("Slow above (ms)"), r.warn_ms, "number")}${fld("interval_s", t("Every (seconds)"), r.interval_s, "number")}${fld("timeout_s", t("Timeout (seconds)"), r.timeout_s, "number")}
      <label class="row sm"><input type="checkbox" name="verify_tls" style="width:auto;min-height:auto" ${r.verify_tls ? "checked" : ""}> ${t("Verify the certificate")}</label><label class="row sm"><input type="checkbox" name="enabled" style="width:auto;min-height:auto" ${r.enabled ? "checked" : ""}> ${t("Active")}</label>
      <div class="row" style="grid-column:1/-1;justify-content:flex-end">${r.id ? html`<button type="button" class="btn dng" id="adel" style="margin-right:auto">${t("Delete")}</button>` : ""}<button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
    const hint = () => { $("#ah", m).textContent = { http: t("A full address such as https://erp.example.com/health. Expected: a status code (200) or a word that must appear on the page."), tcp: t("host:port, for example 10.181.1.20:3306. It passes when the port accepts a connection."),
      dns: t("A name to resolve, for example mail.example.com. Expected: the address it must return (optional)."), tls: t("A host or host:port. An alert opens when the certificate expires within 14 days.") }[$("#af select[name=kind]", m).value] };
    $("#af select[name=kind]", m).onchange = hint; hint();
    $("#af", m).onsubmit = async e => { e.preventDefault(); const d = new FormData(e.target), b = Object.fromEntries(d); const dv = devFind(b.devtext, devs)?.dev; if (!dv) return toast(t("No device matches"), true); delete b.devtext; Object.assign(b, { device_id: dv.id, warn_ms: +b.warn_ms, interval_s: +b.interval_s, timeout_s: +b.timeout_s, verify_tls: d.has("verify_tls"), enabled: d.has("enabled") });
      try { r.id ? await api("/apps/" + r.id, { method: "PUT", body: b }) : await post("/apps", b); m.remove(); toast(t("Saved")); draw() } catch (er) { fail(er) } };
    $("#adel", m)?.addEventListener("click", () => confirmBox(t("Delete this check and its history?"), async () => { await api("/apps/" + r.id, { method: "DELETE" }).catch(fail); m.remove(); draw() })) };
  await draw(); every(30, async () => { if (!$(".modal")) await draw() });
};

/* ================= Servers ================= */
NODE.pages.servers = async v => {
  const agentWizard = () => {
    let tok = "<AGENT_TOKEN>", osTab = "linux";
    const base = location.origin;
    const linuxScript = () => `# 1. Download NODE agent & install to /opt/node-agent
sudo mkdir -p /opt/node-agent
sudo curl -fsSL ${base}/static/agent/node_agent.py -o /opt/node-agent/node_agent.py

# 2. Store token securely (root-only, never in ps args)
echo '${tok}' | sudo tee /etc/node-agent.token >/dev/null
sudo chmod 600 /etc/node-agent.token

# 3. Create & start systemd service
sudo tee /etc/systemd/system/node-agent.service >/dev/null <<'EOF'
[Unit]
Description=NODE Server Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/node-agent/node_agent.py --url ${base} --token-file /etc/node-agent.token
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now node-agent
sudo systemctl status node-agent --no-pager`;

    const winScript = () => `# Run in Administrator PowerShell
New-Item -ItemType Directory -Force -Path "C:\\ProgramData\\NodeAgent" | Out-Null
Invoke-WebRequest -Uri "${base}/static/agent/node_agent.py" -OutFile "C:\\ProgramData\\NodeAgent\\node_agent.py"
Set-Content -Path "C:\\ProgramData\\NodeAgent\\token.txt" -Value "${tok}" -NoNewline

# Register Scheduled Task to run at system startup as SYSTEM
$act = New-ScheduledTaskAction -Execute "python.exe" -Argument "C:\\ProgramData\\NodeAgent\\node_agent.py --url ${base} --token-file C:\\ProgramData\\NodeAgent\\token.txt"
$trg = New-ScheduledTaskTrigger -AtStartup
$prn = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$set = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0)
Register-ScheduledTask -TaskName "NodeServerAgent" -Action $act -Trigger $trg -Principal $prn -Settings $set -Force
Start-ScheduledTask -TaskName "NodeServerAgent"`;

    const m = modal("");
    const renderWiz = () => {
      const box = $(".box", m);
      const script = osTab === "linux" ? linuxScript() : winScript();
      box.innerHTML = html`
        <div class="row"><h3>${t("Install Server Agent")}</h3><button class="btn sm right" data-act="closeModal">${t("Close")}</button></div>
        <p class="mute sm" style="margin:6px 0 12px">${t("Make sure the server is registered as a device first (matching its IP or hostname), then run the setup script below.")}</p>
        <div class="row" style="margin-bottom:12px">
          ${S.user.role === "admin" ? html`<button class="btn sm pri" id="genTok">${ic("key")} ${t("Generate agent token")}</button>` : ""}
          <span class="mute sm mono" id="tokSt">${tok === "<AGENT_TOKEN>" ? t("Replace <AGENT_TOKEN> or generate one above") : t("Token embedded in script below (copy now, shown once)")}</span>
        </div>
        <div class="tabs" style="margin-bottom:10px">
          <button type="button" class="${osTab === "linux" ? "on" : ""}" data-os="linux">Linux (systemd)</button>
          <button type="button" class="${osTab === "windows" ? "on" : ""}" data-os="windows">Windows (PowerShell)</button>
        </div>
        <pre class="out mono" id="agCmd" style="max-height:320px;overflow:auto;font-size:11.5px">${script}</pre>
        <div class="row" style="margin-top:12px;justify-content:space-between">
          <a class="btn sm" href="/static/agent/node_agent.py" download>${ic("dl")} ${t("Download node_agent.py")}</a>
          <div class="row sm">
            <button class="btn pri" id="cpScr">${ic("copy")} ${t("Copy script")}</button>
            <button class="btn" data-act="closeModal">${t("Done")}</button>
          </div>
        </div>`.s;
      $$("[data-os]", box).forEach(b => b.onclick = () => { osTab = b.dataset.os; renderWiz() });
      $("#genTok", box)?.addEventListener("click", async () => {
        try {
          const r = await post("/admin/tokens", { name: "agent-" + new Date().toISOString().slice(0, 10), scope: "agent" });
          tok = r.token; toast(t("Agent token generated & embedded")); renderWiz();
        } catch (er) { fail(er) }
      });
      $("#cpScr", box).onclick = async () => {
        try { await navigator.clipboard.writeText(script); toast(t("Script copied")) } catch { toast(t("Copy failed — select manually"), true) }
      };
    };
    renderWiz();
  };

  const draw = async () => {
    const rows = await api("/servers");
    const online = rows.filter(r => (Date.now() - new Date(r.ts)) <= 300000).length;
    const hot = rows.filter(r => (r.cpu || 0) >= 85 || (r.mem || 0) >= 85 || (r.disk_max || 0) >= 85).length;
    v.innerHTML = html`${intro(t("Servers: a lightweight Python agent on Linux or Windows reports CPU, memory, swap, disks, network RX/TX, top processes, and critical services (sshd, nginx, postgresql, docker, MSSQLSERVER)."))}
      <div class="grid g4" style="margin-bottom:14px">
        <div class="card tile"><span class="k">${t("Monitored servers")}</span><span class="v">${rows.length}</span><span class="s">${online} ${t("reporting")}</span></div>
        <div class="card tile ${hot ? "warn" : "ok"}"><span class="k">${t("High load / disk")}</span><span class="v">${hot}</span><span class="s">≥ 85% CPU / RAM / Disk</span></div>
      </div>
      <div class="bar">
        ${S.user.role === "admin" ? html`<button class="btn pri" id="addSrv">${ic("plus")} ${t("Add Server")}</button>` : ""}
        <button class="btn" id="wizBtn">${ic("term")} ${t("Install Agent Wizard")}</button>
        <a class="btn right" href="/static/agent/node_agent.py" download>${ic("dl")} ${t("Download agent")}</a>
      </div>
      ${rows.length ? html`<div class="tw"><table id="srvtab"><thead><tr><th>${t("Server")}</th><th>CPU</th><th>${t("Memory")}</th><th class="hide-sm">${t("Disk")}</th><th class="hide-sm">${t("Uptime")}</th><th>${t("Reported")}</th><th></th></tr></thead><tbody>
      ${rows.map(r => { const old = (Date.now() - new Date(r.ts)) > 300000; return html`<tr class="click" data-sv="${r.id}"><td><b>${r.name}</b><div class="mute sm">${r.os}</div></td><td style="min-width:110px">${meter(r.cpu, 80, 92)}</td><td style="min-width:110px">${meter(r.mem, 85, 95)}</td><td class="hide-sm" style="min-width:110px">${meter(r.disk_max, 85, 95)}</td>
        <td class="hide-sm sm">${upt(r.uptime_s)}</td><td>${old ? chip("down", ago(r.ts)) : html`<span class="mute sm">${ago(r.ts)}</span>`}${r.alerts ? html` <span class="chip c-critical">${r.alerts}</span>` : ""}</td><td class="mute sm">${r.watched ? r.watched + " " + t("services watched") : ""}</td></tr>` })}</tbody></table></div>`
        : html`<div class="card"><h3>${t("Get started with Server Monitoring")}</h3>
          <p class="sm mute">${t("Follow these 3 quick steps to start monitoring your Linux or Windows servers:")}</p>
          <ol class="sm" style="line-height:1.8;padding-left:18px">
            <li>${t("Click")} <b>+ ${t("Add Server")}</b> ${t("to register the server IP/hostname (Category: PC & Server, Role: Server).")}</li>
            <li>${t("Click")} <b>${t("Install Agent Wizard")}</b> ${t("to generate an agent token and copy the 1-click systemd / PowerShell setup script.")}</li>
            <li>${t("Run the script on the server — metrics, disks, processes, and watched services will appear within 60 seconds.")}</li>
          </ol>
          <div class="row" style="margin-top:10px">
            ${S.user.role === "admin" ? html`<button class="btn pri" id="addSrv2">${ic("plus")} ${t("Add Server")}</button>` : ""}
            <button class="btn" id="wizBtn2">${ic("term")} ${t("Install Agent Wizard")}</button>
          </div></div>`}`.s;
    NODE.enhanceTable($("#srvtab", v));
    $("#addSrv", v)?.addEventListener("click", () => NODE.deviceForm?.({ category: "pc", role: "server" }));
    $("#addSrv2", v)?.addEventListener("click", () => NODE.deviceForm?.({ category: "pc", role: "server" }));
    $("#wizBtn", v)?.addEventListener("click", agentWizard);
    $("#wizBtn2", v)?.addEventListener("click", agentWizard);
    $$("[data-sv]", v).forEach(r => r.onclick = () => detail(+r.dataset.sv));
  };
  const detail = async id => {
    const d = await api("/servers/" + id + "?hours=6").catch(fail); if (!d) return;
    const S6 = d.series, line = (k, o) => chartSvg((S6[k] || []).map(x => ({ t: x.t, v: x.v })), { h: 110, ...o });
    const maxDisk = (d.disks || []).reduce((m, x) => Math.max(m, x.used_pct || 0), 0);
    const PRESETS = {
      "Linux Web/DB": ["sshd", "nginx", "postgresql", "cron"],
      "Docker Host": ["sshd", "docker", "containerd"],
      "Windows Core": ["W32Time", "TermService", "Dnscache", "EventLog"],
      "Windows IIS/SQL": ["W3SVC", "MSSQLSERVER", "SQLSERVERAGENT"],
    };
    const m = modal(html`<div class="row"><h3>${d.name}</h3><span class="mute mono">${d.ip}</span><span class="mute sm">${d.os} · ${d.cpus || "?"} CPU · ${SIZE(d.mem_total)} RAM · agent ${d.agent}</span><button class="btn sm right" data-act="closeModal">${t("Close")}</button></div>
      ${d.alerts.length ? d.alerts.map(a => html`<div class="row sm" style="margin:4px 0"><span class="mono">${a.code}</span>${chip(a.severity)}<span>${a.title}</span></div>`) : ""}
      <div class="grid g4" style="margin-top:10px">
        <div class="card">${NODE.dialGauge(d.cpu, "CPU", { max: 100, unit: "%", warn: 80, crit: 92 })}</div>
        <div class="card">${NODE.dialGauge(d.mem, t("Memory"), { max: 100, unit: "%", warn: 85, crit: 95 })}</div>
        <div class="card">${NODE.dialGauge(d.disks?.length ? maxDisk : null, t("Max Disk"), { max: 100, unit: "%", warn: 85, crit: 95 })}</div>
        <div class="card">${NODE.dialGauge(d.swap, "Swap", { max: 100, unit: "%", warn: 50, crit: 80 })}</div>
      </div>
      <div class="grid g4" style="margin-top:10px">
        <div><h4 class="mute sm">CPU (6h)</h4>${line("srv.cpu", { max: 100, unit: "%" })}</div>
        <div><h4 class="mute sm">${t("Memory")} (6h)</h4>${line("srv.mem", { max: 100, unit: "%" })}</div>
        <div><h4 class="mute sm">${t("Network")} RX</h4>${line("srv.net_rx", { bps: true, color: "var(--green)" })}</div>
        <div><h4 class="mute sm">${t("Network")} TX</h4>${line("srv.net_tx", { bps: true, color: "var(--cyan)" })}</div>
      </div>
      <div class="grid g2" style="margin-top:10px"><div><h4 class="mute sm">${t("Disks")}</h4>${(d.disks || []).map(x => html`<div class="row sm" style="margin:5px 0"><span class="mono" style="min-width:90px">${x.mount}</span><div style="flex:1">${meter(x.used_pct, 85, 95)}</div><span class="mute">${SIZE(x.total)}</span></div>`)}
        <h4 class="mute sm" style="margin-top:10px">${t("Busiest processes")}</h4>${(d.procs || []).map(p => html`<div class="row sm" style="margin:3px 0"><span style="min-width:140px">${p.name}</span><span class="mono">${p.cpu}% CPU</span><span class="mono mute">${p.mem}% RAM</span></div>`)}</div>
        <div><h4 class="mute sm">${t("Services to watch")}</h4><p class="mute sm">${t("One name per line (systemd unit, process, or Windows service). An alert opens when one is not running.")}</p>
        ${canOp() ? html`<div class="row sm" style="margin-bottom:6px"><span class="mute sm">${t("Presets")}:</span>${Object.keys(PRESETS).map(k => html`<button type="button" class="btn sm" data-pr="${k}">+ ${k}</button>`)}</div>` : ""}
        <textarea id="wl" class="mono" style="min-height:100px" ${canOp() ? "" : "disabled"}>${d.watch.join("\n")}</textarea>
        ${(d.services || []).map(s => html`<span class="chip c-${s.running ? "up" : "down"}" style="margin:2px">${s.name}</span>`)}${canOp() ? html`<div class="row" style="margin-top:8px"><button class="btn pri" id="ws">${t("Save")}</button></div>` : ""}</div></div>`);
    $$("[data-pr]", m).forEach(b => b.onclick = () => {
      const ta = $("#wl", m), cur = new Set(ta.value.split("\n").map(x => x.trim()).filter(Boolean));
      PRESETS[b.dataset.pr].forEach(x => cur.add(x));
      ta.value = [...cur].join("\n");
    });
    $("#ws", m)?.addEventListener("click", async () => { try { await api(`/servers/${id}/watch`, { method: "PUT", body: { names: $("#wl", m).value.split("\n") } }); toast(t("Saved")) } catch (er) { fail(er) } });
  };
  await draw(); every(30, async () => { if (!$(".modal")) await draw() });
};

/* ================= Traffic (NetFlow / IPFIX) ================= */
NODE.pages.traffic = async v => {
  const f = { minutes: 60, exporter: "", src: "", dst: "", port: "" };
  const draw = async () => {
    f.minutes = NODE.range;
    const qs = new URLSearchParams({ minutes: f.minutes, exporter: f.exporter, src: f.src, dst: f.dst, port: f.port || 0 });
    const s = await api("/flow/summary?" + qs), tot = s.total, rc = s.receiver, max = a => Math.max(1, ...a.map(x => +x.bytes));
    const bars = (rows, lab, click) => rows.length ? rows.map(x => html`<div class="row sm" style="margin:5px 0;flex-wrap:nowrap;cursor:${click ? "pointer" : "default"}" ${raw(click ? `data-${click}="${esc(x.ip || x.exporter || "")}"` : "")}><span style="min-width:130px;max-width:170px;overflow:hidden;text-overflow:ellipsis" title="${lab(x)}">${lab(x)}</span>
      <div class="meter" style="flex:1"><i style="width:${+x.bytes / max(rows) * 100}%"></i></div><span class="mono" style="min-width:70px;text-align:right">${SIZE(x.bytes)}</span></div>`) : html`<div class="empty">${t("No traffic yet")}</div>`;
    v.innerHTML = html`${intro(t("Traffic: routers and firewalls that export NetFlow or IPFIX send their conversations here. It answers who talks to whom, which applications use the bandwidth and which hosts are the top talkers. The per-port bandwidth of your ISP links is on the Interfaces tab."))}<form id="tf" class="bar"><select name="exporter"><option value="">${t("All exporters")}</option>${s.exporters.map(e => html`<option value="${e.exporter}" ${e.exporter === f.exporter ? "selected" : ""}>${e.name || e.exporter}</option>`)}</select>
        <input name="src" placeholder="${t("Source IP")}" value="${f.src}" style="max-width:140px"><input name="dst" placeholder="${t("Destination IP")}" value="${f.dst}" style="max-width:140px"><input name="port" placeholder="${t("Port")}" value="${f.port}" style="max-width:90px" inputmode="numeric">
        <button class="btn pri">${t("Apply")}</button>${f.exporter || f.src || f.dst || f.port ? html`<button type="button" class="btn" id="clr">${t("Clear")}</button>` : ""}</form>
      <div class="grid g4"><div class="card tile"><span class="k">${t("Volume")}</span><span class="v">${SIZE(tot.bytes)}</span></div><div class="card tile"><span class="k">${t("Average speed")}</span><span class="v">${bps(tot.bps)}</span></div>
        <div class="card tile"><span class="k">${t("Flows")}</span><span class="v">${num(tot.flows)}</span></div><div class="card tile"><span class="k">${t("Packets")}</span><span class="v">${num(tot.pkts)}</span></div></div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Traffic over time")}</h3></div>${chartSvg(s.series.map(x => ({ t: x.t, v: x.bytes * 8 / (s.step_min * 60) })), { bps: true, h: 170 })}</div>
      <div class="grid g2" style="margin-top:14px"><div class="card"><div class="hd"><h3>${t("Top sources")}</h3></div>${bars(s.top_src, x => x.name || x.ip, "ip")}</div><div class="card"><div class="hd"><h3>${t("Top destinations")}</h3></div>${bars(s.top_dst, x => x.name || x.ip, "dip")}</div>
        <div class="card"><div class="hd"><h3>${t("Applications")}</h3></div>${bars(s.apps, x => x.app + " (" + x.proto + ")")}</div><div class="card"><div class="hd"><h3>${t("Conversations")}</h3></div>${bars(s.conversations, x => x.src + " → " + x.dst)}</div>
        <div class="card"><div class="hd"><h3>${t("Exporters")}</h3></div>${bars(s.exporters, x => x.name || x.exporter)}</div><div class="card"><div class="hd"><h3>${t("Busiest interfaces (SNMP index)")}</h3></div>${bars(s.interfaces, x => x.exporter + " #" + x.in_if)}</div></div>
      <p class="mute sm" style="margin-top:12px">${t("Point your router, switch or firewall NetFlow v5/v9 or IPFIX export to")} ${location.hostname} ${t("UDP port 2055 (IPFIX 4739). Received")}: ${num(rc.packets)} ${t("packets")}, ${num(rc.flows)} ${t("flows")}, ${rc.templates} ${t("templates")}${rc.no_template ? ", " + rc.no_template + " " + t("waiting for a template") : ""}.</p>`.s;
    $("#tf", v).onsubmit = e => { e.preventDefault(); const d = Object.fromEntries(new FormData(e.target)); Object.assign(f, d); draw().catch(fail) };
    $("#clr", v)?.addEventListener("click", () => { Object.assign(f, { exporter: "", src: "", dst: "", port: "" }); draw() });
    $$("[data-ip]", v).forEach(b => b.onclick = () => { f.src = b.dataset.ip; draw() }); $$("[data-dip]", v).forEach(b => b.onclick = () => { f.dst = b.dataset.dip; draw() });
  };
  await draw(); every(60, async () => { if (!$(".modal") && document.activeElement?.tagName !== "INPUT") await draw() });
};

Object.assign(NODE.ID, {
  "Checks": "Pengecekan", "Failing": "Gagal", "Add check": "Tambah pengecekan", "Edit check": "Ubah pengecekan", "Run now": "Jalankan sekarang", "paused": "dijeda", "Result": "Hasil", "Runs on device": "Berjalan di perangkat",
  "Download agent": "Unduh agen", "Reported": "Laporan", "Memory": "Memori", "Disk": "Disk", "Uptime": "Waktu aktif", "Disks": "Disk", "Busiest processes": "Proses tersibuk", "Services to watch": "Layanan yang dipantau", "Network": "Jaringan",
  "No server reports yet": "Belum ada laporan server", "Volume": "Volume", "Average speed": "Kecepatan rata-rata", "Flows": "Aliran", "Packets": "Paket", "Traffic over time": "Lalu lintas dari waktu ke waktu", "Top sources": "Sumber teratas",
  "Top destinations": "Tujuan teratas", "Applications": "Aplikasi", "Conversations": "Percakapan", "Exporters": "Pengirim flow", "All exporters": "Semua pengirim", "No traffic yet": "Belum ada lalu lintas", "Source IP": "IP sumber", "Destination IP": "IP tujuan",
  "Apply": "Terapkan", "Clear": "Hapus filter", "Device": "Perangkat", "Time": "Waktu", "Type": "Tipe",
});
Object.assign(NODE.ID, { "A full address such as https://erp.example.com/health. Expected: a status code (200) or a word that must appear on the page.": "Alamat lengkap seperti https://erp.example.com/health. Diharapkan: kode status (200) atau kata yang harus muncul di halaman.", "host:port, for example 10.181.1.20:3306. It passes when the port accepts a connection.": "host:port, misalnya 10.181.1.20:3306. Lolos bila port menerima koneksi.", "A name to resolve, for example mail.example.com. Expected: the address it must return (optional).": "Nama yang di-resolve, misalnya mail.example.com. Diharapkan: alamat yang harus dikembalikan (opsional).", "A host or host:port. An alert opens when the certificate expires within 14 days.": "Host atau host:port. Alert terbuka bila sertifikat habis dalam 14 hari." });
