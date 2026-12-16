/* Configure and Admin */
const diffHtml = lines => html`<pre class="out diff">${lines.length ? lines.map(l => html`<span class="${l.startsWith("+") && !l.startsWith("+++") ? "a" : l.startsWith("-") && !l.startsWith("---") ? "d" : l.startsWith("@@") ? "h" : ""}">${l}</span>\n`) : t("No differences")}</pre>`;
const tabBar = (list, cur) => html`<div class="tabs">${list.map(([k, l]) => html`<button data-t="${k}" class="${k === cur ? "on" : ""}">${t(l)}</button>`)}</div>`;
const mlabel = m => t({ duty: "On duty", people: "Personnel", ssh: "SSH", remote: "Tools", ipam: "IPAM", cmdb: "CMDB assets", reference: "Reference", utilities: "Utilities", clients: "Clients", wifi: "Wi-Fi", ifaces: "Interfaces", sites: "Sites", maintenance: "Maintenance", map: "Service map", services: "CMDB services", apps: "Applications", servers: "Servers", traffic: "Traffic", siem: "Security events", siemrules: "Security rules" }[m] || m.charAt(0).toUpperCase() + m.slice(1));
const BUILTIN = ["name", "ip", "site", "vendor", "model"];

NODE.pages.configure = async (v, r) => {
  const admin = S.user.role === "admin", op = S.user.role !== "viewer";
  const tabs = [["backups", "Backups"], ["push", "Push"], ["compliance", "Compliance"], ["jobs", "Jobs"], ...(admin ? [["templates", "Templates"]] : [])];
  const initTab = tabs.some(x => x[0] === r?.q?.get("tab")) ? r.q.get("tab") : "backups";
  let tab = initTab; const devs = (await api("/devices")).filter(d => !S.site || d.site === S.site);
  const open = async (k, sync = true) => {
    tab = k;
    if (sync) history.replaceState(null, "", "#/configure?tab=" + k);
    v.innerHTML = tabBar(tabs, tab).s + `<div id="tb"></div>`; $$("[data-t]", v).forEach(b => b.onclick = () => open(b.dataset.t)); await T[k]($("#tb", v));
  };
  const T = {
    async backups(el) {
      let dev = ""; const draw = async () => {
        const rows = await api("/config/snapshots" + (dev ? "?device_id=" + dev : "")), picked = new Set();
        el.innerHTML = html`<div class="bar"><select id="dv"><option value="">${t("All devices")}</option>${devs.map(d => html`<option value="${d.id}" ${d.id == dev ? "selected" : ""}>${d.name}</option>`)}</select>
          ${op ? html`<button class="btn pri" id="bk">${t("Back up")} ${dev ? t("this device") : t("all devices")}</button>` : ""}<button class="btn" id="cmp" disabled>${t("Compare selected")}</button></div>
          <div class="tw"><table><thead><tr><th></th><th>${t("Device")}</th><th>${t("Taken")}</th><th>${t("Source")}</th><th>${t("By")}</th><th>SHA</th><th></th></tr></thead><tbody>
          ${rows.map(r => html`<tr><td><input type="checkbox" class="pk" value="${r.id}" style="min-height:auto;width:auto"></td><td><b>${r.device}</b> ${r.is_golden ? html`<span class="chip c-up" style="margin-left:4px">★ GOLDEN</span>` : ""}</td><td>${dt(r.taken_at)}</td><td>${r.source}</td><td>${r.taken_by}</td><td class="mono">${r.sha.slice(0, 8)}</td><td class="nowrap"><button class="btn sm" data-view="${r.id}">${t("View")}</button> ${op && !r.is_golden ? html`<button class="btn sm" data-gold="${r.id}" title="${t("Set as Golden baseline")}">★ ${t("Golden")}</button>` : ""}</td></tr>`)}</tbody></table></div>${rows.length ? "" : html`<div class="empty">${t("No backups yet")}</div>`}`.s;
        $("#dv", el).onchange = e => { dev = e.target.value; draw() };
        $("#bk", el)?.addEventListener("click", async e => { e.target.disabled = true; try { const r = await post("/config/backup", { device_ids: dev ? [+dev] : [] }); toast(`${r.filter(x => x.ok).length} OK, ${r.filter(x => !x.ok).length} ${t("skipped or failed")}`); draw() } catch (er) { fail(er); e.target.disabled = false } });
        $$(".pk", el).forEach(c => c.onchange = () => { c.checked ? picked.add(c.value) : picked.delete(c.value); $("#cmp", el).disabled = picked.size !== 2 });
        $("#cmp", el).onclick = async () => { const [a, b] = [...picked].sort((x, y) => x - y); const d = await api(`/config/diff?a=${a}&b=${b}`); modal(html`<h3>${d.a.device} → ${d.b.device}</h3><div class="mute sm">${dt(d.a.taken_at)} → ${dt(d.b.taken_at)}</div>${diffHtml(d.lines)}<div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" data-act="closeModal">${t("Close")}</button></div>`) };
        $$("[data-view]", el).forEach(b => b.onclick = async () => { const s = await api("/config/snapshots/" + b.dataset.view); modal(html`<h3>${s.device}</h3><div class="mute sm">${dt(s.taken_at)}</div><pre class="out">${s.content}</pre><div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" data-act="closeModal">${t("Close")}</button></div>`) });
        $$("[data-gold]", el).forEach(b => b.onclick = async () => { try { await post(`/config/snapshots/${b.dataset.gold}/golden`); toast(t("Golden baseline updated")); draw() } catch (er) { fail(er) } });
      }; await draw();
    },
    async push(el) {
      if (!op) { el.innerHTML = html`<div class="empty">${t("Requires the operator role")}</div>`.s; return }
      const tpl = await api("/config/templates");
      el.innerHTML = html`<div class="grid g2"><div class="card"><label class="f"><span>${t("Template")}</span><select id="tp" style="width:100%"><option value="">${t("Free text")}</option>${tpl.map(x => html`<option value="${x.id}">${x.name}</option>`)}</select></label>
        <label class="f"><span>${t("Commands")} (<code>{{variable}}</code>)</span><textarea id="bd" class="mono" style="min-height:150px" placeholder="ntp server {{ntp}}"></textarea></label><div id="vr"></div></div>
        <div class="card"><div class="hd"><h3>${t("Devices")}</h3></div><div class="tw" style="max-height:260px;overflow:auto"><table><tbody>${devs.map(d => html`<tr><td style="width:30px"><input type="checkbox" class="ck" value="${d.id}" style="min-height:auto;width:auto"></td><td>${d.name}</td><td class="mute">${t("role_" + d.role)}</td></tr>`)}</tbody></table></div></div></div>
        <div class="row" style="margin:14px 0"><button class="btn" id="pv">${t("Preview")}</button><span class="mute sm">${t("Nothing is sent until you confirm. Each device is backed up before and after.")}</span></div><div id="plan"></div>`.s;
      const vars = () => { const names = [...new Set([...$("#bd", el).value.matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map(m => m[1]))].filter(n => !BUILTIN.includes(n)); const cur = Object.fromEntries($$("[data-var]", el).map(i => [i.dataset.var, i.value])); $("#vr", el).innerHTML = names.map(n => html`<label class="f"><span>${n}</span><input data-var="${n}" value="${cur[n] || ""}"></label>`).join("") };
      $("#bd", el).oninput = vars; $("#tp", el).onchange = e => { const x = tpl.find(y => y.id == e.target.value); if (x) { $("#bd", el).value = x.body; vars() } };
      const body = () => ({ body: $("#bd", el).value, vars: Object.fromEntries($$("[data-var]", el).map(i => [i.dataset.var, i.value])), device_ids: $$(".ck:checked", el).map(c => +c.value) });
      $("#pv", el).onclick = async () => {
        const b = body(); if (!b.body.trim() || !b.device_ids.length) return toast(t("Add commands and pick devices"), true);
        try {
          const r = await post("/config/push", { ...b, dry_run: true });
          $("#plan", el).innerHTML = html`<div class="card"><div class="hd"><h3>${t("Preview")}</h3></div>${r.plan.map(p => html`<h4 style="margin:10px 0 0">${p.device}</h4><pre class="out">${p.commands.join("\n")}</pre>${p.danger.length ? html`<div class="sm" style="color:var(--red)">${t("Destructive commands found")}: ${p.danger.join(", ")}</div>` : ""}`)}
            <div class="row" style="margin-top:12px"><input id="cf" placeholder="${t("Type the number of devices to confirm")}: ${r.plan.length}" style="max-width:320px"><button class="btn pri" id="ex">${t("Push now")}</button></div></div>`.s;
          $("#ex", el).onclick = async () => { try { const x = await post("/config/push", { ...b, dry_run: false, confirm: $("#cf", el).value, name: "Push " + new Date().toLocaleString() }); toast(t("Job started")); open("jobs") } catch (er) { fail(er) } };
        } catch (er) { fail(er) }
      };
    },
    async compliance(el) {
      const [rows, rules, drift] = await Promise.all([api("/config/compliance"), api("/config/rules"), api("/config/drift").catch(() => [])]);
      const devsN = [...new Set(rows.map(r => r.device))], ruleN = [...new Set(rows.map(r => r.rule))], g = (d, r) => rows.find(x => x.device === d && x.rule === r);
      const bad = rows.filter(r => !r.pass).length, drifted = drift.filter(x => x.drifted).length;
      el.innerHTML = html`<div class="grid g4" style="margin-bottom:14px">
          <div class="card tile ${bad ? "warn" : "ok"}"><span class="k">${t("Failing checks")}</span><span class="v">${bad}</span><span class="s">${t("of")} ${rows.length}</span></div>
          <div class="card tile ${drifted ? "warn" : "ok"}"><span class="k">${t("Config Drift")}</span><span class="v">${drifted}</span><span class="s">${t("of")} ${drift.length} ${t("Golden baselines")}</span></div>
        </div>
        <div class="card" style="margin-bottom:14px"><div class="hd"><h3>${t("Golden Baseline Drift")}</h3><span class="mute sm right">${t("Mark any snapshot as ★ Golden under Backups to enable drift alerting.")}</span></div>
          ${drift.length ? html`<div class="tw"><table><thead><tr><th>${t("Device")}</th><th>${t("Golden Baseline")}</th><th>${t("Latest Snapshot")}</th><th>${t("Status")}</th><th></th></tr></thead><tbody>
            ${drift.map(x => html`<tr><td><b>${x.device}</b></td><td class="sm mute">${dt(x.golden_at)}</td><td class="sm mute">${dt(x.latest_at)}</td><td>${x.drifted ? chip("warning", `${t("Drifted")} (${x.drift_lines} lines)`) : chip("up", t("Clean"))}</td><td>${x.drifted ? html`<button class="btn sm" data-ddiff="${x.golden_id}:${x.latest_id}">${t("Compare vs Golden")}</button>` : ""}</td></tr>`)}
          </tbody></table></div>` : html`<div class="empty">${t("No Golden baselines set yet. Open Backups and click ★ Golden on a known-good config.")}</div>`}
        </div>
        ${rows.length ? html`<div class="tw"><table><thead><tr><th>${t("Device")}</th>${ruleN.map(r => html`<th>${r}</th>`)}</tr></thead><tbody>${devsN.map(d => html`<tr><td>${d}</td>${ruleN.map(r => { const x = g(d, r); return html`<td>${x ? chip(x.pass ? "up" : x.severity === "critical" ? "critical" : "warning", x.pass ? t("pass") : t("fail")) : "-"}</td>` })}</tr>`)}</tbody></table></div>` : html`<div class="empty">${t("Back up devices first. Rules run on the latest backup.")}</div>`}
        ${S.user.role === "admin" ? html`<div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Rules")}</h3></div>${rules.map(r => html`<div class="row sm" style="margin:6px 0"><b>${r.name}</b><code class="mono">${r.must_match ? "" : "NOT "}${r.pattern}</code><span class="mute">${r.os_profile || t("all profiles")}</span><button class="btn sm dng right" data-rd="${r.id}">${t("Delete")}</button></div>`)}
        <form id="rf" class="row" style="margin-top:10px"><input name="name" placeholder="${t("Name")}" required style="max-width:200px"><input name="pattern" placeholder="regex" required style="max-width:240px"><label class="row sm"><input type="checkbox" name="must" checked style="width:auto;min-height:auto"> ${t("must match")}</label><button class="btn">${t("Add rule")}</button></form></div>` : ""}`.s;
      $$("[data-ddiff]", el).forEach(b => b.onclick = async () => { const [a, c] = b.dataset.ddiff.split(":"); const d = await api(`/config/diff?a=${a}&b=${c}`); modal(html`<h3>${d.a.device} (Golden → Latest)</h3><div class="mute sm">${dt(d.a.taken_at)} → ${dt(d.b.taken_at)}</div>${diffHtml(d.lines)}<div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" data-act="closeModal">${t("Close")}</button></div>`) });
      $$("[data-rd]", el).forEach(b => b.onclick = async () => { await api("/config/rules/" + b.dataset.rd, { method: "DELETE" }).catch(fail); open("compliance") });
      $("#rf", el)?.addEventListener("submit", async e => { e.preventDefault(); const f = new FormData(e.target); try { await post("/config/rules", { name: f.get("name"), pattern: f.get("pattern"), must_match: !!f.get("must") }); open("compliance") } catch (er) { fail(er) } });
    },
    async jobs(el) {
      const rows = await api("/config/jobs");
      el.innerHTML = html`<div class="tw"><table><thead><tr><th>#</th><th>${t("Name")}</th><th>${t("Status")}</th><th>${t("Devices")}</th><th>${t("Started")}</th><th>${t("By")}</th><th></th></tr></thead><tbody>${rows.map(j => html`<tr><td>${j.id}</td><td>${j.name}</td><td>${chip(j.status === "done" ? "up" : j.status === "failed" ? "down" : "degraded", t(j.status))}</td><td>${j.device_ids.length}</td><td>${dt(j.started_at)}</td><td>${j.started_by}</td><td><button class="btn sm" data-j="${j.id}">${t("Results")}</button></td></tr>`)}</tbody></table></div>${rows.length ? "" : html`<div class="empty">${t("No jobs yet")}</div>`}`.s;
      $$("[data-j]", el).forEach(b => b.onclick = async () => { const j = await api("/config/jobs/" + b.dataset.j); modal(html`<h3>${j.name}</h3><pre class="out">${j.commands}</pre>${(j.results || []).map(r => html`<h4 style="margin:12px 0 0">${r.device} ${chip(r.ok ? "up" : "down", r.ok ? "OK" : t("Error"))}</h4><pre class="out">${r.output}</pre>${(r.diff || []).length ? diffHtml(r.diff) : ""}`)}<div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" data-act="closeModal">${t("Close")}</button></div>`) });
      if (rows.some(j => j.status === "running")) NODE.timer = setTimeout(() => tab === "jobs" && open("jobs"), 3000);
    },
    async templates(el) {
      const rows = await api("/config/templates"), pr = await api("/profiles");
      el.innerHTML = html`${rows.map(x => html`<div class="card" style="margin-bottom:10px"><div class="row"><b>${x.name}</b><span class="mute sm">${x.os_profile || t("all profiles")}</span><button class="btn sm dng right" data-td="${x.id}">${t("Delete")}</button></div><pre class="out">${x.body}</pre></div>`)}
        <form id="tf" class="card"><div class="hd"><h3>${t("New or update template")}</h3></div><div class="grid g2"><label class="f"><span>${t("Name")}</span><input name="name" required></label><label class="f"><span>${t("OS profile")}</span><select name="os_profile" style="width:100%"><option value="">${t("all profiles")}</option>${pr.map(p => html`<option value="${p.key}">${p.name}</option>`)}</select></label></div>
        <label class="f"><span>${t("Commands")}</span><textarea name="body" class="mono" required></textarea></label><button class="btn pri">${t("Save")}</button></form>`.s;
      $$("[data-td]", el).forEach(b => b.onclick = async () => { await api("/config/templates/" + b.dataset.td, { method: "DELETE" }).catch(fail); open("templates") });
      $("#tf", el).onsubmit = async e => { e.preventDefault(); try { await post("/config/templates", Object.fromEntries(new FormData(e.target))); open("templates") } catch (er) { fail(er) } };
    },
  };
  await open(initTab, false);
};

NODE.pages.admin = async (v, r) => {
  if (S.user.role !== "admin") { v.innerHTML = html`<div class="empty">${t("Requires the admin role")}</div>`.s; return }
  const tabs = [["users", "Users & Roles"], ["creds", "Credentials"], ["settings", "Settings"], ["appearance", "Appearance"], ["profiles", "OS profiles"], ["notify", "Notifications"], ["integration", "Integrations"], ["audit", "Audit log"], ["system", "System & Backup"]];
  const ALIAS = { roles: ["users", "roles"], sources: ["integration", "sources"], sso: ["integration", "sso_chatops"], chatops: ["integration", "sso_chatops"], backup: ["system", "backup"] };
  const rawTab = r?.q?.get("tab") || "users";
  let subTab = ALIAS[rawTab]?.[1] || "";
  const initTab = ALIAS[rawTab]?.[0] || (tabs.some(x => x[0] === rawTab) ? rawTab : "users");
  const open = async (k, sync = true, sub = "") => {
    if (ALIAS[k]) { sub = ALIAS[k][1]; k = ALIAS[k][0] }
    subTab = sub;
    if (sync) history.replaceState(null, "", "#/admin?tab=" + (sub || k));
    v.innerHTML = tabBar(tabs, k).s + `<div id="tb"></div>`;
    $$("[data-t]", v).forEach(b => b.onclick = () => open(b.dataset.t));
    $(".tabs .on", v)?.scrollIntoView({ inline: "center", block: "nearest" });
    await A[k]($("#tb", v), sub);
  };
  const F = (n, label, val = "", type = "text") => html`<label class="f"><span>${label}</span><input name="${n}" type="${type}" value="${val}"></label>`;
  const A = {
    async users(el, sub = "") {
      const mode = sub === "roles" ? "roles" : "users";
      el.innerHTML = html`<div class="bar"><div class="seg"><label><input type="radio" name="urm" value="users" ${mode === "users" ? "checked" : ""}><i>${t("Users")}</i></label><label><input type="radio" name="urm" value="roles" ${mode === "roles" ? "checked" : ""}><i>${t("Roles")}</i></label></div></div><div id="urb"></div>`.s;
      $$("[name=urm]", el).forEach(r => r.onchange = () => open("users", true, r.value === "roles" ? "roles" : ""));
      const box = $("#urb", el);
      if (mode === "roles") return A.roles(box);
      const [rows, roles] = await Promise.all([api("/admin/users"), api("/admin/roles"), loadSites()]);
      box.innerHTML = html`<div class="tw"><table id="utab"><thead><tr><th>${t("User")}</th><th>${t("Name")}</th><th>${t("Role")}</th><th>${t("Site")}</th><th>${t("Last sign-in")}</th><th></th></tr></thead><tbody>${rows.map(u => html`<tr><td><b>${u.username}</b></td><td>${u.full_name}</td><td>${u.role_label || u.role}</td><td>${u.site || "-"}</td><td>${u.last_login ? ago(u.last_login) : "-"}</td><td class="nowrap">${u.active ? chip("up", t("active")) : chip("unknown", t("disabled"))} <button class="btn sm" data-ue="${u.id}">${t("Edit")}</button> <button class="btn sm dng" data-ud="${u.id}">${t("Delete")}</button></td></tr>`)}</tbody></table></div>
        <form id="uf" class="card" style="margin-top:14px"><div class="hd"><h3>${t("Add or update user")}</h3><button type="button" class="btn sm right" id="ureset">${t("Clear")}</button></div><div class="grid g3">${F("username", t("User"))}${F("full_name", t("Name"))}${F("password", t("Password (empty keeps existing)"), "", "password")}
        <label class="f"><span>${t("Role")}</span><select name="role_key" style="width:100%">${roles.map(r => html`<option value="${r.key}">${r.label}</option>`)}</select></label>
        <label class="f"><span>${t("Site")} (${t("only for roles limited to one site")})</span><select name="site" style="width:100%"><option value="">-</option>${(S.sites || []).map(x => html`<option value="${x}">${x}</option>`)}</select></label>
        <label class="row sm" style="align-self:end;margin-bottom:12px"><input type="checkbox" name="active" checked style="width:auto;min-height:auto"> ${t("Active account")}</label></div><button class="btn pri">${t("Save")}</button></form>`.s;
      NODE.enhanceTable($("#utab", box));
      const uf = $("#uf", box);
      $("#ureset", box).onclick = () => { uf.reset(); uf.active.checked = true };
      $$("[data-ue]", box).forEach(b => b.onclick = () => {
        const u = rows.find(x => x.id == b.dataset.ue); if (!u) return;
        uf.username.value = u.username; uf.full_name.value = u.full_name || ""; uf.password.value = "";
        uf.role_key.value = u.role_key || u.role; uf.site.value = u.site || ""; uf.active.checked = !!u.active;
        uf.scrollIntoView({ behavior: "smooth", block: "nearest" });
      });
      $$("[data-ud]", box).forEach(b => b.onclick = () => confirmBox(t("Delete this user?"), async () => { await api("/admin/users/" + b.dataset.ud, { method: "DELETE" }).catch(fail); open("users") }));
      uf.onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)); f.active = uf.active.checked; try { await post("/admin/users", f); toast(t("Saved")); open("users") } catch (er) { fail(er) } };
    },
    async system(el, sub = "") {
      const mode = sub === "backup" ? "backup" : "system";
      el.innerHTML = html`<div class="bar"><div class="seg"><label><input type="radio" name="sym" value="system" ${mode === "system" ? "checked" : ""}><i>${t("System & Jobs")}</i></label><label><input type="radio" name="sym" value="backup" ${mode === "backup" ? "checked" : ""}><i>${t("Database Backup")}</i></label></div></div><div id="syb"></div>`.s;
      $$("[name=sym]", el).forEach(r => r.onchange = () => open("system", true, r.value === "backup" ? "backup" : ""));
      const box = $("#syb", el);
      if (mode === "backup") return NODE.pages.backup(box);
      const s = await api("/admin/system");
      box.innerHTML = html`<div class="grid g4">
        <div class="card tile ok"><span class="k">NODE</span><span class="v">v${s.version}</span><span class="s">Uptime ${Math.floor(s.uptime_s / 3600)}h ${Math.floor((s.uptime_s % 3600) / 60)}m</span></div>
        <div class="card tile"><span class="k">DB Pool</span><span class="v">${s.db_pool.size ?? "-"}</span><span class="s">Avail ${s.db_pool.available ?? "-"} · Wait ${s.db_pool.waiting ?? 0}</span></div>
        <div class="card tile ${s.siem.dropped ? "warn" : ""}"><span class="k">SIEM Pipeline</span><span class="v">${num(s.siem.received)}</span><span class="s">Queue ${s.siem.queue_size}/${s.siem.queue_max} · Drop ${s.siem.dropped}</span></div>
        <div class="card tile"><span class="k">NetFlow / IPFIX</span><span class="v">${num(s.flow.flows)}</span><span class="s">Pkts ${num(s.flow.packets)} · Keys ${s.flow.active_keys} · Tpl ${s.flow.templates}</span></div>
      </div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Scheduled Background Jobs")}</h3><button class="btn sm right" id="sref">${ic("refresh")} ${t("Refresh")}</button></div>
        <div class="tw"><table class="dtab"><thead><tr><th>${t("Job")}</th><th>${t("Schedule")}</th><th>${t("Last run")}</th><th></th></tr></thead><tbody>
        ${(s.jobs || []).map(j => html`<tr><td><b>${j.name}</b></td><td class="mono sm">${j.interval}</td><td class="sm mute">${j.last_ts ? ago(j.last_ts * 1000) : t("Pending")}</td><td>${j.key !== "retention" ? html`<button class="btn sm" data-jrun="${j.key}">▶ ${t("Run now")}</button>` : ""}</td></tr>`)}</tbody></table></div></div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Storage & Partition-Readiness Advisor")}</h3>${chip(s.storage_advisor?.status === "partition_recommended" ? "warning" : s.storage_advisor?.status === "optimize" ? "degraded" : "up", s.storage_advisor?.status === "partition_recommended" ? t("Partition Recommended") : s.storage_advisor?.status === "optimize" ? t("ANALYZE Recommended") : t("Healthy"))}<button class="btn sm pri right" id="dbopt">${t("Run DB ANALYZE")}</button></div>
        <p class="mute sm" style="margin:0 0 10px">${t("Monitors high-volume telemetry tables (events, metrics, flows). Monthly PostgreSQL partitioning is recommended once a table exceeds 5,000,000 rows.")}</p>
        <div class="tw"><table class="dtab"><thead><tr><th>Table</th><th>Rows (est.)</th><th>Dead Tuples</th><th>Total Size</th><th>Last Analyzed</th></tr></thead><tbody>
        ${s.tables.map(r => html`<tr><td class="mono"><b>${r.name}</b></td><td class="mono">${num(r.rows)}</td><td class="mono sm mute">${num(r.dead_rows || 0)}</td><td class="mono">${r.size}</td><td class="sm mute">${r.last_analyzed ? ago(r.last_analyzed) : t("Never")}</td></tr>`)}</tbody></table></div></div>`.s;
      $("#sref", box).onclick = () => open("system");
      $("#dbopt", box).onclick = async e => { e.target.disabled = true; try { await post("/admin/db/optimize"); toast(t("PostgreSQL ANALYZE completed")); open("system") } catch (er) { fail(er); e.target.disabled = false } };
      $$("[data-jrun]", box).forEach(b => b.onclick = async () => { b.disabled = true; try { await post(`/admin/jobs/${b.dataset.jrun}/run`); toast(t("Job triggered in background")) } catch (er) { fail(er) } b.disabled = false });
    },
    async appearance(el) {
      const s = await api("/admin/settings");
      const ACCENTS = [
        ["blue", "Cobalt Blue", "#3b82f6"],
        ["teal", "Ocean Teal", "#14b8a6"],
        ["indigo", "Indigo", "#6366f1"],
        ["emerald", "Emerald", "#10b981"],
        ["amber", "Amber", "#f59e0b"],
      ];
      let curTheme = s.default_theme || "dark", curAccent = s.default_accent || "blue", curHex = s.custom_accent_hex || "#38bdf8";
      const slots = [
        ["logo_dark", "Sidebar & Login Logo (Dark)", "/static/brand-dark.svg", "dk"],
        ["logo_light", "Sidebar & Login Logo (Light)", "/static/brand-light.svg", "lt"],
        ["favicon", "Browser Favicon & App Icon", "/static/favicon.svg", "dk"],
        ["login_bg", "Login Page Background (Optional)", "", "lt"],
      ];
      el.innerHTML = html`
        <div class="card" style="margin-bottom:14px">
          <div class="hd"><h3>${t("Brand Logos, Icon & Login Background")}</h3><span class="mute sm right">PNG, JPG, SVG, WEBP, ICO · max 512 KB (2 MB for background)</span></div>
          <div class="ap-brand-grid">
            ${slots.map(([slot, label, fb, bg]) => {
              const has = !!S.boot?.brand_logos?.[slot];
              const src = NODE.brandUrl(slot, fb);
              return html`<div class="ap-slot">
                <div class="sm" style="font-weight:600">${t(label)}</div>
                <div class="ap-prev ${bg}">${src ? html`<img id="pv_${slot}" src="${src}" alt="${label}" style="${slot === "login_bg" ? "width:100%;height:100%;object-fit:cover;border-radius:6px" : ""}">` : html`<span class="mute sm">${t("Default atmospheric backdrop")}</span>`}</div>
                <div class="row sm">
                  <label class="btn sm pri" style="cursor:pointer;margin:0"><span>${t("Upload")}</span><input type="file" data-bu="${slot}" accept=".png,.jpg,.jpeg,.svg,.webp,.ico,image/png,image/jpeg,image/svg+xml,image/webp,image/x-icon" hidden></label>
                  ${has ? html`<button type="button" class="btn sm dng" data-br="${slot}">${t("Reset")}</button>` : html`<span class="mute sm">${t("Default")}</span>`}
                </div>
              </div>`;
            })}
          </div>
        </div>
        <form id="apf" class="grid g2">
          <div class="card">
            <div class="hd"><h3>${t("Brand Identity & Login Screen")}</h3></div>
            <label class="f"><span>${t("Application Title (Browser Tab)")}</span><input name="app_title" value="${s.app_title || "NODE"}" placeholder="NODE"></label>
            <label class="f"><span>${t("Organization Name")}</span><input name="org_name" value="${s.org_name || ""}" placeholder="e.g. PT Pelindo Multi Terminal NOC"></label>
            <label class="f"><span>${t("Login Subtitle / Notice")}</span><input name="login_subtitle" value="${s.login_subtitle || ""}" placeholder="e.g. Network Operations Center · Authorized Personnel Only"></label>
            <label class="f"><span>${t("Default Language (new browsers)")}</span><select name="default_lang" style="width:100%">
              <option value="en" ${s.default_lang === "en" ? "selected" : ""}>English</option>
              <option value="id" ${s.default_lang === "id" ? "selected" : ""}>Bahasa Indonesia</option>
            </select></label>
          </div>
          <div class="card">
            <div class="hd"><h3>${t("Theme, Color & Layout")}</h3></div>
            <div class="f"><span>${t("Default Color Mode")}</span>
              <div class="th-cards" id="thPick">
                <button type="button" class="th-card ${curTheme === "dark" ? "on" : ""}" data-th="dark"><div class="th-mini dk"><i></i></div>Dark</button>
                <button type="button" class="th-card ${curTheme === "light" ? "on" : ""}" data-th="light"><div class="th-mini lt"><i></i></div>Light</button>
                <button type="button" class="th-card ${curTheme === "system" ? "on" : ""}" data-th="system"><div class="th-mini sy"></div>System</button>
              </div>
              <input type="hidden" name="default_theme" id="inTh" value="${curTheme}">
            </div>
            <div class="f"><span>${t("Accent Color")}</span>
              <div class="swatches" id="acPick">
                ${ACCENTS.map(([k, l, hex]) => html`<button type="button" class="swatch ${curAccent === k ? "on" : ""}" data-ac="${k}" title="${l}" style="background:${hex}"></button>`)}
                <label class="row sm" style="margin-left:4px;cursor:pointer" title="${t("Custom Hex Color")}">
                  <input type="color" id="acHex" name="custom_accent_hex" value="${/^#[0-9a-f]{6}$/i.test(curHex) ? curHex : "#38bdf8"}" style="width:32px;height:30px;padding:2px;border-radius:99px;cursor:pointer">
                  <span class="sm mute">${t("Custom")}</span>
                </label>
              </div>
              <input type="hidden" name="default_accent" id="inAc" value="${curAccent}">
            </div>
            <div class="grid g3">
              <label class="f"><span>${t("Sidebar Style")}</span><select name="sidebar_style" id="inSb" style="width:100%">
                <option value="dark" ${(s.sidebar_style || "dark") === "dark" ? "selected" : ""}>Dark Navy</option>
                <option value="oled" ${s.sidebar_style === "oled" ? "selected" : ""}>OLED Black</option>
                <option value="match" ${s.sidebar_style === "match" ? "selected" : ""}>Match Theme</option>
              </select></label>
              <label class="f"><span>${t("UI Scale / Density")}</span><select name="default_density" id="inDn" style="width:100%">
                <option value="compact" ${s.default_density === "compact" ? "selected" : ""}>Compact (90%)</option>
                <option value="normal" ${(s.default_density || "normal") === "normal" ? "selected" : ""}>Standard (100%)</option>
                <option value="comfortable" ${s.default_density === "comfortable" ? "selected" : ""}>Comfortable (110%)</option>
              </select></label>
              <label class="f"><span>${t("Corner Radius")}</span><select name="ui_radius" id="inRd" style="width:100%">
                <option value="6" ${String(s.ui_radius) === "6" ? "selected" : ""}>Sharp (6px)</option>
                <option value="10" ${(String(s.ui_radius || "10")) === "10" ? "selected" : ""}>Modern (10px)</option>
                <option value="14" ${String(s.ui_radius) === "14" ? "selected" : ""}>Rounded (14px)</option>
              </select></label>
            </div>
            <div class="row" style="margin-top:8px">
              <button class="btn pri" type="submit">${t("Save & Apply Globally")}</button>
              <button class="btn" type="button" data-act="appearance">${ic("palette")} ${t("My Browser Override")}</button>
            </div>
          </div>
        </form>`.s;

      $$("[data-bu]", el).forEach(inp => inp.onchange = async () => {
        const file = inp.files?.[0]; if (!file) return;
        const slot = inp.dataset.bu;
        const maxB = slot === "login_bg" ? 2 * 1024 * 1024 : 512 * 1024;
        if (file.size > maxB) return toast(t(slot === "login_bg" ? "Image must be under 2 MB" : "Image must be under 512 KB"), true);
        const reader = new FileReader();
        reader.onload = async () => {
          const res = String(reader.result || ""), idx = res.indexOf(",");
          const b64 = idx >= 0 ? res.slice(idx + 1) : res;
          try {
            await post("/admin/brand/" + slot, { content_type: file.type || "image/png", data_b64: b64 });
            S.boot = await api("/bootstrap");
            NODE.applyBranding(); NODE.render();
            toast(t("Brand asset updated"));
          } catch (er) { fail(er) }
        };
        reader.readAsDataURL(file);
      });
      $$("[data-br]", el).forEach(b => b.onclick = async () => {
        try {
          await api("/admin/brand/" + b.dataset.br, { method: "DELETE" });
          S.boot = await api("/bootstrap");
          NODE.applyBranding(); NODE.render();
          toast(t("Reset to default"));
        } catch (er) { fail(er) }
      });
      $$("[data-th]", el).forEach(b => b.onclick = () => {
        curTheme = b.dataset.th; $("#inTh", el).value = curTheme;
        $$("[data-th]", el).forEach(x => x.classList.toggle("on", x === b));
        NODE.setTheme(curTheme);
      });
      $$("[data-ac]", el).forEach(b => b.onclick = () => {
        curAccent = b.dataset.ac; $("#inAc", el).value = curAccent;
        $$("[data-ac]", el).forEach(x => x.classList.toggle("on", x === b));
        NODE.setAccent(curAccent);
      });
      $("#acHex", el).oninput = e => {
        curAccent = "custom"; curHex = e.target.value; $("#inAc", el).value = "custom";
        $$("[data-ac]", el).forEach(x => x.classList.remove("on"));
        NODE.setAccent("custom", curHex);
      };
      $("#inSb", el).onchange = e => { S.boot.sidebar_style = e.target.value; NODE.applyBranding() };
      $("#inDn", el).onchange = e => NODE.setDensity(e.target.value);
      $("#inRd", el).onchange = e => { S.boot.ui_radius = e.target.value; NODE.applyBranding() };
      $("#apf", el).onsubmit = async e => {
        e.preventDefault();
        const body = Object.fromEntries(new FormData(e.target));
        try {
          await api("/admin/settings", { method: "PUT", body });
          S.boot = await api("/bootstrap");
          NODE.setTheme(body.default_theme);
          NODE.setDensity(body.default_density);
          NODE.setAccent(body.default_accent, body.custom_accent_hex);
          NODE.applyBranding();
          toast(t("Appearance saved"));
        } catch (er) { fail(er) }
      };
    },
    async backup(el) { await NODE.pages.backup(el) },
    async roles(el) {
      const [rows, menus] = await Promise.all([api("/admin/roles"), api("/menus")]); let cur = null;
      const draw = () => {
        const e = cur;
        el.innerHTML = html`<p class="mute sm">${t("A role sets the permission level (viewer, operator, admin), the menus a user sees, and whether the user is limited to one site. Each user has one role. Menus hide pages in the interface; the level decides what the user may change.")}</p>
          <div class="bar"><button class="btn pri" data-r="">${ic("plus")}${t("New role")}</button></div>
          <div class="tw"><table><thead><tr><th>${t("Role")}</th><th>${t("Level")}</th><th class="hide-sm">${t("Menus")}</th><th>${t("Scope")}</th><th>${t("Users")}</th><th></th></tr></thead><tbody>${rows.map(r => html`<tr><td><b>${r.label}</b><div class="mute sm">${r.key} · ${r.description}</div></td><td>${r.base}</td><td class="hide-sm sm">${r.menus.includes("*") ? t("All") : r.menus.map(mlabel).join(", ")}</td><td>${r.scope === "own" ? t("Own site") : t("All sites")}</td><td>${r.users}</td><td class="nowrap"><button class="btn sm" data-r="${r.key}">${t("Edit")}</button>${r.key === "admin" ? "" : html`<button class="btn sm dng" data-rd="${r.key}">${t("Delete")}</button>`}</td></tr>`)}</tbody></table></div>
          ${e ? html`<form id="rf" class="card" style="margin-top:14px"><div class="hd"><h3>${e.key ? t("Edit role") : t("New role")}</h3></div><div class="grid g3">${F("key", t("Key") + " (a-z, 0-9, _)", e.key || "")}${F("label", t("Name"), e.label || "")}${F("description", t("Description"), e.description || "")}
            <label class="f"><span>${t("Level")}</span><select name="base" style="width:100%">${["viewer", "operator", "admin"].map(b => html`<option ${b === (e.base || "viewer") ? "selected" : ""}>${b}</option>`)}</select></label>
            <label class="f"><span>${t("Scope")}</span><select name="scope" style="width:100%"><option value="all" ${e.scope !== "own" ? "selected" : ""}>${t("All sites")}</option><option value="own" ${e.scope === "own" ? "selected" : ""}>${t("Own site (set on the user)")}</option></select></label></div>
            <div class="f"><span>${t("Menus this role can open")}</span><div class="row sm" style="flex-wrap:wrap"><label class="row"><input type="checkbox" id="rall" style="width:auto;min-height:auto" ${(e.menus || ["*"]).includes("*") ? "checked" : ""}> <b>${t("All")}</b></label>${menus.map(m => html`<label class="row"><input type="checkbox" data-m="${m}" style="width:auto;min-height:auto" ${(e.menus || []).includes(m) || (e.menus || []).includes("*") ? "checked" : ""}> ${mlabel(m)}</label>`)}</div></div>
            <div class="row" style="margin-top:12px"><button class="btn pri">${t("Save")}</button><button type="button" class="btn" id="rx">${t("Cancel")}</button></div></form>` : ""}`.s;
        $$("[data-r]", el).forEach(b => b.onclick = () => { cur = rows.find(r => r.key === b.dataset.r) || { menus: ["*"] }; draw() });
        $$("[data-rd]", el).forEach(b => b.onclick = () => confirmBox(t("Delete this role?"), async () => { await api("/admin/roles/" + b.dataset.rd, { method: "DELETE" }).catch(fail); open("roles") }));
        $("#rx", el)?.addEventListener("click", () => { cur = null; draw() });
        const rall = $("#rall", el), mbs = $$("[data-m]", el);
        if (rall) rall.onchange = () => mbs.forEach(c => { c.checked = rall.checked });
        mbs.forEach(c => { c.onchange = () => { if (rall) rall.checked = mbs.every(x => x.checked) } });
        $("#rf", el)?.addEventListener("submit", async ev => { ev.preventDefault(); const f = Object.fromEntries(new FormData(ev.target)); f.menus = $("#rall", el).checked ? ["*"] : $$("[data-m]:checked", el).map(c => c.dataset.m); if (e.key) f.key = e.key;
          try { await post("/admin/roles", f); toast(t("Saved")); open("roles") } catch (er) { fail(er) } });
      }; draw();
    },
    async creds(el) {
      const rows = await api("/admin/credentials");
      el.innerHTML = html`<div class="tw"><table><thead><tr><th>${t("Name")}</th><th>${t("Type")}</th><th></th></tr></thead><tbody>${rows.map(c => html`<tr><td>${c.name}</td><td>${c.kind.toUpperCase()}</td><td><button class="btn sm dng" data-cd="${c.id}">${t("Delete")}</button></td></tr>`)}</tbody></table></div>
        <form id="cf" class="card" style="margin-top:14px"><div class="hd"><h3>${t("New credential")}</h3></div><p class="mute sm">${t("Stored encrypted. Secrets are never shown again.")}</p><div class="grid g3">${F("name", t("Name"))}
        <label class="f"><span>${t("Type")}</span><select name="kind" id="ck" style="width:100%"><option value="snmp">SNMP</option><option value="ssh">SSH</option></select></label></div><div id="cfld"></div><button class="btn pri">${t("Save")}</button></form>`.s;
      const fld = () => { $("#cfld", el).innerHTML = ($("#ck", el).value === "snmp" ? html`<div class="grid g3"><label class="f"><span>${t("Version")}</span><select name="version" style="width:100%"><option>2c</option><option>1</option><option>3</option></select></label>${F("community", "Community (v1, v2c)")}${F("user", "v3 user")}<label class="f"><span>v3 level</span><select name="level" style="width:100%"><option>authPriv</option><option>authNoPriv</option><option>noAuthNoPriv</option></select></label>${F("auth_proto", "v3 auth (SHA, MD5)", "SHA")}${F("auth_pass", "v3 auth password", "", "password")}${F("priv_proto", "v3 priv (AES, DES)", "AES")}${F("priv_pass", "v3 priv password", "", "password")}</div>` : html`<div class="grid g3">${F("username", t("User"))}${F("password", t("Password"), "", "password")}<label class="f"><span>${t("Private key (optional)")}</span><textarea name="private_key" style="min-height:60px"></textarea></label>${F("passphrase", "Key passphrase (optional)", "", "password")}</div>`).s };
      $("#ck", el).onchange = fld; fld();
      $$("[data-cd]", el).forEach(b => b.onclick = () => confirmBox(t("Delete this credential?"), async () => { await api("/admin/credentials/" + b.dataset.cd, { method: "DELETE" }).catch(fail); open("creds") }));
      $("#cf", el).onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)), { name, kind, ...data } = f; Object.keys(data).forEach(k => data[k] === "" && delete data[k]); try { await post("/admin/credentials", { name, kind, data }); toast(t("Saved")); open("creds") } catch (er) { fail(er) } };
    },
    async settings(el) {
      const s = await api("/admin/settings"), sel = { default_lang: ["en", "id"], notify_lang: ["en", "id"], default_theme: ["system", "dark", "light"], default_density: ["compact", "normal", "comfortable"], default_accent: ["blue", "teal", "indigo", "emerald", "amber", "custom"], sidebar_style: ["dark", "oled", "match"], ui_radius: ["6", "10", "14"], sla_report_schedule: ["off", "weekly", "monthly"], auto_diag_on_alert: ["false", "true"], oidc_enabled: ["false", "true"], oidc_default_role: ["viewer", "operator"], chatops_enabled: ["false", "true"] };
      el.innerHTML = html`<form id="sf" class="card"><div class="grid g3">${Object.entries(s).filter(([k]) => k !== "sla_last_sent").map(([k, x]) => sel[k] ? html`<label class="f"><span>${k.replace(/_/g, " ")}</span><select name="${k}" style="width:100%">${sel[k].map(o => html`<option ${o == x ? "selected" : ""}>${o}</option>`)}</select></label>` : F(k, k.replace(/_/g, " "), x, typeof x === "number" ? "number" : "text"))}</div><button class="btn pri">${t("Save")}</button></form>`.s;
      $("#sf", el).onsubmit = async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); try { await api("/admin/settings", { method: "PUT", body: b }); toast(t("Saved")); S.boot = await api("/bootstrap"); NODE.applyBranding() } catch (er) { fail(er) } };
    },
    async profiles(el) {
      const rows = await api("/profiles"); let cur = rows[0]?.key;
      const draw = () => {
        const p = rows.find(x => x.key === cur) || {};
        el.innerHTML = html`<div class="bar"><select id="ps">${rows.map(x => html`<option value="${x.key}" ${x.key === cur ? "selected" : ""}>${x.name}</option>`)}</select><button class="btn" id="np">${t("New profile")}</button></div>
          <form id="pf" class="card"><p class="mute sm">${t("These commands decide how NODE talks to this kind of device. Edit them to fit your OS version.")}</p><div class="grid g2">${F("name", t("Name"), p.name)}${F("backup_cmd", t("Backup command"), p.backup_cmd)}${F("paging_cmd", t("Disable paging (one per line)"), p.paging_cmd)}${F("enter_cfg", t("Enter config mode"), p.enter_cfg)}${F("exit_cfg", t("Leave config mode"), p.exit_cfg)}${F("save_cmd", t("Save command"), p.save_cmd)}
          ${F("readonly_prefixes", t("Read-only prefixes (comma)"), p.readonly_prefixes)}${F("cpu_oid", t("CPU OID (optional)"), p.cpu_oid)}${F("mem_oid", t("Memory OID (optional)"), p.mem_oid)}</div>
          <label class="f"><span>${t("Quick commands (one per line)")}</span><textarea name="quick_cmds" class="mono">${(p.quick_cmds || []).join("\n")}</textarea></label><button class="btn pri">${t("Save")}</button></form>`.s;
        $("#ps", el).onchange = e => { cur = e.target.value; draw() };
        $("#np", el).onclick = async () => { const k = await ask("Key (letters, numbers, underscore)"); if (k && /^\w+$/.test(k)) { rows.push({ key: k, name: k, quick_cmds: [] }); cur = k; draw() } };
        $("#pf", el).onsubmit = async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); b.quick_cmds = b.quick_cmds.split("\n").map(x => x.trim()).filter(Boolean); try { await api("/admin/profiles/" + cur, { method: "PUT", body: b }); Object.assign(rows.find(x => x.key === cur), b); toast(t("Saved")) } catch (er) { fail(er) } };
      }; draw();
    },
    sources: el => NODE.adminSources(el),
    async notify(el) {
      const rows = await api("/admin/channels");
      el.innerHTML = html`${rows.length ? rows.map(c => html`<div class="card" style="margin-bottom:10px"><div class="row"><b>${c.name}</b><span class="mute sm">${c.kind} · ${t("from")} ${c.min_severity}</span><button class="btn sm right" data-ct="${c.id}">${t("Send test")}</button><button class="btn sm dng" data-cx="${c.id}">${t("Delete")}</button></div></div>`) : html`<div class="empty">${t("No channels yet")}</div>`}
        <form id="nf" class="card"><div class="hd"><h3>${t("New channel")}</h3></div><div class="grid g3">${F("name", t("Name"))}<label class="f"><span>${t("Type")}</span><select name="kind" id="nk" style="width:100%"><option value="webhook">Webhook</option><option value="email">Email (SMTP)</option></select></label>
        <label class="f"><span>${t("Minimum severity")}</span><select name="min_severity" style="width:100%"><option>info</option><option selected>warning</option><option>critical</option></select></label></div><div id="nfld"></div><button class="btn pri">${t("Save")}</button></form>`.s;
      const fld = () => { $("#nfld", el).innerHTML = ($("#nk", el).value === "webhook" ? html`<div class="grid g2">${F("url", "URL")}${F("auth", "Authorization header (optional)")}</div>` : html`<div class="grid g3">${F("host", "SMTP host")}${F("port", "Port", "587")}${F("user", t("User"))}${F("password", t("Password"), "", "password")}${F("from", t("From"))}${F("to", t("To"))}</div>`).s };
      $("#nk", el).onchange = fld; fld();
      $$("[data-ct]", el).forEach(b => b.onclick = async () => { await post(`/admin/channels/${b.dataset.ct}/test`).catch(fail); toast(t("Test sent")) });
      $$("[data-cx]", el).forEach(b => b.onclick = async () => { await api("/admin/channels/" + b.dataset.cx, { method: "DELETE" }).catch(fail); open("notify") });
      $("#nf", el).onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)), { name, kind, min_severity, ...config } = f; Object.keys(config).forEach(k => config[k] === "" && delete config[k]); try { await post("/admin/channels", { name, kind, min_severity, config }); open("notify") } catch (er) { fail(er) } };
    },
    async integration(el, sub = "") {
      const mode = sub === "sources" ? "sources" : sub === "sso_chatops" ? "sso_chatops" : "tokens";
      el.innerHTML = html`<div class="bar"><div class="seg">
        <label><input type="radio" name="inm" value="tokens" ${mode === "tokens" ? "checked" : ""}><i>${t("API Tokens")}</i></label>
        <label><input type="radio" name="inm" value="sources" ${mode === "sources" ? "checked" : ""}><i>${t("External Data Sources")}</i></label>
        <label><input type="radio" name="inm" value="sso_chatops" ${mode === "sso_chatops" ? "checked" : ""}><i>${t("SSO & ChatOps")}</i></label>
      </div></div><div id="inb"></div>`.s;
      $$("[name=inm]", el).forEach(r => r.onchange = () => open("integration", true, r.value === "tokens" ? "" : r.value));
      const box = $("#inb", el);
      if (mode === "sources") return NODE.adminSources(box);
      if (mode === "sso_chatops") {
        const s = await api("/admin/settings"), cbUrl = `${location.origin}/api/auth/oidc/callback`;
        box.innerHTML = html`
          <div class="grid g2">
            <form id="ssof" class="card">
              <div class="hd"><h3>${t("Single Sign-On (OIDC / OAuth2)")}</h3>${chip(String(s.oidc_enabled) === "true" ? "up" : "unknown", String(s.oidc_enabled) === "true" ? "Enabled" : "Off")}</div>
              <p class="mute sm" style="margin:0 0 10px">${t("Connect Microsoft Entra ID, Google Workspace, Keycloak, Authentik, or Okta using OIDC PKCE (S256).")}</p>
              <label class="f"><span>${t("Redirect / Callback URL (register in your IdP)")}</span><input id="ssoCb" readonly class="mono" value="${cbUrl}"></label>
              <div class="grid g2">
                <label class="f"><span>${t("Enable SSO")}</span><select name="oidc_enabled" style="width:100%"><option value="false" ${String(s.oidc_enabled) !== "true" ? "selected" : ""}>Off</option><option value="true" ${String(s.oidc_enabled) === "true" ? "selected" : ""}>Enabled</option></select></label>
                <label class="f"><span>${t("Default Role (JIT)")}</span><select name="oidc_default_role" style="width:100%"><option value="viewer" ${s.oidc_default_role !== "operator" ? "selected" : ""}>viewer</option><option value="operator" ${s.oidc_default_role === "operator" ? "selected" : ""}>operator</option></select></label>
              </div>
              ${F("oidc_label", t("Login Button Label"), s.oidc_label || "Sign in with SSO")}
              ${F("oidc_issuer_url", t("Issuer URL (e.g. https://login.microsoftonline.com/<tenant>/v2.0)"), s.oidc_issuer_url || "")}
              <div class="grid g2">
                ${F("oidc_client_id", t("Client ID"), s.oidc_client_id || "")}
                ${F("oidc_client_secret", t("Client Secret (encrypted)"), s.oidc_client_secret || "", "password")}
              </div>
              <button class="btn pri">${t("Save SSO Settings")}</button>
            </form>
            <div class="card">
              <form id="cof">
                <div class="hd"><h3>${t("Interactive ChatOps (Telegram Bot)")}</h3>${chip(String(s.chatops_enabled) === "true" ? "up" : "unknown", String(s.chatops_enabled) === "true" ? "Active" : "Off")}</div>
                <p class="mute sm" style="margin:0 0 10px">${t("Run /status, /alerts, /ack <id>, /trace <ip|mac>, and /sla directly from Telegram or the console below.")}</p>
                <div class="grid g2">
                  <label class="f"><span>${t("Enable Telegram Bot")}</span><select name="chatops_enabled" style="width:100%"><option value="false" ${String(s.chatops_enabled) !== "true" ? "selected" : ""}>Off</option><option value="true" ${String(s.chatops_enabled) === "true" ? "selected" : ""}>Enabled</option></select></label>
                  ${F("telegram_bot_token", t("Bot Token (encrypted)"), s.telegram_bot_token || "", "password")}
                </div>
                ${F("telegram_allowed_chats", t("Allowed Telegram Chat IDs (comma-separated)"), s.telegram_allowed_chats || "")}
                <button class="btn pri">${t("Save ChatOps Settings")}</button>
              </form>
              <div style="border-top:1px solid var(--line);margin-top:14px;padding-top:12px">
                <div class="hd"><h4>${t("ChatOps Command Console")}</h4></div>
                <div class="row sm" style="margin-bottom:8px;flex-wrap:wrap">
                  ${["/status", "/alerts", "/sla 7", "/help"].map(c => html`<button type="button" class="btn sm" data-cq="${c}">${c}</button>`)}
                </div>
                <form id="cqf" class="row"><input id="cqi" class="mono" placeholder="/status or /trace 10.0.0.1" value="/status" style="flex:1"><button class="btn pri sm">${t("Run")}</button></form>
                <pre class="out" id="cqo" style="margin-top:8px;min-height:90px;max-height:220px;overflow:auto">${t("Click a command or type one above to test ChatOps.")}</pre>
              </div>
            </div>
          </div>`.s;
        $("#ssoCb", box).onclick = e => e.target.select();
        $("#ssof", box).onsubmit = async e => { e.preventDefault(); try { await api("/admin/settings", { method: "PUT", body: Object.fromEntries(new FormData(e.target)) }); S.boot = await api("/bootstrap"); toast(t("SSO settings saved")); open("integration", true, "sso_chatops") } catch (er) { fail(er) } };
        $("#cof", box).onsubmit = async e => { e.preventDefault(); try { await api("/admin/settings", { method: "PUT", body: Object.fromEntries(new FormData(e.target)) }); toast(t("ChatOps settings saved")); open("integration", true, "sso_chatops") } catch (er) { fail(er) } };
        const runCmd = async txt => {
          $("#cqo", box).textContent = "Running…";
          try { const r = await post("/chatops/command", { command: txt }); $("#cqo", box).textContent = r.reply || "(empty)" }
          catch (er) { $("#cqo", box).textContent = "Error: " + er.message }
        };
        $$("[data-cq]", box).forEach(b => b.onclick = () => { $("#cqi", box).value = b.dataset.cq; runCmd(b.dataset.cq) });
        $("#cqf", box).onsubmit = e => { e.preventDefault(); runCmd($("#cqi", box).value) };
        return;
      }
      const rows = await api("/admin/tokens"), base = location.origin;
      box.innerHTML = html`<div class="card"><div class="hd"><h3>${t("API tokens")}</h3></div><p class="mute sm">${t("External dashboards and agents read or push data with a token. Send it as Authorization: Bearer <token>.")}</p>
        ${rows.length ? html`<div class="tw"><table><thead><tr><th>${t("Name")}</th><th>${t("Prefix")}</th><th>${t("Scope")}</th><th>${t("Last used")}</th><th></th></tr></thead><tbody>${rows.map(r => html`<tr><td>${r.name}</td><td class="mono">${r.prefix}…</td><td>${r.scope}</td><td>${r.last_used ? ago(r.last_used) : "-"}</td><td><button class="btn sm dng" data-tx="${r.id}">${t("Revoke")}</button></td></tr>`)}</tbody></table></div>` : ""}
        <form id="tf" class="row" style="margin-top:12px"><input name="name" placeholder="${t("Name")}" required style="max-width:240px"><select name="scope"><option value="read">read</option><option value="write">write</option><option value="agent">agent</option></select><button class="btn pri">${t("Create token")}</button></form></div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Endpoints")}</h3></div><pre class="out">curl -H "Authorization: Bearer node_xxx" ${base}/api/v1/overview\ncurl -H "Authorization: Bearer node_xxx" ${base}/api/v1/devices\ncurl -H "Authorization: Bearer node_xxx" ${base}/api/v1/alerts?state=active\ncurl -H "Authorization: Bearer node_xxx" ${base}/api/v1/insights\ncurl -H "Authorization: Bearer node_xxx" ${base}/api/v1/topology</pre><a href="/api/docs" target="_blank" rel="noopener">${t("Open the full API reference")}</a></div>`.s;
      $$("[data-tx]", box).forEach(b => b.onclick = () => confirmBox(t("Revoke this token?"), async () => { await api("/admin/tokens/" + b.dataset.tx, { method: "DELETE" }).catch(fail); open("integration") }));
      $("#tf", box).onsubmit = async e => { e.preventDefault(); try { const r = await post("/admin/tokens", Object.fromEntries(new FormData(e.target))); modal(html`<h3>${t("Copy your token now")}</h3><p class="mute sm">${t("It is shown only once.")}</p><pre class="out" style="white-space:pre-wrap;word-break:break-all">${r.token}</pre><div class="row" style="justify-content:flex-end"><button class="btn pri" data-act="closeModal">${t("Done")}</button></div>`); open("integration") } catch (er) { fail(er) } };
    },
    async audit(el) {
      const rows = await api("/admin/audit?limit=300");
      el.innerHTML = html`<div class="tw"><table><thead><tr><th>${t("Time")}</th><th>${t("User")}</th><th>${t("Action")}</th><th>${t("Target")}</th><th>${t("Detail")}</th><th>IP</th></tr></thead><tbody>${rows.map(r => html`<tr><td>${dt(r.ts)}</td><td>${r.username}</td><td>${r.action}</td><td>${r.target}</td><td class="wrap" style="max-width:380px;overflow:hidden;text-overflow:ellipsis">${r.detail}</td><td class="mono">${r.ip}</td></tr>`)}</tbody></table></div>`.s;
    },
  };
  await open(initTab, false, subTab);
};
