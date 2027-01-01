/* Reports, CSV import, backup and restore */
const bytesFmt = n => n > 1e6 ? (n / 1e6).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1e3)) + " KB";
const cellFmt = v => v === null || v === undefined ? "" : typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v) ? v.slice(0, 16).replace("T", " ") : v;
const wait = (el, msg) => { el.innerHTML = `<div class="loading"><i class="spin"></i>${esc(msg || t("Loading"))}…</div>` };

/* ================= Reports ================= */
NODE.pages.reports = async v => {
  const [cat, duty] = await Promise.all([api("/reports"), api("/duty")]);
  const day = d => d.toISOString().slice(0, 10), now = new Date(), ago = n => day(new Date(now - n * 864e5));
  const presets = { 1: [day(now), day(now)], 7: [ago(6), day(now)], 30: [ago(29), day(now)], 365: [ago(364), day(now)], m: [day(new Date(now.getFullYear(), now.getMonth(), 1)), day(now)], lm: [day(new Date(now.getFullYear(), now.getMonth() - 1, 1)), day(new Date(now.getFullYear(), now.getMonth(), 0))] };
  v.innerHTML = html`<div class="card noprint"><div class="hd"><h3>${t("Pull a report")}</h3></div>
    <div class="grid g3"><label class="f"><span>${t("Report")}</span><select id="rk" style="width:100%">${cat.map(r => html`<option value="${r.key}">${r.title}</option>`)}</select></label>
    <label class="f"><span>${t("Period")}</span><select id="rp" style="width:100%"><option value="1">${t("Today")}</option><option value="7" selected>${t("Last 7 days")}</option><option value="30">${t("Last 30 days")}</option><option value="365">${t("Last 12 months")}</option><option value="m">${t("This month")}</option><option value="lm">${t("Last month")}</option><option value="">${t("Custom")}</option></select></label>
    <div class="row"><label class="f" style="flex:1"><span>${t("From")}</span><input type="date" id="rf"></label><label class="f" style="flex:1"><span>${t("To")}</span><input type="date" id="rt"></label></div>
    <label class="f"><span>${t("Site")}</span><select id="rs" style="width:100%"><option value="">${t("All sites")}</option>${(S.sites || []).map(x => html`<option>${x}</option>`)}</select></label>
    <label class="f"><span>${t("Device type")}</span><select id="rc" style="width:100%"><option value="">${t("All types")}</option>${Object.keys(NODE.CATS).map(c => html`<option value="${c}">${t("cat_" + c)}</option>`)}</select></label>
    <label class="f"><span>${t("Shift")}</span><select id="rh" style="width:100%"><option value="">${t("All shifts")}</option>${duty.shifts.map(s => html`<option value="${s.code}">${s.name} (${String(s.start_hour).padStart(2, "0")}:00)</option>`)}</select></label></div>
    <div class="row" style="margin-top:12px"><button class="btn pri" id="go">${t("Show report")}</button><button class="btn" id="csv">${ic("dl")}${t("Download CSV")}</button><button class="btn" id="pr">${t("Print or save as PDF")}</button><span class="mute sm" id="hint"></span></div></div>
    <div id="out" style="margin-top:14px"></div>`.s;
  const set = () => { const p = presets[$("#rp", v).value]; if (p) { $("#rf", v).value = p[0]; $("#rt", v).value = p[1] } };
  $("#rp", v).onchange = set; set();
  [$("#rf", v), $("#rt", v)].forEach(i => i.onchange = () => { $("#rp", v).value = "" });
  const hint = () => { const r = cat.find(x => x.key === $("#rk", v).value); $("#hint", v).textContent = r.period ? "" : t("This report shows the current state, the period is ignored."); };
  $("#rk", v).onchange = hint; hint();
  const qs = f => { const p = new URLSearchParams({ date_from: $("#rf", v).value, date_to: $("#rt", v).value, site: $("#rs", v).value, category: $("#rc", v).value, shift: $("#rh", v).value }); if (f) p.set("format", "csv"); return "?" + p.toString() };
  let last = null;
  $("#go", v).onclick = async () => {
    const out = $("#out", v); wait(out, t("Building the report"));
    try {
      const r = await api(`/reports/${$("#rk", v).value}${qs()}`); last = r;
      out.innerHTML = html`<div class="card"><div class="hd"><h3>${r.title}</h3><span class="mute sm right">${r.from} → ${r.to} · ${r.total} ${t("rows")}${r.total > r.rows.length ? " (" + t("showing first") + " " + r.rows.length + ", " + t("the CSV has all") + ")" : ""}</span></div>
        ${r.rows.length ? html`<div class="tw" style="max-height:65vh;overflow:auto"><table><thead><tr>${r.columns.map(c => html`<th>${c.replace(/_/g, " ")}</th>`)}</tr></thead><tbody>${r.rows.map(x => html`<tr>${x.map(c => html`<td>${cellFmt(c)}</td>`)}</tr>`)}</tbody></table></div>` : html`<div class="empty">${t("No data for this selection")}</div>`}</div>`.s;
    } catch (e) { out.innerHTML = ""; fail(e) }
  };
  $("#csv", v).onclick = () => { location.href = `/api/reports/${$("#rk", v).value}${qs(true)}` };
  /* PDF: a clean document of its own (title, period, filters, repeating header row, page numbers), printed from a hidden frame so the app around it never ends up on paper */
  $("#pr", v).onclick = async () => {
    if (!last) await $("#go", v).onclick(); if (!last) return;
    const r = last, wide = r.columns.length >= 7, E = x => esc(String(cellFmt(x))), head = c => esc(c.replace(/_/g, " ")), site = $("#rs", v).value;
    const doc = `<!doctype html><html><head><meta charset="utf-8"><title>${esc(r.title)} ${esc(r.from)} - ${esc(r.to)}</title><style>
      @page{size:A4 ${wide ? "landscape" : "portrait"};margin:14mm 11mm 16mm;@bottom-right{content:counter(page) " / " counter(pages);font:9px sans-serif;color:#667}}
      *{box-sizing:border-box}body{margin:0;font:${wide ? 9 : 10}px/1.4 "Segoe UI",Arial,sans-serif;color:#111}
      .hd{display:flex;align-items:center;justify-content:space-between;gap:12px;border-bottom:2px solid #0067B4;padding-bottom:8px;margin-bottom:10px}.hd img{height:30px}
      h1{font-size:17px;margin:0 0 2px;color:#0B2A4A}.meta{color:#556;font-size:10px}.org{font-weight:600;color:#0B2A4A;text-align:right;font-size:11px}
      table{width:100%;border-collapse:collapse}thead{display:table-header-group}tr{break-inside:avoid}
      th{background:#E8F0F7;color:#0B2A4A;text-align:left;font-size:${wide ? 8 : 9}px;text-transform:uppercase;letter-spacing:.3px}
      th,td{border-bottom:1px solid #D5E0EB;padding:3px 5px;vertical-align:top;overflow-wrap:anywhere}tbody tr:nth-child(even) td{background:#F6F9FC}
      .foot{margin-top:10px;color:#667;font-size:9px}</style></head><body>
      <div class="hd"><div><h1>${esc(r.title)}</h1><div class="meta">${esc(r.from)} → ${esc(r.to)} · ${esc(String(r.total))} ${esc(t("rows"))}${site ? " · " + esc(site) : ""}${r.total > r.rows.length ? " · " + esc(t("showing first")) + " " + r.rows.length : ""}</div></div>
        <div class="org"><img src="${esc(NODE.brandUrl("logo_light", "/static/logo-full.svg"))}" alt="">${S.boot?.org_name ? "<div>" + esc(S.boot.org_name) + "</div>" : ""}</div></div>
      <table><thead><tr>${r.columns.map(c => `<th>${head(c)}</th>`).join("")}</tr></thead><tbody>${r.rows.map(x => `<tr>${x.map(c => `<td>${E(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>
      <div class="foot">${esc(t("Generated"))} ${esc(new Date().toLocaleString([], { hour12: false }))} · ${esc(S.user.username)} · ${esc(S.boot?.app_title || "NODE")}</div></body></html>`;
    const fr = document.createElement("iframe"); fr.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0"; fr.srcdoc = doc; document.body.append(fr);
    await new Promise(res => setTimeout(res, 600)); fr.contentWindow.focus(); fr.contentWindow.print(); setTimeout(() => fr.remove(), 60000);
  };
};

/* ================= SLA & Uptime Board ================= */
NODE.pages.sla = async v => {
  let days = 30, target = 99.9;
  const draw = async () => {
    const q = new URLSearchParams({ days, target, ...(S.site ? { site: S.site } : {}) });
    const d = await api("/reports/sla-board?" + q);
    v.innerHTML = html`
      <div class="bar">
        <div class="seg">${[[7, "7 d"], [30, "30 d"], [90, "90 d"]].map(([n, l]) => html`<label><input type="radio" name="sld" value="${n}" ${days === n ? "checked" : ""}><i>${l}</i></label>`)}</div>
        <label class="row sm"><span class="mute">${t("SLA Target")}:</span><select id="slt">${[99.0, 99.5, 99.9, 99.95].map(x => html`<option value="${x}" ${target === x ? "selected" : ""}>${x}%</option>`)}</select></label>
        <span class="mute sm right">${S.site || t("All sites")}</span>
      </div>
      <div class="grid g4" style="margin-bottom:14px">
        <div class="card tile ${d.overall_sla == null ? "" : d.overall_sla >= target ? "ok" : "warn"}"><span class="k">${t("Overall SLA")} (${days}d)</span><span class="v">${d.overall_sla != null ? num(d.overall_sla, 3) + "%" : "-"}</span><span class="s">Target ${target}%</span></div>
        <div class="card tile ok"><span class="k">${t("Meeting Target")}</span><span class="v">${d.meeting_sla}</span><span class="s">of ${d.total_devices} ${t("devices")}</span></div>
        <div class="card tile ${d.below_sla ? "bad" : "ok"}"><span class="k">${t("Below Target")}</span><span class="v">${d.below_sla}</span><span class="s">&lt; ${target}%</span></div>
        <div class="card tile"><span class="k">${t("Sites Tracked")}</span><span class="v">${d.sites.length}</span></div>
      </div>
      ${d.blind_minutes ? html`<p class="mute sm" style="margin:0 0 14px">${t("NODE itself was cut off for")} ${num(d.blind_minutes)} ${t("min")}; ${t("that time is not counted against the sites.")}</p>` : ""}
      <div class="grid g2">
        <div class="card"><div class="hd"><h3>${t("SLA by Site")}</h3></div>
          ${d.sites.length ? d.sites.map(s => html`<div class="row sm" style="margin:8px 0;flex-wrap:nowrap">
            <span style="min-width:110px"><b>${s.site}</b></span>
            <div class="meter" style="flex:1"><i style="width:${Math.min(100, s.avg_sla)}%;${s.avg_sla < target ? "background:var(--amber)" : "background:var(--green)"}"></i></div>
            <span class="mono" style="min-width:62px;text-align:right">${num(s.avg_sla, 2)}%</span>
            ${s.below ? html`<span class="chip c-down">${s.below}</span>` : html`<span class="chip c-up">OK</span>`}
          </div>`) : html`<div class="empty">${t("No SLA data yet")}</div>`}
        </div>
        <div class="card"><div class="hd"><h3>${t("Device Availability (Lowest First)")}</h3></div>
          ${d.devices.length ? html`<div class="tw" style="max-height:380px;overflow:auto"><table class="dtab"><thead><tr><th>${t("Device")}</th><th>${t("Site")}</th><th>SLA %</th><th>${t("Status")}</th></tr></thead><tbody>
            ${d.devices.map(x => html`<tr class="click" data-dev="${x.id}"><td><b>${x.name}</b><div class="mute sm mono">${x.ip}</div></td><td>${x.site}</td><td class="mono"><b>${num(x.sla, 3)}%</b></td><td>${x.sla >= target ? chip("up", "OK") : chip("down", "Below")}</td></tr>`)}
          </tbody></table></div>` : html`<div class="empty">${t("No device metrics yet")}</div>`}
        </div>
      </div>`.s;
    $$("[name=sld]", v).forEach(r => r.onchange = () => { days = +r.value; draw() });
    $("#slt", v).onchange = e => { target = +e.target.value; draw() };
    $$("[data-dev]", v).forEach(r => r.onclick = () => { location.hash = "#/device/" + r.dataset.dev });
  };
  await draw();
};

/* ================= Import (CSV) ================= */
const IMPORTS = { sites: ["Sites", "name, region, segment, address, contact, note. An existing site is updated."], devices: ["Devices", "name, ip (empty = asset record, not monitored), category (network, pc, cctv, iot, other), role, site, vendor, model, vlan, mac, check_port, rdp_port, web_url, notes, serial, location, owner. An existing name is updated."], cmdb: ["CMDB fields", "name (an existing device), owner, location, serial, asset_tag, supplier, purchase_date, warranty_end, lifecycle, criticality, environment."], cilinks: ["CMDB relations", "from_name, to_name, rel (depends_on, runs_on, connects_to), note."], subnets: ["Subnets", "cidr, name, vlan_id, gateway, site, purpose. An existing network is updated."], vlans: ["VLANs", "vlan_id, name, site (optional)."], ips: ["IP records", "ip, hostname, mac, status (used, reserved, discovered), note."], people: ["Personnel", "name, unit, job, team_code, branch, phone, sys_name, is_coordinator, is_shared, exclude_rank, active. Same name and unit is updated."] };
NODE.pages.import = async (v, r) => {
  let kind = IMPORTS[r?.q?.get("kind")] ? r.q.get("kind") : "devices", text = "";
  const draw = () => {
    v.innerHTML = html`<div class="card"><div class="hd"><h3>${t("Import from CSV")}</h3></div><p class="mute sm">${t("Download the template, fill it in Excel or any editor, save as CSV (comma or semicolon), then check it. Nothing is written until you press Import. You can import the same file again: existing rows are updated.")}</p>
      <div class="row"><label class="f"><span>${t("What to import")}</span><select id="ik">${Object.entries(IMPORTS).map(([k, x]) => html`<option value="${k}" ${k === kind ? "selected" : ""}>${t(x[0])}</option>`)}</select></label><a class="btn" style="align-self:flex-end" href="/api/import/${kind}/template">${ic("dl")}${t("Download template")}</a></div>
      <p class="sm mute">${t("Columns")}: ${IMPORTS[kind][1]}</p>
      <div class="row"><label class="btn" style="cursor:pointer">${t("Choose CSV file")}<input type="file" id="if" accept=".csv,text/csv,text/plain" hidden></label><span class="mute sm" id="fn"></span></div>
      <label class="f"><span>${t("or paste the CSV text")}</span><textarea id="it" class="mono" style="min-height:110px" placeholder="name,ip,category&#10;CAM-01,10.0.0.5,cctv">${text}</textarea></label>
      <div class="row"><button class="btn" id="chk">${t("Check")}</button><button class="btn pri" id="app" disabled>${t("Import")}</button></div><div id="res" style="margin-top:12px"></div></div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Export")}</h3></div><p class="mute sm">${t("Every list can be downloaded as CSV from Reports: device inventory, IP address register, IPAM, personnel, roster, alerts, audit log.")}</p><a class="btn" href="#/reports">${t("Open Reports")}</a></div>`.s;
    $("#ik", v).onchange = e => { kind = e.target.value; text = $("#it", v).value; draw() };
    $("#if", v).onchange = async e => { const f = e.target.files[0]; if (!f) return; text = await f.text(); $("#it", v).value = text; $("#fn", v).textContent = f.name + " · " + bytesFmt(f.size); $("#app", v).disabled = true };
    $("#it", v).oninput = () => { text = $("#it", v).value; $("#app", v).disabled = true };
    const run = async dry => {
      text = $("#it", v).value; if (!text.trim()) return toast(t("Choose a file or paste CSV text"), true);
      wait($("#res", v), dry ? t("Checking rows") : t("Importing")); $("#chk", v).disabled = $("#app", v).disabled = true;
      try {
        const r = await post(`/import/${kind}?dry_run=${dry}`, { text });
        $("#res", v).innerHTML = html`<div class="row"><span class="chip c-${r.valid ? "up" : "down"}">${r.valid} ${t("valid")}</span><span class="chip c-${r.errors.length ? "warn" : "up"}">${r.errors.length} ${t("with problems")}</span><span class="mute sm">${r.rows} ${t("rows read")}${r.applied ? " · " + t("Imported") : " · " + t("not imported yet")}</span></div>
          ${r.errors.length ? html`<div class="tw" style="margin-top:10px"><table><thead><tr><th>${t("Line")}</th><th>${t("Problem")}</th><th>${t("Row")}</th></tr></thead><tbody>${r.errors.map(e => html`<tr><td>${e.line}</td><td>${e.error}</td><td class="mono sm">${Object.values(e.row).slice(0, 4).join(", ")}</td></tr>`)}</tbody></table></div>` : ""}`.s;
        if (r.applied) toast(t("Imported") + ": " + r.valid); $("#app", v).disabled = dry ? !r.valid : true;
      } catch (e) { $("#res", v).innerHTML = ""; fail(e) } finally { $("#chk", v).disabled = false }
    };
    $("#chk", v).onclick = () => run(true);
    $("#app", v).onclick = () => confirmBox(t("Import the valid rows now? Rows with problems are skipped."), () => run(false));
  };
  draw();
};

/* ================= Backup and restore ================= */
NODE.pages.backup = async v => {
  let tm;
  const draw = async () => {
    const b = await api("/admin/backups");
    v.innerHTML = html`<div class="card"><div class="hd"><h3>${t("Backup of NODE")}</h3></div>
      <p class="mute sm">${t("A backup holds every setting and record: devices, IPAM, personnel, roles, users, credentials (encrypted), configuration snapshots, alerts and the audit log. The encryption key (SECRET_KEY) is not inside, so keep it somewhere safe. Metric history is left out unless you tick the box. A backup runs automatically every")} ${b.every_hours} ${t("hours and the newest")} ${b.keep} ${t("are kept (Admin > Settings: db backup interval hours, db backup keep). Files live in the data volume, copy them off the server too.")}</p>
      <div class="row"><button class="btn pri" id="mk">${t("Back up now")}</button><label class="row sm"><input type="checkbox" id="wm" style="width:auto;min-height:auto"> ${t("include metric history (larger)")}</label>
        <label class="btn right" style="cursor:pointer">${t("Upload a backup")}<input type="file" id="up" accept=".zip" hidden></label></div></div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Backups on the server")}</h3></div>${b.files.length ? html`<div class="tw"><table><thead><tr><th>${t("File")}</th><th>${t("Created")}</th><th>${t("Size")}</th><th></th></tr></thead><tbody>${b.files.map(f => html`<tr><td class="mono sm">${f.name}</td><td>${dt(f.at)}</td><td>${bytesFmt(f.size)}</td><td class="nowrap"><a class="btn sm" href="/api/admin/backups/${f.name}">${t("Download")}</a> <button class="btn sm" data-ts="${f.name}" title="${t("Test this backup")}" ${b.testing ? "disabled" : ""}>${t("Test")}</button> <button class="btn sm" data-rs="${f.name}">${t("Restore")}</button> <button class="btn sm dng" data-dl="${f.name}">${t("Delete")}</button></td></tr>`)}</tbody></table></div>` : html`<div class="empty">${t("No backups yet")}</div>`}</div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Restore test")}</h3>${b.testing ? html`<span class="mute sm right"><i class="spin sm"></i> ${t("Testing")}…</span>` : ""}</div><p class="mute sm">${t("Every week the newest backup is loaded into a separate database to prove that it works. Your data is not touched. Of the raw logs only a part is loaded.")}</p>
        ${b.tests.length ? html`<div class="tw"><table><tbody>${b.tests.map(x => html`<tr><td>${x.ok ? chip("up", t("Passed")) : chip("down", t("Failed"))}</td><td>${dt(x.at)}</td><td class="mono sm">${x.file}</td><td class="wrap sm">${x.ok ? `${num(x.tables)} ${t("tables")}, ${num(x.rows)} ${t("rows")}, ${num(Math.round(x.seconds))} ${t("seconds")}${x.detail ? ". " + x.detail : ""}` : x.detail}</td></tr>`)}</tbody></table></div>` : html`<p>${t("Not tested yet")}</p>`}</div>
      <p class="mute sm" style="margin-top:12px">${t("Device configuration backups (routers, switches, firewalls) are separate: see Configure.")}</p>`.s;
    $("#mk", v).onclick = async e => { e.target.disabled = true; e.target.innerHTML = `<i class="spin sm"></i> ${esc(t("Backing up"))}…`; try { await post("/admin/backups?with_metrics=" + $("#wm", v).checked); toast(t("Backup created")); draw() } catch (er) { fail(er); draw() } };
    $("#up", v).onchange = async e => { const f = e.target.files[0]; if (!f) return; try { const r = await fetch("/api/admin/backups/upload", { method: "POST", credentials: "same-origin", headers: { "X-NODE": "1" }, body: f }); if (r.status === 401) { location.reload(); return } if (!r.ok) { const j = await r.json().catch(() => ({})); throw new Error(j.detail || r.statusText) } toast(t("Uploaded")); draw() } catch (er) { fail(er) } };
    $$("[data-ts]", v).forEach(x => x.onclick = async () => { try { await post(`/admin/backups/${encodeURIComponent(x.dataset.ts)}/test`); toast(t("The test is running. The result appears here.")); draw() } catch (e) { fail(e) } });
    clearTimeout(tm); if (b.testing) tm = setTimeout(() => v.isConnected && $("#mk", v) && !pageBusy(v) && draw(), 4000);
    $$("[data-dl]", v).forEach(x => x.onclick = () => confirmBox(t("Delete this backup file?"), async () => { await api("/admin/backups/" + encodeURIComponent(x.dataset.dl), { method: "DELETE" }).catch(fail); draw() }));
    $$("[data-rs]", v).forEach(x => x.onclick = () => { const m = modal(html`<h3>${t("Restore this backup")}</h3><p class="sm">${x.dataset.rs}</p><p class="mute sm">${t("All current data is replaced by the backup. A safety backup of the current data is made first. Type RESTORE to continue.")}</p><input id="cf" placeholder="RESTORE"><div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn dng" id="go">${t("Restore")}</button></div>`);
      $("#go", m).onclick = async () => { const g = $("#go", m); g.disabled = true; g.innerHTML = `<i class="spin sm"></i> ${esc(t("Restoring"))}…`; try { const r = await post(`/admin/backups/${encodeURIComponent(x.dataset.rs)}/restore`, { confirm: $("#cf", m).value }); m.remove(); toast(t("Restored. Safety copy") + ": " + r.safety); setTimeout(() => location.reload(), 1200) } catch (er) { fail(er); g.disabled = false; g.textContent = t("Restore") } } });
  };
  wait(v); await draw();
};

Object.assign(NODE.ID, { "Generated": "Dibuat",
  "Pull a report": "Tarik laporan", "Report": "Laporan", "Period": "Periode", "Today": "Hari ini", "Last 7 days": "7 hari terakhir", "Last 30 days": "30 hari terakhir", "Last 12 months": "12 bulan terakhir", "This month": "Bulan ini", "Last month": "Bulan lalu", "Custom": "Kustom", "From": "Dari", "To": "Sampai", "Shift": "Shift", "All shifts": "Semua shift",
  "Show report": "Tampilkan laporan", "Download CSV": "Unduh CSV", "Print or save as PDF": "Cetak atau simpan PDF", "This report shows the current state, the period is ignored.": "Laporan ini menampilkan kondisi sekarang, periode diabaikan.", "Building the report": "Menyusun laporan", "rows": "baris", "showing first": "menampilkan", "the CSV has all": "CSV berisi semuanya", "No data for this selection": "Tidak ada data untuk pilihan ini",
  "Import from CSV": "Impor dari CSV", "What to import": "Yang diimpor", "Download template": "Unduh templat", "Columns": "Kolom", "Choose CSV file": "Pilih berkas CSV", "or paste the CSV text": "atau tempel teks CSV", "Check": "Periksa", "Export": "Ekspor", "Open Reports": "Buka Laporan", "valid": "valid", "with problems": "bermasalah", "rows read": "baris dibaca", "Imported": "Terimpor", "not imported yet": "belum diimpor", "Line": "Baris", "Problem": "Masalah", "Row": "Isi baris", "Checking rows": "Memeriksa baris", "Importing": "Mengimpor",
  "Choose a file or paste CSV text": "Pilih berkas atau tempel teks CSV", "Import the valid rows now? Rows with problems are skipped.": "Impor baris yang valid sekarang? Baris bermasalah dilewati.",
  "Download the template, fill it in Excel or any editor, save as CSV (comma or semicolon), then check it. Nothing is written until you press Import. You can import the same file again: existing rows are updated.": "Unduh templat, isi di Excel atau editor apa pun, simpan sebagai CSV (koma atau titik koma), lalu periksa. Tidak ada yang ditulis sebelum Anda menekan Impor. Berkas yang sama boleh diimpor lagi: baris yang ada diperbarui.",
  "Backup of NODE": "Cadangan NODE", "Back up now": "Cadangkan sekarang", "Upload a backup": "Unggah cadangan", "Backups on the server": "Cadangan di server", "No backups yet": "Belum ada cadangan", "File": "Berkas", "Created": "Dibuat", "Size": "Ukuran", "Download": "Unduh", "Restore": "Pulihkan", "Restore this backup": "Pulihkan cadangan ini", "Backing up": "Mencadangkan", "Restoring": "Memulihkan", "Backup created": "Cadangan dibuat", "Uploaded": "Terunggah", "Delete this backup file?": "Hapus berkas cadangan ini?",
  "include metric history (larger)": "sertakan riwayat metrik (lebih besar)", "Device configuration backups (routers, switches, firewalls) are separate: see Configure.": "Cadangan konfigurasi perangkat (router, switch, firewall) terpisah: lihat Configure.",
  "Restored. Safety copy": "Terpulihkan. Salinan pengaman", "All current data is replaced by the backup. A safety backup of the current data is made first. Type RESTORE to continue.": "Semua data saat ini diganti dengan cadangan. Cadangan pengaman data saat ini dibuat lebih dulu. Ketik RESTORE untuk lanjut."
});
