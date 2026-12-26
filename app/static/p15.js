/* Monitor, Wi-Fi (Ruckus vSZ access points and the clients on them) and Admin, Data sources (Panorama API log pull, Ruckus vSZ). */

/* ================= Wi-Fi ================= */
NODE.pages.wifi = async v => {
  const st = NODE.F.wifi ||= {}, op = canOp(); let timer;
  const draw = async () => {
    const q = `site=${encodeURIComponent(st.site || S.site || "")}&q=${encodeURIComponent(st.q || "")}`;
    const [s, aps, cl] = await Promise.all([api("/wifi/summary"), api(`/wifi/aps?${q}`), api(`/wifi/clients?${q}&limit=300`)]);
    if (!s.configured) { v.innerHTML = html`<div class="empty">${t("No Ruckus vSZ is connected yet. An admin adds it under Admin, Data sources.")}</div>`.s; return }
    const keep = document.activeElement?.id === "wq";
    v.innerHTML = html`<div class="grid g4"><div class="card tile"><span class="k">${t("Wi-Fi clients")}</span><span class="v">${num(s.clients)}</span></div><div class="card tile ${s.aps.total - s.aps.online ? "warn" : "ok"}"><span class="k">${t("Access points online")}</span><span class="v">${s.aps.online} / ${s.aps.total}</span></div>
      <div class="card tile"><span class="k">${t("Sites with Wi-Fi")}</span><span class="v">${s.by_site.filter(x => x.site).length}</span></div><div class="card tile"><span class="k">${t("Last update")}</span><span class="v" style="font-size:20px">${ago(s.updated)}</span></div></div>
      <div class="bar" style="margin:14px 0 10px"><input id="wq" type="search" placeholder="${t("User, MAC, IP, SSID or AP")}" value="${st.q || ""}" style="max-width:280px"><select id="ws" aria-label="${t("Site")}"><option value="">${t("All sites")}</option>${s.by_site.filter(x => x.site).map(x => html`<option ${x.site === st.site ? "selected" : ""}>${x.site}</option>`)}</select><span class="mute sm">${cl.length} ${t("clients shown")}</span></div>
      <div class="tw"><table class="dtab"><thead><tr><th>${t("Client")}</th><th class="c2">${t("User")}</th><th>SSID</th><th>AP</th><th class="c2">${t("Site")}</th><th class="c3">${t("Device")}</th><th class="c3">${t("Signal")}</th>${op ? html`<th></th>` : ""}</tr></thead><tbody>${cl.map(r => html`<tr><td><b class="mono">${r.ip || "-"}</b><div class="mute sm mono">${r.mac}</div></td><td class="c2">${r.username || r.hostname || "-"}</td><td>${r.ssid || "-"}</td><td>${r.ap_name || "-"}</td><td class="c2">${r.site || "-"}</td><td class="c3 sm">${r.os || "-"}</td><td class="c3 sm">${r.rssi ?? "-"}</td>${op ? html`<td class="nowrap"><button class="btn sm dng" data-k="${r.mac}" data-ap="${r.ap_mac || ""}">${t("Disconnect")}</button></td>` : ""}</tr>`)}</tbody></table></div>
      ${cl.length ? "" : html`<div class="empty">${t("No Wi-Fi clients match")}</div>`}
      <h3 style="margin:18px 0 8px">${t("Access points")} (${aps.length})</h3>
      <div class="tw"><table class="dtab"><thead><tr><th>${t("Name")}</th><th>${t("Status")}</th><th class="c2">${t("Site")}</th><th class="c3">${t("Zone")}</th><th class="c3">${t("Model")}</th><th class="c2">IP</th><th>${t("Clients")}</th></tr></thead><tbody>${aps.map(a => html`<tr><td><b>${a.name || a.mac}</b></td><td>${/^online/i.test(a.status) ? chip("up", t("Online")) : chip("down", a.status || t("Offline"))}</td><td class="c2">${a.site || "-"}</td><td class="c3">${a.zone || "-"}</td><td class="c3 sm">${a.model || "-"}</td><td class="c2 mono sm">${a.ip || "-"}</td><td>${a.clients}</td></tr>`)}</tbody></table></div>`.s;
    let d; const go = () => { clearTimeout(d); d = setTimeout(() => { st.q = $("#wq", v).value; draw() }, 350) };
    $("#wq", v).oninput = go; $("#ws", v).onchange = e => { st.site = e.target.value; draw() };
    if (keep) { const i = $("#wq", v); i.focus(); i.setSelectionRange(i.value.length, i.value.length) }
    $$("[data-k]", v).forEach(b => b.onclick = () => confirmBox(t("Disconnect this client from the Wi-Fi? It may reconnect by itself."), async () => { try { await post("/wifi/disconnect", { mac: b.dataset.k, ap_mac: b.dataset.ap, mode: "disconnect" }); toast(t("Client disconnected")); draw() } catch (e) { fail(e) } }));
  };
  await draw(); every(60, draw);
};

/* ================= Admin, Data sources ================= */
NODE.adminSources = async el => {
  const KIND = { panorama: "Palo Alto Panorama / firewall (API logs into Security)", ruckus: "Ruckus SmartZone vSZ (access points and Wi-Fi clients)", trend_v1: "Trend Micro Vision One (endpoints and alerts)", trend_apex: "Trend Micro Apex Central (on premises, agents)" };
  const REGION = [["api.sg.xdr.trendmicro.com", "Singapore"], ["api.xdr.trendmicro.com", "United States"], ["api.eu.xdr.trendmicro.com", "Europe"], ["api.uk.xdr.trendmicro.com", "United Kingdom"], ["api.xdr.trendmicro.co.jp", "Japan"], ["api.au.xdr.trendmicro.com", "Australia"], ["api.in.xdr.trendmicro.com", "India"], ["api.mea.xdr.trendmicro.com", "Middle East & Africa"], ["api.ca.xdr.trendmicro.com", "Canada"]];
  const SHORT = { panorama: "Palo Alto Panorama", ruckus: "Ruckus SmartZone", trend_v1: "Trend Vision One", trend_apex: "Trend Apex Central" };
  const draw = async () => {
    const rows = await api("/integrations");
    el.innerHTML = html`<p class="mute sm">${t("NODE reads these systems through their API. Passwords are stored encrypted and are never shown again. Panorama logs arrive in Security events. Syslog stays the better way for high-volume traffic logs.")}</p>
      <div class="bar"><button class="btn pri" data-e="">${ic("plus")}${t("Add data source")}</button></div>
      <div class="tw"><table class="dtab"><thead><tr><th>${t("Name")}</th><th class="c2">${t("Type")}</th><th>${t("Status")}</th><th class="c3">${t("Last run")}</th><th></th></tr></thead><tbody>${rows.map(r => html`<tr><td><b>${r.name}</b><div class="mute sm mono">${r.url}</div></td><td class="c2">${SHORT[r.kind] || r.kind}</td>
        <td>${!r.enabled ? chip("unknown", t("disabled")) : r.last_ok == null ? chip("unknown", t("not run yet")) : r.last_ok ? chip("up", "OK") : chip("down", t("Failed"))}<div class="mute sm">${r.last_detail || ""}</div></td><td class="c3 sm">${ago(r.last_at)}</td>
        <td class="nowrap"><div class="row acts"><button class="btn sm" data-t="${r.id}">${t("Test")}</button><button class="btn sm" data-s="${r.id}">${t("Run now")}</button><button class="btn sm" data-e="${r.id}">${t("Edit")}</button></div></td></tr>`)}</tbody></table></div>
      ${rows.length ? "" : html`<div class="empty">${t("No data source yet")}</div>`}`.s;
    $$("[data-t]", el).forEach(b => b.onclick = async () => { b.disabled = true; try { const r = await post(`/integrations/${b.dataset.t}/test`); toast((r.ok ? "OK: " : "") + r.detail, !r.ok) } catch (e) { fail(e) } b.disabled = false });
    $$("[data-s]", el).forEach(b => b.onclick = async () => { b.disabled = true; try { const r = await post(`/integrations/${b.dataset.s}/sync`); toast(r.last_detail, !r.last_ok) } catch (e) { fail(e) } draw() });
    $$("[data-e]", el).forEach(b => b.onclick = () => form(rows.find(r => r.id == b.dataset.e) || fresh(rows.some(r => r.kind.startsWith("trend_")) ? "panorama" : "trend_v1")));
    if (NODE.addSource) { form(fresh(NODE.addSource)); NODE.addSource = "" }
  };
  const fresh = kind => ({ kind, name: { trend_v1: "Trend Vision One", trend_apex: "Trend Apex Central" }[kind] || "", verify_tls: true, enabled: true, interval_min: kind.startsWith("trend_") ? 15 : 5, logs: ["threat", "traffic", "url", "globalprotect", "system", "config"] });
  const form = r => {
    const m = modal(html`<h3>${r.id ? t("Edit data source") : t("Add data source")}</h3><form id="if" class="grid g2" style="margin-top:10px">${fld("name", t("Name"), r.name, "text", "required")}
      <label class="f"><span>${t("Type")}</span><select name="kind" style="width:100%">${Object.entries(KIND).map(([k, l]) => html`<option value="${k}" ${k === r.kind ? "selected" : ""}>${l}</option>`)}</select></label>
      <ol class="sm" data-k="trend_v1" style="grid-column:1/-1;margin:0;padding-left:18px"><li>${t("In the Vision One console open Administration, API Keys, and press Add API Key.")}</li><li>${t("Choose a role that may only view: Endpoint Inventory and Workbench. NODE never changes anything.")}</li><li>${t("Copy the key at once, the console shows it only one time. Note its expiry date.")}</li><li>${t("Choose the same region here as in the address bar of your console, paste the key, save, then press Test.")}</li></ol>
      <label class="f" data-k="trend_v1" style="grid-column:1/-1"><span>${t("Region")}</span><select id="ifreg" style="width:100%"><option value="" disabled>${t("Choose the region of your console")}</option>${REGION.map(([h, l]) => html`<option value="https://${h}">${l} (${h})</option>`)}<option value="other">${t("Another address")}</option></select></label>
      <label class="f" id="ifaddr" style="grid-column:1/-1"><span>${t("Address")} (https://host[:port])</span><input name="url" value="${r.url || ""}" required><small class="mute" id="ifhint"></small></label><div data-k="panorama ruckus trend_apex">${fld("user", t("User"), r.user)}</div><div data-k="panorama ruckus">${fld("password", r.has_secret ? t("Password (empty keeps the stored one)") : t("Password"), "", "password", 'autocomplete="new-password"')}</div>
      <label class="f" data-k="panorama trend_v1 trend_apex" style="grid-column:1/-1"><span id="ifkey"></span><input name="api_key" type="password" autocomplete="new-password"></label>
      ${fld("interval_min", t("Run every (minutes)"), r.interval_min, "number", 'min="1" max="1440"')}<div data-k="panorama">${fld("tz", t("Time zone of the Panorama logs"), r.tz || "Asia/Jakarta")}</div>
      <div class="f" data-k="panorama" style="grid-column:1/-1"><span>${t("Panorama logs")}</span><div class="row sm" style="flex-wrap:wrap">${["threat", "traffic", "url", "globalprotect", "system", "config"].map(k => html`<label class="row"><input type="checkbox" name="log_${k}" style="width:auto;min-height:auto" ${(r.logs || []).includes(k) ? "checked" : ""}> ${k}</label>`)}</div></div>
      <label class="row sm"><input type="checkbox" name="verify_tls" style="width:auto;min-height:auto" ${r.verify_tls ? "checked" : ""}> ${t("Check the TLS certificate")}</label><label class="row sm"><input type="checkbox" name="enabled" style="width:auto;min-height:auto" ${r.enabled ? "checked" : ""}> ${t("Enabled")}</label>
      <div class="row" style="grid-column:1/-1;justify-content:flex-end">${r.id ? html`<button type="button" class="btn dng" id="idel" style="margin-right:auto">${t("Delete")}</button>` : ""}<button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
    const sync = () => { // each system asks for its own fields
      const k = $("[name=kind]", m).value; $$("[data-k]", m).forEach(e => e.hidden = !e.dataset.k.split(" ").includes(k));
      $("[name=user]", m).closest("label").querySelector("span").textContent = k === "trend_apex" ? t("Application ID") : t("User");
      $("#ifkey", m).textContent = k === "panorama" ? t("API key (Panorama, instead of user and password)") : r.id && r.kind === k && r.has_secret ? t("API key (empty keeps the stored one)") : t("API key");
      const url = $("[name=url]", m), reg = $("#ifreg", m), known = [...reg.options].some(o => o.value === url.value && o.value);
      if (k === "trend_v1") reg.value = known ? url.value : url.value ? "other" : ""; else if (REGION.some(([h]) => url.value === "https://" + h)) url.value = "";
      $("#ifaddr", m).hidden = k === "trend_v1" && reg.value !== "other"; url.required = !$("#ifaddr", m).hidden; reg.required = k === "trend_v1";
      $("#ifhint", m).textContent = k === "trend_apex" ? t("The address of the Apex Central web console, for example https://apex.example.local") : "";
    };
    $("[name=kind]", m).onchange = () => { const n = $("[name=name]", m), old = Object.values(SHORT); if (!r.id && (!n.value || old.includes(n.value) || n.value === "Trend Vision One")) n.value = SHORT[$("[name=kind]", m).value]; sync() }; sync();
    $("#ifreg", m).onchange = e => { $("[name=url]", m).value = e.target.value === "other" ? "https://" : e.target.value; sync() };
    $("#if", m).onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target), b = { name: f.get("name"), kind: f.get("kind"), url: f.get("url"), user: f.get("user"), password: f.get("password"), api_key: f.get("api_key"), interval_min: +f.get("interval_min") || 5, tz: f.get("tz") || "Asia/Jakarta",
      verify_tls: f.has("verify_tls"), enabled: f.has("enabled"), logs: ["threat", "traffic", "url", "globalprotect", "system", "config"].filter(k => f.has("log_" + k)) };
      try { r.id ? await api("/integrations/" + r.id, { method: "PUT", body: b }) : await post("/integrations", b); m.remove(); toast(t("Saved")); draw() } catch (er) { fail(er) } };
    $("#idel", m)?.addEventListener("click", () => confirmBox(t("Delete this data source?"), async () => { try { await api("/integrations/" + r.id, { method: "DELETE" }); m.remove(); draw() } catch (e) { fail(e) } }));
  };
  await draw();
};

Object.assign(NODE.ID, {
  "Wi-Fi": "Wi-Fi", "Wi-Fi clients": "Klien Wi-Fi", "Access points": "Access point", "Access points online": "Access point online", "Sites with Wi-Fi": "Lokasi dengan Wi-Fi", "Last update": "Pembaruan terakhir", "User, MAC, IP, SSID or AP": "User, MAC, IP, SSID atau AP", "clients shown": "klien tampil",
  "Client": "Klien", "User": "User", "Device": "Perangkat", "Signal": "Sinyal", "Disconnect": "Putuskan", "Zone": "Zona", "Model": "Model", "Online": "Online", "Offline": "Offline", "Status": "Status", "No Wi-Fi clients match": "Tidak ada klien Wi-Fi yang cocok",
  "No Ruckus vSZ is connected yet. An admin adds it under Admin, Data sources.": "Ruckus vSZ belum tersambung. Admin menambahkannya di Admin, Data sources.", "Disconnect this client from the Wi-Fi? It may reconnect by itself.": "Putuskan klien ini dari Wi-Fi? Klien dapat tersambung lagi sendiri.", "Client disconnected": "Klien diputuskan",
  "Data sources": "Sumber data", "Add data source": "Tambah sumber data", "Edit data source": "Ubah sumber data", "No data source yet": "Belum ada sumber data", "Delete this data source?": "Hapus sumber data ini?", "Test": "Uji", "Run now": "Jalankan sekarang", "Last run": "Terakhir jalan", "not run yet": "belum dijalankan", "Failed": "Gagal",
  "Password (empty keeps the stored one)": "Password (kosong = tetap yang tersimpan)", "API key (Panorama, instead of user and password)": "API key (Panorama, sebagai pengganti user dan password)", "Run every (minutes)": "Jalankan tiap (menit)", "Panorama logs": "Log Panorama", "Time zone of the Panorama logs": "Zona waktu log Panorama (log ditarik mulai awal bulan ini)", "Check the TLS certificate": "Periksa sertifikat TLS", "Enabled": "Aktif",
  "NODE reads these systems through their API. Passwords are stored encrypted and are never shown again. Panorama logs arrive in Security events. Syslog stays the better way for high-volume traffic logs.": "NODE membaca sistem ini lewat API-nya. Password disimpan terenkripsi dan tidak pernah ditampilkan lagi. Log Panorama masuk ke Security events. Syslog tetap lebih baik untuk log traffic bervolume besar.",
});
Object.assign(NODE.ID, { "Region": "Region", "Choose the region of your console": "Pilih region console Anda", "Another address": "Alamat lain", "In the Vision One console open Administration, API Keys, and press Add API Key.": "Di console Vision One buka Administration, API Keys, lalu tekan Add API Key.",
  "Choose a role that may only view: Endpoint Inventory and Workbench. NODE never changes anything.": "Pilih role yang hanya boleh melihat: Endpoint Inventory dan Workbench. NODE tidak pernah mengubah apa pun.", "Copy the key at once, the console shows it only one time. Note its expiry date.": "Salin kuncinya saat itu juga, console hanya menampilkannya sekali. Catat tanggal kedaluwarsanya.",
  "Choose the same region here as in the address bar of your console, paste the key, save, then press Test.": "Pilih region yang sama dengan alamat console Anda, tempel kuncinya, simpan, lalu tekan Uji.", "The address of the Apex Central web console, for example https://apex.example.local": "Alamat web console Apex Central, misalnya https://apex.example.local" });
