/* Sites (branches) grouped by region */
NODE.pages.sites = async v => {
  const st = NODE.F.sites ||= {}, op = canOp(), admin = S.user.role === "admin"; let rows = [], ui;
  const load = async () => { rows = await api("/sites"); draw() };
  const fields = () => [{ k: "q", label: t("Site, region or network"), type: "text" }, { k: "region", label: t("Region"), type: "select", opts: [["", t("All regions")], ...[...new Set(rows.map(r => r.region).filter(Boolean))].sort().map(x => [x, x])] },
    { k: "prob", label: t("Problems"), type: "seg", opts: [ANY, ["1", t("Devices down")], ["2", t("Open alerts")]] }, { k: "reg", label: t("Site record"), type: "seg", opts: [ANY, ["0", t("Not registered yet")]] }];
  const draw = () => {
    const F = fields(), q = (st.q || "").toLowerCase();
    const m = rows.filter(r => (!st.region || r.region === st.region) && (st.prob !== "1" || r.down) && (st.prob !== "2" || r.alerts) && (st.reg !== "0" || !r.id) && (!q || (r.name + " " + r.region + " " + r.segment).toLowerCase().includes(q)));
    const tot = k => rows.reduce((a, r) => a + r[k], 0), regions = new Set(rows.map(r => r.region).filter(Boolean)).size;
    v.innerHTML = html`<div class="grid g4"><div class="card tile"><span class="k">${t("Sites")}</span><span class="v">${rows.length}</span><span class="s">${regions} ${t("regions")}</span></div><div class="card tile"><span class="k">${t("Devices")}</span><span class="v">${tot("devices")}</span><span class="s">${tot("assets_only")} ${t("asset records without address")}</span></div>
      <div class="card tile ${tot("down") ? "bad" : "ok"}"><span class="k">${t("Devices down")}</span><span class="v">${tot("down")}</span></div><div class="card tile ${tot("alerts") ? "warn" : "ok"}"><span class="k">${t("Open alerts")}</span><span class="v">${tot("alerts")}</span></div></div>
      <div class="bar" style="margin:14px 0 10px"><span class="mute sm">${m.length} / ${rows.length}</span>${op ? html`<button class="btn pri right" data-site="">${ic("plus")}${t("Add site")}</button>` : ""}${admin ? html`<a class="btn" href="#/import?kind=sites">${t("Import CSV")}</a>` : ""}</div>
      ${fpanel(st, F)}${op ? selbar(html`<button class="btn sm" id="sm">${t("Maintenance")}…</button>`) : ""}
      <div class="tw"><table class="dtab"><thead><tr>${op ? html`<th class="chk"><input type="checkbox" class="allchk" aria-label="${t("Select all")}"></th>` : ""}<th>${t("Site")}</th><th>${t("Region")}</th><th class="c3">${t("Network")}</th><th>${t("Devices")}</th><th>${t("Down")}</th><th>${t("Alerts")}</th><th class="c2">${t("Subnets")}</th><th class="c2">VLAN</th></tr></thead><tbody>
      ${m.map((r, i) => html`<tr class="click" data-s="${r.name}">${op ? html`<td class="chk"><input type="checkbox" class="rowchk" value="${i + 1}" data-name="${r.name}" aria-label="${r.name}"></td>` : ""}<td><b>${r.name}</b>${r.id ? "" : html` <span class="chip c-degraded">${t("not registered")}</span>`}</td><td>${r.region || html`<span class="mute">-</span>`}</td><td class="mono sm c3">${r.segment}</td>
        <td>${r.devices}</td><td>${r.down ? chip("down", r.down) : html`<span class="mute">0</span>`}</td><td>${r.alerts ? chip("warning", r.alerts) : html`<span class="mute">0</span>`}</td><td class="c2">${r.subnets}</td><td class="c2">${r.vlans}</td></tr>`)}</tbody></table></div>
      ${m.length ? "" : html`<div class="empty">${t("No sites match")}</div>`}`.s;
    fbind(v, st, F, draw); ui = selUI(v);
    $$("[data-s]", v).forEach(r => r.onclick = e => { if (!stopRow(e)) detail(rows.find(x => x.name === r.dataset.s)) });
    $$("[data-site]", v).forEach(b => b.onclick = () => form({}));
    $("#sm", v)?.addEventListener("click", () => { const names = $$(".rowchk", v).filter(c => c.checked).map(c => c.dataset.name); if (names.length === 1) NODE.maintForm({ site: names[0] }); else if (names.length) toast(t("Pick one site for a maintenance window"), true) });
  };
  const detail = async s => {
    const d = await api("/sites/" + encodeURIComponent(s.name)).catch(fail); if (!d) return;
    const m = modal(html`<div class="row"><h3>${s.name}</h3><span class="mute">${s.region}</span><span class="mono mute sm">${s.segment}</span><button class="btn sm right" data-act="closeModal">${t("Close")}</button></div>
      ${s.code || s.lat != null || s.address || s.contact || s.note ? html`<p class="sm mute">${[s.code, s.lat != null ? s.lat.toFixed(4) + ", " + s.lon.toFixed(4) : "", s.address, s.contact, s.note].filter(Boolean).join(" · ")}</p>` : ""}
      <div class="row" style="margin:8px 0"><button class="btn pri" id="sd">${t("Open devices of this site")}</button>${op ? html`<button class="btn" id="se">${s.id ? t("Edit site") : t("Register site")}</button><button class="btn" id="sw">${t("Maintenance")}…</button>` : ""}${admin ? html`<button class="btn dng right" id="sx">${t("Delete site")}</button>` : ""}</div>
      <h4 class="mute sm">${t("Devices")} (${d.devices.length})</h4>
      <div class="tw" style="max-height:260px;overflow:auto"><table class="dtab"><tbody>${d.devices.map(x => html`<tr class="click" data-d="${x.id}"><td>${x.enabled ? chip(x.status) : chip("unknown", x.ip ? t("disabled") : t("asset"))}</td><td><b>${x.name}</b></td><td class="mono sm">${x.ip}</td><td class="hide-sm">${t("role_" + x.role)}</td><td class="hide-sm mute sm">${x.vendor} ${x.model}</td></tr>`)}</tbody></table></div>
      ${d.subnets.length ? html`<h4 class="mute sm" style="margin-top:10px">${t("Subnets")} (${d.subnets.length})</h4><div class="row sm" style="flex-wrap:wrap">${d.subnets.map(x => html`<span class="chip c-unknown" title="${x.name}">${x.cidr}${x.vlan_id ? " · VLAN " + x.vlan_id : ""} ${x.purpose}</span>`)}</div>` : ""}`);
    $$("[data-d]", m).forEach(r => r.onclick = () => { m.remove(); location.hash = "#/device/" + r.dataset.d });
    $("#sd", m).onclick = () => { m.remove(); (NODE.F.devices ||= {}).site = s.name; location.hash = "#/devices" };
    $("#se", m)?.addEventListener("click", () => { m.remove(); form(s) });
    $("#sx", m)?.addEventListener("click", () => { m.remove(); NODE.siteDelete(s.name, load) });
    $("#sw", m)?.addEventListener("click", () => { m.remove(); NODE.maintForm({ site: s.name }) });
  };
  const form = s => {
    const m = modal(html`<h3>${s.name ? (s.id ? t("Edit site") : t("Register site")) : t("Add site")}</h3><form id="sf" class="grid g2" style="margin-top:10px">${fld("name", t("Name"), s.name, "text", "required")}${fld("region", t("Region"), s.region)}${fld("segment", t("Network segment (CIDR)"), s.segment)}${fld("contact", t("Contact"), s.contact)}${fld("code", t("Site code"), s.code)}${fld("aliases", t("Other names and codes (comma)"), (s.aliases || []).join(", "))}${fld("lat", t("Latitude"), s.lat ?? "")}${fld("lon", t("Longitude"), s.lon ?? "")}
      <label class="f" style="grid-column:1/-1"><span>${t("Address")}</span><input name="address" value="${s.address || ""}"></label><label class="f" style="grid-column:1/-1"><span>${t("Note")}</span><input name="note" value="${s.note || ""}"></label>
      ${s.id ? html`<p class="mute sm" style="grid-column:1/-1">${t("Renaming also renames the site on its devices, subnets and VLANs.")}</p>` : ""}
      <div class="row" style="grid-column:1/-1;justify-content:flex-end">${s.id && admin ? html`<button type="button" class="btn dng" id="sdel" style="margin-right:auto">${t("Delete")}</button>` : ""}<button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
    $("#sf", m).onsubmit = async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); b.aliases = (b.aliases || "").split(",").map(x => x.trim()).filter(Boolean); b.lat = b.lat === "" ? null : +b.lat; b.lon = b.lon === "" ? null : +b.lon; try { s.id ? await api("/sites/" + s.id, { method: "PUT", body: b }) : await post("/sites", b); S.metaAt = 0; loadSites().catch(() => { }); m.remove(); toast(t("Saved")); load() } catch (er) { fail(er) } };
    $("#sdel", m)?.addEventListener("click", () => { m.remove(); NODE.siteDelete(s.name, load) });
  };
  await load();
};

Object.assign(NODE.ID, {
  "Sites": "Lokasi", "Site": "Lokasi", "Region": "Wilayah", "regions": "wilayah", "All regions": "Semua wilayah", "Add site": "Tambah lokasi", "Edit site": "Ubah lokasi", "Register site": "Daftarkan lokasi", "not registered": "belum terdaftar", "Not registered yet": "Belum terdaftar",
  "Site record": "Data lokasi", "Site, region or network": "Lokasi, wilayah atau jaringan", "Problems": "Masalah", "Devices down": "Perangkat mati", "Open alerts": "Alert terbuka", "Network": "Jaringan", "Down": "Mati", "Subnets": "Subnet", "asset": "aset",
  "asset records without address": "catatan aset tanpa alamat", "Open devices of this site": "Buka perangkat lokasi ini", "Network segment (CIDR)": "Segmen jaringan (CIDR)", "Contact": "Kontak", "Site code": "Kode lokasi", "Other names and codes (comma)": "Nama dan kode lain (pisah koma)", "Latitude": "Lintang", "Longitude": "Bujur", "Address": "Alamat", "No sites match": "Tidak ada lokasi yang cocok",
  "Pick one site for a maintenance window": "Pilih satu lokasi untuk jendela pemeliharaan", "Renaming also renames the site on its devices, subnets and VLANs.": "Mengganti nama juga mengganti nama lokasi di perangkat, subnet dan VLAN.", "Delete this site record? Devices keep their site name.": "Hapus data lokasi ini? Perangkat tetap memakai nama lokasinya.",
});
