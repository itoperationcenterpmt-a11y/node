/* IPAM: filter panel, rows grouped under their site, short rows. Replaces the first version in p4.js. */
/* rows grouped under a clickable site header: a list of hundreds of subnets or VLANs stays readable */
function groupedRows(rows, o) {
  const regionOf = o.region || {}, g = new Map(); rows.forEach(r => { const k = o.site(r) || "-"; (g.get(k) || g.set(k, []).get(k)).push(r) });
  const names = [...g.keys()].sort((a, b) => (regionOf[a] || "~").localeCompare(regionOf[b] || "~") || a.localeCompare(b));
  return names.map(n => { const l = g.get(n), on = o.force || o.open.has(n); return html`<tbody class="grp-b"><tr class="grow" data-gs="${n}" tabindex="0" aria-expanded="${on}"><td colspan="${o.cols}"><b>${on ? "▾" : "▸"} ${n}</b> <span class="mute sm">${regionOf[n] ? regionOf[n] + " · " : ""}${l.length} ${t(o.unit)}${o.sum ? " · " + o.sum(l) : ""}</span></td></tr>${on ? l.map(o.row) : ""}</tbody>` });
}
function bindGroups(el, open, redraw) {
  $$("[data-gs]", el).forEach(r => { const f = () => { open.has(r.dataset.gs) ? open.delete(r.dataset.gs) : open.add(r.dataset.gs); redraw() }; r.onclick = f; r.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); f() } } });
}
const regionOpts = sites => [["", t("All regions")], ...[...new Set(sites.map(s => s.region).filter(Boolean))].sort().map(x => [x, x])];
const siteOpts = rows => [["", t("All sites")], ...[...new Set(rows.map(r => r.site).filter(Boolean))].sort().map(x => [x, x])];

NODE.pages.ipam = async (v, r) => {
  const validTabs = ["subnets", "ips", "vlans", "problems"];
  const qTab = r?.q?.get("tab");
  let tab = validTabs.includes(qTab) ? qTab : (NODE.F.ipamTab || "subnets");
  const open = NODE.F.ipamOpen ||= new Set(), admin = S.user.role === "admin", op = canOp();
  const T = {
    async subnets(el) {
      const [rows, vl, sites] = await Promise.all([api("/ipam/subnets"), api("/ipam/vlans"), api("/sites")]), st = NODE.F.ipamS ||= {}, region = Object.fromEntries(sites.map(s => [s.name, s.region]));
      const F = [{ k: "q", label: t("Network, name, VLAN, gateway"), type: "text" }, { k: "region", label: t("Region"), type: "select", opts: regionOpts(sites) }, { k: "site", label: t("Site"), type: "select", opts: siteOpts(rows) },
        { k: "purpose", label: t("Purpose"), type: "select", opts: [["", t("Any")], ...[...new Set(rows.map(r => r.purpose).filter(Boolean))].sort().map(x => [x, x])] },
        { k: "use", label: t("Usage"), type: "seg", opts: [ANY, ["1", t("In use")], ["0", t("Empty")], ["80", "≥ 80%"]] }];
      const draw = () => {
        const q = (st.q || "").toLowerCase(), pct = r => r.used / r.total * 100;
        const l = rows.filter(r => (!S.site || !r.site || r.site === S.site) && (!st.region || region[r.site] === st.region) && (!st.site || r.site === st.site) && (!st.purpose || r.purpose === st.purpose)
          && (st.use !== "1" || r.used > 0) && (st.use !== "0" || r.used === 0) && (st.use !== "80" || pct(r) >= 80) && (!q || (r.cidr + " " + r.name + " " + (r.vlan_id ?? "") + " " + r.gateway).toLowerCase().includes(q)));
        el.innerHTML = html`<div class="bar"><span class="mute sm">${l.length} / ${rows.length} ${t("subnets")}</span><span class="right row">${op ? html`<button class="btn pri" data-sn="">${ic("plus")}${t("Add subnet")}</button>` : ""}${admin ? html`<a class="btn" href="#/import?kind=subnets">${t("Import CSV")}</a>` : ""}<button class="btn" id="ga">${t("Expand all")}</button><button class="btn" id="gc">${t("Collapse all")}</button></span></div>
          ${fpanel(st, F)}
          <div class="tw"><table class="dtab"><thead><tr><th>${t("Network")}</th><th>${t("Name")}</th><th>VLAN</th><th class="c2">${t("Purpose")}</th><th style="width:170px">${t("Used")}</th><th></th></tr></thead>
          ${groupedRows(l, { site: r => r.site, region, open, force: F.some(f => st[f.k]), cols: 6, unit: "subnets", sum: g => g.reduce((a, r) => a + r.used, 0) + "/" + g.reduce((a, r) => a + r.total, 0) + " " + t("addresses used"),
            row: r => html`<tr><td class="mono">${r.cidr}</td><td>${r.name}</td><td>${r.vlan_id ?? "-"}</td><td class="c2">${r.purpose}</td><td><div class="row sm" style="flex-wrap:nowrap;gap:6px"><div class="meter" style="flex:1;min-width:50px"><i style="width:${Math.round(pct(r))}%"></i></div><span class="mono">${r.used}/${r.total}</span></div></td>
              <td class="nowrap"><button class="btn sm" data-map="${r.id}">${t("Map")}</button>${op ? html`<button class="btn sm" data-scan="${r.cidr}">${t("Scan")}</button><button class="btn sm" data-sn="${r.id}">${t("Edit")}</button>` : ""}</td></tr>` })}</table></div>
          ${l.length ? "" : html`<div class="empty">${t("No subnets match")}</div>`}`.s;
        fbind(el, st, F, draw); bindGroups(el, open, draw);
        $("#ga", el).onclick = () => { l.forEach(r => open.add(r.site || "-")); draw() }; $("#gc", el).onclick = () => { open.clear(); draw() };
        $$("[data-map]", el).forEach(b => b.onclick = () => subnetMap(+b.dataset.map, () => reopen("subnets")));
        $$("[data-scan]", el).forEach(b => b.onclick = () => { location.hash = "#/discovery?target=" + encodeURIComponent(b.dataset.scan) });
        $$("[data-sn]", el).forEach(b => b.onclick = () => subnetForm(b.dataset.sn ? rows.find(r => r.id == b.dataset.sn) : null, vl, () => reopen("subnets"), sites.map(x => x.name)));
      };
      draw();
    },
    async ips(el) {
      const st = NODE.F.ipamI ||= {}, F = [{ k: "q", label: t("IP, host, MAC, note"), type: "text" }, { k: "status", label: t("Status"), type: "seg", opts: [ANY, ["used", t("ip_used")], ["reserved", t("ip_reserved")], ["discovered", t("ip_discovered")]] }];
      const rows = (await api("/ipam/ips?q=" + encodeURIComponent(st.q || ""))).filter(r => !st.status || r.status === st.status);
      el.innerHTML = html`<div class="bar"><span class="mute sm">${rows.length} ${t("records")}</span><span class="right row">${op ? html`<button class="btn pri" data-ip="">${ic("plus")}${t("Add or reserve IP")}</button>` : ""}${admin ? html`<a class="btn" href="#/import?kind=ips">${t("Import CSV")}</a>` : ""}</span></div>${fpanel(st, F)}
        <div class="tw"><table class="dtab"><thead><tr><th>IP</th><th>${t("Status")}</th><th>${t("Host")}</th><th class="c2">MAC</th><th class="c2">${t("Device")}</th><th class="c3">${t("Note")}</th><th class="c3">${t("Last seen")}</th><th></th></tr></thead><tbody>
        ${rows.map(r => html`<tr><td class="mono">${r.ip}</td><td>${chip(IPST[r.status], t("ip_" + r.status))}</td><td>${r.hostname}</td><td class="mono c2">${r.mac}</td><td class="c2">${r.device || ""}</td><td class="c3">${r.note}</td><td class="c3">${r.last_seen ? ago(r.last_seen) : "-"}</td>
          <td class="nowrap">${op ? html`<button class="btn sm" data-ip="${r.id}">${t("Edit")}</button><button class="btn sm dng" data-id="${r.id}">${t("Delete")}</button>` : ""}</td></tr>`)}</tbody></table></div>${rows.length ? "" : html`<div class="empty">${t("No IP records")}</div>`}`.s;
      fbind(el, st, F, () => reopen("ips"));
      $$("[data-ip]", el).forEach(b => b.onclick = () => ipForm(b.dataset.ip ? rows.find(r => r.id == b.dataset.ip) : null, () => reopen("ips")));
      $$("[data-id]", el).forEach(b => b.onclick = () => confirmBox(t("Delete this IP record?"), async () => { await api("/ipam/ips/" + b.dataset.id, { method: "DELETE" }).catch(fail); reopen("ips") }));
    },
    async vlans(el) {
      const [rows, sites] = await Promise.all([api("/ipam/vlans"), api("/sites")]), st = NODE.F.ipamV ||= {}, region = Object.fromEntries(sites.map(s => [s.name, s.region]));
      const F = [{ k: "q", label: t("VLAN id or name"), type: "text" }, { k: "region", label: t("Region"), type: "select", opts: regionOpts(sites) }, { k: "site", label: t("Site"), type: "select", opts: siteOpts(rows) }];
      const draw = () => {
        const q = (st.q || "").toLowerCase(), l = rows.filter(r => (!S.site || !r.site || r.site === S.site) && (!st.region || region[r.site] === st.region) && (!st.site || r.site === st.site) && (!q || (r.vlan_id + " " + r.name).toLowerCase().includes(q)));
        el.innerHTML = html`<div class="bar"><span class="mute sm">${l.length} / ${rows.length} VLAN</span><span class="right row">${admin ? html`<a class="btn" href="#/import?kind=vlans">${t("Import CSV")}</a>` : ""}<button class="btn" id="ga">${t("Expand all")}</button><button class="btn" id="gc">${t("Collapse all")}</button></span></div>${fpanel(st, F)}
          <div class="tw"><table class="dtab"><thead><tr><th>VLAN</th><th>${t("Name")}</th><th>${t("Subnets")}</th><th>${t("Devices")}</th><th></th></tr></thead>
          ${groupedRows(l, { site: r => r.site, region, open, force: F.some(f => st[f.k]), cols: 5, unit: "VLAN", row: r => html`<tr><td>${r.vlan_id}</td><td>${r.name}</td><td>${r.subnets}</td><td>${r.devices}</td><td>${admin ? html`<button class="btn sm dng" data-vd="${r.id}">${t("Delete")}</button>` : ""}</td></tr>` })}</table></div>
          ${op ? html`<form id="vf" class="card" style="margin-top:14px"><div class="hd"><h3>${t("Add or rename VLAN")}</h3></div><div class="grid g3">${fld("vlan_id", "VLAN ID", "", "number", 'min="1" max="4094" required')}${fld("name", t("Name"), "", "text", "required")}${siteField(S.site || "", { list: sites.map(x => x.name), optional: true, label: t("Site") + " (" + t("optional") + ")" })}</div><button class="btn pri">${t("Save")}</button></form>` : ""}`.s;
        fbind(el, st, F, draw); bindGroups(el, open, draw); bindSiteField(el);
        $("#ga", el).onclick = () => { l.forEach(r => open.add(r.site || "-")); draw() }; $("#gc", el).onclick = () => { open.clear(); draw() };
        $$("[data-vd]", el).forEach(b => b.onclick = () => confirmBox(t("Delete this VLAN?"), async () => { await api("/ipam/vlans/" + b.dataset.vd, { method: "DELETE" }).catch(fail); reopen("vlans") }));
        $("#vf", el)?.addEventListener("submit", async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); b.site = (b.site || "").trim(); b.vlan_id = +b.vlan_id; try { await post("/ipam/vlans", b); S.metaAt = 0; toast(t("Saved")); reopen("vlans") } catch (er) { fail(er) } });
      };
      draw();
    },
    async problems(el) {
      const rows = await api("/ipam/problems");
      el.innerHTML = rows.length ? html`<div class="tw"><table class="dtab"><thead><tr><th>${t("Problem")}</th><th>IP</th><th>${t("Detail")}</th><th></th></tr></thead><tbody>${rows.map(r => html`<tr><td>${chip(r.kind === "unregistered" ? "warn" : "down", t("prob_" + r.kind))}</td><td class="mono">${r.ip}</td><td class="sm">${r.detail}</td><td>${r.kind === "unregistered" && op ? html`<button class="btn sm" data-addip="${r.ip}">${t("Add as device")}</button>${S.user.role === "admin" ? html` <button class="btn sm" data-asip="${r.ip}">${t("Assign to device")}</button>` : ""}` : ""}</td></tr>`)}</tbody></table></div>` : html`<div class="empty">${t("No problems found")}</div>`;
      $$("[data-addip]", el).forEach(b => b.onclick = () => NODE.addDeviceFrom({ ip: b.dataset.addip }));
      $$("[data-asip]", el).forEach(b => b.onclick = () => NODE.assignIp({ ip: b.dataset.asip }));
    },
  };
  const tabs = [["subnets", "Subnets"], ["ips", "IP addresses"], ["vlans", "VLANs"], ["problems", "Problems"]];
  const reopen = async (k, sync = true) => { tab = NODE.F.ipamTab = k; if (sync) history.replaceState(null, "", "#/ipam?tab=" + k); v.innerHTML = html`<div class="tabs">${tabs.map(([x, l]) => html`<button data-t="${x}" class="${x === tab ? "on" : ""}">${t(l)}</button>`)}</div><div id="tb"></div>`.s; $$("[data-t]", v).forEach(b => b.onclick = () => reopen(b.dataset.t)); try { await T[k]($("#tb", v)) } catch (e) { fail(e) } };
  await reopen(tab, false);
};
Object.assign(NODE.ID, { "Expand all": "Buka semua", "Collapse all": "Tutup semua", "Network, name, VLAN, gateway": "Jaringan, nama, VLAN, gateway", "Usage": "Pemakaian", "In use": "Terpakai", "Empty": "Kosong", "addresses used": "alamat terpakai", "Map": "Peta", "No subnets match": "Tidak ada subnet yang cocok", "VLAN id or name": "ID atau nama VLAN", "IP, host, MAC, note": "IP, host, MAC, catatan", "records": "data" });
