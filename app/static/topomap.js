/* Topology drawing: one site as layers in the order traffic passes them, one card per device, one lane per cable, the port at both ends */

/* ---- colours by state, from the theme ---- */
const stCol = s => s === "down" ? "var(--red)" : s === "degraded" ? "var(--amber)" : s === "up" ? "var(--green)" : "var(--mute)";
const LINK_TYPE_META = {
  data: { pill: "", name: "Data / LAN" }, mgmt: { pill: "MGMT", name: "Management (MGMT)" }, uplink: { pill: "UPLINK", name: "Uplink / Trunk" },
  sdwan: { pill: "SD-WAN", name: "SD-WAN / WAN" }, backup: { pill: "BACKUP", name: "Backup / Standby" },
};
const linkType = l => l.link_type || (l.proto === "sdwan" ? "sdwan" : "data");
const linkColor = l => !l.up || (l.util || 0) >= 95 ? "var(--red)" : (l.util || 0) >= 80 ? "var(--amber)" : "var(--green)";
const linkBadgeText = l => l.label || (LINK_TYPE_META[linkType(l)] || LINK_TYPE_META.data).pill || "";
const linkSpeed = l => Math.min(...[l.a_if, l.b_if].filter(p => p?.speed_bps && p.oper_up).map(p => p.speed_bps), Infinity);

/* ---- layers, top to bottom, as traffic comes in ---- */
const TOPO_LAYERS = ["Internet & WAN", "Firewall & edge", "Bandwidth & management", "Core", "Distribution", "Access", "Endpoints"];
const ROLE_LAYER = { interchange: 0, edge: 1, firewall: 1, router: 1, gateway: 1, management: 2, controller: 2, core: 3, distribution: 4, access: 5, ap: 5, gate: 6, server: 6, pc: 6, camera: 6, nvr: 6, sensor: 6 };
/* The device name follows the naming standard and is more reliable than the role somebody picked: CSW core, DSW distribution, ASW access */
const topoLayer = n => {
  const nm = (n.name || "").toUpperCase();
  if (/(^|[-_ ])ISP([-_ ]|$)/.test(nm)) return 0;
  if (/(^|[-_ ])(NGFW|FW)([-_ ]|\d|$)/.test(nm)) return 1;
  if (/(^|[-_ ])CSW([-_ ]|\d|$)/.test(nm)) return 3;
  if (/(^|[-_ ])DSW([-_ ]|\d|$)/.test(nm)) return 4;
  if (/(^|[-_ ])ASW([-_ ]|\d|$)/.test(nm)) return 5;
  if (n.role in ROLE_LAYER) return ROLE_LAYER[n.role];
  const txt = `${nm} ${n.model || ""} ${n.vendor || ""} ${(n.tags || []).join(" ")}`.toLowerCase();
  if (/firewall|forti|palo|\bwaf\b/.test(txt)) return 1;
  if (/panorama|sangfor|\bnms\b|controller/.test(txt)) return 2;
  if (/\bcore\b/.test(txt)) return 3;
  if (/switch|aruba|comware|ruijie|catalyst|nexus/.test(txt)) return 5;
  return 6;
};

/* ---- layout: rows, order inside a row, x positions, lanes ---- */
const TM = { gut: 118, cardW: 248, cardH: 62, gapX: 44, perRow: 7, lane: 11, pad: 26 };
function topoPlan(devs, links) {
  const nodes = new Map(devs.map(d => [d.id, { id: d.id, d, layer: topoLayer(d), sub: 0, x: 0 }])), nb = new Map(devs.map(d => [d.id, []]));
  links = links.filter(l => nodes.has(l.a) && nodes.has(l.b) && l.a !== l.b);
  links.forEach(l => { nb.get(l.a).push(l.b); nb.get(l.b).push(l.a) });
  // a switch that hangs under another switch of the same layer gets a line of its own
  const layers = [...new Set([...nodes.values()].map(n => n.layer))].sort((a, b) => a - b);
  for (const L of layers) {
    const inL = [...nodes.values()].filter(n => n.layer === L), seen = new Set(inL.filter(n => nb.get(n.id).some(o => nodes.get(o).layer < L)).map(n => n.id));
    let front = [...seen];
    while (front.length) {
      const next = [];
      for (const id of front) for (const o of nb.get(id)) if (nodes.get(o).layer === L && !seen.has(o)) { seen.add(o); nodes.get(o).sub = nodes.get(id).sub + 1; next.push(o) }
      front = next;
    }
  }
  // rows: a wide layer continues on the next line
  const rows = [], bands = [];
  for (const L of layers) {
    const inL = [...nodes.values()].filter(n => n.layer === L).sort((a, b) => a.sub - b.sub || (nb.get(b.id).length > 0) - (nb.get(a.id).length > 0) || a.d.name.localeCompare(b.d.name)), first = rows.length;
    for (const s of [...new Set(inL.map(n => n.sub))]) {
      const g = inL.filter(n => n.sub === s);
      for (let i = 0; i < g.length; i += TM.perRow) rows.push(g.slice(i, i + TM.perRow));
    }
    bands.push({ L, from: first, to: rows.length - 1 });
  }
  rows.forEach((r, i) => r.forEach(n => n.row = i));
  // every cable becomes a chain from the upper to the lower row, with a stop in each row it only passes
  const segs = [], chains = links.map(l => {
    let a = nodes.get(l.a), b = nodes.get(l.b), flip = false;
    if (b.row < a.row) { [a, b] = [b, a]; flip = true }
    const c = { l, a, b, flip, stops: [a] };
    for (let r = a.row + 1; r < b.row; r++) { const p = { pass: true, row: r, x: 0, w: 14 }; rows[r].push(p); c.stops.push(p) }
    c.stops.push(b); c.segs = [];
    for (let i = 0; i < c.stops.length - 1; i++) { const s = { c, u: c.stops[i], v: c.stops[i + 1], first: i === 0, last: i === c.stops.length - 2, gap: a.row === b.row ? a.row : c.stops[i].row, flat: a.row === b.row }; c.segs.push(s); segs.push(s) }
    return c;
  });
  const ports = c => { const { l, flip } = c; return { up: { port: flip ? l.b_port : l.a_port, src: flip ? l.b_src : l.a_src }, down: { port: flip ? l.a_port : l.b_port, src: flip ? l.a_src : l.b_src } } };
  chains.forEach(c => c.p = ports(c));
  // the pins on the lower and upper edge of each card; a card grows with its number of cables
  const pinW = p => Math.max(30, shortPort(p.port).length * 6.1 + 14);
  nodes.forEach(n => {
    n.bot = []; n.top = [];
    chains.forEach(c => { if (c.a === n) n.bot.push({ c, w: pinW(c.p.up), end: "u" }); if (c.b === n) (c.a.row === c.b.row ? n.bot : n.top).push({ c, w: pinW(c.p.down), end: "v" }) });
    n.w = Math.max(TM.cardW, Math.min(30, n.d.name.length) * 7 + 62, ...[n.bot, n.top].map(s => s.reduce((a, p) => a + p.w, 0) + 20));
  });
  const adj = new Map(); segs.forEach(s => { if (s.flat) return; (adj.get(s.u) || adj.set(s.u, []).get(s.u)).push(s.v); (adj.get(s.v) || adj.set(s.v, []).get(s.v)).push(s.u) });
  const mean = (n, dir) => { const o = (adj.get(n) || []).filter(m => dir === 0 || (dir < 0 ? m.row < n.row : m.row > n.row)); return o.length ? o.reduce((a, m) => a + m.x, 0) / o.length : null };
  const sep = (a, b) => (a.w + b.w) / 2 + (a.pass || b.pass ? 26 : TM.gapX);
  const spread = r => { let x = 0; r.forEach((n, i) => { x = i ? x + sep(r[i - 1], n) : 0; n.x = x }); const m = x / 2; r.forEach(n => n.x -= m) };
  rows.forEach(spread);
  for (let it = 0; it < 6; it++) for (const r of it % 2 ? [...rows].reverse() : rows) { // order by the middle of what each device is connected to
    const w = new Map(r.map((n, i) => [n, [mean(n, it % 2 ? 1 : -1) ?? n.x, i]])); r.sort((a, b) => w.get(a)[0] - w.get(b)[0] || w.get(a)[1] - w.get(b)[1]); spread(r);
  }
  for (let it = 0; it < 14; it++) for (const r of it % 2 ? [...rows].reverse() : rows) { // then pull each device under it, keeping the order and the distance
    const want = r.map(n => mean(n, 0) ?? n.x), L = [], R = [];
    r.forEach((n, i) => L[i] = i ? Math.max(want[i], L[i - 1] + sep(r[i - 1], n)) : want[i]);
    for (let i = r.length - 1; i >= 0; i--) R[i] = i < r.length - 1 ? Math.min(want[i], R[i + 1] - sep(r[i], r[i + 1])) : want[i];
    r.forEach((n, i) => n.x = (L[i] + R[i]) / 2);
  }
  const all = rows.flat(), x0 = Math.min(...all.map(n => n.x - n.w / 2)), x1 = Math.max(...all.map(n => n.x + n.w / 2)), shift = TM.gut + TM.pad - x0;
  all.forEach(n => n.x += shift);
  // pin positions, ordered by where the cable goes
  nodes.forEach(n => [["bot", 1], ["top", -1]].forEach(([k]) => {
    const pins = n[k]; pins.forEach(p => { const s = p.c.segs[p.end === "u" ? 0 : p.c.segs.length - 1]; p.to = (s.flat ? (p.end === "u" ? s.v : s.u) : p.end === "u" ? s.v : s.u).x });
    pins.sort((a, b) => a.to - b.to); let x = n.x - pins.reduce((a, p) => a + p.w, 0) / 2; pins.forEach(p => { p.x = x + 8; x += p.w; p.c[p.end + "x"] = p.x });
    if (pins.length === 1) pins[0].c[pins[0].end + "x"] = pins[0].x = n.x;
  }));
  segs.forEach(s => { s.x1 = s.first ? s.c.ux : s.u.x; s.x2 = s.last ? s.c.vx : s.v.x });
  segs.forEach(s => { // a small step looks like a mistake: line the ends up where the card has only this cable on that side
    if (s.flat || Math.abs(s.x1 - s.x2) > 70 || s.x1 === s.x2) return;
    if (s.last && s.v.top?.length === 1 && Math.abs(s.x1 - s.v.x) < s.v.w / 2 - 12) s.x2 = s.c.vx = s.x1;
    else if (s.first && s.u.bot?.length === 1 && Math.abs(s.x2 - s.u.x) < s.u.w / 2 - 12) s.x1 = s.c.ux = s.x2;
  });
  // lanes in the space under each row, so that no two cables share a line
  const gaps = rows.map((_, i) => {
    const g = segs.filter(s => s.gap === i), bent = g.filter(s => s.flat || Math.abs(s.x1 - s.x2) > 1), done = [];
    const dir = s => s.x2 > s.x1 ? 1 : -1;
    bent.sort((a, b) => dir(a) - dir(b) || (dir(a) > 0 ? b.x1 - a.x1 : a.x1 - b.x1));
    bent.forEach(s => { const lo = Math.min(s.x1, s.x2) - 8, hi = Math.max(s.x1, s.x2) + 8; let n = 0; done.filter(o => o.lo < hi && lo < o.hi).forEach(o => n = Math.max(n, o.lane + 1)); s.lane = n; s.lo = lo; s.hi = hi; done.push(s) });
    const badge = g.some(s => s.last && linkBadgeText(s.c.l));
    return { lanes: bent.length ? Math.max(...bent.map(s => s.lane)) + 1 : 0, badge, any: g.length > 0 };
  });
  let y = 18; const ys = rows.map((_, i) => { const top = y; y += TM.cardH + (i === rows.length - 1 && !gaps[i].any ? 18 : 48 + gaps[i].lanes * TM.lane + (gaps[i].badge ? 22 : 0)); return top });
  segs.forEach(s => {
    const yA = ys[s.gap] + TM.cardH, yB = s.flat ? yA : ys[s.gap + 1], from = s.first ? yA : yA - TM.cardH; s.yl = yA + 24 + (s.lane || 0) * TM.lane;
    s.path = Math.abs(s.x1 - s.x2) <= 1 && !s.flat ? `M${s.x1} ${from}V${yB}` : `M${s.x1} ${from}V${s.yl}H${s.x2}V${yB}`; s.yA = yA; s.yB = yB;
  });
  return { W: Math.max(TM.gut + 2 * TM.pad + (x1 - x0), 420), H: y, rows, ys, bands, chains, nodes: [...nodes.values()] };
}

/* ---- one site as SVG ---- */
function topoSvg(devs, links, { sel, spof }) {
  const P = topoPlan(devs, links), f = v => (+v).toFixed(1), H = TM.cardH;
  const bands = P.bands.map((b, i) => { const y0 = P.ys[b.from] - 12, y1 = P.ys[b.to] + H + 12; return `<g><rect class="tm-band" x="6" y="${y0}" width="${f(P.W - 12)}" height="${y1 - y0}" rx="8"/>${topoWrap(t(TOPO_LAYERS[b.L]), 13).map((s, k, a) => `<text class="tm-lay" x="18" y="${f((y0 + y1) / 2 + 4 + (k - (a.length - 1) / 2) * 14)}">${esc(s)}</text>`).join("")}</g>` }).join("");
  const pin = (x, y, p, down) => p.port ? `<text class="tm-port ${/^(mac|address|description)$/.test(p.src) ? "guess" : ""}" x="${f(x + 5)}" y="${f(y + (down ? 13 : -6))}">${esc(shortPort(p.port))}</text>` : "";
  const cables = P.chains.map(c => {
    const l = c.l, col = linkColor(l), last = c.segs.at(-1), d = c.segs.map(s => s.path).join(""), lit = sel != null && (l.a === sel || l.b === sel), bad = l.issues?.length, tag = linkBadgeText(l);
    const flat = last.flat, tx = last.x2, ty = flat ? last.yl : last.yB - 27, s = tag.length > 16 ? tag.slice(0, 15) + "…" : tag, w = s.length * 6.4 + 14;
    return `<g class="tm-lk ${l.up ? "" : "dn"} ${linkType(l) === "backup" ? "bk" : ""} ${lit ? "lit" : ""} ${sel != null && !lit ? "dim" : ""}" data-lk="${l.id}" style="color:${col}" tabindex="0" role="button">
      <path class="tm-ln" d="${d}" stroke-width="${linkSpeed(l) >= 1e10 && linkSpeed(l) < Infinity ? 3 : 1.8}"/><path class="tm-hit" d="${d}"/>
      ${pin(c.ux, c.segs[0].yA, c.p.up, true)}${flat ? pin(c.vx, last.yA, c.p.down, true) : pin(c.vx, last.yB, c.p.down, false)}
      ${tag ? `<g transform="translate(${f(tx)} ${f(ty)})"><rect class="tm-tag" x="${f(-w / 2)}" y="-9" width="${f(w)}" height="17" rx="4"/><text class="tm-tagt" y="3.5" text-anchor="middle">${esc(s)}</text></g>` : ""}
      ${bad ? `<g transform="translate(${f(c.ux)} ${f(c.segs[0].yA + 20)})"><circle r="6.5" class="tm-warn"/><text y="3.6" text-anchor="middle" class="tm-warnt">!</text></g>` : ""}</g>`;
  }).join("");
  const cards = P.nodes.map(n => {
    const d = n.d, x = n.x - n.w / 2, y = P.ys[n.row], linked = n.bot.length + n.top.length, cut = (s, k) => s.length > k ? s.slice(0, k - 1) + "…" : s;
    const model = String(d.model || "").replace(/^["']/, "") || t("role_" + d.role);
    return `<g class="tm-nd ${sel === d.id ? "sel" : ""} ${linked ? "" : "alone"}" data-n="${d.id}" transform="translate(${f(x)} ${y})" style="color:${stCol(d.status)}" tabindex="0" role="button" aria-label="${esc(d.name)}">
      <rect class="tm-card" width="${f(n.w)}" height="${H}" rx="8"/><rect class="tm-st" x="0" y="0" width="5" height="${H}" rx="2.5"/>
      <g transform="translate(14 ${H / 2 - 11}) scale(.92)"><path class="tm-ic" d="${topoDeviceIcon(d)}"/></g>
      <text class="tm-nm" x="46" y="20">${esc(cut(d.name, 30))}</text>
      <text class="tm-ip" x="46" y="36">${esc(d.ip)}${d.ports_total ? ` · ${d.ports_up}/${d.ports_total} ${esc(t("ports up"))}` : ""}</text>
      <text class="tm-md" x="46" y="51">${esc(cut(model, 32))}</text>
      ${spof.has(d.id) ? `<circle class="tm-spof" cx="${f(n.w - 12)}" cy="${H - 12}" r="4"><title>${esc(t("Single point of failure"))}</title></circle>` : ""}
      ${d.alerts ? `<g transform="translate(${f(n.w - 6)} 4)"><circle class="tm-al" r="9"/><text class="tm-alt" y="3.6" text-anchor="middle">${d.alerts > 99 ? "99" : d.alerts}</text></g>` : ""}</g>`;
  }).join("");
  return `<svg class="tm" viewBox="0 0 ${f(P.W)} ${f(P.H)}" style="max-width:${Math.round(P.W * 1.12)}px;min-width:${Math.round(P.W * .82)}px">${bands}<g>${cables}</g><g>${cards}</g></svg>`;
}
const topoWrap = (s, n) => s.split(" ").reduce((a, w) => { if (a.length && (a.at(-1) + " " + w).length <= n) a[a.length - 1] += " " + w; else a.push(w); return a }, []);

/* ---- how sure is the port, in words ---- */
const PORT_SRC = { lldp: "Reported by the device (LLDP / CDP)", manual: "Entered by hand", mac: "Found by MAC address", address: "Found by IP address", description: "Found by the port description" };
const linkIssue = i => ({ speed: t("The two ports run at a different speed"), mode: t("One side is a trunk, the other an access port"), native: t("The native VLAN differs"), access: t("The access VLAN differs"), allowed: `${t("VLANs allowed on one side only")}: ${i.vlans || ""}` })[i.code] || i.code;

/* ---- a cable: both ports next to each other ---- */
NODE.linkPanel = (l, A, B, { canEdit, edit, done } = {}) => {
  const top = topoLayer(B) < topoLayer(A) ? ["b", "a"] : ["a", "b"], D = { a: A, b: B }, guessed = ["a", "b"].some(k => /^(mac|address|description)$/.test(l[k + "_src"]));
  const rows = [
    [t("Port"), k => l[k + "_port"] ? html`<b class="mono">${l[k + "_port"]}</b>` : html`<span class="mute">${t("Not known")}</span>`],
    [t("Found by"), k => l[k + "_src"] ? t(PORT_SRC[l[k + "_src"]] || l[k + "_src"]) : ""],
    [t("Status"), k => { const p = l[k + "_if"]; return p ? chip(!p.admin_up ? "down" : p.oper_up ? "up" : "unknown", !p.admin_up ? t("Shut down") : p.oper_up ? t("Up") : t("No link")) : "" }],
    [t("Speed"), k => l[k + "_if"]?.speed_bps ? bps(l[k + "_if"].speed_bps) : ""],
    [t("IP address"), k => (l[k + "_if"]?.addrs || []).length ? html`<span class="mono">${l[k + "_if"].addrs.join(", ")}</span>` : ""],
    [t("Port type"), k => portMode(l[k + "_if"] || {}).type], [t("VLAN"), k => portMode(l[k + "_if"] || {}).vlan], [t("Link aggregation"), k => l[k + "_if"]?.lag || ""],
    [t("Description"), k => l[k + "_if"]?.purpose || l[k + "_if"]?.alias || ""],
  ].map(([h, fn]) => [h, ...top.map(fn)]).filter(r => val(r[1]) || val(r[2]));
  const m = NODE.drawer(html`<div class="dp"><div class="row"><h2>${t("Connection")}</h2><button class="btn sm" data-act="closeModal">${t("Close")}</button></div>
    <div class="row sm">${chip(l.up ? "up" : "down")}<span class="chip c-unknown">${linkBadgeText(l) || t(LINK_TYPE_META[linkType(l)].name)}</span>${l.util ? html`<span class="mute">${Math.round(l.util)}% ${t("used")}</span>` : ""}</div>
    ${l.issues?.length ? html`<div class="tm-note"><b>${t("The two ends do not match")}</b><ul>${l.issues.map(i => html`<li>${linkIssue(i)}</li>`)}</ul></div>` : ""}
    <div class="tw"><table class="cmp"><thead><tr><th></th>${top.map(k => html`<th><a href="#/device/${D[k].id}" data-go>${D[k].name}</a><div class="mute sm mono">${D[k].ip}</div></th>`)}</tr></thead><tbody>${rows.map(r => html`<tr><td class="mute">${r[0]}</td><td>${r[1] || "–"}</td><td>${r[2] || "–"}</td></tr>`)}</tbody></table></div>
    ${top.some(k => l[k + "_port"] && !l[k + "_if"]?.vlan_mode && !l[k + "_if"]?.addrs?.length) ? html`<p class="mute sm">${t("IP and VLAN appear after NODE has read the ports of the device by SNMP or from its configuration backup.")}</p>` : ""}
    ${canEdit ? html`<div class="row">${guessed ? html`<button class="btn sm pri" id="lpOk">${t("Confirm these ports")}</button>` : ""}<button class="btn sm" id="lpEd">${ic("edit")}${t("Edit connection")}</button></div>` : ""}</div>`);
  $$("[data-go]", m).forEach(a => a.addEventListener("click", () => m.remove()));
  $("#lpEd", m)?.addEventListener("click", () => { m.remove(); edit?.(l) });
  $("#lpOk", m)?.addEventListener("click", async () => { try { await api("/topology/links/" + l.id, { method: "PATCH", body: { a_dev: l.a, b_dev: l.b, a_port: l.a_port, b_port: l.b_port } }); m.remove(); toast(t("Saved")); done?.() } catch (e) { fail(e) } });
};

Object.assign(NODE.ID, {
  "Internet & WAN": "Internet & WAN", "Firewall & edge": "Firewall & edge", "Bandwidth & management": "Bandwidth & manajemen", "Core": "Core", "Distribution": "Distribusi", "Access": "Akses", "Endpoints": "Perangkat akhir", "ports up": "port aktif",
  "Reported by the device (LLDP / CDP)": "Dilaporkan perangkat (LLDP / CDP)", "Entered by hand": "Diisi manual", "Found by MAC address": "Ditemukan dari alamat MAC", "Found by IP address": "Ditemukan dari alamat IP", "Found by the port description": "Ditemukan dari deskripsi port",
  "The two ports run at a different speed": "Kecepatan kedua port berbeda", "One side is a trunk, the other an access port": "Satu sisi trunk, sisi lain access", "The native VLAN differs": "Native VLAN berbeda", "The access VLAN differs": "Access VLAN berbeda", "VLANs allowed on one side only": "VLAN yang hanya diizinkan di satu sisi",
  "Not known": "Belum diketahui", "Found by": "Sumber", "Shut down": "Dimatikan", "No link": "Tidak tersambung", "IP address": "Alamat IP", "Port type": "Jenis port", "Link aggregation": "Link aggregation", "Connection": "Koneksi", "used": "terpakai", "The two ends do not match": "Kedua ujung tidak cocok",
  "IP and VLAN appear after NODE has read the ports of the device by SNMP or from its configuration backup.": "IP dan VLAN muncul setelah NODE membaca port perangkat lewat SNMP atau dari backup konfigurasinya.", "Confirm these ports": "Pastikan port ini", "Edit connection": "Ubah koneksi",
});
