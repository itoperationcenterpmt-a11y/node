/* Topology drawing: one site as layers in the order traffic passes them, one card per device, one curve per cable, the port at both ends */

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

/* ---- layout: rows, order inside a row, x positions, height of the gaps ---- */
const TM = { cardW: 252, cardH: 74, gapX: 40, perRow: 7, pad: 24, head: 26 };
/* The text at the end of a cable: the port, and what it carries once that is known */
const pinText = p => p.port ? shortPort(p.port) + (p.mode ? " · " + p.mode : "") : "";
const topoText = (() => { const c = document.createElement("canvas").getContext("2d"); return (s, f) => { c.font = f + " " + getComputedStyle(document.body).fontFamily; return c.measureText(s).width } })();
const topoCut = (s, w, f) => { if (topoText(s, f) <= w) return s; while (s && topoText(s + "…", f) > w) s = s.slice(0, -1); return s.trimEnd() + "…" };
const topoMore = d => d.status === "down" ? t("Down") : d.ports_total ? `${d.ports_up}/${d.ports_total} ${t("ports up")}` : "";
function topoPlan(devs, links, tight) {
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
  const end = (l, k) => { const b = portMode(l[k + "_if"] || {}).badge; return { port: l[k + "_port"], src: l[k + "_src"], mode: b === "TRUNK" ? "trunk" : b === "HYB" ? "hybrid" : b } };
  const ports = c => { const { l, flip } = c; return { up: end(l, flip ? "b" : "a"), down: end(l, flip ? "a" : "b") } };
  chains.forEach(c => c.p = ports(c));
  // the pins on the lower and upper edge of each card; a card grows with its number of cables
  const pinW = p => Math.max(30, pinText(p).length * 6.1 + 14);
  nodes.forEach(n => {
    n.bot = []; n.top = [];
    chains.forEach(c => { if (c.a === n) n.bot.push({ c, w: pinW(c.p.up), end: "u" }); if (c.b === n) (c.a.row === c.b.row ? n.bot : n.top).push({ c, w: pinW(c.p.down), end: "v" }) });
    n.w = Math.max(TM.cardW, topoText(n.d.name.slice(0, 30), "650 12px") + 92, (n.d.ip + topoMore(n.d)).length * 6.4 + 94, ...[n.bot, n.top].map(s => s.reduce((a, p) => a + p.w, 0) + 20));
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
  const all = rows.flat(), x0 = Math.min(...all.map(n => n.x - n.w / 2)), x1 = Math.max(...all.map(n => n.x + n.w / 2)), shift = TM.pad - x0;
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
  // the space under a row grows with how far its cables travel sideways, so the curves stay gentle
  const gaps = rows.map((_, i) => {
    const g = segs.filter(s => s.gap === i), far = Math.max(0, ...g.map(s => Math.abs(s.x1 - s.x2)));
    return { any: g.length > 0, tag: g.some(s => s.last && !s.flat && linkBadgeText(s.c.l)), h: tight ? 42 + Math.min(30, far * .05) : 58 + Math.min(54, far * .09) };
  });
  const heads = new Set(bands.map(b => b.from));
  let y = 10; const ys = rows.map((_, i) => { if (heads.has(i)) y += TM.head - (i ? 12 : 0); const top = y; y += TM.cardH + (gaps[i].any ? gaps[i].h + (gaps[i].tag ? 20 : 0) : i === rows.length - 1 ? 18 : 24); return top });
  segs.forEach(s => {
    const yA = ys[s.gap] + TM.cardH, yB = s.flat ? yA : ys[s.gap + 1], from = s.first ? yA : yA - TM.cardH; s.yA = yA; s.yB = yB;
    if (s.flat) { const d = 34 + Math.min(34, Math.abs(s.x1 - s.x2) * .08); s.mid = yA + 14 + d * .75; s.path = `M${s.x1} ${yA}v14C${s.x1} ${yA + 14 + d} ${s.x2} ${yA + 14 + d} ${s.x2} ${yA + 14}V${yA}`; return }
    const p = yA + (s.first ? 16 : 0), q = yB - (s.last ? linkBadgeText(s.c.l) ? 38 : 18 : 0), k = (q - p) * .62; // straight past the port text, a curve in between
    s.path = Math.abs(s.x1 - s.x2) <= 1 ? `M${s.x1} ${from}V${yB}` : `M${s.x1} ${from}V${p}C${s.x1} ${p + k} ${s.x2} ${q - k} ${s.x2} ${q}V${yB}`;
  });
  return { W: Math.max(2 * TM.pad + (x1 - x0), 300), H: y, rows, ys, bands, chains, nodes: [...nodes.values()] };
}

/* ---- one site as SVG ---- */
function topoSvg(devs, links, { sel, spof, paper }) {
  const P = topoPlan(devs, links, paper), f = v => (+v).toFixed(1), H = TM.cardH;
  const heads = P.bands.map(b => `<text class="tm-lay" x="${TM.pad}" y="${P.ys[b.from] - 11}">${esc(t(TOPO_LAYERS[b.L]))}</text>`).join("");
  const pin = (x, y, p, down) => p.port ? `<text class="tm-port ${/^(mac|address|description)$/.test(p.src) ? "guess" : ""}" x="${f(x + 6)}" y="${f(y + (down ? 13 : -6))}">${esc(pinText(p))}</text>` : "";
  let lines = "", texts = "";
  for (const c of P.chains) {
    const l = c.l, last = c.segs.at(-1), d = c.segs.map(s => s.path).join(""), lit = sel != null && (l.a === sel || l.b === sel), tag = linkBadgeText(l), flat = last.flat;
    const cls = `tm-lk ${l.up ? "" : "dn"} ${linkType(l) === "backup" ? "bk" : ""} ${lit ? "lit" : ""} ${sel != null && !lit ? "dim" : ""}`, col = linkColor(l);
    const tx = flat ? (last.x1 + last.x2) / 2 : last.x2, ty = flat ? last.mid : last.yB - 28, s = tag.length > 16 ? tag.slice(0, 15) + "…" : tag, w = s.length * 6.4 + 16;
    lines += `<g class="${cls}" data-lk="${l.id}" style="color:${col}" tabindex="0" role="button" aria-label="${esc(`${t("Connection")} ${c.a.d.name}, ${c.b.d.name}`)}"><path class="tm-ln" d="${d}" stroke-width="${linkSpeed(l) >= 1e10 && linkSpeed(l) < Infinity ? 3.4 : 2}"/><path class="tm-fl" d="${d}"/><path class="tm-hit" d="${d}"/></g>`;
    texts += `<g class="${cls}" data-lk="${l.id}" style="color:${col}">${pin(c.ux, c.segs[0].yA, c.p.up, true)}${flat ? pin(c.vx, last.yA, c.p.down, true) : pin(c.vx, last.yB, c.p.down, false)}
      ${tag ? `<g transform="translate(${f(tx)} ${f(ty)})"><rect class="tm-tag" x="${f(-w / 2)}" y="-9" width="${f(w)}" height="18" rx="9"/><text class="tm-tagt" y="3.5" text-anchor="middle">${esc(s)}</text></g>` : ""}
      ${l.issues?.length ? `<g transform="translate(${f(c.ux)} ${f(c.segs[0].yA + 24)})"><circle r="7" class="tm-warn"/><text y="3.8" text-anchor="middle" class="tm-warnt">!</text></g>` : ""}</g>`;
  }
  const cards = P.nodes.map(n => {
    const d = n.d, x = n.x - n.w / 2, y = P.ys[n.row], linked = n.bot.length + n.top.length, cut = (s, k) => s.length > k ? s.slice(0, k - 1) + "…" : s, down = d.status === "down";
    const model = modelName(d, false) || (brandOf(d) ? "" : d.vendor) || (d.role === "interchange" ? t("Internet link") : ROLE_LAYER[d.role] === n.layer ? t("role_" + d.role) : ""), more = topoMore(d), b = brandOf(d), bw = b ? topoText(b.label, "700 9px") + 12 : 0, tx = 66 + (b ? bw + 6 : 0);
    return `<g class="tm-nd ${down ? "down" : ""} ${sel === d.id ? "sel" : ""} ${linked ? "" : "alone"}" data-n="${d.id}" transform="translate(${f(x)} ${y})" style="color:${stCol(d.status)}" tabindex="0" role="button" aria-label="${esc(d.name)}">
      <rect class="tm-sh" y="3" width="${f(n.w)}" height="${H}" rx="14"/><rect class="tm-card" width="${f(n.w)}" height="${H}" rx="14"/>
      <rect class="tm-tile" x="12" y="${H / 2 - 21}" width="42" height="42" rx="11"${b ? ` style="--b:${b.bg}"` : ""}/><g transform="translate(22 ${H / 2 - 11}) scale(.917)"><path class="tm-ic" d="${topoDeviceIcon(d)}"/></g><circle class="tm-dot" cx="51" cy="${H / 2 + 18}" r="5.5"/>
      <text class="tm-nm" x="66" y="23">${esc(cut(d.name, 30))}</text>
      <text class="tm-ip" x="66" y="40">${esc(d.ip)}${more ? `<tspan class="${down ? "tm-dn" : "tm-md"}"> · ${esc(more)}</tspan>` : ""}</text>
      ${b ? `<rect x="66" y="48" width="${f(bw)}" height="15" rx="4" fill="${b.bg}"/><text class="tm-bt" x="${f(66 + bw / 2)}" y="58.8" text-anchor="middle" fill="${b.fg}">${esc(b.label)}</text>` : ""}<text class="tm-md" x="${f(tx)}" y="59">${esc(topoCut(model, n.w - tx - (spof.has(d.id) ? 30 : 14), "10.5px"))}</text>
      ${spof.has(d.id) ? `<circle class="tm-spof" cx="${f(n.w - 14)}" cy="${H - 14}" r="4"><title>${esc(t("Single point of failure"))}</title></circle>` : ""}
      ${d.alerts ? `<g transform="translate(${f(n.w - 9)} 5)"><circle class="tm-al" r="9.5"/><text class="tm-alt" y="3.6" text-anchor="middle">${d.alerts > 99 ? "99" : d.alerts}</text></g>` : ""}</g>`;
  }).join("");
  return `<svg class="tm" viewBox="0 0 ${f(P.W)} ${f(P.H)}" ${paper ? "" : `style="max-width:${Math.round(P.W * 1.12)}px;min-width:${Math.round(P.W * .82)}px"`}><g>${lines}</g>${heads}<g>${texts}</g><g>${cards}</g></svg>`;
}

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
    <div class="tw"><table class="cmp"><thead><tr><th></th>${top.map(k => html`<th><a href="#/device/${D[k].id}" data-go>${D[k].name}</a><div class="mute sm mono">${D[k].ip}</div>${brandChip(D[k])}</th>`)}</tr></thead><tbody>${rows.map(r => html`<tr><td class="mute">${r[0]}</td><td>${r[1] || "–"}</td><td>${r[2] || "–"}</td></tr>`)}</tbody></table></div>
    ${top.some(k => l[k + "_port"] && !l[k + "_if"]?.vlan_mode && !l[k + "_if"]?.addrs?.length) ? html`<div id="lpn"></div>` : ""}
    ${canEdit ? html`<div class="row">${guessed ? html`<button class="btn sm pri" id="lpOk">${t("Confirm these ports")}</button>` : ""}<button class="btn sm" id="lpEd">${ic("edit")}${t("Edit connection")}</button></div>` : ""}</div>`);
  $$("[data-go]", m).forEach(a => a.addEventListener("click", () => m.remove()));
  const blank = top.find(k => l[k + "_port"] && !l[k + "_if"]?.vlan_mode && !l[k + "_if"]?.addrs?.length); if (blank) NODE.portNote($("#lpn", m), { device: D[blank].id, done });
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
