/* Bandwidth chart (inbound and outbound together, axis in real units, the line you pay for) and the dashboards whose widgets you can add, move, resize and configure */

/* ---- charts: drawn at the real width of their box, so text is never stretched; one chart can carry both directions ---- */
const niceMax = v => { const p = 10 ** Math.floor(Math.log10(v)), m = v / p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p };
const bwFmt = new Map(); let bwId = 0;
function bwChart(a, b, o = {}) {
  const single = !b, all = [...a, ...(b || [])]; if (!all.length) return html`<div class="empty">${t("No data yet")}</div>`;
  const id = ++bwId; if (o.fmt) { bwFmt.set(id, o.fmt); if (bwFmt.size > 400) bwFmt.delete(bwFmt.keys().next().value) }
  const d = { a: a.map(p => [+new Date(p.t), p.v]), b: single ? [] : b.map(p => [+new Date(p.t), p.v]), limit: o.limit || 0, h: o.h || 170, single, bps: !!o.bps || !single && !o.fmt && !o.unit, unit: o.unit || "", max: o.max ?? null, min: o.min ?? 0, c: o.c || "", fmt: o.fmt ? id : 0, mrtg: !!o.mrtg, step: o.step || 0 };
  return raw(`<div class="bwc${o.mrtg ? " mrtg" : ""}" style="height:${d.h}px" data-bw="${esc(JSON.stringify(d))}"></div>`);
}
function chartSvg(pts, o = {}) { return bwChart(pts, null, { ...o, bps: !!o.bps }) }
function bwDraw(el) {
  if (!el.clientWidth) return; const d = el._d ||= JSON.parse(el.dataset.bw), W = Math.floor(el.clientWidth), H = d.h, pl = 60, pr = 8, pt = 8, pb = 22, all = [...d.a, ...d.b], ts = all.map(p => p[0]), x0 = Math.min(...ts), x1 = Math.max(...ts), vmax = Math.max(...all.map(p => p[1]), 1e-9);
  const fmt = d.fmt ? bwFmt.get(d.fmt) : d.bps ? bps : v => num(v, v < 10 ? 1 : 0) + d.unit, bot = d.min, top = d.limit ? Math.max(d.limit, vmax * 1.02) : d.max != null ? Math.max(d.max, bot + 1e-9) : niceMax(vmax * 1.1);
  const X = ms => pl + (ms - x0) / ((x1 - x0) || 1) * (W - pl - pr), Y = v => pt + (1 - (v - bot) / (top - bot)) * (H - pt - pb), col = d.c || (d.mrtg ? "" : "var(--cyan)");
  const line = arr => arr.map((p, i) => (i ? "L" : "M") + X(p[0]).toFixed(1) + " " + Y(p[1]).toFixed(1)).join(""), area = arr => arr.length ? line(arr) + `L${X(arr.at(-1)[0]).toFixed(1)} ${H - pb}L${X(arr[0][0]).toFixed(1)} ${H - pb}Z` : "";
  const grid = [0, .25, .5, .75, 1].map(f => { const v = bot + (top - bot) * f; return `<line x1="${pl}" x2="${W - pr}" y1="${Y(v).toFixed(1)}" y2="${Y(v).toFixed(1)}"/><text x="${pl - 6}" y="${(Y(v) + 4).toFixed(1)}" text-anchor="end">${esc(f ? fmt(v) : "0")}</text>` }).join("");
  const long = x1 - x0 > 36 * 3600e3, tk = [0, 1 / 3, 2 / 3, 1].map(f => { const ms = x0 + (x1 - x0) * f; return `<text x="${X(ms).toFixed(1)}" y="${H - 6}" text-anchor="${f == 0 ? "start" : f == 1 ? "end" : "middle"}">${esc(new Date(ms).toLocaleString([], long ? { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit" }))}</text>` }).join("");
  let gaps = "";
  if (d.step && d.a.length > 2) {
    const thr = d.step * 3500;
    for (let i = 1; i < d.a.length; i++) {
      if (d.a[i][0] - d.a[i - 1][0] > thr) {
        const gx = X(d.a[i - 1][0]), gw = Math.max(2, X(d.a[i][0]) - gx);
        gaps += `<rect class="gap" x="${gx.toFixed(1)}" y="${pt}" width="${gw.toFixed(1)}" height="${H - pt - pb}"/>`;
      }
    }
  }
  const second = d.single ? "" : `<path class="ar-out" d="${area(d.b)}"/><path class="ln-out" d="${line(d.b)}"/>`;
  el.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><g class="gr">${grid}</g>${gaps}${d.limit ? `<line class="cm" x1="${pl}" x2="${W - pr}" y1="${Y(d.limit).toFixed(1)}" y2="${Y(d.limit).toFixed(1)}"/>` : ""}<path class="ar-in" ${col ? `style="fill:${col}"` : ""} d="${area(d.a)}"/><path class="ln-in" ${col ? `style="stroke:${col}"` : ""} d="${line(d.a)}"/>${second}${tk}</svg>`;
  el._m = { W, pl, pr, x0, x1, fmt };
}
const bwRO = new ResizeObserver(es => es.forEach(e => bwDraw(e.target)));
new MutationObserver(() => $$(".bwc").forEach(el => { if (!el._ro) { el._ro = 1; bwRO.observe(el); bwDraw(el) } })).observe(document.body, { childList: true, subtree: true });
const _bwTip = e => {
  const c = e.target.closest?.(".bwc"); $$(".bwc .tip").forEach(n => { if (!c || n.parentNode !== c) n.remove() }); if (!c || !c._m) return;
  const d = c._d, m = c._m, r = c.getBoundingClientRect(), ms = m.x0 + ((e.clientX - r.left) - m.pl) / (m.W - m.pl - m.pr) * (m.x1 - m.x0);
  const near = arr => arr.reduce((q, p) => !q || Math.abs(p[0] - ms) < Math.abs(q[0] - ms) ? p : q, null), pa = near(d.a), pb = d.single ? null : near(d.b);
  if (!pa) return;
  let tip = $(".tip", c); if (!tip) { tip = document.createElement("div"); tip.className = "tip"; c.append(tip) }
  tip.textContent = new Date(pa[0]).toLocaleString([], { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false }) + "  ·  " + (d.single ? m.fmt(pa[1]) : t("In") + " " + bps(pa[1]) + "   " + t("Out") + " " + bps(pb?.[1]));
  tip.style.left = (e.clientX - r.left) + "px"; tip.style.top = (e.clientY - r.top) + "px";
};
document.addEventListener("pointermove", _bwTip);
const bwLegend = lim => html`<div class="bwl"><span><i class="k-in"></i>${t("In")}</span><span><i class="k-out"></i>${t("Out")}</span>${lim ? html`<span><i class="k-cm"></i>${t("Committed")} ${bps(lim)}</span>` : ""}</div>`;

/* ---- widgets: each one draws itself into its box ---- */
const SEVC = { critical: "var(--red)", warning: "var(--amber)", info: "var(--cyan)" };
const SEV_SYM = { critical: "▲", warning: "△", info: "●" };
const tilesRow = items => html`<div class="tiles">${items.map(([n, l, c, go, f, sym]) => html`<div class="tl ${go ? "lnk" : ""}" data-tone="${c}" ${go ? raw(`data-go="${go}" data-f="${esc(JSON.stringify(f || {}))}" tabindex="0" role="link" title="${esc(l)}"`) : ""}><b>${sym ? html`<i class="tl-sym" aria-hidden="true">${sym}</i>` : ""}${n}</b><span>${l}</span></div>`)}</div>`;
const pplRow = p => html`<li class="pr"><a class="pn" href="#/people">${p.name}</a><span class="pj">${(p.job || "").replace(/^ITOC\s+/i, "")}${p.phone ? html` · <a href="tel:${p.phone}">${p.phone}</a> <button type="button" class="ov-cp" data-cp="${p.phone}" title="${t("Copy phone")}">${ic("copy")}</button>` : ""}</span></li>`;
const mapIdRings = () => mapIdRings.p ||= fetch("/static/id-map.json").then(r => r.ok ? r.json() : null).then(j => j && Array.isArray(j.rings) ? j.rings.slice(38, 171) : []).catch(() => []);
const WID_PAGE = { problems: "alerts", host_avail: "devices", problems_sev: "alerts", devices_online: "devices", clients_online: "clients", site_map: "geomap", clients_sites: "clients", iface_graph: "ifaces", site_bandwidth: "ifaces", total_bw: "ifaces", sites_table: "sites",
  escalation: "people", insights: "insights", events: "devices", by_type: "devices", top_cpu: "devices", top_if: "ifaces", top_err: "ifaces",
  ops_kpi: "devices", security_pulse: "siem", apps_servers: "apps", config_backup: "configure", traffic_24h: "ifaces", port_faceplate: "devices" };
const WID_CATS = [
  { id: "status", name: "Status & Gangguan", keys: ["ops_kpi", "host_avail", "devices_online", "by_type", "problems", "problems_sev", "insights", "events"] },
  { id: "map", name: "Peta & Site", keys: ["site_map", "sites_table"] },
  { id: "traffic", name: "Trafik & Interface", keys: ["traffic_24h", "total_bw", "site_bandwidth", "iface_graph", "top_if", "top_err", "port_faceplate"] },
  { id: "perf", name: "Performa & Klien", keys: ["top_cpu", "clients_online", "clients_sites"] },
  { id: "cross", name: "Lintas Modul & Eskalasi", keys: ["security_pulse", "apps_servers", "config_backup", "escalation", "clock"] },
];
const WID_SKEL = type => {
  if (type === "ops_kpi") return `<div class="ov-skel-kpi">${"<i class='sk'></i>".repeat(6)}</div>`;
  if (type === "site_map" || type === "port_faceplate") return `<div class="sk ov-skel-box" style="height:220px"></div>`;
  if (["traffic_24h", "total_bw", "site_bandwidth", "iface_graph"].includes(type)) return `<div class="sk ov-skel-box" style="height:150px"></div>`;
  if (["host_avail", "problems_sev", "security_pulse", "apps_servers", "config_backup"].includes(type)) return `<div class="ov-skel-row">${"<i class='sk'></i>".repeat(4)}</div>`;
  return `<div class="ov-skel-list">${"<i class='sk'></i>".repeat(4)}</div>`;
};
const WID = {
  problems: { name: "Problems", desc: "Open alerts with their error code", w: 6, h: 4, site: 1, async draw(b, c) {
    const all = (await api("/alerts?state=active")).filter(a => !c.site || a.site === c.site);
    const rows = all.slice(0, 60), extra = all.length - rows.length;
    b.innerHTML = rows.length ? html`<div class="pl">${rows.map(a => html`<div class="pr"><span class="ov-sev is-${a.severity}" title="${a.severity}" aria-label="${a.severity}">${SEV_SYM[a.severity] || "●"}</span><div><a href="#/alerts" data-go="alerts" data-f="${JSON.stringify({ q: a.code || a.title })}">${a.title}</a><div class="sm mute">${a.device_id ? html`<a href="#/device/${a.device_id}">${a.device}</a> · ` : ""}${ago(a.opened_at)}${a.code ? html` · <span class="mono">${a.code}</span>` : ""}</div></div></div>`)}</div>${extra > 0 ? html`<div class="ov-foot"><a href="#/alerts" data-go="alerts" data-f="{}">+${extra} ${t("more active alerts")} → ${t("View all in Alerts")}</a></div>` : ""}`.s
      : html`<div class="ov-allclear"><i aria-hidden="true">✓</i><span>${t("All clear")} — 0 ${t("active incidents")}</span></div>`.s;
  } },
  host_avail: { name: "Host availability", desc: "Devices by state", w: 6, h: 2, site: 1, async draw(b, c) { const o = await c.ov(), s = o.status; b.innerHTML = tilesRow([[s.up, t("Available"), "ok", "devices", { status: "up" }, "✓"], [s.down, t("Not available"), "bad", "devices", { status: "down" }, "▲"], [s.degraded, t("Degraded"), "warn", "devices", { status: "warn" }, "△"], [s.unknown, t("Unknown"), "unk", "devices", { status: "unknown" }, "?"], [o.devices, t("Total"), "neu", "devices", {}, ""]]).s } },
  problems_sev: { name: "Problems by severity", desc: "Open alerts by severity", w: 6, h: 2, site: 1, async draw(b, c) {
    const rows = (await api("/alerts?state=active")).filter(a => !c.site || a.site === c.site), n = k => rows.filter(a => a.severity === k).length;
    b.innerHTML = tilesRow([[n("critical"), t("Critical"), "bad", "alerts", { sev: "critical" }, "▲"], [n("warning"), t("Warning"), "warn", "alerts", { sev: "warning" }, "△"], [n("info"), t("Information"), "info", "alerts", { sev: "info" }, "●"], [rows.length, t("Total"), "neu", "alerts", {}, ""]]).s } },
  devices_online: { name: "Monitored devices up", desc: "Registered devices that answer now (not the people's PCs: see Clients online)", w: 3, h: 4, site: 1, async draw(b, c) { const o = await c.ov(); b.innerHTML = html`<div class="big1" data-go="devices" data-f="${JSON.stringify({ status: "up" })}"><b>${o.status.up}</b><span>${t("of")} ${o.devices} ${t("devices")}</span></div>`.s } },
  clock: { name: "Local time", desc: "Date, time and zone", w: 3, h: 4, async draw(b) {
    const f = () => { const d = new Date(); b.innerHTML = html`<div class="big1"><span>${d.toLocaleDateString([], { year: "numeric", month: "2-digit", day: "2-digit" })}</span><b style="font-size:34px">${d.toLocaleTimeString([], { hour12: false })}</b><span>${Intl.DateTimeFormat().resolvedOptions().timeZone}</span></div>`.s };
    f(); const id = setInterval(() => b.isConnected ? f() : clearInterval(id), 1000) } },
  clients_online: { name: "Clients online", desc: "PCs, phones and cameras connected to the site network, counted from the core switch ARP table", w: 3, h: 4, site: 1, async draw(b, c) {
    const s = await api("/clients/summary");
    const row = c.site ? s.sites.find(x => x.site === c.site) : null, n = c.site ? (row ? row.clients : null) : s.total;
    b.innerHTML = html`<div class="big1" data-go="clients" data-f="${JSON.stringify(c.site ? { site: c.site } : {})}"><b>${n == null ? "-" : num(n)}</b><span>${n == null ? t("No core switch or router with SNMP at this site answers yet") : t("clients online")}</span></div>`.s } },
  site_map: { name: "Site map", desc: "Pelindo Multi Terminal Indonesia network map with live status & inter-site links", w: 12, h: 6, site: 1, async draw(b, c) {
    if (NODE.renderSiteMapWidget) await NODE.renderSiteMapWidget(b, c);
  } },
  clients_sites: { name: "Clients per site", desc: "Clients online, site by site", w: 6, h: 0, async draw(b) {
    const s = await api("/clients/summary"), mx = Math.max(1, ...s.sites.map(r => r.clients));
    b.innerHTML = s.sites.length ? s.sites.slice(0, 15).map(r => html`<div class="row sm lnk" data-go="clients" data-f="${JSON.stringify({ site: r.site })}" style="margin:6px 0;flex-wrap:nowrap"><span style="min-width:130px">${r.site}</span><div class="meter" style="flex:1"><i style="width:${r.clients / mx * 100}%"></i></div><b class="mono" style="min-width:42px;text-align:right">${r.clients}</b></div>`).join("") + (s.no_source.length ? `<p class="mute sm">${esc(t("No source yet"))}: ${esc(s.no_source.join(", "))}</p>` : "") : `<div class="empty">${esc(t("No client data yet. Give the core switches an SNMP credential."))}</div>` } },
  iface_graph: { name: "Interface graph", desc: "One flagged port, inbound and outbound", w: 6, h: 4, cfg: ["iface"], async draw(b, c) {
    if (!c.cfg.iface) { b.innerHTML = `<div class="empty">${esc(t("Choose the interface in the widget settings"))}</div>`; return }
    const g = await api(`/interfaces/${c.cfg.iface}/traffic?hours=${c.hours}`), i = g.iface, s = g.stats;
    b.innerHTML = html`<div class="bwh"><b>${i.purpose || i.alias || i.name}</b><span class="mute sm">${i.device} · ${i.name}</span></div>
      <div class="bws"><span>${t("In")} <b>${bps(s.in.avg)}</b></span><span>${t("Out")} <b>${bps(s.out.avg)}</b></span><span>${t("Peak")} <b>${bps(Math.max(s.in.max || 0, s.out.max || 0))}</b></span>${g.limit_bps ? html`<span>${t("Used at peak")} <b>${num(s.util.max, 0)}%</b></span>` : ""}</div>${bwLegend(g.limit_bps)}${bwChart(g.in, g.out, { limit: g.limit_bps, h: Math.max(110, c.px - 110) })}`.s; b.onclick = () => NODE.ifGraph(+c.cfg.iface, c.hours) } },
  site_bandwidth: { name: "Bandwidth of the site", desc: "Every flagged port of the chosen site", w: 12, h: 0, site: 1, async draw(b, c) {
    if (!c.site) { b.innerHTML = `<div class="empty">${esc(t("Choose a site in the header to see its ports"))}</div>`; return }
    const rows = (await api("/interfaces?hours=" + c.hours)).filter(r => r.site === c.site), shown = rows.slice(0, 8), gs = await Promise.all(shown.map(r => api(`/interfaces/${r.id}/traffic?hours=${c.hours}`).catch(() => null)));
    b.innerHTML = shown.length ? html`<div class="grid g2">${shown.map((r, i) => { const g = gs[i], s = g?.stats; return html`<div class="bwcard" data-i="${r.id}"><div class="bwh"><b>${r.purpose || r.alias || r.name}</b><span class="mute sm">${r.device} · ${r.name}</span></div>
        <div class="bws"><span>${t("In")} <b>${bps(r.in_now)}</b></span><span>${t("Out")} <b>${bps(r.out_now)}</b></span><span>${t("Peak")} <b>${s ? bps(Math.max(s.in.max || 0, s.out.max || 0)) : "-"}</b></span><span>${t("Committed")} <b>${bps(r.limit_bps)}</b></span>${r.util_now != null ? html`<span>${t("Used now")} <b>${num(r.util_now, 0)}%</b></span>` : ""}</div>
        ${bwLegend(0)}${g ? bwChart(g.in, g.out, { limit: g.limit_bps, h: 150 }) : ""}</div>` })}</div>${rows.length > 8 ? html`<p class="sm"><a href="#/ifaces">+${rows.length - 8} ${t("more flagged ports")}</a></p>` : ""}`.s
      : `<div class="empty">${esc(t("No port is flagged for this site yet. Open its firewall, tick the ISP and other crucial ports, and press Flag for monitoring."))}</div>`;
    $$(".bwcard", b).forEach(x => x.onclick = () => NODE.ifGraph(+x.dataset.i, c.hours)) } },
  total_bw: { name: "Bandwidth of all flagged ports", desc: "Inbound and outbound added up over every site", w: 12, h: 5, async draw(b, c) { const s = await api("/interfaces/series?hours=" + c.hours); b.innerHTML = html`${bwLegend(0)}${bwChart(s.in, s.out, { h: Math.max(120, c.px - 70) })}`.s } },
  sites_table: { name: "Sites", desc: "One line per site", w: 12, h: 0, async draw(b) {
    const [rows0, cs] = await Promise.all([api("/overview/sites"), api("/clients/summary")]), cm = Object.fromEntries(cs.sites.map(r => [r.site, r.clients])), l = rows0.filter(r => r.devices).map(r => ({ ...r, clients: cm[r.name] })), bad = r => (r.down ? 2 : 0) + (r.alerts ? 1 : 0); l.sort((x, y) => bad(y) - bad(x) || (y.in_now + y.out_now) - (x.in_now + x.out_now));
    b.innerHTML = html`<div class="tw"><table class="dtab"><thead><tr><th>${t("Site")}</th><th class="c2">${t("Region")}</th><th>${t("Devices")}</th><th>${t("Down")}</th><th>${t("Alerts")}</th><th>${t("Clients")}</th><th class="c2">${t("Flagged ports")}</th><th>${t("In now")}</th><th>${t("Out now")}</th><th class="c3">${t("Used at peak")}</th></tr></thead><tbody>
      ${l.map(r => html`<tr class="click" data-s="${r.name}"><td><b>${r.name}</b></td><td class="c2">${r.region}</td><td>${r.devices}</td><td>${r.down ? chip("down", r.down) : html`<span class="mute">0</span>`}</td><td>${r.alerts ? chip("warning", r.alerts) : html`<span class="mute">0</span>`}</td><td>${r.clients ?? "-"}</td><td class="c2">${r.flagged}</td><td class="mono">${bps(r.in_now)}</td><td class="mono">${bps(r.out_now)}</td><td class="c3" style="min-width:110px">${meter(r.util_max, 70, 90)}</td></tr>`)}</tbody></table></div>`.s;
    $$("[data-s]", b).forEach(r => r.onclick = () => { S.site = r.dataset.s; try { localStorage.setItem("node.site", S.site) } catch { } route() }) } },
  escalation: { name: "Escalation", desc: "ITOC leads and IT Care", w: 6, h: 0, async draw(b) {
    const d = await api("/overview/duty");
    b.innerHTML = html`<div class="mute sm" style="margin-bottom:4px">ITOC</div><ul class="plist">${d.itoc.map(pplRow)}</ul><div class="mute sm" style="margin:10px 0 4px">IT Care</div><ul class="plist">${d.itcare.map(pplRow)}</ul>`.s } },
  insights: { name: "What needs attention", desc: "Findings of the analysis", w: 6, h: 0, site: 1, async draw(b, c) { const o = await c.ov(); b.innerHTML = o.insights.length ? o.insights.map(i => insightRow(i, true)).join("") : `<div class="empty">${esc(t("Nothing stands out"))}</div>` } },
  events: { name: "Latest events", desc: "Status changes", w: 6, h: 0, site: 1, async draw(b, c) { const o = await c.ov(); b.innerHTML = o.last_events.length ? o.last_events.map(e => html`<div class="row sm" style="margin:5px 0"><span class="mono mute" style="min-width:104px">${new Date(e.ts).toLocaleString([], { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false })}</span><a href="#/device/${e.device_id}">${e.device}</a><span>${e.detail}</span></div>`).join("") : `<div class="empty">${esc(t("No data yet"))}</div>` } },
  by_type: { name: "Devices by type", desc: "Up and down per type", w: 6, h: 0, site: 1, async draw(b, c) { const o = await c.ov(); b.innerHTML = html`<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(120px,1fr))">${Object.keys(NODE.CATS).filter(k => o.categories[k]).map(k => { const x = o.categories[k]; return html`<div class="tile lnk ${x.down ? "bad" : "ok"}" data-go="devices" data-f="${JSON.stringify({ cat: k })}"><span class="k">${t("cat_" + k)}</span><span class="v">${x.up}<small class="mute" style="font-size:14px"> / ${x.total}</small></span></div>` })}</div>`.s } },
  top_cpu: { name: "Highest CPU", desc: "Devices that answer SNMP, busiest first", w: 6, h: 0, site: 1, async draw(b, c) { const o = await c.ov(); b.innerHTML = o.top_cpu.length ? o.top_cpu.map(d => html`<div class="row sm" style="margin:6px 0;flex-wrap:nowrap"><a href="#/device/${d.id}" style="min-width:150px;max-width:230px;overflow:hidden;text-overflow:ellipsis">${d.name}</a><div style="flex:1">${meter(d.v, 80, 92)}</div></div>`).join("") : `<div class="empty">${esc(t("No data yet"))}</div>` } },
  top_if: { name: "Busiest interfaces", desc: "Highest use against the committed bandwidth", w: 6, h: 0, site: 1, async draw(b, c) { const o = await c.ov(); b.innerHTML = o.top_if.length ? o.top_if.map(x => html`<div class="row sm" style="margin:6px 0;flex-wrap:nowrap"><a href="#/device/${x.device_id}" style="min-width:170px;max-width:240px;overflow:hidden;text-overflow:ellipsis">${x.device} · ${x.iface}</a><div style="flex:1">${meter(x.v, 80, 95)}</div></div>`).join("") : `<div class="empty">${esc(t("No data yet"))}</div>` } },
  top_err: { name: "Interfaces with errors", desc: "Ports counting errors", w: 6, h: 0, site: 1, async draw(b, c) { const o = await c.ov(); b.innerHTML = o.top_err.length ? o.top_err.map(x => html`<div class="row sm" style="margin:6px 0"><a href="#/device/${x.device_id}">${x.device} · ${x.iface}</a><span class="mono right">${num(x.v, 1)} /s</span></div>`).join("") : `<div class="empty">${esc(t("Nothing stands out"))}</div>` } },
  ops_kpi: { name: "Operational KPIs", desc: "Health score, 24h availability, CPU, memory, interface status, and maintenance", w: 12, h: 0, site: 1, async draw(b, c) {
    const o = await c.ov(), ifs = o.interfaces || {};
    const kc = (lbl, v, sub, cls, go, f) => html`<div class="kcard ${go ? "lnk" : ""}" ${go ? raw(`data-go="${go}" data-f="${esc(JSON.stringify(f || {}))}"`) : ""}><span>${lbl}</span><b class="${cls || ""}">${v}</b>${sub ? html`<div class="mute sm">${sub}</div>` : ""}</div>`;
    b.innerHTML = html`<div class="kpi6" style="margin:0">
      ${kc(t("Health score"), o.health == null ? "-" : o.health + "/100", `${o.status.up}/${o.devices} ${t("up")}`, o.health >= 85 ? "" : o.health >= 60 ? "warn" : "bad", "devices", {})}
      ${kc(t("Availability (24h)"), o.avail_24h == null ? "-" : num(o.avail_24h, 2) + "%", `${o.status.down} ${t("down")}`, o.avail_24h >= 99 ? "" : "warn", "devices", { status: "down" })}
      ${kc(t("Avg CPU"), o.cpu_avg == null ? "-" : num(o.cpu_avg, 1) + "%", t("SNMP devices"), "", "devices", {})}
      ${kc(t("Avg Memory"), o.mem_avg == null ? "-" : num(o.mem_avg, 1) + "%", t("SNMP devices"), "", "devices", {})}
      ${kc(t("Interfaces"), `${ifs.up ?? 0} ${t("up")}`, `${ifs.down ?? 0} ${t("down")} · ${ifs.admin_down ?? 0} adm-dn`, ifs.down ? "warn" : "", "ifaces", {})}
      ${kc(t("In maintenance"), o.in_maintenance ?? 0, t("active windows"), "", "maintenance", {})}
    </div>`.s;
  } },
  security_pulse: { name: "Security & SIEM (24h)", desc: "Syslog/trap volume, serious events, and open SIEM alerts", w: 4, h: 0, site: 1, async draw(b, c) {
    const f = await c.feed(), s = f.security || {};
    b.innerHTML = html`<div class="grid g3" style="gap:8px">
      <div class="kcard lnk" data-go="siem" data-f="{}"><span>${t("Events 24h")}</span><b>${num(s.events_24h)}</b></div>
      <div class="kcard lnk" data-go="siem" data-f='{"sev":"3"}'><span>${t("Serious")}</span><b style="color:${s.serious_24h ? "var(--amber)" : "var(--green)"}">${num(s.serious_24h)}</b></div>
      <div class="kcard lnk" data-go="soc" data-f="{}"><span>${t("Open alerts")}</span><b style="color:${s.open_alerts ? "var(--red)" : "var(--green)"}">${num(s.open_alerts)}</b></div>
    </div>`.s;
  } },
  apps_servers: { name: "Apps & Servers", desc: "Synthetic app checks and server agent status", w: 4, h: 0, site: 1, async draw(b, c) {
    const f = await c.feed(), a = f.applications || {}, sv = f.servers || {};
    b.innerHTML = html`<div class="grid g2" style="gap:8px">
      <div class="kcard lnk" data-go="apps" data-f="{}"><span>${t("Applications")}</span><b>${num(a.total)}</b><div class="sm" style="color:${a.failing ? "var(--red)" : "var(--green)"}">${a.failing || 0} ${t("failing")}</div></div>
      <div class="kcard lnk" data-go="servers" data-f="{}"><span>${t("Servers")}</span><b>${num(sv.reporting)}</b><div class="sm" style="color:${sv.silent ? "var(--amber)" : "var(--green)"}">${sv.silent || 0} ${t("silent")}</div></div>
    </div>`.s;
  } },
  config_backup: { name: "Config & CMDB Hygiene", desc: "Devices missing recent backup, expired warranties, and services", w: 4, h: 0, site: 1, async draw(b, c) {
    const f = await c.feed(), cf = f.config || {}, cm = f.cmdb || {};
    b.innerHTML = html`<div class="grid g3" style="gap:8px">
      <div class="kcard lnk" data-go="configure" data-f="{}"><span>${t("Stale backup")}</span><b style="color:${cf.devices_without_recent_backup ? "var(--amber)" : "var(--green)"}">${num(cf.devices_without_recent_backup)}</b></div>
      <div class="kcard lnk" data-go="cmdb" data-f="{}"><span>${t("Warranty exp")}</span><b style="color:${cm.warranty_expired ? "var(--red)" : "var(--green)"}">${num(cm.warranty_expired)}</b></div>
      <div class="kcard lnk" data-go="services" data-f="{}"><span>${t("Services")}</span><b>${num(cm.services)}</b></div>
    </div>`.s;
  } },
  traffic_24h: { name: "Aggregate traffic (24h)", desc: "Combined device traffic over the last 24 hours", w: 6, h: 4, site: 1, async draw(b, c) {
    const o = await c.ov();
    b.innerHTML = (o.traffic || []).length ? chartSvg(o.traffic, { bps: true, h: Math.max(110, c.px - 44), c: "var(--teal)" }).s : `<div class="empty">${esc(t("No data yet"))}</div>`;
  } },
  port_faceplate: { name: "Switch / Router Faceplate", desc: "Interactive visual port panel for any switch, router, or firewall — click a port to view traffic or configure via SSH", w: 12, h: 0, site: 1, cfg: ["device"], async draw(b, c) {
    const allDevs = (await api("/devices")).filter(d => d.category === "network" && (!c.site || d.site === c.site));
    if (!allDevs.length) { b.innerHTML = `<div class="empty">${esc(t("No switches, routers, or firewalls found in this site"))}</div>`; return }
    let did = +(c.cfg.device || b._did || allDevs[0].id);
    if (!allDevs.some(d => d.id === did)) did = allDevs[0].id;
    b._did = did;
    b.innerHTML = html`${!c.cfg.device ? html`<div class="row sm" style="margin-bottom:8px"><span class="mute sm">${t("Device")}:</span>
      <select id="fpDev" style="max-width:340px">${allDevs.map(d => html`<option value="${d.id}" ${d.id === did ? "selected" : ""}>${d.name} · ${d.ip} (${t("role_" + d.role)})</option>`)}</select>
      <a class="btn sm right" href="#/device/${did}">${t("Open device")} →</a></div>` : ""}<div id="fpW"></div>`.s;
    $("#fpDev", b)?.addEventListener("change", e => { b._did = +e.target.value; WID.port_faceplate.draw(b, c) });
    await NODE.faceplate($("#fpW", b), did, { linkDevice: true });
  } },
};

/* ---- the dashboard page ---- */
NODE.pages.overview = async v => {
  let list = await api("/dashboards"), cur = null, edit = false, draft = null, failStreak = 0; const op = canOp(), ovc = {};
  const mode = () => S.site ? "site" : "all", ok = d => d.mode === "any" || d.mode === mode();
  const pick = () => { const want = +(NODE.F.dash || (() => { try { return localStorage.getItem("node.dash") } catch { } })() || 0); cur = list.find(d => d.id === want && ok(d)) || list.find(d => d.mode === mode()) || list.find(ok) || list[0] };
  pick();
  const widgets = () => (edit ? draft : cur.widgets).filter(w => w.type !== "on_duty"), cfgOf = w => w.cfg || {};
  const feedc = {};
  const ctxFor = (w, px) => { const site = cfgOf(w).site ?? S.site; return { site, cfg: cfgOf(w), hours: Math.max(1, Math.ceil(NODE.range / 60)), px, ov: () => ovc[site] ||= api("/overview" + (site ? "?site=" + encodeURIComponent(site) : "")), feed: () => feedc[site] ||= api("/dashboard/feed" + (site ? "?site=" + encodeURIComponent(site) : "")) } };
  const rngLabel = () => { const m = NODE.range || 1440; return m < 60 ? `${m}m` : m < 1440 ? `${Math.round(m / 60)}h` : `${Math.round(m / 1440)}d` };
  const fmtNow = () => new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const setLiveState = (okSync) => {
    const el = $("#ovLive", v), txt = $("#ovLiveTxt", v), upd = $("#ovUpd", v), ret = $("#ovRetry", v);
    if (!el) return;
    if (okSync) {
      failStreak = 0;
      el.classList.remove("stale");
      v.classList.remove("ov-stale");
      if (txt) txt.textContent = edit ? t("Paused (Editing)") : t("Live");
      if (upd) upd.textContent = fmtNow();
      if (ret) ret.hidden = true;
    } else {
      failStreak++;
      if (failStreak >= 2) {
        el.classList.add("stale");
        v.classList.add("ov-stale");
        if (txt) txt.textContent = t("Stale · Reconnecting");
        if (ret) ret.hidden = false;
      }
    }
  };
  /* The answer first: is anything wrong, what, where, and who is on duty. The widgets below give the detail. */
  const renderSummary = async () => {
    const box = $("#ovSum", v);
    if (!box || edit) return;
    const q = S.site ? "?site=" + encodeURIComponent(S.site) : "", no = () => null;
    const [ov, map, al, dy, ho] = await Promise.all([ovc[S.site] ||= api("/overview" + q), S.site ? null : api("/map/overview").catch(no), menuOk("alerts") ? api("/alerts?state=active").catch(no) : null, api("/overview/duty" + q).catch(no), menuOk("handover") ? api("/handovers" + (q ? q + "&" : "?") + "limit=1").catch(no) : null]);
    if (!box.isConnected) return;
    const total = ov.devices || 0, up = ov.status?.up || 0, down = ov.status?.down || 0, other = Math.max(0, total - up - down);
    const list = (al || []).filter(a => !a.suppressed_by && (!S.site || a.site === S.site)).sort((a, b) => (a.severity === "critical" ? 0 : 1) - (b.severity === "critical" ? 0 : 1) || new Date(b.opened_at) - new Date(a.opened_at));
    const crit = list.filter(a => a.severity === "critical").length;
    const br = (map?.sites || []).filter(s => s.devices > 0).sort((a, b) => b.down - a.down || b.degraded - a.degraded || a.name.localeCompare(b.name)), hit = br.filter(s => s.down || s.degraded);
    const kpi = (go, f, val, label, sub, cls = "") => html`<button ${raw(go ? `data-go="${go}" data-f='${esc(JSON.stringify(f || {}))}'` : "disabled")}><span class="mute sm">${label}</span><strong class="${cls}">${val}</strong><span class="mute sm">${sub}</span></button>`;
    const head = down ? `${down} ${t(down === 1 ? "device is down" : "devices are down")}` + (hit.length ? ` ${t("in")} ${hit.length} ${t(hit.length === 1 ? "branch" : "branches")}` : "") : crit ? `${crit} ${t(crit === 1 ? "critical alert is open" : "critical alerts are open")}` : other ? `${other} ${t(other === 1 ? "device needs a look" : "devices need a look")}` : t("Everything is running normally");
    const members = dy?.members || [], last = ho?.[0];
    const next = html`<div class="ovs-h ${down || crit ? "bad" : other ? "warn" : "good"}">${ic(down || crit ? "bell" : other ? "pulse" : "admin")}<h2>${head}</h2></div>
      <div class="strip">${kpi("devices", { status: down ? "down" : "" }, html`${up}<small> / ${total}</small>`, t("Devices online"), down || other ? [down ? down + " " + t("down") : "", other ? other + " " + t("with a problem") : ""].filter(Boolean).join(", ") : t("All online"), down ? "tx-bad" : "")}
        ${kpi("alerts", {}, list.length, t("Open alerts"), crit ? crit + " " + t("critical") : t("None critical"), crit ? "tx-bad" : list.length ? "tx-warn" : "")}
        ${map ? kpi("geomap", { view: "table" }, html`${br.length - hit.length}<small> / ${br.length}</small>`, t("Branches normal"), hit.length ? hit.length + " " + t("with a problem") : t("All normal"), hit.some(s => s.down) ? "tx-bad" : hit.length ? "tx-warn" : "") : kpi("ifaces", {}, num(ov.interfaces?.up), t("Interfaces up"), num(ov.interfaces?.down) + " " + t("down"))}
        ${kpi("sla", {}, ov.avail_24h == null ? "-" : num(ov.avail_24h, 2) + "%", t("Availability"), t("Last 24 hours"))}
        ${kpi("insights", {}, ov.health == null ? "-" : ov.health, t("Health score"), (ov.insights || []).length + " " + t("findings"))}</div>
      <div class="ovs-two"><section class="card"><div class="hd"><h3>${t("Needs attention")}</h3>${list.length ? html`<button class="lnk right" data-go="alerts" data-f="{}">${t("All alerts")} (${list.length})</button>` : ""}</div>
          ${list.length ? list.slice(0, 5).map(a => html`<button class="lrow" data-go="alerts" data-f='${JSON.stringify({ id: a.id, show: 1 })}'><i class="sevd ${a.severity}"></i><span class="lt"><b>${a.title}</b><small>${[a.site, ago(a.opened_at), a.state === "ack" ? t("Acknowledged") + (a.ack_by ? " (" + a.ack_by + ")" : "") : t("Nobody has taken it yet")].filter(Boolean).join(" · ")}</small></span>${ic("next")}</button>`) : html`<p class="mute">${t("No open alerts.")}</p>`}</section>
        <section class="card"><div class="hd"><h3>${t("On duty now")}</h3>${menuOk("checks") ? html`<button class="lnk right" data-go="checks" data-f="{}">${t("Daily Checks")}</button>` : ""}${menuOk("handover") ? html`<button class="lnk ${menuOk("checks") ? "" : "right"}" data-go="handover" data-f="{}">${t("Handover")}</button>` : ""}</div>
          <p><b>${dy?.kind === "eos" ? t("EOS at") + " " + dy.site : dy?.team || "-"}</b>${dy?.kind === "eos" ? "" : html` <span class="mute">${t("shift")} ${NODE.shiftName(dy?.shift) || "-"}</span>`}</p>
          <p class="mute sm">${members.length ? members.slice(0, 6).map(m => m.name).join(", ") : t("No people are registered for this team yet.")}</p>
          ${last ? html`<div class="ovs-ho"><p class="mute sm">${t("Last handover")}, ${last.author}, ${ago(last.created_at)}</p><p>${last.summary}</p></div>` : ho ? html`<p class="mute sm ovs-ho">${t("No shift handover notes yet.")}</p>` : ""}</section></div>
      ${br.length ? html`<section class="card"><div class="hd"><h3>${t("Branches")}</h3><button class="lnk right" data-go="geomap" data-f='{"view":"table"}'>${t("Internet links")}</button></div><div class="brs">${br.map(s => { const c = s.down ? "bad" : s.degraded ? "warn" : "good"; return html`<button class="br ${c}" data-go="devices" data-f='${JSON.stringify({ site: s.name })}'><b>${s.name}</b><small>${s.down ? s.down + " " + t("down") : s.degraded ? s.degraded + " " + t("with a problem") : s.up + " " + t("online")}</small></button>` })}</div></section>` : ""}`.s;
    const brs = () => { const g = $(".brs", box); if (!g) return; const n = g.children.length, most = Math.max(1, Math.floor((g.clientWidth + 8) / 146)); g.style.gridTemplateColumns = innerWidth < 700 ? "" : `repeat(${n > most ? Math.ceil(n / Math.ceil(n / most)) : most},minmax(0,1fr))` };  // full rows instead of a short last one
    box._ro ||= new ResizeObserver(() => box._brs?.()); box._brs = brs; box._ro.observe(box);
    if (box._last !== next) { const fo = box.contains(document.activeElement) ? $$("button", box).indexOf(document.activeElement) : -1; box.innerHTML = box._last = next; brs(); if (fo >= 0) $$("button", box)[fo]?.focus() }
  };
  const showUndoToast = (removedIdx, removedWidget) => {
    const d = document.createElement("div");
    d.className = "toast ov-undo-toast";
    const wName = WID[removedWidget?.type]?.name ? t(WID[removedWidget.type].name) : (removedWidget?.type || "Widget");
    d.innerHTML = `<span>${esc(wName)} ${esc(t("removed"))}</span><button type="button" class="btn sm pri" style="margin-left:10px;min-height:24px;padding:2px 9px">${esc(t("Undo"))}</button>`;
    $("button", d).onclick = () => {
      if (edit && draft) {
        draft.splice(Math.min(removedIdx, draft.length), 0, removedWidget);
        d.remove();
        draw();
      }
    };
    $("#toasts").append(d);
    setTimeout(() => d.remove(), 6000);
  };
  const DEFAULT_SLIDES = () => [
    {
      title: "Executive NOC Overview & Indonesia Map",
      widgets: [
        { type: "ops_kpi", w: 12, h: 2 },
        { type: "site_map", w: 8, h: 7 },
        { type: "problems_sev", w: 4, h: 2 },
        { type: "problems", w: 4, h: 5 },
      ],
    },
    {
      title: "Traffic, Bandwidth & Interfaces",
      widgets: [
        { type: "traffic_24h", w: 6, h: 4 },
        { type: "total_bw", w: 6, h: 4 },
        { type: "top_if", w: 6, h: 5 },
        { type: "top_err", w: 6, h: 5 },
      ],
    },
    {
      title: "Site Operations, Performance & Clients",
      widgets: [
        { type: "sites_table", w: 12, h: 5 },
        { type: "top_cpu", w: 4, h: 4 },
        { type: "clients_sites", w: 4, h: 4 },
        { type: "by_type", w: 4, h: 4 },
      ],
    },
    {
      title: "Cross-Module Health & Escalation",
      widgets: [
        { type: "security_pulse", w: 4, h: 3 },
        { type: "apps_servers", w: 4, h: 3 },
        { type: "config_backup", w: 4, h: 3 },
        { type: "insights", w: 4, h: 6 },
        { type: "events", w: 4, h: 6 },
        { type: "escalation", w: 4, h: 6 },
      ],
    },
  ];
  const loadSlides = () => {
    try {
      const raw = JSON.parse(localStorage.getItem("node.ov.slides") || "null");
      if (Array.isArray(raw) && raw.length && raw.every(s => Array.isArray(s.widgets))) return raw;
    } catch { }
    return DEFAULT_SLIDES();
  };
  const saveSlides = arr => { try { localStorage.setItem("node.ov.slides", JSON.stringify(arr)) } catch { } };

  const openSlideMode = NODE.openSlides = () => {
    if (document.body.classList.contains("ov-slide-open")) return;
    let slides = loadSlides(), slEdit = false, slDraft = null;
    let idx = 0, playing = true, durS = +(localStorage.getItem("node.ov.slideDur") || 30), elapsedMs = 0, closed = false;
    const activeSlides = () => slEdit ? slDraft : slides;
    const root = document.createElement("div");
    root.className = "ov-slide-root";
    root.innerHTML = `<div class="ov-slide-stage" id="ovStage">
      <header class="ov-slide-hd">
        <div class="ov-slide-brand">
          <img class="fs-brand" src="${document.documentElement.dataset.theme === "light" ? brandUrl("logo_light", "/static/brand-light.svg") : brandUrl("logo_dark", "/static/brand-dark.svg")}" alt="NODE">
          <span id="ovSlTitle"></span>
          <span class="ov-ctx-chip" id="ovSlCtx">${esc(S.site || t("All Sites"))} · ${esc(rngLabel())}</span>
        </div>
        <div class="ov-slide-crit" id="ovSlCrit" hidden></div>
        <div class="ov-slide-ctl">
          <span class="ov-slide-idx mono" id="ovSlIdx">1 / ${slides.length}</span>
          <button type="button" class="btn sm" id="ovSlPrev" title="Previous (←)">${ic("prev").s}</button>
          <button type="button" class="btn sm" id="ovSlPlay" title="Pause / Resume (Space)">${ic("pause").s}</button>
          <button type="button" class="btn sm" id="ovSlNext" title="Next (→)">${ic("next").s}</button>
          <select id="ovSlDur" class="soc-dur-sel" title="${esc(t("Slide duration"))}">
            ${[15, 30, 45, 60].map(s => `<option value="${s}" ${s === durS ? "selected" : ""}>${s}s</option>`).join("")}
          </select>
          ${op ? `<button type="button" class="btn sm" id="ovSlEdit" title="${esc(t("Edit TV Mode layout"))}">${ic("edit").s}${esc(t("Edit"))}</button>` : ""}
          <span class="ov-slide-clk mono" id="ovSlClk">--:--:--</span>
          <button type="button" class="btn sm" id="ovSlFs" title="Toggle Fullscreen">${ic("fit").s}</button>
          <button type="button" class="btn sm dng" id="ovSlExit" title="Exit TV Mode (Esc)">${ic("close").s}${esc(t("Exit"))}</button>
        </div>
        <div class="ov-slide-prog"><i id="ovSlProg"></i></div>
      </header>
      <div class="ov-slide-ebar" id="ovSlEbar" hidden>
        <label class="row sm" style="gap:6px"><span class="mute">${esc(t("Slide title"))}:</span><input id="ovSlName" style="width:320px;min-height:30px;padding:3px 9px"></label>
        <button type="button" class="btn sm pri" id="ovSlAddW">${ic("plus").s}${esc(t("Add widget"))}</button>
        <button type="button" class="btn sm" id="ovSlAddS">${ic("plus").s}${esc(t("New slide"))}</button>
        <button type="button" class="btn sm dng" id="ovSlDelS">${ic("trash").s}${esc(t("Delete slide"))}</button>
        <button type="button" class="btn sm" id="ovSlReset">${ic("refresh").s}${esc(t("Reset Default"))}</button>
        <span class="right row" style="gap:6px">
          <button type="button" class="btn sm pri" id="ovSlSave">${esc(t("Save"))}</button>
          <button type="button" class="btn sm" id="ovSlCan">${esc(t("Cancel"))}</button>
        </span>
      </div>
      <main class="ov-slide-body" id="ovSlBody"></main>
      <div class="ov-sl-picker" id="ovSlPicker" hidden></div>
    </div>`;
    document.body.appendChild(root);
    document.body.classList.add("ov-slide-open");

    const stage = $("#ovStage", root);
    const fitStage = () => {
      const sw = window.innerWidth / 1920, sh = window.innerHeight / 1080;
      stage.style.transform = `scale(${Math.min(sw, sh)})`;
    };
    fitStage();
    window.addEventListener("resize", fitStage);
    try { root.requestFullscreen?.().catch(() => { }) } catch { }

    const sOvc = {}, sFeedc = {};
    const sCtx = (w, px) => ({
      site: S.site, cfg: w.cfg || {}, hours: Math.max(1, Math.ceil(NODE.range / 60)), px,
      ov: () => sOvc[S.site] ||= api("/overview" + (S.site ? "?site=" + encodeURIComponent(S.site) : "")),
      feed: () => sFeedc[S.site] ||= api("/dashboard/feed" + (S.site ? "?site=" + encodeURIComponent(S.site) : "")),
    });

    const syncCrit = async () => {
      try {
        const ov = await (sOvc[S.site] ||= api("/overview" + (S.site ? "?site=" + encodeURIComponent(S.site) : "")));
        const crit = ov?.alerts?.critical || 0, down = ov?.status?.down ?? 0;
        const el = $("#ovSlCrit", root);
        if (!crit && !down) { el.hidden = true; return }
        el.hidden = false;
        el.innerHTML = `<span class="ov-crit-dot"></span><b>▲ ${down ? down + " DOWN" : ""}${down && crit ? " · " : ""}${crit ? crit + " CRIT" : ""}</b>`;
      } catch { }
    };

    const openSlPicker = () => {
      const box = $("#ovSlPicker", root);
      box.hidden = false;
      box.innerHTML = `<div class="ov-sl-pbox">
        <div class="row" style="margin-bottom:10px"><h3 style="margin:0">${esc(t("Add widget"))}</h3><button type="button" class="btn sm right" id="ovSlPClose">${ic("close").s}</button></div>
        <input type="search" id="ovSlPQ" placeholder="${esc(t("Search widgets: traffic, cpu, map, alerts…"))}" style="width:100%;margin-bottom:12px">
        <div id="ovSlPList" style="overflow:auto;flex:1"></div>
      </div>`;
      const drawP = qStr => {
        const ql = (qStr || "").trim().toLowerCase();
        const htmlCats = WID_CATS.map(cat => {
          const items = cat.keys.filter(k => WID[k]).filter(k => !ql || `${WID[k].name} ${t(WID[k].name)} ${WID[k].desc} ${t(WID[k].desc)} ${cat.name}`.toLowerCase().includes(ql));
          if (!items.length) return "";
          return `<div class="wp-cat"><h4>${esc(cat.name)}</h4><div class="wp-grid">${items.map(k => {
            const T = WID[k], dh = T.h ? Math.min(T.h, 6) : 3;
            return `<button type="button" class="wp-item" data-pk="${k}"><div class="wp-top"><b>${esc(t(T.name))}</b><span class="mono wp-sz">${T.w}×${dh}</span></div><span class="mute sm">${esc(t(T.desc))}</span></button>`;
          }).join("")}</div></div>`;
        }).filter(Boolean).join("");
        $("#ovSlPList", box).innerHTML = htmlCats || `<div class="empty">${esc(t("No matching widgets"))}</div>`;
        $$("[data-pk]", box).forEach(b => b.onclick = () => {
          const T = WID[b.dataset.pk];
          activeSlides()[idx].widgets.push({ type: b.dataset.pk, w: Math.min(T.w || 4, 12), h: T.h ? Math.min(T.h, 6) : 3 });
          box.hidden = true;
          renderSlide(false);
        });
      };
      drawP("");
      $("#ovSlPQ", box).oninput = e => drawP(e.target.value);
      $("#ovSlPClose", box).onclick = () => { box.hidden = true };
      box.onclick = e => { if (e.target === box) box.hidden = true };
    };

    const syncEditBar = () => {
      const listNow = activeSlides();
      if (idx >= listNow.length) idx = Math.max(0, listNow.length - 1);
      const bar = $("#ovSlEbar", root);
      bar.hidden = !slEdit;
      const eb = $("#ovSlEdit", root);
      if (eb) eb.classList.toggle("pri", slEdit);
      if (slEdit) {
        $("#ovSlName", root).value = listNow[idx]?.title || "";
        $("#ovSlDelS", root).disabled = listNow.length <= 1;
      }
    };

    const renderSlide = async (keepDom = false) => {
      if (closed) return;
      Object.keys(sOvc).forEach(k => delete sOvc[k]);
      Object.keys(sFeedc).forEach(k => delete sFeedc[k]);
      const listNow = activeSlides();
      if (idx >= listNow.length) idx = Math.max(0, listNow.length - 1);
      const sl = listNow[idx];
      $("#ovSlTitle", root).textContent = sl.title;
      $("#ovSlIdx", root).textContent = `${idx + 1} / ${listNow.length}`;
      syncEditBar();
      const body = $("#ovSlBody", root);
      if (!keepDom || slEdit) {
        body.innerHTML = `<div class="ov-slide-grid ${slEdit ? "editing" : ""}">${sl.widgets.map((w, i) => {
          const T = WID[w.type], title = T ? t(T.name) : w.type;
          const ctrls = slEdit ? `<span class="dwc ov-sl-wctl">
            <select class="ov-sl-sz" data-sw="${i}" title="${esc(t("Width (of 12)"))}">${[3, 4, 5, 6, 8, 9, 12].map(n => `<option value="${n}" ${n === w.w ? "selected" : ""}>W:${n}</option>`).join("")}</select>
            <select class="ov-sl-sz" data-sh="${i}" title="${esc(t("Height"))}">${[2, 3, 4, 5, 6, 7, 9].map(n => `<option value="${n}" ${n === w.h ? "selected" : ""}>H:${n}</option>`).join("")}</select>
            <button type="button" class="btn sm ghost" data-sm="${i}" data-d="-1" title="${esc(t("Move earlier"))}">${ic("prev").s}</button>
            <button type="button" class="btn sm ghost" data-sm="${i}" data-d="1" title="${esc(t("Move later"))}">${ic("next").s}</button>
            <button type="button" class="btn sm ghost" data-sx="${i}" title="${esc(t("Remove"))}">${ic("x").s}</button>
          </span>` : "";
          return `<section class="dw ov-sl-card" data-si="${i}" ${slEdit ? 'draggable="true"' : ""} style="grid-column:span ${w.w};grid-row:span ${w.h}"><div class="dwh">${slEdit ? `<span class="ov-drag" aria-hidden="true">⋮⋮</span>` : ""}<b>${esc(title)}</b>${ctrls}</div><div class="dwb">${WID_SKEL(w.type)}</div></section>`;
        }).join("") || `<div class="empty" style="grid-column:1/-1;grid-row:1/-1;display:grid;place-items:center">${esc(t("This slide is empty. Click + Add widget."))}</div>`}</div>`;
        if (slEdit) {
          $$("[data-sw]", body).forEach(s => s.onchange = () => { sl.widgets[+s.dataset.sw].w = +s.value; renderSlide(false) });
          $$("[data-sh]", body).forEach(s => s.onchange = () => { sl.widgets[+s.dataset.sh].h = +s.value; renderSlide(false) });
          $$("[data-sm]", body).forEach(b => b.onclick = () => {
            const i = +b.dataset.sm, j = i + +b.dataset.d;
            if (j < 0 || j >= sl.widgets.length) return;
            [sl.widgets[i], sl.widgets[j]] = [sl.widgets[j], sl.widgets[i]];
            renderSlide(false);
          });
          $$("[data-sx]", body).forEach(b => b.onclick = () => { sl.widgets.splice(+b.dataset.sx, 1); renderSlide(false) });
          $$(".ov-sl-card", body).forEach(el => {
            const i = +el.dataset.si;
            el.ondragstart = e => { e.dataTransfer.setData("text/plain", String(i)); el.classList.add("dragging") };
            el.ondragend = () => $$(".ov-sl-card", body).forEach(x => x.classList.remove("dragging", "over"));
            el.ondragover = e => { e.preventDefault(); el.classList.add("over") };
            el.ondragleave = () => el.classList.remove("over");
            el.ondrop = e => { e.preventDefault(); const from = +e.dataTransfer.getData("text/plain"); if (Number.isNaN(from) || from === i) return; const [item] = sl.widgets.splice(from, 1); sl.widgets.splice(i, 0, item); renderSlide(false) };
          });
        }
      }
      await Promise.all([
        syncCrit(),
        ...$$(".ov-sl-card", body).map(async el => {
          const w = sl.widgets[+el.dataset.si], T = WID[w?.type], b = $(".dwb", el);
          if (!T || !b) return;
          try { await T.draw(b, sCtx(w, Math.max(120, el.clientHeight - 40))) } catch { }
        }),
      ]);
    };

    const step = delta => { const n = activeSlides().length; idx = (idx + delta + n) % n; elapsedMs = 0; renderSlide(false) };
    const cleanup = () => {
      if (closed) return;
      closed = true;
      clearInterval(clkId); clearInterval(progId); clearInterval(refId);
      window.removeEventListener("resize", fitStage);
      document.removeEventListener("keydown", onKey);
      document.body.classList.remove("ov-slide-open");
      if (document.fullscreenElement === root) document.exitFullscreen?.().catch(() => { });
      root.remove();
    };
    const setPlayIcon = () => { $("#ovSlPlay", root).innerHTML = playing ? ic("pause").s : ic("play").s };
    const onKey = e => {
      if (e.target?.matches("input,select,textarea,[contenteditable]")) return;
      if (e.key === "Escape") { if (!$("#ovSlPicker", root).hidden) { $("#ovSlPicker", root).hidden = true; return } cleanup() }
      else if ((e.key || "").toLowerCase() === "f" && !e.ctrlKey && !e.metaKey && !e.altKey && !slEdit) { e.preventDefault(); cleanup() }
      else if (e.key === "ArrowRight") step(1);
      else if (e.key === "ArrowLeft") step(-1);
      else if (e.key === " " && !slEdit) { e.preventDefault(); playing = !playing; setPlayIcon() }
    };
    document.addEventListener("keydown", onKey);
    $("#ovSlPrev", root).onclick = () => step(-1);
    $("#ovSlNext", root).onclick = () => step(1);
    $("#ovSlPlay", root).onclick = () => { if (slEdit) return; playing = !playing; setPlayIcon() };
    $("#ovSlDur", root).onchange = e => { durS = +e.target.value; elapsedMs = 0; try { localStorage.setItem("node.ov.slideDur", String(durS)) } catch { } };
    $("#ovSlFs", root).onclick = () => { if (document.fullscreenElement) document.exitFullscreen?.().catch(() => { }); else root.requestFullscreen?.().catch(() => { }) };
    $("#ovSlExit", root).onclick = cleanup;
    $("#ovSlEdit", root)?.addEventListener("click", () => {
      if (slEdit) return;
      slEdit = true;
      slDraft = JSON.parse(JSON.stringify(slides));
      playing = false;
      setPlayIcon();
      renderSlide(false);
    });
    $("#ovSlName", root).oninput = e => { if (slEdit && slDraft[idx]) { slDraft[idx].title = e.target.value; $("#ovSlTitle", root).textContent = e.target.value } };
    $("#ovSlAddW", root).onclick = openSlPicker;
    $("#ovSlAddS", root).onclick = () => {
      if (!slEdit) return;
      slDraft.push({ title: `Slide ${slDraft.length + 1}`, widgets: [{ type: "ops_kpi", w: 12, h: 3 }] });
      idx = slDraft.length - 1;
      renderSlide(false);
    };
    $("#ovSlDelS", root).onclick = () => {
      if (!slEdit || slDraft.length <= 1) return;
      slDraft.splice(idx, 1);
      idx = Math.max(0, Math.min(idx, slDraft.length - 1));
      renderSlide(false);
    };
    $("#ovSlReset", root).onclick = () => {
      if (!slEdit) return;
      slDraft = DEFAULT_SLIDES();
      idx = 0;
      renderSlide(false);
    };
    $("#ovSlSave", root).onclick = () => {
      if (!slEdit) return;
      slides = slDraft;
      saveSlides(slides);
      slEdit = false;
      slDraft = null;
      playing = true;
      elapsedMs = 0;
      setPlayIcon();
      toast(t("Saved"));
      renderSlide(false);
    };
    $("#ovSlCan", root).onclick = () => {
      slEdit = false;
      slDraft = null;
      playing = true;
      setPlayIcon();
      renderSlide(false);
    };

    const tickClk = () => { const c = $("#ovSlClk", root); if (c) c.textContent = fmtNow() };
    tickClk();
    const clkId = setInterval(tickClk, 1000);
    const progId = setInterval(() => {
      if (!playing || slEdit) return;
      elapsedMs += 250;
      const pct = Math.min(100, (elapsedMs / (durS * 1000)) * 100);
      const bar = $("#ovSlProg", root);
      if (bar) bar.style.width = pct + "%";
      if (elapsedMs >= durS * 1000) step(1);
    }, 250);
    const refId = setInterval(() => { if (!slEdit) renderSlide(true) }, 15000);
    renderSlide(false);
  };
  const draw = async () => {
    Object.keys(ovc).forEach(k => delete ovc[k]);
    Object.keys(feedc).forEach(k => delete feedc[k]);
    const ws = widgets(), sel = list.filter(d => ok(d) || d.id === cur.id);
    v.innerHTML = html`<div class="bar dtool ${edit ? "is-editing" : ""}"><select id="dsel" aria-label="${t("Dashboard")}">${sel.map(d => html`<option value="${d.id}" ${d.id === cur.id ? "selected" : ""}>${d.name}</option>`)}</select>
      <span class="live ${edit ? "paused" : ""}" id="ovLive" role="button" tabindex="0" title="${t("Widgets auto-refresh every 15 seconds. Click to refresh now.")}"><i class="pulse"></i><b id="ovLiveTxt">${edit ? t("Paused (Editing)") : t("Live")}</b> · <span class="mono" id="ovUpd">--:--:--</span><button type="button" class="btn sm ov-retry" id="ovRetry" hidden>${t("Retry")}</button></span>
      <span class="right row">${!edit ? html`<button type="button" class="btn" id="dslide" title="${t("Launch 1920×1080 TV Mode")} (F)">${ic("tv")}${t("TV Mode")}</button>` : ""}${op ? (edit ? html`<button class="btn" id="dadd">${ic("plus")}${t("Add widget")}</button><button class="btn" id="dset">${t("Dashboard settings")}</button><button class="btn pri" id="dsave">${t("Save")}</button><button class="btn" id="dcan">${t("Cancel")}</button>` : html`<button class="btn" id="dnew">${t("New dashboard")}</button><button class="btn" id="dedit">${ic("edit")}${t("Edit dashboard")}</button>`) : ""}</span></div>
      ${edit ? "" : raw('<div id="ovSum" class="ovs"></div>')}
      <div class="dgrid ${edit ? "editing" : ""}">${ws.map((w, i) => { const T = WID[w.type], h = w.h ? `grid-row:span ${w.h}` : "", title = cfgOf(w).title || (T ? t(T.name) : w.type);
        return html`<section class="dw ${w.h ? "" : "auto"}" data-i="${i}" style="grid-column:span ${w.w};${h}"><div class="dwh">${edit ? html`<span class="ov-drag" aria-hidden="true" title="${t("Drag to reorder")}">⋮⋮</span>` : ""}${WID_PAGE[w.type] && !edit ? html`<a class="dwt" href="#/${WID_PAGE[w.type]}" title="Open ${title}">${title}</a>` : html`<b>${title}</b>`}${cfgOf(w).site ? html`<span class="ov-site-pin">${cfgOf(w).site}</span>` : ""}${edit ? html`<span class="dwc"><button class="btn sm ghost" data-m="-1" aria-label="${t("Move earlier")}">◀</button><button class="btn sm ghost" data-m="1" aria-label="${t("Move later")}">▶</button><button class="btn sm ghost" data-c aria-label="${t("Widget settings")}">${ic("cfg")}</button><button class="btn sm ghost" data-x aria-label="${t("Remove")}">${ic("x")}</button></span>` : ""}</div><div class="dwb">${raw(WID_SKEL(w.type))}</div></section>` })}</div>
      ${ws.length ? "" : html`<div class="empty">${t("This dashboard is empty. Edit it and add widgets.")}</div>`}`.s;
    bind();
    v.onclick = e => {
      const cp = e.target.closest("[data-cp]");
      if (cp) { e.preventDefault(); navigator.clipboard?.writeText(cp.dataset.cp).then(() => toast(t("Copied"))); return }
      const g = e.target.closest("[data-go]");
      if (!g || edit || e.target.closest(".dwc")) return;
      const k = g.dataset.go;
      if (!k || !NODE.pages[k]) return;
      e.preventDefault();
      const f = JSON.parse(g.dataset.f || "{}");
      NODE.F[k] = k === "alerts" ? { state: "active", ...f } : { ...f };
      location.hash = "#/" + k;
    };
    let okCount = 0, errCount = 0;
    await Promise.all([
      renderSummary().catch(() => { }),
      ...$$(".dw", v).map(async el => {
        const w = ws[+el.dataset.i], T = WID[w.type], b = $(".dwb", el);
        if (!T) { b.innerHTML = `<div class="empty">${esc(w.type)}</div>`; return }
        try { await T.draw(b, ctxFor(w, el.clientHeight - 40)); okCount++ } catch (e) { errCount++; b.innerHTML = `<div class="empty">${esc(e.message || e)}</div>` }
      })
    ]);
    setLiveState(okCount > 0 || errCount === 0);
  };
  const choose = id => { cur = list.find(d => d.id === id); NODE.F.dash = id; try { localStorage.setItem("node.dash", id) } catch { } draw() };
  const bind = () => {
    $("#dsel", v).onchange = e => choose(+e.target.value);
    $("#dslide", v)?.addEventListener("click", openSlideMode);
    $("#ovLive", v)?.addEventListener("click", e => { if (!edit && e.target.id !== "ovRetry") tickAll() });
    $("#ovRetry", v)?.addEventListener("click", e => { e.stopPropagation(); tickAll() });
    $("#dedit", v)?.addEventListener("click", () => { edit = true; draft = JSON.parse(JSON.stringify(cur.widgets)); clearInterval(NODE.timer); draw() });
    $("#dcan", v)?.addEventListener("click", () => { edit = false; draft = null; draw(); every(15, tickAll) });
    $("#dsave", v)?.addEventListener("click", async () => { try { await api("/dashboards/" + cur.id, { method: "PUT", body: { name: cur.name, mode: cur.mode, widgets: draft } }); cur.widgets = draft; edit = false; draft = null; toast(t("Saved")); draw(); every(15, tickAll) } catch (e) { fail(e) } });
    $("#dadd", v)?.addEventListener("click", () => {
      const m = NODE.drawer(html`<div class="row" style="margin-bottom:10px"><h3 style="margin:0">${t("Add widget")}</h3><button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button></div>
        <input type="search" id="wpQ" placeholder="${t("Search widgets: traffic, cpu, map, alerts…")}" style="width:100%;margin-bottom:12px">
        <div id="wpList"></div>`);
      const renderPicker = qStr => {
        const ql = (qStr || "").trim().toLowerCase();
        const sections = WID_CATS.map(cat => {
          const items = cat.keys.filter(k => WID[k]).filter(k => !ql || `${WID[k].name} ${t(WID[k].name)} ${WID[k].desc} ${t(WID[k].desc)} ${cat.name}`.toLowerCase().includes(ql));
          if (!items.length) return "";
          return html`<div class="wp-cat"><h4>${cat.name}</h4><div class="wp-grid">${items.map(k => { const T = WID[k]; return html`<button type="button" class="wp-item" data-k="${k}"><div class="wp-top"><b>${t(T.name)}</b><span class="mono wp-sz">${T.w}×${T.h || "auto"}</span></div><span class="mute sm">${t(T.desc)}</span></button>` })}</div></div>`.s;
        }).filter(Boolean).join("");
        $("#wpList", m).innerHTML = sections || `<div class="empty">${esc(t("No matching widgets"))}</div>`;
        $$("[data-k]", m).forEach(b => b.onclick = () => { const T = WID[b.dataset.k]; draft.push({ id: draft.length + 1, type: b.dataset.k, w: T.w, h: T.h, cfg: {} }); m.remove(); draw(); if (T.cfg) cfgModal(draft.length - 1) });
      };
      renderPicker("");
      $("#wpQ", m).oninput = e => renderPicker(e.target.value);
    });
    $("#dset", v)?.addEventListener("click", () => { const m = modal(html`<h3>${t("Dashboard settings")}</h3><form id="ds" style="margin-top:10px">${fld("name", t("Name"), cur.name, "text", "required")}
      <label class="f"><span>${t("Shown for")}</span><select name="mode" style="width:100%">${[["site", t("a chosen site")], ["all", t("all sites")], ["any", t("both")]].map(([k, l]) => html`<option value="${k}" ${k === cur.mode ? "selected" : ""}>${l}</option>`)}</select></label>
      <div class="row" style="justify-content:flex-end;flex-wrap:wrap">${list.length > 1 ? html`<button type="button" class="btn dng" id="ddel" style="margin-right:auto">${t("Delete dashboard")}</button>` : ""}<button type="button" class="btn" id="drst">${t("Reset Layout")}</button><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Apply")}</button></div></form>`);
      $("#ds", m).onsubmit = e => { e.preventDefault(); const f = new FormData(e.target); cur.name = f.get("name"); cur.mode = f.get("mode"); m.remove(); draw() };
      $("#drst", m)?.addEventListener("click", () => confirmBox(t("Discard unsaved widget changes and restore saved layout?"), () => { draft = JSON.parse(JSON.stringify(cur.widgets)); m.remove(); toast(t("Layout restored")); draw() }));
      $("#ddel", m)?.addEventListener("click", () => confirmBox(t("Delete this dashboard?"), async () => { try { await api("/dashboards/" + cur.id, { method: "DELETE" }); list = list.filter(d => d.id !== cur.id); m.remove(); edit = false; pick(); draw() } catch (e) { fail(e) } })) });
    $("#dnew", v)?.addEventListener("click", () => { const m = modal(html`<h3>${t("New dashboard")}</h3><form id="dn" style="margin-top:10px">${fld("name", t("Name"), "", "text", "required")}<label class="row sm"><input type="checkbox" name="copy" checked style="width:auto;min-height:auto"> ${t("Start from a copy of the current dashboard")}</label>
      <div class="row" style="justify-content:flex-end;margin-top:10px"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Create")}</button></div></form>`);
      $("#dn", m).onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target); try { const r = await post("/dashboards", { name: f.get("name"), mode: "any", widgets: f.has("copy") ? cur.widgets : [] }); list = await api("/dashboards"); m.remove(); choose(r.id) } catch (er) { fail(er) } } });
    $$(".dw", v).forEach(el => { const i = +el.dataset.i;
      if (edit) { el.draggable = true; // drag a widget onto another one to put it in that place; touch screens use the arrow buttons
        el.ondragstart = e => { e.dataTransfer.setData("text/plain", String(i)); e.dataTransfer.effectAllowed = "move"; el.classList.add("dragging") };
        el.ondragend = () => $$(".dw", v).forEach(x => x.classList.remove("dragging", "over"));
        el.ondragover = e => { e.preventDefault(); e.dataTransfer.dropEffect = "move"; el.classList.add("over") };
        el.ondragleave = () => el.classList.remove("over");
        el.ondrop = e => { e.preventDefault(); const from = +e.dataTransfer.getData("text/plain"); if (Number.isNaN(from) || from === i) return draw(); const [w] = draft.splice(from, 1); draft.splice(i, 0, w); draw() } }
      $$("[data-m]", el).forEach(b => b.onclick = () => { const j = i + +b.dataset.m; if (j < 0 || j >= draft.length) return; [draft[i], draft[j]] = [draft[j], draft[i]]; draw() });
      $("[data-x]", el)?.addEventListener("click", () => { const [rem] = draft.splice(i, 1); draw(); if (rem) showUndoToast(i, rem) });
      $("[data-c]", el)?.addEventListener("click", () => cfgModal(i)) });
  };
  const cfgModal = async i => {
    const w = draft[i], T = WID[w.type], c = cfgOf(w), sites = S.sites || [];
    const ifs = T.cfg?.includes("iface") ? await api("/interfaces?hours=1") : [];
    const devs = T.cfg?.includes("device") ? (await api("/devices")).filter(d => d.category === "network") : [];
    const m = modal(html`<h3>${t(T.name)}</h3><form id="wf" class="grid g2" style="margin-top:10px">${fld("title", t("Title (empty = default)"), c.title)}
      <label class="f"><span>${t("Width (of 12)")}</span><select name="w" style="width:100%">${[2, 3, 4, 5, 6, 7, 8, 9, 12].map(n => html`<option ${n === w.w ? "selected" : ""}>${n}</option>`)}</select></label>
      <label class="f"><span>${t("Height")}</span><select name="h" style="width:100%"><option value="0" ${!w.h ? "selected" : ""}>${t("Automatic")}</option>${[2, 3, 4, 5, 6, 8, 10].map(n => html`<option value="${n}" ${n === w.h ? "selected" : ""}>${n}</option>`)}</select></label>
      ${T.site ? html`<label class="f"><span>${t("Site")}</span><select name="site" style="width:100%"><option value="">${t("Follow the site in the header")}</option>${sites.map(s => html`<option ${s === c.site ? "selected" : ""}>${s}</option>`)}</select></label>` : ""}
      ${T.cfg?.includes("iface") ? html`<label class="f" style="grid-column:1/-1"><span>${t("Interface")}</span><select name="iface" style="width:100%"><option value="">-</option>${ifs.map(x => html`<option value="${x.id}" ${x.id == c.iface ? "selected" : ""}>${x.site} · ${x.device} · ${x.name} ${x.purpose ? "(" + x.purpose + ")" : ""}</option>`)}</select></label>` : ""}
      ${T.cfg?.includes("device") ? html`<label class="f" style="grid-column:1/-1"><span>${t("Switch / Router / Firewall")}</span><select name="device" style="width:100%"><option value="">${t("Interactive selector (auto-pick first)")}</option>${devs.map(d => html`<option value="${d.id}" ${d.id == c.device ? "selected" : ""}>${d.site} · ${d.name} (${d.ip})</option>`)}</select></label>` : ""}
      <div class="row" style="grid-column:1/-1;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Apply")}</button></div></form>`);
    $("#wf", m).onsubmit = e => { e.preventDefault(); const f = new FormData(e.target); w.w = +f.get("w"); w.h = +f.get("h"); w.cfg = { ...(w.cfg || {}) };
      for (const k of ["title", "site", "iface", "device"]) { const val = f.get(k); if (val) w.cfg[k] = val; else delete w.cfg[k] } m.remove(); draw() };
  };
  const tickAll = async () => {
    if (edit || $(".modal") || !v.isConnected) return;
    Object.keys(ovc).forEach(k => delete ovc[k]);
    Object.keys(feedc).forEach(k => delete feedc[k]);
    let okCount = 0, errCount = 0;
    await Promise.all([
      renderSummary().catch(() => { }),
      ...$$(".dw", v).map(async el => {
        const w = cur.widgets[+el.dataset.i], T = WID[w?.type];
        if (!T || w.type === "clock") return;
        const b = $(".dwb", el);
        try { await T.draw(b, ctxFor(w, el.clientHeight - 40)); okCount++ } catch { errCount++ }
      })
    ]);
    setLiveState(okCount > 0 || errCount === 0);
  };
  if (NODE._ovKey) document.removeEventListener("keydown", NODE._ovKey);
  NODE._ovKey = e => {
    if (!v.isConnected) { document.removeEventListener("keydown", NODE._ovKey); NODE._ovKey = null; return }
    if (e.ctrlKey || e.metaKey || e.altKey || edit || $(".modal") || document.body.classList.contains("ov-slide-open")) return;
    if (e.target?.matches("input,select,textarea,[contenteditable]")) return;
    if ((e.key || "").toLowerCase() === "f") { e.preventDefault(); openSlideMode() }
  };
  document.addEventListener("keydown", NODE._ovKey);
  await draw(); every(15, tickAll);
};

Object.assign(NODE.ID, {
  "In": "Masuk", "Out": "Keluar", "Committed": "Komitmen", "Peak": "Puncak", "Used at peak": "Terpakai saat puncak", "Used now": "Terpakai kini", "Dashboard": "Dashboard", "Edit dashboard": "Ubah dashboard", "New dashboard": "Dashboard baru", "Add widget": "Tambah widget",
  "Dashboard settings": "Pengaturan dashboard", "Widget settings": "Pengaturan widget", "Move earlier": "Geser ke depan", "Move later": "Geser ke belakang", "Remove": "Hapus", "Title (empty = default)": "Judul (kosong = bawaan)", "Width (of 12)": "Lebar (dari 12)", "Height": "Tinggi",
  "Automatic": "Otomatis", "Follow the site in the header": "Ikuti lokasi di header", "Interface": "Interface", "Shown for": "Tampil untuk", "a chosen site": "lokasi terpilih", "all sites": "semua lokasi", "both": "keduanya", "Delete dashboard": "Hapus dashboard", "Delete this dashboard?": "Hapus dashboard ini?",
  "Start from a copy of the current dashboard": "Mulai dari salinan dashboard ini", "Create": "Buat", "This dashboard is empty. Edit it and add widgets.": "Dashboard ini kosong. Ubah dan tambahkan widget.", "Available": "Tersedia", "Not available": "Tidak tersedia", "Degraded": "Terganggu", "Unknown": "Tidak diketahui",
  "Total": "Total", "Critical": "Kritis", "Warning": "Peringatan", "Information": "Informasi", "of": "dari", "Host": "Host", "Problem": "Masalah", "Problems": "Masalah", "Shift": "Shift", "Choose the interface in the widget settings": "Pilih interface di pengaturan widget",
  "Choose a site in the header to see its ports": "Pilih lokasi di header untuk melihat port-nya", "No EOS person is assigned to this site. Set the site on the person in Personnel.": "Belum ada personel EOS di lokasi ini. Isi lokasinya di Personel.",
  "Open alerts with their error code": "Alert terbuka beserta kode errornya", "Devices by state": "Perangkat per status", "Open alerts by severity": "Alert terbuka per tingkat", "How many answer now": "Berapa yang menjawab sekarang", "Date, time and zone": "Tanggal, jam dan zona",
  "One flagged port, inbound and outbound": "Satu port ditandai, masuk dan keluar", "Every flagged port of the chosen site": "Semua port ditandai di lokasi terpilih", "Inbound and outbound added up over every site": "Masuk dan keluar dijumlahkan dari semua lokasi", "One line per site": "Satu baris per lokasi",
  "Shift team at head office, EOS at a branch": "Tim shift di kantor pusat, EOS di cabang", "ITOC leads and IT Care": "Lead ITOC dan IT Care", "Findings of the analysis": "Temuan analisis", "Status changes": "Perubahan status", "Up and down per type": "Aktif dan mati per tipe",
  "Devices that answer SNMP, busiest first": "Perangkat yang menjawab SNMP, tersibuk dulu", "Highest use against the committed bandwidth": "Pemakaian tertinggi terhadap bandwidth komitmen", "Ports counting errors": "Port yang menghitung error", "Devices online": "Perangkat online", "Local time": "Waktu lokal",
  "Interface graph": "Grafik interface", "Bandwidth of the site": "Bandwidth lokasi", "Bandwidth of all flagged ports": "Bandwidth semua port ditandai", "On duty": "Bertugas", "Escalation": "Eskalasi", "Highest CPU": "CPU tertinggi", "Host availability": "Ketersediaan host", "Problems by severity": "Masalah per tingkat",
});
Object.assign(NODE.ID, { "Up 99% or more": "Aktif 99% atau lebih", "below 95%": "di bawah 95%", "Size = number of devices, red ring = some are down": "Ukuran = jumlah perangkat, cincin merah = ada yang mati", "availability": "ketersediaan", "Site map": "Peta lokasi", "Sites with a router or firewall on a map, red when a device is down, amber with open alerts": "Lokasi dengan router atau firewall di peta, merah bila ada perangkat mati, kuning bila ada alert terbuka", "No site has coordinates yet. Set latitude and longitude in Sites.": "Belum ada lokasi yang punya koordinat. Isi lintang dan bujur di Sites.", "The map library could not be loaded": "Pustaka peta tidak dapat dimuat",
  "Clients online": "Klien online", "Clients per site": "Klien per lokasi", "clients online": "klien online", "Clients": "Klien", "Live": "Langsung", "Widgets refresh by themselves every 15 seconds": "Widget memuat ulang sendiri tiap 15 detik",
  "No core switch or router with SNMP at this site answers yet": "Belum ada core switch atau router ber-SNMP di lokasi ini yang menjawab", "No source yet": "Belum ada sumber", "No client data yet. Give the core switches an SNMP credential.": "Belum ada data klien. Beri core switch kredensial SNMP.",
  "Monitored devices up": "Perangkat terpantau aktif", "PCs, phones and cameras connected to the site network, counted from the core switch ARP table": "PC, ponsel dan kamera yang tersambung ke jaringan lokasi, dihitung dari tabel ARP core switch", "Clients online, site by site": "Klien online, lokasi demi lokasi",
  "Paused (Editing)": "Dijeda (Mode Edit)", "Retry": "Coba lagi", "active incidents": "insiden aktif", "more active alerts": "alert aktif lainnya", "View all in Alerts": "Lihat semua di Alerts",
  "Copy phone": "Salin nomor", "Exit": "Keluar", "Slide duration": "Durasi slide", "Search widgets: traffic, cpu, map, alerts…": "Cari widget: traffic, cpu, map, alerts…",
  "No matching widgets": "Tidak ada widget yang cocok", "removed": "dihapus", "View Down Devices": "Lihat Perangkat Down", "Investigate Alerts": "Investigasi Alert" });
Object.assign(NODE.ID, {
  "device is down": "perangkat mati", "devices are down": "perangkat mati", "in": "di", "branch": "cabang", "branches": "cabang", "critical alert is open": "alert kritis masih terbuka", "critical alerts are open": "alert kritis masih terbuka", "device needs a look": "perangkat perlu dicek", "devices need a look": "perangkat perlu dicek", "Everything is running normally": "Semua berjalan normal",
  "down": "mati", "with a problem": "bermasalah", "All online": "Semua aktif", "critical": "kritis", "None critical": "Tidak ada yang kritis", "Branches normal": "Cabang normal", "All normal": "Semua normal", "Interfaces up": "Interface aktif", "Availability": "Ketersediaan", "Last 24 hours": "24 jam terakhir", "Health score": "Skor kesehatan", "findings": "temuan",
  "Needs attention": "Perlu perhatian", "Nobody has taken it yet": "Belum ada yang menangani", "No open alerts.": "Tidak ada alert terbuka.", "On duty now": "Bertugas sekarang", "EOS at": "EOS di", "shift": "shift", "No people are registered for this team yet.": "Belum ada personel terdaftar untuk tim ini.", "Last handover": "Serah terima terakhir", "Branches": "Cabang", "Internet links": "Link internet", "online": "aktif",
});
