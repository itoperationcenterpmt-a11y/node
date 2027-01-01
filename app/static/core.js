/* NODE front end: core helpers, shell, router. No build step, no framework. */
const NODE = window.NODE = { S: { user: null, lang: "en", theme: "dark", site: "", i18n: null, boot: {} }, pages: {}, ACT: {}, ID: {}, timer: null };
const S = NODE.S;

/* ---------- helpers ---------- */
class Safe { constructor(s) { this.s = s } toString() { return this.s } }
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const raw = s => new Safe(s);
const val = v => Array.isArray(v) ? v.map(val).join("") : v instanceof Safe ? v.s : esc(v);
const html = (st, ...v) => new Safe(st.reduce((a, s, i) => a + s + (i < v.length ? val(v[i]) : ""), ""));
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const EN = { cat_network: "Network", cat_pc: "PC & Server", cat_cctv: "CCTV", cat_iot: "IoT", cat_other: "Other", role_interchange: "Interchange", role_edge: "EDGE", role_management: "Management", role_core: "Core", role_distribution: "Distribution", role_gate: "Gate", role_nvr: "NVR / DVR", role_pc: "PC", role_ap: "Access point", ip_device: "Device", ip_used: "Used", ip_reserved: "Reserved", ip_discovered: "Discovered", ip_free: "Free", prob_duplicate: "Duplicate IP", prob_unregistered: "Not registered", prob_no_subnet: "Outside every subnet", prob_vlan_mismatch: "VLAN mismatch", kind_spof: "Single point of failure", kind_anomaly: "Anomaly", kind_capacity: "Capacity", kind_flapping: "Flapping", kind_noisy: "Noisy alerts", kind_discovery: "Discovery", kind_backup: "Backup", kind_security: "Security", kind_link: "Link", kind_site: "Site", kind_change: "Change", kind_loss: "Packet loss", kind_alert: "Alerts", kind_wifi: "Wi-Fi" };
const t = s => (S.lang === "id" && NODE.ID[s]) || (/^(kind|role|cat|ip|prob)_/.test(s) ? (S.lang === "id" && NODE.ID[s]) || EN[s] || s.replace(/^\w+?_/, "").replace(/^./, c => c.toUpperCase()) : s);
const lsGet = k => { try { return localStorage.getItem(k) } catch { return null } };
const lsSet = (k, v) => { try { localStorage.setItem(k, v) } catch { } };
const num = (v, d = 0) => v == null || isNaN(v) ? "-" : Number(v).toLocaleString(S.lang === "id" ? "id-ID" : "en-US", { maximumFractionDigits: d });
const bps = v => { if (v == null) return "-"; const u = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"]; let i = 0; v = +v; while (v >= 1000 && i < 4) { v /= 1000; i++ } return num(v, v < 10 ? 2 : 1) + " " + u[i] };
const ago = ts => { if (!ts) return "-"; const s = Math.max(0, (Date.now() - new Date(ts)) / 1000); if (s < 60) return t("just now"); if (s < 3600) return Math.floor(s / 60) + " " + t("min ago"); if (s < 86400) return Math.floor(s / 3600) + " " + t("h ago"); return Math.floor(s / 86400) + " " + t("d ago") };
/* after an update the stored logs are counted once; until then a figure may be too low */
const countNote = since => since ? html`<p class="note">${ic("refresh")}<span>${new Date(since) > Date.now() ? t("The stored logs are being counted once. The first figures appear here within a few minutes.") : html`${t("The stored logs are being counted once. Until that is done, these figures only hold the logs from")} <b>${dt(since)}</b>.`}</span></p>` : "";
const dt = ts => ts ? new Date(ts).toLocaleString(S.lang === "id" ? "id-ID" : "en-GB", { dateStyle: "medium", timeStyle: "short" }) : "-";
/* shift names are typed in Indonesian at setup; the English screens say them in English */
NODE.shiftName = n => S.lang === "en" ? { pagi: "Morning", siang: "Afternoon", sore: "Evening", malam: "Night" }[(n || "").toLowerCase()] || n : n;
const cap = s => { s = String(s); return s.charAt(0).toUpperCase() + s.slice(1) };
const chip = (st, label) => html`<span class="chip c-${st}">${label ?? (st === "warn" ? t("Warning") : cap(t(st)))}</span>`;
const scoreCls = v => v == null ? "" : v >= 85 ? "s-good" : v >= 60 ? "s-mid" : "s-bad";
const score = v => v == null ? raw("-") : html`<span class="score ${scoreCls(v)}">${v}</span>`;
const pctCls = (v, w, c) => v >= c ? "bad" : v >= w ? "warn" : "ok";

const ICON = {
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
  shift: "M12.2 8a3.2 3.2 0 1 1-6.4 0 3.2 3.2 0 0 1 6.4 0zM3 20c0-3.3 2.7-6 6-6 1.3 0 2.5.4 3.5 1.1M21.5 16.5a4 4 0 1 1-8 0 4 4 0 0 1 8 0zM17.5 14.6v2l1.3.9",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  pin: "M12 21s7-6.2 7-11a7 7 0 0 0-14 0c0 4.8 7 11 7 11zM12 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z",
  map: "M3 6l6-3 6 3 6-3v15l-6 3-6-3-6 3V6zM9 3v15M15 6v15",
  filter: "M3 5h18l-7 8v6l-4 2v-8z",
  box: "M21 8l-9-5-9 5v8l9 5 9-5zM3 8l9 5 9-5M12 13v8",
  pulse: "M3 12h4l3-8 4 16 3-8h4",
  lock: "M6 11V8a6 6 0 0 1 12 0v3M5 11h14v10H5z",
  x: "M6 6l12 12M18 6L6 18",
  users: "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21v-1a6 6 0 0 1 6-6h2a6 6 0 0 1 6 6v1M17 3.5a4 4 0 0 1 0 7.5M22 21v-1a6 6 0 0 0-4-5.6",
  edit: "M4 20h4L19 9l-4-4L4 16v4zM14 6l4 4",
  grid: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  topo: "M12 5a2 2 0 1 0 0-.01M5 19a2 2 0 1 0 0-.01M19 19a2 2 0 1 0 0-.01M12 7v5M12 12l-6 5M12 12l6 5",
  bulb: "M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10.5c.8.8 1 1.5 1 2.5h6c0-1 .2-1.7 1-2.5A6 6 0 0 0 12 3z",
  bell: "M6 9a6 6 0 1 1 12 0c0 6 2 7 2 7H4s2-1 2-7M10 20a2 2 0 0 0 4 0",
  dev: "M3 5h18v10H3zM8 19h8M12 15v4",
  remote: "M4 12a8 8 0 0 1 16 0M7.5 12a4.5 4.5 0 0 1 9 0M12 12v.01M12 12v8",
  term: "M4 5h16v14H4zM8 10l3 2-3 2M13 14h4",
  cfg: "M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4",
  admin: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  more: "M5 12h.01M12 12h.01M19 12h.01", sun: "M12 4V2M12 22v-2M4 12H2M22 12h-2M5.6 5.6 4.2 4.2M19.8 19.8l-1.4-1.4M5.6 18.4l-1.4 1.4M19.8 4.2l-1.4 1.4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8",
  moon: "M20 14.5A8 8 0 1 1 9.5 4 6.5 6.5 0 0 0 20 14.5z", out: "M10 4H5v16h5M15 8l4 4-4 4M19 12H9", refresh: "M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7",
  net: "M4 6h16v4H4zM4 14h16v4H4zM8 8h.01M8 16h.01M12 10v4", radar: "M12 12l6-6M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5M12 12h.01", clock: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 8v4l3 2",
  plus: "M12 5v14M5 12h14", fit: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5", close: "M6 6l12 12M18 6 6 18", dl: "M12 4v11M7 11l5 5 5-5M5 20h14",
  tv: "M2 5h20v13H2zM8 21h8M12 18v3", palette: "M12 3a9 9 0 1 0 0 18h1.5a2.5 2.5 0 0 0 0-5H12a2 2 0 0 1 0-4h4a5 5 0 0 0 0-10z",
  key: "M15 7a4 4 0 1 0-3.5 5.9L4 20.5V22h3v-2h2v-2h2l1.6-1.6A4 4 0 0 0 15 7z", inv: "M12 3l9 4.5-9 4.5-9-4.5zM3 12l9 4.5 9-4.5M3 16.5l9 4.5 9-4.5",
  soc: "M12 3l8 3.5v5.5c0 4.6-3.3 8.1-8 9.5-4.7-1.4-8-4.9-8-9.5V6.5L12 3zM7.5 12h2.2l1.3-3 1.8 6 1.2-3h2.5",
  socmon: "M3 4h18v12H3zM8 20h8M12 16v4M6.5 10.5h2.2l1.3-3 1.8 5.5 1.3-2.5h4.4",
  socana: "M12 3l7.5 3.2v5c0 4.4-3.1 7.7-7.5 9.1-4.4-1.4-7.5-4.7-7.5-9.1v-5L12 3zM9.2 11.6l2 2 3.8-4",
  trash: "M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v6M14 11v6",
  prev: "M15 6l-6 6 6 6", next: "M9 6l6 6-6 6", play: "M8 5l11 7-11 7V5z", pause: "M7 5h3v14H7zM14 5h3v14h-3z", info: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7.4v1.4M12 11v6", print: "M7 9V4h10v5M7 18H4V9h16v9h-3M7 14h10v6H7z",
};
const ic = n => raw(`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${ICON[n] || ""}"/></svg>`);

/* Opened as http://<server IP>, a browser has no clipboard API (only localhost and HTTPS get it). Copy buttons then use the older way. */
if (!navigator.clipboard) Object.defineProperty(navigator, "clipboard", { value: {
  writeText: s => new Promise((ok, bad) => {
    const a = document.createElement("textarea"), had = document.activeElement; a.value = s; a.setAttribute("readonly", ""); a.style.cssText = "position:fixed;top:0;left:0;opacity:0";
    ($$(".modal").at(-1) || document.body).append(a); a.select(); const done = document.execCommand("copy"); a.remove(); had?.focus?.(); done ? ok() : bad(new Error("Copy failed"));
  }),
  readText: () => Promise.reject(new Error("Reading the clipboard needs HTTPS")),
} });

/* ---------- api ---------- */
let busy = 0; // requests in flight: the bar under the top edge shows when one takes longer than a moment
const flying = new Map();
async function api(path, opt) {
  busy++; setTimeout(() => { if (busy) document.body.classList.add("busy") }, 300);
  try { return await api0(path, opt) } finally { if (--busy <= 0) { busy = 0; document.body.classList.remove("busy") } }
}
async function api0(path, opt = {}) {
  const o = { method: opt.method || "GET", credentials: "same-origin", headers: { "X-NODE": "1" } };
  if (opt.body !== undefined) { o.body = JSON.stringify(opt.body); o.headers["Content-Type"] = "application/json" }
  if (o.method === "GET") {  // several parts of one screen ask for the same thing at the same moment: one request, and each gets a copy of its own
    let p = flying.get(path);
    if (!p) { p = fetch("/api" + path, o).then(async r => ({ r, body: await r.text() })); flying.set(path, p); p.catch(() => { }).finally(() => { if (flying.get(path) === p) flying.delete(path) }) }
    const { r, body } = await p; return answer(path, r, async () => body, async () => JSON.parse(body));
  }
  flying.clear();  // what was asked before this change may come back without it
  const r = await fetch("/api" + path, o).finally(() => flying.clear());
  return answer(path, r, () => r.text(), () => r.json());
}
async function answer(path, r, text, json) {
  if (r.status === 401 && path !== "/login") { showLogin(); throw new Error("Not signed in") }
  if (!r.ok) { let m = r.statusText; try { const j = await json(); m = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail) } catch { } throw new Error(m) }
  const ct = r.headers.get("content-type") || "";
  return ct.includes("json") ? json() : text();
}
const post = (p, b = {}) => api(p, { method: "POST", body: b });
function toast(msg, err) { const d = document.createElement("div"); d.className = "toast" + (err ? " err" : ""); d.textContent = msg; $("#toasts").append(d); setTimeout(() => d.remove(), err ? 6000 : 3200) }
const fail = e => toast(e.message || String(e), true);
function modal(content) {
  const m = document.createElement("div"); m.className = "modal";
  m.innerHTML = `<div class="box" role="dialog" aria-modal="true">${val(content)}</div>`;
  m.addEventListener("click", e => { if (e.target === m) m.remove() });
  document.body.append(m); return m;
}
function drawer(content) {
  const m = modal(content);
  m.classList.add("drawer");
  return m;
}
document.addEventListener("keydown", e => { if (e.key === "Escape") { const ms = $$(".modal"); if (ms.length) ms.at(-1).remove() } });
const safeHref = u => /^https?:\/\//i.test(String(u || "").trim()) ? String(u).trim() : "";
/* prompt() replacement: browser prompts are blocked in embedded browsers and some phones. Resolves with the text, or null when cancelled. */
const ask = (label, val = "") => new Promise(res => {
  const m = modal(html`<form id="ask"><label class="f"><span>${label}</span><input name="v" value="${val}" autocomplete="off"></label><div class="row" style="justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">OK</button></div></form>`);
  const i = $("input", m); i.focus(); i.select(); let done = false;
  $("#ask", m).onsubmit = e => { e.preventDefault(); done = true; m.remove(); res(i.value) };
  new MutationObserver((_, o) => { if (!m.isConnected) { o.disconnect(); if (!done) res(null) } }).observe(document.body, { childList: true });
});
const askCred = (name) => new Promise(res => {
  const m = modal(html`<h3>SSH ${name}</h3><p class="mute sm">${t("No SSH credential is stored for this device. Type one for this session. It is sent once and never saved.")}</p><form id="ac"><label class="f"><span>${t("Username")}</span><input name="username" autocomplete="off" required></label>
    <label class="f"><span>${t("Password")}</span><input name="password" type="password" autocomplete="off"></label><div class="row" style="justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Connect")}</button></div></form>`);
  $("input", m).focus(); let done = false;
  $("#ac", m).onsubmit = e => { e.preventDefault(); done = true; const d = Object.fromEntries(new FormData(e.target)); m.remove(); res(d) };
  new MutationObserver((_, o) => { if (!m.isConnected) { o.disconnect(); if (!done) res(null) } }).observe(document.body, { childList: true });
});
const closeModal = () => $$(".modal").forEach(m => m.remove());
const confirmBox = (msg, ok) => { const m = modal(html`<p>${msg}</p><div class="row" style="justify-content:flex-end"><button class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn dng" id="cfok">${t("Confirm")}</button></div>`); $("#cfok", m).onclick = () => { m.remove(); ok() } };

/* ---------- analysis text (server sends codes) ---------- */
function ax(it) {
  if (!it) return "";
  const tb = S.i18n || {}; let s = (tb[S.lang] || {})[it.code] || (tb.en || {})[it.code] || it.code;
  return s.replace(/\{(\w+)\}/g, (m, k) => (it.p && it.p[k] != null) ? it.p[k] : m);
}
function analysis(a) {
  if (!a || (!a.cause && !(a.evidence || []).length)) return html`<div class="an mute">${t("No analysis yet. It appears after the next poll.")}</div>`;
  const imp = a.impact || {};
  return html`<div class="an">
    ${a.cause ? html`<div class="cause">${t("Probable cause")}: ${ax(a.cause)} <span class="mute sm">(${Math.round((a.confidence || 0) * 100)}%)</span></div><div class="meter" style="margin-bottom:10px"><i style="width:${Math.round((a.confidence || 0) * 100)}%"></i></div>` : ""}
    ${(a.evidence || []).length ? html`<h4>${t("Evidence")}</h4><ul>${a.evidence.map(e => html`<li>${ax(e)}</li>`)}</ul>` : ""}
    ${(a.actions || []).length ? html`<h4>${t("Suggested actions")}</h4><ul>${a.actions.map(e => html`<li>${ax(e)}</li>`)}</ul>` : ""}
    ${imp.devices ? html`<h4>${t("Impact")}</h4><div class="sm">${imp.devices} ${t("device(s)")}${imp.names ? ": " + imp.names.slice(0, 8).join(", ") + (imp.names.length > 8 ? "…" : "") : ""}</div>` : ""}
  </div>`;
}

/* ---------- charts & dial gauges ---------- */
function gauge(v, label, w = 80, c = 92) {
  return dialGauge(v, label, { max: 100, unit: "%", warn: w, crit: c });
}
function dialGauge(v, label, o = {}) {
  const max = o.max || 100, unit = o.unit ?? "%", w = o.warn ?? max * 0.75, c = o.crit ?? max * 0.9;
  const cx = 100, cy = 96, r = 74, a0 = 145, sweep = 250;
  const pt = deg => { const rad = deg * Math.PI / 180; return [cx + r * Math.cos(rad), cy + r * Math.sin(rad)] };
  const arc = (f1, f2) => {
    const p1 = pt(a0 + f1 * sweep), p2 = pt(a0 + f2 * sweep), lg = (f2 - f1) * sweep > 180 ? 1 : 0;
    return `M${p1[0].toFixed(1)} ${p1[1].toFixed(1)}A${r} ${r} 0 ${lg} 1 ${p2[0].toFixed(1)} ${p2[1].toFixed(1)}`;
  };
  const pct = v == null ? null : Math.max(0, Math.min(1, v / max));
  const col = pct == null ? "var(--mute)" : v >= c ? "var(--red)" : v >= w ? "var(--amber)" : "var(--green)";
  const ang = pct == null ? a0 : a0 + pct * sweep;
  const tip = pt(ang), np = [cx + (r - 16) * Math.cos(ang * Math.PI / 180), cy + (r - 16) * Math.sin(ang * Math.PI / 180)];
  const txt = v == null ? t("No data") : (unit === "%" ? Math.round(v) + "%" : num(v, v < 10 ? 1 : 0) + (unit ? " " + unit : ""));
  return html`<div class="dial"><svg viewBox="0 0 200 132">
    <path d="${arc(0, 1)}" fill="none" stroke="var(--bg3)" stroke-width="14" stroke-linecap="round"/>
    ${pct == null ? "" : html`<path d="${arc(0, Math.min(1, w / max))}" fill="none" stroke="color-mix(in srgb,var(--green) 26%,transparent)" stroke-width="14" stroke-linecap="round"/>
    <path d="${arc(Math.min(1, w / max), Math.min(1, c / max))}" fill="none" stroke="color-mix(in srgb,var(--amber) 30%,transparent)" stroke-width="14"/>
    <path d="${arc(Math.min(1, c / max), 1)}" fill="none" stroke="color-mix(in srgb,var(--red) 32%,transparent)" stroke-width="14" stroke-linecap="round"/>`}
    ${pct != null && pct > 0 ? html`<path d="${arc(0, pct)}" fill="none" stroke="${col}" stroke-width="14" stroke-linecap="round"/>` : ""}
    ${pct != null ? html`<line x1="${cx}" y1="${cy}" x2="${np[0].toFixed(1)}" y2="${np[1].toFixed(1)}" stroke="var(--ink)" stroke-width="2.5" stroke-linecap="round"/><circle cx="${cx}" cy="${cy}" r="5" fill="var(--ink)"/>` : ""}
    <text x="${cx}" y="128" text-anchor="middle" font-size="${v == null ? 15 : 21}" class="dval" style="fill:${col}">${txt}</text>
  </svg><div class="dlbl">${label}</div></div>`;
}

/* ---------- reusable table enhancements: sorting, column chooser, pagination ---------- */
function enhanceTable(tbl, opts = {}) {
  if (!tbl || !tbl.tHead || !tbl.tBodies[0]) return;
  const ths = [...tbl.tHead.rows[0].cells], tb = tbl.tBodies[0], allRows = [...tb.rows];
  const key = opts.id ? "node.cols." + opts.id : "";
  const parseVal = s => {
    const t = String(s || "").trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return t.split(".").reduce((a, b) => a * 256 + +b, 0);
    const bm = t.match(/^([\d.,]+)\s*(bps|kbps|Mbps|Gbps|Tbps|kbit\/s|Mbit\/s|Gbit\/s)$/i);
    if (bm) { const mul = { bps: 1, kbps: 1e3, "kbit/s": 1e3, mbps: 1e6, "mbit/s": 1e6, gbps: 1e9, "gbit/s": 1e9, tbps: 1e12 }[bm[2].toLowerCase()] || 1; return parseFloat(bm[1].replace(",", ".")) * mul }
    const nm = t.match(/^-?[\d.,]+%?/);
    if (nm && nm[0].length >= t.length - 3) { const n = parseFloat(nm[0].replace(",", ".")); if (!isNaN(n)) return n }
    return t.toLowerCase();
  };
  let curRows = allRows, page = 0, pageSize = opts.pageSize || 0, sortCol = -1, sortDir = 1;
  const renderPage = () => {
    const start = pageSize ? page * pageSize : 0, end = pageSize ? start + pageSize : curRows.length;
    tb.innerHTML = "";
    curRows.slice(start, end).forEach(r => tb.append(r));
    if (pager) {
      const pages = Math.max(1, Math.ceil(curRows.length / pageSize));
      pager.hidden = curRows.length <= pageSize;
      pager.innerHTML = `<span>${curRows.length ? start + 1 : 0}–${Math.min(end, curRows.length)} / ${curRows.length}</span>
        <span class="row sm"><button class="btn sm" id="pgP" ${page <= 0 ? "disabled" : ""}>‹</button><span>${page + 1} / ${pages}</span><button class="btn sm" id="pgN" ${page >= pages - 1 ? "disabled" : ""}>›</button></span>`;
      $("#pgP", pager).onclick = () => { if (page > 0) { page--; renderPage() } };
      $("#pgN", pager).onclick = () => { if (page < pages - 1) { page++; renderPage() } };
    }
  };
  ths.forEach((th, idx) => {
    if (th.classList.contains("chk") || !th.textContent.trim()) return;
    th.classList.add("sort");
    th.onclick = () => {
      sortDir = sortCol === idx ? -sortDir : 1; sortCol = idx;
      ths.forEach(x => x.classList.remove("asc", "desc"));
      th.classList.add(sortDir === 1 ? "asc" : "desc");
      curRows = [...allRows].sort((a, b) => {
        const av = parseVal(a.cells[idx]?.textContent), bv = parseVal(b.cells[idx]?.textContent);
        if (typeof av === "number" && typeof bv === "number") return (av - bv) * sortDir;
        return String(av).localeCompare(String(bv), undefined, { numeric: true }) * sortDir;
      });
      page = 0; renderPage();
    };
  });
  let pager = null;
  if (pageSize && allRows.length > pageSize) {
    pager = document.createElement("div"); pager.className = "pager";
    tbl.closest(".tw")?.append(pager);
    renderPage();
  }
  if (opts.columns && tbl.closest(".tw")) {
    let hidden = [];
    try { hidden = JSON.parse(localStorage.getItem(key) || "[]") } catch { }
    const applyCols = () => {
      ths.forEach((th, i) => {
        const h = hidden.includes(i);
        th.style.display = h ? "none" : "";
        allRows.forEach(r => { if (r.cells[i]) r.cells[i].style.display = h ? "none" : "" });
      });
    };
    const bar = document.createElement("div"); bar.className = "ttools";
    bar.innerHTML = `<div class="colpick right"><button type="button" class="btn sm" id="cpb">${esc(t("Columns"))} ▾</button><div class="ddm" id="cpm" hidden></div></div>`;
    tbl.closest(".tw").before(bar);
    const cpm = $("#cpm", bar);
    cpm.innerHTML = ths.map((th, i) => th.textContent.trim() ? `<label><input type="checkbox" data-ci="${i}" ${hidden.includes(i) ? "" : "checked"}> ${esc(th.textContent.trim())}</label>` : "").join("");
    $("#cpb", bar).onclick = e => { e.stopPropagation(); cpm.hidden = !cpm.hidden };
    document.addEventListener("click", () => { if (cpm.isConnected) cpm.hidden = true }, { passive: true });
    cpm.onclick = e => e.stopPropagation();
    $$("[data-ci]", cpm).forEach(cb => cb.onchange = () => {
      const i = +cb.dataset.ci;
      hidden = cb.checked ? hidden.filter(x => x !== i) : [...new Set([...hidden, i])];
      if (key) try { localStorage.setItem(key, JSON.stringify(hidden)) } catch { }
      applyCols();
    });
    if (hidden.length) applyCols();
  }
}
let chartId = 0;
function chartSvg(pts, o = {}) {
  const W = 600, H = o.h || 170, pl = 36, pb = 20, pt = 8, pr = 6;
  if (!pts.length) return html`<div class="empty">${t("No data yet")}</div>`;
  const xs = pts.map(p => +new Date(p.t)), ys = pts.map(p => p.v);
  let mx = o.max ?? Math.max(...ys) * 1.15, mn = o.min ?? 0; if (mx <= mn) mx = mn + 1;
  const x = v => pl + (v - xs[0]) / ((xs.at(-1) - xs[0]) || 1) * (W - pl - pr), y = v => pt + (1 - (v - mn) / (mx - mn)) * (H - pt - pb);
  const line = pts.map((p, i) => (i ? "L" : "M") + x(xs[i]).toFixed(1) + " " + y(p.v).toFixed(1)).join("");
  const area = line + `L${x(xs.at(-1)).toFixed(1)} ${H - pb}L${x(xs[0]).toFixed(1)} ${H - pb}Z`;
  const fmt = o.fmt || (v => num(v, v < 10 ? 1 : 0)), id = "g" + (++chartId);
  const grid = [0, .5, 1].map(f => { const v = mn + (mx - mn) * f; return `<line x1="${pl}" x2="${W - pr}" y1="${y(v)}" y2="${y(v)}"/><text x="${pl - 5}" y="${y(v) + 3}" text-anchor="end">${esc(fmt(v))}</text>` }).join("");
  const tk = [0, .5, 1].map(f => { const ts = xs[0] + (xs.at(-1) - xs[0]) * f; return `<text x="${x(ts)}" y="${H - 5}" text-anchor="${f == 0 ? "start" : f == 1 ? "end" : "middle"}">${new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}</text>` }).join("");
  const data = esc(JSON.stringify({ x: xs, y: ys, W, pl, pr, unit: o.unit || "" }));
  return raw(`<div class="chart" data-chart="${data}" data-fmt="${o.bps ? "bps" : ""}"><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="height:${H}px"><defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${o.color || "var(--teal)"}" stop-opacity=".35"/><stop offset="1" stop-color="${o.color || "var(--teal)"}" stop-opacity="0"/></linearGradient></defs><g class="grid">${grid}</g>${tk}<path d="${area}" fill="url(#${id})"/><path d="${line}" fill="none" stroke="${o.color || "var(--teal)"}" stroke-width="2" vector-effect="non-scaling-stroke"/></svg></div>`);
}

/* ---------- shell ---------- */
/* Three groups follow the work: watch (Monitor), act (Operate), keep the records (Manage). Every page has exactly one place. */
const NAV = [
  ["overview", "Dashboard", "grid", "overview", ""],
  ["alerts", "Alerts", "bell", "alerts", "Monitor"],
  ["devices", "Devices", "dev", "devices", "Monitor"],
  ["network", "Network", "map", "geomap", "Monitor"],
  ["security", "Security", "soc", "soc", "Monitor"],
  ["access", "Remote Access", "term", "ssh", "Operate"],
  ["configure", "Configuration", "cfg", "configure", "Operate"],
  ["shift", "Shift", "shift", "handover", "Operate"],
  ["sites", "Inventory", "inv", "sites", "Manage"],
  ["reports", "Reports", "dl", "reports", "Manage"],
  ["admin", "Administration", "admin", "admin", "Manage"],
];
const RANGES = [[15, "15 min"], [60, "1 h"], [360, "6 h"], [1440, "24 h"], [10080, "7 d"], [43200, "30 d"]], RANGE_PAGES = ["siem", "traffic", "ifaces", "overview"];
NODE.range = (() => { try { return +localStorage.getItem("node.range") || 1440 } catch { return 1440 } })();
const TABS = {
  alerts: [["alerts", "Active Alerts"], ["insights", "Insights"], ["maintenance", "Maintenance"]],
  devices: [["devices", "Devices"], ["servers", "Servers"], ["apps", "Applications"], ["discovery", "Discovery"]],
  network: [["geomap", "Branch Map"], ["topology", "Topology"], ["path", "Find a Device"], ["ifaces", "Interfaces"], ["traffic", "Traffic"], ["clients", "Clients"], ["wifi", "Wireless"]],
  security: [["soc", "SOC Monitoring"], ["socanalyst", "Threat Analyst"], ["epp", "Endpoint Protection"], ["siem", "Event Logs"], ["siemrules", "Detection Rules"]],
  access: [["ssh", "SSH Console"], ["desktop", "Remote Desktop"], ["remote", "Network Tools"], ["sshlog", "Session Audit"]],
  shift: [["handover", "Handover"], ["checks", "Daily Checks"], ["people", "Personnel"]],
  sites: [["sites", "Sites"], ["ipam", "IPAM"], ["cmdb", "CMDB"], ["services", "Services"], ["import", "Data Import"]],
  reports: [["reports", "Reports"], ["monthly", "Monthly report"], ["sla", "SLA Compliance"]],
};
/* a role lists the pages it may open (S.user.menus, "*" = all). Admin is for the admin level only. */
const menuOk = p => { const m = S.user.menus || ["*"]; return m.includes("*") || (p === "geomap" ? (m.includes("geomap") || m.includes("sites") || m.includes("topology")) : (p === "soc" || p === "socanalyst") ? (m.includes("soc") || m.includes("siem")) : m.includes(p === "device" ? "devices" : p === "sla" || p === "monthly" ? "reports" : p === "handover" ? "people" : p === "sshlog" ? "ssh" : p === "path" ? (m.includes("clients") ? "clients" : "topology") : p)) };
const tabOk = x => menuOk(x[0]) && (x[0] !== "import" || S.user.role === "admin");
const pagesOf = n => TABS[n[0]] ? TABS[n[0]].map(x => x[0]) : [n[3]];
const entryOk = n => n[0] === "admin" ? S.user.role === "admin" : pagesOf(n).some(menuOk);
const homeOf = n => pagesOf(n).find(menuOk) || n[3];
const navOf = p => p === "duty" ? "shift" : p === "device" ? "devices" : p === "map" ? "network" : (p === "utilities" || p === "reference") ? "access" : Object.keys(TABS).find(k => TABS[k].some(x => x[0] === p)) || p;
/* device classes: category -> roles, default service port that proves a device is alive when it drops ping */
const CATS = { network: ["interchange", "edge", "management", "core", "distribution", "gate", "access", "firewall", "router", "ap", "other"], pc: ["pc", "server"], cctv: ["camera", "nvr"], iot: ["sensor", "gateway", "controller"], other: ["other"] };
const CAT_PORT = { pc: 3389, cctv: 554, iot: 1883 };
const BOTTOM = ["overview", "alerts", "devices", "network"];
let alertCount = 0;

function setTheme(th) {
  S.theme = th; lsSet(NODE.modeKey(), th);
  const eff = NODE.modeOf(th);
  document.documentElement.dataset.theme = eff;
  $('meta[name=theme-color]')?.setAttribute("content", eff === "light" ? "#f3f6fa" : "#0b0f14");
  const tb = $('[data-act="theme"]');
  if (tb) tb.innerHTML = ic(eff === "light" ? "moon" : "sun").s;
}
function setDensity(d) {
  S.density = d || "normal"; lsSet("node.density", S.density);
  if (S.density === "normal") delete document.documentElement.dataset.density;
  else document.documentElement.dataset.density = S.density;
}
function setAccent(a, hex) {
  S.accent = a || "blue"; lsSet("node.accent", S.accent); if (S.skin && S.skin !== "default") return;  // an accent belongs to the Default theme
  const st = document.documentElement.style;
  if (S.accent === "custom" && /^#[0-9a-f]{6}$/i.test(hex || S.boot.custom_accent_hex || "")) {
    const h = hex || S.boot.custom_accent_hex;
    delete document.documentElement.dataset.accent;
    st.setProperty("--teal", h);
    st.setProperty("--cyan", h);
    st.setProperty("--accent", `linear-gradient(135deg, ${h} 0%, color-mix(in srgb, ${h} 78%, #000) 100%)`);
    st.setProperty("--side-act", `color-mix(in srgb, ${h} 18%, transparent)`);
  } else {
    st.removeProperty("--teal"); st.removeProperty("--cyan"); st.removeProperty("--accent"); st.removeProperty("--side-act");
    if (S.accent === "blue") delete document.documentElement.dataset.accent;
    else document.documentElement.dataset.accent = S.accent;
  }
}
function brandUrl(slot, fallback) {
  const v = S.boot?.brand_logos?.[slot];
  return v ? `/api/brand/${slot}?v=${v}` : fallback;
}
function applyBranding() {
  const b = S.boot || {};
  document.title = b.app_title || "NODE";
  const sb = b.sidebar_style || "dark";
  if (sb === "dark") delete document.documentElement.dataset.sidebar;
  else document.documentElement.dataset.sidebar = sb;
  const rad = String(b.ui_radius || "10");
  if (rad === "10") delete document.documentElement.dataset.radius;
  else document.documentElement.dataset.radius = rad;
  const fav = brandUrl("favicon", "/static/favicon.svg");
  $$('link[rel="icon"]').forEach(l => { l.href = fav });
  if (S.accent === "custom" || (!lsGet("node.accent") && b.default_accent === "custom")) {
    setAccent("custom", b.custom_accent_hex);
  }
}
function setLang(l) { S.lang = l; lsSet("node.lang.v2", l); document.documentElement.lang = l }
NODE.onLogout = [];
let _clkTimer = null, _lastCrit = -1, _alarmOn = false;
function _beep() {
  try {
    const ac = new (window.AudioContext || window.webkitAudioContext)();
    const o = ac.createOscillator(), g = ac.createGain();
    o.type = "sine"; o.frequency.value = 880; g.gain.value = 0.08;
    o.connect(g); g.connect(ac.destination); o.start(); o.stop(ac.currentTime + 0.18);
  } catch { }
}
function showLogin() {
  clearInterval(NODE.timer); clearInterval(_clkTimer); _clkTimer = null;
  document.body.classList.remove("wallboard"); $("#wbBar")?.remove(); $("#wbTop")?.remove();
  try { NODE.cleanup?.() } catch { } NODE.cleanup = null;
  NODE.onLogout.forEach(fn => { try { fn() } catch { } });
  NODE.F = {}; S.sites = []; S.siteInit = false; S.metaAt = 0; S.user = null;
  closeModal();
  const appTtl = S.boot.app_title || "NODE";
  const org = S.boot.org_name || "IT Operation Center";
  const sub = S.boot.login_subtitle || "";
  const isId = S.lang === "id";
  const bgUrl = S.boot?.brand_logos?.login_bg ? brandUrl("login_bg", "") : "";
  const effTh = document.documentElement.dataset.theme === "light" ? "light" : "dark";
  $("#app").innerHTML = html`<div class="login">
    ${bgUrl ? html`<div class="login-bg" style="background-image:url('${bgUrl}')"></div>` : ""}
    <button type="button" class="login-th" data-act="theme" title="${t("Theme")}">${ic(effTh === "light" ? "moon" : "sun")}</button>
    <div class="login-wrap">
      <section class="login-panel login-hero">
        <div>
          <div class="login-eyebrow">${org}</div>
          <h2>${isId ? "Satu layar untuk seluruh jaringan" : "One screen for every node"}</h2>
          <p class="login-sub">${sub || (isId ? "Platform operasi jaringan terpusat untuk memantau, mendiagnosa, dan mengamankan seluruh infrastruktur." : "Centralized network operations platform to monitor, diagnose, and secure your entire infrastructure.")}</p>
        </div>
        <div class="login-tags">
          <span>Monitoring</span><span>Topology</span><span>SSH</span><span>SIEM</span>
        </div>
      </section>
      <form class="login-panel login-form" id="lf">
        <div class="login-brand">
          <img class="lg-l" src="${brandUrl("logo_light", "/static/logo-full.svg")}" alt="${appTtl}">
          <img class="lg-d" src="${brandUrl("logo_dark", "/static/logo-full-dark.svg")}" alt="${appTtl}">
          ${S.boot.org_name ? html`<div class="org">${S.boot.org_name}</div>` : ""}
          ${sub ? html`<div class="sub">${sub}</div>` : ""}
        </div>
        <label class="f"><span>${t("Username")}</span><input name="u" autocomplete="username" autofocus required></label>
        <label class="f"><span>${t("Password")}</span><div class="pw-wrap"><input id="lpw" name="p" type="password" autocomplete="current-password" required><button type="button" class="pw-tg" id="pwTg" aria-label="Show password"><svg viewBox="0 0 24 24"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div></label>
        <label class="f hide" id="l2fa"><span>${t("Authenticator 6-digit code (2FA)")}</span><input name="totp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="123456"></label>
        <button class="btn pri login-btn" type="submit">${t("Sign in")}</button>
        ${S.boot.oidc_enabled ? html`<a class="btn" href="/api/auth/oidc/login" style="width:100%;justify-content:center;min-height:40px;margin-top:8px">${ic("lock")} ${S.boot.oidc_label || t("Sign in with SSO")}</a>` : ""}
        <div class="login-foot">
          <div class="row"><span>v${S.boot.version || ""}</span><span>·</span><a href="#" data-act="lang">${S.lang === "en" ? "Bahasa Indonesia" : "English"}</a></div>
          <div>© ${new Date().getFullYear()} ${org}</div>
        </div>
      </form>
    </div>
  </div>`.s;
  $("#pwTg").onclick = () => {
    const inp = $("#lpw");
    const show = inp.type === "password";
    inp.type = show ? "text" : "password";
    $("#pwTg").innerHTML = show
      ? `<svg viewBox="0 0 24 24"><path d="M17.94 17.94A10.94 10.94 0 0 1 12 19c-7 0-11-7-11-7a21.8 21.8 0 0 1 5.06-5.94M9.9 4.24A10.94 10.94 0 0 1 12 5c7 0 11 7 11 7a21.8 21.8 0 0 1-3.17 4.49M1 1l22 22"/></svg>`
      : `<svg viewBox="0 0 24 24"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>`;
  };
  $("#lf").onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    try { await post("/login", { username: f.get("u"), password: f.get("p"), totp: f.get("totp") || "" }); await enter() }
    catch (er) {
      if (String(er.message || "") === "2FA_REQUIRED") {
        $("#l2fa").classList.remove("hide");
        $("#l2fa input").focus();
        toast(t("Enter the 6-digit code from your authenticator app"));
      } else fail(er);
    }
  };
}

async function enter() {
  S.user = await api("/me"); S.i18n = S.i18n || await api("/i18n");
  if (S.user.must_change) return forcePassword();
  render();
}
function forcePassword() {
  const m = modal(html`<h3>${t("Set a new password")}</h3><p class="mute sm">${t("The first sign-in needs a new password (at least 8 characters).")}</p>
    <label class="f"><span>${t("Current password")}</span><input id="p0" type="password"></label><label class="f"><span>${t("New password")}</span><input id="p1" type="password"></label>
    <button class="btn pri" id="pw">${t("Save")}</button>`);
  $("#pw", m).onclick = async () => { try { await post("/password", { old: $("#p0").value, new: $("#p1").value }); m.remove(); S.user.must_change = false; render() } catch (e) { fail(e) } };
}

function render() {
  const items = () => NAV.filter(entryOk);
  const initials = (S.user.full_name || S.user.username || "U").split(/\s+/).map(x => x[0]).join("").slice(0, 2).toUpperCase();
  const nv = n => {
    const subs = (TABS[n[0]] || []).map(x => t(x[1])).join(" ");
    return html`<button class="nv" data-nav="${homeOf(n)}" data-grp="${n[0]}" data-kw="${(t(n[1]) + " " + n[1] + " " + subs + " " + (TABS[n[0]] || []).map(x => x[0] + " " + x[1]).join(" ")).toLowerCase()}" title="${t(n[1])}">${ic(n[2])}<span>${t(n[1])}</span>${n[0] === "alerts" ? html`<b class="bd hide" id="bd1"></b>` : ""}</button>`;
  };
  const appTtl = S.boot.app_title || "NODE";
  const mini = lsGet("node.mini") === "1";
  const acts = html`<button class="btn sm wide-only" data-act="tv" title="${t("TV Mode")}" aria-label="${t("TV Mode")}">${ic("tv")}</button><button class="btn sm wide-only" data-act="full" title="${t("Full screen")}" aria-label="${t("Full screen")}">${ic("fit")}</button>`;
  const rng = html`<select id="rng" aria-label="${t("Time range")}" hidden>${RANGES.map(([m, l]) => html`<option value="${m}" ${m === NODE.range ? "selected" : ""}>${l}</option>`)}</select>`;
  const site = html`<select id="site" aria-label="${t("Site")}" class="hide-sm"></select>`;
  const user = html`<a class="btn sm bell" href="#/alerts" title="${t("Alerts")}" aria-label="${t("Alerts")}">${ic("bell")}<b class="bd hide" id="bd3"></b></a>${acts}
      <button class="btn sm" data-act="theme" title="${t("Light or dark")}" aria-label="${t("Light or dark")}">${ic(document.documentElement.dataset.theme === "light" ? "moon" : "sun")}</button>
      <div class="dd"><button class="uchip" id="ubtn" type="button"><span class="av">${initials}</span><span class="ut"><b>${S.user.full_name || S.user.username}</b><span>${S.user.role_label || t(S.user.role)}</span></span></button>
        <div class="ddm" id="umenu" hidden>
          <div style="padding:6px 10px 8px;border-bottom:1px solid var(--line);margin-bottom:4px">
            <div style="font-weight:600;font-size:calc(13px*var(--fs))">${S.user.full_name || S.user.username}</div>
            <div class="mute sm">@${S.user.username} · ${S.user.role_label || t(S.user.role)}${S.user.scope === "own" && S.user.site ? " · " + S.user.site : ""}</div>
          </div>
          <button type="button" data-act="appearance">${ic("palette")} ${t("Theme & Display")}</button>
          <button type="button" data-act="lang">${t("Language")}: <b>${S.lang.toUpperCase()}</b></button>
          ${S.user.role !== "viewer" ? html`<button type="button" data-act="myLogins">${ic("key")} ${t("My SSH / RDP logins")}</button>` : ""}
          ${S.user.via === "session" ? html`<button type="button" data-act="twofa">${ic("admin")} ${t("Two-Factor Auth (2FA)")}${S.user.totp_enabled ? html` <span class="chip c-up" style="margin-left:auto">ON</span>` : ""}</button>
            <button type="button" data-act="changePw">${ic("lock")} ${t("Change password")}</button>
            <button type="button" data-act="revokeAll">${ic("refresh")} ${t("Sign out other sessions")}</button>` : ""}
          <div class="sep"></div>
          <button type="button" data-act="logout" style="color:var(--red)">${ic("out")} ${t("Sign out")}</button>
        </div></div>`;
  const view = html`<div class="stabs" id="stabs"></div><main class="view" id="view"></main>`;
  const frame = NODE.frame({ nav: items().map(nv), rng, site, user, view, mini }) || html`<div class="shell${mini ? " mini" : ""}" id="shell"><nav class="rail" aria-label="Main">
    <div class="rail-hd"><div class="brand"><img class="b-ic" src="${brandUrl("favicon", "/static/logo.svg")}" alt="${appTtl}"><img class="b-l" src="${brandUrl("logo_light", "/static/brand-light.svg")}" alt="${appTtl}"><img class="b-d" src="${brandUrl("logo_dark", "/static/brand-dark.svg")}" alt="${appTtl}"></div></div>
    <div class="ssearch"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/></svg><input id="msearch" type="search" placeholder="${t("Search menu…")}" autocomplete="off"></div>
    ${items().map((n, i, a) => html`${n[4] && n[4] !== (a[i - 1] || [])[4] ? html`<div class="grp" data-ghead="${n[4]}">${t(n[4])}</div>` : ""}${nv(n)}`)}</nav>
    <button type="button" class="rail-tg" id="railTg" title="${t("Toggle sidebar")}"><svg viewBox="0 0 24 24"><path d="${mini ? "M9 6l6 6-6 6" : "M15 6l-6 6 6 6"}"/></svg></button>
    <div class="main"><header class="top"><h1 id="ttl"></h1><span class="sp"></span>${rng}${site}${user}</header>${view}</div></div>`;
  $("#app").innerHTML = html`${frame}
    <nav class="bnav" aria-label="Main">${BOTTOM.map(k => NAV.find(x => x[0] === k)).filter(entryOk).map(n => { const k = n[0]; return html`<button data-nav="${homeOf(n)}" data-grp="${k}">${ic(n[2])}${t(n[1])}${k === "alerts" ? html`<b class="bd hide" id="bd2"></b>` : ""}</button>` })}<button data-act="more">${ic("more")}${t("More")}</button></nav>`.s;
  $("#site").onchange = e => { S.site = e.target.value; S.metaAt = 0; try { localStorage.setItem("node.site", S.site) } catch { } route() };
  $("#rng").onchange = e => { NODE.range = +e.target.value; try { localStorage.setItem("node.range", NODE.range) } catch { } route() };
  if ($("#railTg")) $("#railTg").onclick = () => {
    const sh = $("#shell"), on = sh.classList.toggle("mini");
    lsSet("node.mini", on ? "1" : "0");
    $("#railTg").innerHTML = `<svg viewBox="0 0 24 24"><path d="${on ? "M9 6l6 6-6 6" : "M15 6l-6 6 6 6"}"/></svg>`;
    window.dispatchEvent(new Event("resize"));
  };
  $("#ubtn").onclick = e => { e.stopPropagation(); $("#umenu").hidden = !$("#umenu").hidden };
  document.addEventListener("click", () => { const m = $("#umenu"); if (m) m.hidden = true }, { passive: true });
  if ($("#msearch")) $("#msearch").oninput = e => {
    const q = e.target.value.trim().toLowerCase();
    $$(".rail .nv").forEach(b => { b.style.display = (!q || b.dataset.kw.includes(q)) ? "" : "none" });
    $$(".rail .grp").forEach(g => { g.style.display = q ? "none" : "" });
  };
  if ($("#msearch")) $("#msearch").onkeydown = e => {  // Enter opens the page that matches, not only the first page of its section
    const q = e.target.value.trim().toLowerCase();
    if (e.key !== "Enter" || !q) return;
    const all = items().flatMap(n => TABS[n[0]] ? TABS[n[0]].filter(tabOk) : [[n[3], n[1]]]);
    const hit = all.find(x => (t(x[1]) + " " + x[1] + " " + x[0]).toLowerCase().includes(q)) || items().filter(n => (t(n[1]) + " " + n[1]).toLowerCase().includes(q)).map(n => [homeOf(n)])[0];
    if (hit) { e.target.value = ""; e.target.oninput({ target: e.target }); e.target.blur(); location.hash = "#/" + hit[0] }
  };
  const tickClk = () => {
    const el = $("#clk"), wb = $("#wbClk");
    const s = new Date().toLocaleTimeString("en-GB", { hour12: false });
    if (el) el.textContent = s;
    if (wb) wb.textContent = s;
    NODE.tickClock();
  };
  clearInterval(_clkTimer); tickClk(); _clkTimer = setInterval(tickClk, 1000);
  route();
}

function setBadge(n) { alertCount = n;["bd1", "bd2", "bd3"].forEach(i => { const b = $("#" + i); if (b) { b.textContent = n; b.classList.toggle("hide", !n) } }) }
let _routeSeq = 0;
function parseHash() { const h = location.hash.replace(/^#\/?/, ""), [p, q] = h.split("?"); const [page, ...arg] = (p || "overview").split("/"); return { page, arg, q: new URLSearchParams(q || "") } }
async function route() {
  if (!S.user) return;
  const seq = ++_routeSeq;
  clearInterval(NODE.timer); try { NODE.cleanup?.() } catch { } NODE.cleanup = null;
  const r = parseHash(), key = NODE.pages[r.page] ? r.page : "overview", nav = navOf(key);
  if (key !== "admin" && !menuOk(key)) { const h = NAV.filter(entryOk).map(homeOf)[0]; if (h && h !== r.page) { location.hash = "#/" + h; return } }
  $$("[data-grp]").forEach(b => b.classList.toggle("on", b.dataset.grp === nav));
  const n = NAV.find(x => x[0] === nav), tb = TABS[nav];
  const visibleTabs = tb ? tb.filter(tabOk) : [];
  const sub = visibleTabs.find(([k]) => k === key);
  $("#ttl").textContent = key === "device" ? `${t("Devices")} › ${t("Device")}` : (sub && sub[1] !== (n && n[1]) ? `${t(n[1])} › ${t(sub[1])}` : t(n ? n[1] : "Overview"));
  $("#stabs").innerHTML = visibleTabs.length ? visibleTabs.map(([k, l]) => `<a href="#/${k}" class="${k === key || (key === "device" && k === "devices") ? "on" : ""}">${esc(t(l))}</a>`).join("") : ""; $("#stabs").hidden = !visibleTabs.length;
  $("#stabs .on")?.scrollIntoView({ inline: "center", block: "nearest" });
  $("#rng").hidden = !RANGE_PAGES.includes(key);
  NODE.onRoute(key, nav, r);
  const host = $("#view");
  const v = document.createElement("div");
  v.innerHTML = `<div class="skel-wrap"><div class="skel-row"><div class="skel" style="height:78px"></div><div class="skel" style="height:78px"></div><div class="skel" style="height:78px"></div><div class="skel" style="height:78px"></div></div><div class="skel" style="height:260px"></div></div>`;
  host.replaceChildren(v);
  try {
    if (!S.metaAt || Date.now() - S.metaAt > 20000 || key === "overview") {
      const s = await api("/overview");
      if (seq !== _routeSeq || !v.isConnected) return;
      S.sites = s.sites; S.metaAt = Date.now();
      if (!S.siteInit) {
        S.siteInit = true; let st = null; try { st = localStorage.getItem("node.site") } catch { }
        S.site = st !== null && (st === "" || s.sites.includes(st)) ? st : (s.sites.find(x => /^HO\b/i.test(x)) || "");
      }
      const crit = s.alerts.critical || 0;
      if (_alarmOn && _lastCrit >= 0 && crit > _lastCrit) _beep();
      _lastCrit = crit;
      setBadge(crit + (s.alerts.warning || 0));
      const sel = $("#site"); if (sel) {
        if (S.user.scope === "own") {
          S.site = S.user.site || "";
          sel.innerHTML = `<option value="${esc(S.site)}" selected>${esc(S.site || "-")}</option>`;
          sel.disabled = true;
        } else {
          sel.disabled = false;
          sel.innerHTML = `<option value="">${esc(t("All sites (summary)"))}</option>` + s.sites.map(x => `<option ${x === S.site ? "selected" : ""}>${esc(x)}</option>`).join("");
        }
      }
    }
    if (seq !== _routeSeq || !v.isConnected) return;
    await NODE.pages[key](v, r);
  } catch (e) { if (S.user && seq === _routeSeq && v.isConnected) { v.innerHTML = html`<div class="empty">${e.message}<div style="margin-top:10px"><button class="btn sm" data-act="retry">${t("Retry")}</button></div></div>`.s } }
}
function every(sec, fn) {
  clearInterval(NODE.timer);
  const seq = _routeSeq;
  NODE.timer = setInterval(() => { if (!document.hidden && seq === _routeSeq) fn().catch(() => { }) }, sec * 1000);
}

/* ---------- global actions (event delegation) ---------- */
NODE.ACT.lang = () => { setLang(S.lang === "en" ? "id" : "en"); S.user ? render() : showLogin() };
/* A wall display is always dark and scales with the screen, whatever theme and window the account uses */
NODE.wall = (on, el, base) => {
  const r = document.documentElement;
  if (on && r.dataset.wall === undefined) { r.dataset.wall = r.dataset.theme; r.dataset.theme = "dark" }  // the theme's own dark colours
  if (!on && r.dataset.wall !== undefined) { r.dataset.theme = r.dataset.wall; delete r.dataset.wall }
  if (el && base) { const z = on && innerWidth > 1000 ? Math.min(innerWidth / base[0], innerHeight / base[1]) : 1; el.style.zoom = z === 1 ? "" : z; el.style.width = on && z !== 1 ? `${innerWidth / z}px` : ""; el.style.height = on && z !== 1 ? `${innerHeight / z}px` : "" }
};
NODE.ACT.theme = () => { setTheme(NODE.modeOf(S.theme) === "light" ? "dark" : "light"); NODE.onRoute() };
NODE.ACT.full = () => { document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen?.().catch(() => toast(t("This browser does not allow full screen here. Press F11."), true)) };
NODE.ACT.logout = async () => { await post("/logout").catch(() => { }); showLogin() };
NODE.ACT.retry = () => route();
NODE.ACT.myLogins = () => NODE.myLogins?.("ssh");
NODE.ACT.changePw = () => {
  const m = modal(html`<h3>${t("Change password")}</h3>
    <label class="f"><span>${t("Current password")}</span><input id="cp0" type="password" autocomplete="current-password"></label>
    <label class="f"><span>${t("New password")}</span><input id="cp1" type="password" autocomplete="new-password"></label>
    <div class="row" style="justify-content:flex-end"><button class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri" id="cpok">${t("Save")}</button></div>`);
  $("#cp0", m).focus();
  $("#cpok", m).onclick = async () => { try { await post("/password", { old: $("#cp0", m).value, new: $("#cp1", m).value }); m.remove(); toast(t("Password updated")) } catch (e) { fail(e) } };
};
NODE.ACT.revokeAll = () => confirmBox(t("Sign out all other browsers and devices logged into your account?"), async () => {
  await post("/me/revoke-sessions");
  toast(t("All other sessions signed out"));
});
NODE.ACT.twofa = async () => {
  if (S.user.totp_enabled) {
    const m = modal(html`<h3>${t("Two-Factor Authentication (2FA)")}</h3>
      <p class="sm">${chip("up", "Enabled")} ${t("Your account is protected with a 6-digit TOTP authenticator app.")}</p>
      <label class="f" style="margin-top:12px"><span>${t("Current password (required to disable)")}</span><input id="t2p" type="password" autocomplete="current-password"></label>
      <div class="row" style="justify-content:flex-end"><button class="btn" data-act="closeModal">${t("Close")}</button><button class="btn dng" id="t2off">${t("Disable 2FA")}</button></div>`);
    $("#t2off", m).onclick = async () => {
      try { await post("/me/2fa/disable", { password: $("#t2p", m).value }); S.user.totp_enabled = false; m.remove(); toast(t("2FA disabled")); render() } catch (e) { fail(e) }
    };
    return;
  }
  const s = await post("/me/2fa/setup");
  const m = modal(html`<h3>${t("Enable Two-Factor Authentication (2FA)")}</h3>
    <p class="mute sm">${t("Add this secret key to Google Authenticator, Authy, 1Password, or Microsoft Authenticator, then enter the 6-digit code to verify.")}</p>
    <div class="card" style="background:var(--bg3);padding:10px;margin:10px 0">
      <div class="sm mute">${t("Setup Key (Base32)")}</div>
      <div class="row sm" style="margin-top:4px"><code class="mono" style="font-size:14px;letter-spacing:1.5px;user-select:all">${s.secret}</code><button class="btn sm right" id="t2cp">${ic("copy")} ${t("Copy")}</button></div>
      <div class="sm mute" style="margin-top:8px">${t("OTPAuth URI")}</div>
      <div class="mono sm" style="word-break:break-all;opacity:.8">${s.uri}</div>
    </div>
    <label class="f"><span>${t("6-digit verification code")}</span><input id="t2c" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code"></label>
    <div class="row" style="justify-content:flex-end"><button class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri" id="t2on">${t("Verify & Enable 2FA")}</button></div>`);
  $("#t2cp", m).onclick = () => navigator.clipboard?.writeText(s.secret).then(() => toast(t("Copied")));
  $("#t2c", m).focus();
  $("#t2on", m).onclick = async () => {
    try { await post("/me/2fa/enable", { secret: s.secret, code: $("#t2c", m).value }); S.user.totp_enabled = true; m.remove(); toast(t("2FA enabled")); render() } catch (e) { fail(e) }
  };
};
NODE.ACT.closeModal = closeModal;
NODE.ACT.cmdp = async () => {
  if (!S.user || $(".cmdp")) return;
  const m = modal(html`<div class="cmdp-in"><input id="cq" placeholder="${t("Jump to page, device, IP or site…")}" autocomplete="off"><kbd style="font-family:var(--f-mono);font-size:11px;color:var(--mute)">ESC</kbd></div><div class="cmdp-list" id="cl"></div>`);
  m.classList.add("cmdp");
  const pages = [...NODE.cmdExtra()];
  NAV.filter(entryOk).forEach(n => {
    const tb = TABS[n[0]];
    if (tb) tb.filter(tabOk).forEach(([k, l]) => pages.push({ title: `${t(n[1])} › ${t(l)}`, sub: "#/" + k, href: "#/" + k, kw: (n[1] + " " + l + " " + k).toLowerCase() }));
    else pages.push({ title: t(n[1]), sub: "#/" + n[3], href: "#/" + n[3], kw: (n[1] + " " + n[3]).toLowerCase() });
  });
  let devs = [];
  api("/devices").then(r => { devs = r || []; draw() }).catch(() => { });
  let sel = 0, cur = [];
  const go = it => { m.remove(); it.run ? it.run() : location.hash = it.href };
  const draw = () => {
    const q = ($("#cq", m)?.value || "").trim().toLowerCase();
    const mp = pages.filter(p => !q || p.kw.includes(q) || p.title.toLowerCase().includes(q)).slice(0, 8);
    const mb = !q ? [] : (S.sites || []).filter(x => x.toLowerCase().includes(q)).slice(0, 5).map(x => ({ title: x, sub: t("Branch"), run: () => { NODE.F.devices = { site: x }; location.hash = "#/devices"; if (parseHash().page === "devices") route() } }));
    const md = devs.filter(d => !q ? false : (d.name + " " + d.ip + " " + d.site + " " + (d.vendor || "")).toLowerCase().includes(q)).slice(0, 10)
      .map(d => ({ title: d.name, sub: `${d.ip} · ${d.site}`, href: "#/device/" + d.id, st: d.status }));
    cur = [...mp, ...mb, ...md]; sel = Math.min(sel, Math.max(0, cur.length - 1));
    $("#cl", m).innerHTML = (mp.length ? html`<div class="cmdp-grp">${t("Pages")}</div>${mp.map((x, i) => html`<div class="cmdp-it ${i === sel ? "on" : ""}" data-ci="${i}"><span>${x.title}</span><span class="sub mono">${x.sub}</span></div>`)}`.s : "")
      + (mb.length ? html`<div class="cmdp-grp">${t("Branches")}</div>${mb.map((x, i) => html`<div class="cmdp-it ${mp.length + i === sel ? "on" : ""}" data-ci="${mp.length + i}"><span>${x.title}</span><span class="sub">${x.sub}</span></div>`)}`.s : "")
      + (md.length ? html`<div class="cmdp-grp">${t("Devices")}</div>${md.map((x, i) => html`<div class="cmdp-it ${mp.length + mb.length + i === sel ? "on" : ""}" data-ci="${mp.length + mb.length + i}">${chip(x.st)}<span>${x.title}</span><span class="sub mono">${x.sub}</span></div>`)}`.s : "")
      + (!cur.length ? html`<div class="empty">${t("No matches")}</div>`.s : "");
    $$("[data-ci]", m).forEach(el => el.onclick = () => { const it = cur[+el.dataset.ci]; if (it) go(it) });
  };
  const qi = $("#cq", m); qi.focus(); qi.oninput = () => { sel = 0; draw() };
  qi.onkeydown = e => {
    if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(cur.length - 1, sel + 1); draw() }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(0, sel - 1); draw() }
    else if (e.key === "Enter" && cur[sel]) { e.preventDefault(); go(cur[sel]) }
  };
  draw();
};
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); NODE.ACT.cmdp() }
});
NODE.ACT.more = () => {
  const ex = NAV.filter(n => !BOTTOM.includes(n[0]) && entryOk(n));
  const m = document.createElement("div"); m.className = "modal"; m.style.alignItems = "end";
  const siteOpts = S.user.scope === "own"
    ? html`<option value="${S.user.site || ""}" selected>${S.user.site || "-"}</option>`
    : html`<option value="">${t("All sites")}</option>${(S.sites || []).map(x => html`<option ${x === S.site ? "selected" : ""}>${x}</option>`)}`;
  m.innerHTML = html`<div class="sheet" style="position:static;border-radius:16px;width:100%;padding:14px"><div class="grid" style="grid-template-columns:repeat(2,1fr)">${ex.map(n => html`<button class="nv" data-nav="${homeOf(n)}">${ic(n[2])}<span style="display:inline">${t(n[1])}</span></button>`)}</div>
    <label class="f" style="margin-top:12px"><span>${t("Site")}</span><select id="site2" style="width:100%" ${S.user.scope === "own" ? "disabled" : ""}>${siteOpts}</select></label></div>`.s;
  m.addEventListener("click", e => { if (e.target === m || e.target.closest("[data-nav]")) m.remove() });
  document.body.append(m); $("#site2", m).onchange = e => { S.site = e.target.value; try { localStorage.setItem("node.site", S.site) } catch { } m.remove(); route() };
};
document.addEventListener("click", e => {
  const n = e.target.closest("[data-nav]");
  if (n) {
    e.preventDefault();
    const target = "#/" + n.dataset.nav;
    if (location.hash === target) route();
    else location.hash = target;
    return;
  }
  const a = e.target.closest("[data-act]"); if (a && NODE.ACT[a.dataset.act]) { e.preventDefault(); const r = NODE.ACT[a.dataset.act](a, e); if (r?.catch) r.catch(fail) }
});
window.addEventListener("hashchange", () => { closeModal(); route() });

NODE.start = async function () {
  setLang(lsGet("node.lang.v2") || "en");
  try { S.boot = await api("/bootstrap") } catch { }
  if (!lsGet("node.lang.v2") && S.boot.default_lang) setLang(S.boot.default_lang);
  NODE.setSkin(parseHash().q.get("theme") || lsGet("node.skin") || S.boot.default_skin || "default", false);
  setDensity(lsGet("node.density") || S.boot.default_density || "normal");
  setAccent(lsGet("node.accent") || S.boot.default_accent || "blue", S.boot.custom_accent_hex);
  applyBranding();
  matchMedia("(prefers-color-scheme: light)").addEventListener?.("change", () => S.theme === "system" && setTheme("system"));
  try { await enter() } catch { showLogin() }
};
async function loadSites() {
  if (S.user?.scope === "own") {
    const own = S.user.site ? [S.user.site] : [];
    S.sites = own;
    return own;
  }
  try {
    const rows = await api("/sites");
    const list = [...new Set(rows.map(r => (r.name || "").trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    S.sites = list;
    const sel = $("#site");
    if (sel && !sel.disabled) {
      sel.innerHTML = `<option value="">${esc(t("All sites (summary)"))}</option>` + list.map(x => `<option ${x === S.site ? "selected" : ""}>${esc(x)}</option>`).join("");
    }
    return list;
  } catch {
    return S.sites || [];
  }
}
function siteField(cur = "", opt = {}) {
  const own = S.user?.scope === "own";
  const optional = !!opt.optional;
  const label = opt.label || t("Site");
  let curVal = own ? (S.user.site || "") : String(cur || "").trim();
  const base = own ? (S.user.site ? [S.user.site] : []) : (opt.list || S.sites || []);
  const list = [...new Set(base.map(x => String(x || "").trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  if (curVal && !list.includes(curVal)) list.unshift(curVal);
  if (!optional && !list.length) { list.push("Default"); curVal = "Default"; }
  const needPick = !optional && !curVal && list.length > 0;
  return html`<label class="f" data-site-wrap><span>${label}</span><select name="site" style="width:100%" data-site-sel ${raw(optional ? "" : "required")}>
    ${optional ? html`<option value="" ${!curVal ? "selected" : ""}>-</option>` : (needPick ? html`<option value="" disabled selected>${t("Select site…")}</option>` : "")}
    ${list.map(x => html`<option value="${x}" ${x === curVal ? "selected" : ""}>${x}</option>`)}
    ${own ? "" : html`<option value="__new__">${t("+ New site…")}</option>`}
  </select>${own ? "" : html`<input type="text" data-site-new placeholder="${t("Type new site name")}" autocomplete="off" style="margin-top:6px" hidden>`}</label>`;
}
function bindSiteField(root) {
  $$("[data-site-wrap]", root).forEach(w => {
    const sel = $("[data-site-sel]", w), inp = $("[data-site-new]", w);
    if (!sel || !inp) return;
    const req = sel.hasAttribute("required");
    const sync = () => {
      const isNew = sel.value === "__new__";
      inp.hidden = !isNew;
      if (isNew) {
        sel.removeAttribute("name");
        sel.removeAttribute("required");
        inp.setAttribute("name", "site");
        if (req) { inp.setAttribute("required", ""); inp.setAttribute("pattern", ".*\\S.*"); }
        inp.focus();
      } else {
        inp.removeAttribute("name");
        inp.removeAttribute("required");
        inp.removeAttribute("pattern");
        inp.value = "";
        sel.setAttribute("name", "site");
        if (req) sel.setAttribute("required", "");
      }
    };
    inp.addEventListener("blur", () => { inp.value = inp.value.trim() });
    sel.addEventListener("change", sync);
    sync();
  });
}

Object.assign(NODE, { CATS, CAT_PORT, html, raw, esc, safeHref, t, ic, api, post, toast, fail, modal, drawer, confirmBox, chip, score, scoreCls, gauge, dialGauge, enhanceTable, chartSvg, analysis, ax, ago, dt, num, bps, every, pctCls, $, $$, route, setTheme, setDensity, setAccent, setLang, applyBranding, brandUrl, render, loadSites, siteField, bindSiteField });
