/* Topology, Remote tools, SSH terminal */
const ROLE_ICON = {
  interchange: "M7 7h10l-3-3M17 17H7l3 3M17 7l-3 3M7 17l3-3",
  edge: "M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6zM9 12h6M12 9v6",
  management: "M4 5h16v11H4zM9 20h6M12 16v4M8 9h8M8 12h5",
  gate: "M4 20V9h4v11M16 20v-5h4v5M8 11l11-4M8 14.5l11-4",
  camera: "M4 8h11v8H4zM15 11l5-3v8l-5-3", nvr: "M4 6h16v5H4zM4 13h16v5H4zM8 8.5h.01M8 15.5h.01M12 8.5h4M12 15.5h4", pc: "M4 5h16v10H4zM9 19h6M12 15v4", sensor: "M12 12h.01M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.5 5.5a9 9 0 0 0 0 13M18.5 5.5a9 9 0 0 1 0 13", gateway: "M5 12a7 7 0 0 1 14 0M12 12v8M8 20h8", controller: "M5 6h14v12H5zM9 10h.01M12 10h3M9 14h6",
  core: "M12 3l7 4v10l-7 4-7-4V7zM9 12h6", firewall: "M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6zM9 12h6M12 9v6", router: "M12 5v14M5 12h14M9 8l3-3 3 3M9 16l3 3 3-3M8 9l-3 3 3 3M16 9l3 3-3 3",
  distribution: "M5 9h14v6H5zM8 12h.01M11 12h.01M14 12h.01", access: "M5 9h14v6H5zM8 12h.01M11 12h.01M14 12h.01M17 12h.01", ap: "M12 17v.01M8.5 13.5a5 5 0 0 1 7 0M5.5 10.5a9 9 0 0 1 13 0", server: "M6 5h12v5H6zM6 14h12v5H6zM9 7.5h.01M9 16.5h.01", other: "M12 12h.01M7 12a5 5 0 1 0 10 0 5 5 0 0 0-10 0",
};
const stCol = s => s === "down" ? "#ef4444" : s === "degraded" ? "#f59e0b" : s === "up" ? "#10b981" : "#64748b";
const utilCol = u => u >= 95 ? "#ef4444" : u >= 80 ? "#f59e0b" : u >= 1 ? "#10b981" : "#10b981";
const LINK_TYPE_META = {
  data: { color: "#10b981", pill: "", name: "Data / LAN" },
  mgmt: { color: "#60a5fa", pill: "MGMT", name: "Management (MGMT)" },
  uplink: { color: "#22d3ee", pill: "UPLINK", name: "Uplink / Trunk" },
  sdwan: { color: "#a78bfa", pill: "SD-WAN", name: "SD-WAN / WAN" },
  backup: { color: "#f59e0b", pill: "BACKUP", name: "Backup / Standby" },
};
const linkColor = l => {
  if (!l.up) return "#ef4444";
  if ((l.util || 0) >= 95) return "#ef4444";
  if ((l.util || 0) >= 80) return "#f59e0b";
  const lt = l.link_type || (l.proto === "sdwan" ? "sdwan" : "data");
  return (LINK_TYPE_META[lt] || LINK_TYPE_META.data).color;
};
const linkBadgeText = l => {
  if (l.label) return l.label;
  const lt = l.link_type || (l.proto === "sdwan" ? "sdwan" : "data");
  return (LINK_TYPE_META[lt] || LINK_TYPE_META.data).pill || "";
};
const DIRECT_LAYER = {
  interchange: 0,
  edge: 1, firewall: 1, router: 1, gateway: 1,
  management: 2, controller: 2,
  core: 3,
  distribution: 4, access: 4, ap: 4,
  gate: 5,
};
const topoLayer = n => {
  const role = (n.role || "other").toLowerCase();
  if (role in DIRECT_LAYER) return DIRECT_LAYER[role];
  const txt = `${n.name || ""} ${n.model || ""} ${n.vendor || ""}`.toLowerCase();
  const tags = (n.tags || []).map(x => String(x).toLowerCase());
  if (/interchange|\bix\b|peering/.test(txt) || tags.includes("interchange")) return 0;
  if (/ngfw|firewall|sangfor|forti|palo|iag|waf|\bedge\b|\bisp\b/.test(txt) || tags.some(x => ["edge", "security", "isp"].includes(x))) return 1;
  if (/panorama|mgmt|manage|\bnms\b|controller/.test(txt) || tags.some(x => ["mgmt", "management"].includes(x))) return 2;
  if (/\bcore\b/.test(txt) || tags.includes("core")) return 3;
  if (/switch|ruijie|aruba|comware|h3c|catalyst|nexus|mikrotik|\bdist\b/.test(txt) || tags.some(x => ["dist", "distribution", "switch", "access"].includes(x))) return 4;
  return 5;
};
const topoLayerRank = n => {
  const role = (n.role || "other").toLowerCase();
  const order = { interchange: 0, edge: 0, firewall: 1, router: 2, gateway: 3, management: 0, controller: 1, core: 0, distribution: 0, access: 1, ap: 2, gate: 0, server: 1, pc: 2, camera: 3, nvr: 4, sensor: 5, other: 9 };
  return order[role] ?? 9;
};
const topoDeviceIcon = n => {
  if (ROLE_ICON[n.role]) return ROLE_ICON[n.role];
  const txt = `${n.name || ""} ${n.model || ""}`.toLowerCase();
  if (/panorama|mgmt|manage/.test(txt)) return ROLE_ICON.management;
  if (/sangfor|iag|waf/.test(txt)) return "M12 3l7 3v5.5c0 4.2-3 7.3-7 9.5-4-2.2-7-5.3-7-9.5V6zM9 11h6M9 14h4";
  if (/gate|barrier|autogate|anpr/.test(txt)) return ROLE_ICON.gate;
  return ROLE_ICON.other;
};

/* no links known: one box per site, boxes in order of region and name, devices inside ordered ISP/router, firewall, core, the rest */
function clusterLayout(nodes, W) {
  const order = { interchange: 0, edge: 1, firewall: 1, router: 1, management: 2, core: 3, distribution: 4, gate: 5 }, g = new Map(); nodes.forEach(n => (g.get(n.site) || g.set(n.site, []).get(n.site)).push(n));
  const sites = [...g.keys()].sort(), per = 4, cw = n => Math.min(n, per) * 140 + 48; let x = 20, y = 50, rowH = 0; const boxes = [];
  sites.forEach(s => {
    const l = g.get(s).sort((a, b) => (order[a.role] ?? 9) - (order[b.role] ?? 9) || a.name.localeCompare(b.name)), w = cw(l.length), h = Math.ceil(l.length / per) * 120 + 54;
    if (x + w > Math.max(W, 1100)) { x = 20; y += rowH + 30; rowH = 0 }
    l.forEach((n, i) => { n.x = x + 72 + (i % per) * 140; n.y = y + 66 + Math.floor(i / per) * 120 });
    boxes.push({ site: s, x, y, w, h }); x += w + 24; rowH = Math.max(rowH, h);
  });
  layout.boxes = boxes;
}
function layout(nodes, links, W, H) {
  layout.boxes = [];
  if (!links.length && nodes.length) return clusterLayout(nodes, W);
  const by = Object.fromEntries(nodes.map(n => [n.id, n])); const sites = [...new Set(nodes.map(n => n.site))];
  const maxd = Math.max(0, ...nodes.map(n => n.depth ?? 0)), rows = {};
  nodes.forEach(n => { const d = n.depth ?? maxd + 1; (rows[d] = rows[d] || []).push(n) });
  Object.entries(rows).forEach(([d, arr]) => { arr.sort((a, b) => a.site.localeCompare(b.site) || a.name.localeCompare(b.name)); arr.forEach((n, i) => { n.x = (i + 1) / (arr.length + 1) * W; n.y = 90 + (+d) * 160; n.vx = n.vy = 0; n.ty = n.y }) });
  const cx = {}; sites.forEach((s, i) => cx[s] = (i + .5) / sites.length * W);
  for (let it = 0; it < 260; it++) {
    const cool = 1 - it / 260;
    for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i], b = nodes[j]; let dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy + .01; if (d2 > 120000) continue;
      const f = 14000 / d2, d = Math.sqrt(d2); a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
    }
    links.forEach(l => { const a = by[l.a], b = by[l.b]; if (!a || !b) return; const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) + .01, f = (d - 180) * .02; a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f });
    nodes.forEach(n => { n.vy += (n.ty - n.y) * .06; n.vx += (cx[n.site] - n.x) * .004; n.x += Math.max(-30, Math.min(30, n.vx)) * cool * .6; n.y += Math.max(-30, Math.min(30, n.vy)) * cool * .6; n.vx *= .6; n.vy *= .6 });
  }
}

/* Orient every link consistently from upper layer -> lower layer so direction, link name, and ports always match */
function orientTopoLink(link, aDev, bDev, posA, posB, useDepth = false) {
  let swap = false;
  const la = posA?._layer ?? topoLayer(aDev || {}), lb = posB?._layer ?? topoLayer(bDev || {});
  if (la !== lb) {
    swap = lb < la;
  } else if (useDepth && (aDev?.depth ?? 999) !== (bDev?.depth ?? 999)) {
    swap = (bDev?.depth ?? 999) < (aDev?.depth ?? 999);
  } else if (posA && posB && Math.abs(posA.y - posB.y) >= 12) {
    swap = posB.y < posA.y;
  } else if (Boolean(aDev?.root) !== Boolean(bDev?.root)) {
    swap = Boolean(bDev?.root);
  } else if (link?.src != null && (link.src === link.a || link.src === link.b)) {
    swap = link.src === link.b;
  } else if (posA && posB && Math.abs(posA.x - posB.x) >= 4) {
    swap = posB.x < posA.x;
  } else {
    const ra = topoLayerRank(aDev || {}), rb = topoLayerRank(bDev || {});
    if (ra !== rb) swap = rb < ra;
  }
  return swap
    ? { src: posB, dst: posA, srcDev: bDev, dstDev: aDev, swapped: true }
    : { src: posA, dst: posB, srcDev: aDev, dstDev: bDev, swapped: false };
}

/* Compute curved quadratic Bezier path and its midpoint for layered architecture view */
function topoCurve(a, b, idx = 0, total = 1, obstacles = [], clearR = 34) {
  const spread = total > 1 ? (idx - (total - 1) / 2) * 26 : 0;
  const sameRow = Math.abs(a.y - b.y) < 12;
  let cx, cy;
  if (sameRow) {
    const colGap = Math.abs((b._col ?? 0) - (a._col ?? 0));
    cx = (a.x + b.x) / 2;
    if (colGap >= 2) {
      cy = a.y - (64 + (colGap - 2) * 20) - Math.abs(spread);
    } else {
      cy = a.y + (spread || 0);
    }
  } else {
    const dx = b.x - a.x, dy = b.y - a.y;
    const baseCx = Math.abs(dx) < 18 ? a.x + spread : a.x + dx * 0.36 + spread;
    const baseCy = Math.abs(dx) < 18 ? (a.y + b.y) / 2 : a.y + dy * 0.54;
    cx = baseCx; cy = baseCy;
    if (obstacles.length) {
      const hitScore = (tx, ty) => {
        let pen = 0;
        for (let i = 1; i < 16; i++) {
          const t = i / 16, mt = 1 - t;
          const px = mt * mt * a.x + 2 * mt * t * tx + t * t * b.x;
          const py = mt * mt * a.y + 2 * mt * t * ty + t * t * b.y;
          for (let oi = 0; oi < obstacles.length; oi++) {
            const d = Math.hypot(px - obstacles[oi].x, py - obstacles[oi].y);
            if (d < clearR) pen += (clearR - d) * (clearR - d);
          }
        }
        return pen;
      };
      if (hitScore(cx, cy) > 0) {
        const shifts = [56, -56, 98, -98, 144, -144];
        let bestPen = hitScore(cx, cy);
        for (const sh of shifts) {
          const p = hitScore(baseCx + sh, baseCy);
          if (p < bestPen) { bestPen = p; cx = baseCx + sh; if (p === 0) break }
        }
      }
    }
  }
  const d = `M ${a.x.toFixed(1)} ${a.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${b.x.toFixed(1)} ${b.y.toFixed(1)}`;
  const mx = 0.25 * a.x + 0.5 * cx + 0.25 * b.x;
  const my = 0.25 * a.y + 0.5 * cy + 0.25 * b.y;
  return { d, mx, my };
}

NODE.pages.topology = async v => {
  let rawData, data, sel = null, mode = lsGet("node.topo.view") || "layered", vp = { x: 0, y: 0, k: 1 };
  const pts = new Map(); let drag = null, pinch = 0;
  const st = NODE.F.topology ||= {};
  const ownScope = S.user?.scope === "own";
  let topoSite = ownScope ? (S.user.site || "") : (st.site !== undefined ? st.site : (NODE.F.devices?.site !== undefined ? NODE.F.devices.site : (S.site || "")));
  const syncTopoSite = s => {
    topoSite = s || "";
    st.site = topoSite;
    (NODE.F.devices ||= {}).site = topoSite;
  };
  const canEdit = S.user && S.user.role !== "viewer";
  const by = () => Object.fromEntries((data?.nodes || []).map(n => [n.id, n]));
  const linkBy = () => Object.fromEntries((data?.links || []).map(l => [l.id, l]));

  const syncSiteSelect = () => {
    const selEl = $("#tpsite", v);
    if (!selEl || !rawData) return;
    const cnt = {};
    (rawData.nodes || []).forEach(n => { const s = n.site || "Default"; cnt[s] = (cnt[s] || 0) + 1 });
    const allNames = [...new Set([
      ...Object.keys(cnt),
      ...Object.keys(rawData.sites || {}),
      ...(S.sites || []),
      ...(topoSite ? [topoSite] : []),
    ])].filter(Boolean).sort((a, b) => (cnt[b] ? 1 : 0) - (cnt[a] ? 1 : 0) || a.localeCompare(b));
    selEl.innerHTML = `<option value="">${esc(t("All sites"))} (${rawData.nodes.length})</option>`
      + allNames.map(s => `<option value="${esc(s)}" ${s === topoSite ? "selected" : ""}>${esc(s)} (${cnt[s] || 0})</option>`).join("");
  };

  const applySiteFilter = (refit = false) => {
    if (!rawData) return;
    const keepPos = data ? Object.fromEntries(data.nodes.map(n => [n.id, [n.x, n.y]])) : {};
    const nodes = (rawData.nodes || []).filter(n => !topoSite || (n.site || "Default") === topoSite).map(n => ({ ...n }));
    const keep = new Set(nodes.map(n => n.id));
    const links = (rawData.links || []).filter(l => keep.has(l.a) && keep.has(l.b));
    const unmanaged = (rawData.unmanaged || []).filter(u => keep.has(u.device_id)).map(u => ({ ...u }));
    const spof = (rawData.spof || []).filter(s => keep.has(s.id ?? s));
    const roots = (rawData.roots || []).filter(r => keep.has(r));
    data = { nodes, links, unmanaged, spof, roots, sites: rawData.sites || {} };
    if (sel != null && !keep.has(sel)) sel = null;
    const box = $("#tp", v)?.getBoundingClientRect() || { width: 960, height: 600 };
    layout(data.nodes, data.links, Math.max(760, box.width), Math.max(500, box.height));
    if (!refit) data.nodes.forEach(n => { if (keepPos[n.id]) [n.x, n.y] = keepPos[n.id] });
    data.unmanaged.forEach((u, i) => { const p = data.nodes.find(n => n.id === u.device_id); if (p) { u.x = p.x + 68 + (i % 3) * 24; u.y = p.y + 92 } });
    if (refit && mode === "graph") fit();
    syncSiteSelect();
    renderAll();
  };

  const load = async first => {
    rawData = await api("/topology");
    applySiteFilter(first);
  };

  const fit = () => {
    const el = $("#tp", v); if (!el || !data?.nodes?.length) return;
    const r = el.getBoundingClientRect(); if (!r.width || !r.height) return;
    const xs = data.nodes.map(n => n.x), ys = data.nodes.map(n => n.y);
    const x0 = Math.min(...xs) - 70, x1 = Math.max(...xs) + 70, y0 = Math.min(...ys) - 60, y1 = Math.max(...ys) + 100;
    const k = Math.min(r.width / Math.max(1, x1 - x0), r.height / Math.max(1, y1 - y0), 1.5);
    vp = { k, x: (r.width - (x1 - x0) * k) / 2 - x0 * k, y: (r.height - (y1 - y0) * k) / 2 - y0 * k };
  };

  /* ---------- Link CRUD & Auto-Connect Modal ("Alur Penghubung") ---------- */
  const openLinkModal = (existing = null, preDevId = null, forceSrc = null) => {
    if (!canEdit) return;
    const devs = [...(data?.nodes || [])].sort((a, b) => (a.site || "").localeCompare(b.site || "") || a.name.localeCompare(b.name));
    if (!existing && !devs.length) return toast(t("No devices yet. Add devices in Devices or Discovery."), true);
    const snmpCount = devs.filter(d => d.has_snmp).length;
    const preDev = preDevId != null ? devs.find(d => d.id === preDevId) : null;
    let srcMode = existing ? "manual" : (forceSrc || (preDev && !preDev.has_snmp ? "manual" : snmpCount > 0 ? "auto" : "manual"));
    const siteOf = d => (d?.site || "").trim();
    const sameSitePeers = id => {
      const a = devs.find(d => d.id === id);
      if (!a) return [];
      const sa = siteOf(a);
      const list = devs.filter(d => d.id !== a.id && siteOf(d) === sa);
      if (existing && ((existing.a === a.id && existing.b) || (existing.b === a.id && existing.a))) {
        const exPeerId = existing.a === a.id ? existing.b : existing.a;
        if (!list.some(d => d.id === exPeerId)) {
          const exPeer = devs.find(d => d.id === exPeerId);
          if (exPeer) list.unshift(exPeer);
        }
      }
      return list;
    };
    const B = by();
    const exOri = existing ? orientTopoLink(existing, B[existing.a], B[existing.b], null, null, false) : null;
    const exSwapped = !!(exOri && exOri.swapped);
    const aSel = existing ? (exSwapped ? existing.b : existing.a) : (preDevId || devs.find(d => devs.some(o => o.id !== d.id && siteOf(o) === siteOf(d)))?.id || devs[0]?.id);
    const initPeers = sameSitePeers(aSel);
    const bSel = existing ? (exSwapped ? existing.a : existing.b) : initPeers[0]?.id;
    const aPortVal = existing ? (exSwapped ? existing.b_port : existing.a_port) : "";
    const bPortVal = existing ? (exSwapped ? existing.a_port : existing.b_port) : "";
    const ltSel = existing ? (existing.link_type || (existing.proto === "sdwan" ? "sdwan" : "data")) : "data";
    const devOpts = (list, cur) => list.length
      ? html`${list.map(d => html`<option value="${d.id}" ${d.id === cur ? "selected" : ""}>${d.name} (${d.ip} · ${d.site || "-"})</option>`)}`
      : html`<option value="">— ${t("No other devices in this site")} —</option>`;
    const autoOpts = cur => devs.map(d => html`<option value="${d.id}" ${d.id === cur ? "selected" : ""}>${d.name} (${d.ip}) — ${d.has_snmp ? "SNMP" : t("Manual only")}</option>`);
    const m = modal(html`
      <div class="row" style="margin-bottom:10px">
        <h3 style="margin:0">${existing ? t("Edit connection flow") : t("Add connection flow")}</h3>
        <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
      </div>
      ${!existing ? html`
        <div class="topo-src-bar">
          <span class="sm mute">${t("Connection source")}</span>
          <div class="topo-seg" role="tablist">
            <button type="button" class="btn sm" data-lksrc="auto">${t("Automatic (LLDP / CDP)")}</button>
            <button type="button" class="btn sm" data-lksrc="manual">${t("Manual")}</button>
          </div>
        </div>
        <div id="lkAutoPane">
          <div class="topo-auto-note sm mute">
            ${t("Automatically connects supported SNMP devices via LLDP/CDP and architecture rules. Devices without SNMP can be connected using Manual mode.")}
          </div>
          <label class="f">
            <span>${t("Auto-connect target")}</span>
            <select id="lkAutoTarget">
              <option value="">${topoSite ? `${t("All devices in site")}: ${topoSite}` : t("All visible devices")} (${snmpCount}/${devs.length} SNMP)</option>
              ${autoOpts(preDevId)}
            </select>
          </label>
          <div id="lkAutoRes" class="topo-auto-res" hidden></div>
          <div class="row" style="margin-top:14px;justify-content:flex-end">
            <button type="button" class="btn" data-act="closeModal">${t("Close")}</button>
            <button type="button" class="btn pri" id="lkAutoRun">${ic("refresh")}${t("Connect automatically")}</button>
          </div>
        </div>` : ""}
      <form id="lkf" ${srcMode === "auto" ? "hidden" : ""}>
        <div class="topo-form-row">
          <label class="f"><span>${t("Device A")}</span><select name="a_dev" id="lkDevA" required>${devOpts(devs, aSel)}</select></label>
          <label class="f"><span>${t("Port A")} <small class="mute">(${t("optional")})</small></span><input name="a_port" value="${aPortVal || ""}" placeholder="eth1/1, Gi0/1…"></label>
        </div>
        <div class="topo-form-row">
          <label class="f"><span>${t("Device B")} <small class="mute">(${t("same site")})</small></span><select name="b_dev" id="lkDevB" required>${devOpts(initPeers, bSel)}</select></label>
          <label class="f"><span>${t("Port B")} <small class="mute">(${t("optional")})</small></span><input name="b_port" value="${bPortVal || ""}" placeholder="Gi0/24, Port 1…"></label>
        </div>
        <div class="topo-form-row">
          <label class="f"><span>${t("Flow type")}</span>
            <select name="link_type">
              ${Object.entries(LINK_TYPE_META).map(([k, meta]) => html`<option value="${k}" ${k === ltSel ? "selected" : ""}>${meta.name}</option>`)}
            </select>
          </label>
          <label class="f"><span>${t("Flow label")} <small class="mute">(${t("optional")})</small></span><input name="label" value="${existing?.label || ""}" placeholder="MGMT, 10G Trunk, HA…" maxlength="40"></label>
        </div>
        ${existing ? html`<div class="sm mute" style="margin:4px 0 10px">${t("Source")}: <span class="mono">${existing.proto || "manual"}</span> · ${t("Utilization")}: ${Math.round(existing.util || 0)}%</div>` : ""}
        <div class="row" style="margin-top:14px;justify-content:space-between">
          <div>${existing ? html`<button type="button" class="btn dng" id="lkdel">${t("Delete link")}</button>` : ""}</div>
          <div class="row">
            <button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button>
            <button class="btn pri">${existing ? t("Save changes") : t("Add link")}</button>
          </div>
        </div>
      </form>
    `);

    const syncManualPeers = (preferredB = null) => {
      const selA = $("#lkDevA", m), selB = $("#lkDevB", m);
      if (!selA || !selB) return;
      const aid = +selA.value;
      const peers = sameSitePeers(aid);
      const curB = preferredB != null ? preferredB : +selB.value;
      const pickB = peers.some(d => d.id === curB) ? curB : peers[0]?.id;
      selB.innerHTML = devOpts(peers, pickB).s;
      selB.disabled = !peers.length;
    };
    $("#lkDevA", m)?.addEventListener("change", () => syncManualPeers());
    syncManualPeers(bSel);

    const syncSrcPane = (nextSrc, pickDevId = null) => {
      srcMode = nextSrc;
      $$("[data-lksrc]", m).forEach(b => b.classList.toggle("on", b.dataset.lksrc === srcMode));
      const ap = $("#lkAutoPane", m), fp = $("#lkf", m);
      if (ap) ap.hidden = srcMode !== "auto";
      if (fp) fp.hidden = srcMode !== "manual";
      if (pickDevId != null && $("#lkDevA", m)) {
        $("#lkDevA", m).value = String(pickDevId);
        syncManualPeers();
      }
    };
    if (!existing) {
      syncSrcPane(srcMode);
      $$("[data-lksrc]", m).forEach(b => b.onclick = () => syncSrcPane(b.dataset.lksrc));
      $("#lkAutoRun", m).onclick = async () => {
        const btn = $("#lkAutoRun", m), resBox = $("#lkAutoRes", m);
        const devVal = $("#lkAutoTarget", m).value;
        const body = devVal ? { device_id: +devVal } : { site: topoSite || "" };
        btn.disabled = true;
        btn.textContent = t("Connecting") + "…";
        try {
          const r = await post("/topology/auto-connect", body);
          await load(false);
          if (!m.isConnected) return;
          const needManual = [
            ...(r.unsupported || []).map(d => ({ ...d, why: t("No SNMP") })),
            ...(r.offline || []).map(d => ({ ...d, why: t("Device down / offline") })),
            ...(r.no_neighbors || []).map(d => ({ ...d, why: d.error || t("No LLDP/CDP neighbors") })),
          ];
          resBox.hidden = false;
          resBox.innerHTML = html`
            <div class="topo-auto-sum">
              <b>${r.links} ${t("links")}</b> ${t("connected automatically")}
              <span class="mute">(${r.scanned} SNMP ${t("scanned")}${r.offline?.length ? ` · ${r.offline.length} ${t("down")}` : ""}${r.unmanaged ? ` · ${r.unmanaged} ${t("unmanaged")}` : ""})</span>
            </div>
            ${needManual.length ? html`
              <div class="sm mute" style="margin:6px 0 4px">${t("Devices needing manual connection")} (${needManual.length}):</div>
              <div class="topo-auto-list">
                ${needManual.slice(0, 6).map(d => html`<div class="topo-auto-item">
                  <span><b>${d.name}</b> <span class="mute mono">${d.ip || ""}</span> · <span class="mute">${d.why}</span></span>
                  <button type="button" class="btn sm" data-man="${d.id}">${t("Connect manually")}</button>
                </div>`)}
                ${needManual.length > 6 ? html`<div class="sm mute">+${needManual.length - 6} ${t("more")}…</div>` : ""}
              </div>` : ""}
          `.s;
          $$("[data-man]", resBox).forEach(mb => mb.onclick = () => syncSrcPane("manual", +mb.dataset.man));
          toast(`${t("Done")}: ${r.links} ${t("links")}`);
        } catch (err) {
          fail(err);
        } finally {
          if (m.isConnected) {
            btn.disabled = false;
            btn.innerHTML = `${ic("refresh").s}${esc(t("Connect automatically"))}`;
          }
        }
      };
    }

    $("#lkf", m).onsubmit = async e => {
      e.preventDefault();
      if (devs.length < 2) return toast(t("Need at least two devices to create a link"), true);
      const fd = Object.fromEntries(new FormData(e.target));
      if (!fd.a_dev || !fd.b_dev) return toast(t("No other devices in this site"), true);
      const payload = { a_dev: +fd.a_dev, b_dev: +fd.b_dev, a_port: fd.a_port.trim(), b_port: fd.b_port.trim(), link_type: fd.link_type, label: fd.label.trim() };
      if (payload.a_dev === payload.b_dev) return toast(t("Choose two different devices"), true);
      try {
        if (existing) {
          await api("/topology/links/" + existing.id, { method: "PATCH", body: payload });
          toast(t("Connection flow updated"));
        } else {
          await post("/topology/links", payload);
          toast(t("Connection flow added"));
        }
        m.remove();
        await load(false);
      } catch (err) { fail(err) }
    };
    if (existing) {
      $("#lkdel", m).onclick = () => confirmBox(t("Delete this connection flow?"), async () => {
        try {
          await api("/topology/links/" + existing.id, { method: "DELETE" });
          m.remove();
          toast(t("Connection flow deleted"));
          await load(false);
        } catch (err) { fail(err) }
      });
    }
  };

  /* ---------- Floating Hover Tooltip ---------- */
  const tipEl = () => $("#tptip", v);
  const moveTip = e => {
    const tp = tipEl(); if (!tp || tp.hidden) return;
    const pad = 16, r = tp.getBoundingClientRect();
    let x = e.clientX + pad, y = e.clientY + pad;
    if (x + r.width > window.innerWidth - 10) x = e.clientX - r.width - pad;
    if (y + r.height > window.innerHeight - 10) y = e.clientY - r.height - pad;
    tp.style.left = Math.max(8, x) + "px";
    tp.style.top = Math.max(8, y) + "px";
  };
  const showNodeTip = (n, e) => {
    const tp = tipEl(), B = by(); if (!tp || !n) return;
    const nLinks = data.links.filter(l => l.a === n.id || l.b === n.id);
    const fmt = (val, suf = "") => val == null ? "-" : `${num(val, val < 10 ? 1 : 0)}${suf}`;
    tp.innerHTML = html`
      <div class="tt-hd">
        <strong>${n.name}</strong>
        <span class="tt-st st-${n.status || "unknown"}">${(n.status || "unknown").toUpperCase()}</span>
      </div>
      <div class="tt-sub"><span class="mono">${n.ip}</span> · ${n.model || t("role_" + n.role)}</div>
      <div class="tt-grid">
        <div><span>CPU</span><b>${fmt(n.cpu, "%")}</b></div>
        <div><span>${t("Memory")}</span><b>${fmt(n.mem, "%")}</b></div>
        <div><span>${t("Latency")}</span><b>${fmt(n.ping_ms, " ms")}</b></div>
        <div><span>${t("Health")}</span><b>${n.health ?? "-"}</b></div>
      </div>
      <div class="tt-ports">
        <span>${t("Ports")}: <b>${n.ports_total ? `${n.ports_up}/${n.ports_total} UP` : `${nLinks.length} ${t("links")}`}</b></span>
        ${n.alerts ? html`<span class="tt-al">${n.alerts} alert</span>` : ""}
      </div>
      ${nLinks.length ? html`<div class="tt-lks">${nLinks.slice(0, 4).map(l => {
        const { srcDev, dstDev, swapped } = orientTopoLink(l, B[l.a], B[l.b], null, null, false);
        const sp = swapped ? l.b_port : l.a_port;
        const dp = swapped ? l.a_port : l.b_port;
        const pts_ = (sp || dp) ? ` (${sp || "—"} → ${dp || "—"})` : "";
        return html`<div class="tt-lk"><i style="background:${linkColor(l)}"></i><span>${srcDev?.name || "?"} → ${dstDev?.name || "?"}${pts_}</span><b>${l.up ? (l.util ? Math.round(l.util) + "%" : "UP") : "DOWN"}</b></div>`;
      })}${nLinks.length > 4 ? html`<div class="mute sm">+${nLinks.length - 4} ${t("more")}…</div>` : ""}</div>` : ""}
    `.s;
    tp.hidden = false;
    moveTip(e);
  };
  const showLinkTip = (l, e) => {
    const tp = tipEl(), B = by(); if (!tp || !l) return;
    const rawA = B[l.a], rawB = B[l.b]; if (!rawA || !rawB) return;
    const { srcDev: a, dstDev: b, swapped } = orientTopoLink(l, rawA, rawB, null, null, false);
    const ap = swapped ? l.b_port : l.a_port, bp = swapped ? l.a_port : l.b_port;
    const lt = l.link_type || (l.proto === "sdwan" ? "sdwan" : "data");
    const meta = LINK_TYPE_META[lt] || LINK_TYPE_META.data;
    tp.innerHTML = html`
      <div class="tt-hd">
        <strong>${a.name} → ${b.name}</strong>
        <span class="tt-st st-${l.up ? "up" : "down"}">${l.up ? "UP" : "DOWN"}</span>
      </div>
      <div class="tt-sub">${ap || "—"} → ${bp || "—"}</div>
      <div class="tt-grid">
        <div><span>${t("Flow type")}</span><b>${l.label || meta.name}</b></div>
        <div><span>${t("Utilization")}</span><b>${Math.round(l.util || 0)}%</b></div>
      </div>
      <div class="tt-ports">
        <span>${t("Source")}: <b class="mono">${l.proto || "manual"}</b></span>
        ${canEdit ? html`<span class="tt-hint">${t("Click to edit")}</span>` : ""}
      </div>
    `.s;
    tp.hidden = false;
    moveTip(e);
  };
  const hideTip = () => { const tp = tipEl(); if (tp) tp.hidden = true };

  /* ---------- Right Side Detail Panel ---------- */
  const renderSide = () => {
    const B = by(), spof = new Set(data.spof.map(s => s.id ?? s));
    const s = sel != null && B[sel];
    const side = $("#side", v); if (!side) return;
    side.classList.toggle("hide", !s);
    if (!s) return;
    const nLinks = data.links.filter(l => l.a === s.id || l.b === s.id);
    side.innerHTML = html`
      <div class="row"><h3 style="margin:0">${s.name}</h3><button class="btn sm right" data-x>${ic("close")}</button></div>
      <div class="row" style="margin:8px 0">${chip(s.status)}${score(s.health)}</div>
      <div class="sm mute">${s.ip} · ${s.vendor} ${s.model}<br>${s.site} · ${t("role_" + s.role)}${s.root ? " · " + t("root") : ""}<br>
        ${t("Ports")}: ${s.ports_total ? `${s.ports_up}/${s.ports_total} UP` : "-"} · ${t("Links")}: ${nLinks.length}
        ${s.cpu != null || s.mem != null || s.ping_ms != null ? html`<br>CPU ${s.cpu != null ? Math.round(s.cpu) + "%" : "-"} · RAM ${s.mem != null ? Math.round(s.mem) + "%" : "-"} · ${s.ping_ms != null ? num(s.ping_ms, 1) + " ms" : "-"}` : ""}
        ${spof.has(s.id) ? html`<br><span style="color:var(--amber)">${t("Single point of failure")}</span>` : ""}
      </div>
      <div class="row" style="margin-top:12px">
        <a class="btn sm" href="#/device/${s.id}">${t("Open")}</a>
        ${canEdit ? html`<a class="btn sm" href="#/ssh/${s.id}">SSH</a><a class="btn sm" href="#/remote?device=${s.id}">${t("Tools")}</a>` : ""}
      </div>
      <div class="row" style="margin:14px 0 6px;justify-content:space-between">
        <h4 class="mute sm" style="margin:0">${t("Connection flows")} (${nLinks.length})</h4>
        ${canEdit ? html`<button class="btn sm" id="sdAddLk">${ic("plus")}${t("Connect")}</button>` : ""}
      </div>
      ${nLinks.length ? nLinks.map(l => {
        const o = B[l.a === s.id ? l.b : l.a];
        const { srcDev, dstDev, swapped } = orientTopoLink(l, B[l.a], B[l.b], null, null, false);
        const sp = swapped ? l.b_port : l.a_port;
        const dp = swapped ? l.a_port : l.b_port;
        const badge = linkBadgeText(l);
        return html`<div class="topo-nb-row">
          <div>
            <i class="topo-nb-dot" style="background:${linkColor(l)}"></i>
            <a href="#" data-sel="${o.id}"><b>${srcDev?.name || "?"} → ${dstDev?.name || "?"}</b></a>
            ${badge ? html`<span class="topo-nb-tag" style="border-color:${linkColor(l)};color:${linkColor(l)}">${badge}</span>` : ""}
            <div class="sm mute">${sp || "—"} → ${dp || "—"}${l.util ? ` · ${Math.round(l.util)}%` : ""}</div>
          </div>
          ${canEdit ? html`<button class="btn sm" data-edlk="${l.id}" title="${t("Edit")}">${ic("edit")}</button>` : ""}
        </div>`;
      }) : html`<div class="sm mute">${t("No connections yet.")}</div>`}
    `.s;
    $("[data-x]", side)?.addEventListener("click", () => { sel = null; renderAll() });
    $("#sdAddLk", side)?.addEventListener("click", () => openLinkModal(null, s.id));
    $$("[data-sel]", side).forEach(a => a.onclick = e => { e.preventDefault(); sel = +a.dataset.sel; renderAll() });
    $$("[data-edlk]", side).forEach(b => b.onclick = () => openLinkModal(linkBy()[+b.dataset.edlk]));
  };

  /* ---------- Layered Architecture View (Default — matching video design) ---------- */
  const drawLayered = () => {
    const host = $("#tl", v); if (!host) return;
    if (!data.nodes.length) {
      host.innerHTML = html`<div class="card empty" style="text-align:center;padding:48px 20px">${topoSite
        ? html`<div>${t("No devices in site")} <b>${topoSite}</b>.</div>${!ownScope ? html`<button class="btn sm pri" id="tpAllSites" style="margin-top:10px">${t("Show all sites")}</button>` : ""}`
        : t("No devices yet. Add devices in Devices or Discovery.")}</div>`.s;
      $("#tpAllSites", host)?.addEventListener("click", () => { syncTopoSite(""); S.site = ""; lsSet("node.site", ""); const selEl = $("#site"); if (selEl) selEl.value = ""; applySiteFilter(true) });
      return;
    }
    const B = by(), spof = new Set(data.spof.map(s => s.id ?? s)), sitesMeta = data.sites || {};
    const siteMap = new Map();
    data.nodes.forEach(n => {
      const s = n.site || "Default";
      (siteMap.get(s) || siteMap.set(s, []).get(s)).push(n);
    });
    const siteNames = [...siteMap.keys()].sort((a, b) => {
      const aRoot = siteMap.get(a).some(n => n.root) || /head office|\bho\b|pusat/i.test(a) ? 0 : 1;
      const bRoot = siteMap.get(b).some(n => n.root) || /head office|\bho\b|pusat/i.test(b) ? 0 : 1;
      return aRoot - bRoot || a.localeCompare(b);
    });
    const LAYER_TITLES = [
      t("LAYER 1 — INTERCHANGE"),
      t("LAYER 2 — EDGE"),
      t("LAYER 3 — MANAGEMENT"),
      t("LAYER 4 — CORE"),
      t("LAYER 5 — DISTRIBUTION"),
      t("LAYER 6 — GATE"),
    ];

    const cards = siteNames.map((siteName, sIdx) => {
      const devs = siteMap.get(siteName);
      const idSet = new Set(devs.map(d => d.id));
      const siteLinks = data.links.filter(l => idSet.has(l.a) && idSet.has(l.b));
      const upDevs = devs.filter(d => d.status === "up").length;
      const downDevs = devs.filter(d => d.status === "down").length;
      const upLinks = siteLinks.filter(l => l.up).length;
      const stCls = downDevs === 0 && upDevs === devs.length ? "ok" : upDevs === 0 && devs.length ? "bad" : "warn";
      const stTxt = stCls === "ok" ? t("Healthy") : stCls === "bad" ? t("Down") : t("Degraded");

      /* Group devices into the 6 architectural layers (non-empty layers shown in exact 1..6 order) */
      const buckets = [[], [], [], [], [], []];
      devs.forEach(d => buckets[topoLayer(d)].push(d));
      buckets.forEach(arr => arr.sort((a, b) => topoLayerRank(a) - topoLayerRank(b) || a.name.localeCompare(b.name)));
      const activeLayers = buckets.map((arr, idx) => ({ idx, title: LAYER_TITLES[idx], devs: arr })).filter(L => L.devs.length);

      /* Adaptive single-screen sizing based on number of active rows & widest layer */
      const maxInAny = Math.max(1, ...activeLayers.map(L => L.devs.length));
      const maxPerRow = maxInAny <= 6 ? 6 : maxInAny <= 8 ? 8 : 10;
      const totalRows = activeLayers.reduce((sum, L) => sum + Math.ceil(L.devs.length / maxPerRow), 0);
      const maxCols = Math.max(3, ...activeLayers.map(L => Math.min(maxPerRow, L.devs.length)));
      const tier = totalRows <= 2
        ? { r: 23, colW: 190, headGap: 52, rowGap: 112, footGap: 76, layerGap: 10, sc: 1.0 }
        : totalRows === 3
        ? { r: 20, colW: 180, headGap: 45, rowGap: 100, footGap: 66, layerGap: 8, sc: 0.92 }
        : totalRows === 4
        ? { r: 18, colW: 170, headGap: 40, rowGap: 88, footGap: 58, layerGap: 7, sc: 0.84 }
        : totalRows === 5
        ? { r: 16.5, colW: 162, headGap: 35, rowGap: 80, footGap: 52, layerGap: 6, sc: 0.78 }
        : { r: 15, colW: 152, headGap: 32, rowGap: 72, footGap: 46, layerGap: 5, sc: 0.72 };

      const W = Math.max(1060, maxCols * tier.colW);
      const padX = 44;
      const pos = {};
      const layerHeaders = [];
      let curY = 16;

      activeLayers.forEach((L, li) => {
        if (li > 0) curY += tier.layerGap;
        layerHeaders.push({ y: curY, title: L.title });
        const rows = [];
        for (let i = 0; i < L.devs.length; i += maxPerRow) rows.push(L.devs.slice(i, i + maxPerRow));
        curY += tier.headGap;
        rows.forEach((row, ri) => {
          if (ri > 0) curY += tier.rowGap;
          const usable = W - padX * 2;
          const step = usable / Math.max(row.length, 1);
          row.forEach((d, ci) => {
            const x = row.length === 1 ? W / 2 : padX + step * (ci + 0.5);
            pos[d.id] = { x, y: curY, _col: ci, _layer: L.idx, _row: ri };
          });
        });
        curY += tier.footGap;
      });
      const H = Math.max(190, curY + 6);

      /* Group parallel links between same pair */
      const pairCount = {}, pairSeen = {};
      siteLinks.forEach(l => { const k = `${l.a}-${l.b}`; pairCount[k] = (pairCount[k] || 0) + 1 });

      const svgLinks = siteLinks.map(l => {
        const pa = pos[l.a], pb = pos[l.b]; if (!pa || !pb) return "";
        const { src, dst } = orientTopoLink(l, B[l.a], B[l.b], pa, pb, false);
        const k = `${l.a}-${l.b}`, idx = pairSeen[k] || 0; pairSeen[k] = idx + 1;
        const obstacles = devs.filter(d => d.id !== l.a && d.id !== l.b).map(d => pos[d.id]).filter(Boolean);
        const { d, mx, my } = topoCurve(src, dst, idx, pairCount[k], obstacles, tier.r + 14);
        const c = linkColor(l);
        const badge = linkBadgeText(l);
        const bw = badge ? Math.max(42, badge.length * 6.4 + 16) : 0;
        const isLit = sel != null && (l.a === sel || l.b === sel);
        const isDim = sel != null && !isLit;
        return `<g class="topo-lk-g ${l.up ? "up" : "dn"} ${isLit ? "lit" : ""} ${isDim ? "dim" : ""}" data-lk="${l.id}">
          <path class="topo-lk-glow" d="${d}" stroke="${c}"/>
          <path class="topo-lk-flow ${l.up ? "" : "dn"}" d="${d}" stroke="${c}"/>
          <path class="topo-lk-hit" d="${d}"/>
          ${badge ? `<g class="topo-lk-pill" transform="translate(${mx.toFixed(1)} ${my.toFixed(1)}) scale(${tier.sc.toFixed(2)})">
            <rect x="${(-bw / 2).toFixed(1)}" y="-9" width="${bw.toFixed(1)}" height="18" rx="5" stroke="${c}"/>
            <text y="3.2" text-anchor="middle" fill="${c}">${esc(badge)}</text>
          </g>` : ""}
        </g>`;
      }).join("");

      const svgLayers = layerHeaders.map(lh => `
        <g class="topo-lh">
          <text x="28" y="${lh.y}" class="topo-lh-txt">${esc(lh.title)}</text>
          <line x1="28" y1="${lh.y + 6}" x2="${W - 28}" y2="${lh.y + 6}" class="topo-lh-line"/>
        </g>`).join("");

      const r = tier.r, haloR = r + 5, spofR = r + 7.5, icScale = (r / 28).toFixed(2), icOff = (-12 * (r / 28)).toFixed(1);
      const pillW = Math.round(r * 1.35), pillH = Math.max(11, Math.round(r * 0.56));
      const nmY = (r + pillH * 0.5 + 13 * tier.sc).toFixed(1);
      const subY = (r + pillH * 0.5 + 25 * tier.sc).toFixed(1);
      const ipY = (r + pillH * 0.5 + 37 * tier.sc).toFixed(1);

      const svgNodes = devs.map(d => {
        const p = pos[d.id], c = stCol(d.status);
        const isSel = sel === d.id;
        const stLbl = d.status === "up" ? "UP" : d.status === "down" ? "DOWN" : d.status === "degraded" ? "WARN" : "UNK";
        const sub = d.model || t("role_" + d.role);
        const shortName = d.name.length > 20 ? d.name.slice(0, 19) + "…" : d.name;
        const shortSub = sub.length > 22 ? sub.slice(0, 21) + "…" : sub;
        return `<g class="topo-arch-nd ${isSel ? "sel" : ""} st-${d.status || "unknown"}" data-n="${d.id}" transform="translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})">
          <circle class="nd-halo" r="${haloR.toFixed(1)}" stroke="${c}" fill="${c}"/>
          ${spof.has(d.id) ? `<circle r="${spofR.toFixed(1)}" fill="none" stroke="#f59e0b" stroke-width="1.2" stroke-dasharray="3 4" opacity=".85"/>` : ""}
          <circle class="nd-body" r="${r.toFixed(1)}" stroke="${c}"/>
          <g transform="translate(${icOff} ${icOff}) scale(${icScale})"><path class="nd-ic" d="${topoDeviceIcon(d)}"/></g>
          <g transform="translate(0 ${(r - 1).toFixed(1)})">
            <rect class="nd-pill" x="${(-pillW / 2).toFixed(1)}" y="${(-pillH / 2).toFixed(1)}" width="${pillW}" height="${pillH}" rx="${(pillH / 2).toFixed(1)}" fill="${c}"/>
            <text class="nd-pill-t" y="${(pillH * 0.22).toFixed(1)}" text-anchor="middle" style="font-size:${(7.8 * tier.sc).toFixed(1)}px">${stLbl}</text>
          </g>
          ${d.alerts ? `<g transform="translate(${(r * 0.78).toFixed(1)} ${(-r * 0.78).toFixed(1)})"><circle r="${Math.max(6.5, r * 0.32).toFixed(1)}" fill="#ef4444" stroke="var(--topo-node-bg)" stroke-width="1.5"/><text y="2.6" text-anchor="middle" class="nd-al-t">${d.alerts}</text></g>` : ""}
          <text class="nd-name" y="${nmY}" text-anchor="middle" style="font-size:${(11.2 * tier.sc).toFixed(1)}px">${esc(shortName)}</text>
          <text class="nd-sub" y="${subY}" text-anchor="middle" style="font-size:${(9.6 * tier.sc).toFixed(1)}px">${esc(shortSub)}</text>
          <text class="nd-ip" y="${ipY}" text-anchor="middle" style="font-size:${(9.4 * tier.sc).toFixed(1)}px">${esc(d.ip)}</text>
        </g>`;
      }).join("");

      const sm = sitesMeta[siteName];
      const subParts = [sm?.region, sm?.segment].filter(Boolean);
      const subtitle = subParts.length
        ? `${t("Network Architecture")} · ${subParts.join(" • ")}`
        : `${t("Network Architecture")} · ${activeLayers.length > 1 ? t("Security & Distribution Layers") : t("Managed Infrastructure")}`;

      return `<section class="topo-site-card" data-site="${esc(siteName)}">
        <header class="topo-site-hd">
          <div class="topo-site-id">
            <div class="topo-site-ico"><svg viewBox="0 0 24 24"><path d="M4 21V7l8-4 8 4v14M9 21v-4h6v4M9 11h.01M15 11h.01M9 14h.01M15 14h.01"/></svg></div>
            <div>
              <h3>${esc(siteName)}</h3>
              <div class="topo-site-sub">${esc(subtitle)}</div>
            </div>
          </div>
          <div class="topo-health-pill ${stCls}"><i></i><span>${upDevs}/${devs.length} Up • ${esc(stTxt)}</span></div>
        </header>
        <div class="topo-stage-wrap">
          <svg class="topo-stage" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet">
            ${svgLayers}
            <g class="topo-links-layer">${svgLinks}</g>
            <g class="topo-nodes-layer">${svgNodes}</g>
          </svg>
        </div>
        <footer class="topo-site-ft">
          <div class="topo-ft-stats">
            <span>${t("Total Devices")}: <b>${devs.length}</b></span>
            <span>${t("Active Links")}: <b class="${upLinks ? "ok" : ""}">${upLinks} ${t("Link")}</b>${siteLinks.length !== upLinks ? ` / ${siteLinks.length}` : ""}</span>
          </div>
          <div class="topo-live"><i></i><span>${t("Real-time updates active")}</span></div>
        </footer>
      </section>`;
    }).join("");

    /* Cross-site WAN / SD-WAN links strip */
    const crossLinks = data.links.filter(l => B[l.a] && B[l.b] && (B[l.a].site || "Default") !== (B[l.b].site || "Default"));
    const crossHtml = crossLinks.length ? `<section class="topo-site-card topo-wan-card">
      <header class="topo-site-hd">
        <div class="topo-site-id">
          <div class="topo-site-ico"><svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20"/></svg></div>
          <div>
            <h3>${t("Inter-Site Links (WAN / SD-WAN)")}</h3>
            <div class="topo-site-sub">${t("Cross-location connections between managed sites")}</div>
          </div>
        </div>
        <div class="topo-health-pill ${crossLinks.every(l => l.up) ? "ok" : "warn"}"><i></i><span>${crossLinks.filter(l => l.up).length}/${crossLinks.length} Up</span></div>
      </header>
      <div class="topo-wan-list">${crossLinks.map(l => {
        const rawA = B[l.a], rawB = B[l.b];
        const aHub = rawA.root || /head office|\bho\b|pusat/i.test(rawA.site || "");
        const bHub = rawB.root || /head office|\bho\b|pusat/i.test(rawB.site || "");
        const swapWan = (!aHub && bHub) || (aHub === bHub && topoLayer(rawB) < topoLayer(rawA));
        const a = swapWan ? rawB : rawA, b = swapWan ? rawA : rawB;
        const ap = swapWan ? l.b_port : l.a_port, bp = swapWan ? l.a_port : l.b_port;
        const c = linkColor(l), badge = linkBadgeText(l) || "WAN";
        return `<div class="topo-wan-item" data-lk="${l.id}">
          <div class="wan-end"><b>${esc(a.name)}</b><span class="mute sm">${esc(a.site)}${ap ? " · " + esc(ap) : ""}</span></div>
          <div class="wan-mid">
            <svg viewBox="0 0 140 24" class="wan-svg"><line x1="4" y1="12" x2="136" y2="12" class="topo-lk-flow ${l.up ? "" : "dn"}" stroke="${c}"/></svg>
            <span class="topo-nb-tag" style="border-color:${c};color:${c}">${esc(badge)}</span>
          </div>
          <div class="wan-end right"><b>${esc(b.name)}</b><span class="mute sm">${esc(b.site)}${bp ? " · " + esc(bp) : ""}</span></div>
        </div>`;
      }).join("")}</div>
    </section>` : "";

    host.innerHTML = cards + crossHtml;

    /* Bind interactions on layered cards */
    $$("[data-n]", host).forEach(el => {
      const id = +el.dataset.n;
      el.addEventListener("mouseenter", e => {
        showNodeTip(B[id], e);
        const card = el.closest(".topo-site-card");
        if (card) {
          $$(".topo-lk-g", card).forEach(g => {
            const lk = linkBy()[+g.dataset.lk];
            const hit = lk && (lk.a === id || lk.b === id);
            g.classList.toggle("hov-lit", hit);
            g.classList.toggle("hov-dim", !hit);
          });
        }
      });
      el.addEventListener("mousemove", moveTip);
      el.addEventListener("mouseleave", () => {
        hideTip();
        $$(".topo-lk-g", host).forEach(g => g.classList.remove("hov-lit", "hov-dim"));
      });
      el.addEventListener("click", e => { e.stopPropagation(); sel = sel === id ? null : id; renderAll() });
    });
    $$("[data-lk]", host).forEach(el => {
      const lk = linkBy()[+el.dataset.lk];
      el.addEventListener("mouseenter", e => showLinkTip(lk, e));
      el.addEventListener("mousemove", moveTip);
      el.addEventListener("mouseleave", hideTip);
      el.addEventListener("click", e => { e.stopPropagation(); if (canEdit && lk) openLinkModal(lk) });
    });
  };

  /* ---------- Free Graph View (Pan / Zoom / Drag) ---------- */
  const drawGraph = () => {
    const B = by(), spof = new Set(data.spof.map(s => s.id ?? s)), el = $("#tp", v); if (!el) return;
    const ls = data.links.map(l => {
      const rawA = B[l.a], rawB = B[l.b]; if (!rawA || !rawB) return "";
      const { src: a, dst: b } = orientTopoLink(l, rawA, rawB, rawA, rawB, true);
      const c = linkColor(l), badge = linkBadgeText(l);
      const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
      const bw = badge ? Math.max(42, badge.length * 6.4 + 14) : 0;
      return `<g class="topo-lk-g ${l.up ? "up" : "dn"}" data-lk="${l.id}">
        <line class="topo-lk-flow ${l.up ? "" : "dn"}" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${c}"/>
        <line class="topo-lk-hit" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"/>
        ${badge ? `<g class="topo-lk-pill" transform="translate(${mx.toFixed(1)} ${my.toFixed(1)})"><rect x="${(-bw / 2).toFixed(1)}" y="-9" width="${bw.toFixed(1)}" height="18" rx="5" stroke="${c}"/><text y="3.2" text-anchor="middle" fill="${c}">${esc(badge)}</text></g>` : ""}
      </g>`;
    }).join("");
    const un = data.unmanaged.filter(u => u.x != null).map(u => { const p = B[u.device_id]; return p ? `<g><line x1="${p.x}" y1="${p.y}" x2="${u.x}" y2="${u.y}" stroke="var(--mute)" stroke-dasharray="3 4"/><circle cx="${u.x}" cy="${u.y}" r="11" fill="var(--bg2)" stroke="var(--mute)" stroke-dasharray="3 3"/><text x="${u.x}" y="${u.y + 4}" text-anchor="middle" style="fill:var(--mute);font-size:11px">?</text><text x="${u.x}" y="${u.y + 26}" text-anchor="middle" style="fill:var(--mute);font-size:10px">${esc(u.remote_name || u.remote_mac)}</text></g>` : "" }).join("");
    const ns = data.nodes.map(n => {
      const c = stCol(n.status), r = n.root ? 26 : 22;
      return `<g class="nd ${sel === n.id ? "sel" : ""}" data-n="${n.id}" transform="translate(${n.x} ${n.y})" style="cursor:pointer">
        <circle class="ring" r="${r}" stroke="${c}"/>
        ${spof.has(n.id) ? `<circle r="${r + 5}" fill="none" stroke="#f59e0b" stroke-dasharray="2 4" opacity=".85"/>` : ""}
        <g transform="translate(-9 -9) scale(.75)"><path class="ic" d="${topoDeviceIcon(n)}"/></g>
        <text y="${r + 15}" text-anchor="middle" style="font-weight:600">${esc(n.name)}</text>
        <text y="${r + 28}" text-anchor="middle" style="fill:#38bdf8;font-size:9.5px;font-family:var(--f-mono)">${esc(n.ip)}</text>
        ${n.alerts ? `<circle cx="${r - 4}" cy="${-(r - 4)}" r="8" fill="#ef4444"/><text x="${r - 4}" y="${-(r - 7)}" text-anchor="middle" style="fill:#fff;font-size:10px;font-weight:700">${n.alerts}</text>` : ""}
      </g>`;
    }).join("");
    $("#vp", v).setAttribute("transform", `translate(${vp.x} ${vp.y}) scale(${vp.k})`);
    $("#vp", v).innerHTML = (layout.boxes || []).map(b => `<g><rect x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="12" fill="var(--bg3)" stroke="var(--line)"/><text x="${b.x + 12}" y="${b.y + 22}" style="fill:var(--mute);font-size:13px;font-weight:600">${esc(b.site)}</text></g>`).join("") + ls + un + ns;
    $$("[data-n]", $("#vp", v)).forEach(el => {
      const id = +el.dataset.n;
      el.addEventListener("mouseenter", e => showNodeTip(B[id], e));
      el.addEventListener("mousemove", moveTip);
      el.addEventListener("mouseleave", hideTip);
    });
    $$("[data-lk]", $("#vp", v)).forEach(el => {
      const lk = linkBy()[+el.dataset.lk];
      el.addEventListener("mouseenter", e => showLinkTip(lk, e));
      el.addEventListener("mousemove", moveTip);
      el.addEventListener("mouseleave", hideTip);
      el.addEventListener("click", e => { e.stopPropagation(); if (canEdit && lk) openLinkModal(lk) });
    });
  };

  const renderAll = () => {
    if (!data) return;
    $("#tm", v).textContent = `${data.nodes.length} ${t("devices")} · ${data.links.length} ${t("links")}${data.unmanaged.length ? " · " + data.unmanaged.length + " " + t("unmanaged") : ""}`;
    $("#tl", v).hidden = mode !== "layered";
    $("#tp", v).hidden = mode !== "graph";
    $("#rl", v).hidden = mode !== "graph";
    $$("[data-vm]", v).forEach(b => b.classList.toggle("on", b.dataset.vm === mode));
    if (mode === "layered") drawLayered(); else drawGraph();
    renderSide();
  };

  v.innerHTML = html`
    <div class="bar topo-bar">
      <div class="topo-seg" role="tablist">
        <button class="btn sm" data-vm="layered">${t("Layered View")}</button>
        <button class="btn sm" data-vm="graph">${t("Free Graph")}</button>
      </div>
      ${!ownScope ? html`<label class="topo-flt" title="${t("Site")}">${ic("pin")}<select id="tpsite" aria-label="${t("Site")}"></select></label>` : ""}
      ${canEdit ? html`<button class="btn pri" id="addlk">${ic("plus")}${t("Add connection flow")}</button>` : ""}
      <button class="btn" id="rd">${ic("refresh")}${t("Rediscover links")}</button>
      <button class="btn" id="rl">${t("Re-layout")}</button>
      <span class="mute sm right" id="tm"></span>
    </div>
    <div class="topo-hint mute sm">${t("Hover over a device to view performance details and port status.")}${canEdit ? " " + t("Click any link to edit or delete the connection flow.") : ""}</div>
    <div class="topo-wrap">
      <div class="topo-arch" id="tl"></div>
      <div class="topo" id="tp" hidden>
        <svg id="sv"><g id="vp"></g></svg>
        <div class="ctl">
          <button class="btn sm" id="zi">${ic("plus")}</button>
          <button class="btn sm" id="zo"><svg viewBox="0 0 24 24"><path d="M5 12h14"/></svg></button>
          <button class="btn sm" id="zf">${ic("fit")}</button>
        </div>
        <div class="leg">
          <span style="color:#10b981">● ${t("Data / Up")}</span>
          <span style="color:#60a5fa">● MGMT</span>
          <span style="color:#22d3ee">● Uplink</span>
          <span style="color:#f59e0b">● &gt;80% / Backup</span>
          <span style="color:#ef4444">● &gt;95% / ${t("down")}</span>
        </div>
      </div>
      <div class="side topo-side hide" id="side"></div>
    </div>
    <div class="topo-tip" id="tptip" hidden></div>
  `.s;

  $$("[data-vm]", v).forEach(b => b.onclick = () => {
    mode = b.dataset.vm;
    lsSet("node.topo.view", mode);
    renderAll();
    if (mode === "graph") { fit(); drawGraph() }
  });
  $("#tpsite", v)?.addEventListener("change", e => {
    syncTopoSite(e.target.value);
    applySiteFilter(true);
  });
  $("#addlk", v)?.addEventListener("click", () => openLinkModal(null, sel));
  $("#tl", v).addEventListener("click", () => { if (sel != null) { sel = null; renderAll() } });
  const zoom = (f, cx, cy) => { const el = $("#tp", v).getBoundingClientRect(); cx = cx ?? el.width / 2; cy = cy ?? el.height / 2; const k = Math.max(.15, Math.min(4, vp.k * f)); vp.x = cx - (cx - vp.x) * k / vp.k; vp.y = cy - (cy - vp.y) * k / vp.k; vp.k = k; drawGraph() };
  $("#zi", v).onclick = () => zoom(1.3); $("#zo", v).onclick = () => zoom(1 / 1.3); $("#zf", v).onclick = () => { fit(); drawGraph() };
  $("#rl", v).onclick = () => { layout(data.nodes, data.links, Math.max(760, $("#tp", v).clientWidth), Math.max(500, $("#tp", v).clientHeight)); data.unmanaged.forEach((u, i) => { const p = by()[u.device_id]; if (p) { u.x = p.x + 68 + (i % 3) * 24; u.y = p.y + 92 } }); fit(); drawGraph() };
  let rdTimer = null;
  const stopRd = () => {
    if (rdTimer) { clearInterval(rdTimer); rdTimer = null }
    const b = $("#rd", v);
    if (b) { b.disabled = false; b.innerHTML = `${ic("refresh").s}${esc(t("Rediscover links"))}` }
  };
  $("#rd", v).onclick = async () => {
    const b = $("#rd", v);
    if (b.disabled) return;
    b.disabled = true;
    b.textContent = t("Discovering") + "…";
    try {
      const { job } = await post("/topology/discover");
      toast(t("Discovery started"));
      rdTimer = setInterval(async () => {
        try {
          const j = await api("/jobs/" + job);
          if (j.state === "running") {
            if (j.total) b.textContent = `${t("Discovering")} (${j.done ?? 0}/${j.total})…`;
            return;
          }
          stopRd();
          if (j.state === "error") return toast(j.error || t("Discovery failed"), true);
          await load(false);
          toast(`${t("Done")}: ${j.links ?? 0} ${t("links")}`);
        } catch (er) {
          stopRd();
          fail(er);
        }
      }, 1500);
    } catch (e) {
      stopRd();
      fail(e);
    }
  };
  NODE.cleanup = () => { if (rdTimer) { clearInterval(rdTimer); rdTimer = null } };

  const sv = $("#sv", v), loc = e => { const r = sv.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top] };
  sv.addEventListener("pointerdown", e => {
    if (e.target.closest("[data-lk]")) return;
    sv.setPointerCapture(e.pointerId); pts.set(e.pointerId, loc(e));
    const g = e.target.closest("[data-n]");
    drag = pts.size > 1 ? null : g ? { n: by()[g.dataset.n], moved: false } : { pan: true };
    pinch = 0;
  });
  sv.addEventListener("pointermove", e => {
    if (!pts.has(e.pointerId)) return; const [x, y] = loc(e), [px, py] = pts.get(e.pointerId); pts.set(e.pointerId, [x, y]);
    if (pts.size === 2) { const [a, b] = [...pts.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]); if (pinch) zoom(d / pinch, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2); pinch = d; return }
    if (!drag) return; const dx = x - px, dy = y - py;
    if (drag.pan) { vp.x += dx; vp.y += dy } else { drag.moved = drag.moved || Math.hypot(dx, dy) > 2; drag.n.x += dx / vp.k; drag.n.y += dy / vp.k; data.unmanaged.filter(u => u.device_id === drag.n.id && u.x != null).forEach(u => { u.x += dx / vp.k; u.y += dy / vp.k }) }
    drawGraph();
  });
  const up = e => { pts.delete(e.pointerId); if (drag && !drag.pan && !drag.moved) { sel = drag.n.id; renderAll() } else if (drag?.pan && !drag.moved && e.target === sv) { sel = null; renderAll() } drag = null; pinch = 0 };
  sv.addEventListener("pointerup", up); sv.addEventListener("pointercancel", up);
  sv.addEventListener("wheel", e => { e.preventDefault(); const [x, y] = loc(e); zoom(e.deltaY < 0 ? 1.12 : 1 / 1.12, x, y) }, { passive: false });

  await load(true, true);
  every(20, async () => { if (!pts.size) await load(false) });
};

/* ---------- Remote ---------- */
NODE.pages.remote = async (v, r) => {
  const devs = (await api("/devices")).filter(d => !S.site || d.site === S.site), pre = r.q.get("device") || "";
  let tab = r.q.get("tab") || (pre ? "ping" : "trace");
  const tabs = ["trace", "ping", "traceroute", "tcp", "dns", "snmp", "exec"];
  const target = html`<div class="row"><input id="dv" list="dvl" autocomplete="off" placeholder="${t("Type a name, IP or site, or any host")}" value="${((d0) => d0 ? devLabel(d0) : "")(devs.find(d => String(d.id) === pre))}" style="width:min(320px,100%)">${devList("dvl", devs)}</div>`;
  const body = () => {
    if (tab === "trace") { NODE.pages.utilities($("#tb", v)); return }
    const x = {
      ping: html`<button class="btn pri" id="go">Ping</button>`, traceroute: html`<button class="btn pri" id="go">Traceroute</button>`,
      tcp: html`<input id="pt" type="number" placeholder="port" style="max-width:110px" value="443"><button class="btn pri" id="go">${t("Check port")}</button>`,
      dns: html`<input id="nm" placeholder="name.example.com" style="max-width:260px"><button class="btn pri" id="go">${t("Resolve")}</button>`,
      snmp: html`<input id="oid" placeholder="1.3.6.1.2.1.1.1.0" style="max-width:260px" value="1.3.6.1.2.1.1.1.0"><select id="md"><option value="get">GET</option><option value="walk">WALK</option></select><button class="btn pri" id="go">SNMP</button>`,
      exec: "",
    }[tab];
    $("#tb", v).innerHTML = (tab === "exec" ? "" : html`<div class="card">${target}<div class="row" style="margin-top:10px">${x}</div><pre class="out hide" id="o"></pre></div>`.s);
    if (tab === "exec") return execUi();
    $("#go", v).onclick = run;
  };
  const execUi = () => {
    $("#tb", v).innerHTML = html`<div class="card"><p class="mute sm">${t("Runs read-only commands on several devices at once. Other commands are blocked here.")}</p>
      <label class="f"><span>${t("Commands (one per line)")}</span><textarea id="cm" class="mono">show version</textarea></label>
      <input id="cf" placeholder="${t("Filter the list by name, IP or site")}" style="max-width:360px;margin-bottom:8px">
      <div class="tw" style="max-height:230px;overflow:auto;margin-bottom:10px"><table><tbody>${devs.map(d => html`<tr data-s="${(d.name + " " + d.ip + " " + d.site).toLowerCase()}"><td style="width:30px"><input type="checkbox" class="ck" value="${d.id}" ${String(d.id) === pre ? "checked" : ""} style="min-height:auto;width:auto"></td><td>${d.name}</td><td class="mute hide-sm">${d.ip}</td></tr>`)}</tbody></table></div>
      <button class="btn pri" id="go">${t("Run")}</button><div id="eo"></div></div>`.s;
    $("#cf", v).oninput = e => { const q = e.target.value.toLowerCase(); $$("tr[data-s]", v).forEach(r => r.hidden = !!q && !r.dataset.s.includes(q)) };
    $("#go", v).onclick = async e => {
      const ids = $$(".ck:checked", v).map(c => +c.value), cmds = $("#cm", v).value.split("\n").map(s => s.trim()).filter(Boolean); if (!ids.length) return toast(t("Pick at least one device"), true);
      e.target.disabled = true;
      try { const res = await post("/remote/exec", { device_ids: ids, commands: cmds }); $("#eo", v).innerHTML = res.map(r => html`<h4 style="margin:14px 0 0">${r.device} ${chip(r.ok ? "up" : "down", r.ok ? "OK" : t("Error"))}</h4>${r.ok ? r.results.map(x => html`<pre class="out">$ ${x.cmd}\n${x.out}</pre>`) : html`<div class="sm" style="color:var(--red)">${r.error}</div>`}`).join("") } catch (er) { fail(er) }
      e.target.disabled = false;
    };
  };
  const run = async e => {
    const typed = $("#dv", v).value.trim(), f = devFind(typed, devs); if (!typed) return toast(t("Pick a device or type a host"), true);
    if (f?.many) return toast(f.many + " " + t("devices match, type a little more"), true);
    const did = f?.dev?.id || null, host = did ? "" : typed;
    const b = { device_id: did, host }, o = $("#o", v); o.classList.remove("hide"); o.textContent = "…"; e.target.disabled = true;
    try {
      let res;
      if (tab === "ping") { res = await post("/remote/ping", b); o.textContent = `${res.host}\n${res.reachable ? "reachable" : "NOT reachable"}\navg ${res.avg_ms ?? "-"} ms · loss ${res.loss_pct}%` }
      else if (tab === "traceroute") { res = await post("/remote/traceroute", b); o.textContent = res.output }
      else if (tab === "tcp") { res = await post("/remote/tcp", { ...b, port: +$("#pt", v).value }); o.textContent = res.open ? `open (${res.ms} ms)` : `closed or filtered\n${res.error || ""}` }
      else if (tab === "dns") { res = await post("/remote/dns", { host: host || "", name: $("#nm", v).value.trim() }); o.textContent = res.addresses.join("\n") || res.error }
      else { res = await post("/remote/snmp", { ...b, oid: $("#oid", v).value.trim(), mode: $("#md", v).value }); o.textContent = res.rows.map(r => r.join("  =  ")).join("\n") }
    } catch (er) { o.textContent = er.message }
    e.target.disabled = false;
  };
  v.innerHTML = html`<div class="tabs">${tabs.map(k => html`<button data-t="${k}" class="${k === tab ? "on" : ""}">${{ trace: "Trace & Utilities", ping: "Ping", traceroute: "Traceroute", tcp: t("TCP port"), dns: "DNS", snmp: "SNMP", exec: t("Multi-device commands") }[k]}</button>`)}</div><div id="tb"></div>`.s;
  $$("[data-t]", v).forEach(b => b.onclick = () => { tab = b.dataset.t; $$("[data-t]", v).forEach(x => x.classList.toggle("on", x === b)); body() });
  body();
};

/* ---------- SSH / Telnet Split-Screen Workbench ---------- */
const sshFam = d => {
  const s = `${d?.os_profile || ""} ${d?.vendor || ""} ${d?.model || ""}`.toLowerCase();
  if (/comware|h3c|hpe/.test(s)) return "comware";
  if (/huawei|vrp/.test(s)) return "huawei";
  if (/mikrotik|routeros/.test(s)) return "mikrotik";
  if (/forti/.test(s)) return "fortinet";
  if (/palo|pan-?os/.test(s)) return "paloalto";
  if (/juniper|junos/.test(s)) return "juniper";
  if (/aruba|aoscx/.test(s)) return "aruba";
  return "cisco";
};

/* Semantic ANSI colorizer for live SSH output (skips interactive screen-control ANSI chunks) */
function colorizeCliChunk(raw) {
  if (!raw || /\x1b\[\d*(?:;\d*)*[HfJmKsuhl]|\x1b[=>]/.test(raw)) return raw;
  const lineClr = ln => {
    const t0 = ln.trim();
    if (!t0) return ln;
    if (/^(#|!|description\b|remark\b)/.test(t0)) return `\x1b[90m${ln}\x1b[0m`;
    if (/^(interface|acl|vlan|traffic\s+\S+|qos\s+policy|user-profile|bgp|ospf|router\s+\S+|ip\s+access-list|config\s+|set\s+deviceconfig)/i.test(t0)) {
      return `\x1b[1;36m${ln}\x1b[0m`;
    }
    return ln
      .replace(/\b(permit|connected|succeeded|established|pass|enabled?|up)\b/gi, "\x1b[32m$1\x1b[0m")
      .replace(/\b(deny|shutdown|err-?disabled|critical|failed?|error|down|drop(?:ped)?)\b/gi, "\x1b[31m$1\x1b[0m")
      .replace(/\b(undo|warning|discard|trunk|half-duplex)\b/gi, "\x1b[33m$1\x1b[0m")
      .replace(/(\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\b|\b[0-9a-f]{4}[.-][0-9a-f]{4}[.-][0-9a-f]{4}\b|\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b)/gi, "\x1b[96m$1\x1b[0m");
  };
  const parts = raw.split(/(\r?\n)/);
  for (let i = 0; i < parts.length; i += 2) parts[i] = lineClr(parts[i]);
  return parts.join("");
}

/* Safe HTML syntax highlighting for config & diagnostics panels */
function hlConfigHtml(text, q = "") {
  const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const terms = (q || "").trim().split(/\s+/).filter(Boolean);
  return String(text || "").split("\n").map(rawLn => {
    let ln = esc(rawLn);
    const t0 = rawLn.trim();
    if (/^(#|!)/.test(t0)) {
      ln = `<span class="cl-cmt">${ln}</span>`;
    } else if (/^(interface|acl|vlan|traffic\s+\S+|qos\s+policy|user-profile|ip\s+route(?:-static)?|bgp|ospf|router\s+\S+|ip\s+access-list)/i.test(t0)) {
      ln = `<span class="cl-hd">${ln}</span>`;
    } else {
      ln = ln
        .replace(/\b(permit|connected|succeeded|established|pass|enable[d]?|up)\b/gi, '<span class="cl-ok">$1</span>')
        .replace(/\b(deny|shutdown|err-?disabled|critical|fail(?:ed)?|error|down|drop(?:ped)?)\b/gi, '<span class="cl-bad">$1</span>')
        .replace(/\b(undo|no\s+|warning|discard|trunk|packet-filter|if-match|qos apply)\b/gi, '<span class="cl-wrn">$1</span>')
        .replace(/(\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\b|\b[0-9a-f]{4}[.-][0-9a-f]{4}[.-][0-9a-f]{4}\b)/gi, '<span class="cl-ip">$1</span>');
    }
    if (terms.length) {
      const mRe = new RegExp(`(${terms.map(escRe).join("|")})(?![^<]*>)`, "gi");
      ln = ln.replace(mRe, "<mark>$1</mark>");
    }
    return ln;
  }).join("\n");
}

/* Block-aware + Cross-Reference running-config search */
function splitConfigStanzas(fullText) {
  const blocks = [];
  let cur = [];
  const isNewRoot = s => /^(interface\s|acl\s|vlan\s+\d|traffic\s+(?:classifier|behavior)\s|qos\s+policy\s|user-profile\s|ip\s+access-list\s|router\s|bgp\s|ospf\s|snmp-agent|ip\s+route)/i.test(s);
  for (const raw of String(fullText || "").split("\n")) {
    const s = raw.trim();
    if (!s) continue;
    if (s === "#" || s === "!") {
      if (cur.length) { blocks.push(cur); cur = []; }
      continue;
    }
    if (!raw.startsWith(" ") && !raw.startsWith("\t") && isNewRoot(s) && cur.length) {
      blocks.push(cur);
      cur = [raw];
      continue;
    }
    cur.push(raw);
  }
  if (cur.length) blocks.push(cur);
  return blocks.map((lines, idx) => {
    const text = lines.join("\n");
    const hdr = lines[0]?.trim() || "";
    const kind = /^acl\s|ip\s+access-list|^traffic\s|^qos\s+policy|^user-profile/i.test(hdr) ? "acl"
      : /^interface\s/i.test(hdr) ? "iface"
      : /^vlan\s/i.test(hdr) ? "vlan"
      : /^ip\s+route|^router\s|^bgp\s|^ospf\s/i.test(hdr) ? "routing"
      : /ip address|ntp|syslog|loghost|info-center|snmp/i.test(text) ? "ip" : "other";
    return { idx, hdr, kind, text, low: text.toLowerCase() };
  });
}

function filterConfigStanzas(stanzas, sec, q) {
  let pool = stanzas;
  if (sec === "iface") pool = pool.filter(b => b.kind === "iface");
  else if (sec === "vlan") pool = pool.filter(b => b.kind === "vlan" || /\bvlan\b/i.test(b.low));
  else if (sec === "ip") pool = pool.filter(b => b.kind === "ip" || /ip address|ntp|syslog|loghost|info-center/i.test(b.low));
  else if (sec === "acl") pool = pool.filter(b => b.kind === "acl" || /packet-filter|access-group|qos apply|if-match acl|ssh server|aaa|local-user/i.test(b.low));
  else if (sec === "routing") pool = pool.filter(b => b.kind === "routing" || /ip route|bgp|ospf|rip|isis|bfd/i.test(b.low));

  const query = (q || "").trim().toLowerCase();
  if (!query) return { matched: pool, refIds: [] };

  const terms = query.split(/\s+/).filter(Boolean);
  const direct = pool.filter(b => terms.every(tm => b.low.includes(tm)));
  const matchedSet = new Set(direct.map(b => b.idx));

  // Semantic cross-reference expansion: if searching ACL / policy / classifier / interface,
  // automatically pull related stanzas referencing the same ACL ID, classifier, or QoS policy!
  const relTokens = new Set();
  for (const b of direct) {
    let m;
    if ((m = b.hdr.match(/^(?:acl\s+(?:advanced|basic|number)\s+|ip\s+access-list\s+(?:extended|standard)\s+)(\S+)/i))) relTokens.add(m[1].toLowerCase());
    if ((m = b.hdr.match(/^traffic\s+classifier\s+(\S+)/i))) relTokens.add(m[1].toLowerCase());
    if ((m = b.hdr.match(/^qos\s+policy\s+(\S+)/i))) relTokens.add(m[1].toLowerCase());
    for (const ln of b.low.split("\n")) {
      const m2 = ln.match(/\b(?:if-match\s+acl|packet-filter(?:\s+ipv6)?|access-group|qos\s+apply\s+policy)\s+(\S+)/i);
      if (m2) relTokens.add(m2[1].toLowerCase());
      const m3 = ln.match(/^\s*classifier\s+(\S+)/i);
      if (m3) relTokens.add(m3[1].toLowerCase());
    }
  }
  if (relTokens.size) {
    for (const b of pool) {
      if (matchedSet.has(b.idx)) continue;
      for (const tok of relTokens) {
        if (tok.length >= 2 && new RegExp(`(?:^|\\s)${tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:\\s|$)`).test(b.low)) {
          matchedSet.add(b.idx);
          break;
        }
      }
    }
  }
  return { matched: pool.filter(b => matchedSet.has(b.idx)), refIds: [...relTokens] };
}

const sshBuildAssist = (fam, sc, f) => {
  const p = (f.port || "Gi1/0/1").trim(), v = (f.vlan || "10").trim(), d = (f.desc || "").trim(),
    dst = (f.dst || "0.0.0.0 0.0.0.0").trim(), gw = (f.gw || "10.0.0.1").trim(),
    srv = (f.srv || location.hostname).trim(), ipm = (f.ipm || "10.0.10.1 255.255.255.0").trim(),
    lag = (f.lag || "1").trim(), acl = (f.acl || "3100").trim(), aact = (f.aact || "permit").trim(),
    aprot = (f.aprot || "tcp").trim(), asrc = (f.asrc || "any").trim(), adst = (f.adst || "any").trim(),
    aport = (f.aport || "").trim(), save = f.save !== false;

  const wrap = (cPre, cmds, cPost) => [...cPre, ...cmds, ...cPost];
  const cfgPre = fam === "comware" || fam === "huawei" ? ["system-view"] : fam === "mikrotik" || fam === "fortinet" ? [] : ["configure terminal"];
  const cfgPost = fam === "comware" ? ["return", ...(save ? ["save force"] : [])]
    : fam === "huawei" ? ["return", ...(save ? ["save"] : [])]
    : fam === "mikrotik" || fam === "fortinet" ? []
    : ["end", ...(save ? ["write memory"] : [])];

  if (sc === "access_vlan") {
    if (fam === "comware") return wrap(cfgPre, [`interface ${p}`, "port link-type access", `port access vlan ${v}`, ...(d ? [`description ${d}`] : []), "quit"], cfgPost);
    if (fam === "huawei") return wrap(cfgPre, [`interface ${p}`, "port link-type access", `port default vlan ${v}`, ...(d ? [`description ${d}`] : []), "quit"], cfgPost);
    if (fam === "aruba") return wrap(cfgPre, [`interface ${p}`, `vlan access ${v}`, ...(d ? [`description ${d}`] : []), "exit"], cfgPost);
    if (fam === "mikrotik") return [`/interface bridge port set [find interface="${p}"] pvid=${v}`, ...(d ? [`/interface set [find name="${p}"] comment="${d}"`] : [])];
    return wrap(cfgPre, [`interface ${p}`, "switchport mode access", `switchport access vlan ${v}`, ...(d ? [`description ${d}`] : []), "exit"], cfgPost);
  }
  if (sc === "trunk_vlan") {
    if (fam === "comware" || fam === "huawei") return wrap(cfgPre, [`interface ${p}`, "port link-type trunk", `port trunk permit vlan ${v}`, ...(d ? [`description ${d}`] : []), "quit"], cfgPost);
    if (fam === "aruba") return wrap(cfgPre, [`interface ${p}`, `vlan trunk allowed ${v}`, "exit"], cfgPost);
    return wrap(cfgPre, [`interface ${p}`, "switchport mode trunk", `switchport trunk allowed vlan add ${v}`, "exit"], cfgPost);
  }
  if (sc === "new_vlan") {
    if (fam === "comware" || fam === "huawei") return wrap(cfgPre, [`vlan ${v}`, ...(d ? [`name ${d.replace(/\s+/g, "_")}`] : []), "quit"], cfgPost);
    if (fam === "mikrotik") return [`/interface vlan add name="${d || "vlan" + v}" vlan-id=${v} interface=${p}`];
    return wrap(cfgPre, [`vlan ${v}`, ...(d ? [`name ${d.replace(/\s+/g, "_")}`] : []), "exit"], cfgPost);
  }
  if (sc === "svi_ip") {
    if (fam === "comware" || fam === "huawei") return wrap(cfgPre, [`interface Vlan-interface${v}`, ...(d ? [`description ${d}`] : []), `ip address ${ipm}`, "undo shutdown", "quit"], cfgPost);
    if (fam === "mikrotik") return [`/ip address add address=${ipm} interface=${p}${d ? ` comment="${d}"` : ""}`];
    return wrap(cfgPre, [`interface Vlan${v}`, ...(d ? [`description ${d}`] : []), `ip address ${ipm}`, "no shutdown", "exit"], cfgPost);
  }
  if (sc === "lacp") {
    if (fam === "comware") return wrap(cfgPre, [`interface Bridge-Aggregation${lag}`, "link-aggregation mode dynamic", "quit", `interface ${p}`, `port link-aggregation group ${lag}`, "quit"], cfgPost);
    if (fam === "huawei") return wrap(cfgPre, [`interface Eth-Trunk${lag}`, "mode lacp-static", "quit", `interface ${p}`, `eth-trunk ${lag}`, "quit"], cfgPost);
    return wrap(cfgPre, [`interface ${p}`, `channel-group ${lag} mode active`, "exit"], cfgPost);
  }
  if (sc === "port_hardening") {
    if (fam === "comware" || fam === "huawei") return wrap(cfgPre, [`interface ${p}`, ...(d ? [`description ${d}`] : []), "undo shutdown", "stp edged-port enable", "stp bpdu-protection", "quit"], cfgPost);
    if (fam === "aruba") return wrap(cfgPre, [`interface ${p}`, ...(d ? [`description ${d}`] : []), "no shutdown", "spanning-tree port-type admin-edge", "spanning-tree bpdu-guard", "exit"], cfgPost);
    return wrap(cfgPre, [`interface ${p}`, ...(d ? [`description ${d}`] : []), "no shutdown", "spanning-tree portfast", "spanning-tree bpduguard enable", "exit"], cfgPost);
  }
  if (sc === "acl_filter") {
    if (fam === "comware" || fam === "huawei") {
      const rule = `rule ${aact} ${aprot}${asrc !== "any" ? ` source ${asrc}` : ""}${adst !== "any" ? ` destination ${adst}` : ""}${aport ? ` destination-port eq ${aport}` : ""}`;
      return wrap(cfgPre, [`acl advanced ${acl}`, ...(d ? [`description ${d}`] : []), rule, "quit", `interface ${p}`, `packet-filter ${acl} inbound`, "quit"], cfgPost);
    }
    const rule = `${aact} ${aprot} ${asrc} ${adst}${aport ? ` eq ${aport}` : ""}`;
    return wrap(cfgPre, [`ip access-list extended ${acl}`, ...(d ? [`remark ${d}`] : []), rule, "exit", `interface ${p}`, `ip access-group ${acl} in`, "exit"], cfgPost);
  }
  if (sc === "static_route") {
    if (fam === "comware" || fam === "huawei") return wrap(cfgPre, [`ip route-static ${dst} ${gw}`], cfgPost);
    if (fam === "mikrotik") return [`/ip route add dst-address=${dst} gateway=${gw}`];
    return wrap(cfgPre, [`ip route ${dst} ${gw}`], cfgPost);
  }
  if (sc === "syslog_ntp") {
    if (fam === "comware" || fam === "huawei") return wrap(cfgPre, ["info-center enable", `info-center loghost ${srv}`, `ntp-service unicast-server ${srv}`], cfgPost);
    if (fam === "mikrotik") return [`/system logging action add name=node target=remote remote=${srv} remote-port=514`, "/system logging add topics=info action=node", `/system ntp client set enabled=yes servers=${srv}`];
    if (fam === "fortinet") return ["config log syslogd setting", "set status enable", `set server ${srv}`, "set port 514", "end"];
    return wrap(cfgPre, [`logging host ${srv}`, "logging trap informational", `ntp server ${srv}`], cfgPost);
  }
  return [];
};

const sshPlaybook = fam => {
  if (fam === "comware" || fam === "huawei") return {
    "L2 & Switching": [["Interfaces", "display interface brief"], ["MAC Table", "display mac-address"], ["VLANs", "display vlan"], ["STP Brief", "display stp brief"], ["LACP / Agg", "display link-aggregation summary"], ["LLDP", "display lldp neighbor-information list"], ["DHCP Snoop", "display dhcp snooping trust"]],
    "L3 & Security": [["ARP Table", "display arp"], ["Routes", "display ip routing-table"], ["OSPF Peer", "display ospf peer brief"], ["BGP Peer", "display bgp peer ipv4"], ["ACL All", "display acl all"], ["Packet Filter", "display packet-filter statistics interface brief"]],
    "Hardware & Logs": [["CPU", "display cpu-usage"], ["Memory", "display memory"], ["Optics / Env", "display environment"], ["Power / Fan", "display power"], ["Logs", "display logbuffer"], ["Alarms", "display alarm all"]],
  };
  if (fam === "mikrotik") return {
    "L2 & L3": [["Interfaces", "/interface print"], ["Bridge Host", "/interface bridge host print"], ["ARP", "/ip arp print"], ["Routes", "/ip route print"], ["Neighbours", "/ip neighbor print"]],
    "Security & Health": [["Firewall Filter", "/ip firewall filter print stats"], ["NAT", "/ip firewall nat print stats"], ["Resources", "/system resource print"], ["Health", "/system health print"], ["Logs", "/log print"]],
  };
  if (fam === "paloalto") return {
    "Network & Sessions": [["Interfaces", "show interface all"], ["ARP", "show arp all"], ["Routes", "show routing route"], ["BGP", "show routing protocol bgp peer"], ["Sessions", "show session info"], ["Drop Counters", "show counter global filter delta yes severity drop"]],
    "VPN & System": [["IKE SA", "show vpn ike-sa"], ["VPN Flow", "show vpn flow"], ["HA State", "show high-availability state"], ["System Logs", "show log system direction equal backward"]],
  };
  if (fam === "fortinet") return {
    "Network & System": [["Interfaces", "get system interface physical"], ["ARP", "get system arp"], ["Routes", "get router info routing-table all"], ["BGP", "get router info bgp summary"], ["Sessions", "diagnose sys session stat"], ["Perf Status", "get system performance status"], ["IPsec", "get vpn ipsec tunnel summary"]],
  };
  return {
    "L2 & Switching": [["Interfaces", "show interfaces status"], ["MAC Table", "show mac address-table"], ["VLANs", "show vlan brief"], ["STP", "show spanning-tree summary"], ["Port-Channel", "show etherchannel summary"], ["LLDP", "show lldp neighbors"], ["Port Errors", "show interfaces counters errors"]],
    "L3 & Security": [["IP Brief", "show ip interface brief"], ["ARP Table", "show ip arp"], ["Routes", "show ip route"], ["OSPF Peer", "show ip ospf neighbor"], ["BGP Peer", "show ip bgp summary"], ["ACLs", "show access-lists"]],
    "Hardware & Logs": [["CPU", "show processes cpu sorted | exclude 0.00"], ["Memory", "show memory statistics"], ["Optics / Env", "show environment all"], ["Logs", "show logging | last 40"]],
  };
};

NODE.pages.ssh = async (v, r) => {
  const devs = (await api("/devices")).filter(d => !S.site || d.site === S.site), pre = r.arg[0] || "", prof = await api("/profiles");
  let sideOpen = true, sideTab = r.q?.get("side") || "faceplate", curDev = devs.find(d => d.id == pre) || null, logBuf = "";
  let devIfs = [], siteVlans = [], parsed = { interfaces: {}, vlans: [], ips: [], acls: [], routes: [], insights: [] }, liveCfgText = "", selPort = r.q?.get("port") || "", tsMode = "side", tsOut = "", parseTm = null;
  let colorCli = lsGet("node.sshColor") !== "0", insSub = "ports", cfgSearchQ = "", cfgSec = "all";

  const splitSaved = +lsGet("node.sshSplit") || 55;
  v.innerHTML = html`<div class="bar" style="margin-bottom:8px">
      <input id="dv" list="dvl" autocomplete="off" placeholder="${t("Type a name, IP or site")}" value="${curDev ? devLabel(curDev) : ""}" style="width:min(265px,100%)">${devList("dvl", devs)}
      <select id="pr"><option value="ssh">SSH</option><option value="telnet" ${r.q.get("proto") === "telnet" ? "selected" : ""}>Telnet</option></select>
      <button class="btn pri" id="cn">${t("Connect")}</button><button class="btn" id="dc" disabled>${t("Disconnect")}</button>
      <span class="mute sm" id="st"></span>
      <span class="right row sm">
        <button type="button" class="btn sm" id="refBtn" title="${t("CLI Reference by Vendor (opens without disconnecting)")}">${raw('<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 5h7a3 3 0 0 1 3 3v12a2.5 2.5 0 0 0-2.5-2.5H2zM22 5h-7a3 3 0 0 0-3 3v12a2.5 2.5 0 0 1 2.5-2.5H22z"/></svg>')}${t("Reference")}</button>
        <button type="button" class="btn sm ${colorCli ? "pri" : ""}" id="clrBtn" title="${t("Toggle CLI semantic syntax coloring")}">${raw('<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3a9 9 0 0 0 0 18h1.5a2.5 2.5 0 0 0 0-5H12a2 2 0 0 1 0-4h5a4 4 0 0 0 4-4c0-2.8-3.8-5-9-5z"/><circle cx="7.5" cy="11.5" r=".8"/><circle cx="9.5" cy="7.5" r=".8"/><circle cx="14.5" cy="7.5" r=".8"/></svg>')}Color</button>
        <button type="button" class="btn sm" id="syncLive" title="${t("Pull & auto-detect config, VLANs, ACLs & insights")}">${raw('<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>')}${t("Sync Config")}</button>
        <button type="button" class="btn sm" id="dlLog" title="${t("Download session transcript")}">${ic("dl")}.txt</button>
        <button type="button" class="btn sm" id="tgSide">${raw('<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M15 4v16"/></svg>')}${t("Workbench")}</button>
      </span>
    </div>
    <div class="row sm" style="margin-bottom:6px;gap:8px;align-items:center">
      <div id="bmk" class="row sm bmbar" style="margin:0"></div>
      <div id="qk" class="row sm" style="margin:0;flex:1;overflow-x:auto;scrollbar-width:none;flex-wrap:nowrap"></div>
    </div>
    <div class="ssh-wb" id="wb" style="grid-template-columns:minmax(0,${splitSaved}fr) 6px minmax(360px,${100 - splitSaved}fr)">
      <div style="min-height:0;height:100%"><div class="term" id="tm"></div></div>
      <div class="ssh-split" id="wbSplit" title="${t("Drag to resize panels")}"></div>
      <aside class="ssh-side" id="side"></aside>
    </div>`.s;

  let term, fit, ws;
  const st = x => { const e = $("#st", v); if (e) e.textContent = x };
  const sendLine = cmd => {
    if (!ws || ws.readyState !== 1) return toast(t("Connect to the device first"), true);
    ws.send(JSON.stringify({ t: "d", d: cmd + "\r" }));
    term?.focus();
  };
  const sendBlock = lines => {
    if (!ws || ws.readyState !== 1) return toast(t("Connect to the device first"), true);
    ws.send(JSON.stringify({ t: "d", d: lines.join("\r") + "\r" }));
    term?.focus();
    toast(`${lines.length} ${t("commands sent to terminal")}`);
  };

  const loadDeviceCtx = async dv => {
    if (!dv) { devIfs = []; parsed = { interfaces: {}, vlans: [], ips: [], acls: [], routes: [], insights: [] }; liveCfgText = ""; selPort = ""; return }
    const [ifs, vls, lp] = await Promise.all([
      api(`/devices/${dv.id}/interfaces`).catch(() => []),
      api("/ipam/vlans").catch(() => []),
      post(`/devices/${dv.id}/live-parse`, { text: "" }).catch(() => null),
    ]);
    devIfs = ifs || [];
    siteVlans = (vls || []).filter(x => !dv.site || !x.site || x.site === dv.site);
    if (lp?.parsed) parsed = { acls: [], routes: [], insights: [], ...lp.parsed };
    if (!selPort && devIfs.length) selPort = devIfs.find(x => x.oper_up)?.name || devIfs[0].name;
  };

  const runLiveParse = async (opts = {}) => {
    if (!curDev) return;
    const txt = (logBuf || "").trim();
    if (!txt && !opts.allowEmpty) return;
    try {
      const r = await post(`/devices/${curDev.id}/live-parse`, { text: txt, save_snapshot: !!opts.save_snapshot, sync_ipam: !!opts.sync_ipam });
      if (r?.parsed) {
        const hasNew = Object.keys(r.parsed.interfaces || {}).length || (r.parsed.vlans || []).length || (r.parsed.ips || []).length || (r.parsed.acls || []).length;
        if (hasNew) {
          parsed = { acls: [], routes: [], insights: [], ...r.parsed };
          if (txt.length > 60) liveCfgText = txt;
        }
        if (opts.toast) {
          toast(`${t("Detected")}: ${Object.keys(parsed.interfaces || {}).length} ports · ${(parsed.vlans || []).length} VLANs · ${(parsed.acls || []).length} ACLs · ${(parsed.insights || []).length} insights`);
        }
        drawSide();
      }
    } catch (er) { if (opts.toast) fail(er) }
  };

  const drawSide = async () => {
    const s = $("#side", v); if (!s || !sideOpen) return;
    const dv = curDev || devFind($("#dv", v).value, devs)?.dev;
    const vCnt = (parsed.vlans || []).length, insCnt = (parsed.insights || []).length;
    const tabs = [
      ["faceplate", t("Faceplate")],
      ["assist", t("Config Assistant")],
      ["config", t("Running Config") + (vCnt ? ` (${vCnt}V)` : "")],
      ["insights", t("Insights") + (insCnt ? ` (${insCnt})` : "")],
      ["troubleshoot", t("Troubleshoot")],
    ];
    s.innerHTML = html`<div class="tabs">${tabs.map(([k, l]) => html`<button type="button" data-st="${k}" class="${sideTab === k ? "on" : ""}">${l}</button>`)}</div><div id="sb"></div>`.s;
    $$("[data-st]", s).forEach(b => b.onclick = () => { sideTab = b.dataset.st; drawSide() });
    const sb = $("#sb", s);
    if (!dv) { sb.innerHTML = `<div class="empty">${esc(t("Select a device to open Faceplate, Config Assistant, Running Config, Insights, and Troubleshooting."))}</div>`; return }
    const fam = sshFam(dv);

    if (sideTab === "faceplate") {
      sb.innerHTML = `<div id="spBar" style="margin-bottom:8px"></div><div id="sfp"></div>`;
      const showPortCard = (dev, port, hasPersonal, sshUser) => {
        selPort = port.name;
        const pc = (parsed.interfaces || {})[port.name] || {};
        const insp = fam === "comware" || fam === "huawei" ? `display interface ${port.name}` : fam === "mikrotik" ? `/interface print detail where name="${port.name}"` : `show interface ${port.name}`;
        $("#spBar", sb).innerHTML = html`<div class="card" style="padding:10px;background:var(--bg3)">
          <div class="row sm"><b>${port.name}</b>${chip(!port.admin_up ? "down" : port.oper_up ? "up" : "unknown", !port.admin_up ? "Shut" : port.oper_up ? "Up" : "Down")}
            ${pc.vlan ? html`<span class="chip c-up">VLAN ${pc.vlan}</span>` : pc.mode === "trunk" ? html`<span class="chip c-warning">Trunk</span>` : ""}
            ${pc.ip ? html`<span class="mono sm">${pc.ip}</span>` : ""}
            ${hasPersonal ? html`<span class="chip c-up" style="margin-left:auto">✓ ${sshUser || "SSH Ready"}</span>` : ""}
          </div>
          ${pc.description || port.purpose || port.alias ? html`<div class="mute sm" style="margin-top:3px">${pc.description || port.purpose || port.alias}</div>` : ""}
          ${pc.raw_block ? html`<pre class="out mono" style="font-size:11px;max-height:110px;overflow:auto;margin:6px 0">${raw(hlConfigHtml(pc.raw_block))}</pre>` : ""}
          <div class="row sm" style="margin-top:8px">
            <button class="btn sm pri" id="spCfg">⚙ ${t("Visual Config")}</button>
            <button class="btn sm" id="spAssist">⚡ ${t("Config Assistant")}</button>
            <button class="btn sm" id="spInspect">🔍 ${t("Inspect Here")}</button>
            <button class="btn sm" id="spIns">${t("Insert Name")}</button>
          </div>
          <pre class="out mono hide" id="spOut" style="font-size:11px;max-height:180px;overflow:auto;margin:8px 0 0"></pre></div>`.s;
        $("#spAssist", sb).onclick = () => { sideTab = "assist"; drawSide() };
        $("#spIns", sb).onclick = () => { if (ws?.readyState === 1) { ws.send(JSON.stringify({ t: "d", d: port.name })); term?.focus() } else toast(t("Connect first"), true) };
        $("#spCfg", sb).onclick = () => NODE.portDrawer(dev, port, hasPersonal, () => loadDeviceCtx(dev).then(drawSide), { allowEdit: true, sshUser });
        $("#spInspect", sb).onclick = async e => {
          const po = $("#spOut", sb); po.classList.remove("hide"); po.textContent = t("Querying device…"); e.target.disabled = true;
          try {
            const r = await post(`/devices/${dev.id}/quick-exec`, { command: insp });
            po.innerHTML = hlConfigHtml(r.output || t("(empty)"));
          } catch (er) {
            po.textContent = (er.message || String(er)) + "\n→ Sent to left terminal instead.";
            if (ws?.readyState === 1) sendLine(insp);
          }
          e.target.disabled = false;
        };
      };
      await NODE.faceplate($("#sfp", sb), dv.id, {
        compact: true,
        allowEdit: true,
        portConfigs: parsed.interfaces || {},
        onPortClick: showPortCard,
      });
      if (selPort) {
        const btn = $$("[data-pid]", sb).find(b => b.title?.split(" · ")[0] === selPort);
        btn?.click();
      }
    } else if (sideTab === "assist") {
      let sc = "access_vlan";
      const allVlans = [...new Map([...(parsed.vlans || []).map(x => [x.id, x]), ...siteVlans.map(x => [x.vlan_id, { id: x.vlan_id, name: x.name, ip: "" }])]).values()].sort((a, b) => a.id - b.id);
      const curPc = (parsed.interfaces || {})[selPort] || {};
      const initPort = selPort || devIfs[0]?.name || "Gi1/0/1";
      const initVlan = curPc.vlan || (allVlans[0]?.id ? String(allVlans[0].id) : "10");
      const initDesc = curPc.description || devIfs.find(x => x.name === initPort)?.alias || "";
      const SC_FIELDS = {
        access_vlan: ["port", "vlan", "desc"],
        trunk_vlan: ["port", "vlan", "desc"],
        new_vlan: ["vlan", "desc", ...(fam === "mikrotik" ? ["port"] : [])],
        svi_ip: [fam === "mikrotik" ? "port" : "vlan", "ipm", "desc"],
        lacp: ["port", "lag"],
        port_hardening: ["port", "desc"],
        acl_filter: ["acl", "aact", "aprot", "asrc", "adst", "aport", "port", "desc"],
        static_route: ["dst", "gw"],
        syslog_ntp: ["srv"],
      };
      const renderAssist = () => {
        const show = new Set(SC_FIELDS[sc] || []);
        $$("[data-sf]", sb).forEach(el => { el.style.display = show.has(el.dataset.sf) ? "" : "none" });
        const pVal = $("#ap", sb)?.value || initPort;
        selPort = pVal;
        const pc = (parsed.interfaces || {})[pVal] || {};
        const curBox = $("#acur", sb);
        if (curBox) {
          curBox.hidden = !pc.raw_block || !show.has("port");
          if (pc.raw_block) $("#acurPre", sb).innerHTML = hlConfigHtml(pc.raw_block);
        }
        const f = {
          port: pVal, vlan: $("#av", sb)?.value || initVlan, desc: $("#ad", sb)?.value || "",
          ipm: $("#aipm", sb)?.value || "10.0.10.1 255.255.255.0", lag: $("#alag", sb)?.value || "1",
          acl: $("#aacl", sb)?.value || "3100", aact: $("#aaact", sb)?.value || "permit",
          aprot: $("#aaprot", sb)?.value || "tcp", asrc: $("#aasrc", sb)?.value || "any",
          adst: $("#aadst", sb)?.value || "any", aport: $("#aaport", sb)?.value || "",
          dst: $("#adst", sb)?.value || "0.0.0.0 0.0.0.0", gw: $("#agw", sb)?.value || "",
          srv: $("#asrv", sb)?.value || location.hostname, save: !!$("#asave", sb)?.checked,
        };
        const cmds = sshBuildAssist(fam, sc, f);
        $("#aprev", sb).innerHTML = hlConfigHtml(cmds.join("\n"));
        $("#asend", sb).onclick = () => sendBlock(cmds);
        $("#acopy", sb).onclick = () => navigator.clipboard?.writeText(cmds.join("\n")).then(() => toast(t("Copied")));
      };
      sb.innerHTML = html`
        <div class="sm mute" style="margin-bottom:8px">${t("Vendor")}: <b>${fam.toUpperCase()}</b> · ${devIfs.length} ${t("ports")} · ${allVlans.length} ${t("VLANs")}</div>
        <label class="f"><span>${t("Scenario")}</span><select id="asc" style="width:100%">
          <option value="access_vlan">${t("Assign Access VLAN to Port")}</option>
          <option value="trunk_vlan">${t("Allow VLAN on Trunk Port")}</option>
          <option value="new_vlan">${t("Create New VLAN")}</option>
          <option value="svi_ip">${t("Configure SVI / Interface IP")}</option>
          <option value="lacp">${t("Configure LACP / Link-Aggregation")}</option>
          <option value="port_hardening">${t("Port Hardening (No-Shut + STP Edge + BPDU Guard)")}</option>
          <option value="acl_filter">${t("Create ACL Rule & Apply to Port")}</option>
          <option value="static_route">${t("Add Static Route")}</option>
          <option value="syslog_ntp">${t("Configure Syslog & NTP to NODE")}</option>
        </select></label>
        <div class="grid g2" style="gap:8px">
          <label class="f" data-sf="port"><span>${t("Interface / Port")}</span>
            <input id="ap" list="apList" value="${initPort}" autocomplete="off">
            <datalist id="apList">${devIfs.map(x => html`<option value="${x.name}">${x.name}${x.alias ? " · " + x.alias : ""}</option>`)}</datalist>
          </label>
          <label class="f" data-sf="vlan"><span>VLAN ID</span>
            <input id="av" list="avList" value="${initVlan}" autocomplete="off">
            <datalist id="avList">${allVlans.map(x => html`<option value="${x.id}">VLAN ${x.id} · ${x.name}${x.ip ? " (" + x.ip + ")" : ""}</option>`)}</datalist>
          </label>
          <label class="f" data-sf="ipm"><span>IP Address &amp; Mask</span><input id="aipm" value="10.0.10.1 255.255.255.0"></label>
          <label class="f" data-sf="lag"><span>Aggregation / Channel Group</span><input id="alag" type="number" min="1" max="128" value="1"></label>
          <label class="f" data-sf="acl"><span>ACL ID / Name</span><input id="aacl" value="3100"></label>
          <label class="f" data-sf="aact"><span>Action</span><select id="aaact" style="width:100%"><option>permit</option><option>deny</option></select></label>
          <label class="f" data-sf="aprot"><span>Protocol</span><select id="aaprot" style="width:100%"><option>tcp</option><option>udp</option><option>ip</option><option>icmp</option></select></label>
          <label class="f" data-sf="aport"><span>Dst Port (optional)</span><input id="aaport" placeholder="443 or www"></label>
          <label class="f" data-sf="asrc"><span>Source (IP wildcard / any)</span><input id="aasrc" value="any" placeholder="10.181.12.0 0.0.0.255"></label>
          <label class="f" data-sf="adst"><span>Destination (IP wildcard / any)</span><input id="aadst" value="any"></label>
          <label class="f" data-sf="desc"><span>${t("Description / Remark")}</span><input id="ad" value="${initDesc}" placeholder="e.g. Link-to-Core"></label>
          <label class="f" data-sf="srv"><span>${t("NODE Server IP")}</span><input id="asrv" value="${location.hostname}"></label>
          <label class="f" data-sf="dst"><span>${t("Route Destination")}</span><input id="adst" value="0.0.0.0 0.0.0.0"></label>
          <label class="f" data-sf="gw"><span>${t("Next-Hop Gateway")}</span><input id="agw" placeholder="10.0.0.1"></label>
        </div>
        ${allVlans.length ? html`<div class="row sm" data-sf="vlan" style="margin-bottom:8px;gap:4px"><span class="mute sm">${t("Detected VLANs")}:</span>${allVlans.slice(0, 10).map(x => html`<button type="button" class="btn sm" data-qv="${x.id}">V${x.id}${x.ip ? " · " + x.ip.split("/")[0] : ""}</button>`)}</div>` : ""}
        <div id="acur" hidden style="margin-bottom:8px"><div class="sm mute" style="margin-bottom:3px">${t("Current Config on Port")}</div><pre class="out mono" id="acurPre" style="font-size:11px;max-height:95px;overflow:auto;margin:0;opacity:.9"></pre></div>
        <div class="row sm" style="margin:4px 0"><b class="sm">${t("CLI Preview (New Config)")}</b><label class="row sm right" style="margin:0"><input type="checkbox" id="asave" checked style="width:auto;min-height:auto"> ${t("Auto-save config")}</label></div>
        <pre class="out mono" id="aprev" style="font-size:11.5px;max-height:175px;overflow:auto;margin:0 0 8px"></pre>
        <div class="row sm"><button class="btn sm pri" id="asend">▶ ${t("Send to Active Terminal")}</button><button class="btn sm" id="acopy">${ic("copy")} ${t("Copy")}</button></div>`.s;
      $("#asc", sb).onchange = e => { sc = e.target.value; renderAssist() };
      $("#asave", sb).onchange = renderAssist;
      $$("[data-qv]", sb).forEach(b => b.onclick = () => { $("#av", sb).value = b.dataset.qv; renderAssist() });
      ["ap", "av", "ad", "aipm", "alag", "aacl", "aaact", "aaprot", "aasrc", "aadst", "aaport", "asrv", "adst", "agw"].forEach(id => $("#" + id, sb)?.addEventListener("input", renderAssist));
      renderAssist();
    } else if (sideTab === "config") {
      sb.innerHTML = `<div class="loading"><i class="spin"></i></div>`;
      const snaps = await api("/config/snapshots?device_id=" + dv.id).catch(() => []);
      let fullText = liveCfgText;
      let srcLabel = liveCfgText ? t("Live SSH Session") : "";
      if (!fullText && snaps.length) {
        const snap = await api("/config/snapshots/" + snaps[0].id).catch(() => null);
        if (snap) { fullText = snap.content || ""; srcLabel = `${t("Snapshot")} ${dt(snap.taken_at)}` }
      }
      const detVlans = parsed.vlans || [], detIps = parsed.ips || [], detAcls = parsed.acls || [];
      sb.innerHTML = html`
        <div class="card" style="padding:8px 10px;background:var(--bg3);margin-bottom:8px">
          <div class="row sm"><b>${t("Running Config Explorer")}</b>
            <span class="right row sm">
              <button class="btn sm" id="capLive" title="${t("Parse current terminal output")}">⚡ ${t("Parse Terminal")}</button>
              <button class="btn sm pri" id="syncCtx" title="${t("Fetch live config cleanly via SSH RO/Session")}">↻ ${t("Pull Live")}</button>
              <button class="btn sm" id="syncDb" title="${t("Save detected VLANs, Subnets & Descriptions into IPAM")}">${t("Sync IPAM")}</button>
              <button class="btn sm" id="saveSnap">${t("Save Snapshot")}</button>
            </span>
          </div>
          <div class="row sm" style="margin-top:6px;gap:6px">
            <span class="chip c-${detVlans.length ? "up" : "unknown"}">${detVlans.length} VLANs</span>
            <span class="chip c-${detIps.length ? "up" : "unknown"}">${detIps.length} IP Interfaces</span>
            <span class="chip c-${Object.keys(parsed.interfaces || {}).length ? "up" : "unknown"}">${Object.keys(parsed.interfaces || {}).length} Ports</span>
            <span class="chip c-${detAcls.length ? "up" : "unknown"}">${detAcls.length} ACLs</span>
          </div>
        </div>
        ${fullText ? html`
          <div class="row sm" style="margin-bottom:6px">
            <input id="cq" value="${cfgSearchQ}" placeholder="${t("Block search (acl, vlan 112, qos, Gi1/0/1)…")}" style="flex:1">
          </div>
          <div class="row sm" style="margin-bottom:6px;justify-content:space-between">
            <div class="seg">${[["all", "All"], ["iface", "Ports"], ["vlan", "VLAN"], ["ip", "IP"], ["acl", "ACL & QoS"], ["routing", "Routing"]].map(([k, l]) => html`<label><input type="radio" name="csec" value="${k}" ${cfgSec === k ? "checked" : ""}><i>${l}</i></label>`)}</div>
            <span class="mute sm" id="cmeta">${srcLabel}</span>
          </div>
          <pre class="out mono" id="ccfg" style="max-height:calc(100vh - 390px);min-height:240px;overflow:auto;font-size:11px;margin:0"></pre>`
          : html`<div class="empty">${t("No running-config captured yet. Run display current-configuration / show running-config in SSH or click Pull Live above.")}
            <div class="row sm" style="justify-content:center;margin-top:10px">
              <button class="btn sm pri" id="pullNow">↻ ${t("Pull Live Config")}</button>
              <button class="btn sm" id="pullCli">▶ ${t("Run in Terminal")}</button>
            </div></div>`}`.s;
      const doSyncCtx = async btn => {
        if (btn) btn.disabled = true;
        try {
          const res = await post(`/devices/${dv.id}/sync-context`);
          if (res?.raw_config) liveCfgText = res.raw_config;
          if (res?.parsed) parsed = { acls: [], routes: [], insights: [], ...res.parsed };
          toast(`${t("Synced")}: ${Object.keys(parsed.interfaces || {}).length} ports · ${(parsed.vlans || []).length} VLANs · ${(parsed.acls || []).length} ACLs`);
          drawSide();
        } catch (er) { fail(er); if (btn) btn.disabled = false }
      };
      if (fullText) {
        const stanzas = splitConfigStanzas(fullText);
        const paint = () => {
          cfgSearchQ = $("#cq", sb).value || "";
          const { matched, refIds } = filterConfigStanzas(stanzas, cfgSec, cfgSearchQ);
          const textOut = matched.map(b => b.text).join("\n#\n");
          $("#cmeta", sb).textContent = `${matched.length} block(s)` + (refIds.length ? ` · refs: ${refIds.slice(0, 5).join(", ")}` : "");
          $("#ccfg", sb).innerHTML = textOut ? hlConfigHtml(textOut, cfgSearchQ) : esc(t("(no matching config blocks)"));
        };
        $("#cq", sb).oninput = paint;
        $$("[name=csec]", sb).forEach(r => r.onchange = () => { cfgSec = r.value; paint() });
        paint();
      }
      $("#capLive", sb).onclick = () => runLiveParse({ toast: true });
      $("#syncCtx", sb).onclick = e => doSyncCtx(e.target);
      $("#syncDb", sb).onclick = () => runLiveParse({ sync_ipam: true, toast: true, allowEmpty: true });
      $("#saveSnap", sb).onclick = () => runLiveParse({ save_snapshot: true, toast: true });
      $("#pullNow", sb)?.addEventListener("click", e => doSyncCtx(e.target));
      $("#pullCli", sb)?.addEventListener("click", () => {
        const cmd = fam === "comware" || fam === "huawei" ? "display current-configuration" : fam === "mikrotik" ? "/export" : fam === "fortinet" ? "show full-configuration" : "show running-config";
        sendLine(cmd);
      });
    } else if (sideTab === "insights") {
      const ins = parsed.insights || [], ifs = Object.values(parsed.interfaces || {}), vls = parsed.vlans || [], acls = parsed.acls || [], rts = parsed.routes || [];
      sb.innerHTML = html`
        <div class="row sm" style="margin-bottom:8px">
          <b>${t("Auto-Detected Insights & Tables")}</b>
          <button class="btn sm pri right" id="inSync">↻ ${t("Sync Live Config")}</button>
        </div>
        ${ins.length ? html`<div class="card" style="padding:8px 10px;background:var(--bg3);margin-bottom:10px">
          ${ins.map(x => html`<div class="row sm" style="margin:5px 0;align-items:flex-start">${chip(x.severity === "critical" ? "down" : x.severity === "warning" ? "warning" : "info", x.category)}<div style="flex:1"><b>${x.title}</b><div class="mute sm">${x.detail}</div></div></div>`)}
        </div>` : html`<div class="mute sm" style="margin-bottom:8px">${t("No config risks or missing settings flagged.")}</div>`}
        <div class="seg" style="margin-bottom:8px">
          <label><input type="radio" name="inst" value="ports" ${insSub === "ports" ? "checked" : ""}><i>Ports (${ifs.length})</i></label>
          <label><input type="radio" name="inst" value="vlans" ${insSub === "vlans" ? "checked" : ""}><i>VLAN &amp; IP (${vls.length})</i></label>
          <label><input type="radio" name="inst" value="acls" ${insSub === "acls" ? "checked" : ""}><i>ACLs (${acls.length})</i></label>
          <label><input type="radio" name="inst" value="routes" ${insSub === "routes" ? "checked" : ""}><i>Routes (${rts.length})</i></label>
        </div>
        <div id="inTab"></div>`.s;
      const drawInsTable = () => {
        const box = $("#inTab", sb);
        if (insSub === "ports") {
          box.innerHTML = ifs.length ? html`<div class="tw" style="max-height:360px;overflow:auto"><table class="dtab"><thead><tr><th>Port</th><th>Mode</th><th>VLAN / IP</th><th>Description</th></tr></thead><tbody>
            ${ifs.map(p => html`<tr class="click" data-jp="${p.name}"><td class="mono"><b>${p.name}</b>${p.shutdown ? " " + chip("down", "Shut").s : ""}</td><td>${p.mode || "-"}</td><td class="mono sm">${p.ip || (p.vlan ? "V" + p.vlan : p.trunk_vlans || "-")}</td><td class="wrap sm">${p.description || "-"}</td></tr>`)}
          </tbody></table></div>`.s : `<div class="empty">${esc(t("Click Sync Live Config above to extract Ports, VLANs & ACLs."))}</div>`;
          $$("[data-jp]", box).forEach(tr => tr.onclick = () => { cfgSec = "iface"; cfgSearchQ = tr.dataset.jp; sideTab = "config"; drawSide() });
        } else if (insSub === "vlans") {
          box.innerHTML = vls.length ? html`<div class="tw" style="max-height:360px;overflow:auto"><table class="dtab"><thead><tr><th>VLAN</th><th>Name</th><th>SVI / IP</th></tr></thead><tbody>
            ${vls.map(x => html`<tr class="click" data-jv="${x.id}"><td class="mono"><b>${x.id}</b></td><td>${x.name}</td><td class="mono sm">${x.ip || "-"}</td></tr>`)}
          </tbody></table></div>`.s : `<div class="empty">${esc(t("No VLANs parsed yet."))}</div>`;
          $$("[data-jv]", box).forEach(tr => tr.onclick = () => { cfgSec = "all"; cfgSearchQ = "vlan " + tr.dataset.jv; sideTab = "config"; drawSide() });
        } else if (insSub === "acls") {
          box.innerHTML = acls.length ? html`<div class="tw" style="max-height:360px;overflow:auto"><table class="dtab"><thead><tr><th>ACL</th><th>Rules</th><th>Applied On</th><th>Description</th></tr></thead><tbody>
            ${acls.map(a => html`<tr class="click" data-ja="${a.id}"><td class="mono"><b>${a.id}</b><div class="mute sm">${a.kind}</div></td><td class="mono sm">${a.rules_count} <span class="mute">(${a.permit_count}P/${a.deny_count}D)</span></td><td class="mono sm wrap">${(a.applied_on || []).join(", ") || a.via_classifier || "-"}</td><td class="wrap sm">${a.description || "-"}</td></tr>`)}
          </tbody></table></div>`.s : `<div class="empty">${esc(t("No ACLs detected in current config."))}</div>`;
          $$("[data-ja]", box).forEach(tr => tr.onclick = () => { cfgSec = "all"; cfgSearchQ = tr.dataset.ja; sideTab = "config"; drawSide() });
        } else {
          box.innerHTML = rts.length ? html`<div class="tw" style="max-height:360px;overflow:auto"><table class="dtab"><thead><tr><th>Destination</th><th>Gateway / Next-Hop</th></tr></thead><tbody>
            ${rts.map(rt => html`<tr><td class="mono sm">${rt.dst}</td><td class="mono sm">${rt.gw}</td></tr>`)}
          </tbody></table></div>`.s : `<div class="empty">${esc(t("No static routes parsed."))}</div>`;
        }
      };
      $$("[name=inst]", sb).forEach(r => r.onchange = () => { insSub = r.value; drawInsTable() });
      $("#inSync", sb).onclick = async e => {
        e.target.disabled = true;
        try {
          const res = await post(`/devices/${dv.id}/sync-context`);
          if (res?.raw_config) liveCfgText = res.raw_config;
          if (res?.parsed) parsed = { acls: [], routes: [], insights: [], ...res.parsed };
          drawSide();
        } catch (er) { fail(er); e.target.disabled = false }
      };
      drawInsTable();
    } else if (sideTab === "troubleshoot") {
      const pbGroups = sshPlaybook(fam);
      const runDiag = async cmd => {
        if (tsMode === "cli") return sendLine(cmd);
        const preEl = $("#tsPre", sb); preEl.textContent = `$ ${cmd}\n${t("Running read-only query in side panel…")}`;
        try {
          const r = await post(`/devices/${dv.id}/quick-exec`, { command: cmd });
          tsOut = `$ ${cmd}\n${r.output || t("(empty)")}`;
          preEl.innerHTML = hlConfigHtml(tsOut);
        } catch (er) {
          tsOut = `$ ${cmd}\n[Side-panel error: ${er.message || er}]\n→ Switch mode to "Left CLI" to run inside your active terminal.`;
          preEl.textContent = tsOut;
        }
      };
      sb.innerHTML = html`
        <div class="row sm" style="margin-bottom:8px">
          <span class="mute sm"><b>${fam.toUpperCase()}</b> ${t("Diagnostics")}</span>
          <div class="seg right"><label><input type="radio" name="tsm" value="side" ${tsMode === "side" ? "checked" : ""}><i>${t("Output Here")}</i></label><label><input type="radio" name="tsm" value="cli" ${tsMode === "cli" ? "checked" : ""}><i>${t("Left CLI")}</i></label></div>
        </div>
        ${Object.entries(pbGroups).map(([grp, list]) => html`<div style="margin-bottom:8px"><div class="mute sm" style="font-size:11px;margin-bottom:3px;font-weight:600">${grp}</div><div class="row sm" style="gap:5px">${list.map(([lbl, cmd]) => html`<button class="btn sm" data-pb="${cmd}">${lbl}</button>`)}</div></div>`)}
        <div class="card" style="padding:9px;background:var(--bg3);margin-bottom:8px">
          <div class="sm" style="font-weight:600;margin-bottom:5px">${t("Targeted Lookup (IP / MAC / Interface / Route)")}</div>
          <div class="row sm" style="gap:5px">
            <input id="tsQ" list="apTsList" value="${selPort || ""}" placeholder="IP, MAC, or Interface (e.g. Gi1/0/1)" style="flex:1;min-width:150px">
            <datalist id="apTsList">${devIfs.map(x => html`<option value="${x.name}">${x.name}${x.alias ? " · " + x.alias : ""}</option>`)}</datalist>
            <button class="btn sm pri" id="tsIf">If + DOM</button>
            <button class="btn sm" id="tsMac">MAC</button>
            <button class="btn sm" id="tsArp">ARP</button>
            <button class="btn sm" id="tsRt">Route</button>
            <button class="btn sm" id="tsPing">Ping</button>
          </div>
        </div>
        <pre class="out mono" id="tsPre" style="max-height:270px;overflow:auto;font-size:11px;margin:0">${tsOut ? raw(hlConfigHtml(tsOut)) : t("Click any diagnostic button above — results appear right here without cluttering your left CLI.")}</pre>`.s;
      $$("[name=tsm]", sb).forEach(r => r.onchange = () => { tsMode = r.value });
      $$("[data-pb]", sb).forEach(b => b.onclick = () => runDiag(b.dataset.pb));
      $("#tsIf", sb).onclick = () => {
        const q = $("#tsQ", sb).value.trim(); if (!q) return;
        runDiag(fam === "comware" || fam === "huawei" ? `display interface ${q}` : fam === "mikrotik" ? `/interface print detail where name="${q}"` : `show interface ${q}`);
      };
      $("#tsMac", sb).onclick = () => { const q = $("#tsQ", sb).value.trim(); if (q) runDiag(fam === "comware" || fam === "huawei" ? `display mac-address ${q}` : `show mac address-table address ${q}`) };
      $("#tsArp", sb).onclick = () => { const q = $("#tsQ", sb).value.trim(); if (q) runDiag(fam === "comware" || fam === "huawei" ? `display arp | include ${q}` : `show ip arp ${q}`) };
      $("#tsRt", sb).onclick = () => { const q = $("#tsQ", sb).value.trim(); if (q) runDiag(fam === "comware" || fam === "huawei" ? `display ip routing-table ${q}` : `show ip route ${q}`) };
      $("#tsPing", sb).onclick = () => { const q = $("#tsQ", sb).value.trim(); if (q) runDiag(`ping ${q}`) };
    }
  };

  const quick = async () => {
    curDev = devFind($("#dv", v).value, devs)?.dev || null;
    const p = prof.find(x => x.key === curDev?.os_profile);
    $("#qk", v).innerHTML = (p?.quick_cmds || []).map(c => `<button class="btn sm" data-q="${esc(c)}">${esc(c)}</button>`).join("");
    $$("[data-q]", v).forEach(b => b.onclick = () => sendLine(b.dataset.q));
    await loadDeviceCtx(curDev);
    drawSide();
  };
  $("#dv", v).onchange = quick;
  $("#refBtn", v).onclick = () => NODE.openRefDrawer(curDev, cmd => sendLine(cmd));
  $("#clrBtn", v).onclick = e => {
    colorCli = !colorCli;
    lsSet("node.sshColor", colorCli ? "1" : "0");
    e.currentTarget.classList.toggle("pri", colorCli);
    toast(`CLI Coloring: ${colorCli ? "ON" : "OFF"}`);
  };
  $("#syncLive", v).onclick = async e => {
    if (!curDev) return toast(t("Pick a device first"), true);
    if ((logBuf || "").trim().length > 80) return runLiveParse({ toast: true });
    e.currentTarget.disabled = true;
    try {
      const res = await post(`/devices/${curDev.id}/sync-context`);
      if (res?.raw_config) liveCfgText = res.raw_config;
      if (res?.parsed) parsed = { acls: [], routes: [], insights: [], ...res.parsed };
      toast(`${t("Synced")}: ${Object.keys(parsed.interfaces || {}).length} ports · ${(parsed.vlans || []).length} VLANs · ${(parsed.acls || []).length} ACLs`);
      drawSide();
    } catch (er) { fail(er) }
    e.currentTarget.disabled = false;
  };
  $("#tgSide", v).onclick = () => { sideOpen = !sideOpen; $("#wb", v).classList.toggle("solo", !sideOpen); if (sideOpen) drawSide(); setTimeout(() => fit?.fit(), 50) };
  $("#dlLog", v).onclick = () => {
    if (!logBuf) return toast(t("No terminal output yet"), true);
    const blob = new Blob([logBuf], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
    a.download = `node-ssh-${(curDev?.name || "session").replace(/[^a-z0-9_-]/gi, "_")}-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.txt`;
    a.click(); URL.revokeObjectURL(a.href);
  };
  // Draggable split pane resizer
  const sp = $("#wbSplit", v), wb = $("#wb", v);
  sp.onpointerdown = e => {
    e.preventDefault(); sp.classList.add("drag");
    const r0 = wb.getBoundingClientRect();
    const mv = ev => {
      const pct = Math.max(30, Math.min(72, Math.round(((ev.clientX - r0.left) / r0.width) * 100)));
      wb.style.gridTemplateColumns = `minmax(0,${pct}fr) 6px minmax(320px,${100 - pct}fr)`;
      lsSet("node.sshSplit", String(pct));
      fit?.fit();
    };
    const up = () => { sp.classList.remove("drag"); window.removeEventListener("pointermove", mv); window.removeEventListener("pointerup", up); fit?.fit() };
    window.addEventListener("pointermove", mv); window.addEventListener("pointerup", up);
  };
  await quick();

  const close = () => { ws?.close(); ws = null; const a = $("#dc", v), b = $("#cn", v); if (a) a.disabled = true; if (b) b.disabled = false };
  $("#dc", v).onclick = () => { close(); st(t("Disconnected")) };
  $("#cn", v).onclick = async () => {
    const dv = pickDev($("#dv", v), devs); if (!dv) return; curDev = dv; await loadDeviceCtx(dv); drawSide();
    const id = dv.id; let cred = null;
    const fpInfo = await api(`/devices/${id}/faceplate`).catch(() => ({}));
    if ($("#pr", v).value === "ssh" && !fpInfo.has_personal_ssh) { cred = await askCred(dv.name); if (!cred) return }
    try { await NODE.load("vendor/xterm.js", "vendor/addon-fit.js") } catch (e) { return fail(e) }
    close(); term?.dispose(); logBuf = "";
    term = new Terminal({ cursorBlink: true, fontSize: 13, fontFamily: "ui-monospace,Menlo,Consolas,monospace", theme: { background: "#05090D", foreground: "#D2E3EE", cursor: "#38BDF8" }, scrollback: 5000 });
    fit = new FitAddon.FitAddon(); term.loadAddon(fit); term.open($("#tm", v)); fit.fit(); term.focus();
    ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/terminal/${id}?proto=${$("#pr", v).value}`);
    st(t("Connecting") + "…"); $("#cn", v).disabled = true; $("#dc", v).disabled = false;
    ws.onopen = () => {
      st(t("Connected") + " · Recording");
      if (cred) ws.send(JSON.stringify({ t: "c", ...cred }));
      ws.send(JSON.stringify({ t: "r", cols: term.cols, rows: term.rows }));
      setTimeout(() => drawSide(), 900);
    };
    ws.onmessage = e => {
      const s = String(e.data);
      term.write(colorCli ? colorizeCliChunk(s) : s);
      const chunk = s.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]|\r/g, "");
      logBuf += chunk;
      // Auto-parse live SSH output whenever interface/vlan/ip/acl config lines scroll by
      if (/interface\s+\S+|access vlan|ip address\s+\d+\.|acl\s+(?:advanced|number)/i.test(chunk)) {
        clearTimeout(parseTm);
        parseTm = setTimeout(() => runLiveParse({}), 2200);
      }
    };
    ws.onclose = () => { st(t("Disconnected")); const a = $("#cn", v), b = $("#dc", v); if (a) a.disabled = false; if (b) b.disabled = true };
    term.onData(d => ws?.readyState === 1 && ws.send(JSON.stringify({ t: "d", d })));
    term.onResize(({ cols, rows }) => ws?.readyState === 1 && ws.send(JSON.stringify({ t: "r", cols, rows })));
  };
  const rs = () => fit && term && fit.fit(); window.addEventListener("resize", rs);
  NODE.cleanup = () => { clearTimeout(parseTm); window.removeEventListener("resize", rs); close(); term?.dispose() };
  NODE.bookmarks($("#bmk", v), "ssh", devs, () => devFind($("#dv", v).value, devs)?.dev, id => { const d = devs.find(x => x.id === id); if (!d) return toast(t("No device matches"), true); $("#dv", v).value = devLabel(d); quick(); $("#cn", v).click() });
  if (pre) $("#cn", v).click();
};

/* ---------- SSH Session History (Auto-Recorded Audit & Playback) ---------- */
NODE.pages.sshlog = async v => {
  let q = "";
  const draw = async () => {
    const rows = await api("/ssh/sessions?limit=150" + (q ? "&q=" + encodeURIComponent(q) : ""));
    v.innerHTML = html`
      <div class="bar">
        <input id="sq" placeholder="${t("Search user, SSH login, device, or command…")}" value="${q}" style="max-width:340px">
        <button class="btn pri" id="sgo">${t("Search")}</button>
        <span class="mute sm right">${rows.length} ${t("recorded sessions")}</span>
      </div>
      <div class="tw"><table id="sstab"><thead><tr><th>${t("Started")}</th><th>${t("User")}</th><th>${t("SSH Login")}</th><th>${t("Device")}</th><th>${t("Mode")}</th><th>${t("Commands")}</th><th>${t("Config")}</th><th>IP</th><th></th></tr></thead><tbody>
        ${rows.map(s => html`<tr>
          <td class="sm nowrap">${dt(s.started_at)}</td>
          <td><b>${s.username}</b></td>
          <td class="mono sm">${s.ssh_user || "-"}</td>
          <td><a href="#/device/${s.device_id}">${s.device}</a></td>
          <td><span class="chip c-unknown">${s.proto}</span></td>
          <td class="mono">${s.cmd_count}</td>
          <td>${s.config_touched ? chip("warning", t("Changed")) : html`<span class="mute sm">${t("Read-only")}</span>`}</td>
          <td class="mono sm">${s.client_ip || "-"}</td>
          <td><button class="btn sm" data-sid="${s.id}">${t("Transcript")}</button></td>
        </tr>`)}
      </tbody></table></div>
      ${rows.length ? "" : html`<div class="empty">${t("No SSH sessions recorded yet. Every SSH terminal and Visual Port Config session is recorded automatically.")}</div>`}`.s;
    NODE.enhanceTable($("#sstab", v), { pageSize: 30 });
    $("#sgo", v).onclick = () => { q = $("#sq", v).value; draw() };
    $("#sq", v).onkeydown = e => { if (e.key === "Enter") { q = e.target.value; draw() } };
    $$("[data-sid]", v).forEach(b => b.onclick = async () => {
      const s = await api("/ssh/sessions/" + b.dataset.sid).catch(fail); if (!s) return;
      const m = NODE.drawer(html`<div class="row"><h3>SSH Session #${s.id} · ${s.device}</h3><button class="btn sm right" id="dlS">${ic("dl")} .txt</button><button class="btn sm" data-act="closeModal">${t("Close")}</button></div>
        <div class="mute sm" style="margin:4px 0 10px">${t("User")}: <b>${s.username}</b> (${s.ssh_user}) · ${dt(s.started_at)} → ${s.ended_at ? dt(s.ended_at) : t("active")} · ${s.client_ip}</div>
        ${(s.commands || []).length ? html`<div class="sm" style="font-weight:600;margin-bottom:4px">${t("Commands executed")} (${s.commands.length})</div><pre class="out mono" style="max-height:130px;overflow:auto;font-size:11.5px;margin:0 0 10px">${s.commands.join("\n")}</pre>` : ""}
        <div class="sm" style="font-weight:600;margin-bottom:4px">${t("Session Transcript")}</div>
        <pre class="out mono" style="max-height:300px;overflow:auto;font-size:11.5px;margin:0">${s.transcript || t("(empty)")}</pre>`);
      $("#dlS", m).onclick = () => {
        const blob = new Blob([s.transcript || ""], { type: "text/plain;charset=utf-8" });
        const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `node-ssh-${s.id}-${s.device}.txt`; a.click(); URL.revokeObjectURL(a.href);
      };
    });
  };
  await draw();
};
