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
const topoDeviceIcon = n => {
  const L = topoLayer(n); // the drawing puts a core switch in the core row by its name, so its icon must say the same
  if (L < 6 && ROLE_LAYER[n.role] !== L) return ROLE_ICON[["interchange", "firewall", "management", "core", "distribution", "access"][L]] || ROLE_ICON.other;
  if (ROLE_ICON[n.role]) return ROLE_ICON[n.role];
  const txt = `${n.name || ""} ${n.model || ""}`.toLowerCase();
  if (/panorama|mgmt|manage/.test(txt)) return ROLE_ICON.management;
  if (/sangfor|iag|waf/.test(txt)) return "M12 3l7 3v5.5c0 4.2-3 7.3-7 9.5-4-2.2-7-5.3-7-9.5V6zM9 11h6M9 14h4";
  if (/gate|barrier|autogate|anpr/.test(txt)) return ROLE_ICON.gate;
  return ROLE_ICON.other;
};

/* no links known: one box per site, boxes in order of region and name, devices inside ordered ISP/router, firewall, core, the rest */
/* Free graph: every site keeps the order of the layered view; more than one site gets a box each, packed in lines */
function layout(nodes, links) {
  const g = new Map(); nodes.forEach(n => (g.get(n.site) || g.set(n.site, []).get(n.site)).push(n));
  const X = .82, Y = 140, plans = [...g.keys()].sort().map(site => { const P = topoPlan(g.get(site), links); return { site, P, w: Math.max(240, P.W * X + 30), h: P.rows.length * Y + 40 } });
  const line = Math.max(1100, Math.sqrt(plans.reduce((a, p) => a + p.w * p.h, 0) * 1.9)); let x = 0, y = 0, high = 0; layout.boxes = [];
  for (const p of plans) {
    if (x && x + p.w > line) { x = 0; y += high + 90; high = 0 }
    p.P.nodes.forEach(n => { n.d.x = x + 15 + n.x * X; n.d.y = y + 76 + n.row * Y });
    if (plans.length > 1) layout.boxes.push({ site: p.site, x, y, w: p.w, h: p.h }); x += p.w + 24; high = Math.max(high, p.h);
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
    swap = (bDev?.name || "") < (aDev?.name || "");
  }
  return swap
    ? { src: posB, dst: posA, srcDev: bDev, dstDev: aDev, swapped: true }
    : { src: posA, dst: posB, srcDev: aDev, dstDev: bDev, swapped: false };
}

NODE.pages.topology = async (v, r) => {
  let rawData, data, sel = +r?.q?.get("sel") || null, mode = lsGet("node.topo.view") || "layered", vp = { x: 0, y: 0, k: 1 };
  const pts = new Map(); let drag = null, pinch = 0;
  const st = NODE.F.topology ||= {};
  const ownScope = S.user?.scope === "own";
  let topoSite = ownScope ? (S.user.site || "") : (r?.q?.has("site") ? r.q.get("site") : st.site !== undefined ? st.site : (NODE.F.devices?.site !== undefined ? NODE.F.devices.site : (S.site || "")));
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
    layout(data.nodes, data.links);
    if (!refit) data.nodes.forEach(n => { if (keepPos[n.id]) [n.x, n.y] = keepPos[n.id] });
    data.unmanaged.forEach((u, i) => { const p = data.nodes.find(n => n.id === u.device_id); if (p) { u.x = p.x + 68 + (i % 3) * 24; u.y = p.y + 92 } });
    syncSiteSelect();
    renderAll();
    if (refit && mode === "graph") { fit(); drawGraph() }
  };

  const load = async first => {
    rawData = await api("/topology");
    applySiteFilter(first);
  };

  const fit = () => {
    const el = $("#tp", v); if (!el || !data?.nodes?.length) return;
    const r = el.getBoundingClientRect(); if (!r.width || !r.height) return;
    const xs = data.nodes.map(n => n.x), ys = data.nodes.map(n => n.y);
    const x0 = Math.min(...xs) - 70, x1 = Math.max(...xs) + 70, y0 = Math.min(...ys) - (layout.boxes.length ? 170 : 60), y1 = Math.max(...ys) + 100;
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
          <label class="f"><span>${t("Port A")} <small class="mute">(${t("optional")})</small></span><input name="a_port" value="${aPortVal || ""}" placeholder="eth1/1, Gi0/1…" list="lkPA" autocomplete="off"><datalist id="lkPA"></datalist></label>
        </div>
        <div class="topo-form-row">
          <label class="f"><span>${t("Device B")} <small class="mute">(${t("same site")})</small></span><select name="b_dev" id="lkDevB" required>${devOpts(initPeers, bSel)}</select></label>
          <label class="f"><span>${t("Port B")} <small class="mute">(${t("optional")})</small></span><input name="b_port" value="${bPortVal || ""}" placeholder="Gi0/24, Port 1…" list="lkPB" autocomplete="off"><datalist id="lkPB"></datalist></label>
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
    const fillPorts = async (sel, list) => {
      const id = +$(sel, m)?.value, el = $(list, m); if (!el) return; el.innerHTML = ""; if (!id) return;
      const l = await api(`/devices/${id}/interfaces`).catch(() => []); if (+$(sel, m)?.value !== id) return;
      el.innerHTML = l.map(p => html`<option value="${p.name}">${[p.oper_up ? t("Up") : t("Down"), p.purpose || p.alias, portMode(p).text].filter(Boolean).join(" · ")}</option>`.s).join("");
    };
    $("#lkDevA", m)?.addEventListener("change", () => { syncManualPeers(); fillPorts("#lkDevA", "#lkPA"); fillPorts("#lkDevB", "#lkPB") });
    $("#lkDevB", m)?.addEventListener("change", () => fillPorts("#lkDevB", "#lkPB"));
    syncManualPeers(bSel); fillPorts("#lkDevA", "#lkPA"); fillPorts("#lkDevB", "#lkPB");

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

  const openLink = l => { hideTip(); NODE.linkPanel(l, by()[l.a], by()[l.b], { canEdit, edit: openLinkModal, done: () => load(false) }) };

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
    const tp = tipEl(), B = by(); if (!tp || !n || n.id === sel) return;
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
        <span class="tt-hint">${t("Click to compare both ports")}</span>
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
      <div class="sm mute">${s.ip} · ${(s.model || "").toLowerCase().startsWith((s.vendor || "").toLowerCase()) ? s.model : `${s.vendor} ${s.model}`}<br>${brandChip(s)} ${s.site} · ${t("role_" + s.role)}${s.root ? " · " + t("root") : ""}<br>
        ${t("Ports")}: ${s.ports_total ? `${s.ports_up}/${s.ports_total} UP` : "-"} · ${t("Links")}: ${nLinks.length}
        ${s.cpu != null || s.mem != null || s.ping_ms != null ? html`<br>CPU ${s.cpu != null ? Math.round(s.cpu) + "%" : "-"} · RAM ${s.mem != null ? Math.round(s.mem) + "%" : "-"} · ${s.ping_ms != null ? num(s.ping_ms, 1) + " ms" : "-"}` : ""}
        ${spof.has(s.id) ? html`<br><span style="color:var(--amber)">${t("Single point of failure")}</span>` : ""}
      </div>
      <div class="row" style="margin-top:12px">
        <a class="btn sm" href="#/device/${s.id}">${t("Open")}</a>
        ${canEdit && menuOk("ssh") ? html`<a class="btn sm" href="#/ssh/${s.id}">SSH</a>` : ""}${canEdit && menuOk("remote") ? html`<a class="btn sm" href="#/remote?device=${s.id}">${t("Tools")}</a>` : ""}
      </div>
      <div class="row" style="margin:14px 0 6px;justify-content:space-between">
        <h4 class="mute sm" style="margin:0">${t("Connection flows")} (${nLinks.length})</h4>
        ${canEdit ? html`<button class="btn sm" id="sdAddLk">${ic("plus")}${t("Connect")}</button>` : ""}
      </div>
      ${nLinks.length ? nLinks.map(l => {
        const o = B[l.a === s.id ? l.b : l.a];
        const [me, it] = l.a === s.id ? ["a", "b"] : ["b", "a"], badge = linkBadgeText(l), my = l[me + "_if"] || {}, m = portMode(my).text;
        return html`<div class="topo-nb-row">
          <div>
            <i class="topo-nb-dot" style="background:${linkColor(l)}"></i>
            <a href="#" data-sel="${o.id}"><b>${o.name}</b></a>
            ${badge ? html`<span class="topo-nb-tag" style="border-color:${linkColor(l)};color:${linkColor(l)}">${badge}</span>` : ""}
            <div class="sm mute">${l.a_port || l.b_port ? html`<span class="mono">${shortPort(l[me + "_port"]) || "?"} → ${shortPort(l[it + "_port"]) || "?"}</span>` : t("Port not known")}${l.util ? ` · ${Math.round(l.util)}%` : ""}</div>${m || my.addrs?.length ? html`<div class="sm">${[m, ...(my.addrs || [])].filter(Boolean).join(" · ")}</div>` : ""}${l.issues?.length ? html`<div class="sm" style="color:var(--amber)">${l.issues.map(linkIssue).join("; ")}</div>` : ""}
          </div>
          <button class="btn sm" data-edlk="${l.id}">${t("Ports")}</button>
        </div>`;
      }) : html`<div class="sm mute">${t("No connections yet.")}</div>`}
    `.s;
    $("[data-x]", side)?.addEventListener("click", () => { sel = null; renderAll() });
    $("#sdAddLk", side)?.addEventListener("click", () => openLinkModal(null, s.id));
    $$("[data-sel]", side).forEach(a => a.onclick = e => { e.preventDefault(); sel = +a.dataset.sel; renderAll() });
    $$("[data-edlk]", side).forEach(b => b.onclick = () => openLink(linkBy()[+b.dataset.edlk]));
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
    const cards = siteNames.map(siteName => {
      const devs = siteMap.get(siteName), idSet = new Set(devs.map(d => d.id)), siteLinks = data.links.filter(l => idSet.has(l.a) && idSet.has(l.b));
      const upDevs = devs.filter(d => d.status === "up").length, downDevs = devs.filter(d => d.status === "down").length, upLinks = siteLinks.filter(l => l.up).length;
      const stCls = upDevs === devs.length ? "ok" : downDevs === devs.length ? "bad" : "warn", ends = siteLinks.length * 2, known = siteLinks.reduce((n, l) => n + !!l.a_port + !!l.b_port, 0);
      const bad = siteLinks.filter(l => l.issues?.length).length, sm = sitesMeta[siteName], sub = [sm?.address, sm?.region, sm?.segment].filter(Boolean).join(" · ");
      return html`<section class="topo-site-card" data-site="${siteName}">
        <header class="topo-site-hd"><div><h3>${siteName}</h3>${sub ? html`<div class="topo-site-sub">${sub}</div>` : ""}</div>
          <div class="topo-health-pill ${stCls}"><i></i><span>${upDevs}/${devs.length} ${t("devices up")}</span></div><button class="btn sm topo-pr" data-print="${siteName}" title="${t("Print")} ${siteName}" aria-label="${t("Print")} ${siteName}">${ic("print")}</button></header>
        <div class="topo-stage-wrap">${raw(topoSvg(devs, siteLinks, { sel, spof }))}</div>
        <footer class="topo-site-ft"><div class="topo-brands">${brandCount(devs).filter(x => x.b).map(({ b, n }) => brandChip(b, n))}</div>${siteLinks.length ? html`<span>${t("Links up")} <b>${upLinks}/${siteLinks.length}</b></span><span>${t("Ports known")} <b>${known}/${ends}</b></span>` : html`<span>${t("No connections yet.")}</span>`}${bad ? html`<span style="color:var(--amber)">${bad} ${t("with settings that do not match")}</span>` : ""}</footer>
      </section>`.s;
    }).join("");

    /* Cross-site WAN / SD-WAN links strip */
    const crossLinks = data.links.filter(l => B[l.a] && B[l.b] && (B[l.a].site || "Default") !== (B[l.b].site || "Default"));
    const crossHtml = crossLinks.length ? `<section class="topo-site-card topo-wan-card">
      <header class="topo-site-hd">
        <div class="topo-site-id">
          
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

    host.classList.toggle("many", siteNames.length > 1);
    host.innerHTML = cards + crossHtml;

    $$("[data-print]", host).forEach(b => b.onclick = e => { e.stopPropagation(); NODE.topoPrint(data, b.dataset.print) });
    /* Bind interactions on layered cards */
    $$("[data-n]", host).forEach(el => {
      const id = +el.dataset.n;
      el.addEventListener("mouseenter", e => {
        showNodeTip(B[id], e);
        const card = el.closest(".topo-site-card");
        if (card) {
          $$(".tm-lk", card).forEach(g => {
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
        $$(".tm-lk", host).forEach(g => g.classList.remove("hov-lit", "hov-dim"));
      });
      el.addEventListener("click", e => { e.stopPropagation(); hideTip(); sel = sel === id ? null : id; renderAll() });
    });
    $$("[tabindex]", host).forEach(el => el.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); el.dispatchEvent(new MouseEvent("click", { bubbles: true })) } });
    $$("[data-lk]", host).forEach(el => {
      const lk = linkBy()[+el.dataset.lk];
      el.addEventListener("mouseenter", e => showLinkTip(lk, e));
      el.addEventListener("mousemove", moveTip);
      el.addEventListener("mouseleave", hideTip);
      el.addEventListener("click", e => { e.stopPropagation(); if (lk) openLink(lk) });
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
      const d = Math.abs(b.y - a.y) > 40 ? `M${a.x} ${a.y}C${a.x} ${my} ${b.x} ${my} ${b.x} ${b.y}` : `M${a.x} ${a.y}Q${mx} ${my + Math.min(60, Math.abs(b.x - a.x) * .2)} ${b.x} ${b.y}`, lit = sel != null && (l.a === sel || l.b === sel);
      return `<g class="tm-lk ${l.up ? "" : "dn"} ${lit ? "lit" : ""} ${sel != null && !lit ? "dim" : ""}" data-lk="${l.id}" style="color:${c}">
        <path class="tm-ln" d="${d}" stroke-width="2"/><path class="tm-fl" d="${d}"/><path class="tm-hit" d="${d}"/>
        ${badge ? `<g class="topo-lk-pill" transform="translate(${mx.toFixed(1)} ${my.toFixed(1)})"><rect x="${(-bw / 2).toFixed(1)}" y="-9" width="${bw.toFixed(1)}" height="18" rx="5" stroke="${c}"/><text y="3.2" text-anchor="middle" fill="${c}">${esc(badge)}</text></g>` : ""}
      </g>`;
    }).join("");
    const un = data.unmanaged.filter(u => u.x != null).map(u => { const p = B[u.device_id]; return p ? `<g><line x1="${p.x}" y1="${p.y}" x2="${u.x}" y2="${u.y}" stroke="var(--mute)" stroke-dasharray="3 4"/><circle cx="${u.x}" cy="${u.y}" r="11" fill="var(--bg2)" stroke="var(--mute)" stroke-dasharray="3 3"/><text x="${u.x}" y="${u.y + 4}" text-anchor="middle" style="fill:var(--mute);font-size:11px">?</text><text x="${u.x}" y="${u.y + 26}" text-anchor="middle" style="fill:var(--mute);font-size:10px">${esc(u.remote_name || u.remote_mac)}</text></g>` : "" }).join("");
    // Names keep their size on screen; one that would cover another name or device stays hidden until there is room (zoom in) or the pointer is on it
    const k = vp.k, rad = n => n.root ? 26 : 22, ip = k > 1.15, taken = data.nodes.map(n => [n.x * k - rad(n) * k, n.y * k - rad(n) * k, n.x * k + rad(n) * k, n.y * k + rad(n) * k, n.id]), shown = new Set;
    const rank = n => n.id === sel ? 0 : n.status === "down" ? 1 : n.alerts ? 2 : n.root ? 3 : 4;
    [...data.nodes].sort((a, b) => rank(a) - rank(b)).forEach(n => {
      const w = n.name.length * 3.5 + 4, y = (n.y + rad(n)) * k + 3, r = [n.x * k - w, y, n.x * k + w, y + (ip ? 27 : 14), n.id];
      if (rank(n) > 1 && k < .5) return; // from far away only the site names and what is wrong
      if (rank(n) > 1 && taken.some(o => o[4] !== n.id && r[0] < o[2] && r[2] > o[0] && r[1] < o[3] && r[3] > o[1])) return;
      taken.push([...r.slice(0, 4), -1]); shown.add(n.id);
    });
    const ns = data.nodes.map(n => {
      const c = stCol(n.status), r = n.root ? 26 : 22;
      return `<g class="nd ${sel === n.id ? "sel" : ""}" data-n="${n.id}" transform="translate(${n.x} ${n.y})" style="cursor:pointer">
        <circle class="ring" r="${r}" stroke="${c}"/><circle r="${r}" fill="${c}" opacity=".13"/>
        ${spof.has(n.id) ? `<circle r="${r + 5}" fill="none" stroke="var(--amber)" stroke-dasharray="2 4" opacity=".85"/>` : ""}
        <g transform="translate(-9 -9) scale(.75)"><path class="ic" d="${topoDeviceIcon(n)}"/></g>
        ${(bd => bd && k > .5 ? `<rect x="${-(topoText(bd.label, "700 7.5px") + 8) / 2}" y="${r - 9}" width="${topoText(bd.label, "700 7.5px") + 8}" height="11" rx="3" fill="${bd.bg}"/><text y="${r - .8}" text-anchor="middle" style="fill:${bd.fg};font-size:7.5px;font-weight:700">${esc(bd.label)}</text>` : "")(brandOf(n))}
        <g class="nl ${shown.has(n.id) ? "" : "off"}"><text y="${r + 14 / k}" text-anchor="middle" style="font-weight:600;font-size:${11 / k}px">${esc(n.name)}</text>
        ${ip ? `<rect x="${-(topoText(n.ip, "400 10px monospace") / 2 + 3) / k}" y="${r + 18 / k}" width="${(topoText(n.ip, "400 10px monospace") + 6) / k}" height="${12 / k}" rx="${3 / k}" fill="var(--topo-card)"/><text y="${r + 27 / k}" text-anchor="middle" style="fill:var(--mute);font-size:${10 / k}px;font-family:var(--f-mono)">${esc(n.ip)}</text>` : ""}</g>
        ${n.alerts ? `<circle cx="${r - 4}" cy="${-(r - 4)}" r="8" fill="var(--red)"/><text x="${r - 4}" y="${-(r - 7)}" text-anchor="middle" style="fill:#fff;font-size:10px;font-weight:700">${n.alerts}</text>` : ""}
      </g>`;
    }).join("");
    $("#vp", v).setAttribute("transform", `translate(${vp.x} ${vp.y}) scale(${vp.k})`);
    $("#vp", v).innerHTML = (layout.boxes || []).map(b => `<g><rect x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="22" fill="var(--bg3)" fill-opacity=".45" stroke="var(--line)"/><text x="${b.x + 4}" y="${b.y - 7 / k}" style="fill:var(--ink);font-size:${11.5 / k}px;font-weight:600">${esc(topoCut(b.site, b.w * k - 4, "600 11.5px"))}</text></g>`).join("") + ls + un + ns;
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
      el.addEventListener("click", e => { e.stopPropagation(); if (lk) openLink(lk) });
    });
  };

  const renderAll = () => {
    if (!data) return;
    $("#tm", v).textContent = `${data.nodes.length} ${t("devices")} · ${data.links.length} ${t("links")}${data.unmanaged.length ? " · " + data.unmanaged.length + " " + t("unmanaged") : ""}`;
    const gb = $("#tgap", v), has = by(), miss = data.links.filter(l => !/^(sdwan|mgmt)$/.test(linkType(l)) && ["a", "b"].some(k => !l[k + "_port"] && has[l[k]]?.ports_total)).length;
    if (gb) { gb.hidden = !miss; gb.textContent = `${miss} ${t("without a port")}` }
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
      ${canEdit ? html`<button class="btn" id="tgap" hidden></button>` : ""}
      <button class="btn" id="tprint">${ic("print")}${t("Print")}</button>
      <span class="mute sm right" id="tm"></span>
    </div>
    <div class="tm-leg sm mute"><span><i style="background:var(--green)"></i>${t("Up")}</span><span><i style="background:var(--amber)"></i>${t("80% used or more")}</span><span><i style="background:var(--red)"></i>${t("Down or full")}</span><span><i class="thick"></i>${t("10 Gbps or more")}</span><span><i class="spof"></i>${t("Single point of failure")}</span><span><em>Te1/0/1</em> ${t("port found by NODE, not yet confirmed")}</span></div>
    <div class="topo-wrap">
      <div class="topo-arch" id="tl"></div>
      <div class="topo" id="tp" hidden>
        <svg id="sv"><g id="vp"></g></svg>
        <div class="ctl">
          <button class="btn sm" id="zi" title="${t("Zoom in")}" aria-label="${t("Zoom in")}">${ic("plus")}</button>
          <button class="btn sm" id="zo" title="${t("Zoom out")}" aria-label="${t("Zoom out")}"><svg viewBox="0 0 24 24"><path d="M5 12h14"/></svg></button>
          <button class="btn sm" id="zf" title="${t("Fit to screen")}" aria-label="${t("Fit to screen")}">${ic("fit")}</button>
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
  $("#tprint", v).onclick = () => NODE.topoPrint(data, topoSite);
  $("#tgap", v)?.addEventListener("click", () => NODE.topoGaps(topoSite, () => load(false)));
  $("#tl", v).addEventListener("click", () => { if (sel != null) { sel = null; renderAll() } });
  const zoom = (f, cx, cy) => { const el = $("#tp", v).getBoundingClientRect(); cx = cx ?? el.width / 2; cy = cy ?? el.height / 2; const k = Math.max(.15, Math.min(4, vp.k * f)); vp.x = cx - (cx - vp.x) * k / vp.k; vp.y = cy - (cy - vp.y) * k / vp.k; vp.k = k; drawGraph() };
  $("#zi", v).onclick = () => zoom(1.3); $("#zo", v).onclick = () => zoom(1 / 1.3); $("#zf", v).onclick = () => { fit(); drawGraph() };
  $("#rl", v).onclick = () => { layout(data.nodes, data.links); data.unmanaged.forEach((u, i) => { const p = by()[u.device_id]; if (p) { u.x = p.x + 68 + (i % 3) * 24; u.y = p.y + 92 } }); fit(); drawGraph() };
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
