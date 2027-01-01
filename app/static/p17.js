/* Indonesia Branch Map: single-dot site topology with blinking outage alerts & animated inter-site links */
const ID_CITIES = [
  ["Jakarta", -6.2088, 106.8456, "Jawa"],
  ["Medan / Belawan", 3.5952, 98.6722, "Sumatera"],
  ["Banda Aceh / Malahayati", 5.5483, 95.3238, "Sumatera"],
  ["Lhokseumawe", 5.1801, 97.1507, "Sumatera"],
  ["Padang", -0.9471, 100.4172, "Sumatera"],
  ["Pekanbaru", 0.5071, 101.4478, "Sumatera"],
  ["Dumai", 1.6671, 101.4432, "Sumatera"],
  ["Batam / Tanjung Pinang", 1.0456, 104.0305, "Sumatera"],
  ["Palembang", -2.9761, 104.7754, "Sumatera"],
  ["Bandar Lampung", -5.4292, 105.2610, "Sumatera"],
  ["Bandung", -6.9175, 107.6191, "Jawa"],
  ["Semarang / Tanjung Emas", -6.9667, 110.4167, "Jawa"],
  ["Cilacap / Tanjung Intan", -7.7333, 109.0167, "Jawa"],
  ["Yogyakarta", -7.7956, 110.3695, "Jawa"],
  ["Surabaya / Tanjung Perak", -7.2575, 112.7521, "Jawa"],
  ["Banyuwangi / Tanjung Wangi", -8.1500, 114.3667, "Jawa"],
  ["Denpasar / Benoa", -8.6705, 115.2126, "Bali & Nusa Tenggara"],
  ["Mataram / Lembar", -8.5833, 116.1167, "Bali & Nusa Tenggara"],
  ["Sumbawa / Badas", -8.5000, 117.4167, "Bali & Nusa Tenggara"],
  ["Bima", -8.4545, 118.7267, "Bali & Nusa Tenggara"],
  ["Kupang", -10.1772, 123.6070, "Bali & Nusa Tenggara"],
  ["Pontianak", -0.0263, 109.3425, "Kalimantan"],
  ["Sampit / Bagendang", -2.5500, 112.9500, "Kalimantan"],
  ["Banjarmasin / Trisakti", -3.3194, 114.5908, "Kalimantan"],
  ["Balikpapan", -1.2654, 116.8312, "Kalimantan"],
  ["Samarinda", -0.5022, 117.1536, "Kalimantan"],
  ["Makassar", -5.1477, 119.4327, "Sulawesi"],
  ["Parepare", -4.0167, 119.6167, "Sulawesi"],
  ["Kendari", -3.9985, 122.5129, "Sulawesi"],
  ["Manado / Bitung", 1.4748, 124.8421, "Sulawesi"],
  ["Ambon", -3.6954, 128.1814, "Maluku"],
  ["Ternate", 0.7893, 127.3870, "Maluku"],
  ["Sorong", -0.8762, 131.2558, "Papua"],
  ["Jayapura", -2.5916, 140.6690, "Papua"],
];

const MAP_SCOPES = {
  west: {
    bounds: { lonMin: 94.2, lonMax: 126.2, latMax: 6.5, latMin: -11.4, w: 1120, h: 630 },
    lons: [100, 105, 110, 115, 120, 125],
    pick: { latMin: -12.0, latMax: 7.5, lonMin: 94.0, lonMax: 126.5 },
    filterRing: ring => {
      let mnLon = Infinity, mxLon = -Infinity, mnLat = Infinity, mxLat = -Infinity;
      for (let i = 0; i < ring.length; i++) {
        const lo = ring[i][0], la = ring[i][1];
        if (lo < mnLon) mnLon = lo;
        if (lo > mxLon) mxLon = lo;
        if (la < mnLat) mnLat = la;
        if (la > mxLat) mxLat = la;
      }
      if (mxLon > 125.35) return false;
      if (mnLon > 124.2 && mnLat > -3.5 && mxLat < 0) return false; // Sula / Taliabu (Maluku Utara)
      return true;
    },
  },
  full: {
    bounds: { lonMin: 94.3, lonMax: 141.8, latMax: 6.6, latMin: -11.6, w: 1200, h: 480 },
    lons: [100, 110, 120, 130, 140],
    pick: { latMin: -12.5, latMax: 8.0, lonMin: 94.0, lonMax: 142.5 },
    filterRing: null,
  },
};

const idProjB = (lat, lon, b) => [
  ((lon - b.lonMin) / (b.lonMax - b.lonMin)) * b.w,
  ((b.latMax - lat) / (b.latMax - b.latMin)) * b.h,
];
const idUnprojB = (x, y, b) => [
  b.latMax - (y / b.h) * (b.latMax - b.latMin),
  b.lonMin + (x / b.w) * (b.lonMax - b.lonMin),
];

const loadIdRings = () => loadIdRings.p ||= fetch("/static/id-map.json")
  .then(r => r.ok ? r.json() : null)
  .then(j => {
    if (!j || !Array.isArray(j.rings)) return [];
    /* Rings 38..170 in id-map.json are the 133 Natural Earth polygons of Indonesia (Sabang to Merauke). */
    return j.rings.length > 170 ? j.rings.slice(38, 171) : j.rings;
  })
  .catch(() => []);

const buildLandPaths = (rings, scopeKey) => {
  const sc = MAP_SCOPES[scopeKey] || MAP_SCOPES.west;
  const filtered = sc.filterRing ? rings.filter(sc.filterRing) : rings;
  return filtered.map(ring => {
    let d = "";
    for (let i = 0; i < ring.length; i++) {
      const [x, y] = idProjB(ring[i][1], ring[i][0], sc.bounds);
      d += (i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
    }
    return d + "Z";
  });
};

const MAP_LINK_META = {
  sdwan: { color: "var(--green)", pill: "SD-WAN", name: "SD-WAN / WAN" },
  data: { color: "var(--green)", pill: "", name: "Data / MPLS" },
  uplink: { color: "var(--teal)", pill: "UPLINK", name: "Uplink / Fiber" },
  mgmt: { color: "var(--cyan)", pill: "MGMT", name: "Management (MGMT)" },
  backup: { color: "var(--amber)", pill: "BACKUP", name: "Backup / VSAT" },
};
const mapLinkColor = l => l.down ? "var(--red)" : (MAP_LINK_META[l.link_type] || MAP_LINK_META.sdwan).color;
const mapSiteColor = s => s.down > 0 ? "var(--red)" : s.status === "degraded" ? "var(--amber)" : s.status === "up" ? "var(--green)" : "var(--teal)";

function mapCurve(a, b, idx = 0, total = 1, bendBias = 0, obstacles = [], clearR = 22, bounds = MAP_SCOPES.west.bounds) {
  const mx0 = (a[0] + b[0]) / 2, my0 = (a[1] + b[1]) / 2;
  const dx = b[0] - a[0], dy = b[1] - a[1];
  const dist = Math.hypot(dx, dy) || 1;
  const baseBend = Math.min(76, Math.max(18, dist * 0.14)) + bendBias;
  const spread = total > 1 ? (idx - (total - 1) / 2) * 24 : 0;
  /* Unit normal consistently pointing northward (negative Y) */
  let nx = -dy / dist, ny = dx / dist;
  if (ny > 0 || (Math.abs(ny) < 1e-4 && nx < 0)) { nx = -nx; ny = -ny }
  const tx = dx / dist, ty = dy / dist;

  const evalCurve = (cx, cy, prefPen) => {
    let pen = prefPen;
    const steps = 28;
    for (let i = 1; i < steps; i++) {
      const t = i / steps, mt = 1 - t;
      const px = mt * mt * a[0] + 2 * mt * t * cx + t * t * b[0];
      const py = mt * mt * a[1] + 2 * mt * t * cy + t * t * b[1];
      if (px < 8 || px > bounds.w - 8 || py < 8 || py > bounds.h - 8) pen += 300;
      for (let oi = 0; oi < obstacles.length; oi++) {
        const o = obstacles[oi];
        const d = Math.hypot(px - o[0], py - o[1]);
        if (d < clearR) {
          const ratio = (clearR - d) / clearR;
          pen += ratio * ratio * 2200 + 80;
        }
      }
    }
    return pen;
  };

  /* Candidate control points: default northward arch first, then larger/smaller arches on both sides & skewed apexes */
  const lifts = [
    baseBend + spread,
    baseBend + spread + 32,
    baseBend + spread - 24,
    -(baseBend - spread),
    baseBend + spread + 68,
    -(baseBend - spread + 34),
    baseBend + spread + 108,
    -(baseBend - spread + 72),
    baseBend + spread + 150,
    -(baseBend - spread + 115),
  ];
  const cands = [];
  lifts.forEach((lf, li) => {
    cands.push([mx0 + nx * lf, my0 + ny * lf, li * 1.4 + Math.abs(lf) * 0.03]);
    if (li < 6) {
      const sh = dist * 0.16;
      cands.push([mx0 + nx * lf + tx * sh, my0 + ny * lf + ty * sh, li * 1.6 + 4 + Math.abs(lf) * 0.03]);
      cands.push([mx0 + nx * lf - tx * sh, my0 + ny * lf - ty * sh, li * 1.6 + 4 + Math.abs(lf) * 0.03]);
    }
  });

  let bestCx = cands[0][0], bestCy = cands[0][1], bestPen = Infinity;
  if (!obstacles.length) {
    bestCx = mx0 + nx * (baseBend + spread);
    bestCy = my0 + ny * (baseBend + spread);
  } else {
    for (const [cx, cy, basePen] of cands) {
      const pen = evalCurve(cx, cy, basePen);
      if (pen < bestPen) { bestPen = pen; bestCx = cx; bestCy = cy }
      if (pen < 5) break;
    }
  }
  const d = `M ${a[0].toFixed(1)} ${a[1].toFixed(1)} Q ${bestCx.toFixed(1)} ${bestCy.toFixed(1)} ${b[0].toFixed(1)} ${b[1].toFixed(1)}`;
  const mx = 0.25 * a[0] + 0.5 * bestCx + 0.25 * b[0];
  const my = 0.25 * a[1] + 0.5 * bestCy + 0.25 * b[1];
  return { d, mx, my };
}

NODE.pages.geomap = async v => {
  let data = { sites: [], links: [] }, rawRings = [], landPaths = [], sel = null, pickMode = false, showLabels = true, alertMin = false, lastAlertKey = "", lastSig = "", busyLoad = false;
  const mapScope = "full";
  let vp = { x: 0, y: 0, k: 1 };
  const pts = new Map(); let drag = null, pinch = 0;
  const canEdit = S.user && S.user.role !== "viewer" && S.user.scope !== "own";
  const siteBy = () => Object.fromEntries((data.sites || []).map(s => [s.name, s]));
  const linkBy = () => Object.fromEntries((data.links || []).filter(l => l.id != null).map(l => [l.id, l]));
  const curScope = () => MAP_SCOPES.full;
  const curBounds = () => curScope().bounds;
  const idProj = (lat, lon) => idProjB(lat, lon, curBounds());
  const idUnproj = (x, y) => idUnprojB(x, y, curBounds());

  const fitMap = () => {
    const el = $("#gmwrap", v); if (!el) return;
    const r = el.getBoundingClientRect(); if (!r.width || !r.height) return;
    const b = curBounds();
    const fsOn = document.fullscreenElement === $("#gmcard", v) || $("#gmcard", v)?.classList.contains("is-fs");
    const padX = fsOn ? Math.max(24, Math.round(r.width * 0.022)) : Math.max(12, Math.min(24, Math.min(r.width, r.height) * 0.03));
    const padTop = fsOn ? 78 : padX;
    const padBot = fsOn ? 58 : padX;
    const k = Math.min((r.width - padX * 2) / b.w, (r.height - padTop - padBot) / b.h);
    vp = { k, x: (r.width - b.w * k) / 2, y: padTop + (r.height - padTop - padBot - b.h * k) / 2 };
  };

  const syncScopeUi = () => {
    $$("[data-map-scope]", v).forEach(btn => {
      const active = btn.dataset.mapScope === mapScope;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  };

  const setMapScope = scopeKey => {
    const next = scopeKey === "full" ? "full" : "west";
    if (next === mapScope && landPaths.length) { fitMap(); draw(); return }
    mapScope = next;
    lsSet("node.map.scope", mapScope);
    landPaths = buildLandPaths(rawRings, mapScope);
    syncScopeUi();
    fitMap();
    draw();
  };

  const openModalFs = content => {
    const m = modal(content);
    if (document.fullscreenElement) document.fullscreenElement.append(m);
    return m;
  };

  /* ---------- Modals: Add/Edit Branch Location & Branch Links ---------- */
  const openSiteModal = (preset = {}) => {
    if (!canEdit) return;
    const allSites = data.sites || [];
    const unmapped = allSites
      .filter(s => (s.lat == null || s.lon == null) && s.name && s.name.toLowerCase() !== "default")
      .sort((a, b) => (b.devices || 0) - (a.devices || 0) || a.name.localeCompare(b.name));
    const mapped = allSites.filter(s => s.lat != null && s.lon != null);
    const isEdit = !!preset.isEdit;
    const presetInUnm = !isEdit && preset.name && unmapped.some(s => s.name === preset.name);
    const initSel = !isEdit ? (presetInUnm ? preset.name : (!preset.name && unmapped.length ? unmapped[0].name : "")) : (preset.name || "");
    const initSite = initSel ? siteBy()[initSel] : null;
    const matchCity = nm => {
      const nl = (nm || "").toLowerCase().replace(/^(branch|cabang|kawasan|terminal|pelabuhan|ho)\s+/i, "").trim();
      if (!nl || nl.length < 3) return null;
      return ID_CITIES.find(([c]) => {
        const parts = c.toLowerCase().split(/\s*\/\s*/);
        return parts.some(p => nl.includes(p) || p.includes(nl));
      }) || null;
    };
    const initCity = !isEdit && initSel && preset.lat == null ? matchCity(initSel) : null;
    const initReg = preset.region || initSite?.region || (initCity ? initCity[3] : "");
    const initCode = preset.code || initSite?.code || "";
    const initLat = preset.lat != null ? Number(preset.lat).toFixed(4) : (initCity ? Number(initCity[1]).toFixed(4) : "");
    const initLon = preset.lon != null ? Number(preset.lon).toFixed(4) : (initCity ? Number(initCity[2]).toFixed(4) : "");
    const useSelect = !isEdit && unmapped.length > 0 && (!preset.name || presetInUnm);

    const m = openModalFs(html`
      <div class="row" style="margin-bottom:10px">
        <h3 style="margin:0">${isEdit ? t("Edit branch location") : t("Add branch location")}</h3>
        <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
      </div>
      <form id="gmsf">
        <div class="topo-form-row">
          <label class="f">
            <span>${t("Branch name")}${!isEdit && unmapped.length ? html` <small class="mute">(${unmapped.length} ${t("from Asset Inventory")})</small>` : ""}</span>
            ${useSelect ? html`
              <select name="name" id="gmName" required>
                ${unmapped.map(s => html`<option value="${s.name}" ${initSel === s.name ? "selected" : ""}>${s.name}${s.devices ? ` (${s.devices} ${t("devices")})` : ""}</option>`)}
                <option value="__custom__">— ${t("Other / custom branch name")} —</option>
              </select>
              <input id="gmNameCustom" placeholder="Branch Surabaya, Head Office…" style="margin-top:6px" hidden>
            ` : html`
              <input name="name" id="gmName" value="${preset.name || ""}" placeholder="Branch Surabaya, Head Office…" required ${isEdit ? "readonly" : ""}>
              ${!isEdit && !unmapped.length ? html`<small class="mute">${t("All Asset Inventory locations are already on the map.")}</small>` : ""}
            `}
          </label>
          <label class="f"><span>${t("Indonesia city preset")} <small class="mute">(${t("optional")})</small></span>
            <select id="gmCity"><option value="">— ${t("Choose city")} —</option>${ID_CITIES.filter(([, , , reg]) => mapScope === "full" || (reg !== "Maluku" && reg !== "Papua")).map(([c, la, lo, reg]) => html`<option value="${la},${lo},${reg}">${c}</option>`)}</select>
          </label>
        </div>
        <div class="topo-form-row">
          <label class="f"><span>${t("Region")}</span><input name="region" id="gmReg" value="${initReg}" placeholder="Sumatera, Jawa, Kalimantan…"></label>
          <label class="f"><span>${t("Code")} <small class="mute">(${t("optional")})</small></span><input name="code" id="gmCode" value="${initCode}" placeholder="HO, SBY, MDN…" maxlength="12"></label>
        </div>
        <div class="topo-form-row">
          <label class="f"><span>Latitude</span><input name="lat" id="gmLat" type="number" step="0.0001" min="-12.5" max="8" value="${initLat}" placeholder="-6.2088" required></label>
          <label class="f"><span>Longitude</span><input name="lon" id="gmLon" type="number" step="0.0001" min="94" max="142.5" value="${initLon}" placeholder="106.8456" required></label>
        </div>
        <div class="row" style="margin:-2px 0 10px">
          <button type="button" class="btn sm" id="gmPickBtn">${ic("pin")}${t("Pick coordinates on map")}</button>
          <span class="mute sm">${t("Click directly on the Indonesia map to fill latitude & longitude.")}</span>
        </div>
        ${!isEdit && mapped.length ? html`
          <div class="topo-form-row" style="padding-top:8px;border-top:1px solid var(--line)">
            <label class="f"><span>${t("Connect directly to")} <small class="mute">(${t("optional")})</small></span>
              <select name="connect_to">
                <option value="">— ${t("No link yet")} —</option>
                ${mapped.map(s => html`<option value="${s.name}">${s.name}</option>`)}
              </select>
            </label>
            <label class="f"><span>${t("Flow type")}</span>
              <select name="link_type">
                ${Object.entries(MAP_LINK_META).map(([k, meta]) => html`<option value="${k}">${meta.name}</option>`)}
              </select>
            </label>
          </div>` : ""}
        <div class="row" style="margin-top:14px;justify-content:flex-end">
          <button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button>
          <button class="btn pri">${isEdit ? t("Save changes") : t("Save location")}</button>
        </div>
      </form>
    `);
    const getBranchName = () => {
      const selEl = $("#gmName", m), cusEl = $("#gmNameCustom", m);
      if (selEl?.tagName === "SELECT" && selEl.value === "__custom__") return (cusEl?.value || "").trim();
      return (selEl?.value || "").trim();
    };
    if (useSelect) {
      $("#gmName", m).addEventListener("change", e => {
        const val = e.target.value;
        const cusEl = $("#gmNameCustom", m);
        if (val === "__custom__") {
          cusEl.hidden = false;
          cusEl.required = true;
          cusEl.focus();
          return;
        }
        cusEl.hidden = true;
        cusEl.required = false;
        const s = siteBy()[val];
        const mc = matchCity(val);
        $("#gmReg", m).value = s?.region || (mc ? mc[3] : "");
        if ($("#gmCode", m)) $("#gmCode", m).value = s?.code || "";
        if (mc && preset.lat == null) {
          $("#gmLat", m).value = Number(mc[1]).toFixed(4);
          $("#gmLon", m).value = Number(mc[2]).toFixed(4);
        }
      });
    }
    $("#gmCity", m)?.addEventListener("change", e => {
      if (!e.target.value) return;
      const [la, lo, reg] = e.target.value.split(",");
      $("#gmLat", m).value = (+la).toFixed(4);
      $("#gmLon", m).value = (+lo).toFixed(4);
      if (!$("#gmReg", m).value) $("#gmReg", m).value = reg || "";
      const nmEl = $("#gmName", m);
      if (nmEl && nmEl.tagName === "INPUT" && !nmEl.value) {
        nmEl.value = "Branch " + e.target.selectedOptions[0].textContent.split(" / ")[0];
      }
    });
    $("#gmPickBtn", m).onclick = () => {
      const draft = Object.fromEntries(new FormData($("#gmsf", m)));
      draft.name = getBranchName();
      draft.isEdit = isEdit;
      m.remove();
      pickMode = { draft };
      updatePickBanner();
      toast(t("Click a point on the Indonesia map to place the location"));
    };
    $("#gmsf", m).onsubmit = async e => {
      e.preventDefault();
      const fd = Object.fromEntries(new FormData(e.target));
      const bName = getBranchName();
      if (!bName) return toast(t("Enter a branch name"), true);
      const lat = parseFloat(fd.lat), lon = parseFloat(fd.lon);
      if (isNaN(lat) || isNaN(lon)) return toast(t("Enter valid coordinates"), true);
      try {
        await post("/map/sites", { name: bName, region: (fd.region || "").trim(), code: (fd.code || "").trim(), lat, lon });
        if (fd.connect_to && fd.connect_to !== bName) {
          await post("/map/links", { a_site: bName, b_site: fd.connect_to, link_type: fd.link_type || "sdwan", label: "" });
        }
        m.remove();
        loadSites();
        toast(isEdit ? t("Branch location updated") : t("Branch location added to map"));
        await load(false);
      } catch (err) { fail(err) }
    };
  };

  const openLinkModal = (existing = null, preSite = null) => {
    if (!canEdit) return;
    const mapped = (data.sites || []).filter(s => s.lat != null && s.lon != null);
    if (mapped.length < 2) return toast(t("Place at least two branch locations on the map first"), true);
    const aSel = existing ? existing.a : (preSite || mapped[0].name);
    const bSel = existing ? existing.b : (mapped.find(s => s.name !== aSel)?.name || mapped[0].name);
    const ltSel = existing ? (existing.link_type || "sdwan") : "sdwan";
    const opts = cur => mapped.map(s => html`<option value="${s.name}" ${s.name === cur ? "selected" : ""}>${s.name}${s.region ? ` (${s.region})` : ""}</option>`);
    const m = openModalFs(html`
      <div class="row" style="margin-bottom:10px">
        <h3 style="margin:0">${existing ? t("Edit branch link") : t("Add branch link")}</h3>
        <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
      </div>
      <form id="gmlf">
        <div class="topo-form-row">
          <label class="f"><span>${t("Location A")}</span><select name="a_site" required>${opts(aSel)}</select></label>
          <label class="f"><span>${t("Location B")}</span><select name="b_site" required>${opts(bSel)}</select></label>
        </div>
        <div class="topo-form-row">
          <label class="f"><span>${t("Flow type")}</span>
            <select name="link_type">${Object.entries(MAP_LINK_META).map(([k, meta]) => html`<option value="${k}" ${k === ltSel ? "selected" : ""}>${meta.name}</option>`)}</select>
          </label>
          <label class="f"><span>${t("Flow label")} <small class="mute">(${t("optional")})</small></span><input name="label" value="${existing?.label || ""}" placeholder="SD-WAN, MPLS, FO 1G…" maxlength="40"></label>
        </div>
        <div class="topo-form-row">
          <label class="f"><span>${t("Bandwidth")} <small class="mute">(${t("optional")})</small></span><input name="bandwidth" value="${existing?.bandwidth || ""}" placeholder="100 Mbps, 1 Gbps…" maxlength="40"></label>
          <label class="f"><span>${t("Note")} <small class="mute">(${t("optional")})</small></span><input name="note" value="${existing?.note || ""}" placeholder="Provider / circuit ID…" maxlength="200"></label>
        </div>
        <div class="row" style="margin-top:14px;justify-content:space-between">
          <div>${existing?.id != null ? html`<button type="button" class="btn dng" id="gmldel">${t("Delete link")}</button>` : ""}</div>
          <div class="row">
            <button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button>
            <button class="btn pri">${existing ? t("Save changes") : t("Add link")}</button>
          </div>
        </div>
      </form>
    `);
    $("#gmlf", m).onsubmit = async e => {
      e.preventDefault();
      const fd = Object.fromEntries(new FormData(e.target));
      if (fd.a_site === fd.b_site) return toast(t("Choose two different locations"), true);
      try {
        if (existing?.id != null) {
          await api("/map/links/" + existing.id, { method: "PATCH", body: fd });
          toast(t("Branch link updated"));
        } else {
          await post("/map/links", fd);
          toast(t("Branch link added"));
        }
        m.remove();
        await load(false);
      } catch (err) { fail(err) }
    };
    if (existing?.id != null) {
      $("#gmldel", m).onclick = () => confirmBox(t("Delete this branch link?"), async () => {
        try {
          await api("/map/links/" + existing.id, { method: "DELETE" });
          m.remove();
          toast(t("Branch link deleted"));
          await load(false);
        } catch (err) { fail(err) }
      });
    }
  };

  /* ---------- Floating Hover Tooltip ---------- */
  const tipEl = () => $("#gmtip", v);
  const moveTip = e => {
    const tp = tipEl(); if (!tp || tp.hidden) return;
    const pad = 16, r = tp.getBoundingClientRect();
    let x = e.clientX + pad, y = e.clientY + pad;
    if (x + r.width > window.innerWidth - 10) x = e.clientX - r.width - pad;
    if (y + r.height > window.innerHeight - 10) y = e.clientY - r.height - pad;
    tp.style.left = Math.max(8, x) + "px";
    tp.style.top = Math.max(8, y) + "px";
  };
  const showSiteTip = (s, e) => {
    const tp = tipEl(); if (!tp || !s) return;
    const stLbl = s.down > 0 ? `${s.down} ${t("DOWN")}` : s.status === "degraded" ? t("Degraded") : s.status === "up" ? t("Healthy") : t("No devices");
    const stCls = s.down > 0 ? "st-down" : s.status === "degraded" ? "st-degraded" : s.status === "up" ? "st-up" : "st-unknown";
    const avail = s.devices ? num(((s.devices - s.down) / s.devices) * 100, 1) + "%" : "-";
    tp.innerHTML = html`
      <div class="tt-hd">
        <strong>${s.name}</strong>
        <span class="tt-st ${stCls}">${stLbl}</span>
      </div>
      <div class="tt-sub">${s.region || "Indonesia"} · <span class="mono">${Number(s.lat).toFixed(3)}, ${Number(s.lon).toFixed(3)}</span></div>
      <div class="tt-grid">
        <div><span>${t("Devices")}</span><b>${s.up}/${s.devices} UP</b></div>
        <div><span>${t("Down")}</span><b style="color:${s.down ? "var(--red)" : "inherit"}">${s.down}</b></div>
        <div><span>${t("Alerts")}</span><b>${s.alerts}</b></div>
        <div><span>${t("Availability")}</span><b>${avail}</b></div>
      </div>
      ${s.down_devices?.length ? html`<div class="tt-lks">${s.down_devices.slice(0, 4).map(d => html`<div class="tt-lk"><i style="background:var(--red)"></i><span>${d.name}</span><b style="color:var(--red)">${d.ip}</b></div>`)}${s.down_devices.length > 4 ? html`<div class="mute sm">+${s.down_devices.length - 4} ${t("more")}…</div>` : ""}</div>` : ""}
    `.s;
    tp.hidden = false;
    moveTip(e);
  };
  const showLinkTip = (l, e) => {
    const tp = tipEl(); if (!tp || !l) return;
    const meta = MAP_LINK_META[l.link_type] || MAP_LINK_META.sdwan;
    tp.innerHTML = html`
      <div class="tt-hd">
        <strong>${l.a} ↔ ${l.b}</strong>
        <span class="tt-st ${l.down ? "st-down" : "st-up"}">${l.down ? t("OUTAGE") : "UP"}</span>
      </div>
      <div class="tt-sub">${l.label || meta.name}${l.bandwidth ? " · " + l.bandwidth : ""}</div>
      <div class="tt-ports">
        <span>${t("Source")}: <b class="mono">${l.source}</b></span>
        ${canEdit && l.source === "manual" ? html`<span class="tt-hint">${t("Click to edit")}</span>` : ""}
      </div>
    `.s;
    tp.hidden = false;
    moveTip(e);
  };
  const hideTip = () => { const tp = tipEl(); if (tp) tp.hidden = true };

  /* ---------- Right Detail Drawer ---------- */
  const renderSide = async () => {
    const side = $("#gmside", v), s = sel ? siteBy()[sel] : null;
    if (!side) return;
    side.classList.toggle("hide", !s);
    if (!s) return;
    const sLinks = (data.links || []).filter(l => l.a === s.name || l.b === s.name);
    side.innerHTML = html`
      <div class="row"><h3 style="margin:0">${s.name}</h3><button class="btn sm right" data-x>${ic("close")}</button></div>
      <div class="row" style="margin:8px 0">
        ${chip(s.down > 0 ? "down" : s.status === "degraded" ? "degraded" : s.status === "up" ? "up" : "unknown", s.down > 0 ? `${s.down} ${t("down")}` : s.status === "up" ? t("Healthy") : t(s.status))}
        <span class="mute sm mono">${Number(s.lat).toFixed(4)}, ${Number(s.lon).toFixed(4)}</span>
      </div>
      <div class="sm mute">${s.region || "Indonesia"}${s.segment ? " · " + s.segment : ""}${s.code ? " · " + s.code : ""}<br>
        ${t("Devices")}: <b>${s.up}/${s.devices}</b> UP · ${t("Down")}: <b style="color:${s.down ? "var(--red)" : "inherit"}">${s.down}</b> · ${t("Alerts")}: <b>${s.alerts}</b>
      </div>
      <div class="row" style="margin-top:12px;flex-wrap:wrap;gap:6px">
        <button class="btn sm pri" id="gmGoTopo">${ic("topo")}${t("Open Site Topology")}</button>
        <button class="btn sm" id="gmGoDev">${t("Devices")}</button>
        ${canEdit ? html`<button class="btn sm" id="gmEdSite">${ic("edit")}${t("Edit")}</button>` : ""}
      </div>
      <div class="row" style="margin:14px 0 6px;justify-content:space-between">
        <h4 class="mute sm" style="margin:0">${t("Branch links")} (${sLinks.length})</h4>
        ${canEdit ? html`<button class="btn sm" id="gmAddLk">${ic("plus")}${t("Connect")}</button>` : ""}
      </div>
      ${sLinks.length ? sLinks.map(l => {
        const peer = l.a === s.name ? l.b : l.a, c = mapLinkColor(l);
        return html`<div class="topo-nb-row">
          <div>
            <i class="topo-nb-dot" style="background:${c}"></i>
            <a href="#" data-msel="${peer}"><b>${peer}</b></a>
            ${l.label ? html`<span class="topo-nb-tag" style="border-color:${c};color:${c}">${l.label}</span>` : ""}
            <div class="sm mute">${l.down ? t("Affected by device outage") : (l.bandwidth || (MAP_LINK_META[l.link_type] || MAP_LINK_META.sdwan).name)}</div>
          </div>
          ${canEdit && l.id != null ? html`<button class="btn sm" data-edmlk="${l.id}">${ic("edit")}</button>` : ""}
        </div>`;
      }) : html`<div class="sm mute">${t("No branch links yet.")}</div>`}
      <h4 class="mute sm" style="margin:14px 0 6px">${t("Devices at this location")}</h4>
      <div id="gmDevs" class="sm mute">${t("Loading")}…</div>
    `.s;
    $("[data-x]", side).onclick = () => { sel = null; draw(); renderSide() };
    $("#gmGoTopo", side).onclick = () => {
      if (!s.devices) { toast(t("No devices registered in this site yet.")); return }
      (NODE.F.topology ||= {}).site = s.name;
      (NODE.F.devices ||= {}).site = s.name;
      location.hash = "#/topology";
    };
    $("#gmGoDev", side).onclick = () => {
      if (S.user.scope !== "own") {
        S.site = ""; lsSet("node.site", "");
        const selEl = $("#site"); if (selEl) selEl.value = "";
      }
      const targetSite = s.devices ? s.name : "";
      (NODE.F.devices ||= {}).site = targetSite;
      (NODE.F.topology ||= {}).site = targetSite;
      location.hash = "#/devices";
    };
    $("#gmEdSite", side)?.addEventListener("click", () => openSiteModal({ ...s, isEdit: true }));
    $("#gmAddLk", side)?.addEventListener("click", () => openLinkModal(null, s.name));
    $$("[data-msel]", side).forEach(a => a.onclick = e => { e.preventDefault(); sel = a.dataset.msel; draw(); renderSide() });
    $$("[data-edmlk]", side).forEach(b => b.onclick = () => openLinkModal(linkBy()[+b.dataset.edmlk]));
    try {
      const det = await api("/sites/" + encodeURIComponent(s.name));
      const box = $("#gmDevs", side); if (!box) return;
      const list = [...(det.devices || [])].sort((a, b) => (a.status === "down" ? 0 : 1) - (b.status === "down" ? 0 : 1) || a.name.localeCompare(b.name));
      box.innerHTML = list.length ? list.map(d => html`<div class="topo-nb-row">
        <div><a href="#/device/${d.id}"><b>${d.name}</b></a><div class="sm mute mono">${d.ip || "-"} · ${t("role_" + d.role)}</div></div>
        ${chip(d.status)}
      </div>`).join("") : html`<div class="sm mute">${t("No devices registered in this site yet.")}</div>`.s;
    } catch { }
  };

  /* ---------- Draw Interactive Indonesia Map SVG ---------- */
  const updatePickBanner = () => {
    const b = $("#gmpick", v), btn = $("#gmPickToggle", v);
    if (b) b.hidden = !pickMode;
    if (btn) btn.classList.toggle("pri", !!pickMode);
    $("#gmsvg", v)?.classList.toggle("picking", !!pickMode);
  };

  const draw = () => {
    const svg = $("#gmsvg", v), g = $("#gmvp", v); if (!svg || !g) return;
    const SMap = siteBy();
    const mapped = (data.sites || []).filter(s => s.lat != null && s.lon != null);
    const unmapped = (data.sites || []).filter(s => s.lat == null || s.lon == null);
    const downSites = mapped.filter(s => s.down > 0);
    const healthySites = mapped.filter(s => s.down === 0 && s.status !== "degraded");
    const activeLinks = (data.links || []).filter(l => SMap[l.a]?.lat != null && SMap[l.b]?.lat != null);
    const downLinks = activeLinks.filter(l => l.down);

    /* Fullscreen 1920x1080 Floating KPI Telemetry Strip */
    const fsKpi = $("#gmFsKpi", v);
    if (fsKpi) {
      const totDev = (data.sites || []).reduce((a, s) => a + (s.devices || 0), 0);
      const upDev = (data.sites || []).reduce((a, s) => a + (s.up || 0), 0);
      const dnDev = (data.sites || []).reduce((a, s) => a + (s.down || 0), 0);
      const availPct = totDev > 0 ? ((upDev / totDev) * 100).toFixed(1) : "100.0";
      fsKpi.innerHTML = `
        <div class="gmap-fk-item">
          <span class="gmap-fk-lbl">Locations</span>
          <b class="gmap-fk-val ${downSites.length ? "is-bad" : "is-ok"}">${healthySites.length}<small>/${mapped.length}</small></b>
        </div>
        <div class="gmap-fk-sep"></div>
        <div class="gmap-fk-item">
          <span class="gmap-fk-lbl">Devices UP</span>
          <b class="gmap-fk-val is-teal">${num(upDev)}<small>/${num(totDev)}</small></b>
        </div>
        <div class="gmap-fk-sep"></div>
        <div class="gmap-fk-item">
          <span class="gmap-fk-lbl">Device Down</span>
          <b class="gmap-fk-val ${dnDev ? "is-bad" : "is-ok"}">${num(dnDev)}</b>
        </div>
        <div class="gmap-fk-sep"></div>
        <div class="gmap-fk-item">
          <span class="gmap-fk-lbl">Branch Links</span>
          <b class="gmap-fk-val ${downLinks.length ? "is-bad" : "is-ok"}">${activeLinks.length}${downLinks.length ? `<small> (${downLinks.length} down)</small>` : ""}</b>
        </div>
        <div class="gmap-fk-sep"></div>
        <div class="gmap-fk-item">
          <span class="gmap-fk-lbl">Availability</span>
          <b class="gmap-fk-val is-lime">${availPct}%</b>
        </div>
      `;
    }

    /* Update header pill & footer counters */
    const pill = $("#gmpill", v);
    if (pill) {
      const cls = downSites.length ? "bad" : mapped.some(s => s.status === "degraded") ? "warn" : "ok";
      pill.className = "topo-health-pill " + cls;
      pill.innerHTML = downSites.length
        ? `<i></i><span>${downSites.length} ${t("Location(s) Down")} • ${mapped.length - downSites.length}/${mapped.length} OK</span>`
        : `<i></i><span>${healthySites.length}/${mapped.length} ${t("Locations Healthy")}</span>`;
    }
    const ft = $("#gmft", v);
    if (ft) {
      ft.innerHTML = `
        <span>${t("Mapped Locations")}: <b>${mapped.length}</b></span>
        ${unmapped.length ? `<span><a href="#" id="gmPlaceUnm" style="color:var(--amber)">${t("Unmapped")}: <b>${unmapped.length}</b></a></span>` : ""}
        <span>${t("Branch Links")}: <b class="${downLinks.length ? "bad" : "ok"}">${activeLinks.length} ${t("Link")}</b>${downLinks.length ? ` (<b style="color:var(--red)">${downLinks.length} ${t("Outage")}</b>)` : ""}</span>
      `;
      $("#gmPlaceUnm", ft)?.addEventListener("click", e => { e.preventDefault(); if (canEdit) openSiteModal({ name: unmapped[0].name, region: unmapped[0].region }) });
    }

    /* Translucent outage notification box (top-right, inset from corner) */
    const abox = $("#gmalert", v);
    if (abox) {
      const probSites = (data.sites || [])
        .filter(s => s.down > 0 || (s.warn_devices && s.warn_devices.length > 0))
        .sort((a, b) => (b.down - a.down) || a.name.localeCompare(b.name));
      const key = probSites.map(s => `${s.name}:${s.down}:${(s.warn_devices || []).length}`).join("|");
      if (key && key !== lastAlertKey) alertMin = false;
      lastAlertKey = key;
      if (!probSites.length) {
        abox.hidden = true;
        abox.innerHTML = "";
        alertMin = false;
      } else {
        const totDown = probSites.reduce((acc, s) => acc + (s.down || 0), 0);
        const totWarn = probSites.reduce((acc, s) => acc + (s.warn_devices?.length || 0), 0);
        const sevCls = totDown > 0 ? "is-crit" : "is-warn";
        abox.hidden = false;
        abox.className = `gmap-alert-box ${sevCls}${alertMin ? " min" : ""}`;
        abox.innerHTML = html`
          <div class="ga-hd">
            <div class="ga-ttl">
              <i class="ga-dot"></i>
              <span>${totDown > 0 ? t("Active Outages") : t("Degraded Devices")}</span>
              <b class="ga-cnt">${probSites.length} ${t("branch")} · ${totDown + totWarn}</b>
            </div>
            <button type="button" class="ga-tg" id="gaTg" title="${alertMin ? t("Expand") : t("Minimize")}">${alertMin ? "+" : "−"}</button>
          </div>
          <div class="ga-body">
            ${probSites.map(s => {
              const devs = [
                ...(s.down_devices || []).map(d => ({ ...d, st: "down" })),
                ...(s.warn_devices || []).map(d => ({ ...d, st: "degraded" })),
              ];
              return html`<div class="ga-site">
                <div class="ga-site-hd" data-gasite="${s.name}">
                  <span class="ga-sname">${s.name}</span>
                  <span class="ga-sbd ${s.down > 0 ? "dn" : "wn"}">${s.down > 0 ? `${s.down} DOWN` : `${devs.length} WARN`}</span>
                </div>
                <div class="ga-devs">
                  ${devs.map(d => html`<a class="ga-dev" href="#/device/${d.id}">
                    <i class="ga-dd ${d.st}"></i>
                    <span class="ga-dname">${d.name}</span>
                    <span class="ga-dip mono">${d.ip || "-"}</span>
                  </a>`)}
                </div>
              </div>`;
            })}
          </div>
        `.s;
        $("#gaTg", abox).onclick = e => { e.stopPropagation(); alertMin = !alertMin; abox.classList.toggle("min", alertMin); e.currentTarget.textContent = alertMin ? "+" : "−" };
        $$("[data-gasite]", abox).forEach(el => {
          el.onclick = e => {
            e.stopPropagation();
            const nm = el.dataset.gasite;
            if (SMap[nm]?.lat != null && SMap[nm]?.lon != null) {
              sel = nm;
              draw();
              renderSide();
            }
          };
        });
      }
    }

    /* Graticule lines (subtle lon/lat reference grid matching active map scope) */
    const bnd = curBounds();
    const grat = [
      ...curScope().lons.map(lo => { const [x] = idProj(0, lo); return `<line x1="${x.toFixed(1)}" y1="0" x2="${x.toFixed(1)}" y2="${bnd.h}" class="gmap-grid"/>` }),
      ...[5, 0, -5, -10].map(la => { const [, y] = idProj(la, 100); return `<line x1="0" y1="${y.toFixed(1)}" x2="${bnd.w}" y2="${y.toFixed(1)}" class="gmap-grid ${la === 0 ? "eq" : ""}"/>` }),
    ].join("");

    /* Indonesia landmass ONLY */
    const land = landPaths.map(d => `<path d="${d}" class="gmap-land"/>`).join("");

    /* Determine hub sites (Head Office / Pusat or highest degree) */
    const deg = {}; activeLinks.forEach(l => { deg[l.a] = (deg[l.a] || 0) + 1; deg[l.b] = (deg[l.b] || 0) + 1 });
    const maxDeg = Math.max(0, ...Object.values(deg));
    const isMainHub = s => /head office|\bho\b|pusat/i.test(s.name);
    const isHub = s => isMainHub(s) || (deg[s.name] >= 3 && deg[s.name] === maxDeg);

    /* Orient every link consistently Hub -> Branch (so animated flow never runs backwards) */
    const pairCount = {}, pairSeen = {};
    activeLinks.forEach(l => { const k = `${l.a}||${l.b}`; pairCount[k] = (pairCount[k] || 0) + 1 });
    const invK = Math.max(0.45, Math.min(1.35, 1 / Math.sqrt(vp.k)));

    const orientedLinks = activeLinks.map((l, li) => {
      const sa = SMap[l.a], sb = SMap[l.b];
      const pa0 = idProj(sa.lat, sa.lon), pb0 = idProj(sb.lat, sb.lon);
      let src = sa, dst = sb, pa = pa0, pb = pb0;
      const aRank = (isMainHub(sa) ? 1000 : 0) + (deg[sa.name] || 0);
      const bRank = (isMainHub(sb) ? 1000 : 0) + (deg[sb.name] || 0);
      if (bRank > aRank || (bRank === aRank && pb0[0] < pa0[0])) {
        src = sb; dst = sa; pa = pb0; pb = pa0;
      }
      const angle = Math.atan2(pb[1] - pa[1], pb[0] - pa[0]);
      return { l, li, src, dst, pa, pb, angle };
    });

    /* Subtle bend separation for links fanning out from the same hub along similar angles */
    const bySrc = {};
    orientedLinks.forEach(o => (bySrc[o.src.name] = bySrc[o.src.name] || []).push(o));
    Object.values(bySrc).forEach(arr => {
      arr.sort((x, y) => x.angle - y.angle);
      arr.forEach((o, i) => {
        const prev = arr[i - 1], next = arr[i + 1];
        const nearPrev = prev && Math.abs(o.angle - prev.angle) < 0.14;
        const nearNext = next && Math.abs(next.angle - o.angle) < 0.14;
        o.bendBias = nearPrev && nearNext ? 0 : nearPrev ? -16 : nearNext ? 16 : 0;
      });
    });

    const pinPts = Object.fromEntries(mapped.map(s => [s.name, idProj(s.lat, s.lon)]));
    const clearR = 24 * invK;

    const svgLinks = orientedLinks.map(({ l, li, src, dst, pa, pb, bendBias }) => {
      const k = `${l.a}||${l.b}`, idx = pairSeen[k] || 0; pairSeen[k] = idx + 1;
      const obstacles = mapped.filter(s => s.name !== src.name && s.name !== dst.name).map(s => pinPts[s.name]);
      const { d } = mapCurve(pa, pb, idx, pairCount[k], bendBias || 0, obstacles, clearR, bnd);
      const c = mapLinkColor(l);
      const isLit = sel && (l.a === sel || l.b === sel);
      const isDim = sel && !isLit;
      const litBoost = isLit ? 1.6 : 1;
      return `<g class="gmap-lk ${l.down ? "dn" : "up"} ${isLit ? "lit" : ""} ${isDim ? "dim" : ""}" data-mlk="${l.id ?? ""}" data-li="${li}">
        <path class="gmap-lk-glow ${l.down ? "dn" : ""}" d="${d}" stroke="${c}" style="stroke-width:${(1.8 * invK * litBoost).toFixed(2)}"/>
        <path class="gmap-lk-flow ${l.down ? "dn" : ""}" d="${d}" stroke="${c}" style="stroke-width:${(0.75 * invK * litBoost).toFixed(2)}"/>
        <path class="gmap-lk-hit" d="${d}" style="stroke-width:${(14 * invK).toFixed(2)}"/>
      </g>`;
    }).join("");

    /* Always-visible compact labels with tight proximity & strict anti-overlap solver */
    const labelPos = {};
    if (showLabels) {
      const boxArea = (a, b) => {
        const ox = Math.min(a[2], b[2]) - Math.max(a[0], b[0]);
        const oy = Math.min(a[3], b[3]) - Math.max(a[1], b[1]);
        return ox > 0 && oy > 0 ? ox * oy : 0;
      };
      const pinBoxes = mapped.map(s => {
        const [px, py] = pinPts[s.name], pr = (isHub(s) ? 9.5 : 7.5) * invK;
        return [px - pr, py - pr, px + pr, py + pr];
      });
      const placedBoxes = [];
      /* Place labels for down/hub sites first, then north-to-south, west-to-east so clusters fan cleanly */
      const labelOrder = [...mapped].sort((a, b) =>
        (b.down > 0 ? 1 : 0) - (a.down > 0 ? 1 : 0) ||
        (isHub(b) ? 1 : 0) - (isHub(a) ? 1 : 0) ||
        pinPts[a.name][1] - pinPts[b.name][1] ||
        pinPts[a.name][0] - pinPts[b.name][0]
      );
      labelOrder.forEach(s => {
        const [x, y] = pinPts[s.name];
        const r = isHub(s) ? 8.5 : 6.5;
        const shortName = s.name.replace(/^Branch\s+/i, "").replace(/^Kawasan\s+/i, "");
        const w = Math.max(28, shortName.length * 5.2 + 6);
        const h = 10.5;
        const cands = [
          /* Tight ring 1: right next to the dot (8 directions) */
          { dx: 0, dy: r + 11.5, anc: "middle", far: false },
          { dx: 0, dy: -(r + 5.5), anc: "middle", far: false },
          { dx: r + 6.5, dy: 3, anc: "start", far: false },
          { dx: -(r + 6.5), dy: 3, anc: "end", far: false },
          { dx: r + 5.5, dy: -(r + 3), anc: "start", far: false },
          { dx: -(r + 5.5), dy: -(r + 3), anc: "end", far: false },
          { dx: r + 5.5, dy: r + 10.5, anc: "start", far: false },
          { dx: -(r + 5.5), dy: r + 10.5, anc: "end", far: false },
          /* Compact ring 2: slightly further for dense clusters (short leader line) */
          { dx: 0, dy: -(r + 16), anc: "middle", far: true },
          { dx: 0, dy: r + 22, anc: "middle", far: true },
          { dx: r + 15, dy: -8, anc: "start", far: true },
          { dx: -(r + 15), dy: -8, anc: "end", far: true },
          { dx: r + 15, dy: 14, anc: "start", far: true },
          { dx: -(r + 15), dy: 14, anc: "end", far: true },
          { dx: r + 18, dy: 3, anc: "start", far: true },
          { dx: -(r + 18), dy: 3, anc: "end", far: true },
          /* Ring 3 fallback for extreme clusters */
          { dx: r + 22, dy: -16, anc: "start", far: true },
          { dx: -(r + 22), dy: -16, anc: "end", far: true },
          { dx: r + 22, dy: 22, anc: "start", far: true },
          { dx: -(r + 22), dy: 22, anc: "end", far: true },
        ];
        let best = cands[0], bestScore = Infinity, bestBox = null;
        for (let ci = 0; ci < cands.length; ci++) {
          const c = cands[ci];
          const x0 = c.anc === "middle" ? x + (c.dx - w / 2) * invK : c.anc === "start" ? x + c.dx * invK : x + (c.dx - w) * invK;
          const x1 = x0 + w * invK;
          const y0 = y + (c.dy - h + 1.5) * invK, y1 = y + (c.dy + 2) * invK;
          const box = [x0 - 2.2 * invK, y0 - 1.8 * invK, x1 + 2.2 * invK, y1 + 1.8 * invK];
          const distPen = Math.hypot(c.dx, c.dy) * 0.18 + (c.far ? 4 : 0) + ci * 0.08;
          let pen = distPen;
          for (const pb of pinBoxes) pen += boxArea(box, pb) * 35;
          for (const lb of placedBoxes) pen += boxArea(box, lb) * 60;
          if (x0 < 4 || x1 > bnd.w - 4 || y0 < 4 || y1 > bnd.h - 4) pen += 800;
          if (pen < bestScore) { bestScore = pen; best = c; bestBox = box }
          if (pen < distPen + 0.01 && !c.far) break;
        }
        labelPos[s.name] = best;
        if (bestBox) placedBoxes.push(bestBox);
      });
    }

    const orderedSites = [...mapped].sort((a, b) => (a.down > 0 ? 1 : 0) - (b.down > 0 ? 1 : 0));
    const svgPins = orderedSites.map(s => {
      const [x, y] = pinPts[s.name];
      const c = mapSiteColor(s), hub = isHub(s), r = hub ? 9 : 7;
      const isSel = sel === s.name;
      const isDown = s.down > 0;
      const isDeg = !isDown && (s.degraded > 0 || s.open_alerts > 0);
      const isEmpty = !s.total;
      const shortName = s.name.replace(/^Branch\s+/i, "").replace(/^Kawasan\s+/i, "");
      const lp = labelPos[s.name];
      const hasLbl = showLabels && Boolean(lp);
      const ldr = hasLbl && lp.far
        ? `<line class="pin-ldr" x1="0" y1="0" x2="${(lp.dx + (lp.anc === "start" ? -3 : lp.anc === "end" ? 3 : 0)).toFixed(1)}" y2="${(lp.dy - 3).toFixed(1)}"/>`
        : "";
      const triPts = `0,${-(r + 2).toFixed(1)} ${(r + 2.2).toFixed(1)},${(r + 1.2).toFixed(1)} ${-(r + 2.2).toFixed(1)},${(r + 1.2).toFixed(1)}`;
      const shapeSvg = isDeg
        ? `<polygon class="pin-core" points="${triPts}" fill="${c}" stroke="#0b1322" stroke-width="1.2"/>`
        : isEmpty
          ? `<circle class="pin-core" r="${r}" fill="${c}" fill-opacity="0.22" stroke="${c}" stroke-width="1.8"/>`
          : `<circle class="pin-core" r="${r}" fill="${c}"/>`;
      const glyphSvg = isDown
        ? `<text class="pin-glyph" x="0" y="3.3" text-anchor="middle">${s.down > 9 ? "!" : s.down}</text>`
        : isDeg
          ? `<text class="pin-glyph dark" x="0" y="3.5" text-anchor="middle">!</text>`
          : !isEmpty
            ? `<circle class="pin-spec" r="${(r * 0.34).toFixed(1)}" fill="#fff"/>`
            : "";
      return `<g class="gmap-pin ${isDown ? "is-down" : isDeg ? "is-deg" : "is-ok"} ${isSel ? "sel" : ""} ${hub ? "hub" : ""}" data-ms="${esc(s.name)}" transform="translate(${x.toFixed(1)} ${y.toFixed(1)}) scale(${invK.toFixed(3)})">
        ${ldr}
        ${isDown
          ? `<circle class="pin-radar r1" r="10.5" fill="none" stroke="var(--red)"/><circle class="pin-radar r2" r="10.5" fill="none" stroke="var(--red)"/>`
          : `<circle class="pin-halo" r="${r + 6}" fill="${c}"/>`}
        ${!isDeg ? `<circle class="pin-ring" r="${r + 2.5}" fill="none" stroke="${c}"/>` : ""}
        ${shapeSvg}
        ${glyphSvg}
        ${hasLbl ? `<text class="pin-lbl ${isDown ? "dn" : isDeg ? "deg" : ""}" x="${lp.dx.toFixed(1)}" y="${lp.dy.toFixed(1)}" text-anchor="${lp.anc}">${esc(shortName)}</text>` : ""}
      </g>`;
    }).join("");

    g.setAttribute("transform", `translate(${vp.x.toFixed(1)} ${vp.y.toFixed(1)}) scale(${vp.k.toFixed(4)})`);
    g.innerHTML = `<g class="gmap-grid-g">${grat}</g><g class="gmap-land-g">${land}</g><g class="gmap-links-g">${svgLinks}</g><g class="gmap-pins-g">${svgPins}</g>`;

    /* Bind hover & click handlers */
    $$("[data-ms]", g).forEach(el => {
      const name = el.dataset.ms;
      el.addEventListener("mouseenter", e => {
        showSiteTip(SMap[name], e);
        $$(".gmap-lk", g).forEach(lkEl => {
          const lk = activeLinks[+lkEl.dataset.li];
          const hit = lk && (lk.a === name || lk.b === name);
          lkEl.classList.toggle("hov-lit", hit);
          lkEl.classList.toggle("hov-dim", !hit);
        });
      });
      el.addEventListener("mousemove", moveTip);
      el.addEventListener("mouseleave", () => {
        hideTip();
        $$(".gmap-lk", g).forEach(lkEl => lkEl.classList.remove("hov-lit", "hov-dim"));
      });
      el.addEventListener("click", e => {
        if (pickMode) return;
        e.stopPropagation();
        sel = sel === name ? null : name;
        draw();
        renderSide();
      });
    });

    $$("[data-li]", g).forEach(el => {
      const lk = activeLinks[+el.dataset.li];
      el.addEventListener("mouseenter", e => showLinkTip(lk, e));
      el.addEventListener("mousemove", moveTip);
      el.addEventListener("mouseleave", hideTip);
      el.addEventListener("click", e => {
        if (pickMode || !editMap) return;
        e.stopPropagation();
        if (canEdit && lk?.source === "manual") openLinkModal(lk);
        else if (canEdit && lk) openLinkModal({ a: lk.a, b: lk.b, link_type: lk.link_type, label: lk.label });
      });
    });
  };

  let editMap = false;
  const syncEditUi = () => {
    const tools = $("#gmEditTools", v), btn = $("#gmEditToggle", v), cardEl = $("#gmcard", v), badge = $("#gmEditBadge", v);
    if (tools) tools.hidden = !editMap;
    if (badge) badge.hidden = !editMap;
    if (cardEl) cardEl.classList.toggle("is-editing", editMap);
    if (btn) {
      btn.classList.toggle("pri", editMap);
      btn.innerHTML = editMap ? `${ic("close").s}${esc(t("Done Editing"))}` : `${ic("edit").s}${esc(t("Edit Map"))}`;
    }
    if (!editMap && pickMode) { pickMode = false; updatePickBanner() }
  };
  const syncJumpList = () => {
    const jmp = $("#gmJump", v);
    if (!jmp || !data?.sites) return;
    const mapped = data.sites.filter(s => s.lat != null && s.lon != null).sort((a, b) => (b.down > 0 ? 1 : 0) - (a.down > 0 ? 1 : 0) || a.name.localeCompare(b.name));
    jmp.innerHTML = `<option value="">${esc(t("Jump to Branch…"))}</option>` + mapped.map(s => `<option value="${esc(s.name)}">${s.down > 0 ? "● [DOWN] " : s.degraded > 0 ? "▲ " : ""}${esc(s.name)}</option>`).join("");
  };
  const focusBranch = name => {
    if (!name || !data?.sites) return;
    const s = data.sites.find(x => x.name === name && x.lat != null && x.lon != null);
    if (!s) return;
    const [mx, my] = idProj(s.lat, s.lon);
    const r = $("#gmwrap", v).getBoundingClientRect();
    const k = Math.max(vp.k, 2.4);
    vp.k = k;
    vp.x = r.width / 2 - mx * k;
    vp.y = r.height / 2 - my * k;
    sel = s.name;
    draw();
    renderSide();
  };

  const load = async (first, force = false) => {
    if (busyLoad && !force) return;
    busyLoad = true;
    try {
      const fresh = await api("/map/overview");
      const sig = JSON.stringify(fresh);
      if (!first && !force && sig === lastSig) return;
      lastSig = sig;
      data = fresh;
      syncJumpList();
      if (first) fitMap();
      draw();
      if (sel) renderSide();
    } finally {
      busyLoad = false;
    }
  };

  v.innerHTML = html`
    <div class="bar topo-bar">
      ${netView("map")}
      <label class="topo-flt" title="${t("Jump to a branch location")}">
        ${ic("pin")}
        <select id="gmJump" aria-label="${t("Jump to Branch")}">
          <option value="">${t("Jump to Branch…")}</option>
        </select>
      </label>
      <button class="btn" id="gmLblToggle">${t("Labels")}: ON</button>
      <button class="btn" id="gmRef">${ic("refresh")}${t("Refresh")}</button>
      ${canEdit ? html`<button class="btn" id="gmEditToggle">${ic("edit")}${t("Edit Map")}</button>` : ""}
      ${canEdit ? html`<span class="row gmap-edit-tools" id="gmEditTools" hidden>
        <button class="btn pri" id="gmAddSite">${ic("plus")}${t("Add branch location")}</button>
        <button class="btn" id="gmAddLink">${ic("topo")}${t("Add branch link")}</button>
        <button class="btn" id="gmPickToggle">${ic("pin")}${t("Pick on map")}</button>
      </span>` : ""}
      <button class="btn right" id="gmFsTop">${ic("fit")}<span>${t("Fullscreen")}</span></button>
    </div>
    <section class="topo-site-card gmap-card" id="gmcard">
      <header class="topo-site-hd">
        <div class="topo-site-id">
          <img class="fs-brand" src="${brandUrl("logo_dark", "/static/brand-dark.svg")}" alt="NODE"><div class="topo-site-ico">${ic("map")}</div>
          <div>
            <div class="row" style="gap:8px"><h3>${S.boot.org_name || t("Branch Map")}</h3><span class="gmap-edit-badge" id="gmEditBadge" hidden>EDIT MODE</span></div>
            <div class="topo-site-sub">${t("Branch monitoring & live outage links across Indonesia")}</div>
          </div>
        </div>
        <div class="gmap-hd-right">
          <div class="gmap-fs-acts">
            <div class="gmap-fs-clk">
              <i class="gmap-fs-dot"></i>
              <span class="mute">Live</span>
              <b class="mono" id="gmFsClk">${new Date().toLocaleTimeString("en-GB", { hour12: false })}</b>
              <span class="mute">WIB</span>
            </div>
            <button class="btn sm" id="gmFsLbl">${t("Labels")}: ON</button>
            <button class="btn sm" id="gmFsFit" title="${t("Reset view")}">${ic("fit")}${t("Reset")}</button>
            <button class="btn sm" id="gmFsRef" title="${t("Refresh")}">${ic("refresh")}</button>
            <button class="btn sm gmap-fs-exit" id="gmFsExit">${ic("close")}${t("Exit fullscreen")}</button>
          </div>
          <div class="topo-health-pill ok" id="gmpill"><i></i><span>…</span></div>
        </div>
      </header>
      <div class="gmap-pick-bar" id="gmpick" hidden>
        <span>${t("Click anywhere on the Indonesia map to place a branch location.")}</span>
        <button class="btn sm" id="gmPickCancel">${t("Cancel")}</button>
      </div>
      <div class="gmap-wrap" id="gmwrap">
        <svg id="gmsvg" class="gmap-svg">
          <defs>
            <linearGradient id="idLandGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="var(--gmap-land-a)"/>
              <stop offset="100%" stop-color="var(--gmap-land-b)"/>
            </linearGradient>
            <filter id="idLandGlow" x="-4%" y="-4%" width="108%" height="108%">
              <feDropShadow dx="0" dy="2" stdDeviation="2.5" flood-color="#000" flood-opacity="0.45"/>
            </filter>
          </defs>
          <g id="gmvp"></g>
        </svg>
        <div class="ctl">
          <button class="btn sm" id="gmzi" title="${t("Zoom in")}">${ic("plus")}</button>
          <button class="btn sm" id="gmzo" title="${t("Zoom out")}"><svg viewBox="0 0 24 24"><path d="M5 12h14"/></svg></button>
          <button class="btn sm" id="gmzf" title="${t("Reset view")}"><svg viewBox="0 0 24 24"><path d="M12 3v3M12 18v3M3 12h3M18 12h3M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8"/></svg></button>
        </div>
        <div class="gmap-fs-kpi" id="gmFsKpi"></div>
        <aside class="gmap-alert-box" id="gmalert" hidden></aside>
        <div class="leg gmap-leg">
          <span style="color:var(--green)">● ${t("Healthy")}</span>
          <span style="color:var(--amber)">▲ ${t("Degraded")}</span>
          <span style="color:var(--red)">◉ ${t("Device Down")}</span>
          <span style="color:var(--teal)">○ ${t("No devices")}</span>
        </div>
      </div>
      <footer class="topo-site-ft">
        <div class="topo-ft-stats" id="gmft"></div>
        <div class="topo-live"><i></i><span>${t("Real-time updates active")}</span></div>
      </footer>
      <div class="side topo-side hide" id="gmside"></div>
      <div class="topo-tip" id="gmtip" hidden></div>
    </section>
  `.s;

  /* Fullscreen toggle (Native Fullscreen API + seamless CSS fallback) */
  const card = $("#gmcard", v);
  const isFs = () => document.fullscreenElement === card || card.classList.contains("is-fs");
  const syncFsUi = () => {
    const on = isFs();
    card.classList.toggle("is-fs-active", on); NODE.wall(on);
    const topSpan = $("#gmFsTop span", v);
    if (topSpan) topSpan.textContent = on ? t("Exit fullscreen") : t("Fullscreen");
    const fsBtn = $("#gmfs", v);
    if (fsBtn) {
      fsBtn.title = on ? t("Exit fullscreen") : t("Fullscreen");
      fsBtn.innerHTML = on
        ? `<svg viewBox="0 0 24 24"><path d="M9 4v5H4M15 4v5h5M9 20v-5H4M15 20v-5h5"/></svg>`
        : ic("fit").s;
    }
    requestAnimationFrame(() => requestAnimationFrame(() => { fitMap(); draw() }));
  };
  const toggleFs = async () => {
    if (isFs()) {
      card.classList.remove("is-fs");
      if (document.fullscreenElement === card) {
        try { await document.exitFullscreen() } catch { }
      }
      syncFsUi();
    } else {
      try {
        if (card.requestFullscreen) await card.requestFullscreen();
        else card.classList.add("is-fs");
      } catch {
        card.classList.add("is-fs");
      }
      syncFsUi();
    }
  };
  const onFsChange = () => {
    if (!document.fullscreenElement && !card.classList.contains("is-fs")) syncFsUi();
    else syncFsUi();
  };
  const onKey = e => {
    if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
    if (e.key === "Escape" && card.classList.contains("is-fs")) { card.classList.remove("is-fs"); syncFsUi() }
    else if ((e.key === "f" || e.key === "F") && !e.ctrlKey && !e.metaKey && !e.altKey && !$(".modal")) { e.preventDefault(); toggleFs() }
  };
  document.addEventListener("fullscreenchange", onFsChange);
  document.addEventListener("keydown", onKey);

  const toggleLabels = () => {
    showLabels = !showLabels;
    const txt = `${t("Labels")}: ${showLabels ? "ON" : "OFF"}`;
    $("#gmLblToggle", v).textContent = txt;
    $("#gmFsLbl", v).textContent = txt;
    draw();
  };

  /* Toolbar & Fullscreen header events */
  $("#gmEditToggle", v)?.addEventListener("click", () => { editMap = !editMap; syncEditUi() });
  $("#gmJump", v)?.addEventListener("change", e => { if (e.target.value) { focusBranch(e.target.value); e.target.value = "" } });
  $("#gmAddSite", v)?.addEventListener("click", () => openSiteModal({}));
  $("#gmAddLink", v)?.addEventListener("click", () => openLinkModal(null, sel));
  $("#gmPickToggle", v)?.addEventListener("click", () => { pickMode = pickMode ? false : { draft: {} }; updatePickBanner() });
  $("#gmPickCancel", v)?.addEventListener("click", () => { pickMode = false; updatePickBanner() });
  $("#gmLblToggle", v).onclick = toggleLabels;
  $("#gmFsLbl", v).onclick = toggleLabels;
  $("#gmFsFit", v)?.addEventListener("click", () => { fitMap(); draw() });
  $("#gmRef", v).onclick = () => load(false, true);
  $("#gmFsRef", v).onclick = () => load(false, true);
  $("#gmFsTop", v).onclick = toggleFs;
  $("#gmFsExit", v).onclick = toggleFs;
  const fsClkTimer = setInterval(() => {
    const el = $("#gmFsClk", v);
    if (el) el.textContent = new Date().toLocaleTimeString("en-GB", { hour12: false });
  }, 1000);

  /* Zoom & Pan on Indonesia Map */
  const sv = $("#gmsvg", v), loc = e => { const r = sv.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top] };
  const zoom = (f, cx, cy) => {
    const r = $("#gmwrap", v).getBoundingClientRect();
    cx = cx ?? r.width / 2; cy = cy ?? r.height / 2;
    const k = Math.max(0.45, Math.min(8, vp.k * f));
    vp.x = cx - (cx - vp.x) * k / vp.k;
    vp.y = cy - (cy - vp.y) * k / vp.k;
    vp.k = k;
    draw();
  };
  $("#gmzi", v).onclick = () => zoom(1.35);
  $("#gmzo", v).onclick = () => zoom(1 / 1.35);
  $("#gmzf", v).onclick = () => { fitMap(); draw() };

  sv.addEventListener("pointerdown", e => {
    if (!pickMode && (e.target.closest("[data-ms]") || e.target.closest("[data-li]"))) return;
    sv.setPointerCapture(e.pointerId); pts.set(e.pointerId, loc(e));
    drag = pts.size > 1 ? null : { pan: true, moved: false };
    pinch = 0;
  });
  sv.addEventListener("pointermove", e => {
    if (!pts.has(e.pointerId)) return;
    const [x, y] = loc(e), [px, py] = pts.get(e.pointerId); pts.set(e.pointerId, [x, y]);
    if (pts.size === 2) {
      const [a, b] = [...pts.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]);
      if (pinch) zoom(d / pinch, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2);
      pinch = d; return;
    }
    if (!drag) return;
    const dx = x - px, dy = y - py;
    if (Math.hypot(dx, dy) > 2) drag.moved = true;
    vp.x += dx; vp.y += dy;
    draw();
  });
  const onUp = e => {
    const wasMoved = drag?.moved;
    pts.delete(e.pointerId);
    drag = null; pinch = 0;
    if (wasMoved) return;
    if (pickMode) {
      const [sx, sy] = loc(e);
      const mapX = (sx - vp.x) / vp.k, mapY = (sy - vp.y) / vp.k;
      const [lat, lon] = idUnproj(mapX, mapY);
      const pk = curScope().pick;
      if (lat < pk.latMin || lat > pk.latMax || lon < pk.lonMin || lon > pk.lonMax) return toast(t("Click inside Indonesia territory"), true);
      const draft = { ...(pickMode.draft || {}), lat, lon };
      pickMode = false;
      updatePickBanner();
      openSiteModal(draft);
    } else if (sel && !e.target.closest("[data-ms]")) {
      sel = null; draw(); renderSide();
    }
  };
  sv.addEventListener("pointerup", onUp);
  sv.addEventListener("pointercancel", () => { pts.clear(); drag = null; pinch = 0 });
  sv.addEventListener("wheel", e => { e.preventDefault(); const [x, y] = loc(e); zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15, x, y) }, { passive: false });

  let lastW = 0, lastH = 0;
  const ro = new ResizeObserver(entries => {
    const cr = entries[0]?.contentRect;
    if (!cr || cr.width < 50 || cr.height < 50) return;
    if (!pts.size && (Math.abs(cr.width - lastW) > 2 || Math.abs(cr.height - lastH) > 2)) {
      lastW = cr.width; lastH = cr.height;
      fitMap(); draw();
    }
  });
  ro.observe($("#gmwrap", v));
  NODE.cleanup = () => {
    NODE.wall(false);
    clearInterval(fsClkTimer);
    ro.disconnect();
    document.removeEventListener("fullscreenchange", onFsChange);
    document.removeEventListener("keydown", onKey);
    if (document.fullscreenElement === card) { try { document.exitFullscreen() } catch { } }
  };

  rawRings = await loadIdRings();
  landPaths = buildLandPaths(rawRings, mapScope);
  await load(true, true);
  every(6, async () => { if (!pts.size && !pickMode) await load(false) });
};

/* Dashboard Site Map Widget: identical visual rendering to Network Map (Indonesia-only, animated links, pins & smart labels) */
NODE.renderSiteMapWidget = async (b, c) => {
  const [ov, rings] = await Promise.all([api("/map/overview"), loadIdRings()]);
  const sc = MAP_SCOPES.full, bnd = sc.bounds;
  const proj = (lat, lon) => idProjB(lat, lon, bnd);
  const sites = (ov.sites || []).filter(s => s.lat != null && s.lon != null && (!c.site || s.name === c.site));
  if (!sites.length) {
    b.innerHTML = `<div class="empty">${esc(t("No site has coordinates yet. Set latitude and longitude in Sites."))}</div>`;
    return;
  }
  const SMap = Object.fromEntries(sites.map(s => [s.name, s]));
  const isHub = s => /head\s*office|\bho\b/i.test(s.name || "");
  const landPaths = buildLandPaths(rings, "full");
  const grat = [
    ...sc.lons.map(lo => { const [x] = proj(0, lo); return `<line class="gmap-grid" x1="${x.toFixed(1)}" y1="0" x2="${x.toFixed(1)}" y2="${bnd.h}"/>` }),
    ...[5, 0, -5, -10].map(la => { const [, y] = proj(la, 110); return `<line class="gmap-grid ${la === 0 ? "eq" : ""}" x1="0" y1="${y.toFixed(1)}" x2="${bnd.w}" y2="${y.toFixed(1)}"/>` }),
  ].join("");
  const land = landPaths.map(d => `<path class="gmap-land" d="${d}"/>`).join("");

  const pinPts = Object.fromEntries(sites.map(s => [s.name, proj(s.lat, s.lon)]));
  const links = (ov.links || []).filter(l => SMap[l.a] && SMap[l.b]);
  const pairCount = {}, pairSeen = {};
  links.forEach(l => { const k = `${l.a}||${l.b}`; pairCount[k] = (pairCount[k] || 0) + 1 });
  const svgLinks = links.map(l => {
    const k = `${l.a}||${l.b}`, idx = pairSeen[k] || 0; pairSeen[k] = idx + 1;
    const pa = pinPts[l.a], pb = pinPts[l.b];
    const obstacles = sites.filter(s => s.name !== l.a && s.name !== l.b).map(s => pinPts[s.name]);
    const { d } = mapCurve(pa, pb, idx, pairCount[k], 0, obstacles, 24, bnd);
    const col = mapLinkColor(l);
    return `<g class="gmap-lk ${l.down ? "dn" : "up"}">
      <path class="gmap-lk-glow ${l.down ? "dn" : ""}" d="${d}" stroke="${col}" style="stroke-width:2.2"/>
      <path class="gmap-lk-flow ${l.down ? "dn" : ""}" d="${d}" stroke="${col}" style="stroke-width:0.95"/>
    </g>`;
  }).join("");

  const boxArea = (a, b2) => {
    const ox = Math.min(a[2], b2[2]) - Math.max(a[0], b2[0]);
    const oy = Math.min(a[3], b2[3]) - Math.max(a[1], b2[1]);
    return ox > 0 && oy > 0 ? ox * oy : 0;
  };
  const pinBoxes = sites.map(s => { const [px, py] = pinPts[s.name], pr = isHub(s) ? 10 : 8; return [px - pr, py - pr, px + pr, py + pr] });
  const placedBoxes = [], labelPos = {};
  const labelOrder = [...sites].sort((a, b2) => (b2.down > 0 ? 1 : 0) - (a.down > 0 ? 1 : 0) || (isHub(b2) ? 1 : 0) - (isHub(a) ? 1 : 0) || pinPts[a.name][1] - pinPts[b2.name][1]);
  labelOrder.forEach(s => {
    const [x, y] = pinPts[s.name], r = isHub(s) ? 8.5 : 6.5;
    const shortName = s.name.replace(/^Branch\s+/i, "").replace(/^Kawasan\s+/i, "");
    const w = Math.max(28, shortName.length * 5.2 + 6), h = 10.5;
    const cands = [
      { dx: 0, dy: r + 11.5, anc: "middle", far: false },
      { dx: 0, dy: -(r + 5.5), anc: "middle", far: false },
      { dx: r + 6.5, dy: 3, anc: "start", far: false },
      { dx: -(r + 6.5), dy: 3, anc: "end", far: false },
      { dx: r + 5.5, dy: -(r + 3), anc: "start", far: false },
      { dx: -(r + 5.5), dy: -(r + 3), anc: "end", far: false },
      { dx: r + 5.5, dy: r + 10.5, anc: "start", far: false },
      { dx: -(r + 5.5), dy: r + 10.5, anc: "end", far: false },
      { dx: 0, dy: -(r + 16), anc: "middle", far: true },
      { dx: 0, dy: r + 22, anc: "middle", far: true },
      { dx: r + 15, dy: -8, anc: "start", far: true },
      { dx: -(r + 15), dy: -8, anc: "end", far: true },
      { dx: r + 15, dy: 14, anc: "start", far: true },
      { dx: -(r + 15), dy: 14, anc: "end", far: true },
    ];
    let best = cands[0], bestScore = Infinity, bestBox = null;
    for (let ci = 0; ci < cands.length; ci++) {
      const ca = cands[ci];
      const x0 = ca.anc === "middle" ? x + (ca.dx - w / 2) : ca.anc === "start" ? x + ca.dx : x + (ca.dx - w);
      const x1 = x0 + w, y0 = y + (ca.dy - h + 1.5), y1 = y + (ca.dy + 2);
      const box = [x0 - 2.2, y0 - 1.8, x1 + 2.2, y1 + 1.8];
      const distPen = Math.hypot(ca.dx, ca.dy) * 0.18 + (ca.far ? 4 : 0) + ci * 0.08;
      let pen = distPen;
      for (const pb of pinBoxes) pen += boxArea(box, pb) * 35;
      for (const lb of placedBoxes) pen += boxArea(box, lb) * 60;
      if (x0 < 4 || x1 > bnd.w - 4 || y0 < 4 || y1 > bnd.h - 4) pen += 800;
      if (pen < bestScore) { bestScore = pen; best = ca; bestBox = box }
      if (pen < distPen + 0.01 && !ca.far) break;
    }
    labelPos[s.name] = best;
    if (bestBox) placedBoxes.push(bestBox);
  });

  const orderedSites = [...sites].sort((a, b2) => (a.down > 0 ? 1 : 0) - (b2.down > 0 ? 1 : 0));
  const svgPins = orderedSites.map(s => {
    const [x, y] = pinPts[s.name], col = mapSiteColor(s), hub = isHub(s), r = hub ? 9 : 7;
    const isDown = s.down > 0, isDeg = !isDown && (s.degraded > 0 || s.open_alerts > 0), isEmpty = !s.total;
    const shortName = s.name.replace(/^Branch\s+/i, "").replace(/^Kawasan\s+/i, "");
    const lp = labelPos[s.name];
    const triPts = `0,${-(r + 2).toFixed(1)} ${(r + 2.2).toFixed(1)},${(r + 1.2).toFixed(1)} ${-(r + 2.2).toFixed(1)},${(r + 1.2).toFixed(1)}`;
    const shapeSvg = isDeg
      ? `<polygon class="pin-core" points="${triPts}" fill="${col}" stroke="#0b1322" stroke-width="1.2"/>`
      : isEmpty
        ? `<circle class="pin-core" r="${r}" fill="${col}" fill-opacity="0.22" stroke="${col}" stroke-width="1.8"/>`
        : `<circle class="pin-core" r="${r}" fill="${col}"/>`;
    const glyphSvg = isDown
      ? `<text class="pin-glyph" x="0" y="3.3" text-anchor="middle">${s.down > 9 ? "!" : s.down}</text>`
      : isDeg
        ? `<text class="pin-glyph dark" x="0" y="3.5" text-anchor="middle">!</text>`
        : !isEmpty
          ? `<circle class="pin-spec" r="${(r * 0.34).toFixed(1)}" fill="#fff"/>`
          : "";
    const tip = `${s.name} · ${s.up}/${s.total} up${s.down ? ` · ${s.down} down` : ""}${s.open_alerts ? ` · ${s.open_alerts} alerts` : ""}`;
    return `<g class="gmap-pin ${isDown ? "is-down" : isDeg ? "is-deg" : "is-ok"} ${hub ? "hub" : ""}" data-s="${esc(s.name)}" data-tip="${esc(tip)}" transform="translate(${x.toFixed(1)} ${y.toFixed(1)})">
      ${isDown ? `<circle class="pin-radar r1" r="10.5" fill="none" stroke="var(--red)"/><circle class="pin-radar r2" r="10.5" fill="none" stroke="var(--red)"/>` : `<circle class="pin-halo" r="${r + 6}" fill="${col}"/>`}
      ${!isDeg ? `<circle class="pin-ring" r="${r + 2.5}" fill="none" stroke="${col}"/>` : ""}
      ${shapeSvg}${glyphSvg}
      ${lp ? `<text class="pin-lbl ${isDown ? "dn" : isDeg ? "deg" : ""}" x="${lp.dx.toFixed(1)}" y="${lp.dy.toFixed(1)}" text-anchor="${lp.anc}">${esc(shortName)}</text>` : ""}
    </g>`;
  }).join("");

  const gid = "smId" + Math.random().toString(36).slice(2, 6);
  const mapH = Math.max(260, Math.min(420, (c.px || 340) - 8));
  b.innerHTML = `<div class="sm-wrap">
    <div class="sm-stage" style="height:${mapH}px">
      <svg class="sm-svg" viewBox="0 0 ${bnd.w} ${bnd.h}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Pelindo Multi Terminal Indonesia Map">
        <defs>
          <linearGradient id="${gid}G" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="var(--gmap-land-a)"/><stop offset="100%" stop-color="var(--gmap-land-b)"/></linearGradient>
          <filter id="${gid}F" x="-4%" y="-4%" width="108%" height="108%"><feDropShadow dx="0" dy="2" stdDeviation="2.5" flood-color="#000" flood-opacity="0.45"/></filter>
        </defs>
        <g class="gmap-grid-g">${grat}</g>
        <g class="gmap-land-g" style="filter:url(#${gid}F)">${land.replaceAll('class="gmap-land"', `class="gmap-land" style="fill:url(#${gid}G)"`)}</g>
        <g class="gmap-links-g">${svgLinks}</g>
        <g class="gmap-pins-g">${svgPins}</g>
      </svg>
      <div class="leg gmap-leg">
        <span style="color:var(--green)">● ${esc(t("Healthy"))}</span>
        <span style="color:var(--amber)">▲ ${esc(t("Degraded"))}</span>
        <span style="color:var(--red)">◉ ${esc(t("Device Down"))}</span>
        <span style="color:var(--teal)">○ ${esc(t("No devices"))}</span>
      </div>
      <div class="sm-tip" hidden></div>
    </div>
  </div>`;
  const stage = $(".sm-stage", b), tipEl = $(".sm-tip", b);
  $$(".gmap-pin", b).forEach(el => {
    const move = e => {
      const sr = stage.getBoundingClientRect();
      tipEl.style.left = `${Math.min(sr.width - 220, Math.max(8, e.clientX - sr.left + 10))}px`;
      tipEl.style.top = `${Math.max(8, e.clientY - sr.top - 34)}px`;
    };
    el.addEventListener("mouseenter", e => { tipEl.textContent = el.dataset.tip; tipEl.hidden = false; move(e) });
    el.addEventListener("mousemove", move);
    el.addEventListener("mouseleave", () => { tipEl.hidden = true });
    el.addEventListener("click", () => { (NODE.F.devices ||= {}).site = el.dataset.s; location.hash = "#/devices" });
  });
};

/* Branches as a table: each branch with its internet links. A link is a device with the role Interchange, named ISP-<provider>-<site>. */
function netView(cur) {
  return html`<div class="seg" role="group" aria-label="${t("View")}">${[["map", t("Map")], ["table", t("Table")]].map(([k, l]) => html`<label><input type="radio" name="netv" value="${k}" ${k === cur ? "checked" : ""}><i>${l}</i></label>`)}</div>`;
}
const _branchMap = NODE.pages.geomap;
NODE.pages.geomap = async (v, r) => {
  const st = NODE.F.geomap ||= {};
  st.view ||= lsGet("node.netview") || "map";
  const bindView = () => $$("[name=netv]", v).forEach(x => x.onchange = () => { st.view = x.value; lsSet("node.netview", st.view); NODE.route() });
  if (st.view !== "table") { await _branchMap(v, r); bindView(); return }
  const RANK = { down: 0, warn: 1, degraded: 1, unknown: 2 };
  /* ISP-LINTASARTA-TANJUNG-EMAS at Tanjung Emas -> LINTASARTA */
  const provider = (name, site) => { const x = name.replace(/^ISP-/i, ""); return x.replace(new RegExp("[^a-z0-9]*" + (site.match(/[a-z0-9]/gi) || []).join("[^a-z0-9]*") + "$", "i"), "") || x };
  const draw = async () => {
    const [m, devs] = await Promise.all([api("/map/overview"), api("/devices")]), isp = {};
    if (!v.isConnected || NODE.F.geomap.view !== "table") return;
    devs.filter(d => d.enabled && (d.role === "interchange" || /^ISP-/i.test(d.name))).forEach(d => (isp[d.site] ||= []).push(d));
    const all = m.sites.filter(s => !S.site || s.name === S.site), q = (st.q || "").toLowerCase();
    const bad = s => (isp[s.name] || []).filter(d => d.status === "down").length, state = s => s.down ? "down" : s.degraded ? "warn" : s.devices ? "up" : "unknown";
    const F = [{ k: "q", label: t("Branch, region or provider"), type: "text" }, { k: "show", label: t("Show"), type: "seg", opts: [["", t("All") + " " + all.length], ["prob", t("With a problem") + " " + all.filter(s => s.down || s.degraded).length], ["one", t("One link only") + " " + all.filter(s => (isp[s.name] || []).length === 1).length]] }];
    const rows = all.filter(s => (!st.show || (st.show === "prob" ? s.down || s.degraded : (isp[s.name] || []).length === 1)) && (!q || (s.name + " " + s.region + " " + (isp[s.name] || []).map(d => d.name).join(" ")).toLowerCase().includes(q)))
      .sort((a, b) => RANK[state(a)] - RANK[state(b)] || (RANK[state(a)] ?? 9) - (RANK[state(b)] ?? 9) || a.name.localeCompare(b.name));
    const cut = all.filter(s => bad(s) && bad(s) === (isp[s.name] || []).length);
    v.innerHTML = html`<div class="bar">${netView("table")}</div>${fpanel(st, F)}
      ${cut.length ? html`<p class="note bad" role="status">${ic("bell")}<span><b>${t("All internet links are down at")} ${cut.map(s => s.name).join(", ")}.</b></span></p>` : ""}
      <div class="tw"><table class="dtab" id="brtab"><thead><tr><th>${t("Status")}</th><th>${t("Branch")}</th><th class="c2">${t("Region")}</th><th>${t("Internet links")}</th><th class="n">${t("Devices online")}</th><th class="n">${t("Alerts")}</th></tr></thead><tbody>
      ${rows.map(s => html`<tr><td>${chip(state(s))}</td><td><button class="lnk nm" data-br="${s.name}">${s.name}</button></td><td class="c2">${s.region || "-"}</td><td class="wrap"><div class="lks">${(isp[s.name] || []).sort((a, b) => a.name.localeCompare(b.name)).map(d => html`<button class="lk ${d.status === "down" ? "bad" : d.status === "up" ? "good" : "warn"}" data-dp="${d.id}"><i></i><b>${provider(d.name, s.name)}</b><span>${d.status === "down" ? t("Down") + ", " + ago(d.last_seen) : d.ping_ms != null ? Math.round(d.ping_ms) + " ms" : t(d.status)}</span></button>`)}${(isp[s.name] || []).length ? "" : html`<span class="mute">${t("None registered")}</span>`}</div></td>
        <td class="n">${s.up} / ${s.devices}</td><td class="n">${s.alerts || "-"}</td></tr>`)}</tbody></table></div>${rows.length ? "" : html`<div class="empty">${t("No sites match")}</div>`}`.s;
    fbind(v, st, F, draw); bindView();
    $$("[data-dp]", v).forEach(b => b.onclick = () => NODE.devPanel(b.dataset.dp));
    $$("[data-br]", v).forEach(b => b.onclick = () => { NODE.F.devices = { site: b.dataset.br }; location.hash = "#/devices" });
  };
  await draw(); every(20, async () => { if (!pageBusy(v)) await draw() });
};
Object.assign(NODE.ID, { "View": "Tampilan", "Table": "Tabel", "Map": "Peta", "Branch": "Cabang", "Branch, region or provider": "Cabang, wilayah atau penyedia", "Show": "Tampilkan", "With a problem": "Bermasalah", "One link only": "Hanya satu link", "All internet links are down at": "Semua link internet mati di", "Internet links": "Link internet", "None registered": "Belum terdaftar" });
