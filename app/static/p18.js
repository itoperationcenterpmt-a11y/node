/* SOC Monitoring Dashboard: Palo Alto Panorama SIEM & Real-Time Threat Telemetry */
(() => {
  const WMAP = { lonMin: -168, lonMax: 180, latMax: 78, latMin: -56, w: 960, h: 430 };
  const worldProj = (lat, lon) => [
    Math.max(4, Math.min(WMAP.w - 4, ((lon - WMAP.lonMin) / (WMAP.lonMax - WMAP.lonMin)) * WMAP.w)),
    Math.max(4, Math.min(WMAP.h - 4, ((WMAP.latMax - lat) / (WMAP.latMax - WMAP.latMin)) * WMAP.h)),
  ];
  const loadWorldMap = () => loadWorldMap.p ||= fetch("/static/world-map.json")
    .then(r => r.ok ? r.json() : null)
    .then(j => {
      if (!j || !Array.isArray(j.countries)) return [];
      return j.countries.map(c => {
        const d = (c.r || []).map(ring => {
          let s = "";
          for (let i = 0; i < ring.length; i++) {
            const [x, y] = worldProj(ring[i][1], ring[i][0]);
            s += (i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
          }
          return s + "Z";
        }).join("");
        return { n: c.n, iso: (c.c || "").toUpperCase(), d };
      });
    })
    .catch(() => []);

  const fmtCompact = n => {
    n = Number(n || 0);
    if (n >= 1_000_000) return (n / 1_000_000).toFixed(2) + "M";
    if (n >= 10_000) return (n / 1_000).toFixed(1) + "K";
    return num(n);
  };

  const sparkSvg = (vals, color, h = 42) => {
    const arr = (vals && vals.length >= 2) ? vals : [0, 0, 0, 0, 0];
    const maxV = Math.max(1, ...arr), W = 140;
    const pts = arr.map((v, i) => [4 + (i / (arr.length - 1)) * (W - 8), h - 5 - (v / maxV) * (h - 11)]);
    const path = pts.reduce((acc, p, i) => {
      if (!i) return `M${p[0].toFixed(1)} ${p[1].toFixed(1)}`;
      const prev = pts[i - 1], cx = ((prev[0] + p[0]) / 2).toFixed(1);
      return `${acc} C${cx} ${prev[1].toFixed(1)} ${cx} ${p[1].toFixed(1)} ${p[0].toFixed(1)} ${p[1].toFixed(1)}`;
    }, "");
    const area = `${path} L${pts.at(-1)[0].toFixed(1)} ${h} L${pts[0][0].toFixed(1)} ${h} Z`;
    const gid = "sg" + Math.random().toString(36).slice(2, 7);
    return raw(`<svg class="soc-spark" viewBox="0 0 ${W} ${h}" preserveAspectRatio="none">
      <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${color}" stop-opacity=".35"/><stop offset="100%" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>
      <path d="${area}" fill="url(#${gid})"/>
      <path d="${path}" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round"/>
    </svg>`);
  };

  const trendChartSvg = (trends, hiddenSet = new Set(), logScale = false) => {
    const W = 720, H = 205, pl = 46, pr = 14, pt = 14, pb = 26;
    const allSeries = [
      { key: "critical", label: "Critical", color: "#ef4444" },
      { key: "high", label: "High", color: "#f97316" },
      { key: "medium", label: "Medium", color: "#eab308" },
      { key: "low", label: "Low", color: "#38bdf8" },
    ];
    const series = allSeries.filter(s => !hiddenSet.has(s.key));
    if (!trends || !trends.length) {
      return raw(`<div class="soc-empty-chart">${esc(t("No trend telemetry in this time range yet"))}</div>`);
    }
    if (!series.length) {
      return raw(`<div class="soc-empty-chart">${esc(t("All severity series hidden — click a severity in the legend to show it"))}</div>`);
    }
    const ptsList = trends.length === 1 ? [trends[0], trends[0]] : trends;
    const maxY = Math.max(4, ...ptsList.flatMap(r => series.map(s => r[s.key] || 0)));
    const xAt = i => pl + (i / (ptsList.length - 1)) * (W - pl - pr);
    const logMax = Math.log10(maxY + 1);
    const yAt = v => {
      const frac = logScale ? (Math.log10(Math.max(0, v) + 1) / Math.max(0.001, logMax)) : (v / maxY);
      return pt + (1 - Math.max(0, Math.min(1, frac))) * (H - pt - pb);
    };

    const gridFracs = [0, 0.25, 0.5, 0.75, 1];
    const grid = gridFracs.map(f => {
      const y = (pt + (1 - f) * (H - pt - pb)).toFixed(1);
      const rawV = logScale ? (f === 0 ? 0 : Math.round(Math.pow(10, f * logMax) - 1)) : Math.round(maxY * f);
      const valTxt = fmtCompact(rawV);
      return `<line x1="${pl}" y1="${y}" x2="${W - pr}" y2="${y}" class="soc-grid-ln"/><text x="${pl - 8}" y="${(+y + 3.5).toFixed(1)}" text-anchor="end" class="soc-ax-t">${valTxt}</text>`;
    }).join("");

    const tickCount = Math.min(8, ptsList.length);
    const ticks = Array.from({ length: tickCount }, (_, ti) => {
      const idx = Math.round((ti / Math.max(1, tickCount - 1)) * (ptsList.length - 1));
      const d = new Date(ptsList[idx].t);
      const lbl = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      return `<text x="${xAt(idx).toFixed(1)}" y="${H - 6}" text-anchor="${ti === 0 ? "start" : ti === tickCount - 1 ? "end" : "middle"}" class="soc-ax-t">${lbl}</text>`;
    }).join("");

    const defs = [], layers = [];
    series.slice().reverse().forEach((s, si) => {
      const gid = `socTrG${si}${logScale ? "L" : ""}`;
      defs.push(`<linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${s.color}" stop-opacity=".28"/><stop offset="100%" stop-color="${s.color}" stop-opacity="0"/></linearGradient>`);
      const coords = ptsList.map((r, i) => [xAt(i), yAt(r[s.key] || 0), r[s.key] || 0]);
      const dLine = coords.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
      const dArea = `${dLine} L${coords.at(-1)[0].toFixed(1)} ${(H - pb).toFixed(1)} L${coords[0][0].toFixed(1)} ${(H - pb).toFixed(1)} Z`;
      let peakIdx = 0;
      coords.forEach((p, i) => { if (p[2] > coords[peakIdx][2]) peakIdx = i });
      const pk = coords[peakIdx];
      layers.push(`<path d="${dArea}" fill="url(#${gid})"/>
        <path d="${dLine}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
        ${pk[2] > 0 ? `<circle cx="${pk[0].toFixed(1)}" cy="${pk[1].toFixed(1)}" r="3.6" fill="var(--soc-card)" stroke="${s.color}" stroke-width="2"><title>${s.label} peak: ${num(pk[2])}</title></circle>` : ""}`);
    });

    return raw(`<svg class="soc-trend-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      <defs>${defs.join("")}</defs>
      ${grid}${ticks}${layers.join("")}
    </svg>`);
  };

  const donutSvg = cats => {
    const COLORS = ["#ef4444", "#f97316", "#a855f7", "#eab308", "#38bdf8", "#10b981", "#ec4899"];
    const total = (cats || []).reduce((a, c) => a + (c.n || 0), 0);
    const R = 48, C = 2 * Math.PI * R;
    let off = 0;
    const segs = total ? cats.map((c, i) => {
      const len = (c.n / total) * C;
      const col = COLORS[i % COLORS.length];
      const seg = `<circle cx="64" cy="64" r="${R}" fill="none" stroke="${col}" stroke-width="14" stroke-dasharray="${Math.max(1, len - 1.5).toFixed(1)} ${C.toFixed(1)}" stroke-dashoffset="${(-off).toFixed(1)}" transform="rotate(-90 64 64)"/>`;
      off += len;
      return seg;
    }).join("") : `<circle cx="64" cy="64" r="${R}" fill="none" stroke="var(--topo-line)" stroke-width="14"/>`;
    return {
      svg: raw(`<svg class="soc-donut" viewBox="0 0 128 128">
        ${segs}
        <text x="64" y="61" text-anchor="middle" class="soc-donut-v">${fmtCompact(total)}</text>
        <text x="64" y="75" text-anchor="middle" class="soc-donut-s">${esc(t("Blocked URLs"))}</text>
      </svg>`),
      colors: COLORS,
    };
  };

  const threatMapSvg = (geo, worldCountries) => {
    const target = worldProj(-2.5, 118.0); // Indonesia HQ target
    const grat = [
      ...[-120, -60, 0, 60, 120].map(lo => { const [x] = worldProj(0, lo); return `<line x1="${x.toFixed(1)}" y1="0" x2="${x.toFixed(1)}" y2="${WMAP.h}" class="soc-wgrid"/>` }),
      ...[60, 30, 0, -30].map(la => { const [, y] = worldProj(la, 0); return `<line x1="0" y1="${y.toFixed(1)}" x2="${WMAP.w}" y2="${y.toFixed(1)}" class="soc-wgrid ${la === 0 ? "eq" : ""}"/>` }),
    ].join("");
    const rankByIso = {}, rankByName = {}, geoByIso = {}, geoByName = {};
    (geo || []).forEach((g, i) => {
      if (g.iso) { rankByIso[g.iso] = i; geoByIso[g.iso] = g; }
      if (g.country) { rankByName[g.country.toLowerCase()] = i; geoByName[g.country.toLowerCase()] = g; }
    });
    const land = (worldCountries || []).map(c => {
      const idx = rankByIso[c.iso] ?? rankByName[c.n.toLowerCase()];
      const gm = geoByIso[c.iso] || geoByName[c.n.toLowerCase()];
      let cls = "soc-wland";
      if (c.iso === "ID") cls += " is-hq";
      else if (idx === 0) cls += " is-hot1";
      else if (idx === 1 || idx === 2) cls += " is-hot2";
      else if (idx != null) cls += " is-hot3";
      const attrs = gm
        ? ` data-geo-c="${esc(gm.country)}" data-geo-n="${gm.n}" data-geo-hi="${gm.hi || 0}" data-geo-pct="${gm.pct}"`
        : ` data-geo-name="${esc(c.n)}"`;
      return `<path d="${c.d}" class="${cls}"${attrs}></path>`;
    }).join("");
    const maxN = Math.max(1, ...(geo || []).map(g => g.n));
    const arcs = (geo || []).slice(0, 10).map((g, i) => {
      const [sx, sy] = worldProj(g.lat, g.lon);
      const dist = Math.hypot(target[0] - sx, target[1] - sy);
      const isLocal = dist < 30;
      const mx = (sx + target[0]) / 2, my = Math.min(sy, target[1]) - Math.max(38, dist * 0.26);
      const col = i === 0 ? "#ef4444" : i < 3 ? "#f97316" : "#fbbf24";
      const r = 4.5 + (g.n / maxN) * 5.0;
      const lblTxt = `${g.country} (${g.pct}%)`;
      const bw = Math.max(54, lblTxt.length * 6.2 + 12);
      const ly = sy < 36 ? sy + r + 15 : sy - r - 11;
      const lx = Math.max(bw / 2 + 6, Math.min(WMAP.w - bw / 2 - 6, sx));
      const callout = i < 5 ? `<g class="soc-wtag click" data-kq="country:${esc(g.country)}" transform="translate(${lx.toFixed(1)} ${ly.toFixed(1)})">
        <rect x="${(-bw / 2).toFixed(1)}" y="-9" width="${bw.toFixed(1)}" height="17" rx="4" stroke="${col}"/>
        <text y="3" text-anchor="middle">${esc(lblTxt)}</text>
      </g>` : "";
      return `<g class="soc-wpin" data-geo-c="${esc(g.country)}" data-geo-n="${g.n}" data-geo-hi="${g.hi || 0}" data-geo-pct="${g.pct}">
        ${!isLocal ? `<path d="M${sx.toFixed(1)} ${sy.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${target[0].toFixed(1)} ${target[1].toFixed(1)}" class="soc-arc-glow" stroke="${col}"/><path d="M${sx.toFixed(1)} ${sy.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${target[0].toFixed(1)} ${target[1].toFixed(1)}" class="soc-arc" stroke="${col}"/>` : ""}
        ${i < 2 ? `<circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="${(r + 8).toFixed(1)}" fill="none" stroke="${col}" class="soc-wradar"/>` : ""}
        <circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="${(r + 5).toFixed(1)}" fill="${col}" opacity=".22"/>
        <circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="${r.toFixed(1)}" fill="${col}" stroke="#070d18" stroke-width="1.3" class="click" data-kq="country:${esc(g.country)}"/>
        ${callout}
      </g>`;
    }).join("");
    return raw(`<svg class="soc-wmap" viewBox="0 0 ${WMAP.w} ${WMAP.h}" preserveAspectRatio="xMidYMid meet">
      ${grat}${land}${arcs}
      <g transform="translate(${target[0].toFixed(1)} ${target[1].toFixed(1)})">
        <circle r="11" fill="#10b981" opacity=".24"/>
        <circle r="4.5" fill="#10b981" stroke="#fff" stroke-width="1.2"/>
        <text x="10" y="14" class="soc-whq">INDONESIA (HQ)</text>
      </g>
    </svg>`);
  };

  NODE.pages.soc = async v => {
    const f = NODE.F.soc ||= { hours: 24, host: "", zone: "", action: "", q: "" };
    const savedRef = lsGet("node.soc.refresh");
    let refreshSec = savedRef != null && !isNaN(+savedRef) ? +savedRef : 15;
    let busy = false, lastData = null, worldCountries = [];
    const REFRESH_OPTS = [[0, "OFF"], [5, "5s"], [15, "15s"], [30, "30s"], [60, "1m"], [300, "5m"]];
    const applyRefreshTimer = () => {
      clearInterval(NODE.timer);
      NODE.timer = null;
      if (refreshSec > 0) every(refreshSec, async () => { if (!$(".modal")) await draw(false) });
    };
    const savedSlideDur = +(lsGet("node.soc.slidedur") || 15);
    let slideIdx = 0, slideAuto = true, slideTimer = null, slideDurSec = [10, 15, 20, 30].includes(savedSlideDur) ? savedSlideDur : 15, slideElapsedMs = 0, slideHover = false;
    let trendLogScale = lsGet("node.soc.logscale") === "1";
    const trendHidden = new Set();
    let kqlHelpOpen = false;
    const SLIDES = [
      { id: 0, label: t("Overview, Trends & VPN") },
      { id: 1, label: t("GeoIP Threat Map") },
      { id: 2, label: t("Live Triage") },
    ];
    const isAdmin = S.user?.role === "admin";
    const canOpNow = S.user && S.user.role !== "viewer";

    v.innerHTML = `<div class="soc-shell" id="socShell"></div>`;
    const shell = $("#socShell", v);

    const openModalFs = content => {
      const m = modal(content);
      if (document.fullscreenElement) document.fullscreenElement.append(m);
      return m;
    };

    const isFs = () => document.fullscreenElement === shell || shell.classList.contains("is-fs");
    const updateSlideProg = () => {
      const bar = $("#socSlideProg", shell);
      if (bar) bar.style.width = `${Math.min(100, (slideElapsedMs / (slideDurSec * 1000)) * 100).toFixed(1)}%`;
      const tg = $("#socSlideTg", shell);
      if (tg) tg.innerHTML = !slideAuto ? `▶ ${esc(t("Auto-Slide"))}: <b>OFF</b>`
        : slideHover ? `⏸ ${esc(t("Paused (hover)"))}`
          : `⏸ ${esc(t("Auto-Slide"))}: <b>${slideDurSec}s</b>`;
    };
    const applySlide = () => {
      slideElapsedMs = 0;
      shell.dataset.slide = String(slideIdx);
      $$("[data-sgo]", shell).forEach(b => b.classList.toggle("on", +b.dataset.sgo === slideIdx));
      updateSlideProg();
    };
    const startSlideTimer = () => {
      clearInterval(slideTimer);
      slideTimer = null;
      slideElapsedMs = 0;
      updateSlideProg();
      if (isFs() && slideAuto) {
        slideTimer = setInterval(() => {
          if (!document.hidden && !$(".modal") && isFs() && !slideHover) {
            slideElapsedMs += 250;
            if (slideElapsedMs >= slideDurSec * 1000) {
              slideIdx = (slideIdx + 1) % SLIDES.length;
              applySlide();
            } else {
              updateSlideProg();
            }
          }
        }, 250);
      }
    };
    const syncFsBtn = () => {
      const on = isFs();
      shell.classList.toggle("is-fs-active", on);
      const b = $("#socFsBtn", shell);
      if (b) {
        b.title = on ? t("Exit fullscreen") : t("Fullscreen");
        b.innerHTML = on
          ? `<svg viewBox="0 0 24 24"><path d="M9 4v5H4M15 4v5h5M9 20v-5H4M15 20v-5h5"/></svg><span>${esc(t("Exit fullscreen"))}</span>`
          : `${ic("fit").s}<span>${esc(t("Fullscreen"))}</span>`;
      }
      applySlide();
      startSlideTimer();
    };
    const toggleFs = async () => {
      if (isFs()) {
        shell.classList.remove("is-fs");
        if (document.fullscreenElement === shell) {
          try { await document.exitFullscreen() } catch { }
        }
        syncFsBtn();
      } else {
        slideIdx = 0;
        try {
          if (shell.requestFullscreen) await shell.requestFullscreen();
          else shell.classList.add("is-fs");
        } catch {
          shell.classList.add("is-fs");
        }
        syncFsBtn();
      }
    };
    const onFsChange = () => syncFsBtn();
    const onKey = e => {
      if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
      if (e.key === "Escape" && shell.classList.contains("is-fs")) { shell.classList.remove("is-fs"); syncFsBtn() }
      else if ((e.key === "f" || e.key === "F") && !e.ctrlKey && !e.metaKey && !e.altKey && !$(".modal")) { e.preventDefault(); toggleFs() }
      else if (isFs() && !$(".modal") && e.key === "ArrowRight") { e.preventDefault(); slideIdx = (slideIdx + 1) % SLIDES.length; applySlide(); startSlideTimer() }
      else if (isFs() && !$(".modal") && e.key === "ArrowLeft") { e.preventDefault(); slideIdx = (slideIdx + SLIDES.length - 1) % SLIDES.length; applySlide(); startSlideTimer() }
      else if (isFs() && !$(".modal") && e.key === " ") { e.preventDefault(); slideAuto = !slideAuto; applySlide(); startSlideTimer() }
    };
    document.addEventListener("fullscreenchange", onFsChange);
    document.addEventListener("keydown", onKey);
    NODE.cleanup = () => {
      clearInterval(slideTimer);
      document.removeEventListener("fullscreenchange", onFsChange);
      document.removeEventListener("keydown", onKey);
      if (document.fullscreenElement === shell) { try { document.exitFullscreen() } catch { } }
    };

    const qs = () => `hours=${f.hours}&host=${encodeURIComponent(f.host || "")}&zone=${encodeURIComponent(f.zone || "")}&action=${encodeURIComponent(f.action || "")}&q=${encodeURIComponent(f.q || "")}`;

    const openPanoramaModal = async () => {
      if (!isAdmin) return toast(t("Admin access required to configure Panorama"), true);
      let cur = null;
      try {
        const list = await api("/integrations");
        cur = list.find(x => x.kind === "panorama") || null;
      } catch { }
      const r = cur || { name: "Palo Alto Panorama", kind: "panorama", url: "https://", verify_tls: false, enabled: true, interval_min: 5, tz: "Asia/Jakarta", logs: ["threat", "traffic", "url", "globalprotect", "system", "config"] };
      const allLogs = ["threat", "traffic", "url", "globalprotect", "system", "config"];
      const m = openModalFs(html`
        <div class="row" style="margin-bottom:10px">
          <h3 style="margin:0">${t("Palo Alto Panorama SIEM Integration")}</h3>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        <p class="sm mute" style="margin:0 0 12px">${t("Connect Panorama XML API to pull Threat, Traffic, URL, GlobalProtect, System & Config logs, or forward live PAN-OS CSV Syslog to")} <b class="mono">${location.hostname}:514</b> (UDP/TCP).</p>
        <form id="panCfgForm" class="grid g2">
          ${fld("name", t("Integration name"), r.name, "text", "required")}
          ${fld("url", t("Panorama URL"), r.url, "text", 'placeholder="https://10.181.2.2" required')}
          ${fld("user", t("Username"), r.user || "", "text", 'placeholder="siem-api"')}
          ${fld("password", r.has_secret ? t("Password (empty keeps stored)") : t("Password"), "", "password", 'autocomplete="new-password"')}
          <label class="f" style="grid-column:1/-1"><span>${t("API Key (optional, instead of username & password)")}</span><input name="api_key" type="password" autocomplete="new-password" placeholder="${r.has_secret ? "••••••••" : ""}"></label>
          ${fld("interval_min", t("Sync interval (minutes)"), r.interval_min || 5, "number", 'min="1" max="1440"')}
          ${fld("tz", t("Panorama timezone"), r.tz || "Asia/Jakarta")}
          <div class="f" style="grid-column:1/-1">
            <span>${t("PAN-OS Log Types")}</span>
            <div class="row sm" style="flex-wrap:wrap;gap:10px;margin-top:4px">
              ${allLogs.map(k => html`<label class="row"><input type="checkbox" name="log_${k}" style="width:auto;min-height:auto" ${(r.logs || allLogs).includes(k) ? "checked" : ""}> <span class="mono">${k}</span></label>`)}
            </div>
          </div>
          <label class="row sm"><input type="checkbox" name="verify_tls" id="panTlsChk" style="width:auto;min-height:auto" ${r.verify_tls ? "checked" : ""}> ${t("Verify TLS certificate")}</label>
          <label class="row sm"><input type="checkbox" name="enabled" style="width:auto;min-height:auto" ${r.enabled ? "checked" : ""}> ${t("Enabled")}</label>
          <div id="panTlsWarn" class="sm" style="grid-column:1/-1;color:var(--amber);margin-top:-6px" ${raw(r.verify_tls ? "hidden" : "")}>⚠ ${t("TLS verification is disabled. Only use this for internal self-signed Panorama certificates.")}</div>
          <div class="soc-syslog-hint" style="grid-column:1/-1">
            <b>${t("Live Syslog / HTTP Forwarding")}:</b>
            <div class="sm mute" style="margin-top:4px">
              • Syslog CSV (PAN-OS): <span class="mono">${location.hostname}:514</span> (UDP/TCP) — ${t("auto-parsed into SOC dashboard in real time")}<br>
              • HTTP Log Forwarding: <span class="mono">POST ${location.origin}/api/soc/ingest</span>
            </div>
          </div>
          <div class="row" style="grid-column:1/-1;justify-content:space-between;margin-top:8px">
            <div class="row">
              ${r.id ? html`<button type="button" class="btn" id="panTestBtn">${t("Test connection")}</button><button type="button" class="btn" id="panSyncNow">${t("Sync now")}</button>` : ""}
            </div>
            <div class="row">
              <button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button>
              <button class="btn pri">${t("Save")}</button>
            </div>
          </div>
        </form>
      `);
      $("#panTlsChk", m)?.addEventListener("change", e => {
        const w = $("#panTlsWarn", m);
        if (w) w.hidden = e.target.checked;
      });
      $("#panTestBtn", m)?.addEventListener("click", async e => {
        const b = e.currentTarget; b.disabled = true;
        try { const res = await post(`/integrations/${r.id}/test`); toast((res.ok ? "OK: " : "") + res.detail, !res.ok) } catch (er) { fail(er) }
        b.disabled = false;
      });
      $("#panSyncNow", m)?.addEventListener("click", async e => {
        const b = e.currentTarget; b.disabled = true; b.textContent = t("Syncing") + "…";
        try { const res = await post(`/integrations/${r.id}/sync`); toast(res.last_detail, !res.last_ok); await draw(true) } catch (er) { fail(er) }
        b.disabled = false; b.textContent = t("Sync now");
      });
      $("#panCfgForm", m).onsubmit = async e => {
        e.preventDefault();
        const fd = new FormData(e.target);
        const body = {
          name: fd.get("name"), kind: "panorama", url: fd.get("url"),
          user: fd.get("user"), password: fd.get("password"), api_key: fd.get("api_key"),
          interval_min: +fd.get("interval_min") || 5, tz: fd.get("tz") || "Asia/Jakarta",
          verify_tls: fd.has("verify_tls"), enabled: fd.has("enabled"),
          logs: allLogs.filter(k => fd.has("log_" + k)),
        };
        if (!body.logs.length) return toast(t("Select at least one log type"), true);
        try {
          if (r.id) await api("/integrations/" + r.id, { method: "PUT", body });
          else await post("/integrations", body);
          m.remove();
          toast(t("Panorama integration saved"));
          await draw(true);
        } catch (er) { fail(er) }
      };
    };

    const openEventModal = ev => {
      if (!ev) return;
      const m = openModalFs(html`
        <div class="row" style="margin-bottom:10px">
          <h3 style="margin:0">${t("Security Event Detail")}</h3>
          <span class="soc-sev sev-${ev.severity}">${(ev.severity || "low").toUpperCase()}</span>
          <span class="soc-act act-${(ev.action || "").replace(/[^a-z-]/gi, "")}">${(ev.action || "-").toUpperCase()}</span>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        <div class="soc-ev-grid">
          <div><span>${t("Timestamp")}</span><b class="mono">${new Date(ev.ts).toLocaleString()}</b></div>
          <div><span>${t("Observer / Host")}</span><b>${ev.observer || "-"}</b></div>
          <div><span>${t("Log Type")}</span><b class="mono">${ev.log_type}${ev.subtype ? " / " + ev.subtype : ""}</b></div>
          <div><span>${t("Application")}</span><b class="mono">${ev.app || "-"}</b></div>
          <div><span>${t("Source IP")}</span><b class="mono">${ev.src_ip || "-"}${ev.src_port ? ":" + ev.src_port : ""}</b></div>
          <div><span>${t("Destination IP")}</span><b class="mono">${ev.dst_ip || "-"}${ev.dst_port ? ":" + ev.dst_port : ""}</b></div>
          <div><span>${t("Zones")}</span><b class="mono">${ev.src_zone || "—"} → ${ev.dst_zone || "—"}</b></div>
          <div><span>${t("Source Country")}</span><b>${ev.src_country || "-"}</b></div>
          <div><span>${t("Rule")}</span><b class="mono">${ev.rule || "-"}</b></div>
          <div><span>${t("URL Category")}</span><b class="mono">${ev.url_category || "-"}</b></div>
          <div><span>${t("User")}</span><b class="mono">${ev.username || "-"}</b></div>
          <div><span>${t("Source")}</span><b class="mono">${ev.source || "-"}</b></div>
        </div>
        <div style="margin:12px 0">
          <div class="sm mute" style="margin-bottom:4px">${t("Threat / Description")}</div>
          <div class="soc-ev-msg">${ev.threat_name || ev.rule || "-"}</div>
        </div>
        <div class="row" style="flex-wrap:wrap;gap:6px;margin-top:12px">
          ${ev.id ? html`<button type="button" class="btn sm pri" id="seAnalyze">${ic("soc")}${t("Analyze in SOC Analyst L2")}</button>` : ""}
          ${ev.src_ip ? html`<button type="button" class="btn sm" id="seFltSrc">${t("Filter Source IP")}</button>` : ""}
          ${ev.app ? html`<button type="button" class="btn sm" id="seFltApp">${t("Filter App")}</button>` : ""}
          ${ev.observer ? html`<button type="button" class="btn sm" id="seFltHost">${t("Filter Host")}</button>` : ""}
          <button type="button" class="btn sm right" data-act="closeModal">${t("Close")}</button>
        </div>
      `);
      $("#seAnalyze", m)?.addEventListener("click", () => {
        m.remove();
        if (document.fullscreenElement) { try { document.exitFullscreen() } catch { } }
        (NODE.F.socanalyst ||= {}).event_id = ev.id;
        location.hash = "#/socanalyst";
      });
      $("#seFltSrc", m)?.addEventListener("click", () => { m.remove(); f.q = `src:${ev.src_ip}`; draw(true) });
      $("#seFltApp", m)?.addEventListener("click", () => { m.remove(); f.q = `app:${ev.app}`; draw(true) });
      $("#seFltHost", m)?.addEventListener("click", () => { m.remove(); f.host = ev.observer; draw(true) });
    };

    const draw = async (force = false) => {
      if (busy && !force) return;
      busy = true;
      try {
        const d = await api(`/soc/dashboard?${qs()}`);
        lastData = d;
        const st = d.status, k = d.kpis, tr = d.trends || [];
        const threatSpark = tr.map(x => (x.critical || 0) + (x.high || 0) + (x.medium || 0));
        const denySpark = tr.map(x => x.denied || 0);
        const authSpark = tr.map(x => x.auth_fail || 0);
        const vpnSpark = tr.map(x => x.vpn_ok || 0);
        const vpnOkTotal = vpnSpark.reduce((a, b) => a + b, 0);
        const authPeak = Math.max(0, ...authSpark);
        const vpnTotalAll = vpnOkTotal + (k.failed_auth || 0);
        const vpnSuccessPct = vpnTotalAll > 0 ? Math.round((vpnOkTotal / vpnTotalAll) * 100) : 100;
        const ingSpark = tr.map(x => x.total || 0);
        const maxApp = Math.max(1, ...(d.top_apps || []).map(a => a.n));
        const { svg: urlDonut, colors: urlCols } = donutSvg(d.url_categories);
        const totTunnels = Math.max(1, (d.vpn.tunnels_up || 0) + (d.vpn.tunnels_fail || 0));
        const stLabel = st.state === "connected" ? t("Connected") : st.state === "degraded" ? t("Degraded") : st.state === "error" ? t("Error") : t("Standby");
        const stHealthTxt = st.state === "error" ? "ERROR" : st.health_pct >= 90 ? "HEALTHY" : st.state === "standby" ? "STANDBY" : "DEGRADED";
        const fmtDelta = v => v == null ? "" : `${v >= 0 ? "+" : ""}${v}% ${t("vs previous")}`;

        shell.innerHTML = html`
            <header class="soc-hero">
              <div class="soc-brand">
                <div class="soc-logo">${ic("soc")}</div>
                <div>
                  <div class="soc-title">
                    <span>SIEM</span>
                    <span class="soc-sep">·</span>
                    <span class="soc-pan-badge">PALO ALTO PANORAMA</span>
                    ${st.has_sample ? html`<span class="soc-demo-tag">${t("DEMO DATA")}</span>` : ""}
                  </div>
                  <div class="soc-sub">${t("SOC MONITORING DASHBOARD · LIVE NETWORK TELEMETRY")}</div>
                </div>
              </div>
              <div class="soc-meta">
                <span>${t("System Status")}: <b class="soc-st-${st.state}">${stLabel}</b></span>
                <span class="soc-dot">·</span>
                <span>EPS: <b class="mono">${num(st.eps, 1)}</b></span>
                <span class="soc-dot">·</span>
                <label class="soc-ref-sel">${t("Auto-Refresh")}:
                  <select id="socAutoSel" aria-label="${t("Auto-Refresh")}">
                    ${REFRESH_OPTS.map(([sec, lbl]) => html`<option value="${sec}" ${refreshSec === sec ? "selected" : ""}>${lbl}</option>`)}
                  </select>
                </label>
                <span class="soc-dot">·</span>
                <span>${t("User")}: <b>${S.user?.name || S.user?.username || "SOC Analyst"}</b></span>
                ${canOpNow && st.panorama ? html`<button type="button" class="btn sm" id="socSyncBtn">${ic("refresh")}${t("Sync")}</button>` : ""}
                ${isAdmin ? html`<button type="button" class="btn sm pri" id="socPanCfg">${ic("cfg")}${t("Panorama")}</button>` : ""}
                <button type="button" class="btn sm" id="socFsBtn" title="${t("Fullscreen")}">${ic("fit")}<span>${t("Fullscreen")}</span></button>
              </div>
            </header>

            <form class="soc-filters" id="socFltForm">
              <label class="soc-chip-sel">
                <span>${ic("clock")}${t("Time")}:</span>
                <select id="socHours">
                  ${[[1, t("Last 1 Hour")], [6, t("Last 6 Hours")], [24, t("Last 24 Hours")], [168, t("Last 7 Days")], [720, t("Last 30 Days")]].map(([h, lbl]) => html`<option value="${h}" ${f.hours == h ? "selected" : ""}>${lbl}</option>`)}
                </select>
              </label>
              <label class="soc-chip-sel">
                <span>${ic("dev")}${t("Host")}:</span>
                <select id="socHost">
                  <option value="">${t("All Hosts")}</option>
                  ${(d.facets.hosts || []).map(h => html`<option value="${h}" ${f.host === h ? "selected" : ""}>${h}</option>`)}
                </select>
              </label>
              <label class="soc-chip-sel">
                <span>${ic("pin")}${t("Zone")}:</span>
                <select id="socZone">
                  <option value="">${t("All Zones")}</option>
                  ${(d.facets.zones || []).map(z => html`<option value="${z}" ${f.zone === z ? "selected" : ""}>${z}</option>`)}
                </select>
              </label>
              <label class="soc-chip-sel">
                <span>${ic("filter")}${t("Action")}:</span>
                <select id="socAct">
                  <option value="">${t("All")}</option>
                  ${(d.facets.actions || []).map(a => html`<option value="${a}" ${f.action === a ? "selected" : ""}>${a}</option>`)}
                </select>
              </label>
              <div class="soc-kql-wrap">
                <input id="socQ" value="${f.q || ""}" maxlength="300" placeholder="KQL: severity:critical OR action:allow OR app:globalprotect" autocomplete="off">
                ${f.q || f.host || f.zone || f.action ? html`<button type="button" class="soc-kql-clr" id="socClr" title="${t("Clear filters")}">✕</button>` : ""}
              </div>
              <button type="button" class="btn sm ${kqlHelpOpen ? "pri" : ""}" id="socKqlHelpBtn" title="KQL syntax reference & quick filters">? KQL</button>
              <button class="btn sm pri" type="submit">${t("Search")}</button>
              <a class="btn sm" href="/api/soc/events?${qs()}&format=csv">${ic("dl")}CSV</a>
              ${isAdmin && !k.total_events ? html`<button type="button" class="btn sm" id="socDemoLoad">${t("Load Demo")}</button>` : ""}
              ${isAdmin && st.has_sample ? html`<button type="button" class="btn sm dng" id="socDemoClr">${t("Clear Demo")}</button>` : ""}
            </form>
            <div class="soc-kql-help" id="socKqlHelp" ${raw(kqlHelpOpen ? "" : "hidden")}>
              <span class="sm mute" style="font-weight:700">Quick KQL:</span>
              ${[
                ["severity:critical", "Critical Only"],
                ["severity:critical OR severity:high", "Critical + High"],
                ["action:allow", "Allowed Sessions"],
                ["action:deny OR action:drop OR action:reset-both", "Blocked / Reset"],
                ["app:globalprotect", "GlobalProtect VPN"],
                ["event.category:intrusion_detection", "Threats & URLs"],
                ["country:USA", "Origin: USA"],
              ].map(([qExpr, lbl]) => html`<button type="button" class="soc-kql-chip" data-kq="${qExpr}" title="${qExpr}">${lbl}</button>`)}
              <span class="sm mute right mono">Fields: src, dst, app, severity, action, zone, country, user, rule, threat</span>
            </div>
            <div class="soc-kql-err sm" id="socKqlErr" hidden></div>

            <div class="soc-jump-bar" id="socJumpBar">
              <span class="sm mute">Jump to:</span>
              <button type="button" class="soc-jbtn" data-jump="#socSecTrends">KPI &amp; Trends</button>
              <button type="button" class="soc-jbtn" data-jump="#socSecUrl">URL &amp; VPN</button>
              <button type="button" class="soc-jbtn" data-jump="#socSecGeo">GeoIP Threat Map</button>
              <button type="button" class="soc-jbtn" data-jump="#socSecTriage">Live Triage (${(d.recent || []).length})</button>
            </div>

            ${!st.panorama && !k.total_events ? html`
              <div class="soc-onboard">
                <div>
                  <b>${t("Palo Alto Panorama is not connected yet")}</b>
                  <div class="sm mute">${t("Configure Panorama XML API credentials or point PAN-OS Syslog forwarding to")} <span class="mono">${location.hostname}:514</span> ${t("to stream live threats, denied traffic, URL categories, and GlobalProtect VPN telemetry.")}</div>
                </div>
                <div class="row">
                  ${isAdmin ? html`<button type="button" class="btn sm pri" id="socPanCfg2">${ic("cfg")}${t("Configure Panorama")}</button><button type="button" class="btn sm" id="socDemoLoad2">${t("Preview with Demo Data")}</button>` : ""}
                </div>
              </div>` : ""}

            <div class="soc-slide-bar" id="socSlideBar">
              <button type="button" class="btn sm" id="socSlidePrev" title="${t("Previous slide")}">◀</button>
              <div class="soc-slide-tabs">
                ${SLIDES.map(s => html`<button type="button" class="soc-stab ${s.id === slideIdx ? "on" : ""}" data-sgo="${s.id}">${s.id + 1}. ${s.label}</button>`)}
              </div>
              <button type="button" class="btn sm" id="socSlideNext" title="${t("Next slide")}">▶</button>
              <button type="button" class="btn sm" id="socSlideTg"></button>
              <select id="socSlideDur" class="soc-dur-sel" aria-label="Slide duration" title="Auto-slide duration">
                ${[10, 15, 20, 30].map(sec => html`<option value="${sec}" ${slideDurSec === sec ? "selected" : ""}>${sec}s</option>`)}
              </select>
              <div class="soc-slide-prog"><i id="socSlideProg"></i></div>
            </div>

            <section class="soc-kpis">
              <div class="soc-card soc-kpi k-red click" data-kq="severity:critical OR severity:high">
                <div class="soc-khd"><span>${t("TOTAL THREAT ALERTS")}</span><i class="soc-lamp red"></i></div>
                <div class="soc-kbody">
                  <div>
                    <div class="soc-kval red">${fmtCompact(k.threats)}</div>
                    <div class="soc-kdelta">${fmtDelta(k.threats_delta) || `${t("Last")} ${f.hours}h`}</div>
                    <div class="soc-kfoot">Critical: <b>${num(k.critical)}</b> | High: <b>${num(k.high)}</b></div>
                  </div>
                  ${sparkSvg(threatSpark, "#ef4444")}
                </div>
              </div>

              <div class="soc-card soc-kpi k-org click" data-kq="action:deny OR action:drop OR action:block-url">
                <div class="soc-khd"><span>${t("TRAFFIC DENIED (BLOCKED)")}</span><i class="soc-lamp org"></i></div>
                <div class="soc-kbody">
                  <div>
                    <div class="soc-kval org">${fmtCompact(k.denied)}</div>
                    <div class="soc-kdelta">${fmtDelta(k.denied_delta) || t("Policy enforcement")}</div>
                    <div class="soc-kfoot">${t("Sessions Dropped")}</div>
                  </div>
                  ${sparkSvg(denySpark, "#f97316")}
                </div>
              </div>

              <div class="soc-card soc-kpi k-amb click" data-kq="category:globalprotect OR action:auth-failed">
                <div class="soc-khd"><span>${t("FAILED AUTH / VPN")}</span><i class="soc-lamp amb"></i></div>
                <div class="soc-kbody">
                  <div>
                    <div class="soc-kval amb">${fmtCompact(k.failed_auth)}</div>
                    <div class="soc-kdelta">${fmtDelta(k.failed_auth_delta) || t("Auth monitoring")}</div>
                    <div class="soc-kfoot">${t("GlobalProtect & Portal")}</div>
                  </div>
                  ${sparkSvg(authSpark, "#eab308")}
                </div>
              </div>

              <div class="soc-card soc-kpi k-grn">
                <div class="soc-khd"><span>${t("LOG INGESTION STATUS")}</span><i class="soc-lamp grn"></i></div>
                <div class="soc-kbody">
                  <div>
                    <div class="soc-kval grn">${st.health_pct}% <small>${stHealthTxt}</small></div>
                    <div class="soc-kfoot">${st.firewalls_reporting}/${st.firewalls_total} ${t("Firewalls Reporting")}</div>
                    <div class="soc-kfoot">EPS Avg: <b class="mono">${num(st.eps_avg, 2)}</b></div>
                  </div>
                  ${sparkSvg(ingSpark, "#10b981")}
                </div>
              </div>
            </section>

            <section class="soc-row-mid soc-pane" id="socSecTrends" data-pane="0">
              <div class="soc-card">
                <div class="soc-chd">
                  <h3>${t("THREAT & ALERT TRENDS BY SEVERITY")} (${t("LAST")} ${f.hours}H)</h3>
                  <div class="soc-legend">
                    ${[
                      ["critical", "Critical", "#ef4444"],
                      ["high", "High", "#f97316"],
                      ["medium", "Medium", "#eab308"],
                      ["low", "Low", "#38bdf8"],
                    ].map(([sk, sl, sc]) => html`<button type="button" class="soc-leg-btn ${trendHidden.has(sk) ? "off" : ""}" data-sev-toggle="${sk}" title="Click to toggle ${sl}"><i style="background:${sc}"></i>${sl}</button>`)}
                    <button type="button" class="soc-scale-btn ${trendLogScale ? "on" : ""}" id="socScaleTg" title="Toggle Linear vs Logarithmic Y-axis so Critical spikes stay visible alongside high Low volume">${trendLogScale ? "Log Scale" : "Linear"}</button>
                  </div>
                </div>
                <div class="soc-trend-wrap" id="socTrendBox">${trendChartSvg(tr, trendHidden, trendLogScale)}</div>
              </div>

              <div class="soc-card">
                <div class="soc-chd"><h3>${t("TOP APP-ID & BLOCKED APPLICATIONS")}</h3></div>
                <div class="soc-apps">
                  ${(d.top_apps || []).length ? d.top_apps.map(a => html`
                    <div class="soc-app-row click" data-kq="app:${a.app}" title="${a.blocked} ${t("blocked")}">
                      <span class="soc-app-nm mono">${a.app}</span>
                      <div class="soc-app-bar"><i style="width:${Math.max(4, Math.round((a.n / maxApp) * 100))}%"></i></div>
                      <span class="soc-app-val mono">${num(a.n)}</span>
                    </div>`) : html`<div class="soc-empty-sm">${t("No application telemetry yet")}</div>`}
                </div>
              </div>
            </section>

            <section class="soc-row-2 soc-pane" id="socSecUrl" data-pane="0">
              <div class="soc-card">
                <div class="soc-chd"><h3>${t("BLOCKED URL CATEGORIES")}</h3></div>
                <div class="soc-url-wrap">
                  ${urlDonut}
                  <div class="soc-url-leg">
                    ${(d.url_categories || []).length ? d.url_categories.map((c, i) => html`
                      <div class="soc-url-item click" data-kq="url:${c.category}">
                        <i style="background:${urlCols[i % urlCols.length]}"></i>
                        <span>${c.category}</span>
                        <b class="mono">${num(c.n)}</b>
                      </div>`) : html`<div class="sm mute">${t("No blocked URLs")}</div>`}
                  </div>
                </div>
              </div>

              <div class="soc-card">
                <div class="soc-chd"><h3>${t("GLOBALPROTECT & IPSEC VPN STATUS")}</h3></div>
                <div class="soc-vpn-grid">
                  <div class="soc-vpn-box click" id="socVpnUsersBtn" title="Click to view connected VPN users">
                    <div class="soc-vpn-usr">
                      <div>
                        <div class="soc-vpn-big">${num(d.vpn.active_users)}</div>
                        <div class="sm mute">${t("Active VPN Users")}</div>
                        <div class="soc-vpn-sub">Click to view connected users ↗</div>
                      </div>
                      <div class="soc-vpn-ico">${ic("users")}</div>
                    </div>
                  </div>
                  <div class="soc-vpn-box click" data-kq="category:globalprotect" title="Filter successful GlobalProtect VPN activity">
                    <div class="soc-vpn-top">
                      <span class="sm mute">${t("VPN Gateway Activity")}</span>
                      <span class="soc-vpn-pill ${d.vpn.tunnels_up > 0 ? "ok" : "warn"}">${d.vpn.tunnels_up > 0 ? `${num(d.vpn.tunnels_up)} ONLINE` : "STANDBY"}</span>
                    </div>
                    <div class="soc-vpn-trend-row">
                      <div>
                        <div class="soc-vpn-num ok mono">${fmtCompact(vpnOkTotal)}</div>
                        <div class="soc-vpn-sub">successful events</div>
                      </div>
                      ${sparkSvg(vpnSpark, "#10b981", 34)}
                    </div>
                  </div>
                  <div class="soc-vpn-box">
                    <div class="soc-vpn-top">
                      <span class="sm mute">${t("VPN Auth Summary")}</span>
                      <span class="mono sm" style="color:${vpnSuccessPct >= 70 ? "#34d399" : "#fbbf24"}">${vpnSuccessPct}% ok</span>
                    </div>
                    <div class="soc-vpn-kv">
                      <div class="soc-vpn-kvr"><span><i style="background:#10b981"></i>Active Gateways</span><b class="mono">${num(d.vpn.tunnels_up)}</b></div>
                      <div class="soc-vpn-kvr click" data-kq="action:auth-failed" title="Filter failed auth source IPs"><span><i style="background:#f97316"></i>Failed Source IPs</span><b class="mono" style="color:${d.vpn.tunnels_fail ? "#fb923c" : "var(--ink)"}">${num(d.vpn.tunnels_fail)}</b></div>
                    </div>
                    <div class="soc-ind-bar" style="margin-top:6px"><i class="g" style="width:${vpnSuccessPct}%"></i></div>
                  </div>
                  <div class="soc-vpn-box click" data-kq="action:auth-failed" title="Filter failed VPN authentication attempts">
                    <div class="soc-vpn-top">
                      <span class="sm mute">${t("Failed Auth Trend")}</span>
                      <span class="soc-vpn-pill warn">Peak ${fmtCompact(authPeak)}</span>
                    </div>
                    <div class="soc-vpn-trend-row">
                      <div>
                        <div class="soc-vpn-num warn mono">${fmtCompact(k.failed_auth)}</div>
                        <div class="soc-vpn-sub">failed attempts</div>
                      </div>
                      ${sparkSvg(authSpark, "#eab308", 34)}
                    </div>
                  </div>
                </div>
              </div>
            </section>

            <section class="soc-card soc-geo-pane soc-pane" id="socSecGeo" data-pane="1">
              <div class="soc-chd">
                <h3>${t("GEOIP THREAT MAP")} — ${t("GLOBAL ATTACK ORIGINS")}</h3>
                <div class="soc-legend">
                  <span><i style="background:#ef4444"></i>Top #1</span>
                  <span><i style="background:#f97316"></i>High</span>
                  <span><i style="background:#fbbf24"></i>Elevated</span>
                  <span><i style="background:#10b981"></i>Indonesia (HQ)</span>
                </div>
              </div>
              <div class="soc-geo-stage">
                <div class="soc-geo-map-box" id="socGeoBox">
                  ${threatMapSvg(d.geo, worldCountries)}
                  <div class="soc-geo-tip" id="socGeoTip" hidden></div>
                </div>
                <aside class="soc-geo-side">
                  <div class="sm mute" style="font-weight:700;margin-bottom:6px">${t("TOP THREAT SOURCE COUNTRIES")}</div>
                  <div class="soc-geo-rank">
                    ${(d.geo || []).length ? d.geo.slice(0, 10).map((g, i) => {
                      const col = i === 0 ? "#ef4444" : i < 3 ? "#f97316" : "#fbbf24";
                      const maxG = Math.max(1, d.geo[0]?.n || 1);
                      return html`<div class="soc-geo-rrow click" data-kq="country:${g.country}" data-geo-c="${g.country}">
                        <div class="soc-geo-rtop">
                          <span><b class="mono" style="color:${col}">#${i + 1}</b> ${g.country}</span>
                          <span class="mono sm"><b>${num(g.n)}</b> <span class="mute">(${g.pct}%)</span></span>
                        </div>
                        <div class="soc-geo-rbar"><i style="width:${Math.max(4, Math.round((g.n / maxG) * 100))}%;background:${col}"></i></div>
                      </div>`;
                    }) : html`<div class="sm mute">${t("No GeoIP threat sources")}</div>`}
                  </div>
                </aside>
              </div>
            </section>

            <section class="soc-card soc-triage soc-pane" id="socSecTriage" data-pane="2">
              <div class="soc-chd">
                <h3>${t("RECENT ALERTS & BLOCKED SESSIONS (REAL-TIME TRIAGE)")}</h3>
                <span class="sm mute mono">${(d.recent || []).length} ${t("events shown")}</span>
              </div>
              <div class="tw">
                <table class="soc-tab">
                  <thead>
                    <tr>
                      <th>${t("TIMESTAMP")}</th>
                      <th>${t("OBSERVER / HOST")}</th>
                      <th>${t("SOURCE IP")}</th>
                      <th>${t("DESTINATION IP")}</th>
                      <th>${t("APPLICATION")}</th>
                      <th>${t("THREAT / RULE")}</th>
                      <th>${t("SEVERITY")}</th>
                      <th>${t("ACTION")}</th>
                    </tr>
                  </thead>
                  <tbody id="socTbody">
                    ${(d.recent || []).map((r, i) => html`
                      <tr class="click" data-ei="${i}">
                        <td class="mono nowrap">${new Date(r.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })}</td>
                        <td class="mono nowrap"><b>${r.observer || "-"}</b></td>
                        <td class="mono nowrap">${r.src_ip || "-"}</td>
                        <td class="mono nowrap">${r.dst_ip || "-"}</td>
                        <td class="mono">${r.app || "-"}</td>
                        <td class="soc-thr-cell">${r.threat_name || r.rule || "-"}</td>
                        <td><span class="soc-sev sev-${r.severity}">${(r.severity || "low").toUpperCase()}</span></td>
                        <td><span class="soc-act act-${(r.action || "").replace(/[^a-z-]/gi, "")}">${(r.action || "-").toUpperCase()}</span></td>
                      </tr>`)}
                  </tbody>
                </table>
              </div>
              ${!(d.recent || []).length ? html`<div class="empty">${t("No security alerts or blocked sessions match the current filter.")}</div>` : ""}
            </section>
        `.s;

        /* Bind controls */
        syncFsBtn();
        $("#socFsBtn", shell).onclick = toggleFs;
        $("#socSlidePrev", shell).onclick = () => { slideIdx = (slideIdx + SLIDES.length - 1) % SLIDES.length; applySlide(); startSlideTimer() };
        $("#socSlideNext", shell).onclick = () => { slideIdx = (slideIdx + 1) % SLIDES.length; applySlide(); startSlideTimer() };
        $("#socSlideTg", shell).onclick = () => { slideAuto = !slideAuto; applySlide(); startSlideTimer() };
        $("#socSlideDur", shell).onchange = e => {
          slideDurSec = +e.target.value || 15;
          lsSet("node.soc.slidedur", String(slideDurSec));
          startSlideTimer();
        };
        $$(".soc-pane", shell).forEach(pn => {
          pn.addEventListener("mouseenter", () => { if (isFs() && slideAuto) { slideHover = true; updateSlideProg() } });
          pn.addEventListener("mouseleave", () => { if (slideHover) { slideHover = false; updateSlideProg() } });
        });
        $$("[data-sgo]", shell).forEach(b => b.onclick = () => { slideIdx = +b.dataset.sgo; applySlide(); startSlideTimer() });
        $$("[data-jump]", shell).forEach(b => b.onclick = () => $(b.dataset.jump, shell)?.scrollIntoView({ behavior: "smooth", block: "start" }));
        const redrawTrend = () => {
          const tb = $("#socTrendBox", shell);
          if (tb) tb.innerHTML = trendChartSvg(tr, trendHidden, trendLogScale).s;
        };
        $$("[data-sev-toggle]", shell).forEach(b => b.onclick = () => {
          const sk = b.dataset.sevToggle;
          if (trendHidden.has(sk)) trendHidden.delete(sk); else trendHidden.add(sk);
          b.classList.toggle("off", trendHidden.has(sk));
          redrawTrend();
        });
        $("#socScaleTg", shell)?.addEventListener("click", e => {
          trendLogScale = !trendLogScale;
          lsSet("node.soc.logscale", trendLogScale ? "1" : "0");
          e.currentTarget.classList.toggle("on", trendLogScale);
          e.currentTarget.textContent = trendLogScale ? "Log Scale" : "Linear";
          redrawTrend();
        });
        $("#socKqlHelpBtn", shell)?.addEventListener("click", e => {
          kqlHelpOpen = !kqlHelpOpen;
          e.currentTarget.classList.toggle("pri", kqlHelpOpen);
          const hp = $("#socKqlHelp", shell);
          if (hp) hp.hidden = !kqlHelpOpen;
        });
        const validateKql = qStr => {
          const err = $("#socKqlErr", shell);
          if (!err) return true;
          const quotes = (qStr.match(/"/g) || []).length;
          if (quotes % 2 !== 0) {
            err.textContent = "⚠ Unclosed quote (\") in KQL query.";
            err.hidden = false;
            return false;
          }
          err.hidden = true;
          return true;
        };
        $("#socQ", shell)?.addEventListener("input", e => validateKql(e.target.value));
        /* GeoIP Threat Map hover tooltip + cross-highlighting with leaderboard */
        const geoBox = $("#socGeoBox", shell), geoTip = $("#socGeoTip", shell);
        const setGeoHl = cname => {
          $$(".soc-geo-rrow[data-geo-c], .soc-wpin[data-geo-c], .soc-wland[data-geo-c]", shell).forEach(el => {
            el.classList.toggle("is-hl", Boolean(cname && el.dataset.geoC === cname));
          });
        };
        if (geoBox && geoTip) {
          geoBox.addEventListener("mousemove", e => {
            const hit = e.target.closest("[data-geo-c], [data-geo-name]");
            if (!hit) { geoTip.hidden = true; setGeoHl(""); return }
            const r = geoBox.getBoundingClientRect();
            const c = hit.dataset.geoC || hit.dataset.geoName;
            if (hit.dataset.geoC) {
              setGeoHl(c);
              geoTip.innerHTML = `<b>${esc(c)}</b><div class="mono sm">${num(+hit.dataset.geoN)} events (${esc(hit.dataset.geoPct)}%) · <span style="color:#f87171">${num(+hit.dataset.geoHi)} Crit/High</span></div>`;
            } else {
              setGeoHl("");
              geoTip.innerHTML = `<b>${esc(c)}</b><div class="sm mute">No threat events</div>`;
            }
            geoTip.hidden = false;
            geoTip.style.left = `${Math.min(r.width - 175, Math.max(8, e.clientX - r.left + 12))}px`;
            geoTip.style.top = `${Math.max(8, e.clientY - r.top - 48)}px`;
          });
          geoBox.addEventListener("mouseleave", () => { geoTip.hidden = true; setGeoHl("") });
        }
        $$(".soc-geo-rrow[data-geo-c]", shell).forEach(row => {
          row.addEventListener("mouseenter", () => setGeoHl(row.dataset.geoC));
          row.addEventListener("mouseleave", () => setGeoHl(""));
        });
        $("#socHours", v).onchange = e => { f.hours = +e.target.value; draw(true) };
        $("#socHost", v).onchange = e => { f.host = e.target.value; draw(true) };
        $("#socZone", v).onchange = e => { f.zone = e.target.value; draw(true) };
        $("#socAct", v).onchange = e => { f.action = e.target.value; draw(true) };
        $("#socFltForm", v).onsubmit = e => {
          e.preventDefault();
          const qv = $("#socQ", v).value.trim();
          if (!validateKql(qv)) return;
          f.q = qv;
          draw(true);
        };
        $("#socClr", v)?.addEventListener("click", () => { Object.assign(f, { host: "", zone: "", action: "", q: "" }); draw(true) });
        $("#socAutoSel", v).onchange = e => {
          refreshSec = +e.target.value;
          lsSet("node.soc.refresh", String(refreshSec));
          applyRefreshTimer();
        };
        $("#socPanCfg", v)?.addEventListener("click", openPanoramaModal);
        $("#socPanCfg2", v)?.addEventListener("click", openPanoramaModal);
        $("#socSyncBtn", v)?.addEventListener("click", async e => {
          const b = e.currentTarget; b.disabled = true;
          try { const res = await post("/soc/panorama/sync"); toast(res.detail || t("Synced"), !res.ok); await draw(true) } catch (er) { fail(er) }
          if (b.isConnected) b.disabled = false;
        });
        const loadDemo = async () => {
          try { const res = await post("/soc/sample"); toast(`${t("Demo telemetry loaded")}: ${res.inserted} ${t("events")}`); await draw(true) } catch (er) { fail(er) }
        };
        $("#socDemoLoad", v)?.addEventListener("click", loadDemo);
        $("#socDemoLoad2", v)?.addEventListener("click", loadDemo);
        $("#socDemoClr", v)?.addEventListener("click", () => confirmBox(t("Clear all demo SOC telemetry?"), async () => {
          try { await api("/soc/sample", { method: "DELETE" }); toast(t("Demo data cleared")); await draw(true) } catch (er) { fail(er) }
        }));
        $$("[data-kq]", v).forEach(el => el.onclick = () => { f.q = el.dataset.kq; draw(true) });
        $("#socTbody", v)?.addEventListener("click", e => {
          const tr = e.target.closest("tr[data-ei]");
          if (tr && lastData?.recent) openEventModal(lastData.recent[+tr.dataset.ei]);
        });
        $("#socVpnUsersBtn", v)?.addEventListener("click", () => {
          const list = lastData?.vpn?.users || [];
          const renderRows = q => {
            const ql = (q || "").trim().toLowerCase();
            const flt = ql ? list.filter(u => `${u.username} ${u.src_ip} ${u.src_country} ${u.observer} ${u.subtype}`.toLowerCase().includes(ql)) : list;
            return flt.length ? flt.map(u => html`<tr>
              <td class="mono"><b>${u.username}</b></td>
              <td class="mono nowrap">${u.src_ip || "-"}${u.src_country ? html` <span class="mute sm">(${u.src_country})</span>` : ""}</td>
              <td class="mono nowrap">${u.observer || "-"}${u.dst_ip ? html` <span class="mute sm">· ${u.dst_ip}</span>` : ""}</td>
              <td class="mono sm">${u.subtype || "-"}</td>
              <td class="mono nowrap sm" title="${dt(u.ts)}">${ago(u.ts)}</td>
              <td><button type="button" class="btn sm" data-vuser="${u.username}">Logs</button></td>
            </tr>`) : html`<tr><td colspan="6" class="empty">${t("No active VPN users in this time range.")}</td></tr>`;
          };
          const m = openModalFs(html`
            <div class="row" style="margin-bottom:10px">
              <div>
                <h3 style="margin:0">${t("Active VPN Users")} (${num(list.length)})</h3>
                <div class="sm mute">GlobalProtect users whose latest session event is connected (excluding logged-out sessions)</div>
              </div>
              <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
            </div>
            <div class="row" style="margin-bottom:10px;gap:8px">
              <input id="socVpnQ" type="search" placeholder="Search username, IP, country, or gateway…" style="flex:1;min-height:32px;padding:4px 10px">
              <button type="button" class="btn sm" id="socVpnAllLogs">All GlobalProtect Logs</button>
            </div>
            <div class="tw" style="max-height:58vh;overflow:auto">
              <table class="soc-tab">
                <thead><tr><th>Username</th><th>Client IP</th><th>Gateway / Firewall</th><th>Last Event</th><th>Last Seen</th><th></th></tr></thead>
                <tbody id="socVpnTb">${renderRows("")}</tbody>
              </table>
            </div>
          `);
          const bindUserBtns = () => $$("[data-vuser]", m).forEach(b => b.onclick = () => { m.remove(); f.q = `user:${b.dataset.vuser}`; draw(true) });
          bindUserBtns();
          $("#socVpnQ", m).oninput = e => { $("#socVpnTb", m).innerHTML = html`${renderRows(e.target.value)}`.s; bindUserBtns() };
          $("#socVpnAllLogs", m).onclick = () => { m.remove(); f.q = "category:globalprotect"; draw(true) };
        });
      } catch (err) {
        if (!lastData) throw err;
      } finally {
        busy = false;
      }
    };

    worldCountries = await loadWorldMap();
    await draw(true);
    applyRefreshTimer();
  };

  /* ================= SOC › Threat Analyst (L2 Triage & 5W+1H Decision Engine) ================= */
  NODE.pages.socanalyst = async v => {
    const st = NODE.F.socanalyst = Object.assign(
      { hours: 24, category: "security", q: "", tab: "queue", event_id: null, raw: "" },
      NODE.F.socanalyst || {}
    );
    const isAdmin = S.user?.role === "admin";
    const canOpNow = S.user && S.user.role !== "viewer";
    const CATS = [
      ["security", t("All Security")],
      ["threat", t("Threat & Exploit")],
      ["auth", t("GlobalProtect Auth")],
      ["blocked", t("Blocked URL / Traffic")],
      ["system", t("System / Infra")],
    ];
    const TRIAGE_META = {
      open: { lbl: "OPEN", cls: "" },
      reviewed: { lbl: "REVIEWED", cls: "tr-rev" },
      escalated: { lbl: "ESCALATED", cls: "tr-esc" },
      false_positive: { lbl: "FALSE POSITIVE", cls: "tr-fp" },
    };
    const SAMPLE_JSON = JSON.stringify({
      "@timestamp": new Date().toISOString(),
      observer: { name: "SPMT-MDN-LT5-FW01-PA3410" },
      source: { ip: "185.220.101.5" },
      destination: { ip: "10.181.2.10", port: 53 },
      network: { application: "dns" },
      panw: { panos: { action: "allow" } },
      event: { severity: "critical" },
      message: "DNS Tunneling / Outbound C2 Beacon Detected",
    }, null, 2);
    let queueData = { items: [], ai_configured: false, ai_model: "", prompt_template: "" };
    let selId = st.event_id || null;
    let analysis = null;
    let loadingResult = false;
    let loadingQueue = false;
    let knownCritIds = new Set();
    let newCritCount = 0;

    const verdictCls = vTxt => /true positive/i.test(vTxt || "") ? "tp" : /suspicious/i.test(vTxt || "") ? "susp" : "fp";
    const prioCls = pTxt => (pTxt || "low").toLowerCase();
    const isRiskyAllow = it => it.log_type !== "system" && it.log_type !== "config"
      && (it.severity === "critical" || it.severity === "high")
      && /^(allow|allowed|alert)$/i.test(it.action || "");

    const openAiConfigModal = async () => {
      if (!isAdmin) return;
      let cur = { url: "", model: "", has_key: false };
      try { cur = await api("/soc/analyst/ai-config") } catch { }
      const m = modal(html`
        <div class="row" style="margin-bottom:10px">
          <h3 style="margin:0">${t("AI Analyst LLM Configuration")}</h3>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        <p class="sm mute" style="margin:0 0 12px">${t("Optional: connect Gemini, OpenAI, or local Ollama API to run the SOC Analyst L2 prompt with an LLM. Leave empty to use NODE's built-in offline L2 rule & correlation engine.")}</p>
        <form id="socAiF" class="grid">
          <label class="f"><span>${t("Endpoint URL")}</span><input name="url" value="${cur.url || ""}" placeholder="https://api.openai.com/v1/chat/completions"></label>
          <label class="f"><span>${t("Model name")}</span><input name="model" value="${cur.model || ""}" placeholder="gpt-4o-mini / gemini-2.5-flash / llama3.1"></label>
          <label class="f"><span>${cur.has_key ? t("API Key (empty keeps stored)") : t("API Key")}</span><input name="api_key" type="password" autocomplete="new-password" placeholder="${cur.has_key ? "••••••••" : ""}"></label>
          <div class="row" style="justify-content:flex-end;margin-top:8px">
            <button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button>
            <button class="btn pri">${t("Save")}</button>
          </div>
        </form>
      `);
      $("#socAiF", m).onsubmit = async e => {
        e.preventDefault();
        const fd = new FormData(e.target);
        try {
          await post("/soc/analyst/ai-config", { url: fd.get("url"), model: fd.get("model"), api_key: fd.get("api_key") });
          m.remove();
          toast(t("Saved"));
          await loadQueue();
        } catch (er) { fail(er) }
      };
    };

    const renderResult = () => {
      const box = $("#socaRes", v);
      const actBar = $("#socaResAct", v);
      if (!box) return;
      if (actBar) actBar.innerHTML = "";
      if (loadingResult) {
        box.innerHTML = `<div class="soca-empty"><i class="spin"></i><span>${esc(t("Analyzing alert with SOC Analyst L2 engine…"))}</span></div>`;
        return;
      }
      if (!analysis) {
        box.innerHTML = `<div class="soca-empty"><span>${esc(t("Select a priority alert on the left or paste a raw Panorama / Elastic SIEM log to generate an L2 triage brief."))}</span></div>`;
        return;
      }
      const r = analysis, ev = r.event || {}, cor = r.correlation || {}, tr = r.triage || { status: "open", note: "", updated_by: "", updated_at: null };
      const vCls = verdictCls(r.verdict), pCls = prioCls(r.priority);
      const trMeta = TRIAGE_META[tr.status] || TRIAGE_META.open;
      const showSigs = (cor.src_sigs_24h || 0) > 0 || ev.log_type === "threat";
      const timeLabel = r.time_ctx || (r.off_hours ? t("Outside Business Hours") : t("Business Hours"));
      if (actBar) {
        actBar.innerHTML = html`
          <button type="button" class="btn sm pri" id="socaCopyMd">${ic("copy")}${t("Copy Brief")}</button>
          ${ev.src_ip ? html`<button type="button" class="btn sm" id="socaGoMon">${ic("socmon")}${t("View in Live Monitoring")}</button>` : ""}
        `.s;
        $("#socaCopyMd", actBar).onclick = () => navigator.clipboard?.writeText(r.markdown).then(() => toast(t("Copied")));
        $("#socaGoMon", actBar)?.addEventListener("click", () => {
          (NODE.F.soc ||= { hours: 24, host: "", zone: "", action: "", q: "" }).q = `src:${ev.src_ip}`;
          location.hash = "#/soc";
        });
      }
      box.innerHTML = html`
        <div class="soca-banner v-${vCls}">
          <div class="soca-badges">
            <span class="soca-verdict v-${vCls}">${r.verdict.toUpperCase()}</span>
            <span class="soc-sev sev-${pCls}">${t("Priority")}: ${r.priority.toUpperCase()}</span>
            ${tr.status && tr.status !== "open" ? html`<span class="soca-tr-pill ${trMeta.cls}">${trMeta.lbl}</span>` : ""}
            ${r.mitre ? html`<span class="soca-mitre mono">MITRE · ${r.mitre}</span>` : ""}
          </div>
          <span class="soca-eng mono">${r.engine}</span>
        </div>

        ${r.fp && canOpNow ? html`
          <div class="soca-triage-bar">
            <div class="row" style="gap:6px;flex-wrap:wrap">
              <span class="sm mute" style="font-weight:700">L2 Disposition:</span>
              <button type="button" class="btn sm ${tr.status === "reviewed" ? "pri" : ""}" data-tr-act="reviewed">✓ Mark Reviewed</button>
              <button type="button" class="btn sm ${tr.status === "escalated" ? "dng" : ""}" data-tr-act="escalated">▲ Escalate</button>
              <button type="button" class="btn sm ${tr.status === "false_positive" ? "pri" : ""}" data-tr-act="false_positive">✕ False Positive</button>
              ${tr.status !== "open" ? html`<button type="button" class="btn sm ghost" data-tr-act="open">Reopen</button>` : ""}
            </div>
            <div class="row" style="gap:6px;margin-top:6px;flex-wrap:wrap">
              <input id="socaTrNote" type="text" value="${tr.note || ""}" maxlength="300" placeholder="Add L2 shift handover note (optional)…" style="flex:1;min-width:180px;min-height:30px;padding:4px 9px;font-size:12px">
              ${tr.updated_by ? html`<span class="sm mute mono">${trMeta.lbl} by <b>${tr.updated_by}</b>${tr.updated_at ? ` · ${new Date(tr.updated_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}` : ""}</span>` : ""}
            </div>
          </div>
        ` : ""}

        <div class="soca-5w">
          <div class="soca-5w-row"><span class="soca-k">Verdict</span><div class="soca-v"><b>${r.verdict}</b> · ${t("Priority")}: <b class="soca-p-${pCls}">${r.priority}</b></div></div>
          <div class="soca-5w-row"><span class="soca-k">What</span><div class="soca-v">${r.what}</div></div>
          <div class="soca-5w-row"><span class="soca-k">Who &amp; Where</span><div class="soca-v mono">${r.who_where}</div></div>
          <div class="soca-5w-row"><span class="soca-k">When</span><div class="soca-v">${r.when}</div></div>
          <div class="soca-5w-row"><span class="soca-k">Action</span><div class="soca-v"><b>${r.action}</b></div></div>
          <div class="soca-5w-row is-next"><span class="soca-k">Next Step</span><div class="soca-v">${r.next_step}</div></div>
        </div>

        <div class="soca-cor-grid">
          <div class="soca-cor-box">
            <span>${ev.src_ip ? t("Source IP Hits (24h)") : t("Similar Events (24h)")}</span>
            <b class="mono">${num(cor.src_hits_24h || 0)}</b>
          </div>
          <div class="soca-cor-box">
            <span>${showSigs ? t("Unique Signatures (24h)") : t("Failed Auth (24h)")}</span>
            <b class="mono">${num(showSigs ? (cor.src_sigs_24h || 0) : (cor.src_fail_24h || 0))}</b>
          </div>
          <div class="soca-cor-box">
            <span>${t("Time Context")}</span>
            <b>${timeLabel}</b>
          </div>
          <div class="soca-cor-box">
            <span>${t("Activity Status")}</span>
            <b class="${cor.ongoing ? "soca-p-critical" : ""}">${cor.ongoing ? t("Ongoing (<15m)") : t("Inactive")}</b>
          </div>
        </div>

        <div class="soca-details-row">
          <details class="soca-raw">
            <summary class="sm mute">${t("View Markdown Format")}</summary>
            <pre class="soca-pre mono">${r.markdown}</pre>
          </details>
          ${ev.raw ? html`<details class="soca-raw"><summary class="sm mute">${t("Raw Log / JSON Payload")}</summary><pre class="soca-pre mono">${ev.raw}</pre></details>` : ""}
        </div>
      `.s;
      $$("[data-tr-act]", box).forEach(btn => btn.onclick = async () => {
        const status = btn.dataset.trAct;
        const note = ($("#socaTrNote", box)?.value || "").trim();
        btn.disabled = true;
        try {
          const res = await post("/soc/analyst/triage", { fp: r.fp, status, note });
          analysis.triage = { status: res.status, note: res.note, updated_by: res.updated_by, updated_at: res.updated_at };
          const qIt = (queueData.items || []).find(x => x.fp === r.fp);
          if (qIt) { qIt.triage_status = res.status; qIt.triage_note = res.note; qIt.triage_by = res.updated_by; qIt.triage_at = res.updated_at }
          toast(`Incident marked as ${(TRIAGE_META[status]?.lbl || status)}`);
          renderPage();
        } catch (er) { fail(er); btn.disabled = false }
      });
    };

    const runAnalyze = async payload => {
      loadingResult = true;
      renderResult();
      try {
        analysis = await post("/soc/analyst/analyze", payload);
      } catch (err) {
        analysis = null;
        fail(err);
      } finally {
        loadingResult = false;
        renderResult();
      }
    };

    const renderPage = () => {
      const items = queueData.items || [];
      const critAllow = items.filter(isRiskyAllow).length;
      const critCnt = items.filter(x => x.severity === "critical").length;
      const highCnt = items.filter(x => x.severity === "high").length;

      v.innerHTML = html`
        <div class="soc-shell">
          <header class="soc-hero">
            <div class="soc-brand">
              <div class="soc-logo soca-logo">${ic("socana")}</div>
              <div>
                <div class="soc-title">
                  <span>THREAT ANALYST</span>
                  <span class="soc-sep">·</span>
                  <span class="soc-pan-badge">SOC L2 TRIAGE</span>
                </div>
                <div class="soc-sub">${t("AUTOMATED SECURITY VALIDATION · INCIDENT BRIEFING")}</div>
              </div>
            </div>
            <div class="soc-meta">
              <label class="soc-ref-sel">${t("Window")}:
                <select id="socaHours">
                  ${[[1, t("Last 1 Hour")], [6, t("Last 6 Hours")], [24, t("Last 24 Hours")], [168, t("Last 7 Days")]].map(([h, lbl]) => html`<option value="${h}" ${st.hours == h ? "selected" : ""}>${lbl}</option>`)}
                </select>
              </label>
              <span class="soc-dot">·</span>
              <span>${t("Engine")}: <b class="${queueData.ai_configured ? "soc-st-connected" : ""}">${queueData.ai_configured ? `AI LLM (${queueData.ai_model || "custom"})` : "SOC L2 Engine"}</b></span>
              <button type="button" class="btn sm dng soca-new-pill" id="socaNewPill" ${raw(newCritCount > 0 ? "" : "hidden")}>+${newCritCount} new critical · Refresh</button>
              <button type="button" class="btn sm" id="socaRef">${ic("refresh")}${t("Refresh")}</button>
              ${isAdmin ? html`<button type="button" class="btn sm" id="socaAiCfg">${ic("cfg")}${t("AI Config")}</button>` : ""}
            </div>
          </header>

          <section class="soca-stats">
            <div class="soc-card soca-stat"><span class="sm mute">${t("Priority Incidents")}</span><b class="mono">${num(items.length)}</b></div>
            <div class="soc-card soca-stat"><span class="sm mute">${t("Critical / High (Allowed / Alert)")}</span><b class="mono ${critAllow ? "soca-p-critical" : ""}">${num(critAllow)}</b></div>
            <div class="soc-card soca-stat"><span class="sm mute">Critical</span><b class="mono soca-p-critical">${num(critCnt)}</b></div>
            <div class="soc-card soca-stat"><span class="sm mute">High</span><b class="mono soca-p-high">${num(highCnt)}</b></div>
          </section>

          <section class="soca-grid">
            <div class="soc-card soca-left">
              <div class="soca-tabs">
                <button type="button" class="soc-stab ${st.tab === "queue" ? "on" : ""}" data-atab="queue">${t("Incident Queue")} (${items.length})</button>
                <button type="button" class="soc-stab ${st.tab === "manual" ? "on" : ""}" data-atab="manual">${t("Manual Log Analysis")}</button>
              </div>

              ${st.tab === "queue" ? html`
                <div class="soca-cats">
                  ${CATS.map(([ck, cl]) => html`<button type="button" class="soca-cat ${st.category === ck ? "on" : ""}" data-acat="${ck}">${cl}</button>`)}
                </div>
                <form class="soca-qsearch" id="socaSearchF">
                  <input id="socaQ" type="search" value="${st.q || ""}" placeholder="${t("Search IP, threat, application, or firewall…")}">
                  ${st.q ? html`<button type="button" class="soc-kql-clr" id="socaQClr" title="${t("Clear")}">✕</button>` : ""}
                </form>
                <div class="soca-qlist" id="socaQList">
                  ${loadingQueue ? html`<div class="soca-empty"><i class="spin"></i><span>${t("Loading incident queue…")}</span></div>`
                    : items.length ? items.map(it => {
                      const risky = isRiskyAllow(it);
                      const actLbl = it.action ? it.action.toUpperCase() : (it.log_type === "system" || it.log_type === "config" ? it.log_type.toUpperCase() : "ALERT");
                      const actCls = it.action ? it.action.replace(/[^a-z-]/gi, "") : "";
                      const hasFlow = Boolean(it.src_ip || it.dst_ip);
                      const trM = it.triage_status && it.triage_status !== "open" ? TRIAGE_META[it.triage_status] : null;
                      return html`<div class="soca-qitem click ${selId === it.id ? "on" : ""} ${risky ? "is-risky" : ""} ${it.triage_status === "false_positive" || it.triage_status === "reviewed" ? "is-done" : ""}" data-qid="${it.id}">
                        <div class="soca-qtop">
                          <span class="soc-sev sev-${it.severity}">${(it.severity || "low").toUpperCase()}</span>
                          <span class="soc-act act-${actCls}">${actLbl}</span>
                          ${risky ? html`<span class="soca-risk-tag">ALLOW RISK</span>` : ""}
                          ${trM ? html`<span class="soca-tr-pill ${trM.cls}">${trM.lbl}</span>` : ""}
                          <span class="soca-qhits mono">${num(it.hits)}×</span>
                          <span class="sm mute right mono">${new Date(it.last_ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}</span>
                        </div>
                        <div class="soca-qtitle">${it.threat_name || it.rule || it.log_type}</div>
                        <div class="soca-qmeta mono">
                          <span>${hasFlow ? `${it.src_ip || "-"} → ${it.dst_ip || "-"}` : `Host: ${it.observer || "-"}`}${it.src_country ? ` · ${it.src_country}` : ""}</span>
                          <span>${it.app || it.log_type}${hasFlow && it.observer ? ` · ${it.observer}` : ""}</span>
                        </div>
                      </div>`;
                    }) : html`<div class="empty">${t("No priority security alerts in this category & time range.")}</div>`}
                </div>
              ` : html`
                <form id="socaManF" class="soca-man">
                  <label class="f">
                    <span>${t("Paste Palo Alto Panorama / Elastic SIEM Log (JSON, CSV Syslog, or plain text)")}</span>
                    <textarea id="socaRaw" rows="12" class="mono" placeholder='{"@timestamp":"2026-12-19T13:05:00+07:00","observer":{"name":"PAN-M300-HO"},"source":{"ip":"185.220.101.5"},"destination":{"ip":"10.181.2.10","port":53},"network":{"application":"dns"},"panw":{"panos":{"action":"allow"}},"event":{"severity":"critical"},"message":"DNS Tunneling / C2 Beacon Detected"}'>${st.raw || ""}</textarea>
                  </label>
                  <div class="soca-json-st sm" id="socaJsonSt"></div>
                  <div class="row" style="justify-content:space-between;margin-top:8px;flex-wrap:wrap;gap:6px">
                    <div class="row" style="gap:6px">
                      <button type="button" class="btn sm" id="socaFmtJson">Format &amp; Validate JSON</button>
                      <button type="button" class="btn sm" id="socaLoadSample">Load Sample</button>
                      <button type="button" class="btn sm" id="socaCopyPrompt">${ic("copy")}${t("Copy L2 Prompt")}</button>
                    </div>
                    <button class="btn pri" type="submit">${ic("socana")}${t("Analyze Now")}</button>
                  </div>
                </form>
              `}
            </div>

            <div class="soc-card soca-right">
              <div class="soc-chd soca-rhd">
                <h3>${t("L2 ANALYST DECISION BRIEF")}</h3>
                <div class="row" id="socaResAct"></div>
              </div>
              <div id="socaRes"></div>
            </div>
          </section>
        </div>
      `.s;

      $("#socaHours", v).onchange = e => { st.hours = +e.target.value; selId = null; loadQueue() };
      $("#socaRef", v).onclick = () => loadQueue();
      $("#socaNewPill", v)?.addEventListener("click", () => loadQueue());
      $("#socaAiCfg", v)?.addEventListener("click", openAiConfigModal);
      $$("[data-atab]", v).forEach(b => b.onclick = () => { st.tab = b.dataset.atab; renderPage(); renderResult() });
      $$("[data-acat]", v).forEach(b => b.onclick = () => {
        if (st.category === b.dataset.acat) return;
        st.category = b.dataset.acat;
        selId = null;
        loadQueue();
      });
      $("#socaSearchF", v)?.addEventListener("submit", e => {
        e.preventDefault();
        st.q = $("#socaQ", v).value.trim();
        selId = null;
        loadQueue();
      });
      $("#socaQClr", v)?.addEventListener("click", () => {
        st.q = "";
        selId = null;
        loadQueue();
      });
      $("#socaQList", v)?.addEventListener("click", e => {
        const el = e.target.closest("[data-qid]");
        if (!el) return;
        selId = +el.dataset.qid;
        $$("[data-qid]", v).forEach(x => x.classList.toggle("on", +x.dataset.qid === selId));
        runAnalyze({ event_id: selId });
      });
      const updateJsonStatus = () => {
        const stEl = $("#socaJsonSt", v), ta = $("#socaRaw", v);
        if (!stEl || !ta) return true;
        const val = ta.value.trim();
        if (!val) { stEl.className = "soca-json-st sm mute"; stEl.textContent = "Accepts Elastic ECS JSON, PAN-OS CSV Syslog, or plain text."; return true }
        if (val.startsWith("{") || val.startsWith("[")) {
          try {
            JSON.parse(val);
            stEl.className = "soca-json-st sm ok";
            stEl.textContent = "✓ Valid JSON payload";
            return true;
          } catch (err) {
            stEl.className = "soca-json-st sm bad";
            stEl.textContent = `✕ Invalid JSON syntax: ${err.message}`;
            return false;
          }
        }
        stEl.className = "soca-json-st sm info";
        stEl.textContent = val.includes(",") ? "✓ PAN-OS CSV / structured syslog detected" : "✓ Plain text alert ready";
        return true;
      };
      $("#socaRaw", v)?.addEventListener("input", () => { st.raw = $("#socaRaw", v).value; updateJsonStatus() });
      $("#socaFmtJson", v)?.addEventListener("click", () => {
        const ta = $("#socaRaw", v);
        if (!ta || !ta.value.trim()) return toast("Paste JSON first", true);
        try {
          ta.value = JSON.stringify(JSON.parse(ta.value), null, 2);
          st.raw = ta.value;
          updateJsonStatus();
          toast("JSON formatted & validated");
        } catch (err) {
          updateJsonStatus();
          toast(`Invalid JSON: ${err.message}`, true);
        }
      });
      $("#socaLoadSample", v)?.addEventListener("click", () => {
        const ta = $("#socaRaw", v);
        if (!ta) return;
        ta.value = SAMPLE_JSON;
        st.raw = SAMPLE_JSON;
        updateJsonStatus();
      });
      updateJsonStatus();
      $("#socaManF", v)?.addEventListener("submit", e => {
        e.preventDefault();
        st.raw = $("#socaRaw", v).value;
        if (!st.raw.trim()) return toast(t("Paste a log or JSON alert first"), true);
        if ((st.raw.trim().startsWith("{") || st.raw.trim().startsWith("[")) && !updateJsonStatus()) {
          return toast("Fix JSON syntax errors before analyzing", true);
        }
        runAnalyze({ raw_log: st.raw });
      });
      $("#socaCopyPrompt", v)?.addEventListener("click", () => {
        const raw = $("#socaRaw", v)?.value || "";
        const txt = (queueData.prompt_template || "").replace("{{DATA_LOG_JSON_ATAU_TEKS}}", raw || "<PASTE_LOG_HERE>");
        navigator.clipboard?.writeText(txt).then(() => toast(t("Prompt copied")));
      });
      renderResult();
    };

    const loadQueue = async () => {
      loadingQueue = true;
      newCritCount = 0;
      const p = new URLSearchParams({ hours: String(st.hours), category: st.category || "security", limit: "45" });
      if (st.q) p.set("q", st.q);
      queueData = await api(`/soc/analyst/queue?${p}`);
      knownCritIds = new Set((queueData.items || []).filter(x => x.severity === "critical").map(x => x.id));
      loadingQueue = false;
      if (st.event_id) {
        selId = st.event_id;
        st.event_id = null;
        st.tab = "queue";
      } else if ((!selId || !(queueData.items || []).some(x => x.id === selId)) && queueData.items?.length) {
        selId = queueData.items[0].id;
      } else if (!queueData.items?.length && !selId) {
        analysis = null;
      }
      renderPage();
      if (selId && st.tab === "queue") await runAnalyze({ event_id: selId });
    };

    const checkNewCritical = async () => {
      if (!v.isConnected || $(".modal") || loadingQueue) return;
      try {
        const p = new URLSearchParams({ hours: String(st.hours), category: st.category || "security", limit: "20" });
        const fresh = await api(`/soc/analyst/queue?${p}`);
        const freshCrits = (fresh.items || []).filter(x => x.severity === "critical" && !knownCritIds.has(x.id));
        newCritCount = freshCrits.length;
        const pill = $("#socaNewPill", v);
        if (pill) {
          pill.hidden = newCritCount <= 0;
          if (newCritCount > 0) pill.textContent = `+${newCritCount} new critical · Refresh`;
        }
      } catch { }
    };

    await loadQueue();
    every(45, checkNewCritical);
  };
})();
