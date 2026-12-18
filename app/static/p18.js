/* SOC Monitoring Dashboard: Palo Alto Panorama SIEM & Real-Time Threat Telemetry */
(() => {
  const SOC_WORLD_PATHS = [
    /* Stylized continents in equirectangular projection (viewBox 0 0 360 180: x=lon+180, y=90-lat) */
    "M22 28L55 20L88 24L118 35L110 50L95 58L88 70L76 74L68 65L55 58L44 48L28 44Z", // North America
    "M98 78L116 82L134 98L130 120L118 142L108 148L102 132L96 106L94 88Z", // South America
    "M170 28L192 22L210 26L215 38L204 46L190 48L178 44L168 38Z", // Europe
    "M168 54L194 52L214 62L222 80L214 106L202 128L190 126L182 104L172 86L164 68Z", // Africa
    "M212 22L252 18L298 22L326 30L322 46L306 58L296 72L284 78L272 72L262 84L250 76L238 66L222 60L212 46Z", // Asia
    "M278 88L294 88L310 94L306 100L288 98L276 94Z", // Maritime SE Asia / Indonesia
    "M292 108L322 106L334 122L326 138L306 136L290 124Z", // Australia
  ];
  const worldProj = (lat, lon) => [Math.max(6, Math.min(354, lon + 180)), Math.max(8, Math.min(172, 90 - lat))];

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

  const trendChartSvg = trends => {
    const W = 720, H = 205, pl = 44, pr = 14, pt = 14, pb = 26;
    const series = [
      { key: "critical", label: "Critical", color: "#ef4444" },
      { key: "high", label: "High", color: "#f97316" },
      { key: "medium", label: "Medium", color: "#eab308" },
      { key: "low", label: "Low", color: "#38bdf8" },
    ];
    if (!trends || !trends.length) {
      return raw(`<div class="soc-empty-chart">${esc(t("No trend telemetry in this time range yet"))}</div>`);
    }
    const ptsList = trends.length === 1 ? [trends[0], trends[0]] : trends;
    const maxY = Math.max(4, ...ptsList.flatMap(r => [r.critical || 0, r.high || 0, r.medium || 0, r.low || 0]));
    const xAt = i => pl + (i / (ptsList.length - 1)) * (W - pl - pr);
    const yAt = v => pt + (1 - v / maxY) * (H - pt - pb);

    const grid = [0, 0.25, 0.5, 0.75, 1].map(f => {
      const y = (pt + (1 - f) * (H - pt - pb)).toFixed(1);
      const valTxt = fmtCompact(Math.round(maxY * f));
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
      const gid = `socTrG${si}`;
      defs.push(`<linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${s.color}" stop-opacity=".28"/><stop offset="100%" stop-color="${s.color}" stop-opacity="0"/></linearGradient>`);
      const coords = ptsList.map((r, i) => [xAt(i), yAt(r[s.key] || 0), r[s.key] || 0]);
      const dLine = coords.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
      const dArea = `${dLine} L${coords.at(-1)[0].toFixed(1)} ${(H - pb).toFixed(1)} L${coords[0][0].toFixed(1)} ${(H - pb).toFixed(1)} Z`;
      let peakIdx = 0;
      coords.forEach((p, i) => { if (p[2] > coords[peakIdx][2]) peakIdx = i });
      const pk = coords[peakIdx];
      layers.push(`<path d="${dArea}" fill="url(#${gid})"/>
        <path d="${dLine}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
        ${pk[2] > 0 ? `<circle cx="${pk[0].toFixed(1)}" cy="${pk[1].toFixed(1)}" r="3.6" fill="var(--soc-card)" stroke="${s.color}" stroke-width="2"/>` : ""}`);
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

  const threatMapSvg = geo => {
    const target = worldProj(-2.5, 118.0); // Indonesia HQ target
    const land = SOC_WORLD_PATHS.map(d => `<path d="${d}" class="soc-wland"/>`).join("");
    const maxN = Math.max(1, ...(geo || []).map(g => g.n));
    const arcs = (geo || []).slice(0, 7).map((g, i) => {
      const [sx, sy] = worldProj(g.lat, g.lon);
      const mx = (sx + target[0]) / 2, my = Math.min(sy, target[1]) - Math.max(14, Math.hypot(target[0] - sx, target[1] - sy) * 0.22);
      const col = i === 0 ? "#ef4444" : i < 3 ? "#f97316" : "#fbbf24";
      const r = 2.6 + (g.n / maxN) * 3.2;
      return `<path d="M${sx.toFixed(1)} ${sy.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${target[0].toFixed(1)} ${target[1].toFixed(1)}" class="soc-arc" stroke="${col}"/>
        <circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="${(r + 3.5).toFixed(1)}" fill="${col}" opacity=".22"/>
        <circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="${r.toFixed(1)}" fill="${col}"/>`;
    }).join("");
    return raw(`<svg class="soc-wmap" viewBox="0 0 360 175" preserveAspectRatio="xMidYMid meet">
      ${land}${arcs}
      <circle cx="${target[0].toFixed(1)}" cy="${target[1].toFixed(1)}" r="4.5" fill="#10b981" opacity=".28"/>
      <circle cx="${target[0].toFixed(1)}" cy="${target[1].toFixed(1)}" r="2.2" fill="#10b981"/>
    </svg>`);
  };

  NODE.pages.soc = async v => {
    const f = NODE.F.soc ||= { hours: 24, host: "", zone: "", action: "", q: "" };
    let autoRefresh = true, busy = false, lastData = null;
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
    };
    const toggleFs = async () => {
      if (isFs()) {
        shell.classList.remove("is-fs");
        if (document.fullscreenElement === shell) {
          try { await document.exitFullscreen() } catch { }
        }
        syncFsBtn();
      } else {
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
    };
    document.addEventListener("fullscreenchange", onFsChange);
    document.addEventListener("keydown", onKey);
    NODE.cleanup = () => {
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
          <label class="row sm"><input type="checkbox" name="verify_tls" style="width:auto;min-height:auto" ${r.verify_tls ? "checked" : ""}> ${t("Verify TLS certificate")}</label>
          <label class="row sm"><input type="checkbox" name="enabled" style="width:auto;min-height:auto" ${r.enabled ? "checked" : ""}> ${t("Enabled")}</label>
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
          ${ev.src_ip ? html`<button type="button" class="btn sm" id="seFltSrc">${t("Filter Source IP")}</button>` : ""}
          ${ev.app ? html`<button type="button" class="btn sm" id="seFltApp">${t("Filter App")}</button>` : ""}
          ${ev.observer ? html`<button type="button" class="btn sm" id="seFltHost">${t("Filter Host")}</button>` : ""}
          <button type="button" class="btn sm right" data-act="closeModal">${t("Close")}</button>
        </div>
      `);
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
                <button type="button" class="soc-link-btn" id="socAutoTg">${t("Auto-Refresh")}: <b>${autoRefresh ? "15s" : "OFF"}</b></button>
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
                <input id="socQ" value="${f.q || ""}" placeholder="KQL: panw.panos.action:* OR event.category:intrusion_detection" autocomplete="off">
                ${f.q || f.host || f.zone || f.action ? html`<button type="button" class="soc-kql-clr" id="socClr" title="${t("Clear filters")}">✕</button>` : ""}
              </div>
              <button class="btn sm pri" type="submit">${t("Search")}</button>
              <a class="btn sm" href="/api/soc/events?${qs()}&format=csv">${ic("dl")}CSV</a>
              ${isAdmin && !k.total_events ? html`<button type="button" class="btn sm" id="socDemoLoad">${t("Load Demo")}</button>` : ""}
              ${isAdmin && st.has_sample ? html`<button type="button" class="btn sm dng" id="socDemoClr">${t("Clear Demo")}</button>` : ""}
            </form>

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

            <section class="soc-row-mid">
              <div class="soc-card">
                <div class="soc-chd">
                  <h3>${t("THREAT & ALERT TRENDS BY SEVERITY")} (${t("LAST")} ${f.hours}H)</h3>
                  <div class="soc-legend">
                    <span><i style="background:#ef4444"></i>Critical</span>
                    <span><i style="background:#f97316"></i>High</span>
                    <span><i style="background:#eab308"></i>Medium</span>
                    <span><i style="background:#38bdf8"></i>Low</span>
                  </div>
                </div>
                <div class="soc-trend-wrap">${trendChartSvg(tr)}</div>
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

            <section class="soc-row-3">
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
                  <div class="soc-vpn-box">
                    <div class="soc-vpn-usr">
                      <div>
                        <div class="soc-vpn-big">${num(d.vpn.active_users)}</div>
                        <div class="sm mute">${t("Active VPN Users")}</div>
                      </div>
                      <div class="soc-vpn-ico">${ic("users")}</div>
                    </div>
                  </div>
                  <div class="soc-vpn-box">
                    <div class="sm mute" style="margin-bottom:4px">${t("VPN Tunnel Status")}</div>
                    ${sparkSvg(vpnSpark, "#10b981", 36)}
                  </div>
                  <div class="soc-vpn-box">
                    <div class="sm mute" style="margin-bottom:6px">${t("Sessions Indicators")}</div>
                    <div class="soc-ind-row"><div class="soc-ind-bar"><i class="g" style="width:${Math.round(((d.vpn.tunnels_up || 0) / totTunnels) * 100)}%"></i></div><span class="mono sm"><b style="color:#10b981">●</b> ${d.vpn.tunnels_up}</span></div>
                    <div class="soc-ind-row"><div class="soc-ind-bar"><i class="b" style="width:${Math.round(((d.vpn.tunnels_fail || 0) / totTunnels) * 100)}%"></i></div><span class="mono sm"><b style="color:#f97316">▸</b> ${d.vpn.tunnels_fail}</span></div>
                  </div>
                  <div class="soc-vpn-box">
                    <div class="sm mute" style="margin-bottom:4px">${t("Failed Authentication Trend")}</div>
                    ${sparkSvg(authSpark, "#eab308", 36)}
                  </div>
                </div>
              </div>

              <div class="soc-card">
                <div class="soc-chd"><h3>${t("GEOIP THREAT MAP")}</h3></div>
                <div class="soc-geo-wrap">
                  ${threatMapSvg(d.geo)}
                  <div class="soc-geo-list">
                    ${(d.geo || []).length ? d.geo.slice(0, 5).map((g, i) => html`
                      <div class="soc-geo-item click" data-kq="country:${g.country}">
                        <span>${i + 1}. ${g.country}</span>
                        <b class="mono">(${g.pct}%)</b>
                      </div>`) : html`<div class="sm mute">${t("No GeoIP threat sources")}</div>`}
                  </div>
                </div>
              </div>
            </section>

            <section class="soc-card soc-triage">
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
        $("#socHours", v).onchange = e => { f.hours = +e.target.value; draw(true) };
        $("#socHost", v).onchange = e => { f.host = e.target.value; draw(true) };
        $("#socZone", v).onchange = e => { f.zone = e.target.value; draw(true) };
        $("#socAct", v).onchange = e => { f.action = e.target.value; draw(true) };
        $("#socFltForm", v).onsubmit = e => { e.preventDefault(); f.q = $("#socQ", v).value.trim(); draw(true) };
        $("#socClr", v)?.addEventListener("click", () => { Object.assign(f, { host: "", zone: "", action: "", q: "" }); draw(true) });
        $("#socAutoTg", v).onclick = () => { autoRefresh = !autoRefresh; $("#socAutoTg b", v).textContent = autoRefresh ? "15s" : "OFF" };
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
      } catch (err) {
        if (!lastData) throw err;
      } finally {
        busy = false;
      }
    };

    await draw(true);
    every(15, async () => { if (autoRefresh && !$(".modal")) await draw(false) });
  };
})();
