/* SOC Monitoring Dashboard: Palo Alto Panorama Command Center & Threat Analyst L2 */
(() => {
  const fmtCompact = n => {
    n = Number(n || 0);
    if (n >= 1_000_000) return (n / 1_000_000).toFixed(2) + "M";
    if (n >= 10_000) return (n / 1_000).toFixed(1) + "K";
    return num(n);
  };

  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, informational: 4 };
  const sevRank = s => SEV_ORDER[(s || "low").toLowerCase()] ?? 4;
  const sevNorm = s => {
    const v = (s || "low").toLowerCase();
    return v === "critical" || v === "high" || v === "medium" ? v : "low";
  };
  const SEV_META = {
    critical: { label: "Critical", color: "var(--red)", bg: "color-mix(in srgb,var(--red) 15%,transparent)" },
    high: { label: "High", color: "var(--orange)", bg: "color-mix(in srgb,var(--orange) 14%,transparent)" },
    medium: { label: "Medium", color: "var(--amber)", bg: "color-mix(in srgb,var(--amber) 14%,transparent)" },
    low: { label: "Low", color: "var(--cyan)", bg: "color-mix(in srgb,var(--cyan) 12%,transparent)" },
  };
  const triageLbl = s => s === "escalated" ? "Escalated" : s === "reviewed" ? "Resolved" : s === "false_positive" ? "False Pos" : "New";

  const calcEventScore = r => {
    const s = sevNorm(r.severity);
    let base = s === "critical" ? 91 : s === "high" ? 74 : s === "medium" ? 54 : 30;
    const act = (r.action || "").toLowerCase();
    if (/allow|alert/.test(act) && (s === "critical" || s === "high")) base += 6;
    else if (/fail/.test(act)) base += 3;
    const seed = ((r.id || 0) * 7 + (r.threat_name || r.rule || "").length * 3) % 7;
    return Math.min(99, Math.max(15, base + seed - 2));
  };

  const sortFeedEvents = (list, prioFirst = true, sevFilter = "all") => {
    let arr = (list || []).slice();
    if (sevFilter && sevFilter !== "all") {
      arr = arr.filter(r => sevNorm(r.severity) === sevFilter);
    }
    arr.sort((a, b) => {
      if (prioFirst) {
        const dr = sevRank(a.severity) - sevRank(b.severity);
        if (dr !== 0) return dr;
      }
      return new Date(b.ts).getTime() - new Date(a.ts).getTime();
    });
    return arr;
  };

  const buildIsoHeroSvg = (topFws = []) => {
    const W = 1400, H = 400, s = 34, c = Math.cos(Math.PI / 6), n = Math.sin(Math.PI / 6), ox = 820, oy = -120;
    const P = (x, y, z = 0) => [ox + (x - y) * c * s, oy + (x + y) * n * s - z];
    const parts = [];
    for (let i = -6; i <= 22; i += 3) {
      let a = P(i, -6), b = P(i, 24);
      parts.push(`<line x1="${a[0].toFixed(1)}" y1="${a[1].toFixed(1)}" x2="${b[0].toFixed(1)}" y2="${b[1].toFixed(1)}" stroke="var(--soc-iso-road,#2c2c2c)" stroke-width="14"/>`);
      a = P(-6, i); b = P(24, i);
      parts.push(`<line x1="${a[0].toFixed(1)}" y1="${a[1].toFixed(1)}" x2="${b[0].toFixed(1)}" y2="${b[1].toFixed(1)}" stroke="var(--soc-iso-road,#2c2c2c)" stroke-width="14"/>`);
    }
    for (let i = -6; i <= 22; i += 3) {
      let a = P(i, -6), b = P(i, 24);
      parts.push(`<line x1="${a[0].toFixed(1)}" y1="${a[1].toFixed(1)}" x2="${b[0].toFixed(1)}" y2="${b[1].toFixed(1)}" stroke="var(--soc-iso-dash,#3a3a3a)" stroke-width="1" stroke-dasharray="4 6"/>`);
      a = P(-6, i); b = P(24, i);
      parts.push(`<line x1="${a[0].toFixed(1)}" y1="${a[1].toFixed(1)}" x2="${b[0].toFixed(1)}" y2="${b[1].toFixed(1)}" stroke="var(--soc-iso-dash,#3a3a3a)" stroke-width="1" stroke-dasharray="4 6"/>`);
    }
    let seed = 7;
    const rnd = () => (seed = (seed * 9301 + 49297) % 233280) / 233280;
    const blds = [];
    for (let gx = -6; gx < 21; gx += 3) {
      for (let gy = -6; gy < 21; gy += 3) {
        const cnt = 1 + Math.floor(rnd() * 3);
        for (let k = 0; k < cnt; k++) {
          const w = 0.8 + rnd() * 1.0, d = 0.8 + rnd() * 1.0;
          const x = gx + 0.4 + rnd() * (2.2 - w), y = gy + 0.4 + rnd() * (2.2 - d);
          blds.push({ x, y, w, d, h: 20 + Math.pow(rnd(), 2) * 170 });
        }
      }
    }
    blds.push({ x: 9.5, y: 6.5, w: 1.4, d: 1.4, h: 190, hl: true });
    blds.sort((a, b) => (a.x + a.y) - (b.x + b.y));
    const pt = arr => arr.map(p => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
    blds.forEach(b => {
      const { x, y, w, d, h } = b;
      const st = b.hl ? "var(--soc-lime,#d9f564)" : "var(--soc-iso-edge,#6b6b6b)", sw = b.hl ? 2 : 0.8;
      parts.push(`<polygon points="${pt([P(x, y + d), P(x + w, y + d), P(x + w, y + d, h), P(x, y + d, h)])}" fill="var(--soc-iso-f1,#1c1c1c)" stroke="${st}" stroke-width="${sw}"/>`);
      parts.push(`<polygon points="${pt([P(x + w, y), P(x + w, y + d), P(x + w, y + d, h), P(x + w, y, h)])}" fill="var(--soc-iso-f2,#232323)" stroke="${st}" stroke-width="${sw}"/>`);
      parts.push(`<polygon points="${pt([P(x, y, h), P(x + w, y, h), P(x + w, y + d, h), P(x, y + d, h)])}" fill="var(--soc-iso-f3,#2b2b2b)" stroke="${st}" stroke-width="${sw}"/>`);
      if (!b.hl && h > 80) {
        for (let z = 16; z < h - 6; z += 14) {
          const a = P(x + w, y + 0.1, z), e = P(x + w, y + d - 0.1, z);
          parts.push(`<line x1="${a[0].toFixed(1)}" y1="${a[1].toFixed(1)}" x2="${e[0].toFixed(1)}" y2="${e[1].toFixed(1)}" stroke="var(--soc-iso-win,#333)" stroke-width="0.6"/>`);
        }
      }
    });
    const slots = [
      { x: 10.9, y: 7.9, z: 120, lime: true, dashed: false, fb: "PA-Series · Primary DC · Active" },
      { x: 2.0, y: 0.0, z: 150, lime: false, dashed: true, fb: "Edge Firewall · Standby" },
      { x: 16.0, y: 2.0, z: 110, lime: false, dashed: true, fb: "Branch Gateway · Monitored" },
    ];
    slots.forEach((sl, idx) => {
      const fw = topFws[idx];
      let text = sl.fb;
      if (fw) {
        const loc = fw.branch ? ` · ${fw.branch}` : "";
        const metric = fw.crit > 0 ? `${fmtCompact(fw.crit)} crit` : `${fmtCompact(fw.n)} ev`;
        text = `${fw.observer}${loc} · ${metric}`;
      }
      if (text.length > 36) text = text.slice(0, 35) + "…";
      const [px, py] = P(sl.x, sl.y, sl.z);
      const wTxt = Math.max(120, text.length * 7.2 + 38);
      parts.push(`<g>
        <rect x="${px.toFixed(1)}" y="${(py - 17).toFixed(1)}" width="${wTxt.toFixed(1)}" height="34" rx="17" fill="var(--soc-iso-lbl,rgba(30,30,30,.86))" stroke="${sl.dashed ? "#888" : "rgba(255,255,255,.16)"}" ${sl.dashed ? 'stroke-dasharray="5 4"' : ""}/>
        <circle cx="${(px + 18).toFixed(1)}" cy="${py.toFixed(1)}" r="4" fill="${sl.lime ? "var(--teal)" : "#cfcfcf"}"/>
        <text x="${(px + 30).toFixed(1)}" y="${(py + 4.5).toFixed(1)}" fill="var(--soc-iso-txt,#e5e5e5)" font-size="12.5" font-family="var(--f-body)">${esc(text)}</text>
      </g>`);
    });
    return raw(`<svg class="soc-iso-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid slice" aria-hidden="true">${parts.join("")}</svg>`);
  };

  const trendBarsHtml = (trends, hiddenSet = new Set(), logScale = false) => {
    if (!trends || !trends.length) {
      return raw(`<div class="soc-empty-sm">${esc(t("No trend telemetry in this time range yet"))}</div>`);
    }
    const keys = ["critical", "high", "medium", "low"].filter(k => !hiddenSet.has(k));
    if (!keys.length) {
      return raw(`<div class="soc-empty-sm">${esc(t("All severity series hidden — click a severity to show"))}</div>`);
    }
    // Downsample to at most 28 crisp pill bars if too many buckets
    let buckets = trends;
    if (buckets.length > 28) {
      const step = Math.ceil(buckets.length / 28);
      const merged = [];
      for (let i = 0; i < buckets.length; i += step) {
        const chunk = buckets.slice(i, i + step);
        merged.push({
          t: chunk[0].t,
          critical: chunk.reduce((a, x) => a + (x.critical || 0), 0),
          high: chunk.reduce((a, x) => a + (x.high || 0), 0),
          medium: chunk.reduce((a, x) => a + (x.medium || 0), 0),
          low: chunk.reduce((a, x) => a + (x.low || 0), 0),
        });
      }
      buckets = merged;
    }
    const vals = buckets.map(r => keys.reduce((a, k) => a + (r[k] || 0), 0));
    const maxV = Math.max(1, ...vals);
    const logMax = Math.log10(maxV + 1);
    const bars = buckets.map((r, i) => {
      const v = vals[i];
      const frac = v <= 0 ? 0.06 : logScale ? (Math.log10(v + 1) / Math.max(0.001, logMax)) : (v / maxV);
      const pct = Math.max(6, Math.min(100, Math.round(frac * 100)));
      const hasCrit = !hiddenSet.has("critical") && (r.critical || 0) > 0;
      const hasHigh = !hiddenSet.has("high") && (r.high || 0) > 0;
      const hasMed = !hiddenSet.has("medium") && (r.medium || 0) > 0;
      const col = v <= 0
        ? "var(--soc-bar-bg,#2a2a2a)"
        : hasCrit ? "var(--red)"
        : hasHigh ? `rgba(217,245,100,${(0.45 + 0.55 * (i / Math.max(1, buckets.length - 1))).toFixed(2)})`
        : hasMed ? "var(--amber)" : "var(--cyan)";
      const tm = new Date(r.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
      const tip = `${tm} · Total: ${num(v)} (Crit ${num(r.critical || 0)}, High ${num(r.high || 0)}, Med ${num(r.medium || 0)}, Low ${num(r.low || 0)})`;
      return `<div class="soc-tbar" title="${esc(tip)}" style="height:${pct}%;background:${col}"></div>`;
    }).join("");
    const tickIdxs = [0, 0.25, 0.5, 0.75, 1].map(f => Math.min(buckets.length - 1, Math.round(f * (buckets.length - 1))));
    const ticks = tickIdxs.map(idx => {
      const lbl = new Date(buckets[idx].t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
      return `<span>${lbl}</span>`;
    }).join("");
    return raw(`<div class="soc-tbars">${bars}</div><div class="soc-taxes mono">${ticks}</div>`);
  };

  const trendSvgTvHtml = (trends, hiddenSet = new Set(), logScale = false, hours = 24, idPrefix = "socTv") => {
    const emptyBox = msg => ({
      peak: "No data",
      body: raw(`<div class="soc-tv-chart-box"><div class="soc-empty-sm" style="margin:auto">${esc(msg)}</div></div>`),
    });
    if (!trends || !trends.length) return emptyBox(t("No trend telemetry in this time range yet"));
    const keys = ["critical", "high", "medium", "low"].filter(k => !hiddenSet.has(k));
    if (!keys.length) return emptyBox(t("All severity series hidden — click a severity to show"));

    let buckets = trends;
    if (buckets.length > 8) {
      const step = Math.ceil(buckets.length / 8);
      const merged = [];
      for (let i = 0; i < buckets.length; i += step) {
        const chunk = buckets.slice(i, i + step);
        merged.push({
          t: chunk[chunk.length - 1].t,
          critical: chunk.reduce((a, x) => a + (x.critical || 0), 0),
          high: chunk.reduce((a, x) => a + (x.high || 0), 0),
          medium: chunk.reduce((a, x) => a + (x.medium || 0), 0),
          low: chunk.reduce((a, x) => a + (x.low || 0), 0),
        });
      }
      buckets = merged;
    }
    const vals = buckets.map(r => keys.reduce((a, k) => a + (r[k] || 0), 0));
    const maxRaw = Math.max(1, ...vals);
    const peakIdx = vals.indexOf(maxRaw);
    const peakTm = new Date(buckets[peakIdx].t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
    const avgVal = Math.round(vals.reduce((a, b) => a + b, 0) / Math.max(1, vals.length));
    const niceStep = v => {
      const p = Math.pow(10, Math.floor(Math.log10(Math.max(1, v))));
      const f = v / p;
      return (f <= 1.2 ? 1.2 : f <= 1.6 ? 1.6 : f <= 2 ? 2 : f <= 2.4 ? 2.4 : f <= 3 ? 3 : f <= 4 ? 4 : f <= 5 ? 5 : f <= 6 ? 6 : f <= 8 ? 8 : 10) * p;
    };
    const yMax = Math.max(4, niceStep(maxRaw * 1.1));
    const fmtY = v => v >= 1_000_000 ? (v / 1_000_000).toFixed(1) + "M" : v >= 1000 ? (v / 1000).toFixed(v % 1000 === 0 ? 0 : 1) + "k" : String(Math.round(v));

    const W = 400, plotTop = 36, plotBot = 332, plotH = plotBot - plotTop, plotL = 44, plotR = 388;
    const gridLines = [0, 0.25, 0.5, 0.75, 1].map(frac => {
      const y = plotBot - frac * plotH;
      const val = yMax * frac;
      const line = frac === 0
        ? `<line x1="${plotL}" y1="${y.toFixed(1)}" x2="${plotR}" y2="${y.toFixed(1)}" stroke="var(--line)" stroke-width="1.2"/>`
        : `<line x1="${plotL}" y1="${y.toFixed(1)}" x2="${plotR}" y2="${y.toFixed(1)}" stroke="var(--line)" stroke-width="1" stroke-dasharray="4 4"/>`;
      return `${line}<text x="${plotL - 8}" y="${(y + 4).toFixed(1)}" fill="var(--mute)" font-size="11.5" font-family="ui-monospace,monospace" text-anchor="end">${fmtY(val)}</text>`;
    }).join("");

    const n = buckets.length;
    const slotW = (plotR - plotL - 16) / Math.max(1, n);
    const barW = Math.min(44, Math.max(18, Math.floor(slotW * 0.62)));
    const logMax = Math.log10(yMax + 1);
    const barsSvg = buckets.map((r, i) => {
      const v = vals[i];
      const frac = v <= 0 ? 0 : logScale ? (Math.log10(v + 1) / Math.max(0.001, logMax)) : (v / yMax);
      const h = v <= 0 ? 4 : Math.max(8, Math.round(frac * plotH));
      const x = plotL + 8 + i * slotW + (slotW - barW) / 2;
      const y = plotBot - h;
      const cx = x + barW / 2;
      const hasCrit = !hiddenSet.has("critical") && (r.critical || 0) > 0;
      const isPeak = i === peakIdx && v > 0;
      const fill = v <= 0 ? "var(--bg3)"
        : hasCrit ? `url(#${idPrefix}BarCrit)`
        : isPeak ? `url(#${idPrefix}BarPeak)`
        : frac >= 0.55 ? `url(#${idPrefix}BarMid)` : `url(#${idPrefix}BarLow)`;
      const lblCol = hasCrit ? "var(--red)" : isPeak ? "var(--teal)" : frac >= 0.55 ? "var(--teal)" : "var(--mute)";
      const tm = new Date(r.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
      const tip = `${tm} · Total: ${num(v)} (Crit ${num(r.critical || 0)}, High ${num(r.high || 0)}, Med ${num(r.medium || 0)}, Low ${num(r.low || 0)})`;
      return `<g class="soc-tv-bgrp"><title>${esc(tip)}</title>
        <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW}" height="${h}" rx="8" fill="${fill}" class="soc-tv-brect"/>
        <text x="${cx.toFixed(1)}" y="${Math.max(18, y - 9).toFixed(1)}" fill="${lblCol}" font-size="${isPeak ? 12.5 : 11.5}" font-weight="${isPeak ? 700 : 600}" text-anchor="middle" font-family="ui-monospace,monospace">${fmtCompact(v)}</text>
        <text x="${cx.toFixed(1)}" y="356" fill="${isPeak ? "#ffffff" : "var(--mute)"}" font-size="11.5" font-weight="${isPeak ? 600 : 400}" text-anchor="middle" font-family="ui-monospace,monospace">${tm}</text>
      </g>`;
    }).join("");

    const bucketHrs = Math.max(1, Math.round(hours / Math.max(1, n)));
    return {
      peak: `Peak ${num(maxRaw)} · ${peakTm}`,
      body: raw(`<div class="soc-tv-chart-box">
        <svg viewBox="0 0 ${W} 372" class="soc-tv-chart-svg" preserveAspectRatio="xMidYMid meet">
          <defs>
            <linearGradient id="${idPrefix}BarPeak" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" style="stop-color:var(--teal)"/><stop offset="100%" style="stop-color:var(--teal)"/></linearGradient>
            <linearGradient id="${idPrefix}BarMid" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" style="stop-color:color-mix(in srgb,var(--teal) 70%,var(--bg3))"/><stop offset="100%" style="stop-color:color-mix(in srgb,var(--teal) 70%,var(--bg3))"/></linearGradient>
            <linearGradient id="${idPrefix}BarLow" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" style="stop-color:color-mix(in srgb,var(--teal) 42%,var(--bg3))"/><stop offset="100%" style="stop-color:color-mix(in srgb,var(--teal) 42%,var(--bg3))"/></linearGradient>
            <linearGradient id="${idPrefix}BarCrit" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" style="stop-color:var(--red)"/><stop offset="100%" style="stop-color:var(--red)"/></linearGradient>
          </defs>
          ${gridLines}
          ${barsSvg}
        </svg>
        <div class="soc-tv-chart-foot">
          <span>Window: Last ${hours}h (${bucketHrs}h buckets)</span>
          <span class="mono">Avg: ${num(avgVal)} / bucket</span>
        </div>
      </div>`),
    };
  };

  NODE.pages.soc = async v => {
    const f = NODE.F.soc = Object.assign({ hours: 24, site: "", host: "", zone: "", action: "", q: "" }, NODE.F.soc || {});
    const savedRef = lsGet("node.soc.refresh");
    let refreshSec = savedRef != null && !isNaN(+savedRef) ? +savedRef : 30;
    let countdownSec = refreshSec;
    let busy = false, lastData = null, lastSyncStr = "--:--:-- WIB";
    const REFRESH_OPTS = [[0, "Off"], [5, "5s"], [15, "15s"], [30, "30s"], [60, "1m"], [300, "5m"]];
    let cdTimer = null;
    const startCountdown = () => {
      clearInterval(cdTimer);
      cdTimer = null;
      countdownSec = refreshSec;
      const cdEl = $("#socCd", shell);
      if (cdEl) cdEl.textContent = refreshSec === 0 ? "OFF" : `${countdownSec}s`;
      if (refreshSec > 0) {
        cdTimer = setInterval(async () => {
          if (document.hidden || $(".modal") || !v.isConnected) return;
          countdownSec--;
          if (countdownSec <= 0) {
            countdownSec = refreshSec;
            await draw(false);
          }
          const el = $("#socCd", shell);
          if (el) el.textContent = `${countdownSec}s`;
        }, 1000);
      }
    };
    const savedSlideDur = +(lsGet("node.soc.slidedur") || 20);
    let slideIdx = 0, slideAuto = true, slideTimer = null, slideDurSec = [10, 15, 20, 30].includes(savedSlideDur) ? savedSlideDur : 20, slideElapsedMs = 0, slideHover = false;
    let trendLogScale = lsGet("node.soc.logscale") === "1";
    let feedPrioFirst = lsGet("node.soc.prio") !== "0"; // Prioritize Critical & High at top by default
    let feedSevFilter = "all"; // "all" | "critical" | "high" | "medium" | "low"
    let extraFeedRows = [];
    let feedOffset = 0;
    let feedHasMore = true;
    let lastQsKey = "";
    const trendHidden = new Set();
    const SLIDES = [
      { id: 0, label: "Dashboard Overview" },
      { id: 1, label: "Live Threat Feed" },
    ];
    const isAdmin = S.user?.role === "admin";
    const canOpNow = S.user && S.user.role !== "viewer";
    let clockTimer = null;
    let iqItems = [];
    let iqLoading = true;
    let drawSeq = 0;

    v.innerHTML = `<div class="soc-shell soc-neo" id="socShell"><div class="skel-wrap"><div class="skel-row"><div class="skel" style="height:78px"></div><div class="skel" style="height:78px"></div><div class="skel" style="height:78px"></div><div class="skel" style="height:78px"></div></div><div class="skel" style="height:260px"></div></div></div>`;
    const shell = $("#socShell", v);

    const startClock = () => {
      clearInterval(clockTimer);
      clockTimer = setInterval(() => {
        if (!v.isConnected) return;
        const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
        $$(".soc-live-clk", shell).forEach(el => { el.textContent = now });
      }, 1000);
    };

    const openModalFs = content => {
      const m = modal(content);
      if (document.fullscreenElement) document.fullscreenElement.append(m);
      return m;
    };
    const openDrawerFs = content => {
      const m = drawer(content);
      if (document.fullscreenElement) document.fullscreenElement.append(m);
      return m;
    };

    const isFs = () => document.fullscreenElement === shell || shell.classList.contains("is-fs");
    const updateSlideProg = () => {
      const bar = $("#socSlideProg", shell);
      if (bar) bar.style.width = `${Math.min(100, Math.max(0, 100 - (slideElapsedMs / (slideDurSec * 1000)) * 100)).toFixed(1)}%`;
      const ind = $("#socSlideInd", shell);
      if (ind) ind.textContent = `Slide ${slideIdx + 1} / ${SLIDES.length}`;
      const pbd = $("#socPauseBd", shell);
      if (pbd) {
        pbd.hidden = false;
        pbd.className = "soc-tv-pause mono " + (!slideAuto ? "is-paused" : slideHover ? "is-hover" : "is-play");
        const pTxt = $("#socPauseTxt", pbd);
        if (pTxt) pTxt.textContent = !slideAuto ? "Paused" : slideHover ? "Paused on Hover" : "Auto Playing";
      }
      const tg = $("#socSlideTg", shell);
      const remSec = Math.max(1, Math.ceil((slideDurSec * 1000 - slideElapsedMs) / 1000));
      if (tg) tg.innerHTML = !slideAuto
        ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--orange)" stroke-width="2.2"><polygon points="6 4 20 12 6 20 6 4"/></svg><span>Auto: <b>OFF</b></span>`
        : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--teal)" stroke-width="2.2"><rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/></svg><span>Auto: <b>${remSec}s</b></span>`;
    };
    const fitTvSlide2Rows = () => {
      if (!isFs() || slideIdx !== 1) return;
      requestAnimationFrame(() => {
        const wrap = $(".soc-tv-slide2 .soc-tv-tw", shell);
        const tb = $("#socTbody", shell);
        if (!wrap || !tb) return;
        const rows = $$("tr[data-ei]", tb);
        if (!rows.length) return;
        rows.forEach(r => { r.hidden = false });
        const headH = $("thead", wrap)?.offsetHeight || 34;
        const availH = wrap.clientHeight - headH;
        const rowH = Math.max(28, rows[0].getBoundingClientRect().height || 36);
        const fit = Math.max(1, Math.floor(availH / rowH));
        rows.forEach((r, idx) => { r.hidden = idx >= fit });
        const pill = $("#socTvCntPill", shell);
        if (pill) {
          const total = lastData?._feedAll?.length ?? rows.length;
          pill.textContent = `${Math.min(rows.length, fit)} / ${total} Alerts`;
        }
      });
    };
    const applySlide = () => {
      slideElapsedMs = 0;
      shell.dataset.slide = String(slideIdx);
      $$("[data-sgo]", shell).forEach(b => b.classList.toggle("on", +b.dataset.sgo === slideIdx));
      updateSlideProg();
      fitTvSlide2Rows();
    };
    const startSlideTimer = () => {
      clearInterval(slideTimer);
      slideTimer = null;
      slideElapsedMs = 0;
      updateSlideProg();
      if (isFs() && slideAuto) {
        slideTimer = setInterval(() => {
          if (!document.hidden && !$(".modal") && isFs() && !slideHover) {
            slideElapsedMs += 200;
            if (slideElapsedMs >= slideDurSec * 1000) {
              slideIdx = (slideIdx + 1) % SLIDES.length;
              applySlide();
            } else {
              updateSlideProg();
            }
          }
        }, 200);
      }
    };
    const syncFsBtn = () => {
      const on = isFs();
      shell.classList.toggle("is-fs-active", on);
      const b = $("#socFsBtn", shell);
      if (b) {
        b.title = on ? "Exit TV Mode" : "TV Mode (Auto-Slide)";
        b.innerHTML = on
          ? `<svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg><span>Exit TV</span>`
          : `${ic("tv").s}<span>TV Mode</span>`;
      }
      applySlide();
      startSlideTimer();
    };
    const toggleFs = async (targetSlide = 0) => {
      if (isFs()) {
        shell.classList.remove("is-fs");
        if (document.fullscreenElement === shell) {
          try { await document.exitFullscreen() } catch { }
        }
        syncFsBtn();
      } else {
        slideIdx = typeof targetSlide === "number" ? targetSlide : 0;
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
    const onResize = () => fitTvSlide2Rows();
    const onKey = e => {
      if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
      if (e.key === "Escape" && shell.classList.contains("is-fs")) { shell.classList.remove("is-fs"); syncFsBtn() }
      else if ((e.key === "f" || e.key === "F") && !e.ctrlKey && !e.metaKey && !e.altKey && !$(".modal")) { e.preventDefault(); toggleFs(0) }
      else if (isFs() && !$(".modal") && e.key === "ArrowRight") { e.preventDefault(); slideIdx = (slideIdx + 1) % SLIDES.length; applySlide(); startSlideTimer() }
      else if (isFs() && !$(".modal") && e.key === "ArrowLeft") { e.preventDefault(); slideIdx = (slideIdx + SLIDES.length - 1) % SLIDES.length; applySlide(); startSlideTimer() }
      else if (isFs() && !$(".modal") && e.key === " ") { e.preventDefault(); slideAuto = !slideAuto; applySlide(); startSlideTimer() }
    };
    document.addEventListener("fullscreenchange", onFsChange);
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", onResize);
    NODE.cleanup = () => {
      clearInterval(slideTimer);
      clearInterval(cdTimer);
      clearInterval(clockTimer);
      document.removeEventListener("fullscreenchange", onFsChange);
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("resize", onResize);
      if (document.fullscreenElement === shell) { try { document.exitFullscreen() } catch { } }
    };

    const qs = () => `hours=${f.hours}&site=${encodeURIComponent(f.site || "")}&host=${encodeURIComponent(f.host || "")}&zone=${encodeURIComponent(f.zone || "")}&action=${encodeURIComponent(f.action || "")}&q=${encodeURIComponent(f.q || "")}`;

    const openPanoramaModal = async () => {
      if (!isAdmin) return toast(t("Admin access required to configure Panorama"), true);
      let cur = null;
      try {
        const list = await api("/integrations");
        cur = list.find(x => x.kind === "panorama") || null;
      } catch (er) {
        return fail(er);
      }
      const r = cur || { name: "Palo Alto Panorama", kind: "panorama", url: "https://", verify_tls: false, enabled: true, interval_min: 5, tz: "Asia/Jakarta", logs: ["threat", "traffic", "url", "globalprotect", "system", "config"] };
      const allLogs = ["threat", "traffic", "url", "globalprotect", "system", "config"];
      const m = openModalFs(html`
        <div class="row" style="margin-bottom:10px">
          <h3 style="margin:0">${t("Palo Alto Panorama SIEM Integration")}</h3>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        ${r.secret_error ? html`<div class="sm" style="margin:0 0 10px;padding:8px 12px;border-radius:8px;background:color-mix(in srgb,var(--amber) 14%,transparent);border:1px solid color-mix(in srgb,var(--amber) 40%,transparent);color:var(--amber)">⚠ ${t("Stored Panorama credentials could not be decrypted (APP_SECRET changed). Please re-enter Username/Password or API Key and click Save.")}</div>` : ""}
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

    const openKqlHelpModal = () => {
      const m = openModalFs(html`
        <div class="row" style="margin-bottom:10px">
          <h3 style="margin:0">${t("KQL Syntax Cheat-Sheet")}</h3>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        <p class="sm mute" style="margin:0 0 12px">Click any example query below to apply it immediately to Live Monitoring:</p>
        <div class="soc-kql-modal-list">
          ${[
            ["severity:critical", "Show all Critical threat alerts across all locations"],
            ["severity:critical OR severity:high", "Filter Critical and High severity security events"],
            ["action:allow AND severity:high", "Find High severity events that were allowed through"],
            ["action:deny OR action:drop OR action:reset-both", "Show all blocked, dropped, and reset sessions"],
            ["app:globalprotect", "Filter GlobalProtect VPN & portal activity"],
            ["event.category:intrusion_detection", "Show Threat & URL Filtering detections only"],
            ["zone:INTERNET", "Filter traffic originating from or targeting INTERNET zone"],
          ].map(([qExpr, desc]) => html`
            <button type="button" class="soc-kql-ex click" data-exq="${qExpr}">
              <code class="mono">${qExpr}</code>
              <span class="sm mute">${desc}</span>
            </button>`)}
        </div>
        <div class="sm mute mono" style="margin-top:12px">Supported fields: src, dst, app, severity, action, zone, country, user, rule, threat, category</div>
      `);
      $$("[data-exq]", m).forEach(b => b.onclick = () => { m.remove(); f.q = b.dataset.exq; draw(true) });
    };

    const openEventDrawer = ev => {
      if (!ev) return;
      const kqlStr = `severity:${ev.severity || "high"}${ev.src_ip ? ` AND src:${ev.src_ip}` : ""}${ev.app ? ` AND app:${ev.app}` : ""}`;
      const m = openDrawerFs(html`
        <div class="row" style="margin-bottom:14px">
          <div>
            <h3 style="margin:0">${t("Event Detail & Triage Analysis")}</h3>
            <div class="sm mute mono">${ev.id ? `#${ev.id} · ` : ""}${new Date(ev.ts).toLocaleString()}</div>
          </div>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        <div class="soc-drw-sig">
          <div class="row" style="justify-content:space-between;margin-bottom:6px">
            <span class="sm mute" style="text-transform:uppercase;letter-spacing:.05em;font-weight:700">Signature / Rule</span>
            <div class="row" style="gap:6px">
              <span class="soc-sev sev-${ev.severity}">${(ev.severity || "low").toUpperCase()}</span>
              <span class="soc-act act-${(ev.action || "").replace(/[^a-z-]/gi, "")}">${(ev.action || "-").toUpperCase()}</span>
            </div>
          </div>
          <div style="font-size:14.5px;font-weight:700;color:var(--ink);line-height:1.4">${ev.threat_name || ev.rule || "-"}</div>
          <div class="sm mute mono" style="margin-top:4px">${ev.log_type}${ev.subtype ? " · " + ev.subtype : ""}${ev.url_category ? " · " + ev.url_category : ""}</div>
        </div>
        <div class="soc-ev-grid" style="margin:12px 0">
          <div><span>Source IP</span><b class="mono">${ev.src_ip || "-"}${ev.src_port ? ":" + ev.src_port : ""}</b></div>
          <div><span>Destination IP</span><b class="mono" style="color:var(--cyan)">${ev.dst_ip || "-"}${ev.dst_port ? ":" + ev.dst_port : ""}</b></div>
          <div><span>Observer / Firewall</span><b class="mono">${ev.observer || "-"}</b></div>
          <div><span>Branch / Location</span><b>${ev.branch || "-"}</b></div>
          <div><span>Zones</span><b class="mono">${ev.src_zone || "—"} → ${ev.dst_zone || "—"}</b></div>
          <div><span>Application (App-ID)</span><b class="mono" style="color:var(--teal)">${ev.app || "-"}</b></div>
          <div><span>Triage Status</span><b>${(ev.triage_status || "open").replace("_", " ").toUpperCase()}</b></div>
          <div><span>Source Country</span><b>${ev.src_country || "-"}</b></div>
          <div><span>Matched Policy Rule</span><b class="mono">${ev.rule || "-"}</b></div>
          <div><span>User / Source</span><b class="mono">${ev.username || "-"} · ${ev.source || "-"}</b></div>
        </div>
        <div class="row" style="flex-wrap:wrap;gap:6px;margin-top:14px">
          ${ev.src_ip ? html`<button type="button" class="btn sm" id="seFltSrc">${t("Filter Source IP")}</button>` : ""}
          ${ev.app ? html`<button type="button" class="btn sm" id="seFltApp">${t("Filter App")}</button>` : ""}
          <button type="button" class="btn sm" id="seCopyKql">${ic("copy")}Copy KQL</button>
          ${ev.id ? html`<button type="button" class="btn sm dng right" id="seAnalyze">${ic("socana")}Escalate to Threat Analyst (L2)</button>` : ""}
        </div>
      `);
      $("#seAnalyze", m)?.addEventListener("click", () => {
        m.remove();
        if (document.fullscreenElement) { try { document.exitFullscreen() } catch { } }
        (NODE.F.socanalyst ||= {}).event_id = ev.id;
        location.hash = "#/socanalyst";
      });
      $("#seCopyKql", m)?.addEventListener("click", () => navigator.clipboard?.writeText(kqlStr).then(() => toast(`KQL copied: ${kqlStr}`)));
      $("#seFltSrc", m)?.addEventListener("click", () => { m.remove(); f.q = `src:${ev.src_ip}`; draw(true) });
      $("#seFltApp", m)?.addEventListener("click", () => { m.remove(); f.q = `app:${ev.app}`; draw(true) });
    };

    const openVpnDrawer = () => {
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
        </tr>`) : html`<tr><td colspan="6" class="empty">No active VPN users in this time range.</td></tr>`;
      };
      const m = openDrawerFs(html`
        <div class="row" style="margin-bottom:12px">
          <div>
            <h3 style="margin:0">Active VPN Users (GlobalProtect) · ${num(list.length)}</h3>
            <div class="sm mute">Live connected users whose latest session event is active (excluding logged-out sessions)</div>
          </div>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        <div class="row" style="margin-bottom:10px;gap:8px">
          <input id="socVpnQ" type="search" placeholder="Search username, Client IP, country, or gateway…" style="flex:1;min-height:32px;padding:4px 10px">
          <button type="button" class="btn sm" id="socVpnAllLogs">All GlobalProtect Logs</button>
        </div>
        <div class="tw" style="max-height:calc(100vh - 180px);overflow:auto">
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
    };

    const openFirewallsDrawer = async () => {
      const m = openDrawerFs(html`
        <div class="row" style="margin-bottom:12px">
          <div>
            <h3 style="margin:0">Firewall Telemetry Coverage (${f.hours}h)</h3>
            <div class="sm mute">Identify silent / non-reporting firewalls to close SOC visibility blind spots</div>
          </div>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        <div id="socFwBody"><div class="soca-empty"><i class="spin"></i><span>Loading firewall telemetry…</span></div></div>
      `);
      try {
        const res = await api(`/soc/firewalls?hours=${f.hours}`);
        const body = $("#socFwBody", m);
        if (!body) return;
        const rep = res.reporting || [], sil = res.silent || [];
        body.innerHTML = html`
          <div class="row" style="gap:10px;margin-bottom:12px;flex-wrap:wrap">
            <span class="soc-chip" style="color:var(--green);background:color-mix(in srgb,var(--green) 14%,transparent)">Reporting: ${num(rep.length)}</span>
            <span class="soc-chip" style="color:${sil.length ? "var(--orange)" : "var(--green)"};background:${sil.length ? "color-mix(in srgb,var(--orange) 14%,transparent)" : "color-mix(in srgb,var(--green) 14%,transparent)"}">Silent / No Logs: ${num(sil.length)}</span>
          </div>
          ${sil.length ? html`
            <h4 class="sm" style="margin:10px 0 6px;color:var(--orange)">Silent / Non-Reporting Firewalls (${sil.length})</h4>
            <div class="tw" style="max-height:240px;overflow:auto;margin-bottom:14px">
              <table class="soc-tab">
                <thead><tr><th>Device Name</th><th>Site</th><th>IP</th><th>Model</th><th>Status</th></tr></thead>
                <tbody>${sil.map(d => html`<tr>
                  <td><b>${d.name}</b></td>
                  <td>${d.site || "-"}</td>
                  <td class="mono">${d.ip || "-"}</td>
                  <td class="sm mute">${d.vendor || ""} ${d.model || ""}</td>
                  <td>${chip(d.status || "unknown")}</td>
                </tr>`)}</tbody>
              </table>
            </div>` : html`<div class="sm" style="margin-bottom:12px;color:var(--green)">✓ All enabled firewalls are actively reporting telemetry.</div>`}
          <h4 class="sm" style="margin:10px 0 6px;color:var(--green)">Actively Reporting (${rep.length})</h4>
          <div class="tw" style="max-height:280px;overflow:auto">
            <table class="soc-tab">
              <thead><tr><th>Observer / Firewall</th><th>Site</th><th>Events</th><th>Crit/High</th><th>Last Seen</th><th></th></tr></thead>
              <tbody>${rep.length ? rep.map(r => html`<tr>
                <td class="mono"><b>${r.observer}</b></td>
                <td>${r.site || "-"}</td>
                <td class="mono">${num(r.events_n)}</td>
                <td class="mono" style="color:${r.hi_n ? "var(--orange)" : "inherit"}">${num(r.hi_n)}</td>
                <td class="mono sm nowrap" title="${dt(r.last_seen)}">${ago(r.last_seen)}</td>
                <td><button type="button" class="btn sm" data-fwflt="${r.observer}">Filter</button></td>
              </tr>`) : html`<tr><td colspan="6" class="empty">No firewalls reporting in this window.</td></tr>`}</tbody>
            </table>
          </div>
        `.s;
        $$("[data-fwflt]", m).forEach(b => b.onclick = () => { m.remove(); f.host = b.dataset.fwflt; draw(true) });
      } catch (er) {
        const body = $("#socFwBody", m);
        if (body) body.innerHTML = `<div class="empty">${esc(er.message || String(er))}</div>`;
      }
    };

    const openEdlDrawer = async () => {
      const m = openDrawerFs(html`
        <div class="row" style="margin-bottom:12px">
          <div>
            <h3 style="margin:0">Panorama EDL Blocklist (External Dynamic List)</h3>
            <div class="sm mute">Manage blocked attacker IPs/CIDRs and connect directly to Palo Alto Panorama EDL</div>
          </div>
          <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
        </div>
        <div class="soc-syslog-hint" style="margin-bottom:12px">
          <div class="row" style="justify-content:space-between;gap:8px;flex-wrap:wrap">
            <div>
              <b>Panorama EDL Feed URL:</b>
              <div class="mono sm" style="margin-top:3px;color:var(--green)">${location.origin}/api/soc/edl/blocklist.txt</div>
              <div class="sm mute" style="margin-top:2px">Add <span class="mono">?auto_bf=1</span> to also include active brute-force IPs (≥10 failed auths / 24h)</div>
            </div>
            <button type="button" class="btn sm" id="socEdlCopyUrl">${ic("copy")}Copy URL</button>
          </div>
        </div>
        ${canOpNow ? html`
          <form id="socEdlForm" class="row" style="gap:8px;margin-bottom:12px;flex-wrap:wrap">
            <input name="ip" placeholder="IP or CIDR (e.g. 213.177.179.162)" required style="flex:1;min-width:170px;min-height:34px;padding:4px 10px" class="mono">
            <input name="reason" placeholder="Reason (e.g. GlobalProtect Brute-Force)" style="flex:1.4;min-width:180px;min-height:34px;padding:4px 10px">
            <select name="ttl_hours" style="min-height:34px;padding:4px 8px">
              <option value="0">Permanent</option>
              <option value="24">24 hours</option>
              <option value="168">7 days</option>
              <option value="720">30 days</option>
            </select>
            <button class="btn pri sm" type="submit">+ Add IP</button>
          </form>` : ""}
        <div id="socEdlList"><div class="soca-empty"><i class="spin"></i><span>Loading EDL…</span></div></div>
      `);
      $("#socEdlCopyUrl", m).onclick = () => navigator.clipboard?.writeText(`${location.origin}/api/soc/edl/blocklist.txt`).then(() => toast("EDL URL copied"));
      const loadEdl = async () => {
        try {
          const res = await api("/soc/edl");
          const items = res.items || [];
          const box = $("#socEdlList", m);
          if (!box) return;
          box.innerHTML = html`
            <div class="tw" style="max-height:calc(100vh - 300px);overflow:auto">
              <table class="soc-tab">
                <thead><tr><th>IP / CIDR</th><th>Reason</th><th>Added By</th><th>Added</th><th>Expires</th><th></th></tr></thead>
                <tbody>${items.length ? items.map(x => html`<tr>
                  <td class="mono"><b>${x.ip}</b></td>
                  <td>${x.reason || "-"}</td>
                  <td class="sm mute">${x.added_by || "-"}</td>
                  <td class="mono sm nowrap">${ago(x.added_at)}</td>
                  <td class="mono sm nowrap">${x.expires_at ? dt(x.expires_at) : "Permanent"}</td>
                  <td style="text-align:right">${canOpNow ? html`<button type="button" class="btn sm dng" data-edl-del="${x.ip}">Remove</button>` : ""}</td>
                </tr>`) : html`<tr><td colspan="6" class="empty">No IPs in Panorama EDL blocklist yet.</td></tr>`}</tbody>
              </table>
            </div>
          `.s;
          $$("[data-edl-del]", box).forEach(b => b.onclick = async () => {
            b.disabled = true;
            try { await api(`/soc/edl/${encodeURIComponent(b.dataset.edlDel)}`, { method: "DELETE" }); toast(`Removed ${b.dataset.edlDel}`); await loadEdl(); draw(true) } catch (er) { fail(er); b.disabled = false }
          });
        } catch (er) { fail(er) }
      };
      $("#socEdlForm", m)?.addEventListener("submit", async e => {
        e.preventDefault();
        const fd = new FormData(e.target);
        try {
          await post("/soc/edl", { ip: fd.get("ip"), reason: fd.get("reason"), ttl_hours: +fd.get("ttl_hours") || 0 });
          e.target.reset();
          toast("IP added to Panorama EDL Blocklist");
          await loadEdl();
          draw(true);
        } catch (er) { fail(er) }
      });
      await loadEdl();
    };

    const draw = async (force = false) => {
      if (busy && !force) return;
      busy = true;
      const mySeq = ++drawSeq;
      try {
        // Load Incident Queue asynchronously so it never blocks Live Monitoring dashboard rendering
        if (!iqItems.length) iqLoading = true;
        const qPromise = api(`/soc/analyst/queue?hours=${f.hours}&category=security&limit=30`)
          .then(res => res?.items || [])
          .catch(() => null);

        const d = await api(`/soc/dashboard?${qs()}`);
        if (!v.isConnected || mySeq !== drawSeq) return;
        lastData = d;
        const nowTime = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
        lastSyncStr = nowTime;
        countdownSec = refreshSec;
        const st = d.status, k = d.kpis, tr = d.trends || [];
        const vpnOkTotal = tr.reduce((a, x) => a + (x.vpn_ok || 0), 0);
        const vpnTotalAll = vpnOkTotal + (k.failed_auth || 0);
        const vpnSuccessPct = vpnTotalAll > 0 ? Math.round((vpnOkTotal / vpnTotalAll) * 1000) / 10 : 100;
        const maxApp = Math.max(1, ...(d.top_apps || []).map(a => a.n));
        const maxUrl = Math.max(1, ...(d.url_categories || []).map(u => u.n));
        const deniedPct = k.total_events > 0 ? ((k.denied / k.total_events) * 100).toFixed(1) : "0.0";
        const fwPct = st.firewalls_total > 0 ? Math.min(100, Math.round((st.firewalls_reporting / st.firewalls_total) * 100)) : 0;
        const stHealthTxt = st.state === "error" ? "Error" : st.health_pct >= 90 ? "Healthy" : st.state === "standby" ? "Standby" : "Degraded";
        const fmtDelta = v => v == null ? "" : `${v >= 0 ? "+" : ""}${v}%`;
        const topThr = d.top_threat || (d.recent?.[0] ? {
          name: d.recent[0].threat_name || d.recent[0].rule || "Active Threat",
          zone: d.recent[0].src_zone || d.recent[0].dst_zone || "untrust",
          severity: d.recent[0].severity || "critical",
          n: k.critical || k.threats || 0,
        } : { name: "No active critical threats", zone: "all", severity: "low", n: 0 });
        const topThrSev = SEV_META[sevNorm(topThr.severity)] || SEV_META.critical;

        const curQs = qs();
        if (curQs !== lastQsKey) {
          lastQsKey = curQs;
          extraFeedRows = [];
          feedOffset = 0;
          feedHasMore = true;
        }
        const baseRecent = d.recent || [];
        const seenIds = new Set(baseRecent.map(r => r.id));
        const allRecent = baseRecent.concat(extraFeedRows.filter(r => !seenIds.has(r.id)));
        lastData._feedAll = allRecent;
        const feedCounts = {
          all: allRecent.length,
          critical: allRecent.filter(r => sevNorm(r.severity) === "critical").length,
          high: allRecent.filter(r => sevNorm(r.severity) === "high").length,
          medium: allRecent.filter(r => sevNorm(r.severity) === "medium").length,
          low: allRecent.filter(r => sevNorm(r.severity) === "low").length,
        };
        const sortedSideFeed = sortFeedEvents(allRecent, feedPrioFirst, "all");
        const sortedTvFeed = sortFeedEvents(allRecent, feedPrioFirst, feedSevFilter);

        const activeChips = [];
        if (f.site) activeChips.push(["site", `Location: ${f.site}`]);
        if (f.host) activeChips.push(["host", `Host: ${f.host}`]);
        if (f.zone) activeChips.push(["zone", `Zone: ${f.zone}`]);
        if (f.action) activeChips.push(["action", `Action: ${f.action}`]);
        if (f.q) activeChips.push(["q", `KQL: ${f.q}`]);

        const renderAppRows = (limit = 5) => (d.top_apps || []).length
          ? d.top_apps.slice(0, limit).map((a, idx) => html`
            <div class="soc-bar-row click" data-kq="app:${a.app}" title="${a.app}: ${num(a.n)} events (${num(a.blocked)} blocked)">
              <span class="soc-bar-lbl">${a.app}</span>
              <div class="soc-bar-track"><i style="width:${Math.max(4, Math.round((a.n / maxApp) * 100))}%;background:${idx === 0 ? "var(--soc-teal)" : "var(--soc-bar-fg)"}"></i></div>
              <span class="soc-bar-val mono">${fmtCompact(a.n)}</span>
            </div>`)
          : html`<div class="soc-empty-sm">No App-ID telemetry</div>`;

        const renderUrlRows = (limit = 5) => (d.url_categories || []).length
          ? d.url_categories.slice(0, limit).map((u, idx) => html`
            <div class="soc-bar-row click" data-kq="url:${u.category}" title="${u.category}: ${num(u.n)} blocked">
              <span class="soc-bar-lbl">${u.category}</span>
              <div class="soc-bar-track"><i style="width:${Math.max(4, Math.round((u.n / maxUrl) * 100))}%;background:${idx === 0 ? "var(--soc-teal)" : "var(--soc-bar-fg)"}"></i></div>
              <span class="soc-bar-val mono">${fmtCompact(u.n)}</span>
            </div>`)
          : html`<div class="soc-empty-sm">No blocked URL categories</div>`;

        const renderKpiCards = () => html`
          <div class="soc-tile soc-kpi-neo click" data-kq="severity:critical OR severity:high">
            <div class="soc-kpi-hd">
              <svg viewBox="0 0 24 24"><path d="M3 17l6-6 4 4 8-8"/><path d="M14 7h7v7"/></svg>
              <span>Total Threat Alerts</span>
            </div>
            <div class="soc-kpi-val thin">${fmtCompact(k.threats)}</div>
            <div class="soc-kpi-sub">
              ${k.threats_delta != null ? html`<span style="color:var(--soc-lime)">${fmtDelta(k.threats_delta)}</span> · ` : ""}${num(k.critical)} critical
            </div>
          </div>

          <div class="soc-tile soc-kpi-neo click" data-kq="action:deny OR action:drop OR action:block-url OR action:reset-both">
            <div class="soc-kpi-hd">
              <svg viewBox="0 0 24 24"><path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/></svg>
              <span>Traffic Denied / Drop</span>
            </div>
            <div class="soc-kpi-val thin">${fmtCompact(k.denied)}</div>
            <div class="soc-kpi-sub"><span style="color:var(--soc-teal)">${deniedPct}% blocked</span> · policy enforced</div>
          </div>

          <div class="soc-tile soc-kpi-neo click" data-kq="category:globalprotect OR action:auth-failed">
            <div class="soc-kpi-hd">
              <svg viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3"/></svg>
              <span>Failed Auth / VPN</span>
            </div>
            <div class="soc-kpi-val thin">${fmtCompact(k.failed_auth)}</div>
            <div class="soc-kpi-sub"><span style="color:var(--orange)">${k.failed_auth >= 500 ? "High" : k.failed_auth > 0 ? "Active" : "Normal"}</span> · ${num(d.vpn.tunnels_fail)} source IPs</div>
          </div>

          <div class="soc-tile soc-kpi-neo click" data-kq="severity:critical OR severity:high">
            <div class="soc-kpi-hd">
              <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 8v4M12 16h.01"/></svg>
              <span>High &amp; Critical Active</span>
            </div>
            <div class="soc-kpi-val thin">${fmtCompact((k.critical || 0) + (k.high || 0))}</div>
            <div class="soc-kpi-sub"><span style="color:var(--red)">${fmtCompact(k.critical)} crit</span> · <span style="color:var(--orange)">${fmtCompact(k.high)} high</span> · ${fmtCompact(k.medium || 0)} med</div>
          </div>
        `;

        const renderTvFeedRows = (maxRows = null) => {
          const list = maxRows ? sortedTvFeed.slice(0, maxRows) : sortedTvFeed;
          return list.length ? list.map(r => {
            const sn = sevNorm(r.severity);
            const sm = SEV_META[sn] || SEV_META.low;
            const ts = r.triage_status || "open";
            const stLbl = triageLbl(ts);
            const stCls = ts === "escalated" ? "tr-esc" : ts === "reviewed" ? "tr-rev" : ts === "false_positive" ? "tr-fp" : "tr-open";
            const origIdx = allRecent.indexOf(r);
            return html`
              <tr class="click soc-tv-row is-sev-${sn}" data-ei="${origIdx}">
                <td class="mono nowrap mute">${new Date(r.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })}</td>
                <td><span class="soc-chip" style="color:${sm.color};background:${sm.bg};border-color:transparent">${sm.label}</span></td>
                <td class="soc-thr-cell">
                  <div class="soc-thr-nm">${r.threat_name || r.rule || "-"}</div>
                </td>
                <td class="mono nowrap">
                  <span>${r.src_ip || "-"}</span><span class="mute"> → </span><span style="color:var(--cyan)">${r.dst_ip || "-"}</span>
                </td>
                <td class="nowrap">
                  <span class="soc-br-nm">${r.branch || r.observer || "-"}</span>
                  <span class="mono mute" style="font-size:11px;margin-left:6px">${r.app || r.log_type}</span>
                </td>
                <td><span class="soc-act act-${(r.action || "").replace(/[^a-z-]/gi, "")}">${(r.action || "-").toUpperCase()}</span></td>
                <td><span class="soca-tr-pill ${stCls}">${stLbl.toUpperCase()}</span></td>
                <td style="text-align:right"><button type="button" class="soc-esc-btn" data-esc-id="${r.id}">Escalate</button></td>
              </tr>`;
          }) : html`<tr><td colspan="8" class="empty">No alerts match the selected severity / KQL filter.</td></tr>`;
        };

        const renderIncidentQueueCards = (maxItems = 20) => {
          const isRisky = it => it.log_type !== "system" && it.log_type !== "config"
            && (it.severity === "critical" || it.severity === "high")
            && /^(allow|allowed|alert)$/i.test(it.action || "");
          const list = iqItems.slice(0, maxItems);
          if (iqLoading && !list.length) {
            return html`<div class="soca-empty"><i class="spin"></i><span>Loading queue…</span></div>`;
          }
          return list.length ? list.map(it => {
            const risky = isRisky(it);
            const sn = sevNorm(it.severity);
            const sm = SEV_META[sn] || SEV_META.low;
            const hasFlow = Boolean(it.src_ip || it.dst_ip);
            const tm = new Date(it.last_ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
            return html`
              <div class="soca-q-neo soc-q-simple click ${risky ? "is-risky" : ""}" data-q-open="${it.id}" title="Open in Threat Analyst (L2)">
                <div class="soca-q-top">
                  <span class="soc-chip" style="color:${sm.color};background:${sm.bg}">${sm.label}</span>
                  ${risky ? html`<span class="soca-risk-tag">ALLOW RISK</span>` : ""}
                  <span class="mono sm mute">${num(it.hits)}×</span>
                  <span class="soca-q-tm mono">${tm}</span>
                </div>
                <div class="soca-q-sig">${it.threat_name || it.rule || it.log_type}</div>
                <div class="soca-q-flow mono">${hasFlow ? `${it.src_ip || "-"} → ${it.dst_ip || "-"}` : (it.observer || "-")}${it.observer && hasFlow ? ` · ${it.observer}` : ""}</div>
              </div>`;
          }) : html`<div class="soc-empty-sm">No priority incidents in queue</div>`;
        };

        const renderFullLiveFeed = (tbodyId, showLoadMore = true, maxRows = null) => {
          const shownCnt = maxRows ? Math.min(sortedTvFeed.length, maxRows) : sortedTvFeed.length;
          return html`
          <div class="soc-tv-feed-hd">
            <div class="row" style="gap:10px;flex-wrap:wrap">
              <h2>Live Threat Feed</h2>
              <span class="soc-stream-lbl"><i class="soc-dot-p bad live"></i>streaming</span>
              <span class="soc-cnt-pill mono" ${raw(tbodyId === "socTbody" ? 'id="socTvCntPill"' : "")}>${shownCnt} / ${allRecent.length} Alerts</span>
            </div>

            <div class="soc-sev-bar">
              ${[
                ["all", "All Severities", feedCounts.all, "var(--ink)"],
                ["critical", "Critical", feedCounts.critical, "var(--red)"],
                ["high", "High", feedCounts.high, "var(--orange)"],
                ["medium", "Medium", feedCounts.medium, "var(--amber)"],
                ["low", "Low", feedCounts.low, "var(--cyan)"],
              ].map(([sk, sl, cnt, col]) => html`
                <button type="button" class="soc-sev-pill ${feedSevFilter === sk ? "on" : ""}" data-sev-flt="${sk}">
                  <i style="background:${col}"></i>
                  <span>${sl}</span>
                  <b class="mono">${num(cnt)}</b>
                </button>`)}
            </div>

            <div class="row" style="gap:8px">
              <button type="button" class="soc-prio-btn ${feedPrioFirst ? "on" : ""}" data-toggle-prio="1" title="Toggle Critical & High priority sorting">
                ★ ${feedPrioFirst ? "Priority: Critical & High Top" : "Sort: Latest Time"}
              </button>
            </div>
          </div>

          <div class="soc-tv-tw">
            <table class="soc-tab soc-tab-neo">
              <thead>
                <tr>
                  <th>TIME (WIB)</th>
                  <th>SEVERITY</th>
                  <th>THREAT / SIGNATURE</th>
                  <th>SOURCE IP → DEST IP</th>
                  <th>LOCATION / APP</th>
                  <th>ACTION</th>
                  <th>STATUS</th>
                  <th style="text-align:right">ESCALATE</th>
                </tr>
              </thead>
              <tbody id="${tbodyId}">${renderTvFeedRows(maxRows)}</tbody>
            </table>
          </div>
          ${showLoadMore && feedHasMore && allRecent.length >= 20 ? html`
            <div class="soc-feed-more-bar">
              <button type="button" class="soc-pill soc-btn-sm" data-load-more="1">Load More Logs (+100)</button>
              <span class="mono sm mute">Showing ${sortedTvFeed.length} of ${fmtCompact(k.total_events)} events</span>
            </div>` : ""}
        `;
        };

        const renderTvQueueCards = (maxItems = 9) => {
          const list = iqItems.slice(0, maxItems);
          if (iqLoading && !list.length) {
            return html`<div class="soca-empty"><i class="spin"></i><span>Loading queue…</span></div>`;
          }
          return list.length ? list.map(it => {
            const sn = sevNorm(it.severity);
            const sm = SEV_META[sn] || SEV_META.low;
            const hasFlow = Boolean(it.src_ip || it.dst_ip);
            const tm = new Date(it.last_ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
            const fw = (it.observer || it.branch || "-").replace(/-FW\d+.*$/i, "").slice(0, 18);
            const dIps = +(it.distinct_ips || 0);
            const srcLbl = dIps > 1 ? `${dIps} source IPs` : (it.src_ip || "-");
            return html`
              <div class="soc-tv-qcard click" data-q-open="${it.id}" title="Open in Threat Analyst (L2)">
                <div class="soc-tv-qtop">
                  <div class="row" style="gap:6px">
                    <span class="soc-tv-qsev" style="color:${sm.color};background:${sm.bg}">${sm.label}</span>
                    <span class="soc-tv-qcnt mono">${num(it.hits)}×</span>
                    ${dIps > 1 ? html`<span class="soc-tv-qcamp mono">${num(dIps)} IPs</span>` : ""}
                  </div>
                  <span class="soc-tv-qtm mono">${tm}</span>
                </div>
                <div class="soc-tv-qttl">${it.threat_name || it.rule || it.log_type}</div>
                <div class="soc-tv-qbot mono">
                  <span class="soc-tv-qflow">${hasFlow ? `${srcLbl} → ${it.dst_ip || "-"}` : (it.observer || "-")}</span>
                  <span class="soc-tv-qfw">${fw}</span>
                </div>
              </div>`;
          }) : html`<div class="soc-empty-sm">No priority incidents in queue</div>`;
        };

        const tvTrend = trendSvgTvHtml(tr, trendHidden, trendLogScale, f.hours, "socTv");
        const normTrend = trendSvgTvHtml(tr, trendHidden, trendLogScale, f.hours, "socNm");
        const totalAppEv = (d.top_apps || []).reduce((a, x) => a + (x.n || 0), 0);
        const primaryApp = (d.top_apps || [])[0]?.app || "—";
        const primaryVector = /globalprotect|vpn/i.test(primaryApp) ? "VPN / Auth Portal"
          : /panos-system/i.test(primaryApp) ? "VPN / System Auth"
          : /web|ssl|http/i.test(primaryApp) ? "Web / TLS Edge"
          : /dns/i.test(primaryApp) ? "DNS / Resolver"
          : primaryApp;
        const hiCritTotal = (k.critical || 0) + (k.high || 0);
        const topThrPct = hiCritTotal > 0 ? Math.min(100, Math.round(((topThr.n || 0) / hiCritTotal) * 100)) : 0;
        const topGwName = (d.top_firewalls?.[0]?.observer || d.vpn?.users?.[0]?.observer || "Panorama").replace(/-FW\d+.*$/i, "").slice(0, 18);

        const renderTvAppCards = () => {
          const apps = (d.top_apps || []).slice(0, 3);
          if (!apps.length) return html`<div class="soc-empty-sm">No App-ID telemetry</div>`;
          const icons = [
            `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>`,
            `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`,
            `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>`,
          ];
          const styles = [
            { bg: "color-mix(in srgb,var(--green) 12%,transparent)", col: "var(--green)", bar: "linear-gradient(90deg,var(--green),var(--green))" },
            { bg: "rgba(226,232,240,.08)", col: "var(--ink)", bar: "linear-gradient(90deg,#cbd5e1,#f8fafc)" },
            { bg: "rgba(148,163,184,.10)", col: "var(--mute)", bar: "var(--mute)" },
          ];
          return apps.map((a, idx) => {
            const stA = styles[idx] || styles[2];
            const share = totalAppEv > 0 ? ((a.n / totalAppEv) * 100) : 0;
            const shareTxt = share > 0 && share < 0.1 ? "< 0.1% of hits" : `${share.toFixed(1)}% of hits`;
            const wPct = Math.max(3, Math.round((a.n / maxApp) * 100));
            return html`
              <div class="soc-tv-appcard click" data-kq="app:${a.app}">
                <div class="soc-tv-app-hd">
                  <div class="row" style="gap:10px;min-width:0">
                    <div class="soc-ic-row" style="background:${stA.bg};color:${stA.col}">${raw(icons[idx] || icons[2])}</div>
                    <div style="min-width:0">
                      <div class="soc-tv-app-nm mono">${a.app}</div>
                      <div class="soc-tv-app-sub">${shareTxt}</div>
                    </div>
                  </div>
                  <span class="soc-tv-app-val mono">${num(a.n)}</span>
                </div>
                <div class="soc-tv-pbar"><i style="width:${wPct}%;background:${stA.bar}"></i></div>
              </div>`;
          });
        };

        const renderTvUrlCol = () => {
          const urls = (d.url_categories || []).slice(0, 5);
          if (urls.length) {
            return html`
              <div class="soc-tv-url-box">
                <div class="soc-tv-url-list">
                  ${urls.map((u, idx) => html`
                    <div class="soc-tv-url-item click" data-kq="url:${u.category}">
                      <div class="soc-tv-url-top">
                        <span class="soc-tv-url-nm">${u.category}</span>
                        <b class="mono">${num(u.n)}</b>
                      </div>
                      <div class="soc-tv-pbar sm"><i style="width:${Math.max(6, Math.round((u.n / maxUrl) * 100))}%;background:${idx === 0 ? "var(--green)" : "var(--mute)"}"></i></div>
                    </div>`)}
                </div>
                <div class="soc-tv-url-foot">
                  <div><span>Categories</span><b class="mono">${urls.length}</b></div>
                  <div><span>URL Profile</span><b>Active</b></div>
                </div>
              </div>`;
          }
          return html`
            <div class="soc-tv-url-box is-empty">
              <div class="soc-tv-url-center">
                <div class="soc-tv-url-ic">
                  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
                </div>
                <div class="soc-tv-url-ttl">No Blocked URLs</div>
                <p class="soc-tv-url-desc">No blocked URL categories triggered in the last ${f.hours}h.</p>
              </div>
              <div class="soc-tv-url-foot">
                <div><span>Malware / C2</span><b class="mono" style="color:var(--green)">0</b></div>
                <div><span>Phishing</span><b class="mono" style="color:var(--green)">0</b></div>
                <div><span>URL Profile</span><b>Active</b></div>
              </div>
            </div>`;
        };

        const renderTvKpiCards = () => html`
          <div class="soc-tv-card soc-tv-kpi click" data-kq="severity:critical OR severity:high">
            <div class="soc-tv-kpi-top">
              <span>Total Threat Alerts</span>
              <div class="soc-ic-kpi" style="background:color-mix(in srgb,var(--teal) 10%,transparent);color:var(--teal)">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/></svg>
              </div>
            </div>
            <div class="soc-tv-kpi-bot">
              <div class="soc-tv-kpi-num">${num(k.threats)}</div>
              <div class="soc-tv-kpi-sub">
                ${k.threats_delta != null ? html`<b style="color:var(--teal)">${fmtDelta(k.threats_delta)}</b><span>·</span>` : ""}<span>${num(k.critical)} critical</span>
              </div>
            </div>
          </div>

          <div class="soc-tv-card soc-tv-kpi click" data-kq="action:deny OR action:drop OR action:block-url OR action:reset-both">
            <div class="soc-tv-kpi-top">
              <span>Traffic Denied / Drop</span>
              <div class="soc-ic-kpi" style="background:color-mix(in srgb,var(--green) 12%,transparent);color:var(--green)">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
              </div>
            </div>
            <div class="soc-tv-kpi-bot">
              <div class="soc-tv-kpi-num">${num(k.denied)}</div>
              <div class="soc-tv-kpi-sub"><b style="color:var(--green)">${deniedPct}% blocked</b><span>·</span><span>policy enforced</span></div>
            </div>
          </div>

          <div class="soc-tv-card soc-tv-kpi click" data-kq="category:globalprotect OR action:auth-failed">
            <div class="soc-tv-kpi-top">
              <span>Failed Auth / VPN</span>
              <div class="soc-ic-kpi" style="background:color-mix(in srgb,var(--orange) 14%,transparent);color:var(--orange)">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>
              </div>
            </div>
            <div class="soc-tv-kpi-bot">
              <div class="soc-tv-kpi-num">${num(k.failed_auth)}</div>
              <div class="soc-tv-kpi-sub"><b style="color:var(--orange)">${k.failed_auth >= 500 ? "High" : k.failed_auth > 0 ? "Active" : "Normal"}</b><span>·</span><span>${num(d.vpn.tunnels_fail)} source IPs</span></div>
            </div>
          </div>

          <div class="soc-tv-card soc-tv-kpi click" data-kq="${(k.allowed_crit_high || 0) > 0 ? "(severity:critical OR severity:high) AND (action:allow OR action:alert)" : "severity:critical OR severity:high"}">
            <div class="soc-tv-kpi-top">
              <span>High &amp; Critical Active</span>
              <div class="soc-ic-kpi" style="background:color-mix(in srgb,var(--red) 14%,transparent);color:var(--red)">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
              </div>
            </div>
            <div class="soc-tv-kpi-bot">
              <div class="soc-tv-kpi-num">${num(hiCritTotal)}</div>
              <div class="soc-tv-kpi-sub">
                ${(k.allowed_crit_high || 0) > 0
                  ? html`<b class="soc-allow-alarm">ALLOW RISK: ${num(k.allowed_crit_high)}</b>`
                  : html`<b style="color:var(--red)">${num(k.critical)} crit</b><span>·</span><b style="color:var(--orange)">${num(k.high)} high</b><span>·</span><span>0 allow</span>`}
              </div>
            </div>
          </div>
        `;

        const renderSlide1Deck = isTv => {
          const tObj = isTv ? tvTrend : normTrend;
          const peakId = isTv ? "socTvPeak" : "socNormPeak";
          const trendId = isTv ? "socTrendBoxTv" : "socTrendBox";
          const goFeedId = isTv ? "socTvGoFeed" : "socNormGoFeed";
          const iqCntId = isTv ? "socTvIqCnt" : "socIqCnt";
          const iqListId = isTv ? "socTvIqList" : "socIqList";
          const iqFootId = isTv ? "socTvIqFoot" : "socIqFoot";
          const iqAllId = isTv ? "socTvIqAll" : "socOpenAnalyst";
          return html`
            <div class="soc-tv-s1-grid ${isTv ? "" : "is-norm"}">
              <div class="soc-tv-s1-left">
                <div class="soc-tv-kpis">${renderTvKpiCards()}</div>

                <div class="soc-tv-mid">
                  <div class="soc-tv-card soc-tv-analytics">
                    <div class="soc-tv-phd">
                      <div class="row" style="gap:12px">
                        <div class="soc-ic-panel" style="background:color-mix(in srgb,var(--teal) 10%,transparent);color:var(--teal)">
                          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M18 17V9"/><path d="M13 17V5"/><path d="M8 17v-3"/></svg>
                        </div>
                        <div>
                          <h2>Threat Analytics (${f.hours}h)</h2>
                          <p>Severity distribution, top blocked applications &amp; URL filtering</p>
                        </div>
                      </div>
                      <div class="soc-tleg">
                        ${[
                          ["critical", "Critical", "var(--red)"],
                          ["high", "High", "var(--orange)"],
                          ["medium", "Medium", "var(--amber)"],
                          ["low", "Low", "var(--cyan)"],
                        ].map(([sk, sl, sc]) => html`<button type="button" class="soc-tleg-btn ${trendHidden.has(sk) ? "off" : ""}" data-sev-toggle="${sk}"><i style="background:${sc}"></i>${sl}</button>`)}
                      </div>
                    </div>

                    <div class="soc-tv-an-grid">
                      <div class="soc-tv-an-col">
                        <div class="soc-tv-subhd">
                          <span>Severity Trend</span>
                          <span class="soc-tv-peak mono" id="${peakId}">${tObj.peak}</span>
                        </div>
                        <div class="soc-tv-trend-wrap" id="${trendId}">${tObj.body}</div>
                      </div>

                      <div class="soc-tv-an-div"></div>

                      <div class="soc-tv-an-col soc-tv-app-col">
                        <div>
                          <div class="soc-tv-subhd">
                            <span>Top App-ID (blocked)</span>
                            <span class="soc-tv-subcnt mono">${(d.top_apps || []).length} active</span>
                          </div>
                          <div class="soc-tv-applist">${renderTvAppCards()}</div>
                        </div>
                        <div class="soc-tv-app-sum">
                          <div>
                            <div class="soc-tv-sum-k">TOTAL APP EVENTS</div>
                            <div class="soc-tv-sum-v mono">${num(totalAppEv)}</div>
                          </div>
                          <div style="text-align:right">
                            <div class="soc-tv-sum-k2">Primary Vector</div>
                            <div class="soc-tv-sum-v2">${primaryVector}</div>
                          </div>
                        </div>
                      </div>

                      <div class="soc-tv-an-div"></div>

                      <div class="soc-tv-an-col">
                        <div class="soc-tv-subhd"><span>Blocked URL</span></div>
                        ${renderTvUrlCol()}
                      </div>
                    </div>
                  </div>

                  <div class="soc-tv-card soc-tv-topthr">
                    <div class="soc-tv-tt-top">
                      <div class="soc-tv-phd compact">
                        <div class="row" style="gap:10px">
                          <div class="soc-ic-panel" style="background:color-mix(in srgb,var(--teal) 10%,transparent);color:var(--teal)">
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                          </div>
                          <h2>Top Threat</h2>
                        </div>
                        <span class="soc-tv-zone-pill">Zone: <b>${topThr.zone || "external"}</b></span>
                      </div>

                      <div class="soc-tv-sigbox">
                        <div class="soc-tv-siglbl">
                          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="var(--orange)" stroke-width="2.2"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                          <span>DOMINANT SIGNATURE</span>
                        </div>
                        <div class="soc-tv-signm" title="${topThr.name}">${topThr.name}</div>
                        <div class="soc-tv-sigmeta">${num(d.vpn.tunnels_fail)} unique source IPs · ${primaryApp}</div>
                      </div>

                      <div class="soc-tv-tt-big">
                        <div class="row" style="gap:12px;align-items:baseline">
                          <span class="soc-tv-tt-num">${num(topThr.n)}</span>
                          <span class="soc-tv-tt-badge" style="color:${topThrSev.color};background:${topThrSev.bg};border-color:${topThrSev.color}55">${topThrSev.label}</span>
                        </div>
                        <div class="soc-tv-tt-sub">${topThrPct}% of active high-priority alerts in ${f.hours}h</div>
                      </div>

                      <div class="soc-tv-sev-grid">
                        <div class="soc-tv-sev-tile ${k.critical > 0 ? "is-crit" : ""}"><span><i style="background:var(--red)"></i>Crit</span><b>${num(k.critical)}</b></div>
                        <div class="soc-tv-sev-tile ${k.high > 0 ? "is-high" : ""}"><span><i style="background:var(--orange)"></i>High</span><b>${num(k.high)}</b></div>
                        <div class="soc-tv-sev-tile"><span><i style="background:var(--amber)"></i>Med</span><b>${num(k.medium || 0)}</b></div>
                        <div class="soc-tv-sev-tile"><span><i style="background:var(--cyan)"></i>Low</span><b>${num(k.low || 0)}</b></div>
                      </div>
                    </div>

                    <button type="button" class="soc-tv-cta-btn" id="${goFeedId}">
                      <span>Open Live Feed</span>
                      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>
                    </button>
                  </div>
                </div>

                <div class="soc-tv-bot">
                  <div class="soc-tv-card soc-tv-bstat">
                    <div class="soc-tv-bstat-hd">
                      <div class="row" style="gap:10px">
                        <div class="soc-ic-panel" style="background:color-mix(in srgb,var(--green) 12%,transparent);color:var(--green)">
                          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>
                        </div>
                        <h3>Log Ingestion</h3>
                      </div>
                      <span class="soc-tv-status-pill ${st.state === "error" ? "is-err" : "is-ok"}"><i></i>${stHealthTxt}</span>
                    </div>
                    <div class="soc-tv-bstat-mid">
                      <div class="soc-tv-bmetric">
                        <b>${num(st.eps, 1)}</b>
                        <span class="soc-tv-bunit">EPS</span>
                        <span class="soc-tv-bavg mono">avg ${num(st.eps_avg, 2)}</span>
                      </div>
                      <div class="soc-tv-bprog ${isTv ? "" : "click"}" ${raw(isTv ? "" : 'id="socFwCovBtn" title="Click to inspect silent / non-reporting firewalls"')}>
                        <div class="soc-tv-bprog-hd">
                          <span>Firewalls reporting${isTv ? "" : " →"}</span>
                          <b class="mono">${st.firewalls_reporting} <span class="mute">/ ${st.firewalls_total}</span></b>
                        </div>
                        <div class="soc-tv-pbar lg"><i style="width:${fwPct}%;background:linear-gradient(90deg,var(--green),var(--green))"></i></div>
                      </div>
                    </div>
                    <div class="soc-tv-bstat-foot">
                      <span><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--green)" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg><b class="mono">${num(k.total_events)}</b> events in last ${f.hours}h</span>
                      <span><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--mute)" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>Syslog Pipeline: Real-time</span>
                    </div>
                  </div>

                  <div class="soc-tv-card soc-tv-bstat">
                    <div class="soc-tv-bstat-hd">
                      <div class="row" style="gap:10px">
                        <div class="soc-ic-panel" style="background:color-mix(in srgb,var(--teal) 10%,transparent);color:var(--teal)">
                          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                        </div>
                        <h3>GlobalProtect &amp; IPSec</h3>
                      </div>
                      <span class="soc-tv-status-pill is-lime"><i></i>${d.vpn.tunnels_up > 0 ? `${num(d.vpn.tunnels_up)} GW up` : "Standby"}</span>
                    </div>
                    <div class="soc-tv-bstat-mid">
                      <div class="soc-tv-bmetric ${isTv ? "" : "click"}" ${raw(isTv ? "" : 'id="socVpnUsersBtn" title="View active VPN users"')}>
                        <b>${num(d.vpn.active_users)}</b>
                        <span class="soc-tv-bunit">active VPN ${d.vpn.active_users === 1 ? "user" : "users"}${isTv ? "" : " →"}</span>
                      </div>
                      <div class="soc-tv-bprog">
                        <div class="soc-tv-bprog-hd">
                          <span>Auth success rate</span>
                          <b class="mono">${vpnSuccessPct}%</b>
                        </div>
                        <div class="soc-tv-pbar lg"><i style="width:${Math.min(100, Math.round(vpnSuccessPct))}%;background:linear-gradient(90deg,#cbd5e1,#ffffff)"></i></div>
                      </div>
                    </div>
                    <div class="soc-tv-bstat-foot">
                      <span><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--orange)" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg><b class="mono" style="color:var(--orange)">${num(d.vpn.tunnels_fail)}</b> failed source IPs</span>
                      <span class="mono"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--mute)" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/></svg>GW: ${topGwName}</span>
                    </div>
                  </div>
                </div>
              </div>

              <!-- INCIDENT QUEUE SIDEBAR (452px on 1920x1080) -->
              <aside class="soc-tv-card soc-tv-s1-queue">
                <div class="soc-tv-qhd">
                  <div class="row" style="gap:10px">
                    <div class="soc-ic-panel" style="background:color-mix(in srgb,var(--orange) 14%,transparent);color:var(--orange)">
                      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>
                    </div>
                    <h2>Incident Queue</h2>
                    <span class="soc-tv-qbadge mono" id="${iqCntId}">${iqItems.length}</span>
                  </div>
                  <span class="soc-tv-l2pill"><i></i>L2</span>
                </div>
                <div class="soc-tv-iq-list" id="${iqListId}">
                  ${renderTvQueueCards(9)}
                </div>
                <div class="soc-tv-qfoot">
                  <span id="${iqFootId}">Showing top ${Math.min(9, iqItems.length)} of ${iqItems.length} active</span>
                  <button type="button" class="soc-tv-qall" id="${iqAllId}">View all →</button>
                </div>
              </aside>
            </div>
          `;
        };

        const risky = it => (it.severity === "critical" || it.severity === "high") && /^(allow|allowed|alert)$/i.test(it.action || "") && !["system", "config"].includes(it.log_type);
        const renderIncidents = () => iqLoading && !iqItems.length ? html`<p class="mute">${t("Loading")}…</p>` : iqItems.length ? iqItems.slice(0, 12).map(it => html`<button class="lrow" data-q-open="${it.id}"><i class="sevd ${it.severity === "critical" ? "critical" : it.severity === "high" ? "warning" : "info"}"></i><span class="lt"><b>${it.threat_name || it.rule || it.log_type}</b>
          <small>${[num(it.hits) + "×", (it.distinct_ips > 1 ? it.distinct_ips + " " + t("sources") : it.src_ip || "") + (it.src_country ? " (" + it.src_country + ")" : ""), it.branch || it.observer, ago(it.last_ts)].filter(Boolean).join(" · ")}</small></span>${risky(it) ? chip("critical", t("Let through")) : html`<span class="mute sm">${/deny|drop|block|reset/i.test(it.action || "") ? t("Blocked") : cap(it.action || "")}</span>`}${ic("next")}</button>`) : html`<p class="mute">${t("No incidents in this period.")}</p>`;
        const renderBars = (l, key, kql) => (l || []).length ? html`<div class="bars">${l.slice(0, 5).map(x => html`<button type="button" data-kq="${kql}:${x[key]}"><span>${x[key]}</span><b>${num(x.n)}</b><i style="width:${Math.max(2, Math.round(x.n / Math.max(...l.map(y => y.n)) * 100))}%"></i></button>`)}</div>` : html`<p class="mute">${t("None")}</p>`;
        const head = !k.total_events ? ["warn", t("No security logs in this period")] : k.allowed_crit_high ? ["bad", `${num(k.allowed_crit_high)} ${t("serious threats were let through")}`] : (d.sla?.open_aging_15m || 0) ? ["warn", `${num(d.sla.open_aging_15m)} ${t("serious threats wait for a check, all blocked")}`] : ["good", t("No serious threat got through")];

        shell.innerHTML = html`
          <!-- TV MODE TOP BAR (Visible only in Fullscreen / TV Mode — 60px Full HD Wallboard Bar) -->
          <div class="soc-slide-bar" id="socSlideBar">
            <div class="soc-tv-hdr-l">
              <div class="soc-tv-brand">
                <div class="soc-tv-brand-ic">
                  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--teal)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
                </div>
                <div>
                  <div class="soc-tv-brand-nm">Panorama<b style="color:var(--teal)">SOC</b></div>
                  <div class="soc-tv-brand-sub">TV WALLBOARD · 1080P</div>
                </div>
              </div>
              <div class="soc-tv-vdiv"></div>
              <div class="soc-tv-ind mono">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>
                <span id="socSlideInd">Slide ${slideIdx + 1} / ${SLIDES.length}</span>
              </div>
              <div class="soc-tv-pause mono is-play" id="socPauseBd">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/></svg>
                <span id="socPauseTxt">Auto Playing</span>
              </div>
              <div class="soc-tv-clk-pill">
                <i class="soc-dot-p live"></i>
                <span class="mute">Live</span>
                <b class="mono soc-live-clk">${nowTime}</b>
                <span class="mute">WIB</span>
              </div>
            </div>
            <div class="soc-tv-hdr-r">
              <div class="soc-slide-tabs">
                ${SLIDES.map(s => html`<button type="button" class="soc-stab ${s.id === slideIdx ? "on" : ""}" data-sgo="${s.id}">
                  ${s.id === 0
                    ? raw('<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>')
                    : raw('<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>')}
                  <span>${s.id + 1}. ${s.label}</span>
                </button>`)}
              </div>
              <button type="button" class="soc-tv-sqbtn" id="socSlidePrev" title="Previous slide">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m15 18-6-6 6-6"/></svg>
              </button>
              <button type="button" class="soc-tv-sqbtn" id="socSlideNext" title="Next slide">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m9 18 6-6-6-6"/></svg>
              </button>
              <button type="button" class="soc-tv-ctlbtn" id="socSlideTg"></button>
              <select id="socSlideDur" class="soc-tv-ctlbtn" aria-label="Slide duration">
                ${[10, 15, 20, 30].map(sec => html`<option value="${sec}" ${slideDurSec === sec ? "selected" : ""}>${sec}s</option>`)}
              </select>
              <button type="button" class="soc-tv-exitbtn" id="socTvExit">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M18 6 6 18M6 6l12 12"/></svg>
                <span>Exit TV</span>
              </button>
            </div>
            <div class="soc-slide-prog"><i id="socSlideProg"></i></div>
          </div>

          <!-- NORMAL MODE: same look as the rest of the app. TV mode keeps its own slides. -->
          <div class="soc-normal-wrap">
            <div class="row sochd"><div class="ovs-h ${head[0]}">${ic(head[0] === "good" ? "admin" : "bell")}<h2>${head[1]}</h2></div>
              <div class="row right"><span class="mute sm">${t("Updated")} ${lastSyncStr}, ${t("next in")} <span id="socCd">${refreshSec === 0 ? "OFF" : `${countdownSec}s`}</span></span>
                <select id="socAutoSel" aria-label="${t("Refresh")}">${REFRESH_OPTS.map(([sec, lbl]) => html`<option value="${sec}" ${refreshSec === sec ? "selected" : ""}>${lbl}</option>`)}</select>
                ${canOpNow && st.panorama ? html`<button type="button" class="btn" id="socSyncBtn">${ic("refresh")}${t("Fetch now")}</button>` : ""}
                ${isAdmin ? html`<button type="button" class="btn" data-open-pan="1">${ic("cfg")}${t("Log sources")}</button>` : ""}
                <button type="button" class="btn" id="socFsBtn"></button></div></div>
            ${st.has_sample ? html`<p class="note warn">${ic("bell")}<span>${t("Example data is mixed in. It is not from your firewalls.")}</span>${isAdmin ? html`<button type="button" class="btn sm" id="socDemoClr">${t("Remove example data")}</button>` : ""}</p>` : ""}
            ${!st.panorama && !k.total_events ? html`<p class="note">${ic("cfg")}<span><b>${t("Panorama is not connected yet.")}</b> ${t("Connect it, or send PAN-OS syslog to")} <span class="mono">${location.hostname}:514</span>.</span>${isAdmin ? html`<button type="button" class="btn sm pri" id="socPanCfg2">${t("Connect Panorama")}</button><button type="button" class="btn sm" id="socDemoLoad2">${t("Show example data")}</button>` : ""}</p>` : ""}
            <div class="strip">
              <button data-kq="(severity:critical OR severity:high) AND (action:allow OR action:alert)"><span class="mute sm">${t("Serious threats let through")}</span><strong class="${k.allowed_crit_high ? "tx-bad" : ""}">${num(k.allowed_crit_high || 0)}</strong><span class="mute sm">${num(k.critical)} ${t("critical")}, ${num(k.high)} ${t("high in total")}</span></button>
              <button data-kq="action:deny OR action:drop OR action:block-url OR action:reset-both"><span class="mute sm">${t("Blocked")}</span><strong>${num(k.denied)}</strong><span class="mute sm">${deniedPct}% ${t("of all events")}</span></button>
              <button data-kq="category:globalprotect OR action:auth-failed"><span class="mute sm">${t("Failed sign-ins")}</span><strong class="${k.failed_auth >= 500 ? "tx-warn" : ""}">${num(k.failed_auth)}</strong><span class="mute sm">${t("from")} ${num(d.vpn.tunnels_fail)} ${t("addresses")}</span></button>
              <button id="socFwCovPill"><span class="mute sm">${t("Firewalls reporting")}</span><strong class="${st.firewalls_reporting < st.firewalls_total ? "tx-warn" : ""}">${st.firewalls_reporting}<small> / ${st.firewalls_total}</small></strong><span class="mute sm">${st.firewalls_total - st.firewalls_reporting > 0 ? (st.firewalls_total - st.firewalls_reporting) + " " + t("silent") : t("All send logs")}</span></button>
              <button id="socEdlPill"><span class="mute sm">${t("Block list")}</span><strong>${num(d.sla?.edl_count || 0)}</strong><span class="mute sm">${t("addresses blocked by us")}</span></button></div>

            <form class="fpanel" id="socFltForm" style="margin:0">
              <label class="fq">${ic("search")}<input id="socQ" value="${f.q || ""}" maxlength="300" placeholder="${t("Search, for example severity:critical")}" aria-label="${t("Search")}" autocomplete="off"></label>
              <select id="socHours" aria-label="${t("Time")}">${[[1, "Last hour"], [6, "Last 6 hours"], [24, "Last 24 hours"], [168, "Last 7 days"], [720, "Last 30 days"]].map(([h, lbl]) => html`<option value="${h}" ${f.hours == h ? "selected" : ""}>${t(lbl)}</option>`)}</select>
              <select id="socSite" aria-label="${t("Site")}" class="${f.site ? "is-set" : ""}"><option value="">${t("All sites")}</option>${(d.facets.locations || []).map(loc => html`<option value="${loc}" ${f.site === loc ? "selected" : ""}>${loc}</option>`)}</select>
              <select id="socZone" aria-label="${t("Zone")}" class="${f.zone ? "is-set" : ""}"><option value="">${t("All zones")}</option>${(d.facets.zones || []).map(z => html`<option value="${z}" ${f.zone === z ? "selected" : ""}>${z}</option>`)}</select>
              <select id="socAct" aria-label="${t("Action")}" class="${f.action ? "is-set" : ""}"><option value="">${t("All actions")}</option>${(d.facets.actions || []).map(a => html`<option value="${a}" ${f.action === a ? "selected" : ""}>${a}</option>`)}</select>
              <button type="button" class="btn ghost" id="socKqlHelpBtn">${t("Search help")}</button><a class="btn ghost" href="/api/soc/events?${qs()}&format=csv">${t("Export CSV")}</a>
              ${activeChips.length ? html`<button type="button" class="btn ghost" id="socClr">${t("Reset")}</button>` : ""}
              <div class="tx-bad sm" id="socKqlErr" role="alert" hidden></div>
              ${f.host ? html`<span class="chip c-unknown">${f.host} <button type="button" class="lnk" data-rmf="host" aria-label="${t("Remove")}">×</button></span>` : ""}</form>

            <div class="ovs-two">
              <section class="card"><div class="hd"><h3>${t("Incidents to check")} <span class="mute" id="socIqCnt">${iqItems.length}</span></h3><button type="button" class="lnk right" id="socOpenAnalyst">${t("Open Threat Analyst")}</button></div>
                <div id="socIqList">${renderIncidents()}</div></section>
              <div class="socside">
                <section class="card"><div class="hd"><h3>${t("Threats over time")}</h3><span class="mute sm right"><span id="socNormPeak">${normTrend.peak}</span></span></div>
                  <div class="soclg">${["critical", "high", "medium", "low"].map(x => html`<button type="button" class="${trendHidden.has(x) ? "off" : ""}" data-sev-toggle="${x}"><i style="background:${SEV_META[x].color}"></i>${t(cap(x))} <b>${num(k[x])}</b></button>`)}</div><div id="socTrendBox">${normTrend.body}</div></section>
                ${(d.correlations || []).length ? html`<section class="card"><div class="hd"><h3>${t("Patterns found")}</h3><span class="mute right">${d.correlations.length}</span></div>${d.correlations.slice(0, 4).map(c => html`<div class="lrow"><i class="sevd ${c.severity === "critical" ? "critical" : "warning"}"></i><span class="lt"><b>${c.title}</b><small>${c.detail}</small></span><button type="button" class="btn sm" data-kq="${c.kql}">${t("Show logs")}</button>${canOpNow && c.src_ip ? html`<button type="button" class="btn sm dng" data-edl-quick="${c.src_ip}" data-edl-rsn="${c.title}">${t("Block")}</button>` : ""}</div>`)}</section>` : ""}
                <section class="card"><div class="hd"><h3>${t("Most seen applications")}</h3></div>${renderBars(d.top_apps, "app", "app")}</section>
                <section class="card"><div class="hd"><h3>${t("Blocked web categories")}</h3></div>${renderBars(d.url_categories, "category", "url")}</section>
                <section class="card"><div class="hd"><h3>VPN</h3><button type="button" class="lnk right" id="socVpnUsersBtn">${t("Show users")}</button></div><p>${num(d.vpn.active_users)} ${t("users connected")}${vpnTotalAll ? `, ${vpnSuccessPct}% ${t("of sign-ins succeeded")}` : ""}</p></section>
              </div></div>

            <section class="card soc-live-feed-bottom" id="socBottomFeed">
              ${renderFullLiveFeed("socNormTbody")}
            </section>
          </div>

          <!-- ==================== TV MODE: 2-SLIDE 100VH DECK (1920x1080 OPTIMIZED) ==================== -->
          <!-- SLIDE 1: 1-Screen Fitted Dashboard + Incident Queue -->
          <section class="soc-tv-slide1 soc-pane" data-pane="0">
            ${renderSlide1Deck(true)}
          </section>

          <!-- SLIDE 2: Live Threat Feed (All Severities + Prioritize High & Critical on Top) -->
          <section class="soc-tile soc-tv-slide2 soc-pane" data-pane="1">
            ${renderFullLiveFeed("socTbody", false, 50)}
          </section>
        `.s;

        /* Bind controls */
        syncFsBtn();
        $("#socFsBtn", shell).onclick = () => toggleFs(0);
        $("#socTvExit", shell).onclick = () => toggleFs(0);
        $("#socOpenAnalyst", shell)?.addEventListener("click", () => { location.hash = "#/socanalyst" });
        $("#socTvGoFeed", shell)?.addEventListener("click", () => { slideIdx = 1; applySlide(); startSlideTimer() });
        $("#socTvIqAll", shell)?.addEventListener("click", () => { slideIdx = 1; applySlide(); startSlideTimer() });
        $("#socNormGoFeed", shell)?.addEventListener("click", () => {
          const bf = $("#socBottomFeed", shell);
          if (bf) bf.scrollIntoView({ behavior: "smooth", block: "start" });
          else if (sortedSideFeed.length) openEventDrawer(sortedSideFeed[0]);
        });
        const bindQueueOpen = () => $$("[data-q-open]", shell).forEach(el => el.onclick = () => {
          if (document.fullscreenElement) { try { document.exitFullscreen() } catch { } }
          shell.classList.remove("is-fs");
          (NODE.F.socanalyst ||= {}).event_id = +el.dataset.qOpen;
          location.hash = "#/socanalyst";
        });
        bindQueueOpen();
        qPromise.then(items => {
          if (!v.isConnected || mySeq !== drawSeq) return;
          iqLoading = false;
          if (items) iqItems = items;
          const cnt = String(iqItems.length);
          const c1 = $("#socIqCnt", shell), c2 = $("#socTvIqCnt", shell);
          if (c1) c1.textContent = cnt;
          if (c2) c2.textContent = cnt;
          const l1 = $("#socIqList", shell), l2 = $("#socTvIqList", shell);
          const ft1 = $("#socIqFoot", shell), ft2 = $("#socTvIqFoot", shell);
          const qHtml = html`${renderTvQueueCards(9)}`.s;
          const ftTxt = `Showing top ${Math.min(9, iqItems.length)} of ${iqItems.length} active`;
          if (l1) l1.innerHTML = html`${renderIncidents()}`.s;
          if (l2) l2.innerHTML = qHtml;
          if (ft1) ft1.textContent = ftTxt;
          if (ft2) ft2.textContent = ftTxt;
          bindQueueOpen();
        });
        $("#socSlidePrev", shell).onclick = () => { slideIdx = (slideIdx + SLIDES.length - 1) % SLIDES.length; applySlide(); startSlideTimer() };
        $("#socSlideNext", shell).onclick = () => { slideIdx = (slideIdx + 1) % SLIDES.length; applySlide(); startSlideTimer() };
        $("#socSlideTg", shell).onclick = () => { slideAuto = !slideAuto; applySlide(); startSlideTimer() };
        $("#socSlideDur", shell).onchange = e => {
          slideDurSec = +e.target.value || 20;
          lsSet("node.soc.slidedur", String(slideDurSec));
          startSlideTimer();
        };
        $$(".soc-pane", shell).forEach(pn => {
          pn.addEventListener("mouseenter", () => { if (isFs() && slideAuto) { slideHover = true; updateSlideProg() } });
          pn.addEventListener("mouseleave", () => { if (slideHover) { slideHover = false; updateSlideProg() } });
        });
        $$("[data-sgo]", shell).forEach(b => b.onclick = () => { slideIdx = +b.dataset.sgo; applySlide(); startSlideTimer() });

        const redrawTrend = () => {
          const nmT = trendSvgTvHtml(tr, trendHidden, trendLogScale, f.hours, "socNm");
          const tb = $("#socTrendBox", shell);
          if (tb) tb.innerHTML = nmT.body.s;
          const pkNm = $("#socNormPeak", shell);
          if (pkNm) pkNm.textContent = nmT.peak;
          const tvT = trendSvgTvHtml(tr, trendHidden, trendLogScale, f.hours, "socTv");
          const tbTv = $("#socTrendBoxTv", shell);
          if (tbTv) tbTv.innerHTML = tvT.body.s;
          const pkTv = $("#socTvPeak", shell);
          if (pkTv) pkTv.textContent = tvT.peak;
        };
        $$("[data-sev-toggle]", shell).forEach(b => b.onclick = () => {
          const sk = b.dataset.sevToggle;
          if (trendHidden.has(sk)) trendHidden.delete(sk); else trendHidden.add(sk);
          $$(`[data-sev-toggle="${sk}"]`, shell).forEach(x => x.classList.toggle("off", trendHidden.has(sk)));
          redrawTrend();
        });
        $$("[data-scale]", shell).forEach(b => b.onclick = () => {
          trendLogScale = b.dataset.scale === "log";
          lsSet("node.soc.logscale", trendLogScale ? "1" : "0");
          $$("[data-scale]", shell).forEach(x => x.classList.toggle("on", (x.dataset.scale === "log") === trendLogScale));
          redrawTrend();
        });
        $$("[data-hrs]", shell).forEach(b => b.onclick = () => {
          f.hours = +b.dataset.hrs;
          draw(true);
        });
        $$("[data-toggle-prio]", shell).forEach(b => b.onclick = () => {
          feedPrioFirst = !feedPrioFirst;
          lsSet("node.soc.prio", feedPrioFirst ? "1" : "0");
          draw(true);
        });
        $$("[data-sev-flt]", shell).forEach(b => b.onclick = () => {
          feedSevFilter = b.dataset.sevFlt;
          draw(true);
        });

        $("#socKqlHelpBtn", shell).onclick = openKqlHelpModal;
        const validateKql = qStr => {
          const err = $("#socKqlErr", shell);
          if (!err) return true;
          if (((qStr.match(/"/g) || []).length) % 2 !== 0) {
            err.textContent = "⚠ Unclosed quote (\") in KQL query.";
            err.hidden = false;
            return false;
          }
          err.hidden = true;
          return true;
        };
        $("#socQ", shell)?.addEventListener("input", e => validateKql(e.target.value));
        $("#socQClr", shell)?.addEventListener("click", () => { f.q = ""; draw(true) });
        $$("[data-rmf]", shell).forEach(b => b.onclick = () => { f[b.dataset.rmf] = ""; draw(true) });
        $("#socHours", v).onchange = e => { f.hours = +e.target.value; draw(true) };
        $("#socSite", v).onchange = e => { f.site = e.target.value; f.host = ""; draw(true) };
        $("#socZone", v).onchange = e => { f.zone = e.target.value; draw(true) };
        $("#socAct", v).onchange = e => { f.action = e.target.value; draw(true) };
        $("#socFltForm", v).onsubmit = e => {
          e.preventDefault();
          const qv = $("#socQ", v).value.trim();
          if (!validateKql(qv)) return;
          f.q = qv;
          draw(true);
        };
        $("#socClr", v)?.addEventListener("click", () => { Object.assign(f, { site: "", host: "", zone: "", action: "", q: "" }); draw(true) });
        $("#socAutoSel", v).onchange = e => {
          refreshSec = +e.target.value;
          lsSet("node.soc.refresh", String(refreshSec));
          startCountdown();
        };
        $("#socPanCfg", v)?.addEventListener("click", openPanoramaModal);
        $("#socPanCfg2", v)?.addEventListener("click", openPanoramaModal);
        $$("[data-open-pan]", v).forEach(b => b.onclick = openPanoramaModal);
        $("#socSyncBtn", v)?.addEventListener("click", async e => {
          const b = e.currentTarget; b.disabled = true;
          try { const res = await post("/soc/panorama/sync"); toast(res.detail || "Synced", !res.ok); await draw(true) } catch (er) { fail(er) }
          if (b.isConnected) b.disabled = false;
        });
        const loadDemo = async () => {
          try { const res = await post("/soc/sample"); toast(`Demo telemetry loaded: ${res.inserted} events`); await draw(true) } catch (er) { fail(er) }
        };
        $("#socDemoLoad", v)?.addEventListener("click", loadDemo);
        $("#socDemoLoad2", v)?.addEventListener("click", loadDemo);
        $("#socDemoClr", v)?.addEventListener("click", () => confirmBox("Clear all demo SOC telemetry?", async () => {
          try { await api("/soc/sample", { method: "DELETE" }); toast("Demo data cleared"); await draw(true) } catch (er) { fail(er) }
        }));
        $$("[data-kq]", v).forEach(el => el.onclick = () => { f.q = el.dataset.kq; draw(true) });
        $("#socVpnUsersBtn", v)?.addEventListener("click", openVpnDrawer);
        $("#socFwCovBtn", v)?.addEventListener("click", openFirewallsDrawer);
        $("#socFwCovPill", v)?.addEventListener("click", openFirewallsDrawer);
        $("#socEdlBtn", v)?.addEventListener("click", openEdlDrawer);
        $("#socEdlPill", v)?.addEventListener("click", openEdlDrawer);
        $$("[data-edl-quick]", v).forEach(b => b.onclick = async e => {
          e.stopPropagation();
          b.disabled = true;
          try {
            await post("/soc/edl", { ip: b.dataset.edlQuick, reason: b.dataset.edlRsn || "Blocked via SOC Correlation" });
            toast(`Blocked ${b.dataset.edlQuick} in Panorama EDL`);
            draw(true);
          } catch (er) { fail(er); b.disabled = false }
        });
        const bindFeedTable = tb => tb?.addEventListener("click", e => {
          const escBtn = e.target.closest("[data-esc-id]");
          if (escBtn) {
            e.stopPropagation();
            if (document.fullscreenElement) { try { document.exitFullscreen() } catch { } }
            shell.classList.remove("is-fs");
            (NODE.F.socanalyst ||= {}).event_id = +escBtn.dataset.escId;
            location.hash = "#/socanalyst";
            return;
          }
          const trEl = e.target.closest("tr[data-ei]");
          const list = lastData?._feedAll || lastData?.recent;
          if (trEl && list) openEventDrawer(list[+trEl.dataset.ei]);
        });
        bindFeedTable($("#socNormTbody", v));
        bindFeedTable($("#socTbody", v));
        $$("[data-load-more]", shell).forEach(btn => btn.onclick = async () => {
          btn.disabled = true;
          btn.textContent = "Loading…";
          try {
            const more = await api(`/soc/events?${qs()}&limit=100&offset=${feedOffset}`);
            feedOffset += (more || []).length;
            if (!more || more.length < 100) feedHasMore = false;
            if (more && more.length) extraFeedRows = extraFeedRows.concat(more);
            await draw(true);
          } catch (er) {
            fail(er);
            if (btn.isConnected) { btn.disabled = false; btn.textContent = "Load More Logs (+100)" }
          }
        });
      } catch (err) {
        if (!lastData) throw err;
      } finally {
        busy = false;
      }
    };

    await draw(true);
    startCountdown();
    startClock();
  };

  /* ================= SOC › Threat Analyst (L2 Triage & 5W+1H Decision Engine) ================= */
  const buildAnalystIsoSvg = (inc = null) => {
    const W = 1400, H = 300, s = 32, c = Math.cos(Math.PI / 6), n = Math.sin(Math.PI / 6), ox = 860, oy = -150;
    const P = (x, y, z = 0) => [ox + (x - y) * c * s, oy + (x + y) * n * s - z];
    const parts = [];
    for (let i = -6; i <= 22; i += 3) {
      for (const [a, b] of [[P(i, -6), P(i, 24)], [P(-6, i), P(24, i)]]) {
        parts.push(`<line x1="${a[0].toFixed(1)}" y1="${a[1].toFixed(1)}" x2="${b[0].toFixed(1)}" y2="${b[1].toFixed(1)}" stroke="var(--soc-iso-road,#2a2a2a)" stroke-width="13"/>`);
        parts.push(`<line x1="${a[0].toFixed(1)}" y1="${a[1].toFixed(1)}" x2="${b[0].toFixed(1)}" y2="${b[1].toFixed(1)}" stroke="var(--soc-iso-dash,#383838)" stroke-width="1" stroke-dasharray="4 6"/>`);
      }
    }
    let seed = 11;
    const rnd = () => (seed = (seed * 9301 + 49297) % 233280) / 233280;
    const blds = [];
    for (let gx = -6; gx < 21; gx += 3) {
      for (let gy = -6; gy < 21; gy += 3) {
        const cnt = 1 + Math.floor(rnd() * 3);
        for (let k = 0; k < cnt; k++) {
          const w = 0.8 + rnd(), d = 0.8 + rnd();
          const x = gx + 0.4 + rnd() * (2.2 - w), y = gy + 0.4 + rnd() * (2.2 - d);
          blds.push({ x, y, w, d, h: 18 + Math.pow(rnd(), 2) * 150 });
        }
      }
    }
    const tgt = { x: 9.5, y: 7.5, w: 1.4, d: 1.4, h: 150, hl: true };
    blds.push(tgt);
    blds.sort((a, b) => (a.x + a.y) - (b.x + b.y));
    const pt = arr => arr.map(p => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
    blds.forEach(b => {
      const { x, y, w, d, h } = b;
      const st = b.hl ? "var(--soc-lime,#d9f564)" : "var(--soc-iso-edge,#666)", sw = b.hl ? 2 : 0.8;
      parts.push(`<polygon points="${pt([P(x, y + d), P(x + w, y + d), P(x + w, y + d, h), P(x, y + d, h)])}" fill="var(--soc-iso-f1,#1c1c1c)" stroke="${st}" stroke-width="${sw}"/>`);
      parts.push(`<polygon points="${pt([P(x + w, y), P(x + w, y + d), P(x + w, y + d, h), P(x + w, y, h)])}" fill="var(--soc-iso-f2,#232323)" stroke="${st}" stroke-width="${sw}"/>`);
      parts.push(`<polygon points="${pt([P(x, y, h), P(x + w, y, h), P(x + w, y + d, h), P(x, y + d, h)])}" fill="${b.hl ? "var(--soc-iso-hltop,#3a4417)" : "var(--soc-iso-f3,#2b2b2b)"}" stroke="${st}" stroke-width="${sw}"/>`);
    });
    const [tx, ty] = P(tgt.x + 0.7, tgt.y + 0.7, tgt.h);
    const sx = W - 40, sy = 40;
    const arcD = `M${sx},${sy} Q${((sx + tx) / 2 + 40).toFixed(1)},${(Math.min(sy, ty) - 90).toFixed(1)} ${tx.toFixed(1)},${ty.toFixed(1)}`;
    parts.push(`<path d="${arcD}" fill="none" stroke="color-mix(in srgb,var(--red) 25%,transparent)" stroke-width="6"/>`);
    parts.push(`<path d="${arcD}" fill="none" stroke="var(--red)" stroke-width="2" stroke-dasharray="8 12" class="soc-flow"/>`);
    parts.push(`<circle cx="${tx.toFixed(1)}" cy="${ty.toFixed(1)}" r="6" fill="var(--red)"/>`);
    parts.push(`<circle cx="${tx.toFixed(1)}" cy="${ty.toFixed(1)}" r="14" fill="none" stroke="var(--red)" stroke-opacity="0.5" class="soc-pulse-ring"/>`);
    const fwLbl = (inc?.observer || inc?.branch || "PAN-OS Firewall").slice(0, 32);
    const srcLbl = inc?.src_ip ? `${inc.src_ip}${inc.src_country ? ` · ${inc.src_country}` : ""}` : "External Threat Source";
    const mkLbl = (px, py, text, col, dashed) => {
      const w = Math.max(120, text.length * 7.2 + 38);
      return `<g>
        <rect x="${px.toFixed(1)}" y="${(py - 16).toFixed(1)}" width="${w.toFixed(1)}" height="32" rx="16" fill="var(--soc-iso-lbl,rgba(30,30,30,.88))" stroke="${dashed ? "#888" : "rgba(255,255,255,.15)"}" ${dashed ? 'stroke-dasharray="5 4"' : ""}/>
        <circle cx="${(px + 18).toFixed(1)}" cy="${py.toFixed(1)}" r="4" fill="${col}"/>
        <text x="${(px + 30).toFixed(1)}" y="${(py + 4.5).toFixed(1)}" fill="var(--soc-iso-txt,#e5e5e5)" font-size="12.5" font-family="var(--f-body)">${esc(text)}</text>
      </g>`;
    };
    parts.push(mkLbl(tx + 22, ty + 30, fwLbl, "var(--teal)", false));
    parts.push(mkLbl(sx - 270, sy + 46, srcLbl.slice(0, 32), "var(--red)", true));
    return raw(`<svg class="soc-iso-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid slice" aria-hidden="true">${parts.join("")}</svg>`);
  };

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
    let clkTimer = null;

    NODE.cleanup = () => { clearInterval(clkTimer) };
    const startClock = () => {
      clearInterval(clkTimer);
      clkTimer = setInterval(() => {
        if (!v.isConnected) return;
        const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
        $$(".soc-live-clk", v).forEach(el => { el.textContent = now });
      }, 1000);
    };

    const verdictCls = vTxt => /true positive/i.test(vTxt || "") ? "tp" : /suspicious/i.test(vTxt || "") ? "susp" : "fp";
    const prioCls = pTxt => (pTxt || "low").toLowerCase();
    const isRiskyAllow = it => it.log_type !== "system" && it.log_type !== "config"
      && (it.severity === "critical" || it.severity === "high")
      && /^(allow|allowed|alert)$/i.test(it.action || "");
    const actChipStyle = a => {
      const u = (a || "").toUpperCase();
      if (/DROP|DENY|BLOCK|RESET|FAIL/.test(u)) return ["var(--orange)", "color-mix(in srgb,var(--orange) 14%,transparent)"];
      if (/ALERT/.test(u)) return ["var(--amber)", "color-mix(in srgb,var(--amber) 14%,transparent)"];
      if (/ALLOW|SUCCESS/.test(u)) return ["var(--green)", "color-mix(in srgb,var(--green) 14%,transparent)"];
      return ["var(--ink)", "rgba(255,255,255,.08)"];
    };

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

    const isPrivateIp = ip => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip || "");
    const prettyRaw = txt => {
      if (!txt) return "";
      const s = String(txt).trim();
      if (s.startsWith("{") || s.startsWith("[")) {
        try { return JSON.stringify(JSON.parse(s), null, 2) } catch { }
      }
      return s;
    };

    const syncHeroCard = () => {
      const curIt = (queueData.items || []).find(x => x.id === selId) || (queueData.items || [])[0] || null;
      const ev = analysis?.event || curIt;
      const isoHost = $("#socaHeroIso", v);
      if (isoHost) isoHost.innerHTML = buildAnalystIsoSvg(ev).s;
      const hTgt = $("#socaHeroTarget", v);
      if (hTgt) hTgt.textContent = ev?.branch || ev?.observer || "Standby";
      const hSig = $("#socaHeroSig", v);
      if (hSig) hSig.textContent = ev?.threat_name || ev?.rule || "Select an incident to inspect";
      const hSc = $("#socaHeroScore", v);
      const scoreVal = analysis?.risk_score != null ? analysis.risk_score : (ev ? calcEventScore(ev) : null);
      if (hSc) hSc.textContent = scoreVal != null ? String(scoreVal) : "—";
      const hVerd = $("#socaHeroVerdict", v);
      if (hVerd) {
        const vt = analysis?.verdict || (loadingResult ? "Analyzing…" : ev ? "Pending Triage" : "Idle");
        hVerd.textContent = vt;
        hVerd.style.color = /true positive/i.test(vt) ? "var(--red)" : /suspicious/i.test(vt) ? "var(--amber)" : "var(--soc-teal)";
      }
    };

    const renderResult = () => {
      syncHeroCard();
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
      const mitreParts = (r.mitre_tags && r.mitre_tags.length) ? r.mitre_tags : (r.mitre || "").split(/\s*[·|]\s*/).filter(Boolean);
      const nextSteps = (r.next_steps && r.next_steps.length)
        ? r.next_steps
        : (r.next_step || "").split(/\s*\d+\)\s*/).map(x => x.trim()).filter(Boolean);
      const vCol = vCls === "tp" ? "var(--red)" : vCls === "susp" ? "var(--amber)" : "var(--soc-teal)";
      const vBg = vCls === "tp" ? "color-mix(in srgb,var(--red) 16%,transparent)" : vCls === "susp" ? "color-mix(in srgb,var(--amber) 16%,transparent)" : "color-mix(in srgb,var(--green) 16%,transparent)";
      const pCol = pCls === "critical" ? "var(--red)" : pCls === "high" ? "var(--orange)" : pCls === "medium" ? "var(--amber)" : "var(--cyan)";
      const actSt = r.action_status || (/deny|drop|reset|block|dicegah|rejected/i.test(r.action || "") ? "blocked" : /allow/i.test(r.action || "") ? "allowed_risk" : "neutral");
      const actBadge = r.action_badge || (actSt === "blocked" ? "BLOCKED" : actSt === "allowed_risk" ? "ALLOWED — RISK" : actSt === "alert_only" ? "ALERT ONLY" : "LOGGED");
      const actDotCls = actSt === "allowed_risk" ? "bad" : actSt === "alert_only" ? "warn" : actSt === "neutral" ? "mut" : "";
      const riskScore = r.risk_score != null ? r.risk_score : calcEventScore(ev);
      const pubSrcIp = ev.src_ip && !isPrivateIp(ev.src_ip);
      const alwThr = cor.src_allowed_threat_24h ?? 0;
      const gpTun = cor.gp_tunnel_ok_24h ?? 0;
      const wi = r.when_info || {};
      const obsSite = cor.obs_asset?.site ? ` (${cor.obs_asset.site})` : "";
      const anomalies = r.anomalies || [];

      if (actBar) {
        actBar.innerHTML = html`
          <button type="button" class="soc-lime-btn sm" id="socaCopyMd">${t("Copy Brief")}</button>
          ${ev.src_ip ? html`<button type="button" class="soc-pill soc-btn-sm" id="socaGoMon">${t("View in Live Monitoring")}</button>` : ""}
        `.s;
        $("#socaCopyMd", actBar).onclick = e => {
          navigator.clipboard?.writeText(r.markdown).then(() => {
            toast(t("Copied"));
            const btn = e.currentTarget;
            if (btn) { btn.textContent = "Copied ✓"; setTimeout(() => { if (btn.isConnected) btn.textContent = t("Copy Brief") }, 1500) }
          });
        };
        $("#socaGoMon", actBar)?.addEventListener("click", () => {
          (NODE.F.soc ||= { hours: 24, host: "", zone: "", action: "", q: "" }).q = `src:${ev.src_ip}`;
          location.hash = "#/soc";
        });
      }

      box.innerHTML = html`
        <!-- ZONE 1: EXECUTIVE VERDICT & RATIONALE -->
        <div class="soca-verdict-card v-${vCls}">
          <div class="soca-vc-head">
            <div class="soca-vc-badges">
              <span class="soc-chip soca-vc-main" style="color:${vCol};background:${vBg}">${r.verdict.toUpperCase()}</span>
              <span class="soc-chip" style="color:${pCol};border-color:${pCol};padding:3px 11px;font-weight:600">${t("Priority")} · ${r.priority}</span>
              <span class="soca-enf-pill is-${actSt}"><i></i>${actBadge}</span>
              ${tr.status && tr.status !== "open" ? html`<span class="soca-tr-pill ${trMeta.cls}">${trMeta.lbl}</span>` : ""}
            </div>
            <div class="soca-vc-score">
              <div class="soca-score-ring" style="--sc-col:${vCol}">
                <b class="mono">${riskScore}</b><span>/100</span>
              </div>
              <div class="soca-score-meta">
                <span>${r.confidence || "High"} conf.</span>
                <b class="mono">${r.engine}</b>
              </div>
            </div>
          </div>

          ${r.rationale ? html`<p class="soca-vc-why">${r.rationale}</p>` : ""}

          ${mitreParts.length ? html`
            <div class="soca-vc-mitre">
              <span class="mono sm mute">MITRE</span>
              ${mitreParts.map(mp => html`<span class="soc-chip soca-mitre-chip">${mp}</span>`)}
            </div>` : ""}
        </div>

        <!-- ZONE 2: UNIFIED TRIAGE & CONTAINMENT WORKBENCH -->
        ${(r.fp && canOpNow) || ev.src_ip ? html`
          <div class="soca-workbench-card">
            ${r.fp && canOpNow ? html`
              <div class="soca-wb-row">
                <span class="soca-disp-lbl">L2 Disposition</span>
                <div class="soca-disp-btns">
                  <button type="button" class="soc-pill soc-btn-sm soca-disp-btn ${tr.status === "reviewed" ? "on" : ""}" data-tr-act="reviewed">✓ Reviewed</button>
                  <button type="button" class="soc-pill soc-btn-sm soca-disp-btn ${tr.status === "escalated" ? "on bad" : ""}" data-tr-act="escalated">▲ Escalate</button>
                  <button type="button" class="soc-pill soc-btn-sm soca-disp-btn ${tr.status === "false_positive" ? "on" : ""}" data-tr-act="false_positive">✕ False Positive</button>
                  ${tr.status !== "open" ? html`<button type="button" class="soc-pill soc-btn-sm" data-tr-act="open">Reopen</button>` : ""}
                </div>
                ${tr.updated_by ? html`<span class="soca-disp-meta mono">${trMeta.lbl} · <b>${tr.updated_by}</b>${tr.updated_at ? ` (${new Date(tr.updated_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })})` : ""}</span>` : ""}
              </div>
              <form class="soca-note-form" id="socaNoteForm">
                <input id="socaTrNote" class="soca-note-in" type="text" value="${tr.note || ""}" maxlength="300" placeholder="Add L2 shift handover note (Enter to save)…">
                <button type="submit" class="soc-pill soc-btn-sm" id="socaSaveNoteBtn">Save Note</button>
              </form>` : ""}

            ${ev.src_ip ? html`
              <div class="soca-wb-row soca-wb-intel">
                <span class="soca-disp-lbl">Intel &amp; Containment</span>
                <div class="soca-intel-links">
                  ${pubSrcIp ? html`
                    <a class="soc-pill soc-btn-sm" href="https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ev.src_ip)}" target="_blank" rel="noopener">VirusTotal ↗</a>
                    <a class="soc-pill soc-btn-sm" href="https://www.abuseipdb.com/check/${encodeURIComponent(ev.src_ip)}" target="_blank" rel="noopener">AbuseIPDB ↗</a>
                    <a class="soc-pill soc-btn-sm" href="https://www.shodan.io/host/${encodeURIComponent(ev.src_ip)}" target="_blank" rel="noopener">Shodan ↗</a>
                    <a class="soc-pill soc-btn-sm" href="https://viz.greynoise.io/ip/${encodeURIComponent(ev.src_ip)}" target="_blank" rel="noopener">GreyNoise ↗</a>
                  ` : html`<span class="soc-chip soc-chip-out mono">Internal RFC1918 IP (${ev.src_ip})</span>`}
                </div>
                ${cor.edl_blocked
                  ? html`<span class="soca-edl-done mono">✓ Blocked in Panorama EDL</span>`
                  : (canOpNow && pubSrcIp ? html`<button type="button" class="soc-pill soc-btn-exit" id="socaBlockEdl" style="margin-left:auto">⊘ Block ${ev.src_ip} in EDL</button>` : "")}
              </div>` : ""}
          </div>` : ""}

        <!-- ZONE 3: 4 QUANTITATIVE CORRELATION METRICS -->
        <div class="soca-cor-neo">
          <div class="soca-cor-tile">
            <span>${ev.src_ip ? t("Source IP Hits (24h)") : t("Similar Events (24h)")}</span>
            <div class="thin soca-cor-num">${num(cor.src_hits_24h || 0)}</div>
            <div class="soca-cor-sub mono">${(cor.src_targets_24h || 0) > 1 ? `${num(cor.src_targets_24h)} target hosts` : "24h window"}</div>
          </div>
          <div class="soca-cor-tile ${alwThr > 0 || (ev.log_type === "globalprotect" && gpTun > 0) ? "is-alert" : ""}">
            <span>${ev.log_type === "globalprotect" ? "GP Tunnels / Allowed" : "Threat Allowed (24h)"}</span>
            <div class="thin soca-cor-num ${alwThr > 0 || (ev.log_type === "globalprotect" && gpTun > 0) ? "bad" : "ok"}">${num(ev.log_type === "globalprotect" ? gpTun : alwThr)}</div>
            <div class="soca-cor-sub">${(ev.log_type === "globalprotect" ? gpTun : alwThr) > 0 ? "Needs verification" : "0 unblocked sessions"}</div>
          </div>
          <div class="soca-cor-tile">
            <span>${showSigs ? t("Unique Signatures") : t("Failed Auth (24h)")}</span>
            <div class="thin soca-cor-num">${num(showSigs ? (cor.src_sigs_24h || 0) : (cor.src_fail_24h || 0))}</div>
            <div class="soca-cor-sub">${showSigs ? `${num(cor.src_fail_24h || 0)} failed auth` : `${num(cor.src_users_24h || 0)} user(s)`}</div>
          </div>
          <div class="soca-cor-tile" title="${timeLabel} · ${cor.ongoing ? t("Ongoing (<15m)") : "Idle >15m"}">
            <span>${t("Activity & Window")}</span>
            <div class="soca-cor-txt ${cor.ongoing ? "bad" : "ok"}">${r.off_hours ? "Off-hours" : "Work hours"} · ${cor.ongoing ? "Active <15m" : "Idle >15m"}</div>
            <div class="soca-cor-sub">${r.off_hours ? "Outside business hrs" : "Business hours"}</div>
          </div>
        </div>

        ${r.ai_markdown ? html`
          <div class="soca-ai-callout">
            <div class="soca-ai-hd"><span class="mono">✦ AI LLM Assessment</span><span class="sm mute">${r.engine}</span></div>
            <pre class="soca-ai-body">${r.ai_markdown}</pre>
          </div>` : ""}

        <!-- ZONE 4: STRUCTURED 5W+1H DECISION BRIEF -->
        <div class="soca-5w-neo">
          <div class="soca-5w-item">
            <span class="soca-5w-k">What</span>
            <div class="soca-5w-v">
              <div class="soca-what-ttl">${ev.threat_name || ev.rule || ev.subtype || "Security Event"}</div>
              <div class="soca-meta-chips">
                <span class="soc-chip soc-chip-out mono">${(ev.log_type || "event").toUpperCase()}${ev.subtype ? ` · ${ev.subtype}` : ""}</span>
                ${ev.rule ? html`<span class="soc-chip soc-chip-out mono">Rule: ${ev.rule}</span>` : ""}
                ${ev.app ? html`<span class="soc-chip soc-chip-out mono">App: ${ev.app}</span>` : ""}
                ${ev.url_category ? html`<span class="soc-chip soc-chip-out mono">URL: ${ev.url_category}</span>` : ""}
              </div>
              ${anomalies.length ? html`
                <div class="soca-anom-list">
                  ${anomalies.map(a => html`<span class="soca-anom-tag">• ${a}</span>`)}
                </div>` : ""}
            </div>
          </div>

          <div class="soca-5w-item">
            <span class="soca-5w-k">Who &amp; Where</span>
            <div class="soca-5w-v">
              <div class="soca-flow-box">
                ${ev.src_ip ? html`
                  <button type="button" class="soca-ip-chip mono click" data-copy-ip="${ev.src_ip}" title="Copy Source IP">${ev.src_ip}${ev.src_country ? ` · ${ev.src_country}` : ""}${ev.username ? ` · ${ev.username}` : ""}</button>
                  <span class="soca-flow-arr">→</span>
                ` : ""}
                <span class="soca-ip-chip dst mono">${ev.dst_ip ? `${ev.dst_ip}${ev.dst_port ? `:${ev.dst_port}` : ""}` : (ev.observer || "Panorama")}</span>
                ${ev.observer ? html`<span class="soca-flow-meta mono">via <b>${ev.observer}</b>${obsSite}</span>` : ""}
                ${ev.src_zone || ev.dst_zone ? html`<span class="soca-flow-meta mono">${ev.src_zone || "—"} → ${ev.dst_zone || "—"}</span>` : ""}
              </div>
              ${cor.src_asset || cor.dst_asset ? html`
                <div class="soca-asset-row sm mute">
                  ${cor.src_asset ? html`<span>Source Asset: <b>${cor.src_asset.name}</b> (${cor.src_asset.site || "-"})</span>` : ""}
                  ${cor.dst_asset ? html`<span>Target Asset: <b>${cor.dst_asset.name}</b> (${cor.dst_asset.site || "-"})</span>` : ""}
                </div>` : ""}
            </div>
          </div>

          <div class="soca-5w-item">
            <span class="soca-5w-k">When</span>
            <div class="soca-5w-v">
              <div class="soca-when-chips">
                <span class="mono hi">${wi.detected || r.when}</span>
                ${wi.first_seen ? html`<span class="sm mute mono">First seen: ${wi.first_seen}</span>` : ""}
              </div>
            </div>
          </div>

          <div class="soca-5w-item">
            <span class="soca-5w-k">Enforcement</span>
            <div class="soca-5w-v hi soca-act-line">
              <i class="soc-dot-p ${actDotCls}"></i>
              <span>${r.action}</span>
            </div>
          </div>

          <div class="soca-5w-item is-next">
            <span class="soca-5w-k lime">Next Step</span>
            <ol class="soca-steps">
              ${(nextSteps.length ? nextSteps : [r.next_step]).map((stepTxt, idx) => html`
                <li><span class="soca-step-n">${idx + 1}</span><span>${stepTxt}</span></li>`)}
            </ol>
          </div>
        </div>

        <div class="soca-det-stack">
          <details class="soca-det-neo">
            <summary><span class="soca-chev">▸</span>${t("View Markdown Format")}</summary>
            <pre class="mono soca-pre-neo">${r.markdown}</pre>
          </details>
          ${ev.raw ? html`
            <details class="soca-det-neo">
              <summary><span class="soca-chev">▸</span>${t("Raw Log / JSON Payload")}</summary>
              <pre class="mono soca-pre-neo teal">${prettyRaw(ev.raw)}</pre>
            </details>` : ""}
        </div>
      `.s;

      $$("[data-copy-ip]", box).forEach(b => b.onclick = () => {
        navigator.clipboard?.writeText(b.dataset.copyIp).then(() => toast(`Copied ${b.dataset.copyIp}`));
      });

      $("#socaBlockEdl", box)?.addEventListener("click", async e => {
        const btn = e.currentTarget;
        btn.disabled = true;
        try {
          await post("/soc/edl", { ip: ev.src_ip, reason: (ev.threat_name || r.verdict || "Blocked via L2 Threat Analyst").slice(0, 200) });
          if (analysis?.correlation) analysis.correlation.edl_blocked = true;
          toast(`Blocked ${ev.src_ip} in Panorama EDL`);
          renderResult();
        } catch (er) { fail(er); btn.disabled = false }
      });

      const saveTriage = async (status, triggerBtn) => {
        const note = ($("#socaTrNote", box)?.value || "").trim();
        if (triggerBtn) triggerBtn.disabled = true;
        try {
          const res = await post("/soc/analyst/triage", { fp: r.fp, status, note });
          analysis.triage = { status: res.status, note: res.note, updated_by: res.updated_by, updated_at: res.updated_at };
          const qIt = (queueData.items || []).find(x => x.fp === r.fp);
          if (qIt) { qIt.triage_status = res.status; qIt.triage_note = res.note; qIt.triage_by = res.updated_by; qIt.triage_at = res.updated_at }
          toast(`Saved: ${(TRIAGE_META[status]?.lbl || status)}`);
          renderPage();
        } catch (er) {
          fail(er);
          if (triggerBtn) triggerBtn.disabled = false;
        }
      };

      $$("[data-tr-act]", box).forEach(btn => btn.onclick = () => saveTriage(btn.dataset.trAct, btn));
      $("#socaNoteForm", box)?.addEventListener("submit", e => {
        e.preventDefault();
        saveTriage(tr.status && tr.status !== "open" ? tr.status : "reviewed", $("#socaSaveNoteBtn", box));
      });
    };

    let anSeq = 0;
    const runAnalyze = async payload => {
      const mySeq = ++anSeq;
      loadingResult = true;
      renderResult();
      try {
        const res = await post("/soc/analyst/analyze", payload);
        if (!v.isConnected || mySeq !== anSeq) return;
        analysis = res;
      } catch (err) {
        if (!v.isConnected || mySeq !== anSeq) return;
        analysis = null;
        fail(err);
      } finally {
        if (mySeq === anSeq) {
          loadingResult = false;
          renderResult();
        }
      }
    };

    const renderPage = () => {
      const items = queueData.items || [];
      const critAllow = items.filter(isRiskyAllow).length;
      const critCnt = items.filter(x => x.severity === "critical").length;
      const highCnt = items.filter(x => x.severity === "high").length;
      const critPct = items.length ? Math.round((critCnt / items.length) * 100) : 0;
      const nowTime = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
      const engLbl = queueData.ai_configured ? `AI LLM (${queueData.ai_model || "custom"})` : "SOC L2 Engine";
      const curIt = items.find(x => x.id === selId) || items[0] || null;

      v.innerHTML = html`
        <div class="soc-shell soc-neo">
          <!-- HERO -->
          <section class="soc-hero-neo soca-hero-neo">
            <div id="socaHeroIso">${buildAnalystIsoSvg(analysis?.event || curIt)}</div>
            <div class="soc-hero-scrim"></div>

            <div class="soc-hero-bar">
              <div class="row" style="gap:14px;min-width:0;flex-wrap:wrap">
                <span class="mono soc-brand-word">Panorama<b style="color:var(--soc-lime)">SOC</b></span>
                <nav class="soc-seg soc-pill soca-nav-pill">
                  <button type="button" id="socaNavMon">Live Monitoring</button>
                  <button type="button" class="on">Threat Analyst</button>
                </nav>
              </div>
              <div class="row" style="gap:10px">
                <span class="soc-live-tag"><i class="soc-dot-p live"></i>${engLbl} <b class="mono soc-live-clk">${nowTime}</b> WIB</span>
              </div>
            </div>

            <div class="soc-hero-title">
              <div class="row" style="gap:8px;margin-bottom:10px;flex-wrap:wrap">
                <span class="soc-pan-pill">
                  <svg viewBox="0 0 24 24"><path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/></svg>L2 TRIAGE
                </span>
                <span class="soc-hero-sync">${t("Automated security validation · incident briefing")}</span>
              </div>
              <h1 class="thin">Threat<br>Analyst</h1>
            </div>

            <div class="soc-glass soc-top-threat">
              <div class="soc-tt-hd">
                <span class="row" style="gap:7px">
                  <svg viewBox="0 0 24 24" stroke="var(--soc-lime)"><path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/><path d="M9 12l2 2 4-4"/></svg>
                  Verdict
                </span>
                <span id="socaHeroTarget" class="soc-tt-zone" style="max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${curIt?.branch || curIt?.observer || "Standby"}</span>
              </div>
              <p id="socaHeroSig" class="soc-tt-nm">${curIt?.threat_name || curIt?.rule || "Select an incident"}</p>
              <div class="soc-tt-metric">
                <span id="socaHeroScore" class="thin soc-tt-num">${curIt ? calcEventScore(curIt) : "—"}</span>
                <span id="socaHeroVerdict" class="soc-tt-sev" style="color:var(--red)">${analysis?.verdict || "Pending"}</span>
              </div>
              <button type="button" class="soc-lime-btn" id="socaOpenBriefBtn">Open Brief</button>
            </div>
          </section>

          <!-- CONTROL STRIP -->
          <div class="soc-flt-row">
            <label class="soc-pill soc-flt-sel">
              <span>${t("Window")}</span>
              <select id="socaHours">
                ${[[1, t("Last 1 Hour")], [6, t("Last 6 Hours")], [24, t("Last 24 Hours")], [168, t("Last 7 Days")]].map(([h, lbl]) => html`<option value="${h}" ${st.hours == h ? "selected" : ""}>${lbl}</option>`)}
              </select>
            </label>
            <span class="soc-pill soc-flt-sel">
              <span>${t("Engine")}</span>
              <b style="color:var(--soc-txt-hi);font-weight:500">${engLbl}</b>
            </span>
            <button type="button" class="soca-new-crit-btn" id="socaNewPill" ${raw(newCritCount > 0 ? "" : "hidden")}>+${newCritCount} new critical · Refresh</button>
            <span style="flex:1"></span>
            <button type="button" class="soc-pill soc-btn-sm" id="socaRef">${t("Refresh")}</button>
            ${isAdmin ? html`<button type="button" class="soc-pill soc-btn-sm" id="socaAiCfg">${t("AI Config")}</button>` : ""}
          </div>

          <!-- 4 KPI TILES -->
          <section class="soc-kpis-neo">
            <div class="soc-tile soc-kpi-neo">
              <div class="soc-kpi-hd">
                <svg viewBox="0 0 24 24"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>
                <span>${t("Priority Incidents")}</span>
              </div>
              <div class="soc-kpi-val thin">${num(items.length)}</div>
              <div class="soc-kpi-sub"><span style="color:var(--soc-lime)">${newCritCount > 0 ? `+${newCritCount} new` : "Active queue"}</span> · last ${st.hours}h</div>
            </div>

            <div class="soc-tile soc-kpi-neo">
              <div class="soc-kpi-hd">
                <svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>
                <span>${t("Critical / High (Allowed)")}</span>
              </div>
              <div class="soc-kpi-val thin">${num(critAllow)}</div>
              <div class="soc-kpi-sub">
                ${critAllow === 0
                  ? html`<span style="color:var(--soc-teal)">All blocked</span> · no leakage`
                  : html`<span style="color:var(--red)">${num(critAllow)} allowed</span> · needs immediate review`}
              </div>
            </div>

            <div class="soc-tile soc-kpi-neo">
              <div class="soc-kpi-hd">
                <svg viewBox="0 0 24 24"><path d="M12 3l10 18H2z"/><path d="M12 10v4M12 18h.01"/></svg>
                <span>Critical</span>
              </div>
              <div class="soc-kpi-val thin">${num(critCnt)}</div>
              <div class="soc-kpi-sub"><span style="color:var(--red)">${critPct}%</span> of priority queue</div>
            </div>

            <div class="soc-tile soc-kpi-neo">
              <div class="soc-kpi-hd">
                <svg viewBox="0 0 24 24"><path d="M3 17l6-6 4 4 8-8"/><path d="M14 7h7v7"/></svg>
                <span>High</span>
              </div>
              <div class="soc-kpi-val thin">${num(highCnt)}</div>
              <div class="soc-kpi-sub">${highCnt ? `${Math.round((highCnt / Math.max(1, items.length)) * 100)}% of priority queue` : "No high-severity in window"}</div>
            </div>
          </section>

          <!-- MAIN WORKBENCH -->
          <section class="soca-neo-main">
            <!-- LEFT: INCIDENT QUEUE / MANUAL LOG -->
            <div class="soc-tile soca-neo-queue">
              <div class="soc-seg" style="margin-bottom:12px">
                <button type="button" class="${st.tab === "queue" ? "on" : ""}" data-atab="queue">${t("Incident Queue")} (${items.length})</button>
                <button type="button" class="${st.tab === "manual" ? "on" : ""}" data-atab="manual">${t("Manual Log Analysis")}</button>
              </div>

              ${st.tab === "queue" ? html`
                <div class="soca-cats-neo">
                  ${CATS.map(([ck, cl]) => html`<button type="button" class="soca-cat-neo ${st.category === ck ? "on" : ""}" data-acat="${ck}">${cl}</button>`)}
                </div>
                <form class="soc-pill soc-kql-pill soca-qsearch-neo" id="socaSearchF">
                  <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4-4"/></svg>
                  <input id="socaQ" type="search" value="${st.q || ""}" placeholder="${t("Search IP, threat, application, or firewall…")}">
                  ${st.q ? html`<button type="button" class="soc-kql-x" id="socaQClr" title="${t("Clear")}">×</button>` : ""}
                </form>
                <div class="soca-qlist-neo" id="socaQList">
                  ${loadingQueue ? html`<div class="soca-empty"><i class="spin"></i><span>${t("Loading incident queue…")}</span></div>`
                    : items.length ? items.map(it => {
                      const risky = isRiskyAllow(it);
                      const sn = sevNorm(it.severity);
                      const sm = SEV_META[sn] || SEV_META.low;
                      const actLbl = it.action ? it.action.toUpperCase() : (it.log_type === "system" || it.log_type === "config" ? it.log_type.toUpperCase() : "ALERT");
                      const [ac, ab] = actChipStyle(actLbl);
                      const hasFlow = Boolean(it.src_ip || it.dst_ip);
                      const trM = it.triage_status && it.triage_status !== "open" ? TRIAGE_META[it.triage_status] : null;
                      return html`
                        <div class="soca-q-neo click ${selId === it.id ? "on" : ""} ${risky ? "is-risky" : ""} ${it.triage_status === "false_positive" || it.triage_status === "reviewed" ? "is-done" : ""}" data-qid="${it.id}">
                          <div class="soca-q-top">
                            <span class="soc-chip" style="color:${sm.color};background:${sm.bg}">${sm.label.toUpperCase()}</span>
                            <span class="soc-chip" style="color:${ac};background:${ab}">${actLbl}</span>
                            ${risky ? html`<span class="soca-risk-tag">ALLOW RISK</span>` : ""}
                            ${trM ? html`<span class="soca-tr-pill ${trM.cls}">${trM.lbl}</span>` : ""}
                            <span class="soc-chip soc-chip-out mono">${num(it.hits)}×</span>
                            ${(it.distinct_ips || 0) > 1 ? html`<span class="soc-tv-qcamp mono">${num(it.distinct_ips)} IPs</span>` : ""}
                            <span class="soca-q-tm mono">${new Date(it.last_ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}</span>
                          </div>
                          <div class="soca-q-sig">${it.threat_name || it.rule || it.log_type}</div>
                          <div class="soca-q-flow mono">${hasFlow ? `${(it.distinct_ips || 0) > 1 ? `${it.distinct_ips} source IPs` : (it.src_ip || "-")} → ${it.dst_ip || "-"}` : `Host: ${it.observer || "-"}`}${it.src_country ? ` · ${it.src_country}` : ""}</div>
                          <div class="soca-q-fw">${it.app || it.log_type}${hasFlow && it.observer ? ` · ${it.observer}` : ""}</div>
                        </div>`;
                    }) : html`<div class="soc-empty-sm">${t("No priority security alerts in this category & time range.")}</div>`}
                </div>
              ` : html`
                <form id="socaManF" class="soca-man-neo">
                  <label class="soca-man-lbl">
                    <span>${t("Paste Palo Alto Panorama / Elastic SIEM Log (JSON, CSV Syslog, or plain text)")}</span>
                    <textarea id="socaRaw" rows="13" class="mono soca-man-ta" placeholder='{"@timestamp":"2026-12-19T13:05:00+07:00","observer":{"name":"PAN-M300-HO"},"source":{"ip":"185.220.101.5"},"destination":{"ip":"10.181.2.10","port":53},"network":{"application":"dns"},"panw":{"panos":{"action":"allow"}},"event":{"severity":"critical"},"message":"DNS Tunneling / C2 Beacon Detected"}'>${st.raw || ""}</textarea>
                  </label>
                  <div class="soca-json-st sm" id="socaJsonSt"></div>
                  <div class="row" style="justify-content:space-between;margin-top:10px;flex-wrap:wrap;gap:6px">
                    <div class="row" style="gap:6px;flex-wrap:wrap">
                      <button type="button" class="soc-pill soc-btn-sm" id="socaFmtJson">Format &amp; Validate</button>
                      <button type="button" class="soc-pill soc-btn-sm" id="socaLoadSample">Load Sample</button>
                      <button type="button" class="soc-pill soc-btn-sm" id="socaCopyPrompt">${t("Copy L2 Prompt")}</button>
                    </div>
                    <button class="soc-lime-btn sm" type="submit">${t("Analyze Now")}</button>
                  </div>
                </form>
              `}
            </div>

            <!-- RIGHT: L2 ANALYST DECISION BRIEF -->
            <div id="socaBrief" class="soc-tile soca-neo-brief">
              <div class="soc-tile-hd" style="margin-bottom:0">
                <h2>${t("L2 Analyst Decision Brief")}</h2>
                <div class="row" style="gap:8px;flex-wrap:wrap" id="socaResAct"></div>
              </div>
              <div id="socaRes"></div>
            </div>
          </section>
        </div>
      `.s;

      $("#socaNavMon", v)?.addEventListener("click", () => { location.hash = "#/soc" });
      $("#socaOpenBriefBtn", v)?.addEventListener("click", () => { $("#socaBrief", v)?.scrollIntoView({ behavior: "smooth", block: "start" }) });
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

    let qSeq = 0;
    const loadQueue = async () => {
      const mySeq = ++qSeq;
      loadingQueue = true;
      newCritCount = 0;
      renderPage();
      const p = new URLSearchParams({ hours: String(st.hours), category: st.category || "security", limit: "45" });
      if (st.q) p.set("q", st.q);
      try {
        const res = await api(`/soc/analyst/queue?${p}`);
        if (!v.isConnected || mySeq !== qSeq) return;
        queueData = res;
        knownCritIds = new Set((queueData.items || []).filter(x => x.severity === "critical").map(x => x.id));
      } catch (er) {
        if (!v.isConnected || mySeq !== qSeq) return;
        fail(er);
      } finally {
        if (mySeq === qSeq) loadingQueue = false;
      }
      if (!v.isConnected || mySeq !== qSeq) return;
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
      if (selId && st.tab === "queue") runAnalyze({ event_id: selId });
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
    startClock();
    every(45, checkNewCritical);
  };
})();

Object.assign(NODE.ID, { "Updated": "Diperbarui", "next in": "berikutnya", "Fetch now": "Ambil sekarang", "Log sources": "Sumber log", "Example data is mixed in. It is not from your firewalls.": "Ada data contoh yang tercampur. Data itu bukan dari firewall Anda.", "Remove example data": "Hapus data contoh", "Panorama is not connected yet.": "Panorama belum terhubung.", "Connect it, or send PAN-OS syslog to": "Hubungkan, atau kirim syslog PAN-OS ke", "Connect Panorama": "Hubungkan Panorama", "Show example data": "Tampilkan data contoh",
  "Serious threats let through": "Ancaman serius yang lolos", "high in total": "tinggi seluruhnya", "Blocked": "Diblokir", "of all events": "dari semua event", "Failed sign-ins": "Gagal masuk", "from": "dari", "addresses": "alamat", "Firewalls reporting": "Firewall yang melapor", "silent": "diam", "All send logs": "Semua mengirim log", "Block list": "Daftar blokir", "addresses blocked by us": "alamat kita blokir",
  "Search, for example severity:critical": "Cari, misalnya severity:critical", "Last hour": "1 jam terakhir", "Last 6 hours": "6 jam terakhir", "Last 7 days": "7 hari terakhir", "Last 30 days": "30 hari terakhir", "All zones": "Semua zona", "All actions": "Semua aksi", "Search help": "Bantuan pencarian", "Export CSV": "Ekspor CSV", "Incidents to check": "Insiden yang perlu dicek", "Open Threat Analyst": "Buka Threat Analyst", "Threats over time": "Ancaman dari waktu ke waktu", "peak": "puncak",
  "Patterns found": "Pola yang ditemukan", "Show logs": "Lihat log", "Block": "Blokir", "Most seen applications": "Aplikasi terbanyak", "Blocked web categories": "Kategori web diblokir", "Show users": "Lihat pengguna", "users connected": "pengguna tersambung", "of sign-ins succeeded": "percobaan masuk berhasil", "sources": "sumber", "Let through": "Lolos", "No incidents in this period.": "Tidak ada insiden pada periode ini.", "Loading": "Memuat",
  "No security logs in this period": "Tidak ada log keamanan pada periode ini", "serious threats were let through": "ancaman serius lolos", "serious threats wait for a check, all blocked": "ancaman serius menunggu dicek, semuanya diblokir", "No serious threat got through": "Tidak ada ancaman serius yang lolos", "High": "Tinggi", "Medium": "Sedang", "Low": "Rendah" });
