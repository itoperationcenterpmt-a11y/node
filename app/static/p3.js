/* Configure and Admin */
const diffStats = lines => {
  let add = 0, del = 0;
  for (const l of lines || []) {
    if (l.startsWith("+") && !l.startsWith("+++")) add++;
    else if (l.startsWith("-") && !l.startsWith("---")) del++;
  }
  return { add, del };
};
const diffHtml = lines => {
  const { add, del } = diffStats(lines);
  return html`${lines.length ? html`<div class="cfg-diff-sum mono"><span class="is-add">+${add} added</span><span class="is-del">-${del} removed</span></div>` : ""}<pre class="out diff">${lines.length ? lines.map(l => html`<span class="${l.startsWith("+") && !l.startsWith("+++") ? "a" : l.startsWith("-") && !l.startsWith("---") ? "d" : l.startsWith("@@") ? "h" : ""}">${l}</span>\n`) : t("No differences")}</pre>`;
};
const tabBar = (list, cur) => html`<div class="tabs">${list.map(([k, l]) => html`<button data-t="${k}" class="${k === cur ? "on" : ""}">${t(l)}</button>`)}</div>`;
const mlabel = m => t({ checks: "Daily Checks", people: "Personnel", ssh: "SSH", remote: "Tools", ipam: "IPAM", cmdb: "CMDB assets", reference: "Reference", utilities: "Utilities", clients: "Clients", wifi: "Wi-Fi", ifaces: "Interfaces", sites: "Sites", maintenance: "Maintenance", map: "Service map", services: "CMDB services", apps: "Applications", servers: "Servers", traffic: "Traffic", siem: "Security events", siemrules: "Security rules" }[m] || m.charAt(0).toUpperCase() + m.slice(1));
const BUILTIN = ["name", "ip", "site", "vendor", "model"];

NODE.pages.configure = async (v, r) => {
  const admin = S.user.role === "admin", op = S.user.role !== "viewer";
  const CFG_IC = {
    backups: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v12m0 0-4-4m4 4 4-4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>',
    push: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M22 2 11 13"/><path d="m22 2-7 20-4-9-9-4 20-7z"/></svg>',
    compliance: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
    jobs: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    templates: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>',
  };
  const tabs = [["backups", "Backups"], ["push", "Push"], ["compliance", "Compliance"], ["jobs", "Jobs"], ...(admin ? [["templates", "Templates"]] : [])];
  const initTab = tabs.some(x => x[0] === r?.q?.get("tab")) ? r.q.get("tab") : "backups";
  let tab = initTab;
  let retryDraft = null;
  const [devs, pr, initSnaps, initDrift, initComp, initJobs] = await Promise.all([
    api("/devices").then(l => l.filter(d => !S.site || d.site === S.site)),
    api("/profiles").catch(() => []),
    api("/config/snapshots").catch(() => []),
    api("/config/drift").catch(() => []),
    api("/config/compliance").catch(() => []),
    api("/config/jobs").catch(() => []),
  ]);
  const prMap = Object.fromEntries(pr.map(p => [p.key, p.name]));
  const sshDevs = devs.filter(d => d.enabled !== false && d.ssh_cred);
  const tabBadges = {
    backups: (() => {
      const bIds = new Set((initSnaps || []).map(x => x.device_id));
      const miss = sshDevs.filter(d => !bIds.has(d.id)).length;
      return miss > 0 ? { txt: String(miss), cls: "warn", title: `${miss} missing backups` } : null;
    })(),
    compliance: (() => {
      const bad = (initComp || []).filter(x => !x.pass).length + (initDrift || []).filter(x => x.drifted).length;
      return bad > 0 ? { txt: String(bad), cls: "bad", title: `${bad} compliance/drift issues` } : null;
    })(),
    jobs: (() => {
      if ((initJobs || []).some(j => j.status === "running")) return { txt: "LIVE", cls: "live", title: "Job running" };
      const fail = (initJobs || [])[0]?.fail_count || 0;
      return fail > 0 ? { txt: String(fail), cls: "bad", title: `${fail} failed in latest job` } : null;
    })(),
  };

  const renderCfgTabs = cur => html`<div class="tabs cfg-tabs">${tabs.map(([k, l]) => {
    const bd = tabBadges[k];
    return html`<button data-t="${k}" class="${k === cur ? "on" : ""}">${raw(CFG_IC[k] || "")}<span>${t(l)}</span>${bd ? html`<em class="cfg-tbd is-${bd.cls}" title="${bd.title}">${bd.txt}</em>` : ""}</button>`;
  })}</div>`.s;

  const open = async (k, sync = true) => {
    tab = k;
    if (sync) history.replaceState(null, "", "#/configure?tab=" + k);
    v.innerHTML = renderCfgTabs(tab) + `<div id="tb"></div>`;
    $$("[data-t]", v).forEach(b => b.onclick = () => open(b.dataset.t));
    await T[k]($("#tb", v));
  };

  const approveGolden = (sid, devName, onDone) => confirmBox(
    `${t("Approve the latest configuration as the new Golden baseline for")} ${devName}?`,
    async () => {
      try {
        await post(`/config/snapshots/${sid}/golden`);
        toast(t("Golden baseline updated"));
        onDone();
      } catch (er) { fail(er) }
    }
  );

  const openSnapModal = async sid => {
    const s = await api("/config/snapshots/" + sid);
    const allLines = (s.content || "").split("\n");
    const m = modal(html`
      <div class="row" style="margin-bottom:8px;gap:10px">
        <div><h3 style="margin:0">${s.device}</h3><div class="mute sm">${dt(s.taken_at)} · <span class="mono">${(s.sha || "").slice(0, 8)}</span> · ${allLines.length} lines</div></div>
        <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
      </div>
      <div class="row" style="gap:8px;margin-bottom:8px;flex-wrap:wrap">
        <input type="search" id="snSearch" placeholder="${t("Filter lines in config (e.g. vlan, ntp, interface)…")}" style="flex:1;min-width:200px;min-height:32px;padding:4px 10px">
        <span class="mute sm mono" id="snCnt">${allLines.length} lines</span>
        <button type="button" class="btn sm" id="snCp">${ic("copy")}${t("Copy")}</button>
        <button type="button" class="btn sm" id="snDl">${ic("dl")}${t("Download .cfg")}</button>
      </div>
      <pre class="out cfg-viewer" id="snPre" style="max-height:58vh;overflow:auto"></pre>
      <div class="row" style="justify-content:flex-end;margin-top:10px"><button type="button" class="btn" data-act="closeModal">${t("Close")}</button></div>`);
    const renderLines = qStr => {
      const ql = (qStr || "").trim().toLowerCase();
      const matched = ql ? allLines.map((ln, i) => [i + 1, ln]).filter(([, ln]) => ln.toLowerCase().includes(ql)) : allLines.map((ln, i) => [i + 1, ln]);
      $("#snCnt", m).textContent = ql ? `${matched.length} / ${allLines.length} matches` : `${allLines.length} lines`;
      $("#snPre", m).innerHTML = matched.length
        ? matched.map(([no, ln]) => `<span class="cfg-ln"><i class="cfg-lno">${no}</i>${esc(ln)}</span>`).join("\n")
        : `<span class="mute">${esc(t("No matching lines"))}</span>`;
    };
    renderLines("");
    $("#snSearch", m).oninput = e => renderLines(e.target.value);
    $("#snCp", m).onclick = () => navigator.clipboard?.writeText(s.content || "").then(() => toast(t("Copied")));
    $("#snDl", m).onclick = () => {
      const blob = new Blob([s.content || ""], { type: "text/plain;charset=utf-8" });
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
      a.download = `${(s.device || "device").replace(/[^a-z0-9_-]/gi, "_")}-${(s.sha || "cfg").slice(0, 8)}.cfg`;
      a.click(); URL.revokeObjectURL(a.href);
    };
  };

  const T = {
    async backups(el) {
      let dev = "", q = "", searchMode = "table", goldenOnly = false, showAllMiss = false;
      const openCompare = async (a, b, approveInfo = null) => {
        try {
          const d = await api(`/config/diff?a=${a}&b=${b}`);
          const m = modal(html`<h3>${d.a.device} → ${d.b.device}</h3><div class="mute sm">${dt(d.a.taken_at)} → ${dt(d.b.taken_at)}</div>${diffHtml(d.lines)}<div class="row" style="justify-content:flex-end;gap:8px;margin-top:10px">${op && approveInfo ? html`<button class="btn pri" id="cmpApprove">★ ${t("Approve as Golden")}</button>` : ""}<button class="btn" data-act="closeModal">${t("Close")}</button></div>`);
          $("#cmpApprove", m)?.addEventListener("click", async e => {
            e.target.disabled = true;
            try {
              await post(`/config/snapshots/${approveInfo.latestId}/golden`);
              m.remove();
              toast(t("Golden baseline updated"));
              draw();
            } catch (er) { fail(er); e.target.disabled = false }
          });
        } catch (e) { fail(e) }
      };
      const devIp = Object.fromEntries(devs.map(d => [d.name, (d.ip || "").toLowerCase()]));
      const openBackupResultModal = (initialRes, onRefresh) => {
        let items = (initialRes || []).map(x => ({ ...x }));
        const m = modal(html`<div id="bkResWrap"></div>`);
        const renderModal = () => {
          const bad = items.filter(x => !x.ok), ok = items.filter(x => x.ok);
          const wrap = $("#bkResWrap", m);
          wrap.innerHTML = html`
            <div class="row" style="gap:8px;align-items:center;margin-bottom:6px">
              <h3 style="margin:0">${t("Backup Results")}</h3>
              <span class="chip c-up">${ok.length} OK</span>
              ${bad.length ? html`<span class="chip c-down">${bad.length} ${t("failed")}</span>` : ""}
              <button type="button" class="btn sm right" data-act="closeModal">${ic("close")}</button>
            </div>
            <p class="mute sm" style="margin:0 0 8px">${bad.length ? t("Review the failure details for each device below. You can retry individual devices or open the device panel to fix SSH/OS profile settings.") : t("All selected devices were backed up successfully.")}</p>
            <div class="cfg-bk-res-list">
              ${bad.map((x, idx) => html`
                <div class="cfg-bk-res-row is-fail">
                  <div class="row" style="justify-content:space-between;gap:8px;align-items:flex-start">
                    <div style="min-width:0">
                      ${x.device_id ? html`<button type="button" class="cfg-bk-dev" data-mdp="${x.device_id}"><b>${x.device}</b><small>${[x.site, x.ip, prMap[x.os_profile] || x.os_profile].filter(Boolean).join(" · ")}</small></button>` : html`<b>${x.device}</b>`}
                    </div>
                    ${op && x.device_id ? html`<button type="button" class="btn sm" data-mretry="${x.device_id}" data-midx="${idx}">${t("Retry")}</button>` : ""}
                  </div>
                  <div class="cfg-bk-errbox">${x.error || t("Backup failed")}</div>
                </div>
              `)}
              ${ok.length ? html`
                <details ${bad.length ? "" : "open"} style="margin-top:4px">
                  <summary class="sm mute" style="cursor:pointer;padding:4px 0">${t("Succeeded")} (${ok.length})</summary>
                  <div style="display:flex;flex-direction:column;gap:6px;margin-top:6px">
                    ${ok.map(x => html`
                      <div class="cfg-bk-res-row is-ok row" style="justify-content:space-between;gap:8px">
                        <span><b>${x.device}</b> <span class="mute sm">${[x.site, x.ip].filter(Boolean).join(" · ")}</span></span>
                        <span class="chip c-up">${x.changed ? `${t("Saved")}${x.lines ? ` (${x.lines} ${t("lines")})` : ""}` : t("No changes")}</span>
                      </div>
                    `)}
                  </div>
                </details>
              ` : ""}
            </div>
            <div class="row" style="justify-content:flex-end;gap:8px;margin-top:12px">
              ${op && bad.length > 1 && bad.every(x => x.device_id) ? html`<button type="button" class="btn pri" id="bkRetryAll">${t("Retry all failed")} (${bad.length})</button>` : ""}
              <button type="button" class="btn" data-act="closeModal">${t("Close")}</button>
            </div>
          `.s;
          $$("[data-mdp]", wrap).forEach(b => b.onclick = () => { m.remove(); NODE.devPanel(b.dataset.mdp) });
          $$("[data-mretry]", wrap).forEach(b => b.onclick = async () => {
            const did = +b.dataset.mretry;
            b.disabled = true; b.textContent = "…";
            try {
              const r = await post("/config/backup", { device_ids: [did] });
              if (r && r[0]) {
                const pos = items.findIndex(it => it.device_id === did);
                if (pos >= 0) items[pos] = r[0];
                toast(r[0].ok ? `${r[0].device}: OK` : `${r[0].device}: ${t("failed")}`, !r[0].ok);
              }
              renderModal();
              onRefresh();
            } catch (er) { fail(er); b.disabled = false; b.textContent = t("Retry") }
          });
          $("#bkRetryAll", wrap)?.addEventListener("click", async e => {
            const ids = bad.map(x => x.device_id).filter(Boolean);
            if (!ids.length) return;
            e.target.disabled = true; e.target.textContent = "…";
            try {
              const r = await post("/config/backup", { device_ids: ids });
              for (const row of r || []) {
                const pos = items.findIndex(it => it.device_id === row.device_id);
                if (pos >= 0) items[pos] = row;
              }
              const okN = (r || []).filter(x => x.ok).length, failN = (r || []).filter(x => !x.ok).length;
              toast(`${okN} OK, ${failN} ${t("failed")}`, failN > 0);
              renderModal();
              onRefresh();
            } catch (er) { fail(er); e.target.disabled = false; e.target.textContent = `${t("Retry all failed")} (${bad.length})` }
          });
        };
        renderModal();
      };

      const draw = async () => {
        const [rows, allSnaps, drift, bkStatuses] = await Promise.all([
          api("/config/snapshots" + (dev ? "?device_id=" + dev : "")),
          dev ? api("/config/snapshots") : Promise.resolve(null),
          api("/config/drift").catch(() => []),
          api("/config/backup-status").catch(() => []),
        ]);
        const covRows = allSnaps || rows;
        const backedIds = new Set(covRows.map(x => x.device_id));
        const goldenIds = new Set(covRows.filter(x => x.is_golden).map(x => x.device_id));
        const statusById = Object.fromEntries((bkStatuses || []).map(s => [s.device_id, s]));
        const missingDevs = sshDevs.filter(d => !backedIds.has(d.id));
        const staleFailedDevs = sshDevs.filter(d => backedIds.has(d.id) && statusById[d.id] && !statusById[d.id].ok);
        const changed = drift.filter(x => x.drifted && devs.some(d => d.id === x.device_id));
        const picked = new Set();
        const renderBkCard = d => {
          const st = statusById[d.id];
          const hasFail = st && !st.ok;
          return html`<div class="cfg-bk-card ${hasFail ? "is-fail" : ""}">
            <div class="cfg-bk-top">
              <button type="button" class="cfg-bk-dev" data-dp="${d.id}">
                <b>${d.name}</b>
                <small>${[d.site, d.ip, prMap[d.os_profile] || d.os_profile].filter(Boolean).join(" · ")}</small>
              </button>
              ${op ? html`<button type="button" class="btn sm cfg-bk-btn" data-bk1="${d.id}" title="${t("Back up this device now")}">${hasFail ? t("Retry") : t("Back up")}</button>` : ""}
            </div>
            ${hasFail
              ? html`<div class="cfg-bk-err">${st.error || t("Backup failed")}</div><div class="cfg-bk-meta">${t("Last attempt")}: ${ago(st.at)} · ${st.source}</div>`
              : html`<div class="cfg-bk-meta">${t("Not attempted yet")}</div>`}
          </div>`;
        };
        const visibleMiss = showAllMiss ? missingDevs : missingDevs.slice(0, 24);
        const sumHead = missingDevs.length
          ? `${missingDevs.length} ${t(missingDevs.length === 1 ? "device has no backup" : "devices have no backup")}`
          : staleFailedDevs.length
            ? `${staleFailedDevs.length} ${t(staleFailedDevs.length === 1 ? "device failed its last backup" : "devices failed their last backup")}`
            : changed.length
              ? `${changed.length} ${t(changed.length === 1 ? "device changed since its approved configuration" : "devices changed since their approved configuration")}`
              : sshDevs.length ? t("Every device is backed up") : t("No device has an SSH credential yet");

        el.innerHTML = html`
          <section class="card cfgsum"><div class="ovs-h ${missingDevs.length || staleFailedDevs.length || changed.length ? "warn" : "good"}">${ic(missingDevs.length || staleFailedDevs.length || changed.length ? "bell" : "admin")}<h2>${sumHead}</h2>
              ${op && missingDevs.length ? html`<button class="btn pri right" id="bkRunMiss">${t("Back up these now")} (${missingDevs.length})</button>` : ""}</div>
            <p class="mute">${sshDevs.length - missingDevs.length} ${t("of")} ${sshDevs.length} ${t("devices backed up")} · ${goldenIds.size} ${t("with an approved configuration")} · ${covRows.length} ${t("snapshots stored, encrypted")}</p>
            ${changed.length ? html`<h3>${t("Changed since approved")}</h3>${changed.slice(0, 8).map(d => html`<div class="lrow"><i class="sevd warning"></i><span class="lt"><b>${d.device}</b><small>${d.site} · ${d.drift_lines} ${t("lines differ")} · ${ago(d.latest_at)}</small></span><span class="row nowrap" style="gap:6px"><button class="btn sm" data-dcmp="${d.golden_id}|${d.latest_id}" data-dname="${d.device}">${t("Compare")}</button>${op ? html`<button class="btn sm pri" data-dgold="${d.latest_id}" data-dname="${d.device}" title="${t("Set latest snapshot as Golden baseline")}">★ ${t("Approve as Golden")}</button>` : ""}</span></div>`)}${changed.length > 8 ? html`<p class="mute sm">+${changed.length - 8}</p>` : ""}` : ""}
            ${missingDevs.length ? html`<h3>${t("Without a backup")} (${missingDevs.length})</h3><div class="cfg-bk-grid">${visibleMiss.map(renderBkCard)}</div>${missingDevs.length > 24 ? html`<div style="margin-top:6px"><button type="button" class="btn sm" id="bkMissToggle">${showAllMiss ? t("Show fewer") : `${t("Show all")} (${missingDevs.length})`}</button></div>` : ""}` : ""}
            ${staleFailedDevs.length ? html`<h3>${t("Last backup failed")} (${staleFailedDevs.length})</h3><div class="cfg-bk-grid">${staleFailedDevs.map(renderBkCard)}</div>` : ""}</section>

          <div class="cfg-toolbar">
            <form id="cfgUniForm" class="cfg-search-group">
              <div class="cfg-smode">
                <button type="button" class="${searchMode === "table" ? "on" : ""}" data-smode="table">${t("Devices")}</button>
                <button type="button" class="${searchMode === "content" ? "on" : ""}" data-smode="content">${t("Inside Configs")}</button>
              </div>
              <input type="search" id="dvq" value="${q}" placeholder="${searchMode === "content" ? t("Press Enter to search inside configs (e.g. vlan 120)…") : t("Search device, IP, user, or SHA…")}">
              ${searchMode === "content" ? html`<button type="submit" class="btn sm pri" style="flex:none">${t("Find")}</button>` : ""}
            </form>
            <div class="cfg-tb-acts">
              <select id="dv" style="max-width:210px"></select>
              <button type="button" class="btn sm ${goldenOnly ? "pri" : ""}" id="bkGoldOnly" title="${t("Show Golden baselines only")}">★ ${t("Golden")}</button>
              ${op ? html`<button class="btn pri sm" id="bk">${t("Back up")} ${dev ? t("this device") : t("all devices")}</button>` : ""}
              <span class="mute sm mono" id="bkCnt"></span>
            </div>
          </div>

          <div class="cfg-cmp-bar" id="bkCmpBar" hidden>
            <span id="bkCmpTxt" class="sm"></span>
            <div class="row" style="gap:6px">
              <button type="button" class="btn sm" id="bkCmpClr">${t("Clear")}</button>
              <button type="button" class="btn sm pri" id="cmp" disabled>${t("Compare 2 snapshots")}</button>
            </div>
          </div>

          <div id="cfgSRes"></div>
          <div class="tw"><table><thead><tr><th style="width:32px"></th><th>${t("Device")}</th><th>${t("Taken")}</th><th>${t("Source")}</th><th>${t("By")}</th><th>SHA</th><th style="text-align:right"></th></tr></thead><tbody id="bkTb"></tbody></table></div><div class="empty" id="bkEmpty" hidden>${t("No backups yet")}</div>`.s;

        const runBackup = async (deviceIds, btn) => {
          const origTxt = btn ? btn.textContent : "";
          if (btn) { btn.disabled = true; btn.textContent = "…" }
          try {
            const res = await post("/config/backup", { device_ids: deviceIds });
            const okN = (res || []).filter(x => x.ok).length, bad = (res || []).filter(x => !x.ok);
            if (!res || !res.length) {
              toast(t("No eligible devices to back up"), true);
            } else if (bad.length) {
              toast(`${okN} OK, ${bad.length} ${t("failed")}`, true);
              openBackupResultModal(res, draw);
            } else {
              const label = res.length === 1 ? `${res[0].device}: OK` : `${okN} OK, 0 ${t("failed")}`;
              toast(label);
            }
            draw();
          } catch (er) {
            fail(er);
            if (btn) { btn.disabled = false; btn.textContent = origTxt }
          }
        };

        $$("[data-dp]", el).forEach(b => b.onclick = () => NODE.devPanel(b.dataset.dp));
        $$("[data-bk1]", el).forEach(b => b.onclick = () => runBackup([+b.dataset.bk1], b));
        $$("[data-dcmp]", el).forEach(b => b.onclick = () => { const [a, c] = b.dataset.dcmp.split("|"); openCompare(a, c, { latestId: c, device: b.dataset.dname }) });
        $$("[data-dgold]", el).forEach(b => b.onclick = () => approveGolden(b.dataset.dgold, b.dataset.dname, draw));
        $("#bkMissToggle", el)?.addEventListener("click", () => { showAllMiss = !showAllMiss; draw() });
        $("#bkRunMiss", el)?.addEventListener("click", e => runBackup(missingDevs.map(x => x.id), e.currentTarget));

        const syncCmpBar = () => {
          const bar = $("#bkCmpBar", el), txt = $("#bkCmpTxt", el), btn = $("#cmp", el);
          if (!bar) return;
          bar.hidden = picked.size === 0;
          if (txt) txt.textContent = picked.size === 2 ? t("2 snapshots selected — ready to compare diff.") : `${picked.size} / 2 ${t("selected (pick 1 more snapshot to compare)")}`;
          if (btn) btn.disabled = picked.size !== 2;
        };

        const runCfgSearch = async term => {
          const box = $("#cfgSRes", el);
          if (!term || term.trim().length < 2) { box.innerHTML = ""; return }
          box.innerHTML = `<div class="card" style="margin-bottom:12px"><span class="mute sm">${esc(t("Searching inside latest configs"))}…</span></div>`;
          try {
            const hits = await api(`/config/search?q=${encodeURIComponent(term.trim())}`);
            box.innerHTML = html`<div class="card" style="margin-bottom:12px">
              <div class="hd"><h3>${t("Config Search Results")}: <code class="mono">${term.trim()}</code> (${hits.length} ${t("devices")})</h3><button type="button" class="btn sm right" id="cfgSClr">${ic("close")}</button></div>
              ${hits.length ? hits.map(h => html`<div style="padding:8px 0;border-top:1px solid var(--line)">
                <div class="row" style="justify-content:space-between;margin-bottom:4px">
                  <span><b>${h.device}</b> <span class="mono sm mute">${h.ip || ""} · ${h.site || ""}</span></span>
                  <button type="button" class="btn sm" data-sview="${h.snapshot_id}">${t("View full config")}</button>
                </div>
                <pre class="out mono" style="margin:0;padding:8px 10px;font-size:11.5px">${h.matches.map(m => `L${m.line}: ${m.text}`).join("\n")}</pre>
              </div>`) : html`<div class="mute sm">${t("No matching lines found in latest device configs.")}</div>`}
            </div>`.s;
            $("#cfgSClr", box).onclick = () => { q = ""; $("#dvq", el).value = ""; box.innerHTML = "" };
            $$("[data-sview]", box).forEach(b => b.onclick = () => openSnapModal(b.dataset.sview));
          } catch (er) { box.innerHTML = ""; fail(er) }
        };

        const renderFiltered = () => {
          const ql = searchMode === "table" ? q.trim().toLowerCase() : "";
          const fDevs = ql ? devs.filter(d => `${d.name} ${d.ip || ""} ${d.site || ""}`.toLowerCase().includes(ql) || String(d.id) === String(dev)) : devs;
          $("#dv", el).innerHTML = html`<option value="">${t("All devices")}</option>${fDevs.map(d => html`<option value="${d.id}" ${d.id == dev ? "selected" : ""}>${d.name}${d.ip ? ` (${d.ip})` : ""}</option>`)}`.s;
          let fRows = ql ? rows.filter(r => `${r.device} ${devIp[r.device] || ""} ${r.source} ${r.taken_by} ${r.sha}`.toLowerCase().includes(ql)) : rows;
          if (goldenOnly) fRows = fRows.filter(r => r.is_golden);
          picked.clear();
          syncCmpBar();
          $("#bkCnt", el).textContent = (ql || goldenOnly) ? `${fRows.length} / ${rows.length}` : `${rows.length}`;
          $("#bkEmpty", el).hidden = fRows.length > 0;
          $("#bkTb", el).innerHTML = html`${fRows.map(r => html`<tr><td><input type="checkbox" class="pk" value="${r.id}" style="min-height:auto;width:auto"></td><td><b>${r.device}</b> ${r.is_golden ? html`<span class="chip c-up" style="margin-left:4px">★ GOLDEN</span>` : ""}</td><td>${dt(r.taken_at)}</td><td>${r.source}</td><td>${r.taken_by}</td><td class="mono">${r.sha.slice(0, 8)}</td><td class="nowrap" style="text-align:right"><button class="btn sm" data-view="${r.id}">${t("View")}</button> ${op && !r.is_golden ? html`<button class="btn sm" data-gold="${r.id}" title="${t("Set as Golden baseline")}">★ ${t("Golden")}</button>` : ""} ${op ? html`<button class="btn sm dng" data-sdel="${r.id}" title="${t("Delete snapshot")}">${ic("trash")}</button>` : ""}</td></tr>`)}`.s;
          $$(".pk", el).forEach(c => c.onchange = () => { c.checked ? picked.add(c.value) : picked.delete(c.value); syncCmpBar() });
          $$("[data-view]", el).forEach(b => b.onclick = () => openSnapModal(b.dataset.view));
          $$("[data-gold]", el).forEach(b => b.onclick = async () => { try { await post(`/config/snapshots/${b.dataset.gold}/golden`); toast(t("Golden baseline updated")); draw() } catch (er) { fail(er) } });
          $$("[data-sdel]", el).forEach(b => b.onclick = () => confirmBox(t("Delete this configuration snapshot?"), async () => { try { await api("/config/snapshots/" + b.dataset.sdel, { method: "DELETE" }); toast(t("Deleted")); draw() } catch (er) { fail(er) } }));
        };
        renderFiltered();
        $$("[data-smode]", el).forEach(b => b.onclick = () => { searchMode = b.dataset.smode; draw() });
        $("#cfgUniForm", el).onsubmit = e => { e.preventDefault(); q = $("#dvq", el).value; if (searchMode === "content") runCfgSearch(q); else renderFiltered() };
        $("#dvq", el).oninput = e => { q = e.target.value; if (searchMode === "table") renderFiltered() };
        $("#dv", el).onchange = e => { dev = e.target.value; draw() };
        $("#bkGoldOnly", el).onclick = () => { goldenOnly = !goldenOnly; $("#bkGoldOnly", el).classList.toggle("pri", goldenOnly); renderFiltered() };
        $("#bkCmpClr", el).onclick = () => { picked.clear(); $$(".pk", el).forEach(c => { c.checked = false }); syncCmpBar() };
        $("#bk", el)?.addEventListener("click", e => runBackup(dev ? [+dev] : [], e.currentTarget));
        $("#cmp", el).onclick = () => openCompare(...[...picked].sort((x, y) => x - y));
      }; await draw();
    },
    async push(el) {
      if (!op) { el.innerHTML = html`<div class="empty">${t("Requires the operator role")}</div>`.s; return }
      const tpl = await api("/config/templates");
      const sitesList = [...new Set(devs.map(d => d.site).filter(Boolean))].sort();
      const osList = [...new Set(devs.map(d => d.os_profile || "generic"))].sort();
      const selectedIds = new Set(retryDraft?.device_ids || []);
      let fQ = "", fSite = "", fOs = "", activeTplOs = "", previewOpen = false;
      const initBody = retryDraft?.body || "";
      const initReason = retryDraft?.reason || "";
      retryDraft = null;

      el.innerHTML = html`
        <div class="cfg-stepper" id="pSteps">
          <div class="cfg-step on" data-st="1"><i>1</i><span>${t("Define Commands")}</span></div>
          <div class="cfg-step-ln"></div>
          <div class="cfg-step" data-st="2"><i>2</i><span>${t("Select Targets")}</span></div>
          <div class="cfg-step-ln"></div>
          <div class="cfg-step" data-st="3"><i>3</i><span>${t("Preview & Execute")}</span></div>
        </div>
        <div class="grid g2">
          <div class="card">
            <div class="hd"><h3>1. ${t("Commands & Change Context")}</h3></div>
            <label class="f"><span>${t("Template")}</span><select id="tp" style="width:100%"><option value="">${t("Free text")}</option>${tpl.map(x => html`<option value="${x.id}">${x.name}${x.os_profile ? ` [${x.os_profile}]` : ""}</option>`)}</select></label>
            <label class="f"><span>${t("Change Ticket / Reason")} <small class="mute">(${t("optional, recorded in Jobs & Audit")})</small></span><input id="pReason" value="${initReason}" placeholder="CHG-2026-014 · Update NTP server" maxlength="100"></label>
            <label class="f"><span>${t("Commands")} (<code>{{variable}}</code>)</span><textarea id="bd" class="mono" style="min-height:150px" placeholder="ntp server {{ntp}}">${initBody}</textarea></label>
            <div id="vr"></div>
          </div>
          <div class="card">
            <div class="hd"><h3>2. ${t("Target Devices")} <small class="mute" id="pSelCnt"></small></h3><label class="row sm right"><input type="checkbox" id="pAll" style="width:auto;min-height:auto"> ${t("Select filtered")}</label></div>
            <div class="row sm" style="gap:6px;margin-bottom:8px;flex-wrap:wrap">
              <input type="search" id="pQ" placeholder="${t("Search name or IP…")}" style="flex:1;min-width:130px;min-height:30px;padding:3px 8px">
              <select id="pSite" style="min-height:30px;padding:3px 8px"><option value="">${t("All sites")}</option>${sitesList.map(s => html`<option value="${s}">${s}</option>`)}</select>
              <select id="pOs" style="min-height:30px;padding:3px 8px"><option value="">${t("All OS profiles")}</option>${osList.map(o => html`<option value="${o}">${prMap[o] || o}</option>`)}</select>
            </div>
            <div id="pWarn" class="cfg-warn-bar" hidden>
              <span id="pWarnTxt"></span>
              <button type="button" class="btn sm dng" id="pFixMismatch" hidden>${t("Remove mismatched")}</button>
            </div>
            <div class="tw" style="max-height:270px;overflow:auto"><table><tbody id="pDevTb"></tbody></table></div>
          </div>
        </div>
        <div class="cfg-push-bar">
          <div class="cfg-push-sum" id="pSumBar"></div>
          <button class="btn pri" id="pv">${t("Preview Plan →")}</button>
        </div>
        <div id="plan"></div>`.s;

      const syncSteps = () => {
        const hasCmd = Boolean(($("#bd", el)?.value || "").trim());
        const hasDev = selectedIds.size > 0;
        $$("[data-st]", el).forEach(s => {
          const n = +s.dataset.st;
          s.classList.toggle("done", (n === 1 && hasCmd) || (n === 2 && hasDev));
          s.classList.toggle("on", (n === 1 && !hasCmd) || (n === 2 && hasCmd && !previewOpen) || (n === 3 && previewOpen));
        });
      };

      const checkGuardrail = () => {
        const selDevs = devs.filter(d => selectedIds.has(d.id));
        $("#pSelCnt", el).textContent = `(${selDevs.length} ${t("selected")})`;
        const warn = $("#pWarn", el), wTxt = $("#pWarnTxt", el), fixBtn = $("#pFixMismatch", el);
        const selOs = [...new Set(selDevs.map(d => d.os_profile || "generic"))];
        if (activeTplOs && selDevs.some(d => (d.os_profile || "generic") !== activeTplOs)) {
          const badN = selDevs.filter(d => (d.os_profile || "generic") !== activeTplOs).length;
          wTxt.textContent = `⚠ Vendor mismatch: ${badN} selected device(s) do not match template OS profile (${activeTplOs}).`;
          fixBtn.hidden = false;
          warn.hidden = false;
        } else if (selOs.length > 1) {
          wTxt.textContent = `⚠ Mixed OS profiles selected (${selOs.join(", ")}). Make sure your CLI commands work on all selected vendors.`;
          fixBtn.hidden = true;
          warn.hidden = false;
        } else {
          warn.hidden = true;
          fixBtn.hidden = true;
        }
        const sum = $("#pSumBar", el);
        if (sum) {
          sum.innerHTML = html`<b>${selDevs.length}</b> ${t("device(s) selected")}${selOs.length ? html` · <span class="mono">${selOs.join(", ")}</span>` : ""} · <span style="color:var(--green)">${t("Auto pre/post backup ON")}</span>`.s;
        }
        syncSteps();
      };
      $("#pFixMismatch", el).onclick = () => {
        if (!activeTplOs) return;
        devs.forEach(d => { if ((d.os_profile || "generic") !== activeTplOs) selectedIds.delete(d.id) });
        renderDevs();
      };
      const renderDevs = () => {
        const ql = fQ.trim().toLowerCase();
        const flt = devs.filter(d => (!fSite || d.site === fSite) && (!fOs || (d.os_profile || "generic") === fOs) && (!ql || `${d.name} ${d.ip || ""} ${d.site || ""}`.toLowerCase().includes(ql)));
        $("#pDevTb", el).innerHTML = html`${flt.length ? flt.map(d => html`<tr><td style="width:30px"><input type="checkbox" class="ck" value="${d.id}" ${selectedIds.has(d.id) ? "checked" : ""} style="min-height:auto;width:auto"></td><td><b>${d.name}</b><div class="mute sm mono">${d.ip || "-"} · ${d.site || "-"}</div></td><td class="mute sm mono" style="text-align:right">${d.os_profile || "generic"}</td></tr>`) : html`<tr><td colspan="3" class="empty">${t("No matching devices")}</td></tr>`}`.s;
        $$(".ck", el).forEach(c => c.onchange = () => { c.checked ? selectedIds.add(+c.value) : selectedIds.delete(+c.value); checkGuardrail() });
        $("#pAll", el).checked = flt.length > 0 && flt.every(d => selectedIds.has(d.id));
        checkGuardrail();
      };
      $("#pQ", el).oninput = e => { fQ = e.target.value; renderDevs() };
      $("#pSite", el).onchange = e => { fSite = e.target.value; renderDevs() };
      $("#pOs", el).onchange = e => { fOs = e.target.value; renderDevs() };
      $("#pAll", el).onchange = e => {
        const ql = fQ.trim().toLowerCase();
        const flt = devs.filter(d => (!fSite || d.site === fSite) && (!fOs || (d.os_profile || "generic") === fOs) && (!ql || `${d.name} ${d.ip || ""} ${d.site || ""}`.toLowerCase().includes(ql)));
        flt.forEach(d => e.target.checked ? selectedIds.add(d.id) : selectedIds.delete(d.id));
        renderDevs();
      };
      const vars = () => { const names = [...new Set([...$("#bd", el).value.matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map(m => m[1]))].filter(n => !BUILTIN.includes(n)); const cur = Object.fromEntries($$("[data-var]", el).map(i => [i.dataset.var, i.value])); $("#vr", el).innerHTML = names.map(n => html`<label class="f"><span>${n}</span><input data-var="${n}" value="${cur[n] || ""}"></label>`).join(""); syncSteps() };
      $("#bd", el).oninput = vars; vars();
      $("#tp", el).onchange = e => {
        const x = tpl.find(y => y.id == e.target.value);
        activeTplOs = x?.os_profile || "";
        if (x) {
          $("#bd", el).value = x.body; vars();
          if (activeTplOs && !fOs) { fOs = activeTplOs; $("#pOs", el).value = activeTplOs; renderDevs() }
          else checkGuardrail();
        } else { checkGuardrail() }
      };
      renderDevs();
      const body = idsOverride => ({ body: $("#bd", el).value, vars: Object.fromEntries($$("[data-var]", el).map(i => [i.dataset.var, i.value])), device_ids: idsOverride || [...selectedIds] });
      $("#pv", el).onclick = async () => {
        const b = body(); if (!b.body.trim() || !b.device_ids.length) return toast(t("Add commands and pick devices"), true);
        try {
          const r = await post("/config/push", { ...b, dry_run: true });
          previewOpen = true; syncSteps();
          const rsn = ($("#pReason", el).value || "").trim();
          const jobTitle = rsn ? `Push (${rsn})` : "Push " + new Date().toLocaleString();
          $("#plan", el).innerHTML = html`<div class="card" style="margin-top:14px"><div class="hd"><h3>3. ${t("Preview & Execute")} (${r.plan.length} ${t("devices")})</h3></div>${r.plan.map(p => html`<h4 style="margin:10px 0 0">${p.device}</h4><pre class="out">${p.commands.join("\n")}</pre>${p.danger.length ? html`<div class="sm" style="color:var(--red)">${t("Destructive commands found")}: ${p.danger.join(", ")}</div>` : ""}`)}
            <div class="row" style="margin-top:12px;flex-wrap:wrap;gap:8px">
              <input id="cf" placeholder="${t("Type the number of devices to confirm")}: ${r.plan.length}" style="max-width:300px">
              <button class="btn pri" id="ex">${t("Push now")}</button>
              ${r.plan.length > 1 ? html`<button class="btn" id="exCanary" title="${t("Test push on the first device only before rolling out to all")}">${t("Canary (1st device only)")}</button>` : ""}
            </div></div>`.s;
          $("#plan", el).scrollIntoView({ behavior: "smooth", block: "start" });
          $("#ex", el).onclick = async () => { try { await post("/config/push", { ...b, dry_run: false, confirm: $("#cf", el).value, name: jobTitle }); toast(t("Job started")); open("jobs") } catch (er) { fail(er) } };
          $("#exCanary", el)?.addEventListener("click", async () => { try { await post("/config/push", { ...body([b.device_ids[0]]), dry_run: false, confirm: "1", name: `[Canary] ${jobTitle}` }); toast(t("Canary job started on 1st device")); open("jobs") } catch (er) { fail(er) } });
        } catch (er) { fail(er) }
      };
    },
    async compliance(el) {
      const [rows, rules, drift] = await Promise.all([api("/config/compliance"), api("/config/rules"), api("/config/drift").catch(() => [])]);
      const devsN = [...new Set(rows.map(r => r.device))], ruleN = [...new Set(rows.map(r => r.rule))], g = (d, r) => rows.find(x => x.device === d && x.rule === r);
      const bad = rows.filter(r => !r.pass).length, drifted = drift.filter(x => x.drifted).length;
      const compIssues = bad + drifted;
      tabBadges.compliance = compIssues > 0 ? { txt: String(compIssues), cls: "bad", title: `${compIssues} compliance/drift issues` } : null;
      const compBtn = $('.cfg-tabs button[data-t="compliance"]', v);
      if (compBtn) {
        const oldBd = $(".cfg-tbd", compBtn);
        if (oldBd) oldBd.remove();
        if (tabBadges.compliance) compBtn.insertAdjacentHTML("beforeend", `<em class="cfg-tbd is-${tabBadges.compliance.cls}" title="${esc(tabBadges.compliance.title)}">${esc(tabBadges.compliance.txt)}</em>`);
      }
      let failOnly = false;
      el.innerHTML = html`
        <div class="cfg-kpis" style="grid-template-columns:repeat(3,minmax(0,1fr))">
          <div class="card cfg-kpi ${bad ? "is-warn" : "is-ok"}">
            <div class="cfg-kpi-top"><span>${t("Failing Checks")}</span><div class="cfg-kpi-ic" style="background:${bad ? "color-mix(in srgb,var(--red) 14%,transparent);color:var(--red)" : "color-mix(in srgb,var(--green) 12%,transparent);color:var(--green)"}">${raw('<svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4M12 16h.01"/></svg>')}</div></div>
            <div class="cfg-kpi-bot"><b class="mono">${bad}<small> / ${rows.length}</small></b><span>${bad ? t("Policy violations found") : t("All checks passed")}</span></div>
          </div>
          <div class="card cfg-kpi ${drifted ? "is-warn" : "is-ok"}">
            <div class="cfg-kpi-top"><span>${t("Config Drift")}</span><div class="cfg-kpi-ic" style="background:${drifted ? "color-mix(in srgb,var(--orange) 14%,transparent);color:var(--orange)" : "color-mix(in srgb,var(--green) 12%,transparent);color:var(--green)"}">${raw('<svg viewBox="0 0 24 24"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>')}</div></div>
            <div class="cfg-kpi-bot"><b class="mono">${drifted}<small> / ${drift.length}</small></b><span>${t("Golden baselines")}</span></div>
          </div>
          <div class="card cfg-kpi">
            <div class="cfg-kpi-top"><span>${t("Active Audit Rules")}</span><div class="cfg-kpi-ic" style="background:color-mix(in srgb,var(--cyan) 14%,transparent);color:var(--cyan)">${raw('<svg viewBox="0 0 24 24"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>')}</div></div>
            <div class="cfg-kpi-bot"><b class="mono">${rules.length}</b><button type="button" class="btn sm" id="cExpCsv">${ic("dl")}${t("Export CSV")}</button></div>
          </div>
        </div>
        <div class="card" style="margin-bottom:14px"><div class="hd"><h3>${t("Golden Baseline Drift")}</h3><span class="mute sm right">${t("Mark any snapshot as ★ Golden under Backups to enable drift alerting.")}</span></div>
          ${drift.length ? html`<div class="tw"><table><thead><tr><th>${t("Device")}</th><th>${t("Golden Baseline")}</th><th>${t("Latest Snapshot")}</th><th>${t("Status")}</th><th></th></tr></thead><tbody>
            ${drift.map(x => html`<tr><td><b>${x.device}</b></td><td class="sm mute">${dt(x.golden_at)}</td><td class="sm mute">${dt(x.latest_at)}</td><td>${x.drifted ? chip("warning", `${t("Drifted")} (${x.drift_lines} lines)`) : chip("up", t("Clean"))}</td><td class="nowrap" style="text-align:right">${x.drifted ? html`<button class="btn sm" data-ddiff="${x.golden_id}:${x.latest_id}">${t("Compare vs Golden")}</button>${op ? html` <button class="btn sm pri" data-dgold="${x.latest_id}" data-dname="${x.device}" title="${t("Set latest snapshot as Golden baseline")}">★ ${t("Approve as Golden")}</button>` : ""}` : ""}</td></tr>`)}
          </tbody></table></div>` : html`<div class="empty">${t("No Golden baselines set yet. Open Backups and click ★ Golden on a known-good config.")}</div>`}
        </div>
        ${rows.length ? html`<div class="card">
          <div class="hd"><h3>${t("Compliance Matrix")}</h3><button type="button" class="btn sm right" id="cFailOnly">${t("Show failing only")}</button></div>
          <div class="tw cfg-comp-tw"><table class="cfg-comp-tbl"><thead><tr><th>${t("Device")}</th>${ruleN.map(r => html`<th>${r}</th>`)}</tr></thead><tbody id="cMatTb"></tbody></table></div>
        </div>` : html`<div class="empty">${t("Back up devices first. Rules run on the latest backup.")}</div>`}
        ${S.user.role === "admin" ? html`<div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Rules")}</h3></div>${rules.map(r => html`<div class="row sm" style="margin:6px 0;flex-wrap:wrap;gap:8px"><b>${r.name}</b><code class="mono">${r.must_match ? "" : "NOT "}${r.pattern}</code>${chip(r.severity === "critical" ? "critical" : "warning", r.severity || "warning")}<span class="mute">${r.os_profile || t("all profiles")}</span><button class="btn sm dng right" data-rd="${r.id}">${t("Delete")}</button></div>`)}
        <form id="rf" class="row" style="margin-top:10px;flex-wrap:wrap;gap:8px">
          <input name="name" placeholder="${t("Name")}" required style="max-width:190px">
          <input name="pattern" placeholder="regex" required style="max-width:220px" class="mono">
          <select name="os_profile" style="max-width:165px"><option value="">${t("all profiles")}</option>${pr.map(p => html`<option value="${p.key}">${p.name}</option>`)}</select>
          <select name="severity" style="max-width:120px"><option value="warning">warning</option><option value="critical">critical</option></select>
          <label class="row sm"><input type="checkbox" name="must" checked style="width:auto;min-height:auto"> ${t("must match")}</label>
          <button class="btn pri">${t("Add rule")}</button>
        </form></div>` : ""}`.s;
      const renderMatrix = () => {
        const tb = $("#cMatTb", el);
        if (!tb) return;
        const list = failOnly ? devsN.filter(d => ruleN.some(rn => { const x = g(d, rn); return x && !x.pass })) : devsN;
        tb.innerHTML = list.length ? html`${list.map(d => html`<tr><td><b>${d}</b></td>${ruleN.map(rn => { const x = g(d, rn); return html`<td>${x ? chip(x.pass ? "up" : x.severity === "critical" ? "critical" : "warning", x.pass ? t("pass") : t("fail")) : "-"}</td>` })}</tr>`)}`.s
          : `<tr><td colspan="${ruleN.length + 1}" class="empty">${esc(t("No failing devices"))}</td></tr>`;
      };
      renderMatrix();
      $("#cFailOnly", el)?.addEventListener("click", e => { failOnly = !failOnly; e.currentTarget.classList.toggle("pri", failOnly); renderMatrix() });
      $("#cExpCsv", el).onclick = () => {
        const qCsv = s => `"${String(s ?? "").replaceAll('"', '""')}"`;
        const lines = [["Device", "Rule", "Severity", "Result"].map(qCsv).join(",")];
        rows.forEach(x => lines.push([x.device, x.rule, x.severity || "warning", x.pass ? "PASS" : "FAIL"].map(qCsv).join(",")));
        const blob = new Blob([lines.join("\n") + "\n"], { type: "text/csv;charset=utf-8" });
        const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
        a.download = `node-compliance-${new Date().toISOString().slice(0, 10)}.csv`;
        a.click(); URL.revokeObjectURL(a.href);
      };
      $$("[data-ddiff]", el).forEach(b => b.onclick = async () => {
        const [a, c] = b.dataset.ddiff.split(":");
        try {
          const d = await api(`/config/diff?a=${a}&b=${c}`);
          const m = modal(html`<h3>${d.a.device} (Golden → Latest)</h3><div class="mute sm">${dt(d.a.taken_at)} → ${dt(d.b.taken_at)}</div>${diffHtml(d.lines)}<div class="row" style="justify-content:flex-end;gap:8px;margin-top:10px">${op ? html`<button class="btn pri" id="cmpApprove">★ ${t("Approve as Golden")}</button>` : ""}<button class="btn" data-act="closeModal">${t("Close")}</button></div>`);
          $("#cmpApprove", m)?.addEventListener("click", async e => {
            e.target.disabled = true;
            try {
              await post(`/config/snapshots/${c}/golden`);
              m.remove();
              toast(t("Golden baseline updated"));
              open("compliance");
            } catch (er) { fail(er); e.target.disabled = false }
          });
        } catch (er) { fail(er) }
      });
      $$("[data-dgold]", el).forEach(b => b.onclick = () => approveGolden(b.dataset.dgold, b.dataset.dname, () => open("compliance")));
      $$("[data-rd]", el).forEach(b => b.onclick = async () => { await api("/config/rules/" + b.dataset.rd, { method: "DELETE" }).catch(fail); open("compliance") });
      $("#rf", el)?.addEventListener("submit", async e => { e.preventDefault(); const f = new FormData(e.target); try { await post("/config/rules", { name: f.get("name"), pattern: f.get("pattern"), os_profile: f.get("os_profile") || "", severity: f.get("severity") || "warning", must_match: !!f.get("must") }); open("compliance") } catch (er) { fail(er) } });
    },
    async jobs(el) {
      const rows = await api("/config/jobs");
      const devIdByName = Object.fromEntries(devs.map(d => [d.name, d.id]));
      el.innerHTML = html`<div class="tw"><table><thead><tr><th>#</th><th>${t("Name")}</th><th>${t("Status")}</th><th>${t("Result")}</th><th>${t("Started")}</th><th>${t("By")}</th><th></th></tr></thead><tbody>${rows.map(j => html`<tr><td>${j.id}</td><td>${j.name}</td><td>${chip(j.status === "done" ? "up" : j.status === "failed" ? "down" : "degraded", t(j.status))}</td><td class="mono sm nowrap"><span style="color:var(--green,#34d399)">${j.ok_count || 0} OK</span>${j.fail_count ? html` · <span style="color:var(--red,#f87171)">${j.fail_count} ${t("Failed")}</span>` : html` / ${j.device_ids.length}`}</td><td>${dt(j.started_at)}</td><td>${j.started_by}</td><td class="nowrap"><button class="btn sm" data-j="${j.id}">${t("Results")}</button>${op && j.fail_count && j.commands ? html` <button class="btn sm pri" data-jretry="${j.id}">${t("Retry Failed")} (${j.fail_count})</button>` : ""}</td></tr>`)}</tbody></table></div>${rows.length ? "" : html`<div class="empty">${t("No jobs yet")}</div>`}`.s;
      $$("[data-j]", el).forEach(b => b.onclick = async () => { const j = await api("/config/jobs/" + b.dataset.j); modal(html`<h3>${j.name}</h3><pre class="out">${j.commands}</pre>${(j.results || []).map(r => html`<h4 style="margin:12px 0 0">${r.device} ${chip(r.ok ? "up" : "down", r.ok ? "OK" : t("Error"))}</h4><pre class="out">${r.output}</pre>${(r.diff || []).length ? diffHtml(r.diff) : ""}`)}<div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" data-act="closeModal">${t("Close")}</button></div>`) });
      $$("[data-jretry]", el).forEach(b => b.onclick = () => {
        const j = rows.find(x => String(x.id) === String(b.dataset.jretry));
        if (!j) return;
        const fIds = (j.failed_devices || []).map(nm => devIdByName[nm]).filter(Boolean);
        retryDraft = { body: j.commands || "", device_ids: fIds.length ? fIds : j.device_ids, reason: `Retry #${j.id}` };
        open("push");
      });
      if (rows.some(j => j.status === "running")) NODE.timer = setTimeout(() => tab === "jobs" && open("jobs"), 3000);
    },
    async templates(el) {
      const rows = await api("/config/templates");
      el.innerHTML = html`${rows.map(x => html`<div class="card" style="margin-bottom:10px"><div class="row" style="gap:8px"><b>${x.name}</b><span class="mute sm">${x.os_profile || t("all profiles")}</span><span class="right row" style="gap:6px"><button type="button" class="btn sm" data-ted="${x.id}">${ic("edit")}${t("Edit")}</button><button type="button" class="btn sm dng" data-td="${x.id}">${t("Delete")}</button></span></div><pre class="out">${x.body}</pre></div>`)}
        <form id="tf" class="card"><div class="hd"><h3 id="tfTitle">${t("New or update template")}</h3></div><div class="grid g2"><label class="f"><span>${t("Name")}</span><input name="name" id="tfName" required></label><label class="f"><span>${t("OS profile")}</span><select name="os_profile" id="tfOs" style="width:100%"><option value="">${t("all profiles")}</option>${pr.map(p => html`<option value="${p.key}">${p.name}</option>`)}</select></label></div>
        <label class="f"><span>${t("Commands")}</span><textarea name="body" id="tfBody" class="mono" style="min-height:130px" required></textarea></label><div class="row" style="gap:8px"><button class="btn pri">${t("Save")}</button><button type="button" class="btn" id="tfReset" hidden>${t("Cancel edit")}</button></div></form>`.s;
      $$("[data-ted]", el).forEach(b => b.onclick = () => {
        const x = rows.find(y => String(y.id) === String(b.dataset.ted));
        if (!x) return;
        $("#tfName", el).value = x.name || "";
        $("#tfOs", el).value = x.os_profile || "";
        $("#tfBody", el).value = x.body || "";
        $("#tfTitle", el).textContent = `${t("Edit template")}: ${x.name}`;
        $("#tfReset", el).hidden = false;
        $("#tf", el).scrollIntoView({ behavior: "smooth", block: "start" });
      });
      $("#tfReset", el).onclick = () => {
        $("#tf", el).reset();
        $("#tfTitle", el).textContent = t("New or update template");
        $("#tfReset", el).hidden = true;
      };
      $$("[data-td]", el).forEach(b => b.onclick = async () => { await api("/config/templates/" + b.dataset.td, { method: "DELETE" }).catch(fail); open("templates") });
      $("#tf", el).onsubmit = async e => { e.preventDefault(); try { await post("/config/templates", Object.fromEntries(new FormData(e.target))); toast(t("Saved")); open("templates") } catch (er) { fail(er) } };
    },
  };
  await open(initTab, false);
};

NODE.pages.admin = async (v, r) => {
  if (S.user.role !== "admin") { v.innerHTML = html`<div class="empty">${t("Requires the admin role")}</div>`.s; return }
  const tabs = [["users", "Users & Roles"], ["creds", "Credentials"], ["settings", "Settings"], ["appearance", "Appearance"], ["profiles", "OS profiles"], ["notify", "Notifications"], ["integration", "Integrations"], ["audit", "Audit log"], ["system", "System & Backup"]];
  const ALIAS = { roles: ["users", "roles"], sources: ["integration", "sources"], sso: ["integration", "sso_chatops"], chatops: ["integration", "sso_chatops"], backup: ["system", "backup"] };
  const rawTab = r?.q?.get("tab") || "users";
  let subTab = ALIAS[rawTab]?.[1] || "";
  const initTab = ALIAS[rawTab]?.[0] || (tabs.some(x => x[0] === rawTab) ? rawTab : "users");
  const open = async (k, sync = true, sub = "") => {
    if (ALIAS[k]) { sub = ALIAS[k][1]; k = ALIAS[k][0] }
    subTab = sub;
    if (sync) history.replaceState(null, "", "#/admin?tab=" + (sub || k));
    v.innerHTML = tabBar(tabs, k).s + `<div id="tb"></div>`;
    $$("[data-t]", v).forEach(b => b.onclick = () => open(b.dataset.t));
    $(".tabs .on", v)?.scrollIntoView({ inline: "center", block: "nearest" });
    await A[k]($("#tb", v), sub);
  };
  const F = (n, label, val = "", type = "text") => html`<label class="f"><span>${label}</span><input name="${n}" type="${type}" value="${val}"></label>`;
  const A = {
    async users(el, sub = "") {
      const mode = sub === "roles" ? "roles" : "users";
      el.innerHTML = html`<div class="bar"><div class="seg"><label><input type="radio" name="urm" value="users" ${mode === "users" ? "checked" : ""}><i>${t("Users")}</i></label><label><input type="radio" name="urm" value="roles" ${mode === "roles" ? "checked" : ""}><i>${t("Roles")}</i></label></div></div><div id="urb"></div>`.s;
      $$("[name=urm]", el).forEach(r => r.onchange = () => open("users", true, r.value === "roles" ? "roles" : ""));
      const box = $("#urb", el);
      if (mode === "roles") return A.roles(box);
      const [rows, roles] = await Promise.all([api("/admin/users"), api("/admin/roles"), loadSites()]);
      box.innerHTML = html`<div class="tw"><table id="utab"><thead><tr><th>${t("User")}</th><th>${t("Name")}</th><th>${t("Role")}</th><th>${t("Site")}</th><th>${t("Last sign-in")}</th><th></th></tr></thead><tbody>${rows.map(u => html`<tr><td><b>${u.username}</b></td><td>${u.full_name}</td><td>${u.role_label || u.role}</td><td>${u.site || "-"}</td><td>${u.last_login ? ago(u.last_login) : "-"}</td><td class="nowrap">${u.active ? chip("up", t("active")) : chip("unknown", t("disabled"))} <button class="btn sm" data-ue="${u.id}">${t("Edit")}</button> <button class="btn sm dng" data-ud="${u.id}">${t("Delete")}</button></td></tr>`)}</tbody></table></div>
        <form id="uf" class="card" style="margin-top:14px"><div class="hd"><h3>${t("Add or update user")}</h3><button type="button" class="btn sm right" id="ureset">${t("Clear")}</button></div><div class="grid g3">${F("username", t("User"))}${F("full_name", t("Name"))}${F("password", t("Password (empty keeps existing)"), "", "password")}
        <label class="f"><span>${t("Role")}</span><select name="role_key" style="width:100%">${roles.map(r => html`<option value="${r.key}">${r.label}</option>`)}</select></label>
        <label class="f"><span>${t("Site")} (${t("only for roles limited to one site")})</span><select name="site" style="width:100%"><option value="">-</option>${(S.sites || []).map(x => html`<option value="${x}">${x}</option>`)}</select></label>
        <label class="row sm" style="align-self:end;margin-bottom:12px"><input type="checkbox" name="active" checked style="width:auto;min-height:auto"> ${t("Active account")}</label></div><button class="btn pri">${t("Save")}</button></form>`.s;
      NODE.enhanceTable($("#utab", box));
      const uf = $("#uf", box);
      $("#ureset", box).onclick = () => { uf.reset(); uf.active.checked = true };
      $$("[data-ue]", box).forEach(b => b.onclick = () => {
        const u = rows.find(x => x.id == b.dataset.ue); if (!u) return;
        uf.username.value = u.username; uf.full_name.value = u.full_name || ""; uf.password.value = "";
        uf.role_key.value = u.role_key || u.role; uf.site.value = u.site || ""; uf.active.checked = !!u.active;
        uf.scrollIntoView({ behavior: "smooth", block: "nearest" });
      });
      $$("[data-ud]", box).forEach(b => b.onclick = () => confirmBox(t("Delete this user?"), async () => { await api("/admin/users/" + b.dataset.ud, { method: "DELETE" }).catch(fail); open("users") }));
      uf.onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)); f.active = uf.active.checked; try { await post("/admin/users", f); toast(t("Saved")); open("users") } catch (er) { fail(er) } };
    },
    async system(el, sub = "") {
      const mode = sub === "backup" ? "backup" : "system";
      el.innerHTML = html`<div class="bar"><div class="seg"><label><input type="radio" name="sym" value="system" ${mode === "system" ? "checked" : ""}><i>${t("System & Jobs")}</i></label><label><input type="radio" name="sym" value="backup" ${mode === "backup" ? "checked" : ""}><i>${t("Database Backup")}</i></label></div></div><div id="syb"></div>`.s;
      $$("[name=sym]", el).forEach(r => r.onchange = () => open("system", true, r.value === "backup" ? "backup" : ""));
      const box = $("#syb", el);
      if (mode === "backup") return NODE.pages.backup(box);
      const s = await api("/admin/system");
      box.innerHTML = html`<div class="grid g4">
        <div class="card tile ok"><span class="k">NODE</span><span class="v">v${s.version}</span><span class="s">Uptime ${Math.floor(s.uptime_s / 3600)}h ${Math.floor((s.uptime_s % 3600) / 60)}m</span></div>
        <div class="card tile"><span class="k">DB Pool</span><span class="v">${s.db_pool.size ?? "-"}</span><span class="s">Avail ${s.db_pool.available ?? "-"} · Wait ${s.db_pool.waiting ?? 0}</span></div>
        <div class="card tile ${s.siem.dropped ? "warn" : ""}"><span class="k">SIEM Pipeline</span><span class="v">${num(s.siem.received)}</span><span class="s">Queue ${s.siem.queue_size}/${s.siem.queue_max} · Drop ${s.siem.dropped}</span></div>
        <div class="card tile"><span class="k">NetFlow / IPFIX</span><span class="v">${num(s.flow.flows)}</span><span class="s">Pkts ${num(s.flow.packets)} · Keys ${s.flow.active_keys} · Tpl ${s.flow.templates}</span></div>
      </div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Scheduled Background Jobs")}</h3><button class="btn sm right" id="sref">${ic("refresh")} ${t("Refresh")}</button></div>
        <div class="tw"><table class="dtab"><thead><tr><th>${t("Job")}</th><th>${t("Schedule")}</th><th>${t("Last run")}</th><th></th></tr></thead><tbody>
        ${(s.jobs || []).map(j => html`<tr><td><b>${j.name}</b></td><td class="mono sm">${j.interval}</td><td class="sm mute">${j.last_ts ? ago(j.last_ts * 1000) : t("Pending")}</td><td>${j.key !== "retention" ? html`<button class="btn sm" data-jrun="${j.key}">▶ ${t("Run now")}</button>` : ""}</td></tr>`)}</tbody></table></div></div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Storage & Partition-Readiness Advisor")}</h3>${chip(s.storage_advisor?.status === "partition_recommended" ? "warning" : s.storage_advisor?.status === "optimize" ? "degraded" : "up", s.storage_advisor?.status === "partition_recommended" ? t("Partition Recommended") : s.storage_advisor?.status === "optimize" ? t("ANALYZE Recommended") : t("Healthy"))}<button class="btn sm pri right" id="dbopt">${t("Run DB ANALYZE")}</button></div>
        <p class="mute sm" style="margin:0 0 10px">${t("Monitors high-volume telemetry tables (events, metrics, flows). Monthly PostgreSQL partitioning is recommended once a table exceeds 5,000,000 rows.")}</p>
        <div class="tw"><table class="dtab"><thead><tr><th>Table</th><th>Rows (est.)</th><th>Dead Tuples</th><th>Total Size</th><th>Last Analyzed</th></tr></thead><tbody>
        ${s.tables.map(r => html`<tr><td class="mono"><b>${r.name}</b></td><td class="mono">${num(r.rows)}</td><td class="mono sm mute">${num(r.dead_rows || 0)}</td><td class="mono">${r.size}</td><td class="sm mute">${r.last_analyzed ? ago(r.last_analyzed) : t("Never")}</td></tr>`)}</tbody></table></div></div>`.s;
      $("#sref", box).onclick = () => open("system");
      $("#dbopt", box).onclick = async e => { e.target.disabled = true; try { await post("/admin/db/optimize"); toast(t("PostgreSQL ANALYZE completed")); open("system") } catch (er) { fail(er); e.target.disabled = false } };
      $$("[data-jrun]", box).forEach(b => b.onclick = async () => { b.disabled = true; try { await post(`/admin/jobs/${b.dataset.jrun}/run`); toast(t("Job triggered in background")) } catch (er) { fail(er) } b.disabled = false });
    },
    async appearance(el) {
      const s = await api("/admin/settings");
      const ACCENTS = [
        ["blue", "Cobalt Blue", "#3b82f6"],
        ["teal", "Ocean Teal", "#14b8a6"],
        ["indigo", "Indigo", "#6366f1"],
        ["emerald", "Emerald", "#10b981"],
        ["amber", "Amber", "#f59e0b"],
      ];
      let curTheme = s.default_theme || "dark", curAccent = s.default_accent || "blue", curHex = s.custom_accent_hex || "#38bdf8";
      const slots = [
        ["logo_dark", "Sidebar & Login Logo (Dark)", "/static/brand-dark.svg", "dk"],
        ["logo_light", "Sidebar & Login Logo (Light)", "/static/brand-light.svg", "lt"],
        ["favicon", "Browser Favicon & App Icon", "/static/favicon.svg", "dk"],
        ["login_bg", "Login Page Background (Optional)", "", "lt"],
      ];
      el.innerHTML = html`
        <div class="card" style="margin-bottom:14px">
          <div class="hd"><h3>${t("Brand Logos, Icon & Login Background")}</h3><span class="mute sm right">PNG, JPG, SVG, WEBP, ICO · max 512 KB (2 MB for background)</span></div>
          <div class="ap-brand-grid">
            ${slots.map(([slot, label, fb, bg]) => {
              const has = !!S.boot?.brand_logos?.[slot];
              const src = NODE.brandUrl(slot, fb);
              return html`<div class="ap-slot">
                <div class="sm" style="font-weight:600">${t(label)}</div>
                <div class="ap-prev ${bg}">${src ? html`<img id="pv_${slot}" src="${src}" alt="${label}" style="${slot === "login_bg" ? "width:100%;height:100%;object-fit:cover;border-radius:6px" : ""}">` : html`<span class="mute sm">${t("Default atmospheric backdrop")}</span>`}</div>
                <div class="row sm">
                  <label class="btn sm pri" style="cursor:pointer;margin:0"><span>${t("Upload")}</span><input type="file" data-bu="${slot}" accept=".png,.jpg,.jpeg,.svg,.webp,.ico,image/png,image/jpeg,image/svg+xml,image/webp,image/x-icon" hidden></label>
                  ${has ? html`<button type="button" class="btn sm dng" data-br="${slot}">${t("Reset")}</button>` : html`<span class="mute sm">${t("Default")}</span>`}
                </div>
              </div>`;
            })}
          </div>
        </div>
        <form id="apf" class="grid g2">
          <div class="card" style="grid-column:1/-1">
            <div class="hd"><h3>${t("Default theme")}</h3><span class="mute sm">${t("For everyone who has not chosen one. Each person can change it under their name.")}</span></div>
            ${NODE.skinCards(s.default_skin || "default", "ds")}<input type="hidden" name="default_skin" id="inSk" value="${s.default_skin || "default"}">
          </div>
          <div class="card">
            <div class="hd"><h3>${t("Brand Identity & Login Screen")}</h3></div>
            <label class="f"><span>${t("Application Title (Browser Tab)")}</span><input name="app_title" value="${s.app_title || "NODE"}" placeholder="NODE"></label>
            <label class="f"><span>${t("Organization Name")}</span><input name="org_name" value="${s.org_name || ""}" placeholder="e.g. PT Pelindo Multi Terminal NOC"></label>
            <label class="f"><span>${t("Login Subtitle / Notice")}</span><input name="login_subtitle" value="${s.login_subtitle || ""}" placeholder="e.g. Network Operations Center · Authorized Personnel Only"></label>
            <label class="f"><span>${t("Default Language (new browsers)")}</span><select name="default_lang" style="width:100%">
              <option value="en" ${s.default_lang === "en" ? "selected" : ""}>English</option>
              <option value="id" ${s.default_lang === "id" ? "selected" : ""}>Bahasa Indonesia</option>
            </select></label>
          </div>
          <div class="card">
            <div class="hd"><h3>${t("Color & Layout of the Default theme")}</h3></div>
            <div class="f"><span>${t("Default Color Mode")}</span>
              <div class="th-cards" id="thPick">
                <button type="button" class="th-card ${curTheme === "dark" ? "on" : ""}" data-th="dark"><div class="th-mini dk"><i></i></div>Dark</button>
                <button type="button" class="th-card ${curTheme === "light" ? "on" : ""}" data-th="light"><div class="th-mini lt"><i></i></div>Light</button>
                <button type="button" class="th-card ${curTheme === "system" ? "on" : ""}" data-th="system"><div class="th-mini sy"></div>System</button>
              </div>
              <input type="hidden" name="default_theme" id="inTh" value="${curTheme}">
            </div>
            <div class="f"><span>${t("Accent Color")}</span>
              <div class="swatches" id="acPick">
                ${ACCENTS.map(([k, l, hex]) => html`<button type="button" class="swatch ${curAccent === k ? "on" : ""}" data-ac="${k}" title="${l}" style="background:${hex}"></button>`)}
                <label class="row sm" style="margin-left:4px;cursor:pointer" title="${t("Custom Hex Color")}">
                  <input type="color" id="acHex" name="custom_accent_hex" value="${/^#[0-9a-f]{6}$/i.test(curHex) ? curHex : "#38bdf8"}" style="width:32px;height:30px;padding:2px;border-radius:99px;cursor:pointer">
                  <span class="sm mute">${t("Custom")}</span>
                </label>
              </div>
              <input type="hidden" name="default_accent" id="inAc" value="${curAccent}">
            </div>
            <div class="grid g3">
              <label class="f"><span>${t("Sidebar Style")}</span><select name="sidebar_style" id="inSb" style="width:100%">
                <option value="dark" ${(s.sidebar_style || "dark") === "dark" ? "selected" : ""}>Dark Navy</option>
                <option value="oled" ${s.sidebar_style === "oled" ? "selected" : ""}>OLED Black</option>
                <option value="match" ${s.sidebar_style === "match" ? "selected" : ""}>Match Theme</option>
              </select></label>
              <label class="f"><span>${t("UI Scale / Density")}</span><select name="default_density" id="inDn" style="width:100%">
                <option value="compact" ${s.default_density === "compact" ? "selected" : ""}>Compact (90%)</option>
                <option value="normal" ${(s.default_density || "normal") === "normal" ? "selected" : ""}>Standard (100%)</option>
                <option value="comfortable" ${s.default_density === "comfortable" ? "selected" : ""}>Comfortable (110%)</option>
              </select></label>
              <label class="f"><span>${t("Corner Radius")}</span><select name="ui_radius" id="inRd" style="width:100%">
                <option value="6" ${String(s.ui_radius) === "6" ? "selected" : ""}>Sharp (6px)</option>
                <option value="10" ${(String(s.ui_radius || "10")) === "10" ? "selected" : ""}>Modern (10px)</option>
                <option value="14" ${String(s.ui_radius) === "14" ? "selected" : ""}>Rounded (14px)</option>
              </select></label>
            </div>
            <div class="row" style="margin-top:8px">
              <button class="btn pri" type="submit">${t("Save & Apply Globally")}</button>
              <button class="btn" type="button" data-act="appearance">${ic("palette")} ${t("My Browser Override")}</button>
            </div>
          </div>
        </form>`.s;

      $$("[data-bu]", el).forEach(inp => inp.onchange = async () => {
        const file = inp.files?.[0]; if (!file) return;
        const slot = inp.dataset.bu;
        const maxB = slot === "login_bg" ? 2 * 1024 * 1024 : 512 * 1024;
        if (file.size > maxB) return toast(t(slot === "login_bg" ? "Image must be under 2 MB" : "Image must be under 512 KB"), true);
        const reader = new FileReader();
        reader.onload = async () => {
          const res = String(reader.result || ""), idx = res.indexOf(",");
          const b64 = idx >= 0 ? res.slice(idx + 1) : res;
          try {
            await post("/admin/brand/" + slot, { content_type: file.type || "image/png", data_b64: b64 });
            S.boot = await api("/bootstrap");
            NODE.applyBranding(); NODE.render();
            toast(t("Brand asset updated"));
          } catch (er) { fail(er) }
        };
        reader.readAsDataURL(file);
      });
      $$("[data-br]", el).forEach(b => b.onclick = async () => {
        try {
          await api("/admin/brand/" + b.dataset.br, { method: "DELETE" });
          S.boot = await api("/bootstrap");
          NODE.applyBranding(); NODE.render();
          toast(t("Reset to default"));
        } catch (er) { fail(er) }
      });
      $$("[data-ds]", el).forEach(b => b.onclick = () => { $("#inSk", el).value = b.dataset.ds; $$("[data-ds]", el).forEach(x => x.setAttribute("aria-checked", x === b)) });
      $$("[data-th]", el).forEach(b => b.onclick = () => {
        curTheme = b.dataset.th; $("#inTh", el).value = curTheme;
        $$("[data-th]", el).forEach(x => x.classList.toggle("on", x === b));
        NODE.setTheme(curTheme);
      });
      $$("[data-ac]", el).forEach(b => b.onclick = () => {
        curAccent = b.dataset.ac; $("#inAc", el).value = curAccent;
        $$("[data-ac]", el).forEach(x => x.classList.toggle("on", x === b));
        NODE.setAccent(curAccent);
      });
      $("#acHex", el).oninput = e => {
        curAccent = "custom"; curHex = e.target.value; $("#inAc", el).value = "custom";
        $$("[data-ac]", el).forEach(x => x.classList.remove("on"));
        NODE.setAccent("custom", curHex);
      };
      $("#inSb", el).onchange = e => { S.boot.sidebar_style = e.target.value; NODE.applyBranding() };
      $("#inDn", el).onchange = e => NODE.setDensity(e.target.value);
      $("#inRd", el).onchange = e => { S.boot.ui_radius = e.target.value; NODE.applyBranding() };
      $("#apf", el).onsubmit = async e => {
        e.preventDefault();
        const body = Object.fromEntries(new FormData(e.target));
        try {
          await api("/admin/settings", { method: "PUT", body });
          S.boot = await api("/bootstrap");
          if (!lsGet("node.skin")) NODE.setSkin(body.default_skin, false);
          if (S.skin === "default") NODE.setTheme(body.default_theme);
          NODE.setDensity(body.default_density);
          NODE.setAccent(body.default_accent, body.custom_accent_hex);
          NODE.render();
          toast(t("Appearance saved"));
        } catch (er) { fail(er) }
      };
    },
    async backup(el) { await NODE.pages.backup(el) },
    async roles(el) {
      const [rows, menus] = await Promise.all([api("/admin/roles"), api("/menus")]); let cur = null;
      const draw = () => {
        const e = cur;
        el.innerHTML = html`<p class="mute sm">${t("A role sets the permission level (viewer, operator, admin), the menus a user sees, and whether the user is limited to one site. Each user has one role. Menus hide pages in the interface; the level decides what the user may change.")}</p>
          <div class="bar"><button class="btn pri" data-r="">${ic("plus")}${t("New role")}</button></div>
          <div class="tw"><table><thead><tr><th>${t("Role")}</th><th>${t("Level")}</th><th class="hide-sm">${t("Menus")}</th><th>${t("Scope")}</th><th>${t("Users")}</th><th></th></tr></thead><tbody>${rows.map(r => html`<tr><td style="white-space:normal;min-width:200px"><b>${r.label}</b><div class="mute sm">${r.key} · ${r.description}</div></td><td>${r.base}</td><td class="hide-sm sm" style="white-space:normal;min-width:320px">${r.menus.includes("*") ? t("All") : r.menus.map(mlabel).join(", ")}</td><td>${r.scope === "own" ? t("Own site") : t("All sites")}</td><td>${r.users}</td><td class="nowrap"><button class="btn sm" data-r="${r.key}">${t("Edit")}</button>${r.key === "admin" ? "" : html`<button class="btn sm dng" data-rd="${r.key}">${t("Delete")}</button>`}</td></tr>`)}</tbody></table></div>
          ${e ? html`<form id="rf" class="card" style="margin-top:14px"><div class="hd"><h3>${e.key ? t("Edit role") : t("New role")}</h3></div><div class="grid g3">${F("key", t("Key") + " (a-z, 0-9, _)", e.key || "")}${F("label", t("Name"), e.label || "")}${F("description", t("Description"), e.description || "")}
            <label class="f"><span>${t("Level")}</span><select name="base" style="width:100%">${["viewer", "operator", "admin"].map(b => html`<option ${b === (e.base || "viewer") ? "selected" : ""}>${b}</option>`)}</select></label>
            <label class="f"><span>${t("Scope")}</span><select name="scope" style="width:100%"><option value="all" ${e.scope !== "own" ? "selected" : ""}>${t("All sites")}</option><option value="own" ${e.scope === "own" ? "selected" : ""}>${t("Own site (set on the user)")}</option></select></label></div>
            <div class="f"><span>${t("Menus this role can open")}</span><div class="row sm" style="flex-wrap:wrap"><label class="row"><input type="checkbox" id="rall" style="width:auto;min-height:auto" ${(e.menus || ["*"]).includes("*") ? "checked" : ""}> <b>${t("All")}</b></label>${menus.map(m => html`<label class="row"><input type="checkbox" data-m="${m}" style="width:auto;min-height:auto" ${(e.menus || []).includes(m) || (e.menus || []).includes("*") ? "checked" : ""}> ${mlabel(m)}</label>`)}</div></div>
            <div class="row" style="margin-top:12px"><button class="btn pri">${t("Save")}</button><button type="button" class="btn" id="rx">${t("Cancel")}</button></div></form>` : ""}`.s;
        $$("[data-r]", el).forEach(b => b.onclick = () => { cur = rows.find(r => r.key === b.dataset.r) || { menus: ["*"] }; draw() });
        $$("[data-rd]", el).forEach(b => b.onclick = () => confirmBox(t("Delete this role?"), async () => { await api("/admin/roles/" + b.dataset.rd, { method: "DELETE" }).catch(fail); open("roles") }));
        $("#rx", el)?.addEventListener("click", () => { cur = null; draw() });
        const rall = $("#rall", el), mbs = $$("[data-m]", el);
        if (rall) rall.onchange = () => mbs.forEach(c => { c.checked = rall.checked });
        mbs.forEach(c => { c.onchange = () => { if (rall) rall.checked = mbs.every(x => x.checked) } });
        $("#rf", el)?.addEventListener("submit", async ev => { ev.preventDefault(); const f = Object.fromEntries(new FormData(ev.target)); f.menus = $("#rall", el).checked ? ["*"] : $$("[data-m]:checked", el).map(c => c.dataset.m); if (e.key) f.key = e.key;
          try { await post("/admin/roles", f); toast(t("Saved")); open("roles") } catch (er) { fail(er) } });
      }; draw();
    },
    async creds(el) {
      const [rows, lk] = await Promise.all([api("/admin/credentials"), api("/admin/locked").catch(() => ({ credentials: [], places: {} }))]);
      el.innerHTML = html`${Object.keys(lk.places).length ? html`<div class="note warn">${ic("lock")}<span><b>${t("Some logins came from another server and cannot be read here.")}</b> ${t("A login saved under the same name replaces the old one, and every device that uses it keeps working.")}</span><button class="btn sm pri" id="cul">${t("Open with the old key")}</button></div>` : ""}<div class="tw"><table><thead><tr><th>${t("Name")}</th><th>${t("Type")}</th><th>${t("Devices")}</th><th></th></tr></thead><tbody>${rows.map(c => html`<tr><td>${c.name} ${lk.credentials.includes(c.name) ? chip("warning", t("locked")) : ""}</td><td>${c.kind.toUpperCase()}${c.version ? html` v${c.version} ${c.version !== "3" ? chip("warning", t("not encrypted")) : c.level === "authPriv" ? chip("up", t("encrypted")) : chip("warning", t("not encrypted"))}` : ""}</td><td>${c.devices}</td><td>${lk.credentials.includes(c.name) ? html`<button class="btn sm" data-cre="${c.name}" data-ck="${c.kind}">${t("Enter again")}</button> ` : ""}<button class="btn sm dng" data-cd="${c.id}">${t("Delete")}</button></td></tr>`)}</tbody></table></div>${rows.some(c => c.version && !(c.version === "3" && c.level === "authPriv")) ? html`<div class="note warn" style="margin-top:14px">${ic("lock")}<span><b>${t("SNMP v1 and v2c send their password as plain text.")}</b> ${t("Version 3 with authPriv encrypts it. Switch the devices over one by one; NODE keeps working with both.")}</span><button class="btn sm" id="cv3">${t("How to switch to v3")}</button></div>` : ""}
        <form id="cf" class="card" style="margin-top:14px"><div class="hd"><h3>${t("New credential")}</h3></div><p class="mute sm">${t("Stored encrypted. Secrets are never shown again.")}</p><div class="grid g3">${F("name", t("Name"))}
        <label class="f"><span>${t("Type")}</span><select name="kind" id="ck" style="width:100%"><option value="snmp">SNMP</option><option value="ssh">SSH</option></select></label></div><div id="cfld"></div><button class="btn pri">${t("Save")}</button></form>`.s;
      const fld = () => { $("#cfld", el).innerHTML = ($("#ck", el).value === "snmp" ? html`<div class="grid g3"><label class="f"><span>${t("Version")}</span><select name="version" style="width:100%"><option>2c</option><option>1</option><option>3</option></select></label>${F("community", "Community (v1, v2c)")}${F("user", "v3 user")}<label class="f"><span>v3 level</span><select name="level" style="width:100%"><option>authPriv</option><option>authNoPriv</option><option>noAuthNoPriv</option></select></label>${F("auth_proto", "v3 auth (SHA, MD5)", "SHA")}${F("auth_pass", "v3 auth password", "", "password")}${F("priv_proto", "v3 priv (AES, DES)", "AES")}${F("priv_pass", "v3 priv password", "", "password")}</div>` : html`<div class="grid g3">${F("username", t("User"))}${F("password", t("Password"), "", "password")}<label class="f"><span>${t("Private key (optional)")}</span><textarea name="private_key" style="min-height:60px"></textarea></label>${F("passphrase", "Key passphrase (optional)", "", "password")}</div>`).s ; const ver = $("[name=version]", el); if (!ver) return; const show = () => $$("#cfld input, #cfld select", el).forEach(i => { if (i !== ver) i.closest("label").hidden = (i.name === "community") === (ver.value === "3") }); ver.onchange = show; show() };
      $("#ck", el).onchange = fld; fld();
      $("#cv3", el)?.addEventListener("click", NODE.snmp3Guide);
      $("#cul", el)?.addEventListener("click", () => NODE.unlockData(() => open("creds")));
      $$("[data-cre]", el).forEach(b => b.onclick = () => { $("#ck", el).value = b.dataset.ck; fld(); const f = $("#cf", el); f.elements.name.value = b.dataset.cre; f.scrollIntoView({ block: "center" }); (f.elements.community || f.elements.username).focus() });
      $$("[data-cd]", el).forEach(b => b.onclick = () => confirmBox(t("Delete this credential?"), async () => { await api("/admin/credentials/" + b.dataset.cd, { method: "DELETE" }).catch(fail); open("creds") }));
      $("#cf", el).onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)), { name, kind, ...data } = f; Object.keys(data).forEach(k => data[k] === "" && delete data[k]); try { await post("/admin/credentials", { name, kind, data }); toast(t("Saved")); open("creds") } catch (er) { fail(er) } };
    },
    async settings(el) {
      const s = await api("/admin/settings"), sel = { default_lang: ["en", "id"], notify_lang: ["en", "id"], default_theme: ["system", "dark", "light"], default_skin: NODE.SKINS.map(x => x.k), default_density: ["compact", "normal", "comfortable"], default_accent: ["blue", "teal", "indigo", "emerald", "amber", "custom"], sidebar_style: ["dark", "oled", "match"], ui_radius: ["6", "10", "14"], sla_report_schedule: ["off", "weekly", "monthly"], ticket_auto: ["off", "critical"], auto_diag_on_alert: ["false", "true"], port_change_alerts: ["true", "false"], oidc_enabled: ["false", "true"], oidc_default_role: ["viewer", "operator"], chatops_enabled: ["false", "true"] };
      el.innerHTML = html`<form id="sf" class="card"><div class="grid g3">${Object.entries(s).filter(([k]) => k !== "sla_last_sent").map(([k, x]) => sel[k] ? html`<label class="f"><span>${k.replace(/_/g, " ")}</span><select name="${k}" style="width:100%">${sel[k].map(o => html`<option ${o == x ? "selected" : ""}>${o}</option>`)}</select></label>` : F(k, k.replace(/_/g, " "), x, typeof x === "number" ? "number" : "text"))}</div><button class="btn pri">${t("Save")}</button></form>`.s;
      $("#sf", el).onsubmit = async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); try { await api("/admin/settings", { method: "PUT", body: b }); toast(t("Saved")); S.boot = await api("/bootstrap"); NODE.applyBranding() } catch (er) { fail(er) } };
    },
    async profiles(el) {
      const rows = await api("/profiles"); let cur = rows[0]?.key;
      const draw = () => {
        const p = rows.find(x => x.key === cur) || {};
        el.innerHTML = html`<div class="bar"><select id="ps">${rows.map(x => html`<option value="${x.key}" ${x.key === cur ? "selected" : ""}>${x.name}</option>`)}</select><button class="btn" id="np">${t("New profile")}</button></div>
          <form id="pf" class="card"><p class="mute sm">${t("These commands decide how NODE talks to this kind of device. Edit them to fit your OS version.")}</p><div class="grid g2">${F("name", t("Name"), p.name)}${F("backup_cmd", t("Backup command"), p.backup_cmd)}${F("paging_cmd", t("Disable paging (one per line)"), p.paging_cmd)}${F("enter_cfg", t("Enter config mode"), p.enter_cfg)}${F("exit_cfg", t("Leave config mode"), p.exit_cfg)}${F("save_cmd", t("Save command"), p.save_cmd)}
          ${F("readonly_prefixes", t("Read-only prefixes (comma)"), p.readonly_prefixes)}${F("cpu_oid", t("CPU OID (optional)"), p.cpu_oid)}${F("mem_oid", t("Memory OID (optional)"), p.mem_oid)}</div>
          <label class="f"><span>${t("Quick commands (one per line)")}</span><textarea name="quick_cmds" class="mono">${(p.quick_cmds || []).join("\n")}</textarea></label><button class="btn pri">${t("Save")}</button></form>`.s;
        $("#ps", el).onchange = e => { cur = e.target.value; draw() };
        $("#np", el).onclick = async () => { const k = await ask("Key (letters, numbers, underscore)"); if (k && /^\w+$/.test(k)) { rows.push({ key: k, name: k, quick_cmds: [] }); cur = k; draw() } };
        $("#pf", el).onsubmit = async e => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); b.quick_cmds = b.quick_cmds.split("\n").map(x => x.trim()).filter(Boolean); try { await api("/admin/profiles/" + cur, { method: "PUT", body: b }); Object.assign(rows.find(x => x.key === cur), b); toast(t("Saved")) } catch (er) { fail(er) } };
      }; draw();
    },
    sources: el => NODE.adminSources(el),
    notify: (el, sub) => NODE.notifyAdmin(el, sub),
    async integration(el, sub = "") {
      const mode = sub === "sources" ? "sources" : sub === "sso_chatops" ? "sso_chatops" : "tokens";
      el.innerHTML = html`<div class="bar"><div class="seg">
        <label><input type="radio" name="inm" value="tokens" ${mode === "tokens" ? "checked" : ""}><i>${t("API Tokens")}</i></label>
        <label><input type="radio" name="inm" value="sources" ${mode === "sources" ? "checked" : ""}><i>${t("External Data Sources")}</i></label>
        <label><input type="radio" name="inm" value="sso_chatops" ${mode === "sso_chatops" ? "checked" : ""}><i>${t("SSO & ChatOps")}</i></label>
      </div></div><div id="inb"></div>`.s;
      $$("[name=inm]", el).forEach(r => r.onchange = () => open("integration", true, r.value === "tokens" ? "" : r.value));
      const box = $("#inb", el);
      if (mode === "sources") return NODE.adminSources(box);
      if (mode === "sso_chatops") {
        const s = await api("/admin/settings"), cbUrl = `${location.origin}/api/auth/oidc/callback`;
        box.innerHTML = html`
          <div class="grid g2">
            <form id="ssof" class="card">
              <div class="hd"><h3>${t("Single Sign-On (OIDC / OAuth2)")}</h3>${chip(String(s.oidc_enabled) === "true" ? "up" : "unknown", String(s.oidc_enabled) === "true" ? "Enabled" : "Off")}</div>
              <p class="mute sm" style="margin:0 0 10px">${t("Connect Microsoft Entra ID, Google Workspace, Keycloak, Authentik, or Okta using OIDC PKCE (S256).")}</p>
              <label class="f"><span>${t("Redirect / Callback URL (register in your IdP)")}</span><input id="ssoCb" readonly class="mono" value="${cbUrl}"></label>
              <div class="grid g2">
                <label class="f"><span>${t("Enable SSO")}</span><select name="oidc_enabled" style="width:100%"><option value="false" ${String(s.oidc_enabled) !== "true" ? "selected" : ""}>Off</option><option value="true" ${String(s.oidc_enabled) === "true" ? "selected" : ""}>Enabled</option></select></label>
                <label class="f"><span>${t("Default Role (JIT)")}</span><select name="oidc_default_role" style="width:100%"><option value="viewer" ${s.oidc_default_role !== "operator" ? "selected" : ""}>viewer</option><option value="operator" ${s.oidc_default_role === "operator" ? "selected" : ""}>operator</option></select></label>
              </div>
              ${F("oidc_label", t("Login Button Label"), s.oidc_label || "Sign in with SSO")}
              ${F("oidc_issuer_url", t("Issuer URL (e.g. https://login.microsoftonline.com/<tenant>/v2.0)"), s.oidc_issuer_url || "")}
              <div class="grid g2">
                ${F("oidc_client_id", t("Client ID"), s.oidc_client_id || "")}
                ${F("oidc_client_secret", t("Client Secret (encrypted)"), s.oidc_client_secret || "", "password")}
              </div>
              <button class="btn pri">${t("Save SSO Settings")}</button>
            </form>
            <div class="card">
              <form id="cof">
                <div class="hd"><h3>${t("Interactive ChatOps (Telegram Bot)")}</h3>${chip(String(s.chatops_enabled) === "true" ? "up" : "unknown", String(s.chatops_enabled) === "true" ? "Active" : "Off")}</div>
                <p class="mute sm" style="margin:0 0 10px">${t("Set up the bot and choose per chat what it may ask in Administration, Notifications. Chats listed here may use every command for every location.")}</p>
                <div class="grid g2">
                  <label class="f"><span>${t("Enable Telegram Bot")}</span><select name="chatops_enabled" style="width:100%"><option value="false" ${String(s.chatops_enabled) !== "true" ? "selected" : ""}>Off</option><option value="true" ${String(s.chatops_enabled) === "true" ? "selected" : ""}>Enabled</option></select></label>
                  ${F("telegram_bot_token", t("Bot Token (encrypted)"), s.telegram_bot_token || "", "password")}
                </div>
                ${F("telegram_allowed_chats", t("Allowed Telegram Chat IDs (comma-separated)"), s.telegram_allowed_chats || "")}
                <button class="btn pri">${t("Save ChatOps Settings")}</button>
              </form>
              <div style="border-top:1px solid var(--line);margin-top:14px;padding-top:12px">
                <div class="hd"><h4>${t("ChatOps Command Console")}</h4></div>
                <div class="row sm" style="margin-bottom:8px;flex-wrap:wrap">
                  ${["/status", "/alerts", "/isp", "/duty", "/sla 7", "/report shift", "/help"].map(c => html`<button type="button" class="btn sm" data-cq="${c}">${c}</button>`)}
                </div>
                <form id="cqf" class="row"><input id="cqi" class="mono" placeholder="/status or /find 10.0.0.1" value="/status" style="flex:1"><button class="btn pri sm">${t("Run")}</button></form>
                <pre class="out" id="cqo" style="margin-top:8px;min-height:90px;max-height:220px;overflow:auto">${t("Click a command or type one above to test ChatOps.")}</pre>
              </div>
            </div>
          </div>`.s;
        $("#ssoCb", box).onclick = e => e.target.select();
        $("#ssof", box).onsubmit = async e => { e.preventDefault(); try { await api("/admin/settings", { method: "PUT", body: Object.fromEntries(new FormData(e.target)) }); S.boot = await api("/bootstrap"); toast(t("SSO settings saved")); open("integration", true, "sso_chatops") } catch (er) { fail(er) } };
        $("#cof", box).onsubmit = async e => { e.preventDefault(); try { await api("/admin/settings", { method: "PUT", body: Object.fromEntries(new FormData(e.target)) }); toast(t("ChatOps settings saved")); open("integration", true, "sso_chatops") } catch (er) { fail(er) } };
        const runCmd = async txt => {
          $("#cqo", box).textContent = "Running…";
          try { const r = await post("/chatops/command", { command: txt }); $("#cqo", box).textContent = r.reply || "(empty)" }
          catch (er) { $("#cqo", box).textContent = "Error: " + er.message }
        };
        $$("[data-cq]", box).forEach(b => b.onclick = () => { $("#cqi", box).value = b.dataset.cq; runCmd(b.dataset.cq) });
        $("#cqf", box).onsubmit = e => { e.preventDefault(); runCmd($("#cqi", box).value) };
        return;
      }
      const rows = await api("/admin/tokens"), base = location.origin;
      box.innerHTML = html`<div class="card"><div class="hd"><h3>${t("API tokens")}</h3></div><p class="mute sm">${t("External dashboards and agents read or push data with a token. Send it as Authorization: Bearer <token>.")}</p>
        ${rows.length ? html`<div class="tw"><table><thead><tr><th>${t("Name")}</th><th>${t("Prefix")}</th><th>${t("Scope")}</th><th>${t("Last used")}</th><th></th></tr></thead><tbody>${rows.map(r => html`<tr><td>${r.name}</td><td class="mono">${r.prefix}…</td><td>${r.scope}</td><td>${r.last_used ? ago(r.last_used) : "-"}</td><td><button class="btn sm dng" data-tx="${r.id}">${t("Revoke")}</button></td></tr>`)}</tbody></table></div>` : ""}
        <form id="tf" class="row" style="margin-top:12px"><input name="name" placeholder="${t("Name")}" required style="max-width:240px"><select name="scope"><option value="read">read</option><option value="write">write</option><option value="agent">agent</option></select><button class="btn pri">${t("Create token")}</button></form></div>
      <div class="card" style="margin-top:14px"><div class="hd"><h3>${t("Endpoints")}</h3></div><pre class="out">curl -H "Authorization: Bearer node_xxx" ${base}/api/v1/overview\ncurl -H "Authorization: Bearer node_xxx" ${base}/api/v1/devices\ncurl -H "Authorization: Bearer node_xxx" ${base}/api/v1/alerts?state=active\ncurl -H "Authorization: Bearer node_xxx" ${base}/api/v1/insights\ncurl -H "Authorization: Bearer node_xxx" ${base}/api/v1/topology</pre><a href="/api/docs" target="_blank" rel="noopener">${t("Open the full API reference")}</a></div>`.s;
      $$("[data-tx]", box).forEach(b => b.onclick = () => confirmBox(t("Revoke this token?"), async () => { await api("/admin/tokens/" + b.dataset.tx, { method: "DELETE" }).catch(fail); open("integration") }));
      $("#tf", box).onsubmit = async e => { e.preventDefault(); try { const r = await post("/admin/tokens", Object.fromEntries(new FormData(e.target))); modal(html`<h3>${t("Copy your token now")}</h3><p class="mute sm">${t("It is shown only once.")}</p><pre class="out" style="white-space:pre-wrap;word-break:break-all">${r.token}</pre><div class="row" style="justify-content:flex-end"><button class="btn pri" data-act="closeModal">${t("Done")}</button></div>`); open("integration") } catch (er) { fail(er) } };
    },
    async audit(el) {
      const rows = await api("/admin/audit?limit=300");
      el.innerHTML = html`<div class="tw"><table><thead><tr><th>${t("Time")}</th><th>${t("User")}</th><th>${t("Action")}</th><th>${t("Target")}</th><th>${t("Detail")}</th><th>IP</th></tr></thead><tbody>${rows.map(r => html`<tr><td>${dt(r.ts)}</td><td>${r.username}</td><td>${r.action}</td><td>${r.target}</td><td class="wrap" style="max-width:380px;overflow:hidden;text-overflow:ellipsis">${r.detail}</td><td class="mono">${r.ip}</td></tr>`)}</tbody></table></div>`.s;
    },
  };
  await open(initTab, false, subTab);
};
Object.assign(NODE.ID, { "device has no backup": "perangkat belum punya cadangan", "devices have no backup": "perangkat belum punya cadangan", "device changed since its approved configuration": "perangkat berubah dari konfigurasi yang disetujui", "devices changed since their approved configuration": "perangkat berubah dari konfigurasi yang disetujui",
  "Every device is backed up": "Semua perangkat sudah dicadangkan", "No device has an SSH credential yet": "Belum ada perangkat dengan kredensial SSH", "Back up these now": "Cadangkan sekarang", "devices backed up": "perangkat tercadangkan", "with an approved configuration": "punya konfigurasi yang disetujui", "snapshots stored, encrypted": "snapshot tersimpan, terenkripsi",
  "Changed since approved": "Berubah sejak disetujui", "lines differ": "baris berbeda", "Without a backup": "Tanpa cadangan", "Compare": "Bandingkan", "failed": "gagal",
  "Approve as Golden": "Setujui sebagai Golden", "Set latest snapshot as Golden baseline": "Jadikan snapshot terbaru sebagai Golden baseline",
  "Approve the latest configuration as the new Golden baseline for": "Setujui konfigurasi terbaru sebagai Golden baseline baru untuk",
  "Golden baseline updated": "Golden baseline diperbarui",
  "Backup Results": "Hasil Backup",
  "Review the failure details for each device below. You can retry individual devices or open the device panel to fix SSH/OS profile settings.": "Periksa detail kegagalan masing-masing perangkat di bawah ini. Anda dapat mencoba ulang per perangkat atau membuka panel perangkat untuk memperbaiki SSH/OS profile.",
  "All selected devices were backed up successfully.": "Semua perangkat yang dipilih berhasil di-backup.",
  "Retry": "Coba lagi",
  "Retry all failed": "Coba lagi semua yang gagal",
  "Succeeded": "Berhasil",
  "Saved": "Tersimpan",
  "lines": "baris",
  "No changes": "Tidak ada perubahan",
  "Backup failed": "Backup gagal",
  "Last attempt": "Percobaan terakhir",
  "Not attempted yet": "Belum pernah dicoba",
  "Back up this device now": "Backup perangkat ini sekarang",
  "Last backup failed": "Backup terakhir gagal",
  "device failed its last backup": "perangkat gagal pada backup terakhir",
  "devices failed their last backup": "perangkat gagal pada backup terakhir",
  "Show all": "Tampilkan semua",
  "Show fewer": "Tampilkan lebih sedikit",
  "No eligible devices to back up": "Tidak ada perangkat yang dapat di-backup" });
