/* Administration, Notifications: who is told what, over which channel, in which words, and what became of every message. */
NODE.notifyAdmin = async (el, sub = "") => {
  const TABS = [["receivers", "Receivers"], ["groups", "Groups"], ["texts", "Reports & messages"], ["channels", "Channels"], ["rules", "Rules"], ["log", "Delivery log"]];
  const CH = { telegram: "Telegram", whatsapp: "WhatsApp", email: "Email", webhook: "Webhook" };
  const KIND = { alert: "Alert", recovery: "Recovered", escalation: "Escalation", report: "Report", test: "Test" };
  const ST = { queued: ["ack", "Waiting"], sending: ["ack", "Sending"], sent: ["up", "Sent"], failed: ["down", "Failed"], cancelled: ["unknown", "Cancelled"], merged: ["up", "Sent together"] };
  const LEVEL = [["critical", "Critical only"], ["warning", "Critical and warning"], ["info", "Everything, also information"], ["none", "No alerts, only reports"]];
  const CMD = [["none", "No commands"], ["read", "Commands: view only"], ["ack", "Commands: view and acknowledge"]];
  let D, tab = lsGet("node.ntf") || "receivers", timer = 0;
  if (!TABS.some(x => x[0] === tab)) tab = "receivers";
  const url = p => "/admin/notify" + p, load = async () => { D = await api(url("")) };
  const opt = (list, cur) => list.map(([k, l]) => html`<option value="${k}" ${String(k) === String(cur) ? "selected" : ""}>${t(l)}</option>`);
  const F = (n, l, v = "", type = "text", ph = "", hint = "") => html`<label class="f"><span>${t(l)}</span><input name="${n}" type="${type}" value="${v}" placeholder="${ph}" ${type === "password" ? raw('autocomplete="new-password"') : ""}>${hint ? html`<small class="mute">${hint}</small>` : ""}</label>`;
  const ck = (n, v, l, on) => html`<label class="nf-c"><input type="checkbox" name="${n}" value="${v}" ${on ? "checked" : ""}><span>${l}</span></label>`;
  const vals = (f, n) => $$(`[name=${n}]:checked`, f).map(x => x.value);
  const type = k => t(D.types.find(x => x.key === k)?.label || k), group = id => D.groups.find(g => g.id === id)?.name || "";
  const run = async (b, job, done) => { b.disabled = true; try { await job(); if (done) toast(t(done)); return true } catch (e) { fail(e); return false } finally { b.disabled = false } };
  const stop = () => { clearInterval(timer); timer = 0 };
  const every = (s, job) => { stop(); timer = setInterval(() => { if (!el.isConnected) return stop(); if (!document.hidden) job() }, s * 1000) };

  /* a message as the chat apps show it: *bold* only, everything else stays text */
  const chat = s => raw(esc(s).replace(/(^|[^\w*])\*(\S[^*\n]*?)\*(?![\w*])/g, "$1<b>$2</b>").replace(/https?:\/\/\S+/g, x => `<span class="nf-l">${x}</span>`));
  function show(box, m) {
    box.innerHTML = html`<div class="seg nf-seg"><label><input type="radio" name="pv" value="chat" checked><i>Telegram / WhatsApp</i></label>${m.html ? html`<label><input type="radio" name="pv" value="mail"><i>Email</i></label>` : ""}</div>
      <div data-pv="chat" class="nf-chat"><div>${chat(m.body)}</div></div>${m.html ? html`<iframe data-pv="mail" sandbox="" title="Email" hidden></iframe>` : ""}`.s;
    const f = $("iframe", box); if (f) f.srcdoc = m.html;
    $$("[name=pv]", box).forEach(r => r.onchange = () => $$("[data-pv]", box).forEach(x => x.hidden = x.dataset.pv !== r.value));
  }

  const V = {
    /* ---------- who ---------- */
    async receivers(b) {
      const on = D.telegram.set || D.whatsapp.set || D.email.set, R = D.recipients;
      b.innerHTML = html`<div class="bar"><span class="mute sm">${t("Each person or chat group gets the alert groups, locations and reports chosen here.")}</span><button class="btn pri right" id="ra">${ic("plus")}${t("Add receiver")}</button></div>
        ${!on ? html`<div class="note nf-note"><span>${t("No channel is set up yet, so nothing can be sent.")}</span><button class="btn sm" id="gc">${t("Set up a channel")}</button></div>` : ""}
        ${R.length ? html`<div class="tw"><table><thead><tr><th>${t("Name")}</th><th>${t("Channel")}</th><th>${t("Alert groups")}</th><th>${t("Location")}</th><th>${t("Alerts")}</th><th>${t("Reports")}</th><th></th></tr></thead><tbody>${R.map(r => html`<tr class="${r.enabled ? "" : "nf-off"}">
          <td><b>${r.name}</b>${r.enabled ? "" : html` ${chip("unknown", t("Off"))}`}</td><td>${CH[r.channel]}<div class="mute sm nf-t">${r.target}</div>${r.commands !== "none" ? html`<div class="mute sm">${t(CMD.find(x => x[0] === r.commands)[1])}</div>` : ""}</td><td class="wrap nf-w">${r.level === "none" ? "-" : r.groups.length ? r.groups.map(group).join(", ") : t("Everything")}</td>
          <td class="wrap nf-w">${r.sites.length ? r.sites.join(", ") : t("All locations")}</td><td>${t(LEVEL.find(x => x[0] === r.level)[1])}${r.escalation ? html`<div class="mute sm">${t("and escalations")}</div>` : ""}</td>
          <td class="wrap">${r.reports.length ? r.reports.map(k => t({ shift: "Shift", daily: "Daily", weekly: "Weekly", monthly: "Monthly" }[k])).join(", ") : "-"}</td>
          <td class="nowrap"><button class="btn sm" data-rt="${r.id}">${t("Send test")}</button> <button class="btn sm" data-re="${r.id}">${t("Edit")}</button></td></tr>`)}</tbody></table></div>` : html`<div class="empty">${t("No receivers yet")}</div>`}`.s;
      $("#ra", b).onclick = () => edit({ channel: D.telegram.set ? "telegram" : D.whatsapp.set ? "whatsapp" : D.email.set ? "email" : "telegram", groups: [], sites: [], reports: [], level: "critical", enabled: true });
      $("#gc", b)?.addEventListener("click", () => go("channels"));
      $$("[data-rt]", b).forEach(x => x.onclick = () => run(x, () => post(url(`/recipients/${x.dataset.rt}/test`)), "Test sent"));
      $$("[data-re]", b).forEach(x => x.onclick = () => edit(R.find(r => r.id == x.dataset.re)));
    },
    /* ---------- groups of alert types ---------- */
    async groups(b) {
      b.innerHTML = html`<div class="bar"><span class="mute sm">${t("A group is a set of alert types. Receivers are connected to groups, so a change here reaches them at once. A type may be in several groups.")}</span><button class="btn pri right" id="ga">${ic("plus")}${t("Add group")}</button></div>
        <div class="grid g3 nf-groups">${D.groups.map(g => { const who = D.recipients.filter(r => r.enabled && r.level !== "none" && (!r.groups.length || r.groups.includes(g.id))).length; return html`<article class="card"><div class="hd"><h3>${g.name}</h3><button class="btn sm right" data-ge="${g.id}">${t("Edit")}</button></div>
          <ul>${g.types.map(k => html`<li>${type(k)}</li>`)}</ul><p class="mute sm">${who} ${t(who === 1 ? "receiver" : "receivers")}</p></article>` })}</div>
        ${(() => { const free = D.types.filter(x => !D.groups.some(g => g.types.includes(x.key))); return free.length ? html`<div class="note nf-note"><span>${t("In no group, so only receivers of everything get them")}: ${free.map(x => t(x.label)).join(", ")}</span></div>` : "" })()}`.s;
      const open = g => {
        const m = drawer(html`<form id="gf"><h3>${g.id ? t("Edit group") : t("Add group")}</h3>${F("name", "Name", g.name || "")}<span class="nf-h">${t("Alert types")}</span>
          ${[...new Set(D.types.map(x => x.group))].map(h => html`<fieldset class="nf-fs"><legend>${t(h)}</legend>${D.types.filter(x => x.group === h).map(x => ck("types", x.key, t(x.label), (g.types || []).includes(x.key)))}</fieldset>`)}
          <div class="row nf-end">${g.id ? html`<button type="button" class="btn dng" id="gd">${t("Delete")}</button>` : ""}<button type="button" class="btn right" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
        $("#gf", m).onsubmit = async e => { e.preventDefault(); const f = e.target; if (await run($(".pri", f), () => api(url("/groups" + (g.id ? "/" + g.id : "")), { method: g.id ? "PUT" : "POST", body: { name: f.name.value, types: vals(f, "types") } }), "Saved")) { m.remove(); again() } };
        $("#gd", m)?.addEventListener("click", () => confirmBox(t("Delete this group?"), async () => { try { await api(url("/groups/" + g.id), { method: "DELETE" }); m.remove(); again() } catch (er) { fail(er) } }));
        $("[name=name]", m).focus();
      };
      $("#ga", b).onclick = () => open({});
      $$("[data-ge]", b).forEach(x => x.onclick = () => open(D.groups.find(g => g.id == x.dataset.ge)));
    },
    /* ---------- the words, with real figures ---------- */
    async texts(b) {
      const L = [...D.reports.map(r => ["report/" + r.key, r.label]), ["alert/opened", "Alert: link down"], ["alert/slow", "Alert: slow link"], ["alert/many", "Alert: several problems"], ["alert/flapping", "Alert: comes and goes"], ["alert/resolved", "Recovered: link up"], ["alert/slow_over", "Recovered: slow link"], ["alert/escalated", "Escalation"],
        ...[["device", "Device down"], ["loss", "Packet loss, internal"], ["isp_loss", "Packet loss, ISP link"], ["link_full", "Link nearly full"], ["port", "Uplink or port down"], ["cpu", "High CPU"], ["mem", "High memory"], ["poe", "PoE power nearly used up"], ["hardware", "Hardware fault in a log"], ["disk", "Server disk"], ["service", "Server service"], ["app", "Application down"], ["cert", "Certificate expiring"], ["drift", "Configuration differs"], ["vlan", "Uplink changed"], ["new_device", "New device"], ["warranty", "Warranty ending"], ["vpn", "VPN password attack"], ["scan", "Port scan"], ["node", "NODE stopped measuring"], ["backup", "Backup failed"]].map(([k, l]) => ["alert/" + k, `${t("Alert")}: ${t(l)}`])];
      b.innerHTML = html`<div class="bar"><label class="f nf-i"><span>${t("Message")}</span><select id="tk">${opt(L, lsGet("node.ntfk") || "report/daily")}</select></label><label class="f nf-i"><span>${t("As sent to")}</span><select id="tr"><option value="0">${t("All locations")}</option>${D.recipients.map(r => html`<option value="${r.id}">${r.name}</option>`)}</select></label>
        <label class="f nf-i"><span>${t("Language")}</span><select id="tl">${opt([["id", "Indonesia"], ["en", "English"]], D.rules.lang)}</select></label><button class="btn" id="ts" disabled>${t("Send now")}</button></div><p class="mute sm" id="th"></p><div id="tv"></div>`.s;
      let n = 0;
      const draw = async () => {
        const k = $("#tk", b).value, rid = +$("#tr", b).value, rep = k.startsWith("report/"), me = ++n; lsSet("node.ntfk", k);
        $("#tr", b).disabled = !rep; $("#ts", b).disabled = !(rep && rid); $("#ts", b).title = rep && !rid ? t("Choose a receiver first") : "";
        $("#th", b).textContent = t(rep ? "Real figures of the last period that is over." : "An example with made-up device names.");
        $("#tv", b).innerHTML = `<div class="loading"><i class="spin"></i></div>`;
        try { const m = await api(url(`/preview/${k}?lang=${$("#tl", b).value}${rep && rid ? "&rid=" + rid : ""}`)); if (me === n && b.isConnected) show($("#tv", b), m) } catch (e) { if (me === n) { $("#tv", b).innerHTML = html`<div class="empty">${e.message}</div>`.s } }
      };
      ["#tk", "#tr", "#tl"].forEach(s => $(s, b).onchange = draw);
      $("#ts", b).onclick = e => { const r = D.recipients.find(x => x.id == $("#tr", b).value), x = e.currentTarget; confirmBox(`${t("Send this report now to")} ${r.name}?`, () => run(x, () => post(url(`/reports/${$("#tk", b).value.slice(7)}/send`), { recipient: r.id }), "Report sent")) };
      await draw();
    },
    /* ---------- how ---------- */
    async channels(b) {
      const T = D.telegram, W = D.whatsapp, E = D.email;
      const hooks = await api("/admin/channels");
      b.innerHTML = html`<div class="nf-ch">
        <div class="nf-col">
        <section class="card"><div class="hd"><h3>Telegram</h3>${!T.set ? chip("unknown", t("Not set up")) : T.error ? chip("down", t("Problem")) : chip("up", "@" + T.bot)}</div>${T.error ? html`<p class="sm nf-err">${t(T.error)}</p>` : ""}
          <form id="tg">${F("token", T.set ? "Bot token (saved)" : "Bot token from @BotFather", "", "password", T.set ? "••••••••" : "123456789:AA…")}<div class="row"><button class="btn pri">${T.set ? t("Replace") : t("Connect")}</button>${T.set ? html`<button type="button" class="btn dng" id="tgx">${t("Disconnect")}</button>` : ""}</div></form>
          ${T.set ? html`<p class="sm nf-gap">${t("Add the bot to a group and send this there. The chat then appears below.")} <b class="mono">/start@${T.bot}</b></p><ul class="nf-seen" id="tgs"></ul>
            <details><summary>${t("Commands people can send")}</summary><p class="sm">${t("Turn this on per receiver: Receivers, Edit, Commands. In a group, every member can use them.")}</p><ul class="nf-cmd">${D.commands.map(c => html`<li><b class="mono">/${c.cmd}</b><span>${S.lang === "id" ? c.id : c.en}${c.ex ? html` <span class="mute mono">/${c.ex}</span>` : ""}</span></li>`)}</ul></details>` : html`<p class="mute sm nf-gap">${t("Use a bot that no other application reads.")}</p>`}</section>
        <section class="card"><div class="hd"><h3>Email</h3>${E.set ? chip("up", E.from) : chip("unknown", t("Not set up"))}</div>
          <form id="em"><div class="grid g2">${F("host", "Mail server", E.host, "text", "smtp.example.com")}${F("port", "Port", E.port || 587, "number")}<label class="f"><span>${t("Encryption")}</span><select name="security">${opt([["starttls", "STARTTLS"], ["ssl", "SSL/TLS"], ["starttls_any", "STARTTLS, certificate not checked"], ["none", "None"]], E.security || "starttls")}</select></label>${F("sender", "Sender address", E.from, "email", "node@example.com")}
            ${F("user", "User", E.user)}${F("password", E.password ? "Password (saved)" : "Password", "", "password", E.password ? "••••••••" : "")}${F("from_name", "Sender name", E.from_name || "NODE")}</div><div class="row"><button class="btn pri">${t("Save")}</button>${E.set ? html`<button type="button" class="btn dng" id="emx">${t("Remove")}</button>` : ""}</div></form></section>
        </div><div class="nf-col">
        <section class="card"><div class="hd"><h3>WhatsApp</h3><span id="wac">${W.set ? "" : chip("unknown", t("Not set up"))}</span></div><div id="wab">${W.set ? html`<p class="mute sm">${t("Checking…")}</p>` : html`<p class="sm">${t("Put WAHA_API_KEY in .env on the server, then run")}</p><pre class="out">docker compose --profile whatsapp up -d</pre>`}</div>
          <details ${W.set && !W.auto ? "open" : ""}><summary>${t("Use another WAHA gateway")}</summary><form id="wa">${F("url", "Address", W.url, "text", "http://waha:3000")}<div class="grid g2">${F("key", W.key && !W.auto ? "API key (saved)" : "API key", "", "password", W.key && !W.auto ? "••••••••" : "")}${F("session", "Session", W.session)}</div><button class="btn">${t("Save")}</button></form></details>
          <p class="mute sm nf-gap">${t("Not an official WhatsApp service. Use a separate number, because WhatsApp can block it.")}</p></section>
        <section class="card"><div class="hd"><h3>Webhook</h3>${hooks.length ? chip("up", `${hooks.length}`) : chip("unknown", t("Not set up"))}</div><p class="mute sm">${t("Sends every alert as JSON to another system.")}</p>
          ${hooks.length ? html`<ul class="nf-seen">${hooks.map(c => html`<li><span><b>${c.name}</b><small class="mute">${c.kind === "email" ? "Email" : "Webhook"} · ${t("from")} ${t(c.min_severity)}${c.level === 2 ? " · " + t("only escalations") : ""}</small></span><button class="btn sm" data-ht="${c.id}">${t("Send test")}</button><button class="btn sm dng" data-hx="${c.id}">${t("Delete")}</button></li>`)}</ul>` : ""}
          <details><summary>${t("Add webhook")}</summary><form id="wh"><div class="grid g2">${F("name", "Name")}${F("url", "Address", "", "url", "https://…")}${F("auth", "Authorization header (optional)", "", "password")}<label class="f"><span>${t("Minimum severity")}</span><select name="min_severity">${opt([["info", "Info"], ["warning", "Warning"], ["critical", "Critical"]], "warning")}</select></label>
            <label class="f"><span>${t("Sends")}</span><select name="level">${opt([[1, "Every alert"], [2, "Only what nobody picked up"]], 1)}</select></label></div><button class="btn">${t("Save")}</button></form></details></section></div></div>`.s;
      const save = (sel, path, body) => $(sel, b).onsubmit = async e => { e.preventDefault(); if (await run($("button:not([type=button])", e.target), () => api(path, { method: path === "/admin/channels" ? "POST" : "PUT", body: body(Object.fromEntries(new FormData(e.target))) }), "Saved")) again() };
      save("#tg", url("/telegram"), f => f); save("#wa", url("/whatsapp"), f => f); save("#em", url("/email"), f => ({ ...f, port: +f.port || 587 }));
      save("#wh", "/admin/channels", f => ({ name: f.name || "Webhook", kind: "webhook", min_severity: f.min_severity, level: +f.level, config: { url: f.url, ...(f.auth ? { auth: f.auth } : {}) } }));
      $("#tgx", b)?.addEventListener("click", () => confirmBox(t("Disconnect the Telegram bot? ChatOps stops as well."), async () => { await api(url("/telegram"), { method: "PUT", body: {} }).catch(fail); again() }));
      $("#emx", b)?.addEventListener("click", () => confirmBox(t("Remove the mail server?"), async () => { await api(url("/email"), { method: "PUT", body: {} }).catch(fail); again() }));
      $$("[data-ht]", b).forEach(x => x.onclick = () => run(x, () => post(`/admin/channels/${x.dataset.ht}/test`), "Test queued. The result is in the delivery log."));
      $$("[data-hx]", b).forEach(x => x.onclick = () => confirmBox(t("Delete this channel?"), async () => { await api("/admin/channels/" + x.dataset.hx, { method: "DELETE" }).catch(fail); again() }));
      const pick = (ul, rows, channel, none) => { ul.innerHTML = rows.length ? html`${rows.map(c => html`<li><span><b>${c.name}</b></span>${D.recipients.some(r => r.channel === channel && r.target === c.id) ? html`<small class="mute">${t("Added")}</small>` : html`<button class="btn sm" data-add="${c.id}">${t("Add")}</button>`}</li>`)}`.s : html`<li class="mute sm">${none}</li>`.s;
        $$("[data-add]", ul).forEach(x => x.onclick = () => edit({ channel, target: x.dataset.add, name: rows.find(c => c.id === x.dataset.add).name, groups: [], sites: [], reports: [], level: "critical", enabled: true })) };
      const seen = () => T.set && pick($("#tgs", b), D.telegram.seen, "telegram", t("No new chats yet"));
      seen();
      let wasState = "";
      const wa = async () => {
        const s = await api(url("/whatsapp/status")).catch(e => ({ state: "ERROR", error: e.message })), box = $("#wab", b); if (!box) return;
        const good = s.state === "WORKING"; $("#wac", b).innerHTML = (good ? chip("up", s.me || t("Connected")) : s.state === "SCAN_QR_CODE" ? chip("warn", t("Scan the QR code")) : s.state === "STARTING" ? chip("warn", t("Starting")) : chip("down", s.state === "ERROR" ? t("Problem") : t("Not connected"))).s;
        if (good && wasState === "WORKING") return; wasState = s.state;
        if (good) {
          box.innerHTML = html`<ul class="nf-seen" id="wag"><li class="mute sm">${t("Loading groups…")}</li></ul><div class="row nf-gap"><button class="btn sm" id="wan">${t("Add a number")}</button><button class="btn sm dng" id="wax">${t("Unlink phone")}</button></div>`.s;
          $("#wan", box).onclick = () => edit({ channel: "whatsapp", groups: [], sites: [], reports: [], level: "critical", enabled: true });
          $("#wax", box).onclick = () => confirmBox(t("Unlink this phone? WhatsApp messages stop."), async () => { await post(url("/whatsapp/unlink")).catch(fail); wasState = ""; wa() });
          try { pick($("#wag", box), await api(url("/whatsapp/groups")), "whatsapp", t("This number is not in a group yet")) } catch (e) { const g = $("#wag", box); if (g) g.innerHTML = html`<li class="sm nf-err">${e.message}</li>`.s }
        } else {
          box.innerHTML = (s.qr ? html`<img class="nf-qr" alt="QR" src="${s.qr}"><p class="mute sm">${t("On the phone: WhatsApp, Linked devices, Link a device.")}</p>` : s.error ? html`<p class="sm nf-err">${t(s.error)}</p>` : s.state === "STARTING" ? html`<p class="mute sm">${t("Preparing the QR code…")}</p>` : html`<button class="btn" id="was">${t("Show QR code")}</button>`).s;
          $("#was", box)?.addEventListener("click", e => run(e.currentTarget, () => post(url("/whatsapp/start"))).then(wa));
        }
      };
      if (W.set) wa();
      every(6, async () => { if (W.set && wasState !== "WORKING") wa(); if (T.set) { const d = await api(url("")).catch(() => null); if (d && $("#tgs", b) && JSON.stringify(d.telegram.seen) !== JSON.stringify(D.telegram.seen)) { D = d; seen() } } });
    },
    /* ---------- when ---------- */
    async rules(b) {
      const r = D.rules;
      b.innerHTML = html`<form class="card ar" id="rf"><div class="hd"><h3>${t("Messages to receivers")}</h3></div><div class="grid g4">
          <label class="f"><span>${t("Language of the messages")}</span><select name="lang">${opt([["id", "Indonesia"], ["en", "English"]], r.lang)}</select></label>${F("report_time", "Send reports at", r.report_time, "time", "", t("Daily, Mondays, and the 1st. Shift reports follow the shift."))}
          ${F("quiet_from", "Quiet hours from", r.quiet_from, "time", "", t("Critical alerts always come through."))}${F("quiet_to", "Quiet hours until", r.quiet_to, "time")}
          ${F("repeat_min", "Same problem again: wait (minutes)", r.repeat_min, "number", "", t("Critical alerts wait 10 minutes at most."))}${F("wa_hour", "WhatsApp messages per hour", r.wa_hour, "number", "", t("The rest waits, so the number is not blocked."))}${F("wa_day", "WhatsApp messages per day", r.wa_day, "number")}
          ${F("public_url", "Address of NODE for links", r.public_url, "url", location.origin, t("Empty: messages carry no link."))}</div><div class="row"><button class="btn pri">${t("Save")}</button></div></form><div id="arb" class="nf-gap2"></div>`.s;
      $("#rf", b).onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)); for (const k of ["repeat_min", "wa_hour", "wa_day"]) f[k] = +f[k]; if (await run($(".pri", e.target), () => api(url("/rules"), { method: "PUT", body: f }), "Saved")) await load().catch(fail) };
      NODE.alertRules($("#arb", b)).catch(fail);
    },
    /* ---------- what became of it ---------- */
    async log(b) {
      b.innerHTML = html`<div class="bar"><select id="ls" aria-label="${t("Status")}">${opt([["", "Every status"], ["waiting", "Waiting"], ["sent", "Sent"], ["merged", "Sent together"], ["failed", "Failed"], ["cancelled", "Cancelled"]], "")}</select><select id="lc" aria-label="${t("Channel")}">${opt([["", "Every channel"], ...Object.entries(CH)], "")}</select><input id="lq" type="search" placeholder="${t("Search message or receiver")}"></div><div id="lt"></div>`.s;
      let n = 0, rows = [];
      const draw = () => {
        $("#lt", b).innerHTML = rows.length ? html`<div class="tw"><table><thead><tr><th>${t("Time")}</th><th>${t("Receiver")}</th><th>${t("Message")}</th><th>${t("Status")}</th><th></th></tr></thead><tbody>${rows.map(m => html`<tr><td>${dt(m.created_at)}</td><td><b>${m.to_name}</b><div class="mute sm">${CH[m.channel]}</div></td><td class="wrap nf-m">${m.subject.replace(/^\[NODE\] /, "") || m.title || m.dev}<div class="mute sm">${t(KIND[m.kind] || m.kind)}</div></td>
          <td class="wrap nf-w">${chip(...[ST[m.status][0], t(ST[m.status][1])])}<div class="mute sm">${m.status === "queued" ? `${m.detail ? m.detail + ". " : ""}${t("Next try")} ${dt(m.next_try)}` : m.status === "sent" ? dt(m.sent_at) : m.detail}</div></td><td class="nowrap">${m.channel === "webhook" ? "" : html`<button class="btn sm" data-lv="${m.id}">${t("View")}</button>`}${m.status === "failed" ? html` <button class="btn sm" data-lr="${m.id}">${t("Send again")}</button>` : ""}</td></tr>`)}</tbody></table></div>${rows.length % 100 === 0 ? html`<div class="row nf-gap"><button class="btn" id="lm">${t("Show more")}</button></div>` : ""}` .s : html`<div class="empty">${t("No messages")}</div>`.s;
        $$("[data-lv]", b).forEach(x => x.onclick = async () => { try { const m = await api(url("/log/" + x.dataset.lv)), d = drawer(html`<div class="row"><h3>${m.to_name}, ${CH[m.channel]}</h3><button class="btn sm right" data-act="closeModal">${t("Close")}</button></div><div id="lvb"></div>`); show($("#lvb", d), m) } catch (e) { fail(e) } });
        $$("[data-lr]", b).forEach(x => x.onclick = async () => { if (await run(x, () => post(url(`/log/${x.dataset.lr}/retry`)), "Queued again")) get() });
        $("#lm", b)?.addEventListener("click", () => get(rows.at(-1).id));
      };
      const get = async (before = 0) => { const me = ++n, p = new URLSearchParams({ status: $("#ls", b).value, channel: $("#lc", b).value, q: $("#lq", b).value, before }); try { const l = await api(url("/log?" + p)); if (me === n && b.isConnected) { rows = before ? rows.concat(l) : l; draw() } } catch (e) { fail(e) } };
      $("#ls", b).onchange = $("#lc", b).onchange = () => get(); let w; $("#lq", b).oninput = () => { clearTimeout(w); w = setTimeout(get, 300) };
      await get(); every(10, () => { if (rows.length <= 100 && !$(".modal")) get() });
    },
  };

  function edit(r) {
    const m = drawer(html`<form id="rcf"><h3>${r.id ? t("Edit receiver") : t("Add receiver")}</h3><div class="grid g2">
      <label class="f"><span>${t("Channel")}</span><select name="channel">${opt(Object.entries(CH).slice(0, 3), r.channel)}</select></label>${F("name", "Name", r.name || "", "text", "ITOC")}</div>${F("target", "Chat ID", r.target || "")}
      <label class="f" id="rcc"><span>${t("Commands")}</span><select name="commands">${opt([["none", "No commands"], ["read", "View only"], ["ack", "View and acknowledge"]], r.commands || "none")}</select><small class="mute">${t("What this chat may ask NODE. In a group, every member can use it.")}</small></label>
      <label class="f"><span>${t("Alerts")}</span><select name="level">${opt(LEVEL, r.level)}</select></label>
      <fieldset class="nf-fs" id="rcg"><legend>${t("Alert groups")}</legend><small class="mute">${t("None chosen: everything")}</small>${D.groups.map(g => ck("groups", g.id, g.name, r.groups.includes(g.id)))}</fieldset>
      <fieldset class="nf-fs"><legend>${t("Location")}</legend><small class="mute">${t("None chosen: all locations, and NODE itself")}</small>${D.sites.map(s => ck("sites", s, s, r.sites.includes(s)))}</fieldset>
      <fieldset class="nf-fs"><legend>${t("Reports")}</legend>${D.reports.map(x => ck("reports", x.key, t(x.label), r.reports.includes(x.key)))}</fieldset>
      <fieldset class="nf-fs"><legend>${t("More")}</legend>${ck("escalation", 1, t("Critical alerts nobody acknowledged"), r.escalation)}${ck("enabled", 1, t("Receiver is on"), r.enabled)}</fieldset>
      <div class="row nf-end">${r.id ? html`<button type="button" class="btn dng" id="rcd">${t("Delete")}</button>` : ""}<button type="button" class="btn right" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Save")}</button></div></form>`), f = $("#rcf", m);
    const label = () => { const c = f.channel.value, i = f.target; i.previousElementSibling.textContent = t({ telegram: "Chat ID", whatsapp: "Phone number or group ID", email: "Email address" }[c]); i.placeholder = { telegram: "-1001234567890", whatsapp: "0812…", email: "itoc@example.com" }[c]; $("#rcc", m).hidden = c !== "telegram"; $("#rcg", m).hidden = f.level.value === "none" && !f.escalation.checked };
    f.onchange = label; label();
    f.onsubmit = async e => { e.preventDefault(); const body = { name: f.name.value || f.elements.name.value, channel: f.channel.value, target: f.target.value, level: f.level.value, groups: vals(f, "groups").map(Number), sites: vals(f, "sites"), reports: vals(f, "reports"), escalation: f.escalation.checked, enabled: f.enabled.checked, commands: f.commands.value };
      if (await run($(".pri", f), () => api(url("/recipients" + (r.id ? "/" + r.id : "")), { method: r.id ? "PUT" : "POST", body }), "Saved")) { m.remove(); again() } };
    $("#rcd", m)?.addEventListener("click", () => confirmBox(t("Delete this receiver?"), async () => { try { await api(url("/recipients/" + r.id), { method: "DELETE" }); m.remove(); again() } catch (er) { fail(er) } }));
  }

  const head = () => {
    const d = D.day, bad = D.paused === "copy" ? "This database came from another server, so nothing is sent from here." : D.paused === "off" ? "Sending is off. Messages wait." : !D.alive ? "The sender is not running. Restart NODE." : "";
    return html`<div class="note nf-note ${bad ? "nf-bad" : ""}"><span>${bad ? t(bad) : html`${t("Sending is on.")} <span class="mute">${t("Last 24 hours")}: ${d.sent} ${t("sent")}, ${d.failed} ${t("failed")}, ${d.waiting} ${t("waiting")}</span>`}</span>${D.paused ? html`<button class="btn sm" data-eng="1">${D.paused === "copy" ? t("Send from this server") : t("Turn on")}</button>` : html`<button class="btn sm" data-eng="0">${t("Turn off")}</button>`}</div>`;
  };
  const draw = async () => {
    stop();
    el.innerHTML = html`<div class="nf">${head()}<div class="seg nf-tabs">${TABS.map(([k, l]) => html`<label><input type="radio" name="nft" value="${k}" ${k === tab ? "checked" : ""}><i>${t(l)}</i></label>`)}</div><div id="nfb"></div></div>`.s;
    $$("[name=nft]", el).forEach(x => x.onchange = () => go(x.value));
    $("[data-eng]", el).onclick = e => { const on = e.currentTarget.dataset.eng === "1"; confirmBox(t(on ? "Turn sending on? Messages that waited are dropped." : "Turn sending off? Nobody gets alerts until it is on again."), async () => { await api(url("/engine"), { method: "PUT", body: { on } }).catch(fail); again() }) };
    await V[tab]($("#nfb", el));
  };
  const again = async () => { await load(); await draw() };
  const go = k => { tab = k; lsSet("node.ntf", k); again().catch(fail) };
  await again();
};
Object.assign(NODE.ID, {"Receivers": "Penerima", "Groups": "Grup", "Reports & messages": "Laporan & pesan", "Channels": "Kanal", "Rules": "Aturan", "Delivery log": "Riwayat kirim", "Each person or chat group gets the alert groups, locations and reports chosen here.": "Tiap orang atau grup chat menerima grup alert, lokasi, dan laporan yang dipilih di sini.", "Add receiver": "Tambah penerima", "Edit receiver": "Ubah penerima", "No receivers yet": "Belum ada penerima", "No channel is set up yet, so nothing can be sent.": "Belum ada kanal yang siap, jadi belum ada yang bisa dikirim.", "Set up a channel": "Siapkan kanal", "Alert groups": "Grup alert", "Everything": "Semua", "All locations": "Semua lokasi", "and escalations": "dan eskalasi", "Critical only": "Hanya kritis", "Critical and warning": "Kritis dan peringatan", "Everything, also information": "Semua, termasuk info", "No alerts, only reports": "Tanpa alert, hanya laporan", "Add group": "Tambah grup", "Edit group": "Ubah grup", "Alert types": "Jenis alert", "Delete this group?": "Hapus grup ini?", "receiver": "penerima", "receivers": "penerima", "A group is a set of alert types. Receivers are connected to groups, so a change here reaches them at once. A type may be in several groups.": "Grup adalah kumpulan jenis alert. Penerima terhubung ke grup, jadi perubahan di sini langsung berlaku. Satu jenis boleh masuk beberapa grup.", "In no group, so only receivers of everything get them": "Tidak ada di grup mana pun, jadi hanya sampai ke penerima Semua", "ISP link down": "Link ISP down", "Packet loss or high latency": "Packet loss atau latensi tinggi", "Link nearly full": "Link hampir penuh", "Uplink or port down": "Uplink atau port down", "Device down": "Perangkat down", "High CPU or memory": "CPU atau memori tinggi", "PoE power nearly used up": "Daya PoE hampir habis", "Faults found in device logs": "Gangguan dari log perangkat", "Server: disk, service, CPU, memory": "Server: disk, service, CPU, memori", "Application down, slow, or certificate expiring": "Aplikasi down, lambat, atau sertifikat hampir habis", "Configuration or uplink changed": "Konfigurasi atau uplink berubah", "New device on a watched VLAN": "Perangkat baru di VLAN yang diawasi", "Warranty ending": "Garansi hampir habis", "Port scan or unusual traffic": "Port scan atau trafik tidak biasa", "NODE stopped measuring": "NODE berhenti mengukur", "Backup failed its restore test": "Backup gagal uji restore", "Shift report": "Laporan shift", "Daily report": "Laporan harian", "Weekly report": "Laporan mingguan", "Alert: link down": "Alert: link down", "Alert: slow link": "Alert: link lambat", "Recovered: link up": "Pulih: link up", "Recovered: slow link": "Pulih: link lambat", "Alert: several problems": "Alert: beberapa gangguan", "Alert: comes and goes": "Alert: hilang timbul", "Recovered": "Pulih", "As sent to": "Seperti dikirim ke", "Send now": "Kirim sekarang", "Choose a receiver first": "Pilih penerima dulu", "Real figures of the last period that is over.": "Angka nyata dari periode terakhir yang sudah selesai.", "An example with made-up device names.": "Contoh dengan nama perangkat rekaan.", "Send this report now to": "Kirim laporan ini sekarang ke", "Report sent": "Laporan terkirim", "Problem": "Bermasalah", "Connect": "Hubungkan", "Disconnect": "Putuskan", "Replace": "Ganti", "Add the bot to a group and send this there. The chat then appears below.": "Masukkan bot ke grup lalu kirim perintah ini di sana. Chat itu akan muncul di bawah.", "Use a bot that no other application reads.": "Pakai bot yang tidak dibaca aplikasi lain.", "No new chats yet": "Belum ada chat baru", "Put WAHA_API_KEY in .env on the server, then run": "Isi WAHA_API_KEY di .env pada server, lalu jalankan", "Use another WAHA gateway": "Pakai gateway WAHA lain", "Not an official WhatsApp service. Use a separate number, because WhatsApp can block it.": "Bukan layanan resmi WhatsApp. Pakai nomor terpisah karena bisa diblokir.", "Scan the QR code": "Pindai kode QR", "Unlink phone": "Lepas ponsel", "Add a number": "Tambah nomor", "Sends every alert as JSON to another system.": "Mengirim setiap alert sebagai JSON ke sistem lain.", "Messages to receivers": "Pesan ke penerima", "Language of the messages": "Bahasa pesan", "Send reports at": "Kirim laporan pukul", "Daily, Mondays, and the 1st. Shift reports follow the shift.": "Tiap hari, tiap Senin, dan tiap tanggal 1. Laporan shift mengikuti jam shift.", "Quiet hours from": "Jam tenang mulai", "Quiet hours until": "Jam tenang sampai", "Critical alerts always come through.": "Alert kritis tetap dikirim.", "Same problem again: wait (minutes)": "Gangguan sama berulang: tunggu (menit)", "Critical alerts wait 10 minutes at most.": "Alert kritis menunggu paling lama 10 menit.", "WhatsApp messages per hour": "Pesan WhatsApp per jam", "WhatsApp messages per day": "Pesan WhatsApp per hari", "The rest waits, so the number is not blocked.": "Sisanya menunggu supaya nomor tidak diblokir.", "Address of NODE for links": "Alamat NODE untuk tautan", "Empty: messages carry no link.": "Kosong: pesan tanpa tautan.", "Sending is on.": "Pengiriman aktif.", "Last 24 hours": "24 jam terakhir", "sent": "terkirim", "waiting": "menunggu", "Turn off": "Matikan", "Turn on": "Nyalakan", "Send from this server": "Kirim dari server ini", "This database came from another server, so nothing is sent from here.": "Database ini berasal dari server lain, jadi tidak ada yang dikirim dari sini.", "Sending is off. Messages wait.": "Pengiriman mati. Pesan menunggu.", "None chosen: everything": "Kosong: semua", "None chosen: all locations, and NODE itself": "Kosong: semua lokasi, termasuk NODE sendiri", "Critical alerts nobody acknowledged": "Alert kritis yang belum ditanggapi", "Receiver is on": "Penerima aktif", "Sent": "Terkirim", "Sent together": "Dikirim bersama", "Waiting": "Menunggu", "Sending": "Mengirim", "Cancelled": "Dibatalkan", "Send again": "Kirim lagi", "Queued again": "Masuk antrean lagi", "Next try": "Coba lagi", "Every status": "Semua status", "Every channel": "Semua kanal", "Search message or receiver": "Cari pesan atau penerima", "No messages": "Tidak ada pesan", "Message": "Pesan", "Receiver": "Penerima", "Show more": "Tampilkan lagi"});
Object.assign(NODE.ID, { "No commands": "Tanpa perintah", "View only": "Hanya melihat", "View and acknowledge": "Melihat dan menanggapi", "Commands": "Perintah", "Commands: view only": "Perintah: hanya melihat", "Commands: view and acknowledge": "Perintah: melihat dan menanggapi", "Commands people can send": "Perintah yang bisa dikirim", "Turn this on per receiver: Receivers, Edit, Commands. In a group, every member can use them.": "Nyalakan per penerima: Penerima, Ubah, Perintah. Di grup, semua anggota bisa memakainya.",
  "What this chat may ask NODE. In a group, every member can use it.": "Apa yang boleh ditanyakan chat ini ke NODE. Di grup, semua anggota bisa memakainya.", "ISP link slow or losing packets": "Link ISP lambat atau packet loss", "Device slow or losing packets": "Perangkat lambat atau packet loss", "Packet loss, internal": "Packet loss, internal", "Packet loss, ISP link": "Packet loss, link ISP", "High memory": "Memori tinggi", "High CPU": "CPU tinggi",
  "Hardware fault in a log": "Gangguan hardware di log", "Server disk": "Disk server", "Server service": "Service server", "Application down": "Aplikasi down", "Certificate expiring": "Sertifikat akan habis", "Configuration differs": "Konfigurasi berbeda", "Uplink changed": "Uplink berubah", "New device": "Perangkat baru", "Port scan": "Port scan", "Backup failed": "Backup gagal" });
