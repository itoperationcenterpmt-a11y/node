/* Personal logins and bookmarks for SSH and Remote desktop. Both belong to the signed-in account only: not to a role, not shared. */

/* "My logins": the SSH / RDP username and password this account saved, for one device or as the default. The password never comes back from the server. */
NODE.myLogins = async (kind, done) => {
  const devs = (await api("/devices")).filter(d => !S.site || d.site === S.site);
  const m = modal(html`<h3>${t("My logins")} (${kind.toUpperCase()})</h3><p class="mute sm">${t("Saved for your account only. Nobody else can use or see them, not even other administrators. Passwords are stored encrypted and are never shown again.")}</p>
    <div id="ml" style="margin:10px 0"></div>
    <form id="mf" class="grid g2"><label class="f"><span>${t("Device")}</span><input name="dev" list="mdl" autocomplete="off" placeholder="${t("Empty = every device")}" style="width:100%">${devList("mdl", devs)}</label>
      ${fld("username", t("Username"), "", "text", 'required autocomplete="off"')}${fld("password", t("Password"), "", "password", 'required autocomplete="new-password"')}
      <div class="row" style="align-self:end;justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Close")}</button><button class="btn pri">${t("Save")}</button></div></form>`);
  const draw = async () => {
    const rows = (await api("/me/credentials")).filter(r => r.kind === kind);
    $("#ml", m).innerHTML = rows.length ? rows.map(r => html`<div class="row sm" style="margin:4px 0"><b>${r.device || t("Every device")}</b><span class="mute">${ago(r.created_at)}</span><button class="btn sm right" data-del="${r.id}">${t("Delete")}</button></div>`).join("") : html`<div class="mute sm">${t("Nothing saved yet")}</div>`;
    $$("[data-del]", m).forEach(b => b.onclick = async () => { try { await api("/me/credentials/" + b.dataset.del, { method: "DELETE" }); draw(); done?.() } catch (e) { fail(e) } });
  };
  $("#mf", m).onsubmit = async e => {
    e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)), r = f.dev.trim() ? devFind(f.dev, devs) : null;
    if (f.dev.trim() && !r?.dev) return toast(t("No device matches"), true);
    try { await post("/me/credentials", { kind, device_id: r?.dev?.id || null, username: f.username, password: f.password }); e.target.reset(); toast(t("Saved")); draw(); done?.() } catch (er) { fail(er) }
  };
  draw();
};

/* the chips under the connect bar: a click opens that device, the star adds the one in the box, x removes */
NODE.bookmarks = async (el, kind, devs, current, open) => {
  const draw = async () => {
    const rows = (await api("/me/bookmarks").catch(() => [])).filter(b => b.kind === kind);
    el.innerHTML = html`<span class="mute sm">★ ${t("Bookmarks")}</span>${rows.length ? rows.map(b => html`<span class="bm"><a href="#" data-bo="${b.device_id}" title="${b.ip} · ${b.site}">${b.name}</a><button type="button" data-bx="${b.id}" aria-label="${t("Remove bookmark")}">×</button></span>`) : html`<span class="mute sm">${t("none yet")}</span>`}
      <button type="button" class="btn sm" id="bma">☆ ${t("Bookmark this device")}</button><button type="button" class="btn sm" id="bml">${t("My logins")}</button>`.s;
    $$("[data-bo]", el).forEach(a => a.onclick = e => { e.preventDefault(); open(+a.dataset.bo) });
    $$("[data-bx]", el).forEach(b => b.onclick = async () => { try { await api("/me/bookmarks/" + b.dataset.bx, { method: "DELETE" }); draw() } catch (e) { fail(e) } });
    $("#bma", el).onclick = async () => { const d = current(); if (!d) return toast(t("Pick a device first"), true); try { await post("/me/bookmarks", { device_id: d.id, kind }); toast(t("Saved")); draw() } catch (e) { fail(e) } };
    $("#bml", el).onclick = () => NODE.myLogins(kind);
  };
  draw();
};

Object.assign(NODE.ID, {
  "My logins": "Login saya", "Bookmarks": "Bookmark", "none yet": "belum ada", "Bookmark this device": "Bookmark perangkat ini", "Remove bookmark": "Hapus bookmark", "Pick a device first": "Pilih perangkat dulu",
  "Saved for your account only. Nobody else can use or see them, not even other administrators. Passwords are stored encrypted and are never shown again.": "Disimpan hanya untuk akun Anda. Tidak ada orang lain yang bisa memakai atau melihatnya, termasuk administrator lain. Password disimpan terenkripsi dan tidak pernah ditampilkan lagi.",
  "Empty = every device": "Kosong = semua perangkat", "Every device": "Semua perangkat", "Nothing saved yet": "Belum ada yang tersimpan",
});
