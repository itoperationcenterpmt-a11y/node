/* Why VLAN and IP are missing, and the two ways out: open the data that came from another server, or enter the SNMP login again */

/* ---- follow a job until it ends ---- */
const jobEnd = (id, tick) => new Promise((ok, no) => { const go = async () => { try { const j = await api("/jobs/" + id); tick?.(j); if (j.state === "running") return setTimeout(go, 1200); j.state === "error" ? no(new Error(j.error)) : ok(j) } catch (e) { no(e) } }; go() });

/* ---- read the ports of every device ---- */
NODE.readPorts = async (btn, done, job) => {
  const old = btn?.innerHTML; if (btn) btn.disabled = true;
  try {
    const j = await jobEnd(job || (await post("/ports/read")).job, x => { if (btn && x.total) btn.textContent = `${t("Reading ports")} ${x.done}/${x.total}` });
    if (!j.failed?.length) toast(`${t("Ports read")}: ${j.read} ${t("devices")}, ${j.ip} IP, ${j.vlan} ${t("ports with VLAN")}`);
    else modal(html`<h3>${t("Ports read")}</h3><p>${j.read} ${t("devices read")} · ${j.ip} IP · ${j.vlan} ${t("ports with VLAN")}</p>
      <p class="mute sm">${j.failed.length} ${t("devices could not be read")}:</p><div class="tw" style="max-height:46vh;overflow:auto"><table><thead><tr><th>${t("Device")}</th><th>${t("Reason")}</th></tr></thead><tbody>${j.failed.map(f => html`<tr><td><a href="#/device/${f.id}">${f.name}</a></td><td class="sm" style="white-space:normal">${t(f.why)}</td></tr>`)}</tbody></table></div>
      <div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" data-act="closeModal">${t("Close")}</button></div>`);
    done?.();
  } catch (e) { fail(e) }
  if (btn?.isConnected) { btn.disabled = false; btn.innerHTML = old }
};

/* ---- enter the key of the server the backup came from ---- */
NODE.unlockData = async done => {
  let x; try { x = await api("/admin/locked") } catch (e) { return fail(e) }
  const l = Object.values(x.places);
  const m = modal(html`<h3>${t("Open data from another NODE server")}</h3>
    ${l.length ? html`<p>${t("This database was restored from another server. Part of it was encrypted there and cannot be read here:")}</p><ul class="sm" style="margin:0 0 10px;padding-left:18px">${l.map(p => html`<li>${t(p.label)}: ${p.count}</li>`)}</ul>
    <form id="ulf"><label class="f"><span>${t("SECRET_KEY of that server")}</span><input name="key" type="password" autocomplete="off" required></label>
      <details class="sm" style="margin:8px 0 12px"><summary>${t("Where do I find it?")}</summary><p>${t("On that server, in the .env file of NODE, the line SECRET_KEY. If that line is empty or missing, run this on that server:")}</p><pre class="out mono" style="white-space:pre-wrap">docker compose exec app cat /data/secret.key</pre></details>
      <p class="mute sm">${t("The key is used once to store the data again with the key of this server. It is not saved. The other server is not touched.")}</p>
      <div class="row" style="justify-content:flex-end"><button type="button" class="btn" data-act="closeModal">${t("Cancel")}</button><button class="btn pri">${t("Open the data")}</button></div></form>`
    : html`<p>${t("Everything in this database can be read. Nothing to open.")}</p><div class="row" style="justify-content:flex-end"><button class="btn" data-act="closeModal">${t("Close")}</button></div>`}`);
  $("#ulf", m)?.addEventListener("submit", async e => {
    e.preventDefault(); const b = $("button.pri", m); b.disabled = true;
    try {
      const r = await post("/admin/unlock", { key: new FormData(e.target).get("key") }); m.remove();
      toast(`${t("Opened")}: ${Object.entries(r.opened).map(([k, n]) => `${t(k)} ${n}`).join(", ")}${r.left ? ` · ${r.left} ${t("still locked")}` : ""}`); done?.(); NODE.readPorts(null, done, r.job);
    } catch (er) { b.disabled = false; fail(er) }
  });
};

/* ---- the note above ports: says what is wrong and offers the way out; nothing at all when ports are read ---- */
NODE.portNote = async (el, { device = 0, done } = {}) => {
  let s; try { s = await api("/ports/status?device=" + device) } catch { return }
  if (!el.isConnected || !s.devices || (device ? s.read : s.read && !s.locked)) return void (el.innerHTML = "");
  const login = s.credentials.length ? ` (${s.credentials.join(", ")})` : "";
  const why = s.locked ? `${t("VLAN and IP cannot be read: the SNMP login was saved on another NODE server and is locked here.")}${login}`
    : device && s.no_login ? t("VLAN and IP are empty because this device has no SNMP login.") : t("VLAN and IP have not been read yet.");
  el.innerHTML = html`<div class="note warn">${ic("lock")}<span><b>${why}</b> ${s.locked && !s.can_unlock ? t("Ask an administrator to open it.") : ""}</span>
    ${s.locked && s.can_unlock ? html`<button class="btn sm pri" id="pnKey">${t("Open with the old key")}</button><a class="btn sm" href="#/admin?tab=creds">${t("Enter the login again")}</a>` : !s.locked && !device && canOp() ? html`<button class="btn sm pri" id="pnRd">${t("Read all ports")}</button>` : ""}</div>`.s;
  $("#pnKey", el)?.addEventListener("click", () => NODE.unlockData(() => { NODE.portNote(el, { device, done }); done?.() }));
  $("#pnRd", el)?.addEventListener("click", e => NODE.readPorts(e.currentTarget, () => { NODE.portNote(el, { device, done }); done?.() }));
};

Object.assign(NODE.ID, {
  "Reading ports": "Membaca port", "devices read": "perangkat terbaca", "ports with VLAN": "port dengan VLAN", "devices could not be read": "perangkat tidak terbaca", "Reason": "Alasan", "devices": "perangkat",
  "No SNMP login and no readable configuration backup": "Tidak ada login SNMP dan backup konfigurasi yang bisa dibaca",
  "Open data from another NODE server": "Buka data dari server NODE lain", "This database was restored from another server. Part of it was encrypted there and cannot be read here:": "Database ini hasil restore dari server lain. Sebagian isinya dienkripsi di sana dan tidak bisa dibaca di sini:",
  "SNMP and SSH logins": "Login SNMP dan SSH", "Personal SSH logins": "Login SSH pribadi", "2FA codes": "Kode 2FA", "SSH recordings": "Rekaman SSH", "Configuration backups": "Backup konfigurasi", "Settings": "Pengaturan", "Notification channels": "Kanal notifikasi",
  "SECRET_KEY of that server": "SECRET_KEY server itu", "Where do I find it?": "Di mana mencarinya?", "On that server, in the .env file of NODE, the line SECRET_KEY. If that line is empty or missing, run this on that server:": "Di server itu, di berkas .env NODE, baris SECRET_KEY. Kalau baris itu kosong atau tidak ada, jalankan ini di server tersebut:",
  "The key is used once to store the data again with the key of this server. It is not saved. The other server is not touched.": "Kunci dipakai sekali untuk menyimpan ulang data dengan kunci server ini. Kunci tidak disimpan. Server lain tidak disentuh.",
  "Open the data": "Buka data", "Everything in this database can be read. Nothing to open.": "Semua isi database ini bisa dibaca. Tidak ada yang perlu dibuka.", "Opened": "Terbuka", "still locked": "masih terkunci",
  "VLAN and IP cannot be read: the SNMP login was saved on another NODE server and is locked here.": "VLAN dan IP tidak bisa dibaca: login SNMP disimpan di server NODE lain dan terkunci di sini.", "VLAN and IP are empty because this device has no SNMP login.": "VLAN dan IP kosong karena perangkat ini belum punya login SNMP.",
  "VLAN and IP have not been read yet.": "VLAN dan IP belum dibaca.", "Ask an administrator to open it.": "Minta administrator membukanya.", "Open with the old key": "Buka dengan kunci lama", "Enter the login again": "Isi ulang login", "Read all ports": "Baca semua port",
  "locked": "terkunci", "Some logins came from another server and cannot be read here.": "Sebagian login berasal dari server lain dan tidak bisa dibaca di sini.", "Enter again": "Isi ulang", "A login saved under the same name replaces the old one, and every device that uses it keeps working.": "Login yang disimpan dengan nama yang sama menggantikan yang lama, dan semua perangkat yang memakainya langsung ikut.",
});

/* ---- SNMP version 3: what to type on each make, with places to fill in and never a real password ---- */
const SNMP3 = {
  "HPE Comware": ["snmp-agent sys-info version v3", "snmp-agent mib-view included NODE iso", "snmp-agent group v3 NODE privacy read-view NODE", "snmp-agent usm-user v3 <USER> NODE simple authentication-mode sha <AUTH-PASSWORD> privacy-mode aes128 <PRIV-PASSWORD>", "save"],
  "Aruba AOS-CX": ["snmp-server vrf default", "snmpv3 user <USER> auth sha auth-pass plaintext <AUTH-PASSWORD> priv aes priv-pass plaintext <PRIV-PASSWORD>", "write memory"],
  "Palo Alto": ["set deviceconfig system snmp-setting access-setting version v3 views NODE view all oid 1.3.6.1 option include mask 0xf0", "set deviceconfig system snmp-setting access-setting version v3 users <USER> view NODE authpwd <AUTH-PASSWORD> privpwd <PRIV-PASSWORD>", "commit"],
};
NODE.snmp3Guide = () => {
  const m = modal(html`<div class="row"><h3>${t("Switch SNMP to version 3")}</h3><button class="btn sm right" data-act="closeModal">${t("Close")}</button></div>
    <ol class="s3"><li>${t("Type these lines on one device first. Replace the words between < and > with your own.")}<div class="seg" style="margin:8px 0">${Object.keys(SNMP3).map((k, i) => html`<label><input type="radio" name="s3" value="${k}" ${i ? "" : "checked"}><i>${k}</i></label>`)}</div><pre class="out mono" id="s3o"></pre></li>
      <li>${t("Save a new SNMP credential here with version 3, the same user, SHA, AES and level authPriv.")}</li><li>${t("Give that credential to the device in Devices, and press Test. Several devices at once: tick them and use Change.")}</li><li>${t("When every device answers, remove the old community from the devices and delete the old credential.")}</li></ol>
    <p class="mute sm">${t("The exact words can differ per software version; check them with the manual of your version.")}</p>`);
  const show = () => { $("#s3o", m).textContent = SNMP3[$("[name=s3]:checked", m).value].join("\n") }; $$("[name=s3]", m).forEach(r => r.onchange = show); show();
};
Object.assign(NODE.ID, {
  "encrypted": "terenkripsi", "not encrypted": "tidak terenkripsi", "SNMP v1 and v2c send their password as plain text.": "SNMP v1 dan v2c mengirim kata sandinya tanpa enkripsi.", "Version 3 with authPriv encrypts it. Switch the devices over one by one; NODE keeps working with both.": "Versi 3 dengan authPriv mengenkripsinya. Pindahkan perangkat satu per satu; NODE tetap jalan dengan keduanya.", "How to switch to v3": "Cara pindah ke v3", "Switch SNMP to version 3": "Pindah ke SNMP versi 3",
  "Type these lines on one device first. Replace the words between < and > with your own.": "Ketik baris ini di satu perangkat dulu. Ganti kata di antara < dan > dengan milik Anda.", "Save a new SNMP credential here with version 3, the same user, SHA, AES and level authPriv.": "Simpan kredensial SNMP baru di halaman ini dengan versi 3, user yang sama, SHA, AES dan level authPriv.",
  "Give that credential to the device in Devices, and press Test. Several devices at once: tick them and use Change.": "Pasang kredensial itu ke perangkat di menu Devices, lalu tekan Uji. Beberapa perangkat sekaligus: centang lalu pakai Ubah.", "When every device answers, remove the old community from the devices and delete the old credential.": "Setelah semua perangkat menjawab, hapus community lama dari perangkat dan hapus kredensial lamanya.", "The exact words can differ per software version; check them with the manual of your version.": "Perintah bisa sedikit berbeda per versi software; cocokkan dengan manual versi Anda.",
});
