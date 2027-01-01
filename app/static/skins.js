/* Themes. A theme is a complete arrangement of NODE: its own shell, dashboard and TV mode. Pages, menus and words stay the same in all of them.
   This file holds the shells and the choice; skinhome.js (fetched when a theme needs it) draws the live dashboards. Colours and layout: skins.css. */
NODE.SKINS = [
  { k: "default", n: "Default", d: "Side menu, summary first, your own widgets", mode: "" },
  { k: "signature", n: "Signature", d: "The NODE wordmark is the instrument: network left, security right", mode: "light" },
  { k: "deck", n: "Twin Deck", d: "Network in daylight, security at night, side by side", mode: "light" },
  { k: "wall", n: "Wall", d: "The map of all branches fills the screen. Always dark", mode: "dark" },
  { k: "floors", n: "Floors", d: "One lane for each domain, from internet links to the shift", mode: "light" },
];
const skinOn = () => S.skin && S.skin !== "default";
NODE.modeKey = () => "node.theme" + (skinOn() ? "." + S.skin : "");  // every theme remembers its own light or dark
NODE.modeOf = th => S.skin === "wall" ? "dark" : th === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : th;
NODE.setSkin = (k, save = true) => {
  const s = NODE.SKINS.find(x => x.k === k) || NODE.SKINS[0];
  S.skin = s.k; if (save) lsSet("node.skin", s.k);
  document.documentElement.dataset.skin = s.k;
  setTheme(lsGet(NODE.modeKey()) || s.mode || S.boot.default_theme || "dark");
  const st = document.documentElement.style;  // accent colours belong to Default; the other themes carry the NODE blues
  if (skinOn()) { ["--teal", "--cyan", "--accent", "--side-act"].forEach(x => st.removeProperty(x)); delete document.documentElement.dataset.accent }
  else setAccent(lsGet("node.accent") || S.boot.default_accent || "blue", S.boot.custom_accent_hex);
};

/* ---------- shells ---------- */
const kWord = () => html`<a class="k-word" href="#/overview" aria-label="${S.boot.app_title || "NODE"}"><img src="${brandUrl("logo_dark", "/static/brand-dark.svg")}" alt="${S.boot.app_title || "NODE"}"></a>`;
const kClock = () => html`<div class="k-clock"><b data-clk></b><span data-date></span></div>`;
NODE.kParts = { word: kWord, clock: kClock };
NODE.frame = p => {
  if (!skinOn()) return "";
  const find = html`<button type="button" class="k-find" data-act="cmdp">${ic("search")}<span>${t("Search")}</span><kbd>Ctrl K</kbd></button>`;
  const boards = html`<a class="btn sm wide-only k-home-only" href="#/overview/boards" title="${t("My dashboards")}" aria-label="${t("My dashboards")}">${ic("grid")}</a>`;
  const nav = html`<nav class="k-nav" aria-label="Main">${p.nav}</nav>`, live = k => html`<div data-l="${k}"></div>`;
  const body = html`<div class="k-ph"><h1 id="ttl"></h1><div class="stabs" id="stabs"></div>${p.rng}</div><main class="view" id="view"></main>`;
  const F = {
    signature: () => html`<header class="k-dk k-bar"><div class="k-bar1">${kWord()}${nav}<div class="k-tools">${find}${p.site}${boards}${p.user}</div></div>${live("hero")}</header><div class="main">${body}</div>`,
    deck: () => html`<aside class="k-dk k-spine">${kWord()}${kClock()}${live("quad")}${live("duty1")}${nav}<div class="k-tools">${find}${p.site}<div class="k-ibs">${boards}${p.user}</div></div></aside><div class="main">${body}</div>`,
    wall: () => html`<header class="k-dk k-bar">${kWord()}<div class="k-mid">${kClock()}${live("duty1")}</div><div class="k-tools">${find}${p.site}${boards}${p.user}</div></header><div class="main">${body}</div><div class="k-dk k-dock">${nav}</div>`,
    floors: () => html`<aside class="k-dk k-side">${kWord()}${nav}${live("duty1")}</aside><div class="main"><header class="k-hd">${kClock()}<div class="k-tools">${find}${p.site}${boards}${p.user}</div></header>${body}</div>`,
  };
  return html`<div class="shell k-shell k-${S.skin}" id="shell">${F[S.skin]()}</div>`;
};
NODE.tickClock = () => {
  const d = new Date(), loc = S.lang === "id" ? "id-ID" : "en-GB", h = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }), dd = d.toLocaleDateString(loc, { weekday: "long", day: "numeric", month: "long", year: "numeric" });
  $$("[data-clk]").forEach(e => { if (e.textContent !== h) e.textContent = h }); $$("[data-date]").forEach(e => { if (e.textContent !== dd) e.textContent = dd });
};
let _last = {};
NODE.onRoute = (key = _last.key, nav = _last.nav, r = _last.r) => {
  _last = { key, nav, r };
  document.title = (key && key !== "overview" ? $("#ttl").textContent.split(" › ").pop() + " | " : "") + (S.boot.app_title || "NODE");
  const sh = $("#shell"); if (!sh || !skinOn()) return;
  const boards = key === "overview" && r?.arg[0] === "boards", home = key === "overview" && !boards, soc = nav === "security";
  sh.dataset.page = home ? "home" : "sub"; sh.dataset.dom = soc ? "soc" : "noc";
  if (document.documentElement.dataset.wall === undefined) document.documentElement.dataset.theme = S.skin === "deck" && !home && soc ? "dark" : NODE.modeOf(S.theme);  // Twin Deck: security is always at night
  const n = NAV.find(x => x[0] === nav); if (n && key !== "device") $("#ttl").textContent = t(n[1]);
  if (boards) { $("#stabs").innerHTML = html`<a href="#/overview">${t("Master view")}</a><a href="#/overview/boards" class="on">${t("My dashboards")}</a>`.s; $("#stabs").hidden = false }
  $(".k-nav .on")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  NODE.load("skinhome.js").then(() => NODE.skinShell()).catch(() => { });
};

/* ---------- dashboard and TV mode ---------- */
{
  const boards = NODE.pages.overview;
  NODE.pages.overview = async (v, r) => {
    const own = !skinOn() || r?.arg[0] === "boards";
    if (own) await boards(v, r); else { await NODE.load("skinhome.js"); await NODE.skinHome(v) }
    if (NODE._tv || r?.q.get("tv")) { NODE._tv = 0; if (!$(".modal")) own ? NODE.openSlides() : NODE.skinTV() }
  };
}
NODE.ACT.tv = async () => {
  if (skinOn()) { await NODE.load("skinhome.js"); return NODE.skinTV() }
  if (parseHash().page === "overview" && NODE.openSlides) return NODE.openSlides();
  NODE._tv = 1; location.hash = "#/overview";
};
NODE.cmdExtra = () => [
  { title: t("TV Mode"), sub: "", run: NODE.ACT.tv, kw: "tv mode wallboard display layar" }, { title: t("Full screen"), sub: "F11", run: NODE.ACT.full, kw: "full screen fullscreen layar penuh" },
  ...NODE.SKINS.filter(x => x.k !== S.skin).map(x => ({ title: `${t("Theme")} › ${x.n}`, sub: "", run: () => pickSkin(x.k), kw: "theme tema " + x.n.toLowerCase() })),
];
const pickSkin = k => { NODE.setSkin(k); S.metaAt = 0; render() };

/* ---------- the choice ---------- */
/* each picture is the real arrangement of that theme, in small */
const SKIN_PIC = {
  default: d => `<rect width="160" height="90" fill="${d ? "#0b0f14" : "#f3f6fa"}"/><rect width="30" height="90" fill="#0f172a"/><g fill="#64748b"><rect x="5" y="16" width="20" height="3"/><rect x="5" y="24" width="16" height="3"/><rect x="5" y="32" width="19" height="3"/><rect x="5" y="40" width="14" height="3"/></g><rect x="5" y="5" width="14" height="5" fill="#fff"/><g fill="${d ? "#131922" : "#fff"}"><rect x="36" y="8" width="118" height="14" rx="2"/><rect x="36" y="27" width="57" height="26" rx="2"/><rect x="97" y="27" width="57" height="26" rx="2"/><rect x="36" y="58" width="118" height="26" rx="2"/></g><g fill="#38bdf8"><rect x="40" y="13" width="12" height="4"/><rect x="62" y="13" width="12" height="4"/><rect x="84" y="13" width="12" height="4"/></g>`,
  signature: () => `<rect width="160" height="90" fill="#e8eff5"/><rect width="160" height="44" fill="#0b2a4a"/><g fill="#fff"><path d="M48 14h4l6 10V14h4v18h-4l-6-10v10h-4zM84 14h7a9 9 0 0 1 0 18h-7zm4 4v10h3a5 5 0 0 0 0-10z" fill-rule="evenodd"/><path d="M104 14h12v4h-12zM104 21h8v4h-8zM104 28h10v4h-10z" fill="#8fcfee"/></g><circle cx="73" cy="23" r="7" fill="none" stroke="#5bb5e2" stroke-width="4"/><g fill="#2e8ecb"><rect x="8" y="14" width="10" height="5"/><rect x="24" y="14" width="10" height="5"/><rect x="8" y="26" width="10" height="5"/><rect x="24" y="26" width="10" height="5"/><rect x="126" y="14" width="10" height="5"/><rect x="142" y="14" width="10" height="5"/><rect x="126" y="26" width="10" height="5"/><rect x="142" y="26" width="10" height="5"/></g><g fill="#fff"><rect x="6" y="49" width="62" height="36" rx="2"/><rect x="72" y="49" width="36" height="36" rx="2"/><rect x="112" y="49" width="42" height="36" rx="2"/></g>`,
  deck: () => `<rect width="68" height="90" fill="#e8eff5"/><rect x="92" width="68" height="90" fill="#071c33"/><rect x="68" width="24" height="90" fill="#14416e"/><circle cx="80" cy="22" r="6" fill="none" stroke="#8fcfee" stroke-width="3"/><g fill="#cfe6f4"><rect x="73" y="38" width="14" height="2"/><rect x="73" y="45" width="14" height="2"/><rect x="73" y="52" width="14" height="2"/><rect x="73" y="59" width="14" height="2"/></g><g fill="#fff"><rect x="5" y="6" width="58" height="30" rx="2"/><rect x="5" y="40" width="27" height="20" rx="2"/><rect x="36" y="40" width="27" height="20" rx="2"/><rect x="5" y="64" width="58" height="20" rx="2"/></g><g fill="#0e2b4a"><rect x="97" y="6" width="58" height="30" rx="2"/><rect x="97" y="40" width="27" height="20" rx="2"/><rect x="128" y="40" width="27" height="20" rx="2"/><rect x="97" y="64" width="58" height="20" rx="2"/></g>`,
  wall: () => `<rect width="160" height="90" fill="#061527"/><path d="M36 30l14 10 10 14 8 3-16-18zM66 60l22 3v2l-22-3zM78 34h16l4 10-8 10-12-4zM104 42l8-4-4 6 6 10-6-4-2 6z" fill="#1b4569"/><g fill="#0c2947"><rect x="4" y="10" width="28" height="18" rx="2"/><rect x="4" y="31" width="28" height="18" rx="2"/><rect x="4" y="52" width="28" height="18" rx="2"/><rect x="128" y="10" width="28" height="18" rx="2"/><rect x="128" y="31" width="28" height="18" rx="2"/><rect x="128" y="52" width="28" height="18" rx="2"/><rect x="36" y="10" width="88" height="9" rx="2"/><rect x="36" y="66" width="88" height="11" rx="2"/><rect x="48" y="81" width="64" height="6" rx="3"/></g><g fill="#5bb5e2"><rect x="46" y="38" width="5" height="2.5"/><rect x="68" y="61" width="5" height="2.5"/><rect x="84" y="42" width="5" height="2.5"/><rect x="108" y="46" width="5" height="2.5" fill="#ff6b6e"/></g>`,
  floors: () => `<rect width="160" height="90" fill="#e8eff5"/><rect width="26" height="90" fill="#0067b4"/><g fill="#dceefa"><rect x="5" y="16" width="16" height="2.5"/><rect x="5" y="23" width="13" height="2.5"/><rect x="5" y="30" width="15" height="2.5"/></g><g fill="#14416e">${[0, 1, 2, 3, 4, 5, 6, 7].map(i => `<rect x="${31 + i * 15.6}" y="6" width="14" height="10"/>`).join("")}</g>${[0, 1, 2].map(i => `<rect x="31" y="${21 + i * 23}" width="124" height="20" rx="2" fill="#fff"/><rect x="31" y="${21 + i * 23}" width="24" height="20" fill="${i === 1 ? "#0b2a4a" : "#0067b4"}"/><circle cx="43" cy="${31 + i * 23}" r="5" fill="none" stroke="#8fcfee" stroke-width="2.5"/><g fill="#2e8ecb"><rect x="61" y="${28 + i * 23}" width="24" height="5"/><rect x="92" y="${28 + i * 23}" width="24" height="5"/><rect x="123" y="${28 + i * 23}" width="24" height="5"/></g>`).join("")}`,
};
const skinCards = (cur, name) => html`<div class="skins" role="radiogroup" aria-label="${t("Theme")}">${NODE.SKINS.map(x => html`<button type="button" role="radio" aria-checked="${x.k === cur}" data-${raw(name)}="${x.k}"><svg viewBox="0 0 160 90" aria-hidden="true">${raw(SKIN_PIC[x.k](document.documentElement.dataset.theme === "dark"))}</svg><b>${x.n}</b><span>${t(x.d)}</span></button>`)}</div>`;
NODE.skinCards = skinCards;
NODE.ACT.appearance = () => {
  closeModal();
  const o = (v, l, on) => html`<option value="${v}" ${on ? "selected" : ""}>${l}</option>`;
  const m = modal(html`<h3>${t("Theme & Display")}</h3>${skinCards(S.skin, "skin")}
    <div class="grid g3 skins-o">
      <label class="f"><span>${t("Light or dark")}</span><select id="apTh" style="width:100%" ${S.skin === "wall" ? "disabled" : ""}>${[["light", "Light"], ["dark", "Dark"], ["system", "System"]].map(([k, l]) => o(k, t(l), (S.skin === "wall" ? "dark" : S.theme) === k))}</select></label>
      <label class="f"><span>${t("UI Scale / Density")}</span><select id="apDn" style="width:100%">${[["compact", "Compact (90%)"], ["normal", "Standard (100%)"], ["comfortable", "Comfortable (110%)"]].map(([k, l]) => o(k, l, (S.density || "normal") === k))}</select></label>
      ${skinOn() ? "" : html`<label class="f"><span>${t("Accent Color")}</span><select id="apAc" style="width:100%">${[["blue", "Cobalt Blue"], ["teal", "Ocean Teal"], ["indigo", "Indigo"], ["emerald", "Emerald"], ["amber", "Amber"]].map(([k, l]) => o(k, l, (S.accent || "blue") === k))}</select></label>`}
      <label class="f"><span>${t("Language")}</span><select id="apLn" style="width:100%">${o("en", "English", S.lang === "en")}${o("id", "Bahasa Indonesia", S.lang === "id")}</select></label>
    </div>
    <div class="row" style="justify-content:flex-end"><button class="btn pri" data-act="closeModal">${t("Done")}</button></div>`);
  m.classList.add("skinsel");
  const again = f => { const top = m.firstElementChild.scrollTop; f(); NODE.ACT.appearance(); const b = $(".skinsel .box"); if (b) b.scrollTop = top };
  $$("[data-skin]", m).forEach(b => b.onclick = () => again(() => pickSkin(b.dataset.skin)));
  $("#apTh", m).onchange = e => { setTheme(e.target.value); NODE.onRoute() };
  $("#apDn", m).onchange = e => setDensity(e.target.value);
  if ($("#apAc", m)) $("#apAc", m).onchange = e => setAccent(e.target.value);
  $("#apLn", m).onchange = e => again(() => { setLang(e.target.value); render() });
};
Object.assign(NODE.ID, {
  "Theme & Display": "Tema & Tampilan", "Light or dark": "Terang atau gelap", "Light": "Terang", "Dark": "Gelap", "System": "Ikuti perangkat", "TV Mode": "Mode TV", "Full screen": "Layar penuh", "Search": "Cari", "My dashboards": "Dashboard saya", "Master view": "Tampilan utama", "Branch": "Cabang", "Branches": "Cabang",
  "This browser does not allow full screen here. Press F11.": "Browser ini tidak mengizinkan layar penuh di sini. Tekan F11.", "Default theme": "Tema bawaan", "For everyone who has not chosen one. Each person can change it under their name.": "Untuk semua orang yang belum memilih. Tiap orang bisa mengubahnya lewat menu di namanya.", "Color & Layout of the Default theme": "Warna & Tata Letak tema Default",
  "Side menu, summary first, your own widgets": "Menu samping, ringkasan dulu, widget milik sendiri", "The NODE wordmark is the instrument: network left, security right": "Wordmark NODE menjadi instrumennya: jaringan di kiri, keamanan di kanan",
  "Network in daylight, security at night, side by side": "Jaringan terang, keamanan gelap, berdampingan", "The map of all branches fills the screen. Always dark": "Peta semua cabang memenuhi layar. Selalu gelap", "One lane for each domain, from internet links to the shift": "Satu jalur untuk tiap bidang, dari link internet sampai shift",
});
