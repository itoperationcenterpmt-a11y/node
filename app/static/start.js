/* Big pages and the terminal are fetched the first time somebody opens them, not with every visit. */
const _loaded = {};
NODE.load = (...files) => files.reduce((p, f) => p.then(() => _loaded[f] ||= new Promise((ok, bad) => {
  const s = document.createElement("script");
  s.src = "/static/" + f; s.onload = ok;
  s.onerror = () => { delete _loaded[f]; s.remove(); bad(new Error("Could not load this page. Check the connection and try again.")) };
  document.head.append(s);
})), Promise.resolve());
for (const [page, file] of [["soc", "p18.js"], ["socanalyst", "p18.js"], ["geomap", "p17.js"]])
  NODE.pages[page] = async (v, r) => { await NODE.load(file); return NODE.pages[page](v, r) };  // the file replaces this entry
NODE.renderSiteMapWidget = async (...a) => { await NODE.load("p17.js"); return NODE.renderSiteMapWidget(...a) };
NODE.start();
