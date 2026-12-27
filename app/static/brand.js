/* Which make a device is, from its vendor, system, model and name, and how that looks: a badge with the maker's name in its own colour. No official logo files are copied. */
const BRANDS = {
  hpe: ["HPE", "#01A982"], aruba: ["Aruba", "#FF8300"], paloalto: ["Palo Alto", "#FA582D"], cisco: ["Cisco", "#0A7BB5"], fortinet: ["Fortinet", "#DA291C"], juniper: ["Juniper", "#84B135"], huawei: ["Huawei", "#C7000B"], ruijie: ["Ruijie", "#E60012"],
  sangfor: ["Sangfor", "#1D6FDC"], ruckus: ["Ruckus", "#F26722"], mikrotik: ["MikroTik", "#293239"], ubiquiti: ["Ubiquiti", "#0559C9"], qnap: ["QNAP", "#0070B8"], synology: ["Synology", "#4A4F57"], dell: ["Dell", "#0672CB"], lenovo: ["Lenovo", "#E1251B"],
  vmware: ["VMware", "#607078"], microsoft: ["Microsoft", "#5E5E5E"], hikvision: ["Hikvision", "#D71920"], dahua: ["Dahua", "#E60012"], apc: ["APC", "#3DAE2B"],
  telkom: ["Telkom", "#D7261E"], lintasarta: ["Lintasarta", "#00518F"], jlm: ["JLM", "#3B4A86"], indosat: ["Indosat", "#B8860B"], biznet: ["Biznet", "#00539B"], icon: ["ICON+", "#00A0AF"], starlink: ["Starlink", "#20262E"], xl: ["XL Axiata", "#0A5EB0"], moratel: ["Moratelindo", "#E2231A"],
};
const BRAND_RX = [
  ["aruba", /aruba|aoscx|aos-cx|\bjl\d{3}[a-z]\b/], ["paloalto", /palo ?alto|pan-?os|panorama|\bpa-\d{3,4}\b|\bvm-\d{2,4}\b|\bm-[2-7]00\b/], ["hpe", /\bhpe?\b|hewlett|comware|h3c|\bjg\d{3}[a-z]\b/], ["cisco", /cisco|catalyst|nexus|\bios-?xe\b|meraki/],
  ["fortinet", /forti/], ["juniper", /juniper|junos/], ["huawei", /huawei|\bvrp\b/], ["ruijie", /ruijie|reyee/], ["sangfor", /sangfor/], ["ruckus", /ruckus/], ["mikrotik", /mikrotik|routeros/], ["ubiquiti", /ubiquiti|unifi/], ["qnap", /qnap|\bts-h?\d{3,4}/], ["synology", /synology/],
  ["dell", /\bdell\b|poweredge/], ["lenovo", /lenovo/], ["vmware", /vmware|esxi/], ["microsoft", /microsoft|windows/], ["hikvision", /hikvision|\bds-\d/], ["dahua", /dahua/], ["apc", /\bapc\b|schneider/],
];
const CARRIER_RX = [["telkom", /astinet|telkom|indihome|vpnip/], ["lintasarta", /lintasarta/], ["jlm", /\bjlm\b/], ["indosat", /indosat|ooredoo/], ["biznet", /biznet/], ["icon", /icon ?\+|iconplus|iconnet/], ["starlink", /starlink/], ["xl", /\bxl\b/], ["moratel", /moratel/]];
const brandKey = d => {
  const name = (d.name || "").toLowerCase().replace(/[-_]/g, " "), facts = `${d.vendor || ""} ${d.os_profile || ""} ${d.model || ""}`.toLowerCase();
  if (d.role === "interchange" || /(^| )isp( |$)/.test(name)) return CARRIER_RX.find(([, r]) => r.test(name) || r.test(facts))?.[0] || "";
  return BRAND_RX.find(([, r]) => r.test(facts))?.[0] || BRAND_RX.find(([, r]) => r.test(name))?.[0] || "";
};
const lum = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16) / 255).map(c => c <= .03928 ? c / 12.92 : ((c + .055) / 1.055) ** 2.4).reduce((a, c, i) => a + c * [.2126, .7152, .0722][i], 0);
/* {key, label, bg, fg}: the text is black or white, whichever reads better on the colour of the maker */
const brandOf = NODE.brandOf = d => {
  const k = brandKey(d); if (!k) return d.vendor ? { key: "x:" + d.vendor, label: d.vendor.split(/[ (,]/)[0].slice(0, 12), bg: "#56616E", fg: "#fff" } : null;
  const [label, bg] = BRANDS[k], L = lum(bg); return { key: k, label, bg, fg: 1.05 / (L + .05) >= (L + .05) / .056 ? "#fff" : "#101820" };
};
const brandChip = (d, n) => { const b = d.bg ? d : brandOf(d); return b ? html`<span class="brand" style="background:${b.bg};color:${b.fg}">${b.label}${n != null ? html`<i>${n}</i>` : ""}</span>` : "" };
/* Part numbers say little; these are the names on the box */
const ARUBA_PN = { JL675: "6100 48G PoE 4SFP+", JL676: "6100 48G 4SFP+", JL677: "6100 24G PoE 4SFP+", JL678: "6100 24G 4SFP+", JL679: "6100 12G PoE", JL724: "6200F 24G 4SFP+", JL725: "6200F 24G PoE 4SFP+", JL726: "6200F 48G 4SFP+", JL727: "6200F 48G PoE 4SFP+", JL728: "6200F 48G PoE 740W" };
const modelName = NODE.modelName = (d, part = true) => {
  let m = String(d.model || "").replace(/^["'\s]+|["'\s]+$/g, ""); if (!m) return "";
  const pn = m.match(/\b(JL\d{3})[A-Z]\b/); if (pn && ARUBA_PN[pn[1]]) return ARUBA_PN[pn[1]] + (part ? ` (${pn[0]})` : "");
  return m.replace(/^(palo alto networks|hpe?|aruba|cisco|huawei)\s+/i, "").replace(/\s*(swch|switch)\b.*$/i, "").replace(/\s+firewall$/i, "").trim() || m;
};
/* [{brand, n}] of a list of devices, most first; null = the make is not known */
const brandCount = devs => { const m = new Map(); devs.forEach(d => { const b = brandOf(d), k = b?.key || ""; (m.get(k) || m.set(k, { b, n: 0 }).get(k)).n++ }); return [...m.values()].sort((a, b) => !!b.b - !!a.b || b.n - a.n) };
