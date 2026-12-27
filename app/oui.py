"""Who made a network card, and what kind of device it most likely is. The list is the public IEEE MA-L registry, shortened names, 35,000 entries in 280 KB."""
import functools, gzip, pathlib, re

# first match wins; a maker of computers also makes printers now and then, so this is a hint for the reader and never a proof
KINDS = (("camera", r"hikvision|dahua|axis comm|uniview|hanwha|vivotek|tiandy|ezviz|bosch security"),
         ("printer", r"seiko epson|epson|canon|brother|kyocera|ricoh|xerox|konica|lexmark|zebra|oki electric|fujifilm business|toshiba tec|sindoricoh|sato "),
         ("phone", r"yealink|grandstream|fanvil|polycom|^poly$|snom|avaya|mitel|htek"),
         ("network", r"cisco|aruba|hewlett packard ent|h3c|juniper|ruckus|palo alto|fortinet|mikrotik|routerboard|ubiquiti|tp-link|ruijie|extreme networks|sangfor|zyxel|d-link|netgear|huawei$|zte|fiberhome|sophos|allied tele|nokia|qnap|synology|arris"),
         ("iot", r"espressif|tuya|raspberry|silicon lab|texas instr|murata|honeywell|schneider|siemens|zkteco|suprema|hid global|advantech|moxa|ampak"),
         ("mobile", r"samsung|xiaomi|oppo|vivo|realme|oneplus|huawei device|tecno|itel|infinix|motorola mob|honor device|^google$|lg \(mobile|transsion|nothing tech"),
         ("computer", r"dell|lenovo|lcfc|compal|quanta|wistron|hewlett packard|^hp$|intel|asus|micro-star|giga-byte|asrock|elitegroup|acer|pegatron|inventec|clevo|liteon|azurewave|chongqing fugui|cloud network|hon hai|foxconn|realtek|microsoft|vmware|apple|fujitsu|toshiba|tp vision|proxmox|xensource|universal global|bizlink|ingram micro"))
_RX = [(k, re.compile(p, re.I)) for k, p in KINDS]


@functools.lru_cache(1)
def _table() -> dict:
    with gzip.open(pathlib.Path(__file__).parent / "oui.gz", "rt", encoding="utf-8") as f:
        return {ln[:6]: ln[6:].rstrip("\n") for ln in f}


def clean(mac: str) -> str:
    """'AA-BB-CC-DD-EE-FF', 'aabb.ccdd.eeff' -> 'aa:bb:cc:dd:ee:ff', or '' when it is not a full address"""
    h = re.sub(r"[^0-9a-f]", "", (mac or "").lower())
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 and re.fullmatch(r"[0-9a-fA-F:.\-\s]+", mac) else ""


def private(mac: str) -> bool:
    """A made-up address: phones and laptops use one per Wi-Fi network"""
    m = clean(mac)
    return bool(m and int(m[:2], 16) & 2)


def vendor(mac: str) -> str:
    m = clean(mac)
    v = "" if not m or private(m) else _table().get(m.replace(":", "")[:6], "")
    return "LCFC (Lenovo)" if v.startswith("LCFC") else v.split("(")[0].strip() or v if v.count("(") != v.count(")") else v


def kind(mac: str) -> str:
    """camera, printer, phone, network, iot, mobile, computer, private or '' when the maker says nothing"""
    if private(mac):
        return "private"
    v = vendor(mac)
    return next((k for k, r in _RX if r.search(v)), "") if v else ""
