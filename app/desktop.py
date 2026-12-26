"""Remote Desktop (RDP / VNC) in the browser. The browser speaks the Guacamole protocol over a WebSocket and this module bridges it
to guacd (Apache Guacamole's daemon, its own container). Credentials live in memory for 30 seconds and are never stored."""
import asyncio, codecs, contextlib, os, secrets, time, urllib.parse, uuid
from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket
from pydantic import BaseModel
from . import db, mine, netutil, security
from .security import audit, need

router = APIRouter()
GUACD = (os.environ.get("GUACD_HOST", "guacd"), int(os.environ.get("GUACD_PORT", "4822")))
MAX_PER_USER = 6
PENDING: dict = {}
LIVE: dict = {}
QUALITY = {
    "fast": {"color-depth": "16", "enable-wallpaper": "false", "enable-theming": "false", "enable-font-smoothing": "false", "enable-full-window-drag": "false", "enable-desktop-composition": "false", "enable-menu-animations": "false"},
    "balanced": {"color-depth": "24", "enable-wallpaper": "false", "enable-theming": "true", "enable-font-smoothing": "true", "enable-full-window-drag": "false", "enable-desktop-composition": "false", "enable-menu-animations": "false"},
    "best": {"color-depth": "32", "enable-wallpaper": "true", "enable-theming": "true", "enable-font-smoothing": "true", "enable-full-window-drag": "true", "enable-desktop-composition": "true", "enable-menu-animations": "true"},
}
LAYOUTS = {"en-us-qwerty", "en-gb-qwerty", "de-de-qwertz", "fr-fr-azerty", "failsafe"}


def enc(*els) -> str:
    return ",".join(f"{len(str(e))}.{e}" for e in els) + ";"


class Parser:
    """Guacamole instructions: '<len>.<value>,<len>.<value>;'. Lengths count characters, which is what Python slices by."""
    def __init__(self):
        self.buf = ""

    def next(self):
        b, i, els = self.buf, 0, []
        while True:
            dot = b.find(".", i)
            if dot < 0:
                return None
            if not b[i:dot].isdigit():
                raise ValueError("Invalid Guacamole instruction")
            end = dot + 1 + int(b[i:dot])
            if end >= len(b):
                return None
            els.append(b[dot + 1:end])
            if b[end] == ";":
                self.buf = b[end + 1:]
                return els
            if b[end] != ",":
                raise ValueError("Invalid Guacamole instruction")
            i = end + 1

    def feed_raw(self, text):
        """Return the text of the complete instructions only; the partial tail stays buffered."""
        full = self.buf + text
        self.buf = full
        while self.next() is not None:
            pass
        return full[:len(full) - len(self.buf)]


class DeskIn(BaseModel):
    proto: str = "rdp"
    device_id: int | None = None
    host: str = ""
    port: int | None = None
    username: str = ""
    password: str = ""
    ignore_cert: bool = False
    quality: str = "balanced"
    layout: str = "en-us-qwerty"
    width: int = 1280
    height: int = 720
    dpi: int = 96


@router.post("/desktop/session")
def session(b: DeskIn, request: Request, u=Depends(need("operator"))):
    if b.proto not in ("rdp", "vnc"):
        raise HTTPException(400, "Protocol must be rdp or vnc")
    if b.device_id:
        d = db.q1("SELECT name, ip, rdp_port, site FROM devices WHERE id=%s", (b.device_id,))
        if not d or not security.site_ok(u, d["site"]):
            raise HTTPException(404, "Device not found")
        host, name, port = d["ip"], d["name"], b.port or (d["rdp_port"] if b.proto == "rdp" else 5900)
        if b.proto == "rdp" and not b.password and u.get("via") == "session":  # the login this account saved for the machine
            saved = mine.cred_for(u["id"], b.device_id, "rdp")
            if saved:
                b.username, b.password = saved["username"], saved["password"]
    else:
        if u.get("scope") == "own":
            raise HTTPException(403, "Your role may only open the devices of its own site")
        if not netutil.valid_host(b.host):
            raise HTTPException(400, "Invalid host")
        if netutil.is_blocked_host(b.host):
            raise HTTPException(400, "Target host is not allowed (loopback or link-local address)")
        host, name, port = b.host, b.host, b.port or (3389 if b.proto == "rdp" else 5900)
    if not 1 <= port <= 65535:
        raise HTTPException(400, "Invalid port")
    if b.proto == "rdp" and not (b.username and b.password):
        raise HTTPException(400, "RDP needs a username and password (they are not stored)")
    if b.proto == "vnc" and not b.password:
        raise HTTPException(400, "VNC needs a password (it is not stored)")
    if LIVE.get(u["username"], 0) >= MAX_PER_USER:
        raise HTTPException(400, "Too many open desktops")
    q = b.quality if b.quality in QUALITY else "balanced"
    w, h, dpi = min(max(b.width, 640), 3840), min(max(b.height, 480), 2160), min(max(b.dpi, 96), 192)
    if b.proto == "rdp":
        dom, usr = ("", b.username)
        if "\\" in b.username:
            dom, usr = b.username.split("\\", 1)
        args = {"hostname": host, "port": str(port), "username": usr, "password": b.password, "domain": dom, "security": "any", "ignore-cert": "true" if b.ignore_cert else "false",
                "resize-method": "display-update", "server-layout": b.layout if b.layout in LAYOUTS else "en-us-qwerty", **QUALITY[q]}
    else:
        args = {"hostname": host, "port": str(port), "password": b.password, "color-depth": QUALITY[q]["color-depth"]}
    sid = secrets.token_hex(18)
    now = time.time()
    for k in [k for k, v in PENDING.items() if v["expires"] < now]:
        PENDING.pop(k, None)
    label = f"{b.proto.upper()} {name} {host}:{port} as {b.username or '-'}"
    PENDING[sid] = {"uid": u["id"], "expires": now + 30, "label": label,
                    "params": {"protocol": b.proto, "width": w, "height": h, "dpi": dpi if b.proto == "rdp" else 96, "args": args}}
    audit(request, "desktop.request", label)
    return {"sid": sid}


async def bridge(ws: WebSocket, p: dict):
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(*GUACD), 10)
    except Exception as e:
        raise RuntimeError(f"Cannot reach the remote desktop service (guacd): {e}")
    dec = codecs.getincrementaldecoder("utf-8")()
    gp, cp = Parser(), Parser()
    send = lambda *els: writer.write(enc(*els).encode())
    try:
        send("select", p["protocol"])
        stage, tail = "args", []
        while stage != "streaming":  # args -> size/audio/video/image/timezone/connect -> ready
            data = await asyncio.wait_for(reader.read(65536), 30)
            if not data:
                raise RuntimeError("The remote desktop could not be reached (check address, port, firewall and credentials)")
            gp.buf += dec.decode(data)
            while (els := gp.next()) is not None:
                if els[0] == "error":
                    raise RuntimeError("Remote desktop: " + (els[1] if len(els) > 1 else "connection failed"))
                if stage == "streaming":
                    tail.append(els)
                elif stage == "args" and els[0] == "args":
                    send("size", p["width"], p["height"], p["dpi"])
                    send("audio")
                    send("video")
                    send("image", "image/png", "image/jpeg", "image/webp")
                    send("timezone", "Asia/Jakarta")
                    send("connect", *[(n if n.startswith("VERSION_") else p["args"].get(n, "")) for n in els[1:]])
                    await writer.drain()
                    stage = "ready"
                elif stage == "ready" and els[0] == "ready":
                    stage = "streaming"
                    await ws.send_text(enc("", els[1] if len(els) > 1 else str(uuid.uuid4())))  # internal: tunnel id
                    await ws.send_text(enc(*els))
        for els in tail:
            await ws.send_text(enc(*els))

        async def down():
            while data := await reader.read(65536):
                raw = gp.feed_raw(dec.decode(data))
                if raw:  # the browser tunnel needs whole instructions per message
                    await ws.send_text(raw)

        async def up():
            while True:
                cp.buf += await ws.receive_text()
                if len(cp.buf) > 1_048_576:
                    raise RuntimeError("Guacamole instruction buffer limit exceeded")
                while (els := cp.next()) is not None:
                    if els[0] == "":  # internal: answer ping, never forward
                        if len(els) > 1 and els[1] == "ping":
                            await ws.send_text(enc(*els))
                        continue
                    send(*els)
                await writer.drain()

        done, pend = await asyncio.wait([asyncio.create_task(down()), asyncio.create_task(up())], return_when=asyncio.FIRST_COMPLETED)
        for t in pend:
            t.cancel()
        for t in done:
            with contextlib.suppress(Exception):
                t.result()
    finally:
        writer.close()


async def ws_desktop(ws: WebSocket, sid: str = ""):
    origin, host = ws.headers.get("origin"), ws.headers.get("host")
    if origin and urllib.parse.urlparse(origin).netloc != host:
        return await ws.close(code=4403)
    u = security.user_from_request(ws)
    pend = PENDING.pop(sid, None)  # single use
    if not u or security.RANK[u["role"]] < 2 or u.get("must_change") or not pend or pend["uid"] != u["id"] or pend["expires"] < time.time():
        return await ws.close(code=4401)
    await ws.accept(subprotocol="guacamole" if "guacamole" in ws.scope.get("subprotocols", []) else None)
    LIVE[u["username"]] = LIVE.get(u["username"], 0) + 1
    db.ex("INSERT INTO audit(username,action,target,ip) VALUES (%s,'desktop.open',%s,%s)", (u["username"], pend["label"], ws.client.host if ws.client else ""))
    try:
        def still():
            n = security.user_from_request(ws)
            m = (n or {}).get("menus") or ["*"]
            return bool(n) and security.RANK[n["role"]] >= 2 and not n.get("must_change") and ("*" in m or "desktop" in m)
        await security.run_while(ws, still, bridge(ws, pend["params"]))
    except Exception as e:
        with contextlib.suppress(Exception):
            await ws.send_text(enc("error", str(e)[:200], "515"))
    finally:
        LIVE[u["username"]] = max(0, LIVE.get(u["username"], 1) - 1)
        db.ex("INSERT INTO audit(username,action,target) VALUES (%s,'desktop.close',%s)", (u["username"], pend["label"]))
        with contextlib.suppress(Exception):
            await ws.close()
