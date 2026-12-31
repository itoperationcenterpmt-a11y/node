"""SSH and Telnet: the browser terminal bridge, and a command runner for network CLIs."""
import socket, asyncio, io, json, re, time
import paramiko
from . import config, db, security, settings

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Z0-9]|\r")


class RemoteError(Exception):
    pass


def device_cred(dev, kind="ssh"):
    cid = dev["ssh_cred"]
    if not cid:
        raise RemoteError("No SSH credential is set on this device")
    return security.dec(db.q1("SELECT data_enc FROM credentials WHERE id=%s", (cid,))["data_enc"])


def _pkey(text, pw):
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=pw or None)
        except Exception:
            continue
    raise RemoteError("Private key could not be read")


class _TofuHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Trust-On-First-Use (TOFU) host key pinning backed by devices.ssh_host_key."""

    def __init__(self, dev: dict):
        self.dev = dev

    def missing_host_key(self, client, hostname, key):
        fp = f"{key.get_name()} {key.get_base64()}"
        did = self.dev.get("id")
        if not did:
            return
        row = db.q1("SELECT ssh_host_key FROM devices WHERE id=%s", (did,))
        pinned = (row or {}).get("ssh_host_key") or ""
        if not pinned:
            db.ex("UPDATE devices SET ssh_host_key=%s WHERE id=%s", (fp, did))
            return
        if pinned != fp:
            raise paramiko.SSHException(
                f"SSH host key mismatch for {hostname}. Verify the device identity and reset the pinned key if legitimate."
            )


def connect(dev, manual: dict | None = None) -> paramiko.SSHClient:
    """`manual` = username and password typed by the person for this one session; it is used as is and never stored."""
    c = manual or device_cred(dev)
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(_TofuHostKeyPolicy(dev))
    t = float(settings.get("ssh_timeout"))
    kw = dict(hostname=dev["ip"], port=dev["ssh_port"], username=c.get("username", ""), timeout=t, banner_timeout=t, auth_timeout=t, allow_agent=False, look_for_keys=False)
    if c.get("private_key"):
        kw["pkey"] = _pkey(c["private_key"], c.get("passphrase"))
    else:
        kw["password"] = c.get("password", "")
    try:
        cli.connect(**kw)
    except paramiko.AuthenticationException:
        raise RemoteError("Authentication failed")
    except Exception as e:
        raise RemoteError(f"Connection failed: {e}")
    return cli


_PRESS_KEY_RE = re.compile(r"press any key to continue", re.I)
_MORE_RE = re.compile(r"(--\s*more\s*--|----\s*more\s*----|next page:\s*space)", re.I)
_PROMPT_END_RE = re.compile(r"[#>$%\]\)]\s*$")


def _drain(chan, quiet=1.2, limit=20, prompt=None, min_lines=1, cmd_echo=""):
    buf, last, t0 = "", time.time(), time.time()
    cmd_l = (cmd_echo or "").strip().lower()
    while time.time() - t0 < limit:
        if chan.recv_ready():
            chunk = chan.recv(65535).decode("utf-8", "replace")
            buf += chunk
            last = time.time()
            tail = ANSI.sub("", buf[-140:])
            if _MORE_RE.search(tail):
                chan.send(" ")
                continue
            if _PRESS_KEY_RE.search(tail):
                chan.send(" ")
                continue
            if prompt:
                clean_lines = [l.strip() for l in ANSI.sub("", buf).splitlines() if l.strip()]
                if len(clean_lines) >= min_lines and clean_lines[-1] == prompt:
                    # Wait briefly if we've only seen the command echo + prompt (avoid stopping before streaming starts)
                    has_body = any(l.lower() != cmd_l and l != prompt for l in clean_lines)
                    if has_body or (time.time() - last > 0.6):
                        break
        elif buf:
            clean_lines = [l.strip() for l in ANSI.sub("", buf).splitlines() if l.strip()]
            only_echo = cmd_l and all(l.lower().endswith(cmd_l) or (prompt and l == prompt) for l in clean_lines)
            wait_s = max(quiet, 4.0) if only_echo else quiet
            if time.time() - last > wait_s:
                break
        else:
            time.sleep(0.05)
        time.sleep(0.04)
    return ANSI.sub("", buf)


def _last_prompt(text: str) -> str:
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    for ln in reversed(lines):
        if _PRESS_KEY_RE.search(ln):
            continue
        if _PROMPT_END_RE.search(ln):
            return ln
    return lines[-1] if lines else ""


def run_commands(dev, cmds: list, profile: dict | None = None, limit=30, manual: dict | None = None):
    """Run CLI commands in one interactive session; return [(command, output)]."""
    cli = connect(dev, manual=manual)
    try:
        chan = cli.invoke_shell(width=250, height=1000)
        first = _drain(chan, 1.5, 10)
        if _PRESS_KEY_RE.search(first):
            chan.send("\n")
            first += "\n" + _drain(chan, 1.2, 8)
        prompt = _last_prompt(first)
        if not prompt or not _PROMPT_END_RE.search(prompt):
            chan.send("\n")
            first += "\n" + _drain(chan, 1.5, 8)
            prompt = _last_prompt(first)
        if profile and profile.get("paging_cmd"):
            for pc in profile["paging_cmd"].splitlines():
                pc = pc.strip()
                if not pc:
                    continue
                chan.send(pc + "\n")
                p_out = _drain(chan, 1.0, 6, prompt, min_lines=1, cmd_echo=pc)
                new_p = _last_prompt(p_out)
                if new_p and _PROMPT_END_RE.search(new_p):
                    prompt = new_p
        quiet_cmd = 3.5 if limit >= 60 else 2.0
        res = []
        for cmd in cmds:
            chan.send(cmd + "\n")
            out = _drain(chan, quiet_cmd, limit, prompt, min_lines=2, cmd_echo=cmd)
            ol = out.splitlines()
            if ol and ol[0].strip().endswith(cmd.strip()):
                ol = ol[1:]
            while ol and not ol[0].strip():
                ol = ol[1:]
            if ol and prompt and ol[-1].strip() == prompt:
                ol = ol[:-1]
            # Strip trailing echoed/blank prompt lines left by some AOS-CX builds
            while ol and not ol[-1].strip():
                ol = ol[:-1]
            res.append((cmd, "\n".join(ol).rstrip() + "\n"))
        return res
    finally:
        cli.close()


def readonly(cmd: str, profile: dict) -> bool:
    """Allow only single-line read-only commands matching a configured prefix on a word boundary."""
    if not cmd or re.search(r"[\x00-\x1f\x7f]|[;&`|<>]|\$\(", cmd):
        return False
    c = cmd.strip().lower()
    if not c:
        return False
    prefixes = [p.strip().lower() for p in (profile.get("readonly_prefixes") or "").split(",") if p.strip()]
    return any(c == p or c.startswith(p + " ") for p in prefixes)


# ---------- browser terminal ----------
def _recv(chan):
    try:
        if chan.closed or chan.exit_status_ready() and not chan.recv_ready():
            return None
        chan.settimeout(0.4)
        d = chan.recv(8192)
        return d if d else None
    except socket.timeout:  # idle for 0.4 s: not an error. paramiko raises it with an empty message, so test the type, not the text
        return b""
    except Exception:
        return None


ESC = re.compile(r"\x1b(\[[0-9;?]*[ -/]*[@-~]|O.|.)", re.S)
HIDDEN = re.compile(r"(pass(word|phrase|code)?|pin|secret|community|token|sandi|login|user ?name)[^\n]*:\s*$", re.I)
_SECRET_INLINE = re.compile(r"\b(password|passphrase|secret|community|pre-shared-key|auth-key|priv-key)\s+(\S+)", re.I)


def _redact_cmd(line: str) -> str:
    return _SECRET_INLINE.sub(r"\1 ********", line)


class Recorder:
    """What a person types in a terminal, one line per Enter, for the audit log. Answers to password and login prompts are skipped (the device does not echo them).
    shortcut: after Tab or an arrow key the line is read back from the device echo, which a full-screen editor on the device could garble."""

    def __init__(self):
        self.buf, self.tail, self.fuzzy = "", "", False

    def out(self, s: str):
        self.tail = (self.tail + s)[-400:]

    def key(self, d: str) -> list[str]:
        lines = []
        if ESC.search(d):
            self.fuzzy = True
            d = ESC.sub("", d)
        for ch in d:
            if ch in "\r\n":
                last = self.tail.replace("\r", "").split("\n")[-1]
                if not HIDDEN.search(last) and (self.buf.strip() or self.fuzzy):
                    line = (ESC.sub("", last).strip() if self.fuzzy else self.buf.strip())[:300]
                    if line:
                        lines.append(line)
                self.buf, self.fuzzy = "", False
            elif ch in "\x7f\x08":
                self.buf = self.buf[:-1]
            elif ch in "\x03\x15":
                self.buf, self.fuzzy = "", False
            elif ch == "\t":
                self.fuzzy = True
            elif ch >= " ":
                self.buf += ch
        return lines


def _log(who, dev, lines):
    try:
        for ln in lines:
            db.ex("INSERT INTO audit(username,action,target,detail) VALUES (%s,'terminal.command',%s,%s)", (who, dev["name"], _redact_cmd(ln)))
    except Exception as e:  # a failed audit write must not cut the person's session
        config.log.warning("terminal audit failed: %s", e)


_CFG_TOUCH_RE = re.compile(r"^(conf(ig(ure)?)?|sys(tem-view)?|edit\b|set\b|/interface\b|/ip\b|/routing\b|switchport\b|vlan\b|shut|no shut|undo shut|description\b|commit\b|save\b|write\b)", re.I)


def _post_ssh_snapshot(dev, who):
    try:
        from . import configure
        configure.take(dev, who or "ssh", "post-ssh")
    except Exception:
        pass


class SessionLog:
    """One terminal session in Session Audit: who, what was typed and what the screen showed."""

    def __init__(self):
        self.id, self.text, self.size, self.cmds, self.touched, self.rec = None, [], 0, [], False, Recorder()

    async def start(self, dev, who, user, proto, client_ip):
        try:
            row = await asyncio.to_thread(db.q1, "INSERT INTO ssh_sessions(device_id,username,ssh_user,proto,client_ip) VALUES (%s,%s,%s,%s,%s) RETURNING id",
                                          (dev["id"], who or "unknown", user[:80], proto, client_ip[:64]))
            self.id = row["id"] if row else None
        except Exception as e:
            config.log.warning("ssh_sessions insert failed: %s", e)

    def out(self, s: str):
        self.rec.out(s)
        if self.size < 262144:
            clean = ANSI.sub("", s)
            self.text.append(clean)
            self.size += len(clean)

    async def key(self, who, dev, data: str):
        if not (who and (lines := self.rec.key(data))):
            return
        redacted = [_redact_cmd(ln) for ln in lines]
        if len(self.cmds) < 500:
            self.cmds.extend(redacted)
        self.touched = self.touched or any(_CFG_TOUCH_RE.search(ln) for ln in redacted)
        await asyncio.to_thread(_log, who, dev, lines)

    async def finish(self):
        if not self.id:
            return
        try:
            await asyncio.to_thread(db.ex, "UPDATE ssh_sessions SET ended_at=now(), cmd_count=%s, config_touched=%s, commands=%s, transcript_enc=%s WHERE id=%s",
                                    (len(self.cmds), self.touched, db.J(self.cmds[:500]), security.enc_text("".join(self.text)[:262144]), self.id))
        except Exception as e:
            config.log.warning("ssh_sessions finalize failed: %s", e)


async def _until_one_ends(*coros):
    """Both directions of a terminal, until either side closes. Every result is collected: a closed browser is normal, not an error in the log."""
    tasks = [asyncio.create_task(c) for c in coros]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def ssh_bridge(ws, dev, who="", uid=0, client_ip="", session_epoch=1):
    """People log in with their own saved login (bound to the account) or type one for the session. The device's Read-Only service credential is for monitoring, backups and auto-diagnostics only."""
    from . import mine
    manual = await asyncio.to_thread(mine.any_personal_ssh, uid, session_epoch, dev["id"]) if uid else None
    if manual:
        await ws.send_text(f"\r\nUsing your verified personal SSH login ({manual['username']}).\r\n")
    else:  # the browser sends one for this session as its first message
        await ws.send_text("\r\nNo personal saved login for this device: waiting for your SSH username and password.\r\n")
        m = json.loads(await asyncio.wait_for(ws.receive_text(), 90))
        if m.get("t") != "c" or not str(m.get("username", "")).strip() or len(str(m.get("password", ""))) > 256 or len(str(m.get("username"))) > 64:
            raise RemoteError("A username and password are required")
        manual = {"username": str(m["username"]).strip(), "password": str(m.get("password", ""))}
    await ws.send_text(f"\r\nConnecting to {dev['ip']}:{dev['ssh_port']} ...\r\n")
    cli = await asyncio.to_thread(connect, dev, manual)
    if uid:
        await asyncio.to_thread(mine.set_session_ssh, uid, session_epoch, dev["id"], manual)
    chan = cli.invoke_shell(term="xterm-256color", width=120, height=32)
    log = SessionLog()
    await log.start(dev, who, manual["username"], "ssh", client_ip)

    async def out():
        while True:
            d = await asyncio.to_thread(_recv, chan)
            if d is None:
                return
            if d:
                s = d.decode("utf-8", "replace")
                log.out(s)
                await ws.send_text(s)

    async def inn():
        while True:
            m = json.loads(await ws.receive_text())
            if m.get("t") == "d":
                await log.key(who, dev, m["d"])
                chan.send(m["d"])
            elif m.get("t") == "r":
                chan.resize_pty(width=int(m["cols"]), height=int(m["rows"]))
    try:
        await _until_one_ends(out(), inn())
    finally:
        cli.close()
        await log.finish()
        if log.touched and dev.get("ssh_cred"):
            import threading
            threading.Thread(target=_post_ssh_snapshot, args=(dev, who), daemon=True).start()


IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


def telnet_filter(data: bytes, writer):
    out, i = bytearray(), 0
    while i < len(data):
        b = data[i]
        if b != IAC:
            out.append(b); i += 1; continue
        if i + 1 >= len(data):
            break
        cmd = data[i + 1]
        if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(data):
            opt = data[i + 2]
            if cmd == WILL and opt in (1, 3):
                writer.write(bytes([IAC, DO, opt]))
            elif cmd == WILL:
                writer.write(bytes([IAC, DONT, opt]))
            elif cmd == DO:
                writer.write(bytes([IAC, WONT, opt]))
            i += 3
        elif cmd == SB:
            j = data.find(bytes([IAC, SE]), i)
            i = j + 2 if j >= 0 else len(data)
        elif cmd == IAC:
            out.append(IAC); i += 2
        else:
            i += 2
    return bytes(out)


async def telnet_bridge(ws, dev, who="", client_ip=""):
    r, w = await asyncio.wait_for(asyncio.open_connection(dev["ip"], dev["telnet_port"]), 8)
    log = SessionLog()
    await log.start(dev, who, "", "telnet", client_ip)  # the device asks for the login itself, so its user name is in the transcript

    async def out():
        while True:
            d = await r.read(4096)
            if not d:
                return
            t = telnet_filter(d, w)
            await w.drain()
            if t:
                s = t.decode("utf-8", "replace")
                log.out(s)
                await ws.send_text(s)

    async def inn():
        while True:
            m = json.loads(await ws.receive_text())
            if m.get("t") == "d":
                await log.key(who, dev, m["d"])
                w.write(m["d"].replace("\r", "\r\n").encode())
                await w.drain()
    try:
        await _until_one_ends(out(), inn())
    finally:
        w.close()
        await log.finish()
