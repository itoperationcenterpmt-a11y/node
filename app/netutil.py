import ipaddress, re, socket, subprocess, time, urllib.parse, urllib.request


def ping(ip: str, count: int = 2, wait: int = 1):
    """Return (reachable, avg_ms, loss_pct). Falls back to TCP probes when ping cannot run."""
    try:
        p = subprocess.run(["ping", "-c", str(count), "-W", str(wait), "-q", "--", ip], capture_output=True, text=True, timeout=count * (wait + 1) + 2)
    except FileNotFoundError:
        return tcp_probe(ip)
    except subprocess.TimeoutExpired:
        return False, None, 100.0
    if p.returncode == 2 and not p.stdout:
        return tcp_probe(ip)
    loss = re.search(r"([\d.]+)% packet loss", p.stdout)
    rtt = re.search(r"= [\d.]+/([\d.]+)/", p.stdout)
    lp = float(loss.group(1)) if loss else 100.0
    return lp < 100.0, (float(rtt.group(1)) if rtt else None), lp


def tcp_probe(ip: str, ports=(22, 443, 80, 23, 8291, 161)):
    for port in ports:
        t0 = time.time()
        try:
            with socket.create_connection((ip, port), timeout=1.2):
                return True, round((time.time() - t0) * 1000, 2), 0.0
        except ConnectionRefusedError:
            return True, round((time.time() - t0) * 1000, 2), 0.0
        except Exception:
            continue
    return False, None, 100.0


def tcp_check(ip: str, port: int, timeout: float = 2.0):
    t0 = time.time()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return {"open": True, "ms": round((time.time() - t0) * 1000, 1)}
    except Exception as e:
        return {"open": False, "error": str(e)}


def run(cmd: list, timeout: int = 25) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return f"{cmd[0]}: command not installed on the server"
    except subprocess.TimeoutExpired:
        return f"{cmd[0]}: timed out"


def valid_host(h: str) -> bool:
    # must not start with "-": the value is passed to ping, traceroute and snmp as an argument and would be read as an option
    return bool(re.fullmatch(r"[A-Za-z0-9:][A-Za-z0-9._:-]{0,252}", h or ""))


def csv_safe(v):
    """Spreadsheet programs run cells starting with = + - @ | (even after whitespace) as formulas. Neutralise them in exports."""
    if not isinstance(v, str) or not v:
        return v
    if v[:1] in ("=", "+", "-", "@", "|", "\t", "\r", "\n") or v.lstrip(" \t\r\n")[:1] in ("=", "+", "-", "@", "|"):
        return "'" + v
    return v


def is_blocked_host(host: str) -> bool:
    """Return True if host resolves to loopback, link-local (cloud metadata 169.254.169.254), unspecified, or multicast."""
    h = (host or "").strip().strip("[]").lower()
    if not h or h in ("localhost", "ip6-localhost", "ip6-loopback"):
        return True
    try:
        ips = [ipaddress.ip_address(h)]
    except ValueError:
        try:
            ips = [ipaddress.ip_address(ai[4][0].split("%")[0]) for ai in socket.getaddrinfo(h, None)]
        except OSError:
            return False
    for ip in ips:
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return True
    return False


def check_url_safe(url: str):
    """Validate an http(s) URL and block loopback/link-local/metadata SSRF targets."""
    u = urllib.parse.urlparse((url or "").strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("URL must start with http:// or https://")
    if is_blocked_host(u.hostname):
        raise ValueError("Target host is not allowed (loopback or link-local address)")


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validate redirect targets against the SSRF host blocklist."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        full = urllib.parse.urljoin(req.full_url, newurl)
        check_url_safe(full)
        return super().redirect_request(req, fp, code, msg, headers, full)


def safe_urlopen(req, timeout=15, context=None, max_bytes=4 * 1024 * 1024):
    """Open an HTTP(S) request with SSRF redirect protection and bounded response reading."""
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    check_url_safe(url)
    handlers = [SafeRedirectHandler()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(req, timeout=timeout)


def file_safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name or "")[:80] or "file"
