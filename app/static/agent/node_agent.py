#!/usr/bin/env python3
"""NODE agent for Linux and Windows servers.

Reports CPU, memory, swap, load, disks, network speed, top processes and the services you asked it to watch.
Needs only Python 3.8+. If `psutil` is installed it is used (more detail on Windows); otherwise Linux is read from /proc.

  export NODE_TOKEN="<API token with 'agent' scope>"
  python node_agent.py --url https://NODE-HOST:8989 [--ca-cert /path/to/ca.pem]
  python node_agent.py --url https://NODE-HOST:8989 --token-file /etc/node-agent.token --once

The machine must be a registered device in NODE (its IP or name must match).
"""
import argparse, json, os, platform, re, shutil, socket, ssl, subprocess, sys, time, urllib.error, urllib.request

try:
    import psutil
except ImportError:
    psutil = None
VERSION = "1.1"
WIN = os.name == "nt"
_SVC_RE = re.compile(r"^[A-Za-z0-9_.@:][A-Za-z0-9_.@:-]{0,127}$")


def run(cmd, t=8):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=t, shell=False).stdout
    except Exception:
        return ""


def cpu_pct():
    if psutil:
        return psutil.cpu_percent(interval=1)
    def snap():
        with open("/proc/stat", encoding="utf-8") as f:
            v = [int(x) for x in f.readline().split()[1:]]
        return sum(v), v[3] + v[4]
    try:
        t1, i1 = snap(); time.sleep(1); t2, i2 = snap()
        return round(100 * (1 - (i2 - i1) / max(t2 - t1, 1)), 1)
    except Exception:
        return None


def memory():
    if psutil:
        m, s = psutil.virtual_memory(), psutil.swap_memory()
        return m.percent, s.percent, m.total
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            mi = {l.split(":")[0]: int(l.split()[1]) * 1024 for l in f if ":" in l}
        used = 100 * (1 - mi["MemAvailable"] / mi["MemTotal"])
        sw = 100 * (1 - mi["SwapFree"] / mi["SwapTotal"]) if mi.get("SwapTotal") else 0
        return round(used, 1), round(sw, 1), mi["MemTotal"]
    except Exception:
        return None, None, None


def disks():
    out = []
    if psutil:
        for p in psutil.disk_partitions(all=False):
            if WIN and "cdrom" in p.opts:
                continue
            try:
                u = psutil.disk_usage(p.mountpoint)
                out.append({"mount": p.mountpoint, "total": u.total, "used_pct": u.percent})
            except Exception:
                pass
        return out
    if WIN:
        return out
    seen = set()
    try:
        with open("/proc/mounts", encoding="utf-8") as f:
            for l in f:
                parts = l.split()
                if len(parts) < 3:
                    continue
                dev, mnt, fs = parts[:3]
                if fs in ("ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "ntfs", "f2fs") and dev not in seen:
                    seen.add(dev)
                    try:
                        u = shutil.disk_usage(mnt)
                        out.append({"mount": mnt, "total": u.total, "used_pct": round(100 * u.used / u.total, 1)})
                    except Exception:
                        pass
    except OSError:
        pass
    return out


def top_procs():
    if psutil:
        ps = []
        for p in psutil.process_iter(["name", "cpu_percent", "memory_percent"]):
            ps.append({"name": p.info["name"] or "?", "cpu": round(p.info["cpu_percent"] or 0, 1), "mem": round(p.info["memory_percent"] or 0, 1)})
        return sorted(ps, key=lambda x: x["cpu"] + x["mem"], reverse=True)[:8]
    if WIN:
        return []
    out = []
    for r in run(["ps", "-eo", "comm,pcpu,pmem", "--sort=-pcpu"]).splitlines()[1:9]:
        parts = r.split()
        if len(parts) >= 3:
            try:
                out.append({"name": parts[0], "cpu": float(parts[-2]), "mem": float(parts[-1])})
            except ValueError:
                continue
    return out


def service_running(name):
    if not isinstance(name, str) or not _SVC_RE.fullmatch(name):
        return False
    if WIN:
        return "RUNNING" in run(["sc", "query", name])
    if shutil.which("systemctl") and run(["systemctl", "is-active", "--", name]).strip() == "active":
        return True
    return bool(run(["pgrep", "-x", "--", name]).strip())


_net = {"t": 0, "rx": 0, "tx": 0}


def net_speed():
    if not psutil:
        try:
            rx = tx = 0
            with open("/proc/net/dev", encoding="utf-8") as f:
                lines = f.readlines()[2:]
            for l in lines:
                n, d = l.split(":")
                if n.strip() != "lo":
                    flds = d.split(); rx += int(flds[0]); tx += int(flds[8])
        except Exception:
            return {}
    else:
        c = psutil.net_io_counters(); rx, tx = c.bytes_recv, c.bytes_sent
    now, out = time.time(), {}
    if _net["t"]:
        dt = max(now - _net["t"], 1)
        out = {"rx_bps": 8 * max(0, rx - _net["rx"]) / dt, "tx_bps": 8 * max(0, tx - _net["tx"]) / dt}
    _net.update(t=now, rx=rx, tx=tx)
    return out


def ips():
    try:
        if psutil:
            return sorted({a.address for v in psutil.net_if_addrs().values() for a in v if a.family == socket.AF_INET and not a.address.startswith("127.")})
        return [i for i in socket.gethostbyname_ex(socket.gethostname())[2] if not i.startswith("127.")]
    except Exception:
        return []


def uptime():
    if psutil:
        return int(time.time() - psutil.boot_time())
    try:
        with open("/proc/uptime", encoding="utf-8") as f:
            return int(float(f.read().split()[0]))
    except Exception:
        return None


def report(watch):
    cpu = cpu_pct()
    mem, swap, total = memory()
    safe_watch = [n for n in (watch or []) if isinstance(n, str) and _SVC_RE.fullmatch(n)][:50]
    return {"hostname": socket.gethostname(), "ips": ips(), "os": f"{platform.system()} {platform.release()}", "agent": VERSION, "uptime_s": uptime(), "cpus": os.cpu_count(),
            "cpu": cpu, "mem": mem, "swap": swap, "mem_total": total, "load1": os.getloadavg()[0] if hasattr(os, "getloadavg") else None, "disks": disks(), "procs": top_procs(),
            "services": [{"name": n, "running": service_running(n)} for n in safe_watch], "net": net_speed()}


def send(url, token, body, ctx=None):
    req = urllib.request.Request(url.rstrip("/") + "/api/agent/report", data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
        return json.load(resp)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--token", default="", help="Prefer NODE_TOKEN env var or --token-file so the token is not exposed in process args")
    ap.add_argument("--token-file", default="", help="Path to a file (0600) containing the API token")
    ap.add_argument("--ca-cert", default="", help="Custom CA bundle PEM for internal HTTPS certificates")
    ap.add_argument("--once", action="store_true")
    a, watch, every = ap.parse_args(), [], 60
    token = ""
    if a.token_file:
        with open(a.token_file, encoding="utf-8") as f:
            token = f.read().strip()
    elif os.environ.get("NODE_TOKEN"):
        token = os.environ["NODE_TOKEN"].strip()
    elif a.token:
        print("Warning: passing --token on the command line exposes it to local users. Prefer NODE_TOKEN or --token-file.", file=sys.stderr, flush=True)
        token = a.token.strip()
    if not token:
        raise SystemExit("API token is required (set NODE_TOKEN, --token-file, or --token)")
    if a.url.lower().startswith("http://"):
        print("Warning: using plaintext HTTP; use HTTPS in production to protect your API token.", file=sys.stderr, flush=True)
    ctx = ssl.create_default_context(cafile=a.ca_cert) if a.ca_cert else None
    while True:
        try:
            r = send(a.url, token, report(watch), ctx=ctx)
            watch = [n for n in (r.get("watch") or []) if isinstance(n, str) and _SVC_RE.fullmatch(n)][:50]
            every = max(10, min(3600, int(r.get("interval", 60))))
            print(time.strftime("%H:%M:%S"), "reported as", r.get("device"), flush=True)
        except urllib.error.HTTPError as e:
            print(time.strftime("%H:%M:%S"), "rejected:", e.code, e.read().decode()[:200], flush=True)
        except Exception as e:
            print(time.strftime("%H:%M:%S"), "failed:", e, flush=True)
        if a.once:
            break
        time.sleep(max(10, every - 1))


if __name__ == "__main__":
    sys.exit(main())
