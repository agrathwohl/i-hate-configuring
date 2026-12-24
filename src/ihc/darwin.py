"""First-class nix-darwin / macOS runtime, launchd, plist diff, and posture helpers.

Python stdlib only; no imports from other ihc modules (acyclic leaf).
Every external command probe degrades cleanly when unavailable (e.g. on Linux CI).
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

SYSTEM_PROFILE = Path("/nix/var/nix/profiles/system")
CURRENT_SYSTEM = Path("/run/current-system")

# Launchd service labels whose restart disrupts sessions, containers, databases, or Nix itself.
DARWIN_GUARDED_PATTERNS: list[str] = [
    r"org\.nixos\.nix-daemon",
    r"nix-daemon",
    r"tailscale",
    r"com\.docker",
    r"colima",
    r"orbstack",
    r"postgresql",
    r"mariadb",
    r"mysql",
    r"redis",
    r"yabai",
    r"skhd",
    r"aerospace",
    r"openssh",
]

MAINTENANCE_JOB_RE = re.compile(
    r"(nix|darwin|upgrade|hm-|home-manager|nh-clean|gc|optimise|ihc)", re.I
)

# Negative exit statuses in `launchctl list` correspond to fatal signals (-signum).
# SIGTERM (-15) is a normal graceful stop; SIGILL/SIGABRT/SIGKILL/SIGBUS/SIGSEGV are crashes.
_CRASH_SIGNALS = {-4, -6, -9, -10, -11}

_BOOTTIME_RE = re.compile(r"sec\s*=\s*(\d+)")
_STORE_PATH_RE = re.compile(r"/nix/store/[0-9a-z]{32}-([^/\s]+)")


def _probe(argv: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess | None:
    """Run a read-only probe command; never raise on missing binaries or timeouts."""
    try:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


# ---- system paths & host info -----------------------------------------------


def current_system(
    current_link: Path = CURRENT_SYSTEM,
    profile: Path = SYSTEM_PROFILE,
) -> Path | None:
    """Resolve the active nix-darwin system store path."""
    for candidate in (current_link, profile):
        try:
            if candidate.exists():
                return candidate.resolve()
        except OSError:
            continue
    return None


def darwin_version(system_path: Path | None = None) -> str | None:
    """Read the nix-darwin generation version string, if present."""
    candidates = (
        [system_path / "darwin-version"]
        if system_path is not None
        else [
            CURRENT_SYSTEM / "darwin-version",
            Path("/etc/static/darwin-version"),
            SYSTEM_PROFILE / "darwin-version",
        ]
    )
    for vp in candidates:
        try:
            if vp.is_file():
                lines = [l.strip() for l in vp.read_text(errors="replace").splitlines() if l.strip()]
                if lines:
                    return lines[0]
        except OSError:
            continue
    return None


def parse_sw_vers(text: str) -> dict[str, str]:
    """Parse `sw_vers` key: value lines."""
    out: dict[str, str] = {}
    key_map = {
        "ProductName": "name",
        "ProductVersion": "version",
        "BuildVersion": "build",
    }
    for line in text.splitlines():
        k, sep, v = line.partition(":")
        if not sep:
            continue
        mapped = key_map.get(k.strip())
        if mapped and v.strip():
            out[mapped] = v.strip()
    return out


def macos_version() -> dict[str, str]:
    """Return macOS name/version/build from `sw_vers`, or {} when unavailable."""
    res = _probe(["sw_vers"], timeout=10.0)
    if not res or res.returncode != 0:
        return {}
    return parse_sw_vers(res.stdout)


def parse_boottime(text: str, *, now: float | None = None) -> int | None:
    """Parse `sysctl -n kern.boottime` output into uptime seconds."""
    m = _BOOTTIME_RE.search(text)
    if not m:
        return None
    boot_sec = int(m.group(1))
    cur = time.time() if now is None else now
    return max(0, int(cur - boot_sec))


def uptime_seconds(*, now: float | None = None) -> int | None:
    """Return macOS uptime in seconds via `sysctl -n kern.boottime`, or None."""
    res = _probe(["sysctl", "-n", "kern.boottime"], timeout=10.0)
    if not res or res.returncode != 0:
        return None
    return parse_boottime(res.stdout, now=now)


def _sysctl(key: str) -> str | None:
    res = _probe(["sysctl", "-n", key], timeout=10.0)
    if not res or res.returncode != 0:
        return None
    val = res.stdout.strip()
    return val or None


def _parse_gpu_profiler(text: str) -> str | None:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Chipset Model:"):
            val = s.split(":", 1)[1].strip()
            if val:
                return val
    return None


def hardware_darwin() -> dict[str, Any]:
    """macOS hardware facts without touching /proc or Linux-only rlimits."""
    uname = os.uname()
    hw: dict[str, Any] = {
        "kernel_running": uname.release,
        "arch": uname.machine,
        "sound_cards": [],
    }
    cpu = _sysctl("machdep.cpu.brand_string")
    if cpu:
        hw["cpu"] = cpu
    threads = _sysctl("hw.logicalcpu")
    if threads and threads.isdigit():
        hw["cpu_threads"] = int(threads)
    mem = _sysctl("hw.memsize")
    if mem and mem.isdigit():
        hw["mem_gib"] = round(int(mem) / 2**30)
    mv = macos_version()
    if mv.get("version"):
        hw["macos_version"] = mv["version"]
    if mv.get("build"):
        hw["macos_build"] = mv["build"]
    up = uptime_seconds()
    if up is not None:
        hw["uptime_seconds"] = up
    if shutil.which("system_profiler"):
        res = _probe(["system_profiler", "SPDisplaysDataType"], timeout=15.0)
        if res and res.returncode == 0:
            gpu = _parse_gpu_profiler(res.stdout)
            if gpu:
                hw["gpu"] = gpu
    return hw


# ---- launchd plist diff (nix-darwin dry-activate equivalent) ----------------


def _plist_program(data: dict[str, Any]) -> str | None:
    prog = data.get("Program")
    if isinstance(prog, str) and prog:
        return prog
    args = data.get("ProgramArguments")
    if isinstance(args, list) and args and isinstance(args[0], str):
        return args[0]
    return None


def plist_entries(system_path: Path) -> dict[str, dict[str, Any]]:
    """Index LaunchDaemons and LaunchAgents plists in a nix-darwin or HM generation."""
    entries: dict[str, dict[str, Any]] = {}
    dirs = (
        ("daemon", system_path / "Library/LaunchDaemons"),
        ("agent", system_path / "Library/LaunchAgents"),
        ("agent", system_path / "home-files/Library/LaunchAgents"),
    )
    for domain, d in dirs:
        if not d.is_dir():
            continue
        try:
            plists = sorted(d.glob("*.plist"))
        except OSError:
            continue
        for p in plists:
            try:
                raw = p.read_bytes()
            except OSError:
                continue
            label = p.stem
            program: str | None = None
            keep_alive: Any = False
            run_at_load = False
            canonical = raw
            try:
                data = plistlib.loads(raw)
                if isinstance(data, dict):
                    if isinstance(data.get("Label"), str) and data["Label"].strip():
                        label = data["Label"].strip()
                    program = _plist_program(data)
                    keep_alive = bool(data.get("KeepAlive", False))
                    run_at_load = bool(data.get("RunAtLoad", False))
                    canonical = plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=True)
            except Exception:
                pass
            digest = hashlib.sha256(canonical).hexdigest()
            entries[label] = {
                "label": label,
                "domain": domain,
                "path": str(p),
                "sha256": digest,
                "program": program,
                "keep_alive": keep_alive,
                "run_at_load": run_at_load,
            }
    return entries


def diff_launchd_plists(current: Path | None, new: Path) -> dict[str, list[str]]:
    """Compare launchd plists between two generations.

    Returns the same shape as NixOS dry_activate (`start`, `stop`, `restart` keys when non-empty)
    so guarded-unit policies and post-activation evidence work identically on nix-darwin.
    """
    old_map = plist_entries(current) if (current and current.exists()) else {}
    new_map = plist_entries(new) if new.exists() else {}

    started = sorted(label for label in new_map if label not in old_map)
    stopped = sorted(label for label in old_map if label not in new_map)
    restarted = sorted(
        label
        for label in (set(old_map) & set(new_map))
        if old_map[label]["sha256"] != new_map[label]["sha256"]
        or old_map[label]["domain"] != new_map[label]["domain"]
    )
    out: dict[str, list[str]] = {}
    if started:
        out["start"] = started
    if stopped:
        out["stop"] = stopped
    if restarted:
        out["restart"] = restarted
    return out


# ---- launchctl live inspection & activation output --------------------------


def parse_launchctl_list(text: str) -> list[dict[str, Any]]:
    """Parse `launchctl list` rows (`PID\\tStatus\\tLabel`)."""
    rows: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        pid_s, status_s, label = parts
        if pid_s == "PID" and status_s == "Status":
            continue
        pid: int | None = None
        if pid_s != "-":
            try:
                pid = int(pid_s)
            except ValueError:
                continue
        try:
            status = int(status_s)
        except ValueError:
            continue
        running = pid is not None
        failed = (not running) and (status > 0 or status in _CRASH_SIGNALS)
        rows.append(
            {
                "pid": pid,
                "status": status,
                "label": label.strip(),
                "running": running,
                "failed": failed,
            }
        )
    return rows


def launchd_snapshot(user: bool = False) -> dict[str, list[str]]:
    """Active, failed, and loaded launchd labels for user or system domain."""
    if user or os.geteuid() == 0:
        argv = ["launchctl", "list"]
    else:
        argv = ["sudo", "-n", "launchctl", "list"]
    res = _probe(argv, timeout=30.0)
    if not res or res.returncode != 0:
        return {"active": [], "failed": [], "loaded": []}
    rows = parse_launchctl_list(res.stdout)
    return {
        "active": sorted({r["label"] for r in rows if r["running"]}),
        "failed": sorted({r["label"] for r in rows if r["failed"]}),
        "loaded": sorted({r["label"] for r in rows}),
    }


def launchd_status_argv(
    label: str,
    user: bool = False,
    uid: int | None = None,
) -> list[str]:
    """Command vector to inspect one launchd service in detail."""
    if user:
        target_uid = os.getuid() if uid is None else uid
        return ["launchctl", "print", "gui/%d/%s" % (target_uid, label)]
    return ["launchctl", "print", "system/%s" % label]


_DARWIN_ACT_RE = re.compile(
    r"(reloading|starting|stopping|unloading|bootstrapping|booting out)\s+"
    r"(?:(?:service|daemon|agent)\s+)?"
    r"(?:(?:system|gui/\d+)\s+)?"
    r"(?:[^\s]*/)?([A-Za-z0-9_.-]+\.[A-Za-z0-9_.-]+?)(?:\.plist)?(?:\s|$|:|,)",
    re.I,
)


def units_from_darwin_activation(text: str) -> dict[str, list[str]]:
    """Extract touched launchd labels from nix-darwin activation output."""
    verb_map = {
        "reloading": "restart",
        "starting": "start",
        "bootstrapping": "start",
        "stopping": "stop",
        "unloading": "stop",
        "booting out": "stop",
    }
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        for m in _DARWIN_ACT_RE.finditer(line):
            verb = verb_map.get(m.group(1).lower())
            label = re.sub(r"\.plist$", "", m.group(2).strip("."), flags=re.I)
            if verb and label and "." in label:
                bucket = out.setdefault(verb, [])
                if label not in bucket:
                    bucket.append(label)
    return out


# ---- networking, timers, logs -----------------------------------------------


def parse_lsof_ports(text: str) -> set[str]:
    """Parse `lsof -nP -iTCP -sTCP:LISTEN -Fn` output into listening port strings."""
    ports: set[str] = set()
    for line in text.splitlines():
        if not line.startswith("n"):
            continue
        endpoint = line[1:].split("->", 1)[0].strip()
        _, sep, port = endpoint.rpartition(":")
        if sep and port.isdigit():
            ports.add(port)
    return ports


def parse_netstat_ports(text: str) -> set[str]:
    """Fallback parser for macOS `netstat -an -p tcp` output."""
    ports: set[str] = set()
    for line in text.splitlines():
        if "LISTEN" not in line:
            continue
        cols = line.split()
        if len(cols) < 4 or not cols[0].startswith("tcp"):
            continue
        local = cols[3]
        # macOS netstat uses dot-separated port: 127.0.0.1.5432 or *.8080 or ::1.3000
        _, sep, port = local.rpartition(".")
        if sep and port.isdigit():
            ports.add(port)
    return ports


def listening_ports_darwin() -> set[str]:
    """Return listening TCP ports on macOS via `lsof` (fallback `netstat`)."""
    res = _probe(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"], timeout=30.0)
    if res and res.returncode == 0 and res.stdout.strip():
        return parse_lsof_ports(res.stdout)
    res2 = _probe(["netstat", "-an", "-p", "tcp"], timeout=30.0)
    if res2 and res2.returncode == 0:
        return parse_netstat_ports(res2.stdout)
    return set()


def parse_route_default(text: str) -> bool:
    """Return True when `route -n get default` or `netstat -rn` shows a default route."""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(("gateway:", "interface:")) or re.match(r"^default\s+", s):
            return True
    return False


def default_route_darwin() -> bool:
    """Check whether macOS currently has a default route."""
    res = _probe(["route", "-n", "get", "default"], timeout=15.0)
    if res and res.returncode == 0 and parse_route_default(res.stdout):
        return True
    res2 = _probe(["netstat", "-rn", "-f", "inet"], timeout=15.0)
    return bool(res2 and res2.returncode == 0 and parse_route_default(res2.stdout))


def parse_lsof_listeners(text: str) -> list[dict[str, Any]]:
    """Parse `lsof -nP -iTCP -sTCP:LISTEN -iUDP -FpPn` into non-loopback listener rows.

    Returns the same row shape as `security.listeners()` (`proto`, `addr`, `port`, `pids`).
    """
    by_sock: dict[tuple[str, str, int], set[int]] = {}
    cur_pid: int | None = None
    cur_proto: str | None = None
    for line in text.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:].strip()
        if tag == "p" and val.isdigit():
            cur_pid = int(val)
            cur_proto = None
        elif tag == "P":
            cur_proto = val.lower()
        elif tag == "n" and cur_pid is not None and cur_proto in ("tcp", "udp"):
            endpoint = val.split("->", 1)[0]
            addr, sep, port_s = endpoint.rpartition(":")
            if not sep or not port_s.isdigit():
                continue
            addr = addr.split("%", 1)[0].strip("[]")
            if addr == "::1" or addr.startswith("127."):
                continue
            if addr == "*":
                addr = "0.0.0.0"
            by_sock.setdefault((cur_proto, addr, int(port_s)), set()).add(cur_pid)
    return [
        {"proto": proto, "addr": addr, "port": port, "pids": sorted(pids)}
        for (proto, addr, port), pids in sorted(by_sock.items())
    ]


def parse_lsof_store_paths(text: str) -> dict[int, set[str]]:
    """Parse `lsof -p <pids> -FpFn` into pid -> Nix store package pnames."""
    out: dict[int, set[str]] = {}
    cur_pid: int | None = None
    for line in text.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:].strip()
        if tag == "p" and val.isdigit():
            cur_pid = int(val)
        elif tag == "n" and cur_pid is not None:
            m = _STORE_PATH_RE.search(val)
            if m:
                store_name = m.group(1)
                ver = re.search(r"-(?=\d)", store_name)
                pname = store_name[: ver.start()] if ver else store_name
                out.setdefault(cur_pid, set()).add(pname)
    return out


def _schedule_summary(data: dict[str, Any]) -> str:
    cal = data.get("StartCalendarInterval")
    if isinstance(cal, dict):
        return "calendar %s" % " ".join("%s=%s" % (k, v) for k, v in sorted(cal.items()))
    if isinstance(cal, list) and cal:
        return "calendar (%d schedule(s))" % len(cal)
    interval = data.get("StartInterval")
    if isinstance(interval, int):
        return "every %ds" % interval
    if data.get("KeepAlive"):
        return "KeepAlive"
    if data.get("RunAtLoad"):
        return "RunAtLoad"
    return "launchd"


def maintenance_jobs_darwin(
    search_dirs: list[tuple[str, Path]] | None = None,
) -> list[dict[str, str]]:
    """Discover launchd jobs matching maintenance patterns (darwin equivalent of systemd timers)."""
    dirs = search_dirs if search_dirs is not None else [
        ("system", Path("/Library/LaunchDaemons")),
        ("system", Path("/Library/LaunchAgents")),
        ("user", Path.home() / "Library/LaunchAgents"),
    ]
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for scope, d in dirs:
        if not d.is_dir():
            continue
        try:
            plists = sorted(d.glob("*.plist"))
        except OSError:
            continue
        for p in plists:
            label = p.stem
            sched = "launchd"
            try:
                data = plistlib.loads(p.read_bytes())
                if isinstance(data, dict):
                    if isinstance(data.get("Label"), str) and data["Label"].strip():
                        label = data["Label"].strip()
                    sched = _schedule_summary(data)
            except Exception:
                pass
            if not MAINTENANCE_JOB_RE.search(label) and not MAINTENANCE_JOB_RE.search(p.name):
                continue
            key = (scope, label)
            if key in seen:
                continue
            seen.add(key)
            out.append({"scope": scope, "timer": label, "raw": ("%s (%s)" % (label, sched))[:140]})
    return out


def logs_since_darwin(since: str, *, timeout: float = 30.0) -> tuple[int, str]:
    """Query macOS unified logging (warnings and above) since `YYYY-MM-DD HH:MM:SS`."""
    res = _probe(
        [
            "log",
            "show",
            "--start",
            since,
            "--style",
            "compact",
            "--predicate",
            "messageType >= 16",
        ],
        timeout=timeout,
    )
    if res is None:
        return 127, "ihc: macOS `log` command unavailable or timed out"
    return res.returncode, (res.stdout.strip() or res.stderr.strip())


# ---- macOS runtime security posture -----------------------------------------


def parse_fdesetup(text: str) -> bool | None:
    """Parse `fdesetup status` -> True (On), False (Off), None (unknown)."""
    low = text.lower()
    if "filevault is on" in low:
        return True
    if "filevault is off" in low:
        return False
    return None


def parse_csrutil(text: str) -> bool | None:
    """Parse `csrutil status` -> True (enabled), False (disabled), None (unknown)."""
    low = text.lower()
    if "status: enabled" in low:
        return True
    if "status: disabled" in low:
        return False
    return None


def parse_socketfilterfw(text: str) -> bool | None:
    """Parse `socketfilterfw --getglobalstate` -> True (enabled), False (disabled), None."""
    low = text.lower()
    if "enabled" in low or "state = 1" in low or "state = 2" in low:
        return True
    if "disabled" in low or "state = 0" in low:
        return False
    return None


def darwin_runtime_security() -> dict[str, Any]:
    """Read-only, non-root macOS host security posture checks (FileVault, SIP, ALF)."""
    raw: dict[str, str] = {}

    fde = _probe(["fdesetup", "status"], timeout=15.0)
    fde_text = ((fde.stdout + "\n" + fde.stderr).strip() if fde else "")
    if fde_text:
        raw["fdesetup"] = fde_text[:200]
    filevault = parse_fdesetup(fde_text) if fde and fde.returncode == 0 else None

    csr = _probe(["csrutil", "status"], timeout=15.0)
    csr_text = ((csr.stdout + "\n" + csr.stderr).strip() if csr else "")
    if csr_text:
        raw["csrutil"] = csr_text[:200]
    sip = parse_csrutil(csr_text) if csr and csr.returncode == 0 else None

    fw = _probe(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=15.0)
    fw_text = ((fw.stdout + "\n" + fw.stderr).strip() if fw else "")
    if fw_text:
        raw["socketfilterfw"] = fw_text[:200]
    firewall = parse_socketfilterfw(fw_text) if fw and fw.returncode == 0 else None

    return {
        "filevault_enabled": filevault,
        "sip_enabled": sip,
        "firewall_enabled": firewall,
        "raw": raw,
    }
