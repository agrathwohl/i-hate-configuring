"""Deterministic system miner. Everything here is evidence with file:line pointers; no LLM involved."""

from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import aesthetics, darwin, docs, fleet, nix, nix_ast, nix_graph, security
from .store import ledger_top

SECRET_PATTERNS = [
    ("assignment", re.compile(r'(api[_-]?key|apikey|password|passwd|token|secret|client_secret)\s*=\s*"([^"]{6,})"', re.I)),
    ("sql-password", re.compile(r"PASSWORD\s+'([^']{3,})'", re.I)),
    ("anthropic-key", re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}")),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("synthetic-key", re.compile(r"\bsyn_[0-9a-f]{16,}")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("slack-token", re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY")),
]
SECRET_FILENAMES = re.compile(r"(password|passwd|secret|token|\.env$|\.key$|\.pem$|credentials)", re.I)
_SECRET_KEY_RE = re.compile(r"(api[_-]?key|apikey|password|passwd|token|secret|client_secret)", re.I)
_SAFE_KEY_RE = re.compile(r"(file|path)", re.I)
_SAFE_VALUE_RE = re.compile(r"(sops|age|\$\{|config\.|environment\.|path|File)")

# option -> (replacement, note). Names still present in a config are lint findings, not errors.
RENAMED_OPTIONS = {
    "hardware.opengl": "hardware.graphics",
    "nix.trustedUsers": "nix.settings.trusted-users",
    "hardware.pulseaudio": "services.pulseaudio",
    "sound.enable": "(removed; use services.pipewire / services.pulseaudio)",
    "services.xserver.displayManager.defaultSession": "services.displayManager.defaultSession",
}

MAINTENANCE_TIMER_RE = re.compile(r"(nix|nixos|upgrade|hm-|home-manager|nh-clean|gc|optimise|fstrim|ihc)", re.I)
# Restarting these classes of units disrupts sessions or state on any host; the host's own list lives in MAINTENANCE.md.
GUARDED_UNIT_PATTERNS = [
    r"display-manager", r"greetd", r"sddm", r"gdm", r"docker", r"podman", r"containerd",
    r"libvirtd", r"postgresql", r"mysql", r"mariadb", r"redis", r"pipewire", r"pulseaudio", r"jack",
]


def _nix_files(root: Path) -> list[Path]:
    if not root or not root.exists():
        return []
    files = []
    for p in sorted(root.rglob("*.nix")):
        if any(part in (".git", "result", "node_modules", ".omc", ".remember") for part in p.parts):
            continue
        files.append(p)
    return files


def reachable(root: Path, entry_names: tuple[str, ...]) -> list[Path]:
    """Files reachable from entry points via AST relative path references (./x.nix, ./dir, dir/default.nix)."""
    if not root or not root.exists():
        return []
    root_res = root.resolve()
    seen: list[Path] = []
    seen_set: set[Path] = set()
    queue = [root_res / n for n in entry_names if (root_res / n).exists()]
    while queue:
        f = queue.pop(0)
        f = f / "default.nix" if f.is_dir() else f
        f = f.resolve()
        if not f.exists() or f in seen_set or f.suffix != ".nix":
            continue
        seen_set.add(f)
        seen.append(f)
        ast = nix_ast.parse_file(f)
        if ast is None:
            continue
        for lit, resolved in nix_ast.extract_path_refs(ast, base_dir=f.parent):
            if lit.kind != "relative":
                continue
            cand = resolved / "default.nix" if resolved.is_dir() else resolved
            if cand.exists() and cand.suffix == ".nix":
                queue.append(cand)
    return seen


def _line_text(path: Path | None, line_no: int) -> str:
    if path is None:
        return ""
    try:
        lines = path.read_text(errors="replace").splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()[:160]
    except OSError:
        pass
    return ""


def _bindings_to_hits(bindings: list[nix_ast.ResolvedBinding]) -> list[dict]:
    seen: set[tuple[str, int]] = set()
    out: list[dict] = []
    for rb in bindings:
        if rb.file is None:
            continue
        key = (str(rb.file), rb.span.line)
        if key in seen:
            continue
        seen.add(key)
        out.append({"file": str(rb.file), "line": rb.span.line, "text": _line_text(rb.file, rb.span.line)})
    out.sort(key=lambda h: (h["file"], h["line"]))
    return out


def _merge_hits(*groups: list[dict]) -> list[dict]:
    seen: set[tuple[str, int]] = set()
    out: list[dict] = []
    for g in groups:
        for h in g:
            key = (h["file"], h["line"])
            if key not in seen:
                seen.add(key)
                out.append(h)
    out.sort(key=lambda h: (h["file"], h["line"]))
    return out


def _enabled(files: list[Path]) -> list[dict]:
    """Enabled options (`*.enable = true`, arbitrarily nested blocks, mkDefault/mkForce/mkIf) via AST."""
    seen: set[tuple[str, str]] = set()
    uniq: list[dict] = []
    for f in files:
        ast = nix_ast.parse_file(f)
        if ast is None:
            continue
        for entry in nix_ast.extract_enabled_options(ast, file=f):
            key = (entry["option"], entry["file"])
            if key not in seen:
                seen.add(key)
                uniq.append(entry)
    return uniq


def _run(argv: list[str], timeout: float = 20) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _version(cmd: str) -> str | None:
    out = _run([cmd, "--version"], timeout=30).strip().splitlines()
    return out[0][:60] if out else None


def agents_available() -> list[dict]:
    home = Path.home()
    table = [
        ("claude", home / ".claude/.credentials.json"),
        ("opencode", home / ".local/share/opencode/auth.json"),
        ("codex", home / ".codex/auth.json"),
    ]
    out = []
    for name, auth in table:
        path = shutil.which(name)
        out.append({
            "name": name,
            "path": path,
            "version": _version(name) if path else None,
            "authed": auth.exists(),
            "auth_file": str(auth),
        })
    return out


def _scan_nix_file_secrets(p: Path) -> list[dict]:
    ast = nix_ast.parse_file(p)
    if ast is None:
        return _scan_text_file_secrets(p)
    findings: list[dict] = []
    seen_lines: set[int] = set()

    # 1. AST binding check: secret-named attribute bound to a static StringLit (excludes comments,
    #    `${...}` interpolations, `config.sops.*`, `age.*`, `*File`/`*Path` bindings structurally).
    for rb in nix_ast.resolve_bindings(ast, file=p, unwrap_mk=False, resolve_let=False):
        if not rb.path:
            continue
        leaf_key = rb.path[-1]
        if not _SECRET_KEY_RE.search(leaf_key) or _SAFE_KEY_RE.search(leaf_key):
            continue
        if not isinstance(rb.value, nix_ast.StringLit):
            continue
        val = nix_ast.as_str(rb.value)
        if val is None or len(val) < 6:
            continue
        if _SAFE_VALUE_RE.search(val):
            continue
        line_no = rb.span.line
        if line_no not in seen_lines:
            seen_lines.add(line_no)
            findings.append({"file": str(p), "line": line_no, "kind": "assignment", "value": "<redacted>"})

    # 2. String literal content scan (catches API tokens, private keys, SQL passwords, and embedded
    #    config assignments inside multiline `''...''` strings while ignoring all Nix comments).
    for node in nix_ast.walk(ast):
        if not isinstance(node, nix_ast.StringLit):
            continue
        for line_no, line_txt in nix_ast.string_lines(node):
            if line_no in seen_lines or not line_txt.strip():
                continue
            for kind, rx in SECRET_PATTERNS:
                if rx.search(line_txt):
                    if kind == "assignment" and _SAFE_VALUE_RE.search(line_txt):
                        continue
                    seen_lines.add(line_no)
                    findings.append({"file": str(p), "line": line_no, "kind": kind, "value": "<redacted>"})
                    break
    findings.sort(key=lambda s: s["line"])
    return findings


def _scan_text_file_secrets(p: Path) -> list[dict]:
    try:
        text = p.read_text(errors="replace")
    except OSError:
        return []
    findings: list[dict] = []
    for i, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for kind, rx in SECRET_PATTERNS:
            if rx.search(line):
                if kind == "assignment" and _SAFE_VALUE_RE.search(line):
                    continue
                findings.append({"file": str(p), "line": i, "kind": kind, "value": "<redacted>"})
                break
    return findings


def secrets_scan(roots: list[Path]) -> list[dict]:
    findings: list[dict] = []
    for root in roots:
        if not root or not root.exists():
            continue
        for p in sorted(root.rglob("*")):
            if not p.is_file() or any(part in (".git", "result", "node_modules", ".omc", ".remember", ".venv") for part in p.parts):
                continue
            if SECRET_FILENAMES.search(p.name) and p.suffix != ".nix":
                findings.append({"file": str(p), "line": 0, "kind": "secret-looking-filename", "value": "<redacted>"})
                continue
            if p.suffix == ".nix":
                findings.extend(_scan_nix_file_secrets(p))
            elif p.suffix in (".toml", ".json", ".yaml", ".yml", ".conf", ".env", ".sh"):
                findings.extend(_scan_text_file_secrets(p))
    return findings


def deprecated_options(files: list[Path]) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple[str, str, int]] = set()
    for opt, repl in RENAMED_OPTIONS.items():
        for rb in nix_ast.find_bindings(files, prefixes=(opt,)):
            if rb.file is None:
                continue
            key = (opt, str(rb.file), rb.span.line)
            if key in seen:
                continue
            seen.add(key)
            out.append({"option": opt, "replacement": repl, "file": str(rb.file), "line": rb.span.line})
    return out


def _list_values(files: list[Path], key: str, *, suffix: str | None = None) -> list[str]:
    bindings = (
        nix_ast.find_bindings(files, suffix=suffix)
        if suffix
        else nix_ast.find_bindings(files, exact=(key,))
    )
    out: list[str] = []
    for rb in bindings:
        for item in nix_ast.as_str_list(rb.value):
            if item not in out:
                out.append(item)
    return out


def _scalar_value(files: list[Path], key: str, *, suffix: str | None = None) -> str | None:
    bindings = (
        nix_ast.find_bindings(files, suffix=suffix)
        if suffix
        else nix_ast.find_bindings(files, exact=(key,))
    )
    for rb in bindings:
        s = nix_ast.as_str(rb.value)
        if s is not None:
            return s
        i = nix_ast.as_int(rb.value)
        if i is not None:
            return str(i)
        b = nix_ast.as_bool(rb.value)
        if b is not None:
            return "true" if b else "false"
    return None


def git_state(path: Path | None) -> dict:
    if not path or not path.exists():
        return {"exists": False}
    inside = _run(["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"]).strip() == "true"
    if not inside:
        return {"exists": True, "git": False}
    dirty = [l for l in _run(["git", "-C", str(path), "status", "--porcelain"]).splitlines() if l.strip()]
    head = _run(["git", "-C", str(path), "log", "-1", "--format=%h %ad %s", "--date=short"]).strip()
    remote = _run(["git", "-C", str(path), "remote", "-v"]).strip().splitlines()
    return {"exists": True, "git": True, "dirty": len(dirty), "head": head, "remote": remote[0] if remote else None}


def disk() -> dict:
    out: dict = {}
    is_darwin = sys.platform == "darwin"
    mounts = (("root", "/"), ("nix_store", "/nix/store")) if is_darwin else (("root", "/"), ("boot", "/boot"), ("nix_store", "/nix/store"))
    for name, p in mounts:
        try:
            u = shutil.disk_usage(p)
            out[name] = {
                "path": p,
                "total_gib": round(u.total / 2**30, 1),
                "free_gib": round(u.free / 2**30, 2),
                "used_pct": round(100 * (u.total - u.free) / u.total),
            }
        except OSError:
            pass
    if not is_darwin:
        cur = nix.current_system()
        if cur:
            need = 0
            for f in ("kernel", "initrd"):
                try:
                    need += os.stat(cur / f, follow_symlinks=True).st_size
                except OSError:
                    pass
            if need > 0:
                out["boot_need_mib"] = round(need / 2**20, 1)
    return out


def boot_entries() -> int | None:
    """Count of bootloader entries on Linux; None on macOS where /boot/loader/entries does not exist."""
    if sys.platform == "darwin":
        return None
    d = Path("/boot/loader/entries")
    if os.access(d, os.R_OK):
        return len(list(d.glob("*.conf")))
    out = _run(["sudo", "-n", "ls", str(d)], timeout=15)
    return len([l for l in out.splitlines() if l.endswith(".conf")]) if out else None


def timers() -> list[dict]:
    if sys.platform == "darwin":
        return darwin.maintenance_jobs_darwin()
    out = []
    for scope in ("--system", "--user"):
        text = _run(["systemctl", scope, "list-timers", "--all", "--no-pager", "--no-legend"])
        for line in text.splitlines():
            if MAINTENANCE_TIMER_RE.search(line):
                cols = line.split()
                unit = next((c for c in cols if c.endswith(".timer")), None)
                if unit:
                    out.append({"scope": scope.lstrip("-"), "timer": unit, "raw": " ".join(cols)[:140]})
    return out


def failed_units() -> dict:
    if sys.platform == "darwin":
        return {
            "system": darwin.launchd_snapshot(user=False)["failed"],
            "user": darwin.launchd_snapshot(user=True)["failed"],
        }
    return {
        "system": [l.split()[0] for l in _run(["systemctl", "--failed", "--no-legend", "--no-pager", "--plain"]).splitlines() if l.strip()],
        "user": [l.split()[0] for l in _run(["systemctl", "--user", "--failed", "--no-legend", "--no-pager", "--plain"]).splitlines() if l.strip()],
    }


def hardware() -> dict:
    if sys.platform == "darwin":
        return darwin.hardware_darwin()
    hw: dict = {}
    hw["kernel_running"] = os.uname().release
    try:
        cpu = Path("/proc/cpuinfo").read_text()
        m = re.search(r"model name\s*:\s*(.+)", cpu)
        hw["cpu"] = m.group(1).strip() if m else None
        hw["cpu_threads"] = cpu.count("processor\t:")
        mem = re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text())
        hw["mem_gib"] = round(int(mem.group(1)) / 2**20) if mem else None
    except OSError:
        pass
    try:
        hw["sound_cards"] = [l.strip() for l in Path("/proc/asound/cards").read_text().splitlines() if re.match(r"\s*\d+\s*\[", l)]
    except OSError:
        hw["sound_cards"] = []
    if shutil.which("nvidia-smi"):
        hw["gpu"] = _run(["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"]).strip() or None
    if not hw.get("gpu") and shutil.which("lspci"):
        hw["gpu"] = next((l.split(":", 2)[-1].strip() for l in _run(["lspci"]).splitlines() if re.search(r"VGA|3D|Display", l)), None)
    try:
        rtprio = getattr(resource, "RLIMIT_RTPRIO", None)
        if rtprio is not None:
            hw["rtprio_limit"] = resource.getrlimit(rtprio)[1]
        memlock = getattr(resource, "RLIMIT_MEMLOCK", None)
        if memlock is not None:
            ml = resource.getrlimit(memlock)[1]
            hw["memlock_limit"] = "unlimited" if ml == resource.RLIM_INFINITY else ml
    except (ValueError, OSError):
        pass
    return hw


def drift(cfg: nix.Config) -> dict:
    """Imperative residue Nix does not manage: files where store symlinks are expected, HM backup collisions, profile packages."""
    out: dict = {"etc_files_not_from_store": [], "hm_backup_collisions": [], "user_profile_packages": []}
    cur = nix.current_system()
    if cur and (cur / "etc").exists():
        for p in sorted((cur / "etc").rglob("*")):
            if not (p.is_symlink() or p.is_file()):
                continue
            live = Path("/etc") / p.relative_to(cur / "etc")
            try:
                if live.exists() and not live.is_symlink() and live.is_file():
                    if live.read_bytes() != p.resolve().read_bytes():
                        out["etc_files_not_from_store"].append(str(live))
            except OSError:
                pass
            if len(out["etc_files_not_from_store"]) >= 50:
                break
    home = Path.home()
    exts = ["ihc-bak"] + list(cfg_backup_exts(cfg))
    for ext in exts:
        for p in list(home.glob("*." + ext)) + list(home.glob(".config/*." + ext)) + list(home.glob(".config/*/*." + ext)):
            sibling = p.with_name(p.name[: -len(ext) - 1])
            try:
                if sibling.is_symlink() and "/nix/store/" in str(sibling.resolve()):
                    out["hm_backup_collisions"].append(str(p))
            except OSError:
                pass
    res = _run(["nix-env", "-q"], timeout=60)
    out["user_profile_packages"] = [l.strip() for l in res.splitlines() if l.strip()][:50]
    return out


def cfg_backup_exts(cfg: nix.Config) -> set[str]:
    """home-manager backup extensions configured in the trees (home-manager.backupFileExtension)."""
    exts: set[str] = set()
    for root in cfg.config_repos:
        for rb in nix_ast.find_bindings(_nix_files(root), suffix="backupFileExtension"):
            val = nix_ast.as_str(rb.value)
            if val:
                exts.add(val)
    return exts


def fingerprint(facts: dict) -> str:
    """Stable digest of what would change the docs: inputs, enabled options, kernel/audio/gpu settings, hardware, drift."""
    keys = {
        "inputs": sorted(i["name"] for i in facts.get("inputs", [])),
        "enabled": sorted(e["option"] for scope in facts.get("enabled", {}).values() for e in scope),
        "kernel": facts.get("kernel", {}).get("params"),
        "hw": {k: v for k, v in facts.get("runtime", {}).get("hardware", {}).items() if k in ("cpu", "gpu", "sound_cards", "kernel_running")},
        "drift": facts.get("runtime", {}).get("drift"),
        "unused_inputs": facts.get("unused_inputs"),
        "theming": [(h["file"], h["line"]) for h in facts.get("theming", [])][:50],
        "secrets": [(s["file"], s["line"]) for s in facts.get("secrets", [])],
        "deprecated": [(d["option"], d["file"], d["line"]) for d in facts.get("deprecated_options", [])],
        "aesthetics": {
            "frameworks": sorted(k for k, v in facts.get("aesthetics", {}).get("frameworks", {}).items() if v),
            "profiles": [p["name"] for p in facts.get("aesthetics", {}).get("profiles", [])],
            "surfaces": {s["label"]: s["verdict"] for s in facts.get("aesthetics", {}).get("surfaces", [])},
        },
        "security": sorted((f["id"], f["file"], f["line"]) for f in facts.get("security", {}).get("findings", []) if f.get("source") != "eval"),
    }
    return hashlib.sha256(json.dumps(keys, sort_keys=True, default=str).encode()).hexdigest()[:16]


def unused_inputs(
    flake_text: str,
    names: list[str],
    *,
    flake_dir: Path | None = None,
    files: list[Path] | None = None,
    lock_data: dict | None = None,
) -> list[str]:
    """Inputs declared in flake.nix that are genuinely unused across outputs, reachable modules,
    and transitive `follows` edges (via `nix_graph.input_dependency_graph`)."""
    return nix_graph.unused_inputs(
        flake_dir,
        files or (),
        flake_text=flake_text,
        input_names=names,
        lock_data=lock_data,
    )


def config_assets(roots: list[Path], min_mb: float = 1.0) -> list[dict]:
    """Non-Nix files the configuration references by name (images, fonts, sounds...) via AST PathLit/StringLit."""
    asset_exts = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".svg", ".ttf", ".otf", ".wav", ".ogg", ".mp3", ".flac")
    out = []
    for root in roots:
        if not root or not root.exists():
            continue
        referenced_chunks: list[str] = []
        for nf in _nix_files(root):
            ast = nix_ast.parse_file(nf)
            if ast is None:
                continue
            for node in nix_ast.walk(ast):
                if isinstance(node, nix_ast.PathLit):
                    referenced_chunks.append(node.raw)
                elif isinstance(node, nix_ast.StringLit):
                    for part in node.parts:
                        if isinstance(part, str):
                            referenced_chunks.append(part)
        joined = "\n".join(referenced_chunks)
        for p in sorted(root.rglob("*")):
            if p.is_file() and p.suffix.lower() in asset_exts and p.name in joined:
                out.append({
                    "file": str(p),
                    "mb": round(p.stat().st_size / 2**20, 1),
                    "tracked": _run(["git", "-C", str(root), "ls-files", "--error-unmatch", str(p)]).strip() != "",
                })
    return out


def _hardware_edits(sys_files: list[Path]) -> list[dict]:
    hw_files = [f for f in sys_files if f.name == "hardware-configuration.nix"]
    if not hw_files:
        return []
    hits = _merge_hits(
        _bindings_to_hits(
            nix_ast.find_bindings(
                hw_files,
                prefixes=("boot.kernelParams", "systemd", "boot.enableEmergencyMode", "systemd.sleep"),
                suffix="enableEmergencyMode",
            )
        ),
        nix_ast.find_semantic_hits(
            hw_files,
            attr_names=("watchdog", "enableEmergencyMode"),
            string_substrings=("/mnt/",),
        ),
    )
    # Also catch `fileSystems."/mnt/..."` where `/mnt/` is inside an attribute segment name
    extra: list[dict] = []
    for f in hw_files:
        ast = nix_ast.parse_file(f)
        if ast is None:
            continue
        for rb in nix_ast.resolve_bindings(ast, file=f, unwrap_mk=True, resolve_let=True):
            if any("/mnt/" in seg or "watchdog" in seg for seg in rb.path):
                extra.append({"file": str(f), "line": rb.span.line, "text": _line_text(f, rb.span.line)})
    return _merge_hits(hits, extra)


def _realtime_hits(sys_files: list[Path]) -> list[dict]:
    rt_bindings = [
        rb for rb in nix_ast.find_bindings(sys_files, suffix="kernel.realtime")
        if nix_ast.as_bool(rb.value) is True
    ]
    extra: list[dict] = []
    rt_ident_re = re.compile(r"linuxPackages(?:_[a-z0-9]+)?_rt\b|linux_rt|-rt\d")
    for f in sys_files:
        ast = nix_ast.parse_file(f)
        if ast is None:
            continue
        for node in nix_ast.walk(ast):
            if isinstance(node, nix_ast.Ident) and rt_ident_re.search(node.name):
                extra.append({"file": str(f), "line": node.span.line, "text": _line_text(f, node.span.line)})
            elif isinstance(node, nix_ast.Select):
                names = node.path.static_names() or ()
                if any(rt_ident_re.search(n) for n in names):
                    extra.append({"file": str(f), "line": node.span.line, "text": _line_text(f, node.span.line)})
            elif isinstance(node, nix_ast.StringLit):
                for ln, txt in nix_ast.string_lines(node):
                    if rt_ident_re.search(txt):
                        extra.append({"file": str(f), "line": ln, "text": _line_text(f, ln)})
    return _merge_hits(_bindings_to_hits(rt_bindings), extra)


def _true_bindings_hits(files: list[Path], *, exact: tuple[str, ...] = (), suffix: str | None = None) -> list[dict]:
    found = [
        rb for rb in nix_ast.find_bindings(files, exact=exact, suffix=suffix)
        if nix_ast.as_bool(rb.value) is True
    ]
    return _bindings_to_hits(found)


def _no_sleep_hits(sys_files: list[Path]) -> list[dict]:
    target_disables = [
        rb for rb in nix_ast.find_bindings(
            sys_files,
            exact=(
                "systemd.targets.sleep.enable",
                "systemd.targets.suspend.enable",
                "systemd.targets.hibernate.enable",
                "systemd.targets.hybrid-sleep.enable",
            ),
        )
        if nix_ast.as_bool(rb.value) is False
    ]
    return _merge_hits(
        _bindings_to_hits(target_disables),
        nix_ast.find_semantic_hits(
            sys_files,
            attr_names=("AllowSuspend", "AllowHibernation"),
            string_substrings=("AllowSuspend", "AllowHibernation"),
        ),
    )


def _notifier_info(cfg: nix.Config) -> dict:
    if cfg.platform == "darwin" or sys.platform == "darwin":
        return {"osascript": shutil.which("osascript"), "daemon": "NotificationCenter"}
    return {
        "notify_send": shutil.which("notify-send"),
        "daemon": _run(["pgrep", "-l", "-x", "mako|dunst|swaync|fnott|hyprpanel"]).strip()
        or _run(["pgrep", "-lf", "mako|dunst|swaync"]).strip()[:60]
        or None,
    }


def mine(cfg: nix.Config, runtime: bool = True) -> dict:
    all_sys = _nix_files(cfg.flake_dir)
    sys_files = reachable(cfg.flake_dir, ("flake.nix", "configuration.nix", "darwin-configuration.nix"))
    all_hm = _nix_files(cfg.hm_dir) if cfg.hm_dir and cfg.hm_dir != cfg.flake_dir else []
    hm_files = reachable(cfg.hm_dir, ("home.nix", "flake.nix")) if all_hm else []
    all_files = sys_files + hm_files
    flake_nix = cfg.flake_dir / "flake.nix"
    flake_text = flake_nix.read_text(errors="replace") if flake_nix.exists() else ""
    locked_inputs = nix.lock_inputs(cfg.flake_dir)

    facts: dict = {
        "mined_at": nix.datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": cfg.hostname,
        "user": cfg.user,
        "platform": cfg.platform,
        "config": {
            "flake_dir": str(cfg.flake_dir),
            "host_attr": cfg.host_attr,
            "hm_attr": cfg.hm_attr,
            "hm_dir": str(cfg.hm_dir) if cfg.hm_dir else None,
            "impure": cfg.impure,
            "impure_reasons": cfg.impure_reasons,
            "nix_args": cfg.nix_args(),
            "state_version": _scalar_value(sys_files, "system.stateVersion"),
            "hm_state_version": _scalar_value(all_files, "home.stateVersion"),
            "git": {str(r): git_state(r) for r in cfg.config_repos},
            "files": {
                "system": len(sys_files),
                "hm": len(hm_files),
                "system_unreachable": len(all_sys) - len(sys_files),
                "hm_unreachable": len(all_hm) - len(hm_files),
            },
        },
        "inputs": [i.__dict__ for i in locked_inputs],
        "kernel": {
            "configured_packages": _bindings_to_hits(
                nix_ast.find_bindings(sys_files, exact=("boot.kernelPackages",), suffix="kernel.packages")
            ),
            "preempt_rt": nix_ast.find_semantic_hits(
                sys_files,
                attr_names=("PREEMPT_RT",),
                string_substrings=("PREEMPT_RT",),
            ),
            "realtime": _realtime_hits(sys_files),
            "params": _list_values(sys_files, "boot.kernelParams"),
            "sysctl_rt": nix_ast.find_semantic_hits(
                sys_files,
                attr_names=("kernel.sched_rt_runtime_us", "vm.dirty_ratio", "vm.vfs_cache_pressure"),
                string_substrings=("sched_rt_runtime_us", "vm.dirty_ratio", "vm.vfs_cache_pressure"),
            ),
            "blacklisted_modules": _list_values(sys_files, "boot.blacklistedKernelModules"),
        },
        "audio": {
            "tuning": _bindings_to_hits(
                nix_ast.find_bindings(
                    sys_files,
                    prefixes=("musnix", "services.jack", "security.rtkit", "hardware.ksm", "boot.kernel.sysctl.kernel.sched_rt_runtime_us"),
                )
            ),
            "jack_args": _list_values(sys_files, "services.jack.jackd.extraOptions", suffix="extraOptions"),
            "jack_enabled": _merge_hits(
                _true_bindings_hits(sys_files, exact=("services.jack.jackd.enable",), suffix="jackd.enable"),
                _bindings_to_hits(nix_ast.find_bindings(sys_files, exact=("services.jack.jackd",))),
            ),
            "irq_priorities": nix_ast.find_semantic_hits(
                sys_files,
                attr_prefixes=("musnix.rtirq",),
                attr_names=("rtirq", "nameList", "highList"),
                string_substrings=("threadirqs",),
            ),
            "rtkit": _true_bindings_hits(sys_files, exact=("security.rtkit.enable",)),
            "pipewire": _bindings_to_hits(
                [rb for rb in nix_ast.find_bindings(sys_files, prefixes=("services.pipewire",)) if rb.path[-1] == "enable"]
            ),
            "pulseaudio": _true_bindings_hits(
                sys_files,
                exact=("hardware.pulseaudio.enable", "services.pulseaudio.enable"),
                suffix="pulseaudio.enable",
            ),
            "soundcard_pci": _scalar_value(sys_files, "musnix.soundcardPciId", suffix="soundcardPciId"),
            "no_sleep": _no_sleep_hits(sys_files),
            "cpu_governor": _merge_hits(
                _bindings_to_hits(nix_ast.find_bindings(sys_files, suffix="cpuFreqGovernor")),
                nix_ast.find_semantic_hits(sys_files, string_substrings=("cpufreq.default_governor",)),
            ),
            "hm_audio_modules": [str(f) for f in hm_files if "/audio/" in str(f)],
        },
        "gpu": {
            "video_drivers": _list_values(sys_files, "services.xserver.videoDrivers"),
            "nvidia": _bindings_to_hits(nix_ast.find_bindings(sys_files, prefixes=("hardware.nvidia",))),
            "cuda": _merge_hits(
                _bindings_to_hits(nix_ast.find_bindings(all_files, suffix="cudaSupport")),
                nix_ast.find_semantic_hits(
                    all_files,
                    idents=("cuda", "cudaPackages"),
                    attr_names=("cuda", "cudaSupport"),
                    string_substrings=("cuda",),
                ),
            ),
        },
        "enabled": {"system": _enabled(sys_files), "hm": _enabled(hm_files)},
        "ai": nix_ast.find_semantic_hits(
            all_files,
            attr_prefixes=("services.ollama", "services.open-webui"),
            idents=(
                "ollama", "llama", "llama-cpp", "open-webui", "lmstudio", "vllm", "comfyui",
                "whisper", "cuda", "rocm", "claude-code", "codex", "opencode", "copilot", "aider", "agent",
            ),
            attr_names=(
                "ollama", "llama", "open-webui", "lmstudio", "vllm", "comfyui",
                "whisper", "cuda", "rocm", "claude-code", "codex", "opencode", "copilot", "aider", "agent",
            ),
            string_substrings=("ollama", "claude-code", "open-webui", "comfyui", "vllm", "whisper"),
        ),
        "maintenance": {
            "auto_upgrade": _bindings_to_hits(nix_ast.find_bindings(sys_files, exact=("system.autoUpgrade.enable",))),
            "gc": _bindings_to_hits(
                nix_ast.find_bindings(
                    sys_files,
                    prefixes=("nix.gc", "programs.nh.clean", "nh.clean", "nix.optimise"),
                    exact=("nix.settings.auto-optimise-store",),
                    suffix="autoExpire",
                )
            ),
            "boot_limit": _scalar_value(sys_files, "boot.loader.systemd-boot.configurationLimit"),
            "nightly_jobs": [str(f) for f in hm_files + sys_files if re.search(r"(nightly|auto-?update|autoupgrade)", f.name, re.I)],
            "timers": timers() if runtime else [],
            "cron": _bindings_to_hits(
                nix_ast.find_bindings(sys_files, exact=("services.cron.enable", "services.cron.systemCronJobs"), suffix="systemCronJobs")
            ),
        },
        "privacy": nix_ast.find_semantic_hits(
            all_files,
            attr_prefixes=("sops", "age", "services.searx", "services.tor"),
            idents=("tor", "tor-browser", "sops", "agenix", "searx"),
            attr_names=("DO_NOT_TRACK", "TELEMETRY", "NO_ANALYTICS", "telemetry_disabled", "enable_metrics", "sops", "agenix", "privacy", "searx", "tor"),
            string_substrings=("DO_NOT_TRACK", "NO_ANALYTICS"),
        ),
        "network": nix_ast.find_semantic_hits(
            sys_files,
            attr_prefixes=("services.tailscale", "services.openssh", "programs.mosh", "networking.networkmanager", "networking.firewall", "networking.hosts", "networking.extraHosts"),
            idents=("tailscale", "openssh", "mosh", "networkmanager"),
            attr_names=("tailscale", "openssh", "mosh", "networkmanager", "firewall", "hosts", "extraHosts"),
        ),
        "hardware_edits": _hardware_edits(sys_files),
        "theming": nix_ast.find_semantic_hits(
            all_files,
            attr_prefixes=("stylix", "catppuccin"),
            attr_names=("stylix", "base16", "base16Scheme", "polarity", "colorScheme", "colorscheme", "palette", "wallpaper", "image", "accentColor", "profileName", "profiles"),
        ),
        "unused_inputs": unused_inputs(
            flake_text,
            [i.name for i in locked_inputs],
            flake_dir=cfg.flake_dir,
            files=all_files,
        ),
        "config_assets": config_assets([cfg.flake_dir] + ([cfg.hm_dir] if cfg.hm_dir and cfg.hm_dir != cfg.flake_dir else [])),
        "deprecated_options": deprecated_options(all_files),
        "secrets": secrets_scan([cfg.flake_dir] + ([cfg.hm_dir] if cfg.hm_dir and cfg.hm_dir != cfg.flake_dir else [])),
        "dead_files": {
            "system": [str(f) for f in all_sys if f.resolve() not in {p.resolve() for p in sys_files}],
            "hm": [str(f) for f in all_hm if f.resolve() not in {p.resolve() for p in hm_files}],
        },
    }

    # Darwin-specific configuration facts (launchd / homebrew) when on darwin or present in sources
    launchd_hits = _bindings_to_hits(nix_ast.find_bindings(sys_files, prefixes=("launchd",)))
    homebrew_hits = _bindings_to_hits(nix_ast.find_bindings(sys_files, prefixes=("homebrew",)))
    if cfg.platform == "darwin" or launchd_hits or homebrew_hits:
        facts["darwin"] = {
            "launchd": launchd_hits,
            "homebrew": homebrew_hits,
        }

    # Fleet metadata when multiple targets or fleet mode are configured
    resolved = cfg.resolved_targets() if hasattr(cfg, "resolved_targets") else []
    if getattr(cfg, "fleet_mode", False) or len(resolved) > 1:
        facts["fleet"] = {
            "fleet_mode": bool(getattr(cfg, "fleet_mode", False)),
            "local_system": getattr(cfg, "local_system", None) or fleet.local_system(),
            "targets": [t.as_dict() for t in resolved],
        }

    rules = docs.host_rules(cfg.docs_dir)
    env_guard = [u.strip() for u in os.environ.get("IHC_GUARDED_UNITS", "").split(",") if u.strip()]
    facts["host_rules"] = rules
    facts["guarded_units"] = sorted(set(rules["guarded_units"] + env_guard))
    facts["guarded_unit_patterns"] = (
        GUARDED_UNIT_PATTERNS + darwin.DARWIN_GUARDED_PATTERNS
        if cfg.platform == "darwin"
        else GUARDED_UNIT_PATTERNS
    )

    if runtime:
        cur = nix.current_system()
        sys_gens = nix.generations(cfg.system_profile)
        hm_gens = nix.generations(cfg.hm_profile)
        lock_nixpkgs = next((i for i in facts["inputs"] if i["name"] == "nixpkgs"), None)
        running_date = nix.store_path_date(cur) if cur else None
        lock_date = (
            datetime.strptime(lock_nixpkgs["last_modified"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if lock_nixpkgs and lock_nixpkgs.get("last_modified")
            else None
        )
        facts["runtime"] = {
            "current_system": str(cur) if cur else None,
            "running_nixpkgs_date": running_date.strftime("%Y-%m-%d") if running_date else None,
            "lock_nixpkgs_date": lock_date.strftime("%Y-%m-%d") if lock_date else None,
            "drift_days": (lock_date - running_date).days if (lock_date and running_date) else None,
            "system_generations": len(sys_gens),
            "hm_generations": len(hm_gens),
            "last_system_switch": datetime.fromtimestamp(cfg.system_profile.lstat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M") if cfg.system_profile.exists() else None,
            "last_hm_switch": datetime.fromtimestamp(cfg.hm_profile.lstat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M") if cfg.hm_profile.exists() else None,
            "boot_entries": boot_entries(),
            "build_ledger": ledger_top(5),
            "disk": disk(),
            "hardware": hardware(),
            "failed_units": failed_units(),
            "agents": agents_available(),
            "api_keys_in_env": [k for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY") if os.environ.get(k)],
            "notifier": _notifier_info(cfg),
            "local_inputs": {i["name"]: git_state(Path(i["ref"].replace("file://", ""))) for i in facts["inputs"] if i["local"]},
            "drift": drift(cfg),
        }
    gen = cfg.hm_profile.resolve() if runtime and cfg.hm_profile.exists() else None
    facts["aesthetics"] = aesthetics.report(cfg, facts, generation=gen)
    facts["security"] = security.report(cfg, facts, do_probe=False)
    if runtime:
        facts["fingerprint"] = fingerprint(facts)
    return facts


def summary_lines(facts: dict) -> list[str]:
    """Short human summary used by `ihc status` and agent prompts."""
    rt = facts.get("runtime", {})
    lines = [
        "host=%s platform=%s flake=%s host_attr=%s hm_attr=%s" % (
            facts["host"], facts["platform"], facts["config"]["flake_dir"],
            facts["config"]["host_attr"], facts["config"]["hm_attr"],
        ),
        "impure=%s nix_args=%s" % (facts["config"]["impure"], " ".join(facts["config"]["nix_args"])),
    ]
    fl = facts.get("fleet")
    if fl and fl.get("targets"):
        t_parts = [
            "%s(%s%s)" % (t["id"], t["capability"], (",%s" % t["system"]) if t.get("system") else "")
            for t in fl["targets"]
        ]
        lines.append("fleet: %d target(s) [%s]" % (len(t_parts), ", ".join(t_parts)))
    if rt:
        d = rt.get("disk", {})
        if "boot" in d:
            disk_line = "disk free: / %s GiB, /boot %s GiB (need ~%s MiB per generation), failed units: %s" % (
                d.get("root", {}).get("free_gib"),
                d.get("boot", {}).get("free_gib"),
                d.get("boot_need_mib"),
                rt.get("failed_units"),
            )
        else:
            disk_line = "disk free: / %s GiB, /nix/store %s GiB, failed units: %s" % (
                d.get("root", {}).get("free_gib"),
                d.get("nix_store", {}).get("free_gib"),
                rt.get("failed_units"),
            )
        lines += [
            "running nixpkgs %s, lock nixpkgs %s, drift %s days; generations system=%s hm=%s" % (
                rt.get("running_nixpkgs_date"), rt.get("lock_nixpkgs_date"),
                rt.get("drift_days"), rt.get("system_generations"), rt.get("hm_generations"),
            ),
            disk_line,
            "agents: " + ", ".join(
                "%s(%s%s)" % (a["name"], "authed" if a["authed"] else "no-auth", "" if a["path"] else ",missing")
                for a in rt.get("agents", [])
            ),
        ]
    if rt.get("build_ledger"):
        lines.append("built from source lately (no configured binary cache had them): " + ", ".join("%s %d min" % (n, secs // 60) for n, secs in rt["build_ledger"]))
    if facts.get("secrets"):
        lines.append("secrets in config: %d finding(s), e.g. %s:%s" % (len(facts["secrets"]), facts["secrets"][0]["file"], facts["secrets"][0]["line"]))
    if facts.get("deprecated_options"):
        lines.append("deprecated options: %d" % len(facts["deprecated_options"]))
    dr = rt.get("drift", {})
    if dr and any(dr.values()):
        lines.append("drift: %d /etc files not from the store, %d home-manager backup collisions, %d imperative profile packages" % (
            len(dr.get("etc_files_not_from_store", [])),
            len(dr.get("hm_backup_collisions", [])),
            len(dr.get("user_profile_packages", [])),
        ))
    if facts.get("unused_inputs"):
        lines.append("unused flake inputs: " + ", ".join(facts["unused_inputs"]))
    assets = facts.get("config_assets", [])
    if assets:
        lines.append("config assets: %d files, %.0f MB, %d not tracked by git" % (
            len(assets), sum(a["mb"] for a in assets), sum(1 for a in assets if not a["tracked"]),
        ))
    lines += (facts.get("aesthetics", {}).get("summary", []) or [])[:2]
    lines += (facts.get("security", {}).get("summary", []) or [])[:2]
    hr = facts.get("host_rules", {})
    lines.append("host rules from MAINTENANCE.md: %d guarded units, %d health probes, %d busy checks" % (
        len(facts.get("guarded_units", [])), len(hr.get("health_probes", {})), len(hr.get("busy_checks", {})),
    ))
    return lines


def to_json(facts: dict) -> str:
    return json.dumps(facts, indent=2, default=str)
