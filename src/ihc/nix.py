"""Discovery of the flake, host, home-manager, fleet targets, platform commands, and lock inputs."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from . import darwin, fleet as fleet_mod, nix_ast, nix_graph

ROOT_CHANNELS = "/nix/var/nix/profiles/per-user/root/channels"

# Re-exported from fleet.py so callers can import from ihc.nix without cycles.
local_system = fleet_mod.local_system
extra_platforms = fleet_mod.extra_platforms


@dataclass
class Input:
    name: str
    type: str
    ref: str  # owner/repo, path, or url
    rev: str | None
    last_modified: str | None  # ISO date
    local: bool  # path: / git+file: — user-controlled checkout
    pinned: bool  # url pins a commit on purpose
    url: str | None = None


@dataclass
class Config:
    platform: str  # nixos | darwin | hm-only
    flake_dir: Path
    host_attr: str | None
    hm_attr: str | None
    hm_dir: Path | None
    impure: bool
    impure_reasons: list[str]
    nix_path_extra: list[str]  # e.g. nixos-config=/etc/nixos/configuration.nix
    hostname: str
    user: str
    docs_dir: Path
    targets: list[fleet_mod.Target] = field(default_factory=list)
    fleet_mode: bool = False
    local_system: str | None = None

    # ---- attribute paths -------------------------------------------------
    @property
    def system_attr(self) -> str | None:
        if self.platform == "nixos" and self.host_attr:
            return "%s#nixosConfigurations.%s.config.system.build.toplevel" % (
                self.flake_dir,
                nix_ast.quote_attr(self.host_attr),
            )
        if self.platform == "darwin" and self.host_attr:
            return "%s#darwinConfigurations.%s.system" % (
                self.flake_dir,
                nix_ast.quote_attr(self.host_attr),
            )
        return None

    @property
    def hm_attr_path(self) -> str | None:
        if not self.hm_attr:
            return None
        return "%s#homeConfigurations.%s.activationPackage" % (
            self.flake_dir,
            nix_ast.quote_attr(self.hm_attr),
        )

    @property
    def system_profile(self) -> Path:
        return darwin.SYSTEM_PROFILE

    @property
    def hm_profile(self) -> Path:
        xdg = Path(os.environ.get("XDG_STATE_HOME", "~/.local/state")).expanduser() / "nix/profiles/home-manager"
        if xdg.exists():
            return xdg
        return Path("/nix/var/nix/profiles/per-user/%s/home-manager" % self.user)

    @property
    def config_repos(self) -> list[Path]:
        repos = [self.flake_dir]
        if self.hm_dir and self.hm_dir.resolve() != self.flake_dir.resolve() and not str(self.hm_dir.resolve()).startswith(str(self.flake_dir.resolve()) + "/"):
            repos.append(self.hm_dir)
        return repos

    def resolved_targets(self, target_filter: str = "all") -> list[fleet_mod.Target]:
        """Return selected fleet targets, synthesizing local targets from legacy fields when empty."""
        if self.targets:
            return fleet_mod._filter_by_target_kind(self.targets, target_filter)
        synthesized: list[fleet_mod.Target] = []
        if self.platform in ("nixos", "darwin") and self.host_attr:
            synthesized.append(
                fleet_mod.Target(
                    name=self.host_attr,
                    kind=self.platform,  # type: ignore[arg-type]
                    flake_dir=self.flake_dir,
                    system=self.local_system,
                    local=True,
                    capability="activate",
                    profile=self.system_profile,
                    docs_dir=self.docs_dir,
                )
            )
        if self.hm_attr:
            synthesized.append(
                fleet_mod.Target(
                    name=self.hm_attr,
                    kind="home-manager",
                    flake_dir=self.flake_dir,
                    system=self.local_system,
                    local=True,
                    capability="activate",
                    profile=self.hm_profile,
                    docs_dir=self.docs_dir,
                )
            )
        return fleet_mod._filter_by_target_kind(synthesized, target_filter)

    def nix_args(self) -> list[str]:
        args = ["--impure"] if self.impure else []
        for entry in self.nix_path_extra:
            args += ["-I", entry]
        return args

    def env(self) -> dict:
        env = dict(os.environ)
        parts = [p for p in env.get("NIX_PATH", "").split(":") if p]
        if not parts:
            parts = ["nixpkgs=flake:nixpkgs", str(Path("~/.nix-defexpr/channels").expanduser()), ROOT_CHANNELS]
        for entry in self.nix_path_extra:
            if entry not in parts:
                parts.insert(0, entry)
        if ROOT_CHANNELS not in parts and Path(ROOT_CHANNELS).exists():
            parts.append(ROOT_CHANNELS)
        env["NIX_PATH"] = ":".join(parts)
        return env


# ---- platform -----------------------------------------------------------

def detect_platform() -> str:
    if Path("/etc/NIXOS").exists() or Path("/run/current-system/nixos-version").exists():
        return "nixos"
    if (
        Path("/run/current-system/darwin-version").exists()
        or Path("/run/current-system/sw/bin/darwin-rebuild").exists()
        or shutil.which("darwin-rebuild")
    ):
        return "darwin"
    return "hm-only"


def default_flake_dir(platform: str) -> Path | None:
    env = os.environ.get("IHC_FLAKE")
    if env:
        return Path(env).expanduser()
    candidates = {
        "nixos": ["/etc/nixos"],
        "darwin": ["~/.config/nix-darwin", "/etc/nix-darwin", "~/.config/darwin"],
        "hm-only": ["~/.config/home-manager"],
    }[platform] + ["~/.config/home-manager"]
    for c in candidates:
        p = Path(c).expanduser()
        if (p / "flake.nix").exists():
            return p
    return None


# ---- flake.nix AST parsing --------------------------------------------------

def _attr_names(text: str, container: str) -> list[str]:
    """Extract configuration names inside `container` from `flake.nix` text via real Nix AST."""
    expr, _ = nix_ast.parse_tolerant(text, filename="flake.nix")
    if expr is None:
        return []
    spec = nix_ast.extract_flake_outputs(expr)
    return list(spec.containers.get(container, ()))


def pick_host(names: list[str], hostname: str) -> str | None:
    if not names:
        return None
    for n in names:
        if n == hostname or n.endswith("@" + hostname):
            return n
    return names[0]


def pick_hm(names: list[str], user: str, hostname: str) -> str | None:
    if not names:
        return None
    for n in names:
        if n == "%s@%s" % (user, hostname):
            return n
    for n in names:
        if n == user:
            return n
    return names[0]


def _scan_nix_files(flake_dir: Path) -> list[Path]:
    """Candidate .nix files under flake_dir (top-level, modules/, hosts/, plus reachable imports)."""
    if not flake_dir.exists():
        return []
    seen: list[Path] = []
    seen_set: set[Path] = set()

    def _add(p: Path) -> None:
        rp = p.resolve()
        if rp not in seen_set and p.is_file() and p.suffix == ".nix":
            seen_set.add(rp)
            seen.append(p)

    for p in sorted(flake_dir.glob("*.nix")):
        _add(p)
    for sub in ("modules", "hosts"):
        d = flake_dir / sub
        if d.is_dir():
            for p in sorted(d.rglob("*.nix")):
                if not any(part in (".git", "result", "node_modules", ".omc", ".remember") for part in p.parts):
                    _add(p)

    # Also follow relative AST path refs from discovered files inside flake_dir
    root_res = flake_dir.resolve()
    i = 0
    while i < len(seen):
        cur = seen[i]
        i += 1
        ast = nix_ast.parse_file(cur)
        if ast is None:
            continue
        for lit, resolved in nix_ast.extract_path_refs(ast, base_dir=cur.parent):
            if lit.kind != "relative":
                continue
            cand = resolved / "default.nix" if resolved.is_dir() else resolved
            try:
                cand.relative_to(root_res)
            except ValueError:
                continue
            if cand.is_file() and cand.suffix == ".nix":
                _add(cand)
    return seen


def impure_requirements(flake_dir: Path) -> tuple[list[str], list[str]]:
    """Why `nix eval` needs --impure / -I for this tree. Mined via real Nix AST."""
    reasons: list[str] = []
    nix_path: list[str] = []
    root_res = flake_dir.resolve() if flake_dir.exists() else flake_dir
    for f in _scan_nix_files(flake_dir):
        ast = nix_ast.parse_file(f)
        if ast is None:
            continue
        for sp in nix_ast.extract_search_paths(ast):
            reasons.append("%s:%d channel import %s" % (f.name, sp.span.line, sp.raw))
        for call in nix_ast.extract_fetch_calls(ast):
            if call.kind == "fetchTarball" and not call.has_hash:
                reasons.append("%s:%d builtins.fetchTarball without hash" % (f.name, call.span.line))
        for rb in nix_ast.resolve_bindings(ast, file=f, unwrap_mk=True, resolve_let=True):
            if rb.path == ("system", "copySystemConfiguration") and nix_ast.as_bool(rb.value) is True:
                reasons.append("%s:%d system.copySystemConfiguration needs <nixos-config>" % (f.name, rb.span.line))
                entry = "nixos-config=%s" % (flake_dir / "configuration.nix")
                if entry not in nix_path:
                    nix_path.append(entry)
        if f.name == "flake.nix":
            for node in nix_ast.walk(ast):
                if isinstance(node, nix_ast.PathLit) and node.kind == "absolute" and node.raw.endswith(".nix"):
                    if node.raw.startswith("/nix/store/"):
                        continue
                    try:
                        Path(node.raw).resolve().relative_to(root_res)
                        inside = True
                    except ValueError:
                        inside = False
                    if node.raw.startswith(("/home/", "/Users/")) or not inside:
                        reasons.append("%s:%d absolute path module %s" % (f.name, node.span.line, node.raw))
    return reasons, nix_path


def discover(
    flake_dir: Path | None = None,
    *,
    fleet: bool | None = None,
    hosts: Sequence[str] | str | None = None,
    use_eval: bool = False,
) -> Config:
    platform = detect_platform()
    hostname = socket.gethostname().split(".")[0]
    user = os.environ.get("USER") or os.environ.get("LOGNAME") or "root"
    fd = Path(flake_dir).expanduser() if flake_dir else default_flake_dir(platform)
    if fd is None:
        raise SystemExit("ihc: no flake.nix found; set IHC_FLAKE=/path/to/flake")

    flake_file = fd / "flake.nix"
    flake_ast = nix_ast.parse_file(flake_file) if flake_file.exists() else None
    out_spec = nix_ast.extract_flake_outputs(flake_ast) if flake_ast is not None else None

    reasons, nix_path = impure_requirements(fd)
    impure = bool(reasons)
    docs_dir = Path(os.environ.get("IHC_DOCS_DIR", str(fd))).expanduser()
    hm_attr_env = os.environ.get("IHC_HM_ATTR")

    nix_args = (["--impure"] if impure else []) + [a for entry in nix_path for a in ("-I", entry)]
    manifest = fleet_mod.load_fleet_manifest(fd)
    xdg_hm = Path(os.environ.get("XDG_STATE_HOME", "~/.local/state")).expanduser() / "nix/profiles/home-manager"
    hm_prof = xdg_hm if xdg_hm.exists() else Path("/nix/var/nix/profiles/per-user/%s/home-manager" % user)
    host_sys = fleet_mod.local_system()

    all_targets = fleet_mod.discover_fleet(
        fd,
        platform=platform,
        hostname=hostname,
        user=user,
        hm_attr_env=hm_attr_env,
        nix_args=nix_args,
        use_eval=use_eval,
        resolve_systems=use_eval,
        host_system=host_sys,
        hm_profile=hm_prof,
        system_profile=darwin.SYSTEM_PROFILE,
        docs_dir=docs_dir,
        manifest=manifest,
    )
    selected_targets, fleet_mode = fleet_mod.select_targets(
        all_targets,
        fleet=fleet,
        hosts=hosts,
        local_platform=platform,
        hostname=hostname,
        user=user,
        hm_attr_env=hm_attr_env,
        manifest=manifest,
        host_system=host_sys,
    )

    container = "darwinConfigurations" if platform == "darwin" else "nixosConfigurations"
    local_sys_target = next((t for t in selected_targets if t.is_system and t.local), None) or next(
        (t for t in selected_targets if t.is_system), None
    )
    local_hm_target = next((t for t in selected_targets if t.is_hm and t.local), None) or next(
        (t for t in selected_targets if t.is_hm), None
    )

    if local_sys_target is not None:
        host_attr: str | None = local_sys_target.name
    elif platform != "hm-only" and out_spec is not None:
        host_attr = pick_host(list(out_spec.containers.get(container, ())), hostname)
    else:
        host_attr = None

    if hm_attr_env:
        hm_attr: str | None = hm_attr_env
    elif local_hm_target is not None:
        hm_attr = local_hm_target.name
    elif out_spec is not None:
        hm_attr = pick_hm(list(out_spec.containers.get("homeConfigurations", ())), user, hostname)
    else:
        hm_attr = None

    hm_dir: Path | None = None
    if out_spec and out_spec.hm_paths:
        hm_dir = out_spec.hm_paths[0].parent
    elif hm_attr:
        hm_dir = fd
    elif Path("~/.config/home-manager/home.nix").expanduser().exists():
        hm_dir = Path("~/.config/home-manager").expanduser()

    return Config(
        platform=platform,
        flake_dir=fd,
        host_attr=host_attr,
        hm_attr=hm_attr,
        hm_dir=hm_dir,
        impure=impure,
        impure_reasons=reasons,
        nix_path_extra=nix_path,
        hostname=hostname,
        user=user,
        docs_dir=docs_dir,
        targets=selected_targets,
        fleet_mode=fleet_mode,
        local_system=host_sys,
    )


# ---- lock file ------------------------------------------------------------

def lock_inputs(flake_dir: Path) -> list[Input]:
    lock = flake_dir / "flake.lock"
    if not lock.exists():
        return []
    meta = nix_graph.flake_metadata(flake_dir, allow_cli=False)
    if meta is None:
        return []
    out: list[Input] = []
    for name, node_key in sorted(meta.root_inputs.items()):
        node = meta.nodes.get(node_key)
        if node is None:
            continue
        out.append(
            Input(
                name=name,
                type=node.locked_type,
                ref=node.ref,
                rev=node.rev,
                last_modified=node.last_modified,
                local=node.local,
                pinned=node.pinned,
                url=node.url,
            )
        )
    return out


# ---- profiles / generations -------------------------------------------------

def generations(profile: Path) -> list[Path]:
    parent, base = profile.parent, profile.name
    if not parent.exists():
        return []
    try:
        entries = list(parent.iterdir())
    except OSError:
        return []
    gens = [p for p in entries if re.fullmatch(r"%s-\d+-link" % re.escape(base), p.name)]
    return sorted(gens, key=lambda p: int(p.name.split("-")[-2]))


def current_system() -> Path | None:
    return darwin.current_system(Path("/run/current-system"), darwin.SYSTEM_PROFILE)


def booted_system() -> Path | None:
    p = Path("/run/booted-system")
    return p.resolve() if p.exists() else None


def booted_in_profiles(profile: Path, system_profiles_dir: Path | None = None) -> bool:
    """Is /run/booted-system backed by an existing system profile generation?
    If not, reinstalling the bootloader would GC its kernel, initrd and boot entry off /boot."""
    booted = booted_system()
    if booted is None:
        return True
    want = os.path.realpath(booted)
    candidates = list(generations(profile))
    sp_dir = system_profiles_dir if system_profiles_dir is not None else (profile.parent / "system-profiles")
    if sp_dir.is_dir():
        try:
            for p in sp_dir.iterdir():
                if p.is_symlink() and not p.name.endswith("-link"):
                    candidates += generations(p)
        except OSError:
            pass
    for link in candidates:
        try:
            if os.path.realpath(link) == want:
                return True
        except OSError:
            continue
    return False


def deletable_system_generations(profile: Path, keep_days: int, *, now: float | None = None) -> list[str]:
    """Generation IDs older than keep_days that are safe to delete.

    Never deletes the active profile generation or any generation matching /run/booted-system
    or /run/current-system, even when they are older than keep_days.
    """
    cutoff = (time.time() if now is None else now) - keep_days * 86400
    protected_targets: set[str] = set()
    for path in (booted_system(), current_system()):
        if path is not None:
            protected_targets.add(os.path.realpath(path))
    active_link: str | None = None
    try:
        if profile.is_symlink():
            active_link = (profile.parent / os.readlink(profile)).name
            protected_targets.add(os.path.realpath(profile))
        elif profile.exists():
            protected_targets.add(os.path.realpath(profile))
    except OSError:
        pass
    out: list[str] = []
    for link in generations(profile):
        if active_link and link.name == active_link:
            continue
        try:
            mtime = link.lstat().st_mtime
            target = os.path.realpath(link)
        except OSError:
            continue
        if target in protected_targets:
            continue
        if mtime < cutoff:
            out.append(link.name.split("-")[-2])
    return out


def store_path_date(path: Path) -> datetime | None:
    """Date of a NixOS or nix-darwin system from its version file (e.g. 26.11.20260804.e72e4f2)."""
    texts: list[str] = []
    for f in ("nixos-version", "darwin-version"):
        vp = path / f
        if vp.exists():
            try:
                texts.append(vp.read_text(errors="replace"))
            except OSError:
                pass
    if not texts:
        dv = darwin.darwin_version(path)
        if dv:
            texts.append(dv)
    for text in texts:
        m = re.search(r"\.(\d{8})\.", text)
        if m:
            try:
                return datetime.strptime(m.group(1), "%Y%m%d").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        m_iso = re.search(r"(\d{4}-\d{2}-\d{2})", text)
        if m_iso:
            try:
                return datetime.strptime(m_iso.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    return None


def nix_json(argv: list[str], env: dict | None = None, cwd: Path | None = None) -> dict | list | None:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, env=env, cwd=cwd, timeout=600)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def closure_size(path: Path) -> int | None:
    info = nix_graph.path_info([path], closure_size=True)
    for rec in info.values():
        if rec.closure_size is not None:
            return rec.closure_size
    return None
