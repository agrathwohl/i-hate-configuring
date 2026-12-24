"""Multi-host fleet model, discovery, manifest loading, and target selection.

Stdlib-only at top level (zero cycles; never imports nix.py). Lazy-imports
`nix_graph` and `nix_ast` when available, with graceful offline/static fallback.
"""

from __future__ import annotations

import fnmatch
import json
import os
import platform as _platform
import re
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

TargetKind = Literal["nixos", "darwin", "home-manager"]
TargetCapability = Literal["activate", "build", "eval"]

CONTAINER_FOR_KIND: dict[TargetKind, str] = {
    "nixos": "nixosConfigurations",
    "darwin": "darwinConfigurations",
    "home-manager": "homeConfigurations",
}
KIND_FOR_CONTAINER: dict[str, TargetKind] = {v: k for k, v in CONTAINER_FOR_KIND.items()}
SHORT_KIND: dict[TargetKind, str] = {
    "nixos": "nixos",
    "darwin": "darwin",
    "home-manager": "hm",
}
_KIND_ORDER: dict[TargetKind, int] = {"nixos": 0, "darwin": 1, "home-manager": 2}
_NIX_KEYWORDS = frozenset(
    {"assert", "else", "if", "in", "inherit", "let", "or", "rec", "then", "with"}
)
_SIMPLE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_'-]*$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})

MANIFEST_FILENAME = "ihc-fleet.json"

# Pure-builtins single-call flake target enumerator (fallback when nix_graph is unavailable).
_FALLBACK_ENUM_EXPR = """flake:
let
  sysOf = cfg:
    let
      r1 = builtins.tryEval (cfg.pkgs.stdenv.hostPlatform.system);
      r2 = builtins.tryEval (cfg.config.nixpkgs.hostPlatform.system);
      r3 = builtins.tryEval (cfg.pkgs.system);
    in
      if r1.success && builtins.isString r1.value then r1.value
      else if r2.success && builtins.isString r2.value then r2.value
      else if r3.success && builtins.isString r3.value then r3.value
      else null;
  scan = cname:
    if builtins.hasAttr cname flake && builtins.isAttrs (builtins.getAttr cname flake) then
      let c = builtins.getAttr cname flake;
      in builtins.listToAttrs (map (n: {
        name = n;
        value = { system = sysOf (builtins.getAttr n c); };
      }) (builtins.attrNames c))
    else { };
in {
  nixosConfigurations = scan "nixosConfigurations";
  darwinConfigurations = scan "darwinConfigurations";
  homeConfigurations = scan "homeConfigurations";
}
"""

_FALLBACK_NAMES_ONLY_EXPR = """flake:
let
  scan = cname:
    if builtins.hasAttr cname flake && builtins.isAttrs (builtins.getAttr cname flake)
    then builtins.attrNames (builtins.getAttr cname flake)
    else [ ];
in {
  nixosConfigurations = scan "nixosConfigurations";
  darwinConfigurations = scan "darwinConfigurations";
  homeConfigurations = scan "homeConfigurations";
}
"""


class FleetSelectionError(ValueError):
    """Raised when an explicit --hosts / IHC_HOSTS selector matches no targets."""


def quote_attr(name: str) -> str:
    """Quote a Nix attribute segment using nix_ast.quote_attr when available."""
    try:
        from . import nix_ast  # type: ignore[attr-defined]

        if hasattr(nix_ast, "quote_attr"):
            return nix_ast.quote_attr(name)
    except ImportError:
        pass
    if _SIMPLE_IDENT_RE.fullmatch(name) and name not in _NIX_KEYWORDS:
        return name
    escaped = name.replace("\\", "\\\\").replace('"', '\\"').replace("${", "\\${")
    return '"%s"' % escaped


def local_system() -> str:
    """Return the local Nix system tuple (e.g. `x86_64-linux`, `aarch64-darwin`)."""
    override = os.environ.get("IHC_LOCAL_SYSTEM", "").strip()
    if override:
        return override
    sys_name = _platform.system().lower()
    mach = _platform.machine().lower()
    arch_map = {
        "x86_64": "x86_64",
        "amd64": "x86_64",
        "aarch64": "aarch64",
        "arm64": "aarch64",
        "i386": "i686",
        "i686": "i686",
    }
    arch = arch_map.get(mach, mach)
    if sys_name in ("linux", "darwin") and arch:
        return "%s-%s" % (arch, sys_name)
    try:
        proc = subprocess.run(
            ["nix", "config", "show", "system"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip().splitlines()[0].strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "%s-%s" % (arch or "unknown", sys_name or "unknown")


def extra_platforms() -> tuple[str, ...]:
    """Return Nix `extra-platforms` configured on this host (e.g. Rosetta / binfmt)."""
    env_override = os.environ.get("IHC_EXTRA_PLATFORMS")
    if env_override is not None:
        return tuple(p for p in re.split(r"[\s,]+", env_override.strip()) if p)
    try:
        proc = subprocess.run(
            ["nix", "config", "show", "extra-platforms"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return tuple(p for p in proc.stdout.strip().split() if p)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return ()


@dataclass(frozen=True)
class Target:
    """One provable NixOS, nix-darwin, or home-manager configuration target."""

    name: str
    kind: TargetKind
    flake_dir: Path
    system: str | None = None
    local: bool = False
    capability: TargetCapability = "eval"
    profile: Path | None = None
    docs_dir: Path | None = None
    tags: tuple[str, ...] = ()

    @property
    def short_kind(self) -> str:
        return SHORT_KIND[self.kind]

    @property
    def id(self) -> str:
        """Stable unique identifier across configuration kinds (e.g. `darwin:macbook`)."""
        return "%s:%s" % (self.short_kind, self.name)

    @property
    def slug(self) -> str:
        """Filesystem- and step-name-safe identifier."""
        return re.sub(r"[^A-Za-z0-9_.-]+", "_", "%s-%s" % (self.short_kind, self.name))

    @property
    def quoted_name(self) -> str:
        return quote_attr(self.name)

    @property
    def config_attr(self) -> str:
        """Flake attribute for the evaluated configuration attrset."""
        container = CONTAINER_FOR_KIND[self.kind]
        return "%s#%s.%s" % (self.flake_dir, container, self.quoted_name)

    @property
    def build_attr(self) -> str:
        """Flake attribute for the buildable toplevel/system/activationPackage derivation."""
        suffix = {
            "nixos": ".config.system.build.toplevel",
            "darwin": ".system",
            "home-manager": ".activationPackage",
        }[self.kind]
        return self.config_attr + suffix

    @property
    def is_system(self) -> bool:
        return self.kind in ("nixos", "darwin")

    @property
    def is_hm(self) -> bool:
        return self.kind == "home-manager"

    @property
    def buildable(self) -> bool:
        return self.capability in ("build", "activate")

    @property
    def activatable(self) -> bool:
        return self.capability == "activate"

    def with_flake_dir(self, new_dir: Path) -> Target:
        """Return a copy pointing at `new_dir` (e.g. an isolated PR git worktree)."""
        new_docs = self.docs_dir
        if self.docs_dir is not None:
            try:
                rel = self.docs_dir.resolve().relative_to(self.flake_dir.resolve())
                new_docs = new_dir / rel
            except ValueError:
                pass
        return replace(self, flake_dir=new_dir, docs_dir=new_docs)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "system": self.system,
            "local": self.local,
            "capability": self.capability,
            "config_attr": self.config_attr,
            "build_attr": self.build_attr,
            "profile": str(self.profile) if self.profile else None,
            "tags": list(self.tags),
        }


# ---- fleet manifest ---------------------------------------------------------


def _normalize_manifest(raw: dict[str, Any], source: str) -> dict[str, Any]:
    hosts: dict[str, dict[str, Any]] = {}
    raw_hosts = raw.get("hosts")
    if isinstance(raw_hosts, dict):
        for k, v in raw_hosts.items():
            if isinstance(k, str) and isinstance(v, dict):
                entry: dict[str, Any] = {}
                if isinstance(v.get("system"), str) and v["system"].strip():
                    entry["system"] = v["system"].strip()
                if isinstance(v.get("eval_only"), bool):
                    entry["eval_only"] = v["eval_only"]
                tags = v.get("tags")
                if isinstance(tags, list):
                    entry["tags"] = tuple(str(t).strip() for t in tags if str(t).strip())
                hosts[k] = entry
    raw_exclude = raw.get("exclude")
    exclude = [str(x).strip() for x in raw_exclude if str(x).strip()] if isinstance(raw_exclude, list) else []
    return {
        "default_fleet": bool(raw.get("default_fleet", False)),
        "exclude": exclude,
        "hosts": hosts,
        "source": source,
    }


def load_fleet_manifest(
    flake_dir: Path,
    *,
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    allow_eval: bool = False,
) -> dict[str, Any]:
    """Load optional fleet metadata from `ihc-fleet.json` (and optionally flake output `ihcFleet`)."""
    empty: dict[str, Any] = {"default_fleet": False, "exclude": [], "hosts": {}, "source": None}
    manifest_path = flake_dir / MANIFEST_FILENAME
    if manifest_path.is_file():
        try:
            data = json.loads(manifest_path.read_text(errors="replace"))
            if isinstance(data, dict):
                return _normalize_manifest(data, str(manifest_path))
        except (OSError, ValueError):
            pass
    if allow_eval and (flake_dir / "flake.nix").is_file():
        try:
            proc = subprocess.run(
                [
                    "nix",
                    "eval",
                    "--json",
                    "--no-write-lock-file",
                    *nix_args,
                    "%s#ihcFleet" % flake_dir,
                ],
                cwd=str(flake_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                if isinstance(data, dict):
                    return _normalize_manifest(data, "flake#ihcFleet")
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
    return empty


# ---- discovery --------------------------------------------------------------


def resolve_capability(
    *,
    local: bool,
    target_system: str | None,
    host_system: str,
    extra_sys: Sequence[str] = (),
    eval_only: bool = False,
) -> TargetCapability:
    """Classify a target as `activate`, `build`, or `eval` on the current host."""
    if eval_only:
        return "eval"
    buildable = (
        (target_system is None and local)
        or (target_system == host_system)
        or (target_system is not None and target_system in extra_sys)
    )
    if local and buildable:
        return "activate"
    if buildable:
        return "build"
    return "eval"


def _discover_raw_targets(
    flake_dir: Path,
    *,
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    use_eval: bool = True,
    resolve_systems: bool = True,
) -> list[tuple[TargetKind, str, str | None]]:
    """Discover (kind, name, system) entries via nix_graph -> direct nix eval -> nix_ast."""
    # 1. Preferred path: nix_graph.flake_graph (contract from #7).
    try:
        from . import nix_graph  # type: ignore[attr-defined]

        if hasattr(nix_graph, "flake_graph"):
            graph = nix_graph.flake_graph(
                flake_dir,
                nix_args=list(nix_args),
                env=env,
                resolve_systems=resolve_systems,
                allow_eval=use_eval,
            )
            if graph is not None:
                return [(t.kind, t.name, t.system) for t in (getattr(graph, "targets", None) or ())]
    except ImportError:
        pass
    except Exception:
        pass

    # 2. Direct single-call nix eval fallback (when nix_graph isn't present and use_eval=True).
    if use_eval and (flake_dir / "flake.nix").is_file():
        expr = _FALLBACK_ENUM_EXPR if resolve_systems else _FALLBACK_NAMES_ONLY_EXPR
        try:
            proc = subprocess.run(
                [
                    "nix",
                    "eval",
                    "--json",
                    "--no-write-lock-file",
                    *nix_args,
                    "%s#." % flake_dir,
                    "--apply",
                    expr,
                ],
                cwd=str(flake_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                if isinstance(data, dict):
                    raw: list[tuple[TargetKind, str, str | None]] = []
                    for cname, kind in KIND_FOR_CONTAINER.items():
                        block = data.get(cname)
                        if isinstance(block, dict):
                            for name, info in sorted(block.items()):
                                sys_val = info.get("system") if isinstance(info, dict) else None
                                raw.append((kind, name, sys_val if isinstance(sys_val, str) else None))
                        elif isinstance(block, list):
                            for name in block:
                                if isinstance(name, str):
                                    raw.append((kind, name, None))
                    return raw
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass

    # 3. nix_ast static extraction (comments/strings ignored; returns [] if flake declares no targets).
    flake_file = flake_dir / "flake.nix"
    if not flake_file.is_file():
        return []
    try:
        from . import nix_ast  # type: ignore[attr-defined]

        tree = nix_ast.parse_file(flake_file)
        if tree is None:
            tree, _ = nix_ast.parse_tolerant(flake_file.read_text(errors="replace"), filename=str(flake_file))
        if tree is not None:
            spec = nix_ast.extract_flake_outputs(tree)
            raw = []
            for cname, kind in KIND_FOR_CONTAINER.items():
                for name in spec.containers.get(cname, []):
                    raw.append((kind, name, None))
            return raw
    except (ImportError, OSError):
        pass
    return []


def _is_excluded(target_id: str, name: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        if pat == target_id or pat == name or fnmatch.fnmatchcase(target_id, pat) or fnmatch.fnmatchcase(name, pat):
            return True
    return False


def _match_local_system(kind: TargetKind, name: str, platform: str, hostname: str) -> bool:
    if kind != platform or not hostname:
        return False
    return name == hostname or name.endswith("@" + hostname)


def _pick_local_hm_name(hm_names: Sequence[str], user: str, hostname: str, hm_attr_env: str | None) -> str | None:
    if hm_attr_env:
        return hm_attr_env if hm_attr_env in hm_names else None
    if user and hostname and ("%s@%s" % (user, hostname)) in hm_names:
        return "%s@%s" % (user, hostname)
    if user and user in hm_names:
        return user
    return None


def discover_fleet(
    flake_dir: Path,
    *,
    platform: str,
    hostname: str,
    user: str,
    hm_attr_env: str | None = None,
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    use_eval: bool = True,
    resolve_systems: bool = True,
    host_system: str | None = None,
    extra_sys: Sequence[str] | None = None,
    hm_profile: Path | None = None,
    system_profile: Path | None = None,
    docs_dir: Path | None = None,
    manifest: dict[str, Any] | None = None,
) -> list[Target]:
    """Discover all non-excluded NixOS, nix-darwin, and home-manager targets in a flake."""
    flake_dir = Path(flake_dir).expanduser()
    raw = _discover_raw_targets(
        flake_dir,
        nix_args=nix_args,
        env=env,
        use_eval=use_eval,
        resolve_systems=resolve_systems,
    )
    mf = manifest if manifest is not None else load_fleet_manifest(
        flake_dir, nix_args=nix_args, env=env, allow_eval=False
    )
    excludes = mf.get("exclude") or []
    host_overrides = mf.get("hosts") or {}
    h_sys = host_system or local_system()
    x_sys = tuple(extra_platforms() if extra_sys is None else extra_sys)

    hm_names = [name for kind, name, _ in raw if kind == "home-manager"]
    local_hm_name = _pick_local_hm_name(hm_names, user, hostname, hm_attr_env)

    targets: list[Target] = []
    seen_ids: set[str] = set()
    for kind, name, sys_val in raw:
        short = SHORT_KIND[kind]
        tid = "%s:%s" % (short, name)
        if tid in seen_ids or _is_excluded(tid, name, excludes):
            continue
        seen_ids.add(tid)

        ov = host_overrides.get(tid) or host_overrides.get(name) or {}
        eff_system = ov.get("system") or sys_val
        eval_only = bool(ov.get("eval_only", False))
        tags = tuple(ov.get("tags") or ())

        if kind == "home-manager":
            is_local = local_hm_name is not None and name == local_hm_name
            prof = hm_profile if is_local else None
        else:
            is_local = _match_local_system(kind, name, platform, hostname)
            prof = system_profile if is_local else None

        cap = resolve_capability(
            local=is_local,
            target_system=eff_system,
            host_system=h_sys,
            extra_sys=x_sys,
            eval_only=eval_only,
        )
        targets.append(
            Target(
                name=name,
                kind=kind,
                flake_dir=flake_dir,
                system=eff_system,
                local=is_local,
                capability=cap,
                profile=prof,
                docs_dir=docs_dir or flake_dir,
                tags=tags,
            )
        )

    targets.sort(key=lambda t: (not t.local, _KIND_ORDER[t.kind], t.name))
    return targets


# ---- selection --------------------------------------------------------------


def _parse_host_selectors(hosts: Sequence[str] | str | None) -> list[str]:
    if hosts is None:
        return []
    if isinstance(hosts, str):
        items = [hosts]
    else:
        items = list(hosts)
    out: list[str] = []
    for item in items:
        for tok in re.split(r"[\s,]+", item.strip()):
            if tok:
                out.append(tok)
    return out


def _matches_selector(target: Target, selector: str) -> bool:
    if selector in ("all", "*"):
        return True
    if selector.startswith("kind:"):
        want = selector.split(":", 1)[1].strip().lower()
        if want == "hm":
            want = "home-manager"
        return target.kind == want
    if selector.startswith("tag:"):
        want_tag = selector.split(":", 1)[1].strip()
        return want_tag in target.tags
    if selector == target.id or selector == target.name:
        return True
    if any(ch in selector for ch in "*?["):
        return fnmatch.fnmatchcase(target.id, selector) or fnmatch.fnmatchcase(target.name, selector)
    return False


def _filter_by_target_kind(targets: Sequence[Target], target_filter: str) -> list[Target]:
    if target_filter == "all":
        return list(targets)
    if target_filter == "system":
        return [t for t in targets if t.is_system]
    if target_filter == "hm":
        return [t for t in targets if t.is_hm]
    raise ValueError("unknown target filter: %s" % target_filter)


def select_targets(
    all_targets: Sequence[Target],
    *,
    fleet: bool | None = None,
    hosts: Sequence[str] | str | None = None,
    target_filter: str = "all",
    local_platform: str = "nixos",
    hostname: str = "",
    user: str = "",
    hm_attr_env: str | None = None,
    manifest: dict[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
    host_system: str | None = None,
    extra_sys: Sequence[str] | None = None,
) -> tuple[list[Target], bool]:
    """Select active targets from discovered fleet. Returns `(selected, is_fleet_mode)`.

    Preserves single-host local compatibility when neither `--fleet`/`IHC_FLEET` nor
    `--hosts`/`IHC_HOSTS` nor manifest `default_fleet` is active.
    """
    env_map = os.environ if env is None else env
    selectors = _parse_host_selectors(hosts)
    if not selectors:
        selectors = _parse_host_selectors(env_map.get("IHC_HOSTS"))

    env_fleet = env_map.get("IHC_FLEET", "").strip().lower() in _TRUTHY
    manifest_fleet = bool((manifest or {}).get("default_fleet", False))
    want_fleet = bool(fleet) or (fleet is None and (env_fleet or manifest_fleet))

    # 1. Explicit host selector(s) take highest precedence.
    if selectors:
        if any(s in ("all", "*") for s in selectors):
            return _filter_by_target_kind(all_targets, target_filter), True
        chosen: list[Target] = []
        seen: set[str] = set()
        for sel in selectors:
            hits = [t for t in all_targets if _matches_selector(t, sel)]
            if not hits:
                avail = ", ".join(t.id for t in all_targets) or "(none)"
                raise FleetSelectionError(
                    "host selector %r matched no targets; available: %s" % (sel, avail)
                )
            for t in hits:
                if t.id not in seen:
                    seen.add(t.id)
                    chosen.append(t)
        return _filter_by_target_kind(chosen, target_filter), True

    # 2. Full fleet mode.
    if want_fleet:
        return _filter_by_target_kind(all_targets, target_filter), True

    # 3. Default single-host local compatibility mode.
    host_overrides = (manifest or {}).get("hosts") or {}

    def _promote_local(target: Target) -> Target:
        h_sys = host_system or local_system()
        x_sys = tuple(extra_platforms() if extra_sys is None else extra_sys)
        ov = host_overrides.get(target.id) or host_overrides.get(target.name) or {}
        # Preserve explicit eval_only from manifest OR if discovery already forced eval on a buildable target.
        was_forced_eval = (
            target.capability == "eval"
            and resolve_capability(
                local=False,
                target_system=target.system,
                host_system=h_sys,
                extra_sys=x_sys,
            )
            != "eval"
        )
        eval_only = bool(ov.get("eval_only", False)) or was_forced_eval
        cap = resolve_capability(
            local=True,
            target_system=target.system,
            host_system=h_sys,
            extra_sys=x_sys,
            eval_only=eval_only,
        )
        return replace(target, local=True, capability=cap)

    selected: list[Target] = []
    if local_platform in ("nixos", "darwin"):
        same_kind = [t for t in all_targets if t.kind == local_platform]
        sys_pick = next((t for t in same_kind if t.local), None)
        if sys_pick is None and same_kind:
            # Backwards-compatible pick_host fallback to first entry when hostname didn't match.
            sys_pick = _promote_local(same_kind[0])
        if sys_pick is not None:
            selected.append(sys_pick)

    hm_targets = [t for t in all_targets if t.kind == "home-manager"]
    hm_pick: Target | None = None
    if hm_attr_env:
        hm_pick = next((t for t in hm_targets if t.name == hm_attr_env), None)
    if hm_pick is None:
        hm_pick = next((t for t in hm_targets if t.local), None)
    if hm_pick is None and hm_targets:
        # Backwards-compatible pick_hm fallback: user@host -> user -> first.
        hm_pick = (
            next((t for t in hm_targets if user and hostname and t.name == "%s@%s" % (user, hostname)), None)
            or next((t for t in hm_targets if user and t.name == user), None)
            or hm_targets[0]
        )
    if hm_pick is not None and not hm_pick.local:
        hm_pick = _promote_local(hm_pick)
    if hm_pick is not None:
        selected.append(hm_pick)

    return _filter_by_target_kind(selected, target_filter), False


def format_target_summary(targets: Sequence[Target]) -> str:
    """One-line human summary of selected fleet targets."""
    if not targets:
        return "fleet: 0 targets"
    parts = [
        "%s(%s%s)" % (t.id, t.capability, (",%s" % t.system) if t.system else "")
        for t in targets
    ]
    return "fleet: %d target(s) [%s]" % (len(targets), ", ".join(parts))
