"""Proof-before-switch: build, dry-activate, diff, health probes, switch, rollback."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import aesthetics, darwin, fleet, nix
from .store import Run, Step

MIN_STORE_FREE_GIB = float(os.environ.get("IHC_MIN_STORE_FREE_GIB", "10"))
BOOT_MULTIPLIER = 1.25
HM_BACKUP_EXT = "ihc-bak"


@dataclass
class TargetVerdict:
    target: fleet.Target
    ok: bool = True
    proof_level: str = "eval"  # eval | build | dry-activate
    failed_step: str | None = None
    out_path: Path | None = None
    drv_path: str | None = None
    units: dict = field(default_factory=dict)
    diff: str = ""
    closure_bytes: int | None = None
    closure_delta_bytes: int | None = None
    mode: str | None = None  # switch | boot | defer | None
    mode_reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    eval_seconds: float = 0.0
    build_seconds: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target.as_dict(),
            "ok": self.ok,
            "proof_level": self.proof_level,
            "failed_step": self.failed_step,
            "out_path": str(self.out_path) if self.out_path else None,
            "drv_path": self.drv_path,
            "units": self.units,
            "closure_bytes": self.closure_bytes,
            "closure_delta_bytes": self.closure_delta_bytes,
            "mode": self.mode,
            "mode_reasons": self.mode_reasons,
            "notes": self.notes,
            "eval_seconds": round(self.eval_seconds, 2),
            "build_seconds": round(self.build_seconds, 2),
        }


@dataclass
class Verdict:
    ok: bool = True
    failed_step: str | None = None
    failed_target: str | None = None  # system | hm | <fleet Target.id>
    system_path: Path | None = None
    hm_path: Path | None = None
    units: dict = field(default_factory=dict)
    system_diff: str = ""
    hm_diff: str = ""
    closure_bytes: int | None = None
    mode: str | None = None
    mode_reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    target_verdicts: dict[str, TargetVerdict] = field(default_factory=dict)

    def _is_multi_host(self) -> bool:
        if not self.target_verdicts:
            return False
        tvs = list(self.target_verdicts.values())
        sys_count = 0
        hm_count = 0
        has_remote = False
        for tv in tvs:
            t = tv.get("target") if isinstance(tv, dict) else getattr(tv, "target", None)
            kind = t.get("kind") if isinstance(t, dict) else getattr(t, "kind", None)
            local = t.get("local", False) if isinstance(t, dict) else getattr(t, "local", False)
            if kind in ("nixos", "darwin"):
                sys_count += 1
            elif kind == "home-manager":
                hm_count += 1
            if not local:
                has_remote = True
        return has_remote or sys_count > 1 or hm_count > 1

    def summary(self) -> str:
        if not self.ok:
            return "FAILED at %s (%s)" % (self.failed_step, self.failed_target)
        if self._is_multi_host():
            tvs = list(self.target_verdicts.values())
            total = len(tvs)
            passed = sum(1 for tv in tvs if (tv.get("ok", True) if isinstance(tv, dict) else getattr(tv, "ok", True)))
            built = sum(
                1
                for tv in tvs
                if (tv.get("proof_level") if isinstance(tv, dict) else getattr(tv, "proof_level", None))
                in ("build", "dry-activate")
            )
            evaled = sum(
                1
                for tv in tvs
                if (tv.get("proof_level") if isinstance(tv, dict) else getattr(tv, "proof_level", None)) == "eval"
            )
            counts = []
            if built:
                counts.append("%d built" % built)
            if evaled:
                counts.append("%d eval" % evaled)
            head = "ok: %d/%d targets (%s)" % (passed, total, ", ".join(counts) or "verified")
            if self.mode:
                head += ", mode=%s" % self.mode
            return head
        parts = ["eval ok"] if any("eval-only" in n for n in self.notes) else []
        if self.system_path:
            parts.append("system built")
        if self.hm_path:
            parts.append("hm built")
        if self.mode:
            parts.append("mode=%s" % self.mode)
        return "ok: " + ", ".join(parts)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": self.ok,
            "failed_step": self.failed_step,
            "failed_target": self.failed_target,
            "system_path": str(self.system_path) if self.system_path else None,
            "hm_path": str(self.hm_path) if self.hm_path else None,
            "units": self.units,
            "closure_bytes": self.closure_bytes,
            "mode": self.mode,
            "mode_reasons": self.mode_reasons,
            "notes": self.notes,
            "summary": self.summary(),
        }
        if self.target_verdicts:
            out["targets"] = {
                k: (tv.as_dict() if hasattr(tv, "as_dict") else tv)
                for k, tv in self.target_verdicts.items()
            }
        return out


# ---- target resolution ------------------------------------------------------


def resolve_targets(cfg: nix.Config, target: str = "all") -> list[fleet.Target]:
    """Return active fleet targets for `cfg`, synthesizing single-host targets for legacy Configs."""
    resolved_fn = getattr(cfg, "resolved_targets", None)
    if callable(resolved_fn):
        res = list(resolved_fn(target))
        if res:
            return res

    cfg_targets = getattr(cfg, "targets", None)
    if cfg_targets:
        if target == "all":
            return list(cfg_targets)
        if target == "system":
            return [t for t in cfg_targets if t.is_system]
        if target == "hm":
            return [t for t in cfg_targets if t.is_hm]
        raise ValueError("unknown target filter %s" % target)

    out: list[fleet.Target] = []
    local_sys = getattr(cfg, "local_system", None)
    if target in ("all", "system") and cfg.platform in ("nixos", "darwin") and cfg.host_attr:
        out.append(
            fleet.Target(
                name=cfg.host_attr,
                kind=cfg.platform,  # type: ignore[arg-type]
                flake_dir=cfg.flake_dir,
                system=local_sys,
                local=True,
                capability="activate",
                profile=cfg.system_profile,
                docs_dir=cfg.docs_dir,
            )
        )
    if target in ("all", "hm") and cfg.hm_attr:
        out.append(
            fleet.Target(
                name=cfg.hm_attr,
                kind="home-manager",
                flake_dir=cfg.flake_dir,
                system=local_sys,
                local=True,
                capability="activate",
                profile=cfg.hm_profile,
                docs_dir=cfg.docs_dir,
            )
        )
    return out


def _is_single_host_local(cfg: nix.Config, targets: list[fleet.Target]) -> bool:
    if getattr(cfg, "fleet_mode", False):
        return False
    if not targets:
        return True
    sys_n = sum(1 for t in targets if t.is_system)
    hm_n = sum(1 for t in targets if t.is_hm)
    return all(t.local for t in targets) and sys_n <= 1 and hm_n <= 1


def _current_system(cfg: nix.Config) -> Path | None:
    if cfg.platform == "darwin":
        return darwin.current_system(profile=cfg.system_profile)
    return nix.current_system()


# ---- preflight gates (store -> eval-only, /boot -> no system activation, sudo -> no system activation) ----


def boot_short(facts: dict) -> bool:
    disk = facts.get("runtime", {}).get("disk", {})
    boot, need = disk.get("boot"), disk.get("boot_need_mib")
    return bool(boot and need and boot["free_gib"] * 1024 < need * BOOT_MULTIPLIER)


def prune_boot(cfg: nix.Config, run: Run, facts: dict, force: bool = False) -> bool:
    """Re-run the bootloader install for the *current* generation: it drops entries whose generations no longer exist.
    Refuses to run if /run/booted-system has no profile generation, because systemd-boot would GC its boot entry."""
    entries = facts.get("runtime", {}).get("boot_entries")
    gens = facts.get("runtime", {}).get("system_generations") or 0
    cur = nix.current_system()
    if cfg.platform != "nixos" or not cur:
        return False
    if not force and (entries is None or entries <= gens):
        return False
    if not nix.booted_in_profiles(cfg.system_profile):
        run.note("boot-prune: skipped — /run/booted-system has no profile generation; pruning would remove its boot entry")
        return False
    st = run.step("boot-prune", [str(cur / "bin/switch-to-configuration"), "boot"], sudo=True, env=cfg.env())
    run.note("boot-prune: %s entries for %d generations -> %s" % (entries if entries is not None else "?", gens, "pruned" if st.ok else "FAILED"))
    return st.ok


def store_short(facts: dict) -> float | None:
    """GiB free in /nix/store when below MIN_STORE_FREE_GIB, else None."""
    free = facts.get("runtime", {}).get("disk", {}).get("nix_store", {}).get("free_gib")
    return free if (free is not None and free < MIN_STORE_FREE_GIB) else None


def sudo_ok(cfg: nix.Config) -> bool:
    """System activation and rollback need passwordless sudo; proofs do not."""
    if cfg.platform == "hm-only" or os.geteuid() == 0:
        return True
    res = _probe(["sudo", "-n", "true"], timeout=15)
    return bool(res and res.returncode == 0)


# ---- health probes ----------------------------------------------------------


def _probe(argv: list[str], timeout: float = 30) -> subprocess.CompletedProcess | None:
    """A health probe must never raise after a switch: a hang or a missing binary counts as down."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _active(unit: str, user: bool = False) -> bool:
    argv = ["systemctl"] + (["--user"] if user else []) + ["is-active", "--quiet", unit]
    res = _probe(argv)
    return bool(res and res.returncode == 0)


def _units_active(user: bool) -> set[str]:
    res = _probe(
        ["systemctl"] + (["--user"] if user else []) + ["list-units", "--type=service", "--state=active", "--plain", "--no-legend", "--no-pager"],
        timeout=60,
    )
    return {l.split()[0] for l in (res.stdout if res else "").splitlines() if l.strip()}


def _listening_ports() -> set[str]:
    res = _probe(["ss", "-Hltn"], timeout=30)
    ports = set()
    for l in (res.stdout if res else "").splitlines():
        cols = l.split()
        if len(cols) >= 4:
            ports.add(cols[3].rsplit(":", 1)[-1])
    return ports


def health_snapshot(cfg: nix.Config, facts: dict) -> dict:
    """Host-agnostic: failed units, every active service, listening ports, default route — plus the
    host's own probes from MAINTENANCE.md `## Health probes` (command exit 0 = ok)."""
    snap: dict[str, Any] = {}
    if cfg.platform == "darwin":
        sys_ld = darwin.launchd_snapshot(user=False)
        usr_ld = darwin.launchd_snapshot(user=True)
        snap["failed_units"] = sys_ld["failed"]
        snap["active_units"] = sys_ld["active"]
        snap["listening_ports"] = sorted(darwin.listening_ports_darwin())
        snap["default_route"] = darwin.default_route_darwin()
        snap["failed_user_units"] = usr_ld["failed"]
        snap["active_user_units"] = usr_ld["active"]
    elif cfg.platform == "hm-only" and sys.platform == "darwin":
        usr_ld = darwin.launchd_snapshot(user=True)
        snap["failed_user_units"] = usr_ld["failed"]
        snap["active_user_units"] = usr_ld["active"]
    else:
        if cfg.platform == "nixos":
            res = _probe(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"])
            snap["failed_units"] = sorted(l.split()[0] for l in (res.stdout if res else "").splitlines() if l.strip())
            snap["active_units"] = sorted(_units_active(False))
            snap["listening_ports"] = sorted(_listening_ports())
            res = _probe(["ip", "route"])
            snap["default_route"] = "default" in (res.stdout if res else "")
        res = _probe(["systemctl", "--user", "--failed", "--no-legend", "--plain", "--no-pager"])
        snap["failed_user_units"] = sorted(l.split()[0] for l in (res.stdout if res else "").splitlines() if l.strip())
        snap["active_user_units"] = sorted(_units_active(True))
    for name, cmd in facts.get("host_rules", {}).get("health_probes", {}).items():
        res = _probe(["sh", "-c", cmd], timeout=60)
        snap["probe:" + name] = bool(res and res.returncode == 0)
    return snap


def health_regressions(before: dict, after: dict) -> list[str]:
    regs = []
    for key, label in (("failed_units", "new failed units"), ("failed_user_units", "new failed user units")):
        new = sorted(set(after.get(key, [])) - set(before.get(key, [])))
        if new:
            regs.append("%s: %s" % (label, ", ".join(new)))
    for key, label in (("active_units", "services no longer active"), ("active_user_units", "user services no longer active")):
        gone = sorted(set(before.get(key, [])) - set(after.get(key, [])))
        if gone:
            regs.append("%s: %s" % (label, ", ".join(gone[:12])))
    gone_ports = sorted(set(before.get("listening_ports", [])) - set(after.get("listening_ports", [])))
    if gone_ports:
        regs.append("listening ports gone: " + ", ".join(gone_ports[:12]))
    for k, v in before.items():
        if isinstance(v, bool) and v and after.get(k) is False:
            regs.append("%s went down" % k)
    return regs


DRV_RE = re.compile(r"/nix/store/[a-z0-9]{32}-(.+)\.drv\b")


def drv_name(name: str) -> str:
    """`ollama-0.32.15` -> `ollama`: the name Nix prints as the `-L` log prefix (up to the first `-<digit>`)."""
    return re.sub(r"-[0-9].*$", "", name)


def parse_dry_run(text: str) -> list[str]:
    """Derivations `nix build --dry-run` says it will build locally (no configured substituter has them)."""
    seen: list[str] = []
    for m in DRV_RE.finditer(text):
        n = drv_name(m.group(1))
        if n not in seen:
            seen.append(n)
    return seen


def _resolve_target_spec(cfg: nix.Config, target: str | fleet.Target) -> tuple[str, str, fleet.Target | None]:
    """Return `(build_attr, step_suffix, Target | None)` for a legacy string or `fleet.Target`."""
    if isinstance(target, fleet.Target):
        return target.build_attr, target.slug, target
    attr = cfg.system_attr if target == "system" else cfg.hm_attr_path
    if not attr:
        raise ValueError("no attribute for target %s" % target)
    return attr, target, None


def local_builds(cfg: nix.Config, run: Run, target: str | fleet.Target) -> list[str]:
    if isinstance(target, fleet.Target) and not target.buildable:
        return []
    attr, suffix, _ = _resolve_target_spec(cfg, target)
    step = run.step("dry-run-" + suffix, ["nix", "build", "--dry-run"] + cfg.nix_args() + [attr], cwd=cfg.flake_dir, env=cfg.env())
    return parse_dry_run(step.out + "\n" + step.err) if step.ok else []


def fleet_local_builds(cfg: nix.Config, run: Run, target: str = "all") -> list[str]:
    """Local source builds across every buildable target in the active fleet."""
    targets = resolve_targets(cfg, target)
    single_local = _is_single_host_local(cfg, targets)
    seen: list[str] = []
    for t in targets:
        if not t.buildable:
            continue
        arg: str | fleet.Target = ("system" if t.is_system else "hm") if single_local else t
        for name in local_builds(cfg, run, arg):
            if name not in seen:
                seen.append(name)
    return seen


def busy(facts: dict) -> list[str]:
    """Names of MAINTENANCE.md `## Busy checks` whose command exits 0 (= someone is working; do not switch now)."""
    hits = []
    for name, cmd in facts.get("host_rules", {}).get("busy_checks", {}).items():
        res = _probe(["sh", "-c", cmd], timeout=30)
        if res and res.returncode == 0:
            hits.append(name)
    return hits


# ---- build / diff -----------------------------------------------------------


def _stage_all(repo: Path, run: Run) -> None:
    """Flakes only see git-tracked files: stage everything before eval/build."""
    if (repo / ".git").exists():
        run.step("git-add-" + repo.name, ["git", "add", "-A"], cwd=repo)


NAR_MISMATCH_RE = re.compile(r"NAR hash mismatch in input '(?:path:|git\+file://)([^?']+)")


def stale_local_input(err: str, cfg: nix.Config) -> str | None:
    """Name of a local (path / git+file) input whose on-disk content no longer matches flake.lock."""
    m = NAR_MISMATCH_RE.search(err)
    if not m:
        return None
    path = m.group(1).rstrip("/")
    for i in nix.lock_inputs(cfg.flake_dir):
        if i.local and i.ref.replace("file://", "").rstrip("/") == path:
            return i.name
    return None


def relock_local_input(cfg: nix.Config, run: Run, name: str) -> bool:
    """Local inputs are user-controlled checkouts: re-locking only records what is already on disk."""
    st = run.step("relock-" + name, ["nix", "flake", "update", name] + cfg.nix_args(), cwd=cfg.flake_dir, env=cfg.env())
    run.note("local input %s changed on disk; re-locked (%s)" % (name, "ok" if st.ok else "FAILED"))
    return st.ok


def evaluate(cfg: nix.Config, run: Run, target: str | fleet.Target) -> Step:
    """Fast proof: every module option and package reference must evaluate. No downloads."""
    attr, suffix, _ = _resolve_target_spec(cfg, target)
    _stage_all(cfg.flake_dir, run)
    argv = ["nix", "eval", "--raw"] + cfg.nix_args() + [attr + ".drvPath"]
    return run.step("eval-" + suffix, argv, cwd=cfg.flake_dir, env=cfg.env())


def _out_link_for(run: Run, target: str | fleet.Target) -> Path:
    if isinstance(target, str):
        return run.dir / target
    if target.local and target.is_system:
        return run.dir / "system"
    if target.local and target.is_hm:
        return run.dir / "hm"
    targets_dir = run.dir / "targets"
    targets_dir.mkdir(parents=True, exist_ok=True)
    return targets_dir / target.slug


def build(cfg: nix.Config, run: Run, target: str | fleet.Target) -> tuple[Step, Path | None]:
    attr, suffix, _ = _resolve_target_spec(cfg, target)
    _stage_all(cfg.flake_dir, run)
    out_link = _out_link_for(run, target)
    argv = ["nix", "build", "-L", "--out-link", str(out_link)] + cfg.nix_args() + [attr]
    step = run.step("build-" + suffix, argv, cwd=cfg.flake_dir, env=cfg.env())
    path = out_link.resolve() if step.ok and out_link.exists() else None
    return step, path


def dry_activate(cfg: nix.Config, run: Run, system_path: Path, *, current: Path | None = None) -> dict:
    if cfg.platform == "darwin":
        cur = current if current is not None else darwin.current_system(profile=cfg.system_profile)
        return darwin.diff_launchd_plists(cur, system_path)
    stc = system_path / "bin/switch-to-configuration"
    if cfg.platform != "nixos" or not stc.exists():
        return {}
    step = run.step("dry-activate", [str(stc), "dry-activate"], sudo=True, env=cfg.env())
    units: dict[str, list[str]] = {}
    for m in re.finditer(r"would (stop|restart|start|reload) the following units: (.*)", step.out + step.err):
        units[m.group(1)] = [u.strip() for u in m.group(2).split(",") if u.strip()]
    if not step.ok:
        units["error"] = [step.tail(5)]
    return units


def diff_closures(run: Run, old: Path | None, new: Path, name: str) -> str:
    if not old or not old.exists():
        return "(no previous closure)"
    step = run.step("diff-" + name, ["nix", "store", "diff-closures", str(old), str(new)])
    return step.out if step.ok else step.tail(20)


def kernel_changed(current: Path | None, new: Path) -> list[str]:
    reasons = []
    if not current:
        return reasons
    for f in ("kernel", "initrd", "kernel-modules", "sw/bin/nvidia-smi"):
        try:
            a, b = (current / f).resolve(), (new / f).resolve()
        except OSError:
            continue
        if (current / f).exists() and (new / f).exists() and a != b:
            reasons.append("%s changed" % ("nvidia driver" if "nvidia" in f else f))
    return reasons


def decide_mode(
    current: Path | None,
    new: Path,
    units: dict,
    guarded: list[str],
    patterns: list[str] | None = None,
    *,
    platform: str = "nixos",
) -> tuple[str, list[str]]:
    """switch = activate now; boot (NixOS) = activate at next reboot; defer (darwin) = skip activation."""
    touched = set(units.get("restart", []) + units.get("stop", []))
    if platform == "darwin":
        reasons: list[str] = []
        raw_pats = list(patterns or []) + list(darwin.DARWIN_GUARDED_PATTERNS)
        pats = [re.compile(x) for x in dict.fromkeys(raw_pats)]
        hit = sorted(u for u in touched if u in guarded or any(px.search(u) for px in pats))
        if hit:
            reasons.append("guarded launchd services would restart: " + ", ".join(hit))
        return ("defer" if reasons else "switch"), reasons

    reasons = kernel_changed(current, new)
    pats = [re.compile(x) for x in (patterns or [])]
    hit = sorted(u for u in touched if u in guarded or any(px.search(u) for px in pats))
    if hit:
        reasons.append("guarded units would restart: " + ", ".join(hit))
    return ("boot" if reasons else "switch"), reasons


def _enrich_eval_drvs(cfg: nix.Config, target_verdicts: dict[str, TargetVerdict]) -> None:
    """Optionally enrich eval-only TargetVerdicts with derivation metadata via nix_graph.derivation_show."""
    eval_drvs = {
        tv.drv_path: tv
        for tv in target_verdicts.values()
        if tv.ok and tv.proof_level == "eval" and tv.drv_path and Path(tv.drv_path).exists()
    }
    if not eval_drvs:
        return
    try:
        from . import nix_graph

        infos = nix_graph.derivation_show(list(eval_drvs), cwd=cfg.flake_dir, env=cfg.env())
    except Exception:
        return
    for drv_path, info in infos.items():
        tv = eval_drvs.get(drv_path)
        if tv is None:
            continue
        detail = "drv=%s (%d input drvs)" % (info.name, len(info.input_drvs))
        if detail not in tv.notes:
            tv.notes.append(detail)


def check(cfg: nix.Config, run: Run, facts: dict, target: str = "all", eval_only: bool = False) -> Verdict:
    v = Verdict()
    targets = resolve_targets(cfg, target)
    single_local = _is_single_host_local(cfg, targets)
    cur = _current_system(cfg)
    local_sys = getattr(cfg, "local_system", None) or fleet.local_system()

    if eval_only:
        v.notes.append("eval-only proof (no build): options and package references verified, nothing activatable")

    # Phase 1: fast-fail evaluation across EVERY selected target in the fleet.
    for t in targets:
        arg: str | fleet.Target = ("system" if t.is_system else "hm") if single_local else t
        step = evaluate(cfg, run, arg)
        if not step.ok:
            stale = stale_local_input(step.err, cfg)
            if stale and relock_local_input(cfg, run, stale):
                step = evaluate(cfg, run, arg)
        drv = step.out.strip().splitlines()[-1].strip() if step.ok and step.out.strip() else None
        tv = TargetVerdict(
            target=t,
            ok=step.ok,
            proof_level="eval",
            drv_path=drv,
            eval_seconds=step.seconds,
        )
        v.target_verdicts[t.id] = tv
        if not step.ok:
            tv.failed_step = step.name
            if not t.buildable and "is required to build" in step.err:
                tv.notes.append("cross-system IFD requires a %s builder" % (t.system or "foreign"))
            v.ok = False
            v.failed_step = step.name
            v.failed_target = ("system" if t.is_system else "hm") if single_local else t.id
            return v

    if eval_only:
        for tv in v.target_verdicts.values():
            tv.notes.append("eval-only proof")
        _enrich_eval_drvs(cfg, v.target_verdicts)
        return v

    # Phase 2: build buildable targets; keep cross-arch/cross-OS targets at proof_level="eval".
    for t in targets:
        tv = v.target_verdicts[t.id]
        if not t.buildable:
            if t.system and t.system != local_sys:
                tv.notes.append("eval-only (cross-system: %s on %s)" % (t.system, local_sys))
            else:
                tv.notes.append("eval-only (configured eval-only)")
            continue

        arg = ("system" if t.is_system else "hm") if single_local else t
        step, path = build(cfg, run, arg)
        tv.build_seconds = step.seconds
        if not step.ok:
            tv.ok = False
            tv.failed_step = step.name
            v.ok = False
            v.failed_step = step.name
            v.failed_target = ("system" if t.is_system else "hm") if single_local else t.id
            return v

        tv.out_path = path
        tv.proof_level = "build"
        if path:
            tv.closure_bytes = nix.closure_size(path)

        if t.is_system and t.local:
            v.system_path = path
            tv.units = dry_activate(cfg, run, path, current=cur) if path else {}
            v.units = tv.units
            if "error" in tv.units:
                tv.ok = False
                tv.failed_step = "dry-activate"
                v.ok = False
                v.failed_step = "dry-activate"
                v.failed_target = "system" if single_local else t.id
                return v
            if cfg.platform in ("nixos", "darwin"):
                tv.proof_level = "dry-activate"
            tv.diff = diff_closures(run, cur, path, "system") if path else ""
            v.system_diff = tv.diff
            v.closure_bytes = tv.closure_bytes
            if cur and path and tv.closure_bytes is not None:
                old_sz = nix.closure_size(cur)
                if old_sz is not None:
                    tv.closure_delta_bytes = tv.closure_bytes - old_sz
            tv.mode, tv.mode_reasons = decide_mode(
                cur,
                path,
                tv.units,
                facts.get("guarded_units", []),
                facts.get("guarded_unit_patterns", []),
                platform=cfg.platform,
            )
            v.mode = tv.mode
            v.mode_reasons = list(tv.mode_reasons)
            (run.dir / "system-diff.txt").write_text(tv.diff)
        elif t.is_hm and t.local:
            v.hm_path = path
            hm_prof = t.profile or cfg.hm_profile
            old = hm_prof.resolve() if hm_prof.exists() else None
            if cfg.platform == "darwin" and path:
                tv.units = darwin.diff_launchd_plists(old, path)
            tv.diff = diff_closures(run, old, path, "hm") if path else ""
            v.hm_diff = tv.diff
            if old and path and tv.closure_bytes is not None:
                old_sz = nix.closure_size(old)
                if old_sz is not None:
                    tv.closure_delta_bytes = tv.closure_bytes - old_sz
            (run.dir / "hm-diff.txt").write_text(tv.diff)
        else:
            tv.notes.append("built (remote target; local activation skipped)")

    _enrich_eval_drvs(cfg, v.target_verdicts)
    return v


# ---- activation ---------------------------------------------------------------


def switch_system(cfg: nix.Config, run: Run, new: Path, mode: str) -> bool:
    if cfg.platform == "nixos":
        s1 = run.step("set-system-profile", ["nix-env", "-p", str(cfg.system_profile), "--set", str(new)], sudo=True)
        if not s1.ok:
            return False
        s2 = run.step("switch-to-configuration-" + mode, [str(new / "bin/switch-to-configuration"), mode], sudo=True, env=cfg.env())
        return s2.ok
    if cfg.platform == "darwin":
        if mode != "switch":
            run.note(
                "darwin activation deferred (mode=%s); profile untouched — activate manually when ready: "
                "sudo nix-env -p %s --set %s && sudo %s/activate" % (mode, cfg.system_profile, new, new)
            )
            return False
        s1 = run.step("set-system-profile", ["nix-env", "-p", str(cfg.system_profile), "--set", str(new)], sudo=True, env=cfg.env())
        if not s1.ok:
            return False
        act_user = new / "activate-user"
        if act_user.exists():
            su = run.step("darwin-activate-user", [str(act_user)], env=cfg.env())
            if not su.ok:
                return False
        return run.step("darwin-activate", [str(new / "activate")], sudo=True, env=cfg.env()).ok
    return False


def rollback_system(cfg: nix.Config, run: Run) -> bool:
    s1 = run.step("rollback-profile", ["nix-env", "-p", str(cfg.system_profile), "--rollback"], sudo=True, env=cfg.env())
    if not s1.ok:
        return False
    if cfg.platform == "nixos":
        return run.step("rollback-switch", [str(cfg.system_profile / "bin/switch-to-configuration"), "switch"], sudo=True, env=cfg.env()).ok
    if cfg.platform == "darwin":
        act_user = cfg.system_profile / "activate-user"
        if act_user.exists():
            su = run.step("rollback-activate-user", [str(act_user)], env=cfg.env())
            if not su.ok:
                return False
        return run.step("rollback-activate", [str(cfg.system_profile / "activate")], sudo=True, env=cfg.env()).ok
    return run.step("rollback-activate", [str(cfg.system_profile / "activate")], sudo=True, env=cfg.env()).ok


def switch_hm(cfg: nix.Config, run: Run, new: Path) -> bool:
    env = dict(os.environ, HOME_MANAGER_BACKUP_EXT=HM_BACKUP_EXT)
    return run.step("hm-activate", [str(new / "activate")], env=env).ok


def generation_count(cfg: nix.Config) -> int:
    return len(nix.generations(cfg.system_profile))


# ---- post-activation evidence -------------------------------------------------------

UNIT_LINE_RE = re.compile(r"(?:would )?(stopp?ing|restarting|starting|reloading|activating)(?: the following units)?:?\s*(.+)", re.I)
HM_UNIT_LINE_RE = re.compile(r"(Starting|Restarting|Stopping|Reloading) (?:units?|services?): (.+)", re.I)


def units_from_activation(text: str, *, platform: str | None = None) -> dict[str, list[str]]:
    """Units named by switch-to-configuration / home-manager (sd-switch) or nix-darwin activation output."""
    if platform == "darwin":
        return darwin.units_from_darwin_activation(text)
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        m = UNIT_LINE_RE.search(line) or HM_UNIT_LINE_RE.search(line)
        if not m:
            continue
        verb = {
            "stopping": "stop",
            "stoping": "stop",
            "restarting": "restart",
            "starting": "start",
            "reloading": "reload",
            "activating": "activate",
        }.get(m.group(1).lower(), m.group(1).lower())
        units = [
            u.strip().rstrip(".")
            for u in re.split(r"[,\s]+", m.group(2))
            if u.strip().endswith((".service", ".socket", ".timer", ".target", ".path", ".mount"))
        ]
        if units:
            out.setdefault(verb, []).extend(units)
    if platform is None and not out:
        return darwin.units_from_darwin_activation(text)
    return out


def units_changed_since(user: bool, since_epoch: float, *, platform: str = "nixos") -> list[str]:
    """Units whose state changed after the timestamp (from systemd's own records; [] on darwin)."""
    if platform == "darwin":
        return []
    scope = ["--user"] if user else []
    res = _probe(["systemctl"] + scope + ["list-units", "--all", "--plain", "--no-legend", "--no-pager"], timeout=60)
    names = [l.split()[0] for l in (res.stdout if res else "").splitlines() if l.strip() and not l.startswith("●")]
    names = [n.lstrip("●").strip() for n in names if n]
    out = []
    for chunk in (names[i : i + 200] for i in range(0, len(names), 200)):
        res = _probe(["systemctl"] + scope + ["show", "-p", "Id,StateChangeTimestampMonotonic,StateChangeTimestamp"] + chunk, timeout=60)
        rec: dict[str, str] = {}
        for line in (res.stdout if res else "").splitlines() + [""]:
            if not line:
                if rec.get("Id") and rec.get("StateChangeTimestamp"):
                    try:
                        ts = datetime.strptime(rec["StateChangeTimestamp"].split(" ", 1)[1].rsplit(" ", 1)[0], "%Y-%m-%d %H:%M:%S").timestamp()
                        if ts >= since_epoch:
                            out.append(rec["Id"])
                    except (ValueError, IndexError):
                        pass
                rec = {}
                continue
            k, _, v = line.partition("=")
            rec[k] = v
    return sorted(set(out))


def switch_evidence(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    kind: str,
    since: str,
    since_epoch: float,
    activation_text: str,
    before: dict | None,
) -> Path:
    """Everything a reviewer needs after an activation: what changed, what restarted, what the logs say."""
    user = kind.startswith("hm")
    is_darwin = cfg.platform == "darwin" or (cfg.platform == "hm-only" and sys.platform == "darwin")
    plat = "darwin" if is_darwin else "nixos"

    units = units_from_activation(activation_text, platform=plat)
    changed = units_changed_since(user, since_epoch, platform=plat)
    units["state_changed_since_activation"] = changed
    lines = ["# post-%s evidence (since %s)" % (kind, since), ""]
    lines += ["## units touched by the activation", "", "```json", json.dumps(units, indent=1), "```", ""]
    after = health_snapshot(cfg, fx)
    if before is not None:
        lines += [
            "## health probes before -> after",
            "",
            "```json",
            json.dumps({"before": before, "after": after, "regressions": health_regressions(before, after)}, indent=1),
            "```",
            "",
        ]

    if is_darwin:
        ld_snap = darwin.launchd_snapshot(user=user)
        failed_labels = ld_snap["failed"]
        lines += [
            "## failed launchd services now (%s)" % ("user" if user else "system"),
            "",
            "```",
            ("\n".join(failed_labels) if failed_labels else "(none)"),
            "```",
            "",
        ]
        touched_labels = sorted(
            {
                u
                for us in units.values()
                for u in us
                if isinstance(u, str) and "." in u
            }
            | set(failed_labels)
        )
        for label in touched_labels[:40]:
            argv = darwin.launchd_status_argv(label, user=user)
            st = run.step(
                "post-status-" + re.sub(r"[^A-Za-z0-9_.-]", "_", label),
                argv,
                sudo=not user,
            )
            lines += ["## %s (exit %d)" % (label, st.exit), "", "```", (st.out + st.err).strip()[-3000:], "```", ""]
        log_rc, log_out = darwin.logs_since_darwin(since)
        lines += [
            "## macOS unified log since activation (exit %d)" % log_rc,
            "",
            "```",
            (log_out.strip() or "(nothing)")[-12000:],
            "```",
            "",
        ]
    else:
        scope = ["--user"] if user else []
        failed = run.step("post-failed-units", ["systemctl"] + scope + ["--failed", "--no-legend", "--plain", "--no-pager"])
        lines += ["## failed units now (%s)" % ("user" if user else "system"), "", "```", failed.out.strip() or "(none)", "```", ""]
        touched = sorted({u for us in units.values() for u in us if u.endswith((".service", ".socket", ".timer", ".target", ".path", ".mount"))})
        for u in touched[:40]:
            st = run.step("post-status-" + re.sub(r"[^A-Za-z0-9_.-]", "_", u), ["systemctl"] + scope + ["status", "--no-pager", "-n", "20", u])
            lines += ["## %s (exit %d)" % (u, st.exit), "", "```", (st.out + st.err).strip()[-3000:], "```", ""]
        tr = run.step("post-transitions", ["journalctl"] + scope + ["--since", since, "--no-pager", "-o", "short-iso", "_COMM=systemd"])
        trans = [l for l in tr.out.splitlines() if re.search(r"(Started|Stopped|Stopping|Starting|Reloaded|Failed|Reached target|Deactivated)", l)]
        lines += [
            "## systemd unit transitions since activation (%s)" % ("user" if user else "system"),
            "",
            "```",
            ("\n".join(trans[-200:]) or "(none)"),
            "```",
            "",
        ]
        jr = run.step("post-journal", ["journalctl"] + scope + ["--since", since, "-p", "warning", "--no-pager", "-o", "short-iso"])
        lines += [
            "## journal since activation, priority warning and above (%s)" % ("user" if user else "system"),
            "",
            "```",
            (jr.out.strip() or "(nothing)")[-12000:],
            "```",
            "",
        ]

    if kind.startswith("hm"):
        gen = cfg.hm_profile.resolve() if cfg.hm_profile.exists() else None
        lines += ["## aesthetics", "", "```json", json.dumps(aesthetics.report(cfg, fx, generation=gen), default=str), "```", ""]
    diff = run.dir / ("%s-diff.txt" % ("hm" if user else "system"))
    if diff.exists():
        lines += ["## closure diff (old -> new)", "", "```", diff.read_text()[-12000:], "```", ""]
    path = run.dir / ("post-%s.md" % kind)
    path.write_text("\n".join(lines) + "\n")
    return path
