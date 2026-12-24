"""Orchestration: adopt trees into git, bump per input, fix with an agent, prove, switch, PR, report."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from . import aesthetics, agent, docs, facts as facts_mod, nix, nix_graph, pr, prove, security
from .notify import notify
from . import store
from .store import Run, history_append, history_read, last_run_id, pending_add, pending_list, RUNS_DIR

GITIGNORE = ["result", "result-*", "*.bak", "*.old", "*.backup", "*.ihc-bak", "*.orig", "*.rej",
             "*.jpg", "*.jpeg", "*.png", "*.webp", "*.gif", ".direnv/", ".omc/", ".omo/", ".remember/", "claudedocs/", ".claude/settings.local.json"]


def _git(repo: Path, *args: str, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo)] + list(args), capture_output=True, text=True, check=check)


def is_git(repo: Path) -> bool:
    return _git(repo, "rev-parse", "--is-inside-work-tree").stdout.strip() == "true"


def _ensure_gitignore(repo: Path, extra: list[str]) -> list[str]:
    """Append missing ignore entries; returns what was added so callers can untrack matching files."""
    gi = repo / ".gitignore"
    have = gi.read_text().splitlines() if gi.exists() else []
    add = [e for e in GITIGNORE + extra if e not in have]
    if add:
        gi.write_text("\n".join(have + add) + "\n")
    return add


def adopt(cfg: nix.Config, run: Run, fx: dict) -> list[str]:
    """Put the live config trees under git so every change is reviewable and revertible. Idempotent."""
    notes = []
    secret_files = sorted({Path(s["file"]).name for s in fx.get("secrets", []) if s["kind"] == "secret-looking-filename"})
    for repo in cfg.config_repos:
        if not repo.exists():
            continue
        if not os.access(repo, os.W_OK) or any(not os.access(p, os.W_OK) for p in repo.glob("*.nix")):
            uid = os.getuid()
            gid = os.getgid()
            st = run.step("chown-" + repo.name, ["chown", "-R", "%d:%d" % (uid, gid), str(repo)], sudo=True)
            notes.append("%s: ownership taken by uid %d (%s); the tree was root-owned and the agent must edit it" % (repo, uid, "ok" if st.ok else "FAILED"))
        added = _ensure_gitignore(repo, secret_files)
        if added and is_git(repo):
            # files that were tracked before the rule existed stay tracked unless untracked explicitly
            run.step("git-untrack-" + repo.name, ["git", "rm", "-r", "-q", "--cached", "--ignore-unmatch", "--"] + [a.rstrip("/") for a in added], cwd=repo)
        if not is_git(repo):
            run.step("git-init-" + repo.name, ["git", "init", "-q"], cwd=repo)
            run.step("git-add-" + repo.name, ["git", "add", "-A"], cwd=repo)
            run.step("git-commit-" + repo.name, ["git", "commit", "-q", "-m", "ihc: adopt live tree (baseline)"], cwd=repo)
            notes.append("%s: initialised git and committed baseline (undo: rm -rf %s/.git)" % (repo, repo))
            inline = [s for s in fx.get("secrets", []) if s["kind"] != "secret-looking-filename" and str(s["file"]).startswith(str(repo))]
            if inline:
                where = ", ".join("%s:%s" % (Path(s["file"]).relative_to(repo), s["line"]) for s in inline[:6])
                notes.append("%s: inline secrets are now in local git history too (%s); move them to an env/sops file before adding any remote — ihc never adds remotes or pushes unless --pr is explicitly enabled" % (repo, where))
                notify("Secrets inside the config tree", "Now also in local git history: %s. Move them before adding a remote." % where, "normal")
        else:
            notes.append("%s: already a git repo" % repo)
    for name in docs.DOC_NAMES:
        src = Path(os.environ.get("IHC_SEED_DOCS", "")).expanduser() / name if os.environ.get("IHC_SEED_DOCS") else None
        dst = cfg.docs_dir / name
        if src and src.exists() and not dst.exists():
            shutil.copy(src, dst)
            notes.append("seeded %s" % dst)
    return notes


def lock_moves(repo: Path) -> list[str]:
    """Inputs whose locked rev differs between HEAD's flake.lock and the working copy (a bump made outside ihc)."""
    try:
        old = json.loads(_git(repo, "show", "HEAD:flake.lock").stdout)["nodes"]
        new = json.loads((repo / "flake.lock").read_text())["nodes"]
    except (ValueError, KeyError, OSError):
        return []
    names = {v: k for k, v in new.get("root", {}).get("inputs", {}).items() if isinstance(v, str)}

    def rev(nodes, n):
        return nodes[n].get("locked", {}).get("rev") or "?"

    return ["%s %s..%s" % (names.get(n, n), rev(old, n)[:8], rev(new, n)[:8])
            for n in sorted(set(old) & set(new)) if rev(old, n) != rev(new, n)]


def commit_drift(cfg: nix.Config, run: Run, msg: str) -> list[str]:
    committed = []
    for repo in cfg.config_repos:
        if not is_git(repo):
            continue
        status = _git(repo, "status", "--porcelain").stdout
        if status.strip():
            files = sorted({l[3:].strip() for l in status.splitlines() if len(l) > 3})
            moves = lock_moves(repo) if "flake.lock" in files and not msg.startswith("bump(") else []
            if moves:
                run.note("flake.lock moved outside a bump in %s: %s" % (repo.name, ", ".join(moves)))
                msg += "\n\nlock: " + ", ".join(moves)[:400]
            run.step("git-add-" + repo.name, ["git", "add", "-A"], cwd=repo)
            st = run.step("git-commit-" + repo.name, ["git", "commit", "-q", "-m", msg + "\n\nfiles: " + ", ".join(files)[:800]], cwd=repo)
            if st.ok:
                committed.append(str(repo))
    return committed


# ---- AST / eval-graph policy verification helpers ------------------------------


def _capture_eval_snapshot(cfg: nix.Config, invariants: list[str]) -> nix_graph.OptionSnapshot | None:
    """Best-effort batched Nix eval snapshot of protected + invariant options for before/after checks."""
    if os.environ.get("IHC_EVAL_POLICY", "1") == "0":
        return None
    if cfg.platform not in ("nixos", "darwin") or not cfg.host_attr:
        return None
    if not (cfg.flake_dir / "flake.nix").is_file() or not is_git(cfg.flake_dir):
        return None
    target_attr = (
        "%s#darwinConfigurations.%s" % (cfg.flake_dir, nix.nix_ast.quote_attr(cfg.host_attr))
        if cfg.platform == "darwin"
        else "%s#nixosConfigurations.%s" % (cfg.flake_dir, nix.nix_ast.quote_attr(cfg.host_attr))
    )
    opts = list(dict.fromkeys(list(agent.PROTECTED_EVAL_OPTIONS) + list(invariants) + ["services.openssh.enable"]))
    try:
        snap = nix_graph.eval_options(
            cfg.flake_dir,
            target_attr,
            opts,
            nix_args=cfg.nix_args(),
            env=cfg.env(),
            timeout=120,
        )
        return snap if snap.ok else None
    except Exception:
        return None


def _baseline_ast_report(cfg: nix.Config, fx: dict | None = None) -> dict[str, Any]:
    invariants = docs.invariant_options(cfg.docs_dir)
    files_meta = (fx or {}).get("config", {}).get("files", {})
    n_files = int(files_meta.get("system", 0)) + int(files_meta.get("hm", 0))
    return nix_graph.build_ast_verification_report(
        files_checked=n_files,
        ast_violations=(),
        eval_invariants_checked=invariants,
        eval_violations=(),
        eval_source="ast-fallback",
        unused_inputs=(fx or {}).get("unused_inputs") or (),
    )


def _check_policy(
    cfg: nix.Config,
    diff: str,
    invariants: list[str],
    *,
    before_eval: nix_graph.OptionSnapshot | None = None,
    after_eval: nix_graph.OptionSnapshot | None = None,
    fx: dict | None = None,
    run: Run | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Run full-file AST diff + optional eval-graph invariant verification + hunk diff policy."""
    repo_viols, ast_report = agent.policy_violations_for_repos(
        cfg,
        invariants,
        before_eval=before_eval,
        after_eval=after_eval,
    )
    diff_viols = agent.policy_violations(diff, invariants) if diff.strip() else []
    violations = sorted(set(repo_viols) | set(diff_viols))
    ast_report = dict(ast_report)
    ast_report["ast_violations"] = sorted(set(ast_report.get("ast_violations") or ()) | set(diff_viols))
    ast_report["unused_inputs"] = list((fx or {}).get("unused_inputs") or ast_report.get("unused_inputs") or ())
    ast_report["ok"] = not violations
    if run is not None:
        run.verdict["ast_verification"] = ast_report
    return violations, ast_report


# ---- fix loop -------------------------------------------------------------------


def _fix_loop_core(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    verdict: prove.Verdict,
    max_attempts: int,
    task: str | None = None,
    target: str = "all",
    eval_only: bool = False,
    allow_heavy: bool = True,
) -> tuple[prove.Verdict, dict[str, Any] | None]:
    summary = facts_mod.summary_lines(fx)
    if eval_only:
        summary = summary + ["DISK IS NEARLY FULL: verify with `nix eval --raw <attr>.drvPath` only; do NOT run nix build or home-manager build"]
    invariants = docs.invariant_options(cfg.docs_dir)
    # Capture before-edit eval snapshot when doing a task on an already-evaluating tree.
    before_eval = _capture_eval_snapshot(cfg, invariants) if task else None
    last_ast_report: dict[str, Any] | None = None

    for attempt in range(1, max_attempts + 1):
        if run.expired():
            run.note("run deadline reached; no more fix attempts")
            break
        failed = next((s for s in reversed(run.steps) if not s.ok and s.name.startswith(("build-", "eval-", "dry-activate"))), None)
        tail = failed.tail(150) if failed else "(no failing build step recorded)"
        prompt = agent.fix_prompt(cfg, summary, verdict.failed_step or "build", verdict.failed_target or target, tail, task)
        run.note("fix attempt %d/%d (%s)" % (attempt, max_attempts, verdict.failed_step or task))
        name, completed, last = agent.run_agent(cfg, run, prompt)
        if not name:
            run.note("no agent available or every agent failed: %s" % last)
            break
        diff = agent.diff_text(cfg)
        after_eval = _capture_eval_snapshot(cfg, invariants) if before_eval is not None else None
        violations, ast_report = _check_policy(
            cfg,
            diff,
            invariants,
            before_eval=before_eval,
            after_eval=after_eval,
            fx=fx,
            run=run,
        )
        last_ast_report = ast_report
        if violations:
            (run.dir / ("rejected-%d.diff" % attempt)).write_text(diff)
            agent.revert(cfg, run)
            pending_add("policy", "Agent change rejected by policy", "\n".join(violations) + "\n\nDiff kept at %s" % (run.dir / ("rejected-%d.diff" % attempt)), "Apply the change by hand if you agree, then `ihc pending resolve <id>`.")
            notify("Agent change rejected", "; ".join(violations)[:300], "critical")
            run.note("policy violations: " + "; ".join(violations))
            break
        if not agent.changed_files(cfg):
            run.note("agent %s made no changes: %s" % (name, last[:160]))
            if last.startswith("BLOCKED"):
                break
            continue
        (run.dir / ("fix-%d.diff" % attempt)).write_text(diff)
        heavy = [] if allow_heavy or eval_only else heavy_builds(cfg, run)
        if heavy:
            agent.revert(cfg, run)
            what = ", ".join("%s (%d min)" % (n, secs // 60) for n, secs in heavy)
            run.note("fix by %s needs local builds of %s; reverted" % (name, what))
            return prove.Verdict(ok=False, failed_step="heavy", failed_target=what), last_ast_report
        verdict = prove.check(cfg, run, fx, target, eval_only)
        if verdict.ok:
            run.note("fixed by %s on attempt %d: %s" % (name, attempt, last[:200]))
            return verdict, last_ast_report
    return verdict, last_ast_report


def fix_loop(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    verdict: prove.Verdict,
    max_attempts: int,
    task: str | None = None,
    target: str = "all",
    eval_only: bool = False,
    allow_heavy: bool = True,
    *,
    pr_cfg: pr.PRConfig | None = None,
) -> prove.Verdict:
    if pr_cfg and pr_cfg.enabled:
        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            wt_cfg = ws.cfg
            wt_fx = facts_mod.mine(wt_cfg)
            cur_verdict = verdict
            if not task and cur_verdict.failed_step == "initial-check":
                cur_verdict = prove.check(wt_cfg, run, wt_fx, target, eval_only)
                if cur_verdict.ok:
                    pr_res = pr.publish_pr(
                        ws.worktree_dir,
                        run,
                        ws.pr_cfg,
                        verdict=cur_verdict,
                        ast_report=_baseline_ast_report(wt_cfg, wt_fx),
                        summary=cur_verdict.summary(),
                        base_ref=ws.start_ref,
                        expected_remote_oid=ws.expected_remote_oid,
                    )
                    run.verdict["pr"] = pr_res.as_dict()
                    return cur_verdict
            res_verdict, ast_report = _fix_loop_core(
                wt_cfg, run, wt_fx, cur_verdict, max_attempts, task, target, eval_only, allow_heavy
            )
            if res_verdict.ok and agent.changed_files(wt_cfg):
                commit_drift(wt_cfg, run, "fix: %s (agent)" % (task or res_verdict.failed_step or "build")[:60])
            pr_res = pr.publish_pr(
                ws.worktree_dir,
                run,
                ws.pr_cfg,
                verdict=res_verdict,
                ast_report=ast_report or _baseline_ast_report(wt_cfg, wt_fx),
                summary=res_verdict.summary(),
                base_ref=ws.start_ref,
                expected_remote_oid=ws.expected_remote_oid,
            )
            run.verdict["pr"] = pr_res.as_dict()
            return res_verdict

    res_verdict, _ = _fix_loop_core(cfg, run, fx, verdict, max_attempts, task, target, eval_only, allow_heavy)
    return res_verdict


# ---- bump -----------------------------------------------------------------------


def _lock_revs(cfg: nix.Config) -> dict[str, str | None]:
    return {i.name: i.rev for i in nix.lock_inputs(cfg.flake_dir)}


def bump_order(inputs: list[nix.Input], only: list[str] | None) -> tuple[list[str], dict[str, str]]:
    skipped: dict[str, str] = {}
    names = []
    for i in sorted(inputs, key=lambda x: (x.name != "nixpkgs", x.name)):
        if only and i.name not in only:
            continue
        if i.pinned and not only:
            skipped[i.name] = "pinned to a commit in flake.nix"
            continue
        if i.local and not only:
            skipped[i.name] = "local checkout (%s); bump it by committing there" % i.ref
            continue
        names.append(i.name)
    return names, skipped


HEAVY_SECONDS = int(os.environ.get("IHC_HEAVY_MINUTES", "20")) * 60
HEAVY_DAYS = int(os.environ.get("IHC_HEAVY_DAYS", "7"))


def heavy_builds(cfg: nix.Config, run: Run) -> list[tuple[str, int]]:
    """Local source builds the current tree forces whose known cost (build ledger) adds up to a heavy run."""
    names = prove.fleet_local_builds(cfg, run)
    ledger = store.ledger_read()
    known = sorted(((n, ledger[n]["seconds"]) for n in dict.fromkeys(names) if n in ledger), key=lambda x: -x[1])
    return known if sum(s for _, s in known) >= HEAVY_SECONDS else []


def queue_heavy_split(cfg: nix.Config, input_name: str, heavy: list[tuple[str, int]]) -> None:
    """Ask the improve loop to move packages that rebuild from source on every bump onto their own slow input."""
    path = cfg.docs_dir / "MAINTENANCE.md"
    if not path.exists():
        return
    text = path.read_text()
    for pkg, secs in heavy:
        if "`%s` rebuilds from source" % pkg in text:
            continue
        item = ("- [ ] (risk: low) `%s` rebuilds from source on every `%s` bump (%d min last time; no configured binary cache has it). "
                "Give it its own slow-moving input (e.g. `%s-%s` pinned to the current `%s` rev) and take the package from that input, "
                "so `%s` can move daily while ihc bumps the slow input every %d days.\n" % (pkg, input_name, secs // 60, input_name, pkg, input_name, input_name, HEAVY_DAYS))
        if "## Queue" in text:
            head, tail = text.split("## Queue", 1)
            nl = tail.find("\n") + 1
            text = head + "## Queue" + tail[:nl] + "\n" + item + tail[nl:].lstrip("\n")
        else:
            text += "\n## Queue\n\n" + item
    path.write_text(text)


def _bump_core(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    only: list[str] | None,
    max_attempts: int,
    eval_only: bool = False,
    allow_heavy: bool = False,
) -> dict:
    inputs = nix.lock_inputs(cfg.flake_dir)
    names, skipped = bump_order(inputs, only)
    result: dict[str, Any] = {"bumped": [], "blocked": {}, "skipped": skipped, "deferred": {}, "last_verdict": None}
    lock = cfg.flake_dir / "flake.lock"
    for name in names:
        if run.expired():
            result["skipped"][name] = "run deadline reached"
            continue
        before = lock.read_text()
        revs_before = _lock_revs(cfg)
        st = run.step("flake-update-" + name, ["nix", "flake", "update", name] + cfg.nix_args(), cwd=cfg.flake_dir, env=cfg.env())
        if not st.ok:
            result["blocked"][name] = "flake update failed: " + st.tail(5)
            _git(cfg.flake_dir, "checkout", "HEAD", "--", "flake.lock")
            continue
        if lock.read_text() == before:
            result["skipped"][name] = "up to date"
            continue
        new_rev = _lock_revs(cfg).get(name)
        old_rev = revs_before.get(name)
        run.note("bump %s %s..%s" % (name, (old_rev or "?")[:8], (new_rev or "?")[:8]))
        heavy = [] if (allow_heavy or eval_only) else heavy_builds(cfg, run)
        if heavy:
            what = ", ".join("%s (%d min)" % (n, secs // 60) for n, secs in heavy)
            days = store.heavy_deferred(name)
            if days < HEAVY_DAYS:
                agent.revert(cfg, run)
                result["deferred"][name] = "rebuilds from source, no configured binary cache has it: %s (deferred %d/%d days)" % (what, days, HEAVY_DAYS)
                run.note("deferred bump %s: %s" % (name, result["deferred"][name]))
                queue_heavy_split(cfg, name, heavy)
                continue
            run.note("heavy bump %s allowed after %d days: %s" % (name, days, what))
        try:
            verdict = prove.check(cfg, run, fx, eval_only=eval_only)
            if not verdict.ok:
                verdict = fix_loop(cfg, run, fx, verdict, max_attempts, eval_only=eval_only)
        except BaseException:
            agent.revert(cfg, run)  # a crash or a kill must not leave the bumped lock in the tree
            run.note("bump %s aborted, lock restored" % name)
            raise
        if verdict.ok:
            commit_drift(cfg, run, "bump(%s): %s..%s" % (name, (old_rev or "?")[:8], (new_rev or "?")[:8]))
            result["bumped"].append("%s %s..%s" % (name, (old_rev or "?")[:8], (new_rev or "?")[:8]))
            result["last_verdict"] = verdict
            store.heavy_clear(name)
        else:
            failed = next((s for s in reversed(run.steps) if not s.ok and s.name.startswith(("build-", "eval-", "dry-activate"))), None)
            target_label = (" (%s)" % verdict.failed_target) if verdict.failed_target else ""
            result["blocked"][name] = "%s%s: %s" % (verdict.failed_step, target_label, (failed.tail(8) if failed else "")[:600])
            agent.revert(cfg, run)  # drops the lock change and any half-done agent edits
            run.note("blocked %s, lock restored" % name)
    return result


def bump(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    only: list[str] | None,
    max_attempts: int,
    eval_only: bool = False,
    allow_heavy: bool = False,
    *,
    pr_cfg: pr.PRConfig | None = None,
) -> dict:
    if pr_cfg and pr_cfg.enabled:
        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            wt_cfg = ws.cfg
            wt_fx = facts_mod.mine(wt_cfg)
            result = _bump_core(wt_cfg, run, wt_fx, only, max_attempts, eval_only=eval_only, allow_heavy=allow_heavy)
            verdict = result.get("last_verdict") or prove.Verdict(ok=not result["blocked"])
            ast_report = run.verdict.get("ast_verification") or _baseline_ast_report(wt_cfg, wt_fx)
            pr_res = pr.publish_pr(
                ws.worktree_dir,
                run,
                ws.pr_cfg,
                verdict=verdict,
                bumped=result["bumped"],
                blocked=result["blocked"],
                deferred=result["deferred"],
                ast_report=ast_report,
                summary=verdict.summary(),
                base_ref=ws.start_ref,
                expected_remote_oid=ws.expected_remote_oid,
            )
            result["pr"] = pr_res.as_dict()
            return result

    return _bump_core(cfg, run, fx, only, max_attempts, eval_only=eval_only, allow_heavy=allow_heavy)


# ---- improve (MAINTENANCE.md queue) ---------------------------------------------

QUEUE_RE = re.compile(r"^- \[ \] \(risk: (low|medium|high)\) (.+)$", re.M)


def next_queue_item(cfg: nix.Config, max_risk: str = "low") -> tuple[str, str] | None:
    p = cfg.docs_dir / "MAINTENANCE.md"
    if not p.exists():
        return None
    allowed = {"low": ("low",), "medium": ("low", "medium"), "high": ("low", "medium", "high")}[max_risk]
    for m in QUEUE_RE.finditer(p.read_text()):
        if m.group(1) in allowed:
            return m.group(0), m.group(2)
    return None


def tick_queue_item(cfg: nix.Config, line: str) -> None:
    p = cfg.docs_dir / "MAINTENANCE.md"
    p.write_text(p.read_text().replace(line, line.replace("- [ ]", "- [x]", 1), 1))


def improve(cfg: nix.Config, run: Run, fx: dict, max_attempts: int, max_risk: str = "low", eval_only: bool = False) -> str | None:
    item = next_queue_item(cfg, max_risk)
    if not item:
        return None
    line, task = item
    run.note("improve: " + task)
    verdict = prove.Verdict(ok=False, failed_step="improve", failed_target="all")
    fleet_note = "all targeted fleet configurations" if getattr(cfg, "fleet_mode", False) else "both system and home-manager"
    verdict = fix_loop(
        cfg,
        run,
        fx,
        verdict,
        max_attempts,
        task="MAINTENANCE.md queue item: " + task + "\nAfter the change, %s must still prove." % fleet_note,
        eval_only=eval_only,
    )
    if verdict.ok and agent.changed_files(cfg):
        tick_queue_item(cfg, line)
        commit_drift(cfg, run, "improve: " + task[:60])
        return task
    agent.revert(cfg, run)
    return None


# ---- docs follow the system ------------------------------------------------------------


def refresh_docs_if_changed(cfg: nix.Config, run: Run, fx: dict) -> str:
    """When the mined facts changed since the docs were last generated, the agent refreshes GOALS/MAINTENANCE
    (including the machine-readable sections); a failed citation check reverts the docs."""
    from .store import STATE_DIR
    marker = STATE_DIR / "docs-fingerprint"
    fp = fx.get("fingerprint", "")
    fx = facts_mod.mine(cfg)  # re-mine: the run may have changed the tree
    fp = fx.get("fingerprint", fp)
    if marker.exists() and marker.read_text().strip() == fp and (cfg.docs_dir / "GOALS.md").exists():
        return "unchanged"
    prompt = docs.regen_prompt(cfg, facts_mod.to_json(fx), cfg.docs_dir)
    name, ok, last = agent.run_agent(cfg, run, prompt)
    if not name:
        return "no agent"
    n, problems = docs.check_all(cfg)
    if problems:
        agent.revert(cfg, run)
        run.note("docs regen rejected: " + "; ".join(problems)[:300])
        return "rejected (%d citation problems)" % len(problems)
    commit_drift(cfg, run, "docs: refresh for changed facts (%s)" % name)
    marker.write_text(fp + "\n")
    return "refreshed by %s (%d citations)" % (name, n)


# ---- post-activation review ----------------------------------------------------------


def review(cfg: nix.Config, run: Run, fx: dict, kind: str, since: str, since_epoch: float, activation_text: str, before: dict | None, reactivate: bool = False) -> dict:
    """Collect what changed, let the agent verify it for real (logs, unit status, program checks), fix config regressions,
    re-prove, and — only when the caller allows it — re-activate home-manager."""
    # clean baseline first: anything uncommitted now is the user's, not the agent's
    commit_drift(cfg, run, "chore(ihc): commit uncommitted changes before review")
    evidence = prove.switch_evidence(cfg, run, fx, kind, since, since_epoch, activation_text, before)
    result: dict[str, Any] = {"kind": kind, "evidence": str(evidence), "verdict": "UNREVIEWED", "detail": ""}
    prompt = agent.review_prompt(cfg, facts_mod.summary_lines(fx), kind, evidence.read_text())
    invariants = docs.invariant_options(cfg.docs_dir)
    before_eval = _capture_eval_snapshot(cfg, invariants)
    name, completed, last = agent.run_agent(cfg, run, prompt)
    if not name:
        result["detail"] = "no agent available: " + last
        run.note("review %s: no agent (%s)" % (kind, last[:120]))
        return result
    verdict = last.split(" ", 1)[0].upper() if last else "UNKNOWN"
    result["verdict"], result["detail"], result["agent"] = verdict, last[:400], name
    diff = agent.diff_text(cfg)
    if diff.strip():
        after_eval = _capture_eval_snapshot(cfg, invariants) if before_eval is not None else None
        violations, _ = _check_policy(cfg, diff, invariants, before_eval=before_eval, after_eval=after_eval, fx=fx, run=run)
        if violations:
            (run.dir / "review-rejected.diff").write_text(diff)
            agent.revert(cfg, run)
            pending_add("policy", "Post-activation fix rejected by policy", "\n".join(violations) + "\n\nAgent's finding: " + last[:600] + "\nDiff kept at " + str(run.dir / "review-rejected.diff"), "Apply by hand if you agree, then `ihc pending resolve <id>`.")
            notify("ACTION NEEDED: %s regression found, fix blocked by policy" % kind, (last[:220] + " — see `ihc pending list`"), "critical")
            result["verdict"] = "BLOCKED"
            result["detail"] += " | fix rejected by policy: " + "; ".join(violations)[:200]
            return result
        (run.dir / "review-fix.diff").write_text(diff)
        v = prove.check(cfg, run, fx, kind)
        if not v.ok:
            agent.revert(cfg, run)
            result["verdict"] = "BLOCKED"
            result["detail"] += " | the fix did not build (%s); reverted" % v.failed_step
            return result
        commit_drift(cfg, run, "fix(post-%s review): %s" % (kind, last[:60]))
        if kind == "hm" and v.hm_path and reactivate:
            ok = prove.switch_hm(cfg, run, v.hm_path)
            result["reactivated"] = "switched" if ok else "FAILED"
            if ok:
                text = run.steps[-1].out + run.steps[-1].err
                prove.switch_evidence(cfg, run, fx, kind + "-after-fix", store_now(), time.time() - 5, text, None)
        else:
            result["reactivated"] = "built and committed; not activated (run `ihc switch --target %s` or wait for the nightly)" % kind
    if verdict == "BLOCKED":
        pending_add("review", "Post-%s review: regression the agent could not fix" % kind, last[:800] + "\n\nEvidence: " + str(evidence), "Fix by hand, then `ihc pending resolve <id>`.")
        notify("ACTION NEEDED: %s regression the agent could not fix" % kind, last[:220] + " — see `ihc pending list`", "critical")
    run.note("review %s: %s" % (kind, last[:200]))
    return result


def store_now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---- switch -----------------------------------------------------------------------


def _local_target_activatable(verdict: prove.Verdict, *, is_system: bool) -> bool:
    """In fleet mode, only activate targets that are local AND marked capability=='activate'."""
    if not verdict.target_verdicts:
        return True
    for tv in verdict.target_verdicts.values():
        t = tv.target
        kind_match = t.is_system if is_system else t.is_hm
        if kind_match and t.local and t.activatable:
            return True
    return False


def activate(cfg: nix.Config, run: Run, fx: dict, verdict: prove.Verdict, policy: str, force_mode: str | None = None, do_review: bool = True) -> dict:
    out: dict[str, Any] = {"hm": None, "system": None, "mode": None, "rollback": False, "review": {}}
    if policy == "never" or not verdict.ok:
        return out
    if verdict.hm_path and policy in ("auto", "hm-only") and _local_target_activatable(verdict, is_system=False):
        cur = cfg.hm_profile.resolve() if cfg.hm_profile.exists() else None
        if cur == verdict.hm_path:
            out["hm"] = "unchanged"
        else:
            since, since_epoch = store_now(), time.time() - 2
            before = prove.health_snapshot(cfg, fx)
            ok = prove.switch_hm(cfg, run, verdict.hm_path)
            out["hm"] = "switched" if ok else "FAILED"
            if ok and do_review:
                text = run.steps[-1].out + run.steps[-1].err
                out["review"]["hm"] = review(cfg, run, fx, "hm", since, since_epoch, text, before, reactivate=True)
    if verdict.system_path and policy in ("auto", "system-only") and _local_target_activatable(verdict, is_system=True):
        cur = nix.current_system()
        if cur == verdict.system_path:
            out["system"] = "unchanged"
            return out
        mode = force_mode or verdict.mode or "switch"
        busy = prove.busy(fx)
        if mode == "switch" and busy:
            if cfg.platform == "darwin":
                mode = "defer"
                verdict.mode_reasons.append("busy checks hit (%s) — deferring darwin activation" % ", ".join(busy))
            else:
                mode = "boot"
                verdict.mode_reasons.append("busy checks hit (%s) — activating at next boot instead" % ", ".join(busy))
        if cfg.platform == "darwin" and mode in ("defer", "boot"):
            out["mode"] = "defer"
            out["reasons"] = list(verdict.mode_reasons)
            out["system"] = "deferred"
            reason_text = "; ".join(out["reasons"]) or "guarded launchd service or busy check"
            manual_cmd = "sudo nix-env -p %s --set %s && sudo %s/activate" % (cfg.system_profile, verdict.system_path, verdict.system_path)
            run.note("darwin activation deferred: %s — profile untouched; activate manually when ready: %s" % (reason_text, manual_cmd))
            notify("ACTIVATION DEFERRED — nix-darwin", "%s\nRun manually when ready: %s" % (reason_text, manual_cmd), "critical")
            return out
        before = prove.health_snapshot(cfg, fx)
        since, since_epoch = store_now(), time.time() - 2
        ok = prove.switch_system(cfg, run, verdict.system_path, mode)
        out["mode"] = mode
        out["reasons"] = list(verdict.mode_reasons)
        if not ok:
            out["system"] = "FAILED"
            if prove.rollback_system(cfg, run):
                out["rollback"] = True
            return out
        if mode == "switch":
            after = prove.health_snapshot(cfg, fx)
            regs = prove.health_regressions(before, after)
            (run.dir / "health.json").write_text(json.dumps({"before": before, "after": after, "regressions": regs}, indent=2))
            if regs:
                run.note("health regressions: " + "; ".join(regs))
                out["rollback"] = prove.rollback_system(cfg, run)
                out["system"] = "rolled back"
                return out
            if do_review:
                text = run.steps[-1].out + run.steps[-1].err
                out["review"]["system"] = review(cfg, run, fx, "system", since, since_epoch, text, before)
        out["system"] = "switched" if mode == "switch" else "activated-at-boot"
    return out


# ---- gated security remediation ------------------------------------------------

SECURITY_GRACE_DAYS = int(os.environ.get("IHC_SECURITY_GRACE_DAYS", "1"))
SECURITY_BACKOFF_DAYS = int(os.environ.get("IHC_SECURITY_BACKOFF_DAYS", "30"))


def finding_key(f: dict) -> str:
    target = f.get("target") or ""
    file_part = f.get("file") or target
    return "%s:%s:%s" % (f.get("id"), file_part, f.get("line") if f.get("line") is not None else "")


def _security_fix_core(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    max_attempts: int,
    *,
    force: bool = False,
    rep: dict | None = None,
    eval_only: bool = False,
) -> dict:
    out: dict[str, Any] = {"attempted": False, "fixed": False, "reason": "", "held": [], "verdict": None}
    report = rep if rep is not None else security.report(cfg, fx)
    auto = [f for f in report.get("findings", []) if f.get("auto") is True]
    if not auto:
        return out
    if force:
        due = auto
    else:
        due = []
        for f in auto:
            ok, why = store.security_due(finding_key(f), SECURITY_GRACE_DAYS, SECURITY_BACKOFF_DAYS)
            (due if ok else out["held"]).append(f if ok else "%s (%s:%s): %s" % (f["id"], f["file"], f["line"], why))
        if out["held"]:
            run.note("security auto-fix held: " + "; ".join(out["held"])[:400])
    task = security.fix_task(dict(report, findings=due)) if due else None
    if not task:
        out["reason"] = "nothing due"
        return out
    out["attempted"] = True
    run.note("security auto-fix: %d finding(s) due" % len(due))
    keys = [] if force else [finding_key(f) for f in due]
    out["fixed"], out["reason"], verdict = _prove_fix(
        cfg,
        run,
        fx,
        task,
        keys,
        ", ".join(sorted({f["id"] for f in due})),
        max_attempts,
        eval_only=eval_only,
    )
    out["verdict"] = verdict
    out["report"] = report
    run.note("security auto-fix: " + out["reason"])
    return out


def security_fix(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    max_attempts: int,
    *,
    force: bool = False,
    rep: dict | None = None,
    eval_only: bool = False,
    pr_cfg: pr.PRConfig | None = None,
) -> dict:
    """Fix the auto class of security findings under the proof harness, with three gates.

    Accepted findings never arrive here (`security.report` moves them aside). A finding is not
    fixed the run it first appears, and a fix that fails to prove is not retried for a month
    (unless `force=True` via explicit `ihc security --fix`).
    """
    if pr_cfg and pr_cfg.enabled:
        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            wt_cfg = ws.cfg
            wt_fx = facts_mod.mine(wt_cfg)
            out = _security_fix_core(wt_cfg, run, wt_fx, max_attempts, force=force, rep=None, eval_only=eval_only)
            verdict = out.get("verdict") or prove.Verdict(ok=not out["attempted"] or out["fixed"])
            out["verdict"] = verdict
            ast_report = run.verdict.get("ast_verification") or _baseline_ast_report(wt_cfg, wt_fx)
            pr_res = pr.publish_pr(
                ws.worktree_dir,
                run,
                ws.pr_cfg,
                verdict=verdict,
                ast_report=ast_report,
                summary=verdict.summary(),
                security_report=out.get("report") or rep,
                base_ref=ws.start_ref,
                expected_remote_oid=ws.expected_remote_oid,
            )
            out["pr"] = pr_res.as_dict()
            return out

    out = _security_fix_core(cfg, run, fx, max_attempts, force=force, rep=rep, eval_only=eval_only)
    out.pop("report", None)
    return out


def _prove_fix(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    task: str,
    keys: list[str],
    what: str,
    max_attempts: int,
    allow_heavy: bool = True,
    *,
    eval_only: bool = False,
) -> tuple[bool, str, prove.Verdict]:
    """One gated security task through the agent and the proof; kept only if it proves."""
    verdict = fix_loop(
        cfg,
        run,
        fx,
        prove.Verdict(ok=False, failed_step="security", failed_target="all"),
        max_attempts,
        task,
        "all",
        eval_only,
        allow_heavy=allow_heavy,
    )
    if verdict.failed_step == "heavy":
        for k in keys:
            store.security_attempted(k, False)
        return False, "held: the fix needs local builds of %s; `ihc run --allow-heavy` lets it through" % verdict.failed_target, verdict
    changed = bool(agent.changed_files(cfg))
    fixed = bool(verdict.ok and changed)
    for k in keys:
        store.security_attempted(k, fixed)
    if fixed:
        commit_drift(cfg, run, "security: fix %s (agent)" % what[:60])
        return True, "fixed %s" % what, verdict
    if changed:
        agent.revert(cfg, run)
        return False, "the proof failed at %s; reverted" % (verdict.failed_step or "?"), verdict
    return False, "the agent changed nothing (it may have judged the finding deliberate, or the build not affected)", verdict


def aesthetics_fix(
    cfg: nix.Config,
    run: Run,
    fx: dict,
    *,
    generation: Path | None = None,
    max_attempts: int = 3,
    eval_only: bool = False,
    pr_cfg: pr.PRConfig | None = None,
) -> dict:
    """Have the agent make drifting aesthetic surfaces derive from the palette, prove, commit, and optionally PR."""

    def _do(work_cfg: nix.Config, work_fx: dict) -> tuple[dict, prove.Verdict, dict]:
        gen = generation or (work_cfg.hm_profile.resolve() if work_cfg.hm_profile.exists() else None)
        rep = aesthetics.report(work_cfg, work_fx, generation=gen)
        task = aesthetics.fix_task(rep)
        if not task:
            v_ok = prove.Verdict(ok=True)
            return {"attempted": False, "fixed": False, "reason": "nothing to fix", "verdict": v_ok}, v_ok, rep
        target = "all" if getattr(work_cfg, "fleet_mode", False) else "hm"
        v = fix_loop(
            work_cfg,
            run,
            work_fx,
            prove.Verdict(ok=False, failed_step="aesthetics", failed_target=target),
            max_attempts,
            task,
            target,
            eval_only,
        )
        changed = bool(agent.changed_files(work_cfg))
        fixed = bool(v.ok and changed)
        if fixed:
            commit_drift(work_cfg, run, "fix(aesthetics): derive every surface from the palette (agent)")
            reason = "fixed aesthetic drift"
        elif changed:
            agent.revert(work_cfg, run)
            reason = "proof failed at %s; reverted" % (v.failed_step or "?")
        else:
            reason = "the agent changed nothing"
        return {"attempted": True, "fixed": fixed, "reason": reason, "verdict": v}, v, rep

    if pr_cfg and pr_cfg.enabled:
        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            wt_cfg = ws.cfg
            wt_fx = facts_mod.mine(wt_cfg, runtime=False)
            out, v, rep = _do(wt_cfg, wt_fx)
            ast_report = run.verdict.get("ast_verification") or _baseline_ast_report(wt_cfg, wt_fx)
            pr_res = pr.publish_pr(
                ws.worktree_dir,
                run,
                ws.pr_cfg,
                verdict=v,
                ast_report=ast_report,
                summary=v.summary(),
                aesthetics_report=rep,
                base_ref=ws.start_ref,
                expected_remote_oid=ws.expected_remote_oid,
            )
            out["pr"] = pr_res.as_dict()
            return out

    out, _, _ = _do(cfg, fx)
    return out


def cve_remediate(cfg: nix.Config, run: Run, fx: dict, cve: dict | None, max_attempts: int, allow_heavy: bool = False) -> dict:
    """Act on the packages the scan marked as exploited in the wild, only as far as `security.tier`
    allows, behind the same gates as security_fix. Each build is closed only by the agent's own verdict
    on it. A proven fix's verdict is returned for activation."""
    out: dict[str, Any] = {"attempted": False, "fixed": False, "reason": "", "held": []}
    groups: dict[str, list[dict]] = {}
    for p in (cve or {}).get("packages") or []:
        if p.get("tier"):
            groups.setdefault(security.cve_key(p), []).append(p)
    due: dict[str, list[dict]] = {}
    for k, ps in groups.items():
        # one gate check per key: a second record of the same package would pass the first-sighting gate
        ok, why = store.security_due(k, SECURITY_GRACE_DAYS, SECURITY_BACKOFF_DAYS)
        if ok:
            due[k] = ps
        else:
            out["held"].append("%s %s: %s" % (ps[0]["pname"], ",".join(ps[0]["kev"]), why))
    if out["held"]:
        run.note("exploited-in-the-wild fix held: " + "; ".join(out["held"])[:400])
    if not due:
        out["reason"] = "nothing due"
        return out
    out["attempted"] = True
    pkgs = [p for ps in due.values() for p in ps]
    what = ", ".join("%s (%s)" % (ps[0]["pname"], ",".join(ps[0]["kev"])) for ps in due.values())
    run.note("exploited-in-the-wild fix (%s): %s" % ("/".join(sorted({p["tier"] for p in pkgs})), what))
    first = len(run.steps)
    out["fixed"], why, verdict = _prove_fix(cfg, run, fx, security.cve_task(pkgs), [], what, max_attempts, allow_heavy)
    said = security.cve_verdicts("\n".join(s.out for s in run.steps[first:] if s.name.startswith("agent-")))
    outcome: dict[str, set] = {}
    for k, ps in due.items():
        cleared = {}
        for p in ps:
            word, because = said.get(p["name"], ("", ""))
            ok = word == "NOT-AFFECTED" or (word == "FIXED" and out["fixed"])
            if ok or word == "OPEN":
                p["fix"] = "%s: %s" % (word.lower().replace("-", " "), because)
            else:
                p["fix"] = "open: the agent gave no verdict for this build" if out["fixed"] else why
            # a mitigation changed what the system does, so it stays in front of the user
            p["remedied"] = ok and (word == "NOT-AFFECTED" or p["tier"] == "upgrade")
            if p["remedied"]:
                cleared[p["name"]] = p["fix"]
            outcome.setdefault(word.lower().replace("-", " ") if ok else "open", set()).add(p["name"])
        store.security_attempted(k, out["fixed"], cleared)
    out["reason"] = "; ".join("%s: %s" % (w, ", ".join(sorted(ns))) for w, ns in outcome.items())
    if "open" in outcome and not out["fixed"]:
        out["reason"] += " (%s)" % why
    if out["fixed"]:
        out["verdict"] = verdict
    run.note("exploited-in-the-wild fix: " + out["reason"])
    return out


# ---- garbage collection --------------------------------------------------------

GC_KEEP_DAYS = int(os.environ.get("IHC_GC_KEEP_DAYS", "14"))


def delete_old_system_generations(cfg: nix.Config, run: Run, keep_days: int | None = None, step_name: str = "boot-old-generations") -> list[str]:
    """Delete only system generations older than keep_days that are neither /run/booted-system,
    /run/current-system, nor the active system profile generation. Returns deleted generation IDs."""
    days = GC_KEEP_DAYS if keep_days is None else keep_days
    if cfg.platform == "hm-only" or not prove.sudo_ok(cfg):
        return []
    ids = nix.deletable_system_generations(cfg.system_profile, days)
    if not ids:
        run.note("%s: no deletable system generations older than %dd (booted and current generations are protected)" % (step_name, days))
        return []
    st = run.step(step_name, ["nix-env", "-p", str(cfg.system_profile), "--delete-generations"] + ids, sudo=True)
    return ids if st.ok else []


def free_boot(cfg: nix.Config, run: Run, fx: dict) -> dict:
    """Drop boot entries of deleted generations; if /boot is still short, delete system generations
    older than GC_KEEP_DAYS (protecting /run/booted-system and the current generation) and drop their entries. Fresh facts."""
    prove.prune_boot(cfg, run, fx)
    fx = facts_mod.mine(cfg)
    if prove.boot_short(fx) and cfg.platform == "nixos" and prove.sudo_ok(cfg):
        deleted = delete_old_system_generations(cfg, run, GC_KEEP_DAYS, step_name="boot-old-generations")
        if deleted:
            fx = facts_mod.mine(cfg)
            prove.prune_boot(cfg, run, fx, force=True)
            fx = facts_mod.mine(cfg)
    return fx


def stale_profile_links(limit: int = 12) -> list[dict]:
    """Profile generation links that are not current, oldest first.

    `nixos-rebuild --profile-name X` and old per-user profiles each pin a whole closure, so a
    bounded collection cannot touch them however old they are. They are the usual reason a store
    stays full after a garbage collection, and deleting one destroys a rollback target the user
    made on purpose -- so ihc reports them and never removes them itself.
    """
    live = set()
    for cur in [Path("/nix/var/nix/profiles/system"), Path("/nix/var/nix/profiles/default")] + \
               list((Path.home() / ".local/state/nix/profiles").glob("*")) + \
               list((Path.home() / ".nix-profile").parent.glob(".nix-profile")):
        try:
            live.add(os.path.realpath(cur))
        except OSError:
            pass
    out = []
    for d in (Path("/nix/var/nix/profiles"), Path("/nix/var/nix/profiles/system-profiles")):
        if not d.is_dir():
            continue
        try:
            links = sorted(d.glob("*-link"))
        except OSError:
            continue
        for link in links:
            try:
                target = os.path.realpath(link)
                days = int((time.time() - link.lstat().st_mtime) / 86400)
            except OSError:
                continue
            if target in live:
                continue
            out.append({"link": str(link), "target": target, "days": days})
    out.sort(key=lambda r: -r["days"])
    return out[:limit]


def closure_sizes(run: Run, targets: list[str]) -> dict[str, int]:
    """One batched `nix path-info -S --json` (via nix_graph) for every target, with plain-text fallback."""
    if not targets:
        return {}
    try:
        infos = nix_graph.path_info(targets, closure_size=True)
        parsed = {p: info.closure_size for p, info in infos.items() if isinstance(info.closure_size, int)}
        if parsed:
            return parsed
    except Exception:
        pass
    st = run.step("profile-sizes", ["nix", "path-info", "-S"] + targets)
    sizes: dict[str, int] = {}
    for line in (st.out or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            sizes[parts[0]] = int(parts[1])
    return sizes


def user_profiles(cfg: nix.Config) -> list[Path]:
    """User-owned Nix profiles safe to age out with --delete-generations <N>d (never the system profile)."""
    sys_key = os.path.realpath(cfg.system_profile.parent) + "/" + cfg.system_profile.name
    candidates: list[Path] = []
    xdg_profiles = Path(os.environ.get("XDG_STATE_HOME") or "~/.local/state").expanduser() / "nix/profiles"
    per_user = Path("/nix/var/nix/profiles/per-user/%s" % cfg.user)
    for d in (xdg_profiles, per_user):
        if not d.is_dir():
            continue
        try:
            for p in sorted(d.iterdir()):
                if p.is_symlink() and not p.name.endswith("-link"):
                    candidates.append(p)
        except OSError:
            continue
    if cfg.hm_profile.is_symlink() or cfg.hm_profile.exists():
        candidates.append(cfg.hm_profile)
    seen: set[str] = set()
    out: list[Path] = []
    for p in candidates:
        key = os.path.realpath(p.parent) + "/" + p.name
        if key == sys_key or key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def collect_garbage(cfg: nix.Config, run: Run, fx: dict) -> dict:
    """Free store space when the store is short, then report what it could not reclaim.

    Bounded on purpose. Never runs `nix-collect-garbage -d` or `--delete-older-than` against the
    system profile, because either can delete a >IHC_GC_KEEP_DAYS /run/booted-system generation.
    Instead ages out user profiles, deletes only non-booted/non-current system generations older
    than IHC_GC_KEEP_DAYS by explicit ID, and collects unreachable store paths.
    """
    out: dict[str, Any] = {"ran": False, "freed_gib": 0.0, "still_short": False, "pinned": []}
    before = prove.store_short(fx)
    if before is None:
        return out
    out["ran"] = True
    for p in user_profiles(cfg):
        run.step("gc-profile-" + p.name, ["nix-env", "-p", str(p), "--delete-generations", "%dd" % GC_KEEP_DAYS])
    if cfg.platform != "hm-only" and prove.sudo_ok(cfg):
        delete_old_system_generations(cfg, run, GC_KEEP_DAYS, step_name="gc-system-generations")
        run.step("gc-store", ["nix-collect-garbage"], sudo=True)
    else:
        run.step("gc-store", ["nix-collect-garbage"])
    d = facts_mod.disk()
    after = d.get("nix_store", {}).get("free_gib")
    if after is not None:
        out["freed_gib"] = round(after - before, 2)
    run.note("garbage collection: freed %.1f GiB (kept generations newer than %d days)" % (out["freed_gib"], GC_KEEP_DAYS))
    if prove.store_short({"runtime": {"disk": d}}) is None:
        return out
    out["still_short"] = True
    stale = stale_profile_links()
    sizes = closure_sizes(run, [r["target"] for r in stale])
    for r in stale:
        r["gib"] = round(sizes.get(r["target"], 0) / 2**30, 1)
    out["pinned"] = stale
    if not stale or any(p["kind"] == "disk" for p in pending_list()):
        return out
    body = ["The store is still short after collecting garbage. These profile links are not the",
            "current generation, and each one pins a whole closure, so no collection can free them:",
            ""]
    body += ["  %5.1f GiB  %4d days old  %s" % (r["gib"], r["days"], r["link"]) for r in stale]
    body += ["", "Each is a rollback target somebody created on purpose, so ihc will not delete one."]
    pending_add("disk", "The Nix store is full and old profiles are pinning it",
                "\n".join(body),
                "Delete the ones you no longer want, then collect again:\n"
                "  sudo rm <link>\n  sudo nix-collect-garbage --delete-older-than %dd\n"
                "Then `ihc pending resolve <id>`." % GC_KEEP_DAYS)
    return out


# ---- ask: one-shot user-reported problem ---------------------------------------


def _ask_core(cfg: nix.Config, run: Run, fx: dict, question: str) -> tuple[dict, prove.Verdict | None, dict[str, Any] | None]:
    prompt = agent.ask_prompt(cfg, facts_mod.summary_lines(fx), question)
    invariants = docs.invariant_options(cfg.docs_dir)
    before_eval = _capture_eval_snapshot(cfg, invariants)
    name, completed, last = agent.run_agent(cfg, run, prompt)
    if not name:
        # A killed or failed agent can leave half-finished edits, and the nightly commits whatever is
        # uncommitted as "live drift". Revert them, and keep the diff in the run so no work is lost.
        if agent.changed_files(cfg):
            (run.dir / "unfinished.diff").write_text(agent.diff_text(cfg))
            agent.revert(cfg, run)
            last += "; its unfinished edits were reverted (kept in %s)" % (run.dir / "unfinished.diff")
        return {"verdict": "UNSOLVED", "detail": "the agent did not finish: " + last}, None, None
    word = next((w for w in ("FIXED", "BLOCKED", "UNSOLVED") if last.startswith(w)), None)
    detail = last.split(" ", 1)[1].strip() if word and " " in last else last
    if not agent.changed_files(cfg):
        if word == "FIXED":
            return {"verdict": "UNSOLVED", "detail": "the agent claimed a fix but changed nothing: " + detail}, None, None
        return {"verdict": word or "UNSOLVED", "detail": detail}, None, None
    diff = agent.diff_text(cfg)
    after_eval = _capture_eval_snapshot(cfg, invariants) if before_eval is not None else None
    violations, ast_report = _check_policy(cfg, diff, invariants, before_eval=before_eval, after_eval=after_eval, fx=fx, run=run)
    if violations:
        (run.dir / "rejected-ask.diff").write_text(diff)
        agent.revert(cfg, run)
        return {"verdict": "BLOCKED", "detail": "the change broke policy (%s); reverted. Agent said: %s" % ("; ".join(violations)[:200], detail)}, prove.Verdict(ok=False, failed_step="policy"), ast_report
    (run.dir / "ask.diff").write_text(diff)
    verdict = prove.check(cfg, run, fx)
    if not verdict.ok:
        verdict = fix_loop(cfg, run, fx, verdict, 2)
    if not verdict.ok:
        agent.revert(cfg, run)
        return {"verdict": "BLOCKED", "detail": "found and changed, but the proof failed at %s; reverted. Agent said: %s" % (verdict.failed_step, detail)}, verdict, ast_report
    commit_drift(cfg, run, "ask: " + question[:60])
    return {"verdict": "FIXED", "detail": detail + " — committed; it takes effect at the next activation", "changed": True}, verdict, ast_report


def ask(cfg: nix.Config, run: Run, fx: dict, question: str, *, pr_cfg: pr.PRConfig | None = None) -> dict:
    """Diagnose and fix a problem the user described; FIXED / BLOCKED / UNSOLVED, always with the why."""
    if pr_cfg and pr_cfg.enabled:
        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            wt_cfg = ws.cfg
            wt_fx = facts_mod.mine(wt_cfg)
            res, verdict, ast_report = _ask_core(wt_cfg, run, wt_fx, question)
            pr_res = pr.publish_pr(
                ws.worktree_dir,
                run,
                ws.pr_cfg,
                verdict=verdict or prove.Verdict(ok=res.get("verdict") == "FIXED"),
                ast_report=ast_report or _baseline_ast_report(wt_cfg, wt_fx),
                summary=res.get("detail", ""),
                base_ref=ws.start_ref,
                expected_remote_oid=ws.expected_remote_oid,
            )
            res["pr"] = pr_res.as_dict()
            return res

    res, _, _ = _ask_core(cfg, run, fx, question)
    return res


# ---- the scheduled run --------------------------------------------------------------


def _pipeline_body(
    cfg: nix.Config,
    run: Run,
    *,
    switch_policy: str,
    do_bump: bool,
    only: list[str] | None,
    max_attempts: int,
    do_improve: bool,
    improve_risk: str,
    allow_heavy: bool = False,
    eval_only_flag: bool = False,
    pr_mode: bool = False,
) -> tuple[int, prove.Verdict, dict, dict, dict, str | None, int | None, dict, dict | None]:
    fx = facts_mod.mine(cfg)
    (run.dir / "facts.json").write_text(facts_mod.to_json(fx))
    eval_only = bool(eval_only_flag)
    gc: dict[str, Any] = {"ran": False, "freed_gib": 0.0, "still_short": False, "pinned": []}
    if not pr_mode:
        gc = collect_garbage(cfg, run, fx)
        if gc["ran"]:
            fx = facts_mod.mine(cfg)
    short = prove.store_short(fx)
    if short is not None:
        eval_only = True
        msg = ("ihc collected garbage and freed %.1f GiB; " % gc["freed_gib"] if gc["ran"] else "") + \
              "/nix/store has %.1f GiB free (< %.0f GiB): this run proves by evaluation only and activates nothing. Free space (nh clean / nix-collect-garbage) to resume builds." % (short, prove.MIN_STORE_FREE_GIB)
        run.note(msg)
        notify("Disk nearly full: eval-only maintenance", msg, "critical")
        switch_policy = "never"
    if not pr_mode and not prove.sudo_ok(cfg) and switch_policy in ("auto", "system-only"):
        run.note("sudo -n unavailable: system activation disabled for this run (proofs still run)")
        switch_policy = "hm-only" if switch_policy == "auto" else "never"

    if not pr_mode:
        run.note("adopt: " + "; ".join(adopt(cfg, run, fx)))
        if prove.boot_short(fx):
            fx = free_boot(cfg, run, fx)
            if prove.boot_short(fx):
                d = fx["runtime"]["disk"]
                msg = "/boot has %.0f MiB free; ihc needs %.0f MiB (%.2fx a kernel and initrd of ~%.0f MiB). System activation is disabled until /boot has room (remove old system profiles, lower boot.loader.systemd-boot.configurationLimit, or grow /boot)." % (
                    d["boot"]["free_gib"] * 1024, d["boot_need_mib"] * prove.BOOT_MULTIPLIER, prove.BOOT_MULTIPLIER, d["boot_need_mib"])
                run.note(msg)
                notify("/boot is full", msg, "critical")
                if switch_policy in ("auto", "system-only"):
                    switch_policy = "hm-only" if switch_policy == "auto" else "never"
        drift = commit_drift(cfg, run, "chore(ihc): commit live drift before maintenance")
        if drift:
            run.note("committed user drift in " + ", ".join(drift))

    bumped: dict[str, Any] = {"bumped": [], "blocked": {}, "skipped": {}, "deferred": {}, "last_verdict": None}
    if do_bump:
        bumped = _bump_core(cfg, run, fx, only, max_attempts, eval_only, allow_heavy=allow_heavy)
    improved = improve(cfg, run, fx, max_attempts, improve_risk, eval_only=eval_only) if do_improve else None
    # Only the auto class is ever fixed unattended, and only after the gates in security_fix().
    secfix = _security_fix_core(cfg, run, fx, max_attempts, eval_only=eval_only) if not eval_only and not run.expired() else {"attempted": False, "fixed": False, "reason": "skipped", "held": []}
    secfix.pop("verdict", None)
    secfix.pop("report", None)
    verdict = bumped.get("last_verdict") if (bumped.get("last_verdict") and not improved and not secfix["fixed"]) else None
    if verdict is None:
        verdict = prove.check(cfg, run, fx, eval_only=eval_only)
        if not verdict.ok:
            verdict = fix_loop(cfg, run, fx, verdict, max_attempts, eval_only=eval_only)
            if verdict.ok:
                commit_drift(cfg, run, "fix: " + (verdict.failed_step or "build") + " (agent)")
    # Scanned before activation, so a proven fix for something exploited in the wild goes live this run.
    sec = security.report(cfg, fx)
    cvefix: dict[str, Any] = {"attempted": False, "fixed": False, "reason": "skipped", "held": []}
    if not eval_only and verdict.ok and security.cve_due() and not run.expired():
        fleet_paths = [tv.out_path for tv in verdict.target_verdicts.values() if tv.out_path]
        targets = list(dict.fromkeys(fleet_paths + [p for p in (verdict.system_path, verdict.hm_path) if p]))
        if targets:
            sec["cve"] = security.cve_scan(cfg, run, targets, sec["eval"].get("values"))
            if not run.expired():
                cvefix = cve_remediate(cfg, run, fx, sec["cve"], max_attempts, allow_heavy)
                verdict = cvefix.pop("verdict", None) or verdict
    act = activate(cfg, run, fx, verdict, switch_policy, do_review=not pr_mode)
    sec["auto_fix"] = secfix
    sec["cve_fix"] = cvefix
    sec["summary"] = security.summary_lines(sec)
    if secfix["attempted"]:
        sec["summary"].insert(1, "security auto-fix: " + secfix["reason"])
    elif secfix.get("held"):
        sec["summary"].insert(1, "security auto-fix held: " + "; ".join(secfix["held"])[:200])
    if cvefix["attempted"]:
        sec["summary"].insert(1, "exploited-in-the-wild fix: " + cvefix["reason"])
    elif cvefix.get("held"):
        sec["summary"].insert(1, "exploited-in-the-wild fix held: " + "; ".join(cvefix["held"])[:200])
    (run.dir / "security.json").write_text(json.dumps(sec, indent=2, default=str))
    security.escalate(sec)
    for line in sec["summary"][:2]:
        run.note("security: " + line)
    gens = prove.generation_count(cfg) if cfg.platform in ("nixos", "darwin") else None
    docs_result = "skipped (PR mode)" if pr_mode else refresh_docs_if_changed(cfg, run, fx)
    ast_report = run.verdict.get("ast_verification") or _baseline_ast_report(cfg, fx)
    code = 0 if verdict.ok and act.get("system") not in ("FAILED", "rolled back") and act.get("hm") != "FAILED" else 1
    return code, verdict, bumped, act, sec, improved, gens, {"gc": gc, "secfix": secfix, "docs": docs_result}, ast_report


def pipeline(
    cfg: nix.Config,
    run: Run,
    *,
    switch_policy: str,
    do_bump: bool,
    only: list[str] | None,
    max_attempts: int,
    do_improve: bool,
    improve_risk: str,
    allow_heavy: bool = False,
    eval_only: bool = False,
    pr_cfg: pr.PRConfig | None = None,
) -> int:
    pending_before = len(pending_list())
    pr_enabled = bool(pr_cfg and pr_cfg.enabled)
    eff_policy = pr.effective_switch_policy(switch_policy, pr_cfg)
    pr_dict: dict[str, Any] | None = None

    if pr_enabled and pr_cfg is not None:
        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            wt_cfg = ws.cfg
            code, verdict, bumped, act, sec, improved, gens, meta, ast_report = _pipeline_body(
                wt_cfg,
                run,
                switch_policy=eff_policy,
                do_bump=do_bump,
                only=only,
                max_attempts=max_attempts,
                do_improve=do_improve,
                improve_risk=improve_risk,
                allow_heavy=allow_heavy,
                eval_only_flag=eval_only,
                pr_mode=True,
            )
            pr_res = pr.publish_pr(
                ws.worktree_dir,
                run,
                ws.pr_cfg,
                verdict=verdict,
                bumped=bumped["bumped"],
                blocked=bumped["blocked"],
                deferred=bumped.get("deferred"),
                ast_report=ast_report,
                summary=verdict.summary(),
                security_report=sec,
                base_ref=ws.start_ref,
                expected_remote_oid=ws.expected_remote_oid,
            )
            pr_dict = pr_res.as_dict()
            if pr_res.status in ("error", "blocked"):
                code = 1
            revs = {k: (v or "")[:8] for k, v in _lock_revs(wt_cfg).items()}
    else:
        code, verdict, bumped, act, sec, improved, gens, meta, ast_report = _pipeline_body(
            cfg,
            run,
            switch_policy=eff_policy,
            do_bump=do_bump,
            only=only,
            max_attempts=max_attempts,
            do_improve=do_improve,
            improve_risk=improve_risk,
            allow_heavy=allow_heavy,
            eval_only_flag=eval_only,
            pr_mode=False,
        )
        revs = {k: (v or "")[:8] for k, v in _lock_revs(cfg).items()}

    verdict_payload = dict(
        verdict.as_dict(),
        bumped=bumped["bumped"],
        blocked=bumped["blocked"],
        skipped=bumped["skipped"],
        deferred=bumped.get("deferred", {}),
        gc=meta["gc"],
        improved=improved,
        security_fix=meta["secfix"],
        activation=act,
        generations=gens,
        docs=meta["docs"],
        security=sec["counts"],
        ast_verification=ast_report,
    )
    if pr_dict is not None:
        verdict_payload["pr"] = pr_dict
    run.verdict = verdict_payload
    run.write_report()

    hist_rec: dict[str, Any] = {
        "run": run.id,
        "ok": verdict.ok,
        "bumped": bumped["bumped"],
        "blocked": sorted(bumped["blocked"]),
        "deferred": bumped.get("deferred", {}),
        "improved": improved,
        "closure_bytes": verdict.closure_bytes,
        "activation": act,
        "generations": gens,
        "security": sec["counts"],
        "security_fix": meta["secfix"],
        "revs": revs,
    }
    if pr_dict is not None:
        hist_rec["pr"] = pr_dict
    history_append(hist_rec)
    escalated = escalate_repeated_blocks(bumped) if bumped.get("blocked") else []
    _notify_summary(verdict, bumped, act, improved, gens, run, escalated, pending_before, sec, pr_info=pr_dict)
    return code


BLOCKED_NIGHTS = 3


def escalate_repeated_blocks(bumped: dict) -> list[str]:
    """An input blocked BLOCKED_NIGHTS runs in a row is beyond the agent: hand it to the user once."""
    hist = history_read(50)
    escalated = []
    for name, why in bumped.get("blocked", {}).items():
        streak = 1
        for h in reversed(hist):
            if name in (h.get("blocked") or []):
                streak += 1
            else:
                break
        if streak >= BLOCKED_NIGHTS and not any(p["kind"] == "bump" and name in p["title"] for p in pending_list()):
            pending_add("bump", "Input %s blocked %d runs in a row" % (name, streak), why[:1200], "Fix the breakage by hand or pin the input, then `ihc pending resolve <id>`.")
            escalated.append(name)
    return escalated


def _notify_summary(
    verdict: prove.Verdict,
    bumped: dict,
    act: dict,
    improved: str | None,
    gens: int | None,
    run: Run,
    escalated: list[str] | None = None,
    pending_before: int = 0,
    security_report: dict | None = None,
    pr_info: dict | None = None,
) -> None:
    lines = []
    if bumped["bumped"]:
        lines.append("bumped: " + ", ".join(b.split(" ")[0] for b in bumped["bumped"]))
    if bumped["blocked"]:
        lines.append("blocked: " + ", ".join(bumped["blocked"]))
    for k, why in (bumped.get("deferred") or {}).items():
        lines.append("deferred %s: %s — the queue asks the agent to move it to a slow input; `ihc run --allow-heavy` forces the bump" % (k, why))
    if improved:
        lines.append("improved: " + improved[:80])
    if pr_info:
        pr_line = "PR (%s): %s" % (pr_info.get("status"), pr_info.get("pr_url") or pr_info.get("branch") or "")
        if pr_info.get("error"):
            pr_line += " — " + str(pr_info["error"])[:160]
        lines.append(pr_line)
    if act.get("hm"):
        lines.append("home-manager: " + act["hm"])
    if act.get("system"):
        lines.append("system: %s" % act["system"])
        if act.get("mode") == "boot":
            lines.append("REBOOT NEEDED: %s. The new generation is the default boot entry; the running system is unchanged until you reboot (the previous generation stays in the menu)."
                         % ("; ".join(act.get("reasons") or ["kernel or drivers changed"])))
        elif act.get("system") == "deferred":
            lines.append("ACTIVATION DEFERRED: %s. The system profile is unchanged; run `ihc switch --mode switch` when ready."
                         % ("; ".join(act.get("reasons") or ["guarded launchd service or busy check"])))
    blocked_reviews = []
    for k, rv in (act.get("review") or {}).items():
        lines.append("post-%s review: %s" % (k, (rv.get("verdict", "?") + " " + rv.get("detail", ""))[:160]))
        if rv.get("verdict") == "BLOCKED":
            blocked_reviews.append(k)
    if escalated:
        lines.append("action: inputs blocked %d runs in a row need you: %s" % (BLOCKED_NIGHTS, ", ".join(escalated)))
    lines += (security_report or {}).get("summary", [])[:2]
    new_pending = len(pending_list()) - pending_before
    if new_pending > 0:
        lines.append("action: %d new pending decision(s) — run `ihc pending list`" % new_pending)
    if act.get("rollback"):
        lines.append("ROLLED BACK after health regression — see %s" % (run.dir / "health.json"))
    if gens is not None and gens < 2:
        lines.append("WARNING: only %d system generation kept — no rollback target. Fix generation retention (see MAINTENANCE.md)." % gens)
    reboot = act.get("mode") == "boot" and act.get("system") == "activated-at-boot"
    deferred_act = act.get("system") == "deferred"
    pr_failed = bool(pr_info and pr_info.get("status") in ("error", "blocked"))
    needs_user = bool(blocked_reviews or escalated or new_pending > 0 or reboot or deferred_act or pr_failed)
    urgency = "critical" if (not verdict.ok or act.get("rollback") or act.get("system") == "FAILED" or (gens is not None and gens < 2) or needs_user) else ("normal" if (bumped["bumped"] or improved or act.get("system") == "switched" or act.get("hm") == "switched" or (pr_info and pr_info.get("status") in ("created", "updated"))) else "low")
    prefix = "REBOOT NEEDED — " if reboot else "ACTIVATION DEFERRED — " if deferred_act else "ACTION NEEDED — " if needs_user else ""
    title = prefix + "Maintenance %s" % ("failed at %s" % verdict.failed_step if not verdict.ok else "ok")
    notify(title, "\n".join(lines) or "nothing to do", urgency)


# ---- status ------------------------------------------------------------------------------


def status_text(cfg: nix.Config) -> str:
    fx = facts_mod.mine(cfg)
    lines = facts_mod.summary_lines(fx)
    hist = history_read(20)
    last_ok = next((h for h in reversed(hist) if h.get("ok")), None)
    last = hist[-1] if hist else None
    lines.append("last run: %s %s" % (last["run"], "ok" if last["ok"] else "FAILED") if last else "last run: none")
    lines.append("last successful run: %s" % (last_ok["run"] if last_ok else "never"))
    if last and last.get("pr"):
        pr_rec = last["pr"]
        lines.append("last PR: %s %s" % (pr_rec.get("status", "?"), pr_rec.get("pr_url") or pr_rec.get("branch") or ""))
    if last and last.get("blocked"):
        lines.append("blocked inputs (last run): " + ", ".join(last["blocked"]))
    for k, why in ((last or {}).get("deferred") or {}).items():
        lines.append("deferred bump (last run): %s — %s" % (k, why))
    pend = pending_list()
    if pend:
        lines.append("pending decisions (%d): run `ihc pending list`" % len(pend))
        for p in pend:
            lines.append("  - %s: %s" % (p["id"], p["title"]))
    rid = last_run_id()
    if rid:
        rep = RUNS_DIR / rid / "report.json"
        if rep.exists():
            try:
                lines.append("last evidence run: %s -> %s" % (rid, json.loads(rep.read_text()).get("verdict", {}).get("summary", "?")))
            except ValueError:
                pass
        lines.append("evidence: %s" % (RUNS_DIR / rid))
    return "\n".join(lines)
