"""ihc command line. `dispatch(argv)` is the in-process entry used by the MCP server."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
from pathlib import Path

from . import __version__, pr, store


def _cfg(args, *, use_eval: bool = False):
    from . import fleet, nix

    fleet_flag = getattr(args, "fleet", None)
    hosts_flag = getattr(args, "hosts", None)
    is_static = bool(getattr(args, "static", False))
    env_fleet = bool(os.environ.get("IHC_FLEET", "").strip())
    env_hosts = bool(os.environ.get("IHC_HOSTS", "").strip())
    want_eval = (not is_static) and (use_eval or bool(fleet_flag) or bool(hosts_flag) or env_fleet or env_hosts)
    try:
        return nix.discover(
            getattr(args, "flake", None),
            fleet=True if fleet_flag else None,
            hosts=hosts_flag or None,
            use_eval=want_eval,
        )
    except fleet.FleetSelectionError as exc:
        raise SystemExit("ihc: %s" % exc)


def _pr_cfg(args, command: str) -> pr.PRConfig:
    return pr.pr_config_from_args_and_env(args, command=command)


def _print_pr(pr_info: dict | None) -> None:
    if not pr_info:
        return
    status = pr_info.get("status", "?")
    target = pr_info.get("pr_url") or pr_info.get("branch") or ""
    extra = (" — " + str(pr_info["error"])) if pr_info.get("error") else ""
    print("pr: %s%s%s" % (status, (" " + target) if target else "", extra))


def _print_fleet_verdict(v) -> None:
    tvs = getattr(v, "target_verdicts", None) or {}
    if len(tvs) <= 1 and not any(not tv.target.local for tv in tvs.values()):
        return
    print("targets:")
    for tid, tv in tvs.items():
        t = tv.target
        status = "ok" if tv.ok else ("FAILED (%s)" % (tv.failed_step or "error"))
        sys_str = t.system or "-"
        size = ("%.1f MiB" % (tv.closure_bytes / 2**20)) if tv.closure_bytes is not None else "-"
        note = ("; " + ", ".join(tv.notes)) if tv.notes else ""
        print("  %-22s %-12s %-15s %-12s %-12s %s%s" % (tid, t.kind, sys_str, tv.proof_level, status, size, note))


def cmd_facts(args) -> int:
    from . import facts
    fx = facts.mine(_cfg(args), runtime=not args.static)
    print(facts.to_json(fx) if args.json else "\n".join(facts.summary_lines(fx)))
    return 0


def cmd_status(args) -> int:
    from .run import status_text
    print(status_text(_cfg(args)))
    return 0


def cmd_adopt(args) -> int:
    from . import facts
    from .run import adopt
    from .store import lock, new_run
    cfg = _cfg(args)
    with lock():
        run = new_run("adopt")
        notes = adopt(cfg, run, facts.mine(cfg))
        run.verdict = {"ok": True, "summary": "adopted"}
        run.write_report()
    print("\n".join(notes))
    return 0


def cmd_check(args) -> int:
    from . import facts, prove
    from .store import lock, new_run
    cfg = _cfg(args)
    with lock():
        run = new_run("check")
        fx = facts.mine(cfg)
        eval_only = args.eval_only
        short = prove.store_short(fx)
        if short is not None and not args.force and not eval_only:
            print("/nix/store has %.1f GiB free: proving by evaluation only (use --force to build anyway)" % short)
            eval_only = True
        v = prove.check(cfg, run, fx, args.target, eval_only)
        run.verdict = v.as_dict()
        run.write_report()
    print(v.summary())
    _print_fleet_verdict(v)
    if v.units:
        print("dry-activate: " + json.dumps(v.units))
    if v.mode_reasons:
        print("mode reasons: " + "; ".join(v.mode_reasons))
    if not v.ok:
        failed = next((s for s in reversed(run.steps) if not s.ok), None)
        if failed:
            print(failed.tail(40))
    print("evidence: %s" % run.dir)
    return 0 if v.ok else 1


def cmd_bump(args) -> int:
    from . import facts
    from .run import bump, commit_drift
    from .store import lock, new_run
    cfg = _cfg(args)
    pr_cfg = _pr_cfg(args, "bump")
    with lock():
        run = new_run("bump")
        fx = facts.mine(cfg)
        if not pr_cfg.enabled:
            commit_drift(cfg, run, "chore(ihc): commit live drift before bump")
        res = bump(
            cfg,
            run,
            fx,
            args.inputs or None,
            args.max_attempts,
            eval_only=args.eval_only,
            allow_heavy=args.allow_heavy,
            pr_cfg=pr_cfg,
        )
        run.verdict = {
            "ok": not res["blocked"] and (res.get("pr", {}).get("status") not in ("error", "blocked")),
            "summary": "bumped %d, blocked %d" % (len(res["bumped"]), len(res["blocked"])),
            **{k: v for k, v in res.items() if k != "last_verdict"},
        }
        run.write_report()
    print(json.dumps({k: v for k, v in res.items() if k != "last_verdict"}, indent=2))
    _print_pr(res.get("pr"))
    print("evidence: %s" % run.dir)
    pr_bad = res.get("pr", {}).get("status") in ("error", "blocked")
    return 0 if not res["blocked"] and not pr_bad else 1


def cmd_fix(args) -> int:
    from . import facts, prove
    from .run import commit_drift, fix_loop
    from .store import lock, new_run
    cfg = _cfg(args)
    pr_cfg = _pr_cfg(args, "fix")
    with lock():
        run = new_run("fix")
        fx = facts.mine(cfg)
        if pr_cfg.enabled:
            init_v = prove.Verdict(ok=False, failed_step="task" if args.task else "initial-check", failed_target=args.target)
            v = fix_loop(cfg, run, fx, init_v, args.max_attempts, args.task, args.target, args.eval_only, pr_cfg=pr_cfg)
            pr_info = run.verdict.get("pr")
            ast_ver = run.verdict.get("ast_verification")
            extra = {}
            if pr_info:
                extra["pr"] = pr_info
            if ast_ver:
                extra["ast_verification"] = ast_ver
            run.verdict = dict(v.as_dict(), **extra)
            run.write_report()
        else:
            commit_drift(cfg, run, "chore(ihc): commit live drift before fix")
            if args.task:
                v = prove.Verdict(ok=False, failed_step="task", failed_target=args.target)
            else:
                v = prove.check(cfg, run, fx, args.target, args.eval_only)
                if v.ok:
                    print("nothing to fix: " + v.summary())
                    run.verdict = v.as_dict()
                    run.write_report()
                    return 0
            v = fix_loop(cfg, run, fx, v, args.max_attempts, args.task, args.target, args.eval_only)
            if v.ok:
                commit_drift(cfg, run, "fix: %s (agent)" % (args.task or v.failed_step or "build")[:60])
            ast_ver = run.verdict.get("ast_verification")
            run.verdict = dict(v.as_dict(), **({"ast_verification": ast_ver} if ast_ver else {}))
            run.write_report()
            pr_info = None
    print(v.summary())
    _print_fleet_verdict(v)
    _print_pr(pr_info)
    print("evidence: %s" % run.dir)
    pr_bad = bool(pr_info and pr_info.get("status") in ("error", "blocked"))
    return 0 if v.ok and not pr_bad else 1


def cmd_ask(args) -> int:
    from . import facts
    from .notify import notify
    from .run import ask, commit_drift
    from .store import lock, new_run
    cfg = _cfg(args)
    pr_cfg = _pr_cfg(args, "ask")
    with lock():
        run = new_run("ask")
        fx = facts.mine(cfg)
        if not pr_cfg.enabled:
            commit_drift(cfg, run, "chore(ihc): commit live drift before ask")
        res = ask(cfg, run, fx, args.question, pr_cfg=pr_cfg)
        run.verdict = res
        run.write_report()
    print("%s: %s" % (res["verdict"], res.get("detail", "")))
    _print_pr(res.get("pr"))
    print("evidence: %s" % run.dir)
    notify("ihc ask: " + res["verdict"], (args.question[:100] + " — " + res.get("detail", ""))[:300], "normal")
    pr_bad = res.get("pr", {}).get("status") in ("error", "blocked")
    return 0 if res["verdict"] == "FIXED" and not pr_bad else 1


def cmd_switch(args) -> int:
    from . import facts, prove
    from .run import activate, free_boot
    from .store import lock, new_run
    cfg = _cfg(args)
    with lock():
        run = new_run("switch")
        fx = facts.mine(cfg)
        if prove.boot_short(fx):
            fx = free_boot(cfg, run, fx)
        v = prove.check(cfg, run, fx, args.target)
        act = {}
        if v.ok:
            policy = {"all": "auto", "hm": "hm-only", "system": "system-only"}[args.target]
            if prove.boot_short(fx) and policy != "hm-only" and not args.force:
                print("/boot is short on space: system activation refused (use --force to override)")
                policy = "hm-only" if policy == "auto" else "never"
            act = activate(cfg, run, fx, v, policy, None if args.mode == "auto" else args.mode, do_review=not args.no_review)
        run.verdict = dict(v.as_dict(), activation=act)
        run.write_report()
    print(v.summary())
    _print_fleet_verdict(v)
    print(json.dumps(act))
    print("evidence: %s" % run.dir)
    return 0 if v.ok and act.get("system") not in ("FAILED", "rolled back") and act.get("hm") != "FAILED" else 1


def cmd_review(args) -> int:
    """Review an activation that already happened: what changed since <since>, is it healthy, fix if not."""
    from datetime import datetime
    from . import facts
    from .run import review
    from .store import lock, new_run
    cfg = _cfg(args)
    with lock():
        run = new_run("review")
        fx = facts.mine(cfg)
        (run.dir / "facts.json").write_text(facts.to_json(fx))
        profile = cfg.hm_profile if args.target == "hm" else cfg.system_profile
        since_epoch = profile.lstat().st_mtime if not args.since else datetime.strptime(args.since, "%Y-%m-%d %H:%M:%S").timestamp()
        since = datetime.fromtimestamp(since_epoch).strftime("%Y-%m-%d %H:%M:%S")
        res = review(cfg, run, fx, args.target, since, since_epoch, "", None, reactivate=args.activate)
        run.verdict = {"ok": res["verdict"] in ("HEALTHY", "FIXED"), "summary": "review %s: %s %s" % (args.target, res["verdict"], res["detail"][:120]), **res}
        run.write_report()
    print(json.dumps(res, indent=2))
    print("evidence: %s" % run.dir)
    return 0 if res["verdict"] in ("HEALTHY", "FIXED") else 1


def cmd_run(args) -> int:
    from .run import pipeline
    from .store import lock, new_run
    cfg = _cfg(args)
    pr_cfg = _pr_cfg(args, "run")
    with lock():
        run = new_run("run")
        code = pipeline(
            cfg,
            run,
            switch_policy=args.switch,
            do_bump=not args.no_bump,
            only=args.inputs or None,
            max_attempts=args.max_attempts,
            do_improve=args.improve,
            improve_risk=args.improve_risk,
            allow_heavy=args.allow_heavy,
            eval_only=args.eval_only,
            pr_cfg=pr_cfg,
        )
    print(json.dumps(run.verdict, indent=2, default=str))
    _print_pr(run.verdict.get("pr"))
    print("evidence: %s" % run.dir)
    return code


def cmd_docs(args) -> int:
    from . import docs, facts, agent
    cfg = _cfg(args)
    if args.action == "check":
        n, problems = docs.check_all(cfg, args.dir)
        print("%d citations checked" % n)
        for p in problems:
            print("problem: " + p)
        return 1 if problems else 0
    from .run import commit_drift
    from .store import lock, new_run
    with lock():
        run = new_run("docs")
        fx = facts.mine(cfg)
        prompt = docs.regen_prompt(cfg, facts.to_json(fx), args.dir or cfg.docs_dir)
        name, ok, last = agent.run_agent(cfg, run, prompt)
        n, problems = docs.check_all(cfg, args.dir)
        if problems:
            print("regeneration rejected: " + "; ".join(problems))
            agent.revert(cfg, run)
            run.verdict = {"ok": False, "summary": "docs citations failed"}
            run.write_report()
            return 1
        commit_drift(cfg, run, "docs: refresh GOALS.md / MAINTENANCE.md (%s)" % name)
        run.verdict = {"ok": True, "summary": "docs refreshed by %s: %s" % (name, last[:120])}
        run.write_report()
    print("docs refreshed by %s; %d citations ok" % (name, n))
    return 0


def cmd_aesthetics(args) -> int:
    """Does the configured look derive from one source of truth on every surface?"""
    from . import aesthetics, facts
    cfg = _cfg(args)
    fx = facts.mine(cfg, runtime=False)
    gen = args.generation or (cfg.hm_profile.resolve() if cfg.hm_profile.exists() else None)
    rep = aesthetics.report(cfg, fx, generation=gen)
    if args.json:
        print(json.dumps(rep, indent=2, default=str))
    else:
        print("\n".join(rep["summary"]))
    if not args.fix:
        return 0
    task = aesthetics.fix_task(rep)
    if not task:
        print("nothing to fix")
        return 0
    from . import prove
    from .run import aesthetics_fix, commit_drift
    from .store import lock, new_run
    pr_cfg = _pr_cfg(args, "aesthetics")
    with lock():
        run = new_run("aesthetics")
        if not pr_cfg.enabled:
            commit_drift(cfg, run, "chore(ihc): commit live drift before aesthetics fix")
        res = aesthetics_fix(cfg, run, fx, generation=gen, max_attempts=args.max_attempts, eval_only=args.eval_only, pr_cfg=pr_cfg)
        v = res.get("verdict") or prove.Verdict(ok=True)
        ast_ver = run.verdict.get("ast_verification")
        extra = {}
        if res.get("pr"):
            extra["pr"] = res["pr"]
        if ast_ver:
            extra["ast_verification"] = ast_ver
        run.verdict = dict(v.as_dict(), **extra)
        run.write_report()
    print(v.summary())
    _print_pr(res.get("pr"))
    print("evidence: %s" % run.dir)
    pr_bad = res.get("pr", {}).get("status") in ("error", "blocked")
    return 0 if v.ok and not pr_bad else 1


def cmd_security(args) -> int:
    """What in this configuration grants privilege, exposes a credential, or is known-vulnerable?"""
    from . import facts, security
    cfg = _cfg(args)
    fx = facts.mine(cfg)
    rep = security.report(cfg, fx)
    if args.cve:
        from .store import lock, new_run
        with lock():
            run = new_run("security")
            rep["cve"] = security.cve_scan(cfg, run, security.scan_targets(cfg), rep["eval"].get("values"))
            run.verdict = {"ok": True, "summary": "security scan"}
            run.write_report()
        rep["summary"] = security.summary_lines(rep)
    print(json.dumps(rep, indent=2, default=str) if args.json else "\n".join(rep["summary"]))
    if not args.fix:
        return 0
    task = security.fix_task(rep)
    if not task:
        print("nothing here is safe to fix automatically; the rest are decisions (`ihc pending list`)")
        return 0
    from . import prove
    from .run import commit_drift, security_fix
    from .store import lock, new_run
    pr_cfg = _pr_cfg(args, "security")
    with lock():
        run = new_run("security")
        if not pr_cfg.enabled:
            commit_drift(cfg, run, "chore(ihc): commit live drift before security fix")
        res = security_fix(cfg, run, fx, args.max_attempts, force=True, rep=rep, eval_only=args.eval_only, pr_cfg=pr_cfg)
        v = res.get("verdict") or prove.Verdict(ok=not res.get("attempted") or bool(res.get("fixed")))
        ast_ver = run.verdict.get("ast_verification")
        extra = {}
        if res.get("pr"):
            extra["pr"] = res["pr"]
        if ast_ver:
            extra["ast_verification"] = ast_ver
        run.verdict = dict(v.as_dict(), **extra)
        run.write_report()
    print(v.summary())
    _print_pr(res.get("pr"))
    print("evidence: %s" % run.dir)
    pr_bad = res.get("pr", {}).get("status") in ("error", "blocked")
    return 0 if v.ok and not pr_bad else 1


def cmd_notify(args) -> int:
    from .notify import notify
    return 0 if notify(args.title, args.body, args.urgency) or args.quiet else 1


def cmd_pending(args) -> int:
    from .store import pending_list, pending_resolve
    if args.action == "list":
        for p in pending_list():
            print("%s  %s\n  %s\n  resolve: %s\n" % (p["id"], p["title"], p["body"].replace("\n", "\n  "), p["resolve"]))
        return 0
    return 0 if pending_resolve(args.id) else 1


def cmd_mcp(args) -> int:
    from .mcp import serve
    serve()
    return 0


def _add_fleet_args(sp: argparse.ArgumentParser) -> None:
    # Always use SUPPRESS so flags placed before the subcommand (`ihc --fleet check`) are never
    # clobbered by subparser defaults (`ihc check --fleet` works identically).
    sp.add_argument("--fleet", action="store_true", default=argparse.SUPPRESS, help="target all discovered NixOS, nix-darwin, and home-manager configurations (also $IHC_FLEET=1)")
    sp.add_argument("--hosts", default=argparse.SUPPRESS, help="comma-separated host/target selectors (id, name, kind:<k>, tag:<t>, glob; also $IHC_HOSTS)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ihc", description="proof-first Nix maintenance loop driven by your already-logged-in agent CLIs")
    p.add_argument("--version", action="version", version="ihc " + __version__)
    p.add_argument("--flake", help="flake directory (default: discovered, or $IHC_FLAKE)")
    p.add_argument("-v", "--verbose", action="store_true", help="stream every command's output to stderr (also $IHC_VERBOSE=1)")
    _add_fleet_args(p)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("facts", help="mine the system; print a summary or --json")
    s.add_argument("--json", action="store_true")
    s.add_argument("--static", action="store_true", help="config files only, no runtime probes")
    _add_fleet_args(s)
    s.set_defaults(fn=cmd_facts)

    s = sub.add_parser("status", help="drift, last run, blocked inputs, pending decisions")
    _add_fleet_args(s)
    s.set_defaults(fn=cmd_status)

    s = sub.add_parser("adopt", help="put the live config trees under git (idempotent)")
    s.set_defaults(fn=cmd_adopt)

    def target(sp):
        sp.add_argument("--target", choices=["all", "system", "hm"], default="all")

    s = sub.add_parser("check", help="prove the current tree: build, dry-activate, diff (never switches)")
    target(s)
    s.add_argument("--force", action="store_true", help="build even when /nix/store is short on space")
    s.add_argument("--eval-only", action="store_true", help="evaluate only (no downloads/builds); the proof a full disk still allows")
    _add_fleet_args(s)
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("bump", help="update inputs one at a time; fix breakage with an agent; revert what cannot be fixed")
    s.add_argument("inputs", nargs="*", help="input names (default: all non-local, non-pinned; nixpkgs first)")
    s.add_argument("--max-attempts", type=int, default=3)
    s.add_argument("--allow-heavy", action="store_true", help="bump even when it rebuilds heavy packages from source (see README, Heavy builds)")
    s.add_argument("--eval-only", action="store_true", help="prove bumped inputs by evaluation only (no builds)")
    _add_fleet_args(s)
    pr.add_pr_args(s)
    s.set_defaults(fn=cmd_bump)

    s = sub.add_parser("fix", help="let an agent repair the failing build (or do --task), then prove it")
    target(s)
    s.add_argument("--task", help="free-text task instead of 'make the build pass'")
    s.add_argument("--max-attempts", type=int, default=3)
    s.add_argument("--eval-only", action="store_true", help="prove by evaluation only (no builds)")
    _add_fleet_args(s)
    pr.add_pr_args(s)
    s.set_defaults(fn=cmd_fix)

    s = sub.add_parser("ask", help="describe a problem in your own words; the agent diagnoses and fixes it under the proof harness")
    s.add_argument("question")
    _add_fleet_args(s)
    pr.add_pr_args(s)
    s.set_defaults(fn=cmd_ask)

    s = sub.add_parser("switch", help="prove, then activate with the safety policy (rollback on health regression)")
    target(s)
    s.add_argument("--mode", choices=["auto", "switch", "boot", "defer"], default="auto")
    s.add_argument("--force", action="store_true")
    s.add_argument("--no-review", action="store_true", help="skip the agent's post-activation review")
    _add_fleet_args(s)
    s.set_defaults(fn=cmd_switch)

    s = sub.add_parser("review", help="review an activation that already happened: what changed, is it healthy, fix if not")
    s.add_argument("--target", choices=["hm", "system"], default="hm")
    s.add_argument("--since", help='"YYYY-MM-DD HH:MM:SS" (default: the profile\'s last switch time)')
    s.add_argument("--activate", action="store_true", help="if the review fixed something, activate the rebuilt home-manager generation")
    s.set_defaults(fn=cmd_review)

    s = sub.add_parser("run", help="the scheduled pipeline: preflight, adopt, bump, fix, prove, switch, notify")
    s.add_argument("--switch", choices=["auto", "never", "hm-only", "system-only"], default="auto")
    s.add_argument("--no-bump", action="store_true")
    s.add_argument("--inputs", nargs="*")
    s.add_argument("--max-attempts", type=int, default=3)
    s.add_argument("--allow-heavy", action="store_true", help="bump even when it rebuilds heavy packages from source (see README, Heavy builds)")
    s.add_argument("--eval-only", action="store_true", help="prove by evaluation only (no builds)")
    s.add_argument("--improve", action="store_true", help="also do one MAINTENANCE.md queue item")
    s.add_argument("--improve-risk", choices=["low", "medium", "high"], default="low")
    _add_fleet_args(s)
    pr.add_pr_args(s)
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("docs", help="GOALS.md / MAINTENANCE.md: check citations or regen with an agent")
    s.add_argument("action", choices=["check", "regen"])
    s.add_argument("--dir", type=lambda v: Path(v).expanduser(), help="docs directory (default: $IHC_DOCS_DIR or the flake dir)")
    _add_fleet_args(s)
    s.set_defaults(fn=cmd_docs)

    s = sub.add_parser("aesthetics", help="is the configured look derived from one source of truth on every surface?")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fix", action="store_true", help="let the agent make the drifting surfaces derive from the palette")
    s.add_argument("--generation", type=lambda v: Path(v).expanduser(), help="scan a built generation instead of the active one")
    s.add_argument("--max-attempts", type=int, default=3)
    s.add_argument("--eval-only", action="store_true", help="prove aesthetics fix by evaluation only (no builds)")
    _add_fleet_args(s)
    pr.add_pr_args(s)
    s.set_defaults(fn=cmd_aesthetics)

    s = sub.add_parser("security", help="what grants privilege, exposes a credential, or is known-vulnerable?")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fix", action="store_true", help="let the agent pin unhashed fetches now (the nightly run also does this, behind the security gates)")
    s.add_argument("--cve", action="store_true", help="also scan the live closure for CVEs and mark the ones exploited in the wild (needs network; minutes)")
    s.add_argument("--max-attempts", type=int, default=3)
    s.add_argument("--eval-only", action="store_true", help="prove security fix by evaluation only (no builds)")
    _add_fleet_args(s)
    pr.add_pr_args(s)
    s.set_defaults(fn=cmd_security)

    s = sub.add_parser("notify", help="send a desktop notification (and log it)")
    s.add_argument("title")
    s.add_argument("body", nargs="?", default="")
    s.add_argument("-u", "--urgency", choices=["low", "normal", "critical"], default="normal")
    s.add_argument("-q", "--quiet", action="store_true", help="exit 0 even without a desktop notifier")
    s.set_defaults(fn=cmd_notify)

    s = sub.add_parser("pending", help="decisions that need you")
    s.add_argument("action", choices=["list", "resolve"])
    s.add_argument("id", nargs="?")
    s.set_defaults(fn=cmd_pending)

    s = sub.add_parser("mcp", help="serve the verbs over MCP stdio for Claude Code / opencode / codex")
    s.set_defaults(fn=cmd_mcp)
    return p


def dispatch(argv: list[str]) -> tuple[int, str]:
    """Run a verb in-process and capture its stdout (used by the MCP server)."""
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            code = main(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        if exc.code and not isinstance(exc.code, int):
            buf.write(str(exc.code) + "\n")
    return code, buf.getvalue()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.verbose:
        store.VERBOSE = True
    try:
        return args.fn(args)
    except pr.PRError as exc:
        print("ihc: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
