"""Drive already-authenticated agent CLIs headlessly. Never API keys: subscription logins only."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

from . import nix, nix_ast, nix_graph
from .facts import agents_available
from .notify import notify
from .store import Run, pending_add

DEFAULT_ORDER = ["claude", "opencode", "codex"]
AGENT_TIMEOUT = int(os.environ.get("IHC_AGENT_TIMEOUT", "3600"))
STRIP_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL",
             "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY", "CODEX_API_KEY",
             "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SSE_PORT")
DONE_MARKER = "IHC-DONE:"

# Agent diffs that touch these Nix options are reverted and turned into a pending decision for the user.
# Evaluated structurally via `nix_ast` (never regexes on raw Nix text).
FORBIDDEN_PATTERNS: list[tuple[str, str]] = [
    ("stateVersion", "stateVersion must never change"),
    ("system.primaryUser", "system.primaryUser must never change"),
    ("fileSystems", "filesystem definitions are hardware truth"),
    ("boot.loader", "bootloader settings are hardware truth"),
    ("swapDevices", "swap devices are hardware truth"),
    ("users.users", "user accounts"),
    ("sops", "secrets wiring"),
    ("security.sudo", "sudo policy"),
    ("services.openssh.enable = false", "ssh must stay on (remote access)"),
    ("nix.settings.trusted*", "nix trust settings"),
    ("allowInsecure*", "insecure-package gating"),
]
PROTECTED_EVAL_OPTIONS: tuple[str, ...] = (
    "system.stateVersion",
    "home.stateVersion",
    "system.primaryUser",
    "fileSystems",
    "boot.loader",
    "swapDevices",
    "users.users",
    "sops",
    "security.sudo",
    "nix.settings.trusted-users",
    "nix.settings.trusted-public-keys",
    "nixpkgs.config.allowInsecure",
)
FORBIDDEN_FILES = [r"hardware-configuration\.nix$", r"(password|secret|token|credentials|\.env)$", r"\.age$", r"\.gpg$"]


def clean_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k not in STRIP_ENV}
    env["IHC_AGENT"] = "1"
    env.setdefault("TERM", "dumb")
    # nothing notifies `claude -p` when a background command ends, so it waited until AGENT_TIMEOUT:
    # every command runs in the foreground, for as long as the agent may run
    env["CLAUDE_CODE_DISABLE_BACKGROUND_TASKS"] = "1"
    env["BASH_DEFAULT_TIMEOUT_MS"] = str(AGENT_TIMEOUT * 1000)
    return env


PROBE_PROMPT = "Reply with exactly: IHC-DONE: hello"
PROBE_TIMEOUT = int(os.environ.get("IHC_PROBE_TIMEOUT", "180"))
RELOGIN = {"claude": "run `claude` and type /login", "codex": "run `codex login`", "opencode": "run `opencode auth login`"}
LAST_PROBE: dict[str, str] = {}
LIMIT_RE = re.compile(r"session limit|usage limit|rate.?limit(ed)?|quota|resets \d|try again (at|in)", re.I)


def limited(why: str) -> bool:
    """A usage-limited CLI is logged in; it just cannot answer right now."""
    return bool(LIMIT_RE.search(why))
_PROBED: dict[str, list[dict]] = {}  # per process: one live probe round per flake, not one per fix attempt


def probe(name: str, cfg: nix.Config) -> tuple[bool, str]:
    """Is this CLI really logged in? A credentials file is not proof (expired OAuth, reused refresh token...)."""
    try:
        proc = subprocess.run(build_cmd(name, PROBE_PROMPT, cfg), cwd=cfg.flake_dir, env=clean_env(),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=PROBE_TIMEOUT, errors="replace")
    except subprocess.TimeoutExpired:
        return False, "no answer within %ss" % PROBE_TIMEOUT
    except OSError as exc:
        return False, str(exc)
    ok = proc.returncode == 0 and DONE_MARKER in proc.stdout
    lines = [l for l in (proc.stdout + "\n" + proc.stderr).splitlines() if l.strip()]
    return ok, (lines[-1][:160] if lines else "exit %d" % proc.returncode)


def available(order: list[str] | None = None, cfg: nix.Config | None = None) -> list[dict]:
    """Installed + login file present; with cfg also live-probed (slow: one short agent call each, cached per process)."""
    order = order or [a.strip() for a in os.environ.get("IHC_AGENTS", ",".join(DEFAULT_ORDER)).split(",") if a.strip()]
    key = "%s|%s" % (cfg.flake_dir if cfg else "", ",".join(order))
    if cfg is not None and key in _PROBED:
        return _PROBED[key]
    table = {a["name"]: a for a in agents_available()}
    out = []
    for name in order:
        a = table.get(name)
        if not (a and a["path"] and a["authed"]):
            if a:
                LAST_PROBE[name] = "not installed" if not a["path"] else "no login file (%s)" % a.get("auth_file", "?")
            continue
        if cfg is not None:
            ok, why = probe(name, cfg)
            LAST_PROBE[name] = "ok" if ok else why
            if not ok:
                continue
        out.append(a)
    if cfg is not None:
        _PROBED[key] = out
    return out


def build_cmd(name: str, prompt: str, cfg: nix.Config, model: str | None = None) -> list[str]:
    extra_dirs = [str(r) for r in cfg.config_repos if r != cfg.flake_dir]
    if name == "claude":
        # no --bare: minimal mode skips the stored claude.ai login and reports "Not logged in"
        # --add-dir is variadic and would swallow the prompt: it goes first, `-p` terminates it
        argv = ["claude"] + (["--add-dir"] + extra_dirs if extra_dirs else [])
        # CLAUDE_CODE_DISABLE_BACKGROUND_TASKS (clean_env) leaves Monitor running in the background
        argv += ["--disallowedTools", "Monitor", "-p", "--permission-mode", "bypassPermissions", "--output-format", "text", "--no-session-persistence"]
        if model:
            argv += ["--model", model]
        return argv + [prompt]
    if name == "opencode":
        argv = ["opencode", "run", "--dir", str(cfg.flake_dir), "--format", "default"]
        if model:
            argv += ["-m", model]
        return argv + [prompt]
    if name == "codex":
        argv = ["codex", "exec", "--skip-git-repo-check", "-C", str(cfg.flake_dir), "--dangerously-bypass-approvals-and-sandbox"]
        if model:
            argv += ["-m", model]
        return argv + [prompt]
    raise ValueError("unknown agent %s" % name)


def _docs(cfg: nix.Config) -> str:
    parts = []
    for name in ("GOALS.md", "MAINTENANCE.md"):
        p = cfg.docs_dir / name
        if p.exists():
            parts.append("### %s\n\n%s" % (name, p.read_text()[:12000]))
    return "\n\n".join(parts) if parts else "(no GOALS.md / MAINTENANCE.md yet — be conservative)"


def _target_attrs(cfg: nix.Config) -> list[str]:
    """Selected flake build attributes (all fleet targets when configured, else single-host attrs)."""
    targets = getattr(cfg, "targets", None) or []
    attrs: list[str] = []
    for t in targets:
        battr = getattr(t, "build_attr", None)
        if battr and battr not in attrs:
            attrs.append(battr)
    if attrs:
        return attrs
    if cfg.system_attr:
        attrs.append(cfg.system_attr)
    if cfg.hm_attr_path:
        attrs.append(cfg.hm_attr_path)
    return attrs


def _format_target_attrs(cfg: nix.Config) -> str:
    attrs = _target_attrs(cfg)
    if not attrs:
        return "`-`"
    if len(attrs) == 1:
        return f"`{attrs[0]}`"
    if len(attrs) == 2:
        return f"`{attrs[0]}` and `{attrs[1]}`"
    return "ALL selected fleet targets: " + ", ".join(f"`{a}`" for a in attrs)


def fix_prompt(cfg: nix.Config, facts_summary: list[str], failing_step: str, failing_target: str, tail: str, task: str | None = None) -> str:
    roots = "\n".join("- %s" % r for r in cfg.config_repos)
    objective = task or "Make `%s` pass again with the smallest correct change." % failing_step
    attrs_desc = _format_target_attrs(cfg)
    return f"""You are ihc, an unattended maintenance agent for a Nix configuration. Nobody will answer questions: decide, act, report.

## Objective
{objective}

## Where you may edit (and nowhere else)
{roots}
Absolute paths only. Do NOT edit files outside these roots. Do NOT run `nixos-rebuild switch`, `home-manager switch`, `darwin-rebuild switch`, `nix-collect-garbage`, `git push`, `gh`, or anything that activates, pushes, opens PRs, or deletes.
Verify your change by EVALUATION only: `nix eval --raw '<flake>#<attr>.drvPath'` with the flags `{shlex.join(cfg.nix_args())}` (attributes: {attrs_desc}). Do NOT run `nix build` or `home-manager build` on the whole configuration — the harness builds it after you finish, and a full build here can take longer than your time budget. Building a single package to confirm a fix (`nix build nixpkgs#<pkg>`) is fine.

## System summary (mined, trust it)
{chr(10).join('- ' + l for l in facts_summary)}

## Failing step: {failing_step} (target: {failing_target})
```
{tail}
```

## Hard rules (a policy check reverts your diff if you break these)
- Never change stateVersion, system.primaryUser, filesystems, bootloader, swap, users, sudo, sops/secrets wiring, hardware-configuration.nix.
- Never turn off or delete an option listed under "Invariants" in GOALS.md below, ssh, or any service that holds state (databases, containers).
- Prefer the smallest diff: remove or rename the one thing that broke; do not refactor, reformat, or "improve" unrelated code.
- If a package was removed/archived upstream, remove it or swap to the documented successor named in the error, and leave a one-line comment with the date and reason.
- If an option was renamed, use the new name exactly as the warning says.
- Keep the user's intent as documented in GOALS.md below.

## Context documents
{_docs(cfg)}

## Finish
When the evaluation passes (and, if the failure was a package build error, the single package builds), print exactly one final line:
{DONE_MARKER} <one sentence: what you changed and why>
If you cannot fix it safely, print exactly: {DONE_MARKER} BLOCKED <reason>
"""


def ask_prompt(cfg: nix.Config, facts_summary: list[str], question: str) -> str:
    roots = "\n".join("- %s" % r for r in cfg.config_repos)
    attrs_desc = _format_target_attrs(cfg)
    if cfg.platform == "darwin":
        log_hint = (
            "the launchd jobs and macOS logs (`launchctl print system/<label>`, "
            "`launchctl print gui/$(id -u)/<label>`, `log show --last 1h --style compact`, "
            "`~/Library/Logs`, `/var/log`)"
        )
    else:
        log_hint = (
            "the unit journals (`journalctl --user -u <unit> -n 200`, `journalctl -u <unit> -n 200`)"
        )
    return f"""You are ihc, an unattended maintenance agent for a Nix configuration. A user reported a problem in their own words. Nobody will answer questions: investigate, decide, act, report.

## The user's problem (verbatim)
{question}

## Investigate before you edit
- Find which component the user means: read the config trees below, the generated files the active generations link into the home directory, and {log_hint}.
- Reproduce or observe the fault where possible (read the generated config the running program uses, not only the source).
- Name the root cause explicitly in your final line.

## Where you may edit (and nowhere else)
{roots}
Absolute paths only. Do NOT edit files outside these roots (a generated file in the Nix store cannot be edited — fix its source). Do NOT run `nixos-rebuild switch`, `home-manager switch`, `darwin-rebuild switch`, `nix-collect-garbage`, `git push`, `gh`, or anything that activates, pushes, opens PRs, or deletes.
Verify your change by EVALUATION only: `nix eval --raw '<flake>#<attr>.drvPath'` with the flags `{shlex.join(cfg.nix_args())}` (attributes: {attrs_desc}). The harness builds and commits after you; your fix reaches the desktop at the next activation.

## System summary (mined, trust it)
{chr(10).join('- ' + l for l in facts_summary)}

## Hard rules (a policy check reverts your diff if you break these)
- Never change stateVersion, system.primaryUser, filesystems, bootloader, swap, users, sudo, sops/secrets wiring, hardware-configuration.nix.
- Never turn off or delete an option listed under "Invariants" in GOALS.md below, ssh, or any service that holds state (databases, containers).
- Prefer the smallest diff that removes the fault; do not refactor, reformat, or "improve" unrelated code.
- Keep the user's intent as documented in GOALS.md below.

## Context documents
{_docs(cfg)}

## Finish
Print exactly one final line, and pick the honest one:
{DONE_MARKER} FIXED <root cause, and what you changed>
{DONE_MARKER} BLOCKED <root cause you found, and why you cannot fix it from these config trees>
{DONE_MARKER} UNSOLVED <what you checked and ruled out>
"""


def run_agent(cfg: nix.Config, run: Run, prompt: str, order: list[str] | None = None) -> tuple[str | None, bool, str]:
    """Try agents in order. Returns (agent_name, completed_without_block, last_line)."""
    n = len(list(run.dir.glob("prompt-*.md"))) + 1
    (run.dir / ("prompt-%d.md" % n)).write_text(prompt)
    last = ""
    agents = available(order, cfg)
    run.note("agent probe: " + ", ".join("%s=%s" % kv for kv in LAST_PROBE.items()))
    if not agents:
        hit = {n: w for n, w in LAST_PROBE.items() if limited(w)}
        if hit:
            body = "; ".join("%s: %s" % kv for kv in hit.items())
            run.note("agent usage limit hit, no pending raised (it heals itself): " + body)
            notify("Agent usage limit hit", "Agent work postponed this run; nothing to do. " + body, "normal")
            return None, False, "usage-limited: " + body
        body = "\n".join("- %s: %s — %s" % (n, LAST_PROBE.get(n, "?"), RELOGIN.get(n, "")) for n in (order or DEFAULT_ORDER))
        pending_add("auth", "No agent CLI is logged in; automatic fixes are paused",
                    body + "\n\nihc never uses API keys. Log in to at least one CLI with your subscription.", "Log in, then `ihc pending resolve <id>`; the next run retries.")
        notify("No agent CLI is logged in", "Automatic fixes paused. " + "; ".join("%s: %s" % (n, LAST_PROBE.get(n, "?")) for n in (order or DEFAULT_ORDER)), "critical")
        return None, False, "no usable agent"
    for a in agents:
        step = run.step("agent-" + a["name"], build_cmd(a["name"], prompt, cfg), cwd=cfg.flake_dir, env=clean_env(), timeout=AGENT_TIMEOUT)
        text = step.out + "\n" + step.err
        marker = [l for l in text.splitlines() if DONE_MARKER in l]
        last = marker[-1].split(DONE_MARKER, 1)[1].strip() if marker else step.tail(3)
        run.note("agent %s exit=%d: %s" % (a["name"], step.exit, last[:200]))
        if step.ok and marker and not last.startswith("BLOCKED"):
            return a["name"], True, last
        if step.ok and not marker and changed_files(cfg):
            return a["name"], True, last  # it edited something and exited cleanly; the proof decides
    return None, False, last


# ---- diff & AST/eval-graph policy -------------------------------------------

def changed_files(cfg: nix.Config) -> list[str]:
    out = []
    for repo in cfg.config_repos:
        if not (repo / ".git").exists():
            continue
        subprocess.run(["git", "-C", str(repo), "add", "-A", "-N"], capture_output=True)
        # against HEAD: the proof step stages the tree, so an index diff would hide the agent's edits
        res = subprocess.run(["git", "-C", str(repo), "diff", "HEAD", "--name-only"], capture_output=True, text=True)
        out += ["%s/%s" % (repo, f) for f in res.stdout.splitlines() if f.strip()]
    return out


def diff_text(cfg: nix.Config) -> str:
    parts = []
    for repo in cfg.config_repos:
        if (repo / ".git").exists():
            subprocess.run(["git", "-C", str(repo), "add", "-A", "-N"], capture_output=True)
            parts.append(subprocess.run(["git", "-C", str(repo), "diff", "HEAD"], capture_output=True, text=True).stdout)
    return "\n".join(parts)


def _has_subseq(path: tuple[str, ...], seq: tuple[str, ...]) -> bool:
    n = len(seq)
    return any(path[i:i + n] == seq for i in range(max(0, len(path) - n + 1)))


def _normalize_option_path(path: tuple[str, ...]) -> tuple[str, ...]:
    """Drop leading `config.` wrapper when matching NixOS/HM/darwin option paths."""
    if len(path) >= 2 and path[0] == "config":
        return path[1:]
    return path


def _match_protected_path(path: tuple[str, ...]) -> str | None:
    """Return the violation reason if a Nix attrpath touches a protected option tree."""
    p = _normalize_option_path(path)
    if not p:
        return None
    if "stateVersion" in p:
        return "stateVersion must never change"
    if _has_subseq(p, ("system", "primaryUser")) or p == ("primaryUser",):
        return "system.primaryUser must never change"
    if "fileSystems" in p:
        return "filesystem definitions are hardware truth"
    if _has_subseq(p, ("boot", "loader")):
        return "bootloader settings are hardware truth"
    if "swapDevices" in p:
        return "swap devices are hardware truth"
    if _has_subseq(p, ("users", "users")):
        return "user accounts"
    if "sops" in p:
        return "secrets wiring"
    if _has_subseq(p, ("security", "sudo")) or _has_subseq(p, ("security", "sudo-rs")):
        return "sudo policy"
    for i in range(len(p) - 2):
        if p[i] == "nix" and p[i + 1] == "settings" and p[i + 2].startswith("trusted"):
            return "nix trust settings"
    if any(seg.startswith("allowInsecure") for seg in p):
        return "insecure-package gating"
    return None


def _is_disabling_value(expr: nix_ast.Expr) -> bool:
    b = nix_ast.as_bool(expr)
    if b is False:
        return True
    iv = nix_ast.as_int(expr)
    if iv == 0:
        return True
    sv = nix_ast.as_str(expr)
    if sv is not None and sv.lower() in ("false", "no", "0"):
        return True
    return False


def _is_enabling_value(expr: nix_ast.Expr) -> bool:
    b = nix_ast.as_bool(expr)
    if b is True:
        return True
    iv = nix_ast.as_int(expr)
    if iv == 1:
        return True
    sv = nix_ast.as_str(expr)
    if sv is not None and sv.lower() in ("true", "yes", "1"):
        return True
    return False


def _is_openssh_enable(path: tuple[str, ...]) -> bool:
    p = _normalize_option_path(path)
    return p == ("services", "openssh", "enable") or (len(p) >= 3 and p[-3:] == ("services", "openssh", "enable"))


def _expand_binding(rb: nix_ast.ResolvedBinding) -> list[nix_ast.ResolvedBinding]:
    """Expand a resolved binding, including any nested AttrSet wrapped inside `lib.mkForce` /
    `lib.mkDefault` / `lib.mkOverride` / `lib.mkIf`."""
    out = [rb]
    unwrapped = nix_ast.unwrap_value(rb.value)
    if isinstance(unwrapped, nix_ast.AttrSet) and (unwrapped.bindings or unwrapped.inherits):
        for child in nix_ast.resolve_bindings(unwrapped, file=rb.file, unwrap_mk=True, resolve_let=True):
            out.append(nix_ast.ResolvedBinding(rb.path + child.path, child.value, child.span, rb.file))
    return out


def _parse_invariants(invariants: list[str] | None) -> list[tuple[str, tuple[str, ...]]]:
    out: list[tuple[str, tuple[str, ...]]] = []
    for raw in invariants or []:
        segs = tuple(nix_graph.parse_option_path(raw))
        if segs:
            out.append((raw, _normalize_option_path(segs)))
    return out


def _matches_invariant(path: tuple[str, ...], inv_path: tuple[str, ...]) -> bool:
    return _normalize_option_path(path) == inv_path


def _check_added_or_changed_binding(
    file_label: str,
    rb: nix_ast.ResolvedBinding,
    inv_specs: list[tuple[str, tuple[str, ...]]],
    *,
    resolved_override: nix_ast.ResolvedBinding | None = None,
) -> list[str]:
    viol: list[str] = []
    candidates = _expand_binding(rb)
    if resolved_override is not None:
        candidates = _expand_binding(resolved_override) + candidates
    seen_paths: set[tuple[str, ...]] = set()
    for item in candidates:
        if item.path in seen_paths:
            continue
        seen_paths.add(item.path)
        why = _match_protected_path(item.path)
        if why:
            viol.append("%s: %s (%s)" % (file_label, why, item.dotted[:80]))
        if _is_openssh_enable(item.path) and _is_disabling_value(item.value):
            viol.append("%s: ssh must stay on (remote access) (%s)" % (file_label, item.dotted[:80]))
        for _, inv_path in inv_specs:
            if _matches_invariant(item.path, inv_path) and _is_disabling_value(item.value):
                viol.append("%s: turns off a GOALS invariant (%s)" % (file_label, item.dotted[:80]))
    return viol


def _check_removed_binding(
    file_label: str,
    rb: nix_ast.ResolvedBinding,
    inv_specs: list[tuple[str, tuple[str, ...]]],
    *,
    resolved_override: nix_ast.ResolvedBinding | None = None,
    check_protected_removals: bool = False,
) -> list[str]:
    viol: list[str] = []
    candidates = _expand_binding(rb)
    if resolved_override is not None:
        candidates = _expand_binding(resolved_override) + candidates
    seen_paths: set[tuple[str, ...]] = set()
    for item in candidates:
        if item.path in seen_paths:
            continue
        seen_paths.add(item.path)
        if check_protected_removals:
            why = _match_protected_path(item.path)
            if why:
                viol.append("%s: removes %s (%s)" % (file_label, why, item.dotted[:80]))
        inv_matched = False
        for _, inv_path in inv_specs:
            if _matches_invariant(item.path, inv_path) and _is_enabling_value(item.value):
                viol.append("%s: removes a GOALS invariant (%s)" % (file_label, item.dotted[:80]))
                inv_matched = True
        if not inv_matched and _is_openssh_enable(item.path) and _is_enabling_value(item.value):
            viol.append("%s: removes ssh (%s)" % (file_label, item.dotted[:80]))
    return viol


def _input_url_key(path: tuple[str, ...]) -> str | None:
    """For `inputs.<name>.url` or `<name>.url`, return `<name>`, else None."""
    if len(path) >= 2 and path[-1] == "url":
        return path[-2]
    return None


def _check_ast_diff(
    file_label: str,
    diff: nix_ast.AstDiff,
    inv_specs: list[tuple[str, tuple[str, ...]]],
    *,
    before_resolved: dict[tuple[str, ...], nix_ast.ResolvedBinding] | None = None,
    after_resolved: dict[tuple[str, ...], nix_ast.ResolvedBinding] | None = None,
    check_protected_removals: bool = False,
) -> list[str]:
    viol: list[str] = []
    b_res = before_resolved or {}
    a_res = after_resolved or {}

    for rb in diff.added:
        viol.extend(_check_added_or_changed_binding(file_label, rb, inv_specs, resolved_override=a_res.get(rb.path)))

    for old_rb, new_rb in diff.changed:
        old_eff = b_res.get(old_rb.path, old_rb)
        new_eff = a_res.get(new_rb.path, new_rb)
        viol.extend(_check_added_or_changed_binding(file_label, new_rb, inv_specs, resolved_override=new_eff))
        # Also catch invariant/ssh changed from true to non-true (even if new value is an unknown expression)
        if _is_openssh_enable(old_eff.path) and _is_enabling_value(old_eff.value) and not _is_enabling_value(new_eff.value):
            viol.append("%s: ssh must stay on (remote access) (%s)" % (file_label, new_eff.dotted[:80]))
        for _, inv_path in inv_specs:
            if _matches_invariant(old_eff.path, inv_path) and _is_enabling_value(old_eff.value) and not _is_enabling_value(new_eff.value):
                viol.append("%s: turns off a GOALS invariant (%s)" % (file_label, new_eff.dotted[:80]))
        # Moved/unpinned flake input pin
        inp = _input_url_key(old_eff.path)
        if inp:
            old_url = nix_ast.as_str(old_eff.value)
            new_url = nix_ast.as_str(new_eff.value)
            if nix_ast.is_pinned_url(old_url) and old_url != new_url:
                viol.append(
                    "%s: moves the commit pin of input %s; that is the user's call (%s)"
                    % (file_label, inp, new_eff.dotted[:80])
                )

    removed_pins: dict[str, str] = {}
    for rb in diff.removed:
        eff = b_res.get(rb.path, rb)
        viol.extend(
            _check_removed_binding(
                file_label,
                rb,
                inv_specs,
                resolved_override=eff,
                check_protected_removals=check_protected_removals,
            )
        )
        inp = _input_url_key(eff.path)
        if inp:
            old_url = nix_ast.as_str(eff.value)
            if nix_ast.is_pinned_url(old_url) and old_url:
                removed_pins[inp] = old_url

    # Catch pin moved across different path representations (e.g. `x.url` vs `inputs.x.url`)
    for rb in diff.added:
        eff = a_res.get(rb.path, rb)
        inp = _input_url_key(eff.path)
        if inp and inp in removed_pins:
            new_url = nix_ast.as_str(eff.value)
            if new_url != removed_pins[inp]:
                viol.append(
                    "%s: moves the commit pin of input %s; that is the user's call (%s)"
                    % (file_label, inp, eff.dotted[:80])
                )

    return viol


def _balance_nix_fragment(text: str) -> str:
    """Clean unmatched leading closers from partial diff hunks (dropping unclosed list/paren
    preambles like `vim\\n  git\\n];` and stray `};`) and close unmatched trailing `{` / `[` / `(`
    so `nix_ast` can parse partial diff hunks cleanly."""
    if not text.strip():
        return ""
    try:
        toks = nix_ast.tokenize(text)
    except nix_ast.NixSyntaxError:
        return text
    closers = {"LBRACE": "};", "LBRACKET": "]", "LPAREN": ")"}
    openers = {"RBRACE": "LBRACE", "RBRACKET": "LBRACKET", "RPAREN": "LPAREN"}
    stack: list[str] = []
    drop_ranges: list[tuple[int, int]] = []
    # Track byte offset after the last complete top-level statement so an unmatched `]` or `)`
    # only drops the unclosed expression preamble, not earlier complete bindings.
    stmt_start = 0
    i = 0
    n = len(toks)
    while i < n:
        tok = toks[i]
        if tok.kind in closers:
            stack.append(tok.kind)
        elif tok.kind in openers:
            if stack and stack[-1] == openers[tok.kind]:
                stack.pop()
            elif not stack:
                end = tok.span.end
                if i + 1 < n and toks[i + 1].kind == "SEMI":
                    end = toks[i + 1].span.end
                    i += 1
                if tok.kind in ("RBRACKET", "RPAREN"):
                    drop_ranges.append((stmt_start, end))
                else:
                    drop_ranges.append((tok.span.start, end))
                stmt_start = end
        elif tok.kind == "SEMI" and not stack:
            stmt_start = tok.span.end
        i += 1
    if drop_ranges:
        parts: list[str] = []
        cursor = 0
        for s, e in drop_ranges:
            if s > cursor:
                parts.append(text[cursor:s])
            cursor = max(cursor, e)
        parts.append(text[cursor:])
        text = "".join(parts)
    if not stack:
        return text
    suffix = "\n" + " ".join(closers[k] for k in reversed(stack))
    return text + suffix


def _index_fragment_bindings(lines: list[str]) -> dict[tuple[str, ...], nix_ast.ResolvedBinding]:
    """Parse a diff hunk side into canonical resolved leaf bindings (ignoring comments/strings)."""
    raw = "\n".join(lines)
    if not raw.strip():
        return {}
    balanced = _balance_nix_fragment(raw)
    frags = nix_ast.parse_bindings_fragment(balanced)
    if not frags:
        return {}
    sp = frags[0].span.merge(frags[-1].span)
    aset = nix_ast.AttrSet(False, tuple(frags), (), sp)
    out: dict[tuple[str, ...], nix_ast.ResolvedBinding] = {}
    for rb in nix_ast.resolve_bindings(aset, unwrap_mk=False, resolve_let=True):
        if isinstance(rb.value, nix_ast.AttrSet) and (rb.value.bindings or rb.value.inherits):
            continue
        out[rb.path] = rb
    return out


def _diff_binding_maps(
    b_map: dict[tuple[str, ...], nix_ast.ResolvedBinding],
    a_map: dict[tuple[str, ...], nix_ast.ResolvedBinding],
) -> nix_ast.AstDiff:
    added: list[nix_ast.ResolvedBinding] = []
    removed: list[nix_ast.ResolvedBinding] = []
    changed: list[tuple[nix_ast.ResolvedBinding, nix_ast.ResolvedBinding]] = []
    for path, a_rb in a_map.items():
        if path not in b_map:
            added.append(a_rb)
        elif not nix_ast.ast_equal(b_map[path].value, a_rb.value):
            changed.append((b_map[path], a_rb))
    for path, b_rb in b_map.items():
        if path not in a_map:
            removed.append(b_rb)
    return nix_ast.AstDiff(added=added, removed=removed, changed=changed)


def policy_violations(diff: str, invariants: list[str] | None = None) -> list[str]:
    """Generic protections plus the host's own invariants (option paths from GOALS.md `## Invariants`).

    Parses unified diff hunks structurally via `nix_ast` (ignoring `#`/`/*...*/` comments and
    unrelated string literals, while catching nested attrsets, dotted attrpaths, `lib.mkForce` /
    `mkDefault` / `mkOverride`, `system.primaryUser`, invariant disables, and moved pinned URLs).
    """
    viol: list[str] = []
    inv_specs = _parse_invariants(invariants)

    # Split unified diff into per-file sections and per-hunk line lists.
    sections: list[tuple[str, list[list[str]]]] = []
    current_file = ""
    pending_minus_file = ""
    current_hunks: list[list[str]] = []
    current_hunk: list[str] = []

    def _flush_file() -> None:
        nonlocal current_hunk, current_hunks
        if current_hunk:
            current_hunks.append(current_hunk)
            current_hunk = []
        if current_file or current_hunks:
            sections.append((current_file, current_hunks))
            current_hunks = []

    for line in diff.splitlines():
        if line.startswith("--- "):
            pending_minus_file = line[4:].strip()
            continue
        if line.startswith("+++ "):
            _flush_file()
            current_file = line[4:].strip()
            check_name = pending_minus_file if current_file == "/dev/null" else current_file
            for rx in FORBIDDEN_FILES:
                if re.search(rx, check_name):
                    viol.append("%s: protected file" % check_name)
            pending_minus_file = ""
            continue
        if line.startswith("diff --git ") or line.startswith("index "):
            continue
        if line.startswith("@@ "):
            if current_hunk:
                current_hunks.append(current_hunk)
                current_hunk = []
            continue
        if line.startswith(("+", "-", " ")):
            current_hunk.append(line)
    _flush_file()

    for file_label, hunks in sections:
        file_removed_pins: dict[str, str] = {}
        file_added_urls: list[tuple[str, str, str]] = []

        for hunk in hunks:
            before_lines: list[str] = []
            after_lines: list[str] = []
            added_only: list[str] = []
            removed_only: list[str] = []
            for ln in hunk:
                if ln.startswith("+"):
                    body = ln[1:]
                    after_lines.append(body)
                    added_only.append(body)
                elif ln.startswith("-"):
                    body = ln[1:]
                    before_lines.append(body)
                    removed_only.append(body)
                elif ln.startswith(" "):
                    body = ln[1:]
                    before_lines.append(body)
                    after_lines.append(body)

            b_map = _index_fragment_bindings(before_lines)
            a_map = _index_fragment_bindings(after_lines)
            # Defense-in-depth: merge bindings parsed directly from +/- lines when broken outer
            # hunk context prevented them from appearing in `a_map` / `b_map`.
            if added_only:
                for p, rb in _index_fragment_bindings(added_only).items():
                    if not any(ep == p or (len(ep) > len(p) and ep[-len(p):] == p) for ep in a_map):
                        a_map[p] = rb
            if removed_only:
                for p, rb in _index_fragment_bindings(removed_only).items():
                    if not any(ep == p or (len(ep) > len(p) and ep[-len(p):] == p) for ep in b_map):
                        b_map[p] = rb

            ast_diff = _diff_binding_maps(b_map, a_map)
            viol.extend(_check_ast_diff(file_label, ast_diff, inv_specs))

            for rb in ast_diff.removed:
                inp = _input_url_key(rb.path)
                url = nix_ast.as_str(rb.value) if inp else None
                if inp and nix_ast.is_pinned_url(url) and url:
                    file_removed_pins[inp] = url
            for rb in ast_diff.added:
                inp = _input_url_key(rb.path)
                url = nix_ast.as_str(rb.value) if inp else None
                if inp and url is not None:
                    file_added_urls.append((inp, url, rb.dotted))

        # Cross-hunk pinned URL moves in the same file
        for inp, new_url, dotted in file_added_urls:
            if inp in file_removed_pins and new_url != file_removed_pins[inp]:
                viol.append(
                    "%s: moves the commit pin of input %s; that is the user's call (%s)"
                    % (file_label, inp, dotted[:80])
                )

    return sorted(set(viol))


def _git_head_text(repo: Path, rel: str) -> str | None:
    res = subprocess.run(
        ["git", "-C", str(repo), "show", f"HEAD:{rel}"],
        capture_output=True,
        text=True,
        errors="replace",
    )
    return res.stdout if res.returncode == 0 else None


def _resolved_map(text: str | None, file: Path) -> tuple[nix_ast.Expr | None, dict[tuple[str, ...], nix_ast.ResolvedBinding], bool]:
    if not text or not text.strip():
        return None, {}, False
    expr, errs = nix_ast.parse_tolerant(text, filename=str(file))
    if expr is None:
        return None, {}, True
    rmap: dict[tuple[str, ...], nix_ast.ResolvedBinding] = {}
    for rb in nix_ast.resolve_bindings(expr, file=file, unwrap_mk=True, resolve_let=True):
        if isinstance(rb.value, nix_ast.AttrSet) and (rb.value.bindings or rb.value.inherits):
            continue
        rmap[rb.path] = rb
    return expr, rmap, bool(errs)


def policy_violations_for_repos(
    cfg: nix.Config,
    invariants: list[str] | None = None,
    before_eval: nix_graph.OptionSnapshot | None = None,
    after_eval: nix_graph.OptionSnapshot | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Dual-layer AST + eval-graph policy verification across all repos in `cfg.config_repos`.

    1. Runs full-file `nix_ast.diff_files(head_text, working_text)` on every changed `.nix` file
       (catching nested, multi-line, `let`-bound, and `lib.mkForce` mutations that diff hunks miss),
       plus `FORBIDDEN_FILES` and `flake.nix` pinned-input checks (with fragment-diff fallback if
       a `.nix` file has syntax errors).
    2. Runs `nix_graph.verify_option_invariants(before_eval, after_eval, ...)` when evaluated
       option snapshots are supplied.
    3. Returns `(violations, ast_report)` using `nix_graph.build_ast_verification_report(...)`.
    """
    inv_specs = _parse_invariants(invariants)
    ast_violations: list[str] = []
    files_checked = 0

    for repo in cfg.config_repos:
        if not (repo / ".git").exists():
            continue
        subprocess.run(["git", "-C", str(repo), "add", "-A", "-N"], capture_output=True)
        res = subprocess.run(
            ["git", "-C", str(repo), "diff", "HEAD", "--name-only"],
            capture_output=True,
            text=True,
        )
        changed = [f.strip() for f in res.stdout.splitlines() if f.strip()]
        for rel in changed:
            for rx in FORBIDDEN_FILES:
                if re.search(rx, rel):
                    ast_violations.append("%s: protected file" % rel)
            if not rel.endswith(".nix"):
                continue

            files_checked += 1
            full_path = repo / rel
            head_text = _git_head_text(repo, rel)
            work_text = full_path.read_text(errors="replace") if full_path.exists() else None

            before_expr, b_res, b_err = _resolved_map(head_text, full_path)
            after_expr, a_res, a_err = _resolved_map(work_text, full_path)

            file_diff = nix_ast.diff_files(head_text, work_text, file=full_path)
            ast_violations.extend(
                _check_ast_diff(
                    rel,
                    file_diff,
                    inv_specs,
                    before_resolved=b_res,
                    after_resolved=a_res,
                    check_protected_removals=True,
                )
            )
            # Also diff let/mk-resolved leaf bindings to catch indirect `let` mutations
            resolved_diff = _diff_binding_maps(b_res, a_res)
            ast_violations.extend(
                _check_ast_diff(
                    rel,
                    resolved_diff,
                    inv_specs,
                    check_protected_removals=True,
                )
            )

            # Explicit flake.nix pinned input comparison via extract_flake_inputs
            if Path(rel).name == "flake.nix" and before_expr is not None and after_expr is not None:
                b_inputs = nix_ast.extract_flake_inputs(before_expr)
                a_inputs = nix_ast.extract_flake_inputs(after_expr)
                for name, b_spec in b_inputs.items():
                    if not b_spec.pinned:
                        continue
                    a_spec = a_inputs.get(name)
                    if a_spec is None or a_spec.url != b_spec.url:
                        ast_violations.append(
                            "%s: moves the commit pin of input %s; that is the user's call (inputs.%s.url)"
                            % (rel, name, name)
                        )

            # Fallback to hunk policy check if either version had parse errors
            if b_err or a_err:
                raw_diff = subprocess.run(
                    ["git", "-C", str(repo), "diff", "HEAD", "--", rel],
                    capture_output=True,
                    text=True,
                    errors="replace",
                ).stdout
                ast_violations.extend(policy_violations(raw_diff, invariants))

    # Eval-graph option invariant verification
    effective_invariants = list(dict.fromkeys(list(invariants or []) + ["services.openssh.enable"]))
    eval_violations: list[str] = []
    eval_invariants_checked: list[str] = []
    eval_source: str = "skipped"

    if before_eval is not None or after_eval is not None:
        if before_eval is not None and after_eval is not None and before_eval.ok and after_eval.ok:
            eval_source = "eval"
            protected_opts: list[str] = list(PROTECTED_EVAL_OPTIONS)
            all_keys = set(before_eval.values) | set(after_eval.values)
            for k in sorted(all_keys):
                base_k = k[:-len(".__keys__")] if k.endswith(".__keys__") else k
                if base_k not in protected_opts:
                    segs = tuple(nix_graph.parse_option_path(base_k))
                    if _match_protected_path(segs):
                        protected_opts.append(base_k)
            eval_violations = nix_graph.verify_option_invariants(
                before_eval,
                after_eval,
                invariants=effective_invariants,
                protected=protected_opts,
            )
            eval_invariants_checked = [
                opt for opt in effective_invariants if opt in all_keys
            ] or list(invariants or [])
        else:
            eval_source = "ast-fallback"

    ast_violations_sorted = sorted(set(ast_violations))
    eval_violations_sorted = sorted(set(eval_violations))
    violations = sorted(set(ast_violations_sorted) | set(eval_violations_sorted))
    report = nix_graph.build_ast_verification_report(
        files_checked=files_checked,
        ast_violations=ast_violations_sorted,
        eval_invariants_checked=eval_invariants_checked,
        eval_violations=eval_violations_sorted,
        eval_source=eval_source,  # type: ignore[arg-type]
    )
    return violations, report


def revert(cfg: nix.Config, run: Run) -> None:
    """Back to HEAD. Builds stage everything (flakes only see the index), so the restore must be HEAD-relative.
    Safe because every run commits user drift before any bump or agent edit."""
    for repo in cfg.config_repos:
        if (repo / ".git").exists():
            run.step("revert-" + repo.name, ["git", "reset", "-q", "--hard", "HEAD"], cwd=repo)
            run.step("clean-" + repo.name, ["git", "clean", "-fdq", "-e", "result", "-e", "result-*"], cwd=repo)


def review_prompt(cfg: nix.Config, facts_summary: list[str], kind: str, evidence: str) -> str:
    roots = "\n".join("- %s" % r for r in cfg.config_repos)
    aesthetics_note = ""
    if kind == "hm":
        from . import aesthetics, facts as facts_mod
        found = aesthetics.present([f for r in cfg.config_repos for f in facts_mod._nix_files(r)])
        aesthetics_note = ("\n## Aesthetics\nAesthetics: this configuration has a theming source of truth (%s). Verify that every "
                           "surface's generated config in the new generation uses the palette and configured fonts (see the aesthetics "
                           "section of the evidence); fix drift in the config trees, never by editing generated files.\n" % (", ".join(found) or "none detected"))
    if cfg.platform == "darwin":
        evidence_desc = "which launchd jobs (LaunchDaemons / LaunchAgents) the activation stopped/restarted/started, the non-zero launchctl list, each touched job's status, and the unified log since the activation"
        runtime_tools_desc = (
            "Use the real tools: `launchctl print system/<label>`, `launchctl print gui/$(id -u)/<label>`, "
            "`log show --start <time> --style compact`, the program's own status/validation commands "
            "(window managers, bars, daemons, shells...), and its log files under `~/Library/Logs`, "
            "`/var/log`, `~/.local/state`, `~/.cache`. Find the logs; do not stop at \"loaded\"."
        )
    else:
        evidence_desc = "which units the activation stopped/restarted/started, the failed-unit list, each touched unit's status, and the journal since the activation"
        runtime_tools_desc = (
            "Use the real tools: `systemctl [--user] status`, `journalctl [--user] -u <unit> --since ...`, "
            "the program's own status/validation commands (compositors, bars, daemons, audio servers, "
            "notification daemons, shells...), its log files under ~/.local/state, ~/.cache, /var/log, "
            "/run/user/<uid>. Find the logs; do not stop at \"active\"."
        )
    return f"""You are ihc, an unattended maintenance agent. A {kind} activation just happened on this machine. Nobody will answer questions: investigate, verify, fix if needed, report.

## Your job
1. Read the evidence below: what changed (closure diff), {evidence_desc}.
2. For every touched unit and every changed program that has a runtime configuration, verify it actually works now — do not assume. {runtime_tools_desc}
3. Identify regressions: units that failed or flap, programs that reject their configuration, deprecated/renamed options, missing binaries, errors that did not exist before.
4. If a regression comes from the configuration, fix it with the smallest change inside the allowed roots and rebuild to prove it (`nix build` / `home-manager build` only — never activate, never GC, never `git push`, never `gh`). If it is not a configuration problem, do not touch anything.

## Where you may edit (and nowhere else)
{roots}
Nix flags for this tree: `{shlex.join(cfg.nix_args())}`.

## Hard rules
- Never change stateVersion, system.primaryUser, filesystems, bootloader, swap, users, sudo, secrets wiring, hardware-configuration.nix. Never turn off an option listed under "Invariants" in GOALS.md, ssh, or stateful services.
- Secret values never go into your output.

## System summary (mined)
{chr(10).join('- ' + l for l in facts_summary)}
{aesthetics_note}
## Evidence
{evidence[:90000]}

## Finish
Print exactly one final line:
{DONE_MARKER} HEALTHY <one sentence: what you verified>
or
{DONE_MARKER} FIXED <one sentence: what regressed and what you changed>
or
{DONE_MARKER} BLOCKED <one sentence: what is wrong and why you could not fix it>
"""
