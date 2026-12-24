"""Explicit opt-in pull-request mode: isolated git worktree, secret gate, push, idempotent gh PR upsert."""

from __future__ import annotations

import copy
import dataclasses
import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from . import facts, store

if TYPE_CHECKING:
    import argparse
    from . import nix, prove

PRStatus = Literal["created", "updated", "local-only", "noop", "blocked", "error"]

DEFAULT_BRANCH_MAP: dict[str, str] = {
    "run": "ihc/maintenance",
}

_TRUTHY = {"1", "true", "yes", "on"}
_FALSY = {"0", "false", "no", "off", ""}
_UNSET: Any = object()

_DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_SAFE_LHS_RE = re.compile(r"\b(?:sops|agenix|age)\.(?:secrets|placeholder)\b|\bsops\b")
_SAFE_VALUE_PREFIXES = ("/run/secrets/", "/etc/", "/var/", "/nix/store/", "~/", "./", "../", "$")
_SAFE_VALUE_SUFFIXES = (".age", ".sops", ".yaml", ".yml", ".env", ".key", ".pem", ".txt")
_SAFE_VALUE_REF_RE = re.compile(r"(?:\$\{|^(?:config\.|sops\.|age\.))")
_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:<[^>]+>|your[_-].*|replace[_-]?me|change[_-]?me|placeholder|"
    r"example(?:[_-](?:key|token|secret|password|value))?|dummy(?:[_-].*)?|"
    r"fake(?:[_-].*)?|not[_-]a[_-]secret|todo|tbd|xxxx+|\*+|\.\.\.)$",
    re.I,
)
_PR_URL_RE = re.compile(r"https?://\S+")
_PR_NUM_RE = re.compile(r"/pull/(\d+)\b")
_MAX_DIFF_CHARS = 8000


class PRError(RuntimeError):
    """Raised when PR workspace setup or pre-flight git operations fail."""


def default_branch(command: str = "run") -> str:
    """Default PR head branch for an ihc command."""
    cmd = (command or "run").strip().lower()
    if cmd in DEFAULT_BRANCH_MAP:
        return DEFAULT_BRANCH_MAP[cmd]
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", cmd).strip("-") or "maintenance"
    return "ihc/" + safe


def _parse_labels(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    items: list[str] = []
    if isinstance(raw, str):
        parts = raw.split(",")
    elif isinstance(raw, Iterable):
        parts = []
        for elem in raw:
            if isinstance(elem, str):
                parts.extend(elem.split(","))
            elif elem is not None:
                parts.append(str(elem))
    else:
        parts = [str(raw)]
    seen: set[str] = set()
    for part in parts:
        cleaned = part.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return tuple(items)


def _env_bool(env: Mapping[str, str], key: str) -> bool:
    val = (env.get(key) or "").strip().lower()
    if val in _TRUTHY:
        return True
    if val in _FALSY:
        return False
    return False


def _get_arg(args: Any, *names: str) -> Any:
    if args is None:
        return None
    if isinstance(args, Mapping):
        for name in names:
            if name in args and args[name] is not None:
                return args[name]
        return None
    for name in names:
        if hasattr(args, name):
            val = getattr(args, name)
            if val is not None:
                return val
    return None


@dataclass
class PRConfig:
    """Explicit opt-in configuration for PR mode."""

    enabled: bool = False
    base: str = ""
    branch: str = ""
    remote: str = "origin"
    title: str = ""
    draft: bool = False
    labels: tuple[str, ...] = ()
    no_push: bool = False
    command: str = "run"

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        self.base = str(self.base or "").strip()
        self.branch = str(self.branch or "").strip()
        self.remote = str(self.remote or "origin").strip() or "origin"
        self.title = str(self.title or "").strip()
        self.draft = bool(self.draft)
        self.labels = _parse_labels(self.labels)
        self.no_push = bool(self.no_push)
        self.command = str(self.command or "run").strip() or "run"

    def resolved_branch(self) -> str:
        return self.branch or default_branch(self.command)


@dataclass
class PRResult:
    """Outcome of a PR publication attempt (serialized to run.dir/pr.json)."""

    status: str  # "created" | "updated" | "local-only" | "noop" | "blocked" | "error"
    branch: str = ""
    base: str = ""
    remote: str = "origin"
    pushed: bool = False
    pr_url: str | None = None
    pr_number: int | None = None
    commits: list[str] = field(default_factory=list)
    body_path: Path | None = None
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "branch": self.branch,
            "base": self.base,
            "remote": self.remote,
            "pushed": self.pushed,
            "pr_url": self.pr_url,
            "pr_number": self.pr_number,
            "commits": list(self.commits),
            "body_path": str(self.body_path) if self.body_path else None,
            "error": self.error,
        }


def add_pr_args(parser: argparse.ArgumentParser) -> None:
    """Register standard explicit opt-in PR flags on an argparse subparser."""
    parser.add_argument("--pr", action="store_true", help="run in isolated worktree and open/update a PR instead of activating locally (also $IHC_PR_MODE=1)")
    parser.add_argument("--pr-base", default="", help="target base branch for PR (default: repo default branch, or $IHC_PR_BASE)")
    parser.add_argument("--pr-branch", default="", help="head branch name for PR (default: ihc/<command> or ihc/maintenance, or $IHC_PR_BRANCH)")
    parser.add_argument("--pr-remote", default="", help="git remote for PR push (default: origin, or $IHC_PR_REMOTE)")
    parser.add_argument("--pr-title", default="", help="PR title override")
    parser.add_argument("--pr-draft", action="store_true", help="open new PR as a draft (also $IHC_PR_DRAFT=1)")
    parser.add_argument("--pr-labels", default="", help="comma-separated PR labels (also $IHC_PR_LABELS)")
    parser.add_argument("--no-push", "--pr-local-only", dest="no_push", action="store_true", help="commit on the PR branch locally without pushing or calling gh (also $IHC_PR_NO_PUSH=1)")


def pr_config_from_args_and_env(
    args: Any = None,
    env: Mapping[str, str] | None = None,
    command: str = "run",
) -> PRConfig:
    """Build PRConfig from parsed CLI args and environment variables.

    PR mode is strictly explicit opt-in: enabled is True only when --pr or IHC_PR_MODE=1 is set.
    """
    environ: Mapping[str, str] = os.environ if env is None else env
    cmd = (command or _get_arg(args, "cmd") or "run").strip() or "run"

    enabled = bool(_get_arg(args, "pr")) or _env_bool(environ, "IHC_PR_MODE")
    base = str(_get_arg(args, "pr_base") or "").strip() or (environ.get("IHC_PR_BASE") or "").strip()
    branch = (
        str(_get_arg(args, "pr_branch") or "").strip()
        or (environ.get("IHC_PR_BRANCH") or "").strip()
        or default_branch(cmd)
    )
    remote = (
        str(_get_arg(args, "pr_remote") or "").strip()
        or (environ.get("IHC_PR_REMOTE") or "").strip()
        or "origin"
    )
    title = str(_get_arg(args, "pr_title") or "").strip() or (environ.get("IHC_PR_TITLE") or "").strip()
    draft = bool(_get_arg(args, "pr_draft")) or _env_bool(environ, "IHC_PR_DRAFT")

    raw_labels = _get_arg(args, "pr_labels")
    labels = _parse_labels(raw_labels) if raw_labels else _parse_labels(environ.get("IHC_PR_LABELS"))

    no_push = (
        bool(_get_arg(args, "no_push"))
        or bool(_get_arg(args, "pr_local_only"))
        or _env_bool(environ, "IHC_PR_NO_PUSH")
    )

    return PRConfig(
        enabled=enabled,
        base=base,
        branch=branch,
        remote=remote,
        title=title,
        draft=draft,
        labels=labels,
        no_push=no_push,
        command=cmd,
    )


def should_skip_activation(pr_cfg: PRConfig | None) -> bool:
    """PR mode always skips local activation across every command."""
    return bool(pr_cfg and pr_cfg.enabled)


def effective_switch_policy(switch_policy: str, pr_cfg: PRConfig | None) -> str:
    """Force switch_policy to 'never' whenever PR mode is enabled."""
    return "never" if should_skip_activation(pr_cfg) else switch_policy


# ---- git helpers ------------------------------------------------------------


def _git(repo: Path, *args: str, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(["git", "-C", str(repo), *args], 127, "", str(exc))


def _repo_root(path: Path) -> Path:
    proc = _git(path, "rev-parse", "--show-toplevel")
    if proc.returncode != 0 or not proc.stdout.strip():
        raise PRError("not a git repository: %s (%s)" % (path, proc.stderr.strip() or "no toplevel"))
    return Path(proc.stdout.strip()).resolve()


def _ref_exists(repo: Path, ref: str) -> bool:
    return _git(repo, "rev-parse", "--verify", "--quiet", ref).returncode == 0


def _rev_parse(repo: Path, ref: str) -> str | None:
    proc = _git(repo, "rev-parse", "--verify", "--quiet", ref)
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else None


def _remote_exists(repo: Path, remote: str) -> bool:
    return _git(repo, "remote", "get-url", remote).returncode == 0


def detect_base_branch(repo: Path, remote: str = "origin", exclude_branch: str = "") -> str:
    """Determine the repository's base branch without mutating git state."""
    if remote:
        sym = _git(repo, "symbolic-ref", "--quiet", "--short", f"refs/remotes/{remote}/HEAD")
        if sym.returncode == 0 and sym.stdout.strip():
            name = sym.stdout.strip()
            prefix = remote + "/"
            if name.startswith(prefix):
                name = name[len(prefix):]
            if name:
                return name

    head = _git(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
    cur = head.stdout.strip() if head.returncode == 0 else ""
    if cur and cur != exclude_branch:
        return cur

    for candidate in ("main", "master"):
        if (remote and _ref_exists(repo, f"refs/remotes/{remote}/{candidate}")) or _ref_exists(repo, f"refs/heads/{candidate}"):
            return candidate

    return cur or "main"


def _branch_checked_out_worktree(repo: Path, branch: str) -> str | None:
    """Return the worktree path if refs/heads/<branch> is currently checked out, else None."""
    proc = _git(repo, "worktree", "list", "--porcelain")
    if proc.returncode != 0:
        return None
    want = f"refs/heads/{branch}"
    cur_wt: str | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("worktree "):
            cur_wt = line.split(" ", 1)[1].strip()
        elif line.startswith("branch ") and line.split(" ", 1)[1].strip() == want:
            return cur_wt
        elif not line.strip():
            cur_wt = None
    return None


def _ls_remote_head(repo: Path, remote: str, branch: str, run: store.Run | None = None) -> tuple[bool, str | None, str]:
    """Query remote branch OID via `git ls-remote --heads <remote> <branch>`."""
    argv = ["git", "ls-remote", "--heads", remote, branch]
    if run is not None:
        step = run.step("pr-ls-remote", argv, cwd=repo)
        ok, out, err = step.ok, step.out, step.tail(10)
    else:
        proc = _git(repo, "ls-remote", "--heads", remote, branch)
        ok, out, err = proc.returncode == 0, proc.stdout, (proc.stderr or proc.stdout).strip()
    if not ok:
        return False, None, err
    want = f"refs/heads/{branch}"
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1].strip() == want:
            return True, parts[0].strip(), ""
    return True, None, ""


# ---- config path remapping & PRWorkspace ------------------------------------


def _remap_path(path: Path | None, orig_root: Path, wt_root: Path) -> Path | None:
    if path is None:
        return None
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    try:
        rel = resolved.relative_to(orig_root)
    except ValueError:
        return path
    return wt_root / rel


def _remap_nix_path_entry(entry: str, orig_root: Path, wt_root: Path) -> str:
    if "=" in entry:
        key, rhs = entry.split("=", 1)
        remapped = _remap_path(Path(rhs), orig_root, wt_root)
        return f"{key}={remapped}" if remapped is not None else entry
    remapped = _remap_path(Path(entry), orig_root, wt_root)
    return str(remapped) if remapped is not None else entry


def _remap_target(target: Any, orig_root: Path, wt_root: Path) -> Any:
    updates: dict[str, Any] = {}
    if hasattr(target, "flake_dir") and target.flake_dir is not None:
        updates["flake_dir"] = _remap_path(Path(target.flake_dir), orig_root, wt_root)
    if hasattr(target, "docs_dir") and target.docs_dir is not None:
        updates["docs_dir"] = _remap_path(Path(target.docs_dir), orig_root, wt_root)
    if not updates:
        return target
    if dataclasses.is_dataclass(target):
        return dataclasses.replace(target, **updates)
    cloned = copy.copy(target)
    for k, v in updates.items():
        setattr(cloned, k, v)
    return cloned


def remap_config_for_worktree(cfg: Any, orig_root: Path, wt_root: Path) -> Any:
    """Return a shallow copy of nix.Config with all in-repo paths remapped into wt_root."""
    orig_resolved = orig_root.resolve()
    wt_resolved = wt_root.resolve()
    updates: dict[str, Any] = {
        "flake_dir": _remap_path(Path(cfg.flake_dir), orig_resolved, wt_resolved),
    }
    if hasattr(cfg, "hm_dir"):
        updates["hm_dir"] = _remap_path(cfg.hm_dir, orig_resolved, wt_resolved)
    if hasattr(cfg, "docs_dir"):
        updates["docs_dir"] = _remap_path(cfg.docs_dir, orig_resolved, wt_resolved)
    if hasattr(cfg, "nix_path_extra"):
        updates["nix_path_extra"] = [
            _remap_nix_path_entry(entry, orig_resolved, wt_resolved)
            for entry in (cfg.nix_path_extra or [])
        ]
    if hasattr(cfg, "targets") and getattr(cfg, "targets", None):
        updates["targets"] = [
            _remap_target(t, orig_resolved, wt_resolved)
            for t in cfg.targets
        ]
    if dataclasses.is_dataclass(cfg):
        valid = {f.name for f in dataclasses.fields(cfg)}
        return dataclasses.replace(cfg, **{k: v for k, v in updates.items() if k in valid})
    cloned = copy.copy(cfg)
    for k, v in updates.items():
        setattr(cloned, k, v)
    return cloned


class PRWorkspace:
    """Context manager creating an isolated git worktree under STATE_DIR/worktrees/<run.id>.

    User's checked-out working tree and branch are NEVER mutated.
    The temporary worktree is always cleaned up in __exit__ while preserving the local branch ref.
    """

    def __init__(self, cfg: Any, run: store.Run, pr_cfg: PRConfig) -> None:
        self.orig_cfg = cfg
        self.run = run
        self._input_pr_cfg = pr_cfg
        self.cfg: Any = None
        self.pr_cfg: PRConfig = pr_cfg
        self.repo_root: Path | None = None
        self.worktree_dir: Path | None = None
        self.remote: str = pr_cfg.remote or "origin"
        self.base: str = pr_cfg.base
        self.branch: str = pr_cfg.resolved_branch()
        self.start_ref: str = ""
        self.start_oid: str = ""
        self.remote_branch_oid: str | None = None
        self._remote_oid_known: bool = False
        self._created: bool = False

    @property
    def worktree(self) -> Path | None:
        """Alias for `worktree_dir`."""
        return self.worktree_dir

    @property
    def expected_remote_oid(self) -> Any:
        """Remote branch OID observed when workspace opened, or sentinel if remote was unchecked."""
        return self.remote_branch_oid if self._remote_oid_known else _UNSET

    def __enter__(self) -> PRWorkspace:
        repo_root = _repo_root(Path(self.orig_cfg.flake_dir))
        self.repo_root = repo_root

        remote = self._input_pr_cfg.remote or "origin"
        branch = self._input_pr_cfg.resolved_branch()
        base = self._input_pr_cfg.base or detect_base_branch(repo_root, remote, exclude_branch=branch)

        self.remote = remote
        self.branch = branch
        self.base = base
        self.pr_cfg = dataclasses.replace(self._input_pr_cfg, base=base, branch=branch, remote=remote)

        checked_out = _branch_checked_out_worktree(repo_root, branch)
        if checked_out is not None:
            raise PRError(
                "PR branch %r is already checked out at %s; switch away or set --pr-branch to another name"
                % (branch, checked_out)
            )

        start_ref = self._resolve_start_ref(repo_root, remote, base)
        start_oid = _rev_parse(repo_root, start_ref)
        if not start_oid:
            raise PRError("could not resolve start ref %r in %s" % (start_ref, repo_root))
        self.start_ref = start_ref
        self.start_oid = start_oid

        if _remote_exists(repo_root, remote):
            ok, oid, _ = _ls_remote_head(repo_root, remote, branch)
            if ok:
                self.remote_branch_oid = oid
                self._remote_oid_known = True

        _git(repo_root, "worktree", "prune")
        wt_parent = store.STATE_DIR / "worktrees"
        wt_parent.mkdir(parents=True, exist_ok=True)
        wt_dir = wt_parent / self.run.id
        if wt_dir.exists():
            # Clean any leftover directory from an interrupted run with the same id.
            _git(repo_root, "worktree", "remove", "--force", str(wt_dir))
            if wt_dir.exists():
                shutil.rmtree(wt_dir, ignore_errors=True)
        self.worktree_dir = wt_dir

        step = self.run.step(
            "pr-worktree-add",
            ["git", "worktree", "add", "-B", branch, str(wt_dir), start_ref],
            cwd=repo_root,
        )
        if not step.ok:
            if wt_dir.exists():
                shutil.rmtree(wt_dir, ignore_errors=True)
            raise PRError("git worktree add failed: %s" % step.tail(10))

        self._created = True
        self.cfg = remap_config_for_worktree(self.orig_cfg, repo_root, wt_dir)
        return self

    def _resolve_start_ref(self, repo_root: Path, remote: str, base: str) -> str:
        if _remote_exists(repo_root, remote):
            fetch = self.run.step("pr-fetch", ["git", "fetch", "--quiet", remote, base], cwd=repo_root)
            if fetch.ok:
                if not _ref_exists(repo_root, f"refs/remotes/{remote}/{base}"):
                    _git(repo_root, "fetch", "--quiet", remote, f"+refs/heads/{base}:refs/remotes/{remote}/{base}")
                if _ref_exists(repo_root, f"refs/remotes/{remote}/{base}"):
                    return f"{remote}/{base}"
        if base and _ref_exists(repo_root, f"refs/heads/{base}"):
            return base
        if base and _ref_exists(repo_root, base):
            return base
        if _ref_exists(repo_root, "HEAD"):
            return "HEAD"
        raise PRError("repository has no resolvable base ref or HEAD: %s" % repo_root)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        if self._created and self.repo_root and self.worktree_dir:
            step = self.run.step(
                "pr-worktree-remove",
                ["git", "worktree", "remove", "--force", str(self.worktree_dir)],
                cwd=self.repo_root,
            )
            if not step.ok or self.worktree_dir.exists():
                shutil.rmtree(self.worktree_dir, ignore_errors=True)
                _git(self.repo_root, "worktree", "prune")
            self._created = False
        return False


# ---- pre-push secret gate ---------------------------------------------------


def _ordered_secret_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Check high-confidence token/key literals before generic assignments."""
    specific = [(k, rx) for k, rx in facts.SECRET_PATTERNS if k not in ("assignment", "sql-password")]
    generic = [(k, rx) for k, rx in facts.SECRET_PATTERNS if k in ("assignment", "sql-password")]
    return specific + generic


def _is_safe_assignment(line: str, match: re.Match[str]) -> bool:
    lhs = line[:match.start(2)] if (match.lastindex and match.lastindex >= 2) else line[:match.start()]
    if _SAFE_LHS_RE.search(lhs):
        return True
    if match.lastindex and match.lastindex >= 2:
        value = match.group(2).strip()
        if _PLACEHOLDER_VALUE_RE.match(value):
            return True
        if _SAFE_VALUE_REF_RE.search(value):
            return True
        if value.startswith(_SAFE_VALUE_PREFIXES) or value.lower().endswith(_SAFE_VALUE_SUFFIXES):
            return True
    return False


def diff_secret_check(repo: Path, base_ref: str, head_ref: str = "HEAD") -> list[dict[str, Any]]:
    """Inspect added lines in `git diff base_ref..head_ref` using facts.SECRET_PATTERNS.

    Returns redacted findings [{file, line, kind, value: "<redacted>"}] — never raw secret values.
    Raises PRError if git diff fails so the safety gate fails closed.
    """
    repo = Path(repo)
    findings: list[dict[str, Any]] = []

    # Flag newly added/renamed secret-looking non-.nix filenames (consistent with facts.secrets_scan).
    ns = _git(repo, "-c", "core.quotepath=false", "diff", "--name-status", "--diff-filter=AR", f"{base_ref}..{head_ref}")
    if ns.returncode != 0:
        raise PRError("git diff failed during secret check: %s" % (ns.stderr.strip() or ns.stdout.strip()))
    for line in ns.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        fname = parts[-1].strip()
        p = Path(fname)
        if facts.SECRET_FILENAMES.search(p.name) and p.suffix != ".nix":
            findings.append({"file": fname, "line": 0, "kind": "secret-looking-filename", "value": "<redacted>"})

    diff = _git(
        repo,
        "-c", "diff.noprefix=false",
        "-c", "diff.mnemonicprefix=false",
        "-c", "core.quotepath=false",
        "diff", "--unified=0", "--no-color", f"{base_ref}..{head_ref}",
    )
    if diff.returncode != 0:
        raise PRError("git diff failed during secret check: %s" % (diff.stderr.strip() or diff.stdout.strip()))

    patterns = _ordered_secret_patterns()
    current_file = ""
    new_line = 0

    for raw_line in diff.stdout.splitlines():
        if raw_line.startswith("+++ "):
            m_file = _DIFF_FILE_RE.match(raw_line)
            current_file = m_file.group(1) if m_file else ""
            continue
        if raw_line.startswith("@@ "):
            m_hunk = _DIFF_HUNK_RE.match(raw_line)
            if m_hunk:
                new_line = int(m_hunk.group(1))
            continue
        if not current_file:
            continue
        if raw_line.startswith("+"):
            content = raw_line[1:]
            stripped = content.lstrip()
            is_comment = stripped.startswith("#")
            for kind, rx in patterns:
                if is_comment and kind in ("assignment", "sql-password"):
                    continue
                m = rx.search(content)
                if not m:
                    continue
                if kind == "assignment" and _is_safe_assignment(content, m):
                    continue
                findings.append({
                    "file": current_file,
                    "line": new_line,
                    "kind": kind,
                    "value": "<redacted>",
                })
                break
            new_line += 1
        elif raw_line.startswith(" "):
            new_line += 1

    return findings


# ---- PR body rendering ------------------------------------------------------


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _cell(text: Any) -> str:
    s = str(text if text is not None else "").replace("\r", " ").replace("\n", " ").strip()
    return s.replace("|", "\\|") or "—"


def _fmt_bytes(num: int | float | None) -> str:
    if num is None:
        return "—"
    val = float(num)
    sign = "-" if val < 0 else ""
    val = abs(val)
    if val >= 1024**3:
        return "%s%.2f GiB" % (sign, val / 1024**3)
    if val >= 1024**2:
        return "%s%.1f MiB" % (sign, val / 1024**2)
    if val >= 1024:
        return "%s%.1f KiB" % (sign, val / 1024)
    return "%s%d B" % (sign, int(val))


def _fmt_delta(num: int | float | None) -> str:
    if num is None:
        return "—"
    if num == 0:
        return "0 B"
    prefix = "+" if num > 0 else ""
    return prefix + _fmt_bytes(num)


def _infer_kind(tid: str) -> str:
    if tid.startswith("nixos:"):
        return "nixos"
    if tid.startswith("darwin:"):
        return "darwin"
    if tid.startswith(("hm:", "home-manager:")):
        return "home-manager"
    return "—"


def _fleet_rows(verdict: Any) -> list[tuple[str, str, str, str, str, str, str, str]]:
    if verdict is None:
        return []

    rows: list[tuple[str, str, str, str, str, str, str, str]] = []
    target_verdicts = _get(verdict, "target_verdicts")
    if target_verdicts:
        items = target_verdicts.items() if isinstance(target_verdicts, Mapping) else [(None, tv) for tv in target_verdicts]
        for tid, tv in items:
            target = _get(tv, "target")
            name = _get(target, "id") or _get(target, "name") or (str(tid) if tid else "unknown")
            kind = _get(target, "kind") or _infer_kind(str(name))
            system = _get(target, "system") or "—"
            out_path = _get(tv, "out_path")
            proof_level = _get(tv, "proof_level") or ("build" if out_path else "eval")
            ok = bool(_get(tv, "ok", False))
            failed_step = _get(tv, "failed_step")
            status = "ok" if ok else f"FAILED ({failed_step or 'error'})"
            size = _fmt_bytes(_get(tv, "closure_bytes"))
            delta = _fmt_delta(_get(tv, "closure_delta_bytes"))
            note_parts: list[str] = []
            mode = _get(tv, "mode")
            if mode:
                note_parts.append(f"mode={mode}")
            for reason in _get(tv, "mode_reasons") or ():
                note_parts.append(str(reason))
            for note in _get(tv, "notes") or ():
                note_parts.append(str(note))
            rows.append((
                _cell(name),
                _cell(kind),
                _cell(system),
                _cell(proof_level),
                _cell(status),
                _cell(size),
                _cell(delta),
                _cell("; ".join(note_parts) if note_parts else "—"),
            ))
        return rows

    # Legacy single-host prove.Verdict fallback
    ok = bool(_get(verdict, "ok", False))
    failed_step = _get(verdict, "failed_step")
    failed_target = _get(verdict, "failed_target")
    sys_path = _get(verdict, "system_path")
    hm_path = _get(verdict, "hm_path")
    notes = list(_get(verdict, "notes") or ())
    eval_only = any("eval-only" in str(n) for n in notes)
    units = _get(verdict, "units") or {}
    mode = _get(verdict, "mode")
    mode_reasons = list(_get(verdict, "mode_reasons") or ())
    closure_bytes = _get(verdict, "closure_bytes")

    include_sys = bool(sys_path) or failed_target == "system" or (not hm_path and failed_target != "hm")
    if include_sys:
        sys_ok = ok or (failed_target not in ("system", "all", None))
        proof_level = "eval" if (eval_only or not sys_path) else ("dry-activate" if units else "build")
        sys_notes: list[str] = []
        if mode:
            sys_notes.append(f"mode={mode}")
        sys_notes.extend(str(r) for r in mode_reasons)
        sys_notes.extend(str(n) for n in notes)
        rows.append((
            "system",
            "system",
            "—",
            proof_level,
            "ok" if sys_ok else _cell(f"FAILED ({failed_step or 'error'})"),
            _fmt_bytes(closure_bytes),
            "—",
            _cell("; ".join(sys_notes) if sys_notes else "—"),
        ))

    if hm_path or failed_target == "hm":
        hm_ok = ok or (failed_target not in ("hm", "all", None))
        proof_level = "eval" if (eval_only or not hm_path) else "build"
        hm_notes = [str(n) for n in notes] if not include_sys else []
        rows.append((
            "hm",
            "home-manager",
            "—",
            proof_level,
            "ok" if hm_ok else _cell(f"FAILED ({failed_step or 'error'})"),
            "—",
            "—",
            _cell("; ".join(hm_notes) if hm_notes else "—"),
        ))

    return rows


def _collect_closure_diffs(verdict: Any) -> list[tuple[str, str]]:
    if verdict is None:
        return []
    diffs: list[tuple[str, str]] = []
    seen_labels: set[str] = set()

    target_verdicts = _get(verdict, "target_verdicts")
    if target_verdicts:
        items = target_verdicts.items() if isinstance(target_verdicts, Mapping) else [(None, tv) for tv in target_verdicts]
        for tid, tv in items:
            d = str(_get(tv, "diff") or "").strip()
            if d and d != "(no previous closure)":
                target = _get(tv, "target")
                label = str(_get(target, "id") or _get(target, "name") or tid or "target")
                diffs.append((label, d))
                seen_labels.add(label)

    for attr, label in (("system_diff", "system"), ("hm_diff", "home-manager")):
        if label in seen_labels:
            continue
        d = str(_get(verdict, attr) or "").strip()
        if d and d != "(no previous closure)":
            if not any(existing == d for _, existing in diffs):
                diffs.append((label, d))
    return diffs


def _verdict_ok(verdict: Any) -> bool:
    if verdict is None:
        return False
    return bool(_get(verdict, "ok", False))


def _verdict_summary(verdict: Any) -> str:
    if verdict is None:
        return "no verdict"
    fn = getattr(verdict, "summary", None)
    if callable(fn):
        return str(fn())
    if isinstance(verdict, Mapping) and verdict.get("summary"):
        return str(verdict["summary"])
    return "ok" if _verdict_ok(verdict) else "FAILED"


def render_pr_body(
    verdict: Any = None,
    *,
    run: store.Run | None = None,
    run_id: str | None = None,
    pr_cfg: PRConfig | None = None,
    summary: str = "",
    commits: list[str] | None = None,
    bumped: list[str] | None = None,
    blocked: Mapping[str, str] | None = None,
    deferred: Mapping[str, str] | None = None,
    ast_report: Mapping[str, Any] | None = None,
    security_report: Mapping[str, Any] | None = None,
    aesthetics_report: Mapping[str, Any] | None = None,
) -> str:
    """Render structured Markdown for a pull request description."""
    lines: list[str] = ["## Summary", ""]
    if summary.strip():
        lines.append(summary.strip())
    else:
        cmd = pr_cfg.command if pr_cfg else (run.kind if run else "run")
        lines.append("Automated `ihc %s` verification run: **%s**." % (cmd, _verdict_summary(verdict)))

    meta: list[str] = []
    if pr_cfg:
        if pr_cfg.base and pr_cfg.resolved_branch():
            meta.append("`%s` -> `%s`" % (pr_cfg.resolved_branch(), pr_cfg.base))
        if pr_cfg.no_push:
            meta.append("mode: `local-only`")
    meta.append("verdict: `%s`" % ("ok" if _verdict_ok(verdict) else "failed"))
    lines.append("")
    lines.append(" · ".join(meta))

    # Fleet Verification Table
    lines += ["", "## Fleet Verification", ""]
    rows = _fleet_rows(verdict)
    if rows:
        lines.append("| Target | Kind | System | Proof Level | Status | Closure Size | Delta | Notes |")
        lines.append("|--------|------|--------|-------------|--------|-------------:|------:|-------|")
        for row in rows:
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % row)
    else:
        lines.append("_No verification targets recorded._")

    # AST & Eval-Graph Verification
    lines += ["", "## AST & Eval-Graph Verification", ""]
    if ast_report is not None:
        files_checked = ast_report.get("files_checked", 0)
        eval_source = ast_report.get("eval_source") or "static"
        ast_violations = list(ast_report.get("ast_violations") or ())
        raw_invariants = ast_report.get("eval_invariants_checked", 0)
        eval_violations = list(ast_report.get("eval_violations") or ())
        unused = list(ast_report.get("unused_inputs") or ())

        lines.append("- **Files checked:** %s (`eval_source`: `%s`)" % (files_checked, eval_source))
        lines.append("- **AST policy violations:** %d%s" % (len(ast_violations), " (clean)" if not ast_violations else ""))
        for item in ast_violations[:20]:
            lines.append("  - %s" % item)
        if isinstance(raw_invariants, (list, tuple, set)):
            inv_list = [str(x) for x in raw_invariants if str(x).strip()]
            if inv_list:
                shown = ", ".join(f"`{x}`" for x in inv_list[:15])
                extra = f" (+{len(inv_list) - 15} more)" if len(inv_list) > 15 else ""
                lines.append("- **Eval invariants checked:** %d (%s%s)" % (len(inv_list), shown, extra))
            else:
                lines.append("- **Eval invariants checked:** 0")
        else:
            lines.append("- **Eval invariants checked:** %s" % raw_invariants)
        lines.append("- **Eval invariant violations:** %d%s" % (len(eval_violations), " (clean)" if not eval_violations else ""))
        for item in eval_violations[:20]:
            lines.append("  - %s" % item)
        lines.append("- **Unused flake inputs:** %s" % (", ".join(f"`{u}`" for u in unused) if unused else "none"))
    else:
        lines.append("_AST & eval-graph verification report not provided for this run._")

    # Flake inputs (bumped / blocked / deferred)
    if bumped or blocked or deferred:
        lines += ["", "## Flake Inputs", ""]
        if bumped:
            lines.append("### Bumped")
            for item in bumped:
                lines.append("- %s" % item)
            lines.append("")
        if blocked:
            lines.append("### Blocked")
            for name, reason in sorted(blocked.items()):
                lines.append("- `%s`: %s" % (name, str(reason).splitlines()[0][:240]))
            lines.append("")
        if deferred:
            lines.append("### Deferred (Heavy Builds)")
            for name, reason in sorted(deferred.items()):
                lines.append("- `%s`: %s" % (name, str(reason).splitlines()[0][:240]))
            lines.append("")
        if lines[-1] == "":
            lines.pop()

    # Security / CVE / Aesthetics
    if security_report:
        lines += ["", "## Security & CVE", ""]
        sec_summary = list(security_report.get("summary") or ())
        if sec_summary:
            for item in sec_summary[:10]:
                lines.append("- %s" % item)
        elif security_report.get("counts"):
            counts = security_report["counts"]
            lines.append("- Findings summary: `%s`" % json.dumps(counts, sort_keys=True))
        else:
            lines.append("- Security check completed.")

    if aesthetics_report:
        lines += ["", "## Aesthetics", ""]
        aes_summary = list(aesthetics_report.get("summary") or ())
        if aes_summary:
            for item in aes_summary[:10]:
                lines.append("- %s" % item)
        else:
            lines.append("- Aesthetics check completed.")

    # Commits
    if commits:
        lines += ["", "## Commits", ""]
        for c in commits:
            text = str(c).strip()
            if not text:
                continue
            parts = text.split(" ", 1)
            if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{7,40}", parts[0]):
                lines.append("- `%s` %s" % (parts[0], parts[1]))
            else:
                lines.append("- %s" % text)

    # Collapsible closure diffs
    diffs = _collect_closure_diffs(verdict)
    if diffs:
        lines += ["", "## Closure Diffs", ""]
        for label, diff_text in diffs:
            truncated = diff_text
            if len(truncated) > _MAX_DIFF_CHARS:
                truncated = truncated[:_MAX_DIFF_CHARS].rstrip() + "\n... (truncated; full diff in evidence bundle)"
            lines.append("<details>")
            lines.append("<summary>%s closure diff</summary>" % label)
            lines.append("")
            lines.append("```text")
            lines.append(truncated)
            lines.append("```")
            lines.append("")
            lines.append("</details>")
            lines.append("")
        if lines[-1] == "":
            lines.pop()

    # Run ID footer
    rid = run_id or (run.id if run is not None else "unknown")
    lines += [
        "",
        "---",
        "_Generated by `ihc` (run `%s`). Local activation was skipped (PR mode)._" % rid,
    ]
    return "\n".join(lines) + "\n"


# ---- publish_pr -------------------------------------------------------------


def _default_pr_title(pr_cfg: PRConfig, commits: list[str], bumped: list[str] | None) -> str:
    if bumped:
        names = [b.split(" ", 1)[0] for b in bumped]
        shown = ", ".join(names[:3])
        extra = f" (+{len(names) - 3} more)" if len(names) > 3 else ""
        return f"chore(ihc): bump {shown}{extra}"
    if len(commits) == 1:
        parts = commits[0].split(" ", 1)
        subj = parts[1].strip() if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{7,40}", parts[0]) else commits[0].strip()
        if subj:
            return subj[:120]
    if pr_cfg.command == "run":
        return "chore(ihc): automated Nix maintenance"
    return f"chore(ihc): {pr_cfg.command} updates"


def _write_pr_artifacts(run: store.Run, body: str, result: PRResult) -> PRResult:
    run.dir.mkdir(parents=True, exist_ok=True)
    body_path = run.dir / "pr-body.md"
    body_path.write_text(body)
    result.body_path = body_path
    (run.dir / "pr.json").write_text(json.dumps(result.as_dict(), indent=2) + "\n")
    return result


def _parse_pr_create_output(text: str) -> tuple[str | None, int | None]:
    raw = text.strip()
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
            url = data.get("url")
            num = int(data["number"]) if data.get("number") is not None else None
            return url, num
        except (ValueError, TypeError, KeyError):
            pass
    m_url = _PR_URL_RE.search(raw)
    url = m_url.group(0).rstrip(".,)") if m_url else None
    num = None
    if url:
        m_num = _PR_NUM_RE.search(url)
        if m_num:
            num = int(m_num.group(1))
    return url, num


def publish_pr(
    repo: Path,
    run: store.Run,
    pr_cfg: PRConfig,
    *,
    verdict: Any,
    commits: list[str] | None = None,
    bumped: list[str] | None = None,
    blocked: Mapping[str, str] | None = None,
    deferred: Mapping[str, str] | None = None,
    ast_report: Mapping[str, Any] | None = None,
    summary: str = "",
    security_report: Mapping[str, Any] | None = None,
    aesthetics_report: Mapping[str, Any] | None = None,
    base_ref: str | None = None,
    expected_remote_oid: Any = _UNSET,
) -> PRResult:
    """Safely publish proven commits on a PR branch via git push + idempotent gh PR upsert.

    Hard safety invariants:
    - Refuses immediately if not pr_cfg.enabled (zero git push / gh calls).
    - Refuses if verdict is not ok or 0 commits ahead of base.
    - Runs diff_secret_check before push; blocks push if any finding exists.
    - Always writes run.dir/pr-body.md and run.dir/pr.json.
    """
    repo = Path(repo)
    remote = pr_cfg.remote or "origin"
    branch = pr_cfg.resolved_branch()
    base = pr_cfg.base

    if not pr_cfg.enabled:
        body = render_pr_body(
            verdict,
            run=run,
            pr_cfg=pr_cfg,
            summary=summary,
            commits=commits,
            bumped=bumped,
            blocked=blocked,
            deferred=deferred,
            ast_report=ast_report,
            security_report=security_report,
            aesthetics_report=aesthetics_report,
        )
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="blocked",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=list(commits or ()),
                error="PR mode is disabled (explicit opt-in required)",
            ),
        )

    if not base:
        base = detect_base_branch(repo, remote, exclude_branch=branch)
    resolved_cfg = dataclasses.replace(pr_cfg, base=base, branch=branch, remote=remote)

    head_ref = f"refs/heads/{branch}" if _ref_exists(repo, f"refs/heads/{branch}") else "HEAD"

    effective_base_ref: str | None = None
    if base_ref and _ref_exists(repo, base_ref):
        effective_base_ref = base_ref
    elif _ref_exists(repo, f"refs/remotes/{remote}/{base}"):
        effective_base_ref = f"refs/remotes/{remote}/{base}"
    elif _ref_exists(repo, f"refs/heads/{base}"):
        effective_base_ref = f"refs/heads/{base}"
    elif _ref_exists(repo, base):
        effective_base_ref = base

    if not effective_base_ref:
        body = render_pr_body(
            verdict,
            run=run,
            pr_cfg=resolved_cfg,
            summary=summary,
            commits=commits,
            bumped=bumped,
            blocked=blocked,
            deferred=deferred,
            ast_report=ast_report,
            security_report=security_report,
            aesthetics_report=aesthetics_report,
        )
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="error",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=list(commits or ()),
                error="base ref not found: %s" % base,
            ),
        )

    count_proc = _git(repo, "rev-list", "--count", f"{effective_base_ref}..{head_ref}")
    if count_proc.returncode != 0:
        body = render_pr_body(
            verdict,
            run=run,
            pr_cfg=resolved_cfg,
            summary=summary,
            commits=commits,
            bumped=bumped,
            blocked=blocked,
            deferred=deferred,
            ast_report=ast_report,
            security_report=security_report,
            aesthetics_report=aesthetics_report,
        )
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="error",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=list(commits or ()),
                error="git rev-list failed: %s" % (count_proc.stderr.strip() or count_proc.stdout.strip()),
            ),
        )
    ahead = int(count_proc.stdout.strip() or "0")

    if commits is None:
        log_proc = _git(repo, "log", "--format=%h %s", f"{effective_base_ref}..{head_ref}")
        commit_list = [l.strip() for l in log_proc.stdout.splitlines() if l.strip()] if log_proc.returncode == 0 else []
    else:
        commit_list = list(commits)

    body = render_pr_body(
        verdict,
        run=run,
        pr_cfg=resolved_cfg,
        summary=summary,
        commits=commit_list,
        bumped=bumped,
        blocked=blocked,
        deferred=deferred,
        ast_report=ast_report,
        security_report=security_report,
        aesthetics_report=aesthetics_report,
    )

    # Hard guard: failed / unproven verdict never pushes or opens PR.
    if not _verdict_ok(verdict):
        run.note("pr: verdict not ok; refusing to push or open PR")
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="blocked",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=commit_list,
                error="verdict not ok: %s" % _verdict_summary(verdict),
            ),
        )

    # Hard guard: 0 commits ahead of base never pushes or opens PR.
    if ahead == 0:
        run.note("pr: 0 commits ahead of %s; nothing to push" % base)
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="noop",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=[],
            ),
        )

    # Pre-push secret gate: inspect added lines in base_ref..head_ref.
    try:
        secret_findings = diff_secret_check(repo, effective_base_ref, head_ref)
    except PRError as exc:
        run.note("pr: secret scan failed; blocking push: %s" % exc)
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="blocked",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=commit_list,
                error=str(exc),
            ),
        )

    if secret_findings:
        locations = ", ".join(
            "%s:%s [%s]" % (f["file"], f["line"], f["kind"])
            for f in secret_findings[:6]
        )
        msg = "pre-push secret check blocked push: %d finding(s) (%s)" % (len(secret_findings), locations)
        run.note("pr: " + msg)
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="blocked",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=commit_list,
                error=msg,
            ),
        )

    # Write body now so --body-file has it on disk (and local-only returns it too).
    run.dir.mkdir(parents=True, exist_ok=True)
    body_path = run.dir / "pr-body.md"
    body_path.write_text(body)

    if resolved_cfg.no_push:
        run.note("pr: local-only mode (--no-push); branch %s kept locally with %d commit(s)" % (branch, ahead))
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="local-only",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=commit_list,
                body_path=body_path,
            ),
        )

    # Check remote head & push safely.
    if expected_remote_oid is _UNSET:
        ls_ok, remote_oid, ls_err = _ls_remote_head(repo, remote, branch, run=run)
        if not ls_ok:
            return _write_pr_artifacts(
                run,
                body,
                PRResult(
                    status="error",
                    branch=branch,
                    base=base,
                    remote=remote,
                    pushed=False,
                    commits=commit_list,
                    body_path=body_path,
                    error="git ls-remote failed: %s" % ls_err,
                ),
            )
    else:
        remote_oid = expected_remote_oid

    refspec = f"refs/heads/{branch}:refs/heads/{branch}" if _ref_exists(repo, f"refs/heads/{branch}") else f"HEAD:refs/heads/{branch}"
    if remote_oid:
        push_argv = ["git", "push", f"--force-with-lease={branch}:{remote_oid}", "-u", remote, refspec]
    else:
        push_argv = ["git", "push", "-u", remote, refspec]

    push_step = run.step("pr-push", push_argv, cwd=repo)
    if not push_step.ok:
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="error",
                branch=branch,
                base=base,
                remote=remote,
                pushed=False,
                commits=commit_list,
                body_path=body_path,
                error="git push failed: %s" % push_step.tail(10),
            ),
        )

    # Idempotent gh PR upsert.
    title = resolved_cfg.title or _default_pr_title(resolved_cfg, commit_list, bumped)
    list_argv = [
        "gh", "pr", "list",
        "--head", branch,
        "--base", base,
        "--state", "open",
        "--json", "number,url,title",
    ]
    list_step = run.step("pr-gh-list", list_argv, cwd=repo)
    if not list_step.ok:
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="error",
                branch=branch,
                base=base,
                remote=remote,
                pushed=True,
                commits=commit_list,
                body_path=body_path,
                error="gh pr list failed: %s" % list_step.tail(10),
            ),
        )

    try:
        existing = json.loads(list_step.out or "[]")
        if not isinstance(existing, list):
            raise ValueError("expected JSON list from gh pr list")
    except ValueError as exc:
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="error",
                branch=branch,
                base=base,
                remote=remote,
                pushed=True,
                commits=commit_list,
                body_path=body_path,
                error="could not parse gh pr list JSON: %s" % exc,
            ),
        )

    if existing:
        pr_entry = existing[0]
        try:
            pr_num = int(pr_entry["number"])
        except (KeyError, TypeError, ValueError) as exc:
            return _write_pr_artifacts(
                run,
                body,
                PRResult(
                    status="error",
                    branch=branch,
                    base=base,
                    remote=remote,
                    pushed=True,
                    commits=commit_list,
                    body_path=body_path,
                    error="invalid PR entry from gh pr list: %s" % exc,
                ),
            )
        pr_url = pr_entry.get("url")
        edit_argv = [
            "gh", "pr", "edit", str(pr_num),
            "--title", title,
            "--body-file", str(body_path),
        ]
        for label in resolved_cfg.labels:
            edit_argv += ["--add-label", label]
        edit_step = run.step("pr-gh-edit", edit_argv, cwd=repo)
        if not edit_step.ok:
            return _write_pr_artifacts(
                run,
                body,
                PRResult(
                    status="error",
                    branch=branch,
                    base=base,
                    remote=remote,
                    pushed=True,
                    pr_url=pr_url,
                    pr_number=pr_num,
                    commits=commit_list,
                    body_path=body_path,
                    error="gh pr edit failed: %s" % edit_step.tail(10),
                ),
            )
        if not pr_url:
            parsed_url, _ = _parse_pr_create_output(edit_step.out)
            pr_url = parsed_url
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="updated",
                branch=branch,
                base=base,
                remote=remote,
                pushed=True,
                pr_url=pr_url,
                pr_number=pr_num,
                commits=commit_list,
                body_path=body_path,
            ),
        )

    create_argv = [
        "gh", "pr", "create",
        "--base", base,
        "--head", branch,
        "--title", title,
        "--body-file", str(body_path),
    ]
    if resolved_cfg.draft:
        create_argv.append("--draft")
    for label in resolved_cfg.labels:
        create_argv += ["--label", label]

    create_step = run.step("pr-gh-create", create_argv, cwd=repo)
    if not create_step.ok:
        return _write_pr_artifacts(
            run,
            body,
            PRResult(
                status="error",
                branch=branch,
                base=base,
                remote=remote,
                pushed=True,
                commits=commit_list,
                body_path=body_path,
                error="gh pr create failed: %s" % create_step.tail(10),
            ),
        )

    pr_url, pr_num = _parse_pr_create_output(create_step.out)
    return _write_pr_artifacts(
        run,
        body,
        PRResult(
            status="created",
            branch=branch,
            base=base,
            remote=remote,
            pushed=True,
            pr_url=pr_url,
            pr_number=pr_num,
            commits=commit_list,
            body_path=body_path,
        ),
    )
