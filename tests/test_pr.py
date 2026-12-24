"""Hermetic tests for explicit opt-in PR mode (src/ihc/pr.py)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

from ihc import nix, pr, prove, run as run_mod, store


FAKE_GH_SCRIPT = """#!%s
import json
import os
import sys
from pathlib import Path

log_path = Path(os.environ["FAKE_GH_LOG"])
state_path = Path(os.environ["FAKE_GH_STATE"])
fail_cmd = os.environ.get("FAKE_GH_FAIL_CMD", "")

argv = sys.argv[1:]

def load_state():
    if state_path.exists():
        return json.loads(state_path.read_text())
    return {"next_number": 1, "prs": []}

def save_state(state):
    state_path.write_text(json.dumps(state, indent=2))

def flag_value(args, name):
    if name in args:
        i = args.index(name)
        if i + 1 < len(args):
            return args[i + 1]
    return ""

def flag_values(args, name):
    out = []
    i = 0
    while i < len(args):
        if args[i] == name and i + 1 < len(args):
            out.append(args[i + 1])
            i += 2
        else:
            i += 1
    return out

body_file = flag_value(argv, "--body-file")
body_text = Path(body_file).read_text() if body_file and Path(body_file).exists() else None

entry = {"argv": argv, "cwd": os.getcwd(), "body": body_text}
with open(log_path, "a") as fh:
    fh.write(json.dumps(entry) + "\\n")

if len(argv) < 2 or argv[0] != "pr":
    sys.stderr.write("unsupported gh command: " + " ".join(argv) + "\\n")
    sys.exit(2)

sub = argv[1]
if fail_cmd and sub == fail_cmd:
    sys.stderr.write("simulated gh failure on " + sub + "\\n")
    sys.exit(1)

state = load_state()

if sub == "list":
    head = flag_value(argv, "--head")
    base = flag_value(argv, "--base")
    want_state = flag_value(argv, "--state") or "open"
    matched = [
        {"number": p["number"], "url": p["url"], "title": p["title"]}
        for p in state["prs"]
        if p["head"] == head and p["base"] == base and p["state"] == want_state
    ]
    print(json.dumps(matched))
    sys.exit(0)

if sub == "create":
    num = state["next_number"]
    state["next_number"] = num + 1
    url = f"https://github.com/example/nix-config/pull/{num}"
    state["prs"].append({
        "number": num,
        "url": url,
        "head": flag_value(argv, "--head"),
        "base": flag_value(argv, "--base"),
        "title": flag_value(argv, "--title"),
        "draft": "--draft" in argv,
        "labels": flag_values(argv, "--label"),
        "body": body_text,
        "state": "open",
    })
    save_state(state)
    print(url)
    sys.exit(0)

if sub == "edit":
    num = int(argv[2])
    for p in state["prs"]:
        if p["number"] == num:
            title = flag_value(argv, "--title")
            if title:
                p["title"] = title
            if body_text is not None:
                p["body"] = body_text
            for lbl in flag_values(argv, "--add-label"):
                if lbl not in p["labels"]:
                    p["labels"].append(lbl)
            save_state(state)
            print(p["url"])
            sys.exit(0)
    sys.stderr.write(f"PR #{num} not found\\n")
    sys.exit(1)

sys.stderr.write("unknown gh pr subcommand: " + sub + "\\n")
sys.exit(2)
""" % sys.executable


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=check,
    )


def _commit_file(repo: Path, rel: str, content: str, msg: str) -> str:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    _git(repo, "add", rel)
    _git(repo, "commit", "-q", "-m", msg)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _make_config(
    flake_dir: Path,
    *,
    hm_dir: Path | None = None,
    docs_dir: Path | None = None,
    nix_path_extra: list[str] | None = None,
) -> nix.Config:
    return nix.Config(
        platform="nixos",
        flake_dir=flake_dir,
        host_attr="example",
        hm_attr="alice",
        hm_dir=hm_dir,
        impure=False,
        impure_reasons=[],
        nix_path_extra=list(nix_path_extra or []),
        hostname="example",
        user="alice",
        docs_dir=docs_dir if docs_dir is not None else flake_dir,
    )


class _PRTestBase(unittest.TestCase):
    """Hermetic git bare remote + clone + fake gh + isolated STATE_DIR."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ihc-pr-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

        # Isolate store state dir so worktrees & runs live inside self.tmp
        self.state_dir = self.tmp / "state"
        for attr, val in (
            ("STATE_DIR", self.state_dir),
            ("RUNS_DIR", self.state_dir / "runs"),
            ("PENDING_DIR", self.state_dir / "pending"),
            ("HISTORY", self.state_dir / "history.jsonl"),
        ):
            patcher = mock.patch.object(store, attr, val)
            patcher.start()
            self.addCleanup(patcher.stop)

        # Bare remote + working clone
        self.remote_dir = self.tmp / "origin.git"
        subprocess.run(
            ["git", "init", "--bare", "-q", "-b", "main", str(self.remote_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        self.repo_dir = self.tmp / "work"
        subprocess.run(
            ["git", "clone", "-q", str(self.remote_dir), str(self.repo_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        _git(self.repo_dir, "config", "user.name", "IHC Test")
        _git(self.repo_dir, "config", "user.email", "ihc-test@example.invalid")
        self.base_sha = _commit_file(
            self.repo_dir,
            "flake.nix",
            '{ description = "test"; outputs = { self }: {}; }\n',
            "init: baseline flake",
        )
        _commit_file(
            self.repo_dir,
            "configuration.nix",
            "{ ... }: { networking.hostName = \"example\"; }\n",
            "init: configuration",
        )
        self.base_sha = _git(self.repo_dir, "rev-parse", "HEAD").stdout.strip()
        _git(self.repo_dir, "push", "-q", "-u", "origin", "main")
        _git(self.repo_dir, "remote", "set-head", "origin", "main")

        # Fake gh in isolated PATH
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        self.gh_log = self.tmp / "gh-calls.jsonl"
        self.gh_state = self.tmp / "gh-state.json"
        gh_bin = self.bin_dir / "gh"
        gh_bin.write_text(FAKE_GH_SCRIPT)
        gh_bin.chmod(gh_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        env_patch = mock.patch.dict(
            os.environ,
            {
                "PATH": str(self.bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "FAKE_GH_LOG": str(self.gh_log),
                "FAKE_GH_STATE": str(self.gh_state),
                "FAKE_GH_FAIL_CMD": "",
            },
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def _gh_calls(self) -> list[dict]:
        if not self.gh_log.exists():
            return []
        return [json.loads(line) for line in self.gh_log.read_text().splitlines() if line.strip()]

    def _remote_refs(self) -> dict[str, str]:
        out = _git(self.remote_dir, "for-each-ref", "--format=%(refname) %(objectname)").stdout
        refs: dict[str, str] = {}
        for line in out.splitlines():
            if line.strip():
                ref, oid = line.split(" ", 1)
                refs[ref] = oid
        return refs

    def _install_reject_push_hook(self) -> Path:
        marker = self.tmp / "push-attempted.marker"
        hook = self.remote_dir / "hooks" / "pre-receive"
        hook.write_text(
            "#!/bin/sh\n"
            f"echo attempted >> {marker}\n"
            "echo 'push rejected by test guard' >&2\n"
            "exit 1\n"
        )
        hook.chmod(0o755)
        return marker


class PRConfigParsingTests(unittest.TestCase):
    def test_defaults_are_disabled_strict_opt_in(self) -> None:
        cfg = pr.pr_config_from_args_and_env(None, {}, command="run")
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.base, "")
        self.assertEqual(cfg.branch, "ihc/maintenance")
        self.assertEqual(cfg.remote, "origin")
        self.assertEqual(cfg.title, "")
        self.assertFalse(cfg.draft)
        self.assertEqual(cfg.labels, ())
        self.assertFalse(cfg.no_push)
        self.assertEqual(cfg.command, "run")

    def test_other_pr_flags_do_not_implicitly_enable_pr_mode(self) -> None:
        ns = argparse.Namespace(
            pr=False,
            pr_base="main",
            pr_branch="ihc/custom",
            pr_draft=True,
            pr_labels="nix,auto",
            no_push=True,
        )
        cfg = pr.pr_config_from_args_and_env(
            ns,
            {"IHC_PR_DRAFT": "1", "IHC_PR_NO_PUSH": "1", "IHC_PR_BASE": "main"},
            command="bump",
        )
        self.assertFalse(cfg.enabled)

    def test_default_branch_per_command(self) -> None:
        expected = {
            "run": "ihc/maintenance",
            "bump": "ihc/bump",
            "fix": "ihc/fix",
            "security": "ihc/security",
            "aesthetics": "ihc/aesthetics",
            "ask": "ihc/ask",
        }
        for cmd, want in expected.items():
            cfg = pr.pr_config_from_args_and_env(None, {"IHC_PR_MODE": "1"}, command=cmd)
            self.assertTrue(cfg.enabled)
            self.assertEqual(cfg.branch, want, cmd)

    def test_env_vars_and_cli_precedence(self) -> None:
        env = {
            "IHC_PR_MODE": "1",
            "IHC_PR_BASE": "develop",
            "IHC_PR_BRANCH": "ihc/from-env",
            "IHC_PR_REMOTE": "upstream",
            "IHC_PR_DRAFT": "1",
            "IHC_PR_LABELS": "nix, automated, nix",
            "IHC_PR_NO_PUSH": "1",
        }
        cfg_env = pr.pr_config_from_args_and_env(None, env, command="bump")
        self.assertTrue(cfg_env.enabled)
        self.assertEqual(cfg_env.base, "develop")
        self.assertEqual(cfg_env.branch, "ihc/from-env")
        self.assertEqual(cfg_env.remote, "upstream")
        self.assertTrue(cfg_env.draft)
        self.assertEqual(cfg_env.labels, ("nix", "automated"))
        self.assertTrue(cfg_env.no_push)

        parser = argparse.ArgumentParser()
        pr.add_pr_args(parser)
        ns = parser.parse_args([
            "--pr",
            "--pr-base", "release",
            "--pr-branch", "ihc/from-cli",
            "--pr-remote", "fork",
            "--pr-title", "Custom Title",
            "--pr-labels", "fleet, darwin",
            "--pr-local-only",
        ])
        cfg_cli = pr.pr_config_from_args_and_env(ns, env, command="run")
        self.assertTrue(cfg_cli.enabled)
        self.assertEqual(cfg_cli.base, "release")
        self.assertEqual(cfg_cli.branch, "ihc/from-cli")
        self.assertEqual(cfg_cli.remote, "fork")
        self.assertEqual(cfg_cli.title, "Custom Title")
        self.assertTrue(cfg_cli.draft)  # env IHC_PR_DRAFT=1
        self.assertEqual(cfg_cli.labels, ("fleet", "darwin"))
        self.assertTrue(cfg_cli.no_push)

    def test_pr_local_only_namespace_attr_without_no_push(self) -> None:
        ns = argparse.Namespace(pr=True, pr_local_only=True)
        cfg = pr.pr_config_from_args_and_env(ns, {}, command="fix")
        self.assertTrue(cfg.enabled)
        self.assertTrue(cfg.no_push)


class PRWorkspaceIsolationTests(_PRTestBase):
    def test_worktree_isolation_preserves_user_branch_and_dirty_tree(self) -> None:
        # User checks out a feature branch with dirty tracked + untracked files
        _git(self.repo_dir, "checkout", "-q", "-b", "user-wip")
        user_commit = _commit_file(self.repo_dir, "user.txt", "wip commit\n", "wip: user work")
        (self.repo_dir / "configuration.nix").write_text("{ ... }: { /* dirty user edit */ }\n")
        (self.repo_dir / "untracked.tmp").write_text("do not touch\n")

        in_repo_hm = self.repo_dir / "hm"
        in_repo_hm.mkdir()
        ext_dir = self.tmp / "external-hm"
        ext_dir.mkdir()

        @dataclass
        class FakeTarget:
            id: str
            name: str
            kind: str
            flake_dir: Path
            docs_dir: Path | None = None

        @dataclass
        class FleetLikeConfig(nix.Config):
            targets: list[FakeTarget] = field(default_factory=list)

        cfg = FleetLikeConfig(
            platform="nixos",
            flake_dir=self.repo_dir,
            host_attr="example",
            hm_attr="alice",
            hm_dir=in_repo_hm,
            impure=True,
            impure_reasons=[],
            nix_path_extra=[
                f"nixos-config={self.repo_dir / 'configuration.nix'}",
                f"other={ext_dir / 'other.nix'}",
            ],
            hostname="example",
            user="alice",
            docs_dir=self.repo_dir / "docs",
            targets=[
                FakeTarget("nixos:example", "example", "nixos", self.repo_dir, self.repo_dir / "docs"),
                FakeTarget("hm:external", "external", "home-manager", ext_dir, ext_dir),
            ],
        )

        run = store.new_run("run")
        pr_cfg = pr.PRConfig(enabled=True, command="run")

        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            wt = ws.worktree_dir
            assert wt is not None
            self.assertEqual(ws.worktree, wt)
            self.assertEqual(wt, self.state_dir / "worktrees" / run.id)
            self.assertTrue(wt.exists())
            self.assertEqual(ws.base, "main")
            self.assertEqual(ws.branch, "ihc/maintenance")
            self.assertEqual(ws.start_ref, "origin/main")

            # Verify Config remapping
            self.assertEqual(ws.cfg.flake_dir.resolve(), wt.resolve())
            self.assertEqual(ws.cfg.hm_dir.resolve(), (wt / "hm").resolve())
            self.assertEqual(ws.cfg.docs_dir.resolve(), (wt / "docs").resolve())
            self.assertEqual(
                ws.cfg.nix_path_extra[0],
                f"nixos-config={wt.resolve() / 'configuration.nix'}",
            )
            self.assertEqual(ws.cfg.nix_path_extra[1], f"other={ext_dir / 'other.nix'}")
            self.assertEqual(ws.cfg.targets[0].flake_dir.resolve(), wt.resolve())
            self.assertEqual(ws.cfg.targets[0].docs_dir.resolve(), (wt / "docs").resolve())
            self.assertEqual(ws.cfg.targets[1].flake_dir, ext_dir)

            # Worktree does NOT contain user's dirty edit or wip commit
            self.assertFalse((wt / "untracked.tmp").exists())
            self.assertFalse((wt / "user.txt").exists())

            # Make a commit inside the isolated worktree
            pr_commit = _commit_file(wt, "configuration.nix", "{ ... }: { networking.hostName = \"updated\"; }\n", "chore(ihc): update")

        # After __exit__: temporary worktree directory is gone, local branch ref preserved
        self.assertFalse(wt.exists())
        self.assertEqual(_git(self.repo_dir, "rev-parse", "refs/heads/ihc/maintenance").stdout.strip(), pr_commit)

        # User's primary working tree, branch, commit, dirty edit, and untracked file are completely untouched
        self.assertEqual(_git(self.repo_dir, "symbolic-ref", "--short", "HEAD").stdout.strip(), "user-wip")
        self.assertEqual(_git(self.repo_dir, "rev-parse", "HEAD").stdout.strip(), user_commit)
        self.assertIn("dirty user edit", (self.repo_dir / "configuration.nix").read_text())
        self.assertEqual((self.repo_dir / "untracked.tmp").read_text(), "do not touch\n")

    def test_worktree_fetches_newer_remote_base_and_cleans_up_on_exception(self) -> None:
        # Push a newer commit to origin/main from another clone while local main stays behind
        other = self.tmp / "other"
        subprocess.run(["git", "clone", "-q", str(self.remote_dir), str(other)], check=True)
        _git(other, "config", "user.name", "Other")
        _git(other, "config", "user.email", "other@example.invalid")
        remote_head = _commit_file(other, "upstream.nix", "{ }\n", "upstream: newer base")
        _git(other, "push", "-q", "origin", "main")

        cfg = _make_config(self.repo_dir)
        run = store.new_run("bump")
        pr_cfg = pr.PRConfig(enabled=True, command="bump")

        wt_dir: Path | None = None
        with self.assertRaises(RuntimeError):
            with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
                wt_dir = ws.worktree_dir
                self.assertEqual(ws.start_ref, "origin/main")
                self.assertEqual(ws.start_oid, remote_head)
                self.assertTrue((ws.worktree_dir / "upstream.nix").exists())
                raise RuntimeError("boom inside workspace")

        assert wt_dir is not None
        self.assertFalse(wt_dir.exists())
        # Local main is still at original base_sha, untouched
        self.assertEqual(_git(self.repo_dir, "rev-parse", "main").stdout.strip(), self.base_sha)

    def test_worktree_fallback_to_local_base_when_remote_unreachable(self) -> None:
        _git(self.repo_dir, "remote", "set-url", "origin", str(self.tmp / "nonexistent-remote.git"))
        cfg = _make_config(self.repo_dir)
        run = store.new_run("fix")
        pr_cfg = pr.PRConfig(enabled=True, command="fix")

        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            self.assertEqual(ws.start_ref, "main")
            self.assertEqual(ws.start_oid, self.base_sha)
            self.assertTrue(ws.worktree_dir.exists())

    def test_worktree_refuses_if_pr_branch_checked_out_in_main_tree(self) -> None:
        _git(self.repo_dir, "checkout", "-q", "-b", "ihc/maintenance")
        cfg = _make_config(self.repo_dir)
        run = store.new_run("run")
        pr_cfg = pr.PRConfig(enabled=True, command="run")

        with self.assertRaises(pr.PRError):
            with pr.PRWorkspace(cfg, run, pr_cfg):
                pass
        # User's checkout was NOT detached or mutated
        self.assertEqual(_git(self.repo_dir, "symbolic-ref", "--short", "HEAD").stdout.strip(), "ihc/maintenance")

    def test_worktree_remaps_subdirectory_flake_and_external_hm(self) -> None:
        sub_flake = self.repo_dir / "nix"
        sub_flake.mkdir()
        _commit_file(self.repo_dir, "nix/flake.nix", "{ outputs = { self }: {}; }\n", "add subdir flake")
        _git(self.repo_dir, "push", "-q", "origin", "main")
        ext_hm = self.tmp / "separate-hm"
        ext_hm.mkdir()
        cfg = _make_config(sub_flake, hm_dir=ext_hm, docs_dir=sub_flake)
        run = store.new_run("run")
        with pr.PRWorkspace(cfg, run, pr.PRConfig(enabled=True, command="run")) as ws:
            self.assertEqual(ws.cfg.flake_dir.resolve(), (ws.worktree_dir / "nix").resolve())
            self.assertEqual(ws.cfg.docs_dir.resolve(), (ws.worktree_dir / "nix").resolve())
            self.assertEqual(ws.cfg.hm_dir, ext_hm)

    def test_worktree_rejects_non_git_directory(self) -> None:
        plain = self.tmp / "not-a-repo"
        plain.mkdir()
        cfg = _make_config(plain)
        run = store.new_run("run")
        with self.assertRaises(pr.PRError):
            with pr.PRWorkspace(cfg, run, pr.PRConfig(enabled=True, command="run")):
                pass

    def test_worktree_and_local_only_publish_without_any_remote(self) -> None:
        local_only_repo = self.tmp / "no-remote-repo"
        subprocess.run(["git", "init", "-q", "-b", "main", str(local_only_repo)], check=True)
        _git(local_only_repo, "config", "user.name", "IHC Test")
        _git(local_only_repo, "config", "user.email", "ihc-test@example.invalid")
        _commit_file(local_only_repo, "flake.nix", "{ outputs = { self }: {}; }\n", "init")

        cfg = _make_config(local_only_repo)
        run = store.new_run("run")
        pr_cfg = pr.PRConfig(enabled=True, no_push=True, command="run")
        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            self.assertEqual(ws.start_ref, "main")
            commit_sha = _commit_file(ws.worktree_dir, "configuration.nix", "{ }\n", "local change")
            res = pr.publish_pr(ws.worktree_dir, run, ws.pr_cfg, verdict=prove.Verdict(ok=True))

        self.assertEqual(res.status, "local-only")
        self.assertFalse(res.pushed)
        self.assertEqual(_git(local_only_repo, "rev-parse", "refs/heads/ihc/maintenance").stdout.strip(), commit_sha)
        self.assertEqual(self._gh_calls(), [])


class DiffSecretCheckTests(_PRTestBase):
    def test_detects_secrets_and_redacts_values(self) -> None:
        _git(self.repo_dir, "checkout", "-q", "-b", "ihc/secret-test")
        # Construct realistic test tokens dynamically so static scanners don't trip on source literals
        gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        ant_tok = "sk-ant-" + "api03-abcdef1234567890"
        priv_hdr = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
        raw_pw = "MyUltraSecretProdPass99!"

        _commit_file(
            self.repo_dir,
            "leaks.nix",
            "\n".join([
                "{",
                f'  githubToken = "{gh_tok}";',
                f'  anthropic = "{ant_tok}";',
                f'  storage_password = "{raw_pw}";',
                f'  # {gh_tok}',
                f'  key = "{priv_hdr}";',
                "}",
            ]) + "\n",
            "add leaks",
        )
        _commit_file(self.repo_dir, ".env", "FOO=bar\n", "add dotenv")

        # Also verify resilience to diff.noprefix=true
        _git(self.repo_dir, "config", "diff.noprefix", "true")

        findings = pr.diff_secret_check(self.repo_dir, "main", "HEAD")
        kinds = {f["kind"] for f in findings}
        self.assertIn("github-token", kinds)
        self.assertIn("anthropic-key", kinds)
        self.assertIn("assignment", kinds)
        self.assertIn("private-key", kinds)
        self.assertIn("secret-looking-filename", kinds)

        serialized = json.dumps(findings)
        for secret in (gh_tok, ant_tok, raw_pw, priv_hdr):
            self.assertNotIn(secret, serialized)
        for f in findings:
            self.assertEqual(f["value"], "<redacted>")

    def test_excludes_sops_paths_placeholders_comments_and_deletions(self) -> None:
        # Commit an old secret on main, then delete it on the PR branch while adding safe sops refs
        old_tok = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8"
        _commit_file(self.repo_dir, "old.nix", f'{{ token = "{old_tok}"; }}\n', "pre-existing secret")

        _git(self.repo_dir, "checkout", "-q", "-b", "ihc/clean-branch")
        _commit_file(self.repo_dir, "old.nix", "{ }\n", "remove old secret")
        _commit_file(
            self.repo_dir,
            "secrets.nix",
            "\n".join([
                "{ config, ... }: {",
                '  # password = "commented_out_example_value";',
                '  sops.secrets.db_password = "db/password";',
                '  services.app.passwordFile = "/run/secrets/db-pass";',
                '  services.app.password = "/run/secrets/db-pass";',
                '  services.app.api_key = "${config.sops.secrets.api.path}";',
                '  services.app.token = "config.sops.placeholder.token";',
                '  services.app.secret = "./secrets/app.age";',
                '  services.app.passwd = "CHANGE_ME";',
                '  services.app.client_secret = "<redacted>";',
                "}",
            ]) + "\n",
            "add safe sops references",
        )

        findings = pr.diff_secret_check(self.repo_dir, "main", "HEAD")
        self.assertEqual(findings, [])

    def test_invalid_ref_fails_closed(self) -> None:
        with self.assertRaises(pr.PRError):
            pr.diff_secret_check(self.repo_dir, "refs/does/not/exist", "HEAD")


class RenderPRBodyTests(unittest.TestCase):
    def test_fleet_verdict_and_ast_report_markdown(self) -> None:
        @dataclass
        class FakeTarget:
            id: str
            name: str
            kind: str
            system: str

        @dataclass
        class FakeTargetVerdict:
            target: FakeTarget
            ok: bool
            proof_level: str
            failed_step: str | None = None
            out_path: Path | None = None
            units: dict = field(default_factory=dict)
            diff: str = ""
            closure_bytes: int | None = None
            closure_delta_bytes: int | None = None
            mode: str | None = None
            mode_reasons: list[str] = field(default_factory=list)
            notes: list[str] = field(default_factory=list)

        v = prove.Verdict(ok=True, system_path=Path("/nix/store/aaa-sys"), closure_bytes=2_147_483_648)
        v.target_verdicts = {
            "nixos:workstation": FakeTargetVerdict(
                target=FakeTarget("nixos:workstation", "workstation", "nixos", "x86_64-linux"),
                ok=True,
                proof_level="build",
                out_path=Path("/nix/store/aaa-sys"),
                diff="Version changes:\n[U.] linux 6.12 -> 6.13\n",
                closure_bytes=2 * 1024**3,
                closure_delta_bytes=12 * 1024**2,
                mode="boot",
                mode_reasons=["kernel changed"],
            ),
            "darwin:macbook": FakeTargetVerdict(
                target=FakeTarget("darwin:macbook", "macbook", "darwin", "aarch64-darwin"),
                ok=True,
                proof_level="eval",
                notes=["cross-system eval-only"],
            ),
            "hm:alice@workstation": FakeTargetVerdict(
                target=FakeTarget("hm:alice@workstation", "alice@workstation", "home-manager", "x86_64-linux"),
                ok=True,
                proof_level="build",
                out_path=Path("/nix/store/bbb-hm"),
                diff="Version changes:\n[U.] neovim 0.10 -> 0.11\n",
                closure_bytes=512 * 1024**2,
                closure_delta_bytes=-3 * 1024**2,
            ),
        }

        ast_report = {
            "files_checked": 14,
            "ast_violations": [],
            "eval_invariants_checked": 6,
            "eval_violations": [],
            "eval_source": "nix-eval",
            "unused_inputs": ["stale-overlay"],
        }

        body = pr.render_pr_body(
            v,
            run_id="20261224-030000-run",
            pr_cfg=pr.PRConfig(enabled=True, base="main", branch="ihc/maintenance", command="run"),
            commits=["abc1234 bump(nixpkgs): 11111111..22222222", "def5678 fix: update deprecated option"],
            bumped=["nixpkgs 11111111..22222222"],
            blocked={"flake-compat": "eval failed"},
            deferred={"ollama-src": "rebuilds ollama (45 min)"},
            ast_report=ast_report,
            security_report={"summary": ["security: 0 high, 1 medium (all accepted)"]},
            aesthetics_report={"summary": ["aesthetics: 6/6 surfaces unified"]},
        )

        self.assertIn("| Target | Kind | System | Proof Level | Status | Closure Size | Delta | Notes |", body)
        self.assertIn("| nixos:workstation | nixos | x86_64-linux | build | ok | 2.00 GiB | +12.0 MiB | mode=boot; kernel changed |", body)
        self.assertIn("| darwin:macbook | darwin | aarch64-darwin | eval | ok | — | — | cross-system eval-only |", body)
        self.assertIn("| hm:alice@workstation | home-manager | x86_64-linux | build | ok | 512.0 MiB | -3.0 MiB | — |", body)
        self.assertIn("## AST & Eval-Graph Verification", body)
        self.assertIn("**Files checked:** 14 (`eval_source`: `nix-eval`)", body)
        self.assertIn("**AST policy violations:** 0 (clean)", body)
        self.assertIn("**Eval invariants checked:** 6", body)
        self.assertIn("`stale-overlay`", body)
        self.assertIn("### Bumped", body)
        self.assertIn("### Blocked", body)
        self.assertIn("### Deferred (Heavy Builds)", body)
        self.assertIn("## Security & CVE", body)
        self.assertIn("## Aesthetics", body)
        self.assertIn("- `abc1234` bump(nixpkgs): 11111111..22222222", body)
        self.assertIn("<details>", body)
        self.assertIn("<summary>nixos:workstation closure diff</summary>", body)
        self.assertIn("20261224-030000-run", body)

    def test_legacy_single_host_verdict_and_missing_ast_report(self) -> None:
        v = prove.Verdict(
            ok=True,
            system_path=Path("/nix/store/aaa-sys"),
            hm_path=Path("/nix/store/bbb-hm"),
            system_diff="[U.] git 2.55 -> 2.56\n",
            closure_bytes=1_500_000_000,
            mode="switch",
        )
        body = pr.render_pr_body(v, run_id="20261224-040000-bump", ast_report=None)
        self.assertIn("| system | system | — | build | ok | 1.40 GiB | — | mode=switch |", body)
        self.assertIn("| hm | home-manager | — | build | ok | — | — | — |", body)
        self.assertIn("not provided", body)
        self.assertIn("<summary>system closure diff</summary>", body)
        self.assertIn("20261224-040000-bump", body)

    def test_failed_verdict_ast_violations_and_large_diff_truncation(self) -> None:
        big_diff = "\n".join(f"[U.] pkg-{i} 1.0 -> 2.0" for i in range(600))
        v = prove.Verdict(
            ok=False,
            failed_step="build-system",
            failed_target="system",
            system_diff=big_diff,
            notes=["eval-only proof"],
        )
        body = pr.render_pr_body(
            v,
            run_id="20261224-050000-fix",
            ast_report={
                "files_checked": 5,
                "ast_violations": ["forbidden allowInsecure in configuration.nix:12"],
                "eval_invariants_checked": 2,
                "eval_violations": ["services.openssh.enable flipped false"],
                "eval_source": "ast-fallback",
                "unused_inputs": [],
            },
        )
        self.assertIn("FAILED (build-system)", body)
        self.assertIn("forbidden allowInsecure", body)
        self.assertIn("services.openssh.enable flipped false", body)
        self.assertIn("truncated; full diff in evidence bundle", body)

    def test_real_fleet_target_verdict_and_nix_graph_ast_report_contract(self) -> None:
        from ihc import fleet, nix_graph

        t_nix = fleet.Target(
            name="desktop",
            kind="nixos",
            flake_dir=Path("/tmp/fleet"),
            system="x86_64-linux",
            local=True,
            capability="activate",
        )
        t_dar = fleet.Target(
            name="macbook",
            kind="darwin",
            flake_dir=Path("/tmp/fleet"),
            system="aarch64-darwin",
            local=False,
            capability="eval",
        )
        t_hm = fleet.Target(
            name="alice@desktop",
            kind="home-manager",
            flake_dir=Path("/tmp/fleet"),
            system="x86_64-linux",
            local=True,
            capability="activate",
        )
        verdict = prove.Verdict(
            ok=True,
            system_path=Path("/nix/store/aaa-desktop"),
            hm_path=Path("/nix/store/bbb-hm"),
            closure_bytes=3 * 1024**3,
            mode="switch",
            target_verdicts={
                t_nix.id: prove.TargetVerdict(
                    target=t_nix,
                    ok=True,
                    proof_level="dry-activate",
                    out_path=Path("/nix/store/aaa-desktop"),
                    diff="[U.] linux 6.12 -> 6.13\n",
                    closure_bytes=3 * 1024**3,
                    closure_delta_bytes=8 * 1024**2,
                    mode="switch",
                ),
                t_dar.id: prove.TargetVerdict(
                    target=t_dar,
                    ok=True,
                    proof_level="eval",
                    drv_path="/nix/store/ccc-macbook.drv",
                    notes=["cross-system eval-only"],
                ),
                t_hm.id: prove.TargetVerdict(
                    target=t_hm,
                    ok=True,
                    proof_level="build",
                    out_path=Path("/nix/store/bbb-hm"),
                    closure_bytes=400 * 1024**2,
                    closure_delta_bytes=0,
                ),
            },
        )
        ast_report = nix_graph.build_ast_verification_report(
            files_checked=9,
            ast_violations=[],
            eval_invariants_checked=["services.openssh.enable", "boot.loader.systemd-boot.enable"],
            eval_violations=[],
            eval_source="eval",
            unused_inputs=["unused-flake"],
        )

        body = pr.render_pr_body(
            verdict,
            run_id="20261224-060000-run",
            pr_cfg=pr.PRConfig(enabled=True, base="main", branch="ihc/maintenance", command="run"),
            ast_report=ast_report,
        )
        self.assertIn("| nixos:desktop | nixos | x86_64-linux | dry-activate | ok | 3.00 GiB | +8.0 MiB | mode=switch |", body)
        self.assertIn("| darwin:macbook | darwin | aarch64-darwin | eval | ok | — | — | cross-system eval-only |", body)
        self.assertIn("| hm:alice@desktop | home-manager | x86_64-linux | build | ok | 400.0 MiB | 0 B | — |", body)
        self.assertIn("**Files checked:** 9 (`eval_source`: `eval`)", body)
        self.assertIn(
            "**Eval invariants checked:** 2 (`services.openssh.enable`, `boot.loader.systemd-boot.enable`)",
            body,
        )
        self.assertIn("`unused-flake`", body)

        # Empty list[str] eval_invariants_checked renders cleanly as 0
        empty_report = nix_graph.build_ast_verification_report(
            files_checked=2,
            eval_invariants_checked=[],
            eval_source="ast-fallback",
        )
        body_empty = pr.render_pr_body(verdict, run_id="20261224-060001-run", ast_report=empty_report)
        self.assertIn("**Eval invariants checked:** 0\n", body_empty)


class PRPublishE2ETests(_PRTestBase):
    def test_01_default_non_pr_mode_never_pushes_or_calls_gh(self) -> None:
        marker = self._install_reject_push_hook()
        remote_before = self._remote_refs()
        run = store.new_run("run")
        # Even if publish_pr is called directly with default disabled PRConfig, it refuses immediately.
        pr_cfg = pr.pr_config_from_args_and_env(None, {}, command="run")
        self.assertFalse(pr_cfg.enabled)

        res = pr.publish_pr(self.repo_dir, run, pr_cfg, verdict=prove.Verdict(ok=True))
        self.assertEqual(res.status, "blocked")
        self.assertFalse(res.pushed)
        self.assertIsNone(res.pr_url)
        self.assertEqual(self._remote_refs(), remote_before)
        self.assertFalse(marker.exists())
        self.assertEqual(self._gh_calls(), [])
        self.assertTrue((run.dir / "pr-body.md").exists())
        self.assertTrue((run.dir / "pr.json").exists())

    def test_03_and_04_proven_edits_push_create_then_idempotent_update_with_force_with_lease(self) -> None:
        cfg = _make_config(self.repo_dir)
        run1 = store.new_run("run")
        pr_cfg = pr.PRConfig(enabled=True, command="run")

        with pr.PRWorkspace(cfg, run1, pr_cfg) as ws:
            c1 = _commit_file(
                ws.worktree_dir,
                "configuration.nix",
                '{ ... }: { networking.hostName = "example"; services.openssh.enable = true; }\n',
                "bump(nixpkgs): aaa..bbb",
            )
            verdict1 = prove.Verdict(
                ok=True,
                system_path=Path("/nix/store/111-sys"),
                system_diff="[U.] openssh 9.9 -> 10.0\n",
                closure_bytes=1024**3,
                mode="switch",
            )
            res1 = pr.publish_pr(
                ws.worktree_dir,
                run1,
                ws.pr_cfg,
                verdict=verdict1,
                bumped=["nixpkgs aaa..bbb"],
                ast_report={
                    "files_checked": 4,
                    "ast_violations": [],
                    "eval_invariants_checked": 3,
                    "eval_violations": [],
                    "eval_source": "nix-eval",
                    "unused_inputs": [],
                },
            )

        self.assertEqual(res1.status, "created")
        self.assertTrue(res1.pushed)
        self.assertEqual(res1.pr_number, 1)
        self.assertEqual(res1.pr_url, "https://github.com/example/nix-config/pull/1")
        self.assertEqual(res1.branch, "ihc/maintenance")
        self.assertEqual(res1.base, "main")
        self.assertEqual(len(res1.commits), 1)
        self.assertEqual(self._remote_refs()["refs/heads/ihc/maintenance"], c1)

        # First push was plain `git push -u` (no --force-with-lease)
        push_step1 = next(s for s in run1.steps if s.name == "pr-push")
        self.assertNotIn("--force-with-lease", " ".join(push_step1.argv))
        self.assertIn("-u", push_step1.argv)

        # Check evidence artifacts
        self.assertTrue((run1.dir / "pr-body.md").exists())
        pr_json1 = json.loads((run1.dir / "pr.json").read_text())
        self.assertEqual(pr_json1["status"], "created")
        self.assertEqual(pr_json1["pr_number"], 1)

        calls1 = self._gh_calls()
        self.assertEqual([c["argv"][:2] for c in calls1], [["pr", "list"], ["pr", "create"]])
        self.assertIn("## Fleet Verification", calls1[1]["body"])
        self.assertIn("## AST & Eval-Graph Verification", calls1[1]["body"])

        # Second run: re-branches from origin/main with a different commit -> force-with-lease + gh pr edit
        run2 = store.new_run("run")
        with pr.PRWorkspace(cfg, run2, pr_cfg) as ws2:
            c2 = _commit_file(
                ws2.worktree_dir,
                "configuration.nix",
                '{ ... }: { networking.hostName = "example"; services.tailscale.enable = true; }\n',
                "bump(nixpkgs): aaa..ccc",
            )
            res2 = pr.publish_pr(
                ws2.worktree_dir,
                run2,
                ws2.pr_cfg,
                verdict=prove.Verdict(ok=True, system_path=Path("/nix/store/222-sys"), mode="switch"),
                bumped=["nixpkgs aaa..ccc"],
            )

        self.assertEqual(res2.status, "updated")
        self.assertTrue(res2.pushed)
        self.assertEqual(res2.pr_number, 1)
        self.assertEqual(res2.pr_url, "https://github.com/example/nix-config/pull/1")
        self.assertEqual(self._remote_refs()["refs/heads/ihc/maintenance"], c2)

        push_step2 = next(s for s in run2.steps if s.name == "pr-push")
        self.assertIn(f"--force-with-lease=ihc/maintenance:{c1}", push_step2.argv)

        calls_all = self._gh_calls()
        self.assertEqual([c["argv"][:2] for c in calls_all], [["pr", "list"], ["pr", "create"], ["pr", "list"], ["pr", "edit"]])
        self.assertEqual(calls_all[3]["argv"][2], "1")
        self.assertIn("bump(nixpkgs): aaa..ccc", calls_all[3]["body"])

        # User's main checkout is still at original base_sha
        self.assertEqual(_git(self.repo_dir, "rev-parse", "HEAD").stdout.strip(), self.base_sha)

    def test_05_draft_base_branch_labels_and_title(self) -> None:
        # Create a custom base branch `develop` on origin
        _git(self.repo_dir, "branch", "develop", "main")
        _git(self.repo_dir, "push", "-q", "origin", "develop")

        cfg = _make_config(self.repo_dir)
        run = store.new_run("bump")
        pr_cfg = pr.PRConfig(
            enabled=True,
            base="develop",
            branch="ihc/custom-bump",
            remote="origin",
            title="chore: custom fleet bump",
            draft=True,
            labels=("automation", "nix"),
            command="bump",
        )

        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            _commit_file(ws.worktree_dir, "flake.lock", '{"version": 7}\n', "bump(nixpkgs)")
            res = pr.publish_pr(ws.worktree_dir, run, ws.pr_cfg, verdict=prove.Verdict(ok=True))

        self.assertEqual(res.status, "created")
        self.assertEqual(res.base, "develop")
        self.assertEqual(res.branch, "ihc/custom-bump")
        self.assertIn("refs/heads/ihc/custom-bump", self._remote_refs())

        create_call = self._gh_calls()[-1]["argv"]
        self.assertIn("--draft", create_call)
        self.assertIn("--base", create_call)
        self.assertEqual(create_call[create_call.index("--base") + 1], "develop")
        self.assertEqual(create_call[create_call.index("--head") + 1], "ihc/custom-bump")
        self.assertEqual(create_call[create_call.index("--title") + 1], "chore: custom fleet bump")
        # Both labels passed via --label
        labels = [create_call[i + 1] for i, a in enumerate(create_call) if a == "--label"]
        self.assertEqual(labels, ["automation", "nix"])

    def test_06_no_push_commits_locally_without_push_or_gh(self) -> None:
        marker = self._install_reject_push_hook()
        remote_before = self._remote_refs()
        cfg = _make_config(self.repo_dir)
        run = store.new_run("fix")
        pr_cfg = pr.PRConfig(enabled=True, no_push=True, command="fix")

        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            local_commit = _commit_file(ws.worktree_dir, "configuration.nix", "{ ... }: { /* fixed */ }\n", "fix: local only")
            res = pr.publish_pr(ws.worktree_dir, run, ws.pr_cfg, verdict=prove.Verdict(ok=True))

        self.assertEqual(res.status, "local-only")
        self.assertFalse(res.pushed)
        self.assertIsNone(res.pr_url)
        self.assertEqual(_git(self.repo_dir, "rev-parse", "refs/heads/ihc/fix").stdout.strip(), local_commit)
        self.assertEqual(self._remote_refs(), remote_before)
        self.assertFalse(marker.exists())
        self.assertEqual(self._gh_calls(), [])
        self.assertTrue((run.dir / "pr-body.md").exists())
        self.assertEqual(json.loads((run.dir / "pr.json").read_text())["status"], "local-only")

    def test_07_pr_mode_skips_local_activation_across_all_commands(self) -> None:
        for cmd in ("run", "bump", "fix", "security", "aesthetics", "ask"):
            enabled_cfg = pr.PRConfig(enabled=True, command=cmd)
            disabled_cfg = pr.PRConfig(enabled=False, command=cmd)
            self.assertTrue(pr.should_skip_activation(enabled_cfg), cmd)
            self.assertFalse(pr.should_skip_activation(disabled_cfg), cmd)
            for pol in ("auto", "hm-only", "system-only", "never"):
                self.assertEqual(pr.effective_switch_policy(pol, enabled_cfg), "never")
                self.assertEqual(pr.effective_switch_policy(pol, disabled_cfg), pol)

        # Verify run.activate performs zero switch calls when given PR-mode policy
        cfg = _make_config(self.repo_dir)
        run = store.new_run("run")
        v = prove.Verdict(ok=True, system_path=Path("/nix/store/aaa-sys"), hm_path=Path("/nix/store/bbb-hm"), mode="switch")
        policy = pr.effective_switch_policy("auto", pr.PRConfig(enabled=True, command="run"))
        with mock.patch.object(prove, "switch_system") as m_sys, mock.patch.object(prove, "switch_hm") as m_hm:
            act = run_mod.activate(cfg, run, {}, v, policy, do_review=True)
        m_sys.assert_not_called()
        m_hm.assert_not_called()
        self.assertIsNone(act["system"])
        self.assertIsNone(act["hm"])

    def test_08a_failed_proof_verdict_never_pushes_or_opens_pr(self) -> None:
        marker = self._install_reject_push_hook()
        remote_before = self._remote_refs()
        cfg = _make_config(self.repo_dir)
        run = store.new_run("run")
        pr_cfg = pr.PRConfig(enabled=True, command="run")

        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            _commit_file(ws.worktree_dir, "configuration.nix", "{ ... }: { broken = true; }\n", "attempt")
            bad_verdict = prove.Verdict(ok=False, failed_step="build-system", failed_target="system")
            res = pr.publish_pr(ws.worktree_dir, run, ws.pr_cfg, verdict=bad_verdict)

        self.assertEqual(res.status, "blocked")
        self.assertFalse(res.pushed)
        self.assertEqual(self._remote_refs(), remote_before)
        self.assertFalse(marker.exists())
        self.assertEqual(self._gh_calls(), [])
        self.assertTrue((run.dir / "pr-body.md").exists())
        self.assertEqual(json.loads((run.dir / "pr.json").read_text())["status"], "blocked")

    def test_08b_empty_diff_zero_commits_ahead_never_pushes_or_opens_pr(self) -> None:
        marker = self._install_reject_push_hook()
        remote_before = self._remote_refs()
        cfg = _make_config(self.repo_dir)
        run = store.new_run("run")
        pr_cfg = pr.PRConfig(enabled=True, command="run")

        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            # Zero commits added on PR branch
            res = pr.publish_pr(ws.worktree_dir, run, ws.pr_cfg, verdict=prove.Verdict(ok=True))

        self.assertEqual(res.status, "noop")
        self.assertFalse(res.pushed)
        self.assertEqual(res.commits, [])
        self.assertEqual(self._remote_refs(), remote_before)
        self.assertFalse(marker.exists())
        self.assertEqual(self._gh_calls(), [])
        self.assertTrue((run.dir / "pr-body.md").exists())
        self.assertEqual(json.loads((run.dir / "pr.json").read_text())["status"], "noop")

    def test_secret_check_blocks_push_and_never_leaks_secret_in_artifacts(self) -> None:
        marker = self._install_reject_push_hook()
        remote_before = self._remote_refs()
        cfg = _make_config(self.repo_dir)
        run = store.new_run("run")
        pr_cfg = pr.PRConfig(enabled=True, command="run")
        secret_val = "ghp_" + "9876543210abcdefghij123456"

        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            _commit_file(ws.worktree_dir, "configuration.nix", f'{{ token = "{secret_val}"; }}\n', "accidental secret")
            res = pr.publish_pr(ws.worktree_dir, run, ws.pr_cfg, verdict=prove.Verdict(ok=True))

        self.assertEqual(res.status, "blocked")
        self.assertFalse(res.pushed)
        self.assertIn("secret", (res.error or "").lower())
        self.assertNotIn(secret_val, res.error or "")
        self.assertEqual(self._remote_refs(), remote_before)
        self.assertFalse(marker.exists())
        self.assertEqual(self._gh_calls(), [])

        for artifact in (run.dir / "pr.json", run.dir / "pr-body.md", run.dir / "notes.log"):
            if artifact.exists():
                self.assertNotIn(secret_val, artifact.read_text())

    def test_force_with_lease_rejects_stale_remote_protecting_human_commits(self) -> None:
        cfg = _make_config(self.repo_dir)
        pr_cfg = pr.PRConfig(enabled=True, command="run")

        # Initial PR push puts c1 on origin/ihc/maintenance
        run1 = store.new_run("run")
        with pr.PRWorkspace(cfg, run1, pr_cfg) as ws1:
            _commit_file(ws1.worktree_dir, "configuration.nix", "{ ... }: { /* v1 */ }\n", "v1")
            res1 = pr.publish_pr(ws1.worktree_dir, run1, ws1.pr_cfg, verdict=prove.Verdict(ok=True))
        self.assertEqual(res1.status, "created")

        # Second run starts and captures expected remote OID == c1
        run2 = store.new_run("run")
        with pr.PRWorkspace(cfg, run2, pr_cfg) as ws2:
            # While run2 is executing, a human pushes a commit onto origin/ihc/maintenance
            human = self.tmp / "human"
            subprocess.run(["git", "clone", "-q", "-b", "ihc/maintenance", str(self.remote_dir), str(human)], check=True)
            _git(human, "config", "user.name", "Human")
            _git(human, "config", "user.email", "human@example.invalid")
            human_sha = _commit_file(human, "human-fix.nix", "{ }\n", "human: manual tweak")
            _git(human, "push", "-q", "origin", "ihc/maintenance")

            _commit_file(ws2.worktree_dir, "configuration.nix", "{ ... }: { /* v2 */ }\n", "v2")
            res2 = pr.publish_pr(
                ws2.worktree_dir,
                run2,
                ws2.pr_cfg,
                verdict=prove.Verdict(ok=True),
                expected_remote_oid=ws2.expected_remote_oid,
            )

        # Push must fail due to stale lease; human's commit on remote stays intact!
        self.assertEqual(res2.status, "error")
        self.assertFalse(res2.pushed)
        self.assertEqual(self._remote_refs()["refs/heads/ihc/maintenance"], human_sha)
        # No new gh calls after the first run's [list, create]
        self.assertEqual(len(self._gh_calls()), 2)

    def test_publish_works_after_worktree_exit_from_main_repo(self) -> None:
        cfg = _make_config(self.repo_dir)
        run = store.new_run("bump")
        pr_cfg = pr.PRConfig(enabled=True, command="bump")

        with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
            c1 = _commit_file(ws.worktree_dir, "configuration.nix", "{ ... }: { /* after exit */ }\n", "bump: after exit")
            resolved_pr_cfg = ws.pr_cfg

        # Worktree is now deleted; publishing from main repo (still on `main`) pushes refs/heads/ihc/bump
        res = pr.publish_pr(self.repo_dir, run, resolved_pr_cfg, verdict=prove.Verdict(ok=True))
        self.assertEqual(res.status, "created")
        self.assertTrue(res.pushed)
        self.assertEqual(self._remote_refs()["refs/heads/ihc/bump"], c1)
        self.assertEqual(_git(self.repo_dir, "symbolic-ref", "--short", "HEAD").stdout.strip(), "main")

    def test_gh_failure_returns_error_with_pushed_true(self) -> None:
        cfg = _make_config(self.repo_dir)
        run = store.new_run("run")
        pr_cfg = pr.PRConfig(enabled=True, command="run")

        with mock.patch.dict(os.environ, {"FAKE_GH_FAIL_CMD": "create"}):
            with pr.PRWorkspace(cfg, run, pr_cfg) as ws:
                _commit_file(ws.worktree_dir, "configuration.nix", "{ ... }: { /* gh fail */ }\n", "test gh fail")
                res = pr.publish_pr(ws.worktree_dir, run, ws.pr_cfg, verdict=prove.Verdict(ok=True))

        self.assertEqual(res.status, "error")
        self.assertTrue(res.pushed)
        self.assertIn("gh pr create failed", res.error or "")
        self.assertEqual(json.loads((run.dir / "pr.json").read_text())["status"], "error")


class PRImportOrderTests(unittest.TestCase):
    def test_acyclic_imports_in_fresh_subprocesses(self) -> None:
        root = Path(__file__).resolve().parent.parent
        env = dict(os.environ, PYTHONPATH=str(root / "src"))
        for stmt in (
            "import ihc.pr",
            "import ihc.pr, ihc.facts, ihc.security, ihc.run, ihc.cli",
            "import ihc.cli, ihc.run, ihc.pr",
            "import ihc.facts, ihc.pr",
        ):
            proc = subprocess.run(
                [sys.executable, "-c", stmt],
                capture_output=True,
                text=True,
                cwd=str(root),
                env=env,
            )
            self.assertEqual(proc.returncode, 0, f"{stmt} -> {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
