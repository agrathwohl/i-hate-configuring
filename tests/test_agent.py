import os
import shutil
import unittest
from unittest import mock

from ihc import agent, nix

from fixture_helpers import HM_FIXTURE, make_config, make_nixos_tmp


def _cfg(flake_dir, hm_dir):
    return nix.Config(
        platform="nixos",
        flake_dir=flake_dir,
        host_attr="example",
        hm_attr="alice",
        hm_dir=hm_dir,
        impure=True,
        impure_reasons=[],
        nix_path_extra=["nixos-config=%s" % (flake_dir / "configuration.nix")],
        hostname="example",
        user="alice",
        docs_dir=flake_dir,
    )


class PinPolicyTests(unittest.TestCase):
    def test_moving_a_pinned_input_is_a_violation(self):
        from ihc import agent
        diff = ('+++ b/flake.nix\n-    x.url = "git+file:///r?rev=606418c4d5bc547b57b66d42abcb6b26511233cb";\n'
                '+    x.url = "git+file:///r?rev=64d410666821866c565e048a4d07d6cf5d8e494e";\n')
        self.assertTrue(any("pin" in v for v in agent.policy_violations(diff)))

    def test_adding_a_pin_to_an_unpinned_input_is_allowed(self):
        from ihc import agent
        diff = ('+++ b/flake.nix\n-    x.url = "github:a/b";\n'
                '+    x.url = "github:a/b/0123456789abcdef0123456789abcdef01234567";\n')
        self.assertEqual(agent.policy_violations(diff), [])

    def test_unpinned_url_change_is_fine(self):
        from ihc import agent
        self.assertEqual(agent.policy_violations('+++ b/flake.nix\n+    y.url = "github:a/b";\n'), [])


class AddDirOrderTests(unittest.TestCase):
    def test_add_dir_cannot_swallow_prompt(self):
        from pathlib import Path
        from ihc import agent, nix
        cfg = nix.Config("nixos", Path("/etc/nixos"), "h", "u", Path("/home/u/.config/home-manager"), True, [], [], "h", "u", Path("/etc/nixos"))
        argv = agent.build_cmd("claude", "PROMPT", cfg)
        i = argv.index("--add-dir")
        # the variadic --add-dir must be terminated by a flag before the prompt
        self.assertTrue(argv[i + 2].startswith("-"))
        self.assertEqual(argv[-1], "PROMPT")


class CleanEnvTests(unittest.TestCase):
    def test_strips_api_keys_and_sets_marker(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "x", "OPENAI_API_KEY": "y"}):
            env = agent.clean_env()
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertEqual(env["IHC_AGENT"], "1")

    def test_agent_commands_run_in_the_foreground(self):
        env = agent.clean_env()
        self.assertEqual(env["CLAUDE_CODE_DISABLE_BACKGROUND_TASKS"], "1")
        self.assertEqual(env["BASH_DEFAULT_TIMEOUT_MS"], str(agent.AGENT_TIMEOUT * 1000))


class BuildCmdTests(unittest.TestCase):
    def setUp(self):
        self.tmp = make_nixos_tmp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cfg = _cfg(self.tmp, HM_FIXTURE)

    def test_claude(self):
        argv = agent.build_cmd("claude", "P", self.cfg)
        i = argv.index("-p")
        self.assertEqual(argv[0], "claude")
        self.assertEqual(argv[i:i + 3], ["-p", "--permission-mode", "bypassPermissions"])
        self.assertEqual(argv[i - 2:i], ["--disallowedTools", "Monitor"])
        self.assertIn("--add-dir", argv)
        self.assertEqual(argv[argv.index("--add-dir") + 1], str(HM_FIXTURE))
        self.assertEqual(argv[-1], "P")

    def test_codex(self):
        argv = agent.build_cmd("codex", "P", self.cfg)
        for want in ("--skip-git-repo-check", "-C", str(self.cfg.flake_dir), "--dangerously-bypass-approvals-and-sandbox"):
            self.assertIn(want, argv)
        self.assertEqual(argv[-1], "P")

    def test_opencode(self):
        argv = agent.build_cmd("opencode", "P", self.cfg)
        self.assertEqual(argv[:3], ["opencode", "run", "--dir"])
        self.assertEqual(argv[-1], "P")

    def test_unknown_agent_raises(self):
        with self.assertRaises(ValueError):
            agent.build_cmd("bogus", "P", self.cfg)


class PolicyViolationsTests(unittest.TestCase):
    def test_disabling_a_goals_invariant_is_a_violation(self):
        diff = "+++ b/configuration.nix\n+  services.openssh.enable = false;\n"
        self.assertTrue(agent.policy_violations(diff, invariants=["services.openssh.enable"]))

    def test_changing_state_version_is_a_violation(self):
        diff = '+++ b/configuration.nix\n+  system.stateVersion = "23.05";\n'
        self.assertTrue(agent.policy_violations(diff))

    def test_touching_hardware_configuration_is_a_violation(self):
        diff = "+++ b/hardware-configuration.nix\n+  boot.kernelParams = [ ];\n"
        violations = agent.policy_violations(diff)
        self.assertTrue(any("protected file" in v for v in violations))

    def test_removing_a_goals_invariant_is_a_violation(self):
        diff = "+++ b/configuration.nix\n-  services.openssh.enable = true;\n"
        self.assertTrue(agent.policy_violations(diff, invariants=["services.openssh.enable"]))

    def test_benign_package_addition_has_no_violation(self):
        diff = "+++ b/configuration.nix\n+    htop\n"
        self.assertEqual(agent.policy_violations(diff), [])

    def test_widening_the_insecure_package_gate_is_a_violation(self):
        """The cheapest way to make eval pass again after a permittedInsecurePackages edit is a blanket
        override, which is itself a high-severity security finding."""
        for line in ("+  nixpkgs.config.allowInsecure = true;",
                     "+  nixpkgs.config.allowInsecurePredicate = p: true;"):
            diff = "+++ b/configuration.nix\n%s\n" % line
            self.assertTrue(any("insecure-package gating" in v for v in agent.policy_violations(diff)), line)

    def test_a_permitted_insecure_packages_list_is_not_itself_a_violation(self):
        diff = '+++ b/configuration.nix\n+  nixpkgs.config.permittedInsecurePackages = [ "olm-3.2.16" ];\n'
        self.assertEqual(agent.policy_violations(diff), [])


class FixPromptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = make_nixos_tmp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cfg = make_config(self.tmp)

    def test_contains_tail_roots_marker_and_flags(self):
        prompt = agent.fix_prompt(self.cfg, ["host=example"], "build-system", "system", "TAIL-TEXT-HERE")
        self.assertIn("TAIL-TEXT-HERE", prompt)
        self.assertIn(agent.DONE_MARKER, prompt)
        for repo in self.cfg.config_repos:
            self.assertIn(str(repo), prompt)
        self.assertIn("--impure", prompt)


class AvailableTests(unittest.TestCase):
    def test_filters_unauthed_and_preserves_order(self):
        fake_agents = [
            {"name": "a", "path": "/bin/a", "authed": True},
            {"name": "b", "path": "/bin/b", "authed": True},
            {"name": "c", "path": "/bin/c", "authed": False},
        ]
        with mock.patch("ihc.agent.agents_available", return_value=fake_agents):
            result = agent.available(["b", "c", "a"])
        self.assertEqual([a["name"] for a in result], ["b", "a"])


if __name__ == "__main__":
    unittest.main()


class AskPromptTests(unittest.TestCase):
    def test_contains_question_rules_and_all_three_verdict_markers(self):
        from ihc import agent, nix
        from pathlib import Path
        cfg = nix.Config("nixos", Path("/tmp/x"), "h", "u", None, True, [], [], "h", "u", Path("/tmp/x"))
        p = agent.ask_prompt(cfg, ["fact one"], "the calendar in my bar never updates the day")
        self.assertIn("the calendar in my bar never updates the day", p)
        self.assertIn("fact one", p)
        for w in ("IHC-DONE: FIXED", "IHC-DONE: BLOCKED", "IHC-DONE: UNSOLVED"):
            self.assertIn(w, p)
        self.assertIn("journalctl", p)


class LimitedProbeTests(unittest.TestCase):
    def test_limit_messages_are_not_logged_out(self):
        from ihc import agent
        for w in ("You've hit your session limit · resets 3:30am (America/Chicago)",
                  "Rate limited, try again at 14:00", "usage limit reached"):
            self.assertTrue(agent.limited(w), w)
        for w in ("Not logged in", "ERROR: Your access token could not be refreshed", "}"):
            self.assertFalse(agent.limited(w), w)

    def test_run_agent_reports_limit_without_auth_pending(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from ihc import agent, nix, store
        with tempfile.TemporaryDirectory() as d:
            cfg = nix.Config("nixos", Path(d), "h", "u", None, True, [], [], "h", "u", Path(d))
            calls = []
            with patch.object(store, "RUNS_DIR", Path(d) / "runs"), patch.object(store, "STATE_DIR", Path(d)), patch.object(store, "PENDING_DIR", Path(d) / "p"), \
                 patch.object(agent, "available", lambda o, c: []), \
                 patch.object(agent, "LAST_PROBE", {"claude": "hit your session limit · resets 3:30am"}), \
                 patch.object(agent, "pending_add", lambda *a, **k: calls.append(("pending", a))), \
                 patch.object(agent, "notify", lambda *a, **k: calls.append(("notify", a))):
                run = store.new_run("t")
                name, ok, last = agent.run_agent(cfg, run, "x")
        self.assertIsNone(name)
        self.assertIn("usage-limited", last)
        kinds = [c[0] for c in calls]
        self.assertNotIn("pending", kinds)
        self.assertEqual(calls[0][1][0], "Agent usage limit hit")


class AstPolicyViolationsTests(unittest.TestCase):
    def test_comments_and_strings_do_not_trigger_false_positives(self):
        diff = (
            "+++ b/configuration.nix\n"
            '+  # system.stateVersion = "25.05";\n'
            "+  /* services.openssh.enable = false; */\n"
            '+  meta.description = "do not set allowInsecure or system.primaryUser";\n'
        )
        self.assertEqual(agent.policy_violations(diff, invariants=["services.openssh.enable"]), [])

    def test_nested_blocks_and_mkforce_mutations_are_caught(self):
        cases = [
            (
                "+++ b/configuration.nix\n"
                "+  services.openssh.enable = lib.mkForce false;\n",
                "ssh must stay on",
            ),
            (
                "+++ b/configuration.nix\n"
                "+  services = { openssh = lib.mkForce { enable = false; }; };\n",
                "ssh must stay on",
            ),
            (
                "+++ b/configuration.nix\n"
                "+  services.openssh.enable = lib.mkOverride 0 false;\n",
                "ssh must stay on",
            ),
            (
                "+++ b/configuration.nix\n"
                "+  nixpkgs = { config = { allowInsecure = lib.mkDefault true; }; };\n",
                "insecure-package gating",
            ),
            (
                "+++ b/darwin-configuration.nix\n"
                '+  system.primaryUser = "other";\n',
                "system.primaryUser",
            ),
            (
                "+++ b/darwin-configuration.nix\n"
                '+  system = { primaryUser = lib.mkForce "other"; };\n',
                "system.primaryUser",
            ),
        ]
        for diff, expected in cases:
            viols = agent.policy_violations(diff, invariants=["services.openssh.enable"])
            self.assertTrue(any(expected in v for v in viols), f"{diff!r} -> {viols!r}")

    def test_context_hunk_with_leading_closer_and_untouched_protected_context(self):
        # Context contains untouched stateVersion (must NOT flag), while nested openssh flips true -> false (MUST flag)
        diff = (
            "+++ b/configuration.nix\n"
            "@@ -10,6 +10,6 @@\n"
            "   };\n"
            '   system.stateVersion = "24.05";\n'
            "   services.openssh = {\n"
            "-    enable = true;\n"
            "+    enable = false;\n"
            "   };\n"
        )
        viols = agent.policy_violations(diff, invariants=["services.openssh.enable"])
        self.assertTrue(any("ssh must stay on" in v for v in viols), viols)
        self.assertFalse(any("stateVersion" in v for v in viols), viols)

    def test_hunk_with_unclosed_list_preamble_still_catches_violation(self):
        diff = (
            "+++ b/configuration.nix\n"
            "@@ -20,4 +20,5 @@\n"
            "     vim\n"
            "     git\n"
            "   ];\n"
            "+  services.openssh.enable = false;\n"
            " }\n"
        )
        viols = agent.policy_violations(diff, invariants=["services.openssh.enable"])
        self.assertTrue(any("ssh must stay on" in v for v in viols), viols)
        self.assertTrue(any("GOALS invariant" in v for v in viols), viols)

    def test_hunk_with_unclosed_paren_preamble_still_catches_violation(self):
        diff = (
            "+++ b/configuration.nix\n"
            "@@ -30,3 +30,4 @@\n"
            '     "foo"\n'
            "   );\n"
            '+  system.stateVersion = "25.05";\n'
            " }\n"
        )
        viols = agent.policy_violations(diff)
        self.assertTrue(any("stateVersion" in v for v in viols), viols)

    def test_nested_flake_pin_move_is_caught(self):
        diff = (
            "+++ b/flake.nix\n"
            "   inputs = {\n"
            "     x = {\n"
            '-      url = "github:a/b/0123456789abcdef0123456789abcdef01234567";\n'
            '+      url = "github:a/b/fedcba9876543210fedcba9876543210fedcba98";\n'
            "     };\n"
            "   };\n"
        )
        viols = agent.policy_violations(diff)
        self.assertTrue(any("pin" in v for v in viols), viols)


class PolicyViolationsForReposTests(unittest.TestCase):
    def _init_repo(self, root, files):
        import subprocess
        env = {
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        git = lambda *a: subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True, env=env)
        git("init", "-q")
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        git("add", "-A")
        git("commit", "-q", "-m", "base")

    def test_full_file_ast_diff_catches_deep_nested_and_let_mutations_and_ignores_comments(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            base_cfg = (
                "{ lib, ... }:\n"
                "let\n"
                "  sshOn = true;\n"
                "in {\n"
                '  system.stateVersion = "24.05";\n'
                "  services = {\n"
                "    openssh = {\n"
                "      settings.PasswordAuthentication = false;\n"
                "      settings.PermitRootLogin = \"no\";\n"
                "      openFirewall = true;\n"
                "      enable = sshOn;\n"
                "    };\n"
                "  };\n"
                "}\n"
            )
            self._init_repo(repo, {"configuration.nix": base_cfg})
            cfg = nix.Config("nixos", repo, "h", None, None, False, [], [], "h", "u", repo)

            # 1. Comment-only edit -> clean report
            (repo / "configuration.nix").write_text(base_cfg + "# system.stateVersion = \"25.05\";\n")
            viols, rep = agent.policy_violations_for_repos(cfg, invariants=["services.openssh.enable"])
            self.assertEqual(viols, [])
            self.assertEqual(rep["files_checked"], 1)
            self.assertEqual(rep["eval_source"], "skipped")
            self.assertTrue(rep["ok"])

            # 2. Mutating let-bound variable that disables nested services.openssh.enable -> caught!
            (repo / "configuration.nix").write_text(base_cfg.replace("sshOn = true;", "sshOn = false;"))
            viols, rep = agent.policy_violations_for_repos(cfg, invariants=["services.openssh.enable"])
            self.assertTrue(any("ssh must stay on" in v for v in viols), viols)
            self.assertFalse(rep["ok"])

            # 3. Dotted-to-nested reformat without changing values -> clean!
            reformatted = (
                '{ lib, ... }: {\n'
                '  system = { stateVersion = "24.05"; };\n'
                '  services.openssh.settings.PasswordAuthentication = false;\n'
                '  services.openssh.settings.PermitRootLogin = "no";\n'
                '  services.openssh.openFirewall = true;\n'
                '  services.openssh.enable = true;\n'
                '}\n'
            )
            (repo / "configuration.nix").write_text(reformatted)
            viols, rep = agent.policy_violations_for_repos(cfg, invariants=["services.openssh.enable"])
            self.assertEqual(viols, [])
            self.assertTrue(rep["ok"])

    def test_repo_policy_catches_protected_file_and_flake_pin_move(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            base_flake = (
                '{\n'
                '  inputs.pinned.url = "github:a/b/0123456789abcdef0123456789abcdef01234567";\n'
                '  outputs = { ... }: { };\n'
                '}\n'
            )
            self._init_repo(repo, {
                "flake.nix": base_flake,
                "hardware-configuration.nix": "{ ... }: { }\n",
            })
            cfg = nix.Config("nixos", repo, "h", None, None, False, [], [], "h", "u", repo)
            (repo / "flake.nix").write_text(
                base_flake.replace(
                    "0123456789abcdef0123456789abcdef01234567",
                    "fedcba9876543210fedcba9876543210fedcba98",
                )
            )
            (repo / "hardware-configuration.nix").write_text("{ ... }: { boot.kernelParams = [ ]; }\n")
            viols, rep = agent.policy_violations_for_repos(cfg)
            self.assertTrue(any("protected file" in v for v in viols), viols)
            self.assertTrue(any("pin" in v for v in viols), viols)
            self.assertEqual(rep["files_checked"], 2)
            self.assertFalse(rep["ok"])

    def test_eval_snapshots_and_report_schema(self):
        import tempfile
        from pathlib import Path
        from ihc import nix_graph
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            self._init_repo(repo, {"configuration.nix": '{ ... }: { system.primaryUser = "alice"; }\n'})
            cfg = nix.Config("darwin", repo, "mac", None, None, False, [], [], "mac", "alice", repo)

            before = nix_graph.OptionSnapshot(
                attr="darwinConfigurations.mac",
                ok=True,
                values={
                    "services.pipewire.enable": True,
                    "services.openssh.enable": True,
                    "system.primaryUser": "alice",
                },
            )
            after = nix_graph.OptionSnapshot(
                attr="darwinConfigurations.mac",
                ok=True,
                values={
                    "services.pipewire.enable": False,
                    "services.openssh.enable": True,
                    "system.primaryUser": "bob",
                },
            )
            viols, rep = agent.policy_violations_for_repos(
                cfg,
                invariants=["services.pipewire.enable"],
                before_eval=before,
                after_eval=after,
            )
            self.assertEqual(rep["eval_source"], "eval")
            self.assertIn("services.pipewire.enable", rep["eval_invariants_checked"])
            self.assertTrue(any("services.pipewire.enable" in v for v in rep["eval_violations"]), rep)
            self.assertTrue(any("system.primaryUser" in v for v in rep["eval_violations"]), rep)
            self.assertEqual(viols, sorted(rep["eval_violations"]))
            self.assertFalse(rep["ok"])


class PlatformAndFleetPromptTests(unittest.TestCase):
    def test_darwin_prompts_use_launchd_and_log_show_and_forbid_push_gh(self):
        from pathlib import Path
        cfg = nix.Config("darwin", Path("/tmp/mac"), "macbook", "alice", None, False, [], [], "macbook", "alice", Path("/tmp/mac"))
        ask_p = agent.ask_prompt(cfg, ["platform=darwin"], "yabai stopped tiling")
        rev_p = agent.review_prompt(cfg, ["platform=darwin"], "system", "launchd diff")
        fix_p = agent.fix_prompt(cfg, ["platform=darwin"], "build-system", "system", "eval error")

        for prompt in (ask_p, rev_p):
            self.assertIn("launchctl print", prompt)
            self.assertIn("log show", prompt)
            self.assertIn("~/Library/Logs", prompt)
            self.assertNotIn("systemctl", prompt)
            self.assertNotIn("journalctl", prompt)

        for prompt in (fix_p, ask_p, rev_p):
            self.assertIn("git push", prompt)
            self.assertIn("gh", prompt)
            self.assertIn("system.primaryUser", prompt)

    def test_fleet_prompts_list_all_selected_target_build_attrs(self):
        from pathlib import Path
        from ihc import fleet
        repo = Path("/tmp/fleet-cfg")
        targets = [
            fleet.Target(name="desktop", kind="nixos", flake_dir=repo, system="x86_64-linux", local=True, capability="activate"),
            fleet.Target(name="pi", kind="nixos", flake_dir=repo, system="aarch64-linux", local=False, capability="eval"),
            fleet.Target(name="macbook", kind="darwin", flake_dir=repo, system="aarch64-darwin", local=False, capability="eval"),
            fleet.Target(name="alice@desktop", kind="home-manager", flake_dir=repo, system="x86_64-linux", local=True, capability="activate"),
        ]
        cfg = nix.Config("nixos", repo, "desktop", "alice@desktop", None, False, [], [], "desktop", "alice", repo)
        cfg.targets = targets  # type: ignore[attr-defined]
        fix_p = agent.fix_prompt(cfg, ["fleet=4"], "eval-nixos:pi", "nixos:pi", "error on pi")
        ask_p = agent.ask_prompt(cfg, ["fleet=4"], "broken across fleet")
        for prompt in (fix_p, ask_p):
            for t in targets:
                self.assertIn(t.build_attr, prompt)

