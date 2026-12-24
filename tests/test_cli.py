import os
import unittest
from unittest import mock

from ihc import cli, fleet, nix


class DispatchTests(unittest.TestCase):
    def test_version(self):
        code, out = cli.dispatch(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("ihc 0.1.0", out)

    def test_unknown_verb_is_nonzero(self):
        code, _ = cli.dispatch(["definitely-not-a-verb"])
        self.assertNotEqual(code, 0)

    def test_review_does_not_activate_by_default(self):
        p = cli.build_parser()
        ns = p.parse_args(["review"])
        self.assertFalse(ns.activate)
        self.assertTrue(p.parse_args(["review", "--activate"]).activate)

    def test_parser_has_every_verb(self):
        verbs = {"facts", "status", "adopt", "check", "bump", "fix", "switch", "review", "run", "docs", "aesthetics", "security", "notify", "pending", "mcp"}
        sub = next(a for a in cli.build_parser()._actions if a.dest == "cmd")
        self.assertTrue(verbs <= set(sub.choices))

    def test_security_declares_every_flag_it_reads(self):
        ns = cli.build_parser().parse_args(["security", "--fix", "--cve", "--json"])
        self.assertTrue(ns.fix and ns.cve and ns.json)
        self.assertEqual(ns.max_attempts, 3)


class VerbFlagsAreDeclaredTests(unittest.TestCase):
    """Every verb whose handler reads args.<flag> must declare that flag (a deleted flag is a crash)."""

    def test_fix_flag_exists_on_every_verb_whose_handler_uses_it(self):
        parser = cli.build_parser()
        sub = next(a for a in parser._actions if hasattr(a, "choices") and a.choices)
        for verb in ("aesthetics", "security"):
            flags = {o for act in sub.choices[verb]._actions for o in act.option_strings}
            self.assertIn("--fix", flags, verb)
            self.assertIn("--json", flags, verb)
            self.assertIn("--eval-only", flags, verb)

    def test_fleet_flags_exist_and_work_before_or_after_subcommand(self):
        parser = cli.build_parser()
        for argv in (
            ["--fleet", "check"],
            ["check", "--fleet"],
            ["--hosts", "desktop,darwin:macbook", "check"],
            ["check", "--hosts", "desktop,darwin:macbook"],
        ):
            ns = parser.parse_args(argv)
            if "--fleet" in argv:
                self.assertTrue(getattr(ns, "fleet", False), argv)
            else:
                self.assertEqual(getattr(ns, "hosts", None), "desktop,darwin:macbook", argv)

    def test_pr_flags_exist_on_every_pr_capable_verb(self):
        parser = cli.build_parser()
        sub = next(a for a in parser._actions if hasattr(a, "choices") and a.choices)
        for verb in ("run", "bump", "fix", "security", "aesthetics", "ask"):
            flags = {o for act in sub.choices[verb]._actions for o in act.option_strings}
            for req in ("--pr", "--pr-base", "--pr-branch", "--pr-remote", "--pr-title", "--pr-draft", "--pr-labels", "--no-push", "--pr-local-only"):
                self.assertIn(req, flags, "%s missing %s" % (verb, req))

    def test_eval_only_exists_on_check_fix_bump_run_security_aesthetics(self):
        parser = cli.build_parser()
        sub = next(a for a in parser._actions if hasattr(a, "choices") and a.choices)
        for verb in ("check", "fix", "bump", "run", "security", "aesthetics"):
            flags = {o for act in sub.choices[verb]._actions for o in act.option_strings}
            self.assertIn("--eval-only", flags, verb)

    def test_pr_config_stays_disabled_without_explicit_pr_flag(self):
        parser = cli.build_parser()
        with mock.patch.dict(os.environ, {}, clear=True):
            ns = parser.parse_args(["run", "--pr-draft", "--pr-base", "main", "--no-push"])
            cfg = cli._pr_cfg(ns, "run")
            self.assertFalse(cfg.enabled)
            ns_on = parser.parse_args(["run", "--pr", "--pr-draft", "--pr-base", "main", "--no-push"])
            cfg_on = cli._pr_cfg(ns_on, "run")
            self.assertTrue(cfg_on.enabled and cfg_on.draft and cfg_on.no_push and cfg_on.base == "main")


class FleetCfgDispatchTests(unittest.TestCase):
    def test_cfg_passes_fleet_and_hosts_to_discover(self):
        parser = cli.build_parser()
        seen = {}

        def fake_discover(flake_dir=None, *, fleet=None, hosts=None, use_eval=False):
            seen["args"] = (flake_dir, fleet, hosts, use_eval)
            return "CFG"

        with mock.patch.object(nix, "discover", side_effect=fake_discover), \
             mock.patch.dict(os.environ, {}, clear=True):
            ns = parser.parse_args(["--flake", "/tmp/f", "check", "--fleet"])
            self.assertEqual(cli._cfg(ns), "CFG")
            self.assertEqual(seen["args"], ("/tmp/f", True, None, True))

            ns_static = parser.parse_args(["facts", "--static", "--hosts", "darwin:macbook"])
            self.assertEqual(cli._cfg(ns_static), "CFG")
            self.assertEqual(seen["args"], (None, None, "darwin:macbook", False))

    def test_cfg_turns_fleet_selection_error_into_system_exit(self):
        parser = cli.build_parser()
        ns = parser.parse_args(["check", "--hosts", "nope"])
        with mock.patch.object(nix, "discover", side_effect=fleet.FleetSelectionError("host selector 'nope' matched no targets")):
            with self.assertRaises(SystemExit) as ctx:
                cli._cfg(ns)
        self.assertIn("nope", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
