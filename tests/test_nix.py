import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from ihc import fleet, nix

from fixture_helpers import HM_FIXTURE, NIXOS_FIXTURE, make_nixos_tmp


class LockInputsTests(unittest.TestCase):
    def setUp(self):
        self.inputs = nix.lock_inputs(NIXOS_FIXTURE)
        self.by_name = {i.name: i for i in self.inputs}

    def test_count(self):
        self.assertEqual(len(self.inputs), 5)

    def test_nixpkgs(self):
        i = self.by_name["nixpkgs"]
        self.assertEqual(i.type, "github")
        self.assertEqual(i.ref, "NixOS/nixpkgs")
        self.assertEqual(i.rev, "2222222222222222222222222222222222222222")
        self.assertEqual(i.last_modified, "2026-01-15")

    def test_home_manager_follows_nixpkgs_unpinned(self):
        i = self.by_name["home-manager"]
        self.assertEqual(i.type, "github")
        self.assertFalse(i.local)
        self.assertFalse(i.pinned)

    def test_audio_tuning_local_unpinned(self):
        i = self.by_name["audio-tuning"]
        self.assertEqual(i.type, "path")
        self.assertTrue(i.local)
        self.assertFalse(i.pinned)

    def test_pinned_tool_pinned_not_local(self):
        i = self.by_name["pinned-tool"]
        self.assertTrue(i.pinned)
        self.assertFalse(i.local)
        self.assertEqual(i.rev, "0123456789abcdef0123456789abcdef01234567")

    def test_git_local_local_and_pinned(self):
        i = self.by_name["git-local"]
        self.assertTrue(i.local)
        self.assertTrue(i.pinned)

    def test_ast_lock_inputs_ignores_commented_pin_and_handles_nested_follows(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-lock-ast-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "flake.nix").write_text(
            '{\n'
            '  inputs = {\n'
            '    # pkg.url = "github:a/b/0123456789abcdef0123456789abcdef01234567";\n'
            '    pkg = {\n'
            '      inputs.nixpkgs.follows = "nixpkgs";\n'
            '      url = "github:a/b";\n'
            '    };\n'
            '    pinned-orig.url = "github:a/c";\n'
            '  };\n'
            '  outputs = _: {};\n'
            '}\n'
        )
        (tmp / "flake.lock").write_text(
            json.dumps({
                "root": "root",
                "nodes": {
                    "root": {"inputs": {"pkg": "pkg", "pinned-orig": "pinned-orig"}},
                    "pkg": {"locked": {"type": "github", "owner": "a", "repo": "b", "rev": "1" * 40, "lastModified": 1700000000}},
                    "pinned-orig": {
                        "original": {"type": "github", "owner": "a", "repo": "c", "rev": "2" * 40},
                        "locked": {"type": "github", "owner": "a", "repo": "c", "rev": "2" * 40, "lastModified": 1700000000},
                    },
                },
            })
        )
        by_name = {i.name: i for i in nix.lock_inputs(tmp)}
        self.assertEqual(by_name["pkg"].url, "github:a/b")
        self.assertFalse(by_name["pkg"].pinned)
        self.assertTrue(by_name["pinned-orig"].pinned)


class AttrNamesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = make_nixos_tmp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.text = (self.tmp / "flake.nix").read_text()

    def test_nixos_configurations(self):
        self.assertEqual(nix._attr_names(self.text, "nixosConfigurations"), ["example"])

    def test_home_configurations(self):
        self.assertEqual(nix._attr_names(self.text, "homeConfigurations"), ["alice"])

    def test_ignores_commented_out_configurations_and_supports_nested_blocks(self):
        flake = """{
  outputs = { self, ... }: {
    # nixosConfigurations.ghost = {};
    /* darwinConfigurations.ghost2 = {}; */
    darwinConfigurations = {
      "mac-studio" = {};
      mini = {};
    };
  };
}"""
        self.assertEqual(nix._attr_names(flake, "nixosConfigurations"), [])
        self.assertEqual(nix._attr_names(flake, "darwinConfigurations"), ["mac-studio", "mini"])

    def test_pick_hm_exact_user_at_host(self):
        self.assertEqual(nix.pick_hm(["a", "alice@example", "alice"], "alice", "example"), "alice@example")

    def test_pick_hm_fallback_first(self):
        self.assertEqual(nix.pick_hm(["a", "b"], "alice", "example"), "a")

    def test_pick_host_prefers_hostname(self):
        self.assertEqual(nix.pick_host(["other", "example"], "example"), "example")

    def test_pick_host_prefers_suffix_match(self):
        self.assertEqual(nix.pick_host(["x", "user@example"], "example"), "user@example")

    def test_pick_host_fallback_first(self):
        self.assertEqual(nix.pick_host(["a", "b"], "nomatch"), "a")


class ImpureRequirementsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = make_nixos_tmp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.reasons, self.nix_path = nix.impure_requirements(self.tmp)

    def test_reasons_mention_expected_causes(self):
        joined = "\n".join(self.reasons)
        for needle in ("channel import", "fetchTarball", "copySystemConfiguration", "absolute path module"):
            self.assertIn(needle, joined, "missing reason for %r in: %s" % (needle, joined))

    def test_nix_path_points_at_configuration(self):
        expected = "nixos-config=%s" % (self.tmp / "configuration.nix")
        self.assertIn(expected, self.nix_path)

    def test_ast_ignores_commented_and_hashed_impure_triggers(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-impure-clean-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "flake.nix").write_text(
            '{\n'
            '  outputs = { self }: {\n'
            '    # /home/alice/home.nix\n'
            '    /* <nixpkgs> */\n'
            '    nixosConfigurations.clean = { };\n'
            '  };\n'
            '}\n'
        )
        (tmp / "configuration.nix").write_text(
            '{\n'
            '  # system.copySystemConfiguration = true;\n'
            '  /* builtins.fetchTarball "https://example.invalid/a.tar.gz" */\n'
            '  note = "<nixpkgs> in string is not a channel import";\n'
            '  ok = builtins.fetchTarball {\n'
            '    url = "https://example.invalid/a.tar.gz";\n'
            '    # many comment lines\n'
            '    # line 2\n'
            '    # line 3\n'
            '    # line 4\n'
            '    sha256 = "0000000000000000000000000000000000000000000000000000";\n'
            '  };\n'
            '}\n'
        )
        reasons, nix_path = nix.impure_requirements(tmp)
        self.assertEqual(reasons, [])
        self.assertEqual(nix_path, [])

    def test_ast_detects_nested_copy_system_configuration(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-impure-nested-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "configuration.nix").write_text("{ system = { copySystemConfiguration = true; }; }\n")
        reasons, nix_path = nix.impure_requirements(tmp)
        self.assertTrue(any("copySystemConfiguration" in r for r in reasons))
        self.assertEqual(nix_path, ["nixos-config=%s" % (tmp / "configuration.nix")])


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.flake_dir = Path("/tmp/does-not-need-to-exist")
        self.cfg = nix.Config(
            platform="nixos",
            flake_dir=self.flake_dir,
            host_attr="example",
            hm_attr="alice@example",
            hm_dir=HM_FIXTURE,
            impure=True,
            impure_reasons=[],
            nix_path_extra=["nixos-config=%s" % (self.flake_dir / "configuration.nix")],
            hostname="example",
            user="alice",
            docs_dir=self.flake_dir,
        )

    def test_nix_args(self):
        self.assertEqual(
            self.cfg.nix_args(),
            ["--impure", "-I", "nixos-config=%s" % (self.flake_dir / "configuration.nix")],
        )

    def test_env_nix_path_starts_with_extra(self):
        with mock.patch.dict("os.environ", {"NIX_PATH": "nixpkgs=flake:nixpkgs"}, clear=False):
            env = self.cfg.env()
        self.assertTrue(env["NIX_PATH"].startswith("nixos-config=%s" % (self.flake_dir / "configuration.nix")))

    def test_system_attr(self):
        self.assertEqual(
            self.cfg.system_attr,
            "%s#nixosConfigurations.example.config.system.build.toplevel" % self.flake_dir,
        )

    def test_system_attr_quotes_special_host_names(self):
        self.cfg.host_attr = "host.local"
        self.assertEqual(
            self.cfg.system_attr,
            '%s#nixosConfigurations."host.local".config.system.build.toplevel' % self.flake_dir,
        )
        self.cfg.platform = "darwin"
        self.cfg.host_attr = "alice@mac"
        self.assertEqual(
            self.cfg.system_attr,
            '%s#darwinConfigurations."alice@mac".system' % self.flake_dir,
        )

    def test_hm_attr_path_quotes_at_sign(self):
        self.assertEqual(
            self.cfg.hm_attr_path,
            '%s#homeConfigurations."alice@example".activationPackage' % self.flake_dir,
        )

    def test_hm_attr_path_unquoted_when_simple(self):
        self.cfg.hm_attr = "alice"
        self.assertEqual(
            self.cfg.hm_attr_path,
            "%s#homeConfigurations.alice.activationPackage" % self.flake_dir,
        )

    def test_resolved_targets_synthesizes_from_legacy_fields(self):
        targets = self.cfg.resolved_targets()
        self.assertEqual([t.id for t in targets], ["nixos:example", "hm:alice@example"])
        self.assertEqual([t.id for t in self.cfg.resolved_targets("system")], ["nixos:example"])
        self.assertEqual([t.id for t in self.cfg.resolved_targets("hm")], ["hm:alice@example"])
        self.assertTrue(all(t.local and t.capability == "activate" for t in targets))

    def test_reexports_local_system_and_extra_platforms(self):
        self.assertIs(nix.local_system, fleet.local_system)
        self.assertIs(nix.extra_platforms, fleet.extra_platforms)


class DiscoverFleetAndDarwinTests(unittest.TestCase):
    def test_discover_supports_fleet_and_hosts_selection(self):
        fleet_fixture = Path(__file__).resolve().parent / "fixtures" / "fleet"
        with mock.patch("ihc.nix.detect_platform", return_value="nixos"), \
             mock.patch("ihc.nix.socket.gethostname", return_value="desktop"), \
             mock.patch.dict("os.environ", {"USER": "alice"}, clear=False):
            single = nix.discover(fleet_fixture, fleet=False, use_eval=False)
            self.assertFalse(single.fleet_mode)
            self.assertEqual([t.id for t in single.targets], ["nixos:desktop", "hm:alice@desktop"])

            all_cfg = nix.discover(fleet_fixture, fleet=True, use_eval=False)
            self.assertTrue(all_cfg.fleet_mode)
            self.assertIn("darwin:macbook", [t.id for t in all_cfg.targets])
            self.assertIn("nixos:pi", [t.id for t in all_cfg.targets])

            subset = nix.discover(fleet_fixture, hosts="darwin:macbook,nixos:desktop", use_eval=False)
            self.assertTrue(subset.fleet_mode)
            self.assertEqual([t.id for t in subset.targets], ["darwin:macbook", "nixos:desktop"])

    def test_detect_platform_recognizes_darwin_rebuild_path(self):
        orig_exists = Path.exists

        def fake_exists(p):
            s = str(p)
            if s in ("/etc/NIXOS", "/run/current-system/nixos-version", "/run/current-system/darwin-version"):
                return False
            if s == "/run/current-system/sw/bin/darwin-rebuild":
                return True
            return orig_exists(p)

        with mock.patch.object(Path, "exists", fake_exists), mock.patch("ihc.nix.shutil.which", return_value=None):
            self.assertEqual(nix.detect_platform(), "darwin")


class GenerationsTests(unittest.TestCase):
    def test_counts_and_orders_numerically(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-gens-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for name in ("system-1-link", "system-2-link", "system-10-link", "system-old", "other-3-link"):
            (tmp / name).touch()
        gens = nix.generations(tmp / "system")
        self.assertEqual([p.name for p in gens], ["system-1-link", "system-2-link", "system-10-link"])


class StorePathDateTests(unittest.TestCase):
    def test_parses_date_from_version_file(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-ver-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "nixos-version").write_text("26.11.20260804.e72e4f2")
        result = nix.store_path_date(tmp)
        self.assertEqual(result, datetime(2026, 8, 4, tzinfo=timezone.utc))

    def test_parses_date_from_darwin_version_file(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-dver-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "darwin-version").write_text("25.05.20260512.abcdef1")
        self.assertEqual(nix.store_path_date(tmp), datetime(2026, 5, 12, tzinfo=timezone.utc))


if __name__ == "__main__":
    unittest.main()
