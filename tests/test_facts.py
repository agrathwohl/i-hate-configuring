import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ihc import facts, fleet, nix

from fixture_helpers import make_config, make_nixos_tmp


class FactsMineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = make_nixos_tmp()
        cls.cfg = make_config(cls.tmp)
        cls.fx = facts.mine(cls.cfg, runtime=False)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_kernel_params_and_packages(self):
        self.assertEqual(self.fx["kernel"]["params"], ["quiet"])
        self.assertEqual(self.fx["kernel"]["configured_packages"][0]["line"], 15)

    def test_enabled_system_options(self):
        names = {e["option"] for e in self.fx["enabled"]["system"]}
        for want in ("virtualisation.docker", "services.openssh", "services.tailscale", "services.printing", "hardware.opengl", "hardware.pulseaudio", "services.fstrim"):
            self.assertIn(want, names)

    def test_enabled_system_ignores_block_comment(self):
        names = {e["option"] for e in self.fx["enabled"]["system"]}
        self.assertNotIn("services.foo", names)

    def test_enabled_hm_options(self):
        names = {e["option"] for e in self.fx["enabled"]["hm"]}
        self.assertIn("services.ollama", names)
        self.assertIn("programs.home-manager", names)

    def test_enabled_hm_block_style_git(self):
        names = {e["option"] for e in self.fx["enabled"]["hm"]}
        self.assertIn("programs.git", names)

    def test_deprecated_options(self):
        by_option = {}
        for d in self.fx["deprecated_options"]:
            by_option.setdefault(d["option"], []).append(d["line"])
        self.assertIn(20, by_option.get("hardware.opengl", []))
        self.assertIn(18, by_option.get("nix.trustedUsers", []))
        self.assertIn(21, by_option.get("hardware.pulseaudio", []))

    def test_secrets_all_redacted(self):
        secrets = self.fx["secrets"]
        self.assertTrue(secrets)
        for s in secrets:
            self.assertEqual(s["value"], "<redacted>")

    def test_secrets_finds_configuration_api_key(self):
        hit = next((s for s in self.fx["secrets"] if s["kind"] == "assignment" and s["file"].endswith("configuration.nix")), None)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["line"], 34)

    def test_secrets_finds_hm_environment_key(self):
        hit = next((s for s in self.fx["secrets"] if s["kind"] == "assignment" and s["file"].endswith("environment.nix")), None)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["line"], 5)

    def test_secrets_none_start_with_comment(self):
        for s in self.fx["secrets"]:
            with open(s["file"]) as fh:
                lines = fh.read().splitlines()
            if 0 < s["line"] <= len(lines):
                self.assertFalse(lines[s["line"] - 1].lstrip().startswith("#"))

    def test_dead_files_system_has_only_unused(self):
        dead = self.fx["dead_files"]["system"]
        self.assertEqual(len(dead), 1)
        self.assertTrue(dead[0].endswith("unused.nix"))

    def test_dead_files_hm_has_only_unused(self):
        dead = self.fx["dead_files"]["hm"]
        self.assertEqual(len(dead), 1)
        self.assertTrue(dead[0].endswith("unused.nix"))

    def test_config_files_system_count(self):
        self.assertEqual(self.fx["config"]["files"]["system"], 4)

    def test_config_files_hm_count(self):
        self.assertEqual(self.fx["config"]["files"]["hm"], 6)

    def test_maintenance_auto_upgrade(self):
        hits = self.fx["maintenance"]["auto_upgrade"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], 10)
        self.assertIn("= false", hits[0]["text"])

    def test_maintenance_gc_includes_auto_optimise_store(self):
        hit = next((h for h in self.fx["maintenance"]["gc"] if "auto-optimise-store" in h["text"]), None)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["line"], 17)

    def test_hardware_edits(self):
        texts = [h["text"] for h in self.fx["hardware_edits"]]
        self.assertTrue(any("boot.kernelParams" in t for t in texts))
        self.assertTrue(any("/mnt/" in t for t in texts))
        self.assertTrue(any("watchdog" in t for t in texts))

    def test_summary_lines_first_line_has_host(self):
        lines = facts.summary_lines(self.fx)
        self.assertIn("host=example", lines[0])


class ReachableTests(unittest.TestCase):
    def test_reachable_from_flake_and_configuration_through_subdir(self):
        tmp = make_nixos_tmp()
        try:
            names = {p.name for p in facts.reachable(tmp, ("flake.nix", "configuration.nix"))}
            self.assertEqual(names, {"flake.nix", "configuration.nix", "hardware-configuration.nix", "extra.nix"})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_reachable_ignores_commented_and_string_paths(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-reach-ast-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "real.nix").write_text("{ }\n")
        (tmp / "commented.nix").write_text("{ }\n")
        (tmp / "instring.nix").write_text("{ }\n")
        (tmp / "configuration.nix").write_text(
            "{\n"
            "  imports = [\n"
            "    ./real.nix\n"
            "    # ./commented.nix\n"
            "    /* ./commented.nix */\n"
            "  ];\n"
            '  note = "./instring.nix";\n'
            "}\n"
        )
        names = {p.name for p in facts.reachable(tmp, ("configuration.nix",))}
        self.assertEqual(names, {"configuration.nix", "real.nix"})


class FingerprintTests(unittest.TestCase):
    def test_fingerprint_changes_with_enabled_options(self):
        a = {"inputs": [{"name": "nixpkgs"}], "enabled": {"system": [{"option": "services.openssh"}]}, "kernel": {"params": ["x"]}}
        b = {"inputs": [{"name": "nixpkgs"}], "enabled": {"system": [{"option": "services.openssh"}, {"option": "services.foo"}]}, "kernel": {"params": ["x"]}}
        self.assertEqual(facts.fingerprint(a), facts.fingerprint(a))
        self.assertNotEqual(facts.fingerprint(a), facts.fingerprint(b))


class UnusedInputsTests(unittest.TestCase):
    def test_inputs_not_referenced_outside_inputs_block(self):
        text = ('{ inputs = { a.url = "github:x/a"; b.url = "github:x/b"; c = { url = "github:x/c"; inputs.a.follows = "a"; }; };\n'
                '  outputs = { self, a, ... }@inputs: { x = a.lib; y = inputs.c.packages; }; }')
        self.assertEqual(facts.unused_inputs(text, ["a", "b", "c"]), ["b"])

    def test_follows_and_hm_inputs_not_flagged_unused(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-unused-hm-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        flake_text = """{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixpkgs-ollama.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixpkgs-claude-code.url = "github:NixOS/nixpkgs/nixos-unstable";
    claude-code = {
      url = "github:sadjow/claude-code-nix";
      inputs.nixpkgs.follows = "nixpkgs-claude-code";
    };
    dead-input.url = "github:example/dead";
  };
  outputs = inputs@{ self, nixpkgs, claude-code, ... }: {
    nixosConfigurations.box = { inherit inputs; a = nixpkgs; b = claude-code; };
  };
}"""
        (tmp / "flake.nix").write_text(flake_text)
        hm = tmp / "ollama.nix"
        hm.write_text("{ inputs, ... }: { services.ollama.package = inputs.nixpkgs-ollama.legacyPackages.x86_64-linux.ollama; }\n")
        res = facts.unused_inputs(
            flake_text,
            ["nixpkgs", "nixpkgs-ollama", "nixpkgs-claude-code", "claude-code", "dead-input"],
            flake_dir=tmp,
            files=[tmp / "flake.nix", hm],
        )
        self.assertEqual(res, ["dead-input"])


class AstAccuracyTests(unittest.TestCase):
    def test_enabled_and_deprecated_handle_nested_blocks_mkforce_and_ignore_comments(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-facts-ast-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        mod = tmp / "mod.nix"
        mod.write_text(
            "{ lib, ... }:\n"
            "{\n"
            "  # services.ghost.enable = true;\n"
            "  /* hardware.opengl.enable = true; */\n"
            "  services = {\n"
            "    jack.jackd.enable = lib.mkForce true;\n"
            "    pipewire.enable = lib.mkDefault true;\n"
            "    disabledSvc.enable = false;\n"
            "  };\n"
            "  hardware = {\n"
            "    opengl = { enable = true; };\n"
            "  };\n"
            "}\n"
        )
        enabled = {e["option"] for e in facts._enabled([mod])}
        self.assertIn("services.jack.jackd", enabled)
        self.assertIn("services.pipewire", enabled)
        self.assertIn("hardware.opengl", enabled)
        self.assertNotIn("services.ghost", enabled)
        self.assertNotIn("services.disabledSvc", enabled)
        dep = facts.deprecated_options([mod])
        self.assertEqual([(d["option"], d["line"]) for d in dep], [("hardware.opengl", 11)])

    def test_secrets_scan_nix_ast_excludes_sops_interpolations_file_keys_and_comments(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-sec-ast-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        mod = tmp / "svc.nix"
        mod.write_text(
            "{ config, ... }:\n"
            "{\n"
            '  # api_key = "COMMENTED-SECRET-123456";\n'
            '  /* password = "BLOCK-COMMENTED-SECRET"; */\n'
            '  services.demo = {\n'
            '    passwordFile = "/run/secrets/demo-password";\n'
            '    tokenPath = "/run/secrets/demo-token";\n'
            '    api_key = config.sops.secrets.demo.path;\n'
            '    secret = "${config.sops.placeholder.demo}";\n'
            '    client_secret = "REAL-STATIC-LEAK-999999";\n'
            '  };\n'
            "}\n"
        )
        hits = facts.secrets_scan([tmp])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], 10)
        self.assertEqual(hits[0]["kind"], "assignment")
        self.assertEqual(hits[0]["value"], "<redacted>")


class DarwinAndFleetFactsTests(unittest.TestCase):
    def test_darwin_hardware_disk_timers_failed_units_and_summary(self):
        fake_hw = {"kernel_running": "24.3.0", "arch": "arm64", "cpu": "Apple M3", "mem_gib": 32, "sound_cards": []}
        fake_jobs = [{"scope": "user", "timer": "org.nix-community.home.ihc", "raw": "org.nix-community.home.ihc (calendar Hour=3)"}]
        fake_snap_sys = {"active": ["org.nixos.nix-daemon"], "failed": ["com.example.broken"], "loaded": []}
        fake_snap_usr = {"active": [], "failed": [], "loaded": []}
        fake_usage = mock.Mock(total=500 * 2**30, free=200 * 2**30)
        with mock.patch("ihc.facts.sys.platform", "darwin"), \
             mock.patch("ihc.facts.darwin.hardware_darwin", return_value=fake_hw), \
             mock.patch("ihc.facts.darwin.maintenance_jobs_darwin", return_value=fake_jobs), \
             mock.patch("ihc.facts.darwin.launchd_snapshot", side_effect=lambda user=False: fake_snap_usr if user else fake_snap_sys), \
             mock.patch("ihc.facts.shutil.disk_usage", return_value=fake_usage):
            self.assertEqual(facts.hardware(), fake_hw)
            self.assertIsNone(facts.boot_entries())
            d = facts.disk()
            self.assertIn("root", d)
            self.assertIn("nix_store", d)
            self.assertNotIn("boot", d)
            self.assertNotIn("boot_need_mib", d)
            self.assertEqual(facts.timers(), fake_jobs)
            self.assertEqual(facts.failed_units(), {"system": ["com.example.broken"], "user": []})

        # Verify summary_lines omits /boot when disk has no boot entry and includes fleet summary
        fx = {
            "host": "macbook",
            "platform": "darwin",
            "config": {"flake_dir": "/etc/nix-darwin", "host_attr": "macbook", "hm_attr": None, "impure": False, "nix_args": []},
            "fleet": {
                "fleet_mode": True,
                "local_system": "aarch64-darwin",
                "targets": [
                    {"id": "darwin:macbook", "capability": "activate", "system": "aarch64-darwin"},
                    {"id": "nixos:desktop", "capability": "eval", "system": "x86_64-linux"},
                ],
            },
            "runtime": {
                "running_nixpkgs_date": "2026-01-15",
                "lock_nixpkgs_date": "2026-01-15",
                "drift_days": 0,
                "system_generations": 4,
                "hm_generations": 0,
                "disk": {"root": {"free_gib": 200.0}, "nix_store": {"free_gib": 200.0}},
                "failed_units": {"system": [], "user": []},
                "agents": [],
            },
            "host_rules": {"health_probes": {}, "busy_checks": {}},
        }
        lines = facts.summary_lines(fx)
        joined = "\n".join(lines)
        self.assertNotIn("/boot", joined)
        self.assertIn("darwin:macbook(activate,aarch64-darwin)", joined)
        self.assertIn("nixos:desktop(eval,x86_64-linux)", joined)

    def test_mine_reads_darwin_configuration_and_fleet_targets(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-darwin-mine-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "flake.nix").write_text(
            '{\n'
            '  outputs = { self }: {\n'
            '    darwinConfigurations.macbook = { modules = [ ./darwin-configuration.nix ]; };\n'
            '    nixosConfigurations.desktop = { };\n'
            '  };\n'
            '}\n'
        )
        (tmp / "darwin-configuration.nix").write_text(
            '{\n'
            '  system.stateVersion = 5;\n'
            '  launchd.daemons.my-daemon.serviceConfig.KeepAlive = true;\n'
            '  homebrew.enable = true;\n'
            '}\n'
        )
        t_mac = fleet.Target(name="macbook", kind="darwin", flake_dir=tmp, system="aarch64-darwin", local=True, capability="activate")
        t_desk = fleet.Target(name="desktop", kind="nixos", flake_dir=tmp, system="x86_64-linux", local=False, capability="eval")
        cfg = nix.Config(
            platform="darwin",
            flake_dir=tmp,
            host_attr="macbook",
            hm_attr=None,
            hm_dir=None,
            impure=False,
            impure_reasons=[],
            nix_path_extra=[],
            hostname="macbook",
            user="alice",
            docs_dir=tmp,
            targets=[t_mac, t_desk],
            fleet_mode=True,
            local_system="aarch64-darwin",
        )
        fx = facts.mine(cfg, runtime=False)
        self.assertEqual(fx["config"]["state_version"], "5")
        self.assertTrue(fx["darwin"]["launchd"])
        self.assertTrue(fx["darwin"]["homebrew"])
        self.assertTrue(fx["fleet"]["fleet_mode"])
        self.assertEqual([t["id"] for t in fx["fleet"]["targets"]], ["darwin:macbook", "nixos:desktop"])


if __name__ == "__main__":
    unittest.main()
