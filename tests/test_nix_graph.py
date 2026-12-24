import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ihc import nix_graph, security


def _write_synthetic_flake(root: Path, *, openssh_enable: bool = True, state_version: str = "24.05") -> tuple[Path, Path]:
    """Create a 100% self-contained, zero-network synthetic flake with local `path:` inputs,
    multi-host NixOS + nix-darwin + home-manager outputs, transitive `follows`, and
    an HM module consuming an indirect `nixpkgs-ollama` input."""
    dep_base = root / "dep-base"
    dep_base.mkdir(parents=True, exist_ok=True)
    (dep_base / "flake.nix").write_text('{ outputs = { self }: { lib = { val = "base"; }; }; }\n')

    dep_slow = root / "dep-slow"
    dep_slow.mkdir(parents=True, exist_ok=True)
    (dep_slow / "flake.nix").write_text('{ outputs = { self }: { pkg = "ollama-cuda"; }; }\n')

    dep_claude_pkgs = root / "dep-claude-pkgs"
    dep_claude_pkgs.mkdir(parents=True, exist_ok=True)
    (dep_claude_pkgs / "flake.nix").write_text('{ outputs = { self }: { pkg = "claude-base"; }; }\n')

    dep_claude = root / "dep-claude"
    dep_claude.mkdir(parents=True, exist_ok=True)
    (dep_claude / "flake.nix").write_text(
        '{\n  inputs.nixpkgs.url = "path:%s";\n'
        '  outputs = { self, nixpkgs }: { pkg = nixpkgs.pkg; };\n}\n' % dep_claude_pkgs
    )

    dep_unused = root / "dep-unused"
    dep_unused.mkdir(parents=True, exist_ok=True)
    (dep_unused / "flake.nix").write_text('{ outputs = { self }: { unused = true; }; }\n')

    flake_dir = root / "sys"
    flake_dir.mkdir(parents=True, exist_ok=True)
    hm_dir = root / "hm"
    hm_dir.mkdir(parents=True, exist_ok=True)

    (hm_dir / "ollama.nix").write_text(
        '{ inputs, ... }: { services.ollama.package = inputs.nixpkgs-ollama.pkg; }\n'
    )
    (hm_dir / "home.nix").write_text(
        '{ inputs, ... }: {\n  imports = [ ./ollama.nix ];\n  home.stateVersion = "24.05";\n}\n'
    )

    (flake_dir / "common.nix").write_text(
        '{\n'
        '  system.stateVersion = "%s";\n'
        '  services.openssh.enable = %s;\n'
        '  services.openssh.settings.PasswordAuthentication = false;\n'
        '  services.openssh.settings.PermitRootLogin = "no";\n'
        '  networking.firewall.enable = true;\n'
        '  networking.firewall.allowedTCPPorts = [ 22 ];\n'
        '  security.sudo.wheelNeedsPassword = true;\n'
        '  virtualisation.docker.enable = false;\n'
        '  virtualisation.docker.rootless.enable = false;\n'
        '  users.users.alice = { extraGroups = [ "wheel" ]; };\n'
        '  nix.settings."trusted-users" = [ "root" ];\n'
        '  nix.settings."require-sigs" = true;\n'
        '  nix.settings."accept-flake-config" = false;\n'
        '  nixpkgs.config.permittedInsecurePackages = [ ];\n'
        '  nixpkgs.config.allowInsecure = false;\n'
        '}\n' % (state_version, "true" if openssh_enable else "false")
    )

    (flake_dir / "flake.nix").write_text(
        '{\n'
        '  inputs = {\n'
        '    nixpkgs.url = "path:%s";\n'
        '    nixpkgs-ollama.url = "path:%s";\n'
        '    nixpkgs-claude-code.url = "path:%s";\n'
        '    claude-code = {\n'
        '      url = "path:%s";\n'
        '      inputs.nixpkgs.follows = "nixpkgs-claude-code";\n'
        '    };\n'
        '    truly-unused.url = "path:%s";\n'
        '  };\n'
        '  outputs = inputs@{ self, nixpkgs, claude-code, ... }:\n'
        '    let\n'
        '      common = import ./common.nix;\n'
        '      extraSpecialArgs = { inherit inputs; };\n'
        '    in {\n'
        '      nixosConfigurations.alpha = {\n'
        '        pkgs.stdenv.hostPlatform.system = "x86_64-linux";\n'
        '        config = common // { extra = claude-code.pkg; base = nixpkgs.lib.val; };\n'
        '      };\n'
        '      darwinConfigurations.macbook = {\n'
        '        pkgs.stdenv.hostPlatform.system = "aarch64-darwin";\n'
        '        config = {\n'
        '          system.stateVersion = 5;\n'
        '          nix.settings."trusted-users" = [ "root" ];\n'
        '        };\n'
        '      };\n'
        '      homeConfigurations."alice@alpha" = {\n'
        '        pkgs.stdenv.hostPlatform.system = "x86_64-linux";\n'
        '        inherit extraSpecialArgs;\n'
        '        config = {\n'
        '          home.stateVersion = "24.05";\n'
        '          stylix.enable = true;\n'
        '          stylix.targets.kitty.enable = true;\n'
        '          programs.kitty.enable = true;\n'
        '          lib.stylix.colors = { base00 = "1e1e2e"; base05 = "cdd6f4"; };\n'
        '        };\n'
        '      };\n'
        '    };\n'
        '}\n' % (dep_base, dep_slow, dep_claude_pkgs, dep_claude, dep_unused)
    )
    return flake_dir, hm_dir


class InputDependencyGraphTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ihc-graph-inputs-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.flake_dir, self.hm_dir = _write_synthetic_flake(self.tmp)

    def test_follows_and_hm_specialargs_inputs_are_not_flagged_unused(self):
        files = [self.flake_dir / "flake.nix", self.flake_dir / "common.nix", self.hm_dir / "home.nix", self.hm_dir / "ollama.nix"]
        graph = nix_graph.input_dependency_graph(self.flake_dir, files)
        self.assertTrue(graph["nixpkgs"]["used"])
        self.assertTrue(graph["claude-code"]["used"])
        self.assertTrue(graph["nixpkgs-claude-code"]["used"])
        self.assertEqual(graph["nixpkgs-claude-code"]["followed_by"], ["claude-code"])
        self.assertTrue(graph["nixpkgs-ollama"]["used"])
        self.assertEqual(graph["nixpkgs-ollama"]["used_in_modules"], [str(self.hm_dir / "ollama.nix")])
        self.assertFalse(graph["truly-unused"]["used"])
        self.assertEqual(nix_graph.unused_inputs(self.flake_dir, files), ["truly-unused"])

    def test_unused_follower_does_not_mark_target_used(self):
        flake_text = """{
  inputs = {
    used-a.url = "github:x/a";
    dead-target.url = "github:x/dt";
    dead-follower = {
      url = "github:x/df";
      inputs.x.follows = "dead-target";
    };
  };
  outputs = { self, used-a, ... }: { out = used-a; };
}"""
        unused = nix_graph.unused_inputs(None, flake_text=flake_text, input_names=["used-a", "dead-target", "dead-follower"])
        self.assertEqual(unused, ["dead-target", "dead-follower"])

    def test_deep_nested_follows_marks_root_target_used(self):
        flake_text = """{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    tool.url = "github:x/tool";
    tool.inputs.sub.inputs.nixpkgs.follows = "nixpkgs";
  };
  outputs = { self, tool, ... }: { out = tool; };
}"""
        unused = nix_graph.unused_inputs(None, flake_text=flake_text, input_names=["nixpkgs", "tool"])
        self.assertEqual(unused, [])


class OptionInvariantVerificationTests(unittest.TestCase):
    def test_verify_option_invariants_detects_regressions_and_protected_changes(self):
        before = nix_graph.OptionSnapshot(
            attr="x#nixosConfigurations.a",
            ok=True,
            values={
                "services.openssh.enable": True,
                "system.stateVersion": "24.05",
                "users.users.__keys__": ["alice", "root"],
                "services.optional.enable": "<<absent>>",
            },
        )
        after = nix_graph.OptionSnapshot(
            attr="x#nixosConfigurations.a",
            ok=True,
            values={
                "services.openssh.enable": False,
                "system.stateVersion": "24.11",
                "users.users.__keys__": ["alice", "bob", "root"],
                "services.optional.enable": "<<absent>>",
            },
        )
        viols = nix_graph.verify_option_invariants(
            before,
            after,
            invariants=["services.openssh.enable", "services.optional.enable"],
            protected=["system.stateVersion", "users.users"],
        )
        self.assertEqual(len(viols), 3)
        joined = "\n".join(viols)
        self.assertIn("services.openssh.enable", joined)
        self.assertIn("system.stateVersion", joined)
        self.assertIn("users.users (keys)", joined)
        self.assertNotIn("services.optional.enable", joined)

    def test_verify_skips_cleanly_when_snapshot_failed(self):
        bad = nix_graph.OptionSnapshot(attr="x", ok=False, error="eval broken")
        good = nix_graph.OptionSnapshot(attr="x", ok=True, values={"services.openssh.enable": False})
        self.assertEqual(nix_graph.verify_option_invariants(bad, good, invariants=["services.openssh.enable"]), [])


class JsonNormalizerTests(unittest.TestCase):
    def test_path_info_normalizes_all_three_nix_versions(self):
        # Legacy list format (Nix <2.19)
        legacy = [{"path": "/nix/store/aaa-foo", "closureSize": 100, "narSize": 20, "deriver": "/nix/store/aaa-foo.drv", "references": ["/nix/store/bbb-bar"]}]
        p_leg = nix_graph.parse_path_info_json(legacy)
        self.assertEqual(p_leg["/nix/store/aaa-foo"].closure_size, 100)
        self.assertEqual(p_leg["/nix/store/aaa-foo"].deriver, "/nix/store/aaa-foo.drv")

        # Format 1 dict (Nix 2.19-2.34)
        v1 = {"/nix/store/aaa-foo": {"closureSize": 200, "narSize": 30, "deriver": None, "references": []}}
        p_v1 = nix_graph.parse_path_info_json(v1)
        self.assertEqual(p_v1["/nix/store/aaa-foo"].closure_size, 200)

        # Format 2 dict (Nix 2.34+ --json-format 2)
        v2 = {
            "version": 2,
            "storeDir": "/nix/store",
            "info": {
                "aaa-foo": {
                    "closureSize": 300,
                    "narSize": 40,
                    "deriver": "aaa-foo.drv",
                    "references": ["bbb-bar"],
                    "narHash": "sha256-xyz",
                }
            },
        }
        p_v2 = nix_graph.parse_path_info_json(v2)
        info = p_v2["/nix/store/aaa-foo"]
        self.assertEqual(info.closure_size, 300)
        self.assertEqual(info.deriver, "/nix/store/aaa-foo.drv")
        self.assertEqual(info.references, ["/nix/store/bbb-bar"])

    def test_derivation_show_normalizes_v4_and_legacy(self):
        v4 = {
            "version": 4,
            "derivations": {
                "aaa-pkg.drv": {
                    "name": "pkg",
                    "system": "x86_64-linux",
                    "outputs": {"out": {"path": "bbb-pkg"}},
                    "inputs": {"drvs": {"ccc-dep.drv": {}}, "srcs": ["ddd-src"]},
                    "env": {"name": "pkg"},
                }
            },
        }
        d4 = nix_graph.parse_derivation_show_json(v4)
        rec = d4["/nix/store/aaa-pkg.drv"]
        self.assertEqual(rec.name, "pkg")
        self.assertEqual(rec.outputs["out"], "/nix/store/bbb-pkg")
        self.assertEqual(rec.input_drvs, ["/nix/store/ccc-dep.drv"])
        self.assertEqual(rec.input_srcs, ["/nix/store/ddd-src"])

        legacy = {
            "/nix/store/aaa-pkg.drv": {
                "system": "aarch64-darwin",
                "outputs": {"out": {"path": "/nix/store/bbb-pkg"}},
                "inputDrvs": {"/nix/store/ccc-dep.drv": ["out"]},
                "inputSrcs": ["/nix/store/ddd-src"],
                "env": {"name": "pkg-1.0"},
            }
        }
        dl = nix_graph.parse_derivation_show_json(legacy)
        self.assertEqual(dl["/nix/store/aaa-pkg.drv"].name, "pkg-1.0")
        self.assertEqual(dl["/nix/store/aaa-pkg.drv"].system, "aarch64-darwin")

    def test_build_ast_verification_report_shape(self):
        rep = nix_graph.build_ast_verification_report(
            files_checked=5,
            ast_violations=[],
            eval_invariants_checked=["services.openssh.enable"],
            eval_violations=[],
            eval_source="eval",
            unused_inputs=["old-inp"],
        )
        self.assertEqual(
            set(rep.keys()),
            {"files_checked", "ast_violations", "eval_invariants_checked", "eval_violations", "eval_source", "unused_inputs", "ok"},
        )
        self.assertTrue(rep["ok"])
        bad = nix_graph.build_ast_verification_report(ast_violations=["stateVersion changed"])
        self.assertFalse(bad["ok"])


class FallbackWhenNixUnavailableTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ihc-graph-fallback-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.flake_dir, _ = _write_synthetic_flake(self.tmp)

    def test_flake_graph_falls_back_to_ast_when_nix_missing(self):
        with mock.patch("ihc.nix_graph.subprocess.run", side_effect=FileNotFoundError("nix")):
            fg = nix_graph.flake_graph(self.flake_dir, resolve_systems=True, allow_eval=True, offline=True)
        self.assertEqual(fg.source, "ast-fallback")
        self.assertTrue(fg.error)
        by_kind_name = {(t.kind, t.name) for t in fg.targets}
        self.assertEqual(by_kind_name, {("nixos", "alpha"), ("darwin", "macbook"), ("home-manager", "alice@alpha")})
        hm = next(t for t in fg.targets if t.kind == "home-manager")
        self.assertIn('"alice@alpha"', hm.flake_attr)
        self.assertTrue(hm.build_attr.endswith(".activationPackage"))

    def test_flake_metadata_reads_lock_file_offline_with_follows_and_pins(self):
        (self.flake_dir / "flake.lock").write_text(
            json.dumps({
                "root": "root",
                "nodes": {
                    "root": {"inputs": {"nixpkgs": "nixpkgs", "tool": "tool", "pinned": "pinned"}},
                    "nixpkgs": {"locked": {"type": "github", "owner": "NixOS", "repo": "nixpkgs", "rev": "1" * 40, "lastModified": 1700000000}},
                    "tool": {"inputs": {"nixpkgs": ["nixpkgs"]}, "locked": {"type": "github", "owner": "x", "repo": "tool", "rev": "2" * 40, "lastModified": 1700000000}},
                    "pinned": {"original": {"type": "github", "owner": "x", "repo": "p", "rev": "3" * 40}, "locked": {"type": "github", "owner": "x", "repo": "p", "rev": "3" * 40, "lastModified": 1700000000}},
                },
            })
        )
        meta = nix_graph.flake_metadata(self.flake_dir, allow_cli=False)
        self.assertIsNotNone(meta)
        self.assertEqual(meta.source, "flake-lock")
        self.assertEqual(meta.nodes["tool"].follows, {"nixpkgs": ["nixpkgs"]})
        self.assertTrue(meta.nodes["pinned"].pinned)
        self.assertFalse(meta.nodes["nixpkgs"].pinned)


class RealOfflineNixEvalGraphTests(unittest.TestCase):
    def setUp(self):
        if not shutil.which("nix"):
            self.skipTest("nix not installed")
        nix_graph.clear_eval_cache()
        self.tmp = Path(tempfile.mkdtemp(prefix="ihc-graph-real-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.flake_dir, self.hm_dir = _write_synthetic_flake(self.tmp)

    def test_real_offline_flake_graph_with_systems_and_metadata(self):
        fg = nix_graph.flake_graph(self.flake_dir, resolve_systems=True, allow_eval=True, offline=True)
        self.assertEqual(fg.source, "eval", fg.error)
        self.assertIsNone(fg.error)
        by_key = {(t.kind, t.name): t for t in fg.targets}
        self.assertEqual(by_key[("nixos", "alpha")].system, "x86_64-linux")
        self.assertEqual(by_key[("darwin", "macbook")].system, "aarch64-darwin")
        self.assertEqual(by_key[("home-manager", "alice@alpha")].system, "x86_64-linux")
        self.assertIsNotNone(fg.metadata)
        self.assertEqual(fg.metadata.source, "nix-cli")
        self.assertIn("nixpkgs-claude-code", fg.metadata.root_inputs)

    def test_real_offline_before_after_option_invariant_detection(self):
        attr = f"{self.flake_dir}#nixosConfigurations.alpha"
        opts = ["services.openssh.enable", "system.stateVersion", "networking.firewall.enable"]
        before = nix_graph.eval_options(self.flake_dir, attr, opts, keys_only=["users.users"], offline=True)
        self.assertTrue(before.ok, before.error)
        self.assertIs(before.values["services.openssh.enable"], True)
        self.assertEqual(before.values["system.stateVersion"], "24.05")
        self.assertEqual(before.values["users.users.__keys__"], ["alice"])

        # Mutate imported module `common.nix` (NOT flake.nix!) to break invariant & stateVersion
        _write_synthetic_flake(self.tmp, openssh_enable=False, state_version="25.05")
        after = nix_graph.eval_options(self.flake_dir, attr, opts, keys_only=["users.users"], offline=True, use_cache=False)
        self.assertTrue(after.ok, after.error)
        viols = nix_graph.verify_option_invariants(
            before,
            after,
            invariants=["services.openssh.enable"],
            protected=["system.stateVersion"],
        )
        self.assertEqual(len(viols), 2)
        self.assertTrue(any("services.openssh.enable" in v for v in viols))
        self.assertTrue(any("system.stateVersion" in v for v in viols))

    def test_real_offline_security_probe_expr_and_aesthetics_probe(self):
        val, err = nix_graph.eval_apply(
            self.flake_dir,
            f"{self.flake_dir}#nixosConfigurations.alpha",
            security.PROBE_EXPR,
            offline=True,
        )
        self.assertIsNotNone(val, err)
        self.assertIs(val["firewall_enable"], True)
        self.assertIs(val["sshd_password_auth"], False)
        self.assertEqual(val["nix_trusted_users_beyond_root"], [])

        aes = nix_graph.eval_aesthetics_probe(
            self.flake_dir,
            f'{self.flake_dir}#homeConfigurations."alice@alpha"',
            surface_options={"kitty": ("programs.kitty",), "waybar": ("programs.waybar",)},
            stylix_targets={"kitty": "kitty"},
            offline=True,
        )
        self.assertIsNotNone(aes)
        self.assertIs(aes["stylix_enable"], True)
        self.assertEqual(aes["palette"], {"base00": "1e1e2e", "base05": "cdd6f4"})
        self.assertIs(aes["stylix_targets"]["kitty"], True)
        self.assertIs(aes["enabled_surfaces"]["kitty"], True)
        self.assertIs(aes["enabled_surfaces"]["waybar"], False)


if __name__ == "__main__":
    unittest.main()
