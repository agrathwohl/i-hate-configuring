import ast
import json
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from ihc import fleet, store

FLEET_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "fleet"


class TargetModelTests(unittest.TestCase):
    def test_attr_paths_and_quoting(self):
        fd = Path("/tmp/flake")
        t_nixos = fleet.Target("desktop", "nixos", fd, system="x86_64-linux", local=True, capability="activate")
        t_darwin = fleet.Target("mac.studio", "darwin", fd, system="aarch64-darwin", local=False, capability="eval")
        t_hm = fleet.Target("alice@desktop", "home-manager", fd, system="x86_64-linux", local=True, capability="activate")
        t_kw = fleet.Target("let", "nixos", fd)

        self.assertEqual(t_nixos.id, "nixos:desktop")
        self.assertEqual(t_nixos.config_attr, "/tmp/flake#nixosConfigurations.desktop")
        self.assertEqual(t_nixos.build_attr, "/tmp/flake#nixosConfigurations.desktop.config.system.build.toplevel")
        self.assertTrue(t_nixos.is_system and t_nixos.buildable and t_nixos.activatable)

        self.assertEqual(t_darwin.id, "darwin:mac.studio")
        self.assertEqual(t_darwin.config_attr, '/tmp/flake#darwinConfigurations."mac.studio"')
        self.assertEqual(t_darwin.build_attr, '/tmp/flake#darwinConfigurations."mac.studio".system')
        self.assertTrue(t_darwin.is_system and not t_darwin.buildable and not t_darwin.activatable)

        self.assertEqual(t_hm.id, "hm:alice@desktop")
        self.assertEqual(t_hm.slug, "hm-alice_desktop")
        self.assertEqual(t_hm.build_attr, '/tmp/flake#homeConfigurations."alice@desktop".activationPackage')
        self.assertTrue(t_hm.is_hm)

        # Nix keyword must be quoted.
        self.assertEqual(t_kw.quoted_name, '"let"')

    def test_with_flake_dir_remaps_in_repo_docs_only(self):
        with tempfile.TemporaryDirectory(prefix="ihc-remap-") as d:
            root = Path(d)
            repo = root / "repo"
            wt = root / "wt"
            ext = root / "external-docs"
            (repo / "docs").mkdir(parents=True)
            wt.mkdir()
            ext.mkdir()

            t_in = fleet.Target("desktop", "nixos", repo, docs_dir=repo / "docs")
            t_out = fleet.Target("desktop", "nixos", repo, docs_dir=ext)

            self.assertEqual(t_in.with_flake_dir(wt).flake_dir, wt)
            self.assertEqual(t_in.with_flake_dir(wt).docs_dir, wt / "docs")
            self.assertEqual(t_out.with_flake_dir(wt).docs_dir, ext)


class SystemAndCapabilityTests(unittest.TestCase):
    def test_local_system_maps_platform_and_env_override(self):
        with mock.patch.dict(os.environ, {"IHC_LOCAL_SYSTEM": "aarch64-darwin"}, clear=False):
            self.assertEqual(fleet.local_system(), "aarch64-darwin")

        with mock.patch.dict(os.environ, {"IHC_LOCAL_SYSTEM": ""}, clear=False), \
             mock.patch.object(fleet._platform, "system", return_value="Darwin"), \
             mock.patch.object(fleet._platform, "machine", return_value="arm64"):
            self.assertEqual(fleet.local_system(), "aarch64-darwin")

        with mock.patch.dict(os.environ, {"IHC_LOCAL_SYSTEM": ""}, clear=False), \
             mock.patch.object(fleet._platform, "system", return_value="Linux"), \
             mock.patch.object(fleet._platform, "machine", return_value="x86_64"):
            self.assertEqual(fleet.local_system(), "x86_64-linux")

    def test_extra_platforms_from_env_and_nix_config(self):
        with mock.patch.dict(os.environ, {"IHC_EXTRA_PLATFORMS": "aarch64-linux, x86_64-darwin"}, clear=False):
            self.assertEqual(fleet.extra_platforms(), ("aarch64-linux", "x86_64-darwin"))

        env_clean = {k: v for k, v in os.environ.items() if k != "IHC_EXTRA_PLATFORMS"}
        cp = subprocess.CompletedProcess(["nix"], 0, "aarch64-linux i686-linux\n", "")
        with mock.patch.dict(os.environ, env_clean, clear=True), \
             mock.patch.object(subprocess, "run", return_value=cp):
            self.assertEqual(fleet.extra_platforms(), ("aarch64-linux", "i686-linux"))

    def test_capability_matrix(self):
        self.assertEqual(
            fleet.resolve_capability(local=True, target_system="x86_64-linux", host_system="x86_64-linux"),
            "activate",
        )
        self.assertEqual(
            fleet.resolve_capability(local=False, target_system="x86_64-linux", host_system="x86_64-linux"),
            "build",
        )
        self.assertEqual(
            fleet.resolve_capability(local=False, target_system="aarch64-darwin", host_system="x86_64-linux"),
            "eval",
        )
        self.assertEqual(
            fleet.resolve_capability(local=False, target_system="x86_64-linux", host_system="aarch64-darwin"),
            "eval",
        )
        self.assertEqual(
            fleet.resolve_capability(
                local=False,
                target_system="aarch64-linux",
                host_system="x86_64-linux",
                extra_sys=("aarch64-linux",),
            ),
            "build",
        )
        self.assertEqual(
            fleet.resolve_capability(
                local=True,
                target_system="x86_64-linux",
                host_system="x86_64-linux",
                eval_only=True,
            ),
            "eval",
        )


class FleetDiscoveryAndSelectionTests(unittest.TestCase):
    def test_static_discovery_on_fleet_fixture(self):
        targets = fleet.discover_fleet(
            FLEET_FIXTURE,
            platform="nixos",
            hostname="desktop",
            user="alice",
            use_eval=False,
            host_system="x86_64-linux",
            extra_sys=(),
        )
        ids = {t.id for t in targets}
        self.assertEqual(
            ids,
            {
                "nixos:desktop",
                "nixos:pi",
                "nixos:iso",
                "darwin:macbook",
                "hm:alice@desktop",
                "hm:alice@macbook",
                "hm:bob",
            },
        )
        by_id = {t.id: t for t in targets}
        self.assertTrue(by_id["nixos:desktop"].local)
        self.assertEqual(by_id["nixos:desktop"].capability, "activate")
        self.assertTrue(by_id["hm:alice@desktop"].local)
        self.assertEqual(by_id["hm:alice@desktop"].capability, "activate")
        self.assertFalse(by_id["darwin:macbook"].local)

    def test_commented_out_configurations_are_not_discovered(self):
        with tempfile.TemporaryDirectory(prefix="ihc-fleet-comments-") as d:
            tmp = Path(d)
            (tmp / "flake.nix").write_text(
                "{\n"
                "  outputs = { self }: {\n"
                "    # nixosConfigurations.ghost = {};\n"
                "    /* darwinConfigurations.phantom = {}; */\n"
                "  };\n"
                "}\n"
            )
            targets = fleet.discover_fleet(
                tmp,
                platform="nixos",
                hostname="desktop",
                user="alice",
                use_eval=False,
                host_system="x86_64-linux",
                extra_sys=(),
            )
            self.assertEqual(targets, [])

    @unittest.skipUnless(shutil.which("nix"), "nix CLI not installed")
    def test_real_offline_nix_eval_discovers_systems_and_evaluates_all_targets(self):
        with tempfile.TemporaryDirectory(prefix="ihc-fleet-eval-") as d:
            tmp = Path(d)
            shutil.copy(FLEET_FIXTURE / "flake.nix", tmp / "flake.nix")
            shutil.copy(FLEET_FIXTURE / "flake.lock", tmp / "flake.lock")
            targets = fleet.discover_fleet(
                tmp,
                platform="nixos",
                hostname="desktop",
                user="alice",
                nix_args=("--offline",),
                use_eval=True,
                resolve_systems=True,
                host_system="x86_64-linux",
                extra_sys=(),
            )
            by_id = {t.id: t for t in targets}
            self.assertEqual(by_id["nixos:desktop"].system, "x86_64-linux")
            self.assertEqual(by_id["nixos:desktop"].capability, "activate")
            self.assertEqual(by_id["nixos:pi"].system, "aarch64-linux")
            self.assertEqual(by_id["nixos:pi"].capability, "eval")
            self.assertEqual(by_id["nixos:iso"].system, "x86_64-linux")
            self.assertEqual(by_id["nixos:iso"].capability, "build")
            self.assertEqual(by_id["darwin:macbook"].system, "aarch64-darwin")
            self.assertEqual(by_id["darwin:macbook"].capability, "eval")
            self.assertEqual(by_id["hm:alice@desktop"].system, "x86_64-linux")
            self.assertEqual(by_id["hm:alice@desktop"].capability, "activate")
            self.assertEqual(by_id["hm:alice@macbook"].system, "aarch64-darwin")
            self.assertEqual(by_id["hm:alice@macbook"].capability, "eval")
            self.assertEqual(by_id["hm:bob"].system, "x86_64-linux")
            self.assertEqual(by_id["hm:bob"].capability, "build")

            # Real offline `.drvPath` evaluation works for EVERY target, including cross-OS darwin & quoted HM!
            for t in targets:
                proc = subprocess.run(
                    ["nix", "eval", "--offline", "--no-write-lock-file", "--raw", t.build_attr + ".drvPath"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(proc.returncode, 0, "%s eval failed: %s" % (t.id, proc.stderr))
                self.assertTrue(proc.stdout.strip().endswith(".drv"), proc.stdout)

    def test_darwin_host_capabilities_invert_linux_and_darwin(self):
        fake_graph = types.SimpleNamespace(
            targets=[
                types.SimpleNamespace(name="desktop", kind="nixos", flake_attr="", build_attr="", system="x86_64-linux"),
                types.SimpleNamespace(name="macbook", kind="darwin", flake_attr="", build_attr="", system="aarch64-darwin"),
                types.SimpleNamespace(name="alice@macbook", kind="home-manager", flake_attr="", build_attr="", system="aarch64-darwin"),
            ]
        )
        fake_mod = types.SimpleNamespace(flake_graph=mock.Mock(return_value=fake_graph))
        with mock.patch.dict("sys.modules", {"ihc.nix_graph": fake_mod}):
            targets = fleet.discover_fleet(
                FLEET_FIXTURE,
                platform="darwin",
                hostname="macbook",
                user="alice",
                host_system="aarch64-darwin",
                extra_sys=(),
            )
        by_id = {t.id: t for t in targets}
        self.assertEqual(by_id["darwin:macbook"].capability, "activate")
        self.assertTrue(by_id["darwin:macbook"].local)
        self.assertEqual(by_id["hm:alice@macbook"].capability, "activate")
        self.assertEqual(by_id["nixos:desktop"].capability, "eval")
        self.assertFalse(by_id["nixos:desktop"].local)

    def test_manifest_exclude_tags_and_eval_only(self):
        with tempfile.TemporaryDirectory(prefix="ihc-fleet-mf-") as d:
            tmp = Path(d)
            shutil.copy(FLEET_FIXTURE / "flake.nix", tmp / "flake.nix")
            shutil.copy(FLEET_FIXTURE / "flake.lock", tmp / "flake.lock")
            (tmp / "ihc-fleet.json").write_text(json.dumps({
                "default_fleet": True,
                "exclude": ["nixos:iso"],
                "hosts": {
                    "nixos:desktop": {"system": "x86_64-linux", "eval_only": True, "tags": ["workstation"]},
                    "darwin:macbook": {"system": "aarch64-darwin", "tags": ["laptop", "macos"]},
                },
            }))
            mf = fleet.load_fleet_manifest(tmp)
            self.assertTrue(mf["default_fleet"])
            targets = fleet.discover_fleet(
                tmp,
                platform="nixos",
                hostname="desktop",
                user="alice",
                use_eval=False,
                host_system="x86_64-linux",
                extra_sys=(),
                manifest=mf,
            )
            by_id = {t.id: t for t in targets}
            self.assertNotIn("nixos:iso", by_id)
            self.assertEqual(by_id["nixos:desktop"].capability, "eval")
            self.assertEqual(by_id["nixos:desktop"].tags, ("workstation",))
            self.assertEqual(by_id["darwin:macbook"].tags, ("laptop", "macos"))

            # Manifest default_fleet activates fleet selection when fleet=None.
            sel, is_fleet = fleet.select_targets(targets, manifest=mf, env={})
            self.assertTrue(is_fleet)
            self.assertEqual(len(sel), len(targets))

    def test_select_targets_default_local_vs_fleet_vs_selectors(self):
        fd = Path("/tmp/f")
        all_t = [
            fleet.Target("desktop", "nixos", fd, system="x86_64-linux", local=True, capability="activate", tags=("linux",)),
            fleet.Target("pi", "nixos", fd, system="aarch64-linux", local=False, capability="eval", tags=("arm", "linux")),
            fleet.Target("macbook", "darwin", fd, system="aarch64-darwin", local=False, capability="eval", tags=("laptop",)),
            fleet.Target("alice@desktop", "home-manager", fd, system="x86_64-linux", local=True, capability="activate"),
            fleet.Target("alice@macbook", "home-manager", fd, system="aarch64-darwin", local=False, capability="eval"),
        ]

        # Default mode: local targets only, fleet_mode=False.
        sel, is_fleet = fleet.select_targets(all_t, local_platform="nixos", hostname="desktop", user="alice", env={})
        self.assertFalse(is_fleet)
        self.assertEqual([t.id for t in sel], ["nixos:desktop", "hm:alice@desktop"])

        # Default mode with target_filter="system" or "hm".
        sel_sys, _ = fleet.select_targets(all_t, target_filter="system", local_platform="nixos", hostname="desktop", user="alice", env={})
        self.assertEqual([t.id for t in sel_sys], ["nixos:desktop"])
        sel_hm, _ = fleet.select_targets(all_t, target_filter="hm", local_platform="nixos", hostname="desktop", user="alice", env={})
        self.assertEqual([t.id for t in sel_hm], ["hm:alice@desktop"])

        # --fleet / IHC_FLEET=1 selects all.
        sel_all, is_fleet = fleet.select_targets(all_t, fleet=True, env={})
        self.assertTrue(is_fleet)
        self.assertEqual(len(sel_all), 5)
        sel_env, is_fleet = fleet.select_targets(all_t, env={"IHC_FLEET": "1"})
        self.assertTrue(is_fleet)
        self.assertEqual(len(sel_env), 5)

        # --hosts by name, id, kind:, tag:, glob.
        sel_hosts, is_fleet = fleet.select_targets(all_t, hosts="desktop,darwin:macbook", env={})
        self.assertTrue(is_fleet)
        self.assertEqual([t.id for t in sel_hosts], ["nixos:desktop", "darwin:macbook"])

        sel_kind, _ = fleet.select_targets(all_t, hosts=["kind:hm"], env={})
        self.assertEqual([t.id for t in sel_kind], ["hm:alice@desktop", "hm:alice@macbook"])

        sel_tag, _ = fleet.select_targets(all_t, hosts="tag:arm", env={})
        self.assertEqual([t.id for t in sel_tag], ["nixos:pi"])

        sel_glob, _ = fleet.select_targets(all_t, env={"IHC_HOSTS": "alice@*"})
        self.assertEqual([t.id for t in sel_glob], ["hm:alice@desktop", "hm:alice@macbook"])

        # Unknown selector raises FleetSelectionError naming available targets.
        with self.assertRaises(fleet.FleetSelectionError) as ctx:
            fleet.select_targets(all_t, hosts="nonexistent", env={})
        self.assertIn("darwin:macbook", str(ctx.exception))

    def test_select_targets_default_fallback_when_hostname_does_not_match(self):
        fd = Path("/tmp/f")
        all_t = [
            fleet.Target("alpha", "nixos", fd, system="x86_64-linux", local=False, capability="build"),
            fleet.Target("beta", "nixos", fd, system="x86_64-linux", local=False, capability="build"),
            fleet.Target("bob", "home-manager", fd, system="x86_64-linux", local=False, capability="build"),
        ]
        sel, is_fleet = fleet.select_targets(
            all_t,
            local_platform="nixos",
            hostname="unknown-host",
            user="alice",
            env={},
            host_system="x86_64-linux",
            extra_sys=(),
        )
        self.assertFalse(is_fleet)
        self.assertEqual([t.id for t in sel], ["nixos:alpha", "hm:bob"])
        self.assertTrue(all(t.local and t.capability == "activate" for t in sel))

    def test_select_targets_fallback_preserves_manifest_eval_only(self):
        fd = Path("/tmp/f")
        mf = {
            "default_fleet": False,
            "exclude": [],
            "hosts": {
                "nixos:alpha": {"eval_only": True},
                "hm:bob": {"eval_only": True},
            },
        }
        all_t = [
            fleet.Target("alpha", "nixos", fd, system="x86_64-linux", local=False, capability="eval"),
            fleet.Target("bob", "home-manager", fd, system="x86_64-linux", local=False, capability="eval"),
        ]
        # With explicit manifest
        sel, is_fleet = fleet.select_targets(
            all_t,
            local_platform="nixos",
            hostname="unknown-host",
            user="alice",
            manifest=mf,
            env={},
            host_system="x86_64-linux",
            extra_sys=(),
        )
        self.assertFalse(is_fleet)
        self.assertEqual([t.id for t in sel], ["nixos:alpha", "hm:bob"])
        self.assertTrue(all(t.local and t.capability == "eval" for t in sel))

        # Even without manifest passed to select_targets, discovery-forced eval is preserved.
        sel2, _ = fleet.select_targets(
            all_t,
            local_platform="nixos",
            hostname="unknown-host",
            user="alice",
            manifest=None,
            env={},
            host_system="x86_64-linux",
            extra_sys=(),
        )
        self.assertTrue(all(t.local and t.capability == "eval" for t in sel2))

        # Also when manifest sets eval_only on targets whose capability was "build" before selection.
        all_build = [
            fleet.Target("alpha", "nixos", fd, system="x86_64-linux", local=False, capability="build"),
            fleet.Target("bob", "home-manager", fd, system="x86_64-linux", local=False, capability="build"),
        ]
        sel3, _ = fleet.select_targets(
            all_build,
            local_platform="nixos",
            hostname="unknown-host",
            user="alice",
            manifest=mf,
            env={},
            host_system="x86_64-linux",
            extra_sys=(),
        )
        self.assertTrue(all(t.local and t.capability == "eval" for t in sel3))

    def test_format_target_summary(self):
        fd = Path("/tmp/f")
        s = fleet.format_target_summary([
            fleet.Target("desktop", "nixos", fd, system="x86_64-linux", local=True, capability="activate"),
            fleet.Target("macbook", "darwin", fd, system="aarch64-darwin", local=False, capability="eval"),
        ])
        self.assertIn("2 target(s)", s)
        self.assertIn("nixos:desktop(activate,x86_64-linux)", s)
        self.assertIn("darwin:macbook(eval,aarch64-darwin)", s)

    def test_fleet_module_never_imports_nix(self):
        tree = ast.parse(Path(fleet.__file__).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.module in ("nix", "ihc.nix"):
                    self.fail("fleet.py must not import nix.py")
                for alias in node.names:
                    self.assertNotEqual(alias.name, "nix")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "ihc.nix")


class StoreFleetPruneTests(unittest.TestCase):
    def test_prune_runs_drops_fleet_target_outlinks_and_handles_subdirs(self):
        with tempfile.TemporaryDirectory(prefix="ihc-prune-fleet-") as d:
            runs = Path(d) / "runs"
            with mock.patch.object(store, "RUNS_DIR", runs), \
                 mock.patch.object(store, "STATE_DIR", Path(d)), \
                 mock.patch.object(store, "PENDING_DIR", Path(d) / "p"):
                for i in range(5):
                    r = runs / ("2026-0%d-run" % i)
                    (r / "targets").mkdir(parents=True)
                    (r / "report.md").write_text("ok")
                    (r / "system").symlink_to("/nix/store/fake-sys-%d" % i)
                    (r / "targets" / "nixos-pi").symlink_to("/nix/store/fake-pi-%d" % i)
                    (r / "target-hm-bob").symlink_to("/nix/store/fake-bob-%d" % i)
                # Keep 3 runs total, keep outlinks for newest 2.
                store.prune_runs(keep=3, keep_outlinks=2)
                remaining = sorted(p.name for p in runs.iterdir())
                self.assertEqual(remaining, ["2026-02-run", "2026-03-run", "2026-04-run"])
                # 2026-02-run keeps report.md, loses all out-links and empty targets/ dir.
                mid = runs / "2026-02-run"
                self.assertTrue((mid / "report.md").exists())
                self.assertFalse((mid / "system").exists())
                self.assertFalse((mid / "target-hm-bob").exists())
                self.assertFalse((mid / "targets").exists())
                # Newest 2 keep their fleet out-links.
                self.assertTrue((runs / "2026-03-run" / "targets" / "nixos-pi").is_symlink())
                self.assertTrue((runs / "2026-04-run" / "targets" / "nixos-pi").is_symlink())


if __name__ == "__main__":
    unittest.main()
