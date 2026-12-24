import json
import plistlib
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ihc import aesthetics, darwin, fleet, nix, prove, store


def _write_plist(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_XML))
    return path


def _step(name: str, exit_code: int = 0, out: str = "", err: str = "", seconds: float = 0.1) -> store.Step:
    return store.Step(name=name, argv=[name], exit=exit_code, out=out, err=err, seconds=seconds)


class DecideModeTests(unittest.TestCase):
    def test_kernel_change_forces_boot(self):
        tmp = Path(tempfile.mkdtemp(prefix="ihc-kernel-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        current, new = tmp / "current", tmp / "new"
        current.mkdir()
        new.mkdir()
        target_a, target_b = tmp / "kernel-a", tmp / "kernel-b"
        target_a.write_text("A")
        target_b.write_text("B")
        (current / "kernel").symlink_to(target_a)
        (new / "kernel").symlink_to(target_b)
        mode, reasons = prove.decide_mode(current, new, {}, [])
        self.assertEqual(mode, "boot")
        self.assertTrue(reasons)

    def test_guarded_unit_restart_forces_boot(self):
        mode, reasons = prove.decide_mode(None, Path("/nonexistent-new"), {"restart": ["audio-daemon.service"]}, ["audio-daemon.service"])
        self.assertEqual(mode, "boot")
        self.assertTrue(any("audio-daemon.service" in r for r in reasons))

    def test_nothing_notable_switches(self):
        mode, reasons = prove.decide_mode(None, Path("/nonexistent-new"), {}, [])
        self.assertEqual(mode, "switch")
        self.assertEqual(reasons, [])

    def test_darwin_guarded_launchd_service_forces_defer_not_boot(self):
        mode, reasons = prove.decide_mode(
            None,
            Path("/nonexistent-new"),
            {"restart": ["org.nixos.nix-daemon"]},
            [],
            platform="darwin",
        )
        self.assertEqual(mode, "defer")
        self.assertTrue(any("org.nixos.nix-daemon" in r for r in reasons))

        mode2, reasons2 = prove.decide_mode(
            None,
            Path("/nonexistent-new"),
            {"stop": ["com.example.custom"]},
            ["com.example.custom"],
            platform="darwin",
        )
        self.assertEqual(mode2, "defer")
        self.assertTrue(any("com.example.custom" in r for r in reasons2))

        mode3, reasons3 = prove.decide_mode(
            None,
            Path("/nonexistent-new"),
            {"restart": ["org.example.harmless"]},
            [],
            platform="darwin",
        )
        self.assertEqual(mode3, "switch")
        self.assertEqual(reasons3, [])


class HealthRegressionsTests(unittest.TestCase):
    def test_new_failed_unit(self):
        regs = prove.health_regressions({"failed_units": []}, {"failed_units": ["foo.service"]})
        self.assertTrue(any("foo.service" in r for r in regs))

    def test_true_to_false_is_a_regression(self):
        regs = prove.health_regressions({"docker.service": True}, {"docker.service": False})
        self.assertTrue(any("docker.service" in r for r in regs))

    def test_false_to_true_is_not_a_regression(self):
        regs = prove.health_regressions({"docker.service": False}, {"docker.service": True})
        self.assertEqual(regs, [])

    def test_unchanged_is_empty(self):
        before = {"failed_units": [], "docker.service": True}
        after = {"failed_units": [], "docker.service": True}
        self.assertEqual(prove.health_regressions(before, after), [])


class VerdictTests(unittest.TestCase):
    def test_summary_failed(self):
        v = prove.Verdict(ok=False, failed_step="build-system", failed_target="system")
        self.assertEqual(v.summary(), "FAILED at build-system (system)")

    def test_summary_ok(self):
        v = prove.Verdict(ok=True, system_path=Path("/a"), hm_path=Path("/b"), mode="switch")
        self.assertEqual(v.summary(), "ok: system built, hm built, mode=switch")

    def test_as_dict_keys(self):
        v = prove.Verdict()
        keys = set(v.as_dict().keys())
        self.assertEqual(
            keys,
            {
                "ok", "failed_step", "failed_target", "system_path", "hm_path", "units",
                "closure_bytes", "mode", "mode_reasons", "notes", "summary",
            },
        )

    def test_multi_host_verdict_summary_and_as_dict_includes_targets(self):
        fd = Path("/tmp/f")
        t1 = fleet.Target("desktop", "nixos", fd, system="x86_64-linux", local=True, capability="activate")
        t2 = fleet.Target("macbook", "darwin", fd, system="aarch64-darwin", local=False, capability="eval")
        v = prove.Verdict(
            ok=True,
            system_path=Path("/nix/store/sys"),
            mode="switch",
            target_verdicts={
                t1.id: prove.TargetVerdict(target=t1, ok=True, proof_level="dry-activate", out_path=Path("/nix/store/sys"), mode="switch"),
                t2.id: prove.TargetVerdict(target=t2, ok=True, proof_level="eval", drv_path="/nix/store/mac.drv"),
            },
        )
        self.assertEqual(v.summary(), "ok: 2/2 targets (1 built, 1 eval), mode=switch")
        d = v.as_dict()
        self.assertIn("targets", d)
        self.assertEqual(set(d["targets"].keys()), {"nixos:desktop", "darwin:macbook"})


class BootShortTests(unittest.TestCase):
    def test_short_when_free_below_twice_need(self):
        facts = {"runtime": {"disk": {"boot": {"free_gib": 1.0}, "boot_need_mib": 1000}}}
        self.assertTrue(prove.boot_short(facts))

    def test_not_short_when_plenty_free(self):
        facts = {"runtime": {"disk": {"boot": {"free_gib": 10.0}, "boot_need_mib": 1000}}}
        self.assertFalse(prove.boot_short(facts))


class StaleLocalInputTests(unittest.TestCase):
    def test_parses_path_input_from_error(self):
        with tempfile.TemporaryDirectory() as d:
            fd = Path(d)
            (fd / "flake.nix").write_text('{ inputs.musnix.url = "path:/home/u/musnix"; outputs = _: {}; }')
            (fd / "flake.lock").write_text(json.dumps({"root": "root", "nodes": {"root": {"inputs": {"musnix": "musnix"}}, "musnix": {"locked": {"type": "path", "path": "/home/u/musnix", "lastModified": 1}}}}))
            cfg = nix.Config("nixos", fd, "h", None, None, True, [], [], "h", "u", fd)
            err = "error: NAR hash mismatch in input 'path:/home/u/musnix?lastModified=1&narHash=sha256-x', expected 'a' but got 'b'"
            self.assertEqual(prove.stale_local_input(err, cfg), "musnix")
            self.assertIsNone(prove.stale_local_input("error: something else", cfg))


class ActivationUnitsTests(unittest.TestCase):
    def test_parses_system_and_hm_activation_output(self):
        text = (
            "stopping the following units: foo.service, bar.socket\n"
            "restarting the following units: audio-daemon.service\n"
            "starting the following units: baz.timer\n"
            "Starting units: bar.service notifier.service\n"
            "Restarting services: idle-daemon.service\n"
        )
        u = prove.units_from_activation(text)
        self.assertEqual(u["stop"], ["foo.service", "bar.socket"])
        self.assertEqual(u["restart"], ["audio-daemon.service", "idle-daemon.service"])
        self.assertIn("baz.timer", u["start"])
        self.assertIn("bar.service", u["start"])

    def test_parses_darwin_activation_output(self):
        text = (
            "reloading service org.nixos.nix-daemon\n"
            "bootstrapping gui/501 /Library/LaunchAgents/org.nixos.ihc.plist\n"
        )
        u = prove.units_from_activation(text, platform="darwin")
        self.assertEqual(u["restart"], ["org.nixos.nix-daemon"])
        self.assertEqual(u["start"], ["org.nixos.ihc"])


class GenericHealthTests(unittest.TestCase):
    def test_active_units_and_ports_regressions(self):
        before = {"failed_units": [], "active_units": ["a.service", "audio-daemon.service"], "listening_ports": ["22", "5432"], "default_route": True, "probe:card": True}
        after = {"failed_units": ["x.service"], "active_units": ["a.service"], "listening_ports": ["22"], "default_route": True, "probe:card": False}
        regs = prove.health_regressions(before, after)
        self.assertTrue(any("x.service" in r for r in regs))
        self.assertTrue(any("audio-daemon.service" in r for r in regs))
        self.assertTrue(any("5432" in r for r in regs))
        self.assertTrue(any("probe:card" in r for r in regs))
        self.assertEqual(prove.health_regressions(before, before), [])

    def test_busy_checks_come_from_host_rules(self):
        facts = {"host_rules": {"busy_checks": {"daw": "true", "never": "false"}}}
        self.assertEqual(prove.busy(facts), ["daw"])
        self.assertEqual(prove.busy({}), [])

    def test_guard_patterns_and_list(self):
        mode, _ = prove.decide_mode(None, Path("/"), {"restart": ["display-manager.service"]}, [], [r"display-manager"])
        self.assertEqual(mode, "boot")
        mode, _ = prove.decide_mode(None, Path("/"), {"restart": ["audio-daemon.service"]}, ["audio-daemon.service"], [])
        self.assertEqual(mode, "boot")
        mode, _ = prove.decide_mode(None, Path("/"), {"restart": ["foo.service"]}, ["audio-daemon.service"], [r"display-manager"])
        self.assertEqual(mode, "switch")


class DryRunParseTests(unittest.TestCase):
    def test_lists_local_builds_by_log_prefix_name(self):
        text = (
            "these 2 derivations will be built:\n"
            "  /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ollama-0.32.15.drv\n"
            "  /nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-python3.13-requests-2.32.3.drv\n"
            "these 3 paths will be fetched (12.00 MiB download, 40.00 MiB unpacked):\n"
            "  /nix/store/cccccccccccccccccccccccccccccccc-glibc-2.40\n"
        )
        self.assertEqual(prove.parse_dry_run(text), ["ollama", "python3.13-requests"])
        self.assertEqual(prove.drv_name("xdg-desktop-portal-hyprland-1.3.9"), "xdg-desktop-portal-hyprland")
        self.assertEqual(prove.drv_name("source"), "source")


class FleetProveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ihc-prove-fleet-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.run_dir = self.tmp / "run"
        self.run_dir.mkdir()
        self.run = store.Run(kind="check", id="test-fleet", dir=self.run_dir)
        self.flake = self.tmp / "flake"
        self.flake.mkdir()
        self.cfg = nix.Config("nixos", self.flake, "desktop", "alice@desktop", None, False, [], [], "desktop", "alice", self.flake)
        self.targets = [
            fleet.Target("desktop", "nixos", self.flake, system="x86_64-linux", local=True, capability="activate"),
            fleet.Target("server", "nixos", self.flake, system="x86_64-linux", local=False, capability="build"),
            fleet.Target("macbook", "darwin", self.flake, system="aarch64-darwin", local=False, capability="eval"),
            fleet.Target("alice@desktop", "home-manager", self.flake, system="x86_64-linux", local=True, capability="activate"),
        ]
        # Attach fleet fields duck-typed before Wave 2 updates nix.Config.
        self.cfg.targets = self.targets  # type: ignore[attr-defined]
        self.cfg.fleet_mode = True  # type: ignore[attr-defined]
        self.cfg.local_system = "x86_64-linux"  # type: ignore[attr-defined]

    def test_fleet_check_builds_native_and_evaluates_cross_os(self):
        built_paths = {}
        for slug in ("nixos-desktop", "nixos-server", "hm-alice_desktop"):
            p = self.tmp / ("built-" + slug)
            p.mkdir()
            built_paths[slug] = p

        seen_steps: list[tuple[str, list[str]]] = []

        def fake_step(name, argv, **kw):
            seen_steps.append((name, list(argv)))
            if name.startswith("eval-"):
                return _step(name, 0, out="/nix/store/00000000000000000000000000000000-%s.drv\n" % name)
            if name.startswith("build-"):
                slug = name[len("build-"):]
                out_idx = argv.index("--out-link") + 1
                out_link = Path(argv[out_idx])
                out_link.symlink_to(built_paths[slug])
                return _step(name, 0)
            return _step(name, 0)

        with mock.patch.object(self.run, "step", side_effect=fake_step), \
             mock.patch.object(nix, "current_system", return_value=None), \
             mock.patch.object(nix, "closure_size", return_value=1024 * 1024), \
             mock.patch.object(prove, "dry_activate", return_value={"restart": ["sshd.service"]}):
            v = prove.check(self.cfg, self.run, {}, target="all", eval_only=False)

        self.assertTrue(v.ok)
        self.assertEqual(set(v.target_verdicts.keys()), {"nixos:desktop", "nixos:server", "darwin:macbook", "hm:alice@desktop"})
        self.assertEqual(v.target_verdicts["nixos:desktop"].proof_level, "dry-activate")
        self.assertEqual(v.target_verdicts["nixos:server"].proof_level, "build")
        self.assertEqual(v.target_verdicts["darwin:macbook"].proof_level, "eval")
        self.assertIn("cross-system: aarch64-darwin on x86_64-linux", v.target_verdicts["darwin:macbook"].notes[0])
        self.assertEqual(v.target_verdicts["hm:alice@desktop"].proof_level, "build")

        # Out-links: local targets keep system/hm, remote native target uses targets/<slug>.
        self.assertTrue((self.run_dir / "system").is_symlink())
        self.assertTrue((self.run_dir / "hm").is_symlink())
        self.assertTrue((self.run_dir / "targets" / "nixos-server").is_symlink())
        # Cross-OS darwin target was evaluated, never built.
        step_names = [n for n, _ in seen_steps]
        self.assertIn("eval-darwin-macbook", step_names)
        self.assertNotIn("build-darwin-macbook", step_names)
        # Local Verdict fields still populated.
        self.assertEqual(v.system_path, built_paths["nixos-desktop"].resolve())
        self.assertEqual(v.hm_path, built_paths["hm-alice_desktop"].resolve())
        self.assertEqual(v.mode, "switch")

    def test_fleet_check_attributes_failure_to_exact_host_and_stops_before_builds(self):
        seen_steps: list[str] = []

        def fake_step(name, argv, **kw):
            seen_steps.append(name)
            if name == "eval-darwin-macbook":
                return _step(name, 1, err="error: attribute 'brokenPkg' missing")
            return _step(name, 0, out="/nix/store/00000000000000000000000000000000-ok.drv\n")

        with mock.patch.object(self.run, "step", side_effect=fake_step):
            v = prove.check(self.cfg, self.run, {}, target="all", eval_only=False)

        self.assertFalse(v.ok)
        self.assertEqual(v.failed_step, "eval-darwin-macbook")
        self.assertEqual(v.failed_target, "darwin:macbook")
        self.assertFalse(v.target_verdicts["darwin:macbook"].ok)
        # Fast-fail: no build steps started after darwin eval failed.
        self.assertFalse(any(n.startswith("build-") for n in seen_steps))

    def test_fleet_local_builds_skips_eval_only_cross_system_targets(self):
        seen_steps: list[str] = []

        def fake_step(name, argv, **kw):
            seen_steps.append(name)
            return _step(name, 0, err="/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo-1.0.drv\n")

        with mock.patch.object(self.run, "step", side_effect=fake_step):
            names = prove.fleet_local_builds(self.cfg, self.run)

        self.assertEqual(names, ["foo"])
        self.assertIn("dry-run-nixos-desktop", seen_steps)
        self.assertIn("dry-run-nixos-server", seen_steps)
        self.assertNotIn("dry-run-darwin-macbook", seen_steps)


class DarwinProveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ihc-prove-darwin-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.run_dir = self.tmp / "run"
        self.run_dir.mkdir()
        self.run = store.Run(kind="switch", id="test-darwin", dir=self.run_dir)
        self.flake = self.tmp / "flake"
        self.flake.mkdir()
        self.cfg = nix.Config("darwin", self.flake, "macbook", "alice@macbook", None, False, [], [], "macbook", "alice", self.flake)

    def test_darwin_health_snapshot_uses_launchd_lsof_route_never_systemd(self):
        with mock.patch.object(prove, "_probe", side_effect=AssertionError("must not call systemctl/ss/ip on darwin")), \
             mock.patch.object(darwin, "launchd_snapshot", side_effect=[
                 {"active": ["org.nixos.nix-daemon"], "failed": [], "loaded": ["org.nixos.nix-daemon"]},
                 {"active": ["org.nixos.ihc"], "failed": ["org.example.bad"], "loaded": ["org.nixos.ihc", "org.example.bad"]},
             ]), \
             mock.patch.object(darwin, "listening_ports_darwin", return_value={"22", "8080"}), \
             mock.patch.object(darwin, "default_route_darwin", return_value=True):
            snap = prove.health_snapshot(self.cfg, {})

        self.assertEqual(snap["active_units"], ["org.nixos.nix-daemon"])
        self.assertEqual(snap["failed_units"], [])
        self.assertEqual(snap["active_user_units"], ["org.nixos.ihc"])
        self.assertEqual(snap["failed_user_units"], ["org.example.bad"])
        self.assertEqual(snap["listening_ports"], ["22", "8080"])
        self.assertTrue(snap["default_route"])

    def test_darwin_dry_activate_diffs_launchd_plists_and_defers_guarded(self):
        cur_gen = self.tmp / "cur-gen"
        new_gen = self.tmp / "new-gen"
        _write_plist(
            cur_gen / "Library/LaunchDaemons/org.nixos.nix-daemon.plist",
            {"Label": "org.nixos.nix-daemon", "Program": "/nix/store/v1/bin/nix-daemon"},
        )
        _write_plist(
            new_gen / "Library/LaunchDaemons/org.nixos.nix-daemon.plist",
            {"Label": "org.nixos.nix-daemon", "Program": "/nix/store/v2/bin/nix-daemon"},
        )
        units = prove.dry_activate(self.cfg, self.run, new_gen, current=cur_gen)
        self.assertEqual(units, {"restart": ["org.nixos.nix-daemon"]})
        mode, reasons = prove.decide_mode(cur_gen, new_gen, units, [], platform="darwin")
        self.assertEqual(mode, "defer")
        self.assertTrue(any("org.nixos.nix-daemon" in r for r in reasons))

    def test_darwin_switch_refuses_defer_and_boot_modes(self):
        new_gen = self.tmp / "new-gen"
        new_gen.mkdir()
        with mock.patch.object(self.run, "step", side_effect=AssertionError("must not run steps when deferred")):
            self.assertFalse(prove.switch_system(self.cfg, self.run, new_gen, "defer"))
            self.assertFalse(prove.switch_system(self.cfg, self.run, new_gen, "boot"))
        self.assertTrue(any("deferred" in n for n in self.run.notes))

    def test_darwin_switch_and_rollback_support_modern_and_legacy_activate_user(self):
        new_gen = self.tmp / "new-gen"
        new_gen.mkdir()
        (new_gen / "activate").write_text("#!/bin/sh\n")
        (new_gen / "activate-user").write_text("#!/bin/sh\n")

        calls: list[tuple[str, list[str], bool]] = []

        def fake_step(name, argv, **kw):
            calls.append((name, list(argv), bool(kw.get("sudo", False))))
            return _step(name, 0)

        prof = self.tmp / "profiles" / "system"
        prof.parent.mkdir(parents=True)
        prof.symlink_to(new_gen)

        with mock.patch.object(self.run, "step", side_effect=fake_step), \
             mock.patch.object(nix.Config, "system_profile", new_callable=mock.PropertyMock, return_value=prof):
            self.assertTrue(prove.switch_system(self.cfg, self.run, new_gen, "switch"))
            self.assertTrue(prove.rollback_system(self.cfg, self.run))

        self.assertEqual([c[0] for c in calls], [
            "set-system-profile",
            "darwin-activate-user",
            "darwin-activate",
            "rollback-profile",
            "rollback-activate-user",
            "rollback-activate",
        ])
        # activate-user runs non-sudo; set-system-profile, activate, rollback-profile, rollback-activate use sudo.
        self.assertEqual([c[2] for c in calls], [True, False, True, True, False, True])
        # Zero switch-to-configuration or systemctl calls.
        all_argv = [arg for _, argv, _ in calls for arg in argv]
        self.assertFalse(any("switch-to-configuration" in a or "systemctl" in a for a in all_argv))

    def test_darwin_switch_evidence_uses_launchctl_and_unified_log_never_systemd(self):
        calls: list[tuple[str, list[str], bool]] = []

        def fake_step(name, argv, **kw):
            calls.append((name, list(argv), bool(kw.get("sudo", False))))
            return _step(name, 0, out="state = running\n")

        with mock.patch.object(self.run, "step", side_effect=fake_step), \
             mock.patch.object(prove, "_probe", side_effect=AssertionError("must not call systemctl/journalctl")), \
             mock.patch.object(darwin, "launchd_snapshot", return_value={"active": ["org.nixos.nix-daemon"], "failed": ["org.example.crash"], "loaded": []}), \
             mock.patch.object(darwin, "listening_ports_darwin", return_value={"22"}), \
             mock.patch.object(darwin, "default_route_darwin", return_value=True), \
             mock.patch.object(darwin, "logs_since_darwin", return_value=(0, "2026-12-24 warn sample")), \
             mock.patch.object(aesthetics, "report", return_value={}):
            ev_path = prove.switch_evidence(
                self.cfg,
                self.run,
                {},
                "system",
                "2026-12-24 03:00:00",
                1700000000.0,
                "reloading service org.nixos.nix-daemon\n",
                {"failed_units": [], "active_units": ["org.nixos.nix-daemon"], "listening_ports": ["22"], "default_route": True},
            )

        text = ev_path.read_text()
        self.assertIn("failed launchd services now (system)", text)
        self.assertIn("org.example.crash", text)
        self.assertIn("macOS unified log since activation", text)
        self.assertIn("2026-12-24 warn sample", text)
        self.assertIn("org.nixos.nix-daemon", text)
        argvs = [argv for _, argv, _ in calls]
        self.assertIn(["launchctl", "print", "system/org.nixos.nix-daemon"], argvs)
        self.assertIn(["launchctl", "print", "system/org.example.crash"], argvs)
        self.assertFalse(any("systemctl" in a or "journalctl" in a for argv in argvs for a in argv))


if __name__ == "__main__":
    unittest.main()
