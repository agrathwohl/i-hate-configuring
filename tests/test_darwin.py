import ast
import plistlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ihc import darwin, notify


def _write_plist(path: Path, data: dict, *, binary: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fmt = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
    path.write_bytes(plistlib.dumps(data, fmt=fmt))
    return path


class DarwinPathsAndInfoTests(unittest.TestCase):
    def test_current_system_prefers_current_link_then_profile(self):
        with tempfile.TemporaryDirectory(prefix="ihc-darwin-sys-") as d:
            root = Path(d)
            gen1 = root / "store-gen1"
            gen2 = root / "store-gen2"
            gen1.mkdir()
            gen2.mkdir()
            cur = root / "current-system"
            prof = root / "system-profile"
            prof.symlink_to(gen1)
            self.assertEqual(darwin.current_system(cur, prof), gen1.resolve())
            cur.symlink_to(gen2)
            self.assertEqual(darwin.current_system(cur, prof), gen2.resolve())
            self.assertIsNone(darwin.current_system(root / "missing1", root / "missing2"))

    def test_darwin_version_reads_generation_file(self):
        with tempfile.TemporaryDirectory(prefix="ihc-darwin-ver-") as d:
            gen = Path(d)
            self.assertIsNone(darwin.darwin_version(gen))
            (gen / "darwin-version").write_text("\n25.05.20250401.abcdef1\n")
            self.assertEqual(darwin.darwin_version(gen), "25.05.20250401.abcdef1")

    def test_parse_sw_vers_and_macos_version(self):
        sample = "ProductName:\t\tmacOS\nProductVersion:\t\t15.3.1\nBuildVersion:\t\t24D70\n"
        self.assertEqual(
            darwin.parse_sw_vers(sample),
            {"name": "macOS", "version": "15.3.1", "build": "24D70"},
        )
        cp = subprocess.CompletedProcess(["sw_vers"], 0, sample, "")
        with mock.patch.object(darwin, "_probe", return_value=cp):
            self.assertEqual(darwin.macos_version()["version"], "15.3.1")
        with mock.patch.object(darwin, "_probe", return_value=None):
            self.assertEqual(darwin.macos_version(), {})

    def test_parse_boottime_and_uptime(self):
        self.assertEqual(
            darwin.parse_boottime("{ sec = 1700000000, usec = 123456 } Tue Nov 14", now=1700003600),
            3600,
        )
        self.assertIsNone(darwin.parse_boottime("invalid"))
        cp = subprocess.CompletedProcess(["sysctl"], 0, "{ sec = 1000, usec = 0 }\n", "")
        with mock.patch.object(darwin, "_probe", return_value=cp):
            self.assertEqual(darwin.uptime_seconds(now=1500), 500)

    def test_hardware_darwin_uses_sysctl_and_never_crashes_without_proc(self):
        responses = {
            ("sysctl", "-n", "machdep.cpu.brand_string"): "Apple M3 Max\n",
            ("sysctl", "-n", "hw.logicalcpu"): "16\n",
            ("sysctl", "-n", "hw.memsize"): str(64 * 2**30) + "\n",
            ("sysctl", "-n", "kern.boottime"): "{ sec = 1000, usec = 0 }\n",
            ("sw_vers",): "ProductName: macOS\nProductVersion: 15.3\nBuildVersion: 24D60\n",
            ("system_profiler", "SPDisplaysDataType"): "Graphics/Displays:\n  Apple M3 Max:\n    Chipset Model: Apple M3 Max\n",
        }

        def fake_probe(argv, timeout=30.0):
            key = tuple(argv)
            if key in responses:
                return subprocess.CompletedProcess(argv, 0, responses[key], "")
            return None

        with mock.patch.object(darwin, "_probe", side_effect=fake_probe), \
             mock.patch.object(shutil, "which", return_value="/usr/sbin/system_profiler"):
            hw = darwin.hardware_darwin()
        self.assertEqual(hw["cpu"], "Apple M3 Max")
        self.assertEqual(hw["cpu_threads"], 16)
        self.assertEqual(hw["mem_gib"], 64)
        self.assertEqual(hw["macos_version"], "15.3")
        self.assertEqual(hw["macos_build"], "24D60")
        self.assertEqual(hw["gpu"], "Apple M3 Max")
        self.assertIn("kernel_running", hw)
        self.assertIsInstance(hw["uptime_seconds"], int)

        # Even with every macOS binary absent, hardware_darwin returns cleanly.
        with mock.patch.object(darwin, "_probe", return_value=None), \
             mock.patch.object(shutil, "which", return_value=None):
            minimal = darwin.hardware_darwin()
        self.assertIn("kernel_running", minimal)
        self.assertEqual(minimal["sound_cards"], [])


class LaunchdPlistDiffTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ihc-plists-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_detects_start_stop_restart_and_ignores_key_order_only_changes(self):
        old_gen = self.tmp / "old"
        new_gen = self.tmp / "new"

        # Unchanged daemon (different XML formatting/key order, same semantic plist)
        _write_plist(
            old_gen / "Library/LaunchDaemons/org.nixos.nix-daemon.plist",
            {"Label": "org.nixos.nix-daemon", "Program": "/nix/store/aaa/bin/nix-daemon", "KeepAlive": True},
        )
        _write_plist(
            new_gen / "Library/LaunchDaemons/org.nixos.nix-daemon.plist",
            {"KeepAlive": True, "Program": "/nix/store/aaa/bin/nix-daemon", "Label": "org.nixos.nix-daemon"},
            binary=True,  # binary vs XML with identical content -> no restart!
        )

        # Modified daemon -> restart
        _write_plist(
            old_gen / "Library/LaunchDaemons/org.postgresql.postgres.plist",
            {"Label": "org.postgresql.postgres", "ProgramArguments": ["/nix/store/pg-16/bin/postgres"]},
        )
        _write_plist(
            new_gen / "Library/LaunchDaemons/org.postgresql.postgres.plist",
            {"Label": "org.postgresql.postgres", "ProgramArguments": ["/nix/store/pg-17/bin/postgres"]},
        )

        # Removed agent -> stop
        _write_plist(
            old_gen / "Library/LaunchAgents/org.nixos.old-agent.plist",
            {"Label": "org.nixos.old-agent", "Program": "/nix/store/old/bin/a"},
        )

        # Added agent -> start
        _write_plist(
            new_gen / "Library/LaunchAgents/org.nixos.ihc.plist",
            {"Label": "org.nixos.ihc", "ProgramArguments": ["/nix/store/ihc/bin/ihc", "run"]},
        )

        diff = darwin.diff_launchd_plists(old_gen, new_gen)
        self.assertEqual(diff["start"], ["org.nixos.ihc"])
        self.assertEqual(diff["stop"], ["org.nixos.old-agent"])
        self.assertEqual(diff["restart"], ["org.postgresql.postgres"])
        self.assertNotIn("org.nixos.nix-daemon", diff.get("restart", []))

    def test_first_generation_lists_everything_as_start(self):
        new_gen = self.tmp / "new"
        _write_plist(
            new_gen / "Library/LaunchDaemons/org.nixos.tailscaled.plist",
            {"Label": "org.nixos.tailscaled", "Program": "/nix/store/ts/bin/tailscaled"},
        )
        diff = darwin.diff_launchd_plists(None, new_gen)
        self.assertEqual(diff, {"start": ["org.nixos.tailscaled"]})

    def test_invalid_plist_falls_back_to_filename_stem_and_raw_bytes(self):
        old_gen, new_gen = self.tmp / "old", self.tmp / "new"
        (old_gen / "Library/LaunchDaemons").mkdir(parents=True)
        (new_gen / "Library/LaunchDaemons").mkdir(parents=True)
        (old_gen / "Library/LaunchDaemons/org.example.raw.plist").write_text("v1")
        (new_gen / "Library/LaunchDaemons/org.example.raw.plist").write_text("v2")
        self.assertEqual(darwin.diff_launchd_plists(old_gen, new_gen), {"restart": ["org.example.raw"]})

    def test_diff_inspects_home_manager_home_files_launch_agents(self):
        old_hm, new_hm = self.tmp / "hm-old", self.tmp / "hm-new"
        _write_plist(
            old_hm / "home-files/Library/LaunchAgents/org.nix-community.home.ihc.plist",
            {"Label": "org.nix-community.home.ihc", "ProgramArguments": ["/nix/store/v1/bin/ihc", "run"]},
        )
        _write_plist(
            new_hm / "home-files/Library/LaunchAgents/org.nix-community.home.ihc.plist",
            {"Label": "org.nix-community.home.ihc", "ProgramArguments": ["/nix/store/v2/bin/ihc", "run"]},
        )
        _write_plist(
            new_hm / "home-files/Library/LaunchAgents/org.nix-community.home.syncthing.plist",
            {"Label": "org.nix-community.home.syncthing", "Program": "/nix/store/st/bin/syncthing"},
        )
        diff = darwin.diff_launchd_plists(old_hm, new_hm)
        self.assertEqual(diff["restart"], ["org.nix-community.home.ihc"])
        self.assertEqual(diff["start"], ["org.nix-community.home.syncthing"])


class LaunchctlInspectionTests(unittest.TestCase):
    SAMPLE = (
        "PID\tStatus\tLabel\n"
        "412\t0\torg.nixos.nix-daemon\n"
        "-\t0\torg.nixos.ihc\n"
        "-\t-15\torg.nixos.graceful-stop\n"
        "-\t78\torg.nixos.broken-daemon\n"
        "-\t-11\torg.nixos.segfaulted\n"
        "901\t1\torg.nixos.running-despite-prev-exit\n"
    )

    def test_parse_launchctl_list_classifies_running_and_failed(self):
        rows = {r["label"]: r for r in darwin.parse_launchctl_list(self.SAMPLE)}
        self.assertTrue(rows["org.nixos.nix-daemon"]["running"])
        self.assertFalse(rows["org.nixos.nix-daemon"]["failed"])
        self.assertFalse(rows["org.nixos.ihc"]["running"])
        self.assertFalse(rows["org.nixos.ihc"]["failed"])
        self.assertFalse(rows["org.nixos.graceful-stop"]["failed"])
        self.assertTrue(rows["org.nixos.broken-daemon"]["failed"])
        self.assertTrue(rows["org.nixos.segfaulted"]["failed"])
        # Running PID means currently active, not failed.
        self.assertTrue(rows["org.nixos.running-despite-prev-exit"]["running"])
        self.assertFalse(rows["org.nixos.running-despite-prev-exit"]["failed"])

    def test_launchd_snapshot_uses_sudo_only_for_non_root_system_domain(self):
        seen = []

        def fake_probe(argv, timeout=30.0):
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, self.SAMPLE, "")

        with mock.patch.object(darwin, "_probe", side_effect=fake_probe), \
             mock.patch("os.geteuid", return_value=501):
            user_snap = darwin.launchd_snapshot(user=True)
            sys_snap = darwin.launchd_snapshot(user=False)
        self.assertEqual(seen[0], ["launchctl", "list"])
        self.assertEqual(seen[1], ["sudo", "-n", "launchctl", "list"])
        self.assertIn("org.nixos.nix-daemon", sys_snap["active"])
        self.assertEqual(user_snap["failed"], ["org.nixos.broken-daemon", "org.nixos.segfaulted"])

    def test_launchd_status_argv(self):
        self.assertEqual(
            darwin.launchd_status_argv("org.nixos.nix-daemon", user=False),
            ["launchctl", "print", "system/org.nixos.nix-daemon"],
        )
        self.assertEqual(
            darwin.launchd_status_argv("org.nixos.ihc", user=True, uid=501),
            ["launchctl", "print", "gui/501/org.nixos.ihc"],
        )

    def test_units_from_darwin_activation(self):
        out = (
            "reloading service org.nixos.nix-daemon\n"
            "bootstrapping gui/501 /Library/LaunchAgents/org.nixos.ihc.plist\n"
            "booting out system /Library/LaunchDaemons/org.nixos.legacy.plist\n"
            "unloading /Library/LaunchDaemons/org.example.old.plist\n"
        )
        parsed = darwin.units_from_darwin_activation(out)
        self.assertEqual(parsed["restart"], ["org.nixos.nix-daemon"])
        self.assertEqual(parsed["start"], ["org.nixos.ihc"])
        self.assertEqual(parsed["stop"], ["org.nixos.legacy", "org.example.old"])


class DarwinNetworkJobsLogsSecurityTests(unittest.TestCase):
    def test_lsof_and_netstat_port_parsers(self):
        lsof_out = "p123\nf4\nn*:8080\nn127.0.0.1:5432\nn[::1]:3000\n"
        self.assertEqual(darwin.parse_lsof_ports(lsof_out), {"8080", "5432", "3000"})

        netstat_out = (
            "Active Internet connections (including servers)\n"
            "tcp4       0      0  127.0.0.1.5432         *.*                    LISTEN\n"
            "tcp46      0      0  *.8080                 *.*                    LISTEN\n"
            "tcp4       0      0  10.0.0.2.55555         1.1.1.1.443            ESTABLISHED\n"
        )
        self.assertEqual(darwin.parse_netstat_ports(netstat_out), {"5432", "8080"})

    def test_lsof_listeners_and_store_paths(self):
        lsof_socks = (
            "p100\nPTCP\nn127.0.0.1:5432\n"
            "p200\nPTCP\nn*:8080\n"
            "p200\nPUDP\nn[::]:5353\n"
            "p300\nPTCP\nn[::1]:9000\n"
        )
        rows = darwin.parse_lsof_listeners(lsof_socks)
        self.assertEqual(
            rows,
            [
                {"proto": "tcp", "addr": "0.0.0.0", "port": 8080, "pids": [200]},
                {"proto": "udp", "addr": "::", "port": 5353, "pids": [200]},
            ],
        )

        lsof_files = (
            "p200\n"
            "n/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-openssl-3.4.0/lib/libssl.3.dylib\n"
            "n/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-nginx-1.26.2/bin/nginx\n"
            "n/usr/lib/libSystem.B.dylib\n"
        )
        mapped = darwin.parse_lsof_store_paths(lsof_files)
        self.assertEqual(mapped, {200: {"openssl", "nginx"}})

    def test_route_default_parser(self):
        self.assertTrue(darwin.parse_route_default("   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n"))
        self.assertTrue(darwin.parse_route_default("default            192.168.1.1        UGScg          en0\n"))
        self.assertFalse(darwin.parse_route_default("route: writing to routing socket: not in table\n"))

    def test_maintenance_jobs_darwin_discovers_only_maintenance_plists(self):
        with tempfile.TemporaryDirectory(prefix="ihc-darwin-jobs-") as d:
            root = Path(d)
            sys_d = root / "LaunchDaemons"
            usr_d = root / "UserAgents"
            _write_plist(
                sys_d / "org.nixos.nix-gc.plist",
                {"Label": "org.nixos.nix-gc", "StartCalendarInterval": {"Hour": 3, "Minute": 15}},
            )
            _write_plist(
                usr_d / "org.nixos.ihc.plist",
                {"Label": "org.nixos.ihc", "StartCalendarInterval": {"Hour": 3, "Minute": 0}},
            )
            _write_plist(
                usr_d / "com.spotify.client.plist",
                {"Label": "com.spotify.client", "RunAtLoad": True},
            )
            jobs = darwin.maintenance_jobs_darwin([("system", sys_d), ("user", usr_d)])
            self.assertEqual([(j["scope"], j["timer"]) for j in jobs], [
                ("system", "org.nixos.nix-gc"),
                ("user", "org.nixos.ihc"),
            ])
            self.assertIn("Hour=3", jobs[0]["raw"])

    def test_logs_since_darwin_graceful_fallback(self):
        with mock.patch.object(darwin, "_probe", return_value=None):
            rc, out = darwin.logs_since_darwin("2026-12-24 03:00:00")
        self.assertEqual(rc, 127)
        self.assertIn("unavailable", out)

    def test_runtime_security_parsers_and_probe(self):
        self.assertTrue(darwin.parse_fdesetup("FileVault is On.\n"))
        self.assertFalse(darwin.parse_fdesetup("FileVault is Off.\n"))
        self.assertIsNone(darwin.parse_fdesetup("error"))

        self.assertTrue(darwin.parse_csrutil("System Integrity Protection status: enabled.\n"))
        self.assertFalse(darwin.parse_csrutil("System Integrity Protection status: disabled.\n"))

        self.assertTrue(darwin.parse_socketfilterfw("Firewall is enabled. (State = 1)\n"))
        self.assertFalse(darwin.parse_socketfilterfw("Firewall is disabled. (State = 0)\n"))

        def fake_probe(argv, timeout=15.0):
            cmd = argv[0]
            if cmd == "fdesetup":
                return subprocess.CompletedProcess(argv, 0, "FileVault is Off.\n", "")
            if cmd == "csrutil":
                return subprocess.CompletedProcess(argv, 0, "System Integrity Protection status: enabled.\n", "")
            return subprocess.CompletedProcess(argv, 0, "Firewall is disabled. (State = 0)\n", "")

        with mock.patch.object(darwin, "_probe", side_effect=fake_probe):
            sec = darwin.darwin_runtime_security()
        self.assertFalse(sec["filevault_enabled"])
        self.assertTrue(sec["sip_enabled"])
        self.assertFalse(sec["firewall_enabled"])

    def test_guarded_patterns_match_key_launchd_labels(self):
        import re

        pats = [re.compile(p) for p in darwin.DARWIN_GUARDED_PATTERNS]
        for label in (
            "org.nixos.nix-daemon",
            "com.docker.vmnetd",
            "org.postgresql.postgres",
            "com.tailscale.ipn.macos",
            "org.nixos.yabai",
        ):
            self.assertTrue(any(p.search(label) for p in pats), label)

    def test_notify_osa_sanitizes_newlines_and_escapes_quotes(self):
        s = notify._osa('line 1\nline "2"\r\n\\end')
        self.assertNotIn("\n", s)
        self.assertNotIn("\r", s)
        self.assertEqual(s, '"line 1 line \\"2\\" \\\\end"')

    def test_darwin_module_has_zero_ihc_imports(self):
        tree = ast.parse(Path(darwin.__file__).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level > 0:
                self.fail("darwin.py must stay a stdlib-only acyclic leaf")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name.startswith("ihc"), alias.name)


if __name__ == "__main__":
    unittest.main()
