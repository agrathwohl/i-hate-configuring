import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HAS_NIX = shutil.which("nix") is not None
LINUX_ONLY_TOOLS = ("util-linux", "libnotify", "iproute2")


def _run_nix(
    args: list[str],
    cwd: Path = REPO_ROOT,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["nix", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


MODULE_EVAL_EXPR = r"""
let
  flake = builtins.getFlake (builtins.getEnv "IHC_TEST_FLAKE_ROOT");
  nixpkgs = flake.inputs.nixpkgs;
  lib = nixpkgs.lib;

  calendarEntry = lib.types.attrsOf lib.types.int;
  calendarType = lib.types.nullOr (lib.types.either calendarEntry (lib.types.listOf calendarEntry));

  launchdServiceSubmodule = lib.types.submodule {
    freeformType = lib.types.attrsOf lib.types.anything;
    options = {
      ProgramArguments = lib.mkOption { type = lib.types.nullOr (lib.types.listOf lib.types.str); default = null; };
      StartCalendarInterval = lib.mkOption { type = calendarType; default = null; };
      KeepAlive = lib.mkOption { type = lib.types.nullOr lib.types.bool; default = null; };
      LowPriorityIO = lib.mkOption { type = lib.types.nullOr lib.types.bool; default = null; };
      Nice = lib.mkOption { type = lib.types.nullOr lib.types.int; default = null; };
      ProcessType = lib.mkOption {
        type = lib.types.nullOr (lib.types.enum [ "Background" "Standard" "Adaptive" "Interactive" ]);
        default = null;
      };
      AbandonProcessGroup = lib.mkOption { type = lib.types.nullOr lib.types.bool; default = null; };
      EnvironmentVariables = lib.mkOption { type = lib.types.nullOr (lib.types.attrsOf lib.types.str); default = null; };
      StandardOutPath = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null; };
      StandardErrorPath = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null; };
      UserName = lib.mkOption { type = lib.types.nullOr lib.types.str; default = null; };
    };
  };

  darwinStub = { lib, ... }: {
    options = {
      system.primaryUser = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
      };
      launchd.user.agents = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule {
          options.serviceConfig = lib.mkOption {
            type = launchdServiceSubmodule;
            default = { };
          };
        });
        default = { };
      };
      launchd.daemons = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule {
          options.serviceConfig = lib.mkOption {
            type = launchdServiceSubmodule;
            default = { };
          };
        });
        default = { };
      };
    };
  };

  darwinStubNoPrimaryUser = { lib, ... }: {
    options = {
      launchd.user.agents = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule {
          options.serviceConfig = lib.mkOption {
            type = launchdServiceSubmodule;
            default = { };
          };
        });
        default = { };
      };
      launchd.daemons = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule {
          options.serviceConfig = lib.mkOption {
            type = launchdServiceSubmodule;
            default = { };
          };
        });
        default = { };
      };
    };
  };

  hmStub = { lib, ... }: {
    options = {
      home.username = lib.mkOption { type = lib.types.str; default = "alice"; };
      home.homeDirectory = lib.mkOption { type = lib.types.str; default = "/home/alice"; };
      systemd.user.services = lib.mkOption { type = lib.types.attrsOf lib.types.anything; default = { }; };
      systemd.user.timers = lib.mkOption { type = lib.types.attrsOf lib.types.anything; default = { }; };
      launchd.agents = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule {
          options = {
            enable = lib.mkEnableOption "launchd agent";
            config = lib.mkOption {
              type = launchdServiceSubmodule;
              default = { };
            };
          };
        });
        default = { };
      };
    };
  };

  nixosStub = { lib, ... }: {
    options = {
      systemd.services = lib.mkOption { type = lib.types.attrsOf lib.types.anything; default = { }; };
      systemd.timers = lib.mkOption { type = lib.types.attrsOf lib.types.anything; default = { }; };
    };
  };

  evalDarwin = stub: extra:
    (lib.evalModules {
      specialArgs = { pkgs = nixpkgs.legacyPackages.aarch64-darwin; };
      modules = [ stub flake.darwinModules.default extra ];
    }).config;

  evalHM = sys: extra:
    (lib.evalModules {
      specialArgs = { pkgs = nixpkgs.legacyPackages.${sys}; };
      modules = [ hmStub flake.homeModules.default extra ];
    }).config;

  evalNixOS = extra:
    (lib.evalModules {
      specialArgs = { pkgs = nixpkgs.legacyPackages.x86_64-linux; };
      modules = [ nixosStub flake.nixosModules.default extra ];
    }).config;

  darwinPkgs = nixpkgs.legacyPackages.aarch64-darwin;
  linuxPkgs = nixpkgs.legacyPackages.x86_64-linux;

  darwinAgent = evalDarwin darwinStub {
    system.primaryUser = "alice";
    services.ihc = {
      enable = true;
      extraArgs = [ "--fleet" ];
      environment = { IHC_FLAKE = "/etc/nix-darwin"; };
      extraPath = [ darwinPkgs.jq ];
    };
  };

  darwinAgentNoUser = evalDarwin darwinStubNoPrimaryUser {
    services.ihc.enable = true;
  };

  darwinDaemon = evalDarwin darwinStub {
    system.primaryUser = "alice";
    services.ihc = {
      enable = true;
      mode = "daemon";
      startCalendarInterval = [ { Hour = 4; Minute = 30; } ];
      extraArgs = [ "--pr" ];
      environment = { IHC_PR_MODE = "1"; };
    };
  };

  darwinDisabled = evalDarwin darwinStub {
    system.primaryUser = "alice";
    services.ihc.enable = false;
  };

  hmLinux = evalHM "x86_64-linux" {
    home.username = "alice";
    home.homeDirectory = "/home/alice";
    services.ihc = {
      enable = true;
      extraArgs = [ "--fleet" ];
      environment = { IHC_FLAKE = "/etc/nixos"; };
      extraPath = [ linuxPkgs.jq ];
    };
  };

  hmDarwin = evalHM "aarch64-darwin" {
    home.username = "alice";
    home.homeDirectory = "/Users/alice";
    services.ihc = {
      enable = true;
      extraArgs = [ "--pr" ];
      environment = { IHC_PR_MODE = "1"; };
      extraPath = [ darwinPkgs.jq ];
    };
  };

  nixosCfg = evalNixOS {
    services.ihc = {
      enable = true;
      user = "alice";
      extraArgs = [ "--fleet" ];
      environment = { IHC_FLAKE = "/etc/nixos"; };
    };
  };
in
{
  outputs = {
    packageSystems = builtins.attrNames flake.packages;
    appSystems = builtins.attrNames flake.apps;
    devShellSystems = builtins.attrNames flake.devShells;
    hasHomeModule = flake ? homeModules && flake.homeModules ? default;
    hasHomeManagerModule = flake ? homeManagerModules && flake.homeManagerModules ? default;
    hasNixosModule = flake ? nixosModules && flake.nixosModules ? default;
    hasDarwinModule = flake ? darwinModules && flake.darwinModules ? default;
  };

  darwinAgent = {
    user = darwinAgent.services.ihc.user;
    mode = darwinAgent.services.ihc.mode;
    logDir = darwinAgent.services.ihc.logDir;
    agentNames = builtins.attrNames darwinAgent.launchd.user.agents;
    daemonNames = builtins.attrNames darwinAgent.launchd.daemons;
    serviceConfig = darwinAgent.launchd.user.agents.ihc.serviceConfig;
  };

  darwinAgentNoUser = {
    user = darwinAgentNoUser.services.ihc.user;
    logDir = darwinAgentNoUser.services.ihc.logDir;
    agentNames = builtins.attrNames darwinAgentNoUser.launchd.user.agents;
    serviceConfig = darwinAgentNoUser.launchd.user.agents.ihc.serviceConfig;
  };

  darwinDaemon = {
    user = darwinDaemon.services.ihc.user;
    mode = darwinDaemon.services.ihc.mode;
    logDir = darwinDaemon.services.ihc.logDir;
    agentNames = builtins.attrNames darwinDaemon.launchd.user.agents;
    daemonNames = builtins.attrNames darwinDaemon.launchd.daemons;
    serviceConfig = darwinDaemon.launchd.daemons.ihc.serviceConfig;
  };

  darwinDisabled = {
    agentNames = builtins.attrNames darwinDisabled.launchd.user.agents;
    daemonNames = builtins.attrNames darwinDisabled.launchd.daemons;
  };

  hmLinux = {
    serviceNames = builtins.attrNames hmLinux.systemd.user.services;
    timerNames = builtins.attrNames hmLinux.systemd.user.timers;
    launchdAgentNames = builtins.attrNames hmLinux.launchd.agents;
    service = hmLinux.systemd.user.services.ihc;
    timer = hmLinux.systemd.user.timers.ihc;
  };

  hmDarwin = {
    serviceNames = builtins.attrNames hmDarwin.systemd.user.services;
    timerNames = builtins.attrNames hmDarwin.systemd.user.timers;
    launchdAgentNames = builtins.attrNames hmDarwin.launchd.agents;
    agent = hmDarwin.launchd.agents.ihc;
  };

  nixos = {
    serviceNames = builtins.attrNames nixosCfg.systemd.services;
    timerNames = builtins.attrNames nixosCfg.systemd.timers;
    service = nixosCfg.systemd.services.ihc;
    timer = nixosCfg.systemd.timers.ihc;
  };
}
"""


class FlakeStaticTests(unittest.TestCase):
    def test_flake_declares_supported_systems_and_activation_guards(self):
        text = (REPO_ROOT / "flake.nix").read_text()
        self.assertNotIn('"x86_64-darwin"', text)
        self.assertIn('"x86_64-linux"', text)
        self.assertIn('"aarch64-linux"', text)
        self.assertIn('"aarch64-darwin"', text)
        self.assertIn('Unit.X-SwitchMethod = "keep-old";', text)
        self.assertIn("unitConfig.X-RestartIfChanged = false;", text)
        self.assertIn("AbandonProcessGroup = true;", text)
        self.assertIn("darwinModules.default", text)


@unittest.skipUnless(HAS_NIX, "nix binary not available")
class FlakeCheckTests(unittest.TestCase):
    def test_flake_check_no_build_offline(self):
        proc = _run_nix(["flake", "check", "--no-build", "--offline"])
        self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
        self.assertNotIn("stdenv.isLinux is deprecated", proc.stderr)
        self.assertNotIn("stdenv.isDarwin is deprecated", proc.stderr)

    def test_flake_check_no_build_all_systems_offline(self):
        proc = _run_nix(["flake", "check", "--no-build", "--all-systems", "--offline"])
        self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
        self.assertNotIn("x86_64-darwin", proc.stderr)
        self.assertNotIn("stdenv.isLinux is deprecated", proc.stderr)
        self.assertNotIn("stdenv.isDarwin is deprecated", proc.stderr)


@unittest.skipUnless(HAS_NIX, "nix binary not available")
class FlakeModuleEvalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        proc = _run_nix(
            [
                "eval",
                "--offline",
                "--impure",
                "--json",
                "--expr",
                MODULE_EVAL_EXPR,
            ],
            extra_env={"IHC_TEST_FLAKE_ROOT": str(REPO_ROOT)},
        )
        if proc.returncode != 0:
            raise AssertionError(f"nix eval failed (rc={proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
        cls.eval_stderr = proc.stderr
        cls.data = json.loads(proc.stdout)

    def test_no_stdenv_deprecation_warnings(self):
        self.assertNotIn("stdenv.isLinux is deprecated", self.eval_stderr)
        self.assertNotIn("stdenv.isDarwin is deprecated", self.eval_stderr)

    def test_outputs_expose_supported_systems_and_all_modules(self):
        outputs = self.data["outputs"]
        expected_systems = ["aarch64-darwin", "aarch64-linux", "x86_64-linux"]
        self.assertEqual(sorted(outputs["packageSystems"]), expected_systems)
        self.assertEqual(sorted(outputs["appSystems"]), expected_systems)
        self.assertEqual(sorted(outputs["devShellSystems"]), expected_systems)
        self.assertTrue(outputs["hasHomeModule"])
        self.assertTrue(outputs["hasHomeManagerModule"])
        self.assertTrue(outputs["hasNixosModule"])
        self.assertTrue(outputs["hasDarwinModule"])

    def test_darwin_module_agent_mode(self):
        res = self.data["darwinAgent"]
        self.assertEqual(res["user"], "alice")
        self.assertEqual(res["mode"], "agent")
        self.assertEqual(res["logDir"], "/Users/alice/Library/Logs")
        self.assertEqual(res["agentNames"], ["ihc"])
        self.assertEqual(res["daemonNames"], [])

        sc = res["serviceConfig"]
        self.assertIs(sc["AbandonProcessGroup"], True)
        self.assertIs(sc["KeepAlive"], False)
        self.assertIs(sc["LowPriorityIO"], True)
        self.assertEqual(sc["Nice"], 19)
        self.assertEqual(sc["ProcessType"], "Background")
        self.assertEqual(sc["StartCalendarInterval"], {"Hour": 3, "Minute": 0})
        self.assertIsNone(sc["UserName"])
        self.assertEqual(sc["StandardOutPath"], "/Users/alice/Library/Logs/ihc.out.log")
        self.assertEqual(sc["StandardErrorPath"], "/Users/alice/Library/Logs/ihc.err.log")

        argv = sc["ProgramArguments"]
        self.assertEqual(len(argv), 3)
        self.assertTrue(argv[0].endswith("/bin/ihc"), argv)
        self.assertEqual(argv[1:], ["run", "--fleet"])

        env = sc["EnvironmentVariables"]
        self.assertEqual(env["IHC_FLAKE"], "/etc/nix-darwin")
        path = env["PATH"]
        for expected in (
            "/run/current-system/sw/bin",
            "/nix/var/nix/profiles/default/bin",
            "/etc/profiles/per-user/alice/bin",
            "/Users/alice/.nix-profile/bin",
            "/opt/homebrew/bin",
            "/usr/bin:/bin:/usr/sbin:/sbin",
        ):
            self.assertIn(expected, path)
        for tool in ("-gh-", "-git-", "-nix-", "-jq-"):
            self.assertIn(tool, path)
        for linux_tool in LINUX_ONLY_TOOLS:
            self.assertNotIn(linux_tool, path)

    def test_darwin_module_agent_mode_without_primary_user(self):
        res = self.data["darwinAgentNoUser"]
        self.assertEqual(res["user"], "")
        self.assertEqual(res["logDir"], "/tmp")
        self.assertEqual(res["agentNames"], ["ihc"])

        sc = res["serviceConfig"]
        self.assertIs(sc["AbandonProcessGroup"], True)
        self.assertEqual(sc["StandardOutPath"], "/tmp/ihc.out.log")
        self.assertEqual(sc["StandardErrorPath"], "/tmp/ihc.err.log")
        path = sc["EnvironmentVariables"]["PATH"]
        self.assertNotIn("/etc/profiles/per-user//bin", path)
        self.assertNotIn("/Users//", path)
        for linux_tool in LINUX_ONLY_TOOLS:
            self.assertNotIn(linux_tool, path)

    def test_darwin_module_daemon_mode(self):
        res = self.data["darwinDaemon"]
        self.assertEqual(res["user"], "alice")
        self.assertEqual(res["mode"], "daemon")
        self.assertEqual(res["logDir"], "/var/log/ihc")
        self.assertEqual(res["agentNames"], [])
        self.assertEqual(res["daemonNames"], ["ihc"])

        sc = res["serviceConfig"]
        self.assertIs(sc["AbandonProcessGroup"], True)
        self.assertIs(sc["KeepAlive"], False)
        self.assertIs(sc["LowPriorityIO"], True)
        self.assertEqual(sc["Nice"], 19)
        self.assertEqual(sc["ProcessType"], "Background")
        self.assertEqual(sc["UserName"], "alice")
        self.assertEqual(sc["StartCalendarInterval"], [{"Hour": 4, "Minute": 30}])
        self.assertEqual(sc["StandardOutPath"], "/var/log/ihc/ihc.out.log")
        self.assertEqual(sc["StandardErrorPath"], "/var/log/ihc/ihc.err.log")

        argv = sc["ProgramArguments"]
        self.assertTrue(argv[0].endswith("/bin/ihc"), argv)
        self.assertEqual(argv[1:], ["run", "--pr"])

        env = sc["EnvironmentVariables"]
        self.assertEqual(env["HOME"], "/Users/alice")
        self.assertEqual(env["IHC_PR_MODE"], "1")
        path = env["PATH"]
        self.assertIn("-gh-", path)
        self.assertIn("/run/current-system/sw/bin", path)
        self.assertIn("/nix/var/nix/profiles/default/bin", path)
        self.assertIn("/etc/profiles/per-user/alice/bin", path)
        self.assertIn("/opt/homebrew/bin", path)
        self.assertIn("/usr/bin:/bin:/usr/sbin:/sbin", path)
        for linux_tool in LINUX_ONLY_TOOLS:
            self.assertNotIn(linux_tool, path)

    def test_darwin_module_disabled_emits_no_jobs(self):
        res = self.data["darwinDisabled"]
        self.assertEqual(res["agentNames"], [])
        self.assertEqual(res["daemonNames"], [])

    def test_home_module_linux_uses_systemd_user(self):
        res = self.data["hmLinux"]
        self.assertEqual(res["serviceNames"], ["ihc"])
        self.assertEqual(res["timerNames"], ["ihc"])
        self.assertEqual(res["launchdAgentNames"], [])

        svc = res["service"]
        self.assertEqual(svc["Unit"]["X-SwitchMethod"], "keep-old")
        self.assertEqual(svc["Service"]["Type"], "oneshot")
        self.assertEqual(svc["Service"]["SuccessExitStatus"], "75")
        self.assertEqual(svc["Service"]["Nice"], 19)
        self.assertEqual(svc["Service"]["IOSchedulingClass"], "idle")
        self.assertIn("/bin/ihc run --fleet", svc["Service"]["ExecStart"])

        env_entries = svc["Service"]["Environment"]
        self.assertIn("IHC_FLAKE=/etc/nixos", env_entries)
        path_entry = next(e for e in env_entries if e.startswith("PATH="))
        self.assertIn("-gh-", path_entry)
        for linux_tool in LINUX_ONLY_TOOLS:
            self.assertIn(linux_tool, path_entry)
        self.assertIn("-jq-", path_entry)

        timer = res["timer"]
        self.assertEqual(timer["Timer"]["OnCalendar"], "*-*-* 03:00:00")
        self.assertEqual(timer["Timer"]["RandomizedDelaySec"], "20m")
        self.assertIs(timer["Timer"]["Persistent"], True)

    def test_home_module_darwin_uses_launchd_agent(self):
        res = self.data["hmDarwin"]
        self.assertEqual(res["serviceNames"], [])
        self.assertEqual(res["timerNames"], [])
        self.assertEqual(res["launchdAgentNames"], ["ihc"])

        agent = res["agent"]
        self.assertIs(agent["enable"], True)
        cfg = agent["config"]
        self.assertIs(cfg["AbandonProcessGroup"], True)
        self.assertIs(cfg["KeepAlive"], False)
        self.assertIs(cfg["LowPriorityIO"], True)
        self.assertEqual(cfg["Nice"], 19)
        self.assertEqual(cfg["ProcessType"], "Background")
        self.assertEqual(cfg["StartCalendarInterval"], {"Hour": 3, "Minute": 0})
        self.assertEqual(cfg["StandardOutPath"], "/Users/alice/Library/Logs/ihc.out.log")
        self.assertEqual(cfg["StandardErrorPath"], "/Users/alice/Library/Logs/ihc.err.log")

        argv = cfg["ProgramArguments"]
        self.assertTrue(argv[0].endswith("/bin/ihc"), argv)
        self.assertEqual(argv[1:], ["run", "--pr"])

        env = cfg["EnvironmentVariables"]
        self.assertEqual(env["IHC_PR_MODE"], "1")
        path = env["PATH"]
        for expected in (
            "/run/current-system/sw/bin",
            "/nix/var/nix/profiles/default/bin",
            "/etc/profiles/per-user/alice/bin",
            "/Users/alice/.nix-profile/bin",
            "/opt/homebrew/bin",
            "/usr/bin:/bin:/usr/sbin:/sbin",
        ):
            self.assertIn(expected, path)
        for tool in ("-gh-", "-git-", "-nix-", "-jq-"):
            self.assertIn(tool, path)
        for linux_tool in LINUX_ONLY_TOOLS:
            self.assertNotIn(linux_tool, path)

    def test_nixos_module_intact_with_gh_and_linux_tools(self):
        res = self.data["nixos"]
        self.assertEqual(res["serviceNames"], ["ihc"])
        self.assertEqual(res["timerNames"], ["ihc"])

        svc = res["service"]
        self.assertIs(svc["unitConfig"]["X-RestartIfChanged"], False)
        self.assertEqual(svc["serviceConfig"]["SuccessExitStatus"], "75")
        self.assertEqual(svc["serviceConfig"]["User"], "alice")
        self.assertIn("/bin/ihc run --fleet", svc["serviceConfig"]["ExecStart"])
        env_entries = svc["serviceConfig"]["Environment"]
        self.assertIn("IHC_FLAKE=/etc/nixos", env_entries)
        path_entry = next(e for e in env_entries if e.startswith("PATH="))
        self.assertIn("-gh-", path_entry)
        for linux_tool in LINUX_ONLY_TOOLS:
            self.assertIn(linux_tool, path_entry)

        timer = res["timer"]
        self.assertEqual(timer["wantedBy"], ["timers.target"])
        self.assertEqual(timer["timerConfig"]["OnCalendar"], "*-*-* 03:00:00")
        self.assertEqual(timer["timerConfig"]["RandomizedDelaySec"], "20m")


if __name__ == "__main__":
    unittest.main()
