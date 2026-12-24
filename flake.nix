{
  description = "ihc - proof-first NixOS/nix-darwin + home-manager maintenance loop";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Tools the unit needs on PATH regardless of how it is launched.
      runtimeTools = pkgs: [
        pkgs.nix
        pkgs.git
        pkgs.gh
        pkgs.coreutils
        pkgs.gnugrep
        pkgs.gawk
        pkgs.findutils
        pkgs.curl
      ] ++ nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
        pkgs.util-linux
        pkgs.libnotify
        pkgs.iproute2
      ];

      execStart = cfg:
        "${cfg.package}/bin/ihc run"
        + nixpkgs.lib.optionalString (cfg.extraArgs != [ ])
          (" " + nixpkgs.lib.escapeShellArgs cfg.extraArgs);

      programArguments = cfg:
        [ "${cfg.package}/bin/ihc" "run" ] ++ cfg.extraArgs;

      startCalendarIntervalType = lib:
        lib.types.either
          (lib.types.attrsOf lib.types.int)
          (lib.types.listOf (lib.types.attrsOf lib.types.int));
    in
    {
      packages = forAllSystems (pkgs: {
        default = pkgs.python3Packages.buildPythonApplication {
          pname = "ihc";
          version = "0.1.0";
          pyproject = true;
          src = ./.;
          build-system = [ pkgs.python3Packages.setuptools ];
          doCheck = false;
          meta.mainProgram = "ihc";
        };
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/ihc";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.python3 pkgs.uv ];
        };
      });

      homeModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.ihc;
        in
        {
          options.services.ihc = {
            enable = lib.mkEnableOption "the ihc maintenance timer";

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              defaultText = lib.literalMD "the `ihc` package from this flake";
              description = "The ihc package to run.";
            };

            onCalendar = lib.mkOption {
              type = lib.types.str;
              default = "*-*-* 03:00:00";
              description = "systemd OnCalendar expression for the ihc timer.";
            };

            randomizedDelay = lib.mkOption {
              type = lib.types.str;
              default = "20m";
              description = "systemd RandomizedDelaySec for the ihc timer.";
            };

            startCalendarInterval = lib.mkOption {
              type = startCalendarIntervalType lib;
              default = { Hour = 3; Minute = 0; };
              description = "launchd StartCalendarInterval specification on Darwin (single interval attrset or list of attrsets).";
            };

            extraArgs = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "Extra arguments appended to `ihc run`.";
            };

            environment = lib.mkOption {
              type = lib.types.attrsOf lib.types.str;
              default = { };
              example = { IHC_FLAKE = "/etc/nixos"; };
              description = "Extra environment variables for the ihc unit.";
            };

            extraPath = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [ ];
              description = "Extra packages placed on the ihc unit's PATH.";
            };
          };

          config = lib.mkIf cfg.enable (lib.mkMerge [
            (lib.mkIf pkgs.stdenv.hostPlatform.isLinux {
              systemd.user.services.ihc = {
                Unit.Description = "ihc maintenance run";
                # ihc performs the home-manager activation from inside this unit. Without this,
                # sd-switch stops it mid-activation: units end up stopped and never started, and
                # the current-home gcroot is never updated, so every later activation diffs
                # against a frozen unit set and stops even more.
                Unit.X-SwitchMethod = "keep-old";

                Service = {
                  Type = "oneshot";
                  SuccessExitStatus = "75"; # another ihc run held the lock: skip, not a failure
                  ExecStart = execStart cfg;
                  Nice = 19;
                  IOSchedulingClass = "idle";
                  Environment =
                    lib.mapAttrsToList (n: v: "${n}=${v}") cfg.environment
                    ++ [
                      ("PATH=/run/wrappers/bin:" + lib.makeBinPath (runtimeTools pkgs ++ cfg.extraPath)
                        + ":/run/current-system/sw/bin"
                        + ":/etc/profiles/per-user/${config.home.username}/bin"
                        + ":${config.home.homeDirectory}/.nix-profile/bin"
                        + ":${config.home.homeDirectory}/.local/bin"
                        + ":${config.home.homeDirectory}/.npm-global/bin")
                    ];
                };
              };

              systemd.user.timers.ihc = {
                Unit.Description = "ihc maintenance timer";

                Timer = {
                  OnCalendar = cfg.onCalendar;
                  RandomizedDelaySec = cfg.randomizedDelay;
                  Persistent = true;
                };

                Install.WantedBy = [ "timers.target" ];
              };
            })

            (lib.mkIf pkgs.stdenv.hostPlatform.isDarwin {
              launchd.agents.ihc = {
                enable = true;
                config = {
                  ProgramArguments = programArguments cfg;
                  StartCalendarInterval = cfg.startCalendarInterval;
                  KeepAlive = false;
                  LowPriorityIO = true;
                  Nice = 19;
                  ProcessType = "Background";
                  # ihc performs the home-manager activation from inside this agent. Without this,
                  # launchctl bootout during activation kills the running process group mid-run.
                  AbandonProcessGroup = true;
                  EnvironmentVariables = cfg.environment // {
                    PATH = lib.concatStringsSep ":" [
                      (lib.makeBinPath (runtimeTools pkgs ++ cfg.extraPath))
                      "/run/current-system/sw/bin"
                      "/nix/var/nix/profiles/default/bin"
                      "/etc/profiles/per-user/${config.home.username}/bin"
                      "${config.home.homeDirectory}/.nix-profile/bin"
                      "${config.home.homeDirectory}/.local/bin"
                      "${config.home.homeDirectory}/.npm-global/bin"
                      "/opt/homebrew/bin"
                      "/usr/local/bin"
                      "/usr/bin"
                      "/bin"
                      "/usr/sbin"
                      "/sbin"
                    ];
                  };
                  StandardOutPath = "${config.home.homeDirectory}/Library/Logs/ihc.out.log";
                  StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/ihc.err.log";
                };
              };
            })
          ]);
        };

      homeManagerModules.default = self.homeModules.default;

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.ihc;
        in
        {
          options.services.ihc = {
            enable = lib.mkEnableOption "the ihc maintenance timer";

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              defaultText = lib.literalMD "the `ihc` package from this flake";
              description = "The ihc package to run.";
            };

            user = lib.mkOption {
              type = lib.types.str;
              description = "User account the ihc unit runs as. Required when enabled.";
            };

            onCalendar = lib.mkOption {
              type = lib.types.str;
              default = "*-*-* 03:00:00";
              description = "systemd OnCalendar expression for the ihc timer.";
            };

            randomizedDelay = lib.mkOption {
              type = lib.types.str;
              default = "20m";
              description = "systemd RandomizedDelaySec for the ihc timer.";
            };

            extraArgs = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "Extra arguments appended to `ihc run`.";
            };

            environment = lib.mkOption {
              type = lib.types.attrsOf lib.types.str;
              default = { };
              example = { IHC_FLAKE = "/etc/nixos"; };
              description = "Extra environment variables for the ihc unit.";
            };

            extraPath = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [ ];
              description = "Extra packages placed on the ihc unit's PATH.";
            };
          };

          config = lib.mkIf cfg.enable {
            systemd.services.ihc = {
              description = "ihc maintenance run";
              # Same reason as the home-manager unit: switch-to-configuration must not restart
              # the unit that is running the system activation.
              unitConfig.X-RestartIfChanged = false;

              serviceConfig = {
                Type = "oneshot";
            SuccessExitStatus = "75";
                User = cfg.user;
                ExecStart = execStart cfg;
                Nice = 19;
                IOSchedulingClass = "idle";
                Environment =
                  lib.mapAttrsToList (n: v: "${n}=${v}") cfg.environment
                  ++ [
                    # %U expands to the numeric UID of the unit's User.
                    "XDG_RUNTIME_DIR=/run/user/%U"
                    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%U/bus"
                    ("PATH=/run/wrappers/bin:" + lib.makeBinPath (runtimeTools pkgs ++ cfg.extraPath)
                      + ":/run/current-system/sw/bin"
                      + ":/etc/profiles/per-user/${cfg.user}/bin"
                      + ":/home/${cfg.user}/.nix-profile/bin"
                      + ":/home/${cfg.user}/.local/bin"
                      + ":/home/${cfg.user}/.npm-global/bin")
                  ];
              };
            };

            systemd.timers.ihc = {
              description = "ihc maintenance timer";
              wantedBy = [ "timers.target" ];

              timerConfig = {
                OnCalendar = cfg.onCalendar;
                RandomizedDelaySec = cfg.randomizedDelay;
                Persistent = true;
              };
            };
          };
        };

      darwinModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.ihc;
          darwinPath = lib.concatStringsSep ":" (
            [
              (lib.makeBinPath (runtimeTools pkgs ++ cfg.extraPath))
              "/run/current-system/sw/bin"
              "/nix/var/nix/profiles/default/bin"
            ]
            ++ lib.optionals (cfg.user != "") [
              "/etc/profiles/per-user/${cfg.user}/bin"
              "/Users/${cfg.user}/.nix-profile/bin"
              "/Users/${cfg.user}/.local/bin"
              "/Users/${cfg.user}/.npm-global/bin"
            ]
            ++ [
              "/opt/homebrew/bin"
              "/usr/local/bin"
              "/usr/bin"
              "/bin"
              "/usr/sbin"
              "/sbin"
            ]
          );
          baseServiceConfig = {
            ProgramArguments = programArguments cfg;
            StartCalendarInterval = cfg.startCalendarInterval;
            KeepAlive = false;
            LowPriorityIO = true;
            Nice = 19;
            ProcessType = "Background";
            # ihc performs darwin-rebuild / system activation from inside this job.
            # Without AbandonProcessGroup, launchd kills ihc's process group when activation
            # reloads or replaces the plist mid-run.
            AbandonProcessGroup = true;
            StandardOutPath = "${cfg.logDir}/ihc.out.log";
            StandardErrorPath = "${cfg.logDir}/ihc.err.log";
          };
        in
        {
          options.services.ihc = {
            enable = lib.mkEnableOption "the ihc maintenance job";

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              defaultText = lib.literalMD "the `ihc` package from this flake";
              description = "The ihc package to run.";
            };

            user = lib.mkOption {
              type = lib.types.str;
              default =
                if (config.system.primaryUser or null) != null
                then config.system.primaryUser
                else "";
              defaultText = lib.literalMD "`config.system.primaryUser` if set, otherwise `\"\"`";
              description = "User account the ihc launchd job runs as (used for per-user PATH entries, agent logs, and daemon UserName).";
            };

            mode = lib.mkOption {
              type = lib.types.enum [ "agent" "daemon" ];
              default = "agent";
              description = "Whether to run ihc as a per-user LaunchAgent (`launchd.user.agents.ihc`) or system LaunchDaemon (`launchd.daemons.ihc`).";
            };

            startCalendarInterval = lib.mkOption {
              type = startCalendarIntervalType lib;
              default = { Hour = 3; Minute = 0; };
              description = "launchd StartCalendarInterval schedule (single interval attrset or list of attrsets).";
            };

            extraArgs = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "Extra arguments appended to `ihc run`.";
            };

            environment = lib.mkOption {
              type = lib.types.attrsOf lib.types.str;
              default = { };
              example = { IHC_FLAKE = "/etc/nix-darwin"; };
              description = "Extra environment variables for the ihc launchd job.";
            };

            extraPath = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [ ];
              description = "Extra packages placed on the ihc launchd job's PATH.";
            };

            logDir = lib.mkOption {
              type = lib.types.str;
              default =
                if cfg.mode == "agent" then
                  (if cfg.user != "" then "/Users/${cfg.user}/Library/Logs" else "/tmp")
                else
                  "/var/log/ihc";
              defaultText = lib.literalMD ''`"/Users/<user>/Library/Logs"` (or `"/tmp"`) when `mode == "agent"`, `"/var/log/ihc"` when `mode == "daemon"`'';
              description = "Directory for ihc launchd stdout/stderr log files.";
            };
          };

          config = lib.mkIf cfg.enable (lib.mkMerge [
            (lib.mkIf (cfg.mode == "agent") {
              launchd.user.agents.ihc.serviceConfig = baseServiceConfig // {
                EnvironmentVariables = cfg.environment // {
                  PATH = darwinPath;
                };
              };
            })

            (lib.mkIf (cfg.mode == "daemon") {
              launchd.daemons.ihc.serviceConfig =
                baseServiceConfig
                // lib.optionalAttrs (cfg.user != "") {
                  UserName = cfg.user;
                }
                // {
                  EnvironmentVariables =
                    lib.optionalAttrs (cfg.user != "") {
                      HOME = "/Users/${cfg.user}";
                    }
                    // cfg.environment
                    // {
                      PATH = darwinPath;
                    };
                };
            })
          ]);
        };
    };
}
