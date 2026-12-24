# Installation

## Requirements

| Item | Requirement | If it is missing |
|---|---|---|
| Configuration | A flake. ihc looks in `/etc/nixos` on NixOS; in `~/.config/nix-darwin`, `/etc/nix-darwin`, and `~/.config/darwin` on nix-darwin; then in `~/.config/home-manager`. | Set `IHC_FLAKE` to the flake directory. |
| Agent CLI | `claude`, `opencode`, or `codex` on `PATH`, logged in with a subscription. | ihc still proves and activates, but it cannot fix failures. It raises an `auth` decision. |
| sudo | Passwordless sudo for your user. ihc checks with `sudo -n true`. | ihc activates home-manager only. The system proof still runs. |
| GitHub CLI (`gh`) | Authenticated `gh` on `PATH` (only needed when using opt-in `--pr` mode without `--no-push`). | Default local mode and `--pr --no-push` do not use `gh`. |

By default, ihc selects the `nixosConfigurations` or `darwinConfigurations` entry that matches the
host name (else the first entry), and `homeConfigurations."user@host"`, else `"user"`, else the
first entry. Set `IHC_HM_ATTR` to choose a different home-manager entry, or use
[Multi-host fleets](#multi-host-fleets) to prove multiple hosts from one flake.

> [!WARNING]
> Do not install ihc on a machine where an agent must not run commands as your user.
>
> The agent runs with its permission prompts off: `claude -p --permission-mode bypassPermissions`,
> `codex exec --dangerously-bypass-approvals-and-sandbox`, and `opencode run`. ihc does not sandbox
> the agent. It keeps an edit only when the edit passes the [agent policy](safety.md#agent-policy)
> and the proof.

ihc never uses API keys. It removes `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`,
`CODEX_API_KEY`, the base-URL variables, and the Bedrock, Vertex, and Foundry switches from the
agent's environment.

## Add the flake input

1. Add the input to your `flake.nix`:

   ```nix
   inputs.ihc.url = "github:agrathwohl/i-hate-configuring";
   inputs.ihc.inputs.nixpkgs.follows = "nixpkgs";
   ```

2. Add `ihc` to the arguments of `outputs`:

   ```nix
   outputs = { nixpkgs, home-manager, ihc, ... }: {
   ```

3. Lock the new input: `nix flake lock`.

Supported flake package systems are `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

## Install the module

Install one of the three modules. Each schedules `ihc run` nightly (a systemd timer on Linux, or a
launchd job on macOS) and protects the running job from being killed mid-activation
(`Unit.X-SwitchMethod = "keep-old"` in home-manager on Linux, `unitConfig.X-RestartIfChanged = false`
on NixOS, and `AbandonProcessGroup = true` on macOS launchd). Neither module puts the `ihc` command
on your interactive `PATH`, so the steps below add it. If you install two modules, the second run
stops at the lock (exit 75).

### home-manager module

Works on both Linux (`systemd.user`) and macOS (`launchd.agents.ihc`).

1. Add the module to your home-manager configuration. For standalone home-manager:

   ```nix
   homeConfigurations."you" = home-manager.lib.homeManagerConfiguration {
     pkgs = nixpkgs.legacyPackages.x86_64-linux; # or aarch64-darwin on macOS
     modules = [ ihc.homeModules.default ./home.nix ];
   };
   ```

   If home-manager runs as a NixOS or nix-darwin module, add this to the system configuration
   instead:

   ```nix
   home-manager.sharedModules = [ ihc.homeModules.default ];
   ```

2. Enable the scheduled job and install the command, in `home.nix`:

   ```nix
   { config, ... }: {
     services.ihc.enable = true;
     home.packages = [ config.services.ihc.package ];
   }
   ```

3. Activate your configuration the way you usually do, for example `home-manager switch --flake .`.
4. Check that the job is loaded:
   - Linux: `systemctl --user list-timers ihc.timer`
   - macOS: `launchctl print gui/$(id -u)/org.nix-community.home.ihc`

### NixOS module

1. Add the module to your system configuration:

   ```nix
   nixosConfigurations.yourhost = nixpkgs.lib.nixosSystem {
     modules = [ ihc.nixosModules.default ./configuration.nix ];
   };
   ```

2. Enable the timer, set the user, and install the command, in `configuration.nix`:

   ```nix
   { config, ... }: {
     services.ihc.enable = true;
     services.ihc.user = "you";
     environment.systemPackages = [ config.services.ihc.package ];
   }
   ```

3. Activate: `sudo nixos-rebuild switch --flake .`.
4. Check that the timer exists: `systemctl list-timers ihc.timer`.

The NixOS module runs a system unit as `services.ihc.user`. It sets `XDG_RUNTIME_DIR` and the
session D-Bus of that user, so notifications reach the desktop.

### nix-darwin module

1. Add the module to your darwin system configuration:

   ```nix
   darwinConfigurations.yourmac = nix-darwin.lib.darwinSystem {
     modules = [ ihc.darwinModules.default ./darwin-configuration.nix ];
   };
   ```

2. Enable the launchd job and install the command, in `darwin-configuration.nix`:

   ```nix
   { config, ... }: {
     services.ihc.enable = true;
     # services.ihc.user defaults to config.system.primaryUser (set explicitly if unset)
     # services.ihc.mode = "agent"; # default: launchd.user.agents.ihc ("daemon" -> launchd.daemons.ihc)
     environment.systemPackages = [ config.services.ihc.package ];
   }
   ```

3. Activate: `sudo darwin-rebuild switch --flake .`.
4. Check that the job is loaded:
   - `mode = "agent"` (default): `launchctl print gui/$(id -u)/org.nixos.ihc`
   - `mode = "daemon"`: `sudo launchctl print system/org.nixos.ihc`

Both modes set `AbandonProcessGroup = true`, `KeepAlive = false`, `LowPriorityIO = true`,
`Nice = 19`, and `ProcessType = "Background"`. Logs go to `ihc.out.log` and `ihc.err.log` inside
`services.ihc.logDir`.

## Module options

| Option | Default | Applies to | Meaning |
|---|---|---|---|
| `enable` | `false` | all | Install the scheduled service/agent and timer. |
| `user` | required on NixOS; `system.primaryUser` (or `""`) on nix-darwin | NixOS, nix-darwin | Account the unit runs as (per-user `PATH`, agent logs, and daemon `UserName`). |
| `onCalendar` | `"*-*-* 03:00:00"` | NixOS, home-manager (Linux) | systemd `OnCalendar`. The timer is `Persistent`, so a missed run starts at the next boot. |
| `randomizedDelay` | `"20m"` | NixOS, home-manager (Linux) | systemd `RandomizedDelaySec`. |
| `startCalendarInterval` | `{ Hour = 3; Minute = 0; }` | nix-darwin, home-manager (macOS) | launchd `StartCalendarInterval` (single attrset or list of attrsets). |
| `mode` | `"agent"` | nix-darwin | `"agent"` configures `launchd.user.agents.ihc`; `"daemon"` configures `launchd.daemons.ihc`. |
| `logDir` | `"/Users/<user>/Library/Logs"` (or `"/tmp"`) for `agent`; `"/var/log/ihc"` for `daemon` | nix-darwin | Directory for `ihc.out.log` and `ihc.err.log`. |
| `extraArgs` | `[ ]` | all | Arguments added to `ihc run`, for example `[ "--improve" ]` or `[ "--fleet" "--pr" ]`. |
| `environment` | `{ }` | all | Environment variables for the job ([list](reference.md#environment-variables)). |
| `extraPath` | `[ ]` | all | Packages added to the job's `PATH`. |
| `package` | this flake's `ihc` | all | The package that the job runs. |

```nix
services.ihc = {
  enable = true;
  extraArgs = [ "--improve" ];
  environment = {
    IHC_FLAKE = "/home/you/nix";
    IHC_GUARDED_UNITS = "jellyfin.service";
  };
};
```

The job's `PATH` includes the tools ihc needs (`nix`, `git`, `gh`, `coreutils`, `gnugrep`, `gawk`,
`findutils`, `curl`, plus `util-linux`, `libnotify`, and `iproute2` on Linux only).
On Linux, `/run/wrappers/bin` precedes them, followed by `/run/current-system/sw/bin`,
`/etc/profiles/per-user/<user>/bin`, `~/.nix-profile/bin`, `~/.local/bin`, and `~/.npm-global/bin`.
On macOS, they are followed by `/run/current-system/sw/bin`, `/nix/var/nix/profiles/default/bin`,
per-user Nix/local/npm paths, `/opt/homebrew/bin`, `/usr/local/bin`, and
`/usr/bin:/bin:/usr/sbin:/sbin`. If your agent CLI is in a different place, add its package to
`extraPath`.

## Multi-host fleets

If your flake defines multiple `nixosConfigurations`, `darwinConfigurations`, or
`homeConfigurations` (including quoted names such as `"alice@macbook"`), ihc can discover and prove
all of them:

- Pass `--fleet` (or set `IHC_FLEET=1`) to prove every non-excluded target in the flake.
- Pass `--hosts <selectors>` (or set `IHC_HOSTS=<selectors>`) to select targets by id
  (`nixos:desktop`, `darwin:macbook`, `hm:alice@desktop`), name (`macbook`), kind (`kind:darwin`),
  tag (`tag:prod`), or glob (`pi-*`).
- Pass `--eval-only` to prove targets by derivation evaluation without building.

Each discovered target gets a capability on the machine running ihc:

| Capability | Assigned when | How ihc proves it |
|---|---|---|
| `activate` | Local host/HM target matching the host's system (or `extra-platforms`) | Evaluate, build, dry-activate, and (in local mode) activate |
| `build` | Non-local target matching the host's system (or `extra-platforms`) | Evaluate and build (never activated on this machine) |
| `eval` | Cross-arch / cross-OS target (e.g. `aarch64-darwin` from `x86_64-linux`) or `eval_only: true` | Evaluate `<build_attr>.drvPath` |

Optional fleet metadata can live in `ihc-fleet.json` in the flake root (or as flake output
`ihcFleet`):

```json
{
  "default_fleet": false,
  "exclude": ["nixos:iso"],
  "hosts": {
    "nixos:pi": { "system": "aarch64-linux", "tags": ["homelab"], "eval_only": true },
    "darwin:macbook": { "system": "aarch64-darwin", "tags": ["laptop"] }
  }
}
```

When `default_fleet` is `false` (the default) and neither `--fleet` nor `--hosts` is set, ihc stays
in single-host mode for the local machine.

## First run

The scheduled job can do all of this itself. Do it by hand the first time, so that you can read
what ihc writes before it activates anything.

> [!CAUTION]
> `ihc adopt` changes your config trees.
>
> - If a tree is not a git repository, it runs `git init` and commits all files as a baseline.
> - If you cannot write to a tree (a root-owned `/etc/nixos`), it runs `sudo chown -R` to make you
>   the owner.
> - It adds ignore rules for result links, backup files (`*.bak`, `*.old`, `*.orig`, `*.ihc-bak`),
>   images (`*.jpg`, `*.jpeg`, `*.png`, `*.webp`, `*.gif`), agent state, and secret-looking files.
>   Then it untracks the files that match.
>
> A flake in a git repository sees only tracked files. If your configuration uses an image by path
> (a wallpaper), track it again with `git add -f <file>`.

1. Make sure that your agent CLI is logged in. Run one of: `claude` and type `/login`,
   `codex login`, or `opencode auth login`.
2. Put the config trees under git: `ihc adopt`.
3. Write the host documents: `ihc docs regen`. The agent writes `GOALS.md` and `MAINTENANCE.md`
   into the flake directory.
4. Read both documents. Correct what is wrong. Add your guarded units, health probes, and busy
   checks ([Steering ihc](steering.md)).
5. Check the citations: `ihc docs check`. The result must show no problems.
6. Prove the current tree: `ihc check` (or `ihc check --fleet`). This proves the configuration and
   activates nothing.
7. Do one full run with no activation: `ihc run --switch never` (or test PR mode locally with
   `ihc run --pr --no-push`).
8. Read the result: `ihc status`. The last line names the directory with the evidence of the run.

After this, the scheduled job runs `ihc run` every night at 03:00 (with up to 20 minutes of random
delay on Linux systemd).
