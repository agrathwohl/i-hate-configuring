# Installation

## Requirements

| Item | Requirement | If it is missing |
|---|---|---|
| Configuration | A flake. ihc looks in `/etc/nixos` on NixOS; in `~/.config/nix-darwin`, `/etc/nix-darwin`, and `~/.config/darwin` on nix-darwin; then in `~/.config/home-manager`. | Set `IHC_FLAKE` to the flake directory. |
| Agent CLI | `claude`, `opencode`, or `codex` on `PATH`, logged in with a subscription. | ihc still proves and activates, but it cannot fix failures. It raises an `auth` decision. |
| sudo | Passwordless sudo for your user. ihc checks with `sudo -n true`. | ihc activates home-manager only. The system proof still runs. |

ihc proves the `nixosConfigurations` or `darwinConfigurations` entry that has the host name, else
the first entry. For home-manager, it uses `homeConfigurations."user@host"`, else `"user"`, else
the first entry. To choose a different home-manager entry, set `IHC_HM_ATTR`.

> [!NOTE]
> nix-darwin uses the same code as NixOS (`darwinConfigurations.<host>.system`, then `activate`),
> but nobody has tested it yet.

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

## Install the module

Install one of the two modules. Both install a systemd timer that runs `ihc run`. Neither module
puts the `ihc` command on your `PATH`, so the steps below add it. If you install both, the second
run stops at the lock.

### home-manager module

1. Add the module to your home-manager configuration. For standalone home-manager:

   ```nix
   homeConfigurations."you" = home-manager.lib.homeManagerConfiguration {
     pkgs = nixpkgs.legacyPackages.x86_64-linux;
     modules = [ ihc.homeModules.default ./home.nix ];
   };
   ```

   If home-manager runs as a NixOS or nix-darwin module, add this to the system configuration
   instead:

   ```nix
   home-manager.sharedModules = [ ihc.homeModules.default ];
   ```

2. Enable the timer and install the command, in `home.nix`:

   ```nix
   { config, ... }: {
     services.ihc.enable = true;
     home.packages = [ config.services.ihc.package ];
   }
   ```

3. Activate your configuration the way you usually do, for example `home-manager switch --flake .`.
4. Check that the timer exists: `systemctl --user list-timers ihc.timer`.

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

## Module options

| Option | Default | Meaning |
|---|---|---|
| `enable` | `false` | Install the service and the timer. |
| `user` | none | NixOS module only, and required: the account that the unit runs as. |
| `onCalendar` | `"*-*-* 03:00:00"` | systemd `OnCalendar`. The timer is `Persistent`, so a missed run starts at the next boot. |
| `randomizedDelay` | `"20m"` | systemd `RandomizedDelaySec`. |
| `extraArgs` | `[ ]` | Arguments added to `ihc run`, for example `[ "--improve" ]`. |
| `environment` | `{ }` | Environment variables for the unit ([list](reference.md#environment-variables)). |
| `extraPath` | `[ ]` | Packages added to the unit's `PATH`. |
| `package` | this flake's `ihc` | The package that the unit runs. |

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

The unit's `PATH` holds `/run/wrappers/bin` and the tools that ihc needs (`nix`, `git`,
`coreutils`, `grep`, `gawk`, `findutils`, `util-linux`, `libnotify`, `curl`, and `iproute2` on
Linux). After them come `/run/current-system/sw/bin`, `/etc/profiles/per-user/<user>/bin`,
`~/.nix-profile/bin`, `~/.local/bin`, and `~/.npm-global/bin`. If your agent CLI is in a different
place, add its package to `extraPath`.

## First run

The timer can do all of this itself. Do it by hand the first time, so that you can read what ihc
writes before it activates anything.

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
6. Prove the current tree: `ihc check`. This builds the system and home-manager. It activates
   nothing.
7. Do one full run with no activation: `ihc run --switch never`. This updates inputs and commits
   the results to your config trees.
8. Read the result: `ihc status`. The last line names the directory with the evidence of the run.

After this, the timer runs `ihc run` every night at 03:00, with a random delay of up to 20
minutes.
