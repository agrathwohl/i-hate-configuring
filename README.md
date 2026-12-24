# ihc (i-hate-configuring)

Unattended maintenance for flake-based NixOS, nix-darwin, and home-manager configurations — single
hosts or multi-host fleets. Each night ihc bumps flake inputs one at a time, proves every selected
target, has a logged-in agent CLI fix what breaks under Nix AST and eval-graph policy checks,
activates locally (or opens a PR when opted in), and rolls back on a health regression.

**Documentation:** [`docs/`](docs/README.md), also published at
<https://agrathwohl.github.io/i-hate-configuring/>.

## Requirements

- A flake in `/etc/nixos` (NixOS), `~/.config/nix-darwin` / `/etc/nix-darwin` / `~/.config/darwin`
  (nix-darwin), or `~/.config/home-manager` (else set `IHC_FLAKE`).
- `claude`, `opencode`, or `codex`, logged in with a subscription. API keys are never used.
- Passwordless `sudo` for local system activation. Without it, ihc activates home-manager only.
- `gh` (authenticated) only when using explicit opt-in PR mode (`--pr`).

The agent runs with its permission prompts off. Read the warning in
[Installation](docs/install.md#requirements) before you install.

## Install

```nix
# flake.nix
inputs.ihc.url = "github:agrathwohl/i-hate-configuring";
inputs.ihc.inputs.nixpkgs.follows = "nixpkgs";
```

Use one of the three modules.

**home-manager** (installs a systemd user timer on Linux, or a launchd user agent on macOS; if
home-manager runs inside NixOS or nix-darwin, use `home-manager.sharedModules` instead):

```nix
homeConfigurations."you" = home-manager.lib.homeManagerConfiguration {
  pkgs = nixpkgs.legacyPackages.x86_64-linux; # or aarch64-darwin on macOS
  modules = [ ihc.homeModules.default ./home.nix ];
};
```

```nix
# home.nix
{ config, ... }: {
  services.ihc.enable = true;
  home.packages = [ config.services.ihc.package ];
}
```

**NixOS:**

```nix
nixosConfigurations.yourhost = nixpkgs.lib.nixosSystem {
  modules = [ ihc.nixosModules.default ./configuration.nix ];
};
```

```nix
# configuration.nix
{ config, ... }: {
  services.ihc.enable = true;
  services.ihc.user = "you";
  environment.systemPackages = [ config.services.ihc.package ];
}
```

**nix-darwin:**

```nix
darwinConfigurations.yourmac = nix-darwin.lib.darwinSystem {
  modules = [ ihc.darwinModules.default ./darwin-configuration.nix ];
};
```

```nix
# darwin-configuration.nix
{ config, ... }: {
  services.ihc.enable = true;
  # user defaults to system.primaryUser; mode defaults to "agent" ("daemon" for LaunchDaemon)
  environment.systemPackages = [ config.services.ihc.package ];
}
```

Other options: `onCalendar` (Linux default `"*-*-* 03:00:00"`), `randomizedDelay` (`"20m"`),
`startCalendarInterval` (Darwin default `{ Hour = 3; Minute = 0; }`), `mode` (`"agent"` or
`"daemon"` on nix-darwin), `logDir` (nix-darwin), `extraArgs` (appended to `ihc run`),
`environment`, `extraPath` (put your agent CLI here if the scheduled job cannot find it),
`package`.

## First run

```console
$ ihc adopt        # put the config trees under git
$ ihc docs regen   # the agent writes GOALS.md and MAINTENANCE.md
$ ihc check        # prove the current tree; changes nothing
```

After that, the timer or launchd job runs `ihc run` every night. Read the caution about
`ihc adopt` in [First run](docs/install.md#first-run) before you run it.

## Multi-host fleets and opt-in PR mode

A single flake can declare multiple `nixosConfigurations`, `darwinConfigurations`, and
`homeConfigurations` across `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

- **Default**: proves and activates only the current host (100% single-host compatible).
- **Fleet mode (`--fleet` / `IHC_FLEET=1` or `--hosts a,b` / `IHC_HOSTS=a,b`)**: proves every
  selected target (building natively buildable targets and evaluating cross-arch/cross-OS targets
  via `.drvPath`), reverting any bump that breaks another host in the fleet. Optional metadata
  lives in `ihc-fleet.json` or flake output `ihcFleet`.
- **Opt-in PR mode (`--pr` / `IHC_PR_MODE=1`)**: runs in an isolated git worktree, skips local
  activation, verifies the diff with the pre-push secret scan, pushes with `--force-with-lease`,
  and idempotently creates or updates a GitHub PR with a fleet verification matrix and AST/eval-graph
  summary. Use `--no-push` (`--pr-local-only`) to commit on the PR branch locally without pushing
  or calling `gh`.

```console
$ ihc check --fleet
$ ihc run --fleet --pr --pr-draft
```

## Steering ihc

The agent writes GOALS.md and MAINTENANCE.md into the flake dir and rewrites them when the system
changes. ihc reads these sections:

| Section | Example bullet | Effect |
|---|---|---|
| GOALS.md `## Invariants` | `` `services.openssh.enable` `` | the agent may not turn it off |
| `## Guarded units` | `- postgresql.service` | if it would restart, activate at next boot (NixOS) or defer (nix-darwin) |
| `## Health probes` | `- web: curl -sf localhost:8080/health` | if it stops passing after a switch, roll back |
| `## Busy checks` | `- render: pgrep -x blender` | if it exits 0, activate at next boot (NixOS) or defer (nix-darwin) |
| `## Security exceptions` | `- sudo_passwordless_wheel: laptop` | accept that finding |
| `## Aesthetic surfaces` | `- foot: .config/foot/foot.ini` | also check this file against the theme palette |
| `## Queue` | `- [ ] (risk: low) <task>` | `ihc run --improve` does one item |

All sections except Invariants go in MAINTENANCE.md. Details: [Steering ihc](docs/steering.md).

## The nightly run

1. Free disk space if needed (`nix-collect-garbage --delete-older-than 14d`, old boot entries on NixOS).
2. Commit your hand edits, so each ihc change is a separate commit (skipped in `--pr` worktree mode).
3. Bump inputs one at a time across all selected targets. The agent fixes a break; if it cannot, ihc
   reverts that bump. Heavy builds (more than `IHC_HEAVY_MINUTES` of local source builds) wait up to
   `IHC_HEAVY_DAYS` days; `--allow-heavy` forces them.
4. Prove every selected target: evaluate all, build natively buildable targets, dry-activate (systemd
   diff on NixOS, launchd plist diff on nix-darwin), and diff closures.
5. Pin unhashed fetches (found via Nix AST), and fix packages that CISA lists as exploited in the wild.
6. Activate locally (unless `--pr` or `--switch never`). ihc uses `boot` on NixOS or `defer` on
   nix-darwin when a guarded unit/job changes or a busy check hits. It rolls back on a health
   regression. An agent then reviews the activation. In `--pr` mode, ihc pushes and upserts the PR
   instead of activating.
7. Notify. Anything that needs you goes to `ihc pending list`.

Details: [The nightly run](docs/nightly-run.md).

## Safety

- Nothing activates or opens a PR without a passing proof across all selected targets.
- A real Nix AST parser (`nix_ast.py`) and optional before/after evaluated option snapshots
  (`nix_graph.py`) check every agent edit. ihc reverts any diff that touches `stateVersion`,
  `system.primaryUser`, filesystems, the bootloader, swap, users, sudo, sops, nix trust settings,
  `allowInsecure`, `hardware-configuration.nix`, or secret files, or that turns off ssh or an
  invariant (including nested blocks, `lib.mkForce`, and `let` indirection).
- Findings about ssh, the firewall, sudo, users, or macOS login/ALF settings are reported, never
  fixed for you.
- In default local mode, ihc never runs `git push` or `gh`. Even in explicit opt-in `--pr` mode,
  agents are strictly forbidden from running `git push`, `gh`, or activating, and ihc blocks pushes
  if the pre-push diff secret scan hits.
- ihc never runs `nix-collect-garbage -d` or a reboot.

Details: [Safety](docs/safety.md) and [Security](docs/security.md).

## Commands

| Command | Does |
|---|---|
| `ihc status` | last run, blocked inputs, pending decisions |
| `ihc check [--fleet] [--hosts …] [--eval-only]` | prove the current tree; never activates |
| `ihc bump [INPUT...] [--fleet] [--hosts …] [--pr]` | bump inputs; fix or revert each one |
| `ihc fix [--task TEXT] [--fleet] [--hosts …] [--pr]` | the agent fixes the build, or does the task |
| `ihc ask "PROBLEM" [--fleet] [--hosts …] [--pr]` | the agent finds and fixes a problem you describe |
| `ihc switch [--fleet] [--hosts …]` | prove selected targets, then activate local |
| `ihc review` | review the last activation, fix it if broken |
| `ihc run [--fleet] [--hosts …] [--pr]` | the nightly pipeline |
| `ihc security [--cve] [--fix] [--fleet] [--pr]` | privilege, credential, and CVE findings |
| `ihc aesthetics [--fix] [--fleet] [--pr]` | surfaces that do not use the theme palette |
| `ihc docs check\|regen` | check or rewrite GOALS.md and MAINTENANCE.md |
| `ihc pending list\|resolve ID` | decisions that need you |
| `ihc facts [--fleet] [--hosts …]` | what ihc knows about the system or fleet |
| `ihc adopt` | put the config trees under git |
| `ihc notify TITLE [BODY]` | send a desktop notification |
| `ihc mcp` | MCP server on stdio (`claude mcp add ihc -- ihc mcp`) |

`ihc <command> --help` shows the flags. Every run keeps its logs, diffs, and agent prompts in
`~/.local/state/ihc/runs/<id>/`. Exit codes: `0` ok, `1` failed, `75` another run holds the lock.

All flags, environment variables, and files: [Reference](docs/reference.md). Messages and what to
do: [Troubleshooting](docs/troubleshooting.md).

## Development

```console
$ uv run python -m unittest discover -s tests
$ nix flake check --no-build --all-systems
```

ihc is Python 3.12 or later, standard library only.

The documentation site is an Astro project in `site/` that builds the pages from `docs/*.md`. To
preview it: `cd site && npm ci && npm run dev`. The `docs` workflow deploys it to GitHub Pages on
each push to `master` that changes `docs/` or `site/`.
