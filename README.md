# ihc (i-hate-configuring)

Unattended maintenance for a flake-based NixOS, nix-darwin, or home-manager config. Each night ihc
bumps flake inputs one at a time, builds and dry-activates the result, has a logged-in agent CLI
fix what breaks, activates only what passed, and rolls back on a health regression.

**Documentation:** [`docs/`](docs/README.md), also published at
<https://agrathwohl.github.io/i-hate-configuring/>.

## Requirements

- A flake in `/etc/nixos`, `~/.config/nix-darwin`, or `~/.config/home-manager` (else set `IHC_FLAKE`).
- `claude`, `opencode`, or `codex`, logged in with a subscription. API keys are never used.
- Passwordless `sudo` for system activation. Without it, ihc activates home-manager only.
- nix-darwin uses the same code as NixOS, but nobody has tested it yet.

The agent runs with its permission prompts off. Read the warning in
[Installation](docs/install.md#requirements) before you install.

## Install

```nix
# flake.nix
inputs.ihc.url = "github:agrathwohl/i-hate-configuring";
inputs.ihc.inputs.nixpkgs.follows = "nixpkgs";
```

Use one of the two modules.

**home-manager** (if home-manager runs inside NixOS, use `home-manager.sharedModules` instead):

```nix
homeConfigurations."you" = home-manager.lib.homeManagerConfiguration {
  pkgs = nixpkgs.legacyPackages.x86_64-linux;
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

Other options: `onCalendar` (default `"*-*-* 03:00:00"`), `randomizedDelay` (`"20m"`), `extraArgs`
(appended to `ihc run`), `environment`, `extraPath` (put your agent CLI here if the timer cannot
find it), `package`.

## First run

```console
$ ihc adopt        # put the config trees under git
$ ihc docs regen   # the agent writes GOALS.md and MAINTENANCE.md
$ ihc check        # build and dry-activate; changes nothing
```

After that, the timer runs `ihc run` every night. Read the caution about `ihc adopt` in
[First run](docs/install.md#first-run) before you run it.

## Steering ihc

The agent writes GOALS.md and MAINTENANCE.md into the flake dir and rewrites them when the system
changes. ihc reads these sections:

| Section | Example bullet | Effect |
|---|---|---|
| GOALS.md `## Invariants` | `` `services.openssh.enable` `` | the agent may not turn it off |
| `## Guarded units` | `- postgresql.service` | if it would restart, activate at next boot |
| `## Health probes` | `- web: curl -sf localhost:8080/health` | if it stops passing after a switch, roll back |
| `## Busy checks` | `- render: pgrep -x blender` | if it exits 0, activate at next boot |
| `## Security exceptions` | `- sudo_passwordless_wheel: laptop` | accept that finding |
| `## Aesthetic surfaces` | `- foot: .config/foot/foot.ini` | also check this file against the theme palette |
| `## Queue` | `- [ ] (risk: low) <task>` | `ihc run --improve` does one item |

All sections except Invariants go in MAINTENANCE.md. Details: [Steering ihc](docs/steering.md).

## The nightly run

1. Free disk space if needed (`nix-collect-garbage --delete-older-than 14d`, old boot entries).
2. Commit your hand edits, so each ihc change is a separate commit.
3. Bump inputs one at a time. The agent fixes a break; if it cannot, ihc reverts that bump. Heavy
   builds (more than `IHC_HEAVY_MINUTES` of local source builds) wait up to `IHC_HEAVY_DAYS` days;
   `--allow-heavy` forces them.
4. Build, dry-activate, and diff the result.
5. Pin unhashed fetches, and fix packages that CISA lists as exploited in the wild.
6. Activate. ihc uses `boot` instead of `switch` when the kernel or a guarded unit changes, or a
   busy check hits. It rolls back on a health regression. An agent then reviews the activation.
7. Notify. Anything that needs you goes to `ihc pending list`.

Details: [The nightly run](docs/nightly-run.md).

## Safety

- Nothing activates without a passing build and dry-activate.
- ihc reverts an agent diff that touches `stateVersion`, filesystems, the bootloader, swap, users,
  sudo, sops, nix trust settings, `hardware-configuration.nix`, or secret files, or that turns off
  ssh or an invariant (`FORBIDDEN_PATTERNS` in `agent.py`).
- Findings about ssh, the firewall, sudo, or users are reported, never fixed for you.
- ihc never runs `git push`, `nix-collect-garbage -d`, or a reboot.

Details: [Safety](docs/safety.md) and [Security](docs/security.md).

## Commands

| Command | Does |
|---|---|
| `ihc status` | last run, blocked inputs, pending decisions |
| `ihc check` | build and dry-activate; never activates |
| `ihc bump [INPUT...]` | bump inputs; fix or revert each one |
| `ihc fix [--task TEXT]` | the agent fixes the build, or does the task |
| `ihc ask "PROBLEM"` | the agent finds and fixes a problem you describe |
| `ihc switch` | prove, then activate |
| `ihc review` | review the last activation, fix it if broken |
| `ihc run` | the nightly pipeline |
| `ihc security [--cve] [--fix]` | privilege, credential, and CVE findings |
| `ihc aesthetics [--fix]` | surfaces that do not use the theme palette |
| `ihc docs check\|regen` | check or rewrite GOALS.md and MAINTENANCE.md |
| `ihc pending list\|resolve ID` | decisions that need you |
| `ihc facts` | what ihc knows about the system |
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
$ nix flake check
```

ihc is Python 3.12 or later, standard library only.

The documentation site is an Astro project in `site/` that builds the pages from `docs/*.md`. To
preview it: `cd site && npm ci && npm run dev`. The `docs` workflow deploys it to GitHub Pages on
each push to `master` that changes `docs/` or `site/`.
