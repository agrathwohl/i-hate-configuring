# Safety

## Agent policy

ihc verifies every agent edit before it proves it, using two structural layers:

1. **Nix AST verification (`nix_ast.py`).** Full-file AST diffing (`HEAD` vs working tree) across
   every changed `.nix` file plus AST hunk analysis. Comments (`#`, `/* ... */`) and unrelated
   strings are ignored; nested attrsets, dotted attrpaths, `lib.mkForce`/`mkDefault`/`mkOverride`,
   and `let`-bound indirection are all resolved and checked.
2. **Eval-graph invariant verification (`nix_graph.py`).** When before/after evaluated option
   snapshots are available, a batched pure-`builtins` `nix eval` verifies that no GOALS invariant
   regressed and no protected option changed effectively across imported modules.

When an edit breaks one of these rules, ihc:

- reverts the whole diff;
- keeps it as `rejected-N.diff` in the run directory;
- raises a `policy` decision and sends a critical notification.

| The agent must not | Reason |
|---|---|
| touch `stateVersion` (e.g. `system.stateVersion`, `home.stateVersion`) | stateVersion must never change |
| touch `system.primaryUser` | macOS primary user must never change |
| touch `fileSystems`, `boot.loader`, or `swapDevices` | hardware truth |
| touch `users.users` | user accounts |
| touch `sops` | secrets wiring |
| touch `security.sudo` (or `security.sudo-rs`) | sudo policy |
| disable `services.openssh.enable` (including via `mkForce`/`let`) or remove an enabling binding | remote access |
| touch `nix.settings.trusted*` | nix trust settings |
| touch `allowInsecure*` (`allowInsecure`, `allowInsecurePredicate`) | insecure-package gating |
| move or unpin an existing commit pin of an input (`?rev=` or a 40-digit hash) | your decision; adding a new pin is allowed |
| change `hardware-configuration.nix`, or a file named `*password`, `*secret`, `*token`, `*credentials`, `*.env`, `*.age`, or `*.gpg` | protected files |
| disable or remove a GOALS.md invariant option | your invariants |

The source of these rules is `FORBIDDEN_PATTERNS`, `PROTECTED_EVAL_OPTIONS`, and `FORBIDDEN_FILES`
in [`src/ihc/agent.py`](https://github.com/agrathwohl/i-hate-configuring/blob/master/src/ihc/agent.py).
Every agent prompt (`fix`, `ask`, `review`) also forbids the agent from activating, collecting
garbage, running `git push`, or running `gh` — even when PR mode is active.

## What ihc does in your git repositories

In default local mode:

- Before it starts work, it commits all uncommitted changes, with the message
  `chore(ihc): commit live drift before maintenance` and the file list.
- It commits each proven change separately: `bump(nixpkgs): a1b2c3d4..e5f6a7b8`,
  `fix: … (agent)`, `improve: …`, `security: fix … (agent)`, `docs: refresh …`.
- It reverts a failed change with `git reset --hard HEAD` and `git clean -fdq`. Result links stay.
- It never pushes, never runs `gh`, and never adds a remote.

> [!CAUTION]
> Do not edit the config trees while ihc runs in local mode.
>
> A revert removes all uncommitted changes, yours included. ihc commits your edits only at the
> start of its work. The lock file `~/.local/state/ihc/lock` exists while a run is active.

## Opt-in PR mode

Pull-request mode is strictly opt-in: it runs **only** when you pass `--pr` or set `IHC_PR_MODE=1`.
Setting secondary PR flags (`--pr-draft`, `--pr-base`, etc.) without `--pr` / `IHC_PR_MODE=1` does
not enable PR mode.

When PR mode is enabled:

- **Worktree isolation.** ihc creates a temporary git worktree under
  `~/.local/state/ihc/worktrees/<run-id>` on the PR branch (default `ihc/maintenance` for `run`,
  `ihc/<command>` for other commands). Your checked-out working tree and branch are never mutated.
  The worktree is always removed when the run ends while keeping the local PR branch ref.
- **No local activation.** PR mode always forces `--switch never` and skips `free_boot`, live-tree
  `adopt`, and post-activation review.
- **Proof and non-empty gates.** If the proof fails on any selected target or the branch has 0
  commits ahead of the base branch, ihc never pushes and never opens or edits a PR.
- **Pre-push secret scan.** Before pushing, ihc scans added diff lines (`base..head`) for secret
  literals and secret-looking files (redacting values in logs/artifacts). Any hit blocks the push.
- **Safe push and idempotent upsert.** New branches push with `git push -u`; existing branches push
  with `git push --force-with-lease=<branch>:<remote-oid>` so unexpected human commits on the remote
  branch are not overwritten. ihc then checks `gh pr list` and runs `gh pr edit` if an open PR
  already exists, else `gh pr create`.
- **Local-only dry run.** `--no-push` / `--pr-local-only` (`IHC_PR_NO_PUSH=1`) commits on the local
  PR branch and writes `pr-body.md` and `pr.json` in the run directory without pushing or invoking
  `gh`.

## Disk space

- When the store is short, ihc runs `nix-collect-garbage --delete-older-than 14d` (the number is
  `IHC_GC_KEEP_DAYS`) for your profile, and with sudo for the system (deleting only generations not
  pinned by the booted, active, or current system).
- ihc never runs `nix-collect-garbage -d`. That deletes every old generation, and those
  generations are the rollback targets.
- If the store is still short, ihc lists the profile links that are not current, with their
  closure sizes, in a `disk` decision. It does not delete them, because each one is a rollback
  target that someone made.
- On NixOS, when `/boot` is short, ihc removes stale boot entries, then system generations older
  than `IHC_GC_KEEP_DAYS`.

## What ihc never does

- In default local mode, it does not push, open PRs, or add a git remote (pushing requires explicit
  `--pr` or `IHC_PR_MODE=1`).
- Even in `--pr` mode, the agent never runs `git push`, `gh`, or activates anything.
- It does not reboot.
- It does not activate or push a configuration that has not passed the proof.
- It does not delete profile links or user data.
- It does not edit ssh, firewall, sudo, user, or group settings to fix a security finding.
