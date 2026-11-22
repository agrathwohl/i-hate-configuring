# Safety

## Agent policy

ihc reads each agent diff before it proves it. When the diff breaks one of these rules, ihc:

- reverts the whole diff;
- keeps it as `rejected-N.diff` in the run directory;
- raises a `policy` decision and sends a critical notification.

| The agent must not | Reason |
|---|---|
| add a line with `stateVersion` | stateVersion must never change |
| touch `fileSystems."…"`, `boot.loader.*`, or `swapDevices` | hardware truth |
| touch `users.users.*` | user accounts |
| touch `sops` | secrets wiring |
| touch `security.sudo` | sudo policy |
| set `services.openssh.enable = false`, or remove a line that sets it to `true` | remote access |
| touch `nix.settings.trusted*` | nix trust settings |
| touch `allowInsecure` | insecure-package gating |
| move an existing commit pin of an input (`?rev=` or a 40-digit hash) | your decision; a new pin is allowed |
| change `hardware-configuration.nix`, or a file named `*password`, `*secret`, `*token`, `*credentials`, `*.env`, `*.age`, or `*.gpg` | protected files |
| set a GOALS.md invariant to `false`, `no`, or `0`, or remove a line that sets it to `true` | your invariants |

The source of these rules is `FORBIDDEN_PATTERNS` and `FORBIDDEN_FILES` in
[`src/ihc/agent.py`](https://github.com/agrathwohl/i-hate-configuring/blob/master/src/ihc/agent.py).
The agent prompt also tells the agent not to activate, collect garbage, or push.

## What ihc does in your git repositories

- Before it starts work, it commits all uncommitted changes, with the message
  `chore(ihc): commit live drift before maintenance` and the file list.
- It commits each proven change separately: `bump(nixpkgs): a1b2c3d4..e5f6a7b8`,
  `fix: … (agent)`, `improve: …`, `security: fix … (agent)`, `docs: refresh …`.
- It reverts a failed change with `git reset --hard HEAD` and `git clean -fdq`. Result links stay.
- It never pushes and never adds a remote.

> [!CAUTION]
> Do not edit the config trees while ihc runs.
>
> A revert removes all uncommitted changes, yours included. ihc commits your edits only at the
> start of its work. The lock file `~/.local/state/ihc/lock` exists while a run is active.

## Disk space

- When the store is short, ihc runs `nix-collect-garbage --delete-older-than 14d` (the number is
  `IHC_GC_KEEP_DAYS`) for your profile, and with sudo for the system.
- ihc never runs `nix-collect-garbage -d`. That deletes every old generation, and those
  generations are the rollback targets.
- If the store is still short, ihc lists the profile links that are not current, with their
  closure sizes, in a `disk` decision. It does not delete them, because each one is a rollback
  target that someone made.
- When `/boot` is short, ihc removes stale boot entries, then system generations older than
  `IHC_GC_KEEP_DAYS`.

## What ihc never does

- It does not push, and it does not add a git remote.
- It does not reboot.
- It does not activate a configuration that has not passed the proof.
- It does not delete profile links or user data.
- It does not edit ssh, firewall, sudo, user, or group settings to fix a security finding.
