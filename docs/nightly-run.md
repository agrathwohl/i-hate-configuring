# The nightly run

## Sequence

`ihc run` does these steps in this order.

1. **Lock and mine.** Take the run lock. A second `ihc` stops with exit 75. Mine the facts of the
   system (and fleet targets when `--fleet` or `--hosts` is active) via Nix AST and flake-graph
   inspection (including transitive `follows` and cross-file home-manager input tracking).
2. **Store space.** If `/nix/store` has less than `IHC_MIN_STORE_FREE_GIB` free, collect garbage
   ([Disk space](safety.md#disk-space)). If it is still short, this run proves by evaluation only
   and activates nothing.
3. **sudo.** Without passwordless sudo, activate home-manager only.
4. **Adopt and /boot.** In local mode, put the trees under git; on NixOS, if `/boot` has too little
   space, remove the boot entries of deleted generations, then delete system generations older than
   `IHC_GC_KEEP_DAYS`. If `/boot` is still short, do not activate the system. (Skipped in `--pr`
   mode.)
5. **Commit your edits.** In local mode, commit what you changed by hand, so that each change ihc
   makes is a separate commit. A `flake.lock` that moved outside a bump is named in that commit.
6. **Bump.** Update inputs one at a time, `nixpkgs` first. Skip inputs pinned to a commit and local
   inputs. Prove every selected target (in fleet mode, a break on any host fails the bump). A break
   goes to the fix loop. If the loop fails, revert the lock and the agent's edits, and mark the
   input blocked. Defer [heavy builds](#heavy-builds).
7. **Improve.** With `--improve`, do one queue item from MAINTENANCE.md.
8. **Pin fetches.** Pin unhashed remote fetches found by the AST scanner that passed the
   [security gates](security.md#what-ihc-fixes).
9. **Final proof.** Prove all selected targets on the final tree. ihc reuses the last bump's proof
   when nothing changed after it. A failure goes to the fix loop.
10. **CVE scan.** When a scan is due, scan the proved closures and fix packages that are
    [exploited in the wild](security.md#exploited-in-the-wild).
11. **Activate and review — or publish PR.**
    - In local mode: activate local activatable targets per `--switch`, home-manager first, then
      the system. An agent then [reviews](#review-after-activation) each activation. Non-local fleet
      targets are proved only, never activated on this machine.
    - In `--pr` mode: skip activation and review; run the pre-push secret scan, push the PR branch
      (unless `--no-push`), and create or update the GitHub PR.
12. **Report.** Write the report and `security.json`. Raise pending decisions. Write the host
    documents again if the facts changed. Send one notification.

## Switch policy

| `--switch` | Activates |
|---|---|
| `auto` (default) | local home-manager, then local system |
| `hm-only` | local home-manager only |
| `system-only` | local system only |
| `never` | nothing; proofs and commits still happen |

A short store, a short `/boot` (NixOS), no passwordless sudo, or `--pr` narrows the policy for
that run (`--pr` always forces `never`).

## switch, boot, or defer

On **NixOS**, `switch` activates the new system now, and `boot` makes it the default boot entry and
leaves the running system untouched until you reboot. ihc uses `boot` when one of these is true:

- The kernel, the initrd, the kernel modules, or the NVIDIA driver (`nvidia-smi`) changed.
- dry-activate says that a guarded systemd unit would restart or stop.
- A busy check exits 0.

On **nix-darwin**, macOS has no next-boot activation. ihc dry-activates by diffing the generated
`Library/LaunchDaemons` and `Library/LaunchAgents` property lists (`plistlib`) against the active
generation. When a guarded launchd label would restart or stop, or a busy check exits 0, ihc uses
`defer`: it leaves `/nix/var/nix/profiles/system` untouched and sends an `ACTIVATION DEFERRED`
notification with the manual activation command.

Guarded patterns are your `## Guarded units`, `IHC_GUARDED_UNITS`, and the built-in pattern lists:

- **NixOS:** `display-manager`, `greetd`, `sddm`, `gdm`, `docker`, `podman`, `containerd`,
  `libvirtd`, `postgresql`, `mysql`, `mariadb`, `redis`, `pipewire`, `pulseaudio`, `jack`.
- **nix-darwin:** `org.nixos.nix-daemon`, `nix-daemon`, `tailscale`, `com.docker`, `colima`,
  `orbstack`, `postgresql`, `mariadb`, `mysql`, `redis`, `yabai`, `skhd`, `aerospace`, `openssh`.

A `boot` activation on NixOS sends a `REBOOT NEEDED` notification (the previous generation stays in
the boot menu). home-manager always activates at once.

## Health check and rollback

Before and after a local system `switch`, ihc records:

- **NixOS:** failed and active systemd units (system and user), listening ports (`ss`), default
  route (`ip route`), and health probes.
- **nix-darwin:** `launchctl list` non-zero/crashed jobs and loaded labels (system and user),
  listening ports (`lsof`), default route (`route -n get default`), and health probes.

A new failed unit or crashed launchd job, a service that stopped, a lost port or route, or a probe
that stopped passing is a regression. ihc then rolls back:

- **NixOS:** `nix-env -p /nix/var/nix/profiles/system --rollback`, then
  `switch-to-configuration switch`.
- **nix-darwin:** `nix-env -p /nix/var/nix/profiles/system --rollback`, `<prev>/activate-user` if
  present (legacy nix-darwin), then `sudo /nix/var/nix/profiles/system/activate`.

A switch that fails also rolls back. The evidence is in `health.json`. When fewer than 2 system
generations exist (on NixOS or nix-darwin), there is no rollback target and ihc sends a warning.

home-manager has no rollback, and the health probes run only around a system switch. The review
after activation covers home-manager.

## Review after activation

After each local activation, an agent gets the closure diff, the touched units or launchd jobs,
their status, failed units/jobs, and logs since the activation (`journalctl` on NixOS; `launchctl
print`, `log show`, and `~/Library/Logs` on nix-darwin). It checks that the changed programs work,
with their real tools and logs. Its verdict is `HEALTHY`, `FIXED`, or `BLOCKED`.

If it finds a regression in the configuration, it fixes it. ihc checks the fix against the AST and
eval-graph agent policy and proves it.

- ihc activates a home-manager fix at once.
- A system fix is committed, and the next run activates it.
- A `BLOCKED` verdict raises a `review` decision.

`ihc switch --no-review` skips the review.

## Pull-request mode

With `--pr` (or `IHC_PR_MODE=1`), `run`, `bump`, `fix`, `security`, `aesthetics`, and `ask` execute
inside an isolated git worktree on a PR branch (default `ihc/maintenance` for `run`, `ihc/<cmd>`
for other commands) and never activate locally:

1. All selected targets (single host or `--fleet`) are proved in the worktree.
2. On a passing proof with commits ahead of the base branch, ihc runs the pre-push secret scan.
3. Unless `--no-push` is set, ihc pushes (with `--force-with-lease` when updating an existing PR
   branch) and idempotently creates or updates the PR via `gh`.
4. The PR body (`pr-body.md` in the run directory) includes a fleet verification table (target,
   kind, system, proof level, status, closure size and delta), the AST & eval-graph verification
   summary, bumped/blocked/deferred inputs, commit list, and collapsible closure diffs.

## Heavy builds

A `nixpkgs` update can force local builds of packages that no binary cache has: CUDA variants,
overrides, packages pinned to a commit. ihc records the build time of each derivation from the
`-L` build log, in `build-ledger.json`.

Before it proves a bump, ihc runs `nix build --dry-run`. If the known build time of the local
builds is more than `IHC_HEAVY_MINUTES` (20), ihc:

- defers the bump and restores the lock;
- names the package and its build time in the notification and in `ihc status`;
- adds a queue item: give the package its own slow-moving input.

When a deferral is `IHC_HEAVY_DAYS` (7) days old, the bump goes ahead. `--allow-heavy` on `ihc run`
or `ihc bump` lets it go ahead now. The same check applies to CVE fixes.

## Time limits

| Limit | Default | When it is reached |
|---|---|---|
| `IHC_RUN_DEADLINE` | 21600 s (6 h) | The run starts no new bump, fix, or CVE work. |
| `IHC_AGENT_TIMEOUT` | 3600 s (1 h) | ihc stops that agent call. |
| `IHC_PROBE_TIMEOUT` | 180 s | The agent counts as not logged in for this run. |
| `IHC_CVE_TIMEOUT` | 2400 s (40 min) | ihc stops the scan and reports the failure. |
