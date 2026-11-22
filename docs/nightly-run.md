# The nightly run

## Sequence

`ihc run` does these steps in this order.

1. **Lock and mine.** Take the run lock. A second `ihc` stops with exit 75. Mine the facts of the
   system.
2. **Store space.** If `/nix/store` has less than `IHC_MIN_STORE_FREE_GIB` free, collect garbage
   ([Disk space](safety.md#disk-space)). If it is still short, this run proves by evaluation only
   and activates nothing.
3. **sudo.** Without passwordless sudo, activate home-manager only.
4. **Adopt and /boot.** Put the trees under git. If `/boot` has too little space, remove the boot
   entries of deleted generations, then delete system generations older than `IHC_GC_KEEP_DAYS`.
   If it is still short, do not activate the system.
5. **Commit your edits.** Commit what you changed by hand, so that each change ihc makes is a
   separate commit. A `flake.lock` that moved outside a bump is named in that commit.
6. **Bump.** Update inputs one at a time, `nixpkgs` first. Skip inputs pinned to a commit and local
   inputs. A break goes to the fix loop. If the loop fails, revert the lock and the agent's edits,
   and mark the input blocked. Defer [heavy builds](#heavy-builds).
7. **Improve.** With `--improve`, do one queue item from MAINTENANCE.md.
8. **Pin fetches.** Pin unhashed remote fetches that passed the
   [security gates](security.md#what-ihc-fixes).
9. **Final proof.** Prove the final tree. ihc uses the last bump's proof again when nothing changed
   after it. A failure goes to the fix loop.
10. **CVE scan.** When a scan is due, scan the proved closures and fix packages that are
    [exploited in the wild](security.md#exploited-in-the-wild).
11. **Activate and review.** Activate per `--switch`, home-manager first, then the system. An agent
    then [reviews](#review-after-activation) each activation.
12. **Report.** Write the report and `security.json`. Raise pending decisions. Write the host
    documents again if the facts changed. Send one notification.

## Switch policy

| `--switch` | Activates |
|---|---|
| `auto` (default) | home-manager, then the system |
| `hm-only` | home-manager only |
| `system-only` | the system only |
| `never` | nothing; proofs and commits still happen |

A short store, a short `/boot`, or no passwordless sudo narrows the policy for that run.

## switch or boot

`switch` activates the new system now. `boot` makes it the default boot entry and leaves the
running system untouched until you reboot. ihc uses `boot` when one of these is true:

- The kernel, the initrd, the kernel modules, or the NVIDIA driver (`nvidia-smi`) changed.
- dry-activate says that a guarded unit would restart or stop.
- A busy check exits 0.

Guarded units are your `## Guarded units`, `IHC_GUARDED_UNITS`, and a built-in pattern list:
`display-manager`, `greetd`, `sddm`, `gdm`, `docker`, `podman`, `containerd`, `libvirtd`,
`postgresql`, `mysql`, `mariadb`, `redis`, `pipewire`, `pulseaudio`, `jack`.

A boot-mode activation sends a `REBOOT NEEDED` notification. The previous generation stays in the
boot menu. home-manager always activates at once.

## Health check and rollback

Before and after a system `switch`, ihc records:

- failed units, system and user;
- active units, system and user;
- listening ports and the default route;
- the result of each health probe.

A new failed unit, a unit that stopped, a lost port or route, or a probe that stopped passing is a
regression. ihc then rolls back: `nix-env --rollback` on the system profile, then
`switch-to-configuration switch`. A switch that fails also rolls back. The evidence is in
`health.json`.

When fewer than 2 system generations exist, there is no rollback target, and ihc sends a warning.

> [!NOTE]
> The rollback is tested only with a simulated health regression.

home-manager has no rollback, and the health probes run only around a system switch. The review
after activation covers home-manager.

## Review after activation

After each activation, an agent gets the closure diff, the units that the activation touched,
their status, the failed units, and the journal since the activation. It checks that the changed
programs work, with their real tools and logs. Its verdict is `HEALTHY`, `FIXED`, or `BLOCKED`.

If it finds a regression in the configuration, it fixes it. ihc checks the fix against the agent
policy and proves it.

- ihc activates a home-manager fix at once.
- A system fix is committed, and the next run activates it.
- A `BLOCKED` verdict raises a `review` decision.

`ihc switch --no-review` skips the review.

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
