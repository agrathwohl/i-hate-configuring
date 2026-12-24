# Troubleshooting

Find the message that you see. Then do the action.

| You see | Cause | Action |
|---|---|---|
| `ihc: no flake.nix found; set IHC_FLAKE=/path/to/flake` | The flake is not in a default place. | Set `IHC_FLAKE`, in your shell and in the module's `environment`. |
| `another run holds the lock`, exit 75 | Another ihc process runs. | Wait for it. This is not a failure. |
| `No agent CLI is logged in` | Every agent failed its login probe. | `ihc pending list` shows the reason for each agent. Log in, then resolve the decision. |
| `no login file (…)` in the probe line | The CLI has no login file: `~/.claude/.credentials.json`, `~/.codex/auth.json`, or `~/.local/share/opencode/auth.json`. | Log in to that CLI. |
| `not installed` in the probe line, from the scheduled job only | The job's `PATH` does not include the CLI. | Add its package to `extraPath`. |
| `Agent usage limit hit` | The subscription limit is reached. | Nothing. The next run tries again. |
| `sudo -n unavailable: system activation disabled` | sudo asks for a password. | Give your user passwordless sudo, or accept home-manager-only activation. |
| `Disk nearly full: eval-only maintenance` | The store is below `IHC_MIN_STORE_FREE_GIB` after garbage collection. | Free space, or read the `disk` decision. |
| `/boot is full` | Less than 1.25 times one kernel and initrd is free (NixOS). | Remove old system profiles, lower `boot.loader.systemd-boot.configurationLimit`, or make `/boot` larger. |
| `REBOOT NEEDED` | On NixOS, the kernel, drivers, or a guarded unit changed, or a busy check hit. | Reboot when convenient. |
| `ACTIVATION DEFERRED` | On nix-darwin, a guarded launchd job changed or a busy check hit. | Run `sudo darwin-rebuild switch --flake <dir>` when convenient. |
| `ROLLED BACK after health regression` | The system got worse after the switch. | Read `health.json` in the run directory. |
| `Agent change rejected` | The agent edit broke the AST or eval-graph [agent policy](safety.md#agent-policy). | Read `rejected-N.diff`. Apply it by hand if you agree. |
| `blocked: <input>` | The agent could not fix that bump (on the local host or a fleet target). | After 3 runs, a `bump` decision opens. Fix by hand or pin the input. |
| `deferred <input>: rebuilds from source` | A [heavy build](nightly-run.md#heavy-builds). | Wait, or run `ihc run --allow-heavy`. |
| `WARNING: only 1 system generation kept` | There is no rollback target (NixOS or nix-darwin). | Keep more generations. |
| `no targets matched` (or `FleetSelectionError`) | A `--hosts` / `IHC_HOSTS` selector matched no target in the flake. | Run `ihc facts --fleet` to see available target ids, names, and tags. |
| PR blocked by secret scan (`diff_secret_check`) | Added lines or files in `base..head` matched a secret pattern. | Remove the literal, move it to sops/agenix, and rerun `--pr`. |
| PR push rejected (`--force-with-lease`) | Someone pushed commits to the remote PR branch concurrently. | Inspect the remote PR branch, merge or delete it, then rerun `--pr`. |
| `unresolved path`, `beyond EOF`, or `is a blank line` | A citation in the host documents is dead. | Correct the citation, or run `ihc docs regen`. |
| An image file is missing from the build | `ihc adopt` untracked it. | Run `git add -f <file>` in the config tree. |

For any run, the full record is in `~/.local/state/ihc/runs/<id>/`. Start with `report.md`, then
`notes.log` (and `pr.json` / `pr-body.md` for `--pr` runs). To see the output of each command as
it happens, run with `ihc -v`.
