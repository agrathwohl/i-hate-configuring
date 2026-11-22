# Reference

## Commands

`--flake DIR` and `-v` go before the command and apply to all commands.
`ihc <command> --help` shows the flags.

| Command | Flags | Does |
|---|---|---|
| `status` | | Facts summary, last run, blocked and deferred inputs, pending decisions. |
| `facts` | `--json`, `--static` | Mine the system. `--static` reads the config files only. |
| `adopt` | | Put the config trees under git. |
| `check` | `--target`, `--eval-only`, `--force` | Prove the current tree. Never activates. `--force` builds when the store is short. |
| `bump` | `[INPUT…]`, `--max-attempts N`, `--allow-heavy` | Update inputs one at a time. Fix or revert each one. |
| `fix` | `--target`, `--task TEXT`, `--max-attempts N`, `--eval-only` | The agent repairs the failing build, or does the task. Then ihc proves it. |
| `ask` | `"PROBLEM"` | The agent finds and fixes a problem that you describe ([ihc ask](tools.md#ihc-ask)). |
| `switch` | `--target`, `--mode`, `--force`, `--no-review` | Prove, then activate. `--mode` is `auto`, `switch`, or `boot`. `--force` activates the system when `/boot` is short. |
| `review` | `--target`, `--since`, `--activate` | Review an activation that already happened ([ihc review](tools.md#ihc-review)). |
| `run` | `--switch`, `--no-bump`, `--inputs …`, `--max-attempts N`, `--allow-heavy`, `--improve`, `--improve-risk` | The [nightly run](nightly-run.md). `--improve-risk` is `low`, `medium`, or `high`. |
| `docs` | `check` or `regen`, `--dir PATH` | Check the citations in the host documents, or write them again. |
| `security` | `--json`, `--fix`, `--cve`, `--max-attempts N` | Security findings. `--fix` pins unhashed fetches. `--cve` adds a CVE scan. |
| `aesthetics` | `--json`, `--fix`, `--generation PATH`, `--max-attempts N` | Theme drift. `--generation` scans a built generation. |
| `pending` | `list` or `resolve ID` | The decisions that need you. |
| `notify` | `TITLE [BODY]`, `-u`, `-q` | Send a notification and log it. `-u` is `low`, `normal`, or `critical`. `-q` exits 0 without a desktop. |
| `mcp` | | The [MCP server](tools.md#mcp-server). |

`--target` is `all`, `system`, or `hm` (for `review`: `hm` or `system`). `--max-attempts` defaults
to 3.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `IHC_FLAKE` | autodetected | The flake directory ([Requirements](install.md#requirements)). |
| `IHC_HM_ATTR` | `user@host`, else `user`, else the first | The `homeConfigurations` entry. |
| `IHC_DOCS_DIR` | the flake directory | Where GOALS.md and MAINTENANCE.md are. |
| `IHC_SEED_DOCS` | unset | A directory to copy the host documents from, on `adopt`. |
| `IHC_STATE_DIR` | `~/.local/state/ihc` | Runs, history, decisions, and ledgers ([Files](#files)). |
| `IHC_AGENTS` | `claude,opencode,codex` | The agents to try, in order. |
| `IHC_AGENT_TIMEOUT` | `3600` | Seconds for one agent call. |
| `IHC_PROBE_TIMEOUT` | `180` | Seconds for one login probe. |
| `IHC_RUN_DEADLINE` | `21600` | Seconds after which a run starts no new work. |
| `IHC_MIN_STORE_FREE_GIB` | `10` | Free store space below which ihc does not build. |
| `IHC_GC_KEEP_DAYS` | `14` | Garbage collection keeps generations newer than this. |
| `IHC_GUARDED_UNITS` | unset | More guarded units, comma-separated. |
| `IHC_HEAVY_MINUTES` | `20` | Local build time that makes a bump heavy. |
| `IHC_HEAVY_DAYS` | `7` | Days that ihc defers a heavy bump. |
| `IHC_CVE_DAYS` | `1` | Days between nightly CVE scans. `0` turns them off. |
| `IHC_CVE_TIMEOUT` | `2400` | Seconds for one CVE scan. |
| `IHC_SECURITY_GRACE_DAYS` | `1` | Days that a new finding waits before an automatic fix. |
| `IHC_SECURITY_BACKOFF_DAYS` | `30` | Days before ihc tries a failed fix again. |
| `IHC_NO_DESKTOP` | unset | Set it to send no desktop notifications. |
| `IHC_VERBOSE` | unset | `1` is the same as `-v`. |

## Files

All files are under `~/.local/state/ihc/` (`IHC_STATE_DIR`).

| Path | Holds |
|---|---|
| `runs/<id>/` | One [evidence bundle](#evidence-bundle) for each run, for example `runs/20261120-031204-run/`. ihc keeps the newest 30. |
| `pending/` | One JSON file for each pending decision. |
| `history.jsonl` | One line for each run: result, bumps, blocks, closure size, activation. |
| `notifications.log` | Every notification. |
| `build-ledger.json` | The known build time of each derivation. |
| `heavy-bumps.json` | Deferred heavy bumps and their age. |
| `security-state.json` | First sight and last attempt of each security finding. |
| `kev.json`, `cve-last`, `vulnix-cache/` | The CISA catalog, the date of the last scan, and the vulnix database. |
| `docs-fingerprint` | The facts that the host documents were last written from. |
| `lock`, `last-run` | The run lock, and the id of the last run. |

## Evidence bundle

| File | Holds |
|---|---|
| `report.md`, `report.json` | The verdict and every step. |
| `notes.log` | The narration of the run. |
| `NN-name.cmd`, `.out`, `.err`, `.exit` | One set for each command. |
| `facts.json` | The mined facts. |
| `system-diff.txt`, `hm-diff.txt` | Closure diffs. |
| `prompt-N.md` | Every prompt sent to an agent. |
| `fix-N.diff`, `rejected-N.diff`, `review-fix.diff`, `review-rejected.diff` | Agent diffs, kept or reverted. |
| `health.json` | Health before and after a system switch. |
| `post-hm.md`, `post-system.md` | The evidence that the review read. |
| `security.json` | The security report of a nightly run. |

Only the newest 3 bundles keep the result links that hold their built closures in the store.
Older bundles keep only their files.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | A proof, activation, or other step failed. For `ask`: a verdict other than `FIXED`. For `review`: a verdict other than `HEALTHY` or `FIXED`. For `bump`: an input is blocked. |
| `75` | Another ihc run holds the lock. The systemd units count this as success. |
