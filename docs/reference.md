# Reference

## Commands

`--flake DIR` and `-v` go before the command and apply to all commands.
`ihc <command> --help` shows the flags.

| Command | Flags | Does |
|---|---|---|
| `status` | `--fleet`, `--hosts` | Facts summary, last run, blocked and deferred inputs, pending decisions. |
| `facts` | `--json`, `--static`, `--fleet`, `--hosts` | Mine the system (or fleet). `--static` reads the config files only. |
| `adopt` | | Put the config trees under git. |
| `check` | `--target`, `--fleet`, `--hosts`, `--eval-only`, `--force` | Prove the current tree across selected targets. Never activates. `--force` builds when the store is short. |
| `bump` | `[INPUT…]`, `--max-attempts N`, `--allow-heavy`, `--fleet`, `--hosts`, `--eval-only`, [PR flags](#pr-mode-flags) | Update inputs one at a time across selected targets. Fix or revert each one. |
| `fix` | `--target`, `--task TEXT`, `--max-attempts N`, `--fleet`, `--hosts`, `--eval-only`, [PR flags](#pr-mode-flags) | The agent repairs the failing build, or does the task. Then ihc proves it. |
| `ask` | `"PROBLEM"`, `--fleet`, `--hosts`, [PR flags](#pr-mode-flags) | The agent finds and fixes a problem that you describe ([ihc ask](tools.md#ihc-ask)). |
| `switch` | `--target`, `--mode`, `--fleet`, `--hosts`, `--force`, `--no-review` | Prove selected targets, then activate local targets. `--mode` is `auto`, `switch`, `boot`, or `defer`. `--force` activates the system when `/boot` is short. |
| `review` | `--target`, `--since`, `--activate` | Review an activation that already happened ([ihc review](tools.md#ihc-review)). |
| `run` | `--switch`, `--no-bump`, `--inputs …`, `--max-attempts N`, `--allow-heavy`, `--improve`, `--improve-risk`, `--fleet`, `--hosts`, `--eval-only`, [PR flags](#pr-mode-flags) | The [nightly run](nightly-run.md). `--improve-risk` is `low`, `medium`, or `high`. |
| `docs` | `check` or `regen`, `--dir PATH`, `--fleet`, `--hosts` | Check the citations in the host documents, or write them again. |
| `security` | `--json`, `--fix`, `--cve`, `--max-attempts N`, `--fleet`, `--hosts`, `--eval-only`, [PR flags](#pr-mode-flags) | Security findings (Nix AST + eval + darwin + CVE). `--fix` pins unhashed fetches. `--cve` adds a CVE scan. |
| `aesthetics` | `--json`, `--fix`, `--generation PATH`, `--max-attempts N`, `--fleet`, `--hosts`, `--eval-only`, [PR flags](#pr-mode-flags) | Theme drift. `--generation` scans a built generation. |
| `pending` | `list` or `resolve ID` | The decisions that need you. |
| `notify` | `TITLE [BODY]`, `-u`, `-q` | Send a notification and log it. `-u` is `low`, `normal`, or `critical`. `-q` exits 0 without a desktop. |
| `mcp` | | The [MCP server](tools.md#mcp-server). |

`--target` is `all`, `system`, or `hm` (for `review`: `hm` or `system`). `--max-attempts` defaults
to 3. `--hosts` accepts comma-separated target selectors (`id`, `name`, `kind:<k>`, `tag:<t>`, or
glob).

### PR mode flags

Available on `run`, `bump`, `fix`, `security`, `aesthetics`, and `ask`:

| Flag | Default | Meaning |
|---|---|---|
| `--pr` | off | Explicit opt-in: run in an isolated worktree, skip local activation, push and open/update a GitHub PR. |
| `--pr-base BRANCH` | repo default branch | Target base branch for the PR. |
| `--pr-branch BRANCH` | `ihc/maintenance` (`run`), `ihc/<cmd>` (others) | Head branch name for the PR. |
| `--pr-remote REMOTE` | `origin` | Git remote to push to. |
| `--pr-title TEXT` | generated | PR title override. |
| `--pr-draft` | off | Open a new PR as a draft. |
| `--pr-labels LIST` | none | Comma-separated PR labels. |
| `--no-push` / `--pr-local-only` | off | Commit locally on the PR branch and write `pr-body.md`/`pr.json` without pushing or calling `gh`. |

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `IHC_FLAKE` | autodetected | The flake directory ([Requirements](install.md#requirements)). |
| `IHC_HM_ATTR` | `user@host`, else `user`, else the first | The `homeConfigurations` entry. |
| `IHC_FLEET` | unset | Set to `1` to enable multi-host fleet discovery and proof. |
| `IHC_HOSTS` | unset | Comma-separated fleet target selectors (same syntax as `--hosts`). |
| `IHC_LOCAL_SYSTEM` | autodetected | Override the detected Nix system tuple (e.g. `x86_64-linux`, `aarch64-darwin`). |
| `IHC_EXTRA_PLATFORMS` | from `nix config show extra-platforms` | Comma- or space-separated extra buildable Nix platforms (e.g. Rosetta or binfmt). |
| `IHC_EVAL_POLICY` | `1` | Set to `0` to skip before/after `nix eval` option snapshots during agent policy checks (AST diff still runs). |
| `IHC_PR_MODE` | unset | Set to `1` to opt into PR mode (same as `--pr`). |
| `IHC_PR_BASE` | unset | Default for `--pr-base`. |
| `IHC_PR_BRANCH` | unset | Default for `--pr-branch`. |
| `IHC_PR_REMOTE` | `origin` | Default for `--pr-remote`. |
| `IHC_PR_TITLE` | unset | Default for `--pr-title`. |
| `IHC_PR_DRAFT` | unset | Set to `1` to open new PRs as drafts. |
| `IHC_PR_LABELS` | unset | Comma-separated PR labels. |
| `IHC_PR_NO_PUSH` | unset | Set to `1` for local-only PR commits (same as `--no-push`). |
| `IHC_DOCS_DIR` | the flake directory | Where GOALS.md and MAINTENANCE.md are. |
| `IHC_SEED_DOCS` | unset | A directory to copy the host documents from, on `adopt`. |
| `IHC_STATE_DIR` | `~/.local/state/ihc` | Runs, history, decisions, worktrees, and ledgers ([Files](#files)). |
| `IHC_AGENTS` | `claude,opencode,codex` | The agents to try, in order. |
| `IHC_AGENT_TIMEOUT` | `3600` | Seconds for one agent call. |
| `IHC_PROBE_TIMEOUT` | `180` | Seconds for one login probe. |
| `IHC_RUN_DEADLINE` | `21600` | Seconds after which a run starts no new work. |
| `IHC_MIN_STORE_FREE_GIB` | `10` | Free store space below which ihc does not build. |
| `IHC_GC_KEEP_DAYS` | `14` | Garbage collection keeps generations newer than this. |
| `IHC_GUARDED_UNITS` | unset | More guarded systemd units or launchd labels, comma-separated. |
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
| `worktrees/<id>/` | Temporary git worktree during `--pr` runs (always removed when the run exits). |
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
| `targets/<slug>` | Out-links for built non-local fleet targets. |
| `prompt-N.md` | Every prompt sent to an agent. |
| `fix-N.diff`, `rejected-N.diff`, `review-fix.diff`, `review-rejected.diff` | Agent diffs, kept or reverted. |
| `health.json` | Health before and after a system switch. |
| `post-hm.md`, `post-system.md` | The evidence that the review read. |
| `security.json` | The security report of a nightly run. |
| `pr-body.md`, `pr.json` | Rendered PR body (fleet table + AST/eval-graph summary) and PR result metadata for `--pr` runs. |

Only the newest 3 bundles keep the result links (`system`, `hm`, and `targets/*`) that hold their
built closures in the store. Older bundles keep only their files.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | A proof, activation, PR publication, or other step failed. For `ask`: a verdict other than `FIXED`. For `review`: a verdict other than `HEALTHY` or `FIXED`. For `bump`: an input is blocked. |
| `75` | Another ihc run holds the lock. The systemd units count this as success. |
