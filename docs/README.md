# ihc

ihc keeps a NixOS, nix-darwin, or home-manager configuration (or a multi-host fleet) up to date
every night. It proves each change before it activates or opens a PR. When a local switch makes the
system worse, it rolls back. When it needs you, it tells you.

## What it does each night

- It updates the flake inputs, one input at a time.
- It proves every selected target (evaluating all targets, building natively buildable targets, and
  dry-activating local targets). Nothing is activated or pushed before this proof passes.
- It gives each failure to an agent CLI that you are logged in to (`claude`, `opencode`, or
  `codex`). It checks the edit against Nix AST and eval-graph policy rules and keeps the fix only
  if the proof passes.
- It activates locally what passed (or, when explicitly opted into `--pr`, pushes from an isolated
  worktree and opens/updates a GitHub pull request instead of activating). If a local switch makes
  the system worse, it rolls back.
- It records every command, diff, and agent prompt of the run.

ihc never waits for you. When it needs a decision, it records the decision and sends a
notification.

## Contents

| Page | Read it to |
|---|---|
| [Installation](install.md) | install the home-manager, NixOS, or nix-darwin module and configure fleets |
| [Steering ihc](steering.md) | tell ihc what matters on your host |
| [The nightly run](nightly-run.md) | know what a run does, when it activates at boot or defers, PR mode, and rollback |
| [Safety](safety.md) | know the AST/eval-graph agent policy, git behavior, and opt-in PR safeguards |
| [Decisions and notifications](decisions.md) | handle the things that need you |
| [Security](security.md) | read and act on AST, eval, darwin, and CVE security findings |
| [Other tools](tools.md) | use `ihc ask`, `ihc review`, `ihc aesthetics`, and the MCP server |
| [Troubleshooting](troubleshooting.md) | find the cause of a message and what to do |
| [Reference](reference.md) | look up commands, variables, files, and exit codes |

## Terms

- **Config trees**: the git repositories that hold your configuration: the flake directory, and
  the home-manager directory if it is separate. ihc and the agent edit only these.
- **Target / fleet**: a `nixosConfigurations`, `darwinConfigurations`, or `homeConfigurations`
  output in your flake. By default ihc selects the local host and local home-manager; `--fleet` or
  `--hosts` expands proof across multiple hosts and architectures.
- **Proof**: evaluate all selected targets, build natively buildable targets, dry-activate local
  targets (systemd diff on NixOS, launchd plist diff on nix-darwin), and diff closures.
- **Agent**: `claude`, `opencode`, or `codex`, run without a terminal, with your subscription
  login.
- **Fix loop**: the agent edits the config trees. ihc checks the edit against the AST and
  eval-graph [agent policy](safety.md#agent-policy), then proves the result across all selected
  targets. ihc tries up to three times.
- **Guarded unit**: a systemd unit (NixOS) or launchd job label (nix-darwin) whose restart must not
  interrupt your session, for example a database, container runtime, window manager, or audio server.
- **Pending decision**: a record of something only you can decide. `ihc pending list` shows them.
- **Evidence bundle**: the directory where one run keeps its commands, outputs, diffs, prompts, and
  (in `--pr` mode) PR artifacts.
- **Host documents**: `GOALS.md` and `MAINTENANCE.md` in your flake directory. They tell ihc what
  matters on your host ([Steering ihc](steering.md)).
