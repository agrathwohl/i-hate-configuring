# ihc

ihc keeps a Nix configuration up to date every night. It proves each change before it activates
the change. When the system gets worse, it rolls back. When it needs you, it tells you.

## What it does each night

- It updates the flake inputs, one input at a time.
- It builds and dry-activates the result. Nothing is activated before this proof passes.
- It gives each failure to an agent CLI that you are logged in to (`claude`, `opencode`, or
  `codex`). It keeps the fix only if the fix passes the proof.
- It activates what passed. If the system gets worse, it rolls back.
- It records every command, diff, and agent prompt of the run.

ihc never waits for you. When it needs a decision, it records the decision and sends a
notification.

## Contents

| Page | Read it to |
|---|---|
| [Installation](install.md) | install the module and do the first run |
| [Steering ihc](steering.md) | tell ihc what matters on your host |
| [The nightly run](nightly-run.md) | know what a run does, when it activates at boot, and when it rolls back |
| [Safety](safety.md) | know what the agent must not change, and what ihc does in your git repositories |
| [Decisions and notifications](decisions.md) | handle the things that need you |
| [Security](security.md) | read and act on security and CVE findings |
| [Other tools](tools.md) | use `ihc ask`, `ihc review`, `ihc aesthetics`, and the MCP server |
| [Troubleshooting](troubleshooting.md) | find the cause of a message and what to do |
| [Reference](reference.md) | look up commands, variables, files, and exit codes |

## Terms

- **Config trees**: the git repositories that hold your configuration: the flake directory, and
  the home-manager directory if it is separate. ihc and the agent edit only these.
- **Proof**: evaluate, build, dry-activate, and diff the closures of the system and home-manager
  configurations.
- **Agent**: `claude`, `opencode`, or `codex`, run without a terminal, with your subscription
  login.
- **Fix loop**: the agent edits the config trees. ihc checks the diff against the
  [agent policy](safety.md#agent-policy), then proves the result. ihc tries up to three times.
- **Guarded unit**: a systemd unit whose restart must not interrupt your session, for example a
  database or an audio server.
- **Pending decision**: a record of something only you can decide. `ihc pending list` shows them.
- **Evidence bundle**: the directory where one run keeps its commands, outputs, diffs, and prompts.
- **Host documents**: `GOALS.md` and `MAINTENANCE.md` in your flake directory. They tell ihc what
  matters on your host ([Steering ihc](steering.md)).
