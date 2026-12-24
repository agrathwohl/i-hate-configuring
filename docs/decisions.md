# Decisions and notifications

## Notifications

ihc sends desktop notifications with `notify-send` on Linux and `osascript` on macOS. It also
writes each one to `~/.local/state/ihc/notifications.log` and to stderr. `IHC_NO_DESKTOP` turns
off the desktop part.

Each run ends with one summary notification:

| Title | Urgency | Meaning |
|---|---|---|
| `Maintenance ok` | low, or normal if something changed | Nothing needs you. |
| `REBOOT NEEDED — Maintenance ok` | critical | On NixOS, the system is activated for the next boot. Reboot when convenient. |
| `ACTIVATION DEFERRED — Maintenance ok` | normal / critical | On nix-darwin, a guarded launchd job changed or a busy check hit; the profile was left untouched. Run the manual `darwin-rebuild switch` command when convenient. |
| `ACTION NEEDED — Maintenance …` | critical | A new pending decision, a blocked review, or an input blocked 3 runs in a row. |
| `Maintenance failed at <step>` | critical | The final proof failed. Nothing was activated or pushed. |

These conditions also send their own notification: no agent logged in, a change rejected by
policy, a store nearly full, a full `/boot` (NixOS), an agent usage limit, and secrets found in a
config tree.

## Pending decisions

| Kind | Raised when | What to do |
|---|---|---|
| `auth` | No agent CLI answers its login probe. | Log in to one CLI. |
| `policy` | An agent diff broke the [agent policy](safety.md#agent-policy). | Read the kept diff. Apply it by hand if you agree. |
| `review` | The review after activation found a regression that it could not fix. | Read the evidence. Fix it by hand. |
| `bump` | An input was blocked 3 runs in a row. | Fix the break by hand, or pin the input. |
| `disk` | The store is still short after garbage collection. | Delete the profile links that you do not need. |
| `security` | The set of high-severity findings or exploited packages changed. | Decide each one ([Accept a finding](security.md#accept-a-finding)). |

An agent usage limit does not raise a decision; the work waits for the next run. A full `/boot` or
a short store sends a critical notification, but no decision.

A pending decision does not stop the nightly runs. `ihc status` lists the open decisions.

## Handle a pending decision

1. List the decisions: `ihc pending list`. Each one shows its id, title, details, and how to
   resolve it.
2. Read the diff or the run directory that the decision names.
3. Do the action by hand.
4. Mark it resolved: `ihc pending resolve <id>`.
