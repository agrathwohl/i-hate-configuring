# Steering ihc

Two documents in your flake directory tell ihc what matters on your host. The agent writes them.
You correct them.

## The host documents

- **GOALS.md**: the priorities of the configuration, ranked, each with a citation. Then
  `## Invariants` (what the agent must never turn off) and the non-goals.
- **MAINTENANCE.md**: the method, the findings, a work queue, and the sections in the next table.

Every claim cites a `path:line` in your config trees. Each citation must point at a line that
exists and is not blank. `ihc docs check` checks this. When a regeneration fails the check, ihc
reverts it.

`ihc run` writes the documents again when the mined facts change: inputs, enabled options, kernel
and hardware settings, drift, secrets, or deprecated options. ihc commits the documents with your
configuration, so git keeps every version, your edits included.

## Sections that ihc reads

| Section | Bullet format | Effect |
|---|---|---|
| `## Invariants` (GOALS.md) | An option path in backticks: `` `services.openssh.enable` `` | The agent policy rejects a diff that turns it off or removes it. |
| `## Guarded units` | `- postgresql.service` | If an activation would restart or stop it, ihc activates at the next boot. |
| `## Health probes` | `- web: curl -sf localhost:8080/health` | If it passes before a system switch and fails after, ihc rolls back. |
| `## Busy checks` | `- render: pgrep -x blender` | If it exits 0, you are busy, and ihc activates at the next boot. |
| `## Security exceptions` | `- sudo_passwordless_wheel: <why>` | The finding is accepted. ihc does not escalate or fix it. |
| `## Aesthetic surfaces` | `- foot: .config/foot/foot.ini` | ihc also checks this generated file (path relative to `$HOME`) against the theme palette. |
| `## Queue` | `- [ ] (risk: low) <task>` | `ihc run --improve` does the first item at or below `--improve-risk`, then ticks it. |

All sections except Invariants are in MAINTENANCE.md. This is a typical MAINTENANCE.md fragment:

```markdown
## Guarded units

- postgresql.service
- jellyfin.service

## Health probes

- ssh: systemctl is-active sshd
- web: curl -sf localhost:8080/health

## Busy checks

- render: pgrep -x blender

## Security exceptions

- sudo_passwordless_wheel: single-user laptop, full-disk encryption

## Queue

- [ ] (risk: low) Remove the unused nixos-hardware input — flake.nix:12
```

Backticks around unit names, probe names, and commands are optional. ihc runs each probe and busy
check with `sh -c` and stops it after 60 seconds.

## Without an edit

- `IHC_GUARDED_UNITS` adds guarded units, comma-separated.
- `IHC_DOCS_DIR` moves the documents out of the flake directory.
- `IHC_SEED_DOCS` names a directory to copy starting documents from, on `ihc adopt`, when they do
  not exist.
