# Other tools

## ihc ask

Describe a problem in your own words:

```console
$ ihc ask "the calendar popup in my bar never updates the day"
```

The agent reads the config trees, the generated files, and the journals, and finds the root cause.
It makes the smallest fix. ihc checks the fix against the agent policy, proves it, and commits it.
If the proof fails, ihc reverts it. The answer is one of:

- `FIXED`: the cause and the change. The change takes effect at the next activation.
- `BLOCKED`: the cause, and why the configuration cannot fix it.
- `UNSOLVED`: what the agent checked and ruled out.

## ihc review

`ihc review` reviews an activation that already happened, for example one that you did by hand.

- By default it reviews home-manager, since the last switch of the profile.
- `--target system` reviews the system.
- `--since "YYYY-MM-DD HH:MM:SS"` sets the start time.
- `--activate` activates a home-manager fix. Without it, ihc only builds and commits the fix.

## ihc aesthetics

If the configuration has a theme source (stylix, base16, nix-colors, catppuccin, or a set of
profiles with an `image`), this command shows the palette, the profiles, and each enabled surface:
terminals, shells, tmux, editors, window managers, bars, launchers, notifiers, lock screens, GTK and
Qt, the browser, the cursor, and fonts. For each surface it says:

- `themed` or `hardcoded`: does the source config use the palette?
- `consistent`, `drift`, or `not_generated`: does the generated file contain colors outside the
  palette?

`ihc aesthetics --fix` lets the agent change the drifting surfaces in the config trees so that they
use the palette, then proves the result. The review after a home-manager activation does the same
scan.

## MCP server

`ihc mcp` serves `status`, `facts`, `check`, `bump`, `fix`, `ask`, `aesthetics`, `security`, and
`docs_check` over stdio, as newline-delimited JSON-RPC 2.0. `switch` and `review` are available
only on the command line. To add the server to Claude Code:

```console
$ claude mcp add ihc -- ihc mcp
```
