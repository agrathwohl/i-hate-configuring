# Other tools

## ihc ask

Describe a problem in your own words:

```console
$ ihc ask "the calendar popup in my bar never updates the day"
```

The agent reads the config trees, the generated files, and the system logs (`journalctl` on Linux;
`launchctl print`, `log show`, and `~/Library/Logs` on macOS), and finds the root cause. It makes
the smallest fix. ihc checks the fix against the AST and eval-graph agent policy, proves it across
all selected targets (`--fleet` / `--hosts` supported), and commits it (or opens a PR with `--pr`).
If the proof fails, ihc reverts it. The answer is one of:

- `FIXED`: the cause and the change. The change takes effect at the next activation (or in the PR).
- `BLOCKED`: the cause, and why the configuration cannot fix it.
- `UNSOLVED`: what the agent checked and ruled out.

## ihc review

`ihc review` reviews an activation that already happened, for example one that you did by hand.

- By default it reviews home-manager, since the last switch of the profile.
- `--target system` reviews the system (NixOS or nix-darwin).
- `--since "YYYY-MM-DD HH:MM:SS"` sets the start time.
- `--activate` activates a home-manager fix. Without it, ihc only builds and commits the fix.

## ihc aesthetics

If the configuration has a theme source (stylix, base16, nix-colors, catppuccin, or a set of
profiles with an `image`), ihc parses the config trees with `nix_ast` (ignoring comments, resolving
nested attrsets and `lib.mkIf`/`mkDefault`) and optionally probes evaluated home-manager colors via
`nix_graph`. It shows the palette, the profiles, and each enabled surface: terminals, shells, tmux,
editors, window managers, bars, launchers, notifiers, lock screens, GTK and Qt, the browser, the
cursor, and fonts. For each surface it says:

- `themed` or `hardcoded`: does the source config use the palette?
- `consistent`, `drift`, or `not_generated`: does the generated file contain colors outside the
  palette?

`ihc aesthetics --fix` (optionally with `--fleet` or `--pr`) lets the agent change the drifting
surfaces in the config trees so that they use the palette, then proves the result. The review after
a home-manager activation does the same scan.

## MCP server

`ihc mcp` serves `status`, `facts`, `check`, `bump`, `fix`, `ask`, `aesthetics`, `security`, and
`docs_check` over stdio, as newline-delimited JSON-RPC 2.0. `switch` and `review` are available
only on the command line.

- Tools that discover or prove configurations accept optional `fleet` (bool) and `hosts` (list of
  selector strings) arguments; `check`, `bump`, and `fix` also accept `eval_only` (bool), and
  `facts` accepts `static` (bool).
- Mutating tools (`bump`, `fix`, `ask`, `aesthetics`, `security`) accept optional `pr` (bool),
  `pr_draft` (bool), `no_push` (bool), `pr_base` (string), and `pr_branch` (string) arguments,
  defaulting to local-only non-PR mode (`aesthetics` and `security` also accept `fix` (bool)).

To add the server to Claude Code:

```console
$ claude mcp add ihc -- ihc mcp
```
