"""Real Nix eval-graph and store-graph verification engine.

Stdlib + `ihc.nix_ast` only (zero third-party dependencies, zero circular imports).
Provides structured queries over:
- flake metadata & lock dependency graphs (`nix flake metadata --json`, fallback `flake.lock`)
- flake output graphs (`nixosConfigurations`, `darwinConfigurations`, `homeConfigurations`
  + optional target `system` arch via single-shot pure `nix eval --json <ref>#.`, with
  graceful fallback to `nix_ast`)
- cross-file + transitive-`follows` input usage graphs (eliminating false positives on
  indirectly-used inputs like `nixpkgs-claude-code` or `nixpkgs-ollama`)
- batched pure-`builtins` option evaluation snapshots and before/after invariant diffs
- version-normalized `nix path-info --json` and `nix derivation show` parsers
- structured AST/eval-graph verification reports for PR summaries.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal, Sequence

from . import nix_ast

# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FlakeNode:
    name: str
    locked_type: str
    ref: str
    rev: str | None
    nar_hash: str | None
    last_modified: str | None
    original: dict[str, Any]
    follows: dict[str, list[str]]
    local: bool
    pinned: bool
    url: str | None = None


@dataclass(frozen=True, slots=True)
class FlakeMetadata:
    flake_dir: Path
    locked_rev: str | None
    nodes: dict[str, FlakeNode]
    root_inputs: dict[str, str]
    source: Literal["nix-cli", "flake-lock"]


@dataclass(frozen=True, slots=True)
class FlakeTarget:
    name: str
    kind: Literal["nixos", "darwin", "home-manager"]
    flake_attr: str
    build_attr: str
    system: str | None = None


@dataclass(frozen=True, slots=True)
class FlakeGraph:
    flake_dir: Path
    targets: list[FlakeTarget]
    output_attrs: list[str]
    metadata: FlakeMetadata | None
    source: Literal["eval", "ast-fallback"]
    error: str | None = None


@dataclass(frozen=True, slots=True)
class OptionSnapshot:
    attr: str
    ok: bool
    values: dict[str, Any] = field(default_factory=dict)
    error: str = ""


@dataclass(frozen=True, slots=True)
class PathInfo:
    path: str
    closure_size: int | None
    nar_size: int | None
    deriver: str | None
    references: list[str]
    nar_hash: str | None


@dataclass(frozen=True, slots=True)
class DerivationInfo:
    drv_path: str
    name: str
    system: str | None
    outputs: dict[str, str]
    input_drvs: list[str]
    input_srcs: list[str]
    env: dict[str, str]


# ---------------------------------------------------------------------------
# Internal subprocess & flake-ref helpers
# ---------------------------------------------------------------------------

_EVAL_CACHE: dict[tuple, OptionSnapshot] = {}


def clear_eval_cache() -> None:
    """Clear the in-process evaluated option snapshot cache (primarily for tests)."""
    _EVAL_CACHE.clear()


def _flake_ref(flake_dir: Path) -> str:
    """Flake URL reference that works for both git repos/worktrees and plain directories."""
    p = Path(flake_dir)
    if (p / ".git").exists():
        return str(p)
    return f"path:{p}"


def _normalize_attr_ref(flake_dir: Path, attr: str) -> str:
    """Convert `<flake_dir>#...` into `path:<flake_dir>#...` when `flake_dir` has no `.git`."""
    p = Path(flake_dir)
    if (p / ".git").exists():
        return attr
    prefix = f"{p}#"
    if attr.startswith(prefix):
        return f"path:{attr}"
    resolved_prefix = f"{p.resolve()}#"
    if attr.startswith(resolved_prefix):
        return f"path:{attr}"
    return attr


def _run_nix_json(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 300,
) -> tuple[Any | None, str]:
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"{type(exc).__name__}: {exc}"[-2000:]
    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or f"nix exited {proc.returncode} with no stderr"
        return None, err[-2000:]
    try:
        return json.loads(proc.stdout), ""
    except ValueError as exc:
        return None, f"nix exited 0 but JSON did not parse: {exc}"[-2000:]


def _tree_digest(flake_dir: Path) -> str:
    """Cheap fingerprint of `.nix` and `flake.lock` mtimes/sizes for in-process eval caching."""
    h = hashlib.sha256()
    p = Path(flake_dir)
    if not p.exists():
        return ""
    entries: list[Path] = []
    lock = p / "flake.lock"
    if lock.exists():
        entries.append(lock)
    for f in sorted(p.rglob("*.nix")):
        if any(part in (".git", "result", "node_modules", ".omc", ".remember") for part in f.parts):
            continue
        entries.append(f)
    for f in entries:
        try:
            st = f.stat()
            h.update(f"{f}:{st.st_mtime_ns}:{st.st_size}\n".encode())
        except OSError:
            continue
    return h.hexdigest()[:16]


def parse_option_path(option_path: str) -> list[str]:
    """Split a Nix option path like `nix.settings."trusted-users"` or `fileSystems."/boot"`
    into its unquoted segment list `["nix", "settings", "trusted-users"]`."""
    s = option_path.strip()
    if not s:
        return []
    # Try parsing as a Nix AttrPath inside a dummy binding `{ <path> = null; }`
    try:
        expr = nix_ast.parse(f"{{ {s} = null; }}")
        if isinstance(expr, nix_ast.AttrSet) and expr.bindings:
            names = expr.bindings[0].path.static_names()
            if names:
                return list(names)
    except nix_ast.NixSyntaxError:
        pass
    # Fallback simple quote-aware split
    out: list[str] = []
    cur: list[str] = []
    in_quote = False
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == '"':
            in_quote = not in_quote
            i += 1
            continue
        if ch == "\\" and in_quote and i + 1 < len(s):
            cur.append(s[i + 1])
            i += 2
            continue
        if ch == "." and not in_quote:
            if cur:
                out.append("".join(cur))
                cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if cur:
        out.append("".join(cur))
    return out


def _nix_str(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("${", "\\${")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _nix_str_list(items: Sequence[str]) -> str:
    return "[ " + " ".join(_nix_str(x) for x in items) + " ]"


# ---------------------------------------------------------------------------
# Flake metadata & lock dependency graph
# ---------------------------------------------------------------------------


def _parse_locks_payload(
    flake_dir: Path,
    locks: dict[str, Any],
    *,
    locked_rev: str | None,
    source: Literal["nix-cli", "flake-lock"],
) -> FlakeMetadata:
    raw_nodes = locks.get("nodes") or {}
    root_name = locks.get("root", "root")
    root_node = raw_nodes.get(root_name) or {}
    root_inputs_raw = root_node.get("inputs") or {}

    flake_path = flake_dir / "flake.nix"
    ast_inputs: dict[str, nix_ast.FlakeInputSpec] = {}
    if flake_path.exists():
        expr = nix_ast.parse_file(flake_path)
        if expr is not None:
            ast_inputs = nix_ast.extract_flake_inputs(expr)

    # Map lock node key -> root input name when referenced directly
    root_inputs: dict[str, str] = {}
    node_to_root_name: dict[str, str] = {}
    for inp_name, target in root_inputs_raw.items():
        if isinstance(target, str):
            root_inputs[inp_name] = target
            node_to_root_name.setdefault(target, inp_name)
        elif isinstance(target, list) and target:
            # Root-level follows (rare): map to final element
            root_inputs[inp_name] = target[-1]

    nodes: dict[str, FlakeNode] = {}
    for node_key, ndata in raw_nodes.items():
        if node_key == root_name or not isinstance(ndata, dict):
            continue
        locked = ndata.get("locked") or {}
        original = ndata.get("original") or {}
        typ = str(locked.get("type") or original.get("type") or "?")
        if typ in ("github", "gitlab", "sourcehut"):
            ref = f"{locked.get('owner')}/{locked.get('repo')}"
        elif typ == "path":
            ref = str(locked.get("path") or "")
        else:
            ref = str(locked.get("url") or locked.get("path") or "")

        lm = locked.get("lastModified")
        date = (
            datetime.fromtimestamp(lm, tz=timezone.utc).strftime("%Y-%m-%d")
            if isinstance(lm, (int, float))
            else None
        )

        # Extract follows from lock node's `inputs`: list values represent `follows` paths
        follows: dict[str, list[str]] = {}
        for sub_name, sub_target in (ndata.get("inputs") or {}).items():
            if isinstance(sub_target, list) and all(isinstance(x, str) for x in sub_target):
                follows[sub_name] = list(sub_target)

        # Merge AST url / follows if this lock node corresponds to a root input
        display_name = node_to_root_name.get(node_key, node_key)
        ast_spec = ast_inputs.get(display_name)
        url = ast_spec.url if ast_spec else None
        if ast_spec:
            for sub_name, target_str in ast_spec.follows.items():
                follows.setdefault(sub_name, target_str.split("/"))

        orig_rev = original.get("rev") if isinstance(original, dict) else None
        pinned = bool(nix_ast.is_pinned_url(url) or (isinstance(orig_rev, str) and bool(orig_rev)))
        local = typ == "path" or (url or "").startswith(("path:", "git+file:")) or ref.startswith("/")

        nodes[node_key] = FlakeNode(
            name=display_name,
            locked_type=typ,
            ref=ref,
            rev=locked.get("rev"),
            nar_hash=locked.get("narHash"),
            last_modified=date,
            original=dict(original) if isinstance(original, dict) else {},
            follows=follows,
            local=local,
            pinned=pinned,
            url=url,
        )

    return FlakeMetadata(
        flake_dir=Path(flake_dir),
        locked_rev=locked_rev,
        nodes=nodes,
        root_inputs=root_inputs,
        source=source,
    )


def flake_metadata(
    flake_dir: Path,
    *,
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    allow_cli: bool = True,
    offline: bool = False,
) -> FlakeMetadata | None:
    """Read flake metadata & resolved lock graph.

    Uses `nix flake metadata --json --no-write-lock-file` when `allow_cli=True`,
    falling back seamlessly to reading `flake.lock` JSON + `flake.nix` AST offline.
    """
    fd = Path(flake_dir)
    if allow_cli and (fd / "flake.nix").exists():
        argv = ["nix", "flake", "metadata", "--json", "--no-write-lock-file"]
        if offline:
            argv.append("--offline")
        # Pass only flags accepted by `nix flake metadata` (avoid `-I` issues if unused)
        if "--impure" in nix_args:
            argv.append("--impure")
        argv.append(_flake_ref(fd))
        data, _ = _run_nix_json(argv, cwd=fd, env=env, timeout=60)
        if isinstance(data, dict) and isinstance(data.get("locks"), dict):
            locked_rev = (data.get("locked") or {}).get("rev") if isinstance(data.get("locked"), dict) else None
            return _parse_locks_payload(fd, data["locks"], locked_rev=locked_rev, source="nix-cli")

    lock_file = fd / "flake.lock"
    if lock_file.exists():
        try:
            lock_data = json.loads(lock_file.read_text(errors="replace"))
        except (OSError, ValueError):
            lock_data = None
        if isinstance(lock_data, dict):
            return _parse_locks_payload(fd, lock_data, locked_rev=None, source="flake-lock")

    # Even without flake.lock, synthesize metadata from flake.nix AST if present
    flake_nix = fd / "flake.nix"
    if flake_nix.exists():
        expr = nix_ast.parse_file(flake_nix)
        if expr is not None:
            ast_inputs = nix_ast.extract_flake_inputs(expr)
            nodes: dict[str, FlakeNode] = {}
            root_inputs: dict[str, str] = {}
            for name, spec in ast_inputs.items():
                root_inputs[name] = name
                url = spec.url
                local = bool(url and url.startswith(("path:", "git+file:")))
                nodes[name] = FlakeNode(
                    name=name,
                    locked_type="path" if (url or "").startswith("path:") else "?",
                    ref=url or "",
                    rev=nix_ast.extract_url_rev(url),
                    nar_hash=None,
                    last_modified=None,
                    original={},
                    follows={k: v.split("/") for k, v in spec.follows.items()},
                    local=local,
                    pinned=spec.pinned,
                    url=url,
                )
            return FlakeMetadata(
                flake_dir=fd,
                locked_rev=None,
                nodes=nodes,
                root_inputs=root_inputs,
                source="flake-lock",
            )
    return None


# ---------------------------------------------------------------------------
# Flake output graph (single-shot pure eval with AST fallback)
# ---------------------------------------------------------------------------

_CONTAINER_TO_KIND: tuple[tuple[str, Literal["nixos", "darwin", "home-manager"]], ...] = (
    ("nixosConfigurations", "nixos"),
    ("darwinConfigurations", "darwin"),
    ("homeConfigurations", "home-manager"),
)


def _make_target(
    flake_dir: Path,
    kind: Literal["nixos", "darwin", "home-manager"],
    name: str,
    system: str | None = None,
) -> FlakeTarget:
    q = nix_ast.quote_attr(name)
    if kind == "nixos":
        flake_attr = f"{flake_dir}#nixosConfigurations.{q}"
        build_attr = f"{flake_attr}.config.system.build.toplevel"
    elif kind == "darwin":
        flake_attr = f"{flake_dir}#darwinConfigurations.{q}"
        build_attr = f"{flake_attr}.system"
    else:
        flake_attr = f"{flake_dir}#homeConfigurations.{q}"
        build_attr = f"{flake_attr}.activationPackage"
    return FlakeTarget(
        name=name,
        kind=kind,
        flake_attr=flake_attr,
        build_attr=build_attr,
        system=system,
    )


def _flake_graph_eval_expr(resolve_systems: bool) -> str:
    if not resolve_systems:
        return """outputs:
let
  names = k:
    if builtins.isAttrs outputs && builtins.hasAttr k outputs && builtins.isAttrs (builtins.getAttr k outputs)
    then builtins.attrNames (builtins.getAttr k outputs)
    else [ ];
in {
  outputAttrs = if builtins.isAttrs outputs then builtins.attrNames outputs else [ ];
  nixosConfigurations = builtins.listToAttrs (map (n: { name = n; value = null; }) (names "nixosConfigurations"));
  darwinConfigurations = builtins.listToAttrs (map (n: { name = n; value = null; }) (names "darwinConfigurations"));
  homeConfigurations = builtins.listToAttrs (map (n: { name = n; value = null; }) (names "homeConfigurations"));
}"""
    return """outputs:
let
  names = k:
    if builtins.isAttrs outputs && builtins.hasAttr k outputs && builtins.isAttrs (builtins.getAttr k outputs)
    then builtins.attrNames (builtins.getAttr k outputs)
    else [ ];
  sysOf = k: n:
    let
      c = builtins.getAttr n (builtins.getAttr k outputs);
      r1 = builtins.tryEval (c.pkgs.stdenv.hostPlatform.system);
      r2 = builtins.tryEval (c.config.nixpkgs.hostPlatform.system);
      r3 = builtins.tryEval (c.pkgs.system);
    in
      if r1.success && builtins.isString r1.value then r1.value
      else if r2.success && builtins.isString r2.value then r2.value
      else if r3.success && builtins.isString r3.value then r3.value
      else null;
  withSys = k: builtins.listToAttrs (map (n: { name = n; value = sysOf k n; }) (names k));
in {
  outputAttrs = if builtins.isAttrs outputs then builtins.attrNames outputs else [ ];
  nixosConfigurations = withSys "nixosConfigurations";
  darwinConfigurations = withSys "darwinConfigurations";
  homeConfigurations = withSys "homeConfigurations";
}"""


def flake_graph(
    flake_dir: Path,
    *,
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    resolve_systems: bool = False,
    allow_eval: bool = True,
    offline: bool = False,
) -> FlakeGraph:
    """Discover all flake configuration targets (`nixosConfigurations`, `darwinConfigurations`,
    `homeConfigurations`) and optional target `system` arches.

    Uses a single batched pure `nix eval --json <ref>#. --apply ...` call when `allow_eval=True`,
    falling back gracefully to static AST parsing (`nix_ast.extract_flake_outputs`) when
    offline/broken/unavailable.
    """
    fd = Path(flake_dir)
    eval_error: str | None = None

    if allow_eval and (fd / "flake.nix").exists():
        ref = f"{_flake_ref(fd)}#."
        argv = ["nix", "eval", "--json", "--no-write-lock-file"]
        if offline:
            argv.append("--offline")
        argv.extend(nix_args)
        argv.extend([ref, "--apply", _flake_graph_eval_expr(resolve_systems)])
        data, err = _run_nix_json(argv, cwd=fd, env=env, timeout=180)
        if isinstance(data, dict):
            targets: list[FlakeTarget] = []
            for container, kind in _CONTAINER_TO_KIND:
                entries = data.get(container)
                if isinstance(entries, dict):
                    for name, sys_val in sorted(entries.items()):
                        sys_str = sys_val if isinstance(sys_val, str) and sys_val else None
                        targets.append(_make_target(fd, kind, name, sys_str))
            output_attrs = [str(a) for a in (data.get("outputAttrs") or []) if isinstance(a, str)]
            meta = flake_metadata(fd, nix_args=nix_args, env=env, allow_cli=True, offline=offline)
            return FlakeGraph(
                flake_dir=fd,
                targets=targets,
                output_attrs=output_attrs,
                metadata=meta,
                source="eval",
                error=None,
            )
        eval_error = err

    # AST fallback
    targets = []
    output_attrs = []
    flake_nix = fd / "flake.nix"
    if flake_nix.exists():
        expr = nix_ast.parse_file(flake_nix)
        if expr is not None:
            spec = nix_ast.extract_flake_outputs(expr)
            output_attrs = sorted(spec.containers.keys())
            for container, kind in _CONTAINER_TO_KIND:
                for name in spec.containers.get(container, ()):
                    targets.append(_make_target(fd, kind, name, None))
    meta = flake_metadata(fd, nix_args=nix_args, env=env, allow_cli=False, offline=offline)
    return FlakeGraph(
        flake_dir=fd,
        targets=targets,
        output_attrs=output_attrs,
        metadata=meta,
        source="ast-fallback",
        error=eval_error,
    )


# ---------------------------------------------------------------------------
# Input dependency graph & accurate unused-input detection
# ---------------------------------------------------------------------------


def input_dependency_graph(
    flake_dir: Path | None,
    files: Iterable[Path] = (),
    *,
    metadata: FlakeMetadata | None = None,
    flake_text: str | None = None,
    input_names: Sequence[str] | None = None,
    lock_data: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Build the complete input usage & transitive `follows` dependency graph.

    An input `X` is marked `used = True` if ANY of:
    1. `X` is referenced directly in `flake.nix`'s `outputs` AST (formal arg or `inputs.X`).
    2. `flake.nix` forwards `inputs` (or `X` explicitly) and any reachable Nix file in `files`
       references `inputs.X`, `inputs."X"`, `inherit (inputs) X`, or `{ X, ... }:`.
    3. Another *used* input `Y` declares `inputs.*.follows = "X"` (transitively) in `flake.nix`
       AST or in `flake.lock` / `FlakeMetadata`.
    """
    fd = Path(flake_dir) if flake_dir else None
    flake_expr: nix_ast.Expr | None = None
    if flake_text is not None:
        flake_expr, _ = nix_ast.parse_tolerant(flake_text, filename=str((fd / "flake.nix") if fd else "<flake.nix>"))
    elif fd and (fd / "flake.nix").exists():
        flake_expr = nix_ast.parse_file(fd / "flake.nix")

    ast_inputs = nix_ast.extract_flake_inputs(flake_expr) if flake_expr is not None else {}
    outputs_spec = nix_ast.extract_flake_outputs(flake_expr) if flake_expr is not None else None

    if metadata is None and lock_data is not None and fd is not None:
        metadata = _parse_locks_payload(fd, lock_data, locked_rev=None, source="flake-lock")
    elif metadata is None and lock_data is not None:
        metadata = _parse_locks_payload(Path("."), lock_data, locked_rev=None, source="flake-lock")
    elif metadata is None and fd is not None and (fd / "flake.lock").exists():
        metadata = flake_metadata(fd, allow_cli=False)

    # Determine canonical ordered list of root input names
    ordered_names: list[str] = []
    if input_names is not None:
        ordered_names = list(dict.fromkeys(input_names))
    else:
        for n in ast_inputs:
            if n not in ordered_names:
                ordered_names.append(n)
        if metadata:
            for n in metadata.root_inputs:
                if n not in ordered_names:
                    ordered_names.append(n)
    name_set = set(ordered_names)

    # 1. Direct usage in flake.nix outputs AST
    inputs_alias = outputs_spec.inputs_alias if outputs_spec else "inputs"
    direct_in_outputs: set[str] = set()
    if flake_expr is not None:
        direct_in_outputs = nix_ast.extract_input_references(
            flake_expr,
            name_set,
            inputs_alias=inputs_alias or "inputs",
            exclude_inputs_decl=True,
        )

    # 2. Usage in reachable module files (NixOS / nix-darwin / home-manager)
    #    Check whenever `flake.nix` forwards `inputs` (`passes_inputs`), or binds an `inputs_alias`,
    #    or forwards any formal input into `specialArgs`/`extraSpecialArgs`.
    used_in_modules: dict[str, list[str]] = {n: [] for n in ordered_names}
    can_reach_modules = True if outputs_spec is None else bool(
        outputs_spec.passes_inputs or outputs_spec.inputs_alias or outputs_spec.output_formals
    )
    flake_path_resolved = (fd / "flake.nix").resolve() if fd and (fd / "flake.nix").exists() else None
    if can_reach_modules:
        for f in files:
            p = Path(f)
            if flake_path_resolved and p.resolve() == flake_path_resolved:
                continue
            mod_expr = nix_ast.parse_file(p)
            if mod_expr is None:
                continue
            refs = nix_ast.extract_input_references(
                mod_expr,
                name_set,
                inputs_alias=inputs_alias or "inputs",
                exclude_inputs_decl=False,
            )
            for r in refs:
                used_in_modules[r].append(str(p))

    # 3. Follows edges: follower -> set of root input names it follows
    follows_targets: dict[str, set[str]] = {n: set() for n in ordered_names}
    followed_by: dict[str, set[str]] = {n: set() for n in ordered_names}

    def _add_follow_edge(follower: str, target_path: Sequence[str]) -> None:
        if not target_path:
            return
        # Root target is the first element of the follows path (e.g. "nixpkgs-claude-code" or "a/b" -> "a")
        root_target = target_path[0]
        if follower in name_set and root_target in name_set and follower != root_target:
            follows_targets[follower].add(root_target)
            followed_by[root_target].add(follower)

    for fname, spec in ast_inputs.items():
        for _sub, target_str in spec.follows.items():
            _add_follow_edge(fname, target_str.split("/"))

    if metadata:
        for inp_name, node_key in metadata.root_inputs.items():
            node = metadata.nodes.get(node_key)
            if node is None:
                continue
            for _sub, target_list in node.follows.items():
                _add_follow_edge(inp_name, target_list)

    # 4. Transitive reachability: start from directly used inputs (in outputs or modules)
    #    and propagate along `follower -> target` edges.
    used_set = set(direct_in_outputs) | {n for n, mods in used_in_modules.items() if mods}
    transitively_via: dict[str, set[str]] = {n: set() for n in ordered_names}
    queue = list(used_set)
    while queue:
        cur = queue.pop(0)
        for dep in follows_targets.get(cur, ()):
            transitively_via[dep].add(cur)
            if dep not in used_set:
                used_set.add(dep)
                queue.append(dep)

    graph: dict[str, dict[str, Any]] = {}
    for n in ordered_names:
        graph[n] = {
            "used": n in used_set,
            "used_in_flake_outputs": n in direct_in_outputs,
            "used_in_modules": sorted(set(used_in_modules[n])),
            "followed_by": sorted(followed_by[n]),
            "transitively_used_via": sorted(transitively_via[n]),
        }
    return graph


def unused_inputs(
    flake_dir: Path | None,
    files: Iterable[Path] = (),
    *,
    metadata: FlakeMetadata | None = None,
    flake_text: str | None = None,
    input_names: Sequence[str] | None = None,
    lock_data: dict[str, Any] | None = None,
) -> list[str]:
    """Return root flake input names that are genuinely unused across outputs,
    reachable NixOS/darwin/home-manager modules, and transitive `follows` edges."""
    graph = input_dependency_graph(
        flake_dir,
        files,
        metadata=metadata,
        flake_text=flake_text,
        input_names=input_names,
        lock_data=lock_data,
    )
    return [name for name, info in graph.items() if not info["used"]]


# ---------------------------------------------------------------------------
# Batched pure-builtins `nix eval --json --apply` & option snapshots
# ---------------------------------------------------------------------------


def eval_apply(
    flake_dir: Path,
    attr: str,
    nix_expr: str,
    *,
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    offline: bool = False,
    timeout: float = 600,
) -> tuple[Any | None, str]:
    """Run one `nix eval --json <attr> --apply <nix_expr>` and return `(value, error)`."""
    fd = Path(flake_dir)
    argv = ["nix", "eval", "--json", "--no-write-lock-file"]
    if offline:
        argv.append("--offline")
    argv.extend(nix_args)
    argv.extend([_normalize_attr_ref(fd, attr), "--apply", nix_expr])
    return _run_nix_json(argv, cwd=fd, env=env, timeout=timeout)


def build_options_probe_expr(option_paths: Sequence[str], *, keys_only: Sequence[str] = ()) -> str:
    """Build ONE batched pure-`builtins` Nix `--apply` expression for arbitrary option paths.

    Portable across NixOS, nix-darwin, and home-manager (uses zero `lib.*`).
    Uses per-key `builtins.tryEval` and leaf-only `deepSeq` so one throwing attribute
    never aborts the probe and `users.users` / `fileSystems` never force derivations.
    """
    entries: list[str] = []
    seen: set[str] = set()
    for path in option_paths:
        if path in seen:
            continue
        seen.add(path)
        segs = parse_option_path(path)
        if not segs:
            continue
        entries.append(f"  {_nix_str(path)} = p {_nix_str_list(segs)};")
    for path in keys_only:
        key_name = f"{path}.__keys__"
        if key_name in seen:
            continue
        seen.add(key_name)
        segs = parse_option_path(path)
        if not segs:
            continue
        entries.append(f"  {_nix_str(key_name)} = keys {_nix_str_list(segs)};")

    body = "\n".join(entries)
    return (
        "top:\n"
        "let\n"
        "  c = if builtins.isAttrs top && builtins.hasAttr \"config\" top then top.config else top;\n"
        "  get = obj: path: def:\n"
        "    if path == [ ] then obj\n"
        "    else if builtins.isAttrs obj && builtins.hasAttr (builtins.head path) obj\n"
        "    then get (builtins.getAttr (builtins.head path) obj) (builtins.tail path) def\n"
        "    else def;\n"
        "  safe = v: let r = builtins.tryEval (builtins.deepSeq v v); in if r.success then r.value else \"<<error>>\";\n"
        "  p = path: safe (get c path \"<<absent>>\");\n"
        "  keys = path:\n"
        "    let r = builtins.tryEval (let v = get c path \"<<absent>>\"; in if builtins.isAttrs v then builtins.attrNames v else v);\n"
        "    in if r.success then r.value else \"<<error>>\";\n"
        "in {\n"
        f"{body}\n"
        "}\n"
    )


def eval_options(
    flake_dir: Path,
    config_attr: str,
    option_paths: Sequence[str],
    *,
    keys_only: Sequence[str] = (),
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    offline: bool = False,
    timeout: float = 300,
    use_cache: bool = True,
) -> OptionSnapshot:
    """Evaluate a batch of option paths on `config_attr` in ONE `nix eval --json` call."""
    fd = Path(flake_dir)
    paths_t = tuple(dict.fromkeys(option_paths))
    keys_t = tuple(dict.fromkeys(keys_only))
    if not paths_t and not keys_t:
        return OptionSnapshot(attr=config_attr, ok=True, values={}, error="")

    cache_key = (
        str(fd.resolve()) if fd.exists() else str(fd),
        config_attr,
        paths_t,
        keys_t,
        tuple(nix_args),
        offline,
        _tree_digest(fd) if use_cache else "",
    )
    if use_cache and cache_key in _EVAL_CACHE:
        return _EVAL_CACHE[cache_key]

    expr = build_options_probe_expr(paths_t, keys_only=keys_t)
    val, err = eval_apply(fd, config_attr, expr, nix_args=nix_args, env=env, offline=offline, timeout=timeout)
    if val is None or not isinstance(val, dict):
        snap = OptionSnapshot(
            attr=config_attr,
            ok=False,
            values={},
            error=err or f"nix eval returned {type(val).__name__}, not an attrset",
        )
        return snap

    snap = OptionSnapshot(attr=config_attr, ok=True, values=val, error="")
    if use_cache:
        _EVAL_CACHE[cache_key] = snap
    return snap


_SENTINELS = frozenset({"<<absent>>", "<<error>>"})


def _is_truthy_option(val: Any) -> bool:
    if isinstance(val, str) and val in _SENTINELS:
        return False
    return bool(val)


def verify_option_invariants(
    before: OptionSnapshot,
    after: OptionSnapshot,
    *,
    invariants: Sequence[str] = (),
    protected: Sequence[str] = (),
) -> list[str]:
    """Compare before/after `OptionSnapshot`s for invariant regressions and protected option changes.

    Returns a sorted list of human-readable violation strings (empty when clean or when
    either snapshot is unavailable).
    """
    if not before.ok or not after.ok:
        return []
    violations: list[str] = []

    for opt in invariants:
        bval = before.values.get(opt, "<<absent>>")
        aval = after.values.get(opt, "<<absent>>")
        if bval == "<<error>>" or aval == "<<error>>":
            continue
        if _is_truthy_option(bval) and not _is_truthy_option(aval):
            violations.append(
                f"eval invariant {opt} regressed: {json.dumps(bval, default=str)} -> {json.dumps(aval, default=str)}"
            )

    for opt in protected:
        # Support both scalar options and `.__keys__` attrset key-list checks
        for key in (opt, f"{opt}.__keys__"):
            if key not in before.values and key not in after.values:
                continue
            bval = before.values.get(key, "<<absent>>")
            aval = after.values.get(key, "<<absent>>")
            if bval == "<<error>>" or aval == "<<error>>":
                continue
            if bval == "<<absent>>" and aval == "<<absent>>":
                continue
            if bval != aval:
                label = opt if key == opt else f"{opt} (keys)"
                violations.append(
                    f"eval protected option {label} changed: {json.dumps(bval, default=str)} -> {json.dumps(aval, default=str)}"
                )

    return sorted(set(violations))


def eval_aesthetics_probe(
    flake_dir: Path,
    hm_attr: str,
    surface_options: dict[str, Sequence[str]],
    stylix_targets: dict[str, str],
    *,
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    offline: bool = False,
    timeout: float = 300,
) -> dict[str, Any] | None:
    """Single batched pure-`builtins` eval probe over a home-manager config for aesthetics:
    evaluates `stylix.enable`, `config.lib.stylix.colors` palette, `stylix.targets.<t>.enable`,
    and enabled state of each configured surface."""
    target_entries = "\n".join(
        f"    {_nix_str(k)} = p [ \"stylix\" \"targets\" {_nix_str(t)} \"enable\" ];"
        for k, t in sorted(stylix_targets.items())
        if t
    )
    surface_entries: list[str] = []
    for k, opt_prefixes in sorted(surface_options.items()):
        checks = []
        for pfx in opt_prefixes:
            segs = parse_option_path(pfx) + ["enable"]
            checks.append(f"(p {_nix_str_list(segs)} == true)")
        cond = " || ".join(checks) if checks else "false"
        surface_entries.append(f"    {_nix_str(k)} = {cond};")

    expr = (
        "top:\n"
        "let\n"
        "  c = if builtins.isAttrs top && builtins.hasAttr \"config\" top then top.config else top;\n"
        "  get = obj: path: def:\n"
        "    if path == [ ] then obj\n"
        "    else if builtins.isAttrs obj && builtins.hasAttr (builtins.head path) obj\n"
        "    then get (builtins.getAttr (builtins.head path) obj) (builtins.tail path) def\n"
        "    else def;\n"
        "  safe = v: let r = builtins.tryEval (builtins.deepSeq v v); in if r.success then r.value else \"<<error>>\";\n"
        "  p = path: safe (get c path \"<<absent>>\");\n"
        "  rawColors = let r = builtins.tryEval (get c [ \"lib\" \"stylix\" \"colors\" ] null); in if r.success then r.value else null;\n"
        "  palette =\n"
        "    if builtins.isAttrs rawColors then\n"
        "      builtins.listToAttrs (builtins.concatMap (k:\n"
        "        let r = builtins.tryEval (builtins.getAttr k rawColors);\n"
        "        in if r.success && builtins.isString r.value then [ { name = k; value = r.value; } ] else [ ]\n"
        "      ) (builtins.attrNames rawColors))\n"
        "    else null;\n"
        "in {\n"
        "  stylix_enable = p [ \"stylix\" \"enable\" ];\n"
        "  palette = palette;\n"
        "  stylix_targets = {\n"
        f"{target_entries}\n"
        "  };\n"
        "  enabled_surfaces = {\n"
        f"{chr(10).join(surface_entries)}\n"
        "  };\n"
        "}\n"
    )
    val, _ = eval_apply(flake_dir, hm_attr, expr, nix_args=nix_args, env=env, offline=offline, timeout=timeout)
    return val if isinstance(val, dict) else None


# ---------------------------------------------------------------------------
# Store & derivation graph inspection (version-normalized JSON parsers)
# ---------------------------------------------------------------------------


def _qualify_store_path(raw: str | None, store_dir: str) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    if raw.startswith("/"):
        return raw
    return f"{store_dir.rstrip('/')}/{raw}"


def parse_path_info_json(data: Any) -> dict[str, PathInfo]:
    """Normalize `nix path-info --json` output across all Nix versions:
    - Nix <2.19: `[{"path": "/nix/store/...", ...}]`
    - Nix 2.19–2.34 (`--json-format 1`): `{"/nix/store/...": {...}}`
    - Nix 2.34+ (`--json-format 2`): `{"storeDir": "/nix/store", "info": {"<basename>": {...}}, "version": 2}`
    """
    out: dict[str, PathInfo] = {}
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict) or not item.get("path"):
                continue
            p = str(item["path"])
            out[p] = PathInfo(
                path=p,
                closure_size=item.get("closureSize"),
                nar_size=item.get("narSize"),
                deriver=item.get("deriver"),
                references=list(item.get("references") or []),
                nar_hash=item.get("narHash"),
            )
        return out

    if isinstance(data, dict):
        if "info" in data and isinstance(data["info"], dict):
            store_dir = str(data.get("storeDir") or "/nix/store")
            for raw_key, item in data["info"].items():
                if not isinstance(item, dict):
                    continue
                full = _qualify_store_path(raw_key, store_dir) or str(raw_key)
                refs = [
                    r for r in (_qualify_store_path(x, store_dir) for x in (item.get("references") or []))
                    if r is not None
                ]
                out[full] = PathInfo(
                    path=full,
                    closure_size=item.get("closureSize"),
                    nar_size=item.get("narSize"),
                    deriver=_qualify_store_path(item.get("deriver"), store_dir),
                    references=refs,
                    nar_hash=item.get("narHash"),
                )
            return out

        for raw_key, item in data.items():
            if not isinstance(item, dict):
                continue
            p = str(raw_key)
            out[p] = PathInfo(
                path=p,
                closure_size=item.get("closureSize"),
                nar_size=item.get("narSize"),
                deriver=item.get("deriver"),
                references=list(item.get("references") or []),
                nar_hash=item.get("narHash"),
            )
    return out


def path_info(
    paths: Sequence[str | Path],
    *,
    recursive: bool = False,
    closure_size: bool = True,
    env: dict[str, str] | None = None,
    timeout: float = 300,
) -> dict[str, PathInfo]:
    """Query store path metadata (closure sizes, derivers, references) via `nix path-info --json`."""
    str_paths = [str(p) for p in paths if str(p)]
    if not str_paths:
        return {}
    base = ["nix", "path-info"]
    if recursive:
        base.append("--recursive")
    if closure_size:
        base.append("-S")
    base.append("--json")

    # Prefer `--json-format 2` (silences Nix 2.34 deprecation warning); fallback without flag for older Nix
    data, err = _run_nix_json(base + ["--json-format", "2"] + str_paths, env=env, timeout=timeout)
    if data is None and "unrecognised flag" in err:
        data, _ = _run_nix_json(base + str_paths, env=env, timeout=timeout)
    if data is None:
        return {}
    return parse_path_info_json(data)


def parse_derivation_show_json(data: Any, *, store_dir: str = "/nix/store") -> dict[str, DerivationInfo]:
    """Normalize `nix derivation show` output across Nix 2.34 (`{"derivations": {...}, "version": 4}`)
    and legacy (`{"/nix/store/...drv": {...}}`) formats."""
    if not isinstance(data, dict):
        return {}
    entries = data["derivations"] if ("derivations" in data and isinstance(data["derivations"], dict)) else data
    out: dict[str, DerivationInfo] = {}
    for raw_key, item in entries.items():
        if not isinstance(item, dict):
            continue
        drv_path = _qualify_store_path(raw_key, store_dir) or str(raw_key)
        env_map = item.get("env") if isinstance(item.get("env"), dict) else {}
        name = str(item.get("name") or env_map.get("name") or Path(drv_path).name.removesuffix(".drv"))

        raw_outputs = item.get("outputs") or {}
        outputs: dict[str, str] = {}
        if isinstance(raw_outputs, dict):
            for oname, oval in raw_outputs.items():
                if isinstance(oval, dict) and oval.get("path"):
                    outputs[oname] = _qualify_store_path(str(oval["path"]), store_dir) or str(oval["path"])
                elif isinstance(oval, str):
                    outputs[oname] = _qualify_store_path(oval, store_dir) or oval

        raw_inputs = item.get("inputs") if isinstance(item.get("inputs"), dict) else {}
        raw_input_drvs = item.get("inputDrvs") if isinstance(item.get("inputDrvs"), dict) else raw_inputs.get("drvs")
        input_drvs: list[str] = []
        if isinstance(raw_input_drvs, dict):
            input_drvs = sorted(_qualify_store_path(k, store_dir) or str(k) for k in raw_input_drvs)

        raw_input_srcs = item.get("inputSrcs") if isinstance(item.get("inputSrcs"), list) else raw_inputs.get("srcs")
        input_srcs: list[str] = []
        if isinstance(raw_input_srcs, list):
            input_srcs = sorted(_qualify_store_path(str(x), store_dir) or str(x) for x in raw_input_srcs)

        out[drv_path] = DerivationInfo(
            drv_path=drv_path,
            name=name,
            system=item.get("system") if isinstance(item.get("system"), str) else None,
            outputs=outputs,
            input_drvs=input_drvs,
            input_srcs=input_srcs,
            env={str(k): str(v) for k, v in env_map.items()},
        )
    return out


def derivation_show(
    installables: Sequence[str],
    *,
    cwd: Path | None = None,
    nix_args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    offline: bool = False,
    timeout: float = 300,
) -> dict[str, DerivationInfo]:
    """Inspect derivation graphs via `nix derivation show`."""
    items = [str(x) for x in installables if str(x)]
    if not items:
        return {}
    argv = ["nix", "derivation", "show"]
    if offline:
        argv.append("--offline")
    argv.extend(nix_args)
    argv.extend(items)
    data, _ = _run_nix_json(argv, cwd=cwd, env=env, timeout=timeout)
    if data is None:
        return {}
    return parse_derivation_show_json(data)


# ---------------------------------------------------------------------------
# PR-mode / summary integration helper
# ---------------------------------------------------------------------------


def build_ast_verification_report(
    *,
    files_checked: int = 0,
    ast_violations: Sequence[str] = (),
    eval_invariants_checked: Sequence[str] = (),
    eval_violations: Sequence[str] = (),
    eval_source: Literal["eval", "ast-fallback", "skipped"] = "ast-fallback",
    unused_inputs: Sequence[str] = (),
) -> dict[str, Any]:
    """Structured AST + eval-graph verification summary for PR mode and run reports."""
    ast_v = list(ast_violations)
    eval_v = list(eval_violations)
    return {
        "files_checked": int(files_checked),
        "ast_violations": ast_v,
        "eval_invariants_checked": list(eval_invariants_checked),
        "eval_violations": eval_v,
        "eval_source": eval_source,
        "unused_inputs": list(unused_inputs),
        "ok": not ast_v and not eval_v,
    }
