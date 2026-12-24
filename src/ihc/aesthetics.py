"""Aesthetics: does the user's configured look derive from one source of truth on every surface?

Generic for any NixOS / nix-darwin / home-manager user. The theming frameworks are discovered in
the config trees via `nix_ast`, the palette is what the theming engine actually wrote (with optional
`nix_graph` eval-probe and AST fallbacks), and every enabled surface's *generated* config is scanned
for colours that are not in that palette. Nothing here is host specific and nothing is fixed here:
drift is evidence, the fix belongs in the config trees.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import docs, facts as facts_mod, nix, nix_ast, nix_graph

# Generated-config (non-Nix: CSS/INI/TOML/KDL/Lua/JSON) colour & font scanners.
COLOUR_RE = re.compile(
    r"#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3})(?![0-9a-zA-Z_-])"  # a CSS id like #backlight is not #bac
    r"|rgba?\(\s*#?([0-9a-fA-F]{6,8})\s*[,)]"
    r"|rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})"
)
FONT_RES = [
    re.compile(r"font[_-]family\s*[:=]?\s*(.+)", re.I),
    re.compile(r"(?<![\w-])font\s*[:=]\s*([^;\n{}]+)", re.I),
]
NEUTRAL = ("#000000", "#ffffff")

# Matches base16 slot names and literal hex/rgb colours inside parsed Nix StringLit nodes.
_BASE16_IDENT_RE = re.compile(r"base0[0-9A-Fa-f]")
_BASE16_WORD_RE = re.compile(r"\bbase0[0-9A-Fa-f]\b")
_STATIC_HEX_RE = re.compile(
    r"#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3})(?![0-9a-zA-Z_-])"
    r"|rgba?\(\s*[0-9a-fA-F]{6,8}\s*\)"
)
_PROFILE_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+")

# surface -> label, Nix option attrpath prefixes (`.enable` or configured block marks it on),
# generated files relative to $HOME, and the stylix target name that would theme it.
SURFACES: dict[str, dict] = {
    "kitty": {"label": "kitty", "options": ("programs.kitty",), "paths": [".config/kitty/kitty.conf"], "stylix": "kitty"},
    "alacritty": {"label": "alacritty", "options": ("programs.alacritty",), "paths": [".config/alacritty/alacritty.toml", ".config/alacritty/alacritty.yml"], "stylix": "alacritty"},
    "foot": {"label": "foot", "options": ("programs.foot",), "paths": [".config/foot/foot.ini"], "stylix": "foot"},
    "ghostty": {"label": "ghostty", "options": ("programs.ghostty",), "paths": [".config/ghostty/config"], "stylix": "ghostty"},
    "wezterm": {"label": "wezterm", "options": ("programs.wezterm",), "paths": [".config/wezterm/wezterm.lua"], "stylix": "wezterm"},
    "zsh": {"label": "zsh prompt", "options": ("programs.zsh",), "paths": [".zshrc", ".p10k.zsh"], "stylix": "zsh"},
    "bash": {"label": "bash prompt", "options": ("programs.bash",), "paths": [".bashrc"], "stylix": None},
    "nushell": {"label": "nushell prompt", "options": ("programs.nushell",), "paths": [".config/nushell/config.nu", ".config/nushell/env.nu"], "stylix": "nushell"},
    "tmux": {"label": "tmux", "options": ("programs.tmux",), "paths": [".config/tmux/tmux.conf", ".tmux.conf"], "stylix": "tmux"},
    "neovim": {"label": "neovim", "options": ("programs.neovim",), "paths": [".config/nvim/init.lua"], "stylix": "vim"},
    "nixvim": {"label": "nixvim", "options": ("programs.nixvim",), "paths": [".config/nvim/init.lua"], "stylix": "nixvim"},
    "helix": {"label": "helix", "options": ("programs.helix",), "paths": [".config/helix/config.toml"], "stylix": "helix"},
    "vscode": {"label": "vscode", "options": ("programs.vscode",), "paths": [".config/Code/User/settings.json", ".config/VSCodium/User/settings.json"], "stylix": "vscode"},
    "hyprland": {"label": "hyprland", "options": ("wayland.windowManager.hyprland", "programs.hyprland"), "paths": [".config/hypr/hyprland.conf"], "stylix": "hyprland"},
    "sway": {"label": "sway", "options": ("wayland.windowManager.sway",), "paths": [".config/sway/config"], "stylix": "sway"},
    "niri": {"label": "niri", "options": ("programs.niri", "niri.settings"), "paths": [".config/niri/config.kdl"], "stylix": "niri"},
    "i3": {"label": "i3", "options": ("xsession.windowManager.i3",), "paths": [".config/i3/config"], "stylix": "i3"},
    "waybar": {"label": "waybar", "options": ("programs.waybar",), "paths": [".config/waybar/config", ".config/waybar/style.css"], "stylix": "waybar"},
    "quickshell": {"label": "quickshell", "options": ("programs.quickshell", "quickshell"), "paths": [".config/quickshell/shell.qml"], "stylix": None},
    "ags": {"label": "ags", "options": ("programs.ags",), "paths": [".config/ags/config.js", ".config/ags/style.css"], "stylix": "ags"},
    "hyprpanel": {"label": "hyprpanel", "options": ("programs.hyprpanel",), "paths": [".config/hyprpanel/config.json"], "stylix": "hyprpanel"},
    "polybar": {"label": "polybar", "options": ("services.polybar",), "paths": [".config/polybar/config.ini"], "stylix": "polybar"},
    "rofi": {"label": "rofi", "options": ("programs.rofi",), "paths": [".config/rofi/config.rasi"], "stylix": "rofi"},
    "wofi": {"label": "wofi", "options": ("programs.wofi",), "paths": [".config/wofi/config", ".config/wofi/style.css"], "stylix": "wofi"},
    "fuzzel": {"label": "fuzzel", "options": ("programs.fuzzel",), "paths": [".config/fuzzel/fuzzel.ini"], "stylix": "fuzzel"},
    "mako": {"label": "mako", "options": ("services.mako",), "paths": [".config/mako/config"], "stylix": "mako"},
    "dunst": {"label": "dunst", "options": ("services.dunst",), "paths": [".config/dunst/dunstrc"], "stylix": "dunst"},
    "swaync": {"label": "swaync", "options": ("services.swaync", "services.swaynotificationcenter"), "paths": [".config/swaync/config.json", ".config/swaync/style.css"], "stylix": "swaync"},
    "hyprlock": {"label": "hyprlock", "options": ("programs.hyprlock",), "paths": [".config/hypr/hyprlock.conf"], "stylix": "hyprlock"},
    "swaylock": {"label": "swaylock", "options": ("programs.swaylock",), "paths": [".config/swaylock/config"], "stylix": "swaylock"},
    "gtk": {"label": "gtk", "options": ("gtk",), "paths": [".config/gtk-3.0/settings.ini", ".config/gtk-4.0/settings.ini", ".gtkrc-2.0"], "stylix": "gtk"},
    "qt": {"label": "qt", "options": ("qt",), "paths": [".config/qt5ct/qt5ct.conf", ".config/Kvantum/kvantum.kvconfig"], "stylix": "qt"},
    "firefox": {"label": "firefox", "options": ("programs.firefox",), "paths": [".mozilla/firefox/*/user.js", ".mozilla/firefox/*/chrome/userChrome.css"], "stylix": "firefox"},
    "cursor": {"label": "pointer cursor", "options": ("home.pointerCursor",), "paths": [".icons/default/index.theme"], "stylix": "cursor"},
    "fonts": {"label": "fonts", "options": ("fonts.fontconfig", "stylix.fonts"), "paths": [".config/fontconfig/conf.d/10-hm-fonts.conf"], "stylix": None},
}


# ---- AST helpers -------------------------------------------------------------

def _line_text(path: Path, line_no: int) -> str:
    try:
        lines = path.read_text(errors="replace").splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()[:160]
    except OSError:
        pass
    return ""


def _parse_file_or_fragment(path: Path) -> nix_ast.Expr | None:
    """Parse a Nix file via cached `nix_ast.parse_file`, falling back to binding-fragment
    parsing for standalone binding snippets (e.g. `profileName = "sunset";`)."""
    ast = nix_ast.parse_file(path)
    if ast is not None and nix_ast.resolve_bindings(ast, file=path, unwrap_mk=True, resolve_let=True):
        return ast
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return ast
    frags = nix_ast.parse_bindings_fragment(text)
    if frags:
        sp = frags[0].span.merge(frags[-1].span)
        return nix_ast.AttrSet(False, tuple(frags), (), sp)
    return ast


def _file_bindings(path: Path) -> list[nix_ast.ResolvedBinding]:
    ast = _parse_file_or_fragment(path)
    if ast is None:
        return []
    return nix_ast.resolve_bindings(ast, file=path, unwrap_mk=True, resolve_let=True)


def _select_chain(expr: nix_ast.Expr) -> tuple[str, ...]:
    """Flatten `a.b.c` into `("a", "b", "c")` when all segments are static."""
    if isinstance(expr, nix_ast.Ident):
        return (expr.name,)
    if isinstance(expr, nix_ast.Select):
        base = _select_chain(expr.target)
        names = expr.path.static_names() or ()
        return base + names
    return ()


def _surface_option_paths(surface: dict) -> list[tuple[str, ...]] | None:
    """Return Nix option attrpath tuples for a surface, or None for doc-declared surfaces."""
    opts = surface.get("options")
    if opts is None:
        legacy = surface.get("option")
        if legacy is None:
            return None
        if isinstance(legacy, str):
            # Support legacy single/alternation option spec if a caller passes a custom surface dict
            opts = [p.replace(r"\.", ".").rstrip(".") for p in legacy.split("|") if p]
        else:
            opts = list(legacy)
    paths: list[tuple[str, ...]] = []
    for opt in opts:
        segs = tuple(nix_graph.parse_option_path(opt))
        if segs:
            paths.append(segs)
    return paths or None


def _path_has_prefix(path: tuple[str, ...], prefix: tuple[str, ...]) -> bool:
    return len(path) >= len(prefix) and path[:len(prefix)] == prefix


def _ast_base16_hits(nix_files: list[Path]) -> list[dict]:
    """AST hits referencing `config.lib.stylix.colors`, `base0X`, or `withHashtag` (never comments)."""
    results: list[dict] = []
    for f in nix_files:
        ast = _parse_file_or_fragment(f)
        if ast is None:
            continue
        hit_lines: set[int] = set()
        for node in nix_ast.walk(ast):
            if isinstance(node, nix_ast.Ident):
                if node.name == "withHashtag" or _BASE16_IDENT_RE.fullmatch(node.name):
                    hit_lines.add(node.span.line)
            elif isinstance(node, nix_ast.Select):
                chain = _select_chain(node)
                names = node.path.static_names() or ()
                if (
                    "withHashtag" in names
                    or any(_BASE16_IDENT_RE.fullmatch(seg) for seg in names)
                    or ("lib", "stylix", "colors") in [chain[i:i + 3] for i in range(max(0, len(chain) - 2))]
                ):
                    hit_lines.add(node.span.line)
            elif isinstance(node, nix_ast.StringLit):
                for ln, ltxt in nix_ast.string_lines(node):
                    if "withHashtag" in ltxt or _BASE16_WORD_RE.search(ltxt):
                        hit_lines.add(ln)
        for ln in sorted(hit_lines):
            results.append({"file": str(f), "line": ln, "text": _line_text(f, ln)})
    results.sort(key=lambda h: (h["file"], h["line"]))
    return results


def _has_theme_ref(ast: nix_ast.Expr) -> bool:
    """True when an AST references a theming source of truth (never matches comments)."""
    theme_idents = {"withHashtag", "currentProfile", "profileName", "colorScheme", "colorscheme"}
    for node in nix_ast.walk(ast):
        if isinstance(node, nix_ast.Ident):
            if node.name in theme_idents or _BASE16_IDENT_RE.fullmatch(node.name):
                return True
        elif isinstance(node, nix_ast.Select):
            chain = _select_chain(node)
            if (
                any(seg in theme_idents or _BASE16_IDENT_RE.fullmatch(seg) for seg in chain)
                or "stylix" in chain
            ):
                return True
        elif isinstance(node, nix_ast.AttrSet):
            for b in node.bindings:
                names = b.path.static_names() or ()
                if any(seg in ("stylix", "colorScheme", "colorscheme", "currentProfile", "profileName") for seg in names):
                    return True
        elif isinstance(node, nix_ast.StringLit):
            for part in node.parts:
                if isinstance(part, str) and ("withHashtag" in part or _BASE16_WORD_RE.search(part)):
                    return True
    return False


def _has_nix_hex(ast: nix_ast.Expr) -> bool:
    """True when a Nix AST contains hardcoded hex/rgb colour literals inside StringLit nodes."""
    for node in nix_ast.walk(ast):
        if isinstance(node, nix_ast.StringLit):
            for part in node.parts:
                if isinstance(part, str) and _STATIC_HEX_RE.search(part):
                    return True
    return False


# ---- frameworks -------------------------------------------------------------

def frameworks(nix_files: list[Path]) -> dict:
    """Which theming sources exist in the config trees, as file/line/text evidence."""
    stylix_hits = nix_ast.find_semantic_hits(
        nix_files,
        attr_prefixes=("stylix",),
        attr_names=("base16Scheme", "polarity"),
        idents=("stylix",),
    )
    nix_colors_hits = nix_ast.find_semantic_hits(
        nix_files,
        attr_prefixes=("colorScheme",),
        attr_names=("colorScheme", "colorschemes"),
        idents=("colorScheme", "colorschemes"),
    )
    catppuccin_hits = nix_ast.find_semantic_hits(
        nix_files,
        attr_prefixes=("catppuccin",),
        attr_names=("catppuccin",),
        idents=("catppuccin",),
    )
    base16_hits = _ast_base16_hits(nix_files)

    registry_hits: list[dict] = []
    for f in nix_files:
        ast = _parse_file_or_fragment(f)
        if ast is None:
            continue
        entries = nix_ast.extract_attrset_entries(ast, "profiles")
        if not entries:
            continue
        has_image = any("image" in _attrset_fields(entry_set) for _, entry_set, _ in entries)
        if not has_image:
            continue
        # Cite the `profiles = { ... }` binding line
        prof_line = entries[0][2].line
        for rb in nix_ast.resolve_bindings(ast, file=f, unwrap_mk=True, resolve_let=True):
            if rb.path and rb.path[-1] == "profiles":
                prof_line = rb.span.line
                break
        registry_hits.append({"file": str(f), "line": prof_line, "text": _line_text(f, prof_line)})

    return {
        "stylix": stylix_hits[:10],
        "nix_colors": nix_colors_hits[:10],
        "catppuccin": catppuccin_hits[:10],
        "base16_refs": base16_hits[:10],
        "profile_registry": registry_hits[:10],
    }


def present(nix_files: list[Path]) -> list[str]:
    return sorted(k for k, v in frameworks(nix_files).items() if v)


# ---- profile registries ------------------------------------------------------

def _attrset_fields(aset: nix_ast.AttrSet) -> dict[str, str | None]:
    """Top-level `key = value;` of one AttrSet; static string/path values are kept, others are None."""
    out: dict[str, str | None] = {}
    for inh in aset.inherits:
        for seg in inh.attrs:
            if seg.name:
                out.setdefault(seg.name, None)
    for b in aset.bindings:
        names = b.path.static_names()
        if not names:
            continue
        key = names[0]
        if len(names) > 1:
            out.setdefault(key, None)
            continue
        val = nix_ast.as_str(b.value)
        if val is None:
            unwrapped = nix_ast.unwrap_value(b.value)
            if isinstance(unwrapped, nix_ast.PathLit):
                val = unwrapped.raw
        out.setdefault(key, val)
    return out


def current_name(nix_files: list[Path]) -> str | None:
    """The selected profile: a plain identifier from an active `profileName` binding."""
    for f in nix_files:
        for rb in _file_bindings(f):
            if rb.path and rb.path[-1] == "profileName":
                val = nix_ast.as_str(rb.value)
                if val and _PROFILE_NAME_RE.fullmatch(val):
                    return val
    return None


def _asset_names(roots: list[Path]) -> set[str]:
    names = set()
    for root in roots:
        if not root or not root.exists():
            continue
        for p in root.rglob("*"):
            if p.is_file() and ".git" not in p.parts:
                names.add(p.name)
    return names


def profiles(nix_files: list[Path], roots: list[Path]) -> list[dict]:
    """Profiles declared in any registry file (`profiles = { <name> = mk { ... }; }`)."""
    assets = _asset_names(roots)
    current = current_name(nix_files)
    out: list[dict] = []
    for f in nix_files:
        ast = _parse_file_or_fragment(f)
        if ast is None:
            continue
        entries = nix_ast.extract_attrset_entries(ast, "profiles")
        if not entries:
            continue
        parsed_entries = [(name, _attrset_fields(entry_set), sp) for name, entry_set, sp in entries]
        if not any("image" in fields for _, fields, _ in parsed_entries):
            continue
        for name, fields, sp in parsed_entries:
            image = fields.get("image")
            out.append({
                "name": name,
                "file": str(f),
                "line": sp.line,
                "image": image,
                "image_exists": (Path(image).name in assets) if image else None,
                "title": fields.get("title") or (fields.get("name") if fields.get("name") != name else None),
                "artist": fields.get("artist"),
                "polarity": fields.get("polarity"),
                "accentColor": fields.get("accentColor"),
                "fields": sorted(fields),
                "current": name == current,
            })
    common = [k for k in {k for p in out for k in p["fields"]} if sum(k in p["fields"] for p in out) * 2 > len(out)]
    for p in out:
        p["missing_fields"] = sorted(k for k in common if k not in p["fields"])
    return out


# ---- palette -----------------------------------------------------------------

def _hex(value: str) -> str | None:
    m = re.fullmatch(r"#?([0-9a-fA-F]{6})", value.strip())
    return "#" + m.group(1).lower() if m else None


def _eval_aesthetics(cfg: nix.Config) -> dict[str, Any] | None:
    """Optional single-shot `nix_graph.eval_aesthetics_probe` for HM configs."""
    if not cfg.hm_attr:
        return None
    hm_config_attr = f"{cfg.flake_dir}#homeConfigurations.{nix_ast.quote_attr(cfg.hm_attr)}"
    surface_options = {
        k: s["options"]
        for k, s in SURFACES.items()
        if s.get("options")
    }
    stylix_targets = {
        k: s["stylix"]
        for k, s in SURFACES.items()
        if s.get("stylix")
    }
    return nix_graph.eval_aesthetics_probe(
        cfg.flake_dir,
        hm_config_attr,
        surface_options,
        stylix_targets,
        nix_args=cfg.nix_args(),
    )


def _palette_from_ast(nix_files: list[Path]) -> dict[str, str] | None:
    """Extract a colour palette attrset (`colorScheme.palette`, `palette`, `base16Scheme`) via AST."""
    palette_suffixes = (("colorScheme", "palette"), ("palette",), ("base16Scheme",))
    for f in nix_files:
        bindings = _file_bindings(f)
        if not bindings:
            continue
        # 1. Direct attrset binding (`base16Scheme = { base00 = "..."; };` or wrapped in mkDefault/mkIf)
        for rb in bindings:
            if any(len(rb.path) >= len(sfx) and rb.path[-len(sfx):] == sfx for sfx in palette_suffixes):
                unwrapped = nix_ast.unwrap_value(rb.value)
                if isinstance(unwrapped, nix_ast.AttrSet):
                    fields = _attrset_fields(unwrapped)
                    out = {k: h for k, v in fields.items() if isinstance(v, str) and (h := _hex(v))}
                    if out:
                        return out
        # 2. Dotted leaf bindings (`colorScheme.palette.base00 = "3C1F3E";`)
        grouped: dict[tuple[str, ...], dict[str, str]] = {}
        for rb in bindings:
            if len(rb.path) < 2:
                continue
            parent, leaf = rb.path[:-1], rb.path[-1]
            if any(len(parent) >= len(sfx) and parent[-len(sfx):] == sfx for sfx in palette_suffixes):
                val = nix_ast.as_str(rb.value)
                if val and (h := _hex(val)):
                    grouped.setdefault(parent, {})[leaf] = h
        for out in grouped.values():
            if out:
                return out
    return None


def palette(
    cfg: nix.Config,
    generation: Path | None = None,
    *,
    use_eval: bool = False,
    eval_probe: dict[str, Any] | None = None,
) -> dict | None:
    """The colours the theming engine actually wrote: stylix's palette.json (in a built generation
    or in $HOME), else optional `nix_graph.eval_aesthetics_probe()`, else a colour-scheme attrset
    parsed from the configuration via `nix_ast`. None when there is no such source."""
    rel = ".config/stylix/palette.json"
    for p in ([Path(generation) / "home-files" / rel] if generation else []) + [Path.home() / rel]:
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            out = {k: h for k, v in data.items() if isinstance(v, str) and (h := _hex(v))}
            if out:
                return out

    probe = eval_probe
    if probe is None and use_eval:
        probe = _eval_aesthetics(cfg)
    if isinstance(probe, dict) and isinstance(probe.get("palette"), dict):
        out = {k: h for k, v in probe["palette"].items() if isinstance(v, str) and (h := _hex(v))}
        if out:
            return out

    nix_files = [f for root in cfg.config_repos for f in facts_mod._nix_files(root)]
    return _palette_from_ast(nix_files)


# ---- generated surfaces -------------------------------------------------------

def _colours(line: str) -> list[str]:
    out = []
    for m in COLOUR_RE.finditer(line):
        h, packed, r, g, b = m.groups()
        if h:
            v = h if len(h) != 3 else "".join(c * 2 for c in h)
            out.append("#" + v[:6].lower())
        elif packed:
            out.append("#" + packed[:6].lower())
        elif r:
            out.append("#%02x%02x%02x" % tuple(min(255, int(x)) for x in (r, g, b)))
    return out


def _fonts(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        for rx in FONT_RES:
            m = rx.search(line)
            if not m:
                continue
            name = m.group(1).split(";")[0].split("/*")[0].split(",")[0].split(":")[0].strip().strip('"\'=;').strip()
            name = re.sub(r"\s+\d+(\.\d+)?$", "", name)
            if name and not name.replace(".", "").isdigit() and name not in out:
                out.append(name)
    return out[:5]


def scan_surface(path: Path, palette: dict | None) -> dict | None:
    """Colours and fonts actually written into one generated config. None if missing or binary."""
    p = Path(path)
    if not p.is_file():
        return None
    try:
        raw = p.read_bytes()
    except OSError:
        return None
    if b"\0" in raw[:4096]:
        return None
    values = {v for v in (palette or {}).values()}
    total = in_palette = neutral = 0
    foreign: dict[str, list[int]] = {}
    for i, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
        for col in _colours(line):
            total += 1
            if col in values:
                in_palette += 1
            elif col in NEUTRAL:
                neutral += 1
            else:
                foreign.setdefault(col, []).append(i)
    return {
        "path": str(p),
        "total": total,
        "in_palette": in_palette,
        "neutral": neutral,
        "foreign_unique": len(foreign),
        "foreign": [{"colour": c, "lines": ls[:5]} for c, ls in list(foreign.items())[:5]],
        "fonts": _fonts(raw.decode("utf-8", "replace")),
    }


# ---- static status ------------------------------------------------------------

def _collect_let_bindings(ast: nix_ast.Expr) -> dict[str, list[nix_ast.Expr]]:
    """Map local `let` binding names to their RHS expressions for scoped theme-ref lookups."""
    out: dict[str, list[nix_ast.Expr]] = {}
    for node in nix_ast.walk(ast):
        if isinstance(node, nix_ast.LetExpr):
            for b in node.bindings:
                names = b.path.static_names()
                if names and len(names) == 1:
                    out.setdefault(names[0], []).append(b.value)
    return out


def _surface_subtrees(ast: nix_ast.Expr, file: Path, prefixes: list[tuple[str, ...]]) -> list[nix_ast.Expr]:
    """Return AST value subtrees belonging to a surface's bindings (plus referenced `let` values)."""
    rbs = nix_ast.resolve_bindings(ast, file=file, unwrap_mk=True, resolve_let=True)
    matched = [rb for rb in rbs if any(_path_has_prefix(rb.path, pfx) for pfx in prefixes)]
    if not matched:
        return []
    subtrees: list[nix_ast.Expr] = [rb.value for rb in matched]
    let_map = _collect_let_bindings(ast)
    if let_map:
        referenced: set[str] = set()
        for expr in list(subtrees):
            for node in nix_ast.walk(expr):
                if isinstance(node, nix_ast.Ident) and node.name in let_map:
                    referenced.add(node.name)
        for name in referenced:
            subtrees.extend(let_map[name])
    return subtrees


def static_status(
    surface: dict,
    nix_files: list[Path],
    *,
    eval_probe: dict[str, Any] | None = None,
    surface_key: str | None = None,
) -> str:
    """What the configuration itself says about this surface: themed | hardcoded | unknown."""
    if isinstance(eval_probe, dict) and surface_key:
        targets_map = eval_probe.get("stylix_targets")
        if isinstance(targets_map, dict) and targets_map.get(surface_key) is True:
            return "themed"

    target = surface.get("stylix")
    if target:
        stylix_opt = f"stylix.targets.{target}"
        for f in nix_files:
            ast = _parse_file_or_fragment(f)
            if ast is None:
                continue
            enabled = nix_ast.extract_enabled_options(ast, file=f)
            if any(e["option"] == stylix_opt for e in enabled):
                return "themed"

    prefixes = _surface_option_paths(surface)
    if not prefixes:
        return "unknown"

    own_subtrees: list[nix_ast.Expr] = []
    for f in nix_files:
        ast = _parse_file_or_fragment(f)
        if ast is None:
            continue
        own_subtrees.extend(_surface_subtrees(ast, f, prefixes))
    if not own_subtrees:
        return "unknown"
    if any(_has_theme_ref(expr) for expr in own_subtrees):
        return "themed"
    if any(_has_nix_hex(expr) for expr in own_subtrees):
        return "hardcoded"
    return "unknown"


# ---- report -------------------------------------------------------------------

def all_surfaces(docs_dir: Path | None) -> dict:
    """The built-in table plus any surface declared under `## Aesthetic surfaces` in MAINTENANCE.md."""
    out = dict(SURFACES)
    for label, rel in (docs.aesthetic_surfaces(docs_dir) if docs_dir else {}).items():
        key = re.sub(r"[^a-z0-9]+", "-", label.lower())
        if key in out:
            paths = out[key]["paths"] + ([rel] if rel not in out[key]["paths"] else [])
            out[key] = dict(out[key], paths=paths)
        else:
            out[key] = {"label": label, "options": None, "paths": [rel], "stylix": None, "from_docs": True}
    return out


def _enabled(
    surface: dict,
    nix_files: list[Path],
    options: set[str],
    *,
    eval_probe: dict[str, Any] | None = None,
    surface_key: str | None = None,
) -> bool:
    prefixes = _surface_option_paths(surface)
    if prefixes is None:
        return True  # declared by the user in MAINTENANCE.md
    if isinstance(eval_probe, dict) and surface_key:
        enabled_map = eval_probe.get("enabled_surfaces")
        if isinstance(enabled_map, dict) and enabled_map.get(surface_key) is True:
            return True

    # Check AST bindings across nix_files per option prefix, respecting explicit `enable = false`.
    prefix_enable: dict[tuple[str, ...], bool | None] = {pfx: None for pfx in prefixes}
    prefix_configured: dict[tuple[str, ...], bool] = {pfx: False for pfx in prefixes}

    for f in nix_files:
        for rb in _file_bindings(f):
            for pfx in prefixes:
                if rb.path == pfx + ("enable",):
                    bval = nix_ast.as_bool(rb.value)
                    if bval is not None:
                        prefix_enable[pfx] = bval
                elif rb.path == pfx:
                    if nix_ast.as_bool(rb.value) is not False:
                        prefix_configured[pfx] = True
                elif _path_has_prefix(rb.path, pfx):
                    prefix_configured[pfx] = True

    for pfx in prefixes:
        state = prefix_enable[pfx]
        if state is True:
            return True
        if state is False:
            continue
        if prefix_configured[pfx]:
            return True

    # Check pre-mined enabled option names (respecting explicit disable in nix_files)
    for opt in options:
        segs = tuple(nix_graph.parse_option_path(opt))
        for pfx in prefixes:
            if segs == pfx and prefix_enable[pfx] is not False:
                return True
    return False


def _generated_paths(base: Path, rels: list[str]) -> list[Path]:
    out: list[Path] = []
    for rel in rels:
        out += sorted(base.glob(rel)) if "*" in rel else [base / rel]
    return out


def report(
    cfg: nix.Config,
    fx: dict | None = None,
    generation: Path | None = None,
    *,
    use_eval: bool = False,
) -> dict:
    """Everything: theming frameworks, profile registry, palette, and every enabled surface's drift.
    `generated` is the list of scans for the surface's generated files (None when nothing exists)."""
    roots = cfg.config_repos
    # only files the flake actually imports: dead files must not enable surfaces
    nix_files = facts_mod.reachable(cfg.flake_dir, ("flake.nix", "configuration.nix", "darwin-configuration.nix"))
    if cfg.hm_dir and cfg.hm_dir != cfg.flake_dir:
        nix_files = nix_files + facts_mod.reachable(cfg.hm_dir, ("home.nix", "flake.nix"))
    eval_probe = _eval_aesthetics(cfg) if use_eval else None
    pal = palette(cfg, generation, use_eval=use_eval, eval_probe=eval_probe)
    profs = profiles(nix_files, roots)
    options = {e["option"] for scope in (fx or {}).get("enabled", {}).values() for e in scope}
    base = (Path(generation) / "home-files") if generation else Path.home()
    surfaces = []
    for key, surface in all_surfaces(cfg.docs_dir).items():
        if not _enabled(surface, nix_files, options, eval_probe=eval_probe, surface_key=key):
            continue
        scans = [s for s in (scan_surface(p, pal) for p in _generated_paths(base, surface["paths"])) if s]
        verdict = "not_generated" if not scans else ("drift" if any(s["foreign_unique"] for s in scans) else "consistent")
        surfaces.append({
            "key": key,
            "label": surface["label"],
            "static": static_status(surface, nix_files, eval_probe=eval_probe, surface_key=key),
            "generated": scans or None,
            "verdict": verdict,
        })
    rep = {
        "frameworks": frameworks(nix_files),
        "current": current_name(nix_files),
        "profiles": profs,
        "incomplete": [p["name"] for p in profs if p["missing_fields"]],
        "missing_images": [p["name"] for p in profs if p["image_exists"] is False],
        "palette_size": len(pal or {}),
        "generation": str(generation) if generation else None,
        "surfaces": surfaces,
    }
    rep["summary"] = summary_lines(rep)
    return rep


def summary_lines(report: dict) -> list[str]:
    surfaces = report.get("surfaces", [])
    drifting = [s for s in surfaces if s["verdict"] == "drift"]
    profs = report.get("profiles", [])
    lines = ["theming sources: %s; palette: %d colours%s" % (
        ", ".join(sorted(k for k, v in report.get("frameworks", {}).items() if v)) or "none found",
        report.get("palette_size", 0),
        "" if report.get("palette_size") else " (no source of truth found)")]
    if profs:
        lines.append("profiles: %d in the registry, current=%s, %d incomplete, %d with a missing image" % (
            len(profs), report.get("current"), len(report.get("incomplete", [])), len(report.get("missing_images", []))))
    lines.append("surfaces: %d consistent, %d drifting, %d enabled but not generated (of %d)" % (
        sum(1 for s in surfaces if s["verdict"] == "consistent"), len(drifting),
        sum(1 for s in surfaces if s["verdict"] == "not_generated"), len(surfaces)))
    if drifting:
        lines.append("drift: " + ", ".join("%s (%d foreign colour(s), static=%s)" % (
            s["label"], sum(g["foreign_unique"] for g in s["generated"]), s["static"]) for s in drifting)[:500])
    if report.get("incomplete"):
        lines.append("incomplete profiles: " + ", ".join("%s(missing %s)" % (p["name"], ",".join(p["missing_fields"][:3]))
                                                         for p in profs if p["missing_fields"])[:400])
    return lines


def fix_task(report: dict) -> str | None:
    """The task text for `run.fix_loop` when the user asks to fix what this found."""
    parts = []
    for s in report.get("surfaces", []):
        if s["verdict"] != "drift":
            continue
        for g in s["generated"]:
            examples = ", ".join("%s (line %s)" % (f["colour"], f["lines"][0]) for f in g["foreign"][:3])
            parts.append("- %s: %s has %d colour(s) outside the palette, e.g. %s" % (s["label"], g["path"], g["foreign_unique"], examples))
    for p in report.get("profiles", []):
        if p["missing_fields"]:
            parts.append("- profile %s (%s:%d) is missing %s" % (p["name"], p["file"], p["line"], ", ".join(p["missing_fields"])))
        if p["image_exists"] is False:
            parts.append("- profile %s (%s:%d) points at a missing image %s" % (p["name"], p["file"], p["line"], p["image"]))
    if not parts:
        return None
    return ("Make every surface derive its colours and fonts from the theming source of truth (%s), and complete the "
            "profile registry. Findings:\n%s\nFix this in the configuration trees so the generated files come out right; "
            "never edit generated files under ~/.config (they are store symlinks) and never change the palette to match a "
            "surface. Prove it by building home-manager." % (
                ", ".join(sorted(k for k, v in report.get("frameworks", {}).items() if v)) or "the configured colours",
                "\n".join(parts[:40])))
