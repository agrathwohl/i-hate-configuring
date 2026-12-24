import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from ihc import nix_ast


class LexerAndParserCoreTests(unittest.TestCase):
    def test_comments_stripped_and_preserved_in_strings(self):
        src = """# leading line comment
{
  /* block comment
     with services.fake.enable = true; */
  a = "keep # hash and /* block */ inside string";
  b = ''
    # not a comment inside multiline string
    /* also literal */
  ''; # trailing comment
  /* inline */ c = true;
}
"""
        ast = nix_ast.parse(src)
        bindings = {b.dotted: b for b in nix_ast.resolve_bindings(ast)}
        self.assertEqual(set(bindings), {"a", "b", "c"})
        self.assertEqual(nix_ast.as_str(bindings["a"].value), "keep # hash and /* block */ inside string")
        self.assertIn("# not a comment", nix_ast.as_str(bindings["b"].value))
        self.assertIn("/* also literal */", nix_ast.as_str(bindings["b"].value))
        self.assertIs(nix_ast.as_bool(bindings["c"].value), True)
        self.assertEqual(bindings["c"].span.line, 10)

    def test_strip_comments_preserves_line_numbers(self):
        src = "a = 1; # c1\n/* line 2\nline 3 */\nb = \"# keep\";\n"
        stripped = nix_ast.strip_comments(src)
        self.assertEqual(len(stripped.splitlines()), len(src.splitlines()))
        self.assertIn('"# keep"', stripped)
        self.assertNotIn("c1", stripped)
        self.assertNotIn("line 2", stripped)

    def test_string_escapes_and_nested_antiquotations(self):
        src = r'''{
  escaped = "line1\nline2\t\"quoted\"\\slash\${literal}";
  nested = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/ihc";
  deep = "a ${ { x = "inner ${y}"; }.x } b";
}'''
        ast = nix_ast.parse(src)
        bindings = {b.dotted: b for b in nix_ast.resolve_bindings(ast)}
        self.assertEqual(
            nix_ast.as_str(bindings["escaped"].value),
            'line1\nline2\t"quoted"\\slash${literal}',
        )
        self.assertIsInstance(bindings["nested"].value, nix_ast.StringLit)
        self.assertIsNone(nix_ast.as_str(bindings["nested"].value))  # interpolated
        self.assertIsInstance(bindings["deep"].value, nix_ast.StringLit)

    def test_indented_multiline_strings_and_exact_line_mapping(self):
        src = """{
  esc = ''
    ''$HOME
    '''quotes'''
    ''\\nnewline
    ${foo}
  '';
  ssh = ''
    Host *
      StrictHostKeyChecking no
      ForwardAgent yes
  '';
}
"""
        ast = nix_ast.parse(src)
        bindings = {b.dotted: b for b in nix_ast.resolve_bindings(ast)}
        esc_node = bindings["esc"].value
        self.assertIsInstance(esc_node, nix_ast.StringLit)
        self.assertTrue(esc_node.indented)
        self.assertIn("$HOME", esc_node.parts[0])
        self.assertIn("''quotes''", esc_node.parts[0])
        self.assertIn("\nnewline", esc_node.parts[0])

        ssh_node = bindings["ssh"].value
        lines = dict(nix_ast.string_lines(ssh_node))
        self.assertIn("StrictHostKeyChecking no", lines[10])
        self.assertIn("ForwardAgent yes", lines[11])

    def test_string_lines_preserves_physical_lines_after_escaped_newlines(self):
        src = (
            "{\n"
            "  ind = ''\n"
            "    first ''\\nsecond\n"
            "    StrictHostKeyChecking no\n"
            "  '';\n"
            "  dq = \"a\\nb\";\n"
            "}\n"
        )
        ast = nix_ast.parse(src)
        bindings = {b.dotted: b for b in nix_ast.resolve_bindings(ast)}
        ind_lines = nix_ast.string_lines(bindings["ind"].value)
        self.assertIn((4, "    StrictHostKeyChecking no"), ind_lines)
        dq_lines = nix_ast.string_lines(bindings["dq"].value)
        self.assertEqual(dq_lines, [(6, "a"), (6, "b")])

    def test_paths_search_paths_uris_and_numbers(self):
        src = """{
  rel = ./modules/audio.nix;
  parent = ../shared/base.nix;
  abs = /home/alice/.config/home-manager/home.nix;
  home = ~/dotfiles/home.nix;
  chan = <nixpkgs/nixos>;
  interpPath = ./hosts/${hostname}/default.nix;
  uri = https://example.invalid/archive.tar.gz;
  i = 42;
  neg = -7;
  f = 3.14;
  div = 10 / 2;
  upd = a//b;
}"""
        ast = nix_ast.parse(src)
        bindings = {b.dotted: b for b in nix_ast.resolve_bindings(ast)}
        self.assertEqual(bindings["rel"].value.kind, "relative")
        self.assertEqual(bindings["parent"].value.kind, "relative")
        self.assertEqual(bindings["abs"].value.kind, "absolute")
        self.assertEqual(bindings["home"].value.kind, "home")
        self.assertEqual(bindings["chan"].value.kind, "search")
        self.assertIsInstance(bindings["interpPath"].value, nix_ast.PathExpr)
        self.assertIsInstance(bindings["uri"].value, nix_ast.UriLit)
        self.assertEqual(nix_ast.as_int(bindings["i"].value), 42)
        self.assertEqual(nix_ast.as_int(bindings["neg"].value), -7)
        self.assertIsInstance(bindings["f"].value, nix_ast.FloatLit)
        self.assertIsInstance(bindings["div"].value, nix_ast.BinaryOp)
        self.assertEqual(bindings["div"].value.op, "/")
        self.assertIsInstance(bindings["upd"].value, nix_ast.BinaryOp)
        self.assertEqual(bindings["upd"].value.op, "//")

    def test_lambdas_let_with_inherit_rec_assert_if_lists_operators(self):
        src = """inputs@{ self, nixpkgs, extra ? "default", ... }:
let
  inherit (nixpkgs) lib;
  flag = true;
  pkgList = with nixpkgs; [ git (lib.hiPrio vim) ];
in
assert flag;
rec {
  inherit flag;
  "quoted.key" = if flag && !false then [ "a" ] ++ [ "b" ] else [ ];
  dyn.${extra} = a.b or c;
  has = a ? b.c;
  fn = x: y@{ z ? 1 }: x + z;
  or = 1;
}
"""
        ast = nix_ast.parse(src)
        self.assertIsInstance(ast, nix_ast.Lambda)
        self.assertEqual(ast.param.at_name, "inputs")
        self.assertTrue(ast.param.ellipsis)
        self.assertEqual([f.name for f in ast.param.formals], ["self", "nixpkgs", "extra"])
        bindings = {b.dotted: b for b in nix_ast.resolve_bindings(ast)}
        self.assertIsInstance(bindings["quoted.key"].value, nix_ast.IfExpr)
        self.assertEqual(nix_ast.as_str_list(bindings["quoted.key"].value.then_branch), ["a", "b"])
        self.assertEqual(nix_ast.as_int(bindings["or"].value), 1)

    def test_syntax_errors_raise_typed_error_with_span(self):
        with self.assertRaises(nix_ast.NixSyntaxError) as ctx:
            nix_ast.parse("{\n  a = 1;\n  b = @HM_DIR@/home.nix;\n}\n", filename="flake.nix")
        self.assertEqual(ctx.exception.span.line, 3)
        self.assertEqual(ctx.exception.filename, "flake.nix")

        with self.assertRaises(nix_ast.NixSyntaxError):
            nix_ast.parse("{ /* unterminated comment")

        expr, errs = nix_ast.parse_tolerant("{\n  good = true;\n  broken = ;\n  after = 2;\n}\n")
        self.assertIsNotNone(expr)
        self.assertTrue(errs)
        names = {b.dotted for b in nix_ast.resolve_bindings(expr)}
        self.assertIn("good", names)
        self.assertIn("after", names)

    def test_quote_attr(self):
        self.assertEqual(nix_ast.quote_attr("flynix"), "flynix")
        self.assertEqual(nix_ast.quote_attr("my_host-1"), "my_host-1")
        self.assertEqual(nix_ast.quote_attr("alice@example"), '"alice@example"')
        self.assertEqual(nix_ast.quote_attr("host.local"), '"host.local"')
        self.assertEqual(nix_ast.quote_attr("123host"), '"123host"')
        self.assertEqual(nix_ast.quote_attr("let"), '"let"')
        self.assertEqual(nix_ast.quote_attr("or"), '"or"')


class SemanticExtractorTests(unittest.TestCase):
    def test_extract_enabled_options_nested_mkforce_and_overrides(self):
        src = """{ lib, ... }:
let
  enableSsh = true;
in
{
  services.openssh.enable = enableSsh;
  services = {
    jack = {
      jackd = {
        enable = lib.mkDefault true;
      };
    };
    pipewire = {
      enable = true;
      alsa.enable = lib.mkForce true;
      pulse.enable = false;
    };
  };
  programs.nh = { enable = true; clean.enable = true; };
  /* services.commented.enable = true; */
  # programs.alsoCommented.enable = true;
  config = lib.mkIf true {
    services.tailscale.enable = true;
  };
}
"""
        ast = nix_ast.parse(src)
        enabled = {e["option"]: e["line"] for e in nix_ast.extract_enabled_options(ast, file=Path("c.nix"))}
        for want in (
            "services.openssh",
            "services.jack.jackd",
            "services.pipewire",
            "services.pipewire.alsa",
            "programs.nh",
            "programs.nh.clean",
            "services.tailscale",
        ):
            self.assertIn(want, enabled)
        self.assertNotIn("services.pipewire.pulse", enabled)
        self.assertNotIn("services.commented", enabled)
        self.assertNotIn("programs.alsoCommented", enabled)
        self.assertEqual(enabled["services.openssh"], 6)

    def test_extract_flake_inputs_and_outputs(self):
        src = """{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixpkgs-claude.url = "github:NixOS/nixpkgs/nixos-unstable";
    claude-code = {
      url = "github:sadjow/claude-code-nix";
      inputs.nixpkgs.follows = "nixpkgs-claude";
    };
    pinned.url = "github:org/repo/0123456789abcdef0123456789abcdef01234567";
    # fake.url = "github:ignored/ignored";
  };
  inputs.extra.url = "git+file:///opt/repo?rev=abcdef1234567890abcdef1234567890abcdef12";

  outputs = inputs@{ self, nixpkgs, claude-code, ... }:
    let
      specialArgs = { inherit inputs; };
    in {
      nixosConfigurations.alpha = nixpkgs.lib.nixosSystem { inherit specialArgs; modules = [ ./alpha.nix ]; };
      darwinConfigurations."mac-studio" = { };
      homeConfigurations = {
        "alice@alpha" = { modules = [ /home/alice/.config/home-manager/home.nix ]; };
      };
    };
}
"""
        ast = nix_ast.parse(src)
        inps = nix_ast.extract_flake_inputs(ast)
        self.assertEqual(set(inps), {"nixpkgs", "nixpkgs-claude", "claude-code", "pinned", "extra"})
        self.assertEqual(inps["claude-code"].follows, {"nixpkgs": "nixpkgs-claude"})
        self.assertTrue(inps["pinned"].pinned)
        self.assertTrue(inps["extra"].pinned)
        self.assertFalse(inps["nixpkgs"].pinned)

        outs = nix_ast.extract_flake_outputs(ast)
        self.assertEqual(outs.containers["nixosConfigurations"], ["alpha"])
        self.assertEqual(outs.containers["darwinConfigurations"], ["mac-studio"])
        self.assertEqual(outs.containers["homeConfigurations"], ["alice@alpha"])
        self.assertEqual(outs.inputs_alias, "inputs")
        self.assertTrue(outs.passes_inputs)
        self.assertEqual(outs.hm_paths, [Path("/home/alice/.config/home-manager/home.nix")])

    def test_extract_flake_inputs_arbitrary_depth_follows_dotted_and_nested(self):
        src = """{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    tool.url = "github:x/tool";
    tool.inputs.sub.inputs.nixpkgs.follows = "nixpkgs";
    nested = {
      url = "github:x/nested";
      inputs = {
        mid = {
          inputs = {
            nixpkgs.follows = "nixpkgs";
          };
        };
      };
    };
  };
  outputs = { self, tool, nested, ... }: { a = tool; b = nested; };
}"""
        ast = nix_ast.parse(src)
        inps = nix_ast.extract_flake_inputs(ast)
        self.assertEqual(inps["tool"].follows, {"sub/nixpkgs": "nixpkgs"})
        self.assertEqual(inps["nested"].follows, {"mid/nixpkgs": "nixpkgs"})

    def test_extract_fetch_calls_ignores_comments_and_checks_actual_attrset(self):
        src = """{
  # unpinned = builtins.fetchTarball "https://commented.invalid/a.tar.gz";
  /* also = builtins.fetchurl "https://commented.invalid/b"; */
  bad1 = builtins.fetchTarball "https://example.invalid/a.tar.gz";
  bad2 = builtins.fetchGit {
    url = "https://example.invalid/repo.git";
    ref = "main";
  };
  good1 = builtins.fetchTarball {
    url = "https://example.invalid/pinned.tar.gz";
    # many lines of comments between url and sha256 would break a 3-line regex window
    # line 2
    # line 3
    # line 4
    # line 5
    sha256 = "0000000000000000000000000000000000000000000000000000";
  };
  good2 = with builtins; fetchurl { url = "https://example.invalid/x"; hash = "sha256-abc"; };
  bad3 = with builtins; fetchurl "https://example.invalid/unhashed";
  bad4 = import (fetchTarball "https://example.invalid/global.tar.gz") {};
}
"""
        ast = nix_ast.parse(src)
        calls = nix_ast.extract_fetch_calls(ast)
        self.assertEqual(len(calls), 6)
        unhashed = [c for c in calls if not c.has_hash]
        hashed = [c for c in calls if c.has_hash]
        self.assertEqual(
            [(c.kind, c.span.line) for c in unhashed],
            [("fetchTarball", 4), ("fetchGit", 5), ("fetchurl", 19), ("fetchTarball", 20)],
        )
        self.assertEqual([c.kind for c in hashed], ["fetchTarball", "fetchurl"])

    def test_extract_attrset_entries_replaces_brace_scanner(self):
        src = """{ lib, ... }:
let
  mk = x: x;
in {
  profileName = "alpha";
  # decoy = "profileName = \\"wrong\\"";
  profiles = {
    alpha = mk {
      name = "Alpha";
      image = "alpha.png";
      note = "braces } { inside string";
    };
    beta = {
      name = "Beta";
      image = "beta.png";
    };
  };
}
"""
        ast = nix_ast.parse(src)
        entries = nix_ast.extract_attrset_entries(ast, "profiles")
        self.assertEqual([name for name, _, _ in entries], ["alpha", "beta"])
        self.assertEqual(entries[0][2].line, 8)
        alpha_fields = {b.dotted: nix_ast.as_str(b.value) for b in nix_ast.resolve_bindings(entries[0][1])}
        self.assertEqual(alpha_fields["image"], "alpha.png")
        self.assertEqual(alpha_fields["note"], "braces } { inside string")

    def test_diff_files_ignores_comments_and_catches_nested_changes(self):
        before = """{
  system.stateVersion = "24.05";
  services = {
    openssh = {
      enable = true;
    };
  };
}
"""
        comment_only = """{
  # stateVersion comment added
  system.stateVersion = "24.05";
  services.openssh.enable = true;
}
"""
        self.assertTrue(nix_ast.diff_files(before, comment_only).empty)

        mutated = """{
  system.stateVersion = "24.11";
  services = {
    openssh = {
      enable = lib.mkForce false;
    };
  };
  nixpkgs = {
    config = {
      allowInsecure = true;
    };
  };
}
"""
        diff = nix_ast.diff_files(before, mutated)
        changed_paths = {b.dotted for b, _ in diff.changed}
        added_paths = {a.dotted for a in diff.added}
        self.assertIn("system.stateVersion", changed_paths)
        self.assertIn("services.openssh.enable", changed_paths)
        self.assertIn("nixpkgs.config.allowInsecure", added_paths)

    def test_parse_bindings_fragment_and_parse_file_cache_invalidation(self):
        frags = nix_ast.parse_bindings_fragment('  # services.openssh.enable = false;\n  nixpkgs.config.allowInsecure = true;\n')
        self.assertEqual([b.path.dotted() for b in frags], ["nixpkgs.config.allowInsecure"])

        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "mod.nix"
            p.write_text("{ a = 1; }\n")
            e1 = nix_ast.parse_file(p)
            self.assertEqual(nix_ast.as_int(nix_ast.resolve_bindings(e1)[0].value), 1)
            # Mutate file content & size so cache invalidates cleanly
            p.write_text("{ a = 222; }\n")
            e2 = nix_ast.parse_file(p)
            self.assertEqual(nix_ast.as_int(nix_ast.resolve_bindings(e2)[0].value), 222)

    def test_extract_path_refs_search_paths_find_bindings_and_semantic_hits(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "sub").mkdir()
            (root / "sub" / "default.nix").write_text("{ services.foo.enable = true; }\n")
            (root / "dead.nix").write_text("{ services.dead.enable = true; }\n")
            main = root / "main.nix"
            main.write_text(
                "{ ... }:\n"
                "let\n"
                "  mod = ./sub;\n"
                "in {\n"
                "  imports = [ mod <nixpkgs/nixos> ];\n"
                "  # ./dead.nix should be ignored in comment\n"
                "  note = \"./dead.nix in string is not a PathLit\";\n"
                "  hardware.opengl.enable = true;\n"
                "  stylix.polarity = \"dark\";\n"
                "}\n"
            )
            ast = nix_ast.parse_file(main)
            refs = [p for _, p in nix_ast.extract_path_refs(ast, base_dir=root)]
            self.assertEqual(refs, [(root / "sub").resolve()])
            search = [s.raw for s in nix_ast.extract_search_paths(ast)]
            self.assertEqual(search, ["<nixpkgs/nixos>"])
            found = nix_ast.find_bindings([main], prefixes=("hardware.opengl",))
            self.assertEqual([b.dotted for b in found], ["hardware.opengl.enable"])
            hits = nix_ast.find_semantic_hits([main], attr_prefixes=("stylix",), string_substrings=("PathLit",))
            self.assertEqual([h["line"] for h in hits], [7, 9])


class DifferentialNixInstantiateTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("nix-instantiate"), "nix-instantiate not installed")
    def test_differential_parse_matches_nix_instantiate(self):
        valid_samples = [
            "{ a.b = 1; c = [ 1 2 (3 + 4) ]; }",
            "args@{ pkgs, lib ? pkgs.lib, ... }: let x = pkgs.hello; in { inherit x; y = x.outPath or \"\"; }",
            "a: { s = ''\n  hello ''$world\n  ${\"nested ${a.b}\"}\n''; }",
            "a: b: x: { p = ./a/b.nix; q = <nixpkgs>; r = a // b; l = [ a ] ++ [ b ]; h = x ? a.b; }",
        ]
        invalid_samples = [
            "{ a = 1; b = ; }",
            "{ a = @HM_DIR@/home.nix; }",
            "{ /* unterminated",
        ]
        for s in valid_samples:
            proc = subprocess.run(["nix-instantiate", "--parse", "--expr", s], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, s)
            self.assertIsNotNone(nix_ast.parse(s))
        for s in invalid_samples:
            proc = subprocess.run(["nix-instantiate", "--parse", "--expr", s], capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0, s)
            with self.assertRaises(nix_ast.NixSyntaxError):
                nix_ast.parse(s)

    @unittest.skipUnless(shutil.which("nix-instantiate"), "nix-instantiate not installed")
    def test_parses_repo_flake_nix(self):
        flake = Path(__file__).resolve().parent.parent / "flake.nix"
        ast = nix_ast.parse(flake.read_text(), filename=str(flake))
        inps = nix_ast.extract_flake_inputs(ast)
        self.assertIn("nixpkgs", inps)
        outs = nix_ast.extract_flake_outputs(ast)
        self.assertIn("packages", outs.containers)
        self.assertIn("nixosModules", outs.containers)


if __name__ == "__main__":
    unittest.main()
