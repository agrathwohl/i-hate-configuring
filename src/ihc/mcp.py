"""Minimal Model Context Protocol server over stdio (newline-delimited JSON-RPC 2.0)."""

from __future__ import annotations

import json
import sys
import traceback
from typing import IO

from . import __version__

PROTOCOL_VERSION = "2024-11-05"

# Test hook: when set, tools/call uses this instead of importing ihc.cli.dispatch.
DISPATCH = None

_FLEET_PROPS = {
    "fleet": {"type": "boolean", "description": "Target all discovered NixOS, nix-darwin, and home-manager configurations."},
    "hosts": {"type": "array", "items": {"type": "string"}, "description": "Host/target selectors (id, name, kind:<k>, tag:<t>, glob)."},
}

_PR_PROPS = {
    "pr": {"type": "boolean", "default": False, "description": "Explicitly opt in to PR mode (isolated worktree; skips local activation)."},
    "pr_draft": {"type": "boolean", "default": False, "description": "Create PR as a draft (only when pr=true)."},
    "no_push": {"type": "boolean", "default": False, "description": "Commit on the PR branch locally without pushing or calling gh (only when pr=true)."},
    "pr_base": {"type": "string", "description": "PR base branch override (only when pr=true)."},
    "pr_branch": {"type": "string", "description": "PR head branch override (only when pr=true)."},
}

TOOLS = [
    {
        "name": "status",
        "description": "Last run, drift, pending decisions",
        "inputSchema": {"type": "object", "properties": {**_FLEET_PROPS}},
    },
    {
        "name": "facts",
        "description": "Mined system facts JSON",
        "inputSchema": {
            "type": "object",
            "properties": {
                "static": {"type": "boolean"},
                **_FLEET_PROPS,
            },
        },
    },
    {
        "name": "check",
        "description": "Run the proof pipeline (build/eval only, never switch)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "enum": ["all", "system", "hm"], "default": "all"},
                "eval_only": {"type": "boolean"},
                **_FLEET_PROPS,
            },
        },
    },
    {
        "name": "bump",
        "description": "Bump flake inputs and prove the result",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inputs": {"type": "array", "items": {"type": "string"}},
                "max_attempts": {"type": "integer", "default": 3},
                "eval_only": {"type": "boolean"},
                **_FLEET_PROPS,
                **_PR_PROPS,
            },
        },
    },
    {
        "name": "fix",
        "description": "Attempt to fix a failing target",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "enum": ["all", "system", "hm"]},
                "task": {"type": "string"},
                "eval_only": {"type": "boolean"},
                **_FLEET_PROPS,
                **_PR_PROPS,
            },
        },
    },
    {
        "name": "ask",
        "description": "Diagnose and fix a user-described problem under the proof harness",
        "inputSchema": {
            "type": "object",
            "properties": {
                "question": {"type": "string"},
                **_FLEET_PROPS,
                **_PR_PROPS,
            },
            "required": ["question"],
        },
    },
    {
        "name": "aesthetics",
        "description": "Theming source of truth and per-surface colour drift",
        "inputSchema": {
            "type": "object",
            "properties": {
                "fix": {"type": "boolean"},
                **_FLEET_PROPS,
                **_PR_PROPS,
            },
        },
    },
    {
        "name": "security",
        "description": "Privilege, credential-exposure and known-vulnerable-package findings for this configuration",
        "inputSchema": {
            "type": "object",
            "properties": {
                "fix": {"type": "boolean"},
                "cve": {"type": "boolean"},
                **_FLEET_PROPS,
                **_PR_PROPS,
            },
        },
    },
    {
        "name": "docs_check",
        "description": "Verify GOALS.md/MAINTENANCE.md citations",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _dispatch(argv: list[str]) -> tuple[int, str]:
    if DISPATCH is not None:
        return DISPATCH(argv)
    from .cli import dispatch

    return dispatch(argv)


def _fleet_argv(args: dict) -> list[str]:
    out: list[str] = []
    if args.get("fleet"):
        out.append("--fleet")
    hosts = args.get("hosts")
    if isinstance(hosts, list) and hosts:
        out += ["--hosts", ",".join(str(h) for h in hosts if str(h).strip())]
    elif isinstance(hosts, str) and hosts.strip():
        out += ["--hosts", hosts.strip()]
    return out


def _pr_argv(args: dict) -> list[str]:
    """Strict explicit opt-in: PR flags are emitted ONLY when args['pr'] is truthy."""
    if not args.get("pr"):
        return []
    out = ["--pr"]
    if args.get("pr_draft"):
        out.append("--pr-draft")
    if args.get("no_push"):
        out.append("--no-push")
    if args.get("pr_base"):
        out += ["--pr-base", str(args["pr_base"])]
    if args.get("pr_branch"):
        out += ["--pr-branch", str(args["pr_branch"])]
    return out


def _argv_for(name: str, args: dict) -> list[str]:
    if name == "status":
        return ["status"] + _fleet_argv(args)
    if name == "facts":
        argv = ["facts"]
        if args.get("static"):
            argv.append("--static")
        return argv + _fleet_argv(args)
    if name == "check":
        target = args.get("target") or "all"
        argv = ["check", "--target", target]
        if args.get("eval_only"):
            argv.append("--eval-only")
        return argv + _fleet_argv(args)
    if name == "bump":
        n = args.get("max_attempts", 3)
        argv = ["bump", "--max-attempts", str(n)]
        if args.get("eval_only"):
            argv.append("--eval-only")
        argv += _fleet_argv(args) + _pr_argv(args)
        argv += list(args.get("inputs") or [])
        return argv
    if name == "fix":
        target = args.get("target") or "all"
        argv = ["fix", "--target", target]
        task = args.get("task")
        if task:
            argv += ["--task", task]
        if args.get("eval_only"):
            argv.append("--eval-only")
        return argv + _fleet_argv(args) + _pr_argv(args)
    if name == "ask":
        return ["ask", args["question"]] + _fleet_argv(args) + _pr_argv(args)
    if name == "aesthetics":
        argv = ["aesthetics"]
        if args.get("fix"):
            argv.append("--fix")
        return argv + _fleet_argv(args) + _pr_argv(args)
    if name == "security":
        argv = ["security"]
        if args.get("fix"):
            argv.append("--fix")
        if args.get("cve"):
            argv.append("--cve")
        return argv + _fleet_argv(args) + _pr_argv(args)
    if name == "docs_check":
        return ["docs", "check"]
    raise ValueError("unknown tool: %s" % name)


def _error(id_, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}


def _result(id_, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def _handle_tools_call(id_, params: dict) -> dict:
    name = params.get("name")
    args = params.get("arguments") or {}
    try:
        argv = _argv_for(name, args)
        code, output = _dispatch(argv)
        return _result(id_, {"content": [{"type": "text", "text": output}], "isError": code != 0})
    except Exception:
        return _result(id_, {"content": [{"type": "text", "text": traceback.format_exc()}], "isError": True})


def handle(message: dict) -> dict | None:
    """Process one JSON-RPC message and return the response, or None for notifications."""
    id_ = message.get("id")
    method = message.get("method")
    is_notification = "id" not in message

    if method == "initialize":
        return _result(
            id_,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ihc", "version": __version__},
            },
        )
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return _result(id_, {})
    if method == "tools/list":
        return _result(id_, {"tools": TOOLS})
    if method == "tools/call":
        return _handle_tools_call(id_, message.get("params") or {})

    if is_notification:
        return None
    return _error(id_, -32601, "method not found: %s" % method)


def serve(stdin: IO[str] = sys.stdin, stdout: IO[str] = sys.stdout) -> None:
    """Read newline-delimited JSON-RPC requests from stdin, write responses to stdout, until EOF."""
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = _error(None, -32700, "parse error")
        else:
            response = handle(message)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
