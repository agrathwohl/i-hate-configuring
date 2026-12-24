"""Security: what in this configuration grants privilege, exposes a credential, or ships a package
nixpkgs itself marks as vulnerable?

Generic for any NixOS / nix-darwin / home-manager user. Two independent sources of truth: the user's own
files (AST-parsed, always available, always cited) and the *effective* option values (one batched `nix eval`
via `nix_graph`, which is the only thing that sees nixpkgs' defaults). Nothing here is host specific;
host-specific accepted risk arrives through `## Security exceptions` in MAINTENANCE.md. Two classes are
handed to an agent, both behind the gates in run.py: pinning an unhashed remote fetch, and a package CISA
lists as exploited in the wild (`tier`). Every other finding is a decision only the user can make.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Collection
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import darwin, docs, facts as facts_mod, nix, nix_ast, nix_graph
from .store import STATE_DIR, Run, cve_cleared, pending_add, pending_list

# One batched `nix eval --apply` over the whole configuration. Pure builtins (no `lib`), so it is
# identical on nixos and nix-darwin; no import-from-derivation, no store writes.
# Two traps it deliberately avoids:
#   (1) `safe` (deepSeq) is never applied to `users.users` or to `nixpkgs.config` as a whole — deepSeq on
#       the users attrset forces every user's `packages` and overflows the call stack. Force leaves only.
#   (2) per-key `tryEval` is mandatory: JSON serialisation forces every key, so one throwing attribute
#       would kill the whole probe. `nixpkgs.config` cannot be serialised at all (packageOverrides is a
#       function), hence the `npkg` accessor.
PROBE_EXPR = """top:
let
  c = top.config;
  get = obj: path: def:
    if path == [ ] then obj
    else if builtins.isAttrs obj && builtins.hasAttr (builtins.head path) obj
    then get (builtins.getAttr (builtins.head path) obj) (builtins.tail path) def
    else def;
  safe = v: let r = builtins.tryEval (builtins.deepSeq v v); in if r.success then r.value else "<<error>>";
  p = path: def: safe (get c path def);
  sshd = p [ "services" "openssh" "enable" ] false;
  users = get c [ "users" "users" ] { };
  userList = if builtins.isAttrs users then builtins.attrNames users else [ ];
  groupsOf = n: let g = safe (get users.${n} [ "extraGroups" ] [ ]); in if builtins.isList g then g else [ ];
  inGroup = g: builtins.filter (n: builtins.elem g (groupsOf n)) userList;
  npkgs = let r = builtins.tryEval (get c [ "nixpkgs" "config" ] null); in if r.success then r.value else null;
  npkg = k: def: if builtins.isAttrs npkgs && builtins.hasAttr k npkgs then safe (builtins.getAttr k npkgs) else def;
  pwKeys = [ "password" "initialPassword" "hashedPassword" "initialHashedPassword" ];
  getty = p [ "services" "getty" "autologinUser" ] null;
  dm = p [ "services" "displayManager" "autoLogin" "enable" ] false;
  fw = get c [ "networking" "firewall" ] { };
  fwIfs = let r = builtins.tryEval (builtins.attrValues (get fw [ "interfaces" ] { })); in if r.success then r.value else [ ];
  fwList = k: builtins.concatMap (x: let v = safe (get x [ k ] [ ]); in if builtins.isList v then v else [ ]) ([ fw ] ++ fwIfs);
  lwGuest = p [ "system" "defaults" "loginwindow" "GuestEnabled" ] "<<absent>>";
  lwAuto = p [ "system" "defaults" "loginwindow" "autoLoginUser" ] null;
  lwCustomAuto = p [ "system" "defaults" "CustomSystemPreferences" "com.apple.loginwindow" "autoLoginUser" ] null;
  alfMod = p [ "networking" "applicationFirewall" "enable" ] "<<absent>>";
  alfState = p [ "system" "defaults" "alf" "globalstate" ] "<<absent>>";
  alfCustomState = p [ "system" "defaults" "CustomSystemPreferences" "com.apple.alf" "globalstate" ] "<<absent>>";
in
{
  sshd_password_auth = if sshd == true then p [ "services" "openssh" "settings" "PasswordAuthentication" ] "<<absent>>" else false;
  sshd_permit_root_login = if sshd == true then p [ "services" "openssh" "settings" "PermitRootLogin" ] "<<absent>>" else "no";
  firewall_enable = p [ "networking" "firewall" "enable" ] "<<absent>>";
  sudo_wheel_needs_password =
    let a = p [ "security" "sudo" "wheelNeedsPassword" ] "<<absent>>";
        b = p [ "security" "sudo-rs" "wheelNeedsPassword" ] "<<absent>>";
    in if a == false || b == false then false
       else if a == "<<absent>>" && b == "<<absent>>" then "<<absent>>" else true;
  docker_rootless = p [ "virtualisation" "docker" "rootless" "enable" ] "<<absent>>";
  root_equivalent_group_users = builtins.concatMap
    (e: let g = builtins.head e; in
        if (p (builtins.tail e) false) == true then map (u: g + "=" + u) (inGroup g) else [ ])
    [ [ "docker" "virtualisation" "docker" "enable" ]
      [ "lxd" "virtualisation" "lxd" "enable" ]
      [ "incus-admin" "virtualisation" "incus" "enable" ]
      [ "libvirtd" "virtualisation" "libvirtd" "enable" ] ];
  inline_password_users = builtins.filter
    (n: builtins.any (k: (safe (get users.${n} [ k ] null)) != null) pwKeys) userList;
  autologin_enabled = getty != null || dm == true;
  autologin_user = if getty != null then getty else "<<display-manager>>";
  nix_trusted_users_beyond_root =
    let tu = p [ "nix" "settings" "trusted-users" ] [ ];
    in if builtins.isList tu then builtins.filter (u: u != "root") tu else [ ];
  nix_require_sigs = p [ "nix" "settings" "require-sigs" ] "<<absent>>";
  nix_accept_flake_config = p [ "nix" "settings" "accept-flake-config" ] "<<absent>>";
  insecure_permitted = npkg "permittedInsecurePackages" [ ];
  insecure_gating_disabled = (npkg "allowInsecure" false) == true
    || (builtins.isAttrs npkgs && builtins.hasAttr "allowInsecurePredicate" npkgs);
  # what the firewall lets in from the network; per-interface lists are folded in, trustedInterfaces are not
  firewall_open = {
    tcp = fwList "allowedTCPPorts"; udp = fwList "allowedUDPPorts";
    tcp_ranges = fwList "allowedTCPPortRanges"; udp_ranges = fwList "allowedUDPPortRanges";
  };
  # nix-darwin system defaults / Application Firewall options (evaluated cleanly on NixOS too as <<absent>>)
  darwin_guest_enabled =
    if lwGuest == "<<absent>>" || lwGuest == "<<error>>" then lwGuest
    else lwGuest == true;
  darwin_autologin_enabled =
    if lwAuto == "<<error>>" || lwCustomAuto == "<<error>>" then "<<error>>"
    else if (builtins.isString lwAuto && lwAuto != "") || (builtins.isString lwCustomAuto && lwCustomAuto != "") then true
    else if builtins.isAttrs (get c [ "system" "defaults" "loginwindow" ] null) then false
    else "<<absent>>";
  darwin_alf_disabled =
    if alfMod == true then false
    else if alfMod == false then true
    else if builtins.isInt alfState then alfState == 0
    else if builtins.isInt alfCustomState then alfCustomState == 0
    else if alfMod == "<<error>>" || alfState == "<<error>>" || alfCustomState == "<<error>>" then "<<error>>"
    else "<<absent>>";
}
"""

# The generic catalogue. Every value here is a generic upstream option name or AST matcher:
# nothing about any particular host belongs in this table.
CHECKS: dict[str, dict] = {
    "sshd_password_auth": {
        "title": "sshd accepts password authentication",
        "severity": "high",
        "platforms": ("nixos",),
        "scope": "system",
        "probe": "sshd_password_auth",
        "unsafe": "true",
        "unsafe_ast": (
            (("services", "openssh", "settings", "PasswordAuthentication"), "true"),
            (("services", "openssh", "passwordAuthentication"), "true"),
        ),
        "anchor_ast": (
            (("services", "openssh", "enable"), "true"),
        ),
        "auto": False,
        "remediation": "services.openssh.settings.PasswordAuthentication = false; (and KbdInteractiveAuthentication = false). "
                       "UNSAFE unless at least one account that can reach root already has "
                       "users.users.<n>.openssh.authorizedKeys.keys or keyFiles set — with no key configured this is a "
                       "permanent remote lockout on a box with no console; also unsafe behind a bastion that uses "
                       "keyboard-interactive or 2FA.",
    },
    "sshd_permit_root_login": {
        "title": "sshd permits direct root login",
        "severity": "high",
        "platforms": ("nixos",),
        "scope": "system",
        "probe": "sshd_permit_root_login",
        "unsafe": ("in", ["yes", "without-password"]),
        "unsafe_ast": (
            (("services", "openssh", "settings", "PermitRootLogin"), ("in", ("yes", "without-password"))),
            (("services", "openssh", "permitRootLogin"), ("in", ("yes", "without-password"))),
        ),
        "anchor_ast": (
            (("services", "openssh", "enable"), "true"),
        ),
        "auto": False,
        "remediation": "services.openssh.settings.PermitRootLogin = \"prohibit-password\"; UNSAFE when the only route in "
                       "is root-with-password (a fresh cloud image, a rescue workflow, a CI job that ssh's in as root) — "
                       "flipping it removes the only door.",
    },
    "firewall_disabled": {
        "title": "the NixOS firewall is turned off",
        "severity": "high",
        "platforms": ("nixos",),
        "scope": "system",
        "probe": "firewall_enable",
        "unsafe": "false",
        "unsafe_ast": (
            (("networking", "firewall", "enable"), "false"),
        ),
        "anchor_ast": None,
        "auto": False,
        "remediation": "networking.firewall.enable = true; plus explicit networking.firewall.allowedTCPPorts for what must "
                       "stay reachable. UNSAFE as an unattended change on any host: turning the firewall on drops every port "
                       "that was not enumerated, including the ssh session doing the switch. Enumerating those ports is "
                       "exactly the judgement ihc does not have.",
    },
    "sudo_passwordless_wheel": {
        "title": "the wheel group gets sudo without a password",
        "severity": "high",
        "platforms": ("nixos",),
        "scope": "system",
        "probe": "sudo_wheel_needs_password",
        "unsafe": "false",
        "unsafe_ast": (
            (("security", "sudo", "wheelNeedsPassword"), "false"),
            (("security", "sudo-rs", "wheelNeedsPassword"), "false"),
        ),
        "anchor_ast": None,
        "auto": False,
        "remediation": "security.sudo.wheelNeedsPassword = true; UNSAFE when unattended automation on the box shells out to "
                       "sudo — ihc itself calls `sudo -n`, as do CI runners and backup scripts. It is also an explicit "
                       "convenience-versus-threat-model trade-off the owner made.",
    },
    "root_equivalent_group": {
        "title": "a user is in a group that is root-equivalent on this machine",
        "severity": "high",
        "platforms": ("nixos",),
        "scope": "system",
        "probe": "root_equivalent_group_users",
        "unsafe": "nonempty",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Drop the user from the group and use rootless docker "
                       "(virtualisation.docker.rootless = { enable = true; setSocketVariable = true; }), or keep it and "
                       "accept it. UNSAFE to change automatically: a container that bind-mounts the host root gives any "
                       "member uid 0 on the host, but removing the group breaks every container workflow, rootless has real "
                       "gaps (privileged ports, storage drivers, cgroup limits), and group changes only take effect at the "
                       "next login, so the breakage is delayed and confusing.",
    },
    "user_credential_in_store": {
        "title": "a user account password is set inline instead of from a file",
        "severity": "high",
        "platforms": ("nixos",),
        "scope": "system",
        "probe": "inline_password_users",
        "unsafe": "nonempty",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Set users.users.<n>.hashedPasswordFile to a file outside the store (mode 0600) and set the password "
                       "out of band. UNSAFE to change automatically and already forbidden: the agent policy check reverts "
                       "any diff touching users.users., and a wrong edit locks the account out at the next activation.",
    },
    "autologin_enabled": {
        "title": "the console or display manager logs a user in automatically",
        "severity": "medium",
        "platforms": ("nixos",),
        "scope": "system",
        "probe": "autologin_enabled",
        "unsafe": "true",
        "unsafe_ast": (
            (("services", "getty", "autologinUser"), "nonnull"),
            (("services", "*", "autoLogin", "enable"), "true"),
            (("services", "*", "autoLoginUser"), "nonnull"),
        ),
        "anchor_ast": None,
        "auto": False,
        "remediation": "Remove the autologin, or pair it with a locked session and full-disk encryption if the box is a "
                       "kiosk. UNSAFE to change automatically: on an HTPC, a kiosk, or a machine that must come back after a "
                       "power cut without a human, removing autologin means the machine stops doing its job.",
    },
    "nix_trusted_users_beyond_root": {
        "title": "nix trusted-users includes someone other than root",
        "severity": "high",
        "platforms": ("nixos", "darwin"),
        "scope": "system",
        "probe": "nix_trusted_users_beyond_root",
        "unsafe": "nonempty",
        "unsafe_ast": None,
        "anchor_ast": (
            (("nix", "settings", "trusted-users"), "any"),
            (("nix", "trustedUsers"), "any"),
        ),
        "auto": False,
        "remediation": "nix.settings.trusted-users = [ \"root\" ]; Nix's own documentation states that adding a user here is "
                       "essentially equivalent to giving them root. UNSAFE when the user relies on non-root `nix copy --to "
                       "ssh://`, remote builders, cachix push, devenv or lorri, or per-flake substituters — all of those stop "
                       "working. Removing a name here is a policy statement about who the machine trusts, not a bug fix.",
    },
    "nix_require_sigs_disabled": {
        "title": "Nix will substitute unsigned store paths",
        "severity": "high",
        "platforms": ("nixos", "darwin"),
        "scope": "system",
        "probe": "nix_require_sigs",
        "unsafe": "false",
        "unsafe_ast": (
            (("nix", "settings", "require-sigs"), "false"),
            (("nix", "requireSignedBinaryCaches"), "false"),
        ),
        "anchor_ast": None,
        "auto": False,
        "remediation": "nix.settings.require-sigs = true; and add the cache's key to trusted-public-keys. UNSAFE when the "
                       "user pushes unsigned paths from a build farm or does laptop-to-server `nix copy`: turning it on "
                       "breaks that pipeline and the failure mode (silent source rebuilds, or a hard refusal) is confusing.",
    },
    "nix_accept_flake_config": {
        "title": "flakes may inject Nix settings without prompting",
        "severity": "medium",
        "platforms": ("nixos", "darwin"),
        "scope": "system",
        "probe": "nix_accept_flake_config",
        "unsafe": "true",
        "unsafe_ast": (
            (("nix", "settings", "accept-flake-config"), "true"),
        ),
        "anchor_ast": None,
        "auto": False,
        "remediation": "nix.settings.accept-flake-config = false; UNSAFE for ihc specifically: with it false, a flake whose "
                       "nixConfig proposes a substituter prompts interactively, and in a headless nightly timer that is a "
                       "hang, not a question. Report it and let the human weigh it.",
    },
    "permitted_insecure_packages": {
        "title": "knowingly-vulnerable packages are explicitly permitted",
        "severity": "high",
        "platforms": ("nixos", "darwin"),
        "scope": "system",
        "probe": "insecure_permitted",
        "unsafe": "nonempty",
        "unsafe_ast": (
            (("*", "permittedInsecurePackages"), "nonempty_list"),
        ),
        "anchor_ast": None,
        "auto": False,
        "remediation": "Update or replace the package and delete the entry. UNSAFE to remove blindly: if something still "
                       "needs it, eval fails outright and the whole system stops building, converting a security finding "
                       "into an outage. Entries are version-pinned, so they also go stale silently after a nixpkgs bump — "
                       "each entry is cited at the line that permits it as permitted_insecure_entry.",
    },
    "permitted_insecure_entry": {
        "title": "a permittedInsecurePackages entry, cited at the line that permits it",
        "severity": "medium",
        "platforms": ("nixos", "darwin"),
        "scope": "system",
        "probe": None,  # derived from the probe's insecure_permitted list plus an AST citation lookup
        "unsafe": "nonempty",
        "unsafe_ast": None,
        "anchor_ast": (
            (("*", "permittedInsecurePackages"), "any"),
        ),
        "auto": False,
        "remediation": "Update or replace the package and delete this entry. Entries are exact name-version strings, so a "
                       "nixpkgs bump silently makes them dead: the package they named no longer exists and the entry only "
                       "keeps nixpkgs' insecure-package gate disarmed for that name if it ever comes back. NOT "
                       "auto-remediable: nothing here compares the entry against nixpkgs or the lock, so ihc cannot tell a "
                       "dead entry from a live one, and deleting a live one makes the whole tree stop evaluating. Delete it "
                       "yourself and let `ihc check` say whether anything still needed it.",
    },
    "insecure_gating_disabled": {
        "title": "the insecure-package gate is disabled for everything",
        "severity": "high",
        "platforms": ("nixos", "darwin"),
        "scope": "system",
        "probe": "insecure_gating_disabled",
        "unsafe": "true",
        "unsafe_ast": (
            (("*", "allowInsecure"), "true"),
            (("*", "allowInsecurePredicate"), "nonnull"),
        ),
        "anchor_ast": None,
        "auto": False,
        "remediation": "Delete allowInsecure or allowInsecurePredicate and list the specific name-version entries in "
                       "permittedInsecurePackages instead. UNSAFE to remove automatically for the same reason as above: "
                       "eval starts refusing whatever it was covering and nothing builds.",
    },
    "darwin_guest_enabled": {
        "title": "macOS login window allows guest login",
        "severity": "medium",
        "platforms": ("darwin",),
        "scope": "system",
        "probe": "darwin_guest_enabled",
        "unsafe": "true",
        "unsafe_ast": (
            (("system", "defaults", "loginwindow", "GuestEnabled"), "true"),
        ),
        "anchor_ast": (
            (("system", "defaults", "loginwindow"), "any"),
        ),
        "auto": False,
        "remediation": "Set system.defaults.loginwindow.GuestEnabled = false; in the nix-darwin configuration. "
                       "UNSAFE to change automatically: shared workstations or kiosks may intentionally rely on guest sessions.",
    },
    "darwin_autologin_enabled": {
        "title": "macOS login window logs a user in automatically",
        "severity": "medium",
        "platforms": ("darwin",),
        "scope": "system",
        "probe": "darwin_autologin_enabled",
        "unsafe": "true",
        "unsafe_ast": (
            (("system", "defaults", "loginwindow", "autoLoginUser"), "nonnull"),
            (("system", "defaults", "CustomSystemPreferences", "com.apple.loginwindow", "autoLoginUser"), "nonnull"),
        ),
        "anchor_ast": (
            (("system", "defaults", "loginwindow"), "any"),
        ),
        "auto": False,
        "remediation": "Remove system.defaults.loginwindow.autoLoginUser, or pair it with FileVault and screen locking. "
                       "UNSAFE to change automatically: unattended build agents or media hosts may rely on automatic login after reboot.",
    },
    "darwin_alf_disabled": {
        "title": "the macOS Application Firewall is turned off in configuration",
        "severity": "high",
        "platforms": ("darwin",),
        "scope": "system",
        "probe": "darwin_alf_disabled",
        "unsafe": "true",
        "unsafe_ast": (
            (("networking", "applicationFirewall", "enable"), "false"),
            (("system", "defaults", "alf", "globalstate"), ("eq", 0)),
            (("system", "defaults", "CustomSystemPreferences", "com.apple.alf", "globalstate"), ("eq", 0)),
        ),
        "anchor_ast": (
            (("networking", "applicationFirewall"), "any"),
            (("system", "defaults", "alf"), "any"),
        ),
        "auto": False,
        "remediation": "Set networking.applicationFirewall.enable = true; (or system.defaults.alf.globalstate = 1;) in "
                       "the nix-darwin configuration. UNSAFE as an unattended change: enabling the firewall can block "
                       "local services or remote access until allowed applications are configured.",
    },
    "darwin_filevault_disabled": {
        "title": "FileVault full-disk encryption is turned off on this macOS host",
        "severity": "high",
        "platforms": ("darwin",),
        "scope": "system",
        "probe": None,
        "unsafe": "false",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Enable FileVault via System Settings or `sudo fdesetup enable` and store the recovery key securely. "
                       "NOT auto-remediable: enabling disk encryption requires interactive credentials and recovery-key escrow.",
    },
    "darwin_sip_disabled": {
        "title": "System Integrity Protection (SIP) is disabled on this macOS host",
        "severity": "high",
        "platforms": ("darwin",),
        "scope": "system",
        "probe": None,
        "unsafe": "false",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Re-enable SIP from macOS Recovery (`csrutil enable`) unless a window-manager scripting addition "
                       "explicitly requires it, in which case record an exception in MAINTENANCE.md. "
                       "NOT auto-remediable: SIP can only be toggled from Recovery.",
    },
    "darwin_firewall_off_runtime": {
        "title": "the macOS Application Firewall is disabled at runtime",
        "severity": "high",
        "platforms": ("darwin",),
        "scope": "system",
        "probe": None,
        "unsafe": "false",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Enable the firewall via `networking.applicationFirewall.enable = true;` or "
                       "`socketfilterfw --setglobalstate on`. UNSAFE as an unattended change: turning the firewall on "
                       "can interrupt active network services or remote sessions.",
    },
    "unpinned_remote_fetch": {
        "title": "the configuration downloads and evaluates code from a mutable URL with no hash",
        "severity": "high",
        "platforms": ("nixos", "darwin", "hm-only"),
        "scope": "system",
        "probe": None,
        "unsafe": "nonempty",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": True,
        "remediation": "Replace the mutable URL with an archive URL containing the revision it resolves to today plus a "
                       "sha256 (from `nix-prefetch-url --unpack`), or convert it into a flake input so it lands in "
                       "flake.lock. Behaviour is unchanged at pin time. Fixed only when the user asks "
                       "(`ihc security --fix`), never by the nightly — a rolling fetch can be deliberate, and the agent is "
                       "told to leave those alone and report BLOCKED.",
    },
    "secret_literal_in_built_config": {
        "title": "a credential literal sits in a file that is part of the built configuration",
        "severity": "high",
        "platforms": ("nixos", "darwin", "hm-only"),
        "scope": "system",
        "probe": None,
        "unsafe": "nonempty",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Move the value to sops-nix, agenix or a systemd LoadCredential and reference it by path "
                       "(passwordFile, or a *_FILE variable), then ROTATE it — it is already readable by every uid on the "
                       "machine and is in git history. UNSAFE to fix automatically on every axis: the agent would have to "
                       "hold the plaintext, choose a key, and it cannot rotate the upstream credential; the agent policy "
                       "check already reverts any diff touching sops or a secret-shaped filename.",
    },
    "secret_literal_in_unreferenced_file": {
        "title": "a credential literal sits in a config file nothing imports",
        "severity": "medium",
        "platforms": ("nixos", "darwin", "hm-only"),
        "scope": "system",
        "probe": None,
        "unsafe": "nonempty",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Delete the file or the lines and rotate; if the file is git-tracked the value is in history and "
                       "rotation is mandatory. UNSAFE to delete automatically: an unreferenced .nix file is usually a "
                       "config mid-migration, and a secret-looking file may be a live runtime credential something outside "
                       "Nix reads.",
    },
    "hm_ssh_client_weakened": {
        "title": "the home-manager ssh client disables host-key checking or forwards the agent",
        "severity": "medium",
        "platforms": ("nixos", "darwin", "hm-only"),
        "scope": "hm",
        "probe": None,
        "unsafe": "nonempty",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Remove the weakening, or scope it to one Host block for an ephemeral-host workflow. UNSAFE to "
                       "change automatically: turning host-key checking off is often deliberate for CI runners and cloud "
                       "instances that get new host keys constantly, and removing it makes those connections start "
                       "prompting in a non-interactive context.",
    },
    "nixpkgs_lock_stale": {
        "title": "the nixpkgs this host pins and runs is old",
        "severity": "medium",  # becomes high past LOCK_HIGH_DAYS; the finding carries the real severity
        "platforms": ("nixos", "darwin", "hm-only"),
        "scope": "system",
        "probe": None,  # read from the runtime facts the miner already produced
        "unsafe": "true",
        "unsafe_ast": None,
        "anchor_ast": None,
        "auto": False,
        "remediation": "Bump the lock and activate the result: `ihc bump` is the remedy and it already runs nightly, so "
                       "this is NOT auto-remediable here — a lock that stays old means the nightly is failing, blocked or "
                       "not running, and that is what to look at (`ihc status`, `ihc pending list`). Every unpatched "
                       "upstream vulnerability fixed since that date is still present in what this host runs.",
    },
}

# SSH config directive regexes (non-Nix text inside parsed StringLit nodes only).
_SSH_CONFIG_WEAK_RE = re.compile(
    r"(?:\bStrictHostKeyChecking\s+(?:no|off)\b|\bUserKnownHostsFile\s+/dev/null\b|\bForwardAgent\s+yes\b)",
    re.I,
)
_PKG_FETCH_FUNCS = frozenset({
    "fetchFromGitHub",
    "fetchFromGitLab",
    "fetchFromBitbucket",
    "fetchFromGitea",
    "fetchFromSourcehut",
    "fetchzip",
    "fetchurl",
    "fetchTarball",
    "fetchpatch",
    "fetchpatch2",
})
_PKG_HASH_KEYS = frozenset({"sha256", "hash", "narHash", "outputHash", "sha512", "sha1", "md5"})

# Lock age thresholds (days), measured against the older of the locked and the running nixpkgs date.
LOCK_STALE_DAYS = 45
LOCK_HIGH_DAYS = 180

SEVERITY_RANK = {"high": 0, "medium": 1}


def finding_key(f: dict) -> str:
    """Stable dedup/gate key for a finding (`id:file:line`, disambiguated by target for fleet eval-only findings)."""
    file_part = f.get("file") or ""
    line_part = f.get("line") if f.get("line") is not None else ""
    if not file_part and f.get("target"):
        return "%s:%s:%s" % (f.get("id"), f["target"], line_part)
    return "%s:%s:%s" % (f.get("id"), file_part, line_part)


# ---- eval probe ----------------------------------------------------------------

def config_attr(cfg: nix.Config) -> str | None:
    """The flake attribute of the *configuration itself* (not its toplevel derivation)."""
    if not cfg.host_attr:
        return None
    quoted = nix_ast.quote_attr(cfg.host_attr)
    if cfg.platform == "nixos":
        return "%s#nixosConfigurations.%s" % (cfg.flake_dir, quoted)
    if cfg.platform == "darwin":
        return "%s#darwinConfigurations.%s" % (cfg.flake_dir, quoted)
    return None


def probe_attr(
    flake_dir: Path,
    attr: str,
    *,
    nix_args: tuple[str, ...] | list[str] = (),
    env: dict[str, str] | None = None,
) -> tuple[dict | None, str]:
    """One `nix eval --apply PROBE_EXPR` via nix_graph.eval_apply. Returns (values, "") or (None, err)."""
    value, err = nix_graph.eval_apply(
        flake_dir,
        attr,
        PROBE_EXPR,
        nix_args=nix_args,
        env=env,
        timeout=600,
    )
    if value is None:
        return None, err
    if not isinstance(value, dict):
        return None, "nix eval returned %s, not an attribute set" % type(value).__name__
    return value, ""


def probe(cfg: nix.Config, attr: str | None = None) -> tuple[dict | None, str]:
    """One `nix eval --apply PROBE_EXPR`. Returns (values, "") or (None, the real nix error)."""
    target_attr = attr if attr is not None else config_attr(cfg)
    if not target_attr:
        return None, "no system configuration on this platform"
    return probe_attr(cfg.flake_dir, target_attr, nix_args=cfg.nix_args(), env=cfg.env())


def _fires(value, unsafe) -> bool | None:
    """True = the unsafe condition holds, False = it does not, None = unknown (never a finding, never clean)."""
    if isinstance(value, str) and value in ("<<absent>>", "<<error>>"):
        return None
    if unsafe == "true":
        return value is True
    if unsafe == "false":
        return value is False
    if unsafe == "nonempty":
        return bool(value) if isinstance(value, list) else None
    if isinstance(unsafe, tuple) and unsafe and unsafe[0] == "in":
        return value in unsafe[1] if isinstance(value, str) else None
    return None


def _finding(check_id: str, source: str, file: str | None, line: int | None, detail: str, severity: str | None = None) -> dict:
    c = CHECKS[check_id]
    return {
        "id": check_id,
        "title": c["title"],
        "severity": severity or c["severity"],
        "scope": c["scope"],
        "source": source,
        "file": file,
        "line": line,
        "detail": detail,
        "auto": c["auto"],
        "remediation": c["remediation"],
    }


def eval_findings(probe_json: dict, platform: str) -> tuple[list[dict], list[dict]]:
    """Pure function over the probe values. Returns (findings, unknowns)."""
    findings, unknown = [], []
    for check_id, c in CHECKS.items():
        if not c["probe"] or platform not in c["platforms"]:
            continue
        value = probe_json.get(c["probe"], "<<absent>>")
        fires = _fires(value, c["unsafe"])
        if fires is None:
            unknown.append({"id": check_id, "reason": "the evaluated value was %s" % (
                value if isinstance(value, str) and value.startswith("<<") else json.dumps(value, default=str)[:120])})
            continue
        if not fires:
            continue
        detail = "effective value: %s" % json.dumps(value, default=str)[:300]
        if check_id == "root_equivalent_group":
            detail += "; virtualisation.docker.rootless = %s" % json.dumps(probe_json.get("docker_rootless", "<<absent>>"), default=str)
        if check_id == "autologin_enabled":
            detail += "; user: %s" % json.dumps(probe_json.get("autologin_user", "<<absent>>"), default=str)
        findings.append(_finding(check_id, "eval", None, None, detail))
    return findings, unknown


def unanswered(platform: str, reason: str) -> list[dict]:
    """Every eval-backed check that applies to this platform, marked unknown with why."""
    return [{"id": i, "reason": reason} for i, c in CHECKS.items() if c["probe"] and platform in c["platforms"]]


# ---- AST-mined findings ---------------------------------------------------------

def _scope_files(scope: str, files_sys: list[Path], files_hm: list[Path]) -> list[Path]:
    # a merged tree (hm_dir == flake_dir) has no separate hm file list; its hm config is in files_sys
    return (files_hm or files_sys) if scope == "hm" else files_sys


def _line_text(path: Path, line_no: int, cache: dict[Path, list[str]]) -> str:
    lines = cache.get(path)
    if lines is None:
        try:
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            lines = []
        cache[path] = lines
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:160]
    return ""


def _path_matches(path: tuple[str, ...], pat: tuple[str, ...]) -> bool:
    """Match a Nix attrpath tuple against a pattern tuple where '*' matches 0+ segments."""
    pi, qi = 0, 0
    star_q = -1
    star_p = 0
    while pi < len(path):
        if qi < len(pat) and pat[qi] == "*":
            star_q = qi
            star_p = pi
            qi += 1
        elif qi < len(pat) and pat[qi] == path[pi]:
            pi += 1
            qi += 1
        elif star_q != -1:
            star_p += 1
            pi = star_p
            qi = star_q + 1
        else:
            return False
    while qi < len(pat) and pat[qi] == "*":
        qi += 1
    return qi == len(pat)


def _value_matches(expr: nix_ast.Expr, pred: Any) -> bool:
    if pred == "any":
        return True
    if pred == "true":
        return nix_ast.as_bool(expr) is True
    if pred == "false":
        return nix_ast.as_bool(expr) is False
    if pred == "nonnull":
        v = nix_ast.unwrap_value(expr)
        if isinstance(v, nix_ast.Ident) and v.name == "null":
            return False
        if isinstance(v, nix_ast.StringLit) and nix_ast.as_str(v) == "":
            return False
        return True
    if pred == "nonempty_list":
        v = nix_ast.unwrap_value(expr)
        if isinstance(v, nix_ast.ListExpr):
            return len(v.items) > 0
        if nix_ast.as_str_list(v):
            return True
        if isinstance(v, nix_ast.BinaryOp) and v.op == "++":
            return _value_matches(v.left, "nonempty_list") or _value_matches(v.right, "nonempty_list")
        return False
    if isinstance(pred, tuple) and len(pred) == 2:
        op, arg = pred
        if op == "in":
            s = nix_ast.as_str(expr)
            return s is not None and s in arg
        if op == "eq":
            if isinstance(arg, int):
                return nix_ast.as_int(expr) == arg
            return nix_ast.as_str(expr) == arg
    return False


def _file_bindings(path: Path) -> list[nix_ast.ResolvedBinding]:
    """All resolved bindings for a `.nix` file, including `import nixpkgs { config = ...; }` attrset args."""
    ast = nix_ast.parse_file(path)
    if ast is None:
        return []
    out = list(nix_ast.resolve_bindings(ast, file=path, unwrap_mk=True, resolve_let=True))
    seen = {(rb.path, rb.span.start) for rb in out}
    mk_names = frozenset({"mkIf", "mkMerge", "mkDefault", "mkForce", "mkOverride", "mkBefore", "mkAfter", "mkOptionDefault", "mkVMOverride"})
    for node in nix_ast.walk(ast):
        if isinstance(node, nix_ast.Apply) and isinstance(node.arg, nix_ast.AttrSet):
            tail = nix_ast._callee_tail(nix_ast._flatten_apply(node)[0])
            if tail in mk_names:
                continue
            for rb in nix_ast.resolve_bindings(node.arg, file=path, unwrap_mk=True, resolve_let=True):
                key = (rb.path, rb.span.start)
                if key not in seen:
                    seen.add(key)
                    out.append(rb)
    return out


def _find_ast_matches(files: list[Path], specs: tuple[tuple[tuple[str, ...], Any], ...],
                      line_cache: dict[Path, list[str]]) -> list[dict]:
    hits: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for f in files:
        for rb in _file_bindings(f):
            for pat, pred in specs:
                if _path_matches(rb.path, pat) and _value_matches(rb.value, pred):
                    key = (str(f), rb.span.line)
                    if key not in seen:
                        seen.add(key)
                        hits.append({
                            "file": str(f),
                            "line": rb.span.line,
                            "text": _line_text(f, rb.span.line, line_cache),
                        })
                    break
    return hits


def config_findings(
    files_sys: list[Path],
    files_hm: list[Path],
    platform: str | Collection[str] | None = None,
) -> list[dict]:
    """Checks the user WROTE into their own files, parsed via Nix AST. Fires without evaluation."""
    if isinstance(platform, str):
        allowed_platforms: set[str] | None = {platform}
    elif platform is not None:
        allowed_platforms = set(platform)
    else:
        allowed_platforms = None
    out = []
    line_cache: dict[Path, list[str]] = {}
    for check_id, c in CHECKS.items():
        if not c["unsafe_ast"]:
            continue
        if allowed_platforms is not None and not (allowed_platforms & set(c["platforms"])):
            continue
        for h in _find_ast_matches(_scope_files(c["scope"], files_sys, files_hm), c["unsafe_ast"], line_cache):
            out.append(_finding(check_id, "config", h["file"], h["line"], h["text"]))
    return out


def _attrset_has_nonempty_hash(aset: nix_ast.AttrSet) -> bool:
    for inh in aset.inherits:
        for seg in inh.attrs:
            if seg.name in _PKG_HASH_KEYS:
                return True
    for b in aset.bindings:
        names = b.path.static_names()
        if not names or names[0] not in _PKG_HASH_KEYS:
            continue
        s = nix_ast.as_str(b.value)
        if s is not None and s == "":
            continue
        return True
    return False


def _collect_let_env_for_fetch(expr: nix_ast.Expr) -> dict[str, nix_ast.Expr]:
    env: dict[str, nix_ast.Expr] = {}
    for node in nix_ast.walk(expr):
        if isinstance(node, nix_ast.LetExpr):
            for b in node.bindings:
                names = b.path.static_names()
                if names and len(names) == 1:
                    env[names[0]] = b.value
    return env


def fetch_findings(files: list[Path]) -> list[dict]:
    """Unpinned remote fetches (`builtins.fetchTarball/fetchurl/fetchGit` and `pkgs.fetchFromGitHub`/etc.)
    with no hash attribute anywhere in their AST argument (no fixed line-window heuristic)."""
    out = []
    line_cache: dict[Path, list[str]] = {}
    for f in files:
        ast = nix_ast.parse_file(f)
        if ast is None:
            continue
        seen_starts: set[int] = set()
        seen_lines: set[int] = set()
        # 1. `builtins.fetchTarball` / `builtins.fetchurl` / `builtins.fetchGit` (incl. `with builtins;`)
        for call in nix_ast.extract_fetch_calls(ast):
            seen_starts.add(call.span.start)
            if call.has_hash:
                continue
            if call.span.line not in seen_lines:
                seen_lines.add(call.span.line)
                out.append(_finding("unpinned_remote_fetch", "config", str(f), call.span.line,
                                    _line_text(f, call.span.line, line_cache)))

        # 2. Package-level fetchers (`pkgs.fetchFromGitHub { ... }`, `pkgs.fetchurl { ... }`, etc.)
        let_env = _collect_let_env_for_fetch(ast)
        for node in nix_ast.walk(ast):
            if not isinstance(node, nix_ast.Apply) or node.span.start in seen_starts:
                continue
            full = nix_ast._callee_full(node.func)
            if not full:
                continue
            tail = full[-1]
            if tail not in _PKG_FETCH_FUNCS:
                continue
            # `builtins.fetch*` was already handled in pass 1 (avoid double-flagging)
            if full[0] == "builtins":
                continue
            arg = node.arg
            if isinstance(arg, nix_ast.Ident) and arg.name in let_env:
                arg = let_env[arg.name]
            arg = nix_ast.unwrap_value(arg)
            unpinned = False
            if isinstance(arg, nix_ast.AttrSet):
                unpinned = not _attrset_has_nonempty_hash(arg)
            elif isinstance(arg, (nix_ast.StringLit, nix_ast.UriLit)):
                unpinned = True
            if unpinned and node.span.line not in seen_lines:
                seen_lines.add(node.span.line)
                out.append(_finding("unpinned_remote_fetch", "config", str(f), node.span.line,
                                    _line_text(f, node.span.line, line_cache)))
    return out


def secret_findings(fx: dict | None, cfg: nix.Config, reachable: set[str]) -> list[dict]:
    """facts.secrets_scan's findings, split by whether the file is part of the built configuration.
    The value is never read here: facts already redacted it."""
    raw = (fx or {}).get("secrets")
    if raw is None:
        raw = facts_mod.secrets_scan(cfg.config_repos)
    out = []
    for s in raw:
        line = s.get("line") or None
        built = bool(line) and (s["file"] in reachable or str(Path(s["file"]).resolve()) in reachable)
        check_id = "secret_literal_in_built_config" if built else "secret_literal_in_unreferenced_file"
        out.append(_finding(check_id, "config", s["file"], line, "%s (value redacted by the miner)" % s.get("kind", "secret")))
    return out


def hm_ssh_findings(files_hm: list[Path]) -> list[dict]:
    """AST-based scan of `programs.ssh.*` (and `.ssh/config` text) using `nix_ast.string_lines()`
    for exact 1-based line numbers inside multiline `''...''` strings."""
    out: list[dict] = []
    line_cache: dict[Path, list[str]] = {}
    seen: set[tuple[str, int]] = set()

    def _emit(f: Path, line_no: int, text: str) -> None:
        key = (str(f), line_no)
        if key not in seen:
            seen.add(key)
            out.append(_finding("hm_ssh_client_weakened", "config", str(f), line_no, text.strip()[:160]))

    for f in files_hm:
        for rb in _file_bindings(f):
            p = rb.path
            in_ssh = len(p) >= 2 and p[0] == "programs" and p[1] == "ssh"
            is_ssh_file = (
                len(p) >= 4 and p[0] == "home" and p[1] == "file"
                and (p[2] == ".ssh/config" or p[2].startswith(".ssh/config")) and p[-1] == "text"
            )
            if not (in_ssh or is_ssh_file):
                continue

            if in_ssh:
                if p[-1] == "forwardAgent" and nix_ast.as_bool(rb.value) is True:
                    _emit(f, rb.span.line, _line_text(f, rb.span.line, line_cache))
                    continue
                if p[-1] == "ForwardAgent" and (
                    nix_ast.as_bool(rb.value) is True
                    or (nix_ast.as_str(rb.value) or "").strip().lower() == "yes"
                ):
                    _emit(f, rb.span.line, _line_text(f, rb.span.line, line_cache))
                    continue
                if p[-1] == "StrictHostKeyChecking" and (nix_ast.as_str(rb.value) or "").strip().lower() in ("no", "off"):
                    _emit(f, rb.span.line, _line_text(f, rb.span.line, line_cache))
                    continue
                if p[-1] == "UserKnownHostsFile" and (nix_ast.as_str(rb.value) or "").strip() == "/dev/null":
                    _emit(f, rb.span.line, _line_text(f, rb.span.line, line_cache))
                    continue

            # Inspect string literals inside extraConfig / extraOptions / .ssh/config text
            if (in_ssh and p[-1] in ("extraConfig", "extraOptionOverrides")) or is_ssh_file:
                for node in nix_ast.walk(rb.value):
                    if not isinstance(node, nix_ast.StringLit):
                        continue
                    for ln, ltxt in nix_ast.string_lines(node):
                        if ltxt.lstrip().startswith("#"):
                            continue
                        if _SSH_CONFIG_WEAK_RE.search(ltxt):
                            _emit(f, ln, ltxt)
    return out


def _string_elements_with_lines(expr: nix_ast.Expr) -> list[tuple[str, int]]:
    """Extract `(value, line)` pairs for static string elements inside a Nix list expression."""
    v = nix_ast.unwrap_value(expr)
    out: list[tuple[str, int]] = []
    if isinstance(v, nix_ast.ListExpr):
        for item in v.items:
            s = nix_ast.as_str(item)
            if s is not None:
                out.append((s, item.span.line))
    elif isinstance(v, nix_ast.BinaryOp) and v.op == "++":
        out.extend(_string_elements_with_lines(v.left))
        out.extend(_string_elements_with_lines(v.right))
    elif isinstance(v, nix_ast.Apply):
        fn, args = nix_ast._flatten_apply(v)
        tail = nix_ast._callee_tail(fn)
        if tail == "optionals" and len(args) == 2:
            out.extend(_string_elements_with_lines(args[1]))
        elif tail == "optional" and len(args) == 2:
            s = nix_ast.as_str(args[1])
            if s is not None:
                out.append((s, args[1].span.line))
        elif tail == "mkMerge" and len(args) == 1 and isinstance(args[0], nix_ast.ListExpr):
            for item in args[0].items:
                out.extend(_string_elements_with_lines(item))
    return out


def insecure_entry_findings(entries: list, files: list[Path]) -> list[dict]:
    """One finding per `permittedInsecurePackages` entry we can point at in the user's own files, using
    real AST list elements so comments and unrelated strings never false-positive."""
    locations: dict[str, tuple[str, int]] = {}
    for f in files:
        for rb in _file_bindings(f):
            if rb.path and rb.path[-1] == "permittedInsecurePackages":
                for val, line_no in _string_elements_with_lines(rb.value):
                    locations.setdefault(val, (str(f), line_no))
    out = []
    for entry in entries or []:
        if not isinstance(entry, str) or not entry.strip():
            continue
        loc = locations.get(entry)
        if not loc:
            continue  # no citation to hand the agent; the permitted_insecure_packages finding still covers it
        out.append(_finding("permitted_insecure_entry", "eval+config", loc[0], loc[1],
                            "%s is permitted here" % json.dumps(entry)))
    return out


def anchor_findings(findings: list[dict], probe_json: dict, files_sys: list[Path], files_hm: list[Path]) -> list[dict]:
    """Best-effort `path:line` for an eval-only finding: the AST binding the user wrote that turned it on.
    A finding is NEVER suppressed for lack of one — the citation is an anchor, the eval is the truth."""
    line_cache: dict[Path, list[str]] = {}
    for f in findings:
        if f["file"] or f["source"] != "eval":
            continue
        c = CHECKS[f["id"]]
        if f["id"] == "root_equivalent_group":
            groups = {str(e).split("=")[0] for e in (probe_json.get("root_equivalent_group_users") or [])}
            if groups:
                for path in files_sys:
                    found_loc: tuple[str, int] | None = None
                    for rb in _file_bindings(path):
                        if rb.path and rb.path[-1] == "extraGroups":
                            for val, line_no in _string_elements_with_lines(rb.value):
                                if val in groups:
                                    found_loc = (str(path), line_no)
                                    break
                        if found_loc:
                            break
                    if found_loc:
                        f["file"], f["line"] = found_loc
                        break
            continue
        specs = c["anchor_ast"]
        if specs:
            hits = _find_ast_matches(_scope_files(c["scope"], files_sys, files_hm), specs, line_cache)
            if hits:
                f["file"], f["line"] = hits[0]["file"], hits[0]["line"]
    return findings


def darwin_runtime_findings(runtime_sec: dict | None = None) -> tuple[list[dict], list[dict]]:
    """Local macOS runtime security posture checks (FileVault, SIP, Application Firewall)."""
    data = darwin.darwin_runtime_security() if runtime_sec is None else runtime_sec
    raw = data.get("raw") or {}
    findings: list[dict] = []
    unknown: list[dict] = []
    for check_id, key, raw_key in (
        ("darwin_filevault_disabled", "filevault_enabled", "fdesetup"),
        ("darwin_sip_disabled", "sip_enabled", "csrutil"),
        ("darwin_firewall_off_runtime", "firewall_enabled", "socketfilterfw"),
    ):
        val = data.get(key)
        if val is False:
            detail = "runtime check: %s" % (raw.get(raw_key) or ("%s=false" % key))
            findings.append(_finding(check_id, "runtime", None, None, detail))
        elif val is None:
            reason = raw.get(raw_key) or ("%s status unavailable" % raw_key)
            unknown.append({"id": check_id, "reason": reason})
    return findings, unknown


def lock_findings(cfg: nix.Config, fx: dict | None) -> tuple[list[dict], list[dict]]:
    """Lock age as a security row, from the runtime dates the miner already produced."""
    if not fx or "runtime" not in fx:
        return [], [{"id": "nixpkgs_lock_stale", "reason": "no runtime facts in this view (nothing measured the running system)"}]
    rt = fx["runtime"] or {}
    lock_s, run_s = rt.get("lock_nixpkgs_date"), rt.get("running_nixpkgs_date")
    dates = [d for d in (lock_s, run_s) if d]
    if not dates:
        return [], [{"id": "nixpkgs_lock_stale", "reason": "neither the locked nor the running nixpkgs date is known"}]
    try:
        oldest = min(datetime.strptime(d, "%Y-%m-%d").replace(tzinfo=timezone.utc) for d in dates)
    except ValueError as exc:
        return [], [{"id": "nixpkgs_lock_stale", "reason": "unparseable nixpkgs date: %s" % exc}]
    age = (datetime.now(timezone.utc) - oldest).days
    if age < LOCK_STALE_DAYS:
        return [], []
    lock_file = cfg.flake_dir / "flake.lock"
    detail = ("locked nixpkgs %s, running nixpkgs %s, drift %s day(s); the older of the two is %d day(s) old"
              % (lock_s, run_s, rt.get("drift_days"), age))
    return [_finding("nixpkgs_lock_stale", "runtime", str(lock_file) if lock_file.exists() else None, None,
                     detail, "high" if age > LOCK_HIGH_DAYS else "medium")], []


# ---- report ---------------------------------------------------------------------

def _merge(grep_findings: list[dict], ev: list[dict]) -> list[dict]:
    """An eval finding whose id already came from grep keeps the grep citation and gains the eval detail."""
    by_id: dict[str, dict] = {}
    for f in grep_findings:
        by_id.setdefault(f["id"], f)
    out = list(grep_findings)
    for f in ev:
        seen = by_id.get(f["id"])
        if seen is None:
            out.append(f)
            continue
        seen["source"] = "config+eval"
        seen["detail"] = "%s; %s" % (seen["detail"], f["detail"])
        seen["severity"] = f["severity"]
    return out


def _resolve_system_targets(cfg: nix.Config) -> list[Any]:
    resolver = getattr(cfg, "resolved_targets", None)
    if callable(resolver):
        try:
            targets = list(resolver("all"))
        except TypeError:
            targets = list(resolver())
        return [t for t in targets if getattr(t, "kind", None) in ("nixos", "darwin")]
    return []


def _dedup_paths(paths: list[Path]) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for p in paths:
        rp = p.resolve() if p.exists() else p
        if rp not in seen:
            seen.add(rp)
            out.append(p)
    return out


def report(cfg: nix.Config, fx: dict | None = None, do_probe: bool = True) -> dict:
    """Everything this module knows, with the evidence source of each finding named.

    In single-host mode returns the classic single-host shape. When `cfg` resolves multiple
    system targets (or `cfg.fleet_mode` is enabled), probes every NixOS/nix-darwin target,
    attaches `per_target`, and disambiguates multi-target eval-only findings with `target`.
    """
    sys_targets = _resolve_system_targets(cfg)
    fleet_multi = len(sys_targets) > 1 or (bool(getattr(cfg, "fleet_mode", False)) and len(sys_targets) >= 1)

    sys_roots = [cfg.flake_dir] + [Path(t.flake_dir) for t in sys_targets if getattr(t, "flake_dir", None)]
    files_sys = _dedup_paths([
        f
        for root in _dedup_paths(sys_roots)
        for f in facts_mod.reachable(root, ("flake.nix", "configuration.nix", "darwin-configuration.nix"))
    ])
    files_hm = facts_mod.reachable(cfg.hm_dir, ("home.nix", "flake.nix")) if (cfg.hm_dir and cfg.hm_dir != cfg.flake_dir) else []
    reachable = {str(f) for f in files_sys + files_hm} | {str(f.resolve()) for f in files_sys + files_hm if f.exists()}

    active_platforms: str | set[str] = {t.kind for t in sys_targets} if fleet_multi else cfg.platform
    findings = config_findings(files_sys, files_hm, platform=active_platforms)
    findings += fetch_findings(files_sys + files_hm)
    findings += secret_findings(fx, cfg, reachable)
    findings += hm_ssh_findings(files_hm or files_sys)
    lock_f, unknown = lock_findings(cfg, fx)
    findings += lock_f

    # Local macOS runtime security checks (FileVault, SIP, ALF) when running locally on darwin
    # or when pre-collected darwin_security runtime facts are provided.
    rt_darwin = (fx or {}).get("runtime", {}).get("darwin_security") if isinstance((fx or {}).get("runtime"), dict) else None
    has_local_darwin = (cfg.platform == "darwin") or any(
        getattr(t, "kind", None) == "darwin" and getattr(t, "local", False) for t in sys_targets
    )
    if rt_darwin is not None:
        dr_f, dr_u = darwin_runtime_findings(rt_darwin)
        findings += dr_f
        unknown += dr_u
    elif has_local_darwin and sys.platform == "darwin" and do_probe:
        dr_f, dr_u = darwin_runtime_findings()
        findings += dr_f
        unknown += dr_u

    per_target: dict[str, dict] | None = None
    if fleet_multi:
        per_target = {}
        seen_insecure_entries: set[tuple[str, str | None, int | None]] = set()
        for t in sys_targets:
            tid = getattr(t, "id", "%s:%s" % (t.kind, t.name))
            t_attr = getattr(t, "config_attr", None)
            t_platform = t.kind
            t_ev: dict = {"ok": False, "attr": t_attr, "error": None, "reason": None}
            t_findings: list[dict] = []
            t_unknown: list[dict] = []
            if not do_probe:
                t_ev["reason"] = "not requested"
                t_unknown = [dict(u, target=tid) for u in unanswered(t_platform, "no evaluation probe was run — `ihc security` runs it")]
            elif not t_attr:
                t_ev["reason"] = "no system configuration on this platform"
                t_unknown = [dict(u, target=tid) for u in unanswered(t_platform, t_ev["reason"])]
            else:
                values, err = probe(cfg, t_attr)
                if values is None:
                    t_ev["error"] = err
                    reason = "the evaluation failed: %s" % err.splitlines()[0][:200] if err else "the evaluation failed"
                    t_unknown = [dict(u, target=tid) for u in unanswered(t_platform, reason)]
                else:
                    t_ev["ok"] = True
                    t_ev["values"] = values
                    ef, ev_u = eval_findings(values, t_platform)
                    ef = anchor_findings(ef, values, files_sys, files_hm)
                    for item in ef:
                        item["target"] = tid
                    ins = insecure_entry_findings(values.get("insecure_permitted") or [], files_sys + files_hm)
                    for item in ins:
                        item["target"] = tid
                    t_findings = ef + ins
                    t_unknown = [dict(u, target=tid) for u in ev_u]
                    for item in ef:
                        # Merge into an untagged static config finding if present; otherwise keep per-target row
                        matched = next((g for g in findings if g["id"] == item["id"] and not g.get("target") and g["source"] == "config"), None)
                        if matched is not None:
                            matched["source"] = "config+eval"
                            matched["detail"] = "%s; [%s] %s" % (matched["detail"], tid, item["detail"])
                            matched["severity"] = item["severity"]
                            matched["target"] = tid
                        else:
                            findings.append(dict(item))
                    for item in ins:
                        ekey = (item["id"], item["file"], item["line"])
                        if ekey not in seen_insecure_entries:
                            seen_insecure_entries.add(ekey)
                            findings.append(dict(item))
            unknown += t_unknown
            per_target[tid] = {
                "target": tid,
                "platform": t_platform,
                "eval": t_ev,
                "findings": t_findings,
                "unknown": t_unknown,
            }

        primary = next((t for t in sys_targets if getattr(t, "local", False)), sys_targets[0])
        primary_tid = getattr(primary, "id", "%s:%s" % (primary.kind, primary.name))
        primary_ev = dict(per_target[primary_tid]["eval"])
        if do_probe:
            all_ok = all(pt["eval"]["ok"] for pt in per_target.values())
            primary_ev["ok"] = all_ok
            if not all_ok and not primary_ev.get("error"):
                first_err = next((pt["eval"]["error"] for pt in per_target.values() if pt["eval"].get("error")), None)
                primary_ev["error"] = first_err
        ev = primary_ev
    else:
        attr = config_attr(cfg)
        ev = {"ok": False, "attr": attr, "error": None, "reason": None}
        if not do_probe:
            ev["reason"] = "not requested"
            unknown += unanswered(cfg.platform, "no evaluation probe was run — `ihc security` runs it")
        elif cfg.platform not in ("nixos", "darwin") or not attr:
            ev["reason"] = "no system configuration on this platform"
            unknown += unanswered(cfg.platform, ev["reason"])
        else:
            values, err = probe(cfg)
            if values is None:
                ev["error"] = err
                unknown += unanswered(cfg.platform, "the evaluation failed: %s" % err.splitlines()[0][:200] if err else "the evaluation failed")
            else:
                ev["ok"] = True
                ev["values"] = values
                ef, ev_unknown = eval_findings(values, cfg.platform)
                findings = anchor_findings(_merge(findings, ef), values, files_sys, files_hm)
                findings += insecure_entry_findings(values.get("insecure_permitted") or [], files_sys + files_hm)
                unknown += ev_unknown

    exceptions = docs.security_exceptions(cfg.docs_dir)
    accepted = [{"id": f["id"], "reason": exceptions[f["id"]]} for f in findings if f["id"] in exceptions]
    findings = [f for f in findings if f["id"] not in exceptions]
    findings.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["id"], f["file"] or "", f.get("target") or ""))
    if per_target is not None:
        for pt in per_target.values():
            pt["findings"] = [f for f in pt["findings"] if f["id"] not in exceptions]

    rep = {
        "platform": cfg.platform,
        "eval": ev,
        "findings": findings,
        "unknown": unknown,
        "accepted": accepted,
        "counts": {
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "unknown": len(unknown),
            "accepted": len(accepted),
        },
        "cve": None,
    }
    if per_target is not None:
        rep["per_target"] = per_target
    rep["summary"] = summary_lines(rep)
    return rep


def summary_lines(report: dict) -> list[str]:
    lines = []
    fs = report.get("findings", [])
    c = report.get("counts", {})
    head = "security: %d finding(s) — %d high, %d medium" % (len(fs), c.get("high", 0), c.get("medium", 0))
    if fs:
        head += "; e.g. %s (%s:%s)" % (fs[0]["title"], fs[0]["file"], fs[0]["line"])
    if c.get("accepted"):
        head += "; %d accepted in MAINTENANCE.md" % c["accepted"]
    lines.append(head[:400])
    if c.get("unknown"):
        reason = (report.get("unknown") or [{}])[0].get("reason", "unknown")
        lines.append(("security checks not answered: %d (%s)" % (c["unknown"], reason))[:400])
    cve = report.get("cve")
    if cve:
        top = (cve.get("packages") or [{}])[0]
        if not cve.get("available"):
            lines.append(("CVE scan FAILED, so nothing here is a clean bill of health: %s" % (cve.get("reason") or "no reason recorded"))[:400])
        else:
            lines.append(("CVE scan (%s): %d package(s) with active advisories, %d advisory/ies, top %s %.1f; matched by name and version, "
                          "so treat it as a triage order, not a verdict"
                          % (cve.get("scanner") or "unknown scanner", cve.get("counts", {}).get("packages", 0),
                             cve.get("counts", {}).get("cves", 0), top.get("pname", "-"), top.get("max_cvss") or 0.0))[:400])
            kevs = [p for p in cve.get("packages") or [] if p.get("kev")]
            if kevs:
                lines.insert(0, ("EXPLOITED IN THE WILD (CISA KEV): " + "; ".join(
                    "%s %s, %s" % (p["name"], ",".join(p["kev"][:2]), p.get("exposure")) for p in kevs[:3]))[:400])
            elif cve.get("kev") and not cve["kev"]["ok"]:
                lines.append(("exploited-in-the-wild check FAILED, so no CVE here is known to be unexploited: %s" % cve["kev"]["note"])[:400])
    return lines


def fix_task(report: dict) -> str | None:
    """The task text for `run.fix_loop`. ONLY findings marked auto, and never a protected file:
    everything else in this report is a decision the agent is not allowed to make."""
    from . import agent
    auto = [f for f in report.get("findings", []) if f.get("auto") is True]
    auto = [f for f in auto if not (f.get("file") and any(re.search(p, f["file"]) for p in agent.FORBIDDEN_FILES))]
    if not auto:
        return None
    parts = ["- %s:%s: %s" % (f["file"], f["line"], (f["detail"] or f["title"])[:120]) for f in auto[:40]]
    body = [
        "Pin every remote fetch in the configuration to the content it resolves to today, so a rebuild cannot "
        "silently execute different code.",
        "Findings:", "\n".join(parts),
        "For each unpinned fetch: resolve the current revision, replace the mutable URL with an archive URL "
        "containing that revision and add the `sha256` from `nix-prefetch-url --unpack <url>`, or convert it "
        "into a proper flake input so it is recorded in flake.lock. Do not change WHICH code is fetched — pin "
        "what is already being fetched now. If a fetch is a deliberately rolling channel the user wants to "
        "float (a NUR-style overlay, a channel tarball), leave it exactly as it is and say so.",
        "Change nothing else: no secrets wiring, no users, no sudo, no ssh, no firewall. Prove it by evaluating "
        "both attributes.",
    ]
    return "\n".join(body)


def escalate(report: dict) -> str | None:
    """The only place this module raises a pending decision. One pending per distinct set of high
    findings, so an unchanged set never re-raises and the nightly cannot become a notification loop."""
    highs = [f for f in report.get("findings", []) if f["severity"] == "high"]
    kevs = [p for p in ((report.get("cve") or {}).get("packages") or []) if p.get("kev") and not p.get("remedied")]
    if not highs and not kevs:
        return None
    key = sorted((f["id"], f["file"] or f.get("target") or "") for f in highs) + sorted((p["pname"], ",".join(p["kev"])) for p in kevs)
    digest = hashlib.sha256(json.dumps(key).encode()).hexdigest()[:12]
    if any(p["kind"] == "security" and digest in p["title"] for p in pending_list()):
        return None
    body = "\n\n".join(["%s %s: EXPLOITED IN THE WILD (CISA KEV)\n  exposure: %s %s\n  ihc tier: %s; last fix attempt: %s\n  %s" % (
                            p["pname"], p["name"], p["exposure"], ", ".join(p.get("sockets") or []), p["tier"],
                            p.get("fix") or "none yet (an agent tries it on the next run unless you list the CVE as an exception)",
                            "\n  ".join(p.get("kev_notes") or p["kev"])) for p in kevs] +
                       ["%s\n  %s:%s\n  %s\n  remediation: %s" % (f["title"], f["file"], f["line"], f["detail"], f["remediation"])
                        for f in highs])
    title = ("Security: %d exploited-in-the-wild package(s), %d high-severity finding(s) [%s]" % (len(kevs), len(highs), digest)
             if kevs else "Security: %d high-severity finding(s) [%s]" % (len(highs), digest))
    pending_add("security", title, body[:8000],
                "Decide each one. Record what you accept under `## Security exceptions` in MAINTENANCE.md "
                "(`- <check id or CVE id>: <why it is fine here>`), then `ihc pending resolve <id>`.")
    return digest


# ---- CVE (a separate cost class; never called from report()) ----------------------

CVE_CACHE = STATE_DIR / "vulnix-cache"
CVE_TIMEOUT = int(os.environ.get("IHC_CVE_TIMEOUT", "2400"))
CVE_DAYS = int(os.environ.get("IHC_CVE_DAYS", "1"))
NVD_WINDOW_YEARS = 6
CVE_LIMITS = [
    "Matching is by package name and version, not by vendor, so a package that merely shares a name with another product inherits its advisories: same-name matches are expected false positives.",
    "A nixpkgs backport that patches a CVE without changing the version is still reported, because the version is all the scanner compares.",
    "A CVE with no published score is reported as unscored, never as 0.0.",
    "This scans what was built, not necessarily what is running; the scanned paths are listed above.",
    "Exploitation is taken from the CISA KEV catalogue, and reachability is measured only for those packages: the sockets their processes listen on, against the firewall's open ports. trustedInterfaces and ports that docker publishes past the firewall are not counted. Ranking by CVSS base score is a triage order, not a severity assessment.",
]
VULNIX_LIMIT = "NVD feed coverage is a rolling 6-year window (currently %s onward): older unpatched vulnerabilities are invisible."


def nvd_from() -> str:
    return str(datetime.now(timezone.utc).year - NVD_WINDOW_YEARS)


def cve_limits(scanner: str | None = None) -> list[str]:
    """The caveats that belong to the scanner that actually answered."""
    return list(CVE_LIMITS) + ([VULNIX_LIMIT % nvd_from()] if scanner == "vulnix" else [])


def cve_due(days: int | None = None) -> bool:
    days = CVE_DAYS if days is None else days
    if days <= 0:
        return False
    marker = STATE_DIR / "cve-last"
    try:
        last = datetime.strptime(marker.read_text().strip(), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except (OSError, ValueError):
        return True
    return (datetime.now(timezone.utc) - last).days >= days


def scan_targets(cfg: nix.Config) -> list[Path]:
    """The live artefacts, for the standalone verb. An empty list is a valid answer."""
    out = []
    if cfg.platform in ("nixos", "darwin"):
        cur = nix.current_system()
        if cur:
            out.append(cur)
    if cfg.hm_profile.exists():
        out.append(cfg.hm_profile.resolve())
    return out


def scanner_argv(cfg: nix.Config, out_csv: Path) -> list[list[str]]:
    """Acquisition chain, first that works: vulnxscan (live data) before vulnix (feeds retired)."""
    return vulnxscan_argv(cfg, out_csv) + vulnix_argv(cfg)


def vulnix_argv(cfg: nix.Config) -> list[list[str]]:
    tail = ["-c", str(CVE_CACHE), "--json", "--closure"]
    return [
        ["vulnix"] + tail,
        ["nix", "shell", "--inputs-from", str(cfg.flake_dir)] + cfg.nix_args() + ["nixpkgs#vulnix", "-c", "vulnix"] + tail,
        ["nix", "shell", "nixpkgs#vulnix", "-c", "vulnix"] + tail,
    ]


VULNXSCAN_COLUMNS = ("vuln_id", "package", "version_local", "severity")


def vulnxscan_argv(cfg: nix.Config, out_csv: Path) -> list[list[str]]:
    """vulnxscan (sbomnix) queries live OSV/grype data. Preferred over vulnix, whose NVD JSON feeds
    NIST retired: those URLs now answer 401/404, so vulnix cannot build a database at all."""
    tail = ["vulnxscan", "-o", str(out_csv)]
    return [
        tail,
        ["nix", "shell", "--inputs-from", str(cfg.flake_dir)] + cfg.nix_args() + ["nixpkgs#sbomnix", "-c"] + tail,
        ["nix", "shell", "nixpkgs#sbomnix", "-c"] + tail,
    ]


def parse_vulnxscan(csv_text: str) -> tuple[list[dict] | None, str]:
    """Pure. vulnxscan writes one row per (CVE, package); group them into the same per-package shape
    parse_vulnix returns, so everything downstream is identical."""
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    if not rows:
        return None, "vulnxscan produced no rows"
    if not set(VULNXSCAN_COLUMNS) <= set(rows[0].keys()):
        return None, "vulnxscan columns changed: %s" % ", ".join(sorted(rows[0].keys()))[:200]
    by_pkg: dict[tuple, dict] = {}
    for r in rows:
        key = (r.get("package"), r.get("version_local"))
        rec = by_pkg.setdefault(key, {"pname": key[0], "name": "%s-%s" % key if key[1] else key[0],
                                      "derivation": None, "max_cvss": None, "unscored": 0, "cves": []})
        rec["cves"].append(r.get("vuln_id"))
        try:
            score = float(r["severity"])
        except (KeyError, TypeError, ValueError):
            rec["unscored"] += 1                      # no score is UNSCORED, never 0.0
            continue
        rec["max_cvss"] = score if rec["max_cvss"] is None else max(rec["max_cvss"], score)
    out = list(by_pkg.values())
    out.sort(key=lambda r: (r["max_cvss"] is None, -(r["max_cvss"] or 0), -len(r["cves"])))
    return out, ""


def parse_vulnix(stdout: str, stderr: str, rc: int) -> tuple[list[dict] | None, str]:
    """Pure. A parseable JSON array is a successful scan whatever the exit code; anything else failed."""
    try:
        data = json.loads(stdout)
    except ValueError:
        return None, (stderr.strip() or "vulnix produced no parseable JSON (exit %d)" % rc)[-2000:]
    if not isinstance(data, list):
        return None, ("vulnix produced %s, not a list (exit %d)" % (type(data).__name__, rc))[-2000:]
    out = []
    for rec in data:
        if not isinstance(rec, dict):
            continue
        affected = list(rec.get("affected_by") or [])
        scores = {k: v for k, v in (rec.get("cvssv3_basescore") or {}).items() if k in affected}
        out.append({
            "pname": rec.get("pname"),
            "name": rec.get("name"),
            "derivation": rec.get("derivation"),
            "max_cvss": max(scores.values()) if scores else None,   # a CVE with no score is UNSCORED, never 0.0
            "unscored": len(affected) - len(scores),
            "cves": affected,
        })
    out.sort(key=lambda r: (r["max_cvss"] is None, -(r["max_cvss"] or 0), -len(r["cves"])))
    return out, ""


def deriver_coverage(targets: list[Path]) -> tuple[int, int] | None:
    """How many closure paths still have a deriver. vulnix silently skips the ones that do not, so a
    low ratio means the scan was incomplete."""
    if not targets:
        return None
    info = nix_graph.path_info(targets, recursive=True, closure_size=False)
    if info:
        have = sum(1 for pi in info.values() if pi.deriver and "unknown-deriver" not in pi.deriver)
        return have, len(info)
    try:
        req = subprocess.run(["nix-store", "--query", "--requisites"] + [str(t) for t in targets],
                             capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return None
    paths = [line for line in req.stdout.splitlines() if line.strip()]
    if req.returncode != 0 or not paths:
        return None
    have = 0
    for i in range(0, len(paths), 500):
        try:
            q = subprocess.run(["nix-store", "--query", "--deriver"] + paths[i:i + 500],
                               capture_output=True, text=True, timeout=300)
        except (OSError, subprocess.SubprocessError):
            return None
        have += sum(1 for out in q.stdout.splitlines() if out.strip() and "unknown-deriver" not in out)
    return have, len(paths)


KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_FILE = STATE_DIR / "kev.json"


def kev_load(run: Run) -> tuple[dict | None, str]:
    """CISA's catalogue of CVEs exploited in the wild, downloaded at most once a day.
    (None, why) when it could not be read: an unknown is never reported as "nothing exploited"."""
    if not (KEV_FILE.exists() and time.time() - KEV_FILE.stat().st_mtime < 86400):
        part = KEV_FILE.with_suffix(".part")
        st = run.step("cve-kev", ["curl", "-fsSL", "--max-time", "120", "-o", str(part), KEV_URL])
        if not st.ok:
            return None, "the CISA KEV download failed: %s" % (st.tail(3) or "exit %d" % st.exit)
        part.replace(KEV_FILE)
    try:
        data = json.loads(KEV_FILE.read_text())
    except (OSError, ValueError) as exc:
        return None, "the CISA KEV catalogue did not parse: %s" % exc
    kev = {v["cveID"]: v for v in data.get("vulnerabilities") or [] if isinstance(v, dict) and v.get("cveID")}
    return kev, "CISA KEV %s, %d entries" % (data.get("catalogVersion"), len(kev))


def listeners(ss_out: str) -> list[dict]:
    """Pure. `ss -H -tulpn` rows -> the sockets bound to an address other than loopback."""
    out = []
    for line in ss_out.splitlines():
        f = line.split()
        if len(f) < 5 or f[0] not in ("tcp", "udp"):
            continue
        addr, _, port = f[4].rpartition(":")
        addr = addr.split("%")[0].strip("[]")
        if not port.isdigit() or addr == "::1" or addr.startswith("127."):
            continue
        out.append({"proto": f[0], "addr": addr, "port": int(port), "pids": sorted({int(p) for p in re.findall(r"pid=(\d+)", line)})})
    return out


def open_port(sock: dict, fw_enable, fw_open) -> bool | None:
    """Pure. Does the firewall let the network reach this socket? None = not known."""
    if fw_enable is False:
        return True
    if fw_enable is not True or not isinstance(fw_open, dict):
        return None
    port = sock["port"]
    return port in (fw_open.get(sock["proto"]) or []) or any(
        isinstance(r, dict) and r.get("from", 1) <= port <= r.get("to", 0) for r in fw_open.get(sock["proto"] + "_ranges") or [])


def pname(store_name: str) -> str:
    """Nix's parseDrvName: the version starts at the first dash that a digit follows."""
    m = re.search(r"-(?=\d)", store_name)
    return store_name[:m.start()] if m else store_name


def mapped(grep_out: str) -> dict[int, set[str]]:
    """Pure. `grep -oH /nix/store/... /proc/<pid>/maps` -> pid -> names of the packages it has loaded."""
    out: dict[int, set[str]] = {}
    for m in re.finditer(r"^/proc/(\d+)/maps:/nix/store/[0-9a-z]{32}-(.+)$", grep_out, re.M):
        out.setdefault(int(m.group(1)), set()).add(pname(m.group(2)))
    return out


def exposure(cfg: nix.Config, run: Run, probe_values: dict | None) -> tuple[dict[str, dict], str]:
    """Which packages a process that accepts connections from off this machine has loaded:
    pname -> {"level": "reachable" (the firewall lets the port in) | "listening", "sockets": [...]}.
    Uses `ss` + `/proc/<pid>/maps` on Linux and `lsof` via `darwin.py` on macOS."""
    if cfg.platform == "darwin":
        st = run.step("cve-listeners-darwin", ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-FpPn"], sudo=True)
        if not st.ok:
            st = run.step("cve-listeners-darwin-user", ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-FpPn"])
        if not st.ok:
            return {}, "lsof failed, so exposure is unknown: %s" % (st.tail(3) or "exit %d" % st.exit)
        socks = darwin.parse_lsof_listeners(st.out)
        pids = sorted({p for s in socks for p in s["pids"]})
        if not pids:
            return {}, ""
        pid_arg = ",".join(str(p) for p in pids)
        g = run.step("cve-mapped-darwin", ["lsof", "-nP", "-p", pid_arg, "-Fpn"], sudo=True)
        if not g.ok or not g.out.strip():
            g = run.step("cve-mapped-darwin-user", ["lsof", "-nP", "-p", pid_arg, "-Fpn"])
        loaded = darwin.parse_lsof_store_paths(g.out)
        if not loaded:
            return {}, "reading open Nix store paths via lsof failed, so exposure is unknown: %s" % (g.tail(3) or "exit %d" % g.exit)
        vals = probe_values or {}
        alf_off = vals.get("darwin_alf_disabled") is True
        out: dict[str, dict] = {}
        for s in socks:
            for pid in s["pids"]:
                for name in loaded.get(pid, ()):
                    e = out.setdefault(name, {"level": "listening", "sockets": []})
                    if alf_off:
                        e["level"] = "reachable"
                    e["sockets"].append("%s %s:%d" % (s["proto"], s["addr"], s["port"]))
        return out, ""
    st = run.step("cve-listeners", ["ss", "-H", "-tulpn"], sudo=True)
    if not st.ok:
        return {}, "ss failed, so exposure is unknown: %s" % (st.tail(3) or "exit %d" % st.exit)
    socks = listeners(st.out)
    pids = sorted({p for s in socks for p in s["pids"]})
    if not pids:
        return {}, ""
    # grep exits 2 when one of the processes ended meanwhile; the rest of its output still stands
    g = run.step("cve-mapped", ["grep", "-oH", "/nix/store/[^/ ]*"] + ["/proc/%d/maps" % p for p in pids], sudo=True)
    loaded = mapped(g.out)
    if not loaded:
        return {}, "reading /proc/<pid>/maps failed, so exposure is unknown: %s" % (g.tail(3) or "exit %d" % g.exit)
    vals = probe_values or {}
    out: dict[str, dict] = {}
    for s in socks:
        reach = open_port(s, vals.get("firewall_enable"), vals.get("firewall_open"))
        for pid in s["pids"]:
            for name in loaded.get(pid, ()):
                e = out.setdefault(name, {"level": "listening", "sockets": []})
                if reach:
                    e["level"] = "reachable"
                e["sockets"].append("%s %s:%d" % (s["proto"], s["addr"], s["port"]))
    return out, ""


def tier(pkg: dict) -> str | None:
    """How far ihc may go unattended for one scanned package; None = report only.

    "upgrade":  CISA lists one of its CVEs as exploited in the wild. A fixed build of the same package
                is allowed (a newer upstream release, the upstream patch, a dependency graft); nothing
                else about the system may change.
    "mitigate": exploited in the wild AND loaded by a process the network can reach through the
                firewall. If no fixed build exists, the exposure itself may be closed. This is the only
                tier allowed to change what the system does, so it needs both conditions.
    """
    if not pkg.get("kev"):
        return None
    return "mitigate" if pkg.get("exposure") == "reachable" else "upgrade"


def cve_key(p: dict) -> str:
    return "cve:%s:%s" % (p["pname"], ",".join(p["kev"]))


CVE_VERDICT_RE = re.compile(r"IHC-CVE\s+(\S+)\s+(FIXED|NOT-AFFECTED|OPEN)\b[:\s]*(.*)")


def cve_verdicts(text: str) -> dict[str, tuple[str, str]]:
    """The agent's `IHC-CVE <build> FIXED|NOT-AFFECTED|OPEN <evidence>` lines. Two builds can share a
    name, so an OPEN line for a name wins over any other; otherwise the last line wins."""
    out: dict[str, tuple[str, str]] = {}
    for m in CVE_VERDICT_RE.finditer(text):
        build = m.group(1).strip("`")
        if out.get(build, ("",))[0] != "OPEN":
            out[build] = (m.group(2), m.group(3).strip().strip("`")[:300])
    return out


def cve_task(pkgs: list[dict]) -> str:
    """The task text for `run.fix_loop` for the packages `tier` selected."""
    rows = ["- %s (built as %s; tier %s; exposure %s%s):\n    %s" % (
        p["pname"], p["name"], p["tier"], p["exposure"], " via " + ", ".join(p["sockets"]) if p.get("sockets") else "",
        "\n    ".join(p.get("kev_notes") or p["kev"])) for p in {p["name"]: p for p in pkgs}.values()]
    return "\n".join([
        "CISA lists these vulnerabilities as exploited in the wild, and this configuration builds a version "
        "of the package that a scanner matched to them:", *rows,
        "The match was by package name and version only. First find out whether each one applies: read the "
        "CVE's affected versions and the patches the nixpkgs derivation already carries. If the build is not "
        "affected, or nixpkgs already has the fix, change nothing for it and say NOT AFFECTED with the evidence.",
        "Tier upgrade: the fix must not change what the system does. Allowed: a newer upstream release of the "
        "same package (overrideAttrs on src and version), the upstream fix as a patch (fetchpatch with its hash), "
        "or, for a library many packages link, `system.replaceDependencies.replacements` so that its dependents "
        "are not rebuilt. For the kernel, only a patch on the kernel this configuration already uses "
        "(boot.kernelPatches). Not allowed: another kernel package or kernel config, kernel parameters, "
        "disabling or rebinding a service, firewall changes, removing a package.",
        "Tier mitigate: a host on the network can reach the vulnerable process. Use the upgrade route if a fixed "
        "build exists. Only if none exists, also remove the exposure with the least disruptive change that "
        "removes it: bind the service to localhost, or close its firewall port, or as the last resort stop the "
        "service. Never touch ssh or its port: a remote lockout is worse than the vulnerability. Put a comment "
        "on the change that names the CVE, so it can be undone when nixpkgs ships the fix.",
        "Change nothing that GOALS.md lists as an invariant. Prove it by evaluating both attributes.",
        "Before the final line, print one line for each build above, exactly one of: "
        "`IHC-CVE <build name> FIXED <what you changed>`, `IHC-CVE <build name> NOT-AFFECTED <evidence>`, "
        "`IHC-CVE <build name> OPEN <why it stays vulnerable>`. ihc closes a build only on its own line, "
        "and a FIXED line only if the proof passes. If several builds share a name and any of them stays "
        "vulnerable, that name is OPEN.",
    ])


def cve_scan(cfg: nix.Config, run: Run, targets: list[Path], probe_values: dict | None = None) -> dict:
    """Runs the scanner over the given store paths, then marks what CISA lists as exploited in the wild
    and how exposed each such package is. Records the attempt, never a synthesised result."""
    at = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out: dict = {"available": False, "reason": None, "tool": None, "scanned": [str(t) for t in targets],
                 "packages": [], "counts": {"packages": 0, "cves": 0, "exploited": 0}, "deriver_coverage": None,
                 "limits": cve_limits(), "at": at, "scanner": None, "kev": None, "exposure": None}
    if not targets:
        out["reason"] = "nothing to scan: no built system or home-manager path was given"
        return out
    CVE_CACHE.mkdir(parents=True, exist_ok=True)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    (STATE_DIR / "cve-last").write_text(at + "\n")  # on ATTEMPT: a broken network must not become a nightly retry
    reason = "no scanner invocation worked"
    for argv in scanner_argv(cfg, run.dir / "vulnxscan.csv"):
        tool = "vulnxscan" if "vulnxscan" in argv else "vulnix"
        if tool == "vulnxscan":
            # vulnxscan takes ONE target and writes CSV to the -o path; run it per target and merge.
            packages, err = [], ""
            for t in targets:
                csv_path = run.dir / ("vulnxscan-%s.csv" % t.name[:20])
                step = run.step("cve-vulnxscan", [a if a != str(run.dir / "vulnxscan.csv") else str(csv_path) for a in argv] + [str(t)],
                                cwd=cfg.flake_dir, timeout=CVE_TIMEOUT)
                if not csv_path.exists():
                    packages, err = None, (step.tail(20) or "vulnxscan wrote no CSV (exit %d)" % step.exit)[-2000:]
                    break
                part, err = parse_vulnxscan(csv_path.read_text())
                if part is None:
                    packages = None
                    break
                packages += part
        else:
            step = run.step("cve-vulnix", argv + [str(t) for t in targets], cwd=cfg.flake_dir, timeout=CVE_TIMEOUT)
            packages, err = parse_vulnix(step.out, step.err, step.exit)
        if packages is None:
            reason = err
            continue
        kev, note = kev_load(run)
        out["kev"] = {"ok": kev is not None, "note": note}
        excepted = docs.security_exceptions(cfg.docs_dir)
        for p in packages:
            p["kev"] = sorted(c for c in p["cves"] if c in (kev or {}) and c not in excepted)
            # ponytail: closed by build name, so a fix undone later under the same name is not flagged again
            why = cve_cleared(cve_key(p), p["name"]) if p["kev"] else None
            if why:
                p["kev"], p["cleared"] = [], why
            p["kev_notes"] = ["%s (CISA added %s): %s. %s" % (c, kev[c].get("dateAdded"), kev[c].get("vulnerabilityName"),
                                                               (kev[c].get("shortDescription") or "")[:300]) for c in p["kev"]]
        measured = any(p["kev"] for p in packages)
        expo, out["exposure"] = exposure(cfg, run, probe_values) if measured else ({}, "measured only for exploited-in-the-wild packages")
        default = ("unknown" if out["exposure"] else "none") if measured else "not measured"
        for p in packages:
            e = expo.get(p["pname"]) or {}
            p["exposure"], p["sockets"] = e.get("level", default), sorted(set(e.get("sockets", [])))[:5]
            p["tier"] = tier(p)
        packages.sort(key=lambda r: (not r["kev"], r["max_cvss"] is None, -(r["max_cvss"] or 0), -len(r["cves"])))
        cov = deriver_coverage(targets)
        out.update({
            "available": True, "reason": None, "tool": argv, "scanner": tool, "limits": cve_limits(tool),
            "packages": [dict(p, cves=p["cves"][:20]) for p in packages[:40]],
            "counts": {"packages": len(packages), "cves": sum(len(p["cves"]) for p in packages),
                       "exploited": sum(1 for p in packages if p["kev"])},
            "deriver_coverage": round(cov[0] / cov[1], 3) if cov and cov[1] else None,
        })
        return out
    out["reason"] = reason
    return out
