# Security

`ihc security` reports what in the configuration gives privilege, exposes a credential, or ships a
package with a known vulnerability.

## What it checks

Each finding comes from one of two sources, and the report says which:

- **Your files.** A grep that ignores comments. Each finding has a `path:line`.
- **The effective values.** One `nix eval` that includes the nixpkgs defaults. For example,
  `services.openssh.settings.PasswordAuthentication` is `true` on a default NixOS host, although
  your files do not set it. If this evaluation fails, ihc shows the nix error and marks those
  checks unknown.

| Area | What ihc reports |
|---|---|
| ssh server | Password login, root login. |
| Firewall | Firewall off. |
| sudo | Passwordless sudo for wheel. |
| nix daemon | `trusted-users` other than root, `require-sigs` off, `accept-flake-config` on. |
| Groups | Users in the docker, lxd, incus, or libvirt group, when that daemon is enabled. |
| Accounts | Passwords written in the configuration, autologin. |
| Packages | Each `permittedInsecurePackages` entry, with the line that permits it, and blanket insecure overrides. |
| Fetches | `fetchTarball`, `fetchurl`, or `fetchGit` without a hash. |
| Credentials | Literals in files that are part of the build (they become world-readable in `/nix/store`), and in files that nothing imports. |
| ssh client | A home-manager ssh client with host-key checking off or agent forwarding on. |
| nixpkgs age | The pinned and the running nixpkgs: medium after 45 days, high after 180 days. |

## What ihc fixes

ihc gives only two kinds of finding to an agent:

1. An unhashed remote fetch. The agent pins it to the content that it fetches today.
   `ihc security --fix` does this now; the nightly run does it after the gates.
2. A package that is exploited in the wild. Only the nightly run does this
   ([Exploited in the wild](#exploited-in-the-wild)).

Three gates apply to both:

- **Not on first sight.** ihc holds a new finding on the run that first sees it, and for
  `IHC_SECURITY_GRACE_DAYS` (1) day. You get a notification first.
- **Exceptions.** ihc does not touch a finding that is in `## Security exceptions`.
- **No retry.** A fix that fails its proof is reverted and not tried again for
  `IHC_SECURITY_BACKOFF_DAYS` (30) days.

ihc reports all other findings and does not edit them. A change to ssh, the firewall, sudo, users,
or groups can lock you out, so you make it. The high-severity findings go into one `security`
decision. ihc raises it again only when that set changes.

## Accept a finding

1. Find the id of the finding: `ihc security --json`. Use the check id, or the CVE id for a CVE.
2. Add a bullet with your reason to MAINTENANCE.md:

   ```markdown
   ## Security exceptions

   - sudo_passwordless_wheel: single-user laptop, full-disk encryption
   - unpinned_remote_fetch: a NUR-style overlay that I float on purpose
   ```

3. Run `ihc security`. The summary counts the finding as accepted.

## CVE scan

`ihc security --cve` scans the closure for published vulnerabilities. The nightly run scans every
`IHC_CVE_DAYS` days (default 1; `0` turns it off). It skips the scan when the store is short or the
run is out of time.

- The scanner is [vulnxscan](https://github.com/tiiuae/sbomnix) (live OSV and grype data). If it
  fails, ihc uses [vulnix](https://github.com/nix-community/vulnix).
- ihc runs the scanner from `PATH`, else from your locked nixpkgs (`nix shell --inputs-from`), else
  from the flake registry.
- A scan needs the network and takes minutes. A failed scan is reported as a failure, not as a
  clean result.

Scanners match by package name and version, so some matches are false. A package that has the same
name as a different package gets that package's CVEs. Read the result as an order for triage. A
CVE with no score shows as unscored. The report lists the store paths that it scanned and how many
of them still have a deriver, because a scanner skips paths without one.

## Exploited in the wild

ihc acts only on CVEs in the CISA
[Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
which it downloads not more than once a day. Other CVEs wait for the nightly bump to bring the fix.

For each such package, ihc finds the listening processes that load it (`ss -tulpn` and
`/proc/<pid>/maps`). Then it checks if the open ports of the firewall reach them:

| Reachable | The agent may |
|---|---|
| no | Build a fixed version of the same package: a newer release, the upstream patch, or a `system.replaceDependencies` graft. Nothing else: no change to a service, port, kernel, or behavior. |
| yes | The same. Only if no fixed build exists, it may also close the exposure: bind to localhost, close the port, or as a last step stop the service, with a comment that names the CVE. Never ssh. |

ihc measures exposure with `sudo -n`. It does not count trusted interfaces, or ports that docker
publishes past the firewall, so a package that is reachable through one of these shows as not
reachable.

The agent first checks if the build is affected. It gives one verdict for each build: fixed, not
affected, or open. ihc does not report a fixed or not-affected build again. A mitigation stays in
your pending list, because it changed what the system does.
