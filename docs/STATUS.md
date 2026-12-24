# NixFence Community v0.10.0-beta.1 — Verified implementation status

This is **real host operations code**, not a simulated demo. It has not yet passed an independent security review or tests on RHEL itself and is therefore **not production-ready**.

## Implemented

- Users with viewer, operator and administrator roles, session cookie, CSRF token and login rate limiting.
- Real SSH connections using OpenSSH `StrictHostKeyChecking=yes` and a pinned known_hosts file.
- Enrollment fails unless the host can be inspected (only Rocky/Alma/RHEL 9 and 10 with active firewalld).
- Real firewalld zone and port inspection.
- Real add/remove of ports, firewalld services and source-restricted ports in the runtime ruleset; confirmation commits the same rule to the permanent configuration.
- Port ranges, with changes refused when firewalld could not undo them exactly.
- Detection of firewall and SELinux changes made outside NixFence, checked when a host is opened in the panel.
- Comparing saved states, backup and restore, and audit export in the panel.
- Host groups, and one change across a group that starts with one host and stops on the first failure.
- Comparing a JSON policy with a zone and staging the resulting changes one by one. ICMP rules, output rules and exceptions to accept rules are not supported.
- Changing your own password from the panel; administrators can reset the passwords of other users.
- Audit entries that name the user.
- Two-factor sign-in with an authenticator app, and read-only API tokens
- Scheduled checks of all hosts for outside changes, and webhook messages in Slack format. Both are off by default.
- Optional approval of every change by a second person before it is staged.
- Database upgrades with a backup of the previous file.
- Real SELinux boolean read/list and runtime toggling; confirmation stores the value across reboots.
- Recovery of unconfirmed changes at boot.
- Host helper as the only sudo right of the SSH user, with an installer (`host/install.sh`).
- Before any change: schedule a host-side independent rollback using systemd-run and verify active timer.
- Manual revert and inspection; late/failed changes are marked `needs_review`, never assumed recovered.
- Durable SQLite host inventory, operations and audit metadata.

## Not yet provided

- An independent security review of the host helper.
- Other firewall rich rules, zone reconfiguration or nftables adapters.
- Single sign-on, full audit tamper-evidence, credential rotation UI.
- High availability, migrations, incremental backups, cross-platform target support.
- Tests on RHEL itself. Automated VM tests cover Rocky and AlmaLinux 9 and 10; see the [support matrix](SUPPORT.md).

## Safety claim limitation

The systemd-run timer is designed to run even after SSH drops. Automated Rocky and AlmaLinux 9 and 10 VM tests cover this and a power loss, after which a boot service completes the rollback. It cannot protect against a stopped systemd manager, a host that does not boot, a firewalld that stays down, policy conflicts or malicious host administrators. Never disable host key verification or publish the unaudited control plane on an internet-facing port.

## Image vulnerability policy

The candidate container uses Alpine 3.25, no Kerberos OpenSSH client and no runtime pip.
The release workflow blocks publication if Docker Scout reports any known CVE.
This has **not** yet been validated by a Docker build and Scout scan in this environment.
Do not equate a scanner pass with VM rollback testing or independent application security review.
