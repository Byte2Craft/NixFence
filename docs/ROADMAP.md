# NixFence Community Roadmap

The order below is the plan, not a promise. Every item ships with tests on Rocky and AlmaLinux 9 and 10 before it is marked done.

## 0.2 — Safe changes on one host (released)

- [x] Verified SSH, port changes with a host-side rollback timer, local login and audit trail
- [x] Constrained root helper instead of broad sudo
- [x] SELinux booleans that persist after confirmation
- [x] Recovery of unconfirmed changes after a reboot
- [x] Container and VM tests, including power loss

## 0.3 — Express what a firewall should do (0.3.0-beta.1)

- [x] Database upgrades that keep existing hosts and history
- [x] Allow and remove firewalld services such as `https`
- [x] Open a port only to a chosen network, for example a database to `10.0.0.0/8`
- [x] Port ranges, including a safe rollback when ranges overlap
- [x] Panel login that supports changing the password

## 0.4 — Know what changed (0.4.0-beta.1)

- [x] Saved snapshots of each host's firewall and SELinux state
- [x] Drift warnings when a host was changed outside NixFence
- [x] Readable difference between two snapshots
- [x] Backup, restore and audit export from the panel

## 0.5 — Many hosts (0.5.0-beta.1)

- [x] Host groups
- [x] One change across a group, starting with a canary host and stopping on the first failure
- [x] Apply a policy from the offline analyzer, with a preview of every change

## 0.6 — More than one administrator (0.6.0-beta.1)

- [x] Several users with viewer, operator and administrator roles
- [x] Audit entries that name the user
- [x] Optional approval by a second person before a change

## 0.8 — Know without looking (0.8.0-beta.1)

- [x] Scheduled checks of every host for changes made outside NixFence, with the latest result in the host list
- [x] A webhook message when a host changed, could not be checked, or is as expected again
- [x] A webhook message when a change was not confirmed in time or its outcome is unknown

## 0.9 — Stronger sign-in (0.9.0-beta.1)

- [x] Two-factor sign-in with an authenticator app
- [x] Limits on wrong passwords that work behind a reverse proxy
- [x] Read-only API tokens for other monitoring tools

## 0.10 — Easier to use (0.10.0-beta.1)

- [x] A panel with separate pages, plain words and a phone layout
- [x] A drawing of what a host lets in, and progress for everything that takes time
- [x] Check all hosts at once from the panel

## 1.0 — Production readiness

- [ ] Independent security review of the control plane and the host helper
- [ ] Tests on RHEL itself
- [x] Support for Enterprise Linux 10 (0.7.0-beta.1)
- [x] Documented and tested upgrades between releases
- [x] A published support matrix

Pro/Enterprise commercial modules are not part of this open-source repository. Essential safety controls and export rights must remain available to Community users.
