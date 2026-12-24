# Changelog

## 0.10.0-beta.1 (not production validated)

- Upgrading from 0.9 needs no change on the hosts.

- The panel is new: one page for each host instead of one long page, plain words, a light and a dark look, and a layout that works on phones.
- A change that waits for you is shown on top of every page with the time left, **Keep it** and **Undo**.
- The firewall of a host is drawn as a fence. Each open gate is a service or port, and shows who may come in.
- Progress is shown while a host is read, all hosts are checked, a group is changed, or a change waits to be undone.
- **Check all now** compares every host with its saved state. Opening a host updates its status in the list too, and a new finding is added to the activity.
- Common SSH problems are explained when a host cannot be added or read.

## 0.9.0-beta.1 (not production validated)

- Upgrading from 0.8 needs no change on the hosts.
- Users can protect their sign-in with a code from an authenticator app.
- Behind a reverse proxy, wrong passwords can be counted for each visitor: set `FORWARDED_ALLOW_IPS`.
- Administrators can create API tokens that can only read, for monitoring tools.

## 0.8.0-beta.1 (not production validated)

- Upgrading from 0.7 needs no change on the hosts.
- NixFence can check every host on a schedule for changes made outside it. The host list shows the latest result. This is off until an administrator turns it on.
- A webhook in Slack format can get a message when a host changed, could not be checked, is as expected again, or when a change was not confirmed in time.

## 0.7.0-beta.1 (not production validated)

- Upgrading from 0.6 needs no change on the hosts.
- Enroll Rocky Linux, AlmaLinux and RHEL 10 hosts.
- New documents: a [support matrix](docs/SUPPORT.md) and [upgrade instructions](docs/UPGRADING.md).

## 0.6.0-beta.1 (not production validated)

- Add users with a viewer, operator or administrator role. The administrator from the installation stays as the built-in account that cannot be removed.
- The audit trail names the user who did something. Earlier entries keep the name `admin`.
- Administrators can require that a second person approves every change before it is staged. This is off by default.
- Upgrading from 0.5 needs no change on the hosts.
- Everyone has to sign in again after this upgrade. NixFence 0.5 and earlier refuse the upgraded database; the copy made before the upgrade is next to it, ending in `.v1.bak`.
- Backups contain no users, and restoring one keeps the current users.
- Signing in no longer resets the count of wrong passwords; the count expires after 15 minutes.

## 0.5.0-beta.1 (not production validated)

- Upgrading from 0.4 needs no change on the hosts.
- Put hosts in groups.
- Apply one change to a group. The first host waits for the administrator; the others follow one by one and are confirmed only if they are still reachable over a new SSH connection. The first failure stops the rollout.
- Compare a JSON policy with a zone of a host. NixFence lists the changes that would make them match, and each one is staged and confirmed like any other change. A policy that cannot be expressed exactly gets no steps.
- Backups include groups.

## 0.4.0-beta.1 (not production validated)

- **Action required:** run `host/install.sh` again on each host. Everything else keeps working with the 0.3 helper, but enrolling hosts and finding outside changes need the new one.
- The panel shows firewall and SELinux changes that were made on a host outside NixFence. They stay visible until an administrator accepts them.
- Compare any two saved states of a host.
- Download and restore a backup in the panel. It contains no passwords, sessions or keys. A restore keeps the current password and audit trail, and first saves the old database as `nixfence.sqlite3.before-restore.bak`.
- Export the audit trail as CSV.
- NixFence saves the state of a host when it is enrolled, after each confirmed change and when a state is accepted.

## 0.3.0-beta.1 (not production validated)

- **Action required:** run `host/install.sh` again on each host. The panel rejects older helpers until then; rollbacks already scheduled on a host keep working.
- Allow and remove firewalld services such as `https`.
- Open a port only to a chosen IPv4 or IPv6 network.
- Open and remove port ranges such as `8000-8010`. A range that overlaps an open port is refused, and an open range can only be removed as a whole, because firewalld could not restore the original entries.
- Change the administrator password from the panel. Other sessions are signed out. Only a salted scrypt hash is stored.
- Lost panel password: write a new one to `secrets/admin_password`. A changed file replaces the password set in the panel.
- The database is upgraded on first start. A copy of the old one is kept next to it as `nixfence.sqlite3.v0.bak`.
- `GET /api/v1/hosts/{id}/firewall` returns lists of ports, services and rich rules instead of space-separated text.

## 0.2.0-beta.3 (not production validated)

- **Action required:** managed hosts need the new host helper. Run `host/install.sh` on each host and remove the old, broader sudo rules. See `docs/HOST_PREPARATION.md`.
- The SSH user can no longer run a shell or other tools as root; sudo is limited to `nixfence-helper`.
- The host keeps the authoritative operation record, retries failed rollbacks and refuses to remove any port sshd is configured for.
- "Check host" resolves an operation after a lost connection or an expired deadline.
- Confirmed SELinux booleans are now stored across reboots. Hosts need `semanage` (package `policycoreutils-python-utils`).
- A boot service undoes changes that were not confirmed before a reboot.
- The panel lists open ports and services per zone, removes a port or a host with one button, shows the time left to confirm, and asks the host for the outcome after a deadline.
- Move the image to Alpine 3.25 with fixed OpenSSH, musl and BusyBox, and take the fixed SQLite from Alpine edge.
- Integration tests run the container image against Rocky 9 and AlmaLinux 9, in containers and in VMs with SELinux enforcing.

## 0.2.0-beta.2 - Image security refresh (not production validated)

- Move the container runtime to current Alpine 3.24 with upgraded OS packages.
- Install non-Kerberos OpenSSH client to avoid the krb5 dependency family.
- Install Python dependencies in a build stage; omit build tooling and pip from runtime.
- Keep app and SSH operations under non-root UID/GID 10001.
- Reject Docker Hub releases on **any** Docker Scout-reported CVE; scan before push.
- Document Docker Hub pull-first Community installation.

**Build, CVE scan and real-host regression testing remain required before publishing.**

## 0.2.0-beta.2 — Community Early Access (not production validated)

- First real SSH host enrollment with strict pinned host-key verification.
- Single-administrator login, HTTP-only cookie sessions and CSRF protection.
- Real Rocky/Alma/RHEL 9 firewalld and SELinux discovery; no synthetic hosts.
- Staged single-port firewalld add/remove operations and permanent confirmation.
- Staged SELinux runtime boolean toggles (NOT persistent), with confirmation.
- Each change requires a verified on-host systemd-run rollback timer.
- SQLite inventory, operation state and audit history.
- Docker Compose local-first install and optional automated Docker Hub publication.

**Caution:** VM failure-injection, sudo scope review and host-OS compatibility testing are required before production use.
