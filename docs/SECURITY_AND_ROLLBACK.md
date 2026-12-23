# Security and independent rollback

**This beta is not a production safety guarantee.** Real host integration needs failure-injection VM tests and security review before production use.

## Controls included

- SSH requires previously pinned host keys and key-based login; there is no option to trust an unknown host automatically.
- Users have a viewer, operator or administrator role. The server checks it on every request, so a changed role or a removed user takes effect at once.
- An administrator can require that a second person approves every change before it is staged. Confirming, reverting and accepting the state of a host need no approval.
- The browser UI uses an HTTP-only cookie session, a CSRF token and strict origin checking for write requests.
- The SSH user may run only the root-owned host helper through sudo. The helper accepts no commands, paths or scripts.
- A change is never executed before the host has saved the original state and activated a transient systemd rollback timer.
- The helper restores and verifies the old runtime and permanent state for the specified firewalld port, without reloading unrelated zones or rules. A failed rollback is retried.
- SELinux boolean toggles are runtime-only until confirmed; the timer restores the original runtime and stored values.
- Changes that were not confirmed before a reboot are undone at boot.
- Operations whose deadline passes are marked `needs_review` until independently verified. This avoids falsely claiming recovery.

## Important gaps

- Whoever controls NixFence or its SSH key can open any port and toggle any SELinux boolean on an enrolled host. The helper has had no independent review.
- After a reboot, an unconfirmed permanent change can be active briefly until the recovery service has run.
- No separate controller redundancy or watchdog confirmation service.
- Automated tests run on Rocky and AlmaLinux 9 and 10, in containers and in full VMs with SELinux enforcing. They cover an unreachable controller, a stopped firewalld and power loss halfway through a confirmation. RHEL itself has not been tested.
- State changes by another administrator during an open transaction may conflict with the rollback.
- Remote OS crash, stopped firewalld, systemd failure or host compromise can invalidate safety assumptions.
- Roles apply to the whole installation, not to single hosts or groups. There is no single sign-on; protect the local API and secret mounts.
- The scheduled checks run inside the control plane. When NixFence itself is down, nobody is told; watch `/healthz` from elsewhere.
- Webhook messages leave your network if the webhook does. They contain host names and the firewall and SELinux settings that differ. The webhook address is stored in the database, is never shown again and is not part of backups.
- Required approval protects against mistakes and against a single operator. It does not stop an administrator, who can turn it off or add a second account; the audit trail shows both.
- Wrong passwords are counted per network address. Behind a reverse proxy everyone shares one address until `FORWARDED_ALLOW_IPS` names the proxy (see [QUICKSTART](QUICKSTART.md)); until then one person can lock everybody out for five minutes.
- Two-factor sign-in is each user's own choice; NixFence cannot require it yet. The key of the authenticator app is stored readable in the database, because checking a code needs it. It is not part of backups.
- Five wrong codes lock the account for 15 minutes. Only somebody who knows the password can cause that, so change the password when the audit trail shows `second_factor_locked` and it was not you.
- When the authenticator app is lost, another administrator turns the second step off for the user. For the built-in administrator, write a new password to `secrets/admin_password`.
- API tokens do not expire. Remove the ones you no longer use; the panel shows when each was last used.

## VM test scenario

1. Use a disposable Linux 9 VM with out-of-band console access and a dedicated SSH user.
2. Record `firewall-cmd --zone=public --list-ports` and `firewall-cmd --permanent --zone=public --list-ports`.
3. Stage a port addition with a 180-second timer. Check the matching `nixfence-rb-*.timer` on the VM.
4. Intentionally disconnect controller networking or stop the Docker container before confirmation.
5. After expiry verify the port state returned to baseline on the VM. Repeat with a removal, an SSH-session disruption, a firewalld restart and an unexpected controller reboot.
6. Review systemd journal output and audit metadata. Never treat timeouts alone as proof of successful rollback.
