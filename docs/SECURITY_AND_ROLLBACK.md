# Security and independent rollback

**This beta is not a production safety guarantee.** Real host integration needs failure-injection VM tests and security review before production use.

## Controls included

- SSH requires previously pinned host keys and key-based login; there is no option to trust an unknown host automatically.
- Browser UI has a single administrator, HTTP-only cookie session, CSRF token and strict origin checking for write requests.
- The SSH user may run only the root-owned host helper through sudo. The helper accepts no commands, paths or scripts.
- A change is never executed before the host has saved the original state and activated a transient systemd rollback timer.
- The helper restores and verifies the old runtime and permanent state for the specified firewalld port, without reloading unrelated zones or rules. A failed rollback is retried.
- SELinux boolean toggles are runtime-only; the timer reverts to the original runtime value unless confirmed.
- Operations whose deadline passes are marked `needs_review` until independently verified. This avoids falsely claiming recovery.

## Important gaps

- Whoever controls NixFence or its SSH key can open any port and toggle any SELinux boolean on an enrolled host. The helper has had no independent review.
- The rollback timer does not survive a reboot. A reboot discards the runtime change; a change interrupted between writing the permanent rule and confirming must be reverted manually.
- No separate controller redundancy or watchdog confirmation service.
- Automated tests use privileged Rocky 9 and AlmaLinux 9 containers, including a rollback while the controller is unreachable and firewalld is stopped. RHEL 9, SELinux changes and reboots have not been tested on real VMs.
- State changes by another administrator during an open transaction may conflict with the rollback.
- Remote OS crash, stopped firewalld, systemd failure or host compromise can invalidate safety assumptions.
- No production authorization model beyond one administrator; protect the local API and secret mounts.

## VM test scenario

1. Use a disposable Linux 9 VM with out-of-band console access and a dedicated SSH user.
2. Record `firewall-cmd --zone=public --list-ports` and `firewall-cmd --permanent --zone=public --list-ports`.
3. Stage a port addition with a 180-second timer. Check the matching `nixfence-rb-*.timer` on the VM.
4. Intentionally disconnect controller networking or stop the Docker container before confirmation.
5. After expiry verify the port state returned to baseline on the VM. Repeat with a removal, an SSH-session disruption, a firewalld restart and an unexpected controller reboot.
6. Review systemd journal output and audit metadata. Never treat timeouts alone as proof of successful rollback.
