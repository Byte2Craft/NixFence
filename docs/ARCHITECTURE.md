# Community architecture

```text
Browser (loopback-only) -> FastAPI (cookie auth + CSRF)
                         |    |    |
                         |    |    +--> SQLite (persisted named volume)
                         |    +-------> Offline policy analysis
                         +------------> OpenSSH (strict pinned host keys)
                                         |
                                         v
                                Rocky / Alma / RHEL 9, 10
                                sudo nixfence-helper only
                                firewalld / SELinux
                                systemd-run rollback timer
```

The SSH backend has **no arbitrary command execution endpoint**. The SSH user's only sudo right is `/usr/local/libexec/nixfence-helper`, a root-owned Python program with a fixed list of operations: inspect, list booleans, show a zone, take a snapshot of the firewall and SELinux state, stage a port, service, source-restricted port or boolean, confirm, revert and status. It validates every argument itself and does not trust the control plane.

## Staged operation

1. The control plane reserves the host in its database and sends one `stage` request.
2. The helper takes a host-wide lock, refuses a second pending change, and refuses to remove a port, service or source rule that covers a TCP port sshd is configured for.
3. It saves the original runtime and permanent state in `/var/lib/nixfence` (root only), then starts a systemd timer that runs `nixfence-helper rollback <id>`.
4. Only when the timer is active does it apply the runtime change and verify it. If that fails, it restores the original state immediately.
5. On confirmation it checks the timer and runtime state, writes the permanent port rule, verifies it, and saves the record as `confirmed`. That save is the decision: a rollback that was waiting for the lock sees it and does nothing.
6. Without confirmation the timer restores and verifies both runtime and permanent state. A failed rollback is retried every 15 seconds.

The host record is authoritative. When a reply is lost or a deadline passes, the control plane marks the operation `needs_review` and never assumes an outcome; "Check host" resolves it from the record.

No `firewall-cmd --reload` is used; this avoids resetting unrelated transient firewalld rules.

## SELinux booleans

Booleans follow the same staged operation. Staging uses `setsebool`; confirmation uses `setsebool -P`, which rebuilds the policy store and can take up to a minute. The stored value is read with `semanage boolean -l`. A rollback restores the runtime and stored values separately; it may leave an explicit local setting equal to the policy default.

## Reboots

Transient timers do not survive a reboot. `nixfence-recover.service` runs `nixfence-helper recover` at boot and undoes every change that was never confirmed.
