# Preparing a real Rocky/Alma/RHEL 9 or 10 target host

NixFence reaches a host over SSH as a dedicated user whose only sudo right is the NixFence host helper. The helper has not been independently reviewed; use disposable VMs or dedicated hosts for this beta.

1. Enable `sshd`, `firewalld`, `systemd` and SELinux, and install `semanage` (`dnf install policycoreutils-python-utils`). Use a supported Rocky/Alma/RHEL 9 or 10 VM.
2. Copy the `host/` directory and the public key `secrets/id_ed25519.pub` to the host, read the files, and run as root inside `host/`:

   ```bash
   bash install.sh /path/to/id_ed25519.pub
   ```

   This creates the `nixfence` user, authorizes the key without forwarding or a terminal, installs `/usr/local/libexec/nixfence-helper` and `nixfence-recover.service`, and writes `/etc/sudoers.d/nixfence`. Run it again to update the helper. The user must also be allowed by `AllowUsers`/`AllowGroups` if your sshd uses them.
3. Verify the SSH host key fingerprint out of band; add the exact corresponding host key to `secrets/known_hosts`. The key must match the address/port used when enrolling.
4. **Upgrading from 0.3 or earlier:** run the installer again. The panel rejects 0.2 helpers; with a 0.3 helper it cannot enroll hosts or find outside changes.
5. **Upgrading from 0.2.0-beta.2 or earlier:** remove the broader sudo rules you added for the SSH user. The installer prints the rules that are still active; only the helper should be listed.
6. Verify the limit as the `nixfence` user: `sudo -n /usr/local/libexec/nixfence-helper inspect` prints JSON with `"firewalld": "running"`, and `sudo -n /bin/sh` is refused.
7. Confirm the container can reach SSH on the target VM; host access must be restricted by networking and SSH authorized keys.
8. Test an allowed non-management port on a disposable VM. Confirm it and inspect runtime/permanent port state. Then test another port **without confirming**, disconnect SSH, and verify that the on-host timer reverts the port after the deadline.

## Removing NixFence from a host

Removing a host in the panel does not change the host. To uninstall, resolve open changes first, then run as root on the host:

```bash
rm -f /etc/sudoers.d/nixfence /usr/local/libexec/nixfence-helper
systemctl disable nixfence-recover.service
rm -f /etc/systemd/system/nixfence-recover.service
systemctl daemon-reload
userdel -r nixfence
rm -rf /var/lib/nixfence
```

## Linux container secret permissions

The image runs as UID/GID `10001`. On Linux, the host directory and secret files must permit the *container group* to read the private key and password but must not be world-readable:

```bash
sudo chgrp -R 10001 secrets
chmod 750 secrets
chmod 640 secrets/admin_password secrets/id_ed25519
chmod 644 secrets/known_hosts
```

Group access is intentional; keep GID 10001 restricted on the host. On Docker Desktop Windows/macOS, host bind-mount permission semantics differ; verify the app can read the files and protect the original files using platform ACLs. Never solve an access error with `chmod 777`.

## Limitations

Only one outstanding change per host. Removing the enrolled SSH TCP port or any port sshd is configured for is blocked; changes to other management-critical ports can still break connectivity. The rollback timer runs under systemd on the target host, not in Docker. A successful timer schedule is not a guarantee of recovery in every failure mode. Preserve independent console access while testing.
