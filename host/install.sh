#!/bin/bash
# Prepare a Rocky/Alma/RHEL 9 or 10 host for NixFence. Run as root on the target host:
#   ./install.sh /path/to/id_ed25519.pub [ssh-user]
set -euo pipefail

key_file=${1:?Usage: install.sh PUBLIC_KEY_FILE [SSH_USER]}
user=${2:-nixfence}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
helper=/usr/local/libexec/nixfence-helper

[[ $EUID -eq 0 ]] || { echo "Run this script as root." >&2; exit 1; }
[[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ && $user != root ]] || { echo "Invalid SSH user." >&2; exit 1; }
[[ $(wc -l < "$key_file") -le 1 ]] && ssh-keygen -lf "$key_file" >/dev/null \
    || { echo "$key_file is not a single SSH public key." >&2; exit 1; }
command -v semanage >/dev/null \
    || { echo "Missing semanage. Run: dnf install policycoreutils-python-utils" >&2; exit 1; }
for tool in firewall-cmd systemd-run getsebool setsebool sudo visudo; do
    command -v "$tool" >/dev/null || { echo "Missing required command: $tool" >&2; exit 1; }
done

install -d -m 0755 /usr/local/libexec
install -o root -g root -m 0755 "$here/nixfence-helper" "$helper"
install -d -o root -g root -m 0700 /var/lib/nixfence
install -o root -g root -m 0644 "$here/nixfence-recover.service" /etc/systemd/system/nixfence-recover.service

id "$user" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$user"
home=$(getent passwd "$user" | cut -d: -f6)
group=$(id -gn "$user")
install -d -o "$user" -g "$group" -m 0700 "$home/.ssh"
keys=$home/.ssh/authorized_keys
key=$(<"$key_file")
# "restrict" disables forwarding, PTY and user rc files for this key.
if ! grep -qsF -- "$key" "$keys"; then
    printf 'restrict %s\n' "$key" >> "$keys"
fi
chown "$user:$group" "$keys"
chmod 0600 "$keys"
command -v restorecon >/dev/null && restorecon -RF "$home/.ssh" "$helper" /var/lib/nixfence \
    /etc/systemd/system/nixfence-recover.service || true
systemctl daemon-reload
systemctl enable -q nixfence-recover.service

# The helper is the only command this account may run as root.
rule=$(mktemp)
trap 'rm -f "$rule"' EXIT
printf 'Defaults:%s !requiretty\n%s ALL=(root) NOPASSWD: %s\n' "$user" "$user" "$helper" > "$rule"
visudo -cqf "$rule"
install -o root -g root -m 0440 "$rule" /etc/sudoers.d/nixfence

runuser -u "$user" -- sudo -n "$helper" inspect >/dev/null
echo "NixFence helper installed for user '$user'."
echo "Remove any broader sudo rule this user had from an earlier beta. Its current rules:"
sudo -l -U "$user"
echo "Host key fingerprint to verify before pinning it in secrets/known_hosts:"
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
