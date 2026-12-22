#!/bin/bash
# Test SELinux changes and power loss against a full virtual machine.
#   tests/integration/vm.sh IMAGE_URL CHECKSUM_URL
# Needs Linux with KVM, Docker, qemu-system-x86_64, qemu-img and cloud-localds.
set -euo pipefail
cd "$(dirname "$0")/../.."

image_url=${1:?Usage: vm.sh IMAGE_URL CHECKSUM_URL}
checksum_url=${2:?Usage: vm.sh IMAGE_URL CHECKSUM_URL}
port=2222
app=nixfence-vm-app-$$
tmp=$(mktemp -d)
qemu_pid=

cleanup() {
    status=$?
    if [[ $status -ne 0 ]]; then
        tail -n 40 "$tmp/console.log" 2>/dev/null || true
        root journalctl --no-pager -b -n 80 -u 'nixfence-*' -u firewalld || true
    fi
    [[ -z $qemu_pid ]] || kill "$qemu_pid" 2>/dev/null || true
    docker rm -f "$app" >/dev/null 2>&1 || true
    rm -rf "$tmp"
    exit "$status"
}
trap cleanup EXIT

ssh_options=(-i "$tmp/root_key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
             -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=3 -o ServerAliveCountMax=2)
root() { ssh "${ssh_options[@]}" -p "$port" root@127.0.0.1 "$@"; }
check() { docker exec "$app" python /data/check.py "$@"; }
boot_id() { root cat /proc/sys/kernel/random/boot_id 2>/dev/null; }

wait_for_boot() {  # $1: boot id that must be gone
    local now
    for _ in $(seq 100); do
        if now=$(boot_id) && [[ -n $now && $now != "$1" ]]; then
            return 0
        fi
        sleep 3
    done
    echo "The virtual machine did not come up." >&2
    return 1
}

power_loss() {
    local before
    before=$(boot_id)
    root 'sync; echo b > /proc/sysrq-trigger' || true
    wait_for_boot "$before"
}

curl -fsSL --retry 3 -o "$tmp/base.qcow2" "$image_url"
expected=$(curl -fsSL "$checksum_url" | grep -F "$(basename "$image_url")" | grep -oE '\b[0-9a-f]{64}\b' | head -n 1)
echo "$expected  $tmp/base.qcow2" | sha256sum -c -

ssh-keygen -q -t ed25519 -N '' -f "$tmp/root_key"
cat > "$tmp/user-data" <<EOF
#cloud-config
disable_root: false
users:
  - name: root
    ssh_authorized_keys: ["$(cat "$tmp/root_key.pub")"]
EOF
echo 'instance-id: nixfence-it' > "$tmp/meta-data"
cloud-localds "$tmp/seed.img" "$tmp/user-data" "$tmp/meta-data"
qemu-img create -q -f qcow2 -b "$tmp/base.qcow2" -F qcow2 "$tmp/disk.qcow2" 20G
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3072 -display none -serial "file:$tmp/console.log" \
    -drive "file=$tmp/disk.qcow2,if=virtio" -drive "file=$tmp/seed.img,if=virtio,format=raw" \
    -netdev "user,id=net,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=net &
qemu_pid=$!
wait_for_boot none

root 'dnf -yq install firewalld policycoreutils-python-utils >/dev/null && systemctl enable -q --now firewalld'
docker build -q -t nixfence-community:integration .
docker run -d --name "$app" --network host -e IT_HOST=127.0.0.1 -e IT_PORT="$port" \
    --entrypoint sleep nixfence-community:integration 3600 >/dev/null
docker exec "$app" ssh-keygen -q -t ed25519 -N '' -f /data/id_ed25519
docker exec "$app" cat /data/id_ed25519.pub > "$tmp/key.pub"
scp -q "${ssh_options[@]}" -P "$port" host/* "$tmp/key.pub" root@127.0.0.1:
root bash install.sh key.pub
{ printf '[127.0.0.1]:%s ' "$port"; root cat /etc/ssh/ssh_host_ed25519_key.pub; } |
    docker exec -i "$app" sh -c 'cat > /data/known_hosts'
docker exec -i "$app" sh -c 'cat > /data/check.py' < tests/integration/check.py

check save-state
check changes
check rules
check ranges
check group
check policy
check selinux
check drift
echo "== changes made outside NixFence"
root firewall-cmd -q --permanent --zone=public --add-port=9999/udp
root setsebool httpd_can_network_connect_db on
check drift 'permanent/public/ports +9999/udp' 'selinux/runtime/httpd_can_network_connect_db +on' \
    'selinux/runtime/httpd_can_network_connect_db -off'
root firewall-cmd -q --permanent --zone=public --remove-port=9999/udp
root setsebool httpd_can_network_connect_db off
check drift
echo "== power loss halfway through confirming a port"
check stage 9443 600
root firewall-cmd -q --permanent --zone=public --add-port=9443/tcp
power_loss
check recovered
echo "== power loss halfway through confirming a boolean"
check stage-boolean off 600
root setsebool -P httpd_can_network_connect off
power_loss
check recovered
echo "== SELinux denials caused by NixFence"
if root 'ausearch -m avc,user_avc 2>/dev/null' | grep -i nixfence; then
    exit 1
fi
echo "VM checks passed on $(root 'grep -oP "(?<=^PRETTY_NAME=\").*(?=\")" /etc/os-release')"
