#!/bin/bash
# Test the released container image against a disposable systemd/firewalld host.
#   tests/integration/run.sh [base-image]
# Needs Docker with privileged containers. SELinux and reboots are covered by vm.sh.
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash on Windows would rewrite container paths
cd "$(dirname "$0")/../.."

base=${1:-rockylinux/rockylinux:9}
id=nixfence-it-$$
tmp=$(mktemp -d ./.nixfence-it.XXXXXX)

cleanup() {
    status=$?
    if [[ $status -ne 0 ]]; then
        docker exec "$id-host" journalctl --no-pager -n 60 -u 'nixfence-rb-*' -u firewalld -u sshd || true
    fi
    docker rm -f "$id-host" "$id-app" >/dev/null 2>&1 || true
    docker network rm "$id" >/dev/null 2>&1 || true
    rm -rf "$tmp"
    exit "$status"
}
trap cleanup EXIT

docker build -q -t nixfence-community:integration .
docker build -q -t nixfence-it-host --build-arg "BASE=$base" -f tests/integration/Dockerfile.host tests/integration
docker network create "$id" >/dev/null
docker run -d --name "$id-host" --network "$id" --network-alias managed-host --privileged \
    --cgroupns=private --tmpfs /run --tmpfs /tmp nixfence-it-host >/dev/null
docker run -d --name "$id-app" --network "$id" --entrypoint sleep nixfence-community:integration 900 >/dev/null

on_host() { docker exec "$id-host" "$@"; }
check() { docker exec "$id-app" python /data/check.py "$@"; }

for _ in $(seq 60); do
    [[ $(on_host firewall-cmd --state 2>/dev/null || true) == running ]] && break
    sleep 1
done
on_host firewall-cmd --state

docker exec "$id-app" ssh-keygen -q -t ed25519 -N '' -f /data/id_ed25519
docker exec "$id-app" cat /data/id_ed25519.pub > "$tmp/key.pub"
on_host mkdir -p /root/nixfence
for file in host/nixfence-helper host/nixfence-recover.service host/install.sh "$tmp/key.pub"; do
    docker cp -q "$file" "$id-host:/root/nixfence/"
done
on_host bash /root/nixfence/install.sh /root/nixfence/key.pub
on_host bash /root/nixfence/install.sh /root/nixfence/key.pub >/dev/null  # repeatable
{ printf 'managed-host '; on_host cat /etc/ssh/ssh_host_ed25519_key.pub; } |
    docker exec -i "$id-app" sh -c 'cat > /data/known_hosts'
docker exec -i "$id-app" sh -c 'cat > /data/check.py' < tests/integration/check.py

check save-state
check changes
check rules
check ranges
check group
check policy
check drift
echo "== changes made outside NixFence"
on_host firewall-cmd -q --zone=public --add-service=ftp
on_host firewall-cmd -q --permanent --zone=dmz --add-forward-port=port=81:proto=tcp:toport=8081
check drift 'runtime/public/services +ftp' 'permanent/dmz/forward-ports +port=81:proto=tcp:toport=8081:toaddr='
on_host firewall-cmd -q --zone=public --remove-service=ftp
on_host firewall-cmd -q --permanent --zone=dmz --remove-forward-port=port=81:proto=tcp:toport=8081
check drift
echo "== rollback while the controller is gone and firewalld is down"
check stage 9443 15
docker pause "$id-app" >/dev/null
on_host systemctl stop firewalld
sleep 20
on_host systemctl start firewalld
sleep 20
docker unpause "$id-app" >/dev/null
check rolled-back 9443
echo "Integration checks passed on $base"
