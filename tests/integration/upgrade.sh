#!/bin/bash
# Test upgrading the data of published releases to the image built from this checkout.
#   tests/integration/upgrade.sh VERSION...
# Needs Docker, and network access to pull the published images.
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash on Windows would rewrite container paths
cd "$(dirname "$0")/../.."

[[ $# -gt 0 ]] || { echo "Usage: upgrade.sh VERSION..." >&2; exit 1; }
new=nixfence-community:upgrade
id=nixfence-up-$$

cleanup() {
    status=$?
    [[ $status -eq 0 ]] || docker logs --tail 30 "$id" 2>&1 || true
    docker rm -f "$id" >/dev/null 2>&1 || true
    docker volume rm "$id-data" "$id-secrets" >/dev/null 2>&1 || true
    exit "$status"
}
trap cleanup EXIT

start() {  # $1: image. The options are those of compose.yaml.
    docker rm -f "$id" >/dev/null 2>&1 || true
    docker run -d --name "$id" --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
        -v "$id-data:/data" -v "$id-secrets:/run/nixfence-secrets:ro" \
        -e NIXFENCE_DB=/data/nixfence.sqlite3 -e NIXFENCE_ADMIN_USER=admin \
        -e NIXFENCE_ADMIN_PASSWORD_FILE=/run/nixfence-secrets/admin_password \
        -e NIXFENCE_SSH_KEY_FILE=/run/nixfence-secrets/id_ed25519 \
        -e NIXFENCE_KNOWN_HOSTS=/run/nixfence-secrets/known_hosts -e NIXFENCE_WEB_DIR=/app/web \
        -e NIXFENCE_ALLOWED_ORIGIN=http://127.0.0.1:8080 -e NIXFENCE_COOKIE_SECURE=false "$1" >/dev/null
}
check() { docker exec -i "$id" python - "$@" < tests/integration/upgrade.py; }

docker build -q -t "$new" .
for version in "$@"; do
    echo "== upgrade from $version"
    old=byte2craft/nixfence-community:$version
    docker volume create "$id-data" >/dev/null
    docker volume create "$id-secrets" >/dev/null
    docker run --rm -u 0 -v "$id-secrets:/s" "$new" sh -c 'cd /s && echo x > id_ed25519 && echo x > known_hosts &&
        python -c "import secrets; print(secrets.token_hex(16), end=str())" > admin_password && chown -R 10001 .'
    start "$old"
    check fill
    start "$new"
    check verify
    docker rm -f "$id" >/dev/null
    docker volume rm "$id-data" "$id-secrets" >/dev/null
done
echo "Upgrade checks passed from: $*"
