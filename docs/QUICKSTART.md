# NixFence Community beta quickstart

## Requirements

- Docker with Compose v2, Python 3.11+ for local bootstrap, and OpenSSH `ssh-keygen`.
- A reachable dedicated Rocky Linux, AlmaLinux or RHEL host of release 9 or 10 with firewalld, SELinux, systemd and OpenSSH.
- Root access to that host once, to install the NixFence host helper. See [host preparation](HOST_PREPARATION.md).
- Network access from the NixFence container to the target host on its SSH port.

## 1. Generate deployment credentials

```bash
python scripts/bootstrap.py
```

Record the generated administrator password. Do **not** commit `secrets/`. On Linux bind mounts the app is UID/GID `10001`; files in `secrets/` must be traversable/readable by that group. Refer to [host preparation](HOST_PREPARATION.md).

## 2. Trust the host key, not unverified ssh-keyscan output

Verify the SSH server ED25519 fingerprint on the Linux host's trusted console:

```bash
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Collect the public host key through an independent channel, compare its fingerprint and add the verified key to `secrets/known_hosts`. A raw `ssh-keyscan` output is **not trust verification**. If using a custom port, the known_hosts entry must use `[host.example.com]:2222` syntax.

Run `host/install.sh` with `secrets/id_ed25519.pub` on the target. It creates the SSH user and limits its sudo right to the NixFence helper. See [host preparation](HOST_PREPARATION.md).

## 3. Pull the published image (no local build)

```bash
docker pull byte2craft/nixfence-community:0.8.0-beta.1
docker compose up -d --no-build
```

Open **http://127.0.0.1:8080** on the Docker host. Sign in with `admin` and the generated password. Add a real Linux host and inspect its firewalld/SELinux state. The web UI does not have synthetic host inventory.

## 4. Before Docker Hub publication: local build and strict scan

```bash
docker build --pull --no-cache -t nixfence-community:security-candidate .
docker scout cves --exit-code nixfence-community:security-candidate
docker compose -f compose.yaml -f compose.build.yaml up -d --build
```

The default image is `byte2craft/nixfence-community:0.8.0-beta.1` once published. Do not continue if the strict scan reports vulnerabilities. See [Docker Hub publishing](DOCKERHUB.md).

## 5. Scheduled checks and messages

Administrators can turn on scheduled checks under **Host inventory**. The webhook receives `{"text": "..."}`, which Slack and Mattermost accept; for Discord, add `/slack` to the end of its webhook address. Microsoft Teams needs another format and is not supported.

## 6. Backups and local access

See [upgrading](UPGRADING.md) before you move to a new release.

The database is in Docker volume `nixfence_data`. Download a backup in the panel under **Backup** before upgrades (from 0.4 on; for older versions copy the volume while the container is stopped), and separately back up the administrator password and SSH identity securely. Do not place secrets inside the source repository.

For remote administration, use an SSH tunnel to the Docker host rather than exposing port 8080:

```bash
ssh -L 8080:127.0.0.1:8080 admin@docker-host.example.com
```

Browse `http://127.0.0.1:8080` on your own workstation. An HTTPS reverse proxy requires setting `NIXFENCE_ALLOWED_ORIGIN` to its HTTPS origin, enabling secure cookies, and configuring the corresponding Trusted Host.

## 7. Stop

```bash
docker compose down
```

Never run `docker compose down -v` unless intentionally deleting the SQLite database volume.
