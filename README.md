<div align="center">

# 🛡️ NixFence Community

### Real Linux host operations, without the shell marathon.

**Open-source Linux firewalld and SELinux control plane by [Byte2craft](https://byte2craft.com)**

[Product page](https://byte2craft.com/nixfence/) · [Quickstart](docs/QUICKSTART.md) · [Host preparation](docs/HOST_PREPARATION.md) · [Security limitations](docs/STATUS.md) · [Docker Hub publishing](docs/DOCKERHUB.md)

**v0.10.0-beta.1 / Community Early Access** · **Apache-2.0** · **Self-hosted**

</div>

> [!WARNING]
> **REAL REMOTE OPERATIONS — NOT YET PRODUCTION-VALIDATED.** Unlike the v0.1 synthetic demo, this beta uses verified SSH to inspect and modify real Linux hosts. It has *not* passed an independent security review or tests on RHEL itself. Do not deploy to production or expose the management UI to the internet. Test rollback through an independent console on disposable VMs first.

## What works today

- **Real host enrollment:** SSH with pinned host keys (`StrictHostKeyChecking=yes`), no unverified-host acceptance, no per-host web agent.
- **Supported target scope:** Rocky Linux, AlmaLinux and RHEL, releases 9 and 10 ([support matrix](docs/SUPPORT.md)), with running firewalld, SELinux, systemd and the NixFence host helper.
- **Constrained root access:** The SSH user may run one root-owned helper through sudo. It accepts a fixed set of validated operations, never commands, paths or scripts.
- **Live read-only discovery:** Linux version, SELinux enforcement mode, active/default firewalld zones and real port/service state.
- **Real firewall changes:** Allow or remove one port or port range, one firewalld service, or one port for a single source network in the runtime ruleset; confirm to persist it, or revert.
- **Real SELinux boolean changes:** Read booleans and stage a runtime toggle; confirming also stores it across reboots, or revert.
- **Independent host rollback timer:** The host records the original state and starts a systemd timer before a change is applied. A rollback that fails is retried. After a lost connection, "Check host" reads the real outcome from the host.
- **Authentication and history:** Users with viewer, operator and administrator roles, server-side sessions, HTTP-only cookies, CSRF, login throttling, SQLite audit records.
- **Policies:** Check a JSON policy offline, or compare it with a zone of a host. The comparison only lists changes; each one is staged and confirmed like any other change.

## Install from Docker Hub (prebuilt image, no local build)

**This image must be published on Docker Hub before the pull command works.**
The release pipeline refuses to publish if Docker Scout detects **any known CVE**.
A clean scan does not establish production readiness: test SSH, sudo and independent
host rollback on disposable Rocky/Alma/RHEL 9 or 10 VMs.

1. Download the release that matches the image (the host helper on `main` may be newer) and generate credentials:

```bash
git clone --branch v0.10.0-beta.1 https://github.com/Byte2Craft/NixFence.git
cd NixFence
python scripts/bootstrap.py
```

On Windows CMD, use `py scripts\bootstrap.py` if necessary.

2. Follow [host preparation](docs/HOST_PREPARATION.md): run `host/install.sh` on
each target, independently verify the host key and populate `secrets/known_hosts`.
Protect the generated admin password and private SSH key; do not commit `secrets/`.

3. Pull the verified image and launch the supplied Docker Compose configuration:

```bash
docker pull byte2craft/nixfence-community:0.10.0-beta.1
docker compose up -d --no-build
```

The UI is reachable at **http://127.0.0.1:8080** on the Docker host.
Log in as `admin` with the bootstrap password and enroll a real Linux host.
The default configuration binds the service to loopback only and retains
SQLite data in the named volume `nixfence_data`.

4. Check health and stop when needed:

```bash
docker compose ps
docker compose logs --tail=50 nixfence
docker compose down
```

[Docker Hub repository](https://hub.docker.com/r/byte2craft/nixfence-community)
| [Release and security gate](docs/DOCKERHUB.md)

### Build from source (developers)

To test a local build before Docker Hub publication:

```bash
docker build --pull --no-cache -t nixfence-community:security-candidate .
docker scout cves --exit-code nixfence-community:security-candidate
```

If the scan passes, start a local evaluation build with:

```bash
docker compose -f compose.yaml -f compose.build.yaml up -d --build
```

Do **not** publish a build which Docker Scout reports as vulnerable.

## Security boundaries and limitations

- The service listens on Docker host `127.0.0.1:8080` by default. For remote operator access use `ssh -L 8080:127.0.0.1:8080 admin@docker-host`.
- The SSH runner rejects unknown or changed host keys. Every target has to be explicitly enrolled and pass real inspections. Only OpenSSH key authentication is used.
- Any staged change requires the remote systemd timer to become active. Changes are initially **runtime-only**, then made permanent explicitly on confirmation; no blanket `firewall-cmd --reload` is performed.
- **Remaining risk:** sudo is limited to the host helper, but whoever controls NixFence or its SSH key can still open any firewalld port and toggle any SELinux boolean. An independent security review is required before production use.
- Only one in-flight change per host; no single sign-on, arbitrary firewall syntax, nftables adapter or HA yet.
- An unreachable host, malfunctioning systemd timer or crash can defeat rollback. Expired changes are labeled `needs_review`, never automatically declared safe.

See the [full status](docs/STATUS.md), [architecture](docs/ARCHITECTURE.md) and [roadmap](docs/ROADMAP.md).

## Project layout

```text
host/            Root helper and installer for managed Linux hosts
src/nixfence/    FastAPI, SSH transport, auth, transactions, policy analyzer
web/             Real host-management browser console
scripts/         Bootstrap credentials
compose.yaml     Docker Hub pull/compose deployment
compose.build.yaml  Local image build override
Dockerfile       Unprivileged container with OpenSSH client
.github/workflows/ CI and opt-in tag-triggered Docker Hub publishing
docs/            Installation, host preparation, safety and roadmap
tests/           Unit and API tests against a simulated host, plus container and VM integration tests
```

## Community license and contributions

NixFence Community code is [Apache-2.0](LICENSE). Contributions and issues are in English. Read [SECURITY.md](SECURITY.md) before reporting vulnerabilities and [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Do not submit secrets, private inventories or unlicensed third-party benchmark content.

**Built for engineers. Crafted by [Byte2craft](https://byte2craft.com).**
