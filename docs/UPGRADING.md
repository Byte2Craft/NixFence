# Upgrading

1. Resolve open changes in the panel, and finish or cancel a rollout.
2. Download a backup in the panel under **Backup** (from 0.4 on; since 0.10 it is under **Settings**), and keep a copy of the `secrets` folder. Before 0.4, copy the data volume while the container is stopped.
3. Read the entries of the new release in the [changelog](../CHANGELOG.md). They say when a host needs the installer again.
4. Get the new version and start it. Replace `VERSION` with the release:

   ```bash
   git fetch --tags
   git checkout vVERSION
   docker compose pull
   docker compose up -d
   ```

5. Sign in and check the version at `http://127.0.0.1:8080/healthz`.

You can skip releases. NixFence upgrades its database when it starts.

## Host helper

| Upgrading from | Run `host/install.sh` again on each host |
| --- | --- |
| 0.2 | Yes. The panel rejects these helpers. |
| 0.3 | Yes. Without it, hosts cannot be enrolled and outside changes are not found. |
| 0.4 or later | No |

## Going back

When an upgrade changes the database format, NixFence first copies the file to `nixfence.sqlite3.vN.bak` in the data volume, where `N` is the old format. Older releases refuse a newer database. To go back, stop the container, put that copy in the place of `nixfence.sqlite3`, delete `nixfence.sqlite3-wal` and `nixfence.sqlite3-shm` if they exist, and start the older release. Everything done since the upgrade is then missing from NixFence, but the hosts themselves keep their state.
