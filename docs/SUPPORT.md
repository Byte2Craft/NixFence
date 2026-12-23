# Support matrix

NixFence is a beta. "Tested" means that the automated tests pass on every pull request; it is not a production guarantee.

## Managed hosts

| System | Release | Enrollment | Automated tests |
| --- | --- | --- | --- |
| Rocky Linux | 9, 10 | allowed | container and full VM |
| AlmaLinux | 9, 10 | allowed | container and full VM |
| Red Hat Enterprise Linux | 9, 10 | allowed | none; expected to work because Rocky and AlmaLinux are built to match it |
| Anything else | | refused | |

The tests use the latest minor release on x86_64. Other architectures are not tested. A host needs systemd, sshd, a running firewalld, sudo and `semanage`. The VM tests run with SELinux enforcing and include a power loss during a confirmation.

## Control plane

- The published image is built for `linux/amd64` and runs with Docker Compose as described in the [quick start](QUICKSTART.md).
- One instance uses one SQLite database. Do not run two instances on the same data volume.
- The panel is checked by hand in a Chromium browser. Other browsers are not tested.

## Releases

Only the latest release gets fixes. Upgrades from the published releases listed in the `upgrade` job of [`ci.yml`](../.github/workflows/ci.yml) are tested on every pull request.
