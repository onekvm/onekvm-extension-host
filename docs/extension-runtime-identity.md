# Dedicated extension runtime accounts

An API v2 extension can declare `"runtime_identity": "dedicated"` in its
manifest. Add `onekvm-extension-dedicated-account` to the IPK's dependencies.
The installed host provides this capability. A host without it cannot
satisfy the dependency. Omitting the declaration uses the shared account.

The host assigns a system user and private primary group to the extension ID.
They are reserved across upgrades, remove, purge, and reinstall. The same
identity applies to the entrypoint, controller, child services, command
methods, and health checks, including packages with a runtime image. The
existing permissions and broker capabilities still govern device and API
access. A command-only frontend can declare a separately packaged system
service. The declaration changes the command helpers' account. The packaged
unit sets its own identity and permissions.

Keep persistent state under `ONEKVM_EXTENSION_DATA`. Put local control
sockets under `ONEKVM_EXTENSION_SOCKET` and read host-generated settings
from `ONEKVM_EXTENSION_CONFIG/config.json`. On an identity change the host
stops the old runtime before transferring plugin-owned state and recreating
the settings view. File contents and the saved settings are preserved.
Paths outside these directories, mounted descendants, and files owned by
the host stay outside the transfer. Migration clears POSIX access and default
ACLs from transferred state. If a migration reports a multiply linked path,
remove its other links or replace the named path with an independent copy,
then retry.

To roll back to a release using the shared account, install or select that
release with a dedicated-account-capable host still installed. Activate it
with that host before downgrading the host itself. The host migrates the
data back to the shared account when it next prepares the rollback runtime.

Dedicated app-data and runtime configuration use the private group. The
privileged Samba frontend keeps ownership of its app-data directory and
uses mode `0710` with the root group there. Core can traverse to gateway
mounts even when userdata has no ACL support. Samba's runtime config and
frontend files keep their private group. For declared Unix routes, the socket
directory on `/run` grants the Core service access through a POSIX ACL. Route
sockets should use mode `0660`. The host removes its directory ACL when the last
Unix route is removed.
A dedicated extension with Unix routes or a separately packaged
systemd unit also depends on `onekvm-extension-dedicated-ipc`.
