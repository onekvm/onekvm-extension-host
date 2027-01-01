# Extension lifecycle and recovery

Extensions register contributions in their own active manifest. Consumers never
maintain a list of contributor IDs or run contributor-specific registration
hooks. Registration follows the enabled state; stopping a service can leave its
management UI available.

Starting a managed entrypoint service also turns on its writable boolean
`service_enabled` setting and enables the extension. This uses the normal
settings validation and port checks, preserving saved credentials and other
settings. Controller-managed services and services with an explicit systemd unit
retain their existing action handlers; read-only settings are not rewritten.

All state changes publish the atomic generic change token
`/run/onekvm/contributions-generation`. After successful startup recovery
under the manager lock, the host creates the token if missing, even on a
boot without state changes. A restart preserves an existing token. If recovery
is deferred or initialization fails, Core retains its short cache lifetime
while the token is absent. Consumers subscribe to the parent
directory with inotify before initial
discovery, so first creation and atomic replacement are observed. Reconcile on
startup, watcher reattachment and queue overflow; periodic discovery is not
required. Observe service lifecycle notifications when discovery depends on
runtime readiness.
Resolved entries include `generation`, an extension lifecycle revision. It
changes with enable/disable and active-version changes, including a quick
disable/enable between consumer refreshes. Settings updates keep that revision.
Consumers must distinguish failed discovery from a successful empty registry.

Preinstalled plugins declare `default_enabled` in their manifest. The host
initializes that state only for a supported device with no saved plugin state;
an explicit user disable survives subsequent boots and upgrades. Environment
packages stay available without a resident enabled runtime. Compatibility
declarations must include every machine on which a plugin is preinstalled.

At startup and on `restore`, a saved active version whose manifest is absent is
replaced with the latest installed version, preserving settings and enabled
intent. A still-installed selection is retained. Invalid or unreadable manifests
do not trigger fallback; missing payloads with no installed replacement remain
unresolved. This also repairs disabled plugins without starting them.

Catalog snapshots include live enabled and service readiness state. Core checks
the generic contribution token before reusing its snapshot, including when the
host initializes defaults after Core's initial catalog warmup. Runtime snapshots
use lifecycle and systemd service notifications for invalidation (Core: up to
one hour; CLI disk cache: two seconds). If Core cannot watch service changes,
it falls back to a five-second on-demand lifetime. This does not add background
polling. In-flight queries retain their
original mutation revision, so a concurrent invalidation is not lost.

## Upgrade and activation transactions

The privileged package-manager host and its package jobs must be able to write
the files that signed packages and runtime dependencies ship in `/etc`, `/usr`
and `/var`, such as `/etc/openvpn/client` or `/etc/ppp`. opkg only warns when
one of those directories is read-only and still reports a successful install.
`ProtectSystem=strict` stays enabled with these directories explicitly
writable; individual extension services keep their own read-only system mounts.
Controller health checks must validate required runtime executables as well as
settings. A missing runtime returns configuration exit status 78 from the
service, which suppresses automatic restart until the installation is repaired.

Before stopping a plugin, the manager records the original configuration and
enabled state in `/data/pkg-state/extensions/transactions/<id>/journal.json`.
After quiescing its processes, it snapshots all installed versions, plugin data,
and its own package records. The snapshot is durable before opkg can replace
files. Same-version reinstalls use the same transaction.

The new version is committed after installed-manifest validation, successful
activation, a resident-process check, and the declared bounded `exec`
healthcheck. Health checks run through the plugin sandbox, not as arbitrary root
commands. A disabled plugin is installed without starting it.

For a plugin with a standalone entrypoint, the effective `service_enabled`
setting can keep the service off while the plugin is enabled. In that case
the manager still runs the configured health check, skips the process check,
and reports the service as stopped. Controllers, privileged runtimes and
external service units retain their usual startup checks.

New installations can pass `enable_after_install` to the marketplace method, or
`--enable-after-install=true|false` to the install CLI commands. The web installer
defaults this choice to enabled for regular plugins. An explicit false installs
without starting the plugin or reserving its runtime memory budget. Omitting the
option retains the manifest's existing default policy. Updates and reinstalling
an installed plugin preserve saved enabled intent. A fresh install after removal
honors the new choice; environment packages have no enabled runtime.

On failure, the manager stops the new runtime and restores the previous payload,
plugin data (including failed configuration/database migrations), package
records, active version and enabled state. Snapshot I/O is delegated to the
root-only host when Core's CLI child lacks filesystem access capabilities.
The rollback removes packages first installed by the failed transaction if no
remaining installed package requires them. If opkg cannot complete removal,
recovery logs the package and reason and keeps the support ledger for retry.
Each opkg invocation updates the live package database. The host stops
starting removals after a 30-second cleanup budget and waits for any running
removal and its package scripts to finish.
If a support package script hangs, state-changing D-Bus and FFI requests return
Busy. CLI package transactions wait for the lock. If a CLI install needs to
refresh package feeds first, the refresh step returns Busy if the lock is held.
After the script exits or an administrator restarts the device, the next
install or uninstall resumes pending support cleanup.
Payload recovery errors are returned with the retained snapshot location. A
durable commit marker prevents cleanup failures from rolling back a healthy
upgrade.
The host recovers interrupted transactions in the background while serving
requests. While the manager lock is busy, it waits 30 seconds between attempts
without using the retry budget. Other failures are retried after 1, 2, 4, 8, 16
and 30 seconds. If all seven attempts fail, it logs the failure and stops
automatic recovery. A later transaction or host restart can try again. An
incomplete pre-install snapshot only restores the original state.
The Core HTTP bridge gives package mutations a five-minute deadline so sandbox
health checks and rollback can finish on slower devices. Older Core versions
may return an earlier HTTP timeout; the durable journal remains recoverable.

Core runs package mutations (install, remove, purge, feed refresh, `activate`,
`restore` and the `update-*` steps except `update-status`) as
`onekvm-extension-job@<id>.service`. Core writes
`/run/onekvm/extension-jobs/<id>.json` (`{"args": [...], "stdin": <staged
upload or null>}`), starts the unit and reads `<id>.result`
(`{"ok", "stdout", "error"}`). The job runs in the host's sandbox, is charged to
its own cgroup and is not bound to `onekvm.service`: it finishes when Core
restarts or the HTTP request is dropped. A host restarted with Core defers
startup recovery while a job holds the manager lock. Concurrent state-changing
D-Bus calls return `org.onekvm.ExtensionHost1.Error.Busy`. Callers can retry
them after the package operation finishes. Package lifecycle callbacks and
the marketplace's installation progress query remain available.

A saved enabled state can outlive its installed payload, for example when
settings are restored after a full system installation. Disabling that missing
extension still stops its named runtime units and removes runtime authorization.
Recovery preserves settings and enabled intent, but skips restarting an absent
manifest so the pending transaction does not block reinstallation of any plugin.
Malformed manifests and filesystem errors other than absence still fail recovery
and retain the snapshot. A successful reinstall activates the new payload using
the saved settings and enabled state.

The transaction covers the plugin and its private userspace packages. Shared
platform dependencies and kernel packages retain their own opkg records and
are not downgraded by plugin rollback; platform rollback belongs to the system
update mechanism. A plugin health check cannot certify external network access
or every device-specific feature.

System-update preflight accepts the generated optional-module `depmod` scripts,
including the variant that refreshes each installed kernel release. Other
maintenance commands remain rejected. An empty module group is accepted only
after its kernel release and magic match the target and every advertised module
is already present in the authenticated target image. This supports groups such
as AES when their drivers become built in, without treating a missing driver as
available.

## Removal

`remove` stops and disables the extension and removes its package, retaining
configuration and plugin data. `purge` additionally deletes configuration,
plugin data, runtime data and remaining installed versions. Consumers retire
removed sessions and clean their own derived resources; stable layout IDs may
be retained as user preferences. Screen-specific behavior is documented in
`onekvm-screen-display/docs/extension-points.md`.

## Acceptance

Run `cargo test --locked`. Build the isolated probe resources with
`sh tests/build-lifecycle-probe.sh`, then build
`onekvm-extension-lifecycle-probe` using OE/kas. Build a second package with
`PV:pn-onekvm-extension-lifecycle-probe = "2.0.0"` and
`LIFECYCLE_PROBE_FAIL_HEALTH:pn-onekvm-extension-lifecycle-probe = "1"` in a
temporary `.oe/` configuration. Neither package is part of the product image.

After reading the device document, run
`sh tests/test-lifecycle-device.sh root@device healthy.ipk unhealthy.ipk`.
It verifies install/reinstall, a failed upgrade with data rollback, registry
enable/disable, data-retaining removal and purge, then removes the fixture.
Its screen bundle includes previously unknown Chinese title glyphs and an icon
for independent screen-host acceptance without rebuilding the host.

## Same-kernel system updates

For an identical kernel release and kernel magic, the first target-slot boot
also restores installed plugins' optional package records and dependency closure.
The source slot's build and magic must match the prepared update; target-image
packages take precedence and incompatible dependency versions are rejected.
Optional modules are copied from that source slot's matching `updates` tree,
with package identity and vermagic checked before registration. Package scripts
are not run. Records are published after payload validation, so retrying an
interrupted copy does not duplicate installed records. This also handles older
Web upload clients that leave same-kernel updates in the `prepared` phase.
Direct RAUC upgrades can seed the target slot with only its image package
records. Shared payloads without an installed record in that slot stay inactive
and are omitted from the installed list. This applies to both release and debug
IPKs. A prepared update can restore package records with their original file
lists when the payload and kernel match. If only dependency metadata survives
in an older prepared update, its dependency closure can be restored, but the
plugin needs to be reinstalled to regain package ownership in the active slot.
`onekvm-extension remove <id>` can clean up inactive payloads as well. It clears
the selected version and stops and removes extension runtime state while keeping
settings, user data and the dedicated account as with a regular removal.

Extension enable flags, settings and data are preserved without modification.
If optional payload validation fails on this identical-kernel path, the update
plan records the failure while allowing other extensions to start. Kernel-change
installation failures still block startup as before.

## Helper idle waits

Helpers with a persistent controller wait for D-Bus work without a periodic
idle wakeup. Command-only helpers retain their 60-second idle lease and wait
for its actual remaining duration; each request renews the lease. Managed
process supervision and explicit systemd stop remain independent of this wait.

## System update diagnostics

RAUC extraction errors retain their full stderr after a concise summary and a
stable code: `update_payload_corrupted`, `update_signature_invalid`, or
`update_extract_failed`. Payload corruption takes precedence over successful
signature messages in the same log. The web interface localizes the summary
and keeps the original diagnostic in expandable technical details. Missing
target kernel metadata is a blocked preflight condition, not an installable
package; the package upload action is hidden until a valid plan is prepared.

## Per-update firmware signer trust

Manual update sources and uploads offer an unchecked, nonpersistent option to
accept firmware signed outside the built-in trust store. The authenticated
request uses `X-OneKVM-Allow-Untrusted: true`; absent or false retains normal
trust verification. Official online updates always retain built-in trust.

The helper bounds and parses the signed RAUC SquashFS trailer, extracts its
embedded certificates with OpenSSL, and supplies them as a transaction-local
keyring. RAUC still verifies signature mathematics, payload integrity, bundle
format, image checksums and machine compatibility. Plain images renamed to
`.fwup`, invalid signatures and corrupted bundles are rejected. No unverified
payload is extracted or executed. Certificate validity and purpose checks stay
enabled. Trusting an unknown signer does not authorize incompatible hardware.

A prepared plan binds this choice to its firmware hash and signer-keyring hash.
The per-request RAUC `verification-keyring` option requires the matching RAUC
integration; unsupported daemons fail closed. RAUC checks the caller's bus UID
and rejects this override for non-root callers, even when its default bus
policy permits ordinary status and signed-install requests. The system keyring
and persistent trust configuration remain unchanged.
