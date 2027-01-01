# onekvm-extension-host

English | [简体中文](README.zh-CN.md)

A low-memory D-Bus process host for OneKVM extensions. The same binary is the
extension manager CLI: no arguments start `org.onekvm.ExtensionHost1`, while
`catalog` / `install` / `enable` run in-process. The CLI name is
`onekvm-extension` (symlink to this binary). Core calls
`/usr/bin/onekvm-extension-host`. `onekvm-extension-manager` remains as a
compatibility symlink.

Run `kvmfs` to see the storage policy and current access. In automatic mode,
storage is read-only when idle. Run `kvmfs rw` before editing files and
`kvmfs auto` when done. `kvmfs rw` stays in effect across reboots.
Use `kvmfs ro` to block writes and `kvmfs holders` to list enabled plugins
that require continuous write access.

`kvmfs --help` lists the commands. Output defaults to readable text in a
terminal and JSON in pipes and files. Use `kvmfs --json` for scripts or
`kvmfs --text` for readable output over SSH without a terminal.

Environment packages (`kind: environment`) are ready after installation. They
have no enable switch or resident service. Their declared kernel modules are
dependencies, not a preload list: Network settings loads only the modules needed
by configured interfaces. Upgrading an older network environment clears its
enabled state while preserving its settings; already loaded modules are left
alone. The host also skips preloading during startup and staged update restore.
When an interface is configured, Core requests a single allowlisted module via
the root-only `LoadNetworkModule(st)` D-Bus method (reserved revision is zero),
exposed by `onekvm-extension load-network-module <module>`. This keeps
`CAP_SYS_MODULE` out of Core. The boot-time CLI can load modules directly before
Core and the extension host start. Disabled VPN clients request no modules.

## Kernel compatibility

Kernel module packages must carry `X-OneKVM-Kernel-Release` and
`X-OneKVM-Kernel-Magic` matching the signed image's
`/usr/share/onekvm/kernel.json`. All downloaded and local dependencies are
checked before installation or stopping an existing extension. Firmware
preparation also compares magic, so a same-release kernel rebuild triggers
the module dependency checks. Legacy images without identity metadata cannot
install additional modules; target firmware must provide kernel metadata.

## Marketplace package sizes

Marketplace download sizes include the compatible package candidate and its
recursive `Pre-Depends`, `Depends`, and `Recommends`, matching the default opkg
installation policy. Version constraints, alternatives and virtual providers are
resolved against the configured architecture priorities. Shared packages are
counted once, and installed packages satisfying a requirement add no download
or storage cost. Required upgrades are included. Installed size uses the feed's
unpacked payload sizes; the plugin's own footprint remains visible when installed.
The cache tracks opkg status as well as feed and architecture configuration.

## Distribution feed mirrors

Only an actual host feed refresh (`onekvm-extension refresh` or a marketplace
refresh) selects a mirror. `/etc/opkg/onekvm-feed.conf` becomes an atomic symlink
to the image's default feed or a generated profile in `/data/pkg-state/opkg/feeds/`.
Native `opkg update` and package downloads use that same selected configuration;
they do not trigger selection themselves. Profiles stay outside `/etc/opkg/*.conf`.

The host first checks the default feed with an HTTPS GET of `Packages.asc`.
If unavailable, or if the signed update fails, it probes the configured mirrors
concurrently and tries them in response-time order. Each probe has a four-second
deadline. Selection preserves the product, system version, feed names and signature
checks. Failed updates restore the previous configuration; a healthy default is
preferred again on the next host refresh. Disabled or locally customized built-in
sources and third-party sources are not rewritten.

The image supplies mirror origins in `/usr/share/onekvm/feed-mirrors` and permits
them in `trusted-feed-prefixes`. OE sets `ONEKVM_FEED_MIRROR_ORIGINS` per release
channel. Preview uses `pkg-dev.sgp.onekvm.org` / `pkg-dev.tyo.onekvm.org`; stable
uses `pkg.sgp.onekvm.org` / `pkg.tyo.onekvm.org`. Endpoints not yet deployed fail
the probe and are skipped. No stable-to-preview fallback is performed.

## Build and test

```sh
cargo build --release --locked
cargo test --locked
sh tests/test-marketplace-rpc.sh
```

The package cleanup tests require OE's native opkg and discover its x86-64
sysroot in the workspace. For a build outside the workspace, set
`ONEKVM_OPKG_NATIVE_SYSROOT_COMPONENTS` to the
`tmp/sysroots-components/x86_64` directory. Run the cleanup tests alone with
`cargo test --locked real_opkg -- --nocapture`, or explicitly skip them with
`ONEKVM_SKIP_REAL_OPKG=1`.

The component-owned OpenEmbedded recipe lives in `oe-recipes`.
It also installs the systemd and D-Bus policy files. The old
`onekvm-plugin-manager` package is replaced and provided for upgrade
compatibility; its command name remains a symlink to this Rust binary.

## Configuration payloads

`configure <id>` reads a complete JSON request from stdin. Screen media is
passed through without a file size or duration quota, so base64 payloads are
not truncated by the extension host. Plugin settings schemas still validate
the fields and formats they declare.

System plugins may expose an explicit `dbus.methods` map from public method
names to D-Bus members. The generic `invoke` CLI forwards only declared methods,
using a JSON string request and response. It does not permit arbitrary members.

## Direct methods and dynamic directories

The `detail <id>` command (also exposed through Core's `GET /api/extensions/{id}`)
includes declared `permissions` and `kernel_modules`. `package_dependencies`
contains the owning installed package's direct `Depends` entries, preserving
version constraints; it is `null` when package metadata is unavailable or belongs
to a different active plugin version, and an empty array when no dependencies
are declared. Plugin payloads persist across A/B OS slot switches. A plugin needs
an installed package record in the current slot to appear in the installed list
or start. Use `onekvm-extension remove <id>` to clean up a leftover payload
after a direct RAUC upgrade, or reinstall the package for the new slot. Removal
keeps settings, user data and the dedicated account. If the current slot has no
matching version metadata, dependencies are read from another slot's record only
when its extension version matches the active plugin. Validated
records are retained per package and extension version under
`/data/pkg-state/extensions`, so subsequent OS updates preserve the dependency
information. The current slot takes precedence, including records with no
dependencies. For available plugins the entries
come from the feed's package metadata. System plugin package ownership is resolved
from the opkg file list for its registration.

An API v2 manifest may declare `methods` as an array. A method can provide a
package-relative `command` and typed `args`; arguments marked `"secret": true`
must be strings and are validated from the JSON request without being appended
to the process argument list. The complete request is provided to the command
on standard input. A command-only extension does not need a resident
entrypoint or health check. Command methods may also be combined with a
legacy `entrypoint` daemon; do not declare `controller` at the same time.

The privileged D-Bus host loads manifest `kernel_modules` during enable and
reconcile, including for command-only environment plugins. The manager CLI
never loads modules itself, so callers such as Core need no `CAP_SYS_MODULE`.

An enabled extension can publish runtime-created directories by atomically
writing `$ONEKVM_EXTENSION_DATA/directories-output.json`:

```json
{
  "directories": [{
    "id": "gateway-0011223344556677",
    "name": "Lab NAS",
    "kind": "virtual-media",
    "role": "gateway",
    "path": "gateways/gateway-0011223344556677",
    "location": "data",
    "writable": false
  }]
}
```

Dynamic entries are merged with the manifest's static `directories`. They are
visible only while the extension is enabled, must use safe relative paths and
`location: "data"`, may not repeat a static ID, and are limited to 32 entries
and a 64 KiB output file. Use an atomic rename so catalog readers never observe
partially written JSON. The optional `name` is the user-facing directory label
(up to 255 UTF-8 bytes, without control characters); `id` remains the stable identity.

## Extension runtime images

Large sandboxed extensions can opt in to a read-only runtime image using the
normal signed package workflow. See [Extension runtime images](docs/extension-runtime-image-v1.md).

## Local extension identity

Host-managed extensions can opt in to a private Linux runtime account. See
[Dedicated extension runtime accounts](docs/extension-runtime-identity.md).

Core verifies extension connections using Unix `SO_PEERCRED` and the systemd
service cgroup. The host registers the exact service unit and manifest
capabilities in `/run/onekvm/extension-auth/<id>.json`. It no longer generates
bearer tokens or uses `LoadCredential`, so starting an extension does not add a
credential mount. Service sandboxing retains `ProtectControlGroups=yes`.

Older binaries receive `CREDENTIALS_DIRECTORY=/usr/share/onekvm/extension-compat`
with a shared public all-zero `onekvm-token` placeholder. This is an ordinary
file, not an authorization credential. New SDK clients only need their extension
ID. Upgrade matching Core/host packages and the Unix-relay cloud extension
together.

## Socket activation

Entrypoint extensions with `network` permission can declare:

```json
{
  "socket_activation": {
    "address_setting": "listen_address",
    "port_setting": "port"
  }
}
```

The named settings must be a numeric IPv4/IPv6 address string and an integer
TCP port (1–65535). The host starts `onekvm-extension-<id>.socket` with
`Accept=no` and defines the matching sandboxed service as an auxiliary
transient unit. It prepares configuration and Core authorization before
listening. The socket and service follow Core's lifetime; disable, upgrade,
and configuration changes stop the listener before the service. An active
listener counts as a ready extension in the catalog even while its process
is absent. Controllers and `settings_reload: "watch"` cannot be combined
with this declaration.

The executable must consume `LISTEN_PID`/`LISTEN_FDS` (one listener at fd 3)
and should exit successfully after its own idle timeout. The host preserves
`Restart=on-failure`; successful idle exit returns activation to systemd.
No extension code needs permission to create systemd units.

## License

GPL-3.0-only. See [LICENSE](LICENSE).

Lifecycle transaction, recovery, generic contribution notifications and device
acceptance are described in [extension-lifecycle.md](docs/extension-lifecycle.md).

A proposed developer workflow for staged-directory sync, resource refresh and
restoring the installed plugin is documented in
[extension-developer-mode.md](docs/extension-developer-mode.md) (Chinese).
This is a design draft; developer-mode commands and APIs are not implemented.

Extension installs (feed downloads and local IPK/IPKS uploads) protect non-extension
packages from `/usr/share/onekvm/opkg-baseline/status`, plus Core, CLI, UI and the
extension host. The installed versions can satisfy dependencies, but extension
transactions cannot replace image packages or shared libraries. Optional runtimes
outside the image and extension packages can still be installed or updated. A
missing/invalid baseline fails closed; newer system dependencies require a signed
system update. Dependencies are downloaded using the original signed
indexes and package checksum validation, then every selected payload is checked
against the image baseline. Installation uses only those local files with no
software sources configured, so the solver cannot introduce other system
candidates. Local uploads containing image packages are rejected. Explicit system
updates use the target image's separate offline installation path. The system update
precheck reads the target root from SquashFS or EROFS images (`unsquashfs` or
`dump.erofs`); the RAUC bundle around it is always SquashFS.

Download prechecks use a disposable copy of the installed package inventory
with the same feeds. Finish configuring system packages and repair any pending
opkg records before installing extensions.

Rollback removes newly installed support packages that no installed package
still requires. A support package already installed before the transaction
keeps any upgrade opkg applied during the failed installation.

Uninstall removes extension-installed support packages once their last
installed consumer is gone. The host keeps tracking a shared package until
then. Each cleanup checks the active package database and the installed
package's version, architecture, install time, automatic-install marker
and opkg file list identity.
Upgraded, reinstalled and manually adopted packages are retained. Older
name-only records and packages left by an interruption before opkg's result
was recorded are also retained.

If support cleanup fails after uninstall or rollback, the host logs it and
keeps the remaining work for a later install or uninstall, including packages
marked for removal by a failed package script. Cleanup removes consumers before
their dependencies. After 30 seconds it lets the current opkg removal finish
and defers further removals to the next install or uninstall. An extension
package operation may have to wait for a slow package script to finish.
If a support package script hangs, state-changing D-Bus and FFI requests return
Busy. CLI package transactions wait for the lock. If a CLI install needs to
refresh package feeds first, the refresh step returns Busy if the lock is held.
After the script exits or an administrator restarts the device, the next
install or uninstall resumes pending support cleanup.
Startup recovery retries interrupted extension transactions while the host
serves requests.

Run direct opkg commands before or after extension install, uninstall, or
recovery. Direct opkg commands bypass the extension manager lock and can
change packages between the host's last identity check and the removal.

## Native browser views

Settings pages and toolbox items accept `renderer: "web-component"` for native
JavaScript and Lit elements. Their resource paths, method permissions and
settings schema retain the existing extension contracts. The acceptance fixture
is in `tests/fixtures/web-component-probe`; run `tests/build-web-component-probe.sh`
and build `onekvm-extension-web-component-probe` with the distro Make entrypoint.

## Console load hooks

Extensions may declare `console: {entrypoint: "web/console.js"}`. Catalogs expose
this declaration so the UI can run `onLoad` on console entry and display its
browser-code risk in plugin details. The host validates the safe JS path; the OE
class verifies the packaged resource. See the UI console hook v1 contract.

Native provider registrations default to protected system components. Setting
`system: false` allows the plugin manager and CLI to enable/disable the registered
unit. Disable persists a systemd mask and stops the unit, so dependency and D-Bus
activation cannot restart it. Enable removes that mask and starts the unit.
Native packages publish `removable: false`; disabling does not permit uninstalling
system-image packages. An optional absolute argv `settings_command` reads settings
as JSON on stdout, or accepts a complete settings object on stdin to update them
without starting the disabled service. Existing D-Bus settings remain the path
for running providers.

## Installed network opt-outs

`/etc/onekvm/network-policy.json` (v1) can disable `extensions`. The host then
rejects feed refreshes and online installs. Local IPK/IPKS installation remains
available but does not download dependencies: provide complete local payloads.
Missing policy preserves existing behavior; unreadable, malformed, oversized,
unknown-version or unknown-feature policy refuses network operations. This does
not disable network access inside already installed extensions. The image-level
Internet firewall controls their public traffic separately.

## Package transactions

The signed image records its opkg baseline. Plugin operations cannot replace
those system packages. The host resolves dependencies in an isolated opkg
database and checks the downloaded packages before installing offline. Repair
any pending records or unpacked packages before installing another extension.

## Privileged extension runtimes

Samba declares `privileged_runtime: "onekvm-samba-runtime"` in its dedicated-account
frontend and depends on that package in IPK metadata. Install Samba from a feed
whose index is signed by the OneKVM release public key provisioned at
`/etc/opkg/gpg/release-feed-public.asc`. Local IPK and IPKS uploads, development
keys and custom marketplace keys cannot authorize privileged runtimes.

The host checks the release signature and package digests before accepting the
transaction. It pins the release primary fingerprint independently of the build
and marketplace keys. Release signing authorizes the contents of the systemd,
sysusers and tmpfiles declarations. The host checks that the runtime contains
only the allowed root-owned files at their fixed paths and modes, with no
maintenance scripts, special mode bits or links. It matches sysusers and
tmpfiles against the exact permitted group and directory declarations. For
systemd it checks the two filenames and file digests. The release review covers
unit directives such as ExecStart, User and CapabilityBoundingSet. The host
applies the fixed group declaration with Shadow's `groupadd` and the fixed
directory declarations with `systemd-tmpfiles`. An administrator's systemd mask
remains in force during install and removal.

Disabling Samba stops both units and releases gateway mounts. Removing it also
deletes its manager payload, generated units and private Samba databases and
credentials. Unix identities keep their IDs. Files in shared folders and
independently installed system support packages are preserved. The host reports
payload drift during removal and replaces its unit definitions with inert
ones before stopping them.

For a legacy scripted Samba runtime, run
`opkg remove onekvm-extension-samba onekvm-samba-runtime` as root, then install
Samba again. This manual removal runs the old package's removal scripts once.
