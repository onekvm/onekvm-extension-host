# Extension userdata write transactions

Declare `manifest_version: 2`, `api_version: 2`, and the
`storage-transaction-write` permission for short saves performed by the
running extension. Add an unversioned IPK dependency on
`onekvm-extension-storage-transaction-write`. The OE extension class adds it
automatically. Older hosts reject the v2 declaration and lack the package
capability. Existing manifests continue to work.

Connect to the Unix stream socket `/run/onekvm/extension-userdata-write.sock`
from the enabled extension's daemon or helper. The host identifies the peer's
systemd service and checks its selected installed manifest and current
authorization. File access follows the extension's existing sandbox.

1. Send one ASCII byte `W`. Read an entire line and proceed after `ok\n`.
2. Save the files under `$ONEKVM_EXTENSION_DATA` and close writable file
   descriptors. Use atomic replacement for files that must survive interruption.
3. Call `shutdown(SHUT_WR)` on the socket and read the final `ok\n`.

The write window expires 15 seconds after the grant. A closed connection or
peer process exit releases it immediately. A connection error, unexpected
response, EOF before a reply, or timeout reports failure. On systems using
automatic storage policy, the last writer releases the shared lease and
storage returns to read-only when there are no continuous write holders.
Explicit writable policy and platforms without automatic storage use the same
handshake.

For example, a paired-client database update connects, sends `W`, reads
`ok\n`, replaces `$ONEKVM_EXTENSION_DATA/paired-clients.json`, closes the
files, shuts down the write half of the socket, and reads `ok\n`.

Extensions with this permission may set `"settings_output": "runtime"`.
Publish transient settings with atomic replacement at
`$ONEKVM_EXTENSION_SETTINGS_OUTPUT`, which points to
`$ONEKVM_EXTENSION_SOCKET/settings-output.json`. This single-link regular file
may contain up to 64 KiB of JSON with schema-validated read-only settings.

A Container image transfer runs in the managed extension service for its
entire lifetime. Its worker uses `R` in place of `W` with the same grant and
release handshake. `R` also requires `container-admin`. The lease ends when the
worker finishes or exits, without the short transaction's 15-second timeout.

Use a method's `writes_userdata` flag for short saves performed within an
invoked command or controller method. Declare `storage-continuous-write` when the enabled extension
needs continuous writes. The OE extension class adds the unversioned
`onekvm-extension-storage-continuous-write` package dependency.

The approved permission remains with the installation. In automatic mode the
host keeps userdata writable from before startup until the extension is
successfully disabled, including final saves and service shutdown. Stopping
an individual service leaves its extension enabled and retains write access.
When the last enabled holder and the last short write lease end, the host
syncs userdata and remounts it read-only.

System services that write userdata only while running can depend on a named
`onekvm-userdata-runtime@.service` instance. The package capability is
`onekvm-extension-storage-runtime-write`. Add both `BindsTo=` and `After=` from
the writing unit to its lease instance. systemd waits for the lease before
starting the writer and stops the lease after the last dependent unit stops.
Use a distinct instance for each independent writer. Set these dependencies
only for services that write userdata. On NanoKVM, `kvmfs ro` rejects new write
requests, and requires current writers to stop before the mode can be selected.
