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

Use a command method's `writes_userdata` flag for saves performed within an
invoked command. Declare `storage-continuous-write` when the enabled extension
needs continuous writes. The OE extension class adds the unversioned
`onekvm-extension-storage-continuous-write` package dependency.

The approved permission remains with the installation. In automatic mode the
host keeps userdata writable from before startup until the extension is
successfully disabled, including final saves and service shutdown. Stopping
an individual service leaves its extension enabled and retains write access.
When the last enabled holder and the last short write lease end, the host
syncs userdata and remounts it read-only.
