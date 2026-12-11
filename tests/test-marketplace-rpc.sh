#!/bin/sh
# Exercise the native host dispatcher on a private D-Bus connection.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
probe=$(mktemp -d)
trap 'rm -rf "$probe"' EXIT HUP INT TERM
${CC:-cc} -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections \
    "$repo/tests/marketplace-rpc.c" "$repo/native/bus.c" $(pkg-config --cflags --libs libsystemd) \
    -o "$probe/marketplace-rpc"
dbus-run-session -- "$probe/marketplace-rpc"
