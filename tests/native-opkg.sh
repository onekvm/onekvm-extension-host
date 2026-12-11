#!/bin/sh
set -eu

components=$1
shift
libraries=
for lib in opkg libarchive libsolv gpgme libassuan libgpg-error zlib bzip2 xz zstd openssl lz4 acl libxml2 nettle libb2; do
    libraries="${libraries:+$libraries:}$components/$lib-native/usr/lib"
done
export LD_LIBRARY_PATH="$libraries"
exec /lib64/ld-linux-x86-64.so.2 "$components/opkg-native/usr/bin/opkg" "$@"
