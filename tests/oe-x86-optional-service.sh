#!/usr/bin/env bash
# Exercise both the manager CLI and the D-Bus service from the same IPK.
# RustDesk stays idle throughout the test. No streaming client is needed.
set -euo pipefail
: "${ONEKVM_PREBUILT_IPK_DIR:?The prebuilt x86 guest and its metadata are required}"
# shellcheck source=/dev/null
source "$ONEKVM_DISTRO_DIR/scripts/x86/qemu-lib.sh"

MACHINE=onekvm-qemux86-64
export MACHINE DEPLOY_DIR="$DEPLOY_DIR_IMAGE"
prefix="$DEPLOY_DIR_IMAGE/onekvm-image-$MACHINE.rootfs"
mkdir -p "$ONEKVM_TEST_RESULTS_DIR"
results_dir=$(mktemp -d "$ONEKVM_TEST_RESULTS_DIR/optional-service-XXXXXX")
disk="$results_dir/test.qcow2"
work=$(mktemp -d)
feed="$work/feed"
feed_pid=
stage=packages
cleanup() {
    local rc=$?
    set +e
    if (( rc != 0 )); then
        echo "FAIL $stage" | tee "$results_dir/summary.txt"
    fi
    cleanup_test
    if [[ -n "$feed_pid" ]]; then
        kill "$feed_pid"
        wait "$feed_pid"
    fi
    rm -rf -- "$work" "$disk"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Fail on ambiguous builds instead of picking an arbitrary package version.
shopt -s nullglob
built="$KAS_BUILD_DIR/tmp/deploy/ipk"
hosts=("$built"/*/onekvm-extension-host_*.ipk)
plugins=("$built"/*/onekvm-extension-rustdesk_*.ipk)
metadata=("$ONEKVM_PREBUILT_IPK_DIR"/*/onekvm-feed-metadata_*.ipk)
if (( ${#hosts[@]} != 1 || ${#plugins[@]} != 1 || ${#metadata[@]} != 1 )); then
    echo "Expected one extension host, RustDesk and feed metadata IPK" >&2
    exit 1
fi
ar p "${hosts[0]}" data.tar.gz |
    tar -xzO --wildcards '*/bin/onekvm-extension-host' >"$work/manager"
test -s "$work/manager"
chmod 0755 "$work/manager"
sha256sum "$work/manager" "${plugins[0]}" >"$results_dir/inputs.sha256"
mkdir "$feed"
cp "${plugins[0]}" "$feed/rustdesk.ipk"
cp "${metadata[0]}" "$feed/metadata.ipk"
make_opkg_index "$feed"
sign_test_feed "$feed"
python3 -m http.server 18082 --bind 127.0.0.1 --directory "$feed" >"$results_dir/feed.log" 2>&1 &
feed_pid=$!

stage=boot
prepare_test_image "$prefix.wic.qcow2" "$disk"
start_qemu "$disk" "$prefix.qemuboot.conf" "$results_dir/qemu.log"
wait_for_healthy_slot
kill -0 "$feed_pid"
install_test_feed_trust

# The prebuilt image may predate the manager's D-Bus methods. Bind only
# inside this disposable guest, then verify the running host before installing.
stage=host
copy_to_guest /run/manager "$work/manager"
guest 'set -eu
    mount --bind /run/manager /usr/bin/onekvm-extension-host
    unit=onekvm-extension-host.service
    systemctl restart "$unit"
    pid=$(systemctl show -p MainPID --value "$unit")
    test "$pid" -gt 1
    sha256sum "/proc/$pid/exe"' >"$results_dir/host.sha256"
if [[ $(cut -d " " -f 1 "$results_dir/host.sha256") != $(sha256sum "$work/manager" | cut -d " " -f 1) ]]; then
    echo "The running extension host does not match the candidate IPK" >&2
    exit 1
fi

stage=install
guest 'set -eu
    grep -qx "option check_signature 1" /etc/opkg/opkg.conf
    trusted=/usr/share/onekvm/trusted-feed-prefixes
    url=http://10.0.2.2:18082
    cat "$trusted" >/run/test-prefixes
    echo "$url" >>/run/test-prefixes
    mount --bind /run/test-prefixes "$trusted"
    printf "src/gz onekvm-metadata %s\nsrc/gz onekvm-extensions %s\n" "$url" "$url" >/etc/opkg/onekvm-feed.conf
    rm -f /data/pkg-state/opkg/lists/* /run/onekvm/opkg-update.json
    /run/manager install onekvm-extension-rustdesk --enable-after-install=true
    /run/manager validate rustdesk
    /run/manager health rustdesk' 2>&1 | tee "$results_dir/install.log"

stage=status
guest '/run/manager status rustdesk' | tee "$results_dir/status.json" |
    python3 -c 'import json, sys
s = json.load(sys.stdin)
if not (s["active_version"] and s["enabled"] is True and s["running"] is False):
    sys.exit("Expected RustDesk enabled with the service stopped")'
stage=remove
guest 'set -eu
    /run/manager disable rustdesk
    /run/manager remove onekvm-extension-rustdesk
    /run/manager purge rustdesk
    test ! -e /data/onekvm/apps/rustdesk'
stop_qemu
echo "PASS enabled plugin with stopped service" | tee "$results_dir/summary.txt"
