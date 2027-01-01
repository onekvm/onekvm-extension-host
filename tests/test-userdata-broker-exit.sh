#!/bin/sh
# Run inside a disposable QEMU guest with an idle F2FS loop device in auto mode.
set -eu

host=/usr/bin/onekvm-extension-host
mode() {
    awk '$5 == "/mnt/storage" && $(NF-2) == "f2fs" && $(NF-1) ~ /^\/dev\/loop[0-9]+$/ {
        split($NF, options, ","); print options[1]
    }' /proc/self/mountinfo
}

[ "$(uname -m)" = x86_64 ] && [ "$(mode)" = ro ] &&
    [ "$(cat /mnt/storage/onekvm/userdata-write-policy)" = auto ] || exit 77

if [ "${1:-kill}" = retry ]; then
    # Keep the inventory unavailable through the first reconciliation.
    # Remove only our marker, without opening a second write window.
    transactions=/data/pkg-state/extensions/transactions
    mkdir -p "$transactions"
    marker=$(mktemp -d "$transactions/probe.XXXXXX")
    trap 'rmdir "$marker"' EXIT
    if "$host" storage-with-write /usr/bin/true; then
        echo "An unresolved transaction was ignored" >&2
        exit 1
    fi
    unit=onekvm-userdata-reconcile.service
    for tick in $(seq 1 100); do
        [ "$(systemctl show -p SubState --value "$unit")" != auto-restart ] || break
        sleep 0.1
    done
    [ "$(systemctl show -p SubState --value "$unit")" = auto-restart ] || exit 1
    [ "$(mode)" = rw ] || exit 1
    rmdir "$marker"
    trap - EXIT
    for tick in $(seq 1 150); do
        [ "$(mode)" != ro ] || exit 0
        sleep 0.1
    done
    echo "Userdata remained writable after the transaction cleared" >&2
    exit 1
fi

work=$(mktemp -d /run/onekvm-broker-test.XXXXXX)
trap 'touch "$work/release"; wait; rm -rf "$work"' EXIT
if [ "${1:-kill}" = merged ]; then
    # Hold the first completion between its initial drain and inventory
    # check. The second broker will then exit during the same systemd job.
    manager=/run/onekvm/extension-manager.lock
    exec 9>>"$manager"
    flock -x -w 10 9
    "$host" storage-with-write /usr/bin/true 9>&-
    waiting=false
    for tick in $(seq 1 100); do
        pid=$(systemctl show -p MainPID --value onekvm-userdata-reconcile.service)
        for fd in /proc/"$pid"/fd/*; do
            if [ "$(readlink "$fd")" = "$manager" ]; then
                waiting=true
                break 2
            fi
        done
        sleep 0.1
    done
    [ "$waiting" = true ] || exit 1
fi
"$host" storage-with-write /bin/sh -ec '
    touch "$1/ready"
    while [ ! -e "$1/release" ]; do sleep 0.1; done
' sh "$work" &
writer=$!
for tick in $(seq 1 100); do
    [ ! -e "$work/ready" ] || break
    sleep 0.1
done
[ -e "$work/ready" ] && [ "$(mode)" = rw ] || exit 1

# Only stop the instance that systemd associated with this test client.
unit=$(systemctl list-units --no-legend --no-pager --plain --state=running 'onekvm-userdata-write@*' |
    awk -v id="(PID $writer/UID " 'index($0, id) { print $1 }')
[ -n "$unit" ]
case "${1:-kill}" in
    kill) systemctl kill --signal=KILL "$unit" ;;
    stop) systemctl stop "$unit" ;;
    merged)
        systemctl stop "$unit"
        flock -u 9
        ;;
    *) exit 2 ;;
esac
sleep 2
kill -0 "$writer"
[ "$(mode)" = rw ]
touch "$work/release"
if wait "$writer"; then
    echo "The client unexpectedly acknowledged a dead broker" >&2
    exit 1
fi
if systemctl is-failed --quiet "$unit"; then
    systemctl reset-failed "$unit"
fi
for tick in $(seq 1 100); do
    [ "$(mode)" != ro ] || exit 0
    sleep 0.1
done
echo "Userdata remained writable after the last writer exited" >&2
exit 1
