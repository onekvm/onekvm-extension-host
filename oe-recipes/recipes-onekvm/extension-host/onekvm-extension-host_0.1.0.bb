SUMMARY = "OneKVM extension host, lifecycle policy, and manager CLI"
LICENSE = "GPL-3.0-only"
LIC_FILES_CHKSUM = "file://LICENSE;md5=1ebbd3e34237af26da5dc08a4e440464"
PR = "r41"
OPKGBUILDCMD = "opkg-build -Z gzip"

ONEKVM_TRUSTED_FEED_PREFIXES ?= ""
ONEKVM_FEED_MIRROR_ORIGINS ?= ""

ONEKVM_COMPONENT_GIT_URI ??= "git://github.com/onekvm/onekvm-extension-host.git;protocol=https;branch=main"
ONEKVM_COMPONENT_SRCREV ??= ""
SRC_URI = "${ONEKVM_COMPONENT_GIT_URI}"
SRCREV = "${ONEKVM_COMPONENT_SRCREV}"

require onekvm-extension-host-crates.inc

inherit cargo cargo-update-recipe-crates pkgconfig systemd useradd

DEPENDS += "systemd pkgconfig-native"

do_install() {
    # The container sandbox exposes this existing directory for .nspawn files.
    # Create it at package installation, before the read-only host service runs.
    install -d ${D}${sysconfdir}/systemd/nspawn
    install -Dm0755 \
        ${B}/target/${RUST_HOST_SYS}/${BUILD_DIR}/onekvm-extension-host \
        ${D}${bindir}/onekvm-extension-host
    ln -sf onekvm-extension-host ${D}${bindir}/onekvm-extension
    ln -sf onekvm-extension-host ${D}${bindir}/onekvm-extension-manager
    ln -sf onekvm-extension-host ${D}${bindir}/onekvm-plugin-manager
    install -m0755 ${S}/packaging/kvmfs ${D}${bindir}/kvmfs

    install -Dm0644 ${S}/packaging/onekvm-extension-host.service \
        ${D}${systemd_system_unitdir}/onekvm-extension-host.service
    install -Dm0644 ${S}/packaging/onekvm-plugin-update.service \
        ${D}${systemd_system_unitdir}/onekvm-plugin-update.service
    install -m0644 ${S}/packaging/onekvm-extension-image@.service \
        ${S}/packaging/onekvm-extension-image-check@.service ${D}${systemd_system_unitdir}/
    install -Dm0644 ${S}/packaging/onekvm-extension-job@.service \
        ${D}${systemd_system_unitdir}/onekvm-extension-job@.service
    install -m0644 ${S}/packaging/onekvm-userdata-* ${D}${systemd_system_unitdir}/
    install -Dm0644 ${S}/packaging/30-onekvm-container-write.conf \
        ${D}${systemd_system_unitdir}/systemd-nspawn@.service.d/30-onekvm-container-write.conf
    install -d ${D}${systemd_system_unitdir}/onekvm.target.wants
    ln -s ../onekvm-userdata-write.socket ${D}${systemd_system_unitdir}/onekvm.target.wants/onekvm-userdata-write.socket
    ln -s ../onekvm-userdata-extension-write.socket ${D}${systemd_system_unitdir}/onekvm.target.wants/onekvm-userdata-extension-write.socket
    install -d ${D}${systemd_system_unitdir}/onekvm-pre.target.requires
    ln -s ../onekvm-plugin-update.service \
        ${D}${systemd_system_unitdir}/onekvm-pre.target.requires/onekvm-plugin-update.service
    install -d ${D}${datadir}/onekvm
    printf '1\n' >${D}${datadir}/onekvm/userdata-write-protocol
    if [ -f ${S}/src/network_policy.rs ]; then
        printf '1\n' >${D}${datadir}/onekvm/extension-network-policy-v1
    fi
    printf '1\n' >${D}${datadir}/onekvm/plugin-update-version
    install -Dm0644 ${S}/packaging/30-onekvm-extension-group.conf \
        ${D}${systemd_system_unitdir}/onekvm.service.d/30-onekvm-extension-group.conf
    install -Dm0644 ${S}/packaging/system-onekvm.slice \
        ${D}${systemd_system_unitdir}/system-onekvm.slice
    install -Dm0644 ${S}/packaging/system-onekvm-extensions.slice \
        ${D}${systemd_system_unitdir}/system-onekvm-extensions.slice
    install -Dm0644 ${S}/packaging/org.onekvm.ExtensionHost1.conf \
        ${D}${datadir}/dbus-1/system.d/org.onekvm.ExtensionHost1.conf
    install -Dm0644 ${S}/packaging/org.onekvm.ExtensionHost1.service \
        ${D}${datadir}/dbus-1/system-services/org.onekvm.ExtensionHost1.service

    install -Dm0644 ${S}/docs/extension-controller-v1.md \
        ${D}${docdir}/onekvm/extension-controller-v1.md
    install -Dm0644 ${S}/docs/extension-command-method-v1.md \
        ${D}${docdir}/onekvm/extension-command-method-v1.md
    install -Dm0644 ${S}/docs/extension-storage-write-v1.md \
        ${D}${docdir}/onekvm/extension-storage-write-v1.md
    install -Dm0644 ${S}/docs/extension-points.md \
        ${D}${docdir}/onekvm/extension-points.md
    install -Dm0644 ${S}/docs/extension-logging-v1.md \
        ${D}${docdir}/onekvm/extension-logging-v1.md
    install -Dm0644 ${S}/docs/extension-toolbox-v1.md \
        ${D}${docdir}/onekvm/extension-toolbox-v1.md
    install -Dm0644 ${S}/docs/extension-runtime-image-v1.md \
        ${D}${docdir}/onekvm/extension-runtime-image-v1.md
    install -Dm0644 ${S}/docs/ipks-v1.md \
        ${D}${docdir}/onekvm/ipks-v1.md

    install -d ${D}${datadir}/onekvm/extension-compat
    install -m0644 ${S}/packaging/onekvm-token ${D}${datadir}/onekvm/extension-compat/onekvm-token
    if [ -n "${ONEKVM_TRUSTED_FEED_PREFIXES}" ]; then
        : >${D}${datadir}/onekvm/trusted-feed-prefixes
        for prefix in ${ONEKVM_TRUSTED_FEED_PREFIXES}; do
            printf '%s\n' "$prefix" >>${D}${datadir}/onekvm/trusted-feed-prefixes
        done
        chmod 0644 ${D}${datadir}/onekvm/trusted-feed-prefixes
    else
        install -m0644 ${S}/packaging/trusted-feed-prefixes \
            ${D}${datadir}/onekvm/trusted-feed-prefixes
    fi
    : >${D}${datadir}/onekvm/feed-mirrors
    for origin in ${ONEKVM_FEED_MIRROR_ORIGINS}; do
        printf '%s\n' "$origin" >>${D}${datadir}/onekvm/feed-mirrors
    done
    chmod 0644 ${D}${datadir}/onekvm/feed-mirrors
}

SYSTEMD_SERVICE:${PN} = "onekvm-extension-host.service"
SYSTEMD_AUTO_ENABLE:${PN} = "disable"

# Ship the drop-in with the binary that implements its command. Older
# component sources must continue using the original systemd unit.
do_install:append:onekvm-nanokvm() {
    if [ -f ${S}/packaging/60-onekvm-random-seed.conf ]; then
        install -Dm0644 ${S}/packaging/60-onekvm-random-seed.conf \
            ${D}${systemd_system_unitdir}/systemd-random-seed.service.d/60-onekvm-random-seed.conf
    fi
}
FILES:${PN}:append:onekvm-nanokvm = " ${systemd_system_unitdir}/systemd-random-seed.service.d/60-onekvm-random-seed.conf"

RDEPENDS:${PN} += "opkg systemd gnupg-gpg onekvm-feed-key wget openssl-bin erofs-utils-dump util-linux-flock"
RPROVIDES:${PN} += "onekvm-plugin-manager"
RPROVIDES:${PN} += "onekvm-extension-runtime-image"
RDEPENDS:${PN} += "shadow"
RPROVIDES:${PN} += "onekvm-extension-dedicated-account"
RPROVIDES:${PN} += "onekvm-extension-dedicated-ipc"
RPROVIDES:${PN} += "onekvm-extension-storage-continuous-write"
RPROVIDES:${PN} += "onekvm-extension-storage-transaction-write"
RPROVIDES:${PN} += "onekvm-extension-storage-runtime-write"
RPROVIDES:${PN} += "onekvm-extension-graceful-stop"
RREPLACES:${PN} += "onekvm-plugin-manager"
RCONFLICTS:${PN} += "onekvm-plugin-manager"

FILES:${PN} += "\
    ${systemd_system_unitdir}/onekvm-plugin-update.service \
    ${systemd_system_unitdir}/onekvm-extension-image@.service \
    ${systemd_system_unitdir}/onekvm-extension-image-check@.service \
    ${systemd_system_unitdir}/onekvm-extension-job@.service \
    ${systemd_system_unitdir}/onekvm-pre.target.requires \
    ${systemd_system_unitdir}/onekvm-userdata-* \
    ${systemd_system_unitdir}/systemd-nspawn@.service.d/30-onekvm-container-write.conf \
    ${systemd_system_unitdir}/onekvm.target.wants/onekvm-userdata-* \
    ${datadir}/onekvm \
    ${datadir}/dbus-1/system.d/org.onekvm.ExtensionHost1.conf \
    ${datadir}/dbus-1/system-services/org.onekvm.ExtensionHost1.service \
    ${docdir}/onekvm \
    ${systemd_system_unitdir}/system-onekvm.slice \
    ${systemd_system_unitdir}/system-onekvm-extensions.slice \
    ${systemd_system_unitdir}/onekvm.service.d/30-onekvm-extension-group.conf \
"

USERADD_PACKAGES = "${PN}"
USERADD_PARAM:${PN} = "--system --home /nonexistent --no-create-home --shell /sbin/nologin onekvm-extension"

GROUPADD_PARAM:${PN} = "--system onekvm-crypto"
