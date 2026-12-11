//! Extension transactions must not replace packages supplied by the system image.
//! The immutable image baseline is authoritative, including shared libraries. New
//! optional runtimes remain installable; installed extensions remain updateable.

use std::collections::BTreeSet;
use std::{fs, os::unix::fs::symlink, path::Path};

use crate::{control::parse_control, privileged_runtime};

const OLED_DBUS_POLICY: &str = "onekvm-extension-nanokvm-oled-dbus";
const BASELINE: &str = "/usr/share/onekvm/opkg-baseline/status";
pub(crate) const INFO: &str = "/var/lib/opkg/info";
pub(crate) const STATUS: &str = "/var/lib/opkg/status";
pub const UPDATE_HINT: &str = "System-image packages cannot be changed by plugin installation; update the signed sqfs system image if newer system dependencies are required";

fn protected_packages(status: &str) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    let mut installed = 0;
    for stanza in status.split("\n\n").filter(|part| !part.trim().is_empty()) {
        let fields = parse_control(stanza.as_bytes())
            .map_err(|error| format!("invalid system-image package baseline: {error}"))?;
        if !fields.get("Status").is_some_and(|status| {
            matches!(status.split_whitespace().last(), Some("installed" | "unpacked"))
        })
        {
            continue;
        }
        let name = fields
            .get("Package")
            .ok_or("system-image baseline is missing a package name")?;
        installed += 1;
        if !name.starts_with("onekvm-extension-") || name == "onekvm-extension-host" {
            names.insert(name.clone());
        }
    }
    if installed == 0 {
        return Err("system-image package baseline is empty; update the sqfs system image".into());
    }
    // Also cover older images whose baseline predates one of these components.
    names.extend(
        [
            "onekvm-core",
            "onekvm-cli",
            "onekvm-ui",
            "onekvm-extension-host",
            "onekvm-plugin-manager",
            OLED_DBUS_POLICY,
        ]
        .map(str::to_owned),
    );
    Ok(names)
}

fn installed_package(status: &str, name: &str) -> bool {
    status.split("\n\n").filter_map(|stanza| parse_control(stanza.as_bytes()).ok()).any(|fields| {
        fields.get("Package").is_some_and(|package| package == name)
            && fields.get("Status").is_some_and(|value| value.split_whitespace().last() == Some("installed"))
    })
}

pub(crate) fn read_install_status(path: &Path) -> Result<String, String> {
    let status = fs::read_to_string(path).map_err(|error| format!("read opkg status: {error}"))?;
    if status.trim().is_empty() {
        return Err("opkg status is empty; repair the package database before installing extensions".into());
    }
    for stanza in status.split("\n\n").filter(|part| !part.trim().is_empty()) {
        let fields = parse_control(stanza.as_bytes())
            .map_err(|error| format!("invalid opkg status: {error}"))?;
        let name = fields.get("Package").ok_or("opkg status is missing a package name")?;
        let state = fields.get("Status").ok_or("opkg status is missing a package state")?;
        let state: Vec<_> = state.split_whitespace().collect();
        match state.as_slice() {
            [_, _, "installed"] | ["deinstall" | "purge" | "unknown", _, "not-installed" | "config-files"] => {}
            ["install", _, "not-installed"] => {
                return Err(format!("opkg has a pending install record for {name}; repair the package database before installing extensions"));
            }
            [_, _, state] => {
                return Err(format!("opkg package {name} is {state}; finish configuring the system packages before installing extensions"));
            }
            _ => return Err(format!("opkg status for {name} is invalid")),
        }
    }
    Ok(status)
}

/// Keep the solver's installed package inventory, but give download-only its
/// own writable database. An offline root also suppresses target postinsts.
pub(crate) fn prepare_download_root(root: &Path, status: &str) -> Result<(), String> {
    let database = root.join(STATUS.trim_start_matches('/'));
    crate::sys::atomic_write(&database, status.as_bytes(), 0o600)?;
    let info = root.join("var/lib/opkg/info");
    fs::create_dir_all(&info).map_err(|e| e.to_string())?;
    // opkg loads file lists before solving even in download-only mode. The
    // precheck needs the inventory for dependency resolution, without scripts
    // or file lists from the live installation.
    for name in status.lines().filter_map(|line| line.strip_prefix("Package: ")) {
        if name.is_empty() || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'.' | b'-')
        }) {
            return Err(format!("invalid package name in opkg status: {name:?}"));
        }
        fs::File::create(info.join(format!("{name}.list"))).map_err(|e| e.to_string())?;
    }
    for path in [crate::paths::OPKG_CONF_DIR, crate::paths::OPKG_LISTS, "/run/onekvm/opkg-gpg"] {
        let link = root.join(path.trim_start_matches('/'));
        fs::create_dir_all(link.parent().expect("absolute opkg path")).map_err(|e| e.to_string())?;
        symlink(path, link).map_err(|e| format!("share opkg configuration at {path}: {e}"))?;
    }
    Ok(())
}

fn image_packages() -> Result<BTreeSet<String>, String> {
    let status = fs::read_to_string(BASELINE)
        .map_err(|error| format!("read system-image package baseline: {error}; {UPDATE_HINT}"))?;
    protected_packages(&status)
}

pub fn validate_local_packages<'a>(names: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let protected = image_packages()?;
    for name in names {
        if protected.contains(name) {
            return Err(format!(
                "local package {name} belongs to the system image; {UPDATE_HINT}"
            ));
        }
    }
    Ok(())
}

pub(crate) fn reject_installed_scripts(info: &Path, package: &str) -> Result<(), String> {
    for script in ["preinst", "postinst", "prerm", "postrm"] {
        match fs::symlink_metadata(info.join(format!("{package}.{script}"))) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(format!("installed extension package {package} has a maintenance script; remove the legacy package before continuing")),
        }
    }
    Ok(())
}

fn checked_payloads(
    files: Vec<std::path::PathBuf>,
    protected: &BTreeSet<String>,
) -> Result<std::collections::BTreeMap<String, (String, std::path::PathBuf)>, String> {
    let mut packages = std::collections::BTreeMap::<String, (String, std::path::PathBuf)>::new();
    for path in files {
        let fields = crate::ipk::read_package_control(&path)?;
        let name = &fields["Package"];
        if protected.contains(name) {
            return Err(format!(
                "dependency {name} belongs to the system image; {UPDATE_HINT}"
            ));
        }
        crate::kernel_identity::check_current_package(&fields)?;
        let version = &fields["Version"];
        if let Some((previous, _)) = packages.get(name) {
            if previous != version || privileged_runtime::hash(&packages[name].1)? != privileged_runtime::hash(&path)? {
                return Err(format!("conflicting downloaded versions of {name}"));
            }
        } else {
            packages.insert(name.clone(), (version.clone(), path));
        }
    }
    if packages.is_empty() {
        return Err("no downloaded extension packages".into());
    }
    Ok(packages)
}

/// Freeze the downloaded transaction: validate every payload, then install with
/// no software sources configured. Keep original signed indexes untouched;
/// libsolv's --add-exclude alone is overridable by a hard dependency.
pub struct InstallPlan {
    pub arguments: Vec<String>,
    pub runtime: Option<privileged_runtime::Runtime>,
}

pub fn offline_install_arguments(
    tmp: &std::path::Path,
    cache: &std::path::Path,
    local: &[std::path::PathBuf],
    reinstall: bool,
    info: &crate::ipk::PackageInfo,
    status: &str,
) -> Result<InstallPlan, String> {
    let mut files = local.to_vec();
    for entry in fs::read_dir(cache).map_err(|error| error.to_string())? {
        let path = entry.map_err(|error| error.to_string())?.path();
        if path.extension().is_some_and(|value| value == "ipk") {
            files.push(path);
        }
    }
    if info.dependencies.iter().any(|dep| dep.name == OLED_DBUS_POLICY) {
        let baseline = fs::read_to_string(BASELINE)
            .map_err(|error| format!("read system-image package baseline: {error}; {UPDATE_HINT}"))?;
        if !installed_package(&baseline, OLED_DBUS_POLICY) || !installed_package(status, OLED_DBUS_POLICY) {
            return Err(format!("OLED requires {OLED_DBUS_POLICY} from the system image; {UPDATE_HINT}"));
        }
    }
    let packages = checked_payloads(files, &image_packages()?)?;
    let mut runtime = None;
    let wants_runtime = info.manifest.privileged_runtime.is_some();
    let info_dir = Path::new(INFO);
    for (name, (_, path)) in &packages {
        if crate::paths::valid_package_name(name) {
            reject_installed_scripts(info_dir, name)?;
            if name != &info.name {
                crate::ipk::inspect_extension_control(path)?;
            }
        }
        let fields = crate::ipk::read_package_control(path)?;
        if privileged_runtime::is_candidate(&fields)
            && (!wants_runtime || name != privileged_runtime::PACKAGE)
        {
            return Err(privileged_runtime::RELEASE_FEED_REQUIRED.into());
        }
        for field in ["Provides", "Replaces", "Conflicts", "Pre-Depends"] {
            if fields.get(field).is_some_and(|value| value.split(|c: char| c.is_whitespace() || matches!(c, '|' | ',' | '('))
                .any(|name| name == privileged_runtime::PACKAGE))
            {
                return Err(format!("{name} cannot declare {field} for the privileged runtime"));
            }
        }
    }
    let wanted = packages.iter()
        .filter(|(name, (_, path))| wants_runtime || (*name != &info.name && !local.contains(path)))
        .map(|(_, (_, path))| privileged_runtime::hash(path))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if !wanted.is_empty() {
        let release = Path::new("/etc/opkg/gpg/release-feed-public.asc");
        let keys = [release, Path::new("/etc/opkg/gpg/feed-public.asc")];
        let signed = crate::feed_keys::signed_package_hashes(
            Path::new(crate::paths::OPKG_LISTS),
            if wants_runtime { &keys[..1] } else { &keys },
            &wanted,
        )?;
        if signed != wanted {
            return Err(if wants_runtime {
                privileged_runtime::RELEASE_FEED_REQUIRED
            } else {
                "extension support packages must come from an image-trusted OneKVM package feed"
            }.into());
        }
    }
    if wants_runtime {
        runtime = privileged_runtime::check_previous(
            status, info_dir, &privileged_runtime::Layout::default(),
        )?;
        if let Some((_, path)) = packages.get(privileged_runtime::PACKAGE) {
            runtime = Some(privileged_runtime::inspect(path)?);
        }
        if runtime.is_none() {
            return Err(format!("{} is missing from the release dependency transaction", privileged_runtime::PACKAGE));
        }
    }
    let empty = tmp.join("empty-lists");
    fs::create_dir_all(&empty).map_err(|error| error.to_string())?;
    let config = tmp.join("offline.conf");
    let mut conf = format!("dest root /\noption info_dir /var/lib/opkg/info\noption status_file /var/lib/opkg/status\noption lists_dir {}\noption cache_dir {}\n", empty.display(), cache.display());
    for line in String::from_utf8_lossy(&crate::sys::opkg_output(&["print-architecture"])?).lines()
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() == 3 && fields[0] == "arch" {
            conf.push_str(&format!("arch {} {}\n", fields[1], fields[2]));
        }
    }
    crate::sys::atomic_write(&config, conf.as_bytes(), 0o600)?;
    let mut arguments = vec!["--conf".into(), config.to_string_lossy().into_owned()];
    if reinstall {
        arguments.push("--force-reinstall".into());
    }
    arguments.push("install".into());
    arguments.extend(
        packages
            .into_values()
            .map(|(_, path)| path.to_string_lossy().into_owned()),
    );
    crate::install::log_install_message(
        "Verified optional dependencies; system-image packages are protected",
    );
    Ok(InstallPlan { arguments, runtime })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_libraries_and_host_are_protected_but_extensions_are_updateable() {
        let fixture = [
            "musl",
            "onekvm-extension-host",
            "onekvm-extension-ocr",
            "removed",
        ]
        .into_iter()
        .map(|name| {
            format!(
                "Package: {name}\nVersion: 1\nArchitecture: all\nStatus: {}\n\n",
                if name == "removed" {
                    "deinstall ok config-files"
                } else {
                    "install ok installed"
                }
            )
        })
        .collect::<String>();
        let names = protected_packages(&fixture).unwrap();
        assert!(names.contains("musl"));
        assert!(names.contains("onekvm-extension-host"));
        assert!(names.contains("onekvm-core"));
        assert!(names.contains(OLED_DBUS_POLICY));
        assert!(!names.contains("onekvm-extension-ocr"));
        assert!(!names.contains("removed"));
        assert!(!names.contains("tailscale"));
    }

    #[test]
    fn missing_or_invalid_baseline_fails_closed() {
        assert!(protected_packages("").is_err());
        assert!(protected_packages("not a control file").is_err());
        assert!(protected_packages("Status: install ok installed").is_err());
    }

    #[test]
    fn an_unpacked_system_package_or_pending_install_stops_before_download() {
        let root = std::env::temp_dir().join(format!("onekvm-opkg-dirty-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let status = root.join("status");
        let unpacked = "Package: libglib-2.0-0\nVersion: 1\nArchitecture: all\nStatus: install ok unpacked\n\n";
        let pending = "Package: onekvm-extension-rtsp\nVersion: 1\nArchitecture: all\nStatus: install prefer not-installed\n\n";
        for (original, error) in [
            (format!("{pending}{unpacked}"), "pending install record for onekvm-extension-rtsp"),
            (unpacked.into(), "libglib-2.0-0 is unpacked"),
        ] {
            fs::write(&status, &original).unwrap();
            assert!(read_install_status(&status).unwrap_err().contains(error));
            assert_eq!(fs::read_to_string(&status).unwrap(), original);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn download_database_is_a_copy_with_the_original_feed_paths() {
        let root = std::env::temp_dir().join(format!("onekvm-opkg-copy-{}", std::process::id()));
        let status = "Package: libglib-2.0-0\nStatus: install ok unpacked\n\n";
        prepare_download_root(&root, status).unwrap();
        assert_eq!(fs::read_to_string(root.join("var/lib/opkg/status")).unwrap(), status);
        assert_eq!(fs::read_link(root.join("etc/opkg")).unwrap(), Path::new(crate::paths::OPKG_CONF_DIR));
        assert_eq!(fs::read_link(root.join(crate::paths::OPKG_LISTS.trim_start_matches('/'))).unwrap(), Path::new(crate::paths::OPKG_LISTS));
        fs::remove_dir_all(root).unwrap();
    }

    fn fixture(
        root: &std::path::Path,
        file: &str,
        name: &str,
        version: &str,
    ) -> std::path::PathBuf {
        use std::io::Write;
        let control = format!("Package: {name}\nVersion: {version}\nArchitecture: all\n");
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (name, content) in [
            ("./control", control.as_bytes()),
            ("./postinst", b"#!/bin/sh\n".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            // OE emits ./control. Preserve it verbatim instead of letting the
            // tar builder normalize the path, to cover real package metadata.
            header.as_mut_bytes()[..100].fill(0);
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            header.set_cksum();
            archive.append(&header, content).unwrap();
        }
        let data = archive.into_inner().unwrap().finish().unwrap();
        let path = root.join(file);
        let mut output = fs::File::create(&path).unwrap();
        output.write_all(b"!<arch>\n").unwrap();
        write!(
            output,
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "control.tar.gz/",
            0,
            0,
            0,
            "100644",
            data.len()
        )
        .unwrap();
        output.write_all(&data).unwrap();
        if data.len() % 2 != 0 {
            output.write_all(b"\n").unwrap();
        }
        path
    }

    #[test]
    fn payload_metadata_blocks_disguised_system_packages_and_allows_optional_runtimes() {
        let root = std::env::temp_dir().join(format!("onekvm-policy-test-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let protected = BTreeSet::from(["onekvm-core".into()]);
        let runtime = fixture(&root, "runtime.ipk", "tailscale", "1");
        assert!(checked_payloads(vec![runtime.clone()], &protected).is_ok());
        let disguised = fixture(&root, "looks-like-a-plugin.ipk", "onekvm-core", "999");
        assert!(
            checked_payloads(vec![runtime.clone(), disguised], &protected)
                .unwrap_err()
                .contains(UPDATE_HINT)
        );
        let other = fixture(&root, "other.ipk", "tailscale", "2");
        assert!(checked_payloads(vec![runtime, other], &protected)
            .unwrap_err()
            .contains("conflicting"));
        let invalid = root.join("invalid.ipk");
        fs::write(&invalid, b"not an ipk").unwrap();
        assert!(checked_payloads(vec![invalid], &protected).is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
