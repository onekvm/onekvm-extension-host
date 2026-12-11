//! Extension transactions must not replace packages supplied by the system image.
//! The immutable image baseline is authoritative, including shared libraries. New
//! optional runtimes remain installable; installed extensions remain updateable.

use std::collections::{BTreeMap, BTreeSet};
use std::{fs, os::unix::fs::symlink, path::{Path, PathBuf}};

use crate::{control::parse_control, feed_keys::{PackageFeedKeys, ReleasePackages}, privileged_runtime};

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

pub(crate) fn installed_package(status: &str, name: &str) -> bool {
    package_states(status, name).any(|state| state == "installed")
}

pub(crate) fn package_states<'a>(status: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    status.split("\n\n").filter_map(move |stanza| {
        let package = stanza.lines().find_map(|line| line.strip_prefix("Package: "))?;
        if package.trim() != name {
            return None;
        }
        stanza.lines().find_map(|line| line.strip_prefix("Status: "))?.split_whitespace().last()
    })
}

pub(crate) fn extension_installed(id: &str) -> Result<bool, String> {
    extension_installed_at(Path::new(STATUS), id)
}

pub(crate) fn extension_installed_at(status: &Path, id: &str) -> Result<bool, String> {
    if !crate::paths::valid_id(id) {
        return Err(format!("invalid extension id {id:?}"));
    }
    let status = fs::read_to_string(status).map_err(|error| format!("read active opkg status: {error}"))?;
    Ok(installed_package(&status, &format!("onekvm-extension-{id}")))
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
    image_packages_at(Path::new(BASELINE))
}

fn image_packages_at(baseline: &Path) -> Result<BTreeSet<String>, String> {
    let status = fs::read_to_string(baseline)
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

pub(crate) type Payloads = BTreeMap<String, (String, PathBuf)>;

/// Opkg caches downloads under names derived from the source URL. Older
/// versions can truncate the suffix, so recognize those archives by magic.
pub(crate) fn cached_ipks(cache: &Path) -> Result<Vec<PathBuf>, String> {
    use std::io::Read;

    let mut files = Vec::new();
    for entry in fs::read_dir(cache).map_err(|err| format!("read opkg cache: {err}"))? {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if !fs::metadata(&path).map_err(|err| format!("inspect {}: {err}", path.display()))?.is_file() {
            continue;
        }
        if is_ipk_path(&path) {
            files.push(path);
            continue;
        }
        let mut file = fs::File::open(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
        let mut magic = [0; 8];
        match file.read_exact(&mut magic) {
            Ok(()) if &magic == b"!<arch>\n" => files.push(path),
            Ok(()) => (),
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => (),
            Err(err) => return Err(format!("read {}: {err}", path.display())),
        }
    }
    Ok(files)
}

fn is_ipk_path(path: &Path) -> bool {
    path.extension().is_some_and(|value| value == "ipk")
}

fn checked_payloads(
    files: Vec<PathBuf>,
    protected: &BTreeSet<String>,
) -> Result<Payloads, String> {
    let mut packages = Payloads::new();
    for path in files {
        let fields = crate::ipk::read_package_control(&path)
            .map_err(|err| format!("read cached package {}: {err}", path.display()))?;
        let name = &fields["Package"];
        // These names may later be passed back to opkg as exact remove targets.
        crate::ipk::validate_dep_name(name)?;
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

fn validate_downloaded_controls(
    packages: &Payloads,
    frontend: &str,
    wants_runtime: bool,
    info_dir: &Path,
) -> Result<(), String> {
    for (name, (_, path)) in packages {
        if crate::paths::valid_package_name(name) {
            reject_installed_scripts(info_dir, name)?;
            if name != frontend {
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
    Ok(())
}

pub(crate) enum DownloadAuthorization {
    Ordinary,
    Release(ReleasePackages),
}

pub(crate) fn authorize_downloads(
    packages: &Payloads,
    local: &[PathBuf],
    frontend: &str,
    wants_runtime: bool,
    lists: &Path,
    keys: &PackageFeedKeys<'_>,
) -> Result<DownloadAuthorization, String> {
    let wanted = packages.iter()
        .filter(|(name, (_, path))| wants_runtime || (*name != frontend && !local.contains(path)))
        .map(|(_, (_, path))| privileged_runtime::hash(path))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if wants_runtime {
        return keys.verify_release(lists, &wanted).map(DownloadAuthorization::Release);
    }
    if !wanted.is_empty() {
        keys.verify_image(lists, &wanted)?;
    }
    Ok(DownloadAuthorization::Ordinary)
}

/// Freeze the downloaded transaction: validate every payload, then install with
/// no software sources configured. Keep original signed indexes untouched;
/// libsolv's --add-exclude alone is overridable by a hard dependency.
pub struct InstallPlan {
    pub arguments: Vec<String>,
    pub runtime: Option<privileged_runtime::Runtime>,
    pub packages: BTreeSet<String>,
}

pub(crate) fn offline_config(config: &Path, lists: &Path, cache: &Path) -> Result<(), String> {
    let architectures = crate::sys::opkg_output(&["print-architecture"])?;
    offline_config_with_architectures(config, lists, cache, &String::from_utf8_lossy(&architectures))
}

pub(crate) fn offline_config_with_architectures(config: &Path, lists: &Path, cache: &Path, architectures: &str) -> Result<(), String> {
    write_offline_config(config, lists, cache, Path::new(INFO), Path::new(STATUS), architectures)
}

pub(crate) fn write_offline_config(
    config: &Path, lists: &Path, cache: &Path, info: &Path, status: &Path, architectures: &str,
) -> Result<(), String> {
    let mut conf = format!(
        "dest root /\noption info_dir {}\noption status_file {}\noption lists_dir {}\noption cache_dir {}\n",
        info.display(), status.display(), lists.display(), cache.display(),
    );
    for line in architectures.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() == 3 && fields[0] == "arch" {
            conf.push_str(&format!("arch {} {}\n", fields[1], fields[2]));
        }
    }
    crate::sys::atomic_write(config, conf.as_bytes(), 0o600)
}

pub fn offline_install_arguments(
    tmp: &Path,
    cache: &Path,
    local: &[PathBuf],
    reinstall: bool,
    info: &crate::ipk::PackageInfo,
    status: &str,
) -> Result<InstallPlan, String> {
    offline_install_arguments_at(
        tmp, cache, local, reinstall, info, status,
        Path::new(BASELINE),
        &InstallTrust {
            info: Path::new(INFO),
            lists: Path::new(crate::paths::OPKG_LISTS),
            keys: PackageFeedKeys::default(),
            runtime: privileged_runtime::Layout::default(),
        },
        offline_config,
    )
}

fn offline_install_arguments_at(
    tmp: &std::path::Path,
    cache: &std::path::Path,
    local: &[std::path::PathBuf],
    reinstall: bool,
    info: &crate::ipk::PackageInfo,
    status: &str,
    baseline: &Path,
    trust: &InstallTrust<'_>,
    configure: impl FnOnce(&Path, &Path, &Path) -> Result<(), String>,
) -> Result<InstallPlan, String> {
    let mut files = local.to_vec();
    files.extend(cached_ipks(cache)?);
    if info.dependencies.iter().any(|dep| dep.name == OLED_DBUS_POLICY) {
        let baseline = fs::read_to_string(baseline)
            .map_err(|error| format!("read system-image package baseline: {error}; {UPDATE_HINT}"))?;
        if !installed_package(&baseline, OLED_DBUS_POLICY) || !installed_package(status, OLED_DBUS_POLICY) {
            return Err(format!("OLED requires {OLED_DBUS_POLICY} from the system image; {UPDATE_HINT}"));
        }
    }
    let packages = checked_payloads(files, &image_packages_at(baseline)?)?;
    let runtime = verify_install_payloads(&packages, local, info, status, trust)?;
    let payload_arguments = offline_payload_arguments(tmp, &packages)?;
    let empty = tmp.join("empty-lists");
    fs::create_dir_all(&empty).map_err(|error| error.to_string())?;
    let config = tmp.join("offline.conf");
    configure(&config, &empty, cache)?;
    let mut arguments = vec!["--conf".into(), config.to_string_lossy().into_owned()];
    if reinstall {
        arguments.push("--force-reinstall".into());
    }
    arguments.push("install".into());
    arguments.extend(payload_arguments);
    crate::install::log_install_message(
        "Verified optional dependencies; system-image packages are protected",
    );
    Ok(InstallPlan { arguments, runtime, packages: packages.into_keys().collect() })
}

fn offline_payload_arguments(tmp: &Path, packages: &Payloads) -> Result<Vec<String>, String> {
    let staged = tmp.join("payloads");
    packages.values().enumerate().map(|(index, (_, path))| {
        if is_ipk_path(path) {
            return Ok(path.to_string_lossy().into_owned());
        }
        // Opkg treats an argument without a recognized suffix as a package
        // name. Link the already verified bytes under a short archive name.
        fs::create_dir_all(&staged).map_err(|err| err.to_string())?;
        let alias = staged.join(format!("{index}.ipk"));
        // file:// feeds may cache symlinks to packages on another filesystem.
        let source = path.canonicalize().map_err(|err| err.to_string())?;
        fs::hard_link(&source, &alias).or_else(|err| {
            if err.raw_os_error() == Some(libc::EXDEV) {
                fs::copy(&source, &alias).map(|_| ())
            } else {
                Err(err)
            }
        })
            .map_err(|err| format!("stage cached package {}: {err}", path.display()))?;
        Ok(alias.to_string_lossy().into_owned())
    }).collect()
}

pub(crate) struct InstallTrust<'a> {
    pub info: &'a Path,
    pub lists: &'a Path,
    pub keys: PackageFeedKeys<'a>,
    pub runtime: privileged_runtime::Layout,
}

pub(crate) fn verify_install_payloads(
    packages: &Payloads,
    local: &[PathBuf],
    info: &crate::ipk::PackageInfo,
    status: &str,
    trust: &InstallTrust<'_>,
) -> Result<Option<privileged_runtime::Runtime>, String> {
    let wants_runtime = info.manifest.privileged_runtime.is_some();
    validate_downloaded_controls(packages, &info.name, wants_runtime, trust.info)?;
    let authorization = authorize_downloads(
        packages, local, &info.name, wants_runtime, trust.lists, &trust.keys,
    )?;
    match (wants_runtime, authorization) {
        (false, DownloadAuthorization::Ordinary) => Ok(None),
        (true, DownloadAuthorization::Release(release)) => {
            let previous = privileged_runtime::check_previous(status, trust.info, &trust.runtime)?;
            match packages.get(privileged_runtime::PACKAGE) {
                Some((_, path)) => privileged_runtime::inspect_release(path, &release).map(Some),
                None => previous.map(Some).ok_or_else(|| {
                    format!("{} is missing from the release dependency transaction", privileged_runtime::PACKAGE)
                }),
            }
        }
        _ => Err(privileged_runtime::RELEASE_FEED_REQUIRED.into()),
    }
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
        fixture_with_control(root, file, name, version, "", Some("postinst"))
    }

    fn fixture_with_control(root: &Path, file: &str, name: &str, version: &str, extra: &str, script: Option<&str>) -> PathBuf {
        use std::io::Write;
        let control = format!("Package: {name}\nVersion: {version}\nArchitecture: all\n{extra}");
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let entries = std::iter::once(("./control", control.as_bytes())).chain(script.map(|name| (name, b"fixture\n".as_slice())));
        for (name, content) in entries {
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
    fn offline_install_arguments_requires_release_authorization_before_writing_config() {
        let root = std::env::temp_dir().join(format!("onekvm-offline-plan-{}", std::process::id()));
        let cache = root.join("cache");
        let tmp = root.join("tmp");
        let trust_dir = root.join("trust");
        let baseline = root.join("baseline");
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir(&trust_dir).unwrap();
        let status = "Package: musl\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n";
        fs::write(&baseline, status).unwrap();
        let trust = InstallTrust {
            info: &trust_dir,
            lists: &trust_dir,
            keys: PackageFeedKeys::fixture(&trust_dir, "unused"),
            runtime: privileged_runtime::Layout {
                payload: root.join("runtime-payload"),
                record: root.join("runtime-record"),
                state: root.join("runtime-state"),
                volatile: root.join("runtime-volatile"),
                units: root.join("runtime-units"),
            },
        };
        let frontend = "onekvm-extension-samba";
        let mut info = crate::ipk::PackageInfo {
            name: frontend.into(),
            version: "1".into(),
            architecture: "all".into(),
            dependencies: Vec::new(),
            manifest: crate::manifest::Manifest::default(),
            payload_bytes: 0,
            preview_icon_data_url: String::new(),
        };
        let frontend_ipk = fixture_with_control(&cache, "frontend.ipk", frontend, "1", "", None);
        let configured = std::cell::Cell::new(false);
        let configure = |config: &Path, lists: &Path, packages: &Path| {
            configured.set(true);
            assert_eq!(packages, cache);
            assert!(lists.is_dir());
            fs::write(config, "offline fixture").map_err(|err| err.to_string())
        };

        let runtime = privileged_runtime::PACKAGE;
        info.manifest.privileged_runtime = Some(runtime.into());
        info.dependencies = crate::ipk::parse_package_dependencies(runtime).unwrap();
        let runtime_ipk = fixture_with_control(
            &cache, "runtime.ipk", runtime, "1", "X-OneKVM-Privileged-Runtime: samba\n", None,
        );
        let result = offline_install_arguments_at(
            &tmp, &cache, &[], false, &info, status, &baseline, &trust, configure,
        );
        let Err(error) = result else { panic!("unsigned privileged cache produced an install plan") };
        assert_eq!(error, format!("image package public key {} is unavailable",
            trust_dir.join("release-feed-public.asc").display()));
        assert!(!configured.get());
        assert!(!tmp.exists());

        fs::remove_file(runtime_ipk).unwrap();
        info.manifest.privileged_runtime = None;
        info.dependencies.clear();
        let plan = offline_install_arguments_at(
            &tmp, &cache, &[], true, &info, status, &baseline, &trust, configure,
        ).unwrap();
        assert!(configured.get());
        assert_eq!(plan.packages, BTreeSet::from([frontend.into()]));
        assert_eq!(plan.arguments, ["--conf", tmp.join("offline.conf").to_str().unwrap(),
            "--force-reinstall", "install", frontend_ipk.to_str().unwrap()]);
        assert!(plan.runtime.is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn offline_plan_keeps_packages_with_long_truncated_cache_names() {
        let root = std::env::temp_dir().join(format!("onekvm-cache-long-{}", std::process::id()));
        let cache = root.join("cache");
        let tmp = root.join("tmp");
        let baseline = root.join("baseline");
        fs::create_dir_all(&cache).unwrap();
        let status = "Package: musl\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n";
        fs::write(&baseline, status).unwrap();
        let frontend = format!("onekvm-extension-{}", "long-package".repeat(5));
        let full = format!("{}_{frontend}_0.1.0-r0_onekvm_qemux86_64.ipk", "a".repeat(32));
        assert!(full.len() > 123);
        let cached = fixture_with_control(&cache, &full[..123], &frontend, "1", "", None);
        assert!(!is_ipk_path(&cached));
        fs::write(cache.join("index.asc"), b"fixture signature").unwrap();
        assert_eq!(cached_ipks(&cache).unwrap(), [cached.clone()]);
        let info = crate::ipk::PackageInfo {
            name: frontend.clone(),
            version: "1".into(),
            architecture: "all".into(),
            dependencies: Vec::new(),
            manifest: crate::manifest::Manifest::default(),
            payload_bytes: 0,
            preview_icon_data_url: String::new(),
        };
        let trust = InstallTrust {
            info: &root, lists: &root, keys: PackageFeedKeys::default(),
            runtime: privileged_runtime::Layout::default(),
        };
        let plan = offline_install_arguments_at(
            &tmp, &cache, &[], false, &info, status, &baseline, &trust,
            |_, _, _| Ok(()),
        ).unwrap();
        assert_eq!(plan.packages, [frontend].into());
        let alias = Path::new(plan.arguments.last().unwrap());
        assert_eq!(alias, tmp.join("payloads/0.ipk"));
        assert_eq!(fs::read(alias).unwrap(), fs::read(cached).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preinstall_checks_existing_hooks_downloaded_controls_and_runtime_substitution() {
        let root = std::env::temp_dir().join(format!("onekvm-policy-preflight-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let frontend = "onekvm-extension-samba";
        let dependency = "onekvm-extension-samba-support";
        let info = crate::ipk::PackageInfo {
            name: frontend.into(), version: "1".into(), architecture: "all".into(),
            dependencies: Vec::new(), manifest: crate::manifest::Manifest::default(),
            payload_bytes: 0, preview_icon_data_url: String::new(),
        };
        let trust = InstallTrust {
            info: &root, lists: &root, keys: PackageFeedKeys::default(),
            runtime: privileged_runtime::Layout::default(),
        };
        let check = |file| {
            let files = [file];
            let payloads = checked_payloads(files.to_vec(), &BTreeSet::new()).unwrap();
            verify_install_payloads(&payloads, &files, &info, "", &trust)
        };
        let good = fixture_with_control(&root, "good.ipk", dependency, "1", "", None);
        check(good.clone()).unwrap();
        for script in ["preinst", "postinst", "prerm", "postrm"] {
            let installed = root.join(format!("{dependency}.{script}"));
            fs::write(&installed, "fixture").unwrap();
            assert!(check(good.clone()).unwrap_err().contains("has a maintenance script"));
            fs::remove_file(installed).unwrap();
            let incoming = fixture_with_control(&root, "incoming.ipk", dependency, "1", "", Some(script));
            assert!(check(incoming).unwrap_err().contains("maintenance script"));
        }
        for field in ["Provides", "Replaces", "Conflicts", "Pre-Depends"] {
            let extra = format!("{field}: ordinary, {} (>= 1)\n", privileged_runtime::PACKAGE);
            let ipk = fixture_with_control(&root, "substitution.ipk", dependency, "1", &extra, None);
            assert!(check(ipk).unwrap_err().contains(&format!("cannot declare {field}")));
        }
        fs::remove_dir_all(root).unwrap();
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
