//! Host-managed system services from a release-signed optional package.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ipk, manifest::Manifest, paths, sys};

pub const OWNER: &str = "samba";
pub const PACKAGE: &str = "onekvm-samba-runtime";
pub const RELEASE_FEED_REQUIRED: &str =
    "Samba privileged runtime requires installation from the OneKVM release-signed package feed";
const TYPE_FIELD: &str = "X-OneKVM-Privileged-Runtime";
const PREFIX: &str = "data/onekvm/privileged-runtimes/onekvm-samba-runtime";
pub const MANAGER: &str = "onekvm-samba-manager.service";
pub const SMBD: &str = "onekvm-samba-smbd.service";
const SYSUSERS: &str = "sysusers.d/onekvm-samba.conf";
const TMPFILES: &str = "tmpfiles.d/onekvm-samba.conf";
const FILES: [(&str, u32); 5] = [
    ("bin/onekvm-samba-manager", 0o755),
    ("systemd/onekvm-samba-manager.service", 0o644),
    ("systemd/onekvm-samba-smbd.service", 0o644),
    (SYSUSERS, 0o644),
    (TMPFILES, 0o644),
];
const SYSUSERS_RULE: &str = "g onekvm-samba -";
const TMPFILES_RULES: [&str; 2] = [
    "d /data/onekvm/samba 0700 root root -",
    "d /run/onekvm/samba 0750 root onekvm-extension -",
];

#[derive(Clone)]
pub struct Layout {
    pub payload: PathBuf,
    pub record: PathBuf,
    pub state: PathBuf,
    pub(crate) volatile: PathBuf,
    pub(crate) units: PathBuf,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            payload: Path::new("/").join(PREFIX),
            record: Path::new(paths::EXTENSION_PACKAGE_METADATA)
                .join("samba-privileged-runtime.json"),
            state: "/data/onekvm/samba".into(),
            volatile: "/run/onekvm/samba".into(),
            units: paths::RUNTIME_UNIT_ROOT.into(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Runtime {
    version: String,
    files: BTreeMap<String, String>,
}

pub fn validate_manifest(manifest: &Manifest) -> Result<(), String> {
    if let Some(package) = &manifest.privileged_runtime {
        if manifest.id != OWNER
            || package != PACKAGE
            || manifest.runtime_identity != Some(crate::runtime_identity::Declaration::Dedicated)
            || !manifest
                .services
                .iter()
                .any(|service| service.unit == MANAGER)
            || !manifest.methods.has_commands()
        {
            return Err("unsupported privileged runtime declaration".into());
        }
    }
    Ok(())
}

pub fn validate_dependency(
    manifest: &Manifest,
    dependencies: &[ipk::PackageDependency],
) -> Result<(), String> {
    let has_runtime = dependencies.iter().any(|dep| dep.name == PACKAGE);
    if has_runtime != manifest.privileged_runtime.is_some() {
        return Err(format!("privileged runtime {PACKAGE} must be declared in both the frontend manifest and Depends"));
    }
    Ok(())
}

pub fn require_release_feed(manifest: &Manifest) -> Result<(), String> {
    if manifest.privileged_runtime.is_some() {
        return Err(RELEASE_FEED_REQUIRED.into());
    }
    Ok(())
}

pub fn is_candidate(fields: &BTreeMap<String, String>) -> bool {
    fields.get("Package").is_some_and(|name| name == PACKAGE) || fields.contains_key(TYPE_FIELD)
}

const LEGACY_REMOVAL: &str = "Legacy Samba runtime is present. As root, run `opkg remove onekvm-extension-samba onekvm-samba-runtime`, then install Samba again. This manual removal runs the old package's removal scripts once.";

fn previous_record(status: &str, info: &Path, layout: &Layout) -> Result<Option<Runtime>, String> {
    let installed = package_present(status);
    crate::package_policy::reject_installed_scripts(info, PACKAGE)
        .map_err(|_| LEGACY_REMOVAL.to_string())?;
    if installed {
        return read_record(layout).map(Some).map_err(|_| {
            format!("Samba runtime has no valid authentication record. {LEGACY_REMOVAL}")
        });
    }
    if layout.record.exists() || layout.payload.exists() {
        return Err("Samba privileged runtime files have no active opkg record. Run `onekvm-extension remove samba`, then install Samba again.".into());
    }
    Ok(None)
}

pub(crate) fn package_present(status: &str) -> bool {
    crate::package_policy::package_states(status, PACKAGE)
        .any(|state| !matches!(state, "not-installed" | "config-files"))
}

/// Refuse a damaged installation before replacing or starting its payload.
pub fn check_previous(
    status: &str,
    info: &Path,
    layout: &Layout,
) -> Result<Option<Runtime>, String> {
    let previous = previous_record(status, info, layout)?;
    if let Some(runtime) = &previous {
        verify_files(layout, runtime)?;
    } else {
        check_package_directories(layout)?;
    }
    Ok(previous)
}

pub struct Removal {
    pub drift: Option<String>,
}

pub fn check_removal(
    status: &str,
    info: &Path,
    layout: &Layout,
) -> Result<Option<Removal>, String> {
    let orphan = !package_present(status) && [ &layout.record, &layout.payload, &layout.state, &layout.volatile ]
        .iter().any(|path| fs::symlink_metadata(path).is_ok());
    let runtime = if orphan {
        crate::package_policy::reject_installed_scripts(info, PACKAGE)
            .map_err(|_| LEGACY_REMOVAL.to_string())?;
        None
    } else {
        let Some(runtime) = previous_record(status, info, layout)? else { return Ok(None) };
        Some(runtime)
    };
    // A shared parent outside the runtime payload must be safe even when
    // one of the package's own paths has changed type or content.
    let parent = layout
        .payload
        .parent()
        .ok_or("missing privileged runtime parent")?;
    check_directory(parent)?;
    let Some(runtime) = runtime else {
        return Ok(Some(Removal { drift: Some("privileged runtime has no active opkg record".into()) }));
    };
    let drift = verify_files(layout, &runtime)
        .and_then(|()| {
            for unit in [MANAGER, SMBD] {
                let path = layout.units.join(unit);
                match fs::symlink_metadata(&path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Ok(_) if is_mask(&path) => continue,
                    Ok(_)
                        if crate::feed_keys::root_owned_source(&path)
                            && runtime.files.get(&format!("systemd/{unit}"))
                                == Some(&hash(&path)?) => {}
                    _ => {
                        return Err(format!(
                            "generated unit {unit} differs from the release package"
                        ))
                    }
                }
            }
            Ok(())
        })
        .err();
    Ok(Some(Removal { drift }))
}

pub fn quarantine_units(
    layout: &Layout,
    run: impl Fn(&str, &[String]) -> Result<(), String>,
) -> Result<(), String> {
    // Reload host-written definitions before stopping services. Previously
    // loaded unit directives (including stop hooks) must not invoke drifted files.
    for unit in [MANAGER, SMBD] {
        remove_owned_path(&layout.units.join(format!("{unit}.d")))?;
        let path = layout.units.join(unit);
        if is_mask(&path) {
            continue;
        }
        remove_owned_path(&path)?;
        sys::atomic_write(&path, b"[Service]\nExecStart=/bin/false\n", 0o644)?;
    }
    run("/bin/systemctl", &["daemon-reload".into()])
}

fn read_record(layout: &Layout) -> Result<Runtime, String> {
    if !crate::feed_keys::root_owned_source(&layout.record) {
        return Err("Samba privileged runtime has no authenticated installation record".into());
    }
    serde_json::from_reader(File::open(&layout.record).map_err(|err| err.to_string())?)
        .map_err(|err| format!("read Samba privileged runtime record: {err}"))
}

pub fn inspect_release(
    path: &Path,
    release: &crate::feed_keys::ReleasePackages,
) -> Result<Runtime, String> {
    if !release.covers(&hash(path)?) {
        return Err(RELEASE_FEED_REQUIRED.into());
    }
    inspect(path)
}

fn inspect(path: &Path) -> Result<Runtime, String> {
    let members = ipk::read_ar(path.to_str().ok_or("invalid privileged runtime path")?)?;
    if members.get("debian-binary").map(Vec::as_slice) != Some(b"2.0\n") {
        return Err("unsupported privileged runtime IPK format".into());
    }
    let control = members
        .get("control.tar.gz")
        .ok_or("privileged runtime IPK has no gzip control archive")?;
    // The strict extension control parser rejects all four maintenance hooks.
    let fields = ipk::inspect_control(control)?;
    if fields["Package"] != PACKAGE || fields.get(TYPE_FIELD).map(String::as_str) != Some(OWNER) {
        return Err(format!(
            "privileged runtime must be {PACKAGE} with {TYPE_FIELD}: {OWNER}"
        ));
    }
    for key in [
        "Provides",
        "Replaces",
        "Conflicts",
        "Pre-Depends",
        "Essential",
    ] {
        if fields.get(key).is_some_and(|value| !value.is_empty()) {
            return Err(format!("privileged runtime cannot declare {key}"));
        }
    }
    let mut control_archive = tar::Archive::new(GzDecoder::new(control.as_slice()));
    let mut control_seen = false;
    for entry in control_archive.entries().map_err(|err| err.to_string())? {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path().map_err(|err| err.to_string())?;
        match path.to_str().map(|path| path.trim_start_matches("./")) {
            Some("" | ".") if entry.header().entry_type().is_dir() => {}
            Some("control") if entry.header().entry_type().is_file() && !control_seen => {
                control_seen = true;
            }
            _ => {
                return Err(format!(
                    "privileged runtime control archive cannot contain {}",
                    path.display()
                ))
            }
        }
    }
    let data = members
        .get("data.tar.gz")
        .ok_or("privileged runtime IPK has no gzip data archive")?;
    let mut archive = tar::Archive::new(GzDecoder::new(data.as_slice()).take(16 << 20));
    let mut seen = BTreeSet::new();
    let mut files = BTreeMap::new();
    for entry in archive.entries().map_err(|err| err.to_string())? {
        let mut entry = entry.map_err(|err| err.to_string())?;
        let raw_path = entry.path().map_err(|err| err.to_string())?;
        let raw_path = raw_path
            .to_str()
            .ok_or("invalid privileged runtime archive path")?;
        let header = entry.header();
        let kind = header.entry_type();
        if matches!(raw_path, "." | "./") && kind.is_dir() {
            continue;
        }
        let name = ipk::clean_archive_path(raw_path)?;
        let mode = header.mode().map_err(|err| err.to_string())? & 0o7777;
        if header.uid().ok() != Some(0) || header.gid().ok() != Some(0) || mode & 0o7000 != 0 {
            return Err(format!(
                "privileged runtime path {name} must be root-owned without special mode bits"
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(format!("privileged runtime repeats path {name}"));
        }
        if kind.is_dir()
            && mode == 0o755
            && FILES
                .iter()
                .any(|(path, _)| Path::new(PREFIX).join(path).starts_with(Path::new(&name)))
        {
            continue;
        }
        let relative = name
            .strip_prefix(PREFIX)
            .and_then(|name| name.strip_prefix('/'));
        let Some((path, expected_mode)) = FILES.iter().find(|(path, _)| Some(*path) == relative)
        else {
            return Err(format!(
                "privileged runtime path {name} is outside the fixed payload layout"
            ));
        };
        if !kind.is_file()
            || mode != *expected_mode
            || entry.size() == 0
            || entry.size() > (8 << 20)
        {
            return Err(format!(
                "privileged runtime path {name} has invalid type, mode or size"
            ));
        }
        let mut bytes = Vec::new();
        entry
            .read_to_end(&mut bytes)
            .map_err(|err| err.to_string())?;
        if *path == SYSUSERS {
            check_rules(&bytes, &[SYSUSERS_RULE])?;
        } else if *path == TMPFILES {
            check_rules(&bytes, &TMPFILES_RULES)?;
        }
        files.insert((*path).to_owned(), format!("{:x}", Sha256::digest(&bytes)));
    }
    if files.len() != FILES.len() || archive.into_inner().limit() == 0 {
        return Err("privileged runtime payload is incomplete or too large".into());
    }
    Ok(Runtime {
        files,
        version: fields["Version"].clone(),
    })
}

fn check_rules(data: &[u8], expected: &[&str]) -> Result<(), String> {
    let text = std::str::from_utf8(data).map_err(|err| err.to_string())?;
    if !text
        .lines()
        .filter(|line| !line.is_empty())
        .eq(expected.iter().copied())
    {
        return Err("privileged runtime sysusers/tmpfiles declarations may only create its fixed group and directories".into());
    }
    Ok(())
}

fn check_package_directories(layout: &Layout) -> Result<(), String> {
    let paths = [
        layout.payload.clone(),
        layout
            .payload
            .parent()
            .ok_or("missing privileged runtime parent")?
            .to_owned(),
        layout.payload.join("bin"),
        layout.payload.join("systemd"),
        layout.payload.join("sysusers.d"),
        layout.payload.join("tmpfiles.d"),
    ];
    for path in &paths {
        check_directory(path)?;
    }
    Ok(())
}

fn check_directory(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 =>
        {
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(format!(
            "unsafe privileged runtime directory {}",
            path.display()
        )),
    }
}

fn verify_files(layout: &Layout, runtime: &Runtime) -> Result<(), String> {
    check_package_directories(layout)?;
    for (relative, mode) in FILES {
        let path = layout.payload.join(relative);
        let metadata =
            fs::symlink_metadata(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.gid() != 0
            || metadata.mode() & 0o7777 != mode
            || metadata.nlink() != 1
            || runtime.files.get(relative) != Some(&hash(&path)?)
        {
            return Err(format!(
                "installed privileged runtime file {} differs from the release package",
                path.display()
            ));
        }
    }
    Ok(())
}

pub fn hash(path: &Path) -> Result<String, String> {
    let mut digest = Sha256::new();
    io::copy(
        &mut File::open(path).map_err(|err| err.to_string())?,
        &mut digest,
    )
    .map_err(|err| err.to_string())?;
    Ok(format!("{:x}", digest.finalize()))
}

pub fn apply(runtime: &Runtime) -> Result<(), String> {
    let layout = Layout::default();
    apply_layout(&layout, runtime, sys::run)?;
    let bytes = serde_json::to_vec(runtime).map_err(|err| err.to_string())?;
    sys::atomic_write(&layout.record, &bytes, 0o600)
}

fn apply_layout(
    layout: &Layout,
    runtime: &Runtime,
    run: impl Fn(&str, &[String]) -> Result<(), String>,
) -> Result<(), String> {
    verify_files(layout, runtime)?;
    // The only accepted sysusers declaration is `g onekvm-samba -`.
    // Shadow is already part of the host platform on every machine.
    run(
        "/usr/sbin/groupadd",
        &["--system".into(), "--force".into(), "onekvm-samba".into()],
    )?;
    run(
        "/usr/bin/systemd-tmpfiles",
        &[
            "--create".into(),
            layout.payload.join(TMPFILES).display().to_string(),
        ],
    )?;
    for unit in [MANAGER, SMBD] {
        let bytes =
            fs::read(layout.payload.join("systemd").join(unit)).map_err(|err| err.to_string())?;
        let path = layout.units.join(unit);
        if is_mask(&path) {
            continue;
        }
        if !crate::feed_keys::root_owned_source(&path)
            || fs::read(&path).ok().as_deref() != Some(&bytes)
        {
            sys::atomic_write(&path, &bytes, 0o644)?;
        }
    }
    run("/bin/systemctl", &["daemon-reload".into()])
}

fn is_mask(path: &Path) -> bool {
    fs::read_link(path).is_ok_and(|target| target == Path::new("/dev/null"))
}

pub fn start(manifest: &Manifest) -> Result<(), String> {
    if manifest.privileged_runtime.is_none() {
        return Ok(());
    }
    let layout = Layout::default();
    let runtime = read_record(&layout)?;
    // /run is empty after reboot. Recreate the declarations and units before
    // starting the manager, which in turn starts smbd when a share is enabled.
    apply_layout(&layout, &runtime, sys::run)?;
    crate::sandbox::unit_action("start", MANAGER)
}

pub fn is_running() -> bool {
    crate::sandbox::is_active(MANAGER)
}

pub fn stop(id: &str) -> Result<(), String> {
    if id != OWNER {
        return Ok(());
    }
    for unit in [MANAGER, SMBD, "onekvm-userdata-runtime@samba.service"] {
        if is_mask(&Path::new(paths::RUNTIME_UNIT_ROOT).join(unit)) && !crate::sandbox::is_active(unit) {
            continue;
        }
        crate::sandbox::unit_action("stop", unit)?;
        if crate::sandbox::is_failed(unit) {
            crate::sandbox::unit_action("reset-failed", unit)?;
        }
    }
    let mountinfo = fs::read_to_string("/proc/1/mountinfo")
        .map_err(|err| format!("check Samba gateway mounts: {err}"))?;
    for target in mountinfo
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().nth(4))
    {
        let Some(id) = target.strip_prefix("/data/onekvm/app-data/samba/gateways/gateway-") else {
            continue;
        };
        if id.len() != 16
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!("unexpected Samba gateway mount at {target}"));
        }
        sys::run(
            "/usr/bin/systemd-mount",
            &["--umount".into(), "--no-ask-password".into(), target.into()],
        )?;
    }
    Ok(())
}

pub fn remove_owned_path(path: &Path) -> Result<(), String> {
    crate::install::remove_extension_tree(path)
        .map_err(|error| format!("remove {}: {error}", path.display()))
}

pub fn clear(layout: &Layout) -> Result<(), String> {
    clear_layout(layout, sys::run)
}

pub(crate) fn clear_layout(
    layout: &Layout,
    run: impl Fn(&str, &[String]) -> Result<(), String>,
) -> Result<(), String> {
    for unit in [MANAGER, SMBD] {
        let path = layout.units.join(unit);
        if !is_mask(&path) {
            remove_owned_path(&path)?;
        }
        remove_owned_path(&layout.units.join(format!("{unit}.d")))?;
    }
    for path in [&layout.volatile, &layout.state, &layout.payload] {
        remove_owned_path(path)?;
    }
    run("/bin/systemctl", &["daemon-reload".into()])?;
    match fs::remove_file(&layout.record) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("remove privileged runtime record: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::process::Command;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("okv-{name}-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tar(entries: &[(String, Vec<u8>, u32)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (path, bytes, mode) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_mode(*mode);
            header.set_uid(0);
            header.set_gid(0);
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, path, bytes.as_slice())
                .unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    fn data(relative: &str) -> Vec<u8> {
        match relative {
            SYSUSERS => format!("{SYSUSERS_RULE}\n").into_bytes(),
            TMPFILES => (TMPFILES_RULES.join("\n") + "\n").into_bytes(),
            _ => b"fixture\n".to_vec(),
        }
    }

    fn fixture(dir: &Path, control_extra: Option<&str>, invalid: Option<(&str, u32)>) -> PathBuf {
        let control =
            format!("Package: {PACKAGE}\nVersion: 1\nArchitecture: all\n{TYPE_FIELD}: {OWNER}\n");
        let mut controls = vec![("control".into(), control.into_bytes(), 0o644)];
        if let Some(path) = control_extra {
            controls.push((path.into(), b"unexpected\n".to_vec(), 0o644));
        }
        let mut files: Vec<_> = FILES
            .iter()
            .map(|(path, mode)| (format!("{PREFIX}/{path}"), data(path), *mode))
            .collect();
        if let Some((name, mode)) = invalid {
            files.push((name.into(), b"unexpected\n".to_vec(), mode));
        }
        let path = dir.join("samba.ipk");
        let mut output = File::create(&path).unwrap();
        output.write_all(b"!<arch>\n").unwrap();
        for (name, bytes) in [
            ("debian-binary", b"2.0\n".to_vec()),
            ("control.tar.gz", tar(&controls)),
            ("data.tar.gz", tar(&files)),
        ] {
            write!(
                output,
                "{name:<16}{:12}{:6}{:6}{:8}{:<10}`\n",
                "",
                "",
                "",
                "",
                bytes.len()
            )
            .unwrap();
            output.write_all(&bytes).unwrap();
            if bytes.len() % 2 != 0 {
                output.write_all(b"\n").unwrap();
            }
        }
        path
    }

    #[test]
    fn validates_fixed_payload_and_rejects_scripts_and_unsafe_files() {
        let dir = Fixture::new("runtime-shape");
        inspect(&fixture(&dir.0, None, None)).unwrap();
        for script in ["preinst", "postinst", "prerm", "postrm", "conffiles"] {
            assert!(inspect(&fixture(&dir.0, Some(script), None))
                .unwrap_err()
                .contains(script));
        }
        for (path, mode, message) in [
            ("etc/passwd", 0o644, "fixed payload layout"),
            (
                &format!("{PREFIX}/systemd/wrong.service"),
                0o644,
                "fixed payload layout",
            ),
            (&format!("{PREFIX}/bin/setuid"), 0o4755, "special mode bits"),
        ] {
            assert!(inspect(&fixture(&dir.0, None, Some((path, mode))))
                .unwrap_err()
                .contains(message));
        }
    }

    #[test]
    fn legacy_runtime_script_blocks_before_opkg() {
        let dir = Fixture::new("runtime-legacy");
        fs::write(
            dir.0.join(format!("{PACKAGE}.prerm")),
            "#!/bin/sh\nexit 99\n",
        )
        .unwrap();
        let status = format!("Package: {PACKAGE}\nVersion: 1\nStatus: install ok installed\n");
        let error = check_previous(&status, &dir.0, &Layout::default()).unwrap_err();
        assert!(error.contains("opkg remove onekvm-extension-samba onekvm-samba-runtime"));
        assert!(error.contains("removal scripts once"));
        assert!(check_removal(&status, &dir.0, &Layout::default()).is_err());
    }

    fn gpg(home: &Path, args: &[&str]) -> bool {
        Command::new("/usr/bin/gpg")
            .args(["--batch", "--yes", "--no-options", "--homedir"])
            .arg(home)
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    }

    #[test]
    fn only_release_signed_index_authenticates_runtime_ipk() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = Fixture::new("runtime-signatures");
        let ipk = fixture(&dir.0, None, None);
        let digest = hash(&ipk).unwrap();
        let index = dir.0.join("Packages");
        let sig = dir.0.join("Packages.asc");
        let release_key = dir.0.join("release-feed-public.asc");
        let build_key = dir.0.join("feed-public.asc");
        let index_text = format!("Package: {PACKAGE}\nSHA256sum: {digest}\n");
        fs::write(&index, &index_text).unwrap();
        let packages = BTreeMap::from([(PACKAGE.into(), ("1".into(), ipk.clone()))]);
        for signer in ["release", "build", "marketplace"] {
            let home = dir.0.join(signer);
            fs::create_dir(&home).unwrap();
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
            let uid = format!("{signer} <{signer}@invalid>");
            assert!(gpg(
                &home,
                &[
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                    "--quick-generate-key",
                    &uid,
                    "nistp256",
                    "sign",
                    "0"
                ]
            ));
            let public = match signer {
                "release" => release_key.clone(),
                "build" => build_key.clone(),
                _ => dir.0.join("marketplace.asc"),
            };
            assert!(gpg(
                &home,
                &["--armor", "--output", public.to_str().unwrap(), "--export"]
            ));
            fs::set_permissions(&public, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let fingerprint = crate::feed_keys::validate(&fs::read_to_string(&release_key).unwrap())
            .unwrap()
            .fingerprint;
        let keys = crate::feed_keys::PackageFeedKeys::fixture(&dir.0, &fingerprint);
        let authorize = |privileged| {
            crate::package_policy::authorize_downloads(
                &packages,
                &[],
                "onekvm-extension-samba",
                privileged,
                &dir.0,
                &keys,
            )
        };
        assert!(authorize(true).is_err(), "unsigned indexes must fail");
        for signer in ["release", "build", "marketplace"] {
            let home = dir.0.join(signer);
            assert!(gpg(
                &home,
                &[
                    "--digest-algo",
                    "SHA256",
                    "--armor",
                    "--detach-sign",
                    "--output",
                    sig.to_str().unwrap(),
                    index.to_str().unwrap()
                ]
            ));
            if signer == "release" {
                let proof = authorize(true).unwrap().unwrap();
                inspect_release(&ipk, &proof).unwrap();
                fs::write(&index, format!("{index_text}\nDescription: changed\n")).unwrap();
                assert!(authorize(true).is_err());
                fs::write(&index, &index_text).unwrap();
            } else {
                assert!(
                    authorize(true).is_err(),
                    "{signer} must not authorize a privileged install"
                );
                assert_eq!(authorize(false).is_ok(), signer == "build");
                let genuine = fs::read(&release_key).unwrap();
                let untrusted = if signer == "build" {
                    &build_key
                } else {
                    &dir.0.join("marketplace.asc")
                };
                fs::copy(untrusted, &release_key).unwrap();
                assert!(
                    authorize(true).is_err(),
                    "the release path alone must not confer trust"
                );
                fs::write(&release_key, genuine).unwrap();
            }
            let _ = Command::new("gpgconf")
                .arg("--homedir")
                .arg(&home)
                .args(["--kill", "all"])
                .status();
        }
    }

    #[test]
    fn drifted_runtime_is_removable_but_never_eligible_for_upgrade() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = Fixture::new("runtime-drift");
        let layout = Layout {
            payload: dir.0.join("payload"),
            record: dir.0.join("record"),
            state: dir.0.join("state"),
            volatile: dir.0.join("volatile"),
            units: dir.0.join("units"),
        };
        let runtime = inspect(&fixture(&dir.0, None, None)).unwrap();
        sys::atomic_write(
            &layout.record,
            &serde_json::to_vec(&runtime).unwrap(),
            0o600,
        )
        .unwrap();
        let outside = dir.0.join("outside");
        fs::write(&outside, b"untouched").unwrap();
        std::os::unix::fs::symlink(&outside, &layout.payload).unwrap();
        let status = format!(
            "Package: {PACKAGE}\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n"
        );
        assert!(check_previous(&status, &dir.0, &layout).is_err());
        assert!(check_removal(&status, &dir.0, &layout)
            .unwrap()
            .unwrap()
            .drift
            .is_some());
        assert!(check_removal("", &dir.0, &layout).unwrap().unwrap().drift.unwrap()
            .contains("no active opkg record"));

        let unit = layout.units.join(MANAGER);
        sys::atomic_write(&unit, b"old generated unit", 0o644).unwrap();
        let drop_in = layout.units.join(format!("{SMBD}.d/saved.conf"));
        sys::atomic_write(&drop_in, b"old generated drop-in", 0o644).unwrap();
        quarantine_units(&layout, |program, args| {
            assert_eq!(program, "/bin/systemctl");
            assert_eq!(args, ["daemon-reload"]);
            assert_eq!(
                fs::read_to_string(&unit).unwrap(),
                "[Service]\nExecStart=/bin/false\n"
            );
            assert!(!drop_in.exists());
            Ok(())
        })
        .unwrap();
        clear_layout(&layout, |_, _| Ok(())).unwrap();
        assert!(!layout.record.exists());
        assert!(fs::symlink_metadata(&layout.payload).is_err());
        assert!(!unit.exists());
        assert_eq!(fs::read(outside).unwrap(), b"untouched");
    }

    #[test]
    fn partial_apply_and_uninstall_clear_units_and_owned_directories() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = Fixture::new("runtime-apply");
        let layout = Layout {
            payload: dir.0.join("payload"),
            record: dir.0.join("record"),
            state: dir.0.join("state"),
            volatile: dir.0.join("run"),
            units: dir.0.join("units"),
        };
        for (failed, masked) in [(true, false), (false, false), (false, true)] {
            let runtime = inspect(&fixture(&dir.0, None, None)).unwrap();
            for (relative, mode) in FILES {
                let path = layout.payload.join(relative);
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(path.parent().unwrap())
                    .unwrap();
                fs::write(&path, data(relative)).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            }
            let manager = layout.units.join(MANAGER);
            if masked {
                fs::create_dir_all(&layout.units).unwrap();
                std::os::unix::fs::symlink("/dev/null", &manager).unwrap();
            }
            let commands = std::cell::RefCell::new(Vec::new());
            let result = apply_layout(&layout, &runtime, |command, arguments| {
                commands.borrow_mut().push(command.to_owned());
                if command.ends_with("groupadd") {
                    assert_eq!(arguments, ["--system", "--force", "onekvm-samba"]);
                }
                if command.ends_with("-tmpfiles") {
                    fs::create_dir(&layout.state).unwrap();
                    fs::create_dir(&layout.volatile).unwrap();
                    fs::write(layout.state.join("created"), "partial data").unwrap();
                }
                if failed && command.ends_with("systemctl") {
                    return Err("injected daemon-reload failure".into());
                }
                Ok(())
            });
            assert_eq!(*commands.borrow(), ["/usr/sbin/groupadd", "/usr/bin/systemd-tmpfiles", "/bin/systemctl"]);
            assert_eq!(result.is_err(), failed, "{result:?}");
            assert!(manager.exists(), "{result:?}");
            assert_eq!(is_mask(&manager), masked);
            assert!(layout.units.join(SMBD).exists());
            if !failed {
                fs::write(&layout.record, serde_json::to_vec(&runtime).unwrap()).unwrap();
            }
            clear_layout(&layout, |_, _| Ok(())).unwrap();
            if masked {
                assert!(is_mask(&manager));
                fs::remove_file(&manager).unwrap();
            }
            for path in [
                &layout.payload,
                &layout.state,
                &layout.volatile,
                &layout.record,
                &layout.units.join(MANAGER),
                &layout.units.join(SMBD),
            ] {
                assert!(!path.exists(), "leftover {}", path.display());
            }
        }
    }
}
