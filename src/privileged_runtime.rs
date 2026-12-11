//! Host-managed system services from a release-signed optional package.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{control::parse_control, ipk, manifest::Manifest, paths, sys};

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

/// Detect old records before opkg can execute any of their upgrade/removal hooks.
pub fn check_previous(
    status: &str,
    info: &Path,
    layout: &Layout,
) -> Result<Option<Runtime>, String> {
    let installed = status
        .split("\n\n")
        .filter_map(|part| parse_control(part.as_bytes()).ok())
        .any(|fields| {
            fields.get("Package").is_some_and(|name| name == PACKAGE)
                && fields
                    .get("Status")
                    .is_some_and(|state| !state.ends_with(" not-installed"))
        });
    let legacy = || {
        "Legacy Samba runtime is present. Boot a clean OneKVM image or have an administrator remove the legacy package and its hooks before installing Samba".to_string()
    };
    crate::package_policy::reject_installed_scripts(info, PACKAGE).map_err(|_| legacy())?;
    check_package_directories(layout)?;
    if installed {
        let record = read_record(layout).map_err(|_| legacy())?;
        verify_files(layout, &record)?;
        return Ok(Some(record));
    }
    if layout.record.exists() || layout.payload.exists() {
        return Err("Samba privileged runtime files are present without an opkg record".into());
    }
    Ok(None)
}

fn read_record(layout: &Layout) -> Result<Runtime, String> {
    if !crate::feed_keys::root_owned_source(&layout.record) {
        return Err("Samba privileged runtime has no authenticated installation record".into());
    }
    serde_json::from_reader(File::open(&layout.record).map_err(|err| err.to_string())?)
        .map_err(|err| format!("read Samba privileged runtime record: {err}"))
}

// Called only after matching the IPK bytes to a signed release index.
pub fn inspect(path: &Path) -> Result<Runtime, String> {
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
        match fs::symlink_metadata(path) {
            Ok(metadata)
                if metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(format!(
                    "unsafe privileged runtime directory {}",
                    path.display()
                ))
            }
        }
    }
    Ok(())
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
    run(
        "/usr/bin/systemd-sysusers",
        &[layout.payload.join(SYSUSERS).display().to_string()],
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
        if !crate::feed_keys::root_owned_source(&path)
            || fs::read(&path).ok().as_deref() != Some(&bytes)
        {
            sys::atomic_write(&path, &bytes, 0o644)?;
        }
    }
    run("/bin/systemctl", &["daemon-reload".into()])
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

pub fn clear(layout: &Layout) -> Result<(), String> {
    clear_layout(layout, sys::run)
}

pub(crate) fn clear_layout(
    layout: &Layout,
    run: impl Fn(&str, &[String]) -> Result<(), String>,
) -> Result<(), String> {
    for path in [layout.units.join(MANAGER), layout.units.join(SMBD)] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("remove {}: {error}", path.display())),
        }
    }
    for path in [
        &layout.volatile,
        &layout.state,
        &layout.payload,
        &layout.units.join(format!("{SMBD}.d")),
    ] {
        match fs::remove_dir_all(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("remove {}: {error}", path.display())),
        }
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
        assert!(check_previous(&status, &dir.0, &Layout::default())
            .unwrap_err()
            .contains("Legacy"));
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
        let key = dir.0.join("release.asc");
        let index_text = format!("Package: {PACKAGE}\nSHA256sum: {digest}\n");
        fs::write(&index, &index_text).unwrap();
        let expected = BTreeSet::from([digest]);
        for signer in ["release", "developer"] {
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
            if signer == "release" {
                assert!(gpg(
                    &home,
                    &["--armor", "--output", key.to_str().unwrap(), "--export"]
                ));
                fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
                assert!(
                    crate::feed_keys::signed_package_hashes(&dir.0, &[&key], &expected)
                        .unwrap()
                        .is_empty()
                );
            }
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
            let signed =
                crate::feed_keys::signed_package_hashes(&dir.0, &[&key], &expected).unwrap();
            if signer == "release" {
                assert_eq!(signed, expected);
                inspect(&ipk).unwrap();
                fs::write(&index, format!("{index_text}\nDescription: tampered\n")).unwrap();
                assert!(
                    crate::feed_keys::signed_package_hashes(&dir.0, &[&key], &expected)
                        .unwrap()
                        .is_empty()
                );
                fs::write(&index, &index_text).unwrap();
            } else {
                assert!(signed.is_empty());
            }
            let _ = Command::new("gpgconf")
                .arg("--homedir")
                .arg(&home)
                .args(["--kill", "all"])
                .status();
        }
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
        for failed in [true, false] {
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
            let result = apply_layout(&layout, &runtime, |command, _| {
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
            assert_eq!(result.is_err(), failed, "{result:?}");
            assert!(layout.units.join(MANAGER).exists(), "{result:?}");
            assert!(layout.units.join(SMBD).exists());
            if !failed {
                fs::write(&layout.record, serde_json::to_vec(&runtime).unwrap()).unwrap();
            }
            clear_layout(&layout, |_, _| Ok(())).unwrap();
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
