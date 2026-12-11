use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};

use crate::catalog::{summary_from_manifest, CatalogSummary};
use crate::control::parse_control;
use crate::host;
use crate::ipk::{inspect_ipk, PackageInfo};
use crate::ipks::{inspect_ipks, is_ipks};
use crate::lifecycle;
use crate::manifest::{installed_versions, load_installed};
use crate::memory;
use crate::{paths, privileged_runtime};
use crate::state::{read_state, write_state};
use crate::sys;

const OPKG_MANAGED_LIFECYCLE: &str = "ONEKVM_OPKG_MANAGED_LIFECYCLE";

pub(crate) fn managed_opkg_command() -> Command {
    let mut command = Command::new(paths::OPKG);
    command.env(OPKG_MANAGED_LIFECYCLE, "1");
    command
}

pub fn opkg_install_plugins(args: &[String]) -> BTreeSet<String> {
    if std::env::var_os(OPKG_MANAGED_LIFECYCLE).is_some()
        || args.iter().any(|arg| {
            matches!(arg.as_str(), "--download-only" | "--noaction" | "-o" | "-d" | "--dest" | "--offline-root")
                || arg.starts_with("--offline-root=") || arg.starts_with("--dest=")
        })
    {
        return BTreeSet::new();
    }
    let Some(install) = args.iter().position(|arg| arg == "install") else {
        return BTreeSet::new();
    };
    args[install + 1..].iter().filter_map(|argument| {
        let package = if argument.starts_with('-') {
            return None;
        } else if argument.ends_with(".ipk") {
            crate::ipk::read_package_control(Path::new(argument)).ok()?.remove("Package")?
        } else {
            argument.clone()
        };
        (package != "onekvm-extension-host" && paths::valid_package_name(&package))
            .then(|| package.trim_start_matches("onekvm-extension-").to_owned())
    }).collect()
}

/// The administrative opkg wrapper shares the manager lock and write window
/// with normal installs. Release old payloads before opkg unlinks them.
pub fn with_opkg_plugin_lifecycle(
    plugins: &BTreeSet<String>,
    install: impl FnOnce() -> Result<ExitStatus, String>,
) -> Result<ExitStatus, String> {
    let mut stopped = Vec::new();
    let mutation = (|| {
        for id in plugins {
            let state = read_state(id)?;
            let Some(extension) = crate::manifest::load_installed_optional(id, &state.active_version)? else {
                continue;
            };
            let running = crate::sandbox::is_active(&paths::helper_unit(id))
                || crate::sandbox::is_active(&paths::unit_name(id))
                || crate::sandbox::is_active(&paths::socket_unit(id))
                || extension.manifest.services.iter().any(|service| !service.unit.is_empty()
                    && crate::sandbox::is_active(&service.unit));
            if running {
                stopped.push(id);
                crate::dbus_client::disable_plugin(id, state.revision)?;
                host::stop_declared_service_units(&extension.manifest, false)?;
                host::stop_extension_runtime(id)?;
            }
        }
        install()
    })();
    let mut errors = Vec::new();
    for id in stopped {
        let resume = (|| {
            let mut state = read_state(id)?;
            if !state.enabled {
                return Ok(());
            }
            let extension = crate::manifest::load_installed_or_latest(id, &state.active_version)?
                .ok_or_else(|| format!("extension {id} is no longer installed"))?;
            if state.active_version != extension.manifest.version {
                state.active_version = extension.manifest.version;
                state.revision = state.revision.saturating_add(1);
                write_state(id, &state)?;
            }
            crate::dbus_client::reconcile(id, state.revision)
        })();
        if let Err(error) = resume {
            errors.push(format!("resume extension {id}: {error}"));
        }
    }
    if errors.is_empty() {
        return mutation;
    }
    let error = errors.join("\n");
    match mutation {
        Ok(status) if status.success() => Err(error),
        result => {
            eprintln!("{error}");
            result
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PackagePreview {
    #[serde(flatten)]
    pub summary: CatalogSummary,
    pub package_name: String,
    pub architecture: String,
    pub bundle: bool,
    pub permissions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<LocalPackageContent>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub preview_icon_data_url: String,
}

#[derive(Debug, Serialize)]
pub struct LocalPackageContent {
    pub name: String,
    pub version: String,
    pub architecture: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub root: bool,
    pub installed: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub installed_version: String,
}

struct InspectedUpload {
    info: PackageInfo,
    paths: Vec<PathBuf>,
    bundle: bool,
    packages: std::collections::BTreeMap<String, PackageInfo>,
    cleanup: Option<PathBuf>,
}

impl Drop for InspectedUpload {
    fn drop(&mut self) {
        if let Some(path) = &self.cleanup {
            let _ = fs::remove_dir_all(path);
        }
    }
}

pub fn validate_local_upload_path(filename: &str) -> Result<(), String> {
    let clean = PathBuf::from(path_clean(Path::new(filename)));
    if clean.parent() != Some(Path::new(paths::UPLOAD_ROOT))
        || !paths::valid_upload_name(
            clean
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default(),
        )
    {
        return Err("local extension path is outside the upload staging directory".into());
    }
    let info =
        fs::symlink_metadata(&clean).map_err(|e| format!("read staged extension package: {e}"))?;
    if !info.file_type().is_file() {
        return Err("staged extension package is not a regular file".into());
    }
    if info.len() == 0 {
        return Err("local extension package is empty".into());
    }
    if info.len() > paths::MAX_LOCAL_IPK {
        return Err("local extension package or bundle exceeds 32 MiB".into());
    }
    Ok(())
}

fn path_clean(path: &Path) -> String {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::CurDir => {}
            other => parts.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    if parts.is_empty() {
        "/".into()
    } else if path.is_absolute() {
        format!("/{}", parts.join("/").trim_start_matches('/'))
    } else {
        parts.join("/")
    }
}

pub fn inspect_local_path(filename: &str) -> Result<PackagePreview, String> {
    let _write = crate::storage::begin_write()?;
    validate_local_upload_path(filename)?;
    let value = inspect_local_upload(filename)?;
    if value.bundle {
        crate::package_policy::validate_local_packages(value.packages.keys().map(String::as_str))?;
    }
    host::validate_device_variant(&value.info.manifest)?;
    let installed = installed_versions(&value.info.manifest.id)
        .map(|versions| !versions.is_empty())
        .unwrap_or(false);
    Ok(PackagePreview {
        summary: summary_from_manifest(
            &value.info.manifest,
            installed,
            value.info.preview_icon_data_url.clone(),
        ),
        package_name: value.info.name.clone(),
        architecture: value.info.architecture.clone(),
        bundle: value.bundle,
        permissions: value.info.manifest.permissions.clone(),
        packages: local_package_contents(&value),
        preview_icon_data_url: value.info.preview_icon_data_url.clone(),
    })
}

fn local_package_contents(value: &InspectedUpload) -> Vec<LocalPackageContent> {
    let mut names: Vec<String> = value.packages.keys().cloned().collect();
    names.sort_by(|a, b| {
        let a_root = a == &value.info.name;
        let b_root = b == &value.info.name;
        b_root.cmp(&a_root).then_with(|| a.cmp(b))
    });
    names
        .into_iter()
        .map(|name| {
            let info = &value.packages[&name];
            let (installed_version, installed) = package_installed_version(&name);
            LocalPackageContent {
                name: name.clone(),
                version: info.version.clone(),
                architecture: info.architecture.clone(),
                root: name == value.info.name,
                installed,
                installed_version,
            }
        })
        .collect()
}

fn inspect_local_upload(filename: &str) -> Result<InspectedUpload, String> {
    let bundle = is_ipks(filename).map_err(|e| format!("inspect local extension upload: {e}"))?;
    let architectures = opkg_architectures()?;
    if !bundle {
        crate::ipks::require_unsigned_development()?;
        let info = inspect_ipk(filename, "", &architectures, None)?;
        privileged_runtime::require_release_feed(&info.manifest)?;
        if info.manifest.runtime_image.is_some() {
            return Err("runtime images require a publisher-signed IPKS or a signed feed".into());
        }
        let packages = std::collections::BTreeMap::from([(info.name.clone(), info.clone())]);
        return Ok(InspectedUpload {
            info,
            paths: vec![PathBuf::from(filename)],
            bundle: false,
            packages,
            cleanup: None,
        });
    }
    fs::create_dir_all(paths::OPKG_CACHE).map_err(|e| e.to_string())?;
    let directory = unique_temp_dir(paths::OPKG_CACHE, "local-ipks-")?;
    match inspect_ipks(filename, &directory, &architectures).and_then(|value| {
        value.validate_current_kernel()?;
        Ok(value)
    }) {
        Ok(value) => Ok(InspectedUpload {
            info: value.root.clone(),
            paths: value.paths,
            bundle: true,
            packages: value.packages,
            cleanup: Some(directory),
        }),
        Err(err) => {
            let _ = fs::remove_dir_all(directory);
            Err(format!("reject extension bundle: {err}"))
        }
    }
}

pub fn resolve_extension_package(name: &str) -> Result<String, String> {
    if name == privileged_runtime::PACKAGE {
        return Err("Install the Samba frontend from the OneKVM release-signed feed to install onekvm-samba-runtime as its dependency".into());
    }
    if paths::valid_package_name(name) {
        return Ok(name.to_owned());
    }
    if paths::valid_id(name) {
        return Ok(format!("onekvm-extension-{name}"));
    }
    Err("install accepts an extension id or onekvm-extension-* package name".into())
}

#[derive(Clone)]
struct InstallProgress {
    active: bool,
    package: String,
    phase: String,
    percent: Option<u8>,
    bytes: u64,
    total_bytes: u64,
    message: String,
    error: String,
    log: String,
    log_truncated: bool,
}

impl InstallProgress {
    fn idle() -> Self {
        Self {
            active: false,
            package: String::new(),
            phase: "idle".into(),
            percent: None,
            bytes: 0,
            total_bytes: 0,
            message: String::new(),
            error: String::new(),
            log: String::new(),
            log_truncated: false,
        }
    }
}

fn progress_slot() -> &'static Mutex<InstallProgress> {
    static SLOT: OnceLock<Mutex<InstallProgress>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(InstallProgress::idle()))
}

fn job_slot() -> &'static Mutex<Option<thread::JoinHandle<Result<(), String>>>> {
    static SLOT: OnceLock<Mutex<Option<thread::JoinHandle<Result<(), String>>>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn lock_progress() -> std::sync::MutexGuard<'static, InstallProgress> {
    progress_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const MAX_INSTALL_LOG_BYTES: usize = 64 * 1024;

fn append_log(progress: &mut InstallProgress, text: &str) {
    if text.is_empty() {
        return;
    }
    progress.log.push_str(text.trim_end_matches(['\r', '\n']));
    progress.log.push('\n');
    if progress.log.len() > MAX_INSTALL_LOG_BYTES {
        let mut start = progress.log.len() - MAX_INSTALL_LOG_BYTES;
        while !progress.log.is_char_boundary(start) {
            start += 1;
        }
        progress.log.drain(..start);
        progress.log_truncated = true;
    }
}

pub(crate) fn log_install_message(text: &str) {
    let mut progress = lock_progress();
    if progress.active {
        append_log(&mut progress, text);
    }
}

fn set_progress(
    phase: &str,
    percent: Option<u8>,
    bytes: u64,
    total_bytes: u64,
    message: impl Into<String>,
) {
    let mut progress = lock_progress();
    let message = message.into();
    if !message.is_empty() && (progress.phase != phase || progress.message != message) {
        append_log(&mut progress, &format!("[{phase}] {message}"));
    }
    progress.phase = phase.to_owned();
    progress.percent = percent;
    progress.bytes = bytes;
    if total_bytes > 0 {
        progress.total_bytes = total_bytes;
    }
    progress.message = message;
}

fn download_percent(bytes: u64, total: u64) -> Option<u8> {
    if total == 0 {
        return None;
    }
    Some(bytes.saturating_mul(100).saturating_div(total).min(99) as u8)
}

fn directory_size(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.metadata().ok())
        .filter(|info| info.is_file())
        .map(|info| info.len())
        .sum()
}

fn download_bytes(cache: &Path, tmp: &Path) -> u64 {
    directory_size(cache).saturating_add(directory_size(tmp))
}

fn parse_output_percent(text: &str) -> Option<u8> {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut found = None;
    while index < bytes.len() {
        if bytes[index] == b'%' && index > 0 {
            let mut start = index;
            while start > 0 && bytes[start - 1].is_ascii_digit() {
                start -= 1;
            }
            if start < index {
                if let Some(value) = std::str::from_utf8(&bytes[start..index])
                    .ok()
                    .and_then(|digits| digits.parse::<u16>().ok())
                {
                    if value <= 100 {
                        found = Some(value as u8);
                    }
                }
            }
        }
        index += 1;
    }
    found
}

fn parse_content_length(text: &str) -> Option<u64> {
    let rest = text
        .split_once("Length:")
        .or_else(|| text.split_once("length:"))?
        .1
        .trim_start();
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn count_ipks(path: &Path) -> u32 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().and_then(|value| value.to_str()) == Some("ipk"))
        .count() as u32
}

pub fn install_progress() -> Value {
    let progress = lock_progress().clone();
    json!({
        "active": progress.active,
        "package": progress.package,
        "phase": progress.phase,
        "percent": progress.percent,
        "bytes": progress.bytes,
        "total_bytes": progress.total_bytes,
        "message": progress.message,
        "error": progress.error,
        "log": progress.log,
        "log_truncated": progress.log_truncated,
        "status": if progress.phase == "done" {
            "ok"
        } else if progress.phase == "error" {
            "error"
        } else if progress.active {
            "running"
        } else {
            "idle"
        },
    })
}

pub fn install_package(name: &str) -> Result<(), String> {
    install_package_with_options(name, true, 0, None)
}

pub(crate) fn install_job_active() -> bool {
    lock_progress().active
}

pub fn install_package_with_options(name: &str, wait: bool, size_bytes: u64, enable_after_install: Option<bool>) -> Result<(), String> {
    let package_name = resolve_extension_package(name)?;
    crate::network_policy::require("extensions")?;
    start_install_job(&package_name, size_bytes, move |package| {
        install_package_job(package, size_bytes, enable_after_install)
    })?;
    if wait {
        join_install_job()
    } else {
        Ok(())
    }
}

fn start_install_job(
    package_name: &str,
    size_bytes: u64,
    install: impl FnOnce(&str) -> Result<(), String> + Send + 'static,
) -> Result<(), String> {
    let mut job = job_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(handle) = job.take() {
        if !handle.is_finished() {
            *job = Some(handle);
            return Err("another plugin install is already running".into());
        }
        let _ = handle.join();
    }
    // A marketplace request already owns the flock. Keep that same lock in
    // the install thread, including after an asynchronous reply.
    let package = package_name.to_owned();
    let run = sys::inherit_manager_lock(move || install(&package))?;
    {
        let mut progress = lock_progress();
        if progress.active {
            return Err("another plugin install is already running".into());
        }
        *progress = InstallProgress {
            active: true,
            package: package_name.to_owned(),
            phase: "prepare".into(),
            percent: None,
            bytes: 0,
            total_bytes: size_bytes,
            message: "Refreshing package lists".into(),
            error: String::new(),
            log: "[prepare] Refreshing package lists\n".into(),
            log_truncated: false,
        };
    }
    *job = Some(thread::spawn(move || {
        let result = run();
        let mut progress = lock_progress();
        progress.active = false;
        match &result {
            Ok(()) => {
                append_log(&mut progress, "[done] Installation complete");
                progress.phase = "done".into();
                progress.percent = Some(100);
                progress.message.clear();
                progress.error.clear();
            }
            Err(err) => {
                append_log(&mut progress, &format!("[error] {err}"));
                progress.phase = "error".into();
                progress.error = err.clone();
            }
        }
        result
    }));
    Ok(())
}

/// Empties a download directory, so another attempt starts from scratch.
fn reset_directory(path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("clear {}: {err}", path.display())),
    }
    fs::create_dir_all(path).map_err(|e| format!("create {}: {e}", path.display()))
}

fn join_install_job() -> Result<(), String> {
    let handle = job_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
        .ok_or_else(|| "install job missing".to_string())?;
    handle
        .join()
        .unwrap_or_else(|_| Err("install thread panicked".into()))
}

fn install_package_job(package_name: &str, size_bytes: u64, enable_after_install: Option<bool>) -> Result<(), String> {
    set_progress("prepare", None, 0, size_bytes, "Refreshing package lists");
    crate::feed::refresh_if_stale()?;
    sys::with_lock(|| {
        crate::transaction::recover_for_install(&crate::transaction::Layout::default())?;
        let opkg_status = crate::package_policy::read_install_status(Path::new(crate::package_policy::STATUS))?;
        fs::create_dir_all(paths::OPKG_CACHE).map_err(|e| e.to_string())?;
        if size_bytes > paths::MAX_LOCAL_IPK {
            require_feed_space(paths::OPKG_CACHE, size_bytes)?;
        }
        let cache = unique_temp_dir(paths::OPKG_CACHE, "ext-cache-")?;
        let tmp = unique_temp_dir(paths::OPKG_CACHE, "ext-tmp-")?;
        let result = (|| {
            set_progress(
                "download",
                download_percent(0, size_bytes),
                0,
                size_bytes,
                "Downloading packages",
            );
            crate::feed_mirrors::download(|| {
                reset_directory(&cache)?;
                reset_directory(&tmp)?;
                download_with_opkg(
                    &tmp,
                    &cache,
                    &opkg_status,
                    &["--download-only", "install", package_name],
                    size_bytes,
                )
            })?;
            let downloaded = directory_size(&cache);
            set_progress(
                "download",
                Some(100),
                downloaded,
                size_bytes.max(downloaded),
                "Download complete",
            );
            log_install_message("Verifying downloaded package and manifest");
            let info = inspect_cached_extension(&cache, package_name)?;
            if info.manifest.runtime_image.is_some() {
                let rollback_bytes = crate::transaction::snapshot_payload_size(&info.manifest.id)?;
                // Cache and transaction data live on /data. The download is
                // already allocated, so reserve the installed files and backup.
                require_feed_space(paths::OPKG_CACHE, info.payload_bytes.saturating_add(rollback_bytes))?;
            }
            let plan = crate::package_policy::offline_install_arguments(
                &tmp, &cache, &[], false, &info, &opkg_status,
            )?;
            log_install_message("Saving previous extension state");
            let prep = prepare_installed_upgrade(&info, enable_after_install, plan.packages)?;
            set_progress(
                "install", Some(0), downloaded, size_bytes.max(downloaded), "Installing packages",
            );
            commit_installed_package(prep, || {
                run_opkg_progress(
                    &tmp, &cache, &plan.arguments.iter().map(String::as_str).collect::<Vec<_>>(),
                    "install", 0,
                )
            }, |prep| activate_installed_package(&info, prep, plan.runtime.as_ref()))
        })();
        let _ = fs::remove_dir_all(&cache);
        let _ = fs::remove_dir_all(&tmp);
        result
    })
}

fn require_feed_space(path: &str, bytes: u64) -> Result<(), String> {
    const FILESYSTEM_RESERVE: u64 = 4 << 20;
    let (_, available) = host::storage_usage(path).ok_or("cannot determine free space for extension installation")?;
    let required = bytes.saturating_add(FILESYSTEM_RESERVE);
    if available < required {
        return Err(format!("extension installation requires {required} free bytes on /data (available: {available})"));
    }
    Ok(())
}

fn inspect_cached_extension(cache: &Path, package_name: &str) -> Result<PackageInfo, String> {
    let architectures = opkg_architectures()?;
    let mut last_err = "downloaded package not found in cache".to_string();
    for path in crate::package_policy::cached_ipks(cache)? {
        match inspect_ipk(path.to_str().unwrap_or_default(), "", &architectures, None) {
            Ok(info) if info.name == package_name => return Ok(info),
            Ok(_) => continue,
            Err(err) => last_err = err,
        }
    }
    Err(format!("reject extension package: {last_err}"))
}

fn download_with_opkg(
    tmp: &Path,
    cache: &Path,
    status: &str,
    args: &[&str],
    total_bytes: u64,
) -> Result<(), String> {
    let root = unique_temp_dir("/run/onekvm", "opkg-download-")?;
    let result = (|| {
        crate::package_policy::prepare_download_root(&root, status)?;
        let mut options = vec![
            "--offline-root",
            root.to_str().ok_or("invalid opkg download path")?,
            "--host-cache-dir",
        ];
        options.extend_from_slice(args);
        run_opkg_progress(tmp, cache, &options, "download", total_bytes)
    })();
    let _ = fs::remove_dir_all(&root);
    result
}

fn run_opkg_progress(
    tmp: &Path,
    cache: &Path,
    args: &[&str],
    phase: &str,
    total_bytes: u64,
) -> Result<(), String> {
    fs::create_dir_all(tmp).map_err(|e| e.to_string())?;
    fs::create_dir_all(cache).map_err(|e| e.to_string())?;
    let mut command = managed_opkg_command();
    crate::proxy::apply(&mut command)?;
    sys::apply_opkg_download_limits(&mut command);
    command
        .arg(if phase == "download" { "-V2" } else { "-V1" })
        .arg("--tmp-dir")
        .arg(tmp)
        .arg("--cache-dir")
        .arg(cache)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    log_install_message(&crate::catalog_load::command_line(&command));
    let mut child = command.spawn().map_err(|e| format!("opkg: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let watcher = if phase == "download" {
        let stop = stop.clone();
        let cache = cache.to_path_buf();
        let tmp = tmp.to_path_buf();
        Some(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let bytes = download_bytes(&cache, &tmp);
                let current = lock_progress();
                let known_total = current.total_bytes.max(total_bytes);
                let percent = match (download_percent(bytes, known_total), current.percent) {
                    (Some(from_bytes), Some(from_output)) => Some(from_bytes.max(from_output)),
                    (Some(from_bytes), None) => Some(from_bytes),
                    (None, from_output) => from_output,
                };
                let message = current.message.clone();
                let reported_bytes = bytes.max(current.bytes);
                drop(current);
                set_progress("download", percent, reported_bytes, known_total, message);
                thread::sleep(Duration::from_millis(200));
            }
        }))
    } else {
        None
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let mut readers = Vec::new();
    if let Some(pipe) = stdout {
        let tx = tx.clone();
        readers.push(thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        }));
    }
    if let Some(pipe) = stderr {
        let tx = tx.clone();
        readers.push(thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        }));
    }
    drop(tx);
    let mut installed = 0u32;
    let mut last_output = String::new();
    // A failed download explains the failure better than opkg's last line.
    let mut download_error = String::new();
    let packages = count_ipks(cache).max(1);
    for line in rx {
        if !line.trim().is_empty() {
            last_output = line.trim().to_owned();
        }
        if download_error.is_empty() && crate::feed_mirrors::is_download_failure(&line) {
            download_error = line.trim().to_owned();
        }
        log_install_message(&line);
        apply_opkg_line(phase, &line, &mut installed, packages, total_bytes);
    }
    for reader in readers {
        let _ = reader.join();
    }
    let status = child.wait().map_err(|e| format!("opkg: {e}"))?;
    stop.store(true, Ordering::Relaxed);
    if let Some(watcher) = watcher {
        let _ = watcher.join();
    }
    log_install_message(&status.to_string());
    if status.success() {
        Ok(())
    } else {
        let detail = if download_error.is_empty() {
            last_output
        } else {
            download_error
        };
        if detail.is_empty() {
            Err(format!("opkg failed with {}", status.code().unwrap_or(-1)))
        } else {
            Err(format!(
                "opkg failed with {}: {detail}",
                status.code().unwrap_or(-1)
            ))
        }
    }
}

fn current_progress_message() -> String {
    lock_progress().message.clone()
}

fn apply_opkg_line(phase: &str, line: &str, installed: &mut u32, packages: u32, total_bytes: u64) {
    let text = line.trim();
    if text.is_empty() {
        return;
    }
    if phase == "download" {
        if let Some(length) = parse_content_length(text) {
            let bytes = lock_progress().bytes;
            set_progress(
                "download",
                download_percent(bytes, length.max(total_bytes)),
                bytes,
                length.max(total_bytes),
                current_progress_message(),
            );
        }
        if let Some(percent) = parse_output_percent(text) {
            let current = lock_progress();
            let bytes = current.bytes;
            let known_total = current.total_bytes.max(total_bytes);
            let message = current.message.clone();
            drop(current);
            set_progress(
                "download",
                Some(percent.min(99)),
                bytes,
                known_total,
                message,
            );
            return;
        }
    }
    if let Some(rest) = text.strip_prefix("Downloading ") {
        let file = rest
            .trim_end_matches('.')
            .rsplit('/')
            .next()
            .unwrap_or(rest)
            .to_owned();
        let bytes = lock_progress().bytes;
        if phase == "download" {
            set_progress(
                "download",
                download_percent(bytes, total_bytes),
                bytes,
                total_bytes,
                format!("Downloading {file}"),
            );
        } else {
            let percent = lock_progress().percent;
            set_progress(phase, percent, bytes, 0, format!("Downloading {file}"));
        }
        return;
    }
    if let Some(rest) = text.strip_prefix("Installing ") {
        *installed = installed.saturating_add(1);
        let name = rest.split_whitespace().next().unwrap_or(rest);
        let percent = ((*installed as u64) * 100 / u64::from(packages.max(1))).min(99) as u8;
        let bytes = lock_progress().bytes;
        set_progress(
            "install",
            Some(percent),
            bytes,
            0,
            format!("Installing {name}"),
        );
        return;
    }
    if let Some(rest) = text.strip_prefix("Configuring ") {
        let name = rest.trim_end_matches('.').trim();
        let bytes = lock_progress().bytes;
        set_progress(
            "install",
            Some(100),
            bytes,
            0,
            format!("Configuring {name}"),
        );
    }
}

pub fn install_local(stdin: &mut dyn Read, enable_after_install: Option<bool>) -> Result<(), String> {
    let _write = crate::storage::begin_write()?;
    fs::create_dir_all(paths::OPKG_CACHE).map_err(|e| e.to_string())?;
    let path = unique_temp_file(paths::OPKG_CACHE, "local-extension-")?;
    let mut file = fs::File::create(&path).map_err(|e| e.to_string())?;
    let written = io::copy(&mut stdin.take(paths::MAX_LOCAL_IPK + 1), &mut file)
        .map_err(|e| format!("read local extension package: {e}"))?;
    if written == 0 {
        let _ = fs::remove_file(&path);
        return Err("local extension package is empty".into());
    }
    if written > paths::MAX_LOCAL_IPK {
        let _ = fs::remove_file(&path);
        return Err("local extension package or bundle exceeds 32 MiB".into());
    }
    let result = sys::with_lock(|| install_upload_unlocked(path.to_str().unwrap_or_default(), enable_after_install));
    let _ = fs::remove_file(&path);
    result
}

pub fn install_local_path(filename: &str, enable_after_install: Option<bool>) -> Result<(), String> {
    validate_local_upload_path(filename)?;
    sys::with_lock(|| install_upload_unlocked(filename, enable_after_install))
}

fn install_upload_unlocked(filename: &str, enable_after_install: Option<bool>) -> Result<(), String> {
    let value = inspect_local_upload(filename)?;
    crate::package_policy::validate_local_packages(value.packages.keys().map(String::as_str))?;
    crate::transaction::recover_for_install(&crate::transaction::Layout::default())?;
    lifecycle::migrate_legacy_layout()
        .map_err(|err| format!("migrate extension configuration: {err}"))?;
    install_validated_unlocked(&value.info, &value.paths, enable_after_install)
}

struct UpgradePrep {
    snapshot: crate::transaction::Snapshot,
    enabled_after_install: bool,
    state: crate::state::PluginState,
}

fn enabled_after_install(manifest: &crate::manifest::Manifest, state: &crate::state::PluginState, existing_install: bool, requested: Option<bool>) -> bool {
    if manifest.is_environment() {
        return false;
    }
    if existing_install {
        return state.enabled;
    }
    requested.unwrap_or_else(|| crate::state::starts_enabled(manifest))
}

fn prepare_installed_upgrade(info: &PackageInfo, requested: Option<bool>, packages: BTreeSet<String>) -> Result<UpgradePrep, String> {
    host::validate_device_variant(&info.manifest)?;
    if info.manifest.id == privileged_runtime::OWNER && info.manifest.privileged_runtime.is_none() {
        let layout = privileged_runtime::Layout::default();
        if layout.record.exists() {
            return Err("uninstall the current Samba extension before installing a version without its privileged runtime".into());
        }
    }
    // An uninstall keeps settings but removes the installed versions. Such a
    // new install must honor the checkbox instead of an old disabled record.
    let existing_install = paths::state_path(&info.manifest.id).exists()
        && !installed_versions(&info.manifest.id)?.is_empty();
    let state = read_state(&info.manifest.id)?;
    let enabled_after_install = enabled_after_install(&info.manifest, &state, existing_install, requested);
    if !existing_install && enabled_after_install {
        memory::validate(&info.manifest.id, &info.manifest)?;
    }
    let mut snapshot = crate::transaction::Snapshot::begin(
        &info.manifest.id, info.manifest.privileged_runtime.is_some(),
        crate::transaction::Operation::Install(packages),
    )?;
    let preparation = (|| {
        if state.enabled && existing_install {
            lifecycle::disable_unlocked(&info.manifest.id)?;
        }
        if info.manifest.privileged_runtime.is_some() {
            privileged_runtime::stop(&info.manifest.id)?;
        }
        host::stop_declared_service_units(&info.manifest, false)?;
        host::stop_extension_runtime(&info.manifest.id)?;
        snapshot.capture()
    })();
    if let Err(error) = preparation {
        crate::transaction::failed(&snapshot, format!("prepare extension upgrade: {error}"))?;
    }

    Ok(UpgradePrep {
        snapshot,
        enabled_after_install,
        state,
    })
}

fn commit_installed_package(
    mut prep: UpgradePrep,
    install: impl FnOnce() -> Result<(), String>,
    activate: impl FnOnce(&UpgradePrep) -> Result<(), String>,
) -> Result<(), String> {
    let installed = install();
    // opkg can install dependencies before reporting a failed installation.
    let remembered = prep.snapshot.remember_installed_support();
    match installed.and(remembered).and_then(|()| activate(&prep)) {
        Ok(()) => prep.snapshot.commit(),
        Err(error) => crate::transaction::failed(&prep.snapshot, error),
    }
}

fn activate_installed_package(
    info: &PackageInfo,
    prep: &UpgradePrep,
    runtime: Option<&privileged_runtime::Runtime>,
) -> Result<(), String> {
    log_install_message("Validating installed extension");
    let installed = load_installed(&info.manifest.id, &info.manifest.version)
        .map_err(|e| format!("installed extension failed validation: {e}"))?;
    if installed.manifest.runtime_image != info.manifest.runtime_image {
        return Err("installed runtime image declaration differs from the authenticated package".into());
    }
    if installed.manifest.runtime_identity != info.manifest.runtime_identity {
        return Err("installed runtime identity differs from the authenticated package".into());
    }
    if installed.manifest.continuous_write() != info.manifest.continuous_write()
        || installed.manifest.transaction_write() != info.manifest.transaction_write()
        || installed.manifest.settings_output != info.manifest.settings_output
    {
        return Err("installed storage permission differs from the authenticated package".into());
    }
    if installed.manifest.privileged_runtime != info.manifest.privileged_runtime {
        return Err("installed privileged runtime declaration differs from the authenticated package".into());
    }
    if let Some(runtime) = runtime {
        privileged_runtime::apply(runtime)?;
    }
    crate::runtime_image::record_authenticated(&info.manifest)?;
    if !info.manifest.kernel_modules.is_empty() {
        sys::run(paths::DEPMOD, &["-a".into()])?;
    }
    let mut state = prep.state.clone();
    if state.active_version != info.manifest.version {
        state.active_version = info.manifest.version.clone();
        state.revision += 1;
    }
    state.enabled = prep.enabled_after_install;
    crate::state::normalize_environment(&info.manifest, &mut state);
    write_state(&info.manifest.id, &state)?;
    if state.enabled {
        log_install_message("Activating extension");
        lifecycle::enable_unlocked(&info.manifest.id)?;
        log_install_message("Checking extension startup");
        lifecycle::check_started(&info.manifest.id)?;
    } else if crate::runtime_identity::is_managed(&installed.manifest) {
        crate::dbus_client::reconcile(&installed.manifest.id, state.revision)?;
    }
    crate::runtime_image::validate_install(&installed, state.enabled)?;
    Ok(())
}

fn install_validated_unlocked(info: &PackageInfo, filenames: &[PathBuf], enable_after_install: Option<bool>) -> Result<(), String> {
    let opkg_status = crate::package_policy::read_install_status(Path::new(crate::package_policy::STATUS))?;
    let cache = unique_temp_dir(paths::OPKG_CACHE, "local-cache-")?;
    let tmp = unique_temp_dir(paths::OPKG_CACHE, "local-tmp-")?;
    let result = (|| {
        let mut download = vec!["--download-only", "--force-reinstall", "install"];
        for filename in filenames {
            download.push(filename.to_str().ok_or("invalid local package path")?);
        }
        if crate::network_policy::require("extensions").is_ok() {
            crate::feed_mirrors::download(|| {
                reset_directory(&cache)?;
                reset_directory(&tmp)?;
                download_with_opkg(&tmp, &cache, &opkg_status, &download, 0)
            })?;
        }
        let plan = crate::package_policy::offline_install_arguments(
            &tmp, &cache, filenames, true, info, &opkg_status,
        )?;
        let prep = prepare_installed_upgrade(info, enable_after_install, plan.packages)?;
        commit_installed_package(prep, || {
            run_opkg_progress(
                &tmp, &cache, &plan.arguments.iter().map(String::as_str).collect::<Vec<_>>(),
                "install", 0,
            )
        }, |prep| activate_installed_package(info, prep, plan.runtime.as_ref()))
    })();
    let _ = fs::remove_dir_all(&cache);
    let _ = fs::remove_dir_all(&tmp);
    result
}

fn stop_before_removal(id: &str, state: &crate::state::PluginState, installed: bool) -> Result<(), String> {
    if !installed {
        // There is no active package. Stop known units without running its
        // controller through the regular disable hook.
        let saved = crate::manifest::load_saved_payload(id, &state.active_version)
            .ok().flatten().or_else(|| crate::manifest::load_saved_payload(id, "").ok().flatten());
        if let Some(extension) = saved {
            host::stop_declared_service_units(&extension.manifest, true)?;
            crate::runtime_image::stop(&extension)?;
        }
        return host::stop_extension_runtime(id);
    }
    let helper_active = crate::sandbox::is_active(&paths::helper_unit(id));
    let legacy_active = crate::sandbox::is_active(&paths::unit_name(id));
    if state.enabled {
        lifecycle::disable_unlocked(id)
            .map_err(|err| format!("stop extension before removal: {err}"))?;
    } else if helper_active || legacy_active {
        crate::dbus_client::disable(id, state.revision)
            .map_err(|err| format!("stop extension before removal: {err}"))?;
    } else {
        let _ = crate::dbus_client::disable(id, state.revision);
    }
    if let Ok(extension) =
        load_installed(id, &state.active_version).or_else(|_| load_installed(id, ""))
    {
        host::stop_declared_service_units(&extension.manifest, true)
            .map_err(|err| format!("stop extension service before removal: {err}"))?;
    }
    host::stop_extension_runtime(id)
        .map_err(|err| format!("stop extension runtime before removal: {err}"))
}

pub fn remove_package(name: &str) -> Result<(), String> {
    if name == privileged_runtime::PACKAGE {
        return Err("Remove the Samba frontend with `onekvm-extension remove samba` to remove its privileged runtime".into());
    }
    if crate::system_plugin::load_system_plugins()?.contains_key(name) {
        return Err("native plugin packages are managed by the system image".into());
    }
    let package_name = resolve_extension_package(name)
        .map_err(|_| "remove accepts an extension id or onekvm-extension-* package name")?;
    let id = package_name.trim_start_matches("onekvm-extension-");
    sys::with_lock(|| {
        crate::transaction::recover_all(true)?;
        remove_unlocked(id, false)
    })
}

pub fn purge(id: &str) -> Result<(), String> {
    if crate::system_plugin::load_system_plugins()?.contains_key(id) {
        return Err("native plugin packages are managed by the system image".into());
    }
    if !paths::valid_id(id) {
        return Err(format!("invalid extension id {id:?}"));
    }
    sys::with_lock(|| {
        crate::transaction::recover_all(true)?;
        remove_unlocked(id, true)
    })
}

fn remove_local_payload(id: &str) -> Result<(), String> {
    for root in [paths::APPS_ROOT, paths::RUNTIME_ROOT] {
        remove_extension_tree(&Path::new(root).join(id)).map_err(|err| err.to_string())?;
    }
    crate::state::remove_authorization(id);
    Ok(())
}

fn remove_privileged_runtime(runtime: &privileged_runtime::Removal) -> Result<(), String> {
    let layout = privileged_runtime::Layout::default();
    if runtime.drift.is_some() {
        // opkg follows parent directories when unlinking listed paths.
        // Remove the owned tree first so symlink drift cannot redirect it.
        privileged_runtime::remove_owned_path(&layout.payload)?;
    }
    let status = fs::read_to_string(crate::package_policy::STATUS).map_err(|err| err.to_string())?;
    if privileged_runtime::package_present(&status) {
        sys::opkg(&["remove", privileged_runtime::PACKAGE])?;
    }
    privileged_runtime::clear(&layout)
}

fn remove_unlocked(id: &str, purge: bool) -> Result<(), String> {
    let status = fs::read_to_string(crate::package_policy::STATUS).map_err(|err| err.to_string())?;
    let package = format!("onekvm-extension-{id}");
    let installed = crate::package_policy::installed_package(&status, &package);
    let present = crate::package_policy::package_states(&status, &package)
        .any(|state| !matches!(state, "not-installed" | "config-files"));
    crate::package_policy::reject_installed_scripts(
        Path::new(crate::package_policy::INFO), &package,
    )?;
    let layout = privileged_runtime::Layout::default();
    let runtime = if id == privileged_runtime::OWNER {
        privileged_runtime::check_removal(&status, Path::new(crate::package_policy::INFO), &layout)?
    } else {
        None
    };
    let snapshot = crate::transaction::Snapshot::begin(id, runtime.is_some(), crate::transaction::Operation::Remove)?;
    let drift = runtime.as_ref().and_then(|runtime| runtime.drift.as_deref());
    remove_transaction(snapshot, |snapshot| {
        if let Some(error) = drift {
            eprintln!("Removing Samba runtime with payload drift: {error}");
        }
        if runtime.is_some() {
            privileged_runtime::quarantine_units(&layout, sys::run)?;
        }
        stop_before_removal(id, &snapshot.state, installed)?;
        if runtime.is_some() {
            privileged_runtime::stop(id)?;
        }
        snapshot.capture()?;
        if present {
            sys::opkg(&["remove", &package])?;
        }
        if let Some(runtime) = runtime.as_ref() {
            remove_privileged_runtime(runtime)?;
        }
        crate::runtime_image::forget_authenticated(id)?;
        remove_local_payload(id)?;
        if purge {
            remove_extension_tree(&Path::new(paths::APP_DATA_ROOT).join(id))
                .map_err(|err| err.to_string())?;
            match fs::remove_file(paths::state_path(id)) {
                Ok(()) => (),
                Err(err) if err.kind() == io::ErrorKind::NotFound => (),
                Err(err) => return Err(err.to_string()),
            }
        } else if paths::state_path(id).exists() {
            let mut state = read_state(id)?;
            state.enabled = false;
            state.active_version.clear();
            state.revision += 1;
            write_state(id, &state)?;
        }
        Ok(())
    })
}

fn remove_transaction(
    mut snapshot: crate::transaction::Snapshot,
    remove: impl FnOnce(&mut crate::transaction::Snapshot) -> Result<(), String>,
) -> Result<(), String> {
    match remove(&mut snapshot) {
        Ok(()) => snapshot.commit(),
        Err(error) => crate::transaction::failed(&snapshot, error),
    }
}

// Core's CLI children have CAP_CHOWN, but deliberately lack DAC_OVERRIDE.
// Stopped extensions own their private data directories. Take directory
// ownership before removing them; unlink symlinks without visiting targets.
pub(crate) fn remove_extension_tree(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() {
        return fs::remove_file(path);
    }
    let owner = unsafe { libc::geteuid() };
    if metadata.uid() != owner {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        if unsafe { libc::lchown(name.as_ptr(), owner, u32::MAX) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(metadata.mode() | 0o700))?;
    for entry in fs::read_dir(path)? {
        remove_extension_tree(&entry?.path())?;
    }
    fs::remove_dir(path)
}

fn package_installed_version(name: &str) -> (String, bool) {
    let Ok(output) = sys::opkg_output(&["status", name]) else {
        return (String::new(), false);
    };
    let Ok(fields) = parse_control(&output) else {
        return (String::new(), false);
    };
    if fields
        .get("Status")
        .is_some_and(|status| status.ends_with(" installed"))
    {
        (fields.get("Version").cloned().unwrap_or_default(), true)
    } else {
        (String::new(), false)
    }
}

fn opkg_architectures() -> Result<BTreeSet<String>, String> {
    let output = sys::opkg_output(&["print-architecture"])?;
    let mut result = BTreeSet::new();
    for line in String::from_utf8_lossy(&output).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[0] == "arch" {
            result.insert(fields[1].to_owned());
        }
    }
    if result.is_empty() {
        return Err("opkg returned no accepted architectures".into());
    }
    Ok(result)
}

fn unique_temp_dir(root: &str, prefix: &str) -> Result<PathBuf, String> {
    for n in 0..1000 {
        let path = Path::new(root).join(format!("{prefix}{}-{n}", std::process::id()));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.to_string()),
        }
    }
    Err("create temporary directory".into())
}

fn unique_temp_file(root: &str, prefix: &str) -> Result<PathBuf, String> {
    for n in 0..1000 {
        let path = Path::new(root).join(format!("{prefix}{}-{n}.upload", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => return Ok(path),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.to_string()),
        }
    }
    Err("create temporary file".into())
}

#[cfg(test)]
mod tests {
    use super::{
        download_percent, parse_content_length, parse_output_percent, validate_local_upload_path,
    };

    #[test]
    fn async_install_retains_the_manager_lock_after_start_returns() {
        use crate::sys;
        use std::os::fd::AsRawFd;
        use std::sync::mpsc;
        use std::time::Duration;

        sys::with_test_manager_lock_file(|lock| {
            let (entered, worker) = mpsc::channel();
            let (finish, resume) = mpsc::channel();
            sys::try_with_inventory_lock(|| {
                super::start_install_job("onekvm-extension-test", 0, move |_| {
                    entered.send(sys::manager_fd()).unwrap();
                    resume
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|err| err.to_string())
                })
            })
            .unwrap();

            let worker_fd = worker.recv_timeout(Duration::from_secs(5)).unwrap();
            let concurrent_request = sys::try_with_inventory_lock(|| Ok(()));
            finish.send(()).unwrap();
            super::join_install_job().unwrap();
            assert!(worker_fd >= 0, "async install worker lost the manager lock descriptor");
            assert_eq!(concurrent_request, Err(sys::BUSY.into()));
            sys::assert_flock_released(lock.as_raw_fd(), "async install manager lock");
        });
    }

    #[test]
    fn install_and_remove_commit_their_support_bookkeeping() {
        use crate::transaction::{test_support_record, Operation, Snapshot};
        let root = std::env::temp_dir().join(format!("onekvm-install-commit-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let status = root.join("status");
        let base = test_support_record(&root, "existing", "");
        std::fs::write(&status, &base).unwrap();
        let snapshot = Snapshot::test_fixture(
            &root, "example", Operation::Install(["existing".into(), "support".into()].into()),
            |_, _| panic!("install should not remove packages"),
        );
        let prep = super::UpgradePrep { snapshot, enabled_after_install: false, state: Default::default() };
        let retained = format!("{base}{}", test_support_record(&root, "support", ""));
        let frontend = test_support_record(&root, "onekvm-extension-example", "Depends: support\n");
        super::commit_installed_package(
            prep,
            || std::fs::write(&status, format!("{retained}{frontend}")).map_err(|err| err.to_string()),
            |_| Ok(()),
        ).unwrap();

        let ledger = root.join("onekvm-extension-support/managed-v1");
        let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&ledger).unwrap()).unwrap();
        assert_eq!(json["packages"]["support"]["owner"], "example");
        assert!(json["packages"]["existing"].is_null());

        let snapshot = Snapshot::test_fixture(&root, "example", Operation::Remove, |directory, packages| {
            assert_eq!(packages, &["support".into()].into());
            let root = directory.parent().unwrap();
            std::fs::write(root.join("status"), test_support_record(root, "existing", "")).unwrap();
            Ok(())
        });
        super::remove_transaction(snapshot, |_| {
            std::fs::write(&status, retained).map_err(|err| err.to_string())
        }).unwrap();
        assert_eq!(std::fs::read_to_string(status).unwrap(), base);
        let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&ledger).unwrap()).unwrap();
        assert_eq!(json["packages"], serde_json::json!({}));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn install_and_remove_failures_roll_back_instead_of_committing() {
        use crate::transaction::{Operation, Snapshot};

        let root = std::env::temp_dir().join(format!("onekvm-install-rollback-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let status = root.join("status");
        let marker = root.join("rolled-back");
        let rollback = |snapshot: &Snapshot, _restart| {
            std::fs::write(snapshot.rollback_fixture_root().join("rolled-back"), "restored")
                .map_err(|err| err.to_string())
        };

        std::fs::write(&status, "").unwrap();
        let install = Snapshot::test_fixture(&root, "install", Operation::Install(Default::default()), |_, _| {
            panic!("failed install must not collect support")
        }).with_test_rollback(rollback);
        let prep = super::UpgradePrep { snapshot: install, enabled_after_install: false, state: Default::default() };
        let error = super::commit_installed_package(prep, || Ok(()), |_| Err("activation failed".into())).unwrap_err();
        assert_eq!(error, "activation failed; previous extension restored");
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "restored");
        assert!(!root.join("transactions/install").exists());

        std::fs::remove_file(&marker).unwrap();
        let remove = Snapshot::test_fixture(&root, "remove", Operation::Remove, |_, _| {
            panic!("failed removal must not collect support")
        }).with_test_rollback(rollback);
        let error = super::remove_transaction(remove, |_| Err("uninstall failed".into())).unwrap_err();
        assert_eq!(error, "uninstall failed; previous extension restored");
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "restored");
        assert!(!root.join("transactions/remove").exists());
        assert!(!root.join("onekvm-extension-support/managed-v1").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn new_installation_honors_enable_choice_and_legacy_defaults() {
        let mut manifest = crate::manifest::Manifest::default();
        manifest.kind = "service".into();
        let state = crate::state::PluginState::default();
        for default in [false, true] {
            manifest.default_enabled = default;
            assert_eq!(super::enabled_after_install(&manifest, &state, false, None), default);
            assert!(super::enabled_after_install(&manifest, &state, false, Some(true)));
            assert!(!super::enabled_after_install(&manifest, &state, false, Some(false)));
        }
        manifest.kind = "cloud-provider".into();
        assert!(!super::enabled_after_install(&manifest, &state, false, None));
    }

    #[test]
    fn upgrade_preserves_enabled_intent_and_environments_never_start() {
        let mut manifest = crate::manifest::Manifest::default();
        manifest.kind = "service".into();
        for enabled in [false, true] {
            let state = crate::state::PluginState { enabled, ..Default::default() };
            for requested in [None, Some(false), Some(true)] {
                assert_eq!(super::enabled_after_install(&manifest, &state, true, requested), enabled);
            }
        }
        manifest.kind = "environment".into();
        let state = crate::state::PluginState { enabled: true, ..Default::default() };
        for exists in [false, true] {
            assert!(!super::enabled_after_install(&manifest, &state, exists, Some(true)));
        }
    }

    #[test]
    fn installation_log_keeps_a_bounded_utf8_tail_and_final_failure() {
        let mut progress = super::InstallProgress::idle();
        super::append_log(&mut progress, &"正在下载\n".repeat(10000));
        super::append_log(
            &mut progress,
            "health check failed; previous extension restored",
        );
        assert!(progress.log_truncated);
        assert!(progress.log.len() <= super::MAX_INSTALL_LOG_BYTES);
        assert!(progress
            .log
            .ends_with("health check failed; previous extension restored\n"));
        assert!(progress.log.contains("正在下载"));
        let reset = super::InstallProgress::idle();
        assert!(reset.log.is_empty());
        assert!(!reset.log_truncated);
    }

    #[test]
    fn purge_cleans_private_directories_without_following_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("onekvm-purge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data/private")).unwrap();
        std::fs::create_dir(root.join("outside")).unwrap();
        std::fs::write(root.join("outside/keep"), b"preserve").unwrap();
        std::fs::write(root.join("data/private/script"), b"REM").unwrap();
        std::os::unix::fs::symlink(root.join("outside"), root.join("data/link")).unwrap();
        std::fs::set_permissions(
            root.join("data/private"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        super::remove_extension_tree(&root.join("data")).unwrap();
        assert!(!root.join("data").exists());
        assert_eq!(
            std::fs::read(root.join("outside/keep")).unwrap(),
            b"preserve"
        );
        super::remove_extension_tree(&root.join("missing")).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_paths_outside_staging() {
        assert!(validate_local_upload_path("/tmp/evil.ipk").is_err());
        assert!(
            validate_local_upload_path("/var/tmp/onekvm/extension-uploads/../x.upload").is_err()
        );
    }

    #[test]
    fn standalone_samba_runtime_is_rejected_before_network_or_opkg() {
        let error = super::install_package(crate::privileged_runtime::PACKAGE).unwrap_err();
        assert!(error.contains("Install the Samba frontend from the OneKVM release-signed feed"));
        assert_eq!(super::resolve_extension_package("samba").unwrap(), "onekvm-extension-samba");
        let error = super::remove_package(crate::privileged_runtime::PACKAGE).unwrap_err();
        assert!(error.contains("onekvm-extension remove samba"));
    }

    #[test]
    fn download_percent_caps_before_completion() {
        assert_eq!(download_percent(0, 100), Some(0));
        assert_eq!(download_percent(50, 100), Some(50));
        assert_eq!(download_percent(100, 100), Some(99));
        assert_eq!(download_percent(10, 0), None);
    }

    #[test]
    fn parses_wget_and_opkg_percent_tokens() {
        assert_eq!(parse_output_percent("  45% |****      |  234k"), Some(45));
        assert_eq!(
            parse_output_percent("foo.ipk              12% |***         |  12345"),
            Some(12)
        );
        assert_eq!(parse_output_percent("Downloading package"), None);
        assert_eq!(parse_output_percent("101% complete"), None);
    }

    #[test]
    fn parses_wget_content_length() {
        assert_eq!(
            parse_content_length("Length: 1234567 (1.1M)"),
            Some(1_234_567)
        );
        assert_eq!(parse_content_length("length: 80"), Some(80));
        assert_eq!(parse_content_length("Downloading foo.ipk"), None);
    }
}
