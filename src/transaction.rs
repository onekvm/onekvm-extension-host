//! Recoverable transactions for one extension's payload, data and package state.
//! Rollback and uninstall remove recorded dependencies that have no users.
use crate::{
    control,
    paths, privileged_runtime,
    state::{self, PluginState},
    sys,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const ROOT: &str = "/data/pkg-state/extensions/transactions";
use crate::package_policy::{INFO, STATUS};

#[derive(Clone)]
struct Layout {
    root: PathBuf,
    apps: PathBuf,
    data: PathBuf,
    info: PathBuf,
    status: PathBuf,
    privileged: privileged_runtime::Layout,
    notify: fn() -> Result<(), String>,
    remove_support: fn(&Path, &BTreeSet<String>) -> Result<(), String>,
}
impl Default for Layout {
    fn default() -> Self {
        Self {
            root: ROOT.into(),
            apps: paths::APPS_ROOT.into(),
            data: paths::APP_DATA_ROOT.into(),
            info: INFO.into(),
            status: STATUS.into(),
            privileged: privileged_runtime::Layout::default(),
            notify: crate::contributions::changed,
            remove_support: remove_opkg_dependencies,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(skip)]
    layout: Layout,
    id: String,
    pub state: PluginState,
    state_exists: bool,
    prepared: bool,
    packages: BTreeSet<String>,
    status: String,
    #[serde(default)]
    full_status: Option<String>,
    #[serde(default)]
    privileged: bool,
    #[serde(default)]
    install_candidates: BTreeSet<String>,
    #[serde(default)]
    removal_database: Option<PackageDatabase>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PackageDatabase {
    directory: PathBuf,
    build_id: Option<String>,
    kernel_magic: Option<String>,
}

impl PackageDatabase {
    fn open(layout: &Layout) -> Result<Self, String> {
        let directory = layout.status.parent().ok_or("missing opkg directory")?
            .canonicalize().map_err(|err| err.to_string())?;
        let read_marker = |name| read_optional(&directory.join(name));
        Ok(Self {
            build_id: read_marker(".baseline-build-id")?,
            kernel_magic: read_marker(".baseline-kernel-magic")?,
            directory,
        })
    }

    fn support_path(&self, id: &str) -> PathBuf {
        self.directory.join("onekvm-extension-support").join(format!("{id}.json"))
    }
}

// The marker is written after frontend changes succeed. Once present, recovery
// finishes support bookkeeping without restoring an uninstalled frontend.
#[derive(Serialize, Deserialize)]
enum SupportCommit {
    Install { database: PackageDatabase, packages: BTreeSet<String> },
    Remove { database: PackageDatabase },
}

fn read_optional(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("read {}: {err}", path.display())),
    }
}

fn package_name(paragraph: &str) -> &str {
    paragraph
        .lines()
        .find_map(|line| line.strip_prefix("Package: "))
        .unwrap_or_default()
        .trim()
}

fn present_packages(status: &str) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    let mut packages = BTreeMap::new();
    for stanza in status.split("\n\n").filter(|part| !part.trim().is_empty()) {
        let fields = control::parse_control(stanza.as_bytes())?;
        if fields.get("Status").is_some_and(|state| {
            !matches!(state.split_whitespace().last(), Some("not-installed" | "config-files"))
        }) {
            let name = fields.get("Package").ok_or("missing package name in rollback status")?;
            packages.insert(name.clone(), fields);
        }
    }
    Ok(packages)
}

fn dependency_parts(expression: &str) -> (&str, &str, &str) {
    let mut parts = expression.trim().split(|c: char| c.is_whitespace() || matches!(c, '(' | ')'))
        .filter(|part| !part.is_empty());
    (parts.next().unwrap_or_default(), parts.next().unwrap_or_default(), parts.next().unwrap_or_default())
}

fn unused_dependencies(status: &str, candidates: &BTreeSet<String>) -> Result<BTreeSet<String>, String> {
    let packages = present_packages(status)?;
    let mut providers = BTreeMap::<&str, BTreeSet<(&str, &str)>>::new();
    for (name, fields) in &packages {
        let version = fields.get("Version").map_or("", String::as_str);
        providers.entry(name).or_default().insert((name, version));
        if let Some(provides) = fields.get("Provides") {
            for (alias, _, version) in provides.split(',').map(dependency_parts) {
                providers.entry(alias).or_default().insert((name, version));
            }
        }
    }
    let mut unused: BTreeSet<_> = candidates.iter().filter(|name| packages.contains_key(*name)).cloned().collect();
    let mut queue: Vec<_> = packages.keys().filter(|name| !unused.contains(*name)).map(String::as_str).collect();
    while let Some(name) = queue.pop() {
        let fields = &packages[name];
        for expression in ["Depends", "Pre-Depends"].iter().filter_map(|key| fields.get(*key))
            .flat_map(|value| value.split(','))
        {
            let mut matches = expression.split('|').map(dependency_parts).flat_map(|(name, compare, required)| {
                providers.get(name).into_iter().flatten().filter(move |(_, version)| {
                    compare.is_empty() || (!version.is_empty() && control::version_matches(version, compare, required))
                })
            }).peekable();
            let Some(&&(provider, _)) = matches.peek() else { continue };
            if matches.all(|(provider, _)| unused.contains(*provider)) {
                unused.remove(provider);
                queue.push(provider);
            }
        }
    }
    Ok(unused)
}

fn owned_packages(status: &str, id: &str, layout: &Layout) -> BTreeSet<String> {
    let root = format!("onekvm-extension-{id}");
    let owned = layout.apps.join(id);
    status
        .split("\n\n")
        .filter_map(|paragraph| {
            let name = package_name(paragraph);
            if name == root {
                return Some(name.to_string());
            }
            if !name.starts_with(&format!("{root}-"))
                || paragraph.contains("X-OneKVM-Extension-Manifest:")
            {
                return None;
            }
            let files = fs::read_to_string(layout.info.join(format!("{name}.list"))).ok()?;
            let mut has_owned = false;
            for file in files.lines().filter(|line| !line.is_empty()) {
                let file = Path::new(file);
                if file.starts_with(&owned) {
                    has_owned = true;
                } else if !owned.starts_with(file) {
                    return None;
                }
            }
            has_owned.then(|| name.to_string())
        })
        .collect()
}

pub(crate) fn snapshot_payload_size(id: &str) -> Result<u64, String> {
    let layout = Layout::default();
    let mut pending = vec![layout.apps.join(id), layout.data.join(id)];
    let mut bytes = 0u64;
    while let Some(path) = pending.pop() {
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("estimate rollback space for {}: {error}", path.display())),
        };
        // Include a tar header and block padding for each entry.
        bytes = bytes.saturating_add(512);
        if metadata.is_dir() {
            for entry in fs::read_dir(&path).map_err(|error| error.to_string())? {
                pending.push(entry.map_err(|error| error.to_string())?.path());
            }
        } else if metadata.is_file() {
            bytes = bytes.saturating_add(metadata.len().saturating_add(511) / 512 * 512);
        }
    }
    Ok(bytes)
}

pub enum Operation {
    Install(BTreeSet<String>),
    Remove,
    Change,
}

impl Snapshot {
    fn directory(&self) -> PathBuf {
        self.layout.root.join(&self.id)
    }
    fn payload_lock(&self) -> Result<File, String> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(self.directory().join("payload.lock"))
            .map_err(|e| e.to_string())?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(file)
    }
    fn save(&self) -> Result<(), String> {
        sys::atomic_write(
            &self.directory().join("journal.json"),
            &serde_json::to_vec(self).map_err(|e| e.to_string())?,
            0o600,
        )
    }
    /// Persist original state before disabling, so interruption during quiesce
    /// can be recovered without requiring a complete payload snapshot.
    pub fn begin(id: &str, privileged: bool, operation: Operation) -> Result<Self, String> {
        if !paths::valid_id(id) {
            return Err("invalid transaction extension id".into());
        }
        Self::begin_at(id, privileged, Layout::default(), state::read_state(id)?, paths::state_path(id).exists(), operation)
    }

    #[cfg(test)]
    pub(crate) fn test_fixture(
        root: &Path,
        id: &str,
        operation: Operation,
        remove_support: fn(&Path, &BTreeSet<String>) -> Result<(), String>,
    ) -> Self {
        let layout = Layout {
            root: root.join("transactions"),
            status: root.join("status"),
            info: root.join("info"),
            apps: root.join("apps"),
            notify: || Ok(()),
            remove_support,
            ..Layout::default()
        };
        Self::begin_at(id, false, layout, PluginState::default(), false, operation).unwrap()
    }

    fn begin_at(id: &str, privileged: bool, layout: Layout, state: PluginState, state_exists: bool, operation: Operation) -> Result<Self, String> {
        if layout.root.join(id).exists() {
            return Err(format!("unfinished extension transaction: {id}"));
        }
        let full_status = fs::read_to_string(&layout.status).map_err(|error| format!("snapshot opkg status: {error}"))?;
        let mut packages = owned_packages(&full_status, id, &layout);
        if privileged {
            packages.insert(privileged_runtime::PACKAGE.into());
        }
        let status = full_status
            .split("\n\n")
            .filter(|part| packages.contains(package_name(part)))
            .collect::<Vec<_>>()
            .join("\n\n");
        let (install_candidates, removal_database) = match operation {
            Operation::Install(candidates) => {
                let before: BTreeSet<_> = full_status.split("\n\n").map(package_name).collect();
                let candidates = candidates.into_iter()
                    .filter(|name| !before.contains(name.as_str()) && !packages.contains(name))
                    .collect();
                (candidates, None)
            }
            Operation::Remove => (BTreeSet::new(), Some(PackageDatabase::open(&layout)?)),
            Operation::Change => (BTreeSet::new(), None),
        };
        let snapshot = Self {
            layout,
            id: id.into(),
            state,
            state_exists,
            prepared: false,
            packages,
            status,
            full_status: Some(full_status),
            privileged,
            install_candidates,
            removal_database,
        };
        if let Err(error) = snapshot.save() {
            let _ = crate::install::remove_extension_tree(&snapshot.directory());
            return Err(error);
        }
        Ok(snapshot)
    }

    /// Must be called after all extension processes have stopped.
    pub fn capture(&mut self) -> Result<(), String> {
        if !has_payload_access() {
            crate::dbus_client::transaction("CaptureTransaction", &self.id)?;
            *self = load(&self.id)?;
            return Ok(());
        }
        self.capture_local()
    }
    fn capture_local(&mut self) -> Result<(), String> {
        let _lock = self.payload_lock()?;
        let path = self.directory().join("payload.tar");
        let file = File::create(&path).map_err(|e| e.to_string())?;
        let mut archive = tar::Builder::new(file);
        archive.follow_symlinks(false);
        for (key, path) in [
            ("apps", self.layout.apps.join(&self.id)),
            ("data", self.layout.data.join(&self.id)),
        ] {
            if fs::symlink_metadata(&path).is_ok() {
                archive
                    .append_dir_all(key, path)
                    .map_err(|e| e.to_string())?;
            }
        }
        if self.privileged {
            for (key, path) in [
                ("privileged-payload", &self.layout.privileged.payload),
                ("privileged-state", &self.layout.privileged.state),
            ] {
                match fs::symlink_metadata(path) {
                    Ok(metadata) if metadata.is_dir() => archive.append_dir_all(key, path),
                    Ok(_) => archive.append_path_with_name(path, key),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.to_string()),
                }.map_err(|e| e.to_string())?;
            }
            let record = &self.layout.privileged.record;
            if record.exists() {
                archive.append_path_with_name(record, "privileged-record").map_err(|e| e.to_string())?;
            }
        }
        if let Ok(entries) = fs::read_dir(&self.layout.info) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if self
                    .packages
                    .iter()
                    .any(|package| name.starts_with(&format!("{package}.")))
                {
                    archive
                        .append_path_with_name(entry.path(), Path::new("info").join(name))
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        archive
            .into_inner()
            .map_err(|e| e.to_string())?
            .sync_all()
            .map_err(|e| e.to_string())?;
        self.prepared = true;
        self.save()
    }
    pub fn commit(&self) -> Result<(), String> {
        self.commit_with(None)
    }

    pub fn commit_install(&self) -> Result<(), String> {
        self.commit_with(self.install_support_commit()?)
    }

    fn install_support_commit(&self) -> Result<Option<SupportCommit>, String> {
        if self.install_candidates.is_empty() {
            return Ok(None);
        }
        let database = PackageDatabase::open(&self.layout)?;
        let status = fs::read_to_string(&self.layout.status).map_err(|err| err.to_string())?;
        let owned = owned_packages(&status, &self.id, &self.layout);
        let installed = present_packages(&status)?;
        let packages = self.install_candidates.iter().filter(|name| {
            !owned.contains(*name) && installed.get(*name).is_some_and(|fields| {
                !fields.contains_key("X-OneKVM-Extension-Manifest")
            })
        }).cloned().collect();
        Ok(Some(SupportCommit::Install { database, packages }))
    }

    pub fn commit_removal(&self) -> Result<(), String> {
        let database = self.removal_database.clone().ok_or("missing opkg removal scope")?;
        self.commit_with(Some(SupportCommit::Remove { database }))
    }

    fn commit_with(&self, action: Option<SupportCommit>) -> Result<(), String> {
        let _lock = self.payload_lock()?;
        // Mark committed before cleanup: a cleanup failure must never undo a
        // healthy upgrade on the next invocation.
        let directory = self.directory();
        let has_support_action = action.is_some();
        write_commit_marker(&directory, action)?;
        let notified = (self.layout.notify)();
        match enqueue_committed(&self.layout, &self.id, &directory) {
            Ok(_) if has_support_action => retry_committed(&self.layout, Some(&self.id)),
            Ok(pending) => {
                if let Err(error) = crate::install::remove_extension_tree(&pending) {
                    report_pending(&pending, &error.to_string());
                }
            }
            Err(error) => report_pending(&directory, &error),
        }
        notified
    }
    pub fn rollback(&self, restart: bool) -> Result<(), String> {
        self.rollback_with(
            || self.stop_for_rollback(),
            || self.restore_payload(),
            remove_opkg_dependencies,
            || self.restore_state(restart),
        )
    }

    fn rollback_with(
        &self,
        quiesce: impl FnOnce() -> Result<(), String>,
        restore_payload: impl FnOnce() -> Result<(), String>,
        remove: impl FnOnce(&Path, &BTreeSet<String>) -> Result<(), String>,
        restore_state: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        quiesce()?;
        if self.prepared {
            restore_payload()?;
            self.remove_new_dependencies_with(remove)?;
        }
        restore_state()
    }

    fn stop_for_rollback(&self) -> Result<(), String> {
        // A timed-out D-Bus call may still own archive I/O in the host. Wait
        // before touching data or restarting the old process; commit also
        // locks before cleanup, so a late capture cannot recreate its journal.
        drop(self.payload_lock()?);
        if let Ok(installed) = crate::manifest::load_installed(&self.id, "") {
            crate::host::stop_declared_service_units(&installed.manifest, false)?;
        }
        crate::host::stop_extension_runtime(&self.id)?;
        if self.privileged {
            privileged_runtime::stop(&self.id)?;
        }
        Ok(())
    }

    fn restore_state(&self, restart: bool) -> Result<(), String> {
        let current = match state::read_state(&self.id) {
            Ok(state) => state,
            Err(_) => {
                fs::remove_file(paths::state_path(&self.id)).map_err(|e| e.to_string())?;
                PluginState::default()
            }
        };
        let mut restored = self.state.clone();
        restored.revision = current.revision.max(restored.revision).saturating_add(1);
        restored.lifecycle_revision = current
            .lifecycle_revision
            .max(restored.lifecycle_revision)
            .saturating_add(1);
        state::write_state(&self.id, &restored)?;
        if !self.state_exists {
            fs::remove_file(paths::state_path(&self.id)).map_err(|e| e.to_string())?;
        }
        if restart
            && restored.enabled
            && crate::manifest::load_installed_optional(&self.id, &restored.active_version)?
                .is_some()
        {
            crate::lifecycle::enable_unlocked(&self.id)?;
        }
        crate::contributions::changed()?;
        self.commit()
    }

    fn remove_new_dependencies_with(&self, remove: impl FnOnce(&Path, &BTreeSet<String>) -> Result<(), String>) -> Result<(), String> {
        let Some(current) = remove_unused_support(
            &self.layout, &self.directory(), &self.install_candidates, remove,
        )? else { return Ok(()) };
        if let Some(original) = &self.full_status {
            let records = |status: &str| -> BTreeSet<String> {
                status.split("\n\n").map(str::trim).filter(|part| !part.is_empty())
                    .map(str::to_owned).collect()
            };
            if records(&current) == records(original) {
                sys::atomic_write(&self.layout.status, original.as_bytes(), 0o644)?;
            }
        }
        Ok(())
    }
    fn restore_payload(&self) -> Result<(), String> {
        if !has_payload_access() {
            return crate::dbus_client::transaction("RestoreTransaction", &self.id);
        }
        self.restore_payload_local()
    }
    fn restore_payload_local(&self) -> Result<(), String> {
        self.restore_payload_with(sys::run)
    }

    fn restore_payload_with(&self, run: impl Fn(&str, &[String]) -> Result<(), String>) -> Result<(), String> {
        let _lock = self.payload_lock()?;
        for path in [
            self.layout.apps.join(&self.id),
            self.layout.data.join(&self.id),
        ] {
            if path.exists() {
                crate::install::remove_extension_tree(&path).map_err(|e| e.to_string())?;
            }
        }
        let status = fs::read_to_string(&self.layout.status)
            .map_err(|error| format!("read opkg status for rollback: {error}"))?;
        if self.privileged {
            privileged_runtime::clear_layout(&self.layout.privileged, run)?;
        }
        let mut packages = owned_packages(&status, &self.id, &self.layout);
        packages.extend(self.packages.iter().cloned());
        packages.insert(format!("onekvm-extension-{}", self.id));
        if let Ok(entries) = fs::read_dir(&self.layout.info) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if packages
                    .iter()
                    .any(|package| name.starts_with(&format!("{package}.")))
                {
                    fs::remove_file(entry.path()).map_err(|e| e.to_string())?;
                }
            }
        }
        let mut archive = tar::Archive::new(
            File::open(self.directory().join("payload.tar")).map_err(|e| e.to_string())?,
        );
        let mut metadata = Vec::new();
        for entry in archive.entries().map_err(|e| e.to_string())? {
            let mut entry = entry.map_err(|e| e.to_string())?;
            let relative = entry.path().map_err(|e| e.to_string())?.into_owned();
            if relative
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
            {
                return Err("invalid snapshot path".into());
            }
            let mut parts = relative.components();
            let root = parts.next().ok_or("empty snapshot path")?.as_os_str();
            let base = if root == "apps" {
                self.layout.apps.join(&self.id)
            } else if root == "data" {
                self.layout.data.join(&self.id)
            } else if self.privileged && root == "privileged-payload" {
                self.layout.privileged.payload.clone()
            } else if self.privileged && root == "privileged-state" {
                self.layout.privileged.state.clone()
            } else if self.privileged && root == "privileged-record" && parts.as_path().as_os_str().is_empty() {
                self.layout.privileged.record.clone()
            } else if root == "info" {
                self.layout.info.clone()
            } else {
                return Err("invalid snapshot root".into());
            };
            let target = if parts.as_path().as_os_str().is_empty() {
                base
            } else {
                base.join(parts.as_path())
            };
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let kind = entry.header().entry_type();
            if kind.is_dir() {
                fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            } else if kind.is_symlink() {
                symlink(
                    entry
                        .link_name()
                        .map_err(|e| e.to_string())?
                        .ok_or("missing snapshot link")?,
                    &target,
                )
                .map_err(|e| e.to_string())?;
            } else if kind.is_file() {
                let mut output = File::create(&target).map_err(|e| e.to_string())?;
                std::io::copy(&mut entry, &mut output).map_err(|e| e.to_string())?;
                output.sync_all().map_err(|e| e.to_string())?;
            } else {
                return Err("unsupported snapshot entry".into());
            }
            metadata.push((
                target,
                kind.is_symlink(),
                entry.header().mode().map_err(|e| e.to_string())?,
                entry.header().uid().map_err(|e| e.to_string())? as u32,
                entry.header().gid().map_err(|e| e.to_string())? as u32,
                entry.header().mtime().map_err(|e| e.to_string())?,
            ));
        }
        // Restore permissions before numeric ownership; Core's child may lack
        // CAP_FOWNER. Parents stay accessible until their children are restored.
        for (path, link, mode, uid, gid, mtime) in metadata.into_iter().rev() {
            if !link {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))
                    .map_err(|e| e.to_string())?;
            }
            let path =
                std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
            let times = [libc::timespec {
                tv_sec: mtime as libc::time_t,
                tv_nsec: 0,
            }; 2];
            if unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
            if unsafe { libc::lchown(path.as_ptr(), uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
        self.restore_status(&status, &packages)
    }

    fn restore_status(&self, current: &str, packages: &BTreeSet<String>) -> Result<(), String> {
        fn other_records<'a>(status: &'a str, packages: &BTreeSet<String>) -> Vec<&'a str> {
            status
                .split("\n\n")
                .map(str::trim)
                .filter(|part| !part.is_empty() && !packages.contains(package_name(part)))
                .collect()
        }
        let saved_records: BTreeSet<_> = self.full_status.as_deref()
            .into_iter()
            .flat_map(|status| other_records(status, packages))
            .collect();
        let mut restored = other_records(current, packages);
        if let Some(original) = &self.full_status {
            // opkg can persist a want-install record even when it never
            // unpacked the candidate. Preserve prior records, never new ones.
            restored.retain(|record| saved_records.contains(record) || !record.lines().any(|line| {
                line.strip_prefix("Status: ").is_some_and(|state| {
                    state.starts_with("install ") && state.ends_with(" not-installed")
                })
            }));
            if restored.iter().copied().collect::<BTreeSet<_>>() == saved_records {
                return sys::atomic_write(&self.layout.status, original.as_bytes(), 0o644);
            }
        }
        if !self.status.is_empty() {
            restored.push(&self.status);
        }
        sys::atomic_write(
            &self.layout.status,
            format!("{}\n\n", restored.join("\n\n")).as_bytes(),
            0o644,
        )
    }
}

fn remove_opkg_dependencies(directory: &Path, packages: &BTreeSet<String>) -> Result<(), String> {
    let config = directory.join("support-remove-opkg.conf");
    let lists = directory.join("empty-lists");
    fs::create_dir_all(&lists).map_err(|e| e.to_string())?;
    crate::package_policy::offline_config(&config, &lists, directory)?;
    crate::install::log_install_message(&format!("Removing {} unused extension dependencies", packages.len()));
    let config = config.to_str().ok_or("invalid support removal configuration path")?;
    let mut arguments = vec!["--conf", config, "--no-install-recommends", "remove"];
    arguments.extend(packages.iter().map(String::as_str));
    sys::opkg(&arguments)
}

fn remove_unused_support(
    layout: &Layout,
    directory: &Path,
    candidates: &BTreeSet<String>,
    remove: impl FnOnce(&Path, &BTreeSet<String>) -> Result<(), String>,
) -> Result<Option<String>, String> {
    if candidates.is_empty() {
        return Ok(None);
    }
    let status = fs::read_to_string(&layout.status).map_err(|err| err.to_string())?;
    let packages = unused_dependencies(&status, candidates)?;
    if packages.is_empty() {
        return Ok(None);
    }
    for name in &packages {
        crate::ipk::validate_dep_name(name)?;
    }
    remove(directory, &packages)?;
    // A zero exit can still leave records when opkg did not act on a name.
    let current = fs::read_to_string(&layout.status).map_err(|err| err.to_string())?;
    let installed = present_packages(&current)?;
    if packages.iter().any(|name| installed.contains_key(name)) {
        return Err("some newly installed dependencies could not be removed".into());
    }
    Ok(Some(current))
}

fn write_commit_marker(directory: &Path, action: Option<SupportCommit>) -> Result<(), String> {
    let marker = match action {
        Some(action) => serde_json::to_vec(&action).map_err(|err| err.to_string())?,
        None => b"1\n".to_vec(),
    };
    sys::atomic_write(&directory.join("committed"), &marker, 0o600)
}

fn finish_committed(
    layout: &Layout,
    id: &str,
    directory: &Path,
    remove: impl FnOnce(&Path, &BTreeSet<String>) -> Result<(), String>,
) -> Result<(), String> {
    // A queued transaction can drop its rollback archive even when opkg
    // cleanup keeps failing. A missing marker means only directory GC remains.
    crate::install::remove_extension_tree(&directory.join("payload.tar"))
        .map_err(|err| err.to_string())?;
    let marker = read_optional(&directory.join("committed"))?;
    if let Some(marker) = marker.filter(|marker| marker != "1\n") {
        let action: SupportCommit = serde_json::from_str(&marker).map_err(|err| err.to_string())?;
        let active = PackageDatabase::open(layout)?;
        let recorded = match &action {
            SupportCommit::Install { database, .. } | SupportCommit::Remove { database } => database,
        };
        if recorded == &active {
            let path = active.support_path(id);
            let mut packages: BTreeSet<String> = read_optional(&path)?
                .map(|text| serde_json::from_str(&text)).transpose().map_err(|err| err.to_string())?
                .unwrap_or_default();
            match action {
                SupportCommit::Install { packages: new, .. } => {
                    packages.extend(new);
                    if !packages.is_empty() {
                        let bytes = serde_json::to_vec(&packages).map_err(|err| err.to_string())?;
                        sys::atomic_write(&path, &bytes, 0o600)?;
                    }
                }
                SupportCommit::Remove { .. } => {
                    remove_unused_support(layout, directory, &packages, remove)?;
                    crate::install::remove_extension_tree(&path).map_err(|err| err.to_string())?;
                    let parent = path.parent().ok_or("missing support ledger directory")?;
                    match File::open(parent).and_then(|file| file.sync_all()) {
                        Ok(()) => (),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
                        Err(err) => return Err(err.to_string()),
                    }
                }
            }
        }
        // Persist completion before deleting the journal. Replaying an older
        // removal after a later install would otherwise touch the new ledger.
        write_commit_marker(directory, None)?;
    }
    crate::install::remove_extension_tree(directory).map_err(|err| err.to_string())
}

pub fn pending(id: &str) -> bool {
    let root = Path::new(ROOT).join(id);
    root.exists() && !root.join("committed").exists()
}

fn has_payload_access() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("CapEff:")
                    .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
            })
        })
        .is_some_and(|caps| caps & 6 != 0)
}

fn load(id: &str) -> Result<Snapshot, String> {
    if !paths::valid_id(id) {
        return Err("invalid extension transaction id".into());
    }
    let path = Path::new(ROOT).join(id).join("journal.json");
    let snapshot: Snapshot = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if snapshot.id != id {
        return Err("transaction identity mismatch".into());
    }
    Ok(snapshot)
}

/// Root-only D-Bus operations run in the host's privilege context, not in
/// Core's deliberately capability-restricted CLI child. No manager-lock
/// acquisition here: the originating mutation already owns that lock.
pub fn payload_operation(id: &str, capture: bool) -> Result<(), String> {
    let mut snapshot = load(id)?;
    if capture {
        if snapshot.prepared {
            return Err("transaction already prepared".into());
        }
        snapshot.capture_local()
    } else if snapshot.prepared {
        snapshot.restore_payload_local()
    } else {
        Err("transaction has no payload snapshot".into())
    }
}

pub fn failed(snapshot: &Snapshot, error: String) -> Result<(), String> {
    crate::install::log_install_message(&format!("Installation failed: {error}"));
    crate::install::log_install_message("Restoring previous extension");
    match snapshot.rollback(true) {
        Ok(()) => {
            crate::install::log_install_message("Previous extension restored");
            Err(format!("{error}; previous extension restored"))
        }
        Err(recovery) => Err(format!(
            "{error}; rollback failed: {recovery}; snapshot retained at {}",
            snapshot.directory().display()
        )),
    }
}

// Keep committed work apart from rollback journals. Serial numbers preserve
// ledger order for repeated installs/removals of the same extension even if
// a prior cleanup fails. The manager lock serializes renames and retries.
fn committed_job(path: &Path) -> Option<(&str, u64)> {
    let name = path.file_name()?.to_str()?.strip_prefix(".committed.")?;
    let (id, sequence) = name.split_once('.')?;
    paths::valid_id(id).then_some((id, sequence.parse().ok()?))
}

fn transaction_directories(layout: &Layout) -> Result<Vec<PathBuf>, String> {
    match fs::read_dir(&layout.root) {
        Ok(entries) => entries.map(|entry| entry.map(|entry| entry.path()).map_err(|e| e.to_string())).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("inspect extension transactions: {e}")),
    }
}

fn enqueue_committed(layout: &Layout, id: &str, directory: &Path) -> Result<PathBuf, String> {
    let directories = transaction_directories(layout)?;
    let latest = directories.iter()
        .filter_map(|path| committed_job(path))
        .filter_map(|(owner, sequence)| (owner == id).then_some(sequence))
        .max().unwrap_or(0);
    let sequence = latest.checked_add(1).ok_or("committed transaction sequence overflow")?;
    let pending = layout.root.join(format!(".committed.{id}.{sequence}"));
    fs::rename(directory, &pending).map_err(|err| err.to_string())?;
    File::open(&layout.root).and_then(|file| file.sync_all()).map_err(|err| err.to_string())?;
    Ok(pending)
}

fn report_pending(directory: &Path, error: &str) {
    let message = format!("Extension transaction committed, finalization pending at {}: {error}", directory.display());
    eprintln!("{message}");
    crate::install::log_install_message(&message);
}

fn retry_committed(layout: &Layout, only: Option<&str>) {
    let directories = match transaction_directories(layout) {
        Ok(directories) => directories,
        Err(error) => {
            report_pending(&layout.root, &error);
            return;
        }
    };
    let jobs: BTreeMap<_, _> = directories.iter()
        .filter_map(|path| committed_job(path).map(|job| (job, path)))
        .filter(|((id, _), _)| only.is_none_or(|owner| owner == *id))
        .collect();
    let mut failed = BTreeSet::new();
    for ((id, _), path) in jobs {
        if failed.contains(id) {
            continue;
        }
        if let Err(error) = finish_committed(layout, id, path, layout.remove_support) {
            report_pending(path, &error);
            failed.insert(id);
        }
    }
}

/// The holder inventory is valid only after package state is settled.
pub fn require_settled() -> Result<(), String> {
    require_settled_at(&Layout::default())
}

fn require_settled_at(layout: &Layout) -> Result<(), String> {
    for directory in transaction_directories(layout)? {
        if committed_job(&directory).is_none() && !directory.join("committed").exists() {
            return Err(format!("unresolved extension transaction: {}", directory.display()));
        }
    }
    Ok(())
}

/// Called under the manager lock before a new mutation.
pub fn recover_all(restart: bool) -> Result<(), String> {
    recover_at(&Layout::default(), true, |snapshot| snapshot.rollback(restart))
}

/// Restore interrupted mutations before serving. Defer committed support
/// cleanup so a slow or failing opkg invocation cannot delay startup.
pub fn recover_startup() -> Result<(), String> {
    recover_at(&Layout::default(), false, |snapshot| snapshot.rollback(false))
}

fn recover_at(
    layout: &Layout,
    retry: bool,
    rollback: impl Fn(Snapshot) -> Result<(), String>,
) -> Result<(), String> {
    for directory in transaction_directories(layout)? {
        if committed_job(&directory).is_some() {
            if !retry {
                report_pending(&directory, "will retry before the next transaction");
            }
            continue;
        }
        if directory.join("committed").exists() {
            if let Some(id) = directory.file_name().and_then(|name| name.to_str()).filter(|id| paths::valid_id(id)) {
                match enqueue_committed(layout, id, &directory) {
                    Ok(path) if !retry => report_pending(&path, "will retry before the next transaction"),
                    Ok(_) => (),
                    Err(error) => report_pending(&directory, &error),
                }
            } else {
                report_pending(&directory, "invalid committed transaction id");
            }
            continue;
        }
        let mut snapshot: Snapshot = serde_json::from_slice(
            &fs::read(directory.join("journal.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        snapshot.layout = layout.clone();
        if !paths::valid_id(&snapshot.id) || snapshot.directory() != directory {
            return Err("invalid extension recovery journal".into());
        }
        let id = snapshot.id.clone();
        rollback(snapshot).map_err(|e| format!("recover {id}: {e}"))?;
    }
    if retry {
        retry_committed(layout, None);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_finalization_keeps_recovery_and_new_transactions_available() {
        let root = std::env::temp_dir().join(format!("onekvm-committed-recovery-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let row = |name: &str| format!("Package: {name}\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n\n");
        let base = row("base");
        let after_removal = format!("{base}{}", row("old-support"));
        fs::write(root.join("status"), &after_removal).unwrap();
        let removal = Snapshot::test_fixture(&root, "example", Operation::Remove, |directory, packages| {
            assert_eq!(packages, &["old-support".into()].into());
            let root = directory.parent().unwrap().parent().unwrap();
            let attempts = root.join("attempts");
            let count = read_optional(&attempts).unwrap().map_or(0, |s| s.parse::<u32>().unwrap());
            fs::write(attempts, (count + 1).to_string()).unwrap();
            if !root.join("allow-remove").exists() {
                return Err("fixture: support removal failed".into());
            }
            let status = root.join("status");
            let retained = fs::read_to_string(&status).unwrap().split_inclusive("\n\n")
                .filter(|paragraph| package_name(paragraph) != "old-support").collect::<String>();
            fs::write(status, retained).unwrap();
            Ok(())
        });
        let layout = &removal.layout;
        let ledger = PackageDatabase::open(layout).unwrap().support_path("example");
        sys::atomic_write(&ledger, br#"["old-support"]"#, 0o600).unwrap();

        // Recover a marker left at the original path by an older host or an
        // interruption immediately after the commit.
        write_commit_marker(&removal.directory(), Some(SupportCommit::Remove {
            database: removal.removal_database.clone().unwrap(),
        })).unwrap();
        recover_at(layout, false, |_| panic!("committed uninstall must not roll back")).unwrap();
        assert!(!root.join("attempts").exists(), "startup invoked opkg");
        for _ in 0..2 {
            recover_at(layout, true, |_| panic!("committed uninstall must not roll back")).unwrap();
            require_settled_at(layout).unwrap();
            assert!(!removal.directory().exists());
            assert_eq!(fs::read_to_string(&ledger).unwrap(), r#"["old-support"]"#);
        }
        assert_eq!(fs::read_to_string(root.join("attempts")).unwrap(), "2");
        assert_eq!(transaction_directories(layout).unwrap().len(), 1);

        let other = Snapshot::begin_at("other", false, layout.clone(), PluginState::default(), false, Operation::Change).unwrap();
        assert!(require_settled_at(layout).is_err());
        other.commit().unwrap();
        let install = Snapshot::begin_at("example", false, layout.clone(), PluginState::default(),
            false, Operation::Install(["new-support".into()].into())).unwrap();
        let reinstalled = format!("{after_removal}{}", row("new-support"));
        fs::write(&layout.status, &reinstalled).unwrap();
        install.commit_install().unwrap();
        require_settled_at(layout).unwrap();
        assert_eq!(transaction_directories(layout).unwrap().len(), 2);
        assert_eq!(fs::read_to_string(&ledger).unwrap(), r#"["old-support"]"#);

        fs::write(root.join("allow-remove"), "").unwrap();
        recover_at(layout, true, |_| panic!("committed install must not roll back")).unwrap();
        assert!(transaction_directories(layout).unwrap().is_empty());
        assert_eq!(fs::read_to_string(&ledger).unwrap(), r#"["new-support"]"#);
        assert_eq!(fs::read_to_string(&layout.status).unwrap(), format!("{base}{}", row("new-support")));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn uninstall_prunes_only_support_recorded_at_install_and_retries_after_commit() {
        let dir = std::env::temp_dir().join(format!("onekvm-support-remove-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let layout = Layout {
            root: dir.join("transactions"), info: dir.join("info"), apps: dir.join("apps"),
            status: dir.join("status"), ..Layout::default()
        };
        let row = |name: &str, extra: &str| format!(
            "Package: {name}\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n{extra}\n"
        );
        let before = row("preinstalled", "");
        fs::write(&layout.status, &before).unwrap();
        let adoption = ["preinstalled", "shared-support", "unused-one", "unused-two",
            "onekvm-extension-samba", privileged_runtime::PACKAGE, "onekvm-extension-other"];
        let install = Snapshot::begin_at("samba", true, layout.clone(), PluginState::default(), false,
            Operation::Install(adoption.map(str::to_owned).into())).unwrap();
        let other = row("onekvm-extension-other", "X-OneKVM-Extension-Manifest: fixture\nDepends: shared-support\n");
        let kept = format!("{before}{other}{}", row("shared-support", ""));
        let after = format!("{kept}{}{}", row("unused-one", ""), row("unused-two", ""));
        fs::write(&layout.status, format!("{after}{}{}",
            row("onekvm-extension-samba", "Depends: shared-support, unused-one, unused-two\n"),
            row(privileged_runtime::PACKAGE, ""))).unwrap();
        let database = PackageDatabase::open(&layout).unwrap();
        let ledger = database.support_path("samba");
        write_commit_marker(&install.directory(), install.install_support_commit().unwrap()).unwrap();
        finish_committed(&layout, "samba", &install.directory(), |_, _| panic!("install pruned packages")).unwrap();
        assert_eq!(serde_json::from_str::<BTreeSet<String>>(&fs::read_to_string(&ledger).unwrap()).unwrap(),
            ["shared-support", "unused-one", "unused-two"].map(str::to_owned).into());

        let removal = Snapshot::begin_at("samba", true, layout.clone(), PluginState::default(), true,
            Operation::Change).unwrap();
        fs::write(&layout.status, &after).unwrap();
        let directory = removal.directory();
        write_commit_marker(&directory, Some(SupportCommit::Remove { database })).unwrap();
        assert_eq!(finish_committed(&layout, "samba", &directory, |_, packages| {
            assert_eq!(packages, &BTreeSet::from(["unused-one".into(), "unused-two".into()]));
            fs::write(&layout.status, format!("{kept}{}", row("unused-two", ""))).unwrap();
            Err("interrupted after first removal".into())
        }).unwrap_err(), "interrupted after first removal");
        assert!(directory.join("committed").exists());
        assert!(ledger.exists());
        finish_committed(&layout, "samba", &directory, |_, packages| {
            assert_eq!(packages, &BTreeSet::from(["unused-two".into()]));
            fs::write(&layout.status, &kept).unwrap();
            Ok(())
        }).unwrap();
        assert_eq!(fs::read_to_string(&layout.status).unwrap(), kept);
        assert!(!directory.exists());
        assert!(!ledger.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn committed_remove_does_not_prune_packages_from_a_different_build() {
        let dir = std::env::temp_dir().join(format!("onekvm-support-slot-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let layout = Layout { status: dir.join("status"), ..Layout::default() };
        let journal = dir.join("journal/samba");
        let build = dir.join(".baseline-build-id");
        fs::write(&build, "build-a").unwrap();
        let database = PackageDatabase::open(&layout).unwrap();
        let ledger = database.support_path("samba");
        write_commit_marker(&journal, Some(SupportCommit::Remove { database })).unwrap();
        fs::write(&build, "build-b").unwrap();
        sys::atomic_write(&ledger, b"[\"support-from-build-b\"]", 0o600).unwrap();
        finish_committed(&layout, "samba", &journal, |_, _| panic!("changed build was pruned")).unwrap();
        assert!(ledger.exists());
        assert!(!journal.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn support_cleanup_respects_the_remaining_dependency_closure() {
        let record = |name: &str, relationships: &str| {
            format!("Package: {name}\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n{relationships}\n")
        };
        let status = [
            record("restored-frontend", "Depends: migrated-api (>= 2), optional | existing\n"),
            record("existing", ""),
            record("provider", "Provides: migrated-api (= 2)\nPre-Depends: provider-lib\n"),
            record("old-provider", "Provides: migrated-api (= 1)\n"),
            record("provider-lib", ""),
            record("optional", ""),
            record("unused-service", "Depends: unused-library\n"),
            record("unused-library", ""),
            "Package: pending\nVersion: 1\nArchitecture: all\nStatus: install prefer not-installed\n\n".into(),
        ].concat();
        let candidates = ["provider", "old-provider", "provider-lib", "optional", "unused-service", "unused-library", "pending"]
            .map(str::to_string).into_iter().collect();
        let expected = ["old-provider", "optional", "unused-service", "unused-library"]
            .map(str::to_string).into_iter().collect();
        assert_eq!(unused_dependencies(&status, &candidates).unwrap(), expected);
    }

    #[test]
    fn support_cleanup_uses_the_persisted_install_plan_and_checks_opkg_result() {
        let root = std::env::temp_dir().join(format!("onekvm-support-rollback-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let layout = Layout {
            root: root.join("transactions"), status: root.join("status"), ..Layout::default()
        };
        let row = |name: &str| format!("Package: {name}\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n\n");
        let original = format!("{}{}", row("z-base"), row("a-base"));
        fs::write(&layout.status, &original).unwrap();
        let candidates = ["z-base", "new-dep", privileged_runtime::PACKAGE].map(str::to_owned).into();
        let mut snapshot = Snapshot::begin_at("samba", true, layout.clone(), PluginState::default(), false, Operation::Install(candidates)).unwrap();
        snapshot.prepared = true;
        snapshot.save().unwrap();
        let mut recovered: Snapshot = serde_json::from_slice(&fs::read(snapshot.directory().join("journal.json")).unwrap()).unwrap();
        recovered.layout = layout.clone();
        fs::write(&layout.status, format!("{original}{}", row("new-dep"))).unwrap();
        assert!(recovered.remove_new_dependencies_with(|_, _| Ok(())).unwrap_err().contains("could not be removed"));
        let frontend = "onekvm-extension-samba";
        fs::write(&layout.status, format!("{original}{}{}", row(frontend), row("new-dep"))).unwrap();
        recovered.rollback_with(
            || Ok(()),
            || recovered.restore_status(&fs::read_to_string(&layout.status).unwrap(), &BTreeSet::from([frontend.into()])),
            |_, packages| {
                assert!(!fs::read_to_string(&layout.status).unwrap().contains(frontend));
                assert_eq!(packages, &BTreeSet::from(["new-dep".into()]));
                fs::write(&layout.status, format!("{}{}", row("a-base"), row("z-base"))).unwrap();
                Ok(())
            },
            || Ok(()),
        ).unwrap();
        assert_eq!(fs::read_to_string(&layout.status).unwrap(), original);
        recovered.remove_new_dependencies_with(|_, _| panic!("package was already removed")).unwrap();
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn payload_operations_remain_exclusive_until_the_owner_releases_its_file() {
        let root =
            std::env::temp_dir().join(format!("onekvm-transaction-lock-{}", std::process::id()));
        let snapshot = Snapshot {
            layout: Layout {
                root: root.clone(),
                ..Layout::default()
            },
            id: "probe".into(),
            state: PluginState::default(),
            state_exists: false,
            prepared: false,
            packages: Default::default(),
            status: String::new(),
            full_status: None,
            privileged: false,
            install_candidates: BTreeSet::new(),
            removal_database: None,
        };
        fs::create_dir_all(snapshot.directory()).unwrap();
        let first = snapshot.payload_lock().unwrap();
        let second = OpenOptions::new()
            .read(true)
            .write(true)
            .open(snapshot.directory().join("payload.lock"))
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(second.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1
        );
        drop(first);
        assert_eq!(
            unsafe { libc::flock(second.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        drop(second);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn privileged_rollback_restores_runtime_records_and_archived_paths() {
        let root = std::env::temp_dir().join(format!("onekvm-privileged-rollback-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let privileged = privileged_runtime::Layout {
            payload: root.join("payload"), record: root.join("metadata/runtime.json"),
            state: root.join("state"), volatile: root.join("volatile"), units: root.join("units"),
        };
        let layout = Layout {
            root: root.join("transactions"), apps: root.join("apps"), data: root.join("data"),
            info: root.join("info"), status: root.join("status"), privileged: privileged.clone(),
            ..Layout::default()
        };
        let runtime = privileged_runtime::PACKAGE;
        let runtime_info = layout.info.join(format!("{runtime}.list"));
        let old = format!("Package: onekvm-extension-samba\nVersion: 1\nStatus: install ok installed\n\nPackage: {runtime}\nVersion: 1\nStatus: install ok installed\n\nPackage: unrelated\nVersion: 1\nStatus: install ok installed\n\n");
        fs::write(&layout.status, &old).unwrap();
        for (path, contents, mode) in [
            (privileged.payload.join("bin/manager"), b"old manager".as_slice(), 0o755),
            (privileged.state.join("db"), b"old database", 0o600),
            (privileged.record.clone(), b"old authentication record", 0o600),
            (runtime_info.clone(), b"old opkg list", 0o644),
        ] {
            sys::atomic_write(&path, contents, mode).unwrap();
        }
        let mut snapshot = Snapshot::begin_at("samba", true, layout.clone(), PluginState::default(), true, Operation::Change).unwrap();
        assert!(snapshot.packages.contains(runtime));
        snapshot.capture_local().unwrap();

        fs::write(&layout.status, old.replace("Version: 1", "Version: 2")
            .replace("Package: unrelated\nVersion: 2", "Package: unrelated\nVersion: 1")
            + "Package: pending\nStatus: install prefer not-installed\n\n").unwrap();
        fs::write(&runtime_info, b"new list").unwrap();
        fs::write(&privileged.record, b"new authentication record").unwrap();
        fs::write(privileged.state.join("db"), b"new database").unwrap();
        fs::write(privileged.payload.join("bin/manager"), b"new manager").unwrap();
        sys::atomic_write(&privileged.volatile.join("socket"), b"fixture", 0o600).unwrap();
        let unit = privileged.units.join(privileged_runtime::MANAGER);
        sys::atomic_write(&unit, b"new generated unit", 0o644).unwrap();

        snapshot.restore_payload_with(|program, args| {
            assert_eq!(program, "/bin/systemctl");
            assert_eq!(args, ["daemon-reload"]);
            Ok(())
        }).unwrap();
        assert_eq!(fs::read_to_string(layout.status).unwrap(), old);
        assert_eq!(fs::read(runtime_info).unwrap(), b"old opkg list");
        assert_eq!(fs::read(&privileged.record).unwrap(), b"old authentication record");
        assert_eq!(fs::read(privileged.state.join("db")).unwrap(), b"old database");
        let manager = privileged.payload.join("bin/manager");
        assert_eq!(fs::read(&manager).unwrap(), b"old manager");
        assert_eq!(fs::metadata(manager).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(!unit.exists());
        assert!(!privileged.volatile.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn same_version_rollback_restores_payload_data_and_only_its_package_records() {
        let root = std::env::temp_dir().join(format!("onekvm-transaction-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout {
            root: root.join("transactions"),
            apps: root.join("apps"),
            data: root.join("data"),
            info: root.join("info"),
            status: root.join("status"),
            ..Layout::default()
        };
        fs::create_dir_all(layout.apps.join("example/1.0")).unwrap();
        fs::create_dir_all(layout.data.join("example")).unwrap();
        fs::create_dir_all(&layout.info).unwrap();
        fs::write(layout.apps.join("example/1.0/main"), b"old payload").unwrap();
        fs::write(layout.data.join("example/database"), b"old data").unwrap();
        symlink("database", layout.data.join("example/link")).unwrap();
        fs::write(
            layout.info.join("onekvm-extension-example.list"),
            b"old package list",
        )
        .unwrap();
        let original =
            "Package: onekvm-extension-example\nVersion: 1.0\nStatus: install ok installed";
        let neighbor = "Package: other\nVersion: 2.0\nStatus: install ok installed";
        let full_status = format!("{original}\n\n{neighbor}\n\n");
        fs::write(&layout.status, &full_status).unwrap();
        let mut snapshot = Snapshot {
            layout: layout.clone(),
            id: "example".into(),
            state: PluginState::default(),
            state_exists: false,
            prepared: false,
            packages: ["onekvm-extension-example".into()].into(),
            status: original.into(),
            full_status: Some(full_status.clone()),
            privileged: false,
            install_candidates: BTreeSet::new(),
            removal_database: None,
        };
        fs::create_dir_all(snapshot.directory()).unwrap();
        snapshot.capture_local().unwrap();
        fs::write(
            layout.apps.join("example/1.0/main"),
            b"broken same-version replacement",
        )
        .unwrap();
        fs::write(
            layout.data.join("example/database"),
            b"incompatible migration",
        )
        .unwrap();
        fs::write(
            layout.info.join("onekvm-extension-example.list"),
            b"new package list",
        )
        .unwrap();
        fs::write(
            &layout.status,
            format!("{neighbor}\n\nPackage: onekvm-extension-example\nVersion: 1.1\n\nPackage: stale\nStatus: install prefer not-installed\n\n"),
        )
        .unwrap();
        snapshot.restore_payload_local().unwrap();
        assert_eq!(
            fs::read(layout.apps.join("example/1.0/main")).unwrap(),
            b"old payload"
        );
        assert_eq!(
            fs::read(layout.data.join("example/database")).unwrap(),
            b"old data"
        );
        assert_eq!(
            fs::read_link(layout.data.join("example/link")).unwrap(),
            PathBuf::from("database")
        );
        assert_eq!(
            fs::read(layout.info.join("onekvm-extension-example.list")).unwrap(),
            b"old package list"
        );
        let status = fs::read_to_string(&layout.status).unwrap();
        assert_eq!(status, full_status);
        fs::remove_dir_all(root).unwrap();
    }
}
