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
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const ROOT: &str = "/data/pkg-state/extensions/transactions";
use crate::package_policy::{INFO, STATUS};

#[derive(Clone)]
pub(crate) struct Layout {
    root: PathBuf,
    apps: PathBuf,
    data: PathBuf,
    info: PathBuf,
    status: PathBuf,
    privileged: privileged_runtime::Layout,
    notify: fn() -> Result<(), String>,
    #[cfg(test)]
    remove_support: Option<fn(&Path, &BTreeSet<String>) -> Result<(), String>>,
    #[cfg(test)]
    rollback: Option<fn(&Snapshot, bool) -> Result<(), String>>,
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
            #[cfg(test)]
            remove_support: None,
            #[cfg(test)]
            rollback: None,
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
    database: Option<PackageDatabase>,
    #[serde(default)]
    removal: bool,
    #[serde(default)]
    installed_support: SupportPackages,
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

    fn support_dir(&self) -> PathBuf {
        self.directory.join("onekvm-extension-support")
    }

    fn support_path(&self) -> PathBuf {
        self.support_dir().join("managed-v1")
    }

    fn prepare_support_dir(&self) -> Result<PathBuf, String> {
        let directory = self.support_dir();
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => (),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(err) => return Err(format!("create {}: {err}", directory.display())),
        }
        let metadata = fs::symlink_metadata(&directory).map_err(|err| err.to_string())?;
        if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(format!("invalid owner or type for {}", directory.display()));
        }
        if metadata.mode() & 0o7777 != 0o700 {
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|err| err.to_string())?;
        }
        Ok(directory)
    }
}

type SupportPackages = BTreeMap<String, PackageIdentity>;

#[derive(Clone, Serialize, Deserialize)]
struct PackageIdentity {
    version: String,
    #[serde(default)]
    architecture: Option<String>,
    installed_time: String,
    // Older hosts require this field when reading the ledger and journals.
    #[serde(default)]
    status: String,
    auto_installed: Option<String>,
    // opkg can reinstall the same version within one Installed-Time tick.
    list_inode: u64,
    list_changed: (i64, i64),
}

impl PackageIdentity {
    fn read(layout: &Layout, name: &str, fields: &BTreeMap<String, String>) -> Option<Self> {
        crate::ipk::validate_dep_name(name).ok()?;
        if fields.contains_key("X-OneKVM-Extension-Manifest") || name == privileged_runtime::PACKAGE {
            return None;
        }
        let list = fs::symlink_metadata(layout.info.join(format!("{name}.list"))).ok()?;
        if !list.is_file() {
            return None;
        }
        Some(Self {
            version: fields.get("Version")?.clone(),
            architecture: Some(fields.get("Architecture")?.clone()),
            installed_time: fields.get("Installed-Time")?.clone(),
            status: fields.get("Status")?.clone(),
            auto_installed: fields.get("Auto-Installed").cloned(),
            list_inode: list.ino(),
            list_changed: (list.ctime(), list.ctime_nsec()),
        })
    }

    fn same_installation(&self, current: &Self) -> bool {
        self.version == current.version
            && self.architecture.as_ref().is_none_or(|arch| current.architecture.as_ref() == Some(arch))
            && self.installed_time == current.installed_time
            && self.auto_installed == current.auto_installed
            && self.list_inode == current.list_inode
    }

    fn matches(&self, current: &Self) -> bool {
        self.same_installation(current) && self.list_changed == current.list_changed
    }
}

#[derive(Serialize, Deserialize)]
struct ManagedPackage {
    identity: PackageIdentity,
    owner: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SupportLedger {
    database: PackageDatabase,
    packages: BTreeMap<String, ManagedPackage>,
}

impl SupportLedger {
    fn read(database: PackageDatabase) -> Result<Self, String> {
        if let Some(value) = read_optional(&database.support_path())? {
            let ledger: Self = serde_json::from_str(&value).map_err(|err| err.to_string())?;
            if ledger.database == database {
                return Ok(ledger);
            }
        }
        Ok(Self { database, packages: BTreeMap::new() })
    }

    fn save(&self) -> Result<(), String> {
        self.database.prepare_support_dir()?;
        let data = serde_json::to_vec(self).map_err(|err| err.to_string())?;
        sys::atomic_write(&self.database.support_path(), &data, 0o600)
    }
}

// Read old recovery journals, but do not adopt their name-only claims.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum InstallPackages {
    Identified(SupportPackages),
    Legacy(BTreeSet<String>),
}

// The marker is written after frontend changes succeed. Once present, recovery
// finishes support bookkeeping without restoring an uninstalled frontend.
#[derive(Serialize, Deserialize)]
enum SupportCommit {
    Install { database: PackageDatabase, packages: InstallPackages },
    Remove { database: PackageDatabase },
    Rollback { database: PackageDatabase, packages: SupportPackages },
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

type Dependencies<'a> = BTreeMap<&'a str, Vec<BTreeSet<&'a str>>>;

fn dependency_providers(packages: &BTreeMap<String, BTreeMap<String, String>>) -> Dependencies<'_> {
    let mut providers = BTreeMap::<&str, BTreeSet<(&str, &str)>>::new();
    for (name, fields) in packages {
        let version = fields.get("Version").map_or("", String::as_str);
        providers.entry(name).or_default().insert((name, version));
        if let Some(provides) = fields.get("Provides") {
            for (alias, _, version) in provides.split(',').map(dependency_parts) {
                providers.entry(alias).or_default().insert((name, version));
            }
        }
    }
    packages.iter().map(|(name, fields)| {
        let dependencies = ["Depends", "Pre-Depends"].iter().filter_map(|key| fields.get(*key))
            .flat_map(|value| value.split(','))
            .map(|expression| {
                expression.split('|').map(dependency_parts).flat_map(|(name, compare, required)| {
                    providers.get(name).into_iter().flatten().filter(move |(_, version)| {
                        compare.is_empty() || (!version.is_empty() && control::version_matches(version, compare, required))
                    }).map(|(name, _)| *name)
                }).collect::<BTreeSet<_>>()
            })
            .filter(|matches| !matches.is_empty()).collect();
        (name.as_str(), dependencies)
    }).collect()
}

fn unused_dependencies<'a>(dependencies: &Dependencies<'a>, mut unused: BTreeSet<&'a str>) -> BTreeSet<&'a str> {
    let mut queue: Vec<_> = dependencies.keys().copied().filter(|name| !unused.contains(name)).collect();
    while let Some(name) = queue.pop() {
        for providers in &dependencies[name] {
            if providers.is_subset(&unused) {
                let provider = *providers.first().unwrap();
                unused.remove(provider);
                queue.push(provider);
            }
        }
    }
    unused
}

fn next_support_removal<'a>(
    dependencies: &Dependencies<'a>, candidates: BTreeSet<&'a str>,
) -> Result<BTreeSet<&'a str>, String> {
    let mut required_by = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (&consumer, requirements) in dependencies {
        for providers in requirements {
            if providers.len() == 1 {
                let provider = *providers.first().unwrap();
                if consumer != provider {
                    required_by.entry(provider).or_default().insert(consumer);
                }
            }
        }
    }
    if let Some(&name) = candidates.iter().find(|name| !required_by.contains_key(*name)) {
        return Ok(BTreeSet::from([name]));
    }

    // A cycle has no individually removable member. Choose the smallest
    // group containing all mandatory dependents of one of its members.
    let unused = unused_dependencies(dependencies, candidates);
    let mut smallest = None::<BTreeSet<&str>>;
    for &name in &unused {
        let mut group = BTreeSet::from([name]);
        let mut queue = vec![name];
        while let Some(name) = queue.pop() {
            if let Some(consumers) = required_by.get(name) {
                queue.extend(consumers.iter().filter(|consumer| group.insert(**consumer)).copied());
            }
        }
        if group.is_subset(&unused) && smallest.as_ref().is_none_or(|best| group.len() < best.len())
            && unused_dependencies(dependencies, group.clone()) == group
        {
            smallest = Some(group);
        }
    }
    if !unused.is_empty() && smallest.is_none() {
        return Err(format!("no dependency-safe removal for {}", unused.into_iter().collect::<Vec<_>>().join(", ")));
    }
    Ok(smallest.unwrap_or_default())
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
            remove_support: Some(remove_support),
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
        let removal = matches!(operation, Operation::Remove);
        let (install_candidates, database) = match operation {
            Operation::Install(candidates) => {
                let before: BTreeSet<_> = full_status.split("\n\n").map(package_name).collect();
                let candidates = candidates.into_iter()
                    .filter(|name| !before.contains(name.as_str()) && !packages.contains(name))
                    .collect();
                (candidates, Some(PackageDatabase::open(&layout)?))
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
            database,
            removal,
            installed_support: SupportPackages::new(),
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
    /// Record the opkg result while the package transaction still holds the
    /// manager lock. Recovery never adopts identities from a later boot.
    pub fn remember_installed_support(&mut self) -> Result<(), String> {
        if self.install_candidates.is_empty() {
            return Ok(());
        }
        let status = fs::read_to_string(&self.layout.status).map_err(|err| err.to_string())?;
        let owned = owned_packages(&status, &self.id, &self.layout);
        let installed = present_packages(&status)?;
        self.installed_support = self.install_candidates.iter()
            .filter(|name| !owned.contains(*name))
            .filter_map(|name| {
                let identity = PackageIdentity::read(&self.layout, name, installed.get(name)?)?;
                Some((name.clone(), identity))
            })
            .collect();
        self.save()
    }

    // The journal's operation determines bookkeeping. A caller cannot commit
    // an install or uninstall while accidentally selecting a generic commit.
    pub fn commit(&self) -> Result<(), String> {
        let action = if self.removal {
            Some(SupportCommit::Remove { database: self.support_database()? })
        } else if self.installed_support.is_empty() {
            None
        } else {
            Some(SupportCommit::Install {
                database: self.support_database()?,
                packages: InstallPackages::Identified(self.installed_support.clone()),
            })
        };
        self.commit_with(action, !self.removal)?;
        if self.removal {
            retry_committed(&self.layout, None);
            retry_support_cleanup(&self.layout);
        }
        Ok(())
    }

    fn support_database(&self) -> Result<PackageDatabase, String> {
        self.database.clone().ok_or_else(|| "missing opkg support scope".into())
    }

    fn commit_with(&self, action: Option<SupportCommit>, finalize: bool) -> Result<(), String> {
        let _lock = self.payload_lock()?;
        let directory = self.directory();
        let has_support_action = action.is_some();
        write_commit_marker(&directory, action)?;
        let notified = (self.layout.notify)();
        match enqueue_committed(&self.layout, &self.id, &directory) {
            Ok(_) if has_support_action => {
                if finalize {
                    retry_committed(&self.layout, Some(&self.id));
                }
            }
            Ok(pending) => {
                if let Err(error) = crate::install::remove_extension_tree(&pending) {
                    report_pending(&pending, &error.to_string());
                }
            }
            Err(error) => report_pending(&directory, &error),
        }
        notified
    }

    #[cfg(test)]
    pub(crate) fn fixture_layout(&self) -> Layout {
        self.layout.clone()
    }

    #[cfg(test)]
    pub(crate) fn leave_committed_fixture(&self) {
        write_commit_marker(&self.directory(), None).unwrap();
    }

    #[cfg(test)]
    pub(crate) fn with_test_rollback(mut self, rollback: fn(&Snapshot, bool) -> Result<(), String>) -> Self {
        self.layout.rollback = Some(rollback);
        self
    }

    #[cfg(test)]
    pub(crate) fn rollback_fixture_root(&self) -> &Path {
        self.layout.root.parent().unwrap()
    }

    pub fn rollback(&self, restart: bool) -> Result<(), String> {
        #[cfg(test)]
        if let Some(rollback) = self.layout.rollback {
            return self.rollback_with(restart, || Ok(()), || Ok(()), || rollback(self, restart));
        }
        self.rollback_with(
            restart,
            || self.stop_for_rollback(),
            || self.restore_payload(),
            || self.restore_state(restart),
        )
    }

    fn rollback_with(
        &self,
        clean_now: bool,
        quiesce: impl FnOnce() -> Result<(), String>,
        restore_payload: impl FnOnce() -> Result<(), String>,
        restore_state: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        quiesce()?;
        if self.prepared {
            restore_payload()?;
        }
        restore_state()?;
        let action = if self.prepared && !self.installed_support.is_empty() {
            Some(SupportCommit::Rollback {
                database: self.support_database()?,
                packages: self.installed_support.clone(),
            })
        } else {
            None
        };
        self.commit_with(action, true)?;
        if !self.installed_support.is_empty() {
            if clean_now {
                retry_support_cleanup(&self.layout);
                if let Err(error) = self.normalize_restored_status() {
                    report_pending(&self.layout.status, &error);
                }
            } else {
                report_pending(&self.support_database()?.support_path(), "rolled back the extension; support cleanup deferred");
            }
        }
        Ok(())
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
        Ok(())
    }

    fn normalize_restored_status(&self) -> Result<(), String> {
        if let Some(original) = &self.full_status {
            let current = fs::read_to_string(&self.layout.status).map_err(|err| err.to_string())?;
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

const SUPPORT_CLEANUP_BUDGET: Duration = Duration::from_secs(30);

fn retry_support_cleanup(layout: &Layout) {
    if let Err(error) = collect_unused_support(layout) {
        let ledger = layout.status.with_file_name("onekvm-extension-support").join("managed-v1");
        report_pending(&ledger, &error);
    }
}

fn collect_unused_support(layout: &Layout) -> Result<(), String> {
    let ledger = SupportLedger::read(PackageDatabase::open(layout)?)?;
    if !ledger.packages.values().any(|package| package.owner.is_none()) {
        return Ok(());
    }
    #[cfg(test)]
    if let Some(remove_support) = layout.remove_support {
        let directory = ledger.database.support_dir();
        return collect_unused_support_with(layout, ledger, SUPPORT_CLEANUP_BUDGET, |packages| {
            remove_support(&directory, packages)
        });
    }

    let directory = ledger.database.prepare_support_dir()?;
    let config = directory.join("support-remove-opkg.conf");
    let lists = directory.join("empty-lists");
    fs::create_dir_all(&lists).map_err(|error| error.to_string())?;
    fs::create_dir_all(paths::OPKG_TMP).map_err(|error| error.to_string())?;
    let architectures = sys::run_captured(
        paths::OPKG, &["--tmp-dir".into(), paths::OPKG_TMP.into(), "print-architecture".into()],
        Duration::from_secs(5), None,
    )?;
    if architectures.code != Some(0) {
        return Err(format!("read opkg architectures: {}", sys::error_lines(&architectures.output)));
    }
    crate::package_policy::write_offline_config(
        &config, &lists, &directory, &layout.info, &layout.status, &architectures.output,
    )?;
    let config = config.to_str().ok_or("invalid opkg configuration path")?;
    let args = ["--tmp-dir", paths::OPKG_TMP, "--conf", config, "--no-install-recommends", "remove"];
    collect_unused_support_with(layout, ledger, SUPPORT_CLEANUP_BUDGET, |packages| {
        let args = args.iter().map(|arg| (*arg).to_owned()).chain(packages.iter().cloned()).collect::<Vec<_>>();
        sys::run_to_completion(paths::OPKG, &args)
    })
}

fn refresh_support_records(
    layout: &Layout,
    ledger: &mut SupportLedger,
    installed: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<(), String> {
    let mut changed = false;
    ledger.packages.retain(|name, package| {
        let current = installed.get(name).and_then(|fields| {
            let current = PackageIdentity::read(layout, name, fields)?;
            // A failed prerm marks the package for deinstall and rewrites
            // its list in place. Keep a released entry for that installation.
            let failed_removal = package.owner.is_none()
                && fields["Status"].split_whitespace().next() == Some("deinstall")
                && package.identity.same_installation(&current);
            (package.identity.matches(&current) || failed_removal).then_some(current)
        });
        if let Some(current) = current {
            changed |= !package.identity.matches(&current)
                || package.identity.architecture != current.architecture
                || package.identity.status != current.status;
            package.identity = current;
            true
        } else {
            changed = true;
            false
        }
    });
    if changed {
        ledger.save()?;
    }
    Ok(())
}

fn collect_unused_support_with(
    layout: &Layout,
    mut ledger: SupportLedger,
    budget: Duration,
    mut remove: impl FnMut(&BTreeSet<String>) -> Result<(), String>,
) -> Result<(), String> {
    let start = Instant::now();
    let read_installed = || {
        let status = fs::read_to_string(&layout.status).map_err(|error| error.to_string())?;
        let installed = present_packages(&status)?;
        Ok::<_, String>((status, installed))
    };
    let (mut status, mut installed) = read_installed()?;
    refresh_support_records(layout, &mut ledger, &installed)?;
    loop {
        let released: BTreeSet<_> = ledger.packages.iter().filter_map(|(name, package)| {
            package.owner.is_none().then_some(name.as_str())
        }).collect();
        if released.is_empty() {
            return Ok(());
        }
        let dependencies = dependency_providers(&installed);
        let packages = next_support_removal(&dependencies, released)?
            .into_iter().map(str::to_owned).collect::<BTreeSet<_>>();
        if packages.is_empty() {
            return Ok(());
        }
        let names = packages.iter().cloned().collect::<Vec<_>>().join(", ");
        if start.elapsed() >= budget {
            return Err(format!("cleanup time budget reached; deferred {names}"));
        }

        // opkg deletes live files and writes the live database together.
        // Check the budget between invocations so its write can finish.
        crate::install::log_install_message(&format!("Removing unused extension dependencies: {names}"));
        verify_support_removal(layout, &ledger, &status, &installed, &packages)
            .map_err(|error| format!("remove {names}: {error}"))?;
        let result = remove(&packages);
        (status, installed) = read_installed()?;
        if PackageDatabase::open(layout)? != ledger.database {
            return Err("the active package database changed during support cleanup".into());
        }
        refresh_support_records(layout, &mut ledger, &installed)?;
        result.map_err(|error| format!("remove {names}: {error}"))?;
        let remaining: Vec<_> = packages.iter().filter(|name| installed.contains_key(*name)).cloned().collect();
        if !remaining.is_empty() {
            return Err(format!("remove {}: opkg still records the packages as installed", remaining.join(", ")));
        }
    }
}

fn verify_support_removal(
    layout: &Layout,
    ledger: &SupportLedger,
    status: &str,
    installed: &BTreeMap<String, BTreeMap<String, String>>,
    packages: &BTreeSet<String>,
) -> Result<(), String> {
    let unchanged = packages.iter().all(|name| {
        PackageIdentity::read(layout, name, &installed[name])
            .is_some_and(|identity| ledger.packages[name].identity.matches(&identity))
    });
    if !unchanged || PackageDatabase::open(layout)? != ledger.database
        || fs::read_to_string(&layout.status).map_err(|error| error.to_string())? != status
    {
        return Err("the active package database changed during support cleanup".into());
    }
    Ok(())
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
            SupportCommit::Install { database, .. }
            | SupportCommit::Remove { database }
            | SupportCommit::Rollback { database, .. } => database,
        };
        if recorded == &active {
            let mut ledger = SupportLedger::read(active)?;
            let (packages, owner) = match action {
                SupportCommit::Install { packages: InstallPackages::Identified(packages), .. } => {
                    (packages, Some(id.to_owned()))
                }
                SupportCommit::Install { packages: InstallPackages::Legacy(_), .. } => {
                    (SupportPackages::new(), None)
                }
                SupportCommit::Remove { .. } => {
                    for package in ledger.packages.values_mut() {
                        if package.owner.as_deref() == Some(id) {
                            package.owner = None;
                        }
                    }
                    (SupportPackages::new(), None)
                }
                SupportCommit::Rollback { packages, .. } => (packages, None),
            };
            if !packages.is_empty() {
                let status = fs::read_to_string(&layout.status).map_err(|err| err.to_string())?;
                let installed = present_packages(&status)?;
                for (name, identity) in packages {
                    let current = installed.get(&name)
                        .and_then(|fields| PackageIdentity::read(layout, &name, fields));
                    if let Some(identity) = current.filter(|current| identity.matches(current)) {
                        ledger.packages.insert(name, ManagedPackage { identity, owner: owner.clone() });
                    }
                }
            }
            ledger.save()?;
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
    let message = format!("Extension cleanup pending at {}: {error}", directory.display());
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
        if let Err(error) = finish_committed(layout, id, path) {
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

/// Recover interrupted payload changes before writes.
pub fn recover_all(restart: bool) -> Result<(), String> {
    recover_payloads(&Layout::default(), restart, false)
}

/// A new install retries committed bookkeeping and support package cleanup.
pub fn recover_for_install(layout: &Layout) -> Result<(), String> {
    recover_payloads(layout, true, true)
}

fn recover_payloads(layout: &Layout, restart: bool, retry: bool) -> Result<(), String> {
    recover_at(layout, retry, |snapshot| {
        #[cfg(test)]
        if let Some(restore) = snapshot.layout.rollback {
            return snapshot.rollback_with(false, || Ok(()), || Ok(()), || restore(&snapshot, restart));
        }
        snapshot.rollback_with(
            false,
            || snapshot.stop_for_rollback(),
            || snapshot.restore_payload(),
            || snapshot.restore_state(restart),
        )
    })
}

/// Restore interrupted payload changes and restart enabled extensions without
/// running support package removal scripts.
pub(crate) fn recover_startup(layout: &Layout) -> Result<(), String> {
    // Startup recovery runs on a worker while the bus serves the restored
    // extension's normal enable callbacks.
    recover_payloads(layout, true, false)
}

fn recover_at(
    layout: &Layout,
    retry: bool,
    rollback: impl Fn(Snapshot) -> Result<(), String>,
) -> Result<(), String> {
    for directory in transaction_directories(layout)? {
        if committed_job(&directory).is_some() {
            if !retry {
                report_pending(&directory, "will retry during the next install or uninstall");
            }
            continue;
        }
        if directory.join("committed").exists() {
            if let Some(id) = directory.file_name().and_then(|name| name.to_str()).filter(|id| paths::valid_id(id)) {
                match enqueue_committed(layout, id, &directory) {
                    Ok(path) if !retry => report_pending(&path, "will retry during the next install or uninstall"),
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
        retry_support_cleanup(layout);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_support_record(root: &Path, name: &str, dependencies: &str) -> String {
    fs::create_dir_all(root.join("info")).unwrap();
    let list = root.join("info").join(format!("{name}.list"));
    if !list.exists() {
        fs::write(list, b"/test/package").unwrap();
    }
    format!("Package: {name}\nVersion: 1\nArchitecture: all\nStatus: install ok installed\nInstalled-Time: 100\n{dependencies}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_removal_refuses_a_plan_after_the_live_database_changes() {
        let root = std::env::temp_dir().join(format!("onekvm-stale-removal-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = test_support_record(&root, "support", "");
        fs::write(root.join("status"), &status).unwrap();
        let snapshot = Snapshot::test_fixture(&root, "fixture", Operation::Change, |_, _| unreachable!());
        let layout = &snapshot.layout;
        let installed = present_packages(&status).unwrap();
        let identity = PackageIdentity::read(layout, "support", &installed["support"]).unwrap();
        let ledger = SupportLedger {
            database: PackageDatabase::open(layout).unwrap(),
            packages: BTreeMap::from([("support".into(), ManagedPackage { identity, owner: None })]),
        };
        let packages = BTreeSet::from(["support".into()]);
        verify_support_removal(layout, &ledger, &status, &installed, &packages).unwrap();

        let changed = format!("{status}{}", test_support_record(&root, "new-consumer", "Depends: support\n"));
        fs::write(&layout.status, &changed).unwrap();
        assert!(verify_support_removal(layout, &ledger, &status, &installed, &packages).is_err());
        assert_eq!(fs::read_to_string(&layout.status).unwrap(), changed);
        fs::write(&layout.status, &status).unwrap();
        fs::rename(layout.info.join("support.list"), layout.info.join("old.list")).unwrap();
        test_support_record(&root, "support", "");
        assert!(verify_support_removal(layout, &ledger, &status, &installed, &packages).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_support_identity_can_be_read_by_hosts_that_require_status() {
        #[derive(Deserialize)]
        struct EarlierIdentity { status: String }

        let mut old = serde_json::json!({
            "version": "1",
            "installed_time": "100",
            "status": "install ok installed",
            "auto_installed": null,
            "list_inode": 1,
            "list_changed": [2, 3],
        });
        let new = serde_json::from_value::<PackageIdentity>(old.clone()).unwrap();
        let saved = serde_json::to_value(&new).unwrap();
        let earlier: EarlierIdentity = serde_json::from_value(saved).unwrap();
        assert_eq!(earlier.status, "install ok installed");
        old.as_object_mut().unwrap().remove("status");
        assert!(new.matches(&serde_json::from_value(old).unwrap()));
    }

    #[test]
    fn startup_recovery_requests_restart_of_the_restored_extension() {
        let root = std::env::temp_dir().join(format!("onekvm-recovery-restart-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("status"), "").unwrap();
        let snapshot = Snapshot::test_fixture(&root, "fixture", Operation::Change, |_, _| unreachable!())
            .with_test_rollback(|snapshot, restart| {
                assert!(restart);
                fs::write(snapshot.rollback_fixture_root().join("restart"), "").map_err(|err| err.to_string())
            });
        recover_startup(&snapshot.layout).unwrap();
        assert!(root.join("restart").exists());
        assert!(!snapshot.directory().exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn startup_defers_cleanup_and_keeps_shared_support_until_last_user_is_removed() {
        let root = std::env::temp_dir().join(format!("onekvm-committed-recovery-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = root.join("status");
        let record = |name, extra| test_support_record(&root, name, extra);
        let base = record("base", "");
        fs::write(&status, &base).unwrap();
        let mut first = Snapshot::test_fixture(
            &root, "first", Operation::Install(["base".into(), "support".into()].into()),
            |scratch, packages| {
                let root = scratch.parent().unwrap();
                assert_eq!(packages, &["support".into()].into());
                let attempts = root.join("attempts");
                let count = read_optional(&attempts).unwrap().map_or(0, |s| s.parse::<u32>().unwrap());
                fs::write(attempts, (count + 1).to_string()).unwrap();
                if !root.join("allow-remove").exists() {
                    return Err("fixture: support removal failed".into());
                }
                fs::write(root.join("status"), test_support_record(root, "base", "")).unwrap();
                Ok(())
            },
        );
        let layout = &first.layout.clone();
        let support = record("support", "");
        let second = record("onekvm-extension-second", "Depends: support\n");
        fs::write(&status, format!("{base}{support}")).unwrap();
        first.remember_installed_support().unwrap();
        first.commit().unwrap();

        let removal = Snapshot::begin_at("first", false, layout.clone(), PluginState::default(), true, Operation::Remove).unwrap();
        // Simulate interruption after the commit marker, before queueing.
        write_commit_marker(&removal.directory(), Some(SupportCommit::Remove {
            database: removal.database.clone().unwrap(),
        })).unwrap();
        recover_startup(layout).unwrap();
        assert!(!root.join("attempts").exists(), "startup invoked opkg");

        for attempt in 1..=2 {
            recover_at(layout, true, |_| panic!("committed uninstall must not roll back")).unwrap();
            require_settled_at(layout).unwrap();
            assert!(!removal.directory().exists());
            assert_eq!(fs::read_to_string(root.join("attempts")).unwrap(), attempt.to_string());
        }
        let ledger = || SupportLedger::read(PackageDatabase::open(layout).unwrap()).unwrap();
        assert!(ledger().packages["support"].owner.is_none());
        assert!(!ledger().packages.contains_key("base"));
        let same_id = Snapshot::begin_at("first", false, layout.clone(), PluginState::default(), false, Operation::Change).unwrap();
        same_id.commit().unwrap();

        // A second consumer arrives during the failure; finishing a retry
        // while it is present must keep both the package and its ownership.
        fs::write(&status, format!("{base}{support}{second}")).unwrap();
        fs::write(root.join("allow-remove"), "").unwrap();
        recover_at(layout, true, |_| unreachable!()).unwrap();
        assert!(ledger().packages.contains_key("support"));
        assert_eq!(fs::read_to_string(root.join("attempts")).unwrap(), "2");

        let removal = Snapshot::begin_at("second", false, layout.clone(), PluginState::default(), true, Operation::Remove).unwrap();
        fs::write(&status, format!("{base}{support}")).unwrap();
        removal.commit().unwrap();
        assert_eq!(fs::read_to_string(&status).unwrap(), base);
        assert!(ledger().packages.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deferred_cleanup_skips_upgraded_reinstalled_and_manually_adopted_packages() {
        let root = std::env::temp_dir().join(format!("onekvm-support-changed-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = root.join("status");
        fs::write(&status, "").unwrap();
        let names = ["upgrade", "reinstall", "manual", "same-second"];
        let mut install = Snapshot::test_fixture(
            &root, "example", Operation::Install(names.map(str::to_owned).into()),
            |_, _| panic!("changed packages must never be removed"),
        );
        let records = names.map(|name| test_support_record(&root, name, "Auto-Installed: yes\n"));
        fs::write(&status, records.concat()).unwrap();
        install.remember_installed_support().unwrap();
        install.commit().unwrap();
        let layout = &install.layout;
        let removal = Snapshot::begin_at("example", false, layout.clone(), PluginState::default(), true, Operation::Remove).unwrap();
        write_commit_marker(&removal.directory(), Some(SupportCommit::Remove {
            database: removal.database.clone().unwrap(),
        })).unwrap();
        recover_startup(layout).unwrap();

        let changed = [
            records[0].replace("Version: 1", "Version: 2"),
            records[1].replace("Installed-Time: 100", "Installed-Time: 101"),
            records[2].replace("Auto-Installed: yes\n", ""),
            records[3].clone(),
        ].concat();
        fs::rename(root.join("info/same-second.list"), root.join("info/old.list")).unwrap();
        fs::write(root.join("info/same-second.list"), b"/test/package").unwrap();
        fs::write(&status, &changed).unwrap();
        recover_at(layout, true, |_| unreachable!()).unwrap();
        assert_eq!(fs::read_to_string(&status).unwrap(), changed);
        let ledger = SupportLedger::read(PackageDatabase::open(layout).unwrap()).unwrap();
        assert!(ledger.packages.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn interrupted_support_cleanup_rechecks_the_remaining_records() {
        let root = std::env::temp_dir().join(format!("onekvm-support-partial-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = root.join("status");
        fs::write(&status, "").unwrap();
        let mut snapshot = Snapshot::test_fixture(
            &root, "example", Operation::Install(["dep-a".into(), "dep-b".into()].into()),
            |scratch, packages| {
                let root = scratch.parent().unwrap();
                let status = root.join("status");
                if packages.contains("dep-a") {
                    assert_eq!(packages, &["dep-a".into()].into());
                    fs::write(status, test_support_record(root, "dep-b", "")).unwrap();
                    Err("opkg exited after removing dep-a".into())
                } else {
                    assert_eq!(packages, &["dep-b".into()].into());
                    fs::write(status, "").unwrap();
                    Ok(())
                }
            },
        );
        let installed = format!("{}{}", test_support_record(&root, "dep-a", ""), test_support_record(&root, "dep-b", ""));
        fs::write(&status, installed).unwrap();
        snapshot.remember_installed_support().unwrap();
        snapshot.commit().unwrap();

        let layout = &snapshot.layout;
        let removal = Snapshot::begin_at("example", false, layout.clone(), PluginState::default(), false, Operation::Remove).unwrap();
        removal.commit().unwrap();
        assert!(!fs::read_to_string(&status).unwrap().contains("Package: dep-a"));
        assert!(fs::read_to_string(&status).unwrap().contains("Package: dep-b"));
        recover_at(layout, true, |_| unreachable!()).unwrap();
        assert_eq!(fs::read_to_string(&status).unwrap(), "");
        let ledger = SupportLedger::read(PackageDatabase::open(layout).unwrap()).unwrap();
        assert!(ledger.packages.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn support_bookkeeping_filters_package_kinds_and_rechecks_commit_identity() {
        let root = std::env::temp_dir().join(format!("onekvm-ledger-identity-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = root.join("status");
        fs::write(&status, "").unwrap();
        let mut snapshot = Snapshot::test_fixture(
            &root, "example",
            Operation::Install(["changed", "retained", "other-extension", privileged_runtime::PACKAGE]
                .map(str::to_owned).into()),
            |_, _| panic!("install does not prune dependencies"),
        );
        let record = |name, fields| test_support_record(&root, name, fields);
        let installed = [
            record("changed", ""),
            record("retained", ""),
            record("other-extension", "X-OneKVM-Extension-Manifest: fixture\n"),
            record(privileged_runtime::PACKAGE, ""),
        ];
        fs::write(&status, installed.concat()).unwrap();
        snapshot.remember_installed_support().unwrap();
        assert_eq!(snapshot.installed_support.keys().map(String::as_str).collect::<Vec<_>>(), ["changed", "retained"]);
        let mut changed = installed;
        changed[0] = changed[0].replace("Version: 1", "Version: 2");
        fs::write(&status, changed.concat()).unwrap();

        snapshot.commit().unwrap();
        let ledger = SupportLedger::read(PackageDatabase::open(&snapshot.layout).unwrap()).unwrap();
        assert_eq!(ledger.packages.keys().map(String::as_str).collect::<Vec<_>>(), ["retained"]);
        let ledger_dir = ledger.database.support_dir();
        assert_eq!(fs::metadata(&ledger_dir).unwrap().permissions().mode() & 0o7777, 0o700);
        fs::set_permissions(&ledger_dir, fs::Permissions::from_mode(0o775)).unwrap();
        ledger.save().unwrap();
        assert_eq!(fs::metadata(&ledger_dir).unwrap().permissions().mode() & 0o7777, 0o700);
        assert_eq!(fs::metadata(ledger_dir.join("managed-v1")).unwrap().permissions().mode() & 0o7777, 0o600);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_slot_journals_and_legacy_name_only_records_do_not_adopt_packages() {
        let root = std::env::temp_dir().join(format!("onekvm-support-slot-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = root.join("status");
        let build = root.join(".baseline-build-id");
        fs::write(&build, "build-a").unwrap();
        fs::write(&status, test_support_record(&root, "support", "")).unwrap();
        let snap = Snapshot::test_fixture(&root, "example", Operation::Remove, |_, _| panic!("no ownership to collect"));
        let layout = &snap.layout;
        let old = PackageDatabase::open(layout).unwrap();
        let ledger_path = old.support_path();
        write_commit_marker(&snap.directory(), Some(SupportCommit::Remove { database: old })).unwrap();

        fs::write(&build, "build-b").unwrap();
        sys::atomic_write(&ledger_path.with_file_name("example.json"), br#"["support"]"#, 0o600).unwrap();
        recover_at(layout, true, |_| unreachable!()).unwrap();
        assert!(!ledger_path.exists());
        let snap = Snapshot::begin_at("example", false, layout.clone(), PluginState::default(), false, Operation::Change).unwrap();
        write_commit_marker(&snap.directory(), Some(SupportCommit::Install {
            database: PackageDatabase::open(layout).unwrap(),
            packages: InstallPackages::Legacy(["support".into()].into()),
        })).unwrap();
        recover_at(layout, true, |_| unreachable!()).unwrap();
        assert!(SupportLedger::read(PackageDatabase::open(layout).unwrap()).unwrap().packages.is_empty());
        fs::remove_dir_all(root).unwrap();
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
        let candidates = ["provider", "old-provider", "provider-lib", "optional", "unused-service", "unused-library"]
            .into_iter().collect();
        let expected = ["old-provider", "optional", "unused-service", "unused-library"]
            .into_iter().collect();
        let installed = present_packages(&status).unwrap();
        assert_eq!(unused_dependencies(&dependency_providers(&installed), candidates), expected);
    }

    #[test]
    fn support_cleanup_groups_cycles_after_their_consumers() {
        let status: String = [
            ("a-cycle", "Depends: b-cycle, d-library\n"),
            ("b-cycle", "Pre-Depends: a-cycle\n"),
            ("c-consumer", "Depends: a-cycle\n"),
            ("d-library", ""),
        ].into_iter().map(|(name, dependencies)| {
            format!("Package: {name}\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n{dependencies}\n")
        }).collect();
        let mut installed = present_packages(&status).unwrap();
        let group = |packages: &BTreeMap<String, BTreeMap<String, String>>| {
            let dependencies = dependency_providers(packages);
            next_support_removal(&dependencies, dependencies.keys().copied().collect())
                .unwrap().into_iter().map(str::to_owned).collect::<Vec<_>>()
        };
        assert_eq!(group(&installed), ["c-consumer"]);
        installed.remove("c-consumer");
        assert_eq!(group(&installed), ["a-cycle", "b-cycle"]);
        assert!(next_support_removal(
            &dependency_providers(&installed), BTreeSet::from(["a-cycle", "d-library"]),
        ).unwrap().is_empty());
    }

    #[test]
    fn rollback_cleanup_failure_is_deferred_after_restoring_payload_and_state() {
        let root = std::env::temp_dir().join(format!("onekvm-support-rollback-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = root.join("status");
        let base = test_support_record(&root, "base", "");
        fs::write(&status, &base).unwrap();
        let mut snapshot = Snapshot::test_fixture(
            &root, "example", Operation::Install(["base".into(), "new-dep".into()].into()),
            |scratch, packages| {
                assert_eq!(packages, &["new-dep".into()].into());
                let root = scratch.parent().unwrap();
                assert!(root.join("restored-state").exists());
                fs::write(root.join("attempted"), "").unwrap();
                if root.join("allow-remove").exists() {
                    fs::write(root.join("status"), test_support_record(root, "base", "")).unwrap();
                }
                Ok(())
            },
        );
        snapshot.prepared = true;
        let support = test_support_record(&root, "new-dep", "");
        let frontend = test_support_record(&root, "onekvm-extension-example", "Depends: new-dep\n");
        let after = format!("{base}{support}");
        fs::write(&status, format!("{after}{frontend}")).unwrap();
        snapshot.remember_installed_support().unwrap();
        let layout = &snapshot.layout;
        recover_at(layout, false, |loaded| {
            loaded.rollback_with(
                false,
                || Ok(()),
                || loaded.restore_status(&fs::read_to_string(&status).unwrap(), &["onekvm-extension-example".into()].into()),
                || fs::write(root.join("restored-state"), "").map_err(|err| err.to_string()),
            )
        }).unwrap();
        assert!(!root.join("attempted").exists());
        assert!(!snapshot.directory().exists());
        assert_eq!(fs::read_to_string(&status).unwrap(), after);
        assert_eq!(
            collect_unused_support(layout).unwrap_err(),
            "remove new-dep: opkg still records the packages as installed",
        );
        assert!(root.join("attempted").exists());
        recover_at(layout, true, |_| panic!("restored payload must not roll back again")).unwrap();
        require_settled_at(layout).unwrap();
        fs::write(root.join("allow-remove"), "").unwrap();
        recover_at(layout, true, |_| unreachable!()).unwrap();
        assert_eq!(fs::read_to_string(&status).unwrap(), base);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deferred_cleanup_keeps_a_package_marked_for_deinstall() {
        let root = std::env::temp_dir().join(format!("onekvm-support-deinstall-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = root.join("status");
        fs::write(&status, "").unwrap();
        let mut install = Snapshot::test_fixture(
            &root, "example", Operation::Install(["support".into()].into()),
            |scratch, packages| {
                assert_eq!(packages, &["support".into()].into());
                fs::write(scratch.parent().unwrap().join("status"), "").unwrap();
                Ok(())
            },
        );
        let support = test_support_record(&root, "support", "");
        fs::write(&status, &support).unwrap();
        install.remember_installed_support().unwrap();
        install.commit().unwrap();
        fs::write(&status, support.replace("install ok installed", "deinstall reinstreq half-installed")).unwrap();
        let layout = &install.layout;
        let removal = Snapshot::begin_at(
            "example", false, layout.clone(), PluginState::default(), true, Operation::Remove,
        ).unwrap();
        removal.commit().unwrap();
        assert_eq!(fs::read_to_string(&status).unwrap(), "");
        assert!(SupportLedger::read(PackageDatabase::open(layout).unwrap()).unwrap().packages.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    fn fixture_ipk(
        packages: &Path, name: &str, dependencies: &str, path: &str, contents: &[u8],
    ) -> String {
        use flate2::{write::GzEncoder, Compression};

        let directory = packages.join(name);
        fs::create_dir(&directory).unwrap();
        let archive = |filename, path, contents: &[u8], mode| {
            let file = File::create(directory.join(filename)).unwrap();
            let mut tar = tar::Builder::new(GzEncoder::new(file, Compression::default()));
            let mut header = tar::Header::new_gnu();
            header.set_mode(mode);
            header.set_size(contents.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, path, contents).unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        };
        let control = format!(
            "Package: {name}\nVersion: 1\nArchitecture: all\nDescription: Cleanup fixture\n{dependencies}\n",
        );
        archive("control.tar.gz", "./control", control.as_bytes(), 0o644);
        archive("data.tar.gz", path, contents, 0o755);
        fs::write(directory.join("debian-binary"), "2.0\n").unwrap();
        let package = packages.join(format!("{name}_1_all.ipk"));
        assert!(std::process::Command::new("ar").current_dir(directory)
            .args(["cr", package.to_str().unwrap(), "debian-binary", "control.tar.gz", "data.tar.gz"])
            .status().unwrap().success());
        package.to_str().unwrap().into()
    }

    fn verify_native_opkg_cleanup(slow: bool) {
        use std::io::Write;

        if std::env::var("ONEKVM_SKIP_REAL_OPKG").as_deref() == Ok("1") {
            eprintln!("skip real opkg: ONEKVM_SKIP_REAL_OPKG=1");
            return;
        }
        let (native, prefix) = native_opkg().unwrap_or_else(|| {
            let problem = match std::env::var_os("ONEKVM_OPKG_NATIVE_SYSROOT_COMPONENTS") {
                Some(path) => format!(
                    "OE opkg-native was not found under ONEKVM_OPKG_NATIVE_SYSROOT_COMPONENTS={path:?}"
                ),
                None => "Missing OE opkg-native sysroot".into(),
            };
            panic!(
                "{problem}. Point ONEKVM_OPKG_NATIVE_SYSROOT_COMPONENTS at the \
                 tmp/sysroots-components/x86_64 directory containing opkg-native/usr/bin/opkg or explicitly \
                 skip with ONEKVM_SKIP_REAL_OPKG=1"
            );
        });
        let root = std::env::temp_dir().join(format!("onekvm-native-cleanup-{}-{slow}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let status = root.join("status");
        fs::write(&status, "").unwrap();
        let packages = root.join("packages");
        let lists = root.join("lists");
        let info = root.join("info");
        for dir in [&packages, &lists, &info] {
            fs::create_dir(dir).unwrap();
        }
        let config = root.join("opkg.conf");
        crate::package_policy::write_offline_config(
            &config, Path::new("/lists"), Path::new("/cache"), Path::new("/info"), Path::new("/status"),
            "arch all 1\n",
        ).unwrap();
        writeln!(OpenOptions::new().append(true).open(&config).unwrap(), "option lock_file /opkg.lock").unwrap();
        let opkg = |command: &str, names: &[String]| {
            let mut args = prefix.clone();
            args.extend([
                "--offline-root", root.to_str().unwrap(), "--force-postinstall",
                "--tmp-dir", root.to_str().unwrap(), "--conf", config.to_str().unwrap(),
                "--no-install-recommends", command,
            ].map(str::to_owned));
            args.extend_from_slice(names);
            sys::run_to_completion(&native, &args)
        };
        let build = |name, dependencies, path, data| fixture_ipk(&packages, name, dependencies, path, data);
        let base = build("fixture-base", "", "./usr/lib/base", b"base\n");
        let first = build("fixture-a-library", "Depends: fixture-base", "./usr/lib/a", b"alpha\n");
        let trouble = build("fixture-b-script", "Depends: fixture-c-library", "./usr/lib/b", b"bravo\n");
        let held = build("fixture-c-library", "Depends: fixture-base", "./usr/lib/c", b"charlie\n");
        let tail = build("fixture-z-tail", "Depends: fixture-base", "./usr/lib/z", b"zulu\n");
        let consumer = fixture_ipk(
            &packages, "fixture-consumer", "Depends: fixture-a-library, fixture-c-library", "./usr/bin/consumer",
            b"#!/bin/sh\nset -eu\ntest \"$(cat \"$1/usr/lib/a\")\" = alpha\ntest \"$(cat \"$1/usr/lib/c\")\" = charlie\n",
        );
        opkg("install", &[base]).unwrap();
        let baseline = fs::read(&status).unwrap();
        let snapshot = Snapshot::test_fixture(
            &root, "fixture", Operation::Change, |_, _| unreachable!(),
        );
        let layout = &snapshot.layout;
        let database = PackageDatabase::open(layout).unwrap();
        opkg("install", &[first.clone(), trouble, held, tail]).unwrap();
        let installed = || present_packages(&fs::read_to_string(&status).unwrap()).unwrap();
        let candidates = ["fixture-a-library", "fixture-b-script", "fixture-c-library", "fixture-z-tail"];
        let records = installed();
        SupportLedger {
            database: database.clone(),
            packages: candidates.into_iter().map(|name| {
                let identity = PackageIdentity::read(layout, name, &records[name]).unwrap();
                (name.into(), ManagedPackage { identity, owner: None })
            }).collect(),
        }.save().unwrap();

        let prerm = info.join("fixture-b-script.prerm");
        let fault = if slow {
            "#!/bin/sh\nsleep 3\nprintf 'completed\\n' > \"$PKG_ROOT/prerm-finished\"\n"
        } else {
            "#!/bin/sh\nprintf 'fixture prerm returned 77\\n' >&2\nexit 77\n"
        };
        fs::write(&prerm, fault).unwrap();
        fs::set_permissions(&prerm, fs::Permissions::from_mode(0o755)).unwrap();

        let cleanup = |budget| {
            let ledger = SupportLedger::read(database.clone()).unwrap();
            collect_unused_support_with(layout, ledger, budget, |group| {
                opkg("remove", &group.iter().cloned().collect::<Vec<_>>())
            })
        };
        let budget = if slow { Duration::from_secs(2) } else { Duration::from_secs(30) };
        let error = cleanup(budget).unwrap_err();
        let records = installed();
        let ledger = SupportLedger::read(database.clone()).unwrap();
        if slow {
            assert!(error.contains("cleanup time budget reached; deferred fixture-c-library"), "{error}");
            assert!(root.join("prerm-finished").exists(), "{error}");
            assert!(!records.contains_key("fixture-b-script"));
            assert!(!root.join("usr/lib/b").exists());
            assert!(!ledger.packages.contains_key("fixture-b-script"));
        } else {
            assert!(error.contains("remove fixture-b-script:") && error.contains("prerm"), "{error}");
            assert_eq!(records["fixture-b-script"]["Status"], "deinstall ok installed");
            assert!(root.join("usr/lib/b").exists());
            let after_failure = PackageIdentity::read(layout, "fixture-b-script", &records["fixture-b-script"]).unwrap();
            assert!(ledger.packages["fixture-b-script"].identity.matches(&after_failure));
        }
        assert!(!records.contains_key("fixture-a-library"));
        assert!(!root.join("usr/lib/a").exists());
        assert!(!layout.info.join("fixture-a-library.list").exists());
        assert!(!ledger.packages.contains_key("fixture-a-library"));
        assert!(root.join("usr/lib/c").exists());
        assert!(root.join("usr/lib/z").exists());
        assert!(ledger.packages.contains_key("fixture-c-library"));
        assert!(ledger.packages.contains_key("fixture-z-tail"));
        println!("{error}");

        let mut later = Snapshot::begin_at(
            "later", false, layout.clone(), PluginState::default(), false,
            Operation::Install(["fixture-a-library".into(), "fixture-c-library".into()].into()),
        ).unwrap();
        opkg("install", &[consumer, first]).unwrap();
        later.remember_installed_support().unwrap();
        later.commit().unwrap();
        assert!(std::process::Command::new(root.join("usr/bin/consumer")).arg(&root).status().unwrap().success());
        if prerm.exists() {
            fs::remove_file(&prerm).unwrap();
        }
        cleanup(Duration::from_secs(30)).unwrap();
        assert!(root.join("usr/lib/a").exists());
        assert!(root.join("usr/lib/c").exists(), "installed consumer still depends on c");
        println!("later consumer started using the reinstalled library and the preserved dependency");

        opkg("remove", &["fixture-consumer".into()]).unwrap();
        let removal = Snapshot::begin_at(
            "later", false, layout.clone(), PluginState::default(), false, Operation::Remove,
        ).unwrap();
        removal.commit_with(Some(SupportCommit::Remove { database: database.clone() }), true).unwrap();
        cleanup(Duration::from_secs(30)).unwrap();
        assert_eq!(fs::read(&status).unwrap(), baseline);
        let mut files = fs::read_dir(root.join("usr/lib")).unwrap().map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        files.sort();
        assert_eq!(files, ["base"]);
        assert!(SupportLedger::read(database).unwrap().packages.is_empty());
        println!("retry returned the active status and payload to the exact base package");
        fs::remove_dir_all(root).unwrap();
    }

    fn native_opkg() -> Option<(String, Vec<String>)> {
        if let Ok(command) = std::env::var("ONEKVM_TEST_NATIVE_OPKG") {
            return Some((command, Vec::new()));
        }
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        let sysroot = std::env::var_os("ONEKVM_OPKG_NATIVE_SYSROOT_COMPONENTS").map(PathBuf::from)
            .or_else(|| {
                if !cfg!(target_arch = "x86_64") {
                    return None;
                }
                let native = ".oe/build/tmp/sysroots-components/x86_64";
                repo.ancestors().flat_map(|ancestor| {
                    [ancestor.join(native), ancestor.join("onekvm-distro").join(native)]
                }).find(|path| path.join("opkg-native/usr/bin/opkg").is_file())
            })
            .filter(|path| path.join("opkg-native/usr/bin/opkg").is_file())?;
        let runner = repo.join("tests/native-opkg.sh");
        Some(("/bin/sh".into(), vec![runner.to_str().unwrap().into(), sysroot.to_str().unwrap().into()]))
    }

    #[test]
    fn real_opkg_prerm_exit_keeps_live_database_and_payload_consistent() {
        verify_native_opkg_cleanup(false);
    }

    #[test]
    fn real_opkg_slow_prerm_finishes_before_cleanup_defers_remaining_packages() {
        verify_native_opkg_cleanup(true);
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
            database: None,
            removal: false,
            installed_support: SupportPackages::new(),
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
            database: None,
            removal: false,
            installed_support: SupportPackages::new(),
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
