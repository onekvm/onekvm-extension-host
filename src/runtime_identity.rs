use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{manifest::Manifest, paths, state, sys};

pub const PACKAGE_CAPABILITY: &str = "onekvm-extension-dedicated-account";
pub const IPC_PACKAGE_CAPABILITY: &str = "onekvm-extension-dedicated-ipc";
const REGISTRY: &str = "/data/pkg-state/extension-accounts";
const FIRST_SYSTEM_ID: u32 = 600;
const LAST_SYSTEM_ID: u32 = 699;
const HOME: &str = "/nonexistent";
const SHELL: &str = "/sbin/nologin";
const ACL_ACCESS: &std::ffi::CStr = c"system.posix_acl_access";
const ACL_DEFAULT: &std::ffi::CStr = c"system.posix_acl_default";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Declaration {
    Dedicated,
}

pub fn validate_manifest(manifest: &Manifest) -> Result<(), String> {
    if manifest.runtime_identity.is_some()
        && (manifest.api_version != 2
            || manifest.is_environment()
            || (manifest
                .services
                .iter()
                .any(|service| !service.unit.is_empty())
                && (!manifest.entrypoint.is_empty()
                    || manifest.controller.is_some()
                    || !manifest.methods.has_commands()))
            || manifest.permissions.iter().any(|permission| {
                matches!(
                    permission.as_str(),
                    "host-root" | "host-unrestricted" | "container-admin"
                )
            }))
    {
        return Err("runtime_identity requires an unprivileged API v2 entrypoint, controller or command helper".into());
    }
    Ok(())
}

#[derive(Debug)]
pub struct Account {
    pub name: String,
    pub id: u32,
}

#[derive(Deserialize, Serialize)]
struct Record {
    extension: String,
    id: u32,
}

fn account_name(extension: &str) -> String {
    // Limit the Linux name to 31 bytes. The registry and the passwd entry
    // independently bind it to the complete, untruncated extension ID.
    let digest = format!("{:x}", Sha256::digest(extension.as_bytes()));
    format!("okv-{}", &digest[..27])
}

fn record_path(extension: &str) -> std::path::PathBuf {
    Path::new(REGISTRY).join(account_name(extension))
}

pub fn is_managed(manifest: &Manifest) -> bool {
    manifest.runtime_identity.is_some() || record_path(&manifest.id).exists()
}

struct Accounts {
    passwd: String,
    group: String,
}

impl Accounts {
    fn load() -> Result<Self, String> {
        Ok(Self {
            passwd: fs::read_to_string("/etc/passwd").map_err(|e| format!("read passwd: {e}"))?,
            group: fs::read_to_string("/etc/group").map_err(|e| format!("read group: {e}"))?,
        })
    }

    fn validate(&self, account: &Account, extension: &str) -> Result<(bool, bool), String> {
        let id = account.id.to_string();
        let comment = format!("OneKVM extension {extension}");
        let conflict = || format!("conflicting system account for extension {extension}");
        let mut user = false;
        for line in self.passwd.lines() {
            let fields: Vec<_> = line.split(':').collect();
            let [name, _, uid, gid, gecos, home, shell] = fields.as_slice() else {
                continue;
            };
            if *name != account.name && *uid != id && *gid != id {
                continue;
            }
            if user
                || *name != account.name
                || *uid != id
                || *gid != id
                || *gecos != comment
                || *home != HOME
                || *shell != SHELL
            {
                return Err(conflict());
            }
            user = true;
        }
        let mut group = false;
        for line in self.group.lines() {
            let fields: Vec<_> = line.split(':').collect();
            let [name, _, gid, members] = fields.as_slice() else {
                continue;
            };
            if *name == account.name || *gid == id {
                if group || *name != account.name || *gid != id || !members.is_empty() {
                    return Err(conflict());
                }
                group = true;
            } else if members.split(',').any(|member| member == account.name) {
                return Err(conflict());
            }
        }
        Ok((user, group))
    }
}

fn read_record(path: &Path) -> Result<Option<Record>, String> {
    match fs::read(path) {
        Ok(data) => serde_json::from_slice(&data)
            .map(Some)
            .map_err(|e| format!("read extension account registry: {e}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read extension account registry: {e}")),
    }
}

fn reserve(extension: &str, accounts: &Accounts) -> Result<Record, String> {
    let name = account_name(extension);
    let mut occupied = std::collections::BTreeSet::new();
    for line in accounts.passwd.lines().chain(accounts.group.lines()) {
        let mut fields = line.split(':');
        if fields.next() == Some(&name) {
            return Err(format!(
                "unregistered system account for extension {extension}"
            ));
        }
        if let Some(id) = fields.nth(1).and_then(|field| field.parse::<u32>().ok()) {
            occupied.insert(id);
        }
        if let Some(primary_gid) = fields.next().and_then(|field| field.parse::<u32>().ok()) {
            occupied.insert(primary_gid);
        }
    }
    for entry in fs::read_dir(REGISTRY).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_name().as_bytes().starts_with(b"okv-") {
            if let Some(record) = read_record(&entry.path())? {
                occupied.insert(record.id);
            }
        }
    }
    let id = (FIRST_SYSTEM_ID..=LAST_SYSTEM_ID)
        .rev()
        .find(|id| !occupied.contains(id))
        .ok_or("no system UID/GID available for dedicated extensions")?;
    let record = Record {
        extension: extension.into(),
        id,
    };
    let data = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    // Reserve before invoking shadow so an interrupted creation can be resumed.
    sys::atomic_write(&record_path(extension), &data, 0o600)?;
    Ok(record)
}

fn shadow(command: &str, arguments: &[&str]) -> Result<(), String> {
    let output = Command::new(command)
        .args(arguments)
        .output()
        .map_err(|e| format!("{command}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

fn account(
    manifest: &Manifest,
    require_write: &mut impl FnMut() -> Result<(), String>,
) -> Result<Option<Account>, String> {
    let path = record_path(&manifest.id);
    let record = match read_record(&path)? {
        Some(record) => record,
        None if manifest.runtime_identity.is_some() => {
            require_write()?;
            reserve(&manifest.id, &Accounts::load()?)?
        }
        None => return Ok(None),
    };
    if record.extension != manifest.id || !(FIRST_SYSTEM_ID..=LAST_SYSTEM_ID).contains(&record.id) {
        return Err(format!(
            "conflicting account registration for extension {}",
            manifest.id
        ));
    }
    let account = Account {
        name: account_name(&manifest.id),
        id: record.id,
    };
    let (user, group) = Accounts::load()?.validate(&account, &manifest.id)?;
    if manifest.runtime_identity.is_none() || (user && group) {
        return Ok(Some(account));
    }
    require_write()?;
    let number = account.id.to_string();
    if !group {
        shadow("groupadd", &["--system", "--gid", &number, &account.name])?;
    }
    if !user {
        let comment = format!("OneKVM extension {}", manifest.id);
        shadow(
            "useradd",
            &[
                "--system",
                "--no-user-group",
                "--no-create-home",
                "--no-log-init",
                "--uid",
                &number,
                "--gid",
                &number,
                "--comment",
                &comment,
                "--home-dir",
                HOME,
                "--shell",
                SHELL,
                &account.name,
            ],
        )?;
    }
    if Accounts::load()?.validate(&account, &manifest.id)? != (true, true) {
        return Err(format!(
            "could not provision system account for {}",
            manifest.id
        ));
    }
    Ok(Some(account))
}

pub fn prepare(
    manifest: &Manifest,
    quiesce: impl FnOnce() -> Result<(), String>,
) -> Result<Option<Account>, String> {
    if !is_managed(manifest) {
        state::prepare_runtime_dirs(&manifest.id)?;
        return Ok(None);
    }
    // An existing account and registry lock also work on read-only userdata.
    // Keep the same lock inode for provisioning and ordinary starts.
    let mut lease = None;
    let mut require_write = || -> Result<(), String> {
        if lease.is_none() {
            lease = Some(crate::storage::begin_write()?);
        }
        Ok(())
    };
    let path = Path::new(REGISTRY).join("lock");
    let lock = match File::open(&path) {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            require_write()?;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(REGISTRY)
                .map_err(|e| format!("create extension account registry: {e}"))?;
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)
                .map_err(|e| format!("open extension account lock: {e}"))?
        }
        Err(e) => return Err(format!("open extension account lock: {e}")),
    };
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!(
            "lock extension accounts: {}",
            io::Error::last_os_error()
        ));
    }
    let Some(account) = account(manifest, &mut require_write)? else {
        state::prepare_runtime_dirs(&manifest.id)?;
        return Ok(None);
    };
    let shared = sys::runtime_ids()?;
    let dedicated = (account.id, account.id);
    let (source, target) = if manifest.runtime_identity.is_some() {
        (shared, dedicated)
    } else {
        (dedicated, shared)
    };
    let data = Path::new(paths::APP_DATA_ROOT).join(&manifest.id);
    let runtime = Path::new(paths::RUNTIME_ROOT).join(&manifest.id);
    let sockets = runtime.join("sockets");
    let owner = |path: &Path| -> Result<Option<u32>, String> {
        match fs::symlink_metadata(path) {
            Ok(info) if info.is_dir() => Ok(Some(info.uid())),
            Ok(_) => Err(format!(
                "extension directory is not a directory: {}",
                path.display()
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!(
                "inspect extension directory {}: {e}",
                path.display()
            )),
        }
    };
    owner(&runtime)?;
    let data_owner = owner(&data)?;
    let socket_owner = owner(&sockets)?;
    if [data_owner, socket_owner]
        .into_iter()
        .flatten()
        .any(|uid| uid != target.0)
    {
        if data_owner.is_some_and(|uid| uid != target.0) {
            require_write()?;
        }
        quiesce()?;
        for (path, uid) in [(&data, data_owner), (&sockets, socket_owner)] {
            if uid.is_some_and(|uid| uid != target.0) {
                migrate(path, source, target)
                    .map_err(|e| format!("migrate {}: {e}", path.display()))?;
            }
        }
    }
    prepare_runtime_dirs(manifest, &data, &runtime, target)?;
    drop(lock);
    if let Some(mut lease) = lease {
        lease.finish()?;
    }
    Ok(manifest.runtime_identity.map(|_| account))
}

fn prepare_runtime_dirs(
    manifest: &Manifest,
    data: &Path,
    runtime: &Path,
    target: (u32, u32),
) -> Result<(), String> {
    let samba = manifest.id == crate::privileged_runtime::OWNER;
    if samba && data.try_exists().map_err(|e| e.to_string())? {
        // Remove the old host ACL before chmod changes its mask. This is
        // also safe when the filesystem does not implement POSIX ACLs.
        set_core_access(data, false, false)?;
    }
    // Core runs as uid:gid 0:0 without DAC override. Give only its group
    // traversal to the manager's gateway mounts, without changing the
    // frontend's private primary group or the ownership of its files.
    let data_access = if samba && manifest.privileged_runtime.is_some() {
        (0, 0o710)
    } else {
        (target.1, 0o750)
    };
    state::prepare_runtime_dirs_at(data, runtime, target, data_access)?;
    configure_core_socket_access(manifest, &runtime.join("sockets"))
}

fn configure_core_socket_access(manifest: &Manifest, sockets: &Path) -> Result<(), String> {
    // Core runs as UID 0 with no DAC bypass. Give it access to routed
    // sockets, including sockets created later, while keeping the private
    // runtime GID on the directory and the settings file.
    let dedicated = manifest.runtime_identity.is_some();
    let routed = manifest.routes.iter().any(|route| route.backend == "unix");
    set_core_access(sockets, true, dedicated && routed)
}

fn user_acl(uid: u32, permissions: u16, group_permissions: u16, mask: u16) -> Vec<u8> {
    // Linux POSIX ACL xattr version 2 and entries in canonical order.
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (0x01_u16, 7, u32::MAX),             // ACL_USER_OBJ
        (0x02, permissions, uid),            // ACL_USER
        (0x04, group_permissions, u32::MAX), // ACL_GROUP_OBJ
        (0x10, mask, u32::MAX),              // ACL_MASK
        (0x20, 0, u32::MAX),                 // ACL_OTHER
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(permissions.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    acl
}

fn edit_core_access(path: &Path, sockets: bool, apply: bool) -> io::Result<()> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let access = (ACL_ACCESS, user_acl(0, 1, 5, 5));
    let inherited = (ACL_DEFAULT, user_acl(0, 6, 0, 7));
    for (name, acl) in std::iter::once(access).chain(sockets.then_some(inherited)) {
        let fd = directory.as_raw_fd();
        let mut existing = vec![0_u8; acl.len()];
        let length = unsafe {
            libc::fgetxattr(
                fd,
                name.as_ptr(),
                existing.as_mut_ptr().cast(),
                existing.len(),
            )
        };
        if apply {
            if length == acl.len() as isize && existing == acl {
                continue;
            }
        } else {
            if length == -1 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::ENODATA | libc::ERANGE | libc::EOPNOTSUPP) => continue,
                    _ => return Err(error),
                }
            }
            // Remove only the ACL written by this host.
            if length != acl.len() as isize || existing != acl {
                continue;
            }
        }
        // Routed sockets live in /run. Only an actual ACL change in the
        // persistent app-data tree needs to wake the storage broker.
        let _lease = if path.starts_with(paths::APP_DATA_ROOT) {
            Some(crate::storage::begin_write().map_err(io::Error::other)?)
        } else {
            None
        };
        let result = if apply {
            unsafe { libc::fsetxattr(fd, name.as_ptr(), acl.as_ptr().cast(), acl.len(), 0) }
        } else {
            unsafe { libc::fremovexattr(fd, name.as_ptr()) }
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_core_access(path: &Path, sockets: bool, apply: bool) -> Result<(), String> {
    edit_core_access(path, sockets, apply)
        .map_err(|e| format!("update Core access through {}: {e}", path.display()))
}

fn fd_path(file: &File) -> std::path::PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

fn set_owner(file: &File, owner: (u32, u32)) -> io::Result<()> {
    let result = unsafe {
        libc::fchownat(
            file.as_raw_fd(),
            c"".as_ptr(),
            owner.0,
            owner.1,
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn migrate(path: &Path, source: (u32, u32), target: (u32, u32)) -> io::Result<()> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let info = dir.metadata()?;
    if info.uid() != 0 && info.uid() != source.0 {
        return Err(io::Error::other(
            "directory belongs to an unrelated account",
        ));
    }
    let mount = mount_id(&dir)?;
    // UID 0 can be a seal left by an interrupted migration. The active
    // manifest still determines the source and target on retry.
    let (previous_owner, previous_mode) = if info.uid() == 0 {
        (source, 0o750)
    } else {
        ((info.uid(), info.gid()), info.mode() & 0o7777)
    };
    // Seal the top-level directory before walking it. Keep it root-owned
    // until the new ownership has reached disk so retries repeat interrupted
    // migrations and restored snapshots can be identified by their owner.
    dir.set_permissions(fs::Permissions::from_mode(0o700))?;
    let preflight = set_owner(&dir, (0, 0))
        .and_then(|()| migrate_children(&dir, path, &mount, source.0, target, false));
    if let Err(error) = preflight {
        // The preflight never modifies children. Return the directory to
        // the source account so it can keep using its data after a refusal.
        set_owner(&dir, previous_owner)
            .and_then(|()| dir.set_permissions(fs::Permissions::from_mode(previous_mode)))
            .map_err(|restore| {
                io::Error::other(format!(
                    "{error}; restore directory ownership and mode: {restore}"
                ))
            })?;
        return Err(error);
    }
    clear_acls(&dir, true)?;
    migrate_children(&dir, path, &mount, source.0, target, true)?;
    if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    dir.set_permissions(fs::Permissions::from_mode(0o750))?;
    set_owner(&dir, target)
}

fn clear_acls(file: &File, directory: bool) -> io::Result<()> {
    // Children are held using O_PATH, which supports neither fremovexattr
    // nor opening a socket as a regular file. Follow the pinned fd instead.
    let path = CString::new(fd_path(file).as_os_str().as_bytes())?;
    for name in std::iter::once(ACL_ACCESS).chain(directory.then_some(ACL_DEFAULT)) {
        if unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) } != 0 {
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
                return Err(error);
            }
        }
    }
    Ok(())
}

fn open_child(dir: &File, name: &OsStr) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn mount_id(file: &File) -> io::Result<String> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:").map(str::trim))
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("extension data mount ID is unavailable"))
}

fn migrate_children(
    dir: &File,
    path: &Path,
    mount: &str,
    source: u32,
    target: (u32, u32),
    transfer: bool,
) -> io::Result<()> {
    for entry in fs::read_dir(fd_path(dir))? {
        let entry = entry?;
        let path = path.join(entry.file_name());
        let child = open_child(dir, &entry.file_name())?;
        // Compare mount IDs rather than devices to reject bind mounts as well.
        // All subsequent metadata and ownership operations use this same fd.
        if mount_id(&child)? != mount {
            return Err(io::Error::other(format!(
                "cannot migrate mounted extension data at {}",
                path.display()
            )));
        }
        let info = child.metadata()?;
        if info.uid() != source && info.uid() != target.0 {
            continue;
        }
        if info.is_dir() {
            migrate_children(&child, &path, mount, source, target, transfer)?;
        } else if info.nlink() != 1 {
            return Err(io::Error::other(format!(
                "cannot migrate {}: remove its other hard links or replace it with an independent copy, then retry",
                path.display()
            )));
        }
        if transfer {
            if !info.file_type().is_symlink() {
                clear_acls(&child, info.is_dir())?;
            }
            if info.uid() == source {
                set_owner(&child, target)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_name_binds_the_complete_extension_id() {
        let prefix = "a".repeat(62);
        let first = account_name(&format!("{prefix}a"));
        let second = account_name(&format!("{prefix}b"));
        assert_eq!(first.len(), 31);
        assert_ne!(first, second);
    }

    #[test]
    fn private_identity_rejects_account_and_group_aliases() {
        let extension = "test-runtime";
        let name = account_name(extension);
        let account = Account {
            name: name.clone(),
            id: 698,
        };
        let mut db = Accounts {
            passwd: format!("{name}:x:698:698:OneKVM extension {extension}:{HOME}:{SHELL}\n"),
            group: format!("{name}:x:698:\n"),
        };
        assert_eq!(db.validate(&account, extension), Ok((true, true)));
        assert!(db.validate(&account, "other-runtime").is_err());
        db.group.push_str(&format!("privileged:x:200:{name}\n"));
        assert!(db.validate(&account, extension).is_err());
        db.group = format!("{name}:x:698:\n");
        db.passwd.push_str("other:x:1000:698::/:/bin/sh\n");
        assert!(db.validate(&account, extension).is_err());
    }

    #[test]
    fn a_command_frontend_can_keep_its_packaged_backend_unit() {
        let mut manifest: Manifest = serde_json::from_value(serde_json::json!({
            "id": "test-runtime",
            "version": "1.0.0",
            "api_version": 2,
            "runtime_identity": "dedicated",
            "services": [{"id": "backend", "unit": "onekvm-test-runtime-backend.service"}],
            "methods": [{"name": "status", "command": ["bin/frontend"]}]
        }))
        .unwrap();
        validate_manifest(&manifest).unwrap();
        manifest.entrypoint = "bin/frontend".into();
        assert!(validate_manifest(&manifest).is_err());
        manifest.entrypoint.clear();
        manifest.permissions.push("host-root".into());
        assert!(validate_manifest(&manifest).is_err());
    }

    #[test]
    fn migration_preserves_bytes_and_host_files_in_both_directions() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = std::env::temp_dir().join(format!("onekvm-account-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let data = root.join("data");
        let legacy = (498, 498);
        let dedicated = (698, 698);
        fs::create_dir_all(data.join("vpn")).unwrap();
        let state = data.join("vpn/session");
        fs::write(&state, b"paired fixture\0\xff").unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        let host_file = data.join("host-owned");
        fs::write(&host_file, b"host metadata").unwrap();
        let external = root.join("external");
        fs::write(&external, b"outside").unwrap();
        std::os::unix::fs::symlink(&external, data.join("link")).unwrap();
        let chown = |path: &Path| {
            let fd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                .open(path)
                .unwrap();
            set_owner(&fd, legacy).unwrap();
        };
        for path in [
            &data,
            &data.join("vpn"),
            &state,
            &data.join("link"),
            &external,
        ] {
            chown(path);
        }
        for (source, target) in [(legacy, dedicated), (dedicated, legacy)] {
            migrate(&data, source, target).unwrap();
            assert_eq!(fs::read(&state).unwrap(), b"paired fixture\0\xff");
            let directory = fs::metadata(&data).unwrap();
            assert_eq!(
                (directory.uid(), directory.gid(), directory.mode() & 0o7777),
                (target.0, target.1, 0o750)
            );
            let info = fs::metadata(&state).unwrap();
            assert_eq!(
                (info.uid(), info.gid(), info.mode() & 0o7777),
                (target.0, target.1, 0o600)
            );
            assert_eq!(fs::metadata(&host_file).unwrap().uid(), 0);
            assert_eq!(fs::metadata(&external).unwrap().uid(), legacy.0);
            for (uid, can_read) in [(target.0, true), (source.0, false)] {
                let status = Command::new("setpriv")
                    .args([
                        "--clear-groups",
                        "--reuid",
                        &uid.to_string(),
                        "--regid",
                        &uid.to_string(),
                    ])
                    .args(["test", "-r"])
                    .arg(&state)
                    .status()
                    .unwrap();
                assert_eq!(status.success(), can_read, "{uid}: {status}");
            }
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn hard_link_refusal_preserves_source_access_and_can_be_retried() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = std::env::temp_dir().join(format!("onekvm-hard-link-{}", std::process::id()));
        let data = root.join("data");
        fs::create_dir_all(&data).unwrap();
        let state = data.join("state");
        let linked = data.join("linked");
        let external = root.join("external");
        fs::write(&state, b"saved state").unwrap();
        fs::write(&external, b"linked state").unwrap();
        fs::hard_link(&external, &linked).unwrap();
        let legacy = (498, 499);
        let dedicated = (698, 698);
        for path in [&data, &state, &linked] {
            set_owner(&File::open(path).unwrap(), legacy).unwrap();
        }
        fs::set_permissions(&data, fs::Permissions::from_mode(0o750)).unwrap();

        for sealed in [false, true] {
            if sealed {
                let dir = File::open(&data).unwrap();
                set_owner(&dir, (0, 0)).unwrap();
                dir.set_permissions(fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let error = migrate(&data, legacy, dedicated).unwrap_err().to_string();
            assert!(error.contains(linked.to_str().unwrap()), "{error}");
            assert!(error.contains("independent copy"), "{error}");
            let info = fs::metadata(&data).unwrap();
            assert_eq!(
                (info.uid(), info.gid(), info.mode() & 0o7777),
                (498, 499, 0o750)
            );
            assert_eq!(fs::metadata(&state).unwrap().uid(), legacy.0);
            assert_eq!(fs::metadata(&external).unwrap().uid(), legacy.0);
            assert!(Command::new("setpriv")
                .args([
                    "--clear-groups",
                    "--reuid",
                    "498",
                    "--regid",
                    "499",
                    "test",
                    "-r"
                ])
                .arg(&state)
                .status()
                .unwrap()
                .success());
        }
        fs::remove_file(&linked).unwrap();
        migrate(&data, legacy, dedicated).unwrap();
        assert_eq!(fs::metadata(&state).unwrap().uid(), dedicated.0);
        assert_eq!(fs::read(&external).unwrap(), b"linked state");
        fs::remove_dir_all(root).unwrap();
    }

    fn write_test_acl(path: &Path, name: &std::ffi::CStr, acl: &[u8]) {
        let file = File::open(path).unwrap();
        let result = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                name.as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        };
        assert_eq!(
            result,
            0,
            "{}: {}",
            path.display(),
            io::Error::last_os_error()
        );
    }

    fn assert_no_acl(path: &Path, name: &std::ffi::CStr) {
        let file = File::open(path).unwrap();
        let length =
            unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
        assert_eq!(length, -1, "{}: {name:?}", path.display());
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENODATA)
        );
    }

    #[test]
    fn samba_gateway_needs_only_group_traversal_on_userdata() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let no_acl = std::env::var_os("ONEKVM_TEST_NO_ACL_DIR");
        let root = no_acl.as_ref().map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir)
            .join(format!("onekvm-samba-dac-{}", std::process::id()));
        let data = root.join("samba");
        let runtime = root.join("extensions/samba");
        fs::create_dir_all(&data).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o750)).unwrap();
        let directory = File::open(&data).unwrap();
        set_owner(&directory, (698, 698)).unwrap();

        if no_acl.is_some() {
            let acl = user_acl(0, 1, 5, 5);
            assert_eq!(unsafe {
                libc::fsetxattr(directory.as_raw_fd(), ACL_ACCESS.as_ptr(), acl.as_ptr().cast(), acl.len(), 0)
            }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EOPNOTSUPP));
            let old = (498, 499);
            let migrated = data.join("migrated");
            fs::write(&migrated, b"old frontend state").unwrap();
            set_owner(&File::open(&migrated).unwrap(), old).unwrap();
            set_owner(&directory, old).unwrap();
            migrate(&data, old, (698, 698)).unwrap();
            assert_eq!(fs::metadata(&migrated).unwrap().uid(), 698);
            assert_eq!(fs::read(migrated).unwrap(), b"old frontend state");
        } else {
            // A previous host can have left this ACL on an ACL-capable image.
            write_test_acl(&data, ACL_ACCESS, &user_acl(0, 1, 5, 5));
        }

        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "id": "samba", "version": "0.1.0", "api_version": 2,
            "runtime_identity": "dedicated", "privileged_runtime": "onekvm-samba-runtime"
        })).unwrap();
        let gateway = data.join("gateways");
        fs::create_dir(&gateway).unwrap();
        fs::set_permissions(&gateway, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(gateway.join("image.iso"), b"media").unwrap();
        let private = data.join("private");
        fs::write(&private, b"frontend state").unwrap();
        set_owner(&File::open(&private).unwrap(), (698, 698)).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
        for _ in 0..2 {
            prepare_runtime_dirs(&manifest, &data, &runtime, (698, 698)).unwrap();
            let metadata = fs::metadata(&data).unwrap();
            assert_eq!((metadata.uid(), metadata.gid(), metadata.mode() & 0o7777), (698, 0, 0o710));
        }
        if no_acl.is_none() {
            assert_no_acl(&data, ACL_ACCESS);
        }
        let can_access = |uid: &str, gid: &str, expression: &str| {
            Command::new("setpriv")
                .args(["--bounding-set=-all", "--reuid", uid, "--regid", gid, "--clear-groups",
                    "sh", "-c", expression, "sh"])
                .arg(&data)
                .status().unwrap().success()
        };
        assert!(can_access("0", "0", "test -r \"$1/gateways/image.iso\" && test ! -r \"$1\" && test ! -w \"$1\" && test ! -r \"$1/private\""));
        assert!(can_access("698", "698", "test -w \"$1\" && test -r \"$1/private\""));
        assert!(can_access("697", "697", "test ! -x \"$1\" && test ! -r \"$1/gateways/image.iso\""));
        assert_eq!(fs::metadata(&private).unwrap().gid(), 698);
        assert_eq!(fs::metadata(runtime.join("sockets")).unwrap().gid(), 698);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retrying_a_sealed_migration_clears_access_and_default_acls() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = std::env::temp_dir().join(format!("onekvm-sealed-acl-{}", std::process::id()));
        let data = root.join("data");
        let nested = data.join("nested");
        fs::create_dir_all(&nested).unwrap();
        let early = nested.join("early");
        let late = nested.join("late");
        fs::write(&early, b"already migrated").unwrap();
        fs::write(&late, b"waiting for migration").unwrap();
        let legacy = (498, 499);
        let dedicated = (698, 698);
        set_owner(&File::open(&nested).unwrap(), dedicated).unwrap();
        set_owner(&File::open(&early).unwrap(), dedicated).unwrap();
        set_owner(&File::open(&late).unwrap(), legacy).unwrap();
        let acl = user_acl(legacy.0, 5, 0, 5);
        for path in [&data, &nested] {
            write_test_acl(path, ACL_ACCESS, &acl);
            write_test_acl(path, ACL_DEFAULT, &acl);
        }
        for path in [&early, &late] {
            write_test_acl(path, ACL_ACCESS, &acl);
        }
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();

        migrate(&data, legacy, dedicated).unwrap();
        for path in [&data, &nested, &early, &late] {
            assert_eq!(fs::metadata(path).unwrap().uid(), dedicated.0);
            assert_no_acl(path, ACL_ACCESS);
        }
        for path in [&data, &nested] {
            assert_no_acl(path, ACL_DEFAULT);
        }
        let created = nested.join("created");
        fs::write(&created, b"new state").unwrap();
        assert_no_acl(&created, ACL_ACCESS);
        assert_eq!(fs::read(&early).unwrap(), b"already migrated");
        assert_eq!(fs::read(&late).unwrap(), b"waiting for migration");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn routed_socket_acl_grants_only_core_and_runtime_access() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        use std::os::unix::net::UnixListener;

        let root = std::env::temp_dir().join(format!("onekvm-route-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let sockets = root.join("sockets");
        fs::create_dir(&sockets).unwrap();
        fs::set_permissions(&sockets, fs::Permissions::from_mode(0o750)).unwrap();
        set_owner(&File::open(&sockets).unwrap(), (698, 698)).unwrap();
        let mut manifest: Manifest = serde_json::from_value(serde_json::json!({
            "id": "test-runtime",
            "version": "1.0.0",
            "api_version": 2,
            "runtime_identity": "dedicated",
            "routes": [{"path": "", "backend": "unix", "socket": "route.sock", "auth": "public"}]
        }))
        .unwrap();
        configure_core_socket_access(&manifest, &sockets).unwrap();
        let socket = sockets.join("route.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let file = open_child(&File::open(&sockets).unwrap(), OsStr::new("route.sock")).unwrap();
        set_owner(&file, (698, 698)).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o660)).unwrap();

        let connect = |uid: &str| {
            Command::new("setpriv")
                .args(["--clear-groups", "--reuid", uid, "--regid", uid])
                .arg("--bounding-set=-dac_override,-dac_read_search")
                .args([
                    "python3",
                    "-c",
                    "import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])",
                ])
                .arg(&socket)
                .output()
                .unwrap()
        };
        for (uid, can_connect) in [("0", true), ("698", true), ("498", false)] {
            let status = connect(uid);
            assert_eq!(status.status.success(), can_connect, "{uid}: {:?}", status);
        }
        manifest.routes.clear();
        configure_core_socket_access(&manifest, &sockets).unwrap();
        assert_no_acl(&sockets, ACL_ACCESS);
        assert_no_acl(&sockets, ACL_DEFAULT);
        assert!(!connect("0").status.success());
        assert!(connect("698").status.success());
        assert_eq!(fs::metadata(&sockets).unwrap().mode() & 0o7777, 0o750);
        fs::remove_dir_all(root).unwrap();
    }
}
