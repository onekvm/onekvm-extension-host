use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde::Serialize;

use crate::{manifest, paths, state, sys, system_plugin, transaction};

const MOUNT: &str = "/mnt/storage";
const POLICY: &str = "/mnt/storage/onekvm/userdata-write-policy";
const LEASE_LOCK: &str = "/run/onekvm/userdata-write.lock";
const REMOUNT_LOCK: &str = "/run/onekvm/userdata-remount.lock";
const SOCKET: &str = "/run/onekvm/userdata-write.sock";
const UNIT: &str = "/usr/lib/systemd/system/onekvm-userdata-write.socket";
pub const PACKAGE_CAPABILITY: &str = "onekvm-extension-storage-continuous-write";

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Auto,
    Rw,
}

impl Mode {
    fn read() -> Result<Self, String> {
        match fs::read_to_string(POLICY) {
            Ok(value) if value.trim() == "auto" => Ok(Self::Auto),
            Ok(value) if value.trim() == "rw" => Ok(Self::Rw),
            Ok(_) => Err("invalid userdata write policy".into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::Rw),
            Err(err) => Err(format!("read userdata write policy: {err}")),
        }
    }
}

#[derive(Serialize)]
pub struct Holder {
    id: String,
    version: String,
}

/// Called only under the extension manager lock. Rebuild from the installed
/// selection every time, including disabled extensions and native registrations.
pub fn holders() -> Result<Vec<Holder>, String> {
    transaction::require_settled()?;
    let mut selected = BTreeMap::new();
    match fs::read_dir(paths::APPS_ROOT) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|e| e.to_string())?;
                let name = entry.file_name();
                let id = name.to_string_lossy();
                if !paths::valid_id(&id) || !entry.file_type().map_err(|e| e.to_string())?.is_dir()
                {
                    continue;
                }
                let version = state::read_state(&id)?.active_version;
                let installed = manifest::load_installed_optional(&id, &version)?;
                if installed.is_none()
                    && !version.is_empty()
                    && (paths::app_root(&id, &version)
                        .try_exists()
                        .map_err(|e| e.to_string())?
                        || !manifest::installed_versions(&id)?.is_empty())
                {
                    return Err(format!("selected extension {id}/{version} is missing"));
                }
                if let Some(installed) = installed {
                    selected.insert(
                        installed.manifest.id,
                        (installed.manifest.version, installed.manifest.permissions),
                    );
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => (),
        Err(err) => return Err(format!("read installed extensions: {err}")),
    }
    for (id, plugin) in system_plugin::load_system_plugins()? {
        if !paths::valid_version(&plugin.version) {
            return Err(format!("invalid installed native plugin version for {id}"));
        }
        selected.insert(id, (plugin.version, plugin.permissions));
    }
    Ok(selected
        .into_iter()
        .filter_map(|(id, (version, permissions))| {
            permissions
                .iter()
                .any(|p| p == manifest::CONTINUOUS_WRITE)
                .then_some(Holder { id, version })
        })
        .collect())
}

fn open_lock(path: &str, flags: i32) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), flags) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[derive(Default)]
pub struct WriteLease {
    lock: Option<File>,
    broker: Option<BufReader<UnixStream>>,
}

pub fn begin_write() -> Result<WriteLease, String> {
    if !Path::new(UNIT)
        .try_exists()
        .map_err(|err| err.to_string())?
    {
        return Ok(WriteLease::default());
    }
    fs::create_dir_all("/run/onekvm").map_err(|err| err.to_string())?;
    let lock = open_lock(LEASE_LOCK, libc::LOCK_SH)
        .map_err(|err| format!("lock userdata for writing: {err}"))?;
    let mut lease = WriteLease {
        lock: Some(lock),
        broker: None,
    };
    // An invalid policy still lets the administrator regain write access.
    if matches!(Mode::read(), Ok(Mode::Auto)) {
        let mut stream = UnixStream::connect(SOCKET)
            .map_err(|err| format!("connect to userdata write service: {err}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|err| err.to_string())?;
        stream.write_all(b"W").map_err(|err| err.to_string())?;
        let mut broker = BufReader::new(stream);
        read_reply(&mut broker)?;
        lease.broker = Some(broker);
    }
    Ok(lease)
}

fn read_reply(broker: &mut impl BufRead) -> Result<(), String> {
    let mut reply = String::new();
    broker
        .read_line(&mut reply)
        .map_err(|err| err.to_string())?;
    if reply.trim_end() == "ok" {
        Ok(())
    } else {
        Err(format!("userdata write service: {}", reply.trim_end()))
    }
}

impl Drop for WriteLease {
    fn drop(&mut self) {
        drop(self.lock.take());
        if let Some(broker) = &mut self.broker {
            let result = broker
                .get_ref()
                .shutdown(Shutdown::Write)
                .map_err(|err| err.to_string())
                .and_then(|()| read_reply(broker));
            if let Err(err) = result {
                eprintln!("{err}");
            }
        }
    }
}

fn mounted_read_only() -> Result<bool, String> {
    let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(|err| err.to_string())?;
    let mut result = None;
    for line in mounts.lines() {
        let (mount, superblock) = line.split_once(" - ").ok_or("invalid mountinfo")?;
        if mount.split_ascii_whitespace().nth(4) != Some(MOUNT) {
            continue;
        }
        let mut superblock = superblock.split_ascii_whitespace();
        if superblock.next() != Some("f2fs") || result.is_some() {
            return Err(format!("{MOUNT} must be a single F2FS mount"));
        }
        result = match superblock
            .nth(1)
            .and_then(|options| options.split(',').next())
        {
            Some("ro") => Some(true),
            Some("rw") => Some(false),
            _ => return Err("missing F2FS access mode".into()),
        };
    }
    result.ok_or_else(|| format!("no F2FS mount at {MOUNT}"))
}

/// Caller holds the remount lock.
fn apply(read_only: bool) -> Result<(), String> {
    if mounted_read_only()? == read_only {
        return Ok(());
    }
    if read_only {
        let mount = File::open(MOUNT).map_err(|err| err.to_string())?;
        if unsafe { libc::syncfs(mount.as_raw_fd()) } != 0 {
            return Err(format!("sync userdata: {}", io::Error::last_os_error()));
        }
    }
    let options = if read_only {
        "remount,ro"
    } else {
        "remount,rw"
    };
    let mount = Command::new("/usr/bin/mount")
        .args(["-i", "-o", options, MOUNT])
        .output()
        .map_err(|err| format!("remount userdata: {err}"))?;
    if !mount.status.success() {
        return Err(format!(
            "remount userdata: {}",
            String::from_utf8_lossy(&mount.stderr).trim()
        ));
    }
    if mounted_read_only()? != read_only {
        return Err(format!("userdata mode did not change after {options}"));
    }
    Ok(())
}

fn protect_inventory(mode: Mode) -> Result<Vec<Holder>, String> {
    match holders() {
        Ok(holders) => {
            apply(mode == Mode::Auto && holders.is_empty())?;
            Ok(holders)
        }
        Err(error) => {
            // A pending transaction or unreadable selection must keep storage
            // writable until we can determine the installed set again.
            apply(false)?;
            Err(error)
        }
    }
}

fn reconcile() -> Result<(), String> {
    if !matches!(Mode::read(), Ok(Mode::Auto)) {
        return Ok(());
    }
    let result = sys::try_with_inventory_lock(|| {
        // A package mutation owns the manager lock for the whole transaction.
        // Configuration writers own a shared lease, even in explicit rw mode.
        let _leases = match open_lock(LEASE_LOCK, libc::LOCK_EX | libc::LOCK_NB) {
            Ok(lock) => lock,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(err) => return Err(format!("lock userdata leases: {err}")),
        };
        let _mount = open_lock(REMOUNT_LOCK, libc::LOCK_EX).map_err(|err| err.to_string())?;
        protect_inventory(Mode::read()?).map(|_| ())
    });
    match result {
        Err(err) if err == sys::BUSY => Ok(()),
        result => result,
    }
}

pub fn broker() -> Result<(), String> {
    // The systemd socket is root-only. This protocol accepts no paths, process
    // arguments, or requests to change the persistent policy.
    let mut command = [0];
    io::stdin()
        .read_exact(&mut command)
        .map_err(|err| err.to_string())?;
    if command != *b"W" {
        return Err("invalid userdata write request".into());
    }
    let acquire = (|| {
        let _mount = open_lock(REMOUNT_LOCK, libc::LOCK_EX).map_err(|err| err.to_string())?;
        apply(false)
    })();
    reply(acquire)?;
    // Close on normal completion and when the caller exits unexpectedly.
    io::stdin()
        .read(&mut command)
        .map_err(|err| err.to_string())?;
    reply(reconcile())
}

fn reply(result: Result<(), String>) -> Result<(), String> {
    let mut output = io::stdout().lock();
    match result {
        Ok(()) => writeln!(output, "ok").map_err(|err| err.to_string())?,
        Err(error) => {
            writeln!(output, "{}", error.replace(['\r', '\n'], " "))
                .map_err(|err| err.to_string())?;
            output.flush().map_err(|err| err.to_string())?;
            return Err(error);
        }
    }
    output.flush().map_err(|err| err.to_string())
}

pub fn command(args: &[String]) -> Result<serde_json::Value, String> {
    match args {
        [] => (),
        [arg] => match arg.as_str() {
            "status" => (),
            "reconcile" => {
                reconcile()?;
                return Ok(serde_json::Value::Null);
            }
            "auto" => set(Mode::Auto)?,
            "rw" => set(Mode::Rw)?,
            _ => return Err("storage-mode accepts status, auto, rw or reconcile".into()),
        },
        _ => return Err("storage-mode accepts status, auto, rw or reconcile".into()),
    }
    sys::with_inventory_lock(|| {
        // An inventory error is explicit even if an administrator forced rw.
        let inventory = holders();
        Ok(serde_json::json!({
            "policy": Mode::read()?,
            "mount": if mounted_read_only()? { "ro" } else { "rw" },
            "holders": inventory.as_ref().ok(),
            "inventory_error": inventory.as_ref().err(),
        }))
    })
}

fn set(mode: Mode) -> Result<(), String> {
    sys::with_inventory_lock(|| {
        let _leases = open_lock(LEASE_LOCK, libc::LOCK_EX | libc::LOCK_NB)
            .map_err(|err| format!("active userdata writer: {err}"))?;
        let _mount = open_lock(REMOUNT_LOCK, libc::LOCK_EX).map_err(|err| err.to_string())?;
        let selected = if mode == Mode::Auto {
            if !Path::new(SOCKET).exists() || !Path::new(UNIT).exists() {
                return Err("userdata write service is unavailable".into());
            }
            Some(holders()?)
        } else {
            None
        };
        let previous = fs::read(POLICY);
        apply(false)?;
        let value: &[u8] = if mode == Mode::Auto {
            b"auto\n"
        } else {
            b"rw\n"
        };
        sys::atomic_write(Path::new(POLICY), value, 0o600)?;
        if selected.is_some_and(|holders| holders.is_empty()) {
            if let Err(error) = apply(true) {
                // Leave the previous policy in place if the initial transition
                // fails, for example while RAUC holds a writable file open.
                apply(false)?;
                match previous {
                    Ok(previous) => sys::atomic_write(Path::new(POLICY), &previous, 0o600)?,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        fs::remove_file(POLICY).map_err(|err| err.to_string())?;
                        File::open(Path::new(POLICY).parent().expect("policy parent"))
                            .and_then(|dir| dir.sync_all())
                            .map_err(|err| err.to_string())?;
                    }
                    Err(err) => return Err(format!("{error}; previous policy unreadable: {err}")),
                }
                return Err(error);
            }
        }
        Ok(())
    })
}
