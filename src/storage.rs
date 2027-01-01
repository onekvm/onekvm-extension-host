pub mod kvmfs;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::time::Duration;

use serde::Serialize;

use crate::{manifest, paths, state, sys, system_plugin, transaction};

const MOUNT: &str = "/mnt/storage";
const POLICY: &str = "/mnt/storage/onekvm/userdata-write-policy";
const AUTO_READY: &str = "/run/onekvm/userdata-auto-ready";
const NANO_BOOT: &str = "/usr/lib/systemd/system/onekvm-nanokvm-userdata.service";
const LEASE_LOCK: &str = "/run/onekvm/userdata-write.lock";
const REMOUNT_LOCK: &str = "/run/onekvm/userdata-remount.lock";
const SOCKET: &str = "/run/onekvm/userdata-write.sock";
const UNIT: &str = "/usr/lib/systemd/system/onekvm-userdata-write.socket";
const REMOUNT_BUSY: &str = "userdata remount busy: ";
pub const PACKAGE_CAPABILITY: &str = "onekvm-extension-storage-continuous-write";

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Auto,
    Rw,
    Ro,
}

impl Mode {
    fn read() -> Result<Self, String> {
        let ready = Path::new(AUTO_READY).try_exists().map_err(|err| err.to_string())?;
        let nano = !ready && Path::new(NANO_BOOT).try_exists().map_err(|err| err.to_string())?;
        Self::resolve(fs::read_to_string(POLICY), ready, nano)
    }

    fn resolve(stored: io::Result<String>, ready: bool, nano: bool) -> Result<Self, String> {
        match stored {
            Ok(value) if value.trim() == "ro" => Ok(Self::Ro),
            // Only a valid automatic policy may bypass the broker during
            // NanoKVM startup. A damaged policy must never grant a write.
            Ok(value) if value.trim() == "auto" && nano && !ready => Ok(Self::Rw),
            Ok(value) if value.trim() == "auto" => Ok(Self::Auto),
            Ok(value) if value.trim() == "rw" => Ok(Self::Rw),
            Ok(_) => Err("invalid userdata write policy".into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if ready {
                    Ok(Self::Auto)
                } else {
                    Ok(Self::Rw)
                }
            }
            Err(err) => Err(format!("read userdata write policy: {err}")),
        }
    }
}

#[derive(Serialize)]
pub struct Holder {
    id: String,
    version: String,
}

/// Called only under the extension manager lock. Lifecycle transactions hold
/// a short write lease while changing enabled state and starting or stopping.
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
                if !crate::package_policy::extension_installed(&id)? {
                    continue;
                }
                let state = state::read_state(&id)?;
                if !state.enabled {
                    continue;
                }
                let version = state.active_version;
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
                    if installed.manifest.continuous_write() {
                        selected.insert(installed.manifest.id, installed.manifest.version);
                    }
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
        if plugin.permissions.iter().any(|p| p == manifest::CONTINUOUS_WRITE)
            && crate::sandbox::unit_enabled(&plugin.unit)?
        {
            selected.insert(id, plugin.version);
        } else {
            selected.remove(&id);
        }
    }
    Ok(selected
        .into_iter()
        .map(|(id, version)| Holder { id, version })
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
    begin_write_unless_read_only()?.ok_or_else(|| "userdata is explicitly read-only".into())
}

pub(crate) fn begin_write_unless_read_only() -> Result<Option<WriteLease>, String> {
    if !Path::new(UNIT)
        .try_exists()
        .map_err(|err| err.to_string())?
    {
        return Ok(Some(WriteLease::default()));
    }
    fs::create_dir_all("/run/onekvm").map_err(|err| err.to_string())?;
    let lock = open_lock(LEASE_LOCK, libc::LOCK_SH)
        .map_err(|err| format!("lock userdata for writing: {err}"))?;
    let mut lease = WriteLease {
        lock: Some(lock),
        broker: None,
    };
    let mode = Mode::read()?;
    if mode == Mode::Ro {
        return Ok(None);
    }
    if mode == Mode::Auto {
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
    Ok(Some(lease))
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
        if let Err(err) = self.finish() {
            eprintln!("{err}");
        }
    }
}

impl WriteLease {
    pub(crate) fn finish(&mut self) -> Result<(), String> {
        drop(self.lock.take());
        if let Some(mut broker) = self.broker.take() {
            broker
                .get_ref()
                .shutdown(Shutdown::Write)
                .map_err(|err| err.to_string())
                .and_then(|()| read_reply(&mut broker))?;
        }
        Ok(())
    }
}

/// A service holds stdin open for the duration of an operation. The pipe
/// reaches EOF on both explicit release and process exit.
pub fn lease_stdio() -> Result<(), String> {
    let mut lease = begin_write()?;
    reply(Ok(()))?;
    io::copy(&mut io::stdin(), &mut io::sink()).map_err(|err| err.to_string())?;
    lease.finish()
}

/// systemd stops socket activation during shutdown. Serialize this single,
/// fixed operation locally with the same locks used by the write broker.
/// Restore the previous mount mode before releasing the remount lock.
pub fn random_seed(action: &str) -> Result<(), String> {
    if !matches!(action, "load" | "save") {
        return Err("expected random seed load or save".into());
    }
    fs::create_dir_all("/run/onekvm").map_err(|e| e.to_string())?;
    let _lease = open_lock(LEASE_LOCK, libc::LOCK_SH).map_err(|e| e.to_string())?;
    let mode = Mode::read()?;
    if mode == Mode::Ro {
        // Loading with SYSTEMD_RANDOM_SEED_CREDIT=force requires rotation.
        // Only mix the saved seed into the pool when it cannot be replaced.
        if action == "load" {
            match File::open("/var/lib/systemd/random-seed") {
                Ok(seed) => {
                    let mut pool = OpenOptions::new()
                        .write(true)
                        .open("/dev/urandom")
                        .map_err(|e| e.to_string())?;
                    io::copy(&mut seed.take(1024 * 1024), &mut pool).map_err(|e| e.to_string())?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
        }
        return Ok(());
    }
    let _mount = open_lock(REMOUNT_LOCK, libc::LOCK_EX).map_err(|e| e.to_string())?;
    let restore = mode == Mode::Auto && mounted_read_only()?;
    if restore {
        apply(false)?;
    }
    let result = (|| {
        fs::create_dir_all("/data/system").map_err(|e| e.to_string())?;
        let status = Command::new("/usr/lib/systemd/systemd-random-seed")
            .arg(action)
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("random seed {action}: {status}"))
        }
    })();
    if restore {
        apply(true)?;
    }
    result
}

pub fn run_with_write(args: &[String]) -> Result<(), String> {
    let (command, args) = args.split_first().ok_or("storage-with-write requires a command")?;
    let plugins = if command == "/usr/libexec/onekvm/opkg" {
        crate::install::opkg_install_plugins(args)
    } else {
        Default::default()
    };
    let run = || {
        let lease = begin_write()?;
        let execute = || run_leased_command(command, args, &lease);
        let status = if plugins.is_empty() {
            execute()
        } else {
            crate::install::with_opkg_plugin_lifecycle(&plugins, execute)
        }?;
        Ok((lease, status))
    };
    let (mut lease, status) = if plugins.is_empty() {
        run()?
    } else {
        sys::with_inventory_lock(run)?
    };
    let storage = lease.finish();
    if !status.success() {
        if let Err(err) = storage {
            eprintln!("{err}");
        }
        use std::os::unix::process::ExitStatusExt;
        std::process::exit(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)));
    }
    storage
}

fn run_leased_command(command: &str, args: &[String], lease: &WriteLease) -> Result<ExitStatus, String> {
    let descriptors = [
        lease.lock.as_ref().map(AsRawFd::as_raw_fd),
        lease.broker.as_ref().map(|broker| broker.get_ref().as_raw_fd()),
    ];
    let mut process = Command::new(command);
    process.args(args);
    // The executing command retains the lease if the wrapper dies while
    // waiting for it. Do not pass these descriptors to unrelated commands.
    unsafe {
        process.pre_exec(move || {
            for fd in descriptors.into_iter().flatten() {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    process.status().map_err(|err| format!("{command}: {err}"))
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

pub fn sync_method_write() -> Result<(), String> {
    if Path::new(AUTO_READY).is_file() {
        sync_userdata()?;
    }
    Ok(())
}

fn sync_userdata() -> Result<(), String> {
    let mount = File::open(MOUNT).map_err(|err| err.to_string())?;
    if unsafe { libc::syncfs(mount.as_raw_fd()) } != 0 {
        return Err(format!("sync userdata: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Caller holds the remount lock.
fn apply(read_only: bool) -> Result<(), String> {
    if mounted_read_only()? == read_only {
        return Ok(());
    }
    if read_only {
        sync_userdata()?;
    }
    let options = if read_only {
        "remount,ro"
    } else {
        "remount,rw"
    };
    let mut mount = Command::new("/usr/bin/mount");
    mount.env("LC_ALL", "C").args(["-i", "-o", options, MOUNT]);
    // The superblock mode is shared across namespaces. Change only a private
    // copy of the per-mount flags so that restarted services never inherit a
    // read-only flag that would outlive their next write window.
    unsafe {
        mount.pre_exec(|| {
            if libc::unshare(libc::CLONE_NEWNS) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    let mount = mount
        .output()
        .map_err(|err| format!("remount userdata: {err}"))?;
    if !mount.status.success() {
        let stderr = String::from_utf8_lossy(&mount.stderr);
        let stderr = stderr.trim();
        if read_only && stderr.starts_with("mount: /mnt/storage: mount point is busy.") {
            return Err(format!("{REMOUNT_BUSY}{stderr}"));
        }
        return Err(format!("remount userdata: {stderr}"));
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

// A false result means another writer still owns the write window.
fn reconcile(wait: bool) -> Result<bool, String> {
    if Mode::read()? != Mode::Auto {
        return Ok(true);
    }
    let check = || {
        // A package mutation owns the manager lock for the whole transaction.
        // Configuration writers own a shared lease, even in explicit rw mode.
        let _leases = match open_lock(LEASE_LOCK, libc::LOCK_EX | libc::LOCK_NB) {
            Ok(lock) => lock,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(err) => return Err(format!("lock userdata leases: {err}")),
        };
        let _mount = open_lock(REMOUNT_LOCK, libc::LOCK_EX).map_err(|err| err.to_string())?;
        // The policy may change while the completion job waits for the
        // manager or remount lock. A queued auto release owns neither manual
        // policy once the administrator has switched to it.
        if Mode::read()? == Mode::Auto {
            protect_inventory(Mode::Auto)?;
        }
        Ok(true)
    };
    let result = if wait { sys::with_inventory_lock(check) } else { sys::try_with_inventory_lock(check) };
    match result {
        Err(err) if err == sys::BUSY => Ok(false),
        result => result,
    }
}

fn drain_writers() -> Result<(), String> {
    // Do not hold the manager lock while waiting for package hooks to exit.
    open_lock(LEASE_LOCK, libc::LOCK_EX).map(drop).map_err(|err| err.to_string())
}

pub fn reconcile_service() -> Result<(), String> {
    while Mode::read()? == Mode::Auto && !mounted_read_only()? {
        match reconcile(true) {
            Ok(true) => break,
            // A new client can arrive after ExecStartPre. If its broker
            // exits now, systemd may merge both completion jobs into ours.
            Ok(false) => drain_writers()?,
            Err(error) if error.starts_with(REMOUNT_BUSY) => {
                eprintln!("{error}");
                std::process::exit(75);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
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
        if Mode::read()? == Mode::Ro {
            return Err("userdata is explicitly read-only".into());
        }
        apply(false)
    })();
    reply(acquire)?;
    // Close on normal completion and when the caller exits unexpectedly.
    let received = io::stdin()
        .read(&mut command)
        .map_err(|err| err.to_string())?;
    let result = match reconcile(false).map(|_| ()) {
        Err(error) if error.starts_with(REMOUNT_BUSY) => {
            // The write finished and syncfs succeeded. The systemd completion
            // unit retries the read-only remount after remaining users exit.
            eprintln!("{error}");
            Ok(())
        }
        result => result,
    };
    // On client death there may be nobody left to receive a reply.
    if let Err(err) = &result {
        eprintln!("{err}");
    }
    if received == 0 && result.is_ok() {
        // The peer may have crashed, or closed only its write half.
        // Reconciliation already succeeded in both cases.
        let _ = reply(Ok(()));
        Ok(())
    } else {
        reply(result)
    }
}

fn activate_default() -> Result<(), String> {
    let cmdline = fs::read_to_string("/proc/cmdline").map_err(|err| err.to_string())?;
    let args: Vec<_> = cmdline.split_ascii_whitespace().collect();
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").map_err(|err| err.to_string())?;
    let f2fs_nano = mountinfo.lines().any(|line| {
        let Some((mount, filesystem)) = line.split_once(" - ") else { return false };
        let mount: Vec<_> = mount.split_whitespace().collect();
        mount.get(3..5) == Some(&["/storage", MOUNT])
            && filesystem.starts_with("f2fs /dev/mmcblk0p4 ")
    });
    if !args.iter().any(|arg| matches!(*arg, "rauc.slot=A" | "rauc.slot=B"))
        || !args.contains(&"overlayrootrwdev=/dev/mmcblk0p4")
        || args.iter().any(|arg| arg.starts_with("onekvm.recovery") || *arg == "onekvm.nfsroot=1")
        || !f2fs_nano
    {
        return Err("automatic userdata mode requires the NanoKVM SD system mount".into());
    }
    mounted_read_only()?;
    if !Path::new(SOCKET).exists() {
        return Err("userdata write service is unavailable".into());
    }
    fs::write(AUTO_READY, b"").map_err(|err| err.to_string())?;
    let mode = Mode::read()?;
    if mode != Mode::Rw {
        // Drain writers that began before the default changed. Their shared
        // locks outlive a client crash, but they did not contact the broker.
        drain_writers()?;
    }
    if mode == Mode::Ro {
        let _mount = open_lock(REMOUNT_LOCK, libc::LOCK_EX).map_err(|err| err.to_string())?;
        // A manual switch may have completed while we drained early writers.
        if Mode::read()? == Mode::Ro {
            apply(true)?;
        }
        Ok(())
    } else {
        reconcile(true).map(|_| ())
    }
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

struct Status {
    policy: Mode,
    read_only: bool,
    inventory: Result<Vec<Holder>, String>,
}

impl Status {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "policy": self.policy,
            "mount": if self.read_only { "ro" } else { "rw" },
            "holders": self.inventory.as_ref().ok(),
            "inventory_error": self.inventory.as_ref().err(),
        })
    }
}

fn storage_mode(mode: Option<Mode>) -> Result<Status, String> {
    if let Some(mode) = mode {
        set(mode)?;
    }
    sys::with_inventory_lock(|| {
        // An inventory error is explicit even if an administrator forced rw.
        Ok(Status {
            inventory: holders(),
            policy: Mode::read()?,
            read_only: mounted_read_only()?,
        })
    })
}

pub fn command(args: &[String]) -> Result<serde_json::Value, String> {
    match args {
        [arg] if arg == "reconcile" => {
            reconcile(true)?;
        }
        [arg] if arg == "boot" => activate_default()?,
        _ => {
            let mode = requested_mode(args)
                .map_err(|_| "storage-mode accepts status, auto, rw, ro or reconcile")?;
            return Ok(storage_mode(mode)?.json());
        }
    }
    Ok(serde_json::Value::Null)
}

fn requested_mode(args: &[String]) -> Result<Option<Mode>, ()> {
    match args {
        [] => Ok(None),
        [arg] => match arg.as_str() {
            "status" => Ok(None),
            "auto" => Ok(Some(Mode::Auto)),
            "rw" => Ok(Some(Mode::Rw)),
            "ro" => Ok(Some(Mode::Ro)),
            _ => Err(()),
        },
        _ => Err(()),
    }
}

fn set(mode: Mode) -> Result<(), String> {
    sys::with_inventory_lock(|| {
        let _leases = open_lock(LEASE_LOCK, libc::LOCK_EX | libc::LOCK_NB)
            .map_err(|err| format!("active userdata writer: {err}"))?;
        let _mount = open_lock(REMOUNT_LOCK, libc::LOCK_EX).map_err(|err| err.to_string())?;
        if mode != Mode::Rw {
            if Path::new(NANO_BOOT).is_file() && !Path::new(AUTO_READY).is_file() {
                return Err("NanoKVM automatic userdata mode is unavailable on this boot".into());
            }
            if !Path::new(SOCKET).exists() || !Path::new(UNIT).exists() {
                return Err("userdata write service is unavailable".into());
            }
        }
        let read_only = mode == Mode::Ro || (mode == Mode::Auto && holders()?.is_empty());
        let previous = fs::read(POLICY);
        let was_read_only = mounted_read_only()?;
        apply(false)?;
        let value: &[u8] = match mode {
            Mode::Auto => b"auto\n",
            Mode::Rw => b"rw\n",
            Mode::Ro => b"ro\n",
        };
        if let Err(error) = sys::atomic_write(Path::new(POLICY), value, 0o600) {
            if was_read_only {
                apply(true).map_err(|restore| format!("{error}; restore read-only mount: {restore}"))?;
            }
            return Err(error);
        }
        if read_only {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_nano_writes_require_a_valid_policy_or_a_fresh_install() {
        let early = |policy| Mode::resolve(policy, false, true);
        assert!(matches!(early(Ok("ro\n".into())), Ok(Mode::Ro)));
        assert!(matches!(early(Ok("rw".into())), Ok(Mode::Rw)));
        assert!(matches!(early(Ok("auto".into())), Ok(Mode::Rw)));
        assert!(matches!(early(Err(io::ErrorKind::NotFound.into())), Ok(Mode::Rw)));
        assert!(early(Ok("invalid".into())).is_err());
        assert!(early(Err(io::ErrorKind::PermissionDenied.into())).is_err());
        assert!(matches!(Mode::resolve(Ok("auto".into()), true, true), Ok(Mode::Auto)));
        assert!(matches!(Mode::resolve(Ok("auto".into()), false, false), Ok(Mode::Auto)));
    }
}
