use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::paths;

/// opkg downloads through GNU wget, which by default waits 15 minutes on a
/// silent server and tries 20 times. Package downloads give up after about 20
/// seconds instead, so the next mirror can take over.
const OPKG_WGETRC: &str = "/run/onekvm/opkg-wgetrc";
const OPKG_WGETRC_TEXT: &str =
    "# Written by onekvm-extension-host for package downloads.\ntimeout = 10\ntries = 2\nwaitretry = 1\n";
/// One package source's lists, including a slow but working link.
const OPKG_SOURCE_UPDATE_TIMEOUT: Duration = Duration::from_secs(60);

/// Points opkg's wget at the package download time limits.
pub fn apply_opkg_download_limits(command: &mut Command) {
    let path = Path::new(OPKG_WGETRC);
    if fs::read(path).ok().as_deref() != Some(OPKG_WGETRC_TEXT.as_bytes()) {
        let written = path
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .map_err(|e| e.to_string())
            .and_then(|_| atomic_write(path, OPKG_WGETRC_TEXT.as_bytes(), 0o644));
        if written.is_err() {
            return;
        }
    }
    command.env("WGETRC", path);
}

/// A child with the system proxy, and for opkg the download time limits.
fn child_command(program: &str) -> Result<Command, String> {
    let mut command = Command::new(program);
    configure_child(&mut command, program)?;
    Ok(command)
}

fn configure_child(command: &mut Command, program: &str) -> Result<(), String> {
    crate::proxy::apply(command)?;
    if program == paths::OPKG {
        apply_opkg_download_limits(command);
    }
    Ok(())
}

pub fn with_lock<T, F: FnOnce() -> Result<T, String>>(fn_: F) -> Result<T, String> {
    with_write_lock(0, fn_)
}

/// The error message returned while another open file description holds the lock.
pub const BUSY: &str = "extension manager busy";

#[derive(Debug)]
pub(crate) enum ManagerLockError {
    Busy,
    Failed(String),
}

impl From<ManagerLockError> for String {
    fn from(error: ManagerLockError) -> Self {
        match error {
            ManagerLockError::Busy => BUSY.into(),
            ManagerLockError::Failed(message) => message,
        }
    }
}

thread_local! {
    static MANAGER_FD: std::cell::Cell<RawFd> = const { std::cell::Cell::new(-1) };
}

#[cfg(test)]
thread_local! {
    static TEST_MANAGER_LOCK_PATH: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

fn with_manager_lock_path<T>(f: impl FnOnce(&Path) -> T) -> T {
    #[cfg(test)]
    if let Some(path) = TEST_MANAGER_LOCK_PATH.with(|path| path.borrow().clone()) {
        return f(&path);
    }
    f(Path::new(paths::LOCK_PATH))
}

#[cfg(test)]
pub(crate) fn with_test_manager_flock(f: impl FnOnce(&File)) {
    with_test_manager_lock_file(|lock| {
        try_flock(lock.as_raw_fd(), libc::LOCK_NB).unwrap();
        f(lock);
    });
}

#[cfg(test)]
pub(crate) fn with_test_manager_lock_file(f: impl FnOnce(&File)) {
    let lock = tempfile_in(&std::env::temp_dir()).unwrap();
    TEST_MANAGER_LOCK_PATH.with(|path| {
        path.replace(Some(lock.path.clone()));
        f(&lock.file);
        path.replace(None);
    });
}

#[cfg(test)]
pub(crate) fn assert_flock_released(fd: RawFd, name: &str) {
    const TIMEOUT: Duration = Duration::from_millis(300);
    let deadline = std::time::Instant::now() + TIMEOUT;
    // A concurrent fork can keep the old CLOEXEC descriptor open until exec.
    loop {
        match try_flock(fd, libc::LOCK_NB) {
            Ok(()) => return,
            Err(ManagerLockError::Busy) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(ManagerLockError::Busy) => panic!("{name} was still held after {TIMEOUT:?}"),
            Err(error) => panic!("could not reacquire {name}: {error:?}"),
        }
    }
}

pub fn manager_fd() -> RawFd {
    MANAGER_FD.get()
}

fn with_manager_fd<T>(fd: RawFd, f: impl FnOnce() -> T) -> T {
    struct RestoreFd(RawFd);
    impl Drop for RestoreFd {
        fn drop(&mut self) {
            MANAGER_FD.set(self.0);
        }
    }
    let _restore = RestoreFd(MANAGER_FD.replace(fd));
    f()
}

/// Capture the current manager flock for a job that runs on another thread.
pub(crate) fn inherit_manager_lock<T>(
    f: impl FnOnce() -> Result<T, String>,
) -> Result<impl FnOnce() -> Result<T, String>, String> {
    let fd = manager_fd();
    let lock = if fd >= 0 {
        // The manager fd remains open for the duration of with_manager_fd.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        Some(fd.try_clone_to_owned().map_err(|err| format!("duplicate manager lock: {err}"))?)
    } else {
        None
    };
    Ok(move || match lock {
        Some(lock) => with_manager_fd(lock.as_raw_fd(), f),
        None => f(),
    })
}

/// Run a manager operation only when the global manager lock is immediately
/// available. Feed refreshes use this path so a slow network operation cannot
/// make every other extension request wait behind the flock indefinitely.
pub fn try_with_lock<T, F: FnOnce() -> Result<T, String>>(fn_: F) -> Result<T, String> {
    with_write_lock(libc::LOCK_NB, fn_)
}

fn with_write_lock<T>(options: i32, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let manager = new_manager_lock(options)?;
    let write = crate::storage::begin_write()?;
    run_with_write_lock(manager, write, f)
}

/// Defer persistent startup maintenance when the administrator selected read-only.
pub(crate) fn try_with_startup_write_lock(
    f: impl FnOnce() -> Result<(), String>,
) -> Result<(), ManagerLockError> {
    let manager = new_manager_lock(libc::LOCK_NB)?;
    let Some(write) = crate::storage::begin_write_unless_read_only().map_err(ManagerLockError::Failed)?
    else {
        return Ok(());
    };
    run_with_write_lock(manager, write, f).map_err(ManagerLockError::Failed)
}

fn run_with_write_lock<T>(
    manager: Option<File>,
    mut write: crate::storage::WriteLease,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let result = match &manager {
        Some(file) => with_manager_fd(file.as_raw_fd(), f),
        None => f(),
    };
    drop(manager);
    match (result, write.finish()) {
        (result, Ok(())) => result,
        (Ok(_), Err(err)) => Err(err),
        (Err(error), Err(err)) => Err(format!("{error}; userdata: {err}")),
    }
}

pub fn with_inventory_lock<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    with_inventory_lock_options(0, f)
}

pub fn try_with_inventory_lock<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    with_inventory_lock_options(libc::LOCK_NB, f)
}

fn with_inventory_lock_options<T>(
    options: i32, f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    match new_manager_lock(options)? {
        Some(file) => with_manager_fd(file.as_raw_fd(), f),
        None => f(),
    }
}

fn new_manager_lock(options: i32) -> Result<Option<File>, ManagerLockError> {
    if manager_fd() >= 0 {
        return Ok(None);
    }
    with_manager_lock_path(|path| manager_lock(path, options)).map(Some)
}

/// A synchronous manager callback receives a duplicate of the lock holder's
/// open file description over D-Bus. A separately opened descriptor for the
/// same inode still contends with that flock.
pub fn with_host_lock<T>(fd: RawFd, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if fd < 0 {
        return try_with_inventory_lock(f);
    }
    with_manager_lock_path(|path| check_manager_fd(path, fd))?;
    with_manager_fd(fd, f)
}

fn check_manager_fd(path: &Path, fd: RawFd) -> Result<(), ManagerLockError> {
    use ManagerLockError::Failed;

    let lock = fs::metadata(path).map_err(|err| Failed(format!("inspect manager lock: {err}")))?;
    let mut caller = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, caller.as_mut_ptr()) } != 0 {
        return Err(Failed(format!(
            "inspect manager lock descriptor: {}",
            io::Error::last_os_error(),
        )));
    }
    let caller = unsafe { caller.assume_init() };
    if caller.st_dev as u64 != lock.dev() || caller.st_ino as u64 != lock.ino() {
        return Err(Failed("invalid manager lock descriptor".into()));
    }
    try_flock(fd, libc::LOCK_NB)
}

fn manager_lock(path: &Path, options: i32) -> Result<File, ManagerLockError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| ManagerLockError::Failed(e.to_string()))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| ManagerLockError::Failed(e.to_string()))?;
    try_flock(file.as_raw_fd(), options)?;
    Ok(file)
}

fn try_flock(fd: RawFd, options: i32) -> Result<(), ManagerLockError> {
    let result = unsafe { libc::flock(fd, libc::LOCK_EX | options) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error
            .raw_os_error()
            .is_some_and(|code| code == libc::EAGAIN || code == libc::EWOULDBLOCK)
        {
            return Err(ManagerLockError::Busy);
        }
        return Err(ManagerLockError::Failed(format!("lock extension manager: {error}")));
    }
    Ok(())
}

pub fn runtime_ids() -> Result<(u32, u32), String> {
    let file = File::open("/etc/passwd").map_err(|e| e.to_string())?;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        let mut fields = line.split(':');
        let name = fields.next().unwrap_or_default();
        if name != "onekvm-extension" {
            continue;
        }
        let _ = fields.next();
        let uid = fields
            .next()
            .ok_or_else(|| "invalid runtime account onekvm-extension".to_string())?
            .parse()
            .map_err(|_| "invalid runtime account onekvm-extension".to_string())?;
        let gid = fields
            .next()
            .ok_or_else(|| "invalid runtime account onekvm-extension".to_string())?
            .parse()
            .map_err(|_| "invalid runtime account onekvm-extension".to_string())?;
        return Ok((uid, gid));
    }
    Err("runtime account onekvm-extension does not exist".into())
}

pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    atomic_write_owned(path, data, mode, None)
}

pub fn atomic_write_owned(
    path: &Path,
    data: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| "invalid write path".to_string())?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut temporary = tempfile_in(dir)?;
    let tmp_path = temporary.path().clone();
    temporary
        .file
        .set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| e.to_string())?;
    temporary.file.write_all(data).map_err(|e| e.to_string())?;
    if let Some((uid, gid)) = owner {
        if unsafe { libc::fchown(temporary.file.as_raw_fd(), uid, gid) } != 0 {
            return Err(format!(
                "set owner of {}: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
    }
    temporary.file.sync_all().map_err(|e| e.to_string())?;
    fs::rename(&tmp_path, path).map_err(|e| e.to_string())?;
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|e| e.to_string())
}

struct Temp {
    path: std::path::PathBuf,
    file: File,
}

impl Temp {
    fn path(&self) -> &std::path::PathBuf {
        &self.path
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn tempfile_in(dir: &Path) -> Result<Temp, String> {
    for n in 0..1000 {
        let path = dir.join(format!(".tmp-{}-{}", std::process::id(), n));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok(Temp { path, file }),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.to_string()),
        }
    }
    Err("create temporary file".into())
}

pub fn run(command: &str, args: &[String]) -> Result<(), String> {
    let mut child = child_command(command)?;
    let status = child
        .args(args)
        .status()
        .map_err(|e| format!("{command}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "{command} failed with {}",
            status.code().unwrap_or(-1)
        ))
    }
}

/// Wait for a package mutation to finish, including its database write.
pub fn run_to_completion(command: &str, args: &[String]) -> Result<(), String> {
    let result = child_command(command)?
        .args(args)
        .output()
        .map_err(|error| format!("{command}: {error}"))?;
    if result.status.success() {
        return Ok(());
    }
    let output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
    Err(format!("opkg {}: {}", result.status, error_lines(&output)))
}

// Drain both output streams through the same socket to preserve their order.
struct CapturedOutput<'a> {
    socket: UnixStream,
    output: Vec<u8>,
    line: Vec<u8>,
    log: Option<&'a crate::catalog_load::CommandLog>,
}

impl<'a> CapturedOutput<'a> {
    fn attach(
        command: &mut Command,
        log: Option<&'a crate::catalog_load::CommandLog>,
    ) -> io::Result<Self> {
        let (socket, writer) = UnixStream::pair()?;
        socket.set_nonblocking(true)?;
        command
            .stdout(OwnedFd::from(writer.try_clone()?))
            .stderr(OwnedFd::from(writer));
        Ok(Self {
            socket,
            output: Vec::new(),
            line: Vec::new(),
            log,
        })
    }

    fn drain(&mut self, finished: bool) -> io::Result<()> {
        let mut buf = [0; 4096];
        let start = self.output.len();
        // Bound each pass so a busy or inherited pipe cannot delay the deadline.
        while self.output.len() - start < 256 * 1024 {
            match self.socket.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    self.output.extend_from_slice(&buf[..n]);
                    if self.log.is_some() {
                        for &b in &buf[..n] {
                            if matches!(b, b'\n' | b'\r') {
                                self.flush();
                            } else if self.line.len() < 8192 {
                                self.line.push(b);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if finished {
            self.flush();
        }
        Ok(())
    }

    fn flush(&mut self) {
        if let Some(log) = self.log {
            if !self.line.is_empty() {
                log.line(&String::from_utf8_lossy(&self.line));
                self.line.clear();
            }
        }
    }
}

#[cfg(test)]
pub fn run_with_timeout(
    command: &str,
    args: &[String],
    timeout: Duration,
    log: Option<&crate::catalog_load::CommandLog>,
) -> Result<(), String> {
    match run_captured(command, args, timeout, log)?.code {
        Some(0) => Ok(()),
        Some(code) => Err(format!("{command} failed with {code}")),
        None => Err(format!("{command} timed out after {} seconds", timeout.as_secs())),
    }
}

pub fn quiet(command: &str, args: &[&str]) -> bool {
    std::process::Command::new(command)
        .args(args)
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

pub fn output(command: &str, args: &[String]) -> Result<Vec<u8>, String> {
    command_output(Command::new(command), args)
}

pub(crate) fn command_output(mut child: Command, args: &[String]) -> Result<Vec<u8>, String> {
    let command = child.get_program().to_string_lossy().into_owned();
    configure_child(&mut child, &command)?;
    let result = child
        .args(args)
        .output()
        .map_err(|e| format!("{command}: {e}"))?;
    if result.status.success() {
        Ok(result.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&result.stderr);
        Err(format!(
            "{}: {}",
            Path::new(&command)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or(&command),
            stderr.trim()
        ))
    }
}

pub fn opkg(args: &[&str]) -> Result<(), String> {
    fs::create_dir_all(paths::OPKG_TMP)
        .map_err(|e| format!("prepare opkg temporary directory: {e}"))?;
    let mut owned = vec!["--tmp-dir".to_owned(), paths::OPKG_TMP.to_owned()];
    owned.extend(args.iter().map(|value| (*value).to_owned()));
    run(paths::OPKG, &owned)
}

/// Updates the package lists named in one opkg configuration file.
pub fn opkg_update_with(config: &Path, log: Option<&crate::catalog_load::CommandLog>) -> Result<(), String> {
    fs::create_dir_all(paths::OPKG_TMP)
        .map_err(|e| format!("prepare opkg temporary directory: {e}"))?;
    let args = vec![
        "-f".to_owned(),
        config.to_string_lossy().into_owned(),
        "--tmp-dir".to_owned(),
        paths::OPKG_TMP.to_owned(),
        "update".to_owned(),
    ];
    let finished = run_captured(paths::OPKG, &args, OPKG_SOURCE_UPDATE_TIMEOUT, log)?;
    let detail = error_lines(&finished.output);
    match finished.code {
        Some(0) => Ok(()),
        Some(code) => Err(format!("opkg update failed with {code}: {detail}")),
        None => Err(format!(
            "opkg update timed out after {} seconds: {detail}",
            OPKG_SOURCE_UPDATE_TIMEOUT.as_secs()
        )),
    }
}

/// A finished child: its exit code, or `None` when the deadline stopped it,
/// and its combined output.
pub struct Captured {
    pub code: Option<i32>,
    pub output: String,
}

/// Runs a command in its own process group with a deadline and keeps its
/// stdout and stderr. Only a failure to start it is an error.
pub fn run_captured(
    command: &str,
    args: &[String],
    timeout: Duration,
    log: Option<&crate::catalog_load::CommandLog>,
) -> Result<Captured, String> {
    use std::process::Stdio;

    let mut child = child_command(command)?;
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        child.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    child.args(args).stdin(Stdio::null());
    if let Some(log) = log {
        log.line(&crate::catalog_load::command_line(&child));
    }
    let mut capture = CapturedOutput::attach(&mut child, log).map_err(|e| format!("{command}: {e}"))?;
    let mut child = child.spawn().map_err(|e| format!("{command}: {e}"))?;
    let deadline = std::time::Instant::now() + timeout;
    let code = loop {
        match child.try_wait().map_err(|e| format!("{command}: {e}"))? {
            Some(status) => {
                let _ = capture.drain(true);
                if let Some(log) = log {
                    log.line(&status.to_string());
                }
                break Some(status.code().unwrap_or(-1));
            }
            None if std::time::Instant::now() >= deadline => {
                let pid = child.id() as libc::pid_t;
                if pid > 0 {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = capture.drain(true);
                if let Some(log) = log {
                    log.line(&format!("{command} timed out after {} seconds", timeout.as_secs()));
                }
                break None;
            }
            None => {
                let _ = capture.drain(false);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    Ok(Captured {
        code,
        output: String::from_utf8_lossy(&capture.output).into_owned(),
    })
}

/// The error lines of opkg output, or its last line.
pub fn error_lines(output: &str) -> String {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let errors: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| line.to_ascii_lowercase().contains("error") || line.contains("Failed"))
        .collect();
    let mut text = if errors.is_empty() {
        lines.last().copied().unwrap_or_default().to_owned()
    } else {
        errors.join("; ")
    };
    if text.len() > 600 {
        let mut end = 600;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

pub fn opkg_output(args: &[&str]) -> Result<Vec<u8>, String> {
    fs::create_dir_all(paths::OPKG_TMP)
        .map_err(|e| format!("prepare opkg temporary directory: {e}"))?;
    let mut owned = vec!["--tmp-dir".to_owned(), paths::OPKG_TMP.to_owned()];
    owned.extend(args.iter().map(|value| (*value).to_owned()));
    output(paths::OPKG, &owned)
}

pub fn opkg_in(dir: &Path, args: &[&str]) -> Result<(), String> {
    fs::create_dir_all(paths::OPKG_TMP)
        .map_err(|e| format!("prepare opkg temporary directory: {e}"))?;
    let mut owned = vec!["--tmp-dir".to_owned(), paths::OPKG_TMP.to_owned()];
    owned.extend(args.iter().map(|value| (*value).to_owned()));
    let mut child = child_command(paths::OPKG)?;
    let status = child
        .args(&owned)
        .current_dir(dir)
        .status()
        .map_err(|e| format!("opkg: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("opkg failed with {}", status.code().unwrap_or(-1)))
    }
}

#[cfg(test)]
mod tests {
    use super::{error_lines, run_captured, run_with_timeout};

    #[test]
    fn manager_callback_accepts_the_shared_flock_and_rejects_others() {
        use super::*;
        let root = std::env::temp_dir().join(format!("onekvm-manager-fd-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let path = root.join("manager.lock");
        let locked = File::create(&path).unwrap();
        let duplicate = locked.try_clone().unwrap();
        let other = File::open(&path).unwrap();
        let unrelated = File::create(root.join("unrelated")).unwrap();
        try_flock(locked.as_raw_fd(), libc::LOCK_NB).unwrap();
        assert!(matches!(
            check_manager_fd(&path, other.as_raw_fd()),
            Err(ManagerLockError::Busy)
        ));
        assert!(check_manager_fd(&path, unrelated.as_raw_fd()).is_err());
        assert!(check_manager_fd(&path, duplicate.as_raw_fd()).is_ok());
        with_manager_fd(duplicate.as_raw_fd(), || {
            assert_eq!(manager_fd(), duplicate.as_raw_fd());
            assert!(new_manager_lock(libc::LOCK_NB).unwrap().is_none());
        });
        assert_eq!(manager_fd(), -1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn inherited_manager_lock_outlives_the_caller_and_is_available_to_the_worker() {
        use super::*;

        let fixture = tempfile_in(&std::env::temp_dir()).unwrap();
        let path = fixture.path();
        let lock = manager_lock(path, libc::LOCK_NB).unwrap();
        let run = with_manager_fd(lock.as_raw_fd(), || {
            inherit_manager_lock(|| {
                check_manager_fd(path, manager_fd())?;
                assert!(new_manager_lock(libc::LOCK_NB)?.is_none());
                Ok(())
            })
        }).unwrap();
        drop(lock);
        assert!(matches!(manager_lock(path, libc::LOCK_NB), Err(ManagerLockError::Busy)));
        std::thread::scope(|scope| scope.spawn(run).join().unwrap().unwrap());
        assert_flock_released(fixture.file.as_raw_fd(), "inherited manager lock");
    }

    #[test]
    fn captured_commands_keep_output_and_stop_at_the_deadline() {
        let done = run_captured(
            "/bin/sh",
            &["-c".into(), "echo out; echo err >&2; exit 3".into()],
            std::time::Duration::from_secs(5),
            None,
        )
        .unwrap();
        assert_eq!(done.code, Some(3));
        assert!(done.output.contains("out") && done.output.contains("err"));
        let stopped = run_captured(
            "/bin/sh",
            &["-c".into(), "echo started; sleep 10".into()],
            std::time::Duration::from_millis(200),
            None,
        )
        .unwrap();
        assert_eq!(stopped.code, None);
        assert!(stopped.output.contains("started"));
    }

    #[test]
    fn opkg_errors_are_kept_from_output() {
        let output = "Downloading https://a/feed/Packages.\nerror: opkg_download_backend: Failed to download https://a/feed/Packages, wget returned 8.\n";
        assert_eq!(
            error_lines(output),
            "error: opkg_download_backend: Failed to download https://a/feed/Packages, wget returned 8."
        );
        assert_eq!(error_lines("Updated source 'x'.\n"), "Updated source 'x'.");
    }

    #[test]
    fn timeout_terminates_command() {
        let error = run_with_timeout(
            "/bin/sh",
            &["-c".into(), "sleep 10".into()],
            std::time::Duration::from_millis(50),
            None,
        )
        .unwrap_err();
        assert!(error.contains("timed out"));
    }
}
