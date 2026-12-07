use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::{manifest, paths, state, storage};

pub const PACKAGE_CAPABILITY: &str = "onekvm-extension-storage-transaction-write";
const EXTENSION_SLICE: &str = "/system.slice/system-onekvm.slice/system-onekvm-extensions.slice/";
const WINDOW: Duration = Duration::from_secs(15);

#[derive(Deserialize)]
struct Authorization {
    id: String,
    units: Vec<String>,
    storage_write_version: String,
}

pub fn serve() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("extension userdata broker requires root".into());
    }
    let fd = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut socket = unsafe { UnixStream::from_raw_fd(fd) };
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|err| err.to_string())?;
    if let Err(err) = serve_client(&mut socket) {
        eprintln!("extension userdata: {err}");
        let _ = socket.write_all(b"error: userdata write transaction unavailable\n");
    }
    Ok(())
}

fn serve_client(socket: &mut UnixStream) -> Result<(), String> {
    let (pid, pidfd) = peer(socket).map_err(|err| format!("identify peer: {err}"))?;
    let mut command = [0];
    wait(socket.as_fd(), pidfd.as_fd(), Some(Instant::now() + WINDOW))?;
    socket.read_exact(&mut command).map_err(|err| err.to_string())?;
    let runtime = match command[0] {
        b'W' => false,
        b'R' => true,
        _ => return Err("invalid write request".into()),
    };
    authorize(pid, runtime)?;

    // Enable/upgrade can already hold the manager lock while waiting for the
    // first daemon startup. The existing shared storage lease can overlap it.
    let mut lease = storage::begin_write()?;
    let deadline = (!runtime).then(|| Instant::now() + WINDOW);
    let result = (|| {
        if process_exited(pidfd.as_fd())? {
            return Err("peer exited".into());
        }
        // The selected version or its authorization can change while
        // acquiring the shared lease.
        authorize(pid, runtime)?;
        socket.write_all(b"ok\n").map_err(|err| err.to_string())?;
        wait(socket.as_fd(), pidfd.as_fd(), deadline)?;
        if socket.read(&mut command).map_err(|err| err.to_string())? != 0 {
            return Err("unexpected data in write transaction".into());
        }
        storage::sync_method_write()
    })();
    let release = lease.finish();
    result.and(release)?;
    socket.write_all(b"ok\n").map_err(|err| err.to_string())
}

fn peer(socket: &UnixStream) -> io::Result<(u32, OwnedFd)> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    socket_option(socket, libc::SO_PEERCRED, &mut cred)?;
    let pid = u32::try_from(cred.pid)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))?;
    let mut fd: libc::c_int = -1;
    let handle = match socket_option(socket, libc::SO_PEERPIDFD, &mut fd) {
        Ok(()) => unsafe { OwnedFd::from_raw_fd(fd) },
        // NanoKVM's 5.10 kernel has pidfd_open but predates SO_PEERPIDFD.
        Err(err) if err.raw_os_error() == Some(libc::ENOPROTOOPT) => {
            crate::helper::open_pidfd(pid)?
        }
        Err(err) => return Err(err),
    };
    Ok((pid, handle))
}

fn socket_option<T>(socket: &UnixStream, name: libc::c_int, value: &mut T) -> io::Result<()> {
    let expected = std::mem::size_of::<T>() as libc::socklen_t;
    let mut len = expected;
    if unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, name, (value as *mut T).cast(), &mut len)
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if len != expected {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid socket credentials"));
    }
    Ok(())
}

fn extension_unit(cgroup: &str) -> Option<(&str, &str)> {
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    let unit = path.strip_prefix(EXTENSION_SLICE)?.split('/').next()?;
    let name = unit.strip_prefix("onekvm-extension-")?.strip_suffix(".service")?;
    let id = name.strip_suffix("@helper").unwrap_or(name);
    paths::valid_id(id).then_some((id, unit))
}

fn authorize(pid: u32, runtime: bool) -> Result<(), String> {
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|err| format!("read peer cgroup: {err}"))?;
    let (id, unit) = extension_unit(&cgroup).ok_or("peer is outside a managed extension service")?;
    let path = Path::new(paths::AUTH_ROOT).join(format!("{id}.json"));
    let data = fs::read(path).map_err(|_| format!("no storage write authorization for {id}"))?;
    let authorization: Authorization = serde_json::from_slice(&data)
        .map_err(|_| format!("no storage write authorization for {id}"))?;
    let current = state::read_state(id)?;
    if authorization.id != id
        || !authorization.units.iter().any(|allowed| allowed == unit)
        || !current.enabled
        || current.active_version.is_empty()
        || current.active_version != authorization.storage_write_version
    {
        return Err(format!("no current storage write authorization for {id}"));
    }
    let installed = manifest::load_installed(id, &current.active_version)?;
    if !installed.manifest.transaction_write()
        || (runtime && !installed.manifest.permissions.iter().any(|p| p == "container-admin"))
    {
        return Err(format!("no current storage write authorization for {id}"));
    }
    Ok(())
}

fn poll_descriptor(fd: BorrowedFd<'_>) -> libc::pollfd {
    libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }
}

fn process_exited(process: BorrowedFd<'_>) -> Result<bool, String> {
    let mut descriptor = poll_descriptor(process);
    match unsafe { libc::poll(&mut descriptor, 1, 0) } {
        -1 => Err(io::Error::last_os_error().to_string()),
        ready => Ok(ready != 0),
    }
}

fn wait(socket: BorrowedFd<'_>, process: BorrowedFd<'_>, deadline: Option<Instant>) -> Result<(), String> {
    let mut descriptors = [poll_descriptor(socket), poll_descriptor(process)];
    loop {
        let timeout = deadline.map_or(-1, |deadline| {
            deadline.saturating_duration_since(Instant::now()).as_millis() as i32 + 1
        });
        match unsafe { libc::poll(descriptors.as_mut_ptr(), 2, timeout) } {
            -1 => {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err.to_string());
                }
            }
            0 => return Err("write transaction timed out".into()),
            _ if descriptors[1].revents != 0 => return Err("peer exited".into()),
            _ => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_uses_the_top_level_service_in_the_extension_slice() {
        assert_eq!(
            extension_unit(&format!("0::{EXTENSION_SLICE}demo.service/onekvm-extension-other.service")),
            None
        );
        assert_eq!(
            extension_unit(&format!("0::{EXTENSION_SLICE}onekvm-extension-demo@helper.service/worker")),
            Some(("demo", "onekvm-extension-demo@helper.service"))
        );
        assert_eq!(
            extension_unit("0::/user.slice/onekvm-extension-demo.service"),
            None
        );
    }
}
