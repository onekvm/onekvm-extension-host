use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_OUTPUT: usize = 1 << 20;
const SUPERVISOR_STACK_SIZE: usize = 128 * 1024;

fn idle_wait_usec(timeout: Option<Duration>, elapsed: Duration) -> u64 {
    let Some(timeout) = timeout else { return u64::MAX };
    let remaining = timeout.saturating_sub(elapsed).as_nanos();
    ((remaining + 999) / 1000).min(u128::from(u64::MAX - 1)) as u64
}

#[derive(Clone)]
struct CommandSpec {
    command: Vec<String>,
    environment: Vec<String>,
}

struct ManagedProcess {
    spec: CommandSpec,
    restart: String,
    stop: OwnedFd,
    running: Arc<AtomicBool>,
    thread: JoinHandle<Result<(), String>>,
}

type Instance = Arc<Mutex<Option<ManagedProcess>>>;

struct HelperState {
    id: String,
    reuse_key: String,
    address_file: PathBuf,
    controller: CommandSpec,
    controller_timeout: Duration,
    idle_timeout: Option<Duration>,
    stop_timeout: Option<Duration>,
    last_activity: Mutex<Instant>,
    cgroups: CgroupManager,
    instances: Mutex<HashMap<String, Instance>>,
}

#[derive(Clone)]
struct CgroupManager {
    instances: PathBuf,
}

struct ManagedChild {
    child: Child,
    pidfd: OwnedFd,
    cgroup: PathBuf,
    cleaned: bool,
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // Child::drop does not terminate the process. Keep the cgroup clean if
        // supervisor thread creation or another ownership transfer fails.
        terminate_managed(self);
    }
}

struct Captured {
    data: Vec<u8>,
    oversized: bool,
}

fn method_error(context: &str, error: impl std::fmt::Display) -> String {
    format!("{context}: {error}")
}

fn command_from_spec(spec: &CommandSpec) -> Result<Command, String> {
    let (program, arguments) = spec
        .command
        .split_first()
        .ok_or_else(|| "command is empty".to_owned())?;
    if program.is_empty() || spec.command.iter().any(|value| value.contains('\0')) {
        return Err("command contains an empty or invalid argument".to_owned());
    }
    let mut command = Command::new(program);
    command.args(arguments);
    for value in &spec.environment {
        let (name, value) = value
            .split_once('=')
            .ok_or_else(|| "environment entry is missing '='".to_owned())?;
        if name.is_empty() || name.contains('\0') || value.contains('\0') {
            return Err("environment entry is invalid".to_owned());
        }
        command.env(name, value);
    }
    command.process_group(0);
    if std::env::var_os("ONEKVM_HELPER_STOP_TIMEOUT").is_some() {
        unsafe { command.pre_exec(|| termination_mask(libc::SIG_UNBLOCK).map(|_| ())); }
    }
    Ok(command)
}

fn termination_mask(how: libc::c_int) -> io::Result<libc::sigset_t> {
    unsafe {
        let mut mask = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        if libc::sigprocmask(how, &mask, std::ptr::null_mut()) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(mask)
    }
}

fn shutdown_signal() -> io::Result<OwnedFd> {
    let mask = termination_mask(libc::SIG_BLOCK)?;
    let fd = unsafe { libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl CgroupManager {
    fn discover() -> io::Result<Self> {
        let cgroup = fs::read_to_string("/proc/self/cgroup")?;
        let relative = cgroup
            .lines()
            .find_map(|line| {
                let mut fields = line.splitn(3, ':');
                let _hierarchy = fields.next()?;
                let controllers = fields.next()?;
                let path = fields.next()?;
                controllers.is_empty().then_some(path)
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cgroup v2 path is missing"))?;
        let root = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
        Self::setup(root)
    }

    fn setup(root: PathBuf) -> io::Result<Self> {
        // Keep the helper and short-lived controller/action children in a
        // leaf cgroup. This leaves the delegated unit root free to enable the
        // memory controller for individually-accounted managed processes.
        let supervisor = root.join("supervisor");
        fs::create_dir_all(&supervisor)?;
        fs::write(
            supervisor.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )?;

        enable_subtree_controllers(&root)?;

        let instances = root.join("instances");
        fs::create_dir_all(&instances)?;
        // Managed processes are grandchildren of the systemd service cgroup:
        // service/instances/<name>. Controllers must therefore be propagated
        // through both internal levels before <name>/memory.current exists.
        enable_subtree_controllers(&instances)?;
        Ok(Self { instances })
    }

    fn attach(&self, name: &str, pid: u32) -> io::Result<PathBuf> {
        let path = self.instances.join(name);
        fs::create_dir_all(&path)?;
        fs::write(path.join("cgroup.procs"), format!("{pid}\n"))?;
        Ok(path)
    }
}

fn enable_subtree_controllers(path: &Path) -> io::Result<()> {
    let available = fs::read_to_string(path.join("cgroup.controllers"))?;
    let enabled = fs::read_to_string(path.join("cgroup.subtree_control"))?;
    let enabled: Vec<&str> = enabled.split_whitespace().collect();
    let additions: Vec<String> = available
        .split_whitespace()
        .filter(|controller| !enabled.contains(controller))
        .map(|controller| format!("+{controller}"))
        .collect();
    if !additions.is_empty() {
        fs::write(path.join("cgroup.subtree_control"), additions.join(" "))?;
    }
    Ok(())
}

pub(crate) fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
    let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

fn create_stop_event() -> io::Result<(OwnedFd, OwnedFd)> {
    let descriptor = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    let receiver = unsafe { OwnedFd::from_raw_fd(descriptor) };
    let sender = receiver.try_clone()?;
    Ok((sender, receiver))
}

fn signal_stop(stop: &OwnedFd) -> io::Result<()> {
    let value = 1_u64.to_ne_bytes();
    let written = unsafe {
        libc::write(
            stop.as_raw_fd(),
            value.as_ptr().cast::<libc::c_void>(),
            value.len(),
        )
    };
    if written == value.len() as isize {
        Ok(())
    } else if written < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short eventfd write",
        ))
    }
}

enum PollResult {
    ProcessExited,
    StopRequested,
    TimedOut,
}

fn poll_process(
    pidfd: &OwnedFd,
    stop: Option<&OwnedFd>,
    timeout: Option<Duration>,
) -> io::Result<PollResult> {
    let deadline = timeout.map(|value| Instant::now() + value);
    loop {
        let timeout_millis = match deadline {
            None => -1,
            Some(value) => {
                let remaining = value.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(PollResult::TimedOut);
                }
                remaining
                    .as_millis()
                    .saturating_add(1)
                    .min(i32::MAX as u128) as i32
            }
        };
        let mut descriptors = [
            libc::pollfd {
                fd: pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop.map(|value| value.as_raw_fd()).unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let count = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                timeout_millis,
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if count == 0 {
            return Ok(PollResult::TimedOut);
        }
        if descriptors[1].revents != 0 {
            return Ok(PollResult::StopRequested);
        }
        if descriptors[0].revents != 0 {
            return Ok(PollResult::ProcessExited);
        }
    }
}

fn poll_stop(stop: &OwnedFd, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        let mut descriptor = libc::pollfd {
            fd: stop.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let count = unsafe {
            libc::poll(
                &mut descriptor,
                1,
                remaining
                    .as_millis()
                    .saturating_add(1)
                    .min(i32::MAX as u128) as i32,
            )
        };
        if count > 0 {
            return Ok(true);
        }
        if count == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn kill_process_group(child: &mut Child) {
    // Every helper child starts a new process group. Kill the complete group so
    // a controller cannot leave grandchildren behind after a timeout/removal.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn kill_cgroup(path: &Path) {
    let kill = path.join("cgroup.kill");
    if kill.exists() {
        let _ = fs::write(kill, "1\n");
        return;
    }
    // cgroup.kill was added after the 5.10 kernel used by NanoKVM. Managed
    // children normally stay in their own process group, but killing every
    // PID also covers a child which deliberately created another session.
    if let Ok(processes) = fs::read_to_string(path.join("cgroup.procs")) {
        for process in processes.split_whitespace() {
            if let Ok(pid) = process.parse::<i32>() {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
    }
}

fn remove_cgroup(path: &Path) {
    if let Err(error) = fs::remove_dir(path) {
        if error.kind() != io::ErrorKind::NotFound && error.raw_os_error() != Some(libc::EBUSY) {
            eprintln!(
                "onekvm-extension-helper: remove instance cgroup {}: {error}",
                path.display()
            );
        }
    }
}

fn terminate_managed(child: &mut ManagedChild) {
    if child.cleaned {
        return;
    }
    kill_cgroup(&child.cgroup);
    kill_process_group(&mut child.child);
    remove_cgroup(&child.cgroup);
    child.cleaned = true;
}

fn finish_managed(child: &mut ManagedChild) -> io::Result<ExitStatus> {
    let status = child.child.wait()?;
    // A managed executable must not leave grandchildren behind after its main
    // process exits. Kill the delegated instance cgroup before reusing it.
    kill_cgroup(&child.cgroup);
    unsafe {
        libc::kill(-(child.child.id() as i32), libc::SIGKILL);
    }
    remove_cgroup(&child.cgroup);
    child.cleaned = true;
    Ok(status)
}

fn graceful_stop(child: &mut ManagedChild, timeout: Duration) -> Result<(), String> {
    let result = unsafe {
        libc::syscall(libc::SYS_pidfd_send_signal, child.pidfd.as_raw_fd(),
                      libc::SIGTERM, std::ptr::null::<libc::siginfo_t>(), 0)
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(format!("send stop signal: {error}"));
        }
    }
    match poll_process(&child.pidfd, None, Some(timeout)).map_err(|error| error.to_string())? {
        PollResult::ProcessExited => {
            let status = finish_managed(child).map_err(|error| error.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("normal stop exited with {status}"))
            }
        }
        PollResult::TimedOut => Err(format!(
            "normal stop timed out after {} seconds; process was forcibly stopped",
            timeout.as_secs_f64()
        )),
        PollResult::StopRequested => unreachable!(),
    }
}

fn wait_until(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    let pidfd = open_pidfd(child.id())?;
    match poll_process(&pidfd, None, Some(timeout))? {
        PollResult::ProcessExited => child.wait(),
        PollResult::TimedOut => {
            kill_process_group(child);
            Err(io::Error::new(io::ErrorKind::TimedOut, "command timed out"))
        }
        PollResult::StopRequested => unreachable!(),
    }
}

fn nonblocking<T: AsRawFd>(pipe: T) -> io::Result<T> {
    let fd = pipe.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(pipe)
}

fn pipe_io<T: AsRawFd, R>(
    pipe: &mut T,
    events: libc::c_short,
    deadline: Instant,
    mut operation: impl FnMut(&mut T) -> io::Result<R>,
) -> io::Result<R> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "command timed out"));
        }
        match operation(pipe) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => (),
            result => return result,
        }
        let mut descriptor = libc::pollfd {
            fd: pipe.as_raw_fd(),
            events,
            revents: 0,
        };
        let millis = (remaining.as_millis() + 1).min(i32::MAX as u128) as i32;
        if unsafe { libc::poll(&mut descriptor, 1, millis) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

fn read_limited(mut input: impl Read + AsRawFd, deadline: Instant) -> io::Result<Captured> {
    let mut data = Vec::new();
    let mut oversized = false;
    let mut buffer = [0u8; 8192];
    loop {
        let count = pipe_io(&mut input, libc::POLLIN, deadline, |pipe| pipe.read(&mut buffer))?;
        if count == 0 {
            break;
        }
        if data.len() < MAX_OUTPUT {
            let retained = count.min(MAX_OUTPUT - data.len());
            data.extend_from_slice(&buffer[..retained]);
            oversized |= retained != count;
        } else {
            oversized = true;
        }
    }
    Ok(Captured { data, oversized })
}

fn write_capture_input(
    mut pipe: impl Write + AsRawFd,
    mut input: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !input.is_empty() {
        let written = pipe_io(&mut pipe, libc::POLLOUT, deadline, |pipe| pipe.write(input))?;
        if written == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "controller stdin"));
        }
        input = &input[written..];
    }
    Ok(())
}

fn timed_out<T>(result: &io::Result<T>) -> bool {
    result.as_ref().is_err_and(|err| err.kind() == io::ErrorKind::TimedOut)
}

fn run_capture(spec: &CommandSpec, input: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    if input.len() > MAX_OUTPUT {
        return Err("controller input exceeds 1 MiB".to_owned());
    }
    let mut command = command_from_spec(spec)?;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("start controller: {error}"))?;
    let pipes = (|| {
        let stdin = nonblocking(child.stdin.take().expect("piped stdin"))?;
        let stdout = nonblocking(child.stdout.take().expect("piped stdout"))?;
        let stderr = nonblocking(child.stderr.take().expect("piped stderr"))?;
        Ok::<_, io::Error>((stdin, stdout, stderr))
    })();
    let (stdin, stdout, stderr) = match pipes {
        Ok(pipes) => pipes,
        Err(err) => {
            kill_process_group(&mut child);
            return Err(format!("prepare controller pipes: {err}"));
        }
    };
    let deadline = Instant::now() + timeout;
    let (process, input_result, stdout, stderr) = thread::scope(|scope| {
        let input_writer = scope.spawn(move || write_capture_input(stdin, input, deadline));
        let stdout_reader = scope.spawn(move || read_limited(stdout, deadline));
        let stderr_reader = scope.spawn(move || read_limited(stderr, deadline));
        let process = open_pidfd(child.id()).and_then(|pidfd| {
            poll_process(&pidfd, None, Some(deadline.saturating_duration_since(Instant::now())))
        });
        if !matches!(process, Ok(PollResult::ProcessExited)) {
            kill_process_group(&mut child);
        }
        (process, input_writer.join(), stdout_reader.join(), stderr_reader.join())
    });
    if matches!(process.map_err(|err| err.to_string())?, PollResult::TimedOut) {
        return Err("command timed out".into());
    }
    let input_result = input_result.map_err(|_| "controller stdin writer panicked".to_owned())?;
    let stdout = stdout.map_err(|_| "controller stdout reader panicked".to_owned())?;
    let stderr = stderr.map_err(|_| "controller stderr reader panicked".to_owned())?;
    if timed_out(&input_result) || timed_out(&stdout) || timed_out(&stderr) {
        // The command may have exited while a child still held a pipe.
        // Keep the group ID reserved until the pipes have settled.
        kill_process_group(&mut child);
        return Err("command timed out".into());
    }
    let status = child.wait().map_err(|err| err.to_string())?;
    let stdout = stdout.map_err(|error| format!("read controller stdout: {error}"))?;
    let stderr = stderr.map_err(|error| format!("read controller stderr: {error}"))?;
    if stdout.oversized || stderr.oversized {
        return Err("controller output exceeds 1 MiB".to_owned());
    }
    if !status.success() {
        let message = String::from_utf8_lossy(&stderr.data).trim().to_owned();
        return Err(if message.is_empty() {
            format!("controller exited with {status}")
        } else {
            message
        });
    }
    if let Err(error) = input_result {
        if error.kind() != io::ErrorKind::BrokenPipe {
            return Err(format!("write controller input: {error}"));
        }
    }
    Ok(stdout.data)
}

fn run_exec(spec: &CommandSpec, timeout: Duration) -> Result<(), String> {
    let mut command = command_from_spec(spec)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| format!("start action: {error}"))?;
    let status = wait_until(&mut child, timeout).map_err(|error| error.to_string())?;
    if !status.success() {
        return Err(format!("action exited with {status}"));
    }
    Ok(())
}

fn spawn_managed(
    spec: &CommandSpec,
    cgroups: &CgroupManager,
    name: &str,
) -> Result<ManagedChild, String> {
    let mut command = command_from_spec(spec)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| format!("start managed process: {error}"))?;
    let pidfd = match open_pidfd(child.id()) {
        Ok(value) => value,
        Err(error) => {
            kill_process_group(&mut child);
            return Err(format!("open managed process pidfd: {error}"));
        }
    };
    let cgroup = match cgroups.attach(name, child.id()) {
        Ok(value) => value,
        Err(error) => {
            kill_process_group(&mut child);
            return Err(format!("attach managed process cgroup: {error}"));
        }
    };
    Ok(ManagedChild {
        child,
        pidfd,
        cgroup,
        cleaned: false,
    })
}

fn supervise(
    mut child: ManagedChild,
    spec: CommandSpec,
    restart: String,
    stop: OwnedFd,
    running: Arc<AtomicBool>,
    cgroups: CgroupManager,
    name: String,
    stop_timeout: Option<Duration>,
) -> Result<(), String> {
    running.store(true, Ordering::Release);
    loop {
        match poll_process(&child.pidfd, Some(&stop), None) {
            Ok(PollResult::StopRequested) => {
                let result = stop_timeout.map_or(Ok(()), |timeout| graceful_stop(&mut child, timeout));
                terminate_managed(&mut child);
                running.store(false, Ordering::Release);
                return result;
            }
            Ok(PollResult::ProcessExited) => match finish_managed(&mut child) {
                Ok(status) => {
                    running.store(false, Ordering::Release);
                    let should_restart =
                        restart == "always" || (restart == "on-failure" && !status.success());
                    if !should_restart {
                        return Ok(());
                    }
                }
                Err(error) => {
                    running.store(false, Ordering::Release);
                    eprintln!("onekvm-extension-helper: wait for child: {error}");
                    if restart == "no" {
                        return Ok(());
                    }
                }
            },
            Ok(PollResult::TimedOut) => unreachable!(),
            Err(error) => {
                running.store(false, Ordering::Release);
                eprintln!("onekvm-extension-helper: poll child: {error}");
                terminate_managed(&mut child);
                if restart == "no" {
                    return Ok(());
                }
            }
        }
        match poll_stop(&stop, Duration::from_secs(1)) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) => {
                eprintln!("onekvm-extension-helper: wait before restart: {error}");
                return Ok(());
            }
        }
        loop {
            match spawn_managed(&spec, &cgroups, &name) {
                Ok(next) => {
                    child = next;
                    running.store(true, Ordering::Release);
                    break;
                }
                Err(error) => {
                    eprintln!("onekvm-extension-helper: restart child: {error}");
                    match poll_stop(&stop, Duration::from_secs(1)) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {}
                        Err(error) => {
                            eprintln!(
                                "onekvm-extension-helper: wait after restart failure: {error}"
                            );
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

fn stop_managed(process: ManagedProcess) -> Result<(), String> {
    signal_stop(&process.stop).map_err(|error| format!("request normal stop: {error}"))?;
    join_managed(process)
}

fn join_managed(process: ManagedProcess) -> Result<(), String> {
    process.thread.join().map_err(|_| "process supervisor panicked".to_owned())?
}

impl HelperState {
    fn touch(&self) {
        if self.idle_timeout.is_some() {
            if let Ok(mut last_activity) = self.last_activity.lock() {
                *last_activity = Instant::now();
            }
        }
    }

    fn idle_expired(&self) -> bool {
        let Some(timeout) = self.idle_timeout else {
            return false;
        };
        self.last_activity
            .lock()
            .map(|last_activity| last_activity.elapsed() >= timeout)
            .unwrap_or(false)
    }

    fn ensure(&self, name: String, spec: CommandSpec, restart: String) -> Result<(), String> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|value| value.is_ascii_alphanumeric() || value == b'_' || value == b'-')
        {
            return Err("managed process name is invalid".to_owned());
        }
        if restart != "no" && restart != "on-failure" && restart != "always" {
            return Err("managed process restart policy is invalid".to_owned());
        }
        let instance = Arc::clone(self.instances.lock().map_err(|_| "instance registry is poisoned")?
                                  .entry(name.clone()).or_default());
        let mut process = instance.lock().map_err(|_| "instance lock is poisoned")?;
        if process.as_ref().is_some_and(|process| process.running.load(Ordering::Acquire)) {
            return Ok(());
        }
        if let Some(previous) = process.take() {
            stop_managed(previous)?;
        }
        *process = Some(self.start_managed(name, spec, restart)?);
        Ok(())
    }

    fn start_managed(&self, name: String, spec: CommandSpec, restart: String) -> Result<ManagedProcess, String> {
        let child = spawn_managed(&spec, &self.cgroups, &name)?;
        let (stop_sender, stop_receiver) = create_stop_event()
            .map_err(|error| format!("create supervisor stop event: {error}"))?;
        let running = Arc::new(AtomicBool::new(true));
        let thread_running = Arc::clone(&running);
        let thread_spec = spec.clone();
        let thread_restart = restart.clone();
        let thread_cgroups = self.cgroups.clone();
        let thread_name = name.clone();
        let stop_timeout = self.stop_timeout;
        let process_thread = thread::Builder::new()
            .name(format!("instance-{name}"))
            .stack_size(SUPERVISOR_STACK_SIZE)
            .spawn(move || {
                supervise(
                    child,
                    thread_spec,
                    thread_restart,
                    stop_receiver,
                    thread_running,
                    thread_cgroups,
                    thread_name,
                    stop_timeout,
                )
            })
            .map_err(|error| format!("start supervisor thread: {error}"))?;
        Ok(ManagedProcess {
            spec,
            restart,
            stop: stop_sender,
            running,
            thread: process_thread,
        })
    }

    fn instance(&self, name: &str) -> Result<Option<Instance>, String> {
        Ok(self.instances.lock().map_err(|_| "instance registry is poisoned")?.get(name).cloned())
    }

    fn remove(&self, name: &str) -> Result<(), String> {
        if let Some(instance) = self.instance(name)? {
            let mut process = instance.lock().map_err(|_| "instance lock is poisoned")?;
            if let Some(process) = process.take() {
                stop_managed(process)?;
            }
        }
        Ok(())
    }

    fn remove_all(&self) -> Result<(), String> {
        let mut instances: Vec<_> = self.instances.lock().map_err(|_| "instance registry is poisoned")?
            .iter().map(|(name, instance)| (name.clone(), Arc::clone(instance))).collect();
        instances.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut slots = Vec::with_capacity(instances.len());
        for (name, instance) in &instances {
            slots.push((name, instance.lock().map_err(|_| "instance lock is poisoned")?));
        }
        let mut errors = Vec::new();
        for (name, slot) in &slots {
            if let Some(process) = slot.as_ref() {
                if let Err(error) = signal_stop(&process.stop) {
                    errors.push(format!("{name}: request normal stop: {error}"));
                }
            }
        }
        for (name, slot) in &mut slots {
            if let Some(process) = slot.take() {
                if let Err(error) = join_managed(process) {
                    errors.push(format!("{name}: {error}"));
                }
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join(", ")) }
    }

    fn restart(&self, name: &str) -> Result<(), String> {
        let instance = self.instance(name)?
            .ok_or_else(|| format!("managed process {name} is not registered"))?;
        let mut slot = instance.lock().map_err(|_| "instance lock is poisoned")?;
        let process = slot.take().ok_or_else(|| format!("managed process {name} is not registered"))?;
        let spec = process.spec.clone();
        let restart = process.restart.clone();
        stop_managed(process)?;
        *slot = Some(self.start_managed(name.to_owned(), spec, restart)?);
        Ok(())
    }

    fn instances(&self) -> Result<Vec<String>, String> {
        let instances: Vec<_> = self.instances.lock().map_err(|_| "instance registry is poisoned")?
            .iter().map(|(name, instance)| (name.clone(), Arc::clone(instance))).collect();
        let mut names = Vec::new();
        for (name, instance) in instances {
            let process = instance.lock().map_err(|_| "instance lock is poisoned")?;
            if process.as_ref().is_some_and(|process| process.running.load(Ordering::Acquire)) {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }
}

fn write_address(path: &Path, address: &str, reuse_key: &str) -> io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    writeln!(output, "{address}")?;
    writeln!(output, "{reuse_key}")?;
    output.sync_all()?;
    fs::rename(&temporary, path)
}

pub fn run(arguments: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    if arguments.len() < 6 {
        return Err(
            "helper requires <id> <timeout-seconds> <address-file> <reuse-key> <idle-seconds> <controller> [arguments...]"
                .into(),
        );
    }
    let id = arguments[0].clone();
    let timeout_seconds: u64 = arguments[1].parse()?;
    if timeout_seconds == 0 || timeout_seconds > 300 {
        return Err("helper timeout must be between 1 and 300 seconds".into());
    }
    let idle_seconds: u64 = arguments[4].parse()?;
    if idle_seconds > 3600 {
        return Err("helper idle timeout must not exceed 3600 seconds".into());
    }
    let stop_timeout = match std::env::var("ONEKVM_HELPER_STOP_TIMEOUT") {
        Ok(value) => {
            let seconds: u64 = value.parse()?;
            if !(1..=crate::manifest::MAX_STOP_TIMEOUT).contains(&seconds) {
                return Err("invalid managed stop timeout".into());
            }
            Some(Duration::from_secs(seconds))
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let shutdown = stop_timeout.map(|_| shutdown_signal()).transpose()?;
    let address_file = PathBuf::from(&arguments[2]);
    let cgroups = CgroupManager::discover()?;
    let state = Arc::new(HelperState {
        id,
        reuse_key: arguments[3].clone(),
        address_file,
        controller: CommandSpec {
            command: arguments[5..].to_vec(),
            environment: Vec::new(),
        },
        controller_timeout: Duration::from_secs(timeout_seconds),
        idle_timeout: (idle_seconds != 0).then(|| Duration::from_secs(idle_seconds)),
        stop_timeout,
        last_activity: Mutex::new(Instant::now()),
        cgroups,
        instances: Mutex::new(HashMap::new()),
    });
    let raw = Arc::into_raw(state);
    let shutdown_fd = shutdown.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    let status = unsafe { crate::ffi::onekvm_helper_serve(raw as *mut std::os::raw::c_void, shutdown_fd) };
    let state = unsafe { Arc::from_raw(raw) };
    let result = state.remove_all();
    let _ = fs::remove_file(&state.address_file);
    if status < 0 {
        return Err(format!("sd-bus helper failed ({status})").into());
    }
    Ok(result?)
}

fn c_string(value: &str) -> *mut std::os::raw::c_char {
    std::ffi::CString::new(value)
        .unwrap_or_else(|_| std::ffi::CString::new("invalid").unwrap())
        .into_raw()
}

fn set_err(slot: *mut *mut std::os::raw::c_char, message: String) {
    unsafe { *slot = c_string(&message) };
}

unsafe fn string_vec(ptr: *mut *mut std::os::raw::c_char, count: usize) -> Vec<String> {
    if ptr.is_null() || count == 0 {
        return Vec::new();
    }
    std::slice::from_raw_parts(ptr, count)
        .iter()
        .map(|item| {
            if item.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(*item)
                    .to_string_lossy()
                    .into_owned()
            }
        })
        .collect()
}

unsafe fn helper_ref<'a>(ptr: *mut std::os::raw::c_void) -> Option<&'a HelperState> {
    ptr.cast::<HelperState>().as_ref()
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_set_address(
    helper: *mut std::os::raw::c_void,
    name: *const std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        return -1;
    };
    let name = std::ffi::CStr::from_ptr(name).to_string_lossy();
    match write_address(&state.address_file, &name, &state.reuse_key) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_ping(
    helper: *mut std::os::raw::c_void,
    id: *mut *mut std::os::raw::c_char,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    state.touch();
    *id = c_string(&state.id);
    0
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_run_controller(
    helper: *mut std::os::raw::c_void,
    payload: *const std::os::raw::c_void,
    size: usize,
    output: *mut *mut std::os::raw::c_void,
    out_size: *mut usize,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    let bytes = std::slice::from_raw_parts(payload as *const u8, size);
    match run_capture(&state.controller, bytes, state.controller_timeout) {
        Ok(data) => {
            let size = data.len();
            let ptr = libc::malloc(size.max(1)) as *mut u8;
            if ptr.is_null() {
                set_err(err, "allocate controller output".into());
                return -1;
            }
            if size != 0 {
                std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, size);
            }
            *out_size = size;
            *output = ptr as *mut std::os::raw::c_void;
            0
        }
        Err(error) => {
            set_err(err, method_error("run controller", error));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_ensure(
    helper: *mut std::os::raw::c_void,
    name: *const std::os::raw::c_char,
    command: *mut *mut std::os::raw::c_char,
    ncommand: usize,
    environment: *mut *mut std::os::raw::c_char,
    nenv: usize,
    restart: *const std::os::raw::c_char,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    let name = std::ffi::CStr::from_ptr(name)
        .to_string_lossy()
        .into_owned();
    let restart = std::ffi::CStr::from_ptr(restart)
        .to_string_lossy()
        .into_owned();
    match state.ensure(
        name,
        CommandSpec {
            command: string_vec(command, ncommand),
            environment: string_vec(environment, nenv),
        },
        restart,
    ) {
        Ok(()) => 0,
        Err(error) => {
            set_err(err, method_error("ensure process", error));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_remove(
    helper: *mut std::os::raw::c_void,
    name: *const std::os::raw::c_char,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    let name = std::ffi::CStr::from_ptr(name).to_string_lossy();
    match state.remove(&name) {
        Ok(()) => 0,
        Err(error) => {
            set_err(err, method_error("remove process", error));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_remove_all(
    helper: *mut std::os::raw::c_void,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    match state.remove_all() {
        Ok(()) => 0,
        Err(error) => {
            set_err(err, method_error("remove all processes", error));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_restart(
    helper: *mut std::os::raw::c_void,
    name: *const std::os::raw::c_char,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    let name = std::ffi::CStr::from_ptr(name).to_string_lossy();
    match state.restart(&name) {
        Ok(()) => 0,
        Err(error) => {
            set_err(err, method_error("restart process", error));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_exec(
    helper: *mut std::os::raw::c_void,
    command: *mut *mut std::os::raw::c_char,
    ncommand: usize,
    environment: *mut *mut std::os::raw::c_char,
    nenv: usize,
    timeout: u32,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(_state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    let timeout = Duration::from_secs(u64::from(timeout));
    if timeout.is_zero() || timeout > Duration::from_secs(300) {
        set_err(
            err,
            "action timeout must be between 1 and 300 seconds".into(),
        );
        return -1;
    }
    match run_exec(
        &CommandSpec {
            command: string_vec(command, ncommand),
            environment: string_vec(environment, nenv),
        },
        timeout,
    ) {
        Ok(()) => 0,
        Err(error) => {
            set_err(err, method_error("execute action", error));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_exec_capture(
    helper: *mut std::os::raw::c_void,
    command: *mut *mut std::os::raw::c_char,
    ncommand: usize,
    environment: *mut *mut std::os::raw::c_char,
    nenv: usize,
    payload: *const std::os::raw::c_void,
    size: usize,
    timeout: u32,
    output: *mut *mut std::os::raw::c_void,
    out_size: *mut usize,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    state.touch();
    let timeout = Duration::from_secs(u64::from(timeout));
    if timeout.is_zero() || timeout > Duration::from_secs(300) {
        set_err(
            err,
            "action timeout must be between 1 and 300 seconds".into(),
        );
        return -1;
    }
    let bytes = std::slice::from_raw_parts(payload as *const u8, size);
    let spec = CommandSpec {
        command: string_vec(command, ncommand),
        environment: string_vec(environment, nenv),
    };
    match run_capture(&spec, bytes, timeout) {
        Ok(data) => {
            let size = data.len();
            let ptr = libc::malloc(size.max(1)) as *mut u8;
            if ptr.is_null() {
                set_err(err, "allocate action output".into());
                return -1;
            }
            if size != 0 {
                std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, size);
            }
            *out_size = size;
            *output = ptr.cast::<std::os::raw::c_void>();
            state.touch();
            0
        }
        Err(error) => {
            state.touch();
            set_err(err, method_error("execute action", error));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_instances(
    helper: *mut std::os::raw::c_void,
    names: *mut *mut *mut std::os::raw::c_char,
    count: *mut usize,
    err: *mut *mut std::os::raw::c_char,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        set_err(err, "helper is missing".into());
        return -1;
    };
    match state.instances() {
        Ok(list) => {
            let n = list.len();
            let ptr = libc::malloc(
                std::mem::size_of::<*mut std::os::raw::c_char>().saturating_mul(n.max(1)),
            ) as *mut *mut std::os::raw::c_char;
            if ptr.is_null() {
                set_err(err, "allocate instance list".into());
                return -1;
            }
            for (index, name) in list.iter().enumerate() {
                let item = std::ffi::CString::new(name.as_str()).unwrap_or_default();
                *ptr.add(index) = libc::strdup(item.as_ptr());
            }
            *count = n;
            *names = ptr;
            0
        }
        Err(error) => {
            set_err(err, method_error("list processes", error));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_should_exit(
    helper: *mut std::os::raw::c_void,
) -> std::os::raw::c_int {
    let Some(state) = helper_ref(helper) else {
        return 1;
    };
    // The systemd unit is the lifetime owner. Keeping an enabled extension's
    // helper alive preserves its mount/device/network namespaces for later
    // controller invocations, even when it currently supervises no process.
    i32::from(state.idle_expired())
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_helper_wait_usec(helper: *mut std::os::raw::c_void) -> u64 {
    let Some(state) = helper_ref(helper) else { return 0 };
    if state.idle_timeout.is_none() {
        return u64::MAX;
    }
    let Ok(last) = state.last_activity.lock() else { return 1_000_000 };
    idle_wait_usec(state.idle_timeout, last.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_waits_for_actual_idle_deadline_or_indefinitely() {
        assert_eq!(idle_wait_usec(None, Duration::from_secs(600)), u64::MAX);
        let timeout = Some(Duration::from_secs(60));
        assert_eq!(idle_wait_usec(timeout, Duration::from_secs(10)), 50_000_000);
        assert_eq!(idle_wait_usec(timeout, Duration::from_secs(61)), 0);
        assert_eq!(idle_wait_usec(Some(Duration::from_nanos(1)), Duration::ZERO), 1);
    }

    #[test]
    fn command_rejects_invalid_environment() {
        let spec = CommandSpec {
            command: vec!["/bin/true".into()],
            environment: vec!["INVALID".into()],
        };
        assert!(command_from_spec(&spec).is_err());
    }

    #[test]
    fn capture_enforces_success_and_returns_stdout() {
        let spec = CommandSpec {
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "read value; printf '%s' \"$value\"".into(),
            ],
            environment: Vec::new(),
        };
        assert_eq!(
            run_capture(&spec, b"hello\n", Duration::from_secs(1)).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn capture_preserves_the_failed_command_diagnostic() {
        let spec = CommandSpec {
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf 'health probe failed' >&2; exit 7".into(),
            ],
            environment: Vec::new(),
        };
        assert_eq!(
            run_capture(&spec, b"", Duration::from_secs(1)).unwrap_err(),
            "health probe failed"
        );
    }

    #[test]
    fn capture_accepts_success_after_a_command_closes_stdin() {
        let spec = CommandSpec {
            command: vec!["/bin/sh".into(), "-c".into(), "exec 0<&-; printf ok".into()],
            environment: Vec::new(),
        };
        let input = vec![0; MAX_OUTPUT];
        assert_eq!(
            run_capture(&spec, &input, Duration::from_secs(1)).unwrap(),
            b"ok"
        );
    }

    #[test]
    fn capture_timeout_includes_a_blocked_input_pipe() {
        let spec = CommandSpec {
            command: vec!["/bin/sh".into(), "-c".into(), "exec sleep 10".into()],
            environment: Vec::new(),
        };
        let input = vec![0; MAX_OUTPUT];
        assert_eq!(
            run_capture(&spec, &input, Duration::from_millis(100)).unwrap_err(),
            "command timed out",
        );
    }

    #[test]
    fn capture_timeout_includes_pipes_inherited_by_a_child() {
        let spec = CommandSpec {
            command: vec!["/bin/sh".into(), "-c".into(), "sleep 10 & exit 0".into()],
            environment: Vec::new(),
        };
        assert_eq!(
            run_capture(&spec, b"", Duration::from_millis(100)).unwrap_err(),
            "command timed out",
        );
    }

    #[test]
    fn helper_supervises_process_inside_its_own_tree() {
        let instance_root = std::env::temp_dir().join(format!(
            "onekvm-extension-helper-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&instance_root).unwrap();
        let state = HelperState {
            id: "test".into(),
            reuse_key: "test-key".into(),
            address_file: instance_root.join("helper.bus"),
            controller: CommandSpec {
                command: vec!["/bin/true".into()],
                environment: Vec::new(),
            },
            controller_timeout: Duration::from_secs(1),
            idle_timeout: None,
            stop_timeout: None,
            last_activity: Mutex::new(Instant::now()),
            cgroups: CgroupManager {
                instances: instance_root.clone(),
            },
            instances: Mutex::new(HashMap::new()),
        };
        state
            .ensure(
                "worker".into(),
                CommandSpec {
                    command: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
                    environment: Vec::new(),
                },
                "no".into(),
            )
            .unwrap();
        assert_eq!(state.instances().unwrap(), vec!["worker"]);
        state.remove_all().unwrap();
        assert!(state.instances().unwrap().is_empty());
        let _ = fs::remove_dir_all(instance_root);
    }

    #[test]
    fn ensure_waits_for_a_restart_of_the_same_instance() {
        let root = std::env::temp_dir().join(format!(
            "onekvm-graceful-stop-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let state = HelperState {
            id: "test".into(),
            reuse_key: "test-key".into(),
            address_file: root.join("helper.bus"),
            controller: CommandSpec { command: vec!["/bin/true".into()], environment: Vec::new() },
            controller_timeout: Duration::from_secs(1),
            idle_timeout: None,
            stop_timeout: Some(Duration::from_secs(3)),
            last_activity: Mutex::new(Instant::now()),
            cgroups: CgroupManager { instances: root.clone() },
            instances: Mutex::new(HashMap::new()),
        };
        let spec = CommandSpec {
            command: vec!["/bin/sh".into(), "-c".into(), r#"
                trap 'touch "$TEST_ROOT/stopping"; sleep 0.25; echo saved >>"$TEST_ROOT/events"; exit' TERM
                echo started >>"$TEST_ROOT/events"
                while :; do sleep 0.05; done
            "#.into()],
            environment: vec![format!("TEST_ROOT={}", root.display())],
        };
        let events = root.join("events");
        let wait = |predicate: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !predicate() {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(10));
            }
        };
        state.ensure("worker".into(), spec.clone(), "on-failure".into()).unwrap();
        wait(&|| events.exists());
        thread::scope(|scope| {
            let restart = scope.spawn(|| state.restart("worker").unwrap());
            wait(&|| root.join("stopping").exists());
            assert_eq!(fs::read_to_string(&events).unwrap(), "started\n");
            let ensure = scope.spawn(|| state.ensure("worker".into(), spec, "on-failure".into()).unwrap());
            restart.join().unwrap();
            ensure.join().unwrap();
        });
        wait(&|| fs::read_to_string(&events).unwrap().lines().count() == 3);
        assert_eq!(fs::read_to_string(&events).unwrap(), "started\nsaved\nstarted\n");
        state.remove_all().unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}
