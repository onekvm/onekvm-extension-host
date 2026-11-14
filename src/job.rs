//! Package jobs run by `onekvm-extension-job@<id>.service`.
//!
//! Core writes `<id>.json` with the CLI arguments and starts the unit. The job
//! runs the command in that unit's sandbox and cgroup and leaves `<id>.result`
//! for Core. The unit is not bound to onekvm.service, so a job finishes even
//! when Core restarts or the browser disconnects.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const ROOT: &str = "/run/onekvm/extension-jobs";

/// Long or privileged package mutations. Lifecycle and read-only commands stay
/// direct CLI calls; they are short and mostly forward to the host over D-Bus.
const COMMANDS: &[&str] = &[
    "install",
    "install-local-path",
    "remove",
    "purge",
    "refresh",
    "activate",
    "restore",
    "update-prepare",
    "update-add",
    "update-arm",
    "update-disarm",
    "update-cancel",
];

const MAX_STDOUT: u64 = 4 << 20;

#[derive(Deserialize)]
struct Request {
    args: Vec<String>,
    /// A staged upload passed to the command on stdin (`update-add`).
    #[serde(default)]
    stdin: Option<String>,
}

#[derive(Serialize)]
struct Outcome {
    ok: bool,
    stdout: String,
    error: String,
}

pub fn valid_job_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn run(argv0: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let [id] = args else {
        return Err("job-run requires <id>".into());
    };
    if !valid_job_id(id) {
        return Err(format!("invalid extension job id {id:?}").into());
    }
    let root = Path::new(ROOT);
    let request_path = root.join(format!("{id}.json"));
    let request = fs::read(&request_path).map_err(|err| format!("read extension job: {err}"))?;
    // A unit restarted by hand must not repeat a package mutation.
    let _ = fs::remove_file(&request_path);
    let outcome = match serde_json::from_slice::<Request>(&request) {
        Ok(request) => execute(argv0, &request, &root.join(format!("{id}.stdout"))),
        Err(err) => Outcome {
            ok: false,
            stdout: String::new(),
            error: format!("invalid extension job request: {err}"),
        },
    };
    if !outcome.ok {
        eprintln!("extension job {id} failed: {}", outcome.error);
    }
    write_result(&root.join(format!("{id}.result")), &outcome)
        .map_err(|err| format!("write extension job result: {err}"))?;
    Ok(())
}

fn execute(argv0: &str, request: &Request, stdout_path: &Path) -> Outcome {
    let failed = |error: String| Outcome {
        ok: false,
        stdout: String::new(),
        error,
    };
    let Some(command) = request.args.first() else {
        return failed("extension job has no command".into());
    };
    if !COMMANDS.contains(&command.as_str()) {
        return failed(format!("extension job does not accept {command:?}"));
    }
    let stdin = match &request.stdin {
        None => None,
        Some(path) => match open_upload(path) {
            Ok(file) => Some(file),
            Err(err) => return failed(err),
        },
    };
    let capture = match Capture::start(stdout_path, stdin.as_ref()) {
        Ok(capture) => capture,
        Err(err) => return failed(format!("capture extension job output: {err}")),
    };
    let result = crate::cli::run(argv0, &request.args);
    let stdout = capture.finish();
    match (result, stdout) {
        (Ok(()), Ok(stdout)) => Outcome {
            ok: true,
            stdout,
            error: String::new(),
        },
        (Err(err), _) => failed(err.to_string()),
        (Ok(()), Err(err)) => failed(format!("read extension job output: {err}")),
    }
}

fn open_upload(path: &str) -> Result<File, String> {
    crate::install::validate_local_upload_path(path)?;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|err| format!("open staged upload: {err}"))
}

/// Points fd 0/1 at the job input and a private output file while the CLI
/// runs; the CLI writes its JSON replies to stdout.
struct Capture {
    path: PathBuf,
    file: File,
    saved_stdin: Option<libc::c_int>,
    saved_stdout: libc::c_int,
}

impl Capture {
    fn start(path: &Path, stdin: Option<&File>) -> io::Result<Self> {
        let _ = fs::remove_file(path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        io::stdout().flush()?;
        let saved_stdout = redirect(file.as_raw_fd(), libc::STDOUT_FILENO)?;
        let saved_stdin = match stdin.map(|input| redirect(input.as_raw_fd(), libc::STDIN_FILENO)) {
            None => None,
            Some(Ok(fd)) => Some(fd),
            Some(Err(err)) => {
                restore(saved_stdout, libc::STDOUT_FILENO);
                let _ = fs::remove_file(path);
                return Err(err);
            }
        };
        Ok(Self {
            path: path.to_owned(),
            file,
            saved_stdin,
            saved_stdout,
        })
    }

    fn finish(mut self) -> io::Result<String> {
        let flushed = io::stdout().flush();
        restore(self.saved_stdout, libc::STDOUT_FILENO);
        if let Some(fd) = self.saved_stdin.take() {
            restore(fd, libc::STDIN_FILENO);
        }
        let mut output = Vec::new();
        let read = (|| {
            flushed?;
            let mut file = &self.file;
            std::io::Seek::rewind(&mut file)?;
            file.take(MAX_STDOUT + 1).read_to_end(&mut output)?;
            if output.len() as u64 > MAX_STDOUT {
                return Err(io::Error::other("job output exceeds 4 MiB"));
            }
            Ok(())
        })();
        let _ = fs::remove_file(&self.path);
        read?;
        String::from_utf8(output).map_err(|_| io::Error::other("job output is not UTF-8"))
    }
}

fn redirect(from: libc::c_int, to: libc::c_int) -> io::Result<libc::c_int> {
    let saved = unsafe { libc::fcntl(to, libc::F_DUPFD_CLOEXEC, 3) };
    if saved < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::dup2(from, to) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(saved) };
        return Err(err);
    }
    Ok(saved)
}

fn restore(saved: libc::c_int, to: libc::c_int) {
    unsafe {
        libc::dup2(saved, to);
        libc::close(saved);
    }
}

fn write_result(path: &Path, outcome: &Outcome) -> io::Result<()> {
    let temporary = path.with_extension("result.tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    serde_json::to_writer(&mut file, outcome)?;
    file.sync_all()?;
    fs::rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_ids_are_lowercase_hex_uuids() {
        assert!(valid_job_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_job_id("0123456789ABCDEF0123456789abcdef"));
        assert!(!valid_job_id("../../etc/passwd"));
        assert!(!valid_job_id(""));
    }

    #[test]
    fn jobs_accept_only_package_mutations() {
        let path = std::env::temp_dir().join(format!("onekvm-job-{}.stdout", std::process::id()));
        for command in [
            "list",
            "catalog",
            "enable",
            "configure",
            "invoke",
            "job-run",
        ] {
            let request = Request {
                args: vec![command.into()],
                stdin: None,
            };
            let outcome = execute("onekvm-extension", &request, &path);
            assert!(!outcome.ok, "{command}");
            assert!(
                outcome.error.contains("does not accept"),
                "{}",
                outcome.error
            );
        }
        let empty = Request {
            args: Vec::new(),
            stdin: None,
        };
        assert!(!execute("onekvm-extension", &empty, &path).ok);
    }

    #[test]
    fn job_input_must_be_a_staged_upload() {
        let path =
            std::env::temp_dir().join(format!("onekvm-job-in-{}.stdout", std::process::id()));
        let request = Request {
            args: vec!["update-add".into(), "plan".into()],
            stdin: Some("/etc/shadow".into()),
        };
        let outcome = execute("onekvm-extension", &request, &path);
        assert!(!outcome.ok);
        assert!(
            outcome.error.contains("upload staging"),
            "{}",
            outcome.error
        );
    }

    #[test]
    fn captured_stdout_is_returned_and_the_scratch_file_removed() {
        let path =
            std::env::temp_dir().join(format!("onekvm-job-out-{}.stdout", std::process::id()));
        let capture = Capture::start(&path, None).unwrap();
        // Write through the raw fd, as the redirected stdout would.
        let text = b"{\"phase\":\"idle\"}\n";
        assert_eq!(
            unsafe { libc::write(libc::STDOUT_FILENO, text.as_ptr().cast(), text.len()) },
            text.len() as isize
        );
        // The test harness may share fd 1 meanwhile; only require our bytes.
        assert!(capture.finish().unwrap().contains("{\"phase\":\"idle\"}\n"));
        assert!(!path.exists());
    }

    #[test]
    fn results_are_replaced_atomically() {
        let dir = std::env::temp_dir().join(format!("onekvm-job-result-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("0123456789abcdef0123456789abcdef.result");
        let outcome = Outcome {
            ok: false,
            stdout: String::new(),
            error: "denied".into(),
        };
        write_result(&path, &outcome).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"], "denied");
        assert!(!path.with_extension("result.tmp").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
