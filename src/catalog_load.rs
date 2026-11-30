//! Opt-in background catalog reads let the D-Bus thread serve log polls while
//! opkg is running. Synchronous callers keep the original list_packages reply.
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_LOG_BYTES: usize = 16 * 1024;

#[derive(Default)]
struct Lines {
    entries: VecDeque<String>,
    bytes: usize,
    truncated: bool,
}

#[derive(Default)]
pub struct CommandLog(Mutex<Lines>);

impl CommandLog {
    pub fn line(&self, text: &str) {
        let mut lines = self.0.lock().unwrap();
        let mut start = text.len().saturating_sub(MAX_LOG_BYTES / 2);
        while !text.is_char_boundary(start) {
            start += 1;
        }
        lines.truncated |= start > 0;
        let text = &text[start..];
        lines.bytes += text.len() + 1;
        lines.entries.push_back(text.to_owned());
        while lines.bytes > MAX_LOG_BYTES {
            lines.bytes -= lines.entries.pop_front().unwrap().len() + 1;
            lines.truncated = true;
        }
    }

    fn text(&self) -> String {
        let lines = self.0.lock().unwrap();
        let mut text = if lines.truncated {
            String::from("…\n")
        } else {
            String::new()
        };
        for line in &lines.entries {
            text.push_str(line);
            text.push('\n');
        }
        text
    }
}

// Display argv only. The proxy environment and piped key material stay private.
pub fn command_line(command: &Command) -> String {
    let args = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|a| {
            let s = a.to_string_lossy();
            if !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_./=:+".contains(&c))
            {
                s.into_owned()
            } else {
                format!("{s:?}")
            }
        })
        .collect::<Vec<_>>();
    format!("$ {}", args.join(" "))
}

struct Load {
    log: Arc<CommandLog>,
    finished: Option<(Instant, Result<Value, String>)>,
}

fn loads() -> &'static Mutex<BTreeMap<String, Load>> {
    static LOADS: OnceLock<Mutex<BTreeMap<String, Load>>> = OnceLock::new();
    LOADS.get_or_init(Default::default)
}

pub fn start(
    read: impl FnOnce(&CommandLog) -> Result<Value, String> + Send + 'static,
) -> Result<Value, String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/uuid")
        .map_err(|e| e.to_string())?
        .trim()
        .to_owned();
    let mut loads_guard = loads().lock().unwrap();
    loads_guard.retain(|_, load| {
        load.finished
            .as_ref()
            .is_none_or(|(when, _)| when.elapsed() < Duration::from_secs(30))
    });
    if loads_guard.len() >= 4 {
        return Err("too many pending catalog requests".into());
    }
    let log = Arc::new(CommandLog::default());
    loads_guard.insert(
        id.clone(),
        Load {
            log: log.clone(),
            finished: None,
        },
    );
    let key = id.clone();
    let worker = std::thread::Builder::new()
        .name("catalog-load".into())
        .spawn(move || {
            static READ: Mutex<()> = Mutex::new(());
            let _reader = READ.lock().unwrap();
            let result = read(&log);
            if let Some(load) = loads().lock().unwrap().get_mut(&key) {
                load.finished = Some((Instant::now(), result));
            }
        });
    if let Err(e) = worker {
        loads_guard.remove(&id);
        return Err(e.to_string());
    }
    Ok(json!({"load_id": id}))
}

pub fn poll(id: &str) -> Result<Value, String> {
    let mut current = loads().lock().unwrap();
    let entry = current.get_mut(id).ok_or("catalog request expired")?;
    let log = entry.log.text();
    let Some((_, result)) = entry.finished.take() else {
        return Ok(json!({"load_id": id, "command_log": log}));
    };
    current.remove(id);
    let mut response = result.unwrap_or_else(|e| json!({"load_error": e}));
    response["command_log"] = Value::String(log);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_command_and_output_are_visible_before_completion_and_after_failure() {
        let (release, wait) = std::sync::mpsc::channel();
        let (started, ready) = std::sync::mpsc::channel();
        let load = start(move |log| {
            let result = crate::sys::run_with_timeout(
                "/bin/sh",
                &[
                    "-c".into(),
                    "echo from-stdout; echo from-stderr >&2; exit 7".into(),
                ],
                Duration::from_secs(3),
                Some(log),
            );
            started.send(()).unwrap();
            wait.recv().unwrap();
            result.map(|_| json!({}))
        })
        .unwrap();
        let id = load["load_id"].as_str().unwrap();
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let progress = poll(id).unwrap();
        assert_eq!(progress["load_id"], id);
        let log = progress["command_log"].as_str().unwrap();
        for expected in [
            "$ /bin/sh",
            "\nfrom-stdout\n",
            "\nfrom-stderr\n",
            "exit status: 7",
        ] {
            assert!(log.contains(expected), "{log}");
        }
        release.send(()).unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            let done = poll(id).unwrap();
            if done.get("load_id").is_none() {
                assert_eq!(done["command_log"], log);
                assert!(done["load_error"].as_str().unwrap().contains("7"));
                break;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(poll(id).is_err());
    }
}
