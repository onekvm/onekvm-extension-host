mod catalog;
mod catalog_load;
mod cli;
mod contributions;
mod control;
mod dbus_client;
mod feed;
mod feed_keys;
mod feed_mirrors;
mod ffi;
mod helper;
mod helper_client;
mod host;
mod install;
mod ipk;
mod ipks;
mod job;
mod kernel_identity;
mod lifecycle;
mod manifest;
mod marketplace_icons;
mod memory;
mod network_modules;
mod network_policy;
mod package_policy;
mod privileged_runtime;
mod package_sizes;
mod paths;
mod ports;
mod proxy;
mod runtime_image;
mod runtime_identity;
mod sandbox;
mod settings;
mod state;
mod storage;
mod storage_client;
mod sys;
mod system_plugin;
mod transaction;
mod update;

use sys::ManagerLockError;

fn main() {
    let mut arguments = std::env::args();
    let argv0 = arguments
        .next()
        .unwrap_or_else(|| "onekvm-extension-host".into());
    let rest: Vec<String> = arguments.collect();
    let result = if rest.first().map(String::as_str) == Some("--plugin-helper") {
        helper::run(rest.into_iter().skip(1).collect())
    } else if rest.first().map(String::as_str) == Some("--runtime-image") {
        runtime_image::command(&rest[1..]).map_err(Into::into)
    } else if rest.first().map(String::as_str) == Some("job-run") {
        job::run(&argv0, &rest[1..])
    } else if rest.is_empty() && is_host_binary(&argv0) {
        run_host(
            transaction::Layout::default(),
            repair_host_permissions,
            |recover| sys::try_with_startup_write_lock(|| {
                recover()?;
                if let Err(err) = contributions::initialize_generation() {
                    eprintln!("extension host: cannot initialize contribution token: {err}");
                }
                Ok(())
            }),
            serve_host,
        )
    } else {
        cli::run(&argv0, &rest)
    };
    if let Err(err) = result {
        let name = std::path::Path::new(&argv0)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("onekvm-extension-host");
        eprintln!("{name}: {err}");
        std::process::exit(1);
    }
}

fn is_host_binary(argv0: &str) -> bool {
    std::path::Path::new(argv0)
        .file_name()
        .and_then(|value| value.to_str())
        .is_some_and(|name| name == "onekvm-extension-host")
}

fn repair_host_permissions() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(_write) = storage::begin_write_unless_read_only()? {
        host::repair_permissions()?;
    }
    Ok(())
}

/// Recovery can stop units or wait for an extension to start. Keep it off
/// the bus thread so a slow, interrupted or busy recovery cannot delay service.
fn run_host(
    layout: transaction::Layout,
    repair: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
    with_lock: impl Fn(&dyn Fn() -> Result<(), String>) -> Result<(), ManagerLockError> + Send + 'static,
    serve: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    repair()?;
    std::thread::Builder::new().name("extension-recovery".into()).spawn(move || {
        retry_startup_recovery(
            || with_lock(&|| transaction::recover_startup(&layout)),
            std::thread::sleep,
            |message| eprintln!("{message}"),
        );
    })?;
    serve()
}

fn retry_startup_recovery(
    attempt: impl Fn() -> Result<(), ManagerLockError>,
    wait: impl Fn(std::time::Duration),
    mut log: impl FnMut(std::fmt::Arguments<'_>),
) {
    use std::time::Duration;
    const MAX_DELAY: u64 = 30;
    let mut retry_delays = [1, 2, 4, 8, 16, MAX_DELAY].into_iter();
    let mut waiting_for_lock = false;
    loop {
        let result = attempt();
        if matches!(result, Err(ManagerLockError::Busy)) {
            if !waiting_for_lock {
                log(format_args!("extension host: startup recovery waiting for the extension manager lock"));
                waiting_for_lock = true;
            }
            wait(Duration::from_secs(MAX_DELAY));
            continue;
        }
        if waiting_for_lock {
            log(format_args!("extension host: startup recovery finished waiting for the extension manager lock"));
            waiting_for_lock = false;
        }

        let Err(ManagerLockError::Failed(err)) = result else {
            return;
        };
        let Some(seconds) = retry_delays.next() else {
            log(format_args!("extension host: automatic recovery stopped after 7 attempts: {err}; will try again on a later extension transaction or host restart"));
            return;
        };
        log(format_args!("extension host: recovery pending, retry in {seconds} s: {err}"));
        wait(Duration::from_secs(seconds));
    }
}

fn serve_host() -> Result<(), Box<dyn std::error::Error>> {
    let host = Box::into_raw(Box::new(host::Host::new()));
    let status = unsafe { ffi::onekvm_host_serve(host.cast()) };
    unsafe {
        drop(Box::from_raw(host));
    }
    if status < 0 {
        return Err(format!("sd-bus host failed ({status})").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{paths, ManagerLockError};

    #[test]
    fn host_serves_during_failed_startup_attempt_and_retries_without_cleaning_support() {
        use crate::transaction::{Operation, Snapshot};
        use std::sync::mpsc;
        use std::time::Duration;

        let root = std::env::temp_dir().join(format!("onekvm-host-startup-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("status"), "").unwrap();
        let snapshot = Snapshot::test_fixture(&root, "example", Operation::Change, |_, _| {
            panic!("startup must not run opkg")
        });
        let active = root.join("transactions/example");
        let journal = active.join("journal.json");
        std::fs::write(journal, "incomplete journal").unwrap();
        let queued = root.join("transactions/.committed.example.1");
        let (attempted, attempts) = mpsc::channel();
        super::run_host(snapshot.fixture_layout(), || Ok(()), move |recover| {
            let result = recover();
            if attempted.send(result.clone()).is_err() {
                return Ok(());
            }
            result.map_err(ManagerLockError::Failed)
        }, || {
            assert!(attempts.recv_timeout(Duration::from_secs(5)).unwrap().is_err());
            snapshot.leave_committed_fixture();
            attempts.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
            assert!(!active.exists(), "startup recovery did not process its journal");
            assert!(queued.join("committed").exists(), "startup ran package finalization");
            Ok(())
        }).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn startup_backoff_stops_after_success() {
        use std::cell::{Cell, RefCell};
        let attempts = Cell::new(0);
        let delays = RefCell::new(Vec::new());
        super::retry_startup_recovery(
            || {
                attempts.set(attempts.get() + 1);
                if attempts.get() == 3 {
                    Ok(())
                } else {
                    Err(ManagerLockError::Failed("still pending".into()))
                }
            },
            |duration| delays.borrow_mut().push(duration.as_secs()),
            |_| {},
        );
        assert_eq!(attempts.get(), 3);
        assert_eq!(*delays.borrow(), [1, 2]);
    }

    #[test]
    fn startup_recovery_stops_after_six_retries_for_a_permanent_error() {
        use std::cell::{Cell, RefCell};
        let attempts = Cell::new(0);
        let delays = RefCell::new(Vec::new());
        super::retry_startup_recovery(
            || {
                attempts.set(attempts.get() + 1);
                assert!(attempts.get() <= 7, "startup recovery did not stop");
                Err(ManagerLockError::Failed("permanent error".into()))
            },
            |duration| delays.borrow_mut().push(duration.as_secs()),
            |_| {},
        );
        assert_eq!(attempts.get(), 7);
        assert_eq!(*delays.borrow(), [1, 2, 4, 8, 16, 30]);
    }

    #[test]
    fn startup_recovery_waits_for_busy_lock_without_spending_retry_budget() {
        use std::cell::RefCell;

        let attempts = RefCell::new(1..=17);
        let delays = RefCell::new(Vec::new());
        super::retry_startup_recovery(
            || match attempts.borrow_mut().next().expect("recovery did not stop") {
                3..=10 | 15..=16 => Err(ManagerLockError::Busy),
                17 => Ok(()),
                _ => Err(ManagerLockError::Failed("recovery failed".into())),
            },
            |duration| delays.borrow_mut().push(duration.as_secs()),
            |_| {},
        );
        assert!(attempts.into_inner().next().is_none(), "recovery stopped while busy");
        assert_eq!(
            *delays.borrow(),
            [1, 2, 30, 30, 30, 30, 30, 30, 30, 30, 4, 8, 16, 30, 30, 30],
        );
    }

    #[test]
    fn startup_recovery_logs_each_busy_period_once() {
        use std::cell::RefCell;
        use ManagerLockError::{Busy, Failed};

        let results = RefCell::new(
            [
                Err(Busy),
                Err(Busy),
                Err(Failed("recovery failed".into())),
                Err(Busy),
                Err(Busy),
                Ok(()),
            ]
            .into_iter(),
        );
        let mut messages = Vec::new();
        super::retry_startup_recovery(
            || results.borrow_mut().next().expect("recovery did not stop"),
            |_| {},
            |message| messages.push(message.to_string()),
        );
        assert_eq!(
            messages,
            [
                "extension host: startup recovery waiting for the extension manager lock",
                "extension host: startup recovery finished waiting for the extension manager lock",
                "extension host: recovery pending, retry in 1 s: recovery failed",
                "extension host: startup recovery waiting for the extension manager lock",
                "extension host: startup recovery finished waiting for the extension manager lock",
            ],
        );
    }

    #[test]
    fn id_pattern_accepts_oled() {
        assert!(paths::valid_id("nanokvm-oled"));
        assert!(!paths::valid_id("Bad"));
    }
}
