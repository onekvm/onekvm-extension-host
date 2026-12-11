use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::slice;

use serde_json::Value;

use crate::host::{self, Host};

extern "C" {
    pub fn onekvm_host_serve(host: *mut c_void) -> c_int;
    pub fn onekvm_helper_serve(helper: *mut c_void, shutdown_fd: c_int) -> c_int;
}

fn err_ptr(slot: *mut *mut c_char, message: String) {
    let text = CString::new(message).unwrap_or_else(|_| CString::new("invalid error").unwrap());
    unsafe { *slot = text.into_raw() };
}

fn cstr<'a>(ptr: *const c_char) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Ok("");
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| "argument is not UTF-8".to_string())
}

fn keys_from(ptr: *mut *mut c_char, count: usize) -> Result<Vec<String>, String> {
    if ptr.is_null() || count == 0 {
        return Ok(Vec::new());
    }
    let slice = unsafe { slice::from_raw_parts(ptr, count) };
    slice
        .iter()
        .map(|item| cstr(*item).map(str::to_owned))
        .collect()
}

fn host_ref<'a>(ptr: *mut c_void) -> Result<&'a Host, String> {
    unsafe { ptr.cast::<Host>().as_ref() }.ok_or_else(|| "host is missing".to_string())
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_host_apply_config(
    host: *mut c_void,
    id: *const c_char,
    revision: u64,
    settings: *const c_char,
    keys: *mut *mut c_char,
    nkeys: usize,
    manager_fd: c_int,
    err: *mut *mut c_char,
) -> c_int {
    let result = crate::sys::with_host_lock(manager_fd, || {
        let host = host_ref(host)?;
        let _settings = cstr(settings)?;
        let changed = keys_from(keys, nkeys)?;
        host::apply(
            host,
            cstr(id)?,
            revision,
            "config_changed",
            "configure",
            &changed,
            "",
            None,
        )
        .map(|_| ())
    });
    lock_status(result, err)
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_host_simple(
    host: *mut c_void,
    method: *const c_char,
    id: *const c_char,
    revision: u64,
    manager_fd: c_int,
    err: *mut *mut c_char,
) -> c_int {
    let result = crate::sys::with_host_lock(manager_fd, || {
        let host = host_ref(host)?;
        let method = cstr(method)?;
        if method == "LoadNetworkModule" {
            if revision != 0 {
                return Err("network module revision must be zero".into());
            }
            return crate::network_modules::load(cstr(id)?);
        }
        if method == "ArchiveUpdateData" {
            if revision != 0 {
                return Err("update archive revision must be zero".into());
            }
            return crate::update::archive_app_data(cstr(id)?);
        }
        if matches!(method, "CaptureTransaction" | "RestoreTransaction") {
            if revision != 0 {
                return Err("transaction revision must be zero".into());
            }
            return crate::transaction::payload_operation(
                cstr(id)?,
                method == "CaptureTransaction",
            );
        }
        if method == "CheckHealth" {
            return host::check_health(cstr(id)?, revision);
        }
        let (event, reason) = match method {
            "Enable" => ("enable", "enable"),
            "Disable" => ("disable", "disable"),
            "DisablePlugin" => ("disable_plugin", "disable"),
            "Reconcile" => ("reconcile", "reconcile"),
            other => return Err(format!("unsupported host method {other}")),
        };
        host::apply(host, cstr(id)?, revision, event, reason, &[], "", None).map(|_| ())
    });
    lock_status(result, err)
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_host_reconcile_all(
    host: *mut c_void,
    generation: *const c_char,
    err: *mut *mut c_char,
) -> c_int {
    let result = crate::sys::try_with_inventory_lock(|| {
        host_ref(host).and_then(|host| host::reconcile_all(host, cstr(generation)?))
    });
    lock_status(result, err)
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_host_prewarm(host: *mut c_void, err: *mut *mut c_char) -> c_int {
    let result = crate::sys::try_with_inventory_lock(|| host_ref(host).and_then(|_| host::prewarm()));
    lock_status(result, err)
}

/// 0 on success, 1 while a package job holds the manager lock (the caller
/// retries), otherwise -1 with `err` set.
fn lock_status(result: Result<(), String>, err: *mut *mut c_char) -> c_int {
    match result {
        Ok(()) => 0,
        Err(message) => {
            let busy = message == crate::sys::BUSY;
            err_ptr(err, message);
            if busy {
                1
            } else {
                -1
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_host_invoke(
    host: *mut c_void,
    id: *const c_char,
    method: *const c_char,
    request: *const c_char,
    response: *mut *mut c_char,
    err: *mut *mut c_char,
) -> c_int {
    invoke(
        host, id, method, request, response, err,
        |host, id, method, request| host::apply(host, id, 0, "invoke", "invoke", &[], method, request),
    )
}

fn invoke(
    host: *mut c_void,
    id: *const c_char,
    method: *const c_char,
    request: *const c_char,
    response: *mut *mut c_char,
    err: *mut *mut c_char,
    apply: impl FnOnce(&Host, &str, &str, Option<Value>) -> Result<Value, String>,
) -> c_int {
    let invoke = || {
        let host = host_ref(host)?;
        let raw = cstr(request)?;
        let request = if raw.is_empty() {
            Some(Value::Null)
        } else {
            Some(
                serde_json::from_str(raw)
                    .map_err(|_| "public method request is not valid JSON".to_string())?,
            )
        };
        let value = apply(host, cstr(id)?, cstr(method)?, request)?;
        Ok(if value.is_null() {
            "null".to_owned()
        } else {
            serde_json::to_string(&value).unwrap_or_else(|_| "null".into())
        })
    };
    // The progress query only reads the job's snapshot and must stay available
    // while the job holds the lock.
    let progress_query = cstr(id) == Ok("plugin-marketplace")
        && cstr(method) == Ok("install_progress");
    let result = if progress_query { invoke() } else { crate::sys::try_with_inventory_lock(invoke) };
    match result {
        Ok(text) => {
            unsafe { *response = CString::new(text).unwrap_or_default().into_raw() };
            0
        }
        Err(message) => lock_status(Err(message), err),
    }
}

#[no_mangle]
pub extern "C" fn onekvm_host_package_install_active() -> bool {
    crate::install::install_job_active()
}

#[no_mangle]
pub unsafe extern "C" fn onekvm_host_core_lost(host: *mut c_void) {
    if let Ok(host) = host_ref(host) {
        host::core_lost(host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{self, ManagerLockError};
    use std::os::fd::AsRawFd;
    use std::ptr;

    fn expect_status(
        method: &str,
        expected: c_int,
        expected_error: &str,
        call: impl FnOnce(*mut *mut c_char) -> c_int,
    ) {
        let mut error = ptr::null_mut();
        let status = call(&mut error);
        let error = (!error.is_null()).then(|| unsafe { CString::from_raw(error) });
        let error = error.as_ref().map(|message| message.to_str().unwrap());
        assert_eq!((status, error), (expected, Some(expected_error)), "{method}");
    }

    #[test]
    fn host_ffi_refuses_state_changes_while_the_manager_lock_is_held() {
        sys::with_test_manager_flock(|lock| {
            let callback_fd = lock.try_clone().unwrap();
            let mut host = Host::new();
            let host = (&mut host as *mut Host).cast();
            let id = c"Invalid!".as_ptr();
            let config = |fd, error| unsafe {
                onekvm_host_apply_config(host, id, 0, c"{}".as_ptr(), ptr::null_mut(), 0, fd, error)
            };
            let invoke = |id: &CStr, method: &CStr, error| unsafe {
                let mut response = ptr::null_mut();
                let status = onekvm_host_invoke(
                    host, id.as_ptr(), method.as_ptr(), c"{".as_ptr(), &mut response, error,
                );
                assert!(response.is_null());
                status
            };

            assert!(matches!(
                sys::try_with_startup_write_lock(|| panic!("recovery ran while locked")),
                Err(ManagerLockError::Busy)
            ));
            expect_status("ApplyConfig", 1, sys::BUSY, |error| config(-1, error));
            expect_status("Invoke", 1, sys::BUSY, |error| {
                invoke(c"other-plugin", c"do_write", error)
            });
            expect_status("Invoke set_source", 1, sys::BUSY, |error| {
                invoke(c"plugin-marketplace", c"set_source", error)
            });
            // A failing host lookup keeps these calls off the system state even if their guards break.
            expect_status("Prewarm", 1, sys::BUSY, |error| unsafe {
                onekvm_host_prewarm(ptr::null_mut(), error)
            });
            expect_status("ReconcileAll", 1, sys::BUSY, |error| unsafe {
                onekvm_host_reconcile_all(ptr::null_mut(), c"generation".as_ptr(), error)
            });

            // The callbacks reach host validation through the lock holder's open file description.
            let validation_error = "invalid extension id \"Invalid!\"";
            let fd = callback_fd.as_raw_fd();
            expect_status("ManagerApplyConfig", -1, validation_error, |error| config(fd, error));
            expect_status("ManagerLifecycle", -1, validation_error, |error| unsafe {
                onekvm_host_simple(host, c"DisablePlugin".as_ptr(), id, 0, fd, error)
            });
        });
    }

    #[test]
    fn host_ffi_rejects_an_unrelated_manager_callback_descriptor() {
        sys::with_test_manager_flock(|_| {
            let unrelated = std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
                .unwrap();
            let mut host = Host::new();
            let host = (&mut host as *mut Host).cast();
            expect_status(
                "ManagerApplyConfig",
                -1,
                "invalid manager lock descriptor",
                |error| unsafe {
                    onekvm_host_apply_config(
                        host, c"Invalid!".as_ptr(), 0, c"{}".as_ptr(), ptr::null_mut(), 0,
                        unrelated.as_raw_fd(), error,
                    )
                },
            );
        });
    }

    #[test]
    fn marketplace_ffi_rejects_package_mutations_while_another_descriptor_holds_the_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        sys::with_test_manager_flock(|lock| {
            std::thread::scope(|scope| {
                let (done, completed) = mpsc::channel::<()>();
                // Let a regression to blocking flock finish with an assertion failure.
                scope.spawn(move || {
                    if completed.recv_timeout(Duration::from_secs(5)) == Err(mpsc::RecvTimeoutError::Timeout)
                    {
                        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
                    }
                });
                for (case, method, request) in [
                    ("remove", c"remove_package", c"{\"package\":\"onekvm-extension-mqtt\"}"),
                    (
                        "purge",
                        c"remove_package",
                        c"{\"package\":\"onekvm-extension-mqtt\",\"delete_data\":true}",
                    ),
                    (
                        "synchronous install",
                        c"install_package",
                        c"{\"package\":\"onekvm-extension-mqtt\",\"wait\":true}",
                    ),
                    (
                        "asynchronous install",
                        c"install_package",
                        c"{\"package\":\"onekvm-extension-mqtt\",\"wait\":false}",
                    ),
                ] {
                    let mut response = ptr::null_mut();
                    expect_status(case, 1, sys::BUSY, |error| unsafe {
                        // A missing host prevents package changes even if the lock guard breaks.
                        onekvm_host_invoke(
                            ptr::null_mut(), c"plugin-marketplace".as_ptr(), method.as_ptr(),
                            request.as_ptr(), &mut response, error,
                        )
                    });
                    assert!(response.is_null());
                }
                drop(done);
            });
        });
    }

    #[test]
    fn marketplace_ffi_returns_install_progress_with_the_manager_lock_held() {
        sys::with_test_manager_flock(|_| {
            let mut host = Host::new();
            let mut response = ptr::null_mut();
            let mut error = ptr::null_mut();
            let status = invoke(
                (&mut host as *mut Host).cast(),
                c"plugin-marketplace".as_ptr(),
                c"install_progress".as_ptr(),
                c"null".as_ptr(),
                &mut response,
                &mut error,
                |_, id, method, request| {
                    assert_eq!(
                        (id, method, request),
                        ("plugin-marketplace", "install_progress", Some(Value::Null)),
                    );
                    Ok(crate::install::install_progress())
                },
            );
            let response = (!response.is_null()).then(|| unsafe { CString::from_raw(response) });
            let error = (!error.is_null()).then(|| unsafe { CString::from_raw(error) });
            assert_eq!((status, error), (0, None));
            let progress: Value = serde_json::from_slice(response.unwrap().as_bytes()).unwrap();
            assert!(progress["active"].is_boolean());
            assert!(progress["phase"].is_string());
        });
    }
}
