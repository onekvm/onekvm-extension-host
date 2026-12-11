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
        run_host()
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

fn run_host() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(_write) = storage::begin_write_unless_read_only()? {
        host::repair_permissions()?;
    }
    // A package job (onekvm-extension-job@.service) may hold the lock across a
    // Core restart, which restarts this host. That job recovered interrupted
    // transactions before it started and needs this host to finish, so do not
    // wait for it.
    match sys::try_with_startup_write_lock(|| transaction::recover_startup(&transaction::Layout::default())) {
        Err(err) if err == sys::BUSY => {
            eprintln!("extension host: a package job is running; skipping startup recovery");
        }
        Err(err) => eprintln!("extension host: recovery pending: {err}"),
        Ok(()) => (),
    }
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
    use super::paths;

    #[test]
    fn id_pattern_accepts_oled() {
        assert!(paths::valid_id("nanokvm-oled"));
        assert!(!paths::valid_id("Bad"));
    }
}
