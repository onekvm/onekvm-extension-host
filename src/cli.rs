use std::io::{self, Read, Write};

use crate::catalog;
use crate::contributions;
use crate::feed;
use crate::install;
use crate::lifecycle;
use crate::paths;
use crate::sys;

const USAGE: &str = "\
usage: onekvm-extension <command> [arguments]

commands:
  list
  catalog
  extension-points
  contributions <point>
  detail <id>
  status <id>
  health <id>
  validate <id> [version]
  activate <id> [version]
  enable <id>
  disable <id>
  start <id>
  stop <id>
  restart <id>
  service-action <id> <service> <start|stop|restart|enable|disable>
  configure <id>  (JSON request on stdin)
  refresh
  feed-status
  storage-write-holders
  storage-mode [status|auto|rw|ro|reconcile]
  install <onekvm-extension-name> [--enable-after-install=true|false]
  install-local [--enable-after-install=true|false]  (IPK or IPKS on stdin)
  inspect-local-path <staged-path>
  install-local-path <staged-path> [--enable-after-install=true|false]
  remove <onekvm-extension-name>
  purge <id>
  restore
  load-network-module <module>
  invoke <id> <method>  (JSON request on stdin)";

pub fn run(argv0: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() {
        return Err(usage(argv0).into());
    }
    if args[0] == "storage-write-broker" && args.len() == 1 {
        return Ok(crate::storage::broker()?);
    }
    if args[0] == "storage-reconcile-service" && args.len() == 1 {
        return Ok(crate::storage::reconcile_service()?);
    }
    if args[0] == "storage-write-extension" && args.len() == 1 {
        return Ok(crate::storage_client::serve()?);
    }
    if args[0] == "storage-write-lease" && args.len() == 1 {
        return Ok(crate::storage::lease_stdio()?);
    }
    if args[0] == "storage-random-seed" && args.len() == 2 {
        return Ok(crate::storage::random_seed(&args[1])?);
    }
    if args[0] == "storage-with-write" {
        return Ok(crate::storage::run_with_write(&args[1..])?);
    }
    if args[0] == "storage-mode" {
        let value = crate::storage::command(&args[1..])?;
        return Ok(write_json(&value)?);
    }
    if args[0].starts_with("update-") {
        let value = sys::with_lock(|| crate::update::command(args, &mut io::stdin()))?;
        return Ok(write_json(&value)?);
    }
    const COMMANDS: &[&str] = &[
        "list",
        "catalog",
        "extension-points",
        "contributions",
        "detail",
        "status",
        "health",
        "validate",
        "activate",
        "enable",
        "disable",
        "start",
        "stop",
        "restart",
        "service-action",
        "configure",
        "install",
        "refresh",
        "feed-status",
        "storage-write-holders",
        "install-local",
        "inspect-local-path",
        "install-local-path",
        "remove",
        "purge",
        "restore",
        "load-network-module",
        "invoke",
    ];
    if !COMMANDS.contains(&args[0].as_str()) {
        return Err(format!("unknown command {:?}\n{}", args[0], usage(argv0)).into());
    }
    if args[0] == "feed-status" {
        require_len(args, 1, "feed-status takes no arguments")?;
        write_json(&feed::update_status())?;
        return Ok(());
    }
    let read_only_query = matches!(
        args[0].as_str(),
        "list"
            | "catalog"
            | "extension-points"
            | "contributions"
            | "detail"
            | "status"
            | "feed-status"
            | "storage-write-holders"
            | "inspect-local-path"
    );
    // A local upload must pass authentication before recovery or migration
    // can modify the installed state. The local installer does both under its lock.
    let local_install = matches!(args[0].as_str(), "install-local" | "install-local-path");
    // The host classifies method invocations using the installed manifest and
    // provides the write window there for CLI, API and D-Bus callers.
    if !matches!(args[0].as_str(), "refresh" | "invoke") && !read_only_query && !local_install {
        sys::with_lock(|| {
            crate::transaction::recover_all(true)?;
            lifecycle::migrate_legacy_layout()
        })
        .map_err(|err| format!("migrate extension configuration: {err}"))?;
    }
    match args[0].as_str() {
        "storage-write-holders" => {
            require_len(args, 1, "storage-write-holders takes no arguments")?;
            write_json(&sys::with_inventory_lock(crate::storage::holders)?)?;
        }
        "load-network-module" => {
            require_len(args, 2, "load-network-module requires <module>")?;
            crate::dbus_client::load_network_module(&args[1])?;
        }
        "list" => {
            require_len(args, 1, "list takes no arguments")?;
            print!("{}", lifecycle::list()?);
        }
        "catalog" => {
            require_len(args, 1, "catalog takes no arguments")?;
            write_json(&catalog::catalog()?)?;
        }
        "contributions" => {
            require_len(args, 2, "contributions requires <point>")?;
            write_json(&contributions::list(&args[1])?)?;
        }
        "extension-points" => {
            require_len(args, 1, "extension-points takes no arguments")?;
            write_json(&contributions::points()?)?;
        }
        "detail" => {
            write_json(&catalog::detail(&one_id(args)?)?)?;
        }
        "health" => {
            crate::lifecycle::check_started(&one_id(args)?)?;
        }
        "status" => {
            write_json(&lifecycle::status(&one_id(args)?)?)?;
        }
        "validate" => {
            if args.len() < 2 || args.len() > 3 {
                return Err("validate requires <id> [version]".into());
            }
            print!("{}", lifecycle::validate(&args[1], optional(args, 2))?);
        }
        "activate" => {
            if args.len() < 2 || args.len() > 3 {
                return Err("activate requires <id> [version]".into());
            }
            lifecycle::activate(&args[1], optional(args, 2))?;
        }
        "enable" => lifecycle::enable(&one_id(args)?)?,
        "disable" => lifecycle::disable(&one_id(args)?)?,
        "start" => lifecycle::start(&one_id(args)?)?,
        "stop" => lifecycle::stop(&one_id(args)?)?,
        "restart" => lifecycle::restart(&one_id(args)?)?,
        "service-action" => {
            if args.len() != 4 {
                return Err(
                    "service-action requires <id> <service> <start|stop|restart|enable|disable>"
                        .into(),
                );
            }
            lifecycle::service_action(&args[1], &args[2], &args[3])?;
        }
        "configure" => lifecycle::configure(&one_id(args)?, &mut io::stdin())?,
        "install" => {
            let (id, enabled) = install_arguments(args)?;
            if enabled.is_none() {
                install::install_package(id)?;
            } else {
                install::install_package_with_options(id, true, 0, enabled)?;
            }
        }
        "refresh" => {
            require_len(args, 1, "refresh takes no arguments")?;
            feed::refresh()?;
        }
        "install-local" => {
            install::install_local(&mut io::stdin(), install_option(&args[1..])?)?;
        }
        "inspect-local-path" => {
            write_json(&install::inspect_local_path(&one_id(args)?)?)?;
        }
        "install-local-path" => {
            let (path, enabled) = install_arguments(args)?;
            install::install_local_path(path, enabled)?;
        }
        "remove" => install::remove_package(&one_id(args)?)?,
        "purge" => install::purge(&one_id(args)?)?,
        "restore" => {
            require_len(args, 1, "restore takes no arguments")?;
            lifecycle::restore()?;
        }
        "invoke" => {
            if args.len() != 3 {
                return Err("invoke requires <id> <method>".into());
            }
            if !paths::valid_id(&args[1]) {
                return Err(format!("invalid extension id {:?}", args[1]).into());
            }
            if !paths::valid_method_name(&args[2]) {
                return Err(format!("invalid extension method {:?}", args[2]).into());
            }
            let mut request = Vec::new();
            io::stdin().take((1 << 20) + 1).read_to_end(&mut request)?;
            if request.len() > 1 << 20 {
                return Err("public method request exceeds 1 MiB".into());
            }
            if request.is_empty() {
                request = b"null".to_vec();
            }
            if serde_json::from_slice::<serde_json::Value>(&request).is_err() {
                return Err("public method request is not valid JSON".into());
            }
            println!("{}", lifecycle::invoke(&args[1], &args[2], &request)?);
        }
        other => return Err(format!("unknown command {other:?}\n{}", usage(argv0)).into()),
    }
    Ok(())
}

fn usage(argv0: &str) -> String {
    let name = std::path::Path::new(argv0)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("onekvm-extension");
    USAGE.replace("onekvm-extension", name)
}

fn require_len(args: &[String], len: usize, message: &str) -> Result<(), String> {
    if args.len() != len {
        Err(message.into())
    } else {
        Ok(())
    }
}

fn one_id(args: &[String]) -> Result<String, String> {
    if args.len() != 2 {
        return Err(format!("{} requires one argument", args[0]));
    }
    Ok(args[1].clone())
}

fn optional(args: &[String], index: usize) -> &str {
    args.get(index).map(String::as_str).unwrap_or_default()
}

fn install_option(args: &[String]) -> Result<Option<bool>, String> {
    match args {
        [] => Ok(None),
        [value] if value == "--enable-after-install=true" => Ok(Some(true)),
        [value] if value == "--enable-after-install=false" => Ok(Some(false)),
        _ => Err("expected --enable-after-install=true|false".into()),
    }
}

fn install_arguments(args: &[String]) -> Result<(&str, Option<bool>), String> {
    let id = args.get(1).filter(|value| !value.is_empty()).ok_or("install requires a package or staged path")?;
    Ok((id, install_option(&args[2..])?))
}

pub(crate) fn write_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let mut stdout = io::stdout();
    serde_json::to_writer(&mut stdout, value).map_err(|e| e.to_string())?;
    stdout.write_all(b"\n").map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn installation_options_distinguish_omitted_enabled_and_disabled() {
        assert_eq!(super::install_option(&[]).unwrap(), None);
        assert_eq!(super::install_option(&["--enable-after-install=true".into()]).unwrap(), Some(true));
        assert_eq!(super::install_option(&["--enable-after-install=false".into()]).unwrap(), Some(false));
        assert!(super::install_option(&["--enable-after-install=yes".into()]).is_err());
        assert!(super::install_arguments(&["install".into()]).is_err());
        let args = ["install-local-path".into(), "/var/tmp/onekvm/test.upload".into(), "--enable-after-install=false".into()];
        assert_eq!(super::install_arguments(&args).unwrap(), ("/var/tmp/onekvm/test.upload", Some(false)));
    }

    #[test]
    fn unknown_command_mentions_usage() {
        let err = run("onekvm-extension-host", &["nope".into()]).unwrap_err();
        assert!(err.to_string().contains("unknown command"));
    }

    #[test]
    fn cli_name_without_args_prints_usage() {
        let err = run("onekvm-extension", &[]).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("usage: onekvm-extension"), "{text}");
        assert!(!text.contains("onekvm-extension-host"));
    }
}
