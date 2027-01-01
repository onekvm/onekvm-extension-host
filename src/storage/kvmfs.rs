use std::io::{self, IsTerminal, Write};

use super::{holders, requested_mode, storage_mode, Holder, Mode, Status};
use crate::{cli::write_json, sys};

const HELP: &str = "\
Usage: kvmfs [status|rw|auto|ro|holders] [--text|--json]

  status   Show the policy and current storage access (default).
  rw       Keep storage writable, even after a reboot.
  auto     Allow writes on demand and return to read-only when idle.
  ro       Block writes. Stop active writers before switching.
  holders  List enabled plugins that need continuous write access.

  --text   Show readable text (default in a terminal).
  --json   Print JSON (default when piped or redirected).
  --help   Show this help. You can also use -h or help.

To edit files, run 'kvmfs rw'. When done, run 'kvmfs auto'.";

pub fn run(args: &[String]) -> Result<(), String> {
    if matches!(args, [arg] if matches!(arg.as_str(), "-h" | "--help" | "help")) {
        return writeln!(io::stdout().lock(), "{HELP}").map_err(|e| e.to_string());
    }

    let (args, text) = match args {
        [flag, rest @ ..] if flag == "--json" || flag == "--text" => (rest, flag == "--text"),
        [rest @ .., flag] if flag == "--json" || flag == "--text" => (rest, flag == "--text"),
        _ => (args, io::stdout().is_terminal()),
    };
    if matches!(args, [arg] if arg == "holders") {
        let plugins = sys::with_inventory_lock(holders)?;
        if !text {
            return write_json(&plugins);
        }
        return show_holders(&mut io::stdout().lock(), &plugins).map_err(|e| e.to_string());
    }

    let Ok(mode) = requested_mode(args) else {
        eprintln!("kvmfs: Invalid arguments. Run 'kvmfs --help' for usage.");
        std::process::exit(2);
    };
    let current = storage_mode(mode)?;
    if !text {
        return write_json(&current.json());
    }
    show_status(&mut io::stdout().lock(), &current).map_err(|e| e.to_string())
}

fn show_status(out: &mut impl Write, current: &Status) -> io::Result<()> {
    let mode = match current.policy {
        Mode::Auto => "Automatic (write on demand)",
        Mode::Rw => "Always writable",
        Mode::Ro => "Forced read-only",
    };
    let access = if current.read_only {
        "Read-only"
    } else {
        "Read-write"
    };
    writeln!(out, "Mode            {mode}")?;
    writeln!(out, "Current access  {access}\n")?;
    match &current.inventory {
        Ok(plugins) => show_holders(out, plugins)?,
        Err(error) => writeln!(out, "Could not check plugin write access: {error}")?,
    }
    if current.policy != Mode::Auto {
        writeln!(out, "\nRun 'kvmfs auto' to restore automatic mode.")?;
    }
    Ok(())
}

fn show_holders(out: &mut impl Write, plugins: &[Holder]) -> io::Result<()> {
    if plugins.is_empty() {
        return writeln!(out, "No plugins require continuous write access.");
    }
    writeln!(out, "Plugins requiring continuous write access")?;
    for plugin in plugins {
        writeln!(out, "  {}  {}", plugin.id, plugin.version)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(current: &Status) -> String {
        let mut bytes = Vec::new();
        show_status(&mut bytes, current).unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn policy_and_mount_are_independent() {
        let mut current = Status {
            policy: Mode::Auto,
            read_only: true,
            inventory: Ok(Vec::new()),
        };
        let idle = render(&current);
        assert!(idle.contains("Automatic") && idle.contains("Read-only"));
        assert!(idle.contains("No plugins"));
        assert!(!idle.contains("restore automatic mode"));
        assert_eq!(
            current.json(),
            serde_json::json!({
                "policy": "auto", "mount": "ro", "holders": [], "inventory_error": null
            })
        );

        current.read_only = false;
        current.inventory = Ok(vec![Holder {
            id: "demo".into(),
            version: "1.2.3".into(),
        }]);
        let busy = render(&current);
        assert!(busy.contains("Automatic") && busy.contains("Read-write"));
        assert!(busy.contains("demo  1.2.3"));
        assert_eq!(current.json()["holders"][0]["id"], "demo");
    }

    #[test]
    fn manual_modes_explain_recovery_and_preserve_inventory_errors() {
        for policy in [Mode::Rw, Mode::Ro] {
            let current = Status {
                policy,
                read_only: policy == Mode::Ro,
                inventory: Err("inventory busy".into()),
            };
            let text = render(&current);
            assert!(text.contains("inventory busy") && !text.contains("No plugins"));
            assert!(text.contains("kvmfs auto"));
            assert!(current.json()["holders"].is_null());
            assert_eq!(current.json()["inventory_error"], "inventory busy");
        }
    }

    #[test]
    fn reject_internal_actions_and_multiple_commands_before_writing() {
        for action in ["boot", "reconcile", "unknown"] {
            assert!(requested_mode(&[action.into()]).is_err());
        }
        assert!(requested_mode(&["rw".into(), "ro".into()]).is_err());
    }
}
