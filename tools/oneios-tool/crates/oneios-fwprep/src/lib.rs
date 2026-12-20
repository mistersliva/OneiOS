// SPDX-License-Identifier: GPL-3.0-or-later

//! oneios-fwprep: a one-to-one port of iDroid's `tools/fwprep` (Go, tiann/iDroid 2340844, GPL-3.0-or-later).
//! Prepares the iOS/watchOS/iPadOS/macOS firmware root that ikernel boots from IPSW members.
//! See `docs/port-handoff/fwprep.md` for the Go file -> Rust module map and status.

pub mod aea;
pub mod flags;
pub mod plistx;
pub mod readat;
pub mod util;

pub mod cache;
pub mod camera;
pub mod camera_inventory;
pub mod data;
pub mod identity;
pub mod image;
pub mod install;
pub mod launchd;
pub mod locale;
pub mod localfd;
pub mod localipsw;
pub mod macos;
pub mod registry;
pub mod registry_migrate;
pub mod wifi;

pub use util::{Error, Result};

/// Exact usage banner from `tools/fwprep/main.go`.
pub const USAGE: &str = "\
usage: fwprep install -firmware DIR -root DIR -ikernel PATH [-device MODEL]
       fwprep ls IMAGE [PATH]
       fwprep extract IMAGE DEST [PATH]
       fwprep decrypt IMAGE.aea OUT
       fwprep cache [-from SRC | -patch-only] [-ldar] [-nopauth] [-nolse2] DIR
       fwprep camera ROOT PROVIDER CAPABILITIES.json
       fwprep registry DEVICETREE OUT.bin
       fwprep registry -root DIR [DEVICETREE]
       fwprep data -root DIR -ikernel PATH [-lockscreen] [-island-fill yes|no|keep]
       fwprep job -root DIR [-island-fill yes|no]
       fwprep locale -root DIR [-locale L] [-languages A,B] [-hour24 yes|no] [-dark yes|no|auto]
       fwprep wifi -root DIR [-remove]";

/// Dispatch a `fwprep` subcommand (`args` corresponds to `os.Args[1..]`).
pub fn dispatch(args: &[String]) -> Result<()> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(Error::Usage);
    };
    match cmd.as_str() {
        "install" => install::install(rest),
        "ls" => image::ls(rest),
        "extract" => image::extract_cmd(rest),
        "cache" => cache::cache_cmd(rest),
        "camera" => camera::camera_cmd(rest),
        "registry" => registry::registry_cmd(rest),
        "data" => data::data_cmd(rest),
        "decrypt" => image::decrypt_cmd(rest),
        "job" => launchd::job_cmd(rest),
        "locale" => locale::locale_cmd(rest),
        "wifi" => wifi::wifi_cmd(rest),
        _ => Err(Error::Usage),
    }
}

/// Run a `fwprep` invocation (`args` corresponds to `os.Args[1..]`), printing
/// usage or error lines identically to `tools/fwprep/main.go`, and return the
/// process exit code (0 on success, 2 on usage/flag error, 1 on runtime error).
pub fn run(args: &[String]) -> i32 {
    match dispatch(args) {
        Ok(()) => 0,
        Err(Error::Usage) => {
            eprintln!("{USAGE}");
            2
        }
        Err(Error::Exit(code)) => code,
        Err(err) => {
            eprintln!("fwprep: {err}");
            println!("error {err}");
            1
        }
    }
}

/// Run `fwprep` using `std::env::args().skip(1)` and return the exit code.
pub fn main_args() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn dispatch_usage_and_help() {
        assert!(matches!(dispatch(&[]), Err(Error::Usage)));
        assert!(matches!(dispatch(&svec(&["unknown"])), Err(Error::Usage)));
        assert_eq!(run(&[]), 2);
        assert_eq!(run(&svec(&["unknown"])), 2);

        for cmd in ["install", "ls", "extract", "cache", "registry", "data", "decrypt", "job", "locale", "wifi"] {
            assert!(matches!(dispatch(&svec(&[cmd])), Err(Error::Usage)), "expected Error::Usage for bare `{cmd}`");
        }
        assert!(matches!(dispatch(&svec(&["camera"])), Err(Error::Msg(_))));
        assert_eq!(run(&svec(&["camera"])), 1);
        assert!(matches!(dispatch(&svec(&["install", "-h"])), Err(Error::Exit(0))));
        assert_eq!(run(&svec(&["install", "-h"])), 0);
        assert_eq!(run(&svec(&["install", "-bogus"])), 2);
    }
}
