//! A single stack request to iKernel's SIGPWR handler on a flashed GSI.
use crate::adb::{Adb, STAGE};
use anyhow::{ensure, Result};

// Capture start times on both sides of ps. Guest names may contain spaces or
// parentheses, so strip through the last ") " before reading stat fields 4 and 22.
const SCRIPT: &str = r#"
set -f
export LC_ALL=C
cd /proc || exit 1
stage=@STAGE@
target=@PID@
marker=$stage/session/xnuhost.pid
identity() {
    [ "$(readlink "$1/exe")" = "$stage/runtime/bin/$2" ] || return 1
    IFS= read -r line < "$1/stat" || return 1
    case "$line" in "$1 ("*") "*) ;; *) return 1 ;; esac
    set -- ${line##*) }
    case "$1" in ""|Z|X|x) return 1 ;; esac
    case "$2" in ""|0|*[!0-9]*) return 1 ;; esac
    case "${20}" in ""|*[!0-9]*) return 1 ;; esac
    echo "$2:${20}"
}
session() {
    [ "$(getprop ro.oneios.treble.standalone)" = 1 ] && [ "$(getprop init.svc.oneios_treble)" = running ] || return 1
    [ ! -L "$stage" ] && [ ! -L "$stage/session" ] && [ ! -L "$marker" ] && [ -f "$marker" ] || return 1
    IFS= read -r host < "$marker" || return 1
    case "$host" in ""|0|1|*[!0-9]*) return 1 ;; esac
    supervisor=$(identity "$host" xnuhost) || return 1
    guest=$(identity "$target" ikernel) || return 1
    launch=${guest%:*}
    if [ "$launch" = "$host" ]; then launch=$target; fi
    IFS= read -r name < "$launch/comm" && [ "$name" = launchd ] || return 1
    parent=$(identity "$launch" ikernel) || return 1
    [ "${parent%:*}" = "$host" ] || return 1
    echo "$host $supervisor $parent $guest"
}
before=$(session) || { echo "gsi: select launchd or a direct iKernel child in the active GSI" >&2; exit 1; }
ps -T -p "$target" -o PID,TID,S,WCHAN 2>/dev/null || echo "gsi: thread waits unavailable"
[ "$(session)" = "$before" ] || { echo "gsi: session or process changed" >&2; exit 1; }
# A TID is not a process ID. Signal 30 must have a handler (bit 29 of SigCgt).
tgid= mask=
while read -r key value rest; do
    case "$key" in Tgid:) tgid=$value ;; SigCgt:) mask=$value ;; esac
done < "$target/status" || exit 1
[ "$tgid" = "$target" ] || { echo "gsi: expected a host process ID" >&2; exit 1; }
case "$mask" in
    ""|*[!0-9a-fA-F]*) exit 1 ;;
    *[2367abefABEF]???????) ;;
    *) echo "gsi: iKernel stack handler is not installed" >&2; exit 1 ;;
esac
kill -30 "$target" || exit 1
echo "gsi: requested stacks for host pid $target; see phone log for ikernel: thread"
"#;

fn script(pid: u32) -> String {
    SCRIPT.replace("@STAGE@", STAGE).replace("@PID@", &pid.to_string())
}

pub(super) fn run(serial: Option<&str>, pid: u32) -> Result<()> {
    ensure!((2..=4194304).contains(&pid), "invalid host PID");
    let adb = Adb::connect(serial)?;
    adb.need_root()?;
    print!("{}", adb.root_ok(&script(pid), "requesting iKernel stacks")?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink, process::Command};

    #[test]
    fn only_signals_a_stable_guest_with_a_handler() {
        let root = std::env::temp_dir().join(format!("oneios-gsi-stacks-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir_all(root.join("stage/session")).unwrap();
        fs::write(root.join("stage/session/xnuhost.pid"), "10\n").unwrap();
        let fixture = |pid: u32, name: &str, parent: u32, exe: &str| {
            let dir = root.join(pid.to_string());
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("comm"), format!("{name}\n")).unwrap();
            fs::write(dir.join("stat"), format!("{pid} ({name}) S {parent} {}900 0\n", "0 ".repeat(17))).unwrap();
            fs::write(dir.join("status"), format!("Tgid:\t{pid}\nSigCgt:\t00000000a0000000\n")).unwrap();
            symlink(format!("stage/runtime/bin/{exe}"), dir.join("exe")).unwrap();
        };
        fixture(10, "xnuhost", 1, "xnuhost");
        fixture(20, "launchd", 10, "ikernel");
        fixture(30, "name ) space", 20, "ikernel");
        fixture(40, "foreign", 20, "other");
        fixture(50, "orphan", 1, "ikernel");
        let run = |pid, during: &str| {
            let prelude = format!(
                r#"
getprop() {{ case "$1" in ro.oneios.treble.standalone) echo 1 ;; init.svc.oneios_treble) echo running ;; esac; }}
ps() {{ {during}; }}
kill() {{ echo "$*" >> signals; }}
"#
            );
            let s = script(pid).replace(STAGE, "stage").replace("cd /proc", "cd .");
            Command::new("sh")
                .current_dir(&root)
                .args(["-c", &format!("{prelude}{s}")])
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(run(20, ":"));
        assert!(run(30, ":"));
        assert!(!run(40, ":"));
        assert!(!run(50, ":"));
        fs::write(root.join("30/status"), "Tgid: 30\nSigCgt: 0000000010000000\n").unwrap();
        assert!(!run(30, ":"));
        fs::write(root.join("30/status"), "Tgid: 29\nSigCgt: 0000000020000000\n").unwrap();
        assert!(!run(30, ":"));
        fs::write(root.join("30/status"), "Tgid: 30\nSigCgt: 0000000020000000\n").unwrap();
        assert!(!run(30, "sed s/900/901/ 30/stat > other && mv other 30/stat"));
        assert_eq!(fs::read_to_string(root.join("signals")).unwrap(), "-30 20\n-30 30\n");
        fs::remove_dir_all(root).unwrap();
    }
}
