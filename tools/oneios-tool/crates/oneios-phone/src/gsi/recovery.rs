//! Stop the flashed service in the first root shell after ADB connects.
//! No stage writes, reboot, slot change or boot-success marker.
use anyhow::{ensure, Context, Result};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

pub(super) const STATUS: &str = r#"echo "gsi: oneios_treble=$(getprop init.svc.oneios_treble) slot=$(getprop ro.boot.slot_suffix)"
read -r uptime idle < /proc/uptime || uptime=unknown
echo "gsi: uptime_s=$uptime ro.boot.bootreason=$(getprop ro.boot.bootreason) sys.boot.reason=$(getprop sys.boot.reason) sys.boot.reason.last=$(getprop sys.boot.reason.last)""#;

const PSTORE: &str = r#"
for f in /sys/fs/pstore/console-ramoops-0 /sys/fs/pstore/console-ramoops; do
    if [ ! -L "$f" ] && [ -f "$f" ] && [ -r "$f" ]; then
        echo "@PSTORE"
        head -c 4194304 "$f"
        exit 0
    fi
done
echo "gsi: no readable pstore console"
"#;

fn script(slot: &str, capture: bool) -> String {
    format!(
        r#"set -eu
refuse() {{ echo "gsi: recovery refused: $*" >&2; exit 1; }}
[ "$(id -u)" = 0 ] || refuse "root adbd required"
[ "$(getprop ro.boot.slot_suffix)" = "_{slot}" ] || refuse "expected slot _{slot}"
state=$(getprop init.svc.oneios_treble)
case "$state" in running|restarting|stopping|stopped) ;; *) refuse "unknown oneios_treble service" ;; esac
case "$(getprop ro.oneios.treble.standalone)" in
    1) ;;
    "")
        # init can start ADB before the on-boot standalone property is published.
        rc=/system/etc/init/oneios-treble.rc
        [ -f "$rc" ] && [ ! -L "$rc" ] &&
            grep -Fxq "service oneios_treble /system/bin/sh /system/bin/oneios-treble-init" "$rc" ||
            refuse "missing OneiOS service definition"
        ;;
    *) refuse "not a standalone GSI" ;;
esac
setprop ctl.stop oneios_treble
echo "gsi: requested oneios_treble stop (previous state $state)"
{STATUS}
{console}
"#,
        console = if capture { PSTORE } else { "" }
    )
}

fn report(bytes: &[u8], path: Option<&Path>) -> Result<()> {
    let marker = b"\n@PSTORE\n";
    let split = bytes.windows(marker.len()).position(|b| b == marker);
    let summary = split.map_or(bytes, |i| &bytes[..=i]);
    ensure!(
        summary.starts_with(b"gsi: requested oneios_treble stop") && summary.ends_with(b"\n"),
        "missing recovery response"
    );
    print!("{}", std::str::from_utf8(summary)?);
    if let Some(i) = split {
        let data = &bytes[i + marker.len()..];
        let path = path.context("unexpected console data")?;
        ensure!(!data.is_empty() && data.len() <= 4194304, "empty or oversized pstore console");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .context("stop requested, use a fresh path for the private pstore console")?;
        file.write_all(data)?;
        println!("gsi: saved {} private pstore bytes to {}", data.len(), path.display());
    }
    Ok(())
}

pub(super) fn recover(serial: Option<&str>, slot: &str, path: Option<&Path>) -> Result<()> {
    let serial = serial
        .map(str::to_owned)
        .or_else(|| std::env::var("ANDROID_SERIAL").ok())
        .filter(|s| !s.trim().is_empty())
        .context("gsi recover requires --serial or ANDROID_SERIAL")?;
    let denied = std::env::var("ONEIOS_ADB_DENY").unwrap_or_default();
    ensure!(!denied.split([',', ' ']).any(|d| d == serial), "serial is in ONEIOS_ADB_DENY");
    ensure!(matches!(slot, "a" | "b"), "choose the expected slot a or b");
    let adb = std::env::var("ADB").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "adb".into());
    eprintln!("gsi: waiting for the named device on ADB, expected slot _{slot}");
    // Keep wait and shell in a single invocation. -T preserves binary console bytes.
    let out = Command::new(adb)
        .args(["-s", &serial, "wait-for-device", "shell", "-T"])
        .arg(script(slot, path.is_some()))
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()?;
    ensure!(out.status.success(), "recovery shell exited with {}", out.status);
    report(&out.stdout, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn guarded_recovery_and_private_console() {
        let root = std::env::temp_dir().join(format!("oneios-recover-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let run = |slot: &str, gsi: &str, state: &str| {
            let mocked = r#"
id() { echo 0; }
getprop() {
    case "$1" in
        ro.boot.slot_suffix) echo "$SLOT" ;;
        init.svc.oneios_treble) echo "$STATE" ;;
        ro.oneios.treble.standalone) echo "$GSI" ;;
        ro.boot.bootreason) echo watchdog ;;
    esac
}
setprop() { echo "$*" >> requests; }
"#;
            let s = script("b", true)
                .replace("/system/etc/init/", "./")
                .replace("/sys/fs/pstore/", "./")
                .replace("/proc/uptime", "uptime");
            Command::new("sh")
                .current_dir(&root)
                .env("SLOT", slot)
                .env("STATE", state)
                .env("GSI", gsi)
                .args(["-c", &format!("{mocked}{s}")])
                .output()
                .unwrap()
        };
        let requests = root.join("requests");
        fs::write(root.join("uptime"), "7.85 15.1\n").unwrap();
        assert!(!run("_a", "1", "running").status.success());
        assert!(!run("_b", "", "running").status.success());
        fs::write(
            root.join("oneios-treble.rc"),
            "service oneios_treble /system/bin/sh /system/bin/oneios-treble-init\n",
        )
        .unwrap();
        assert!(!run("_b", "0", "running").status.success());
        assert!(!run("_b", "", "").status.success());
        assert!(!requests.exists());
        let out = run("_b", "", "running");
        assert!(out.status.success());
        assert!(String::from_utf8(out.stdout).unwrap().contains("uptime_s=7.85 ro.boot.bootreason=watchdog"));
        let data = b"console\r\n\0\xff";
        fs::write(root.join("console-ramoops-0"), data).unwrap();
        let out = run("_b", "1", "running");
        assert!(out.status.success());
        let dest = root.join("private");
        report(&out.stdout, Some(&dest)).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);
        assert_eq!(fs::metadata(&dest).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(report(&out.stdout, Some(&dest)).is_err());
        assert_eq!(fs::read_to_string(requests).unwrap(), "ctl.stop oneios_treble\n".repeat(2));
        fs::remove_dir_all(root).unwrap();
    }
}
