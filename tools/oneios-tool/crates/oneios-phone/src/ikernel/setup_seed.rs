//! Restore only the stock fwprep setup seed in a stopped, prepared root.
use crate::adb::{Adb, STAGE};
use anyhow::{ensure, Result};
use oneios_common::sha256_hex;
use oneios_fwprep::data::repair_setup_seed;
use std::fmt::Write;

const GUARD: &str = r#"
set -eu
umask 077
R=$S/ikernel-root
f=$R/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist
refuse() { echo "setup seed: $*" >&2; exit 1; }
stopped() {
    case "$(getprop init.svc.oneios_treble)" in
        stopped) ;;
        "") [ "$(getprop ro.oneios.treble.standalone)" != 1 ] || refuse "unknown Treble service state" ;;
        *) refuse "stop the GSI service first" ;;
    esac
    if pidof xnuhost ikernel ikernel-gpuhost >/dev/null; then refuse "stop iOS first"; else [ "$?" = 1 ] || exit 1; fi
}
original() {
    [ -f "$f" ] && [ ! -L "$f" ] && [ "$(realpath "$f")" = "$f" ] &&
        [ "$(stat -c "%h:%s" "$f")" = "1:90" ] || refuse "expected a regular sentinel-only setup plist"
}
stopped
original
"#;

fn read_script() -> String {
    format!(
        r#"S={STAGE}
{GUARD}
"$S/runtime/bin/ikernel" --root "$R" --check-root >/dev/null || refuse "unprepared root"
od -An -v -tx1 "$f"
"#
    )
}

fn install_script(before: &[u8], after: &[u8]) -> String {
    // The two small plists never need a world-readable staging file.
    let mut octal = String::new();
    for b in after {
        write!(octal, "\\0{b:03o}").unwrap();
    }
    format!(
        r#"S={STAGE}
{GUARD}
check() {{
    sum=$(sha256sum "$1") || exit 1
    [ "${{sum%% *}}" = "$2" ] || refuse "setup plist changed or verification failed"
}}
check "$f" {old}
backup=$(mktemp -d "$S/setup-seed.XXXXXXXX") || exit 1
tmp=$(mktemp "$f.XXXXXXXX") || exit 1
trap 'rm -f "$tmp"' EXIT
cp -p --preserve=xattr "$f" "$tmp"
printf '%b' '{octal}' > "$tmp"
check "$tmp" {new}
stopped
original
check "$f" {old}
saved="$backup/com.apple.purplebuddy.plist"
ln "$f" "$saved"
echo "setup seed: original saved at $saved"
check "$saved" {old}
mv -f "$tmp" "$f"
check "$f" {new}
echo "setup seed: restored stock fwprep defaults and kept lastPrepareLaunchSentinel"
"#,
        old = sha256_hex(before),
        new = sha256_hex(after)
    )
}

pub(super) fn repair(adb: &Adb) -> Result<()> {
    adb.refuse_in_session()?;
    super::refuse_running(adb)?;
    let dump = adb.root_ok(&read_script(), "checking setup migration")?;
    let raw = dump.split_whitespace().map(|v| u8::from_str_radix(v, 16)).collect::<Result<Vec<_>, _>>()?;
    let repaired = repair_setup_seed(&raw).map_err(|e| anyhow::anyhow!("{e}"))?;
    let out = adb.root_ok(&install_script(&raw, &repaired), "restoring setup defaults")?;
    ensure!(out.contains("setup seed: restored"), "missing setup verification");
    print!("{out}");
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
        process::Command,
    };

    #[test]
    fn setup_seed_checks_stopped_hash_links_and_retains_backup() {
        let dir = std::env::temp_dir().join(format!("oneios-setup-seed-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let f = dir.join("ikernel-root/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist");
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        let old = [1u8; 90];
        let new = b"seed\0\xff";
        let apply = |state: &str| {
            let shell = r#"getprop() { echo "$STATE"; }
pidof() { return 1; }
"#;
            let script = install_script(&old, new).replace(STAGE, dir.to_str().unwrap());
            Command::new("sh").env("STATE", state).args(["-c", &format!("{shell}{script}")]).output().unwrap()
        };
        fs::write(&f, old).unwrap();
        assert!(!apply("running").status.success());
        assert_eq!(fs::read(&f).unwrap(), old);
        fs::write(&f, [2; 90]).unwrap();
        assert!(!apply("stopped").status.success());
        fs::rename(&f, dir.join("other")).unwrap();
        symlink(dir.join("other"), &f).unwrap();
        assert!(!apply("stopped").status.success());
        fs::remove_file(&f).unwrap();
        fs::write(&f, old).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        let out = apply("stopped");
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        let path = text.lines().next().unwrap().strip_prefix("setup seed: original saved at ").unwrap();
        assert_eq!(fs::read(path).unwrap(), old);
        assert_eq!(fs::read(&f).unwrap(), new);
        assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o640);
        assert!(!apply("stopped").status.success());
        fs::remove_dir_all(dir).unwrap();
    }
}
