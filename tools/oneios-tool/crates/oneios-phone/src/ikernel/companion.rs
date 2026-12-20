//! Check and place the native companion icon independently of firmware updates.
use super::{home, pin_bundle_in_icon_state, sha256_file_local, ONEIOS_APP_BUNDLE_ID as ID};
use crate::adb::{Adb, STAGE};
use anyhow::{bail, ensure, Context, Result};
use oneios_common::sha256_hex;
use oneios_fwprep::plistx::{str_field, unmarshal};
use oneios_package::pack;
use std::{fmt::Write, path::Path};

const BOARD: &str = "ikernel-root/private/var/mobile/Library/SpringBoard";
const LAYOUTS: [&str; 2] = ["IconState.plist", "DesiredIconState.plist"];
const USER: &str = "ikernel-root/private/var/containers/Bundle/Application";
const META: &str = ".com.apple.mobile_container_manager.metadata.plist";
const BACKUP_PREFIX: &str = "companion-home.";

fn backup_name(name: &str) -> bool {
    name.strip_prefix(BACKUP_PREFIX).is_some_and(|v| v.len() == 8 && v.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn check_id(raw: &[u8]) -> Result<()> {
    let info = unmarshal(raw).ok().context("invalid OneiOS.app Info.plist")?;
    ensure!(
        str_field(&info, "CFBundleIdentifier") == ID
            && str_field(&info, "CFBundleExecutable") == "OneiOS"
            && str_field(&info, "CFBundlePackageType") == "APPL",
        "unexpected OneiOS.app identity"
    );
    Ok(())
}

fn check_container(raw: &[u8], uuid: &str) -> Result<()> {
    let meta = unmarshal(raw).ok().context("invalid container metadata")?;
    ensure!(
        str_field(&meta, "MCMMetadataIdentifier") == ID
            && str_field(&meta, "MCMMetadataUUID").eq_ignore_ascii_case(uuid)
            && meta.as_dictionary().and_then(|d| d.get("MCMMetadataContentClass")).and_then(|x| x.as_signed_integer())
                == Some(1),
        "OneiOS.app container metadata mismatch"
    );
    Ok(())
}

// Only the requested app in each UUID folder. A data-only container can
// outlive an app and is deliberately not counted as an installed bundle.
fn inventory(adb: &Adb) -> Result<(bool, usize)> {
    let out = adb.root_ok(
        &format!(
            r#"set -eu
S={STAGE}
R="$S/ikernel-root"
[ -d "$R" ] && [ "$(realpath "$R")" = "$R" ] || exit 1
inspect() {{
    [ -e "$1" ] || [ -L "$1" ] || return 0
    [ -d "$1" ] && [ "$(realpath "$1")" = "$1" ] || exit 1
    f="$1/OneiOS"
    [ -f "$f" ] && [ ! -L "$f" ] && [ -x "$f" ] || exit 1
    sum=$(sha256sum "$f") || exit 1
    echo "$2 ${{sum%% *}}"
}}
inspect "$R/Applications/OneiOS.app" system
for a in "$S/{USER}"/*/OneiOS.app; do
    d=${{a%/*}}
    inspect "$a" "${{d##*/}}"
done
echo @end"#
        ),
        "checking companion bundles",
    )?;
    ensure!(out.lines().last() == Some("@end"), "incomplete companion inventory");
    let mut system = false;
    let mut users = 0;
    for row in out.lines().take_while(|l| *l != "@end") {
        let (key, sha) = row.split_once(' ').context("invalid companion inventory")?;
        ensure!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()), "invalid companion digest");
        let base = if key == "system" {
            system = true;
            format!("{STAGE}/ikernel-root/Applications")
        } else {
            ensure!(
                key.len() == 36
                    && key.bytes().enumerate().all(|(n, b)| if matches!(n, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }),
                "unexpected companion container"
            );
            let base = format!("{STAGE}/{USER}/{key}");
            check_container(
                &home::read_optional(adb, &format!("{base}/{META}"))?.context("missing container metadata")?,
                key,
            )?;
            users += 1;
            base
        };
        check_id(
            &home::read_optional(adb, &format!("{base}/OneiOS.app/Info.plist"))?
                .context("missing OneiOS.app Info.plist")?,
        )?;
        println!("{} bundle {ID} sha256={sha}", if key == "system" { "system" } else { "user container" });
    }
    println!("OneiOS.app system={system} user-containers={users} registration=unverified");
    Ok((system, users))
}

fn app_guard(guest: &Path) -> Result<String> {
    pack::check_ikernel_guest_destination(guest).map_err(|e| match e {
        pack::Stop::Failed(s) | pack::Stop::Refused(s) => anyhow::anyhow!(s),
    })?;
    let mut script = String::new();
    for (name, _) in pack::IKERNEL_APP_FILES {
        let rel = pack::ikernel_guest_destination(name);
        let hash = sha256_file_local(&guest.join(rel))?;
        writeln!(script, "check \"$S/ikernel-root/{rel}\" {hash}").unwrap();
    }
    Ok(script)
}

struct Edit {
    name: &'static str,
    before: Vec<u8>,
    after: Vec<u8>,
}

fn edit(name: &'static str, before: Vec<u8>, restore: Option<Vec<u8>>) -> Result<Option<Edit>> {
    let after = if let Some(saved) = restore {
        let expected = pin_bundle_in_icon_state(&saved, ID)?;
        ensure!(expected != saved && expected == before, "{name} changed since pin, refusing to overwrite it");
        saved
    } else {
        let updated = pin_bundle_in_icon_state(&before, ID)?;
        if updated == before {
            return Ok(None);
        }
        updated
    };
    Ok(Some(Edit { name, before, after }))
}

const GUARD: &str = r#"
set -eu
umask 077
refuse() { echo "companion: $*" >&2; exit 1; }
stopped() {
    case "$(getprop init.svc.oneios_treble)" in
        stopped) ;;
        "") [ "$(getprop ro.oneios.treble.standalone)" != 1 ] || refuse "unknown Treble service state" ;;
        *) refuse "stop the GSI service first" ;;
    esac
    if pidof xnuhost ikernel ikernel-ref ikernel-gpuhost >/dev/null; then refuse "stop iOS first"; else [ "$?" = 1 ] || exit 1; fi
}
check() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(realpath "$1")" = "$1" ] || refuse "unexpected file $1"
    sum=$(sha256sum "$1") || exit 1
    [ "${sum%% *}" = "$2" ] || refuse "changed or mismatched $1"
}
stopped
"#;

fn script(edits: &[Edit], guard: &str) -> String {
    let mut verify = String::from("stopped\n");
    verify += guard;
    let mut prepare = String::new();
    let mut commit = String::new();
    for edit in edits {
        let name = edit.name;
        let old = sha256_hex(&edit.before);
        let new = sha256_hex(&edit.after);
        writeln!(
            verify,
            r#"check "$D/{name}" {old}
[ "$(stat -c %h "$D/{name}")" = 1 ] || refuse "unexpected link count""#
        )
        .unwrap();
        writeln!(
            prepare,
            r#"cp -p --preserve=xattr "$D/{name}" "$B/{name}"
check "$B/{name}" {old}
cp -p --preserve=xattr "$D/{name}" "$B/{name}.new"
: > "$B/{name}.new""#
        )
        .unwrap();
        // Stream only via the root shell's stdin. No shared or host layout files.
        for chunk in edit.after.chunks(1024) {
            prepare += "printf '%b' '";
            for b in chunk {
                write!(prepare, "\\0{b:03o}").unwrap();
            }
            writeln!(prepare, "' >> \"$B/{name}.new\"").unwrap();
        }
        writeln!(prepare, "check \"$B/{name}.new\" {new}").unwrap();
        writeln!(
            commit,
            r#"mv -f "$B/{name}.new" "$D/{name}"
check "$D/{name}" {new}
echo "updated {name}""#
        )
        .unwrap();
    }
    format!(
        r#"S={STAGE}
D="$S/{BOARD}"
{GUARD}
{verify}
B=$(mktemp -d "$S/{BACKUP_PREFIX}XXXXXXXX") || exit 1
echo "backup=${{B##*/}}"
{prepare}
{verify}
{commit}
echo @done
"#
    )
}

pub(super) fn run(adb: &Adb, pin: Option<&Path>, restore: Option<&str>) -> Result<()> {
    let modifying = pin.is_some() || restore.is_some();
    if let Some(name) = restore {
        ensure!(backup_name(name), "invalid companion backup name");
    }
    if modifying {
        adb.refuse_in_session()?;
        super::refuse_running(adb)?;
    }
    let (system, users) = inventory(adb)?;
    let guard = if let Some(guest) = pin {
        ensure!(system && users == 0, "pin requires exactly the installed OneiOS system companion");
        app_guard(guest)?
    } else {
        String::new()
    };
    let mut edits = Vec::new();
    for name in LAYOUTS {
        let saved = if let Some(backup) = restore {
            let Some(bytes) = home::read_optional(adb, &format!("{STAGE}/{backup}/{name}"))? else { continue };
            Some(bytes)
        } else {
            None
        };
        let Some(raw) = home::read_optional(adb, &format!("{STAGE}/{BOARD}/{name}"))? else {
            ensure!(saved.is_none() && (pin.is_none() || name != LAYOUTS[0]), "missing {name}");
            println!("{name} absent");
            continue;
        };
        let slots = home::positions(&raw, &[ID.to_owned()])?.remove(0);
        println!("{name} {}", if slots.is_empty() { "no saved placement".into() } else { slots.join(", ") });
        if modifying {
            if let Some(change) = edit(name, raw, saved)? {
                edits.push(change);
            } else if slots.is_empty() && name == LAYOUTS[0] {
                bail!("no compatible saved Home Screen page");
            }
        }
    }
    if !modifying {
        return Ok(());
    }
    if edits.is_empty() {
        ensure!(restore.is_none(), "no layout in that backup");
        println!("OneiOS is already placed");
        return Ok(());
    }
    let r = adb.root(&script(&edits, &guard))?;
    print!("{}", r.out);
    ensure!(r.ok() && r.out.lines().last() == Some("@done"), "companion layout update failed: {}", r.err);
    for change in edits {
        let positions = home::positions(&change.after, &[ID.to_owned()])?.remove(0);
        println!(
            "{} {}",
            change.name,
            if positions.is_empty() { "original restored".into() } else { positions.join(", ") }
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oneios_fwprep::plistx::{dict, int, marshal_binary, marshal_xml, s, strs};

    fn layout() -> Vec<u8> {
        let mut pages = strs(&[]);
        pages.as_array_mut().unwrap().push(strs(&["existing"]));
        marshal_binary(&dict([("buttonBar", strs(&["dock"])), ("iconLists", pages)])).unwrap()
    }

    #[test]
    fn require_exact_companion_and_container_identity() {
        let uuid = "01234567-89AB-CDEF-0123-456789ABCDEF";
        let meta = |id, kind| {
            marshal_binary(&dict([
                ("MCMMetadataIdentifier", s(id)),
                ("MCMMetadataUUID", s(uuid)),
                ("MCMMetadataContentClass", int(kind)),
            ]))
            .unwrap()
        };
        check_container(&meta(ID, 1), &uuid.to_lowercase()).unwrap();
        assert!(check_container(&meta(ID, 2), uuid).is_err());
        assert!(check_container(&meta("other", 1), uuid).is_err());
        assert!(check_container(&meta(ID, 1), "other").is_err());
        let info = |name| {
            marshal_xml(&dict([
                ("CFBundleIdentifier", s(ID)),
                ("CFBundleExecutable", s(name)),
                ("CFBundlePackageType", s("APPL")),
            ]))
            .unwrap()
        };
        check_id(&info("OneiOS")).unwrap();
        assert!(check_id(&info("other")).is_err());
        assert!(!backup_name("companion-home.1234/../"));
        assert!(!backup_name("companion-home.123456789"));
    }

    #[test]
    fn only_a_new_page_and_exact_rollback() {
        let before = layout();
        let change = edit(LAYOUTS[0], before.clone(), None).unwrap().unwrap();
        let after = change.after;
        let places = home::positions(&after, &["dock".to_owned(), "existing".to_owned(), ID.to_owned()]).unwrap();
        assert_eq!(places[0], ["dock count=1 entry=1"]);
        assert_eq!(places[1], ["page=1 entry=1"]);
        assert_eq!(places[2], ["page=2 entry=1"]);
        assert!(edit(LAYOUTS[0], after.clone(), None).unwrap().is_none());
        let later = pin_bundle_in_icon_state(&after, "another").unwrap();
        assert!(edit(LAYOUTS[0], later, Some(before.clone())).is_err());
        assert_eq!(edit(LAYOUTS[0], after, Some(before.clone())).unwrap().unwrap().after, before);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shell_guards_both_layouts_before_writing_and_preserves_metadata() {
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
            process::Command,
        };
        let stage = std::env::temp_dir().join(format!("oneios-companion-{}", std::process::id()));
        fs::create_dir(&stage).unwrap();
        let dir = stage.join(BOARD);
        fs::create_dir_all(&dir).unwrap();
        let changes: Vec<_> = LAYOUTS.iter().map(|name| edit(name, layout(), None).unwrap().unwrap()).collect();
        let apply = |state: &str, guard: &str, items: &[Edit]| {
            let shell = "getprop() { echo \"$STATE\"; }\npidof() { return 1; }\n";
            let cmd = script(items, guard).replace(STAGE, stage.to_str().unwrap());
            Command::new("sh").env("STATE", state).args(["-c", &format!("{shell}{cmd}")]).output().unwrap()
        };
        let first = dir.join(LAYOUTS[0]);
        let second = dir.join(LAYOUTS[1]);
        fs::write(&first, layout()).unwrap();
        fs::set_permissions(&first, fs::Permissions::from_mode(0o640)).unwrap();
        symlink(&first, &second).unwrap();
        assert!(!apply("stopped", "", &changes).status.success());
        fs::remove_file(&second).unwrap();
        fs::write(&second, b"changed").unwrap();
        assert!(!apply("stopped", "", &changes).status.success());
        fs::write(&second, layout()).unwrap();
        assert!(!apply("running", "", &changes).status.success());
        assert!(!apply("stopped", "check \"$D/IconState.plist\" wrong-hash\n", &changes).status.success());
        assert_eq!(fs::read(&first).unwrap(), layout());
        let result = apply("stopped", "", &changes);
        assert!(result.status.success(), "{result:?}");
        let stdout = String::from_utf8(result.stdout).unwrap();
        let token = stdout.lines().next().unwrap().strip_prefix("backup=").unwrap();
        assert!(backup_name(token));
        let mut restore = vec![];
        for c in changes {
            let raw = fs::read(dir.join(c.name)).unwrap();
            assert_eq!(raw, c.after);
            let backup = fs::read(stage.join(token).join(c.name)).unwrap();
            assert_eq!(backup, c.before);
            restore.push(edit(c.name, raw, Some(backup)).unwrap().unwrap());
        }
        assert_eq!(fs::metadata(&first).unwrap().permissions().mode() & 0o777, 0o640);
        assert!(apply("stopped", "", &restore).status.success());
        assert_eq!(fs::read(&first).unwrap(), layout());
        assert_eq!(fs::read(&second).unwrap(), layout());
        fs::remove_dir_all(stage).unwrap();
    }
}
