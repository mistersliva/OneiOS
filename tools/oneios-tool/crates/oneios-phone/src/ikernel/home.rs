//! Locate just the requested icons. Never save the user's layout or reveal adjacent apps.
use crate::adb::{Adb, STAGE};
use anyhow::{ensure, Context, Result};
use oneios_fwprep::plistx::unmarshal;
use std::io::Read;

const MAX: u64 = 4 << 20;

pub(super) fn positions(bytes: &[u8], bundles: &[String]) -> Result<Vec<Vec<String>>> {
    let state = unmarshal(bytes).ok().context("invalid SpringBoard layout")?;
    let state = state.as_dictionary().context("unexpected SpringBoard layout")?;
    let pages = state.get("iconLists").and_then(|v| v.as_array()).context("no saved Home Screen pages")?;
    let mut positions = vec![Vec::new(); bundles.len()];
    let dock = state.get("buttonBar").and_then(|v| v.as_array()).map(|a| (format!("dock count={}", a.len()), a));
    for (origin, entries) in dock
        .into_iter()
        .chain(pages.iter().enumerate().filter_map(|(i, p)| p.as_array().map(|a| (format!("page={}", i + 1), a))))
    {
        let mut has_widgets = false;
        for (i, item) in entries.iter().enumerate() {
            if let Some(name) = item.as_string() {
                for (id, matches) in bundles.iter().zip(&mut positions) {
                    if name == id {
                        let suffix = if has_widgets { " mixed-layout" } else { "" };
                        matches.push(format!("{origin} entry={}{suffix}", i + 1));
                    }
                }
            } else if let Some(dict) = item.as_dictionary() {
                if let Some(children) = dict.get("iconLists").and_then(|v| v.as_array()) {
                    for (j, page) in children.iter().enumerate() {
                        let Some(items) = page.as_array() else { continue };
                        for (id, matches) in bundles.iter().zip(&mut positions) {
                            if let Some(n) = items.iter().position(|v| v.as_string() == Some(id)) {
                                matches.push(format!(
                                    "{origin} entry={} folder-page={} folder-entry={}",
                                    i + 1,
                                    j + 1,
                                    n + 1
                                ));
                            }
                        }
                    }
                } else {
                    // Stored order does not describe the number of cells used by widgets.
                    has_widgets = true;
                }
            }
        }
    }
    Ok(positions)
}

pub(super) fn run(adb: &Adb, bundles: &[String]) -> Result<()> {
    ensure!(
        (1..=32).contains(&bundles.len())
            && bundles.iter().all(|id| (1..=255).contains(&id.len())
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))),
        "expected 1 to 32 bundle IDs"
    );
    let path = format!("{STAGE}/ikernel-root/private/var/mobile/Library/SpringBoard/IconState.plist");
    let buf = read_optional(adb, &path)?.context("no readable native Home Screen layout")?;
    for (id, found) in bundles.iter().zip(positions(&buf, bundles)?) {
        if found.is_empty() {
            println!("{id} no saved placement");
        }
        for slot in found {
            println!("{id} {slot}");
        }
    }
    Ok(())
}

/// Only fixed or validated stage paths. Keep private layouts in memory.
pub(super) fn read_optional(adb: &Adb, path: &str) -> Result<Option<Vec<u8>>> {
    ensure!(
        path.starts_with(&format!("{STAGE}/"))
            && path.split('/').skip(1).all(|part| !matches!(part, "" | "." | "..")
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))),
        "invalid stage path"
    );
    let command = format!(
        r#"set -e
f={path}
if [ ! -e "$f" ] && [ ! -L "$f" ]; then echo @missing; exit 0; fi
[ -f "$f" ] && [ ! -L "$f" ] && [ "$(realpath "$f")" = "$f" ] || exit 1
exec 3<"$f"
[ "$(readlink /proc/$$/fd/3)" = "$f" ] || exit 1
head -c {} <&3"#,
        MAX + 1
    );
    let mut child = adb.exec_out(&adb.root_cmd(&command))?;
    let mut buf = Vec::new();
    let n = child.stdout.take().context("missing adb output")?.take(MAX + 1).read_to_end(&mut buf);
    let status = child.wait()?;
    ensure!(status.success() && (1..=MAX).contains(&(n? as u64)), "unreadable or oversized native plist");
    Ok((buf != b"@missing\n").then_some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_only_requested_dock_page_and_folder_entries() {
        let bytes = br#"<plist version="1.0"><dict>
        <key>buttonBar</key><array><string>private</string><string>app</string></array>
        <key>iconLists</key><array><array><dict><key>displayName</key><string>secret</string>
        <key>iconLists</key><array><array><string>app</string></array></array></dict>
        <dict><key>widgetKind</key><string>private</string></dict><string>app</string>
        </array></array></dict></plist>"#;
        let targets = ["app".to_owned(), "ap".to_owned(), "secret".to_owned()];
        let found = positions(bytes, &targets).unwrap();
        assert_eq!(
            found[0],
            ["dock count=2 entry=2", "page=1 entry=1 folder-page=1 folder-entry=1", "page=1 entry=3 mixed-layout"]
        );
        assert!(found[1].is_empty() && found[2].is_empty());
        assert!(positions(b"invalid", &targets).is_err());
        let binary = oneios_fwprep::plistx::marshal_binary(&unmarshal(bytes).unwrap()).unwrap();
        assert_eq!(positions(&binary, &targets).unwrap(), found);
    }
}
