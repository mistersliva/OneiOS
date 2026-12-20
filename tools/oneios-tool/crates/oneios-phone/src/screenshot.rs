//! Standard iOS screenshot and single-shutter native capture. Only read newly created payloads.
use crate::adb::{Adb, STAGE};
use crate::session::{inject_script, Gesture, INJECT_PROBE};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DCIM: &str = "/mobile/Media/DCIM";
const PNG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_BYTES: u64 = 32 * 1024 * 1024;

// The switch runs both engines with session-mode=takeover. Only --mode ikernel
// mounts a directory as the guest root. A data.img can still exist from a prior boot.
pub(crate) const SESSION: &str = r#"
live() {
    marker="$s/session/xnuhost.pid"
    [ ! -L "$s" ] && [ ! -L "$s/session" ] && [ ! -L "$marker" ] && [ -f "$marker" ] || return 1
    [ ! -e "$s/session/return.request" ] || return 1
    p=$(cat "$marker") || return 1
    case "$p" in ""|*[!0-9]*) return 1 ;; esac
    cmd=$(tr "\000" " " < "/proc/$p/cmdline") || return 1
    case "${cmd%% *}" in */xnuhost|xnuhost) ;; *) return 1 ;; esac
    case "$cmd " in
        *" --mode ikernel "*) echo "$p ikernel" ;;
        *" --mode takeover "*) echo "$p takeover" ;;
        *) return 1 ;;
    esac
}
"#;

#[derive(Clone, Copy)]
struct Session {
    pid: u32,
    native: bool,
}

impl Session {
    fn current(adb: &Adb) -> Result<Self> {
        let value = adb.root(&format!("s={STAGE}\n{SESSION}\nlive\n"))?;
        let Some((pid, mode @ ("ikernel" | "takeover"))) = value.out.trim().split_once(' ') else {
            bail!("Start an iOS takeover session first.");
        };
        let pid = pid.parse::<u32>()?;
        ensure!(value.ok() && pid > 0, "No active guest.");
        Ok(Self { pid, native: mode == "ikernel" })
    }

    fn guard(self) -> String {
        let mode = if self.native { "ikernel" } else { "takeover" };
        format!("s={STAGE}\n{SESSION}\npid={}\nengine={mode}\n[ \"$(live)\" = \"$pid $engine\" ] || exit 2\n", self.pid)
    }
}

fn apple_folder(s: &str) -> bool {
    s.len() == 8 && s.ends_with("APPLE") && s.as_bytes()[0] != b'0' && s.as_bytes()[..3].iter().all(u8::is_ascii_digit)
}

fn screenshot_name(s: &str) -> bool {
    s.len() == 12 && s.starts_with("IMG_") && s.ends_with(".PNG") && s.as_bytes()[4..8].iter().all(u8::is_ascii_digit)
}

fn listing(adb: &Adb, path: &str) -> Result<String> {
    let script = format!(
        "{STAGE}/runtime/bin/oneios-tool image apfs-ls --apfs own --volume Data --newest {STAGE}/data/data.img {path}\n"
    );
    adb.root_ok(&script, "checking the guest screenshot directory")
}

// Reject links at each component and stay in this directory for both listing
// and transfer. The listing contains names only, never photo contents.
const NATIVE_DCIM: &str = r#"
cd "$s" || exit 2
for component in ikernel-root private var mobile Media DCIM; do
    [ ! -L "$component" ] && cd -P "$component" || exit 2
done
[ "$(pwd -P)" = "$s/ikernel-root/private/var/mobile/Media/DCIM" ] || exit 2
"#;

const NATIVE_LIST: &str = r#"
for d in [1-9][0-9][0-9]APPLE; do
    [ ! -L "$d" ] || exit 2
    [ -d "$d" ] || continue
    for ext in ${extensions:-PNG}; do
        for f in "$d"/IMG_[0-9][0-9][0-9][0-9]."$ext"; do
            [ ! -L "$f" ] || exit 2
            [ -f "$f" ] && echo "$f"
        done
    done
done
[ "$(live)" = "$pid $engine" ] || exit 2
"#;

fn native_name(name: &str) -> bool {
    name.split_once('/').is_some_and(|(dir, file)| apple_folder(dir) && screenshot_name(file))
}

fn snapshots(adb: &Adb, session: Session) -> Result<BTreeSet<String>> {
    if session.native {
        let result = adb.root(&format!("{}{NATIVE_DCIM}{NATIVE_LIST}", session.guard()))?;
        ensure!(result.ok(), "Could not check the active iKernel guest's DCIM directory.");
        ensure!(result.out.lines().all(native_name), "Unexpected native screenshot name.");
        return Ok(result.out.lines().map(str::to_owned).collect());
    }
    let mut result = BTreeSet::new();
    for dir in listing(adb, DCIM)?.lines().filter_map(|line| line.split_whitespace().last()).filter(|s| apple_folder(s))
    {
        let path = format!("{DCIM}/{dir}");
        for name in listing(adb, &path)?
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .filter(|s| screenshot_name(s))
        {
            result.insert(format!("{path}/{name}"));
        }
    }
    Ok(result)
}

fn select_new<'a>(before: &'a BTreeSet<String>, after: &'a BTreeSet<String>) -> Result<&'a str> {
    let mut diff = after.difference(before);
    let Some(shot) = diff.next() else {
        bail!("No new screenshot was saved. Use iOS Settings > General > Screen Capture: disable Full-Screen Previews and select SDR, then retry.")
    };
    if diff.next().is_some() {
        bail!("More than one new PNG appeared; no photo was copied.");
    }
    Ok(shot)
}

fn guest_ready(session: Session) -> String {
    format!(
        "{}{}",
        session.guard(),
        r#"
set -e
awk -v pid="$pid" -v engine="$engine" '
    /xnuhost: session ABI / {
        active=($0 ~ /xnuhost: session ABI 1, mode takeover, pid / && $NF == pid)
        takeover=ready=on=0
    }
    active && /session: Android takeover/ { takeover=1 }
    active && /guest ready: first frame/ { ready=1 }
    active && engine=="ikernel" && /ikernel: panel power / { on=($0~/panel power on,/) }
    active && engine=="takeover" && /brightness: iOS.s display (on|off|aod) / { on=($0~/display on /) }
    END {exit !(active && (engine=="ikernel" || takeover) && ready && on)}
' "$s/session/xnuhost.log" || { echo 'The current guest must be ready and its display fully on in takeover'; exit 2; }
"#
    )
}

fn guest_chord_script(session: Session) -> String {
    format!(
        "{}{}",
        guest_ready(session),
        r#"
pick() {
    found=
    for n in /sys/class/input/event*; do
        [ "$(cat "$n/device/name" 2>/dev/null)" = "$1" ] || continue
        x=/dev/input/${n##*/}
        getevent -lp "$x" 2>/dev/null | grep -qw "$2" || continue
        [ -z "$found" ] || return 1
        found=$x
    done
    [ -n "$found" ] && echo "$found"
}
power=$(pick pmic_pwrkey KEY_POWER)
vol=$(pick gpio-keys KEY_VOLUMEUP)
[ "$(live)" = "$pid $engine" ] || exit 2
release() {
    set +e
    sendevent "$vol" 1 115 0; sendevent "$vol" 0 0 0
    sendevent "$power" 1 116 0; sendevent "$power" 0 0 0
}
trap release EXIT
sendevent "$power" 1 116 1; sendevent "$power" 0 0 0
sendevent "$vol" 1 115 1; sendevent "$vol" 0 0 0
usleep 65000
"#
    )
}

fn native_stream(session: Session, shot: &str) -> Result<String> {
    ensure!(session.native && native_name(shot), "Invalid native screenshot.");
    native_media_stream(session, shot, None)
}

fn native_media_stream(session: Session, shot: &str, shutter: Option<u64>) -> Result<String> {
    ensure!(session.native, "A native iKernel session is required.");
    let (fresh, copy) = if let Some(seconds) = shutter {
        ensure!(seconds > 0 && photo_extension(shot).is_some(), "Invalid native photo.");
        (format!("[ \"$(stat -Lc %Y \"$fd\")\" -ge {seconds} ] || exit 2"), "timeout -k 1 15 cat")
    } else {
        ensure!(native_name(shot), "Invalid native screenshot.");
        (String::new(), "cat")
    };
    let (dir, _) = shot.split_once('/').unwrap();
    // Check the open descriptor itself before sending any bytes. A shell
    // redirection follows links, so checking just the pathname is insufficient.
    Ok(format!(
        r#"exec 2>/dev/null
{guard}{NATIVE_DCIM}
[ ! -L {dir} ] && [ ! -L {shot} ] && [ -f {shot} ] || exit 2
exec 3< {shot} || exit 2
fd=/proc/$$/fd/3
[ "$(readlink "$fd")" = "$(pwd -P)/{shot}" ] && [ -f "$fd" ] && [ "$fd" -nt "$s/session/xnuhost.pid" ] || exit 2
[ "$(stat -Lc %h "$fd")" = 1 ] && [ "$(stat -Lc %s "$fd")" -le {MAX_BYTES} ] || exit 2
{fresh}
stamp=$(stat -Lc %i:%s:%Y:%h "$fd") || exit 2
[ "$(live)" = "$pid $engine" ] && {copy} <&3 &&
    [ "$(stat -Lc %i:%s:%Y:%h "$fd")" = "$stamp" ] &&
    [ "$(readlink "$fd")" = "$(pwd -P)/{shot}" ] &&
    [ "$(live)" = "$pid $engine" ] && echo DONE
"#,
        guard = session.guard()
    ))
}

fn fetch(adb: &Adb, session: Session, shot: &str, out: &Path) -> Result<()> {
    let id = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let tmp = format!("/data/local/tmp/oneios-screenshot-{}-{id}", std::process::id());
    let result = (|| -> Result<()> {
        let stream = if session.native {
            native_stream(session, shot)?
        } else {
            let script = format!(
                "{}umask 077\n{STAGE}/runtime/bin/oneios-tool image apfs-copy --apfs own --volume Data --newest {STAGE}/data/data.img {shot} {tmp}\n",
                session.guard()
            );
            adb.root_ok(&script, "extracting only the new guest screenshot")?;
            format!("{}cat {tmp} && [ \"$(live)\" = \"$pid $engine\" ] && echo DONE", session.guard())
        };
        let bytes = transfer(adb, &stream)?;
        if !complete_png(&bytes) {
            bail!("The new file was not a complete PNG within the screenshot size limit.");
        }
        save_new(out, &bytes)
    })();
    if !session.native {
        let _ = adb.root(&format!("rm -f -- {tmp} {tmp}.part\n"));
    }
    result
}

fn transfer(adb: &Adb, stream: &str) -> Result<Vec<u8>> {
    let mut child = adb.exec_out(&adb.root_cmd(stream))?;
    let mut bytes = Vec::new();
    let max = MAX_BYTES + b"DONE\n".len() as u64;
    let read = child.stdout.take().context("no guest media stream")?.take(max + 1).read_to_end(&mut bytes);
    if read.is_err() || bytes.len() as u64 > max {
        let _ = child.kill();
    }
    let status = child.wait()?;
    read?;
    ensure!(
        status.success() && bytes.len() as u64 <= max && bytes.ends_with(b"DONE\n"),
        "Media stream interrupted or session changed."
    );
    bytes.truncate(bytes.len() - b"DONE\n".len());
    Ok(bytes)
}

fn save_new(out: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .with_context(|| format!("creating {}", out.display()))?;
    if let Err(err) = f.write_all(bytes) {
        drop(f);
        let _ = std::fs::remove_file(out);
        return Err(err.into());
    }
    Ok(())
}

fn complete_png(bytes: &[u8]) -> bool {
    if bytes.len() as u64 > MAX_BYTES || !bytes.starts_with(PNG) {
        return false;
    }
    let mut rest = &bytes[PNG.len()..];
    let mut data = false;
    let mut first = true;
    while rest.len() >= 12 {
        let size = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        if size > rest.len() - 12 {
            return false;
        }
        let (chunk, tail) = rest.split_at(12 + size);
        let mut crc = flate2::Crc::new();
        crc.update(&chunk[4..8 + size]);
        if crc.sum().to_be_bytes() != chunk[8 + size..] {
            return false;
        }
        match &chunk[4..8] {
            b"IHDR" if first && size == 13 => (),
            b"IHDR" => return false,
            _ if first => return false,
            b"IDAT" => data |= size > 0,
            b"IEND" => return size == 0 && data && tail.is_empty(),
            _ => (),
        }
        first = false;
        rest = tail;
    }
    false
}

pub fn run(adb: &Adb, out: &Path) -> Result<()> {
    if out.extension().and_then(|s| s.to_str()) != Some("png") || std::fs::symlink_metadata(out).is_ok() {
        bail!("Choose a new .png output file.");
    }
    adb.need_root()?;
    let session = Session::current(adb)?;
    let before = snapshots(adb, session)?;
    adb.root_ok(&guest_chord_script(session), "taking a normal iOS screenshot in takeover")?;
    allow_photos_save();
    let after = snapshots(adb, session)?;
    let new = select_new(&before, &after)?;
    fetch(adb, session, new, out)?;
    println!("Guest screenshot saved to {}. The original remains in iOS Photos.", out.display());
    Ok(())
}

fn allow_photos_save() {
    // One bounded Photos checkpoint window. No polling and no repeated gesture.
    std::thread::park_timeout(Duration::from_secs(12));
}

fn photo_extension(path: &str) -> Option<&'static str> {
    let (dir, file) = path.split_once('/')?;
    let (stem, ext) = file.split_once('.')?;
    if !apple_folder(dir)
        || stem.len() != 8
        || !stem.starts_with("IMG_")
        || !stem.as_bytes()[4..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    match ext {
        "HEIC" => Some("HEIC"),
        "JPG" | "JPEG" => Some("JPG"),
        _ => None,
    }
}

fn photo_list_script(session: Session) -> Result<String> {
    ensure!(session.native, "Camera photos require an active native iKernel session.");
    Ok(format!("{}{NATIVE_DCIM}extensions=\"HEIC JPG JPEG\"\n{NATIVE_LIST}echo LIST_DONE\n", session.guard()))
}

fn photo_names(adb: &Adb, session: Session) -> Result<BTreeSet<String>> {
    let r = adb.root(&photo_list_script(session)?)?;
    ensure!(r.ok(), "Unable to check the current guest's camera roll.");
    let list = r.out.strip_suffix("LIST_DONE\n").context("Incomplete camera roll listing.")?;
    let mut names = BTreeSet::new();
    for name in list.lines() {
        ensure!(photo_extension(name).is_some() && names.insert(name.to_owned()), "Invalid camera roll listing.");
    }
    Ok(names)
}

fn new_photo<'a>(before: &'a BTreeSet<String>, after: &'a BTreeSet<String>) -> Result<&'a str> {
    ensure!(before.is_subset(after), "The camera roll changed during capture. No file copied.");
    let mut additions = after.difference(before);
    let photo = additions.next().context("No new HEIC or JPEG appeared after the tap.")?;
    ensure!(additions.next().is_none(), "Multiple new photos appeared. No file copied.");
    Ok(photo)
}

fn shutter_script(session: Session, probe: &str, x: f64, y: f64) -> Result<String> {
    ensure!(session.native, "Camera photos require an active native iKernel session.");
    let mut fields = probe.split_whitespace();
    let (Some(dev), Some(mx), Some(my), None) = (fields.next(), fields.next(), fields.next(), fields.next()) else {
        bail!("Missing or ambiguous touchscreen.");
    };
    let (mx, my) = (mx.parse::<i32>()?, my.parse::<i32>()?);
    ensure!(
        dev.strip_prefix("/dev/input/event").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            && mx > 0
            && my > 0,
        "Invalid touchscreen."
    );
    let tap = inject_script(&Gesture::Tap { x, y }, dev, mx, my)?;
    Ok(format!(
        r#"{ready}
[ ! -L "{dev}" ] && [ -c "{dev}" ] || exit 2
[ "$(live)" = "$pid $engine" ] || exit 2
shutter=$(date +%s) || exit 2
{tap}
[ "$(live)" = "$pid $engine" ] || exit 2
echo "SHUTTER $shutter"
"#,
        ready = guest_ready(session)
    ))
}

fn photo_path(base: &Path, extension: &str) -> Result<PathBuf> {
    ensure!(base.file_name().is_some(), "Choose a new local output base.");
    for directory in base.ancestors().skip(1).filter(|d| !d.as_os_str().is_empty()) {
        ensure!(std::fs::symlink_metadata(directory)?.is_dir(), "Use an existing output directory without links.");
    }
    let mut out = base.as_os_str().to_owned();
    out.push(".");
    out.push(extension);
    let out = PathBuf::from(out);
    match std::fs::symlink_metadata(&out) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(out),
        Err(e) => Err(e.into()),
        Ok(_) => bail!("Choose a new output base. An output already exists."),
    }
}

// Check JPEG marker lengths through the scan header and require an end marker.
fn jpeg_container(bytes: &[u8]) -> bool {
    let Some(mut rest) = bytes.strip_prefix(&[0xff, 0xd8]).and_then(|b| b.strip_suffix(&[0xff, 0xd9])) else {
        return false;
    };
    let mut frame = false;
    while let [0xff, marker, hi, lo, ..] = rest {
        let size = usize::from(u16::from_be_bytes([*hi, *lo]));
        if size < 2 || size > rest.len() - 2 {
            return false;
        }
        match marker {
            0xc0..=0xc3 if size >= 11 => frame = true,
            0xda => return frame && size >= 8 && rest.len() > size + 2,
            _ => {}
        }
        rest = &rest[size + 2..];
    }
    false
}

// Bounded ISO BMFF box walk. Check for a HEIC brand, metadata, and image payload.
fn heic_container(mut rest: &[u8]) -> bool {
    let (mut brand, mut meta, mut data) = (false, false, false);
    while !rest.is_empty() {
        if rest.len() < 8 {
            return false;
        }
        let short_size = u32::from_be_bytes(rest[..4].try_into().unwrap());
        let (size, header) = match short_size {
            0 => (rest.len(), 8),
            1 if rest.len() >= 16 => {
                let Ok(size) = usize::try_from(u64::from_be_bytes(rest[8..16].try_into().unwrap())) else {
                    return false;
                };
                (size, 16)
            }
            n => (n as usize, 8),
        };
        if !(header..=rest.len()).contains(&size) {
            return false;
        }
        let value = &rest[header..size];
        match &rest[4..8] {
            b"ftyp" if !brand && value.len() >= 8 && value.len().is_multiple_of(4) => {
                brand = value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .enumerate()
                    .any(|(i, tag)| i != 1 && matches!(tag, b"heic" | b"heix"));
                if !brand {
                    return false;
                }
            }
            _ if !brand => return false,
            b"ftyp" => return false,
            b"meta" => meta |= value.len() > 4,
            b"mdat" => data |= !value.is_empty(),
            _ => {}
        }
        rest = &rest[size..];
    }
    brand && meta && data
}

/// Send one shutter tap in the active native guest and save only its unambiguous new file.
pub fn camera_photo(adb: &Adb, base: &Path, x: f64, y: f64) -> Result<()> {
    // Fail before the one authorized tap if either possible output path is unsafe.
    photo_path(base, "HEIC")?;
    photo_path(base, "JPG")?;
    adb.need_root()?;
    let session = Session::current(adb)?;
    ensure!(session.native, "Camera photos require an active native iKernel session.");
    let probe = adb.root_ok(&format!("{}{INJECT_PROBE}", session.guard()), "finding the guest touchscreen")?;
    let tap = shutter_script(session, &probe, x, y)?;
    let before = photo_names(adb, session)?;
    let tapped = adb.root_ok(&tap, "tapping the iOS Camera shutter")?;
    let shutter = tapped
        .lines()
        .last()
        .and_then(|s| s.strip_prefix("SHUTTER "))
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&t| t > 0)
        .context("No shutter timestamp from the active guest.")?;
    allow_photos_save();
    let after = photo_names(adb, session)?;
    let path = new_photo(&before, &after)?;
    let bytes = transfer(adb, &native_media_stream(session, path, Some(shutter))?)?;
    let ext = match photo_extension(path) {
        Some("HEIC") if heic_container(&bytes) => "HEIC",
        Some("JPG") if jpeg_container(&bytes) => "JPG",
        _ => bail!("The new photo is incomplete or its file type is inconsistent. No file copied."),
    };
    let out = photo_path(base, ext)?;
    save_new(&out, &bytes)?;
    println!(
        "Private camera photo saved to {} ({} bytes). The original remains in iOS Photos.",
        out.display(),
        bytes.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_new_names_in_numbered_stock_camera_folders() {
        assert!(apple_folder("100APPLE"));
        assert!(screenshot_name("IMG_0012.PNG"));
        for bad in ["../100APPLE", "012APPLE", "100APL", "é0APPLE"] {
            assert!(!apple_folder(bad));
        }
        for bad in ["IMG_1111.JPG", "IMG_0000.PNG;touch", "IMG_É11.PNG", "IMG_11111.PNG"] {
            assert!(!screenshot_name(bad));
        }
        let before = BTreeSet::from(["old".to_owned()]);
        assert!(select_new(&before, &before).is_err());
        assert_eq!(select_new(&before, &BTreeSet::from(["old".into(), "new".into()])).unwrap(), "new");
        assert!(select_new(&before, &BTreeSet::from(["old".into(), "new".into(), "other".into()])).is_err());
    }

    #[test]
    fn only_a_single_new_stock_photo_is_eligible() {
        let old = "100APPLE/IMG_9999.HEIC";
        let jpg = "101APPLE/IMG_0001.JPEG";
        assert_eq!(photo_extension(old), Some("HEIC"));
        assert_eq!(photo_extension(jpg), Some("JPG"));
        assert_eq!(photo_extension("101APPLE/IMG_0001.JPG"), Some("JPG"));
        for bad in [
            "../IMG_1234.HEIC",
            "100APPLE/../IMG_0001.JPG",
            "100APPLE/IMG_0001.HEIC.bak",
            "100APPLE/IMG_123M.JPG",
            "100APPLE/IMG_1234.PNG",
            "100APPLE/IMG_1234.JPG;cat",
        ] {
            assert!(photo_extension(bad).is_none());
        }
        let before = BTreeSet::from([old.to_owned()]);
        let mut after = before.clone();
        assert!(new_photo(&before, &after).is_err());
        after.insert(jpg.into());
        assert_eq!(new_photo(&before, &after).unwrap(), jpg);
        after.insert("101APPLE/IMG_0002.JPG".into());
        assert!(new_photo(&before, &after).is_err());
        after.remove(old);
        after.remove(jpg);
        assert!(new_photo(&before, &after).is_err());
    }

    #[test]
    fn camera_shutter_requires_one_touchscreen_one_native_guest_and_one_tap() {
        let native = Session { pid: 42, native: true };
        let hosted = Session { native: false, ..native };
        let panel = "/dev/input/event7 4095 4095\n";
        let script = shutter_script(native, panel, 50., 82.5).unwrap();
        assert_eq!(script.matches("print -nu3 ").count(), 2);
        assert_eq!(script.matches("injected 2 frames").count(), 1);
        assert!(script.contains("guest ready: first frame"));
        assert!(script.contains("SHUTTER $shutter"));
        assert!(!script.contains("sendevent"));
        assert!(shutter_script(hosted, panel, 50., 50.).is_err());
        assert!(photo_list_script(hosted).is_err());
        assert!(shutter_script(native, panel, f64::NAN, 50.).is_err());
        assert!(shutter_script(native, panel, 50., 101.).is_err());
        for bad in ["", "/dev/input/event7 -1 50", "/dev/input/event7;id 50 50", "/dev/input/event7 50 50 1"] {
            assert!(shutter_script(native, bad, 50., 50.).is_err());
        }
    }

    #[test]
    fn camera_containers_require_frame_data_and_complete_lengths() {
        let jpeg = [
            0xff, 0xd8, 0xff, 0xc0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0, 1, 0xff,
            0xd9,
        ];
        assert!(jpeg_container(&jpeg));
        assert!(!heic_container(&jpeg));
        assert!(!jpeg_container(&[0xff, 0xd8, 0xff, 0xd9]));
        for cut in 0..jpeg.len() {
            assert!(!jpeg_container(&jpeg[..cut]));
        }
        fn iso(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            [&(8 + payload.len() as u32).to_be_bytes()[..], tag, payload].concat()
        }
        let mut heic =
            [iso(b"ftyp", b"mif1\0\0\0\0heic"), iso(b"meta", b"\0\0\0\0meta"), iso(b"mdat", b"frame")].concat();
        assert!(heic_container(&heic));
        assert!(!jpeg_container(&heic));
        for cut in 0..heic.len() {
            assert!(!heic_container(&heic[..cut]));
        }
        heic[16..20].copy_from_slice(b"avif");
        assert!(!heic_container(&heic));
        heic[16..20].copy_from_slice(b"heix");
        assert!(heic_container(&heic));
        heic[20..24].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(!heic_container(&heic));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn photo_stream_rejects_stale_links_and_interrupted_sessions_and_saves_privately() {
        use std::fs::{self, File};
        use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
        use std::process::Command;

        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let path = std::env::temp_dir().join(format!("oneios-photo-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let temp = Temp(path.canonicalize().unwrap());
        let root = &temp.0;
        let dcim = root.join("ikernel-root/private/var/mobile/Media/DCIM");
        fs::create_dir_all(dcim.join("100APPLE")).unwrap();
        fs::create_dir_all(root.join("session")).unwrap();
        fs::create_dir_all(root.join("proc/42")).unwrap();
        fs::write(root.join("proc/42/cmdline"), b"/runtime/xnuhost\0--mode\0ikernel\0").unwrap();
        let mut pid = File::create(root.join("session/xnuhost.pid")).unwrap();
        pid.write_all(b"42\n").unwrap();
        pid.set_modified(UNIX_EPOCH + Duration::from_secs(100)).unwrap();
        let run = |script: &str| {
            let script = script.replace(STAGE, "$TEST_ROOT").replace("/proc/$p/cmdline", "$s/proc/$p/cmdline");
            Command::new("sh").args(["-c", &script]).env("TEST_ROOT", root).output().unwrap()
        };
        let session = Session { native: true, pid: 42 };
        let name = "100APPLE/IMG_1234.HEIC";
        let list = photo_list_script(session).unwrap();
        let stream = native_media_stream(session, name, Some(300)).unwrap();
        assert!(!stream.contains(['\'', '\0']));
        assert_eq!(run(&list).stdout, b"LIST_DONE\n");
        let shot = dcim.join(name);
        let mut file = File::create(&shot).unwrap();
        file.write_all(b"picture").unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(200)).unwrap();
        assert!(run(&stream).stdout.is_empty());
        file.set_modified(UNIX_EPOCH + Duration::from_secs(400)).unwrap();
        assert_eq!(run(&list).stdout, b"100APPLE/IMG_1234.HEIC\nLIST_DONE\n");
        assert_eq!(run(&stream).stdout, b"pictureDONE\n");
        let link = root.join("other");
        fs::hard_link(&shot, &link).unwrap();
        assert!(run(&stream).stdout.is_empty());
        fs::remove_file(&link).unwrap();
        let interrupted = run(&stream.replace("cat <&3", "cat <&3 && echo 99 > \"$s/session/xnuhost.pid\""));
        assert!(!interrupted.status.success());
        assert_eq!(interrupted.stdout, b"picture");
        assert!(run(&stream).stdout.is_empty());
        let base = root.join("new");
        let out = photo_path(&base, "JPG").unwrap();
        save_new(&out, b"original").unwrap();
        assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(photo_path(&base, "JPG").is_err());
        assert!(save_new(&out, b"changed").is_err());
        assert_eq!(fs::read(&out).unwrap(), b"original");
        symlink(root, &link).unwrap();
        assert!(photo_path(&link.join("target"), "HEIC").is_err());
        symlink(&out, root.join("new.HEIC")).unwrap();
        assert!(photo_path(&base, "HEIC").is_err());
    }

    #[test]
    fn screenshot_uses_session_readiness_without_a_temperature_cutoff() {
        for native in [true, false] {
            let script = guest_chord_script(Session { pid: 42, native });
            assert!(script.contains("ready && on"));
            assert!(!script.contains("/sys/class/power_supply"));
            assert!(!script.contains("/sys/class/thermal"));
        }
    }

    #[test]
    fn chord_guards_takeover_and_cannot_send_the_return_key_pair() {
        let script = guest_chord_script(Session { pid: 42, native: false });
        assert!(script.contains("session: Android takeover"));
        assert!(script.contains("guest ready: first frame"));
        assert!(script.contains("trap release EXIT"));
        assert!(!script.contains("1 114"));
        assert!(script.contains("sendevent \"$vol\" 1 115 1"));
    }

    #[test]
    fn incomplete_or_corrupt_png_does_not_reach_the_output() {
        let mut png = PNG.to_vec();
        for (kind, payload) in [
            (b"IHDR", &b"\0\0\0\x01\0\0\0\x01\x08\x00\0\0\0"[..]),
            (b"IDAT", &b"\x78\x9c\x63\x60\x00\x00\x00\x02\x00\x01"[..]),
            (b"IEND", &b""[..]),
        ] {
            let mut crc = flate2::Crc::new();
            crc.update(kind);
            crc.update(payload);
            png.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            png.extend_from_slice(kind);
            png.extend_from_slice(payload);
            png.extend_from_slice(&crc.sum().to_be_bytes());
        }
        assert!(complete_png(&png));
        for cut in 0..png.len() {
            assert!(!complete_png(&png[..cut]));
        }
        png[42] ^= 1;
        assert!(!complete_png(&png));
        png[42] ^= 1;
        png.push(1);
        assert!(!complete_png(&png));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod takeover_tests;
