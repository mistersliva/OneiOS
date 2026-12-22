//! Apply the matching guest side of an installed runtime once, before takeover.
//! Keep signed files and launchd's DNS-SD ownership together. Only touch the
//! known V54 default root or a verified upgrade candidate.

use super::super::{
    airplay_clock_default, camera_lens_map, pin_bundle_in_icon_state, CameraLenses, AIRPLAY_PREFS, CAMERA_PREFS,
    ONEIOS_APP_BUNDLE_ID,
};
use super::{
    check_bundle, optional, regular, sync_native_cellular, upgrade, TREE_24C69_SHA, TREE_24C69_SIZE, TREE_SHA,
};
use anyhow::{ensure, Context, Result};
use oneios_fwprep::{camera, launchd};
use oneios_package::pack;
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const STAMP: &str = "System/Library/Caches/idroid/oneios-guest.sha256";
pub(super) const TREE: &str = "System/Library/Caches/idroid/DeviceTree";
const LAUNCHD: &str = "System/Library/xpc/launchd.plist";
const STOCK: &str = "System/Library/xpc/launchd.plist.orig";
const DISABLED: &str = "private/var/db/com.apple.xpc.launchd/disabled.plist";
const CAM: &str = "System/Library/PrivateFrameworks/CMCapture.framework/V54/AVCaptureSession.plist";
const CAM_ORIG: &str =
    "System/Library/PrivateFrameworks/CMCapture.framework/V54/AVCaptureSession.plist.idroid-original";
const REGISTRY: &str = "System/Library/Caches/idroid/registry.bin";
const ICON_STATES: [&str; 2] = [
    "private/var/mobile/Library/SpringBoard/IconState.plist",
    "private/var/mobile/Library/SpringBoard/DesiredIconState.plist",
];

pub(super) fn v54(stage: &Path, root: &Path) -> Result<bool> {
    let dt = root.join(TREE);
    if optional(&dt)?.is_none() {
        return Ok(false);
    }
    let size = regular(&dt)?;
    if size > 4 * 1024 * 1024 {
        return Ok(false);
    }
    let hash = oneios_common::sha256_file(&dt)?.1;
    if size == 68_474 && hash == TREE_SHA && oneios_fwprep::install::root_build(root).is_ok_and(|b| b == "24B156") {
        return Ok(true);
    }
    if size == TREE_24C69_SIZE
        && hash == TREE_24C69_SHA
        && oneios_fwprep::install::root_build(root).is_ok_and(|b| b == "24C69")
    {
        return Ok(true);
    }
    upgrade::matches_tree(stage, root, size, &hash)
}

pub(super) struct Payload {
    files: Vec<(PathBuf, String, u32)>,
    stamp: String,
    camera_zoom: bool,
    synthesized_sums: bool,
}

/// Compute the `runtime.sha256` manifest text (`<sha256>  <rel>\n`, sorted) for every regular
/// file inside `runtime_dir`. Refuses symlinks at `runtime_dir` or anywhere within it.
pub fn compute_runtime_sha256(runtime_dir: &Path) -> Result<String> {
    let meta = runtime_dir.symlink_metadata().with_context(|| runtime_dir.display().to_string())?;
    ensure!(meta.is_dir(), "expected a runtime directory at {}", runtime_dir.display());
    let canonical = runtime_dir.canonicalize().with_context(|| runtime_dir.display().to_string())?;
    fn walk(top: &Path, rel: &str, out: &mut Vec<String>) -> Result<()> {
        let here = if rel.is_empty() { top.to_path_buf() } else { top.join(rel) };
        for entry in fs::read_dir(&here).with_context(|| here.display().to_string())? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|n| anyhow::anyhow!("{}: non-UTF-8 runtime entry {n:?}", here.display()))?;
            let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let kind = entry.file_type()?;
            ensure!(!kind.is_symlink(), "refusing symlink in staged runtime: {path}");
            if kind.is_dir() {
                walk(top, &path, out)?;
            } else if kind.is_file() {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut rels = Vec::new();
    walk(&canonical, "", &mut rels)?;
    rels.sort();
    ensure!(!rels.is_empty(), "staged runtime directory {} is empty", runtime_dir.display());
    let mut sums = String::new();
    for rel in rels {
        let hash = oneios_common::sha256_file(canonical.join(&rel))?.1;
        sums.push_str(&format!("{hash}  {rel}\n"));
    }
    Ok(sums)
}

/// Compute and atomically write `runtime.sha256` (mode 0600) for `runtime_dir` to `sha_path`.
/// Used by `phone ikernel stage`, `phone gsi stage`, and Treble runtime staging so `prepare-v54`
/// always has a verified manifest beside `runtime/`. Returns the written manifest text.
pub fn write_runtime_sha256(runtime_dir: &Path, sha_path: &Path) -> Result<String> {
    let sums = compute_runtime_sha256(runtime_dir)?;
    let parent = sha_path.parent().context("runtime.sha256 path has no parent")?;
    ensure!(parent.symlink_metadata()?.is_dir(), "expected a directory at {}", parent.display());
    if let Some(m) = optional(sha_path)? {
        ensure!(m.is_file(), "refusing non-regular file at {}", sha_path.display());
    }
    oneios_fwprep::util::write_file_atomic(sha_path, sums.as_bytes()).map_err(|e| anyhow::anyhow!("{e}"))?;
    fs::set_permissions(sha_path, Permissions::from_mode(0o600))?;
    Ok(sums)
}

fn verify_runtime_file(sums: &str, file: &str, path: &Path) -> Result<()> {
    let hash = oneios_common::sha256_file(path)?.1;
    let mut entries = sums.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let digest = fields.next()?;
        (fields.next() == Some(file) && fields.next().is_none()).then_some(digest)
    });
    ensure!(entries.next() == Some(hash.as_str()) && entries.next().is_none(), "unverified runtime file {file}");
    Ok(())
}

impl Payload {
    pub(super) fn load(stage: &Path, config: &str, model: &str, os_build: &str) -> Result<Self> {
        let runtime = stage.join("runtime");
        let bundle = check_bundle(stage)?;
        let camera_zoom = model.starts_with("SM-S948") && os_build == "24B156";
        let mut files = Vec::new();
        let mut camera_zoom_found = false;
        for (rel, mode) in pack::ikernel_guest_files_in(&runtime.join(pack::IKERNEL_GUEST)) {
            if rel == pack::IKERNEL_CAMERA_ZOOM {
                if !camera_zoom {
                    continue;
                }
                camera_zoom_found = true;
            }
            let dest = pack::ikernel_guest_destination(rel);
            files.push((runtime.join(pack::IKERNEL_GUEST).join(rel), dest.to_owned(), mode));
        }
        ensure!(
            !camera_zoom || camera_zoom_found,
            "SM-S948/24B156 camera zoom shim missing. Update the OneiOS runtime"
        );
        for name in ["Info.plist", "reims-graphics", "wire-version-3"] {
            let mode = if name == "reims-graphics" { 0o755 } else { 0o644 };
            files.push((bundle.join(name), format!("System/Library/Extensions/reims-graphics.bundle/{name}"), mode));
        }
        let sums = stage.join("runtime.sha256");
        let (mut stamp, synthesized_sums) = if optional(&sums)?.is_some() {
            regular(&sums)?;
            (oneios_common::sha256_file(sums)?.1, false)
        } else {
            // Treble / GSI staging may omit stage/runtime.sha256; compute a deterministic
            // manifest over the staged runtime directory without modifying the stage.
            let computed = compute_runtime_sha256(&runtime)?;
            (oneios_common::sha256_hex(computed.as_bytes()), true)
        };
        if !super::super::session_flag(config, "ikernel-home-grid", true)? {
            stamp.push_str(":stock-grid");
        }
        for (src, _, _) in &files {
            let size = regular(src).context("incomplete iKernel guest kit. Update the runtime")?;
            ensure!(size > 0 || src.ends_with("wire-version-3"), "empty guest file {}", src.display());
        }
        Ok(Self { files, stamp, camera_zoom, synthesized_sums })
    }

    fn runtime_sums(&self, stage: &Path) -> Result<String> {
        let path = stage.join("runtime.sha256");
        let sums = if optional(&path)?.is_some() {
            regular(&path)?;
            fs::read_to_string(path)?
        } else if self.synthesized_sums {
            compute_runtime_sha256(&stage.join("runtime"))?
        } else {
            regular(&path)?;
            unreachable!()
        };
        ensure!(
            self.stamp.split(':').next() == Some(oneios_common::sha256_hex(sums.as_bytes()).as_str()),
            "runtime changed during iOS preparation. Try again"
        );
        Ok(sums)
    }

    fn has_companion(&self) -> bool {
        self.files.iter().any(|(_, rel, _)| Path::new(rel).starts_with(pack::IKERNEL_APP))
    }

    /// OneOS upgrades always need the bundled app, even from a guest that
    /// predates it. Check the package identities before fetching any firmware.
    pub(super) fn require_companion(&self, stage: &Path) -> Result<()> {
        ensure!(self.has_companion(), "OneiOS.app is missing. Update the OneiOS runtime before upgrading iOS");
        let sums = self.runtime_sums(stage)?;
        let guest = stage.join("runtime").join(pack::IKERNEL_GUEST);
        for (name, _) in pack::IKERNEL_APP_FILES {
            let src = guest.join(name);
            regular(&src).context("incomplete OneiOS.app. Update the OneiOS runtime")?;
            verify_runtime_file(&sums, &format!("{}/{name}", pack::IKERNEL_GUEST), &src)?;
        }
        pack::check_ikernel_guest(&guest).map_err(|e| match e {
            pack::Stop::Failed(s) | pack::Stop::Refused(s) => anyhow::anyhow!(s),
        })
    }

    // Legacy host-assisted upgrades may use an older kit only if there is
    // no installed companion that the new System volume would leave behind.
    pub(super) fn check_upgrade_kit(&self, stage: &Path, old: &Path) -> Result<()> {
        if self.has_companion() || optional(&old.join(pack::IKERNEL_APP))?.is_some() {
            self.require_companion(stage)?;
        }
        Ok(())
    }

    /// install() checked the signed bundle in the private update directory.
    /// Re-read the final System copy against that same manifest before publication.
    pub(super) fn verify_migrated_companion(&self, stage: &Path, old: &Path, root: &Path) -> Result<()> {
        if !self.has_companion() {
            self.check_upgrade_kit(stage, old)?;
            return self.verify_camera_zoom_copy(stage, root);
        }
        let sums = self.runtime_sums(stage)?;
        let app = root.join(pack::IKERNEL_APP);
        upgrade::directory(&app)?;
        ensure!(fs::read_dir(&app)?.count() == pack::IKERNEL_APP_FILES.len(), "unexpected OneiOS.app members");
        for (name, mode) in pack::IKERNEL_APP_FILES {
            let target = root.join(pack::ikernel_guest_destination(name));
            regular(&target).context("incomplete migrated OneiOS.app")?;
            let meta = target.symlink_metadata()?;
            ensure!(meta.nlink() == 1 && meta.mode() & 0o7777 == mode, "unexpected migrated OneiOS.app metadata");
            verify_runtime_file(&sums, &format!("{}/{name}", pack::IKERNEL_GUEST), &target)
                .context("migrated OneiOS.app differs from the verified runtime")?;
        }
        self.verify_camera_zoom_copy(stage, root)
    }

    fn verify_camera_zoom_copy(&self, stage: &Path, root: &Path) -> Result<()> {
        let target = root.join(pack::IKERNEL_CAMERA_ZOOM);
        let Some(installed) = optional(&target)? else {
            ensure!(!self.camera_zoom, "migrated SM-S948 root is missing the Camera zoom shim");
            return Ok(());
        };
        ensure!(self.camera_zoom, "unsupported model's migrated root contains the Camera zoom shim");
        let (source, _, mode) = self
            .files
            .iter()
            .find(|(_, rel, _)| rel == pack::IKERNEL_CAMERA_ZOOM)
            .context("Camera zoom shim absent from prepared V54 payload")?;
        ensure!(
            installed.is_file()
                && installed.len() == regular(source)?
                && installed.permissions().mode() & 0o777 == *mode,
            "migrated Camera zoom shim metadata differs from the verified runtime"
        );
        let sums = self.runtime_sums(stage)?;
        let relative = source.strip_prefix(stage.join("runtime"))?.to_str().context("guest file name")?;
        verify_runtime_file(&sums, relative, &target)?;
        Ok(())
    }

    pub(super) fn current(&self, root: &Path) -> Result<bool> {
        let stamp = root.join(STAMP);
        if optional(&stamp)?.is_none() {
            return Ok(false);
        }
        regular(&stamp)?;
        if fs::read_to_string(stamp)? != self.stamp {
            return Ok(false);
        }
        // A restored System tree can retain the stamp without the companion.
        // Legacy kits have no app members, so leave their manual installs alone.
        for (src, rel, mode) in &self.files {
            if Path::new(rel).starts_with(pack::IKERNEL_APP) || rel == pack::IKERNEL_CAMERA_ZOOM {
                let Some(installed) = optional(&root.join(rel))? else { return Ok(false) };
                if !installed.is_file()
                    || installed.len() != regular(src)?
                    || installed.permissions().mode() & 0o777 != *mode
                    || oneios_common::sha256_file(root.join(rel))?.1 != oneios_common::sha256_file(src)?.1
                {
                    return Ok(false);
                }
            }
        }
        if !self.camera_zoom && optional(&root.join(pack::IKERNEL_CAMERA_ZOOM))?.is_some() {
            return Ok(false);
        }
        Ok(true)
    }

    pub(super) fn install(&self, stage: &Path, root: &Path, config: &str) -> Result<()> {
        ensure!(v54(stage, root)?, "unexpected iKernel DeviceTree");
        if !self.camera_zoom {
            let stale = root.join(pack::IKERNEL_CAMERA_ZOOM);
            if optional(&stale)?.is_some() {
                fs::remove_file(&stale).context("removing unsupported Camera zoom shim")?;
            }
        }
        let base = stage.join(".ikernel-guest-update");
        DirBuilder::new().mode(0o700).create(&base).context("check for an interrupted .ikernel-guest-update")?;
        let cleanup = oneios_common::job::temp(&base);
        let tmp = base.join("new");
        fs::create_dir(&tmp)?;
        let sums = self.runtime_sums(stage)?;
        let mut updates = Vec::new();
        for (source, rel, mode) in &self.files {
            let file = source.strip_prefix(stage.join("runtime"))?.to_str().context("guest file name")?;
            let target = tmp.join(rel);
            fs::create_dir_all(target.parent().unwrap())?;
            fs::copy(source, &target)?;
            verify_runtime_file(&sums, file, &target)?;
            updates.push((rel.as_str(), *mode));
        }
        pack::check_ikernel_guest_destination(&tmp).map_err(|e| match e {
            pack::Stop::Failed(s) | pack::Stop::Refused(s) => anyhow::anyhow!(s),
        })?;
        // Prepare the same stock job migration as sync-v54, without rewriting
        // system-wide preferences or resetting user launchctl overrides.
        for rel in [LAUNCHD, STOCK, DISABLED, CAMERA_PREFS, AIRPLAY_PREFS, REGISTRY] {
            let path = tmp.join(rel);
            fs::create_dir_all(path.parent().unwrap())?;
            if optional(&root.join(rel))?.is_some() {
                regular(&root.join(rel))?;
                fs::copy(root.join(rel), path)?;
            }
        }
        ensure!(tmp.join(LAUNCHD).is_file(), "missing native launchd cache");
        launchd::restore_pruned_jobs(&tmp, sync_native_cellular(config)?).map_err(|e| anyhow::anyhow!("{e}"))?;
        launchd::ensure_own_jobs(&tmp).map_err(|e| anyhow::anyhow!("{e}"))?;
        let grid = tmp.join(pack::IKERNEL_ISLAND);
        let model = if grid.is_file() && super::super::session_flag(config, "ikernel-home-grid", true)? {
            Some(android_model()?)
        } else {
            None
        };
        let job = tmp.join(LAUNCHD);
        let change = super::super::IslandInstall::Home {
            model: model.as_deref(),
            installed: optional(&root.join(pack::IKERNEL_ISLAND))?.is_some(),
        };
        let layout = super::super::configure_island(&fs::read(&job)?, change)?;
        if layout.is_none() || !model.as_deref().is_some_and(super::super::home_grid_model) {
            updates.retain(|(path, _)| *path != pack::IKERNEL_ISLAND);
        }
        if let Some(bytes) = layout {
            fs::write(job, bytes)?;
        }
        launchd::validate_native_dns(&tmp.join(LAUNCHD)).map_err(|e| anyhow::anyhow!("{e}"))?;
        if tmp.join(DISABLED).is_file() {
            updates.push((DISABLED, 0o644));
        }
        let airplay = tmp.join(AIRPLAY_PREFS);
        let prior = if airplay.exists() { Some(fs::read(&airplay)?) } else { None };
        if let Some(bytes) = airplay_clock_default(prior.as_deref()).map_err(|e| anyhow::anyhow!("{e}"))? {
            fs::write(airplay, bytes)?;
            updates.push((AIRPLAY_PREFS, 0o600));
        }
        camera::default_camera_encoding(&tmp).map_err(|e| anyhow::anyhow!("{e}"))?;
        let model = android_model()?;
        if model.starts_with("SM-S948") {
            camera::disable_s26_smart_framing(&tmp).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        updates.push((CAMERA_PREFS, 0o600));
        camera::publish_camera_services(&tmp.join(REGISTRY)).map_err(|e| anyhow::anyhow!("{e}"))?;
        updates.push((REGISTRY, 0o644));
        // A busy or unavailable camera HAL must not block startup or
        // substitute another phone's lenses. Leave its saved profile alone.
        match prepare_camera(stage, root, &tmp, config) {
            Ok(()) => {
                if tmp.join(CAM_ORIG).is_file() {
                    updates.push((CAM_ORIG, 0o644));
                }
                updates.push((CAM, 0o644));
            }
            Err(e) => eprintln!("iKernel: retaining current camera profile ({e})"),
        }
        updates.push((LAUNCHD, 0o644));
        updates.extend(companion_registration(root, &tmp, root, &tmp)?);
        fs::create_dir_all(tmp.join(STAMP).parent().unwrap())?;
        fs::write(tmp.join(STAMP), &self.stamp)?;
        updates.push((STAMP, 0o600));

        oneios_fwprep::data::restore_wallpapers(root)?;
        publish(cleanup, root, &updates)
    }
}

// The system and Data directories are different during a firmware migration.
// Invalidate only on a bundle change. A user can move or hide the app after
// installation, so never pin it again on a later runtime refresh.
fn companion_registration(
    previous: &Path,
    candidate: &Path,
    data: &Path,
    tmp: &Path,
) -> Result<Vec<(&'static str, u32)>> {
    let mut updates = Vec::new();
    if optional(&candidate.join(pack::IKERNEL_APP))?.is_none() {
        return Ok(updates);
    }
    let mut changed = false;
    for (rel, _) in pack::IKERNEL_APP_FILES {
        let path = pack::ikernel_guest_destination(rel);
        let old = previous.join(path);
        let new = candidate.join(path);
        if optional(&old)?.is_none()
            || regular(&old)? != regular(&new)?
            || oneios_common::sha256_file(old)?.1 != oneios_common::sha256_file(new)?.1
        {
            changed = true;
            break;
        }
    }
    if !changed {
        return Ok(updates);
    }
    oneios_fwprep::data::invalidate_app_registration(data)?;
    if optional(&previous.join(pack::IKERNEL_APP).join("OneiOS"))?.is_some() {
        return Ok(updates);
    }
    for rel in ICON_STATES {
        let src = data.join(rel);
        if optional(&src)?.is_none() {
            continue;
        }
        if regular(&src)? > 4 * 1024 * 1024 {
            continue;
        }
        let raw = fs::read(src)?;
        let Ok(pinned) = pin_bundle_in_icon_state(&raw, ONEIOS_APP_BUNDLE_ID) else { continue };
        if pinned != raw {
            let dst = tmp.join(rel);
            fs::create_dir_all(dst.parent().unwrap())?;
            fs::write(dst, pinned)?;
            updates.push((rel, 0o644));
        }
    }
    Ok(updates)
}

/// The candidate's initial Data volume was replaced after guest installation.
/// Only the private migration copy may be changed. The outer preparation
/// guard discards this entire candidate on failure.
pub(super) fn register_migrated_companion(old: &Path, root: &Path, work: &Path) -> Result<()> {
    let updates = companion_registration(old, root, root, &work.join("new"))?;
    publish_files(work, root, &updates, &mut Vec::new())
}

fn publish(cleanup: oneios_common::job::Temp, root: &Path, updates: &[(&str, u32)]) -> Result<()> {
    let base = cleanup.path();
    let mut applied = Vec::new();
    if let Err(error) = publish_files(base, root, updates, &mut applied) {
        for (dst, old) in applied.into_iter().rev() {
            let rollback = if let Some(src) = old { fs::rename(src, dst) } else { fs::remove_file(dst) };
            if let Err(e) = rollback {
                let base = base.to_owned();
                cleanup.keep();
                return Err(error.context(format!("rollback failed ({e}). Saved prior files in {}", base.display())));
            }
        }
        return Err(error);
    }
    Ok(())
}

pub(super) fn android_model() -> Result<String> {
    for prop_name in ["ro.product.model", "ro.product.vendor.model", "ro.product.odm.model", "ro.product.device"] {
        match Command::new("/system/bin/getprop").arg(prop_name).output() {
            Ok(prop) if prop.status.success() => {
                let model = std::str::from_utf8(&prop.stdout)?.trim();
                if !model.is_empty() {
                    return Ok(model.to_owned());
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(model) = std::env::var("ONEIOS_HOST_MODEL") {
                    let trimmed = model.trim();
                    if !trimmed.is_empty() {
                        return Ok(trimmed.to_owned());
                    }
                }
                return Ok("treble-gsi".to_owned());
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok("treble-gsi".to_owned())
}

fn prepare_camera(stage: &Path, root: &Path, tmp: &Path, config: &str) -> Result<()> {
    let product = android_model()?;
    let model = product.as_str();
    let camctl = stage.join("runtime/bin/camctl");
    regular(&camctl)?;
    let inventory = Command::new("/system/bin/toybox")
        .args(["timeout", "-k", "1", "12"])
        .arg(&camctl)
        .args(["--backend", "hal", "inventory"])
        .output()?;
    ensure!(inventory.status.success(), "camera HAL inventory unavailable");
    let mut records = std::str::from_utf8(&inventory.stdout)?.to_owned();
    if super::super::session_flag(config, "ikernel-camera-video-probe", false)? && model.starts_with("SM-S948") {
        let probe = Command::new("/system/bin/toybox")
            .args([
                "sh",
                "-c",
                "if pidof xnuhost ikernel >/dev/null 2>&1; then exit 2; fi; exec timeout -k 1 17 \"$@\"",
                "oneios-camera-probe",
            ])
            .arg(&camctl)
            .args(["--backend", "ndk", "--camera", "wide", "--size", "3840x2160", "--fps", "60", "probe-video"])
            .output()?;
        ensure!(probe.status.success(), "4K60 wide-camera probe unavailable");
        let probe_record = std::str::from_utf8(&probe.stdout)?;
        records = merge_video_probe_record(&records, probe_record, "wide")?;
    }
    let lenses = camera_lens_map(model, CameraLenses::Auto, Some(&records))?;
    let saved = optional(&root.join(CAM_ORIG))?.is_some();
    let source = root.join(if saved { CAM_ORIG } else { CAM });
    regular(&source)?;
    let original = fs::read(source)?;
    let patched = camera::configure_camera_profile(&original, &lenses, model).map_err(|e| anyhow::anyhow!("{e}"))?;
    fs::create_dir_all(tmp.join(CAM).parent().unwrap())?;
    if !saved {
        fs::write(tmp.join(CAM_ORIG), original)?;
    }
    fs::write(tmp.join(CAM), patched)?;
    Ok(())
}

fn merge_video_probe_record(inventory: &str, probe: &str, role: &str) -> Result<String> {
    fn fields(record: &str) -> Result<std::collections::HashMap<&str, &str>> {
        let mut words = record.split_ascii_whitespace();
        ensure!(words.next() == Some("oneios-camera-v1"), "invalid camera probe record");
        let mut fields = std::collections::HashMap::new();
        for word in words {
            let (key, value) = word.split_once('=').context("invalid camera probe field")?;
            ensure!(
                !key.is_empty() && !value.is_empty() && fields.insert(key, value).is_none(),
                "duplicate or empty camera probe field"
            );
        }
        Ok(fields)
    }

    let probe = probe.trim();
    ensure!(!probe.contains('\n'), "camera probe returned multiple records");
    let probed_fields = fields(probe)?;
    ensure!(probed_fields.get("role") == Some(&role), "camera probe returned an unexpected role");
    ensure!(probed_fields.contains_key("measuredVideoModes"), "camera probe omitted measured modes");

    let mut result = String::with_capacity(inventory.len() + probe.len());
    let mut matched = false;
    for line in inventory.lines() {
        let current_fields = fields(line)?;
        if current_fields.get("role") == Some(&role) {
            ensure!(!matched, "HAL inventory contains a duplicate camera role");
            matched = true;
            let mut expected = current_fields.clone();
            let mut actual = probed_fields.clone();
            expected.remove("measuredVideoModes");
            actual.remove("measuredVideoModes");
            ensure!(actual == expected, "camera probe identity differs from HAL inventory");
            let modes = probed_fields["measuredVideoModes"];
            result.push_str(
                line.split_ascii_whitespace()
                    .filter(|word| !word.starts_with("measuredVideoModes="))
                    .collect::<Vec<_>>()
                    .join(" ")
                    .as_str(),
            );
            result.push_str(" measuredVideoModes=");
            result.push_str(modes);
            result.push('\n');
        } else {
            result.push_str(line);
            result.push('\n');
        }
    }
    ensure!(matched, "HAL inventory has no requested camera role");
    Ok(result)
}

// Only constant relative names enter here. Never create through a guest link.
fn parent_dirs(root: &Path, rel: &str) -> Result<()> {
    let mut path = root.to_path_buf();
    for name in Path::new(rel).parent().unwrap().components() {
        path.push(name);
        if let Some(meta) = optional(&path)? {
            ensure!(meta.is_dir(), "expected a directory at {}", path.display());
        } else {
            fs::create_dir(&path)?;
            fs::set_permissions(&path, Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

fn publish_files(
    base: &Path,
    root: &Path,
    updates: &[(&str, u32)],
    applied: &mut Vec<(PathBuf, Option<PathBuf>)>,
) -> Result<()> {
    for &(rel, mode) in updates {
        parent_dirs(root, rel)?;
        let src = base.join("new").join(rel);
        let dst = root.join(rel);
        let old = if optional(&dst)?.is_some() {
            regular(&dst)?;
            let bytes = fs::read(&src)?;
            let preserve_mobile = matches!(rel, CAMERA_PREFS | AIRPLAY_PREFS) || ICON_STATES.contains(&rel);
            if fs::read(&dst)? == bytes && (preserve_mobile || fs::metadata(&dst)?.permissions().mode() & 0o777 == mode)
            {
                continue;
            }
            if preserve_mobile {
                // Preserve mobile ownership and Darwin uid/mode xattrs as in sync-v54.
                let mut cp = Command::new("cp");
                cp.arg("-p");
                if !cfg!(target_os = "macos") {
                    cp.arg("--preserve=xattr");
                }
                let status = cp.arg(&dst).arg(&src).status()?;
                ensure!(status.success(), "could not preserve the original {rel} metadata");
                fs::write(&src, bytes)?;
            } else {
                fs::set_permissions(&src, Permissions::from_mode(mode))?;
            }
            let backup = base.join("old").join(rel);
            fs::create_dir_all(backup.parent().unwrap())?;
            fs::hard_link(&dst, &backup)?;
            Some(backup)
        } else {
            fs::set_permissions(&src, Permissions::from_mode(mode))?;
            None
        };
        fs::rename(&src, &dst)?;
        applied.push((dst, old));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn setup_work(stage: &Path) -> oneios_common::job::Temp {
        let base = stage.join("work");
        fs::create_dir_all(base.join("new")).unwrap();
        oneios_common::job::temp(base)
    }

    fn member(root: &Path, rel: &str, bytes: &[u8]) {
        parent_dirs(root, rel).unwrap();
        fs::write(root.join(rel), bytes).unwrap();
    }

    fn companion(root: &Path) {
        for (name, _) in pack::IKERNEL_APP_FILES {
            member(root, pack::ikernel_guest_destination(name), b"guest");
        }
    }

    fn legacy_kit(stage: &Path) -> PathBuf {
        let guest = stage.join("runtime").join(pack::IKERNEL_GUEST);
        fs::create_dir_all(&guest).unwrap();
        for (name, _) in pack::ikernel_guest_files() {
            member(&guest, name, b"guest");
        }
        for name in ["Info.plist", "reims-graphics", "wire-version-3"] {
            member(stage, &format!("runtime/lib/guest/reims-graphics.bundle/{name}"), b"guest");
        }
        fs::write(stage.join("runtime.sha256"), b"test").unwrap();
        guest
    }

    #[test]
    fn camera_probe_replaces_only_matching_hal_role_evidence() {
        let inventory = "oneios-camera-v1 role=wide id_hex=30 parent_hex=- facing=back logical=1 orientation=90 still_w=4080 still_h=3060 min_focus_d=10 equiv35_mm=22 pixel_um=2.4 focal_mm=6.3 aperture=1.7 videoModes=- fpsRanges=-\noneios-camera-v1 role=front id_hex=31 parent_hex=- facing=front logical=0 orientation=270 still_w=4000 still_h=3000 min_focus_d=5 equiv35_mm=25 pixel_um=1.12 focal_mm=3.25 aperture=2.2 videoModes=- fpsRanges=-\n";
        let probe = "oneios-camera-v1 role=wide id_hex=30 parent_hex=- facing=back logical=1 orientation=90 still_w=4080 still_h=3060 min_focus_d=10 equiv35_mm=22 pixel_um=2.4 focal_mm=6.3 aperture=1.7 videoModes=- fpsRanges=- measuredVideoModes=[{\"requestedWidth\":3840,\"requestedHeight\":2160,\"width\":3840,\"height\":2160,\"fps\":60,\"frameTimestampsNs\":[1,2],\"missedFrames\":0}]";
        let merged = merge_video_probe_record(inventory, probe, "wide").unwrap();
        assert!(merged.contains("role=wide"));
        assert!(merged.contains("measuredVideoModes="));
        assert!(merged.contains("role=front"));
        assert!(merge_video_probe_record(inventory, &probe.replace("id_hex=30", "id_hex=32"), "wide").is_err());
        assert!(merge_video_probe_record(inventory, probe, "tele3").is_err());
    }

    #[test]
    fn camera_zoom_shim_is_prepared_only_for_s948_24b156() {
        let (stage, _guard) = super::super::tests::fixture();
        let guest = legacy_kit(&stage);
        let camera_zoom_rel = pack::IKERNEL_CAMERA_ZOOM;
        member(&guest, camera_zoom_rel, b"camera zoom shim");

        let supported = Payload::load(&stage, "", "SM-S948B", "24B156").unwrap();
        assert!(supported.camera_zoom);
        assert!(supported.files.iter().any(|(_, rel, _)| rel == camera_zoom_rel));

        let unsupported = Payload::load(&stage, "", "SM-S928B", "24B156").unwrap();
        assert!(!unsupported.camera_zoom);
        assert!(!unsupported.files.iter().any(|(_, rel, _)| rel == camera_zoom_rel));
        let newer_build = Payload::load(&stage, "", "SM-S948B", "24C69").unwrap();
        assert!(!newer_build.camera_zoom);
        assert!(!newer_build.files.iter().any(|(_, rel, _)| rel == camera_zoom_rel));

        let root = stage.join("root");
        fs::create_dir(&root).unwrap();
        member(&root, STAMP, supported.stamp.as_bytes());
        assert!(!supported.current(&root).unwrap());
        member(&root, camera_zoom_rel, b"camera zoom shim");
        fs::set_permissions(root.join(camera_zoom_rel), Permissions::from_mode(0o755)).unwrap();
        assert!(supported.current(&root).unwrap());
        assert!(!unsupported.current(&root).unwrap());

        fs::remove_file(guest.join(camera_zoom_rel)).unwrap();
        assert!(Payload::load(&stage, "", "SM-S948B", "24B156").is_err());
        assert!(!Payload::load(&stage, "", "SM-S928B", "24B156").unwrap().camera_zoom);
    }

    #[test]
    fn companion_upgrade_refuses_legacy_kit_if_app_would_be_lost() {
        let (stage, _guard) = super::super::tests::fixture();
        let old = stage.join("old");
        fs::create_dir(&old).unwrap();
        let guest = legacy_kit(&stage);
        let payload = Payload::load(&stage, "", "SM-S928B", "24B156").unwrap();
        assert!(payload.require_companion(&stage).is_err());
        payload.check_upgrade_kit(&stage, &old).unwrap();
        companion(&old);
        assert!(payload.check_upgrade_kit(&stage, &old).is_err());
        assert!(payload.verify_migrated_companion(&stage, &old, &stage.join("new")).is_err());
        member(&guest, "Applications/OneiOS.app/OneiOS", b"incomplete");
        assert!(Payload::load(&stage, "", "SM-S928B", "24B156").is_err());
        assert_eq!(fs::read(old.join("Applications/OneiOS.app/OneiOS")).unwrap(), b"guest");
    }

    #[test]
    fn companion_publication_requires_all_four_verified_members_and_original_runtime() {
        let (stage, _guard) = super::super::tests::fixture();
        let guest = legacy_kit(&stage);
        let old = stage.join("old");
        let root = stage.join("new");
        fs::create_dir(&root).unwrap();
        let mut sums = String::new();
        for (rel, mode) in pack::IKERNEL_APP_FILES {
            let dest = pack::ikernel_guest_destination(rel);
            member(&guest, rel, rel.as_bytes());
            member(&root, dest, rel.as_bytes());
            fs::set_permissions(root.join(dest), Permissions::from_mode(mode)).unwrap();
            let hash = oneios_common::sha256_hex(rel.as_bytes());
            sums.push_str(&format!("{hash}  {}/{rel}\n", pack::IKERNEL_GUEST));
        }
        fs::write(stage.join("runtime.sha256"), &sums).unwrap();
        let payload = Payload::load(&stage, "", "SM-S928B", "24B156").unwrap();
        // A matching digest alone cannot make this fake executable a signed app.
        assert!(payload.require_companion(&stage).is_err());
        let check = || payload.verify_migrated_companion(&stage, &old, &root);
        check().unwrap();
        for (rel, mode) in pack::IKERNEL_APP_FILES {
            let file = root.join(pack::ikernel_guest_destination(rel));
            fs::write(&file, vec![0; rel.len()]).unwrap();
            assert!(check().is_err(), "same-size change accepted for {rel}");
            fs::write(&file, rel.as_bytes()).unwrap();
            fs::set_permissions(&file, Permissions::from_mode(mode ^ 0o111)).unwrap();
            assert!(check().is_err());
            fs::set_permissions(&file, Permissions::from_mode(mode)).unwrap();
        }
        check().unwrap();
        fs::write(stage.join("runtime.sha256"), format!("{sums}\n")).unwrap();
        assert!(check().unwrap_err().to_string().contains("runtime changed"));
    }

    #[test]
    fn companion_uses_transport_names_for_checksums_and_uikit_names_on_disk() {
        let (stage, _guard) = super::super::tests::fixture();
        let guest = legacy_kit(&stage);
        let legacy = Payload::load(&stage, "", "SM-S928B", "24B156").unwrap();
        for (rel, _) in pack::IKERNEL_APP_FILES {
            member(&guest, rel, b"guest");
        }
        let payload = Payload::load(&stage, "", "SM-S928B", "24B156").unwrap();
        assert_eq!(payload.files.len(), legacy.files.len() + 4);
        let root = stage.join("root");
        fs::create_dir(&root).unwrap();
        member(&root, STAMP, payload.stamp.as_bytes());
        assert!(legacy.current(&root).unwrap());
        assert!(!payload.current(&root).unwrap());
        for (rel, mode) in pack::IKERNEL_APP_FILES {
            let dest = pack::ikernel_guest_destination(rel);
            member(&root, dest, b"guest");
            fs::set_permissions(root.join(dest), Permissions::from_mode(mode)).unwrap();
        }
        assert!(payload.current(&root).unwrap());
        fs::remove_file(root.join("Applications/OneiOS.app/AppIcon60x60@3x.png")).unwrap();
        assert!(!payload.current(&root).unwrap());
        for scale in [2, 3] {
            let src = guest.join(format!("Applications/OneiOS.app/AppIcon60x60-{scale}x.png"));
            let dst = format!("Applications/OneiOS.app/AppIcon60x60@{scale}x.png");
            assert!(payload.files.contains(&(src, dst, 0o644)));
        }
    }

    const LS: &str =
        "private/var/mobile/Containers/Data/InternalDaemon/ls/Library/Caches/com.apple.LaunchServices-1.csstore";

    #[test]
    fn companion_migration_registers_only_the_new_copy_and_keeps_mobile_metadata() {
        use oneios_fwprep::plistx::{dict, marshal_binary, strs};
        let (stage, _guard) = super::super::tests::fixture();
        let work = setup_work(&stage);
        let old = stage.join("old");
        let root = work.path().join("root");
        let mut pages = strs(&[]);
        pages.as_array_mut().unwrap().push(strs(&["com.apple.Preferences"]));
        let raw = marshal_binary(&dict([("iconLists", pages)])).unwrap();
        for dir in [&old, &root] {
            fs::create_dir(dir).unwrap();
            member(dir, LS, b"old");
            for rel in ICON_STATES {
                member(dir, rel, &raw);
                fs::set_permissions(dir.join(rel), Permissions::from_mode(0o640)).unwrap();
            }
        }
        companion(&root);
        register_migrated_companion(&old, &root, work.path()).unwrap();
        assert!(old.join(LS).is_file());
        assert!(!root.join(LS).exists());
        let pinned = pin_bundle_in_icon_state(&raw, ONEIOS_APP_BUNDLE_ID).unwrap();
        assert_ne!(pinned, raw);
        for rel in ICON_STATES {
            assert_eq!(fs::read(old.join(rel)).unwrap(), raw);
            assert_eq!(fs::read(root.join(rel)).unwrap(), pinned);
            assert_eq!(fs::metadata(root.join(rel)).unwrap().permissions().mode() & 0o777, 0o640);
        }
    }

    #[test]
    fn companion_refresh_respects_hidden_icons_and_only_invalidates_changed_bundles() {
        let (stage, _guard) = super::super::tests::fixture();
        let work = setup_work(&stage);
        let tmp = work.path().join("new");
        let root = stage.join("root");
        fs::create_dir(&root).unwrap();
        member(&root, LS, b"old");
        member(&root, ICON_STATES[0], br#"<plist><dict><key>iconLists</key><array><array/></array></dict></plist>"#);
        companion(&root);
        assert!(companion_registration(&root, &tmp, &root, &tmp).unwrap().is_empty());
        assert!(root.join(LS).is_file());
        companion(&tmp);
        assert!(companion_registration(&root, &tmp, &root, &tmp).unwrap().is_empty());
        assert!(root.join(LS).is_file());
        member(&tmp, "Applications/OneiOS.app/OneiOS", b"newer");
        assert!(companion_registration(&root, &tmp, &root, &tmp).unwrap().is_empty());
        assert!(!root.join(LS).exists());
        assert!(!tmp.join(ICON_STATES[0]).exists());
    }

    #[test]
    fn late_failure_restores_prior_files_and_does_not_publish_version() {
        let (stage, _guard) = super::super::tests::fixture();
        let work = setup_work(&stage);
        let tmp = work.path().join("new");
        let root = stage.join("ikernel-root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("existing"), b"old").unwrap();
        fs::write(tmp.join("existing"), b"new").unwrap();
        fs::write(tmp.join("helper"), b"new").unwrap();
        symlink(&stage, root.join("escape")).unwrap();
        assert!(publish(
            work,
            &root,
            &[("existing", 0o755), ("helper", 0o755), ("escape/file", 0o644), (STAMP, 0o600)]
        )
        .is_err());
        assert_eq!(fs::read(root.join("existing")).unwrap(), b"old");
        assert!(!root.join("helper").exists());
        assert!(!root.join(STAMP).exists());
        assert!(!stage.join("file").exists());
    }

    #[test]
    fn release_marker_is_written_last_and_explicit_preferences_survive_updates() {
        let (stage, _guard) = super::super::tests::fixture();
        let work = setup_work(&stage);
        let tmp = work.path().join("new");
        let root = stage.join("ikernel-root");
        fs::create_dir(&root).unwrap();
        parent_dirs(&root, AIRPLAY_PREFS).unwrap();
        fs::write(root.join(AIRPLAY_PREFS), b"old").unwrap();
        fs::set_permissions(root.join(AIRPLAY_PREFS), Permissions::from_mode(0o640)).unwrap();
        parent_dirs(&tmp, AIRPLAY_PREFS).unwrap();
        parent_dirs(&tmp, STAMP).unwrap();
        fs::write(tmp.join(AIRPLAY_PREFS), b"merged").unwrap();
        fs::write(tmp.join(STAMP), b"installed").unwrap();
        let mut payload =
            Payload { files: Vec::new(), stamp: "installed".into(), camera_zoom: false, synthesized_sums: false };
        assert!(!payload.current(&root).unwrap());
        publish(work, &root, &[(AIRPLAY_PREFS, 0o600), (STAMP, 0o600)]).unwrap();
        assert_eq!(fs::read(root.join(AIRPLAY_PREFS)).unwrap(), b"merged");
        assert_eq!(fs::metadata(root.join(AIRPLAY_PREFS)).unwrap().permissions().mode() & 0o777, 0o640);
        assert!(payload.current(&root).unwrap());
        payload.stamp = "upgrade".into();
        assert!(!payload.current(&root).unwrap());
    }

    #[test]
    fn write_runtime_sha256_and_absent_sums_fallback_work_cleanly_for_treble() {
        let (stage, _guard) = super::super::tests::fixture();
        let _guest = legacy_kit(&stage);
        let sums_path = stage.join("runtime.sha256");
        fs::remove_file(&sums_path).unwrap();

        // Without runtime.sha256 (Treble / GSI stage), Payload::load synthesizes a deterministic
        // manifest over stage/runtime/ without modifying disk and still detects mid-run tampering.
        let payload = Payload::load(&stage, "", "Pixel 9 Pro", "24C69").unwrap();
        assert!(payload.synthesized_sums);
        assert!(!sums_path.exists());
        let sums = payload.runtime_sums(&stage).unwrap();
        assert!(sums.contains("  lib/guest/reims-graphics.bundle/reims-graphics\n"));

        // Modifying a runtime file after load is caught even without runtime.sha256 on disk.
        let bundle_bin = stage.join("runtime/lib/guest/reims-graphics.bundle/reims-graphics");
        let saved = fs::read(&bundle_bin).unwrap();
        fs::write(&bundle_bin, b"tampered").unwrap();
        assert!(payload.runtime_sums(&stage).unwrap_err().to_string().contains("runtime changed"));
        fs::write(&bundle_bin, &saved).unwrap();

        // write_runtime_sha256 produces the exact same manifest at mode 0600.
        let written = write_runtime_sha256(&stage.join("runtime"), &sums_path).unwrap();
        assert_eq!(written, sums);
        assert_eq!(fs::metadata(&sums_path).unwrap().permissions().mode() & 0o777, 0o600);
        let from_file = Payload::load(&stage, "", "Pixel 9 Pro", "24C69").unwrap();
        assert!(!from_file.synthesized_sums);
        assert_eq!(from_file.stamp, payload.stamp);

        // Symlinks inside runtime/ are rejected.
        symlink(stage.join("runtime/bin/ikernel"), stage.join("runtime/bad-link")).unwrap();
        assert!(compute_runtime_sha256(&stage.join("runtime")).unwrap_err().to_string().contains("symlink"));
    }
}
