//! Pure-Rust idempotent Project Treble rootfs transformer.
//!
//! Strips Android UI / Java framework, crash-looping `lmkd`, and `com.android.virt` (Gunyah/AVF)
//! while preserving core Treble vendor HAL plumbing (`servicemanager`, `hwservicemanager`,
//! `vndservicemanager`, `apexd`, `vold`, `audioserver`, `adbd`, `media.swcodec`), patches
//! `/system/etc/init/hw/init.rc` cleanly, installs the FBE-safe `oneios-treble.rc` +
//! `oneios-treble-init` for iOS 27.3 (`24C69`) iKernel, and updates `/system/build.prop` in place.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::assets::{
    render_treble_init, render_treble_rc, resolve_seclabel, validate_ios_build, GsiEngine, SeclabelMode,
    DEFAULT_IOS_BUILD,
};

#[derive(Clone, Debug)]
pub struct TransformOptions {
    pub engine: GsiEngine,
    pub ios_build: String,
    pub seclabel: SeclabelMode,
}

impl Default for TransformOptions {
    fn default() -> Self {
        Self { engine: GsiEngine::Ikernel, ios_build: DEFAULT_IOS_BUILD.to_owned(), seclabel: SeclabelMode::Auto }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransformReport {
    pub sys_dir: PathBuf,
    pub engine: String,
    pub ios_build: String,
    pub seclabel: Option<String>,
    pub removed_dirs: usize,
    pub removed_rcs: usize,
    pub removed_apex: usize,
    pub kept_apex: usize,
    pub init_rc_patched_lines: usize,
}

const STRIP_SYSTEM_DIRS: &[&str] = &["framework", "app", "priv-app", "media", "fonts"];
const STRIP_PRODUCT_DIRS: &[&str] = &["app", "priv-app", "framework", "overlay", "media", "fonts"];
const STRIP_SYSTEM_EXT_DIRS: &[&str] = &["app", "priv-app", "framework", "overlay", "media"];

/// Init `.rc` files stripped from `/system/etc/init/`.
/// Preserves `servicemanager.rc`, `hwservicemanager.rc`, `vndservicemanager.rc`, `apexd.rc`,
/// `vold.rc`, `audioserver.rc`, `credstore.rc`, and `hw/init*.rc` (USB/configfs/HALs).
/// Includes `lmkd.rc` because stripped GSIs hit a 5 s `libmemevents.so` crash-loop (docs/treble.md).
const STRIP_INIT_RCS: &[&str] = &[
    "surfaceflinger.rc",
    "bootanim.rc",
    "gpuservice.rc",
    "cameraserver.rc",
    "mediaserver.rc",
    "mediaextractor.rc",
    "mediametrics.rc",
    "installd.rc",
    "artd.rc",
    "odsign.rc",
    "heapprofd.rc",
    "traced.rc",
    "traced_probes.rc",
    "storaged.rc",
    "wificond.rc",
    "netd.rc",
    "netbpfload.rc",
    "lmkd.rc",
];

/// APEX packages kept for Treble HAL & native execution (`com.android.virt` is explicitly NOT kept
/// because Gunyah/AVF virtualization is excluded from OneiOS iKernel GSIs).
const KEEP_APEX_PREFIXES: &[&str] = &[
    "com.android.runtime",
    "com.android.i18n",
    "com.android.tzdata",
    "com.android.adbd",
    "com.android.conscrypt",
    "com.android.resolv",
    "com.android.os.statsd",
    "com.android.media.swcodec",
    "com.android.vndk",
    "com.android.apex.cts.shim",
];

/// Bloated or virtualization-only APEX packages stripped from `/system/apex/`.
const STRIP_APEX_PREFIXES: &[&str] = &[
    "com.android.virt",
    "com.android.art",
    "com.android.adservices",
    "com.android.appsearch",
    "com.android.bt",
    "com.android.cellbroadcast",
    "com.android.extservices",
    "com.android.healthfitness",
    "com.android.mediaprovider",
    "com.android.nfcservices",
    "com.android.ondevicepersonalization",
    "com.android.permission",
    "com.android.scheduling",
    "com.android.telephonycore",
    "com.android.tethering",
    "com.android.uwb",
    "com.android.webapp",
    "com.android.wifi",
    "com.android.devicelock",
    "com.android.uprobestats",
    "com.android.profiling",
];

fn matches_apex(name: &str, prefixes: &[&str]) -> bool {
    prefixes
        .iter()
        .any(|p| name == *p || name.strip_prefix(p).is_some_and(|rest| rest.starts_with('.') || rest.starts_with('@')))
}

fn remove_path_if_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                fs::remove_dir_all(path).with_context(|| format!("remove dir {}", path.display()))?;
            } else {
                fs::remove_file(path).with_context(|| format!("remove file {}", path.display()))?;
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("stat {}", path.display())),
    }
}

/// Overwrite a file in place (truncate + write) so existing ext4 inode permissions and SELinux
/// xattrs stay intact when transforming a mounted partition.
fn write_in_place(path: &Path, content: &str) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("open {} for write", path.display()))?;
    f.write_all(content.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Idempotently set `KEY=VALUE` in `build.prop`, preserving existing ordering and inode metadata.
pub fn set_build_prop(prop_file: &Path, key: &str, val: &str) -> Result<()> {
    let existing = match fs::read_to_string(prop_file) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("read {}", prop_file.display())),
    };
    let prefix = format!("{key}=");
    let mut out = String::with_capacity(existing.len() + key.len() + val.len() + 8);
    let mut found = false;
    for line in existing.lines() {
        if line.starts_with(&prefix) {
            if !found {
                out.push_str(key);
                out.push('=');
                out.push_str(val);
                out.push('\n');
                found = true;
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !found {
        out.push_str(key);
        out.push('=');
        out.push_str(val);
        out.push('\n');
    }
    write_in_place(prop_file, &out)?;
    set_mode(prop_file, 0o644);
    Ok(())
}

fn should_comment_init_rc_line(trimmed: &str) -> bool {
    if trimmed.starts_with('#') || trimmed.is_empty() {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(cmd) = parts.next() else { return false };
    let Some(arg1) = parts.next() else { return false };
    match cmd {
        "import" => {
            arg1.starts_with("/system/etc/init/hw/init.${ro.zygote}.rc")
                || arg1.starts_with("/system/etc/init/hw/init.boringssl.${ro.zygote}.rc")
        }
        "trigger" => arg1 == "load-bpf-programs",
        "exec_start" => matches!(arg1, "derive_classpath" | "art_boot"),
        "load_exports" => arg1.starts_with("/data/system/environ/classpath"),
        "start" => matches!(arg1, "odsign" | "statsd" | "zygote" | "zygote_secondary"),
        "wait_for_prop" => matches!(arg1, "odsign.key.done" | "odsign.verification.done"),
        "class_start" => matches!(arg1, "main" | "late_start"),
        _ => false,
    }
}

/// Idempotently patch `/system/etc/init/hw/init.rc` so stripped ART/odsign/BPF/zygote triggers do
/// not stall or reboot init while preserving `early_hal`, `hal`, `core`, and `zygote-start`.
pub fn patch_init_rc(content: &str) -> (String, usize) {
    let mut out = String::with_capacity(content.len() + 256);
    let mut patched = 0usize;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if should_comment_init_rc_line(trimmed) {
            let indent_len = line.len() - trimmed.len();
            out.push_str(&line[..indent_len]);
            out.push_str("# [oneios-treble] ");
            out.push_str(trimmed);
            out.push('\n');
            patched += 1;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    (out, patched)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

/// Detect System-As-Root (`rootfs/system`) vs direct `/system` directory layout.
pub fn locate_system_dir(rootfs: &Path) -> Result<PathBuf> {
    if !rootfs.is_dir() {
        bail!("rootfs directory not found: {}", rootfs.display());
    }
    let sar = rootfs.join("system");
    if sar.join("etc").is_dir() || sar.join("build.prop").is_file() || sar.join("bin").is_dir() {
        return Ok(sar);
    }
    if rootfs.join("etc").is_dir() && (rootfs.join("build.prop").is_file() || rootfs.join("bin").is_dir()) {
        return Ok(rootfs.to_path_buf());
    }
    bail!(
        "{} does not look like an Android system rootfs (expected system/etc or etc with build.prop/bin)",
        rootfs.display()
    );
}

/// Transform an extracted Android system rootfs (or mounted `system_b`) into an OneiOS iKernel
/// Project Treble GSI rootfs.
pub fn transform_rootfs(rootfs: &Path, opts: &TransformOptions) -> Result<TransformReport> {
    validate_ios_build(&opts.ios_build)?;
    let sys = locate_system_dir(rootfs)?;
    let mut report = TransformReport {
        sys_dir: sys.clone(),
        engine: opts.engine.as_str().to_owned(),
        ios_build: opts.ios_build.clone(),
        ..TransformReport::default()
    };

    // 1. Strip top-level Android UI / Java framework directories.
    for d in STRIP_SYSTEM_DIRS {
        if remove_path_if_exists(&sys.join(d))? {
            report.removed_dirs += 1;
        }
    }

    // 2. Strip /system/product UI subdirs while keeping /system/product/etc/security/adb_keys.
    let product = sys.join("product");
    if product.is_dir() {
        for d in STRIP_PRODUCT_DIRS {
            if remove_path_if_exists(&product.join(d))? {
                report.removed_dirs += 1;
            }
        }
    }

    // 3. Strip /system/system_ext UI subdirs while keeping lib* and etc/selinux.
    let system_ext = sys.join("system_ext");
    if system_ext.is_dir() {
        for d in STRIP_SYSTEM_EXT_DIRS {
            if remove_path_if_exists(&system_ext.join(d))? {
                report.removed_dirs += 1;
            }
        }
    }

    // 4. Strip non-Treble / UI / crash-looping init .rc files.
    let init_dir = sys.join("etc/init");
    for rc in STRIP_INIT_RCS {
        if remove_path_if_exists(&init_dir.join(rc))? {
            report.removed_rcs += 1;
        }
    }
    let init_hw = init_dir.join("hw");
    if init_hw.is_dir() {
        for entry in fs::read_dir(&init_hw).with_context(|| format!("read {}", init_hw.display()))? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else { continue };
            if (name_str.starts_with("init.zygote") || name_str.starts_with("init.boringssl.zygote"))
                && name_str.ends_with(".rc")
            {
                if remove_path_if_exists(&entry.path())? {
                    report.removed_rcs += 1;
                }
            }
        }
    }

    // 5. Strip non-essential APEXes (including com.android.virt / Gunyah) while keeping core Treble APEXes.
    let apex_dir = sys.join("apex");
    if apex_dir.is_dir() {
        for entry in fs::read_dir(&apex_dir).with_context(|| format!("read {}", apex_dir.display()))? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else { continue };
            if matches_apex(name_str, KEEP_APEX_PREFIXES) {
                report.kept_apex += 1;
            } else if matches_apex(name_str, STRIP_APEX_PREFIXES) {
                if remove_path_if_exists(&entry.path())? {
                    report.removed_apex += 1;
                }
            } else {
                report.kept_apex += 1;
            }
        }
    }

    // 6. Patch /system/etc/init/hw/init.rc idempotently.
    let init_rc = init_hw.join("init.rc");
    if init_rc.is_file() {
        let orig = fs::read_to_string(&init_rc).with_context(|| format!("read {}", init_rc.display()))?;
        let (patched_text, count) = patch_init_rc(&orig);
        write_in_place(&init_rc, &patched_text)?;
        report.init_rc_patched_lines = count;
    }

    // 7. Install OneiOS Treble init rc + entrypoint.
    fs::create_dir_all(&init_dir).with_context(|| format!("mkdir {}", init_dir.display()))?;
    let bin_dir = sys.join("bin");
    fs::create_dir_all(&bin_dir).with_context(|| format!("mkdir {}", bin_dir.display()))?;

    let seclabel = resolve_seclabel(opts.seclabel, Some(&sys));
    report.seclabel = seclabel.map(str::to_owned);
    let rc_content = render_treble_rc(opts.engine, &opts.ios_build, seclabel)?;
    let init_content = render_treble_init(opts.engine);

    let rc_dst = init_dir.join("oneios-treble.rc");
    let init_dst = bin_dir.join("oneios-treble-init");
    write_in_place(&rc_dst, &rc_content)?;
    set_mode(&rc_dst, 0o644);
    write_in_place(&init_dst, &init_content)?;
    set_mode(&init_dst, 0o755);

    // 8. Update /system/build.prop idempotently.
    let prop_file = sys.join("build.prop");
    set_build_prop(&prop_file, "ro.oneios.treble.standalone", "1")?;
    set_build_prop(&prop_file, "ro.oneios.treble.engine", opts.engine.as_str())?;
    set_build_prop(&prop_file, "ro.oneios.treble.ios_build", &opts.ios_build)?;
    set_build_prop(&prop_file, "ro.debuggable", "1")?;
    set_build_prop(&prop_file, "service.adb.root", "1")?;
    set_build_prop(&prop_file, "persist.sys.usb.config", "adb")?;

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oneios-gsi-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_mock_sar_rootfs(root: &Path, with_su_policy: bool) {
        let sys = root.join("system");
        for d in [
            "framework",
            "app",
            "priv-app",
            "media",
            "fonts",
            "bin",
            "etc/init/hw",
            "etc/selinux",
            "product/app",
            "product/etc/security",
            "system_ext/priv-app",
            "system_ext/lib64",
            "apex/com.android.runtime",
            "apex/com.android.adbd",
            "apex/com.android.media.swcodec",
            "apex/com.android.virt",
            "apex/com.android.art",
        ] {
            fs::create_dir_all(sys.join(d)).unwrap();
        }
        fs::write(sys.join("product/etc/security/adb_keys"), "key\n").unwrap();
        fs::write(sys.join("etc/init/surfaceflinger.rc"), "service sf\n").unwrap();
        fs::write(sys.join("etc/init/lmkd.rc"), "service lmkd\n").unwrap();
        fs::write(sys.join("etc/init/servicemanager.rc"), "service sm\n").unwrap();
        fs::write(sys.join("etc/init/hwservicemanager.rc"), "service hwsm\n").unwrap();
        fs::write(sys.join("etc/init/audioserver.rc"), "service audio\n").unwrap();
        fs::write(sys.join("etc/init/hw/init.zygote64_32.rc"), "service zygote\n").unwrap();
        fs::write(
            sys.join("etc/init/hw/init.rc"),
            "\
import /system/etc/init/hw/init.${ro.zygote}.rc
on boot
    class_start hal
    class_start core
    trigger load-bpf-programs
    exec_start derive_classpath
    start odsign
    wait_for_prop odsign.verification.done 1
    start zygote
    class_start main
    class_start late_start
",
        )
        .unwrap();
        fs::write(sys.join("build.prop"), "ro.build.type=userdebug\nro.debuggable=0\n").unwrap();
        if with_su_policy {
            fs::write(sys.join("etc/selinux/plat_sepolicy.cil"), "(type su)\n").unwrap();
        } else {
            fs::write(sys.join("etc/selinux/plat_sepolicy.cil"), "(type init)\n").unwrap();
        }
    }

    #[test]
    fn transforms_sar_rootfs_for_ikernel_24c69_and_is_idempotent() {
        let root = temp_dir("sar");
        make_mock_sar_rootfs(&root, false);

        let first = transform_rootfs(&root, &TransformOptions::default()).unwrap();
        assert_eq!(first.engine, "ikernel");
        assert_eq!(first.ios_build, "24C69");
        assert_eq!(first.seclabel.as_deref(), Some("u:r:init:s0"));
        assert!(first.removed_dirs >= 7);
        assert!(first.removed_rcs >= 3);
        assert_eq!(first.removed_apex, 2, "must strip com.android.virt (Gunyah) and com.android.art");
        assert_eq!(first.kept_apex, 3);
        assert_eq!(first.init_rc_patched_lines, 8);

        let sys = root.join("system");
        assert!(!sys.join("framework").exists());
        assert!(!sys.join("apex/com.android.virt").exists());
        assert!(!sys.join("etc/init/lmkd.rc").exists());
        assert!(sys.join("etc/init/servicemanager.rc").exists());
        assert!(sys.join("etc/init/hwservicemanager.rc").exists());
        assert!(sys.join("etc/init/audioserver.rc").exists());
        assert!(sys.join("product/etc/security/adb_keys").exists());
        assert!(sys.join("etc/init/oneios-treble.rc").is_file());
        assert!(sys.join("bin/oneios-treble-init").is_file());

        let init_rc = fs::read_to_string(sys.join("etc/init/hw/init.rc")).unwrap();
        assert!(init_rc.contains("class_start hal"));
        assert!(init_rc.contains("class_start core"));
        assert!(init_rc.contains("# [oneios-treble] start zygote"));
        assert!(init_rc.contains("# [oneios-treble] class_start main"));

        let prop = fs::read_to_string(sys.join("build.prop")).unwrap();
        assert!(prop.contains("ro.oneios.treble.standalone=1\n"));
        assert!(prop.contains("ro.oneios.treble.engine=ikernel\n"));
        assert!(prop.contains("ro.oneios.treble.ios_build=24C69\n"));
        assert!(prop.contains("ro.debuggable=1\n"));

        // Second pass must be idempotent.
        let second = transform_rootfs(&root, &TransformOptions::default()).unwrap();
        assert_eq!(second.removed_dirs, 0);
        assert_eq!(second.removed_rcs, 0);
        assert_eq!(second.removed_apex, 0);
        assert_eq!(second.init_rc_patched_lines, 0);
        assert_eq!(fs::read_to_string(sys.join("etc/init/hw/init.rc")).unwrap(), init_rc);
        assert_eq!(fs::read_to_string(sys.join("build.prop")).unwrap(), prop);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn auto_seclabel_selects_su_when_present_in_policy() {
        let root = temp_dir("su");
        make_mock_sar_rootfs(&root, true);
        let report = transform_rootfs(&root, &TransformOptions::default()).unwrap();
        assert_eq!(report.seclabel.as_deref(), Some("u:r:su:s0"));
        let rc = fs::read_to_string(root.join("system/etc/init/oneios-treble.rc")).unwrap();
        assert!(rc.contains("seclabel u:r:su:s0"));
        let _ = fs::remove_dir_all(&root);
    }
}
