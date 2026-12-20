// SPDX-License-Identifier: GPL-3.0-or-later

//! Full firmware installation pipeline (`install.go`): unpacks the System volume and optional OS
//! cryptex (from downloaded members, a local IPSW or a verified hosted image set), prepares
//! the dyld shared cache, generates the IOKit registry, and prepares the Data volume.

use std::fs::{self, File};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::cache::{discard_cache_file, host_options, is_cache_file_name, patch_cache, prepare_cache_file};
use crate::data::prepare_data;
use crate::flags::FlagSet;
use crate::image::{
    extract, open_image, open_image_source, AfterWrite, DirEntry, EntryFilter, ExtractOptions, Image, DT_REG,
};
use crate::localfd::receive_firmware_fd;
use crate::localipsw::{open_local_ipsw, IpswMember, LocalIpsw};
use crate::macos::prepare_macos_data;
use crate::registry::install_registry;
use crate::util::{errno_text, errorf, mkdir_all, path_err, remove, remove_all, symlink, write_file, Error, Result};

// The IPSW and the members of it the app downloads, with their sizes unpacked: as in
// FirmwareDownload.java, which changes with them (it has the device tree's packed size).
pub const IPSW_SIZE: u64 = 11_435_790_353;
pub const SYSTEM_IMAGE: &str = "141-10327-223.dmg.aea";
pub const SYSTEM_SIZE: u64 = 8_388_608_000;
pub const CRYPTEX_IMAGE: &str = "141-09773-235.dmg.aea";
pub const CRYPTEX_SIZE: u64 = 2_415_919_104;
pub const DEVICE_TREE: &str = "DeviceTree.d27ap.im4p";
pub const DEVICE_TREE_DIR: &str = "Firmware/all_flash/";
pub const DEVICE_TREE_SIZE: u64 = 51_568;

// The App cryptex (Cryptex1,AppOS in the IPSW's BuildManifest): Safari's settings pane and
// its daemons. The iPad and V54AP IPSWs carry the same image.
pub const APP_CRYPTEX_IMAGE: &str = "141-08824-252.dmg";
pub const APP_CRYPTEX_SIZE: u64 = 16_777_216;

pub const PHONE_DEVICE: &str = "iPhone14,7";
pub const PHONE_V54_DEVICE: &str = "iPhone18,2";
pub const MAC_DEVICE: &str = "MacBookAir10,1";

// Verified iPhone 17 Pro Max (V54AP, T8150) iOS 27.3 (24C69) firmware constants
// matching `profiles/ios-27.3-iPhone18,2.toml`.
pub const V54_24B156_BUILD: &str = "24B156";
pub const V54_24C69_BUILD: &str = "24C69";
pub const V54_24C69_VERSION: &str = "27.3";
pub const V54_24C69_BOARD: &str = "v54ap";
pub const V54_24C69_IPSW_SIZE: u64 = 13_380_082_944;
pub const V54_24C69_SYSTEM_IMAGE: &str = "141-82188-100.dmg.aea";
pub const V54_24C69_SYSTEM_SIZE: u64 = 9_395_240_960;
pub const V54_24C69_SYSTEM_SHA256: &str = "599ca70520d121eb15b7ec22eecd6cc13c10b3385db7a7a20bf808357184731b";
pub const V54_24C69_CRYPTEX_IMAGE: &str = "141-81272-109.dmg.aea";
pub const V54_24C69_CRYPTEX_SIZE: u64 = 2_483_027_968;
pub const V54_24C69_CRYPTEX_SHA256: &str = "9ed97ae2bff5333328b406272071ed21ba742a03312b401a65e58e692c10a7be";
pub const V54_24C69_APP_CRYPTEX_IMAGE: &str = "141-82350-110.dmg";
pub const V54_24C69_APP_CRYPTEX_SIZE: u64 = 18_874_368;
pub const V54_24C69_APP_CRYPTEX_SHA384: &str =
    "7115960030f99f40b9d0b9b0bceb82fd78506ca3a1584f0a899d55c6c190839b2a6c52c6f8ef05f3692141f8e49303cb";
pub const V54_24C69_DEVICE_TREE: &str = "DeviceTree.v54ap.im4p";
pub const V54_24C69_DEVICE_TREE_SIZE: u64 = 68_429;
pub const V54_24C69_DEVICE_TREE_SHA256: &str = "4f64b1ba878e9192bdcbd139d33b1ac18d4b084148ecad0d29a9ccdc44aabdc2";

pub const V54_24C69_FIRMWARE: FirmwareSet = FirmwareSet {
    ipsw_size: V54_24C69_IPSW_SIZE,
    system_image: V54_24C69_SYSTEM_IMAGE,
    system_size: V54_24C69_SYSTEM_SIZE,
    cryptex_image: V54_24C69_CRYPTEX_IMAGE,
    cryptex_size: V54_24C69_CRYPTEX_SIZE,
    app_cryptex_image: V54_24C69_APP_CRYPTEX_IMAGE,
    app_cryptex_size: V54_24C69_APP_CRYPTEX_SIZE,
    device_tree: V54_24C69_DEVICE_TREE,
    device_tree_size: V54_24C69_DEVICE_TREE_SIZE,
};

/// A device's firmware: its IPSW and the members of it `install` reads. A watch has no OS
/// cryptex: its shared cache is on the System volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareSet {
    pub ipsw_size: u64,
    pub system_image: &'static str,
    pub system_size: u64,
    pub cryptex_image: &'static str,
    pub cryptex_size: u64,
    pub app_cryptex_image: &'static str,
    pub app_cryptex_size: u64,
    pub device_tree: &'static str,
    pub device_tree_size: u64,
}

pub fn firmware_for(device: &str) -> Option<FirmwareSet> {
    match device {
        PHONE_DEVICE => Some(FirmwareSet {
            ipsw_size: IPSW_SIZE,
            system_image: SYSTEM_IMAGE,
            system_size: SYSTEM_SIZE,
            cryptex_image: CRYPTEX_IMAGE,
            cryptex_size: CRYPTEX_SIZE,
            app_cryptex_image: APP_CRYPTEX_IMAGE,
            app_cryptex_size: APP_CRYPTEX_SIZE,
            device_tree: DEVICE_TREE,
            device_tree_size: DEVICE_TREE_SIZE,
        }),
        // iPhone 17 Pro Max (V54AP): iOS 27.2.1 (24B156), OneiOS's S24 Ultra target.
        PHONE_V54_DEVICE => Some(FirmwareSet {
            ipsw_size: 13_155_803_124,
            system_image: "141-10103-223.dmg.aea",
            system_size: 9_261_023_232,
            cryptex_image: "141-10617-235.dmg.aea",
            cryptex_size: 2_415_919_104,
            app_cryptex_image: APP_CRYPTEX_IMAGE,
            app_cryptex_size: APP_CRYPTEX_SIZE,
            device_tree: "DeviceTree.v54ap.im4p",
            device_tree_size: 68_474,
        }),
        "Watch7,1" => Some(FirmwareSet {
            ipsw_size: 5_578_255_034,
            system_image: "141-08453-168.dmg.aea",
            system_size: 5_033_164_800,
            cryptex_image: "",
            cryptex_size: 0,
            app_cryptex_image: "",
            app_cryptex_size: 0,
            device_tree: "DeviceTree.n207sap.im4p",
            device_tree_size: 39_613,
        }),
        // MacBook Air (M1): macOS 27.2.1 (26B131).
        MAC_DEVICE => Some(FirmwareSet {
            ipsw_size: 25_595_954_706,
            system_image: "141-12228-174.dmg.aea",
            system_size: 11_274_289_152,
            cryptex_image: "141-12293-176.dmg.aea",
            cryptex_size: 2_415_919_104,
            app_cryptex_image: "141-12233-179.dmg",
            app_cryptex_size: 54_525_952,
            device_tree: "DeviceTree.j313ap.im4p",
            device_tree_size: 43_208,
        }),
        // iPad mini (6th generation), Wi-Fi: iPadOS 27.2.1 (24B156), laid out as the phone's.
        "iPad14,1" => Some(FirmwareSet {
            ipsw_size: 11_076_975_641,
            system_image: "141-10472-224.dmg.aea",
            system_size: 8_053_063_680,
            cryptex_image: "141-09336-234.dmg.aea",
            cryptex_size: 2_415_919_104,
            app_cryptex_image: APP_CRYPTEX_IMAGE,
            app_cryptex_size: APP_CRYPTEX_SIZE,
            device_tree: "DeviceTree.j310ap.im4p",
            device_tree_size: 40_079,
        }),
        _ => None,
    }
}

/// Look up a device's firmware specification for an explicit Apple build identifier
/// (e.g. `("iPhone18,2", "24C69")` for iOS 27.3 or `("iPhone18,2", "24B156")` for iOS 27.2.1).
/// An empty `build` falls back to [`firmware_for`].
pub fn firmware_for_build(model: &str, build: &str) -> Option<FirmwareSet> {
    if build.is_empty() {
        return firmware_for(model);
    }
    match (model, build) {
        (PHONE_V54_DEVICE, V54_24C69_BUILD) => Some(V54_24C69_FIRMWARE),
        (PHONE_V54_DEVICE, V54_24B156_BUILD) => firmware_for(PHONE_V54_DEVICE),
        (PHONE_DEVICE, V54_24B156_BUILD) => firmware_for(PHONE_DEVICE),
        ("iPad14,1", V54_24B156_BUILD) => firmware_for("iPad14,1"),
        (MAC_DEVICE, "26B131") => firmware_for(MAC_DEVICE),
        _ => None,
    }
}

impl FirmwareSet {
    /// The ZIP members `install` reads from the firmware's IPSW, device tree first; the
    /// large AEA images are read in place, so they must be stored, not compressed.
    pub fn members<'a>(&self, tree_member_name: &'a str) -> Vec<IpswMember<'a>> {
        let mut out = vec![IpswMember { name: tree_member_name, size: self.device_tree_size, stored: false }];
        if !self.app_cryptex_image.is_empty() {
            out.push(IpswMember { name: self.app_cryptex_image, size: self.app_cryptex_size, stored: false });
        }
        if !self.cryptex_image.is_empty() {
            out.push(IpswMember { name: self.cryptex_image, size: self.cryptex_size, stored: true });
        }
        out.push(IpswMember { name: self.system_image, size: self.system_size, stored: true });
        out
    }
}

pub(crate) const IOS_CACHE_DIR: &str = "System/Library/Caches/com.apple.dyld";
pub(crate) const MAC_CACHE_DIR: &str = "System/Library/dyld";

/// Only filter the volume that holds the cache. On the phone, writing the symbols
/// just to remove them in `prepare_cache` would cost another 1.25 GB.
pub(crate) fn install_entries(system: bool, cache_dir: &str) -> EntryFilter {
    let cache_dir = cache_dir.to_string();
    Box::new(move |dir: &str, mut entries: Vec<DirEntry>| {
        if system && dir.is_empty() {
            // The System volume's .file is a real catalog entry checked by
            // MobileSoftwareUpdate's pre.bom. Keep the original inode.
            return entries;
        }
        if cache_dir.is_empty() || dir != cache_dir {
            return entries;
        }
        entries.retain(|e| !(e.kind == DT_REG && discard_cache_file(&e.name)));
        // The largest subcache sorts last by name. Start it alongside the others.
        if let Some(i) = entries.iter().position(|e| e.name.ends_with(".dyldlinkedit")) {
            entries.swap(0, i);
        }
        entries
    })
}

/// Rebase and rewrite each subcache while its pages are still hot. Waiting for the
/// entire volume to be written can cost a second read of several GB on a phone.
pub(crate) fn install_options(dest: &Path, system: bool, cache_dir: &str) -> ExtractOptions {
    let filter = Some(install_entries(system, cache_dir));
    let after_write = if !cache_dir.is_empty() {
        let prefix_dir = dest.join(cache_dir);
        let host = host_options();
        Some(Box::new(move |path: &Path| -> Result<()> {
            if let Ok(rel) = path.strip_prefix(&prefix_dir) {
                if let Some(name) = rel.to_str() {
                    if !name.contains('/') && is_cache_file_name(name) {
                        return prepare_cache_file(path, host, false);
                    }
                }
            }
            Ok(())
        }) as AfterWrite)
    } else {
        None
    };
    ExtractOptions { filter, after_write }
}

fn format_duration_ms(d: Duration) -> String {
    let ms = (d.as_nanos() + 500_000) / 1_000_000;
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    let total_secs = ms / 1_000;
    let rem_ms = ms % 1_000;
    if total_secs < 60 {
        if rem_ms == 0 {
            format!("{total_secs}s")
        } else {
            format!("{total_secs}.{rem_ms:03}s")
        }
    } else {
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        if rem_ms == 0 {
            format!("{mins}m{secs}s")
        } else {
            format!("{mins}m{secs}.{rem_ms:03}s")
        }
    }
}

fn dup_stdin() -> Result<File> {
    // SAFETY: duplicating fd 0 with F_DUPFD_CLOEXEC returns a new owned descriptor or -1 on error.
    let raw = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 0) };
    if raw < 0 {
        return Err(errorf!("dup stdin: {}", errno_text(&io::Error::last_os_error())));
    }
    // SAFETY: `raw` is a fresh open descriptor owned exclusively by us.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
}

struct RemoveOnDrop(Option<PathBuf>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// Make a root ikernel boots out of the downloaded members (or a local IPSW), in `root`.
pub fn install(args: &[String]) -> Result<()> {
    let mut flags = FlagSet::new("install");
    flags.string("firmware", "", "directory of the downloaded members");
    flags.string("root", "", "the root to make");
    flags.string("ikernel", "", "ikernel, which runs the firmware's newfs_apfs for the disk");
    flags.bool("local-ipsw", false, "read a seekable IPSW on stdin or a passed descriptor");
    flags.string("local-ipsw-socket", "", "private Unix socket for IPSW descriptor");
    flags.bool("keep", false, "keep the images afterwards");
    flags.string("device", PHONE_DEVICE, "the device the firmware is for");
    flags.string("build", "", "optional Apple build identifier (e.g. 24C69 for iPhone18,2)");
    flags.parse(args)?;

    let firmware = flags.get_str("firmware");
    let root_str = flags.get_str("root");
    let ikernel = flags.get_str("ikernel");
    let local = flags.get_bool("local-ipsw");
    let socket = flags.get_str("local-ipsw-socket");
    let keep = flags.get_bool("keep");
    let device = flags.get_str("device");
    let build = flags.get_str("build");

    if firmware.is_empty() || root_str.is_empty() || ikernel.is_empty() {
        return Err(Error::Usage);
    }
    let Some(fw) = firmware_for_build(&device, &build) else {
        if build.is_empty() {
            return Err(errorf!("no firmware known for {device}"));
        }
        return Err(errorf!("no firmware known for {device} build {build}"));
    };

    let firmware_dir = Path::new(&firmware);
    let root = Path::new(&root_str);
    let img_path = |name: &str| firmware_dir.join(name);

    let mut local_archive: Option<LocalIpsw> = None;
    let mut local_tree_cleanup = RemoveOnDrop(None);

    if local {
        mkdir_all(firmware_dir, 0o700)?;
        let source = if !socket.is_empty() { receive_firmware_fd(&socket)? } else { dup_stdin()? };
        let tree_member_name = format!("{DEVICE_TREE_DIR}{}", fw.device_tree);
        let members = fw.members(&tree_member_name);
        let archive = open_local_ipsw(source, fw.ipsw_size, &members)?;
        let tree = archive.tree()?;
        // Keep the tiny device tree separate; large AEA members are never copied.
        let local_tree = PathBuf::from(format!("{}.local", img_path(fw.device_tree).display()));
        write_file(&local_tree, &tree, 0o600)?;
        local_tree_cleanup = RemoveOnDrop(Some(local_tree));
        local_archive = Some(archive);
    }

    let open = |name: &str, plain_fallback: &str| -> Result<Image> {
        let path = img_path(name);
        if let Some(archive) = &local_archive {
            match archive.section(name) {
                Ok((reader, size)) => open_image_source(&path, reader, size),
                Err(_) => {
                    let bytes = archive.read_member(name)?;
                    let size = bytes.len() as u64;
                    open_image_source(&path, std::sync::Arc::new(bytes), size)
                }
            }
        } else if path.exists() {
            open_image(&path)
        } else {
            // OneiOS staged image dirs carry decrypted .dmg or os.img / systemos.img / app.img directly.
            let stripped = name.strip_suffix(".aea").map(&img_path);
            if let Some(dmg) = stripped.filter(|p| p.exists()) {
                return open_image(&dmg);
            }
            if !plain_fallback.is_empty() {
                let alt = img_path(plain_fallback);
                if alt.exists() {
                    return open_image(&alt);
                }
            }
            open_image(&path)
        }
    };

    remove_all(root)?;
    let tree = {
        let flat = img_path(fw.device_tree);
        if flat.exists() {
            flat
        } else {
            let nested = firmware_dir.join(DEVICE_TREE_DIR).join(fw.device_tree);
            if nested.exists() {
                nested
            } else {
                flat
            }
        }
    };
    let cleanup = || {
        if !keep && !local {
            for name in [fw.system_image, fw.cryptex_image, fw.app_cryptex_image] {
                if name.is_empty() {
                    continue;
                }
                let p = img_path(name);
                let _ = remove(&p);
                let _ = remove(format!("{}.key", p.display()));
            }
        }
    };
    install_root(
        root,
        &ikernel,
        &device,
        local_tree_cleanup.0.as_deref().unwrap_or(&tree),
        || open(fw.system_image, "os.img"),
        (!fw.cryptex_image.is_empty()).then_some(|| open(fw.cryptex_image, "systemos.img")),
        (!fw.app_cryptex_image.is_empty()).then_some(|| open(fw.app_cryptex_image, "app.img")),
        cleanup,
    )
}

/// Resolve relative paths before newfs_apfs changes directory. Only accept direct
/// paths, including the parents of each file, in the caller's private staging area.
fn direct_path(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path).map_err(path_err("resolve", path))?;
    if absolute.canonicalize().map_err(path_err("resolve", path))? != absolute {
        return Err(errorf!("{}: refusing symlinks or .. in staging path", path.display()));
    }
    Ok(absolute)
}

fn staged_file(path: &Path) -> Result<PathBuf> {
    let path = direct_path(path)?;
    if !fs::symlink_metadata(&path).map_err(path_err("lstat", &path))?.is_file() {
        return Err(errorf!("{}: expected a regular file", path.display()));
    }
    Ok(path)
}

/// Install the caller's verified iPhone18,2 24B156 image set offline. The caller
/// pins the hashes of both volumes and the device tree, supplies an empty root in
/// a private work directory, and publishes or discards the root and its sibling
/// disks directory together. This path never runs the CLI's input or root cleanup.
pub fn install_v54_image(image: &Path, device_tree: &Path, root: &Path, ikernel: &Path) -> Result<()> {
    let root = empty_v54_stage(root)?;
    let tree = staged_file(device_tree)?;
    let ikernel = staged_file(ikernel)?;
    let ikernel = ikernel.to_str().ok_or_else(|| errorf!("non-UTF-8 ikernel path"))?;
    let system = Image::open_plain(&staged_file(&image.join("os.img"))?)?;
    let cryptex = Image::open_plain(&staged_file(&image.join("systemos.img"))?)?;
    let app_cryptex = {
        let candidate = image.join("app.img");
        if fs::symlink_metadata(&candidate).is_ok() {
            Some(Image::open_plain(&staged_file(&candidate)?)?)
        } else {
            None
        }
    };
    install_root(
        &root,
        ikernel,
        PHONE_V54_DEVICE,
        &tree,
        || Ok(system),
        Some(|| Ok(cryptex)),
        app_cryptex.map(|img| move || Ok(img)),
        || {},
    )
}

/// Resolved local firmware inputs for a fresh first-time V54 (`iPhone18,2`) installation
/// (AEA archives, decrypted `.dmg` images, or plain `os.img`/`systemos.img` + optional `app.img`),
/// with no hosted `image/manifest.json` or prior `24B156` root required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V54FirmwareInputs {
    pub build: String,
    pub device_tree: PathBuf,
    pub system: PathBuf,
    pub cryptex: PathBuf,
    pub app_cryptex: Option<PathBuf>,
}

fn resolve_volume_file(firmware_dir: &Path, aea_or_dmg: &str, plain_fallback: &str) -> Result<PathBuf> {
    let mut candidates = Vec::with_capacity(3);
    if !aea_or_dmg.is_empty() {
        candidates.push(firmware_dir.join(aea_or_dmg));
        if let Some(stripped) = aea_or_dmg.strip_suffix(".aea") {
            candidates.push(firmware_dir.join(stripped));
        }
    }
    if !plain_fallback.is_empty() {
        candidates.push(firmware_dir.join(plain_fallback));
    }
    for candidate in &candidates {
        if fs::symlink_metadata(candidate).is_ok() {
            return staged_file(candidate);
        }
    }
    let tried: Vec<String> =
        candidates.iter().filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).collect();
    Err(errorf!("{}: missing firmware volume (looked for {})", firmware_dir.display(), tried.join(", ")))
}

fn resolve_optional_volume_file(firmware_dir: &Path, member: &str, plain_fallback: &str) -> Result<Option<PathBuf>> {
    let mut candidates = Vec::with_capacity(3);
    if !member.is_empty() {
        candidates.push(firmware_dir.join(member));
        if let Some(stripped) = member.strip_suffix(".aea") {
            candidates.push(firmware_dir.join(stripped));
        }
    }
    if !plain_fallback.is_empty() {
        candidates.push(firmware_dir.join(plain_fallback));
    }
    for candidate in &candidates {
        if fs::symlink_metadata(candidate).is_ok() {
            return staged_file(candidate).map(Some);
        }
    }
    Ok(None)
}

/// Find `DeviceTree.v54ap.im4p` inside `firmware_dir` (either flat or under `Firmware/all_flash/`).
pub fn find_v54_device_tree(firmware_dir: &Path, build: &str) -> Result<Option<PathBuf>> {
    let fw = firmware_for_build(PHONE_V54_DEVICE, build)
        .ok_or_else(|| errorf!("no V54 firmware known for build {build}"))?;
    let firmware_dir = direct_path(firmware_dir)?;
    let flat = firmware_dir.join(fw.device_tree);
    if fs::symlink_metadata(&flat).is_ok() {
        return staged_file(&flat).map(Some);
    }
    let nested = firmware_dir.join(DEVICE_TREE_DIR).join(fw.device_tree);
    if fs::symlink_metadata(&nested).is_ok() {
        return staged_file(&nested).map(Some);
    }
    Ok(None)
}

/// Locate the System volume, OS cryptex, and optional App cryptex for a V54 (`iPhone18,2`) build
/// inside `firmware_dir`. Accepts AEA archives (`*.dmg.aea`), decrypted `.dmg` images, or plain
/// `os.img`/`systemos.img`/`app.img` volumes.
pub fn resolve_v54_volumes_dir(firmware_dir: &Path, build: &str) -> Result<(PathBuf, PathBuf, Option<PathBuf>)> {
    let fw = firmware_for_build(PHONE_V54_DEVICE, build)
        .ok_or_else(|| errorf!("no V54 firmware known for build {build}"))?;
    let firmware_dir = direct_path(firmware_dir)?;
    let system = resolve_volume_file(&firmware_dir, fw.system_image, "os.img")?;
    let cryptex = resolve_volume_file(&firmware_dir, fw.cryptex_image, "systemos.img")?;
    let app_cryptex = resolve_optional_volume_file(&firmware_dir, fw.app_cryptex_image, "app.img")?;
    Ok((system, cryptex, app_cryptex))
}

/// Locate all inputs (DeviceTree, OS, SystemOS, optional AppOS) for a fresh first-time V54
/// (`iPhone18,2`) installation from `firmware_dir` (for example `24C69` / iOS 27.3 or `24B156`).
pub fn resolve_v54_firmware_dir(
    firmware_dir: &Path,
    build: &str,
    device_tree_override: Option<&Path>,
) -> Result<V54FirmwareInputs> {
    let fw = firmware_for_build(PHONE_V54_DEVICE, build)
        .ok_or_else(|| errorf!("no V54 firmware known for build {build}"))?;
    let device_tree = match device_tree_override {
        Some(path) => staged_file(path)?,
        None => find_v54_device_tree(firmware_dir, build)?.ok_or_else(|| {
            errorf!("{}: missing {} (or {}{})", firmware_dir.display(), fw.device_tree, DEVICE_TREE_DIR, fw.device_tree)
        })?,
    };
    let (system, cryptex, app_cryptex) = resolve_v54_volumes_dir(firmware_dir, build)?;
    Ok(V54FirmwareInputs { build: build.to_owned(), device_tree, system, cryptex, app_cryptex })
}

/// Build a fresh first-time V54 (`iPhone18,2`) root and sibling APFS metadata disk (`../disks/disk0s1`)
/// directly from resolved local volume files (AEA archives or decrypted APFS images) and DeviceTree.
/// Never deletes or modifies any input files, and requires no hosted `image/manifest.json` or prior
/// `24B156` root.
pub fn install_v54_from_volumes(inputs: &V54FirmwareInputs, root: &Path, ikernel: &Path) -> Result<()> {
    if inputs.build.is_empty() || !inputs.build.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(errorf!("invalid V54 build identifier: {:?}", inputs.build));
    }
    let root = empty_v54_stage(root)?;
    let tree = staged_file(&inputs.device_tree)?;
    let ikernel = staged_file(ikernel)?;
    let ikernel = ikernel.to_str().ok_or_else(|| errorf!("non-UTF-8 ikernel path"))?;
    let system = staged_file(&inputs.system)?;
    let cryptex = staged_file(&inputs.cryptex)?;
    let app_cryptex = match &inputs.app_cryptex {
        Some(path) => Some(staged_file(path)?),
        None => None,
    };
    let expected_build = inputs.build.as_str();
    install_root(
        &root,
        ikernel,
        PHONE_V54_DEVICE,
        &tree,
        || open_image(&system),
        Some(|| {
            let actual = root_build(&root)?;
            if actual != expected_build {
                return Err(errorf!("unexpected System build {actual} (expected {expected_build})"));
            }
            open_image(&cryptex)
        }),
        app_cryptex.map(|app| move || open_image(&app)),
        || {},
    )
}

/// Build a fresh first-time V54 (`iPhone18,2`) root and sibling APFS metadata disk (`../disks/disk0s1`)
/// directly from a local firmware directory (`24C69` / iOS 27.3 or `24B156` / iOS 27.2.1), supporting
/// AEA archives (`*.dmg.aea`), decrypted `.dmg` images, or plain `os.img`/`systemos.img` (+ optional
/// `app.img`). Preserves all input files in `firmware_dir`.
pub fn install_v54_fresh(
    firmware_dir: &Path,
    device_tree: Option<&Path>,
    root: &Path,
    ikernel: &Path,
    build: &str,
) -> Result<()> {
    let inputs = resolve_v54_firmware_dir(firmware_dir, build, device_tree)?;
    install_v54_from_volumes(&inputs, root, ikernel)
}

fn empty_v54_stage(root: &Path) -> Result<PathBuf> {
    let root = direct_path(root)?;
    if fs::read_dir(&root).map_err(path_err("open", &root))?.next().is_some() {
        return Err(errorf!("{}: expected an empty staging root", root.display()));
    }
    // prepare_data's newfs_apfs uses ../disks/disk0s1 and clears ../fwprep-scratch.
    // Reject even dangling links here, before writing anything into the root.
    let work = root.parent().ok_or_else(|| errorf!("missing staging directory"))?;
    for name in ["disks", "fwprep-scratch"] {
        let path = work.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(path_err("lstat", &path)(e)),
            Ok(_) => return Err(errorf!("{}: staging path already exists", path.display())),
        }
    }
    Ok(root)
}

/// Install the phone tool's hash-verified staging copies. The original
/// archives remain on the build host. Consume the large staging copy only
/// after System extraction succeeds, before allocating the OS cryptex.
pub fn install_v54_upgrade(firmware: &Path, root: &Path, ikernel: &Path, build: &str, names: [&str; 3]) -> Result<()> {
    let root = empty_v54_stage(root)?;
    let firmware = direct_path(firmware)?;
    let work = firmware.parent().ok_or_else(|| errorf!("missing staging directory"))?;
    if build.is_empty()
        || !build.bytes().all(|b| b.is_ascii_alphanumeric())
        || work.file_name() != Some(format!(".v54-{build}").as_ref())
        || root != work.join(".prepare/root")
        || firmware != work.join("firmware")
        || names.iter().any(|n| Path::new(n).file_name() != Some(n.as_ref()))
        || names[0] != "DeviceTree.v54ap.im4p"
        || !names[1].ends_with(".dmg.aea")
        || !names[2].ends_with(".dmg.aea")
        || names[1] == names[2]
    {
        return Err(errorf!("expected the private V54 upgrade stage and three distinct firmware members"));
    }
    let tree = staged_file(&firmware.join(names[0]))?;
    let ikernel = staged_file(ikernel)?;
    let ikernel = ikernel.to_str().ok_or_else(|| errorf!("non-UTF-8 ikernel path"))?;
    let system = staged_file(&firmware.join(names[1]))?;
    let cryptex = staged_file(&firmware.join(names[2]))?;
    install_root(
        &root,
        ikernel,
        PHONE_V54_DEVICE,
        &tree,
        || open_image(&system),
        Some(|| {
            if root_build(&root)? != build {
                return Err(errorf!("unexpected System build in {build} upgrade"));
            }
            let image = open_image(&cryptex)?;
            remove(&system)?;
            Ok(image)
        }),
        None::<fn() -> Result<Image>>,
        || {},
    )
}

/// Restore only the stock iPhone OS cryptex into an empty private staging directory.
/// The caller verifies the image pin and publishes it without touching the Data tree.
pub fn extract_v54_os_cryptex(image: &Path, dest: &Path) -> Result<()> {
    let dest = direct_path(dest)?;
    if fs::read_dir(&dest).map_err(path_err("open", &dest))?.next().is_some() {
        return Err(errorf!("{}: expected an empty cryptex directory", dest.display()));
    }
    let im = Image::open_plain(&staged_file(image)?)?;
    extract(&im, "", &dest, install_options(&dest, false, IOS_CACHE_DIR), Some(&progress_bytes))
        .map_err(|e| e.wrap("extracting the OS cryptex"))?;
    patch_cache(&dest.join(IOS_CACHE_DIR)).map_err(|e| e.wrap("preparing the shared cache"))?;
    Ok(())
}

/// Extract the stock System-volume /sbin, or only launchd when the directory survives.
/// The caller verifies the 24B156 image hash and never extracts into the live root.
pub fn extract_v54_sbin(image: &Path, dest: &Path, launchd_only: bool) -> Result<()> {
    let dest = direct_path(dest)?;
    if fs::read_dir(&dest).map_err(path_err("open", &dest))?.next().is_some() {
        return Err(errorf!("{}: expected an empty sbin staging directory", dest.display()));
    }
    let image = Image::open_plain(&staged_file(image)?)?;
    let opts = if launchd_only {
        ExtractOptions {
            filter: Some(Box::new(|_, entries| {
                entries.into_iter().filter(|entry| entry.name == "launchd" && entry.kind == DT_REG).collect()
            })),
            after_write: None,
        }
    } else {
        install_options(&dest, true, "")
    };
    extract(&image, "/sbin", &dest, opts, None).map_err(|e| e.wrap("extracting the sbin repair files"))?;
    staged_file(&dest.join("launchd"))?;
    Ok(())
}

/// Identify the firmware already installed in an ordinary root, independently of the input image.
pub fn root_build(root: &Path) -> Result<String> {
    let path = staged_file(&root.join("System/Library/CoreServices/SystemVersion.plist"))?;
    let value = plist::Value::from_file(&path).map_err(|e| errorf!("{}: {e}", path.display()))?;
    value
        .as_dictionary()
        .and_then(|d| d.get("ProductBuildVersion"))
        .and_then(plist::Value::as_string)
        .map(str::to_owned)
        .ok_or_else(|| errorf!("{}: missing ProductBuildVersion", path.display()))
}

/// Open one volume at a time for the standalone installer, which may need an
/// AEA decryption cache. The hosted set supplies already opened APFS images.
fn install_root(
    root: &Path,
    ikernel: &str,
    device: &str,
    tree_path: &Path,
    open_system: impl FnOnce() -> Result<Image>,
    open_cryptex: Option<impl FnOnce() -> Result<Image>>,
    open_app_cryptex: Option<impl FnOnce() -> Result<Image>>,
    cleanup: impl FnOnce(),
) -> Result<()> {
    // CI and the app's fwprep.log both capture stderr. Keep the progress
    // protocol on stdout independent of the timings.
    let mut current = "";
    let mut started = Instant::now();
    let mut step = |name: &'static str| {
        if !current.is_empty() {
            eprintln!("fwprep: {current} took {}", format_duration_ms(started.elapsed()));
        }
        current = name;
        started = Instant::now();
        println!("step {name}");
    };

    // The System volume, with what restore leaves of the Data volume under private/var.
    step("system");
    let system_cache = if open_cryptex.is_none() { IOS_CACHE_DIR } else { "" };
    {
        let im = open_system()?;
        extract(&im, "", root, install_options(root, true, system_cache), Some(&progress_bytes))
            .map_err(|err| err.wrap("system volume"))?;
    }

    // The OS cryptex, where the System volume's System/Cryptexes/OS points, and the shared
    // cache in it; without one the cache is on the System volume.
    let mut cache_dir = root.join(system_cache);
    if let Some(open_cryptex) = open_cryptex {
        step("cryptex");
        let im = open_cryptex()?;
        let (cryptex_root, cryptex_cache) = if device == MAC_DEVICE {
            (root.join("System/Volumes/Preboot/Cryptexes/OS"), MAC_CACHE_DIR)
        } else {
            (root.join("private/preboot/Cryptexes/OS"), IOS_CACHE_DIR)
        };
        extract(&im, "", &cryptex_root, install_options(&cryptex_root, false, cryptex_cache), Some(&progress_bytes))
            .map_err(|err| err.wrap("OS cryptex"))?;
        drop(im);
        cache_dir = cryptex_root.join(cryptex_cache);
        if device == MAC_DEVICE {
            let link_dir = root.join("System/Cryptexes");
            mkdir_all(&link_dir, 0o755)?;
            let link = link_dir.join("OS");
            if fs::symlink_metadata(&link).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
                symlink("../Volumes/Preboot/Cryptexes/OS", &link)?;
            }
        }
        if let Some(open_app_cryptex) = open_app_cryptex {
            let im = open_app_cryptex()?;
            // Where the System volume's System/Cryptexes/App points: on the phone and the
            // iPad a link the volume has, which without this dangles, and with it
            // System/Library/PreferenceBundles/MobileSafariSettings.bundle (iDroid #3163, #3538).
            let app_cryptex_root = if device == MAC_DEVICE {
                root.join("System/Volumes/Preboot/Cryptexes/App")
            } else {
                root.join("private/preboot/Cryptexes/App")
            };
            // No progress of its own: it is in the cryptex step, whose count the OS cryptex
            // has just brought to its end, and a second count from zero would take the bar back.
            extract(&im, "", &app_cryptex_root, ExtractOptions::default(), None)
                .map_err(|err| err.wrap("App cryptex"))?;
            drop(im);
            if device == MAC_DEVICE {
                let link_dir = root.join("System/Cryptexes");
                mkdir_all(&link_dir, 0o755)?;
                let link = link_dir.join("App");
                if fs::symlink_metadata(&link).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
                    symlink("../Volumes/Preboot/Cryptexes/App", &link)?;
                }
            }
        }
    }

    step("cache");
    crate::cache::patch_installed_cache(&cache_dir, device, root).map_err(|err| err.wrap("shared cache"))?;

    step("registry");
    install_registry(root, tree_path).map_err(|err| err.wrap("registry"))?;

    step("data");
    if device == MAC_DEVICE {
        prepare_macos_data(root).map_err(|err| err.wrap("macOS data volume"))?;
    } else {
        prepare_data(root, ikernel, false).map_err(|err| err.wrap("data volume"))?;
    }

    // What scripts/demo.sh marks a root it installed with.
    for marker in [".system-volume", "private/var/.data-volume"] {
        write_file(root.join(marker), &[], 0o644)?;
    }
    cleanup();
    step("done");
    Ok(())
}

pub fn progress_bytes(files: i64, bytes: i64) {
    println!("progress {bytes} {files}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v54_upgrade_never_consumes_an_original_firmware_directory() {
        let stage = crate::util::testutil::TempDir::new();
        let root = stage.path().join("root");
        fs::create_dir(&root).unwrap();
        let archive = stage.path().join("original.dmg.aea");
        fs::write(&archive, b"original").unwrap();
        let names = ["DeviceTree.v54ap.im4p", "original.dmg.aea", "other.dmg.aea"];
        assert!(install_v54_upgrade(stage.path(), &root, &archive, "99X1", names)
            .unwrap_err()
            .to_string()
            .contains("private V54"));
        assert_eq!(fs::read(archive).unwrap(), b"original");
        assert!(fs::read_dir(root).unwrap().next().is_none());
    }
    use crate::util::testutil::TempDir;

    #[test]
    fn v54_preserves_existing_root_disk_and_scratch() {
        let tmp = TempDir::new();
        let stage = tmp.path().canonicalize().unwrap();
        let root = stage.join("root");
        fs::create_dir(&root).unwrap();
        let install = || install_v54_image(&stage, &stage, &root, &stage).unwrap_err().to_string();
        let saved = root.join(".system-volume");
        fs::write(&saved, b"keep").unwrap();
        assert!(install().contains("empty staging root"));
        assert_eq!(fs::read(&saved).unwrap(), b"keep");
        fs::remove_file(saved).unwrap();
        for name in ["disks", "fwprep-scratch"] {
            let sibling = stage.join(name);
            symlink("missing", &sibling).unwrap();
            assert!(install().contains("already exists"));
            assert_eq!(fs::read_link(&sibling).unwrap(), Path::new("missing"));
            fs::remove_file(sibling).unwrap();
        }
    }

    #[test]
    fn v54_rejects_staging_symlinks_and_non_files() {
        let tmp = TempDir::new();
        let stage = tmp.path().canonicalize().unwrap();
        let root = stage.join("root");
        let tree = stage.join("DeviceTree");
        let ikernel = stage.join("ikernel");
        let image = stage.join("image");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&image).unwrap();
        fs::write(&tree, []).unwrap();
        fs::write(&ikernel, []).unwrap();
        let os = image.join("os.img");
        fs::write(&os, []).unwrap();
        let install = || install_v54_image(&image, &tree, &root, &ikernel).unwrap_err().to_string();
        let original = stage.join("original");
        for path in [&root, &tree, &ikernel, &image, &os] {
            fs::rename(path, &original).unwrap();
            symlink(&original, path).unwrap();
            assert!(install().contains("symlink"));
            fs::remove_file(path).unwrap();
            fs::rename(&original, path).unwrap();
        }
        fs::remove_file(&os).unwrap();
        fs::create_dir(&os).unwrap();
        assert!(install().contains("regular file"));
        assert!(fs::read_dir(root).unwrap().next().is_none());
    }

    #[test]
    fn test_firmware_table_and_members() {
        let phone = firmware_for(PHONE_DEVICE).unwrap();
        let tree_name = format!("{DEVICE_TREE_DIR}{}", phone.device_tree);
        let members = phone.members(&tree_name);
        assert_eq!(members.len(), 4);
        assert_eq!(members[0].name, "Firmware/all_flash/DeviceTree.d27ap.im4p");
        assert!(!members[0].stored);
        assert_eq!(members[1].name, APP_CRYPTEX_IMAGE);
        assert!(!members[1].stored);
        assert_eq!(members[2].name, CRYPTEX_IMAGE);
        assert!(members[2].stored);
        assert_eq!(members[3].name, SYSTEM_IMAGE);
        assert!(members[3].stored);

        let watch = firmware_for("Watch7,1").unwrap();
        let watch_tree = format!("{DEVICE_TREE_DIR}{}", watch.device_tree);
        let watch_members = watch.members(&watch_tree);
        assert_eq!(watch_members.len(), 2);
        assert_eq!(watch_members[0].name, "Firmware/all_flash/DeviceTree.n207sap.im4p");
        assert_eq!(watch_members[1].name, "141-08453-168.dmg.aea");

        let v54 = firmware_for(PHONE_V54_DEVICE).unwrap();
        let v54_tree = format!("{DEVICE_TREE_DIR}{}", v54.device_tree);
        let v54_members = v54.members(&v54_tree);
        assert_eq!(v54_members.len(), 4);
        assert_eq!(v54_members[0].name, "Firmware/all_flash/DeviceTree.v54ap.im4p");
        assert_eq!(v54_members[1].name, APP_CRYPTEX_IMAGE);
        assert!(!v54_members[1].stored);
        assert_eq!(v54_members[2].name, "141-10617-235.dmg.aea");
        assert_eq!(v54_members[3].name, "141-10103-223.dmg.aea");

        let pad = firmware_for("iPad14,1").unwrap();
        assert_eq!(pad.app_cryptex_image, APP_CRYPTEX_IMAGE);
        assert_eq!(pad.app_cryptex_size, APP_CRYPTEX_SIZE);

        let mac = firmware_for(MAC_DEVICE).unwrap();
        assert_eq!(mac.app_cryptex_image, "141-12233-179.dmg");
        assert_eq!(mac.app_cryptex_size, 54_525_952);
        assert!(firmware_for("Unknown1,1").is_none());
    }

    #[test]
    fn test_install_usage_and_unknown_device() {
        assert!(matches!(install(&[]), Err(Error::Usage)));
        let err = install(&[
            "-firmware".into(),
            "/tmp/fw".into(),
            "-root".into(),
            "/tmp/root".into(),
            "-ikernel".into(),
            "/tmp/ikernel".into(),
            "-device".into(),
            "NoSuch1,1".into(),
        ])
        .unwrap_err();
        assert_eq!(err.to_string(), "no firmware known for NoSuch1,1");
        let err = install(&[
            "-firmware".into(),
            "/tmp/fw".into(),
            "-root".into(),
            "/tmp/root".into(),
            "-ikernel".into(),
            "/tmp/ikernel".into(),
            "-device".into(),
            PHONE_V54_DEVICE.into(),
            "-build".into(),
            "99Z99".into(),
        ])
        .unwrap_err();
        assert_eq!(err.to_string(), "no firmware known for iPhone18,2 build 99Z99");
    }

    #[test]
    fn test_firmware_for_build_24c69_and_24b156() {
        // Default firmware_for("iPhone18,2") remains 24B156 for S24 Ultra backward compatibility.
        let v54_default = firmware_for(PHONE_V54_DEVICE).unwrap();
        assert_eq!(v54_default.system_image, "141-10103-223.dmg.aea");
        assert_eq!(v54_default.cryptex_image, "141-10617-235.dmg.aea");
        assert_eq!(v54_default.device_tree_size, 68_474);
        assert_eq!(firmware_for_build(PHONE_V54_DEVICE, ""), Some(v54_default));
        assert_eq!(firmware_for_build(PHONE_V54_DEVICE, V54_24B156_BUILD), Some(v54_default));

        // 24C69 (iOS 27.3) matches profiles/ios-27.3-iPhone18,2.toml exactly.
        let v54_24c69 = firmware_for_build(PHONE_V54_DEVICE, V54_24C69_BUILD).unwrap();
        assert_eq!(v54_24c69, V54_24C69_FIRMWARE);
        assert_eq!(v54_24c69.ipsw_size, 13_380_082_944);
        assert_eq!(v54_24c69.system_image, "141-82188-100.dmg.aea");
        assert_eq!(v54_24c69.system_size, 9_395_240_960);
        assert_eq!(v54_24c69.cryptex_image, "141-81272-109.dmg.aea");
        assert_eq!(v54_24c69.cryptex_size, 2_483_027_968);
        assert_eq!(v54_24c69.app_cryptex_image, "141-82350-110.dmg");
        assert_eq!(v54_24c69.app_cryptex_size, 18_874_368);
        assert_eq!(v54_24c69.device_tree, "DeviceTree.v54ap.im4p");
        assert_eq!(v54_24c69.device_tree_size, 68_429);

        let tree_name = format!("{DEVICE_TREE_DIR}{}", v54_24c69.device_tree);
        let members = v54_24c69.members(&tree_name);
        assert_eq!(members.len(), 4);
        assert_eq!(members[0].name, "Firmware/all_flash/DeviceTree.v54ap.im4p");
        assert_eq!(members[0].size, 68_429);
        assert!(!members[0].stored);
        assert_eq!(members[1].name, "141-82350-110.dmg");
        assert_eq!(members[1].size, 18_874_368);
        assert!(!members[1].stored);
        assert_eq!(members[2].name, "141-81272-109.dmg.aea");
        assert_eq!(members[2].size, 2_483_027_968);
        assert!(members[2].stored);
        assert_eq!(members[3].name, "141-82188-100.dmg.aea");
        assert_eq!(members[3].size, 9_395_240_960);
        assert!(members[3].stored);

        assert!(firmware_for_build(PHONE_V54_DEVICE, "99Z99").is_none());
        assert!(firmware_for_build("Unknown1,1", V54_24C69_BUILD).is_none());
    }

    #[test]
    fn resolve_v54_firmware_dir_supports_aea_decrypted_dmg_and_plain_img_layouts() {
        let tmp = TempDir::new();
        let base = tmp.path().canonicalize().unwrap();

        // Layout 1: AEA archives + flat DeviceTree + AppOS dmg (direct `image fetch` output).
        let aea_dir = base.join("aea-24c69");
        fs::create_dir(&aea_dir).unwrap();
        fs::write(aea_dir.join(V54_24C69_DEVICE_TREE), b"dt").unwrap();
        fs::write(aea_dir.join(V54_24C69_SYSTEM_IMAGE), b"os").unwrap();
        fs::write(aea_dir.join(V54_24C69_CRYPTEX_IMAGE), b"sys").unwrap();
        fs::write(aea_dir.join(V54_24C69_APP_CRYPTEX_IMAGE), b"app").unwrap();
        let resolved = resolve_v54_firmware_dir(&aea_dir, V54_24C69_BUILD, None).unwrap();
        assert_eq!(resolved.build, V54_24C69_BUILD);
        assert_eq!(resolved.device_tree, aea_dir.join(V54_24C69_DEVICE_TREE));
        assert_eq!(resolved.system, aea_dir.join(V54_24C69_SYSTEM_IMAGE));
        assert_eq!(resolved.cryptex, aea_dir.join(V54_24C69_CRYPTEX_IMAGE));
        assert_eq!(resolved.app_cryptex, Some(aea_dir.join(V54_24C69_APP_CRYPTEX_IMAGE)));

        // Layout 2: decrypted .dmg images + nested Firmware/all_flash/DeviceTree + no AppOS.
        let dmg_dir = base.join("dmg-24c69");
        fs::create_dir_all(dmg_dir.join(DEVICE_TREE_DIR)).unwrap();
        fs::write(dmg_dir.join(DEVICE_TREE_DIR).join(V54_24C69_DEVICE_TREE), b"dt").unwrap();
        fs::write(dmg_dir.join("141-82188-100.dmg"), b"os").unwrap();
        fs::write(dmg_dir.join("141-81272-109.dmg"), b"sys").unwrap();
        let resolved = resolve_v54_firmware_dir(&dmg_dir, V54_24C69_BUILD, None).unwrap();
        assert_eq!(resolved.device_tree, dmg_dir.join(DEVICE_TREE_DIR).join(V54_24C69_DEVICE_TREE));
        assert_eq!(resolved.system, dmg_dir.join("141-82188-100.dmg"));
        assert_eq!(resolved.cryptex, dmg_dir.join("141-81272-109.dmg"));
        assert_eq!(resolved.app_cryptex, None);

        // Layout 3: plain os.img/systemos.img/app.img with explicit DeviceTree override.
        let plain_dir = base.join("plain-24c69");
        fs::create_dir(&plain_dir).unwrap();
        let dt_override = base.join("override.im4p");
        fs::write(&dt_override, b"dt").unwrap();
        fs::write(plain_dir.join("os.img"), b"os").unwrap();
        fs::write(plain_dir.join("systemos.img"), b"sys").unwrap();
        fs::write(plain_dir.join("app.img"), b"app").unwrap();
        let resolved = resolve_v54_firmware_dir(&plain_dir, V54_24C69_BUILD, Some(&dt_override)).unwrap();
        assert_eq!(resolved.device_tree, dt_override);
        assert_eq!(resolved.system, plain_dir.join("os.img"));
        assert_eq!(resolved.cryptex, plain_dir.join("systemos.img"));
        assert_eq!(resolved.app_cryptex, Some(plain_dir.join("app.img")));

        // Symlinked inputs and non-empty staging root are rejected without touching originals.
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("keep"), b"keep").unwrap();
        let ikernel = base.join("ikernel");
        fs::write(&ikernel, b"ik").unwrap();
        assert!(install_v54_fresh(&aea_dir, None, &root, &ikernel, V54_24C69_BUILD)
            .unwrap_err()
            .to_string()
            .contains("empty staging root"));
        assert_eq!(fs::read(aea_dir.join(V54_24C69_SYSTEM_IMAGE)).unwrap(), b"os");
        assert_eq!(fs::read(root.join("keep")).unwrap(), b"keep");
    }
}
