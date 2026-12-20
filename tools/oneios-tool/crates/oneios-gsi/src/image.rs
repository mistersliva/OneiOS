//! Host-side standalone Project Treble GSI image builder (zero root required on Linux).
//!
//! Takes any base TrebleDroid / AOSP / LineageOS GSI image (sparse or raw ext4, or EROFS),
//! extracts it without `mount`, runs `transform_rootfs` (iKernel 27.3 `24C69`, zero Gunyah),
//! optionally embeds a verified Apple-free runtime payload, repacks an ext4 image (sparse by
//! default via `img2simg`), and writes `.sha256` + `.json` metadata.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::transform::{locate_system_dir, transform_rootfs, TransformOptions, TransformReport};

const SPARSE_MAGIC: u32 = 0xed26_ff3a;
const EXT4_MAGIC_OFFSET: u64 = 0x438;
const EXT4_MAGIC: u16 = 0xef53;
const EROFS_MAGIC_OFFSET: u64 = 0x400;
const EROFS_MAGIC: u32 = 0xe0f5_e1e2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    AndroidSparse,
    Ext4,
    Erofs,
    Unknown,
}

impl ImageFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AndroidSparse => "sparse",
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ImageBuildOptions {
    pub base_image: PathBuf,
    pub out_image: PathBuf,
    pub raw_only: bool,
    pub size_mib: Option<u64>,
    pub stage_runtime: Option<PathBuf>,
    pub transform: TransformOptions,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImageBuildReport {
    pub out_image: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub sparse: bool,
    pub base_format: ImageFormat,
    pub embedded_runtime: bool,
    pub transform: TransformReport,
}

/// Inspect magic bytes to classify a GSI image (Android sparse, raw ext4, or EROFS).
pub fn detect_image_format(path: &Path) -> Result<ImageFormat> {
    let mut f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut head = [0u8; 4];
    if f.read_exact(&mut head).is_ok() && u32::from_le_bytes(head) == SPARSE_MAGIC {
        return Ok(ImageFormat::AndroidSparse);
    }
    if f.seek(SeekFrom::Start(EXT4_MAGIC_OFFSET)).is_ok() {
        let mut ext_magic = [0u8; 2];
        if f.read_exact(&mut ext_magic).is_ok() && u16::from_le_bytes(ext_magic) == EXT4_MAGIC {
            return Ok(ImageFormat::Ext4);
        }
    }
    if f.seek(SeekFrom::Start(EROFS_MAGIC_OFFSET)).is_ok() {
        let mut erofs_magic = [0u8; 4];
        if f.read_exact(&mut erofs_magic).is_ok() && u32::from_le_bytes(erofs_magic) == EROFS_MAGIC {
            return Ok(ImageFormat::Erofs);
        }
    }
    Ok(ImageFormat::Unknown)
}

fn run_tool(program: &str, args: &[&str], hint: &str) -> Result<()> {
    let output =
        Command::new(program).args(args).output().with_context(|| format!("failed to run {program} ({hint})"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "{program} {} failed (status {:?}): {}{}",
            args.join(" "),
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(())
}

fn dir_size_bytes(dir: &Path) -> Result<u64> {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).with_context(|| format!("read dir {}", cur.display()))? {
            let entry = entry?;
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_dir() {
                total = total.saturating_add(4096);
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len().max(4096));
            }
        }
    }
    Ok(total)
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("mkdir {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("read {}", src.display()))? {
        let entry = entry?;
        let s = entry.path();
        let d = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&s)?;
        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&s)?;
                if d.exists() || fs::symlink_metadata(&d).is_ok() {
                    let _ = fs::remove_file(&d);
                }
                std::os::unix::fs::symlink(&target, &d)?;
            }
        } else if meta.file_type().is_dir() {
            copy_tree(&s, &d)?;
        } else {
            fs::copy(&s, &d).with_context(|| format!("copy {} -> {}", s.display(), d.display()))?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&d, meta.permissions());
            }
        }
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Build a flashable OneiOS iKernel Project Treble GSI image from a base GSI image on the host.
pub fn build_gsi_image(opts: &ImageBuildOptions) -> Result<ImageBuildReport> {
    if !opts.base_image.is_file() {
        bail!("base GSI image not found: {}", opts.base_image.display());
    }
    if let Some(parent) = opts.out_image.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
        }
    }

    // Refuse Apple files immediately before doing any heavy unpacking if --stage-runtime is requested.
    if let Some(rt_dir) = &opts.stage_runtime {
        if !rt_dir.is_dir() {
            bail!("runtime stage directory not found: {}", rt_dir.display());
        }
        if let Err(stop) = oneios_package::pack::check(rt_dir) {
            bail!("refusing to embed runtime stage into GSI: {stop:?}");
        }
    }

    let base_format = detect_image_format(&opts.base_image)?;
    let work_dir = opts
        .out_image
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".oneios-gsi-work-{}", std::process::id()));
    let _guard = TempDirGuard(work_dir.clone());
    fs::create_dir_all(&work_dir).with_context(|| format!("mkdir {}", work_dir.display()))?;

    let raw_in = if base_format == ImageFormat::AndroidSparse {
        let unpacked = work_dir.join("base.raw.img");
        run_tool(
            "simg2img",
            &[opts.base_image.to_str().unwrap_or(""), unpacked.to_str().unwrap_or("")],
            "install android-sdk-libsparse-utils / android-tools",
        )?;
        unpacked
    } else {
        opts.base_image.clone()
    };

    let fs_format = detect_image_format(&raw_in)?;
    let rootfs = work_dir.join("rootfs");
    fs::create_dir_all(&rootfs)?;

    match fs_format {
        ImageFormat::Ext4 => {
            let cmd = format!("rdump / {}", rootfs.display());
            run_tool("debugfs", &["-R", &cmd, raw_in.to_str().unwrap_or("")], "install e2fsprogs (debugfs)")?;
            // debugfs rdump leaves synthetic lost+found; clean it before mke2fs recreates it.
            let lf = rootfs.join("lost+found");
            if lf.is_dir() {
                let _ = fs::remove_dir_all(&lf);
            }
        }
        ImageFormat::Erofs => {
            let extract_arg = format!("--extract={}", rootfs.display());
            run_tool("fsck.erofs", &[&extract_arg, raw_in.to_str().unwrap_or("")], "install erofs-utils (fsck.erofs)")?;
        }
        other => bail!(
            "unsupported base GSI filesystem ({:?}) for {}: expected Android sparse, ext4, or EROFS",
            other,
            opts.base_image.display()
        ),
    }

    let transform = transform_rootfs(&rootfs, &opts.transform)?;

    let mut embedded_runtime = false;
    if let Some(rt_dir) = &opts.stage_runtime {
        let sys = locate_system_dir(&rootfs)?;
        copy_tree(rt_dir, &sys.join("etc/oneios/runtime"))?;
        embedded_runtime = true;
    }

    // Compute ext4 partition size with generous metadata/free-block headroom.
    let content_bytes = dir_size_bytes(&rootfs)?;
    let auto_mib = ((content_bytes / (1024 * 1024)) * 5 / 4).saturating_add(96).max(64);
    let size_mib = opts.size_mib.unwrap_or(auto_mib).max(16);

    let raw_out = work_dir.join("oneios-gsi.raw.img");
    {
        let f = fs::File::create(&raw_out).with_context(|| format!("create {}", raw_out.display()))?;
        f.set_len(size_mib * 1024 * 1024)?;
    }

    let mke2fs_args = [
        "-t",
        "ext4",
        "-b",
        "4096",
        "-L",
        "system",
        "-O",
        "^metadata_csum",
        "-d",
        rootfs.to_str().unwrap_or(""),
        "-F",
        raw_out.to_str().unwrap_or(""),
    ];
    let has_fakeroot = Command::new("which").arg("fakeroot").output().is_ok_and(|o| o.status.success());
    if has_fakeroot {
        let mut args = vec!["mke2fs"];
        args.extend_from_slice(&mke2fs_args);
        run_tool("fakeroot", &args, "install fakeroot + e2fsprogs (mke2fs)")?;
    } else {
        run_tool("mke2fs", &mke2fs_args, "install e2fsprogs (mke2fs)")?;
    }

    // Apply Android fs_config ownership (root:root / root:shell) and SELinux security.selinux
    // xattrs when e2fsdroid is installed on the host. Without root ownership Android init
    // refuses to parse /system/etc/init/*.rc on boot.
    let has_e2fsdroid = Command::new("which").arg("e2fsdroid").output().is_ok_and(|o| o.status.success());
    if has_e2fsdroid {
        let sys_dir = locate_system_dir(&rootfs).ok();
        let mut combined_fc = String::from("/.* u:object_r:system_file:s0\n");
        let mut has_fc = false;
        if let Some(sys) = &sys_dir {
            for rel in [
                "etc/selinux/plat_file_contexts",
                "system_ext/etc/selinux/system_ext_file_contexts",
                "product/etc/selinux/product_file_contexts",
            ] {
                let p = sys.join(rel);
                if let Ok(text) = fs::read_to_string(&p) {
                    combined_fc.push_str(&text);
                    if !combined_fc.ends_with('\n') {
                        combined_fc.push('\n');
                    }
                    has_fc = true;
                }
            }
        }
        let mut e2_args: Vec<String> = vec!["-e".into(), "-T".into(), "0".into()];
        if has_fc {
            let fc_tmp = work_dir.join("combined_file_contexts");
            fs::write(&fc_tmp, &combined_fc).with_context(|| format!("write {}", fc_tmp.display()))?;
            e2_args.push("-S".into());
            e2_args.push(fc_tmp.to_string_lossy().into_owned());
        }
        e2_args.push("-a".into());
        e2_args.push("/".into());
        e2_args.push(raw_out.to_string_lossy().into_owned());
        let e2_refs: Vec<&str> = e2_args.iter().map(String::as_str).collect();
        run_tool("e2fsdroid", &e2_refs, "install android-tools (e2fsdroid)")?;
    }

    // Run e2fsck (rc 0, 1, 2 are non-fatal).
    let fsck = Command::new("e2fsck").args(["-fy", raw_out.to_str().unwrap_or("")]).output();
    if let Ok(out) = fsck {
        if out.status.code().unwrap_or(0) >= 4 {
            bail!("e2fsck failed on generated GSI: {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    let sparse = if opts.raw_only {
        fs::rename(&raw_out, &opts.out_image).or_else(|_| fs::copy(&raw_out, &opts.out_image).map(|_| ()))?;
        false
    } else if Command::new("img2simg").arg("--help").output().is_ok()
        || Command::new("which").arg("img2simg").output().is_ok_and(|o| o.status.success())
    {
        run_tool(
            "img2simg",
            &[raw_out.to_str().unwrap_or(""), opts.out_image.to_str().unwrap_or("")],
            "install android-tools (img2simg)",
        )?;
        true
    } else {
        fs::rename(&raw_out, &opts.out_image).or_else(|_| fs::copy(&raw_out, &opts.out_image).map(|_| ()))?;
        false
    };

    let size_bytes = fs::metadata(&opts.out_image)?.len();
    let sha256 = sha256_file(&opts.out_image)?;
    let report = ImageBuildReport {
        out_image: opts.out_image.clone(),
        sha256: sha256.clone(),
        size_bytes,
        sparse,
        base_format,
        embedded_runtime,
        transform,
    };

    let file_name = opts.out_image.file_name().and_then(|s| s.to_str()).unwrap_or("oneios-gsi.img");
    let sha_path = PathBuf::from(format!("{}.sha256", opts.out_image.display()));
    fs::write(&sha_path, format!("{sha256}  {file_name}\n"))?;
    let meta_path = PathBuf::from(format!("{}.json", opts.out_image.display()));
    fs::write(&meta_path, serde_json::to_string_pretty(&report)? + "\n")?;

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oneios-gsi-img-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn builds_real_sparse_gsi_from_ext4_without_root() {
        // Requires e2fsprogs (mke2fs, debugfs) on Linux host.
        if Command::new("mke2fs").arg("-V").output().is_err() || Command::new("debugfs").arg("-V").output().is_err() {
            return;
        }
        let dir = temp_dir("e2e");
        let seed_root = dir.join("seed");
        let sys = seed_root.join("system");
        for d in [
            "framework",
            "app",
            "bin",
            "etc/init/hw",
            "etc/selinux",
            "apex/com.android.runtime",
            "apex/com.android.virt",
        ] {
            fs::create_dir_all(sys.join(d)).unwrap();
        }
        fs::write(sys.join("etc/init/lmkd.rc"), "service lmkd\n").unwrap();
        fs::write(sys.join("etc/init/servicemanager.rc"), "service sm\n").unwrap();
        fs::write(sys.join("etc/init/hw/init.rc"), "on boot\n    class_start hal\n    start zygote\n").unwrap();
        fs::write(sys.join("build.prop"), "ro.build.type=userdebug\n").unwrap();

        let base_img = dir.join("base.img");
        {
            let f = fs::File::create(&base_img).unwrap();
            f.set_len(16 * 1024 * 1024).unwrap();
        }
        run_tool(
            "mke2fs",
            &["-t", "ext4", "-b", "4096", "-d", seed_root.to_str().unwrap(), "-F", base_img.to_str().unwrap()],
            "mke2fs",
        )
        .unwrap();

        assert_eq!(detect_image_format(&base_img).unwrap(), ImageFormat::Ext4);

        let out_img = dir.join("oneios-ikernel-27.3-gsi.img");
        let report = build_gsi_image(&ImageBuildOptions {
            base_image: base_img,
            out_image: out_img.clone(),
            raw_only: false,
            size_mib: Some(16),
            stage_runtime: None,
            transform: TransformOptions::default(),
        })
        .unwrap();

        assert!(out_img.is_file());
        assert_eq!(report.transform.engine, "ikernel");
        assert_eq!(report.transform.ios_build, "24C69");
        assert_eq!(report.transform.removed_apex, 1);
        assert!(PathBuf::from(format!("{}.sha256", out_img.display())).is_file());
        assert!(PathBuf::from(format!("{}.json", out_img.display())).is_file());
        if report.sparse {
            assert_eq!(detect_image_format(&out_img).unwrap(), ImageFormat::AndroidSparse);
        } else {
            assert_eq!(detect_image_format(&out_img).unwrap(), ImageFormat::Ext4);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
