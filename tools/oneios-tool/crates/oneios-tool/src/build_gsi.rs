//! `oneios-tool build gsi`: pure-Rust Project Treble GSI builder (iOS 27.3 `24C69` + iKernel).
//!
//! Replaces the shell-based `scripts/treble/build-gsi.sh` builder with a single Rust build
//! interface supporting:
//! - `oneios-tool build gsi transform <ROOTFS_DIR>`
//! - `oneios-tool build gsi image --base <BASE.img> --out <OUT.img>`
//! - `oneios-tool build gsi assets --out <DIR>`

use clap::{Parser, Subcommand};
use oneios_common::job;
use oneios_gsi::assets::{render_treble_init, render_treble_rc, resolve_seclabel};
use oneios_gsi::{
    build_gsi_image, transform_rootfs, GsiEngine, ImageBuildOptions, SeclabelMode, TransformOptions, DEFAULT_IOS_BUILD,
};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "oneios-tool build gsi", about = "Build or transform an iOS 27.3 iKernel Project Treble GSI")]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Transform an extracted Android system rootfs directory into an OneiOS iKernel Treble GSI
    Transform {
        /// Extracted Android system rootfs directory (System-As-Root or direct /system)
        rootfs: PathBuf,
        /// Target runtime engine (default: ikernel; Gunyah virtualization is excluded)
        #[arg(long, value_enum, default_value = "ikernel")]
        engine: GsiEngine,
        /// Target iOS build tag (default: 24C69 = iOS 27.3)
        #[arg(long, default_value = DEFAULT_IOS_BUILD)]
        ios_build: String,
        /// SELinux label mode for the oneios_treble init service
        #[arg(long, value_enum, default_value = "auto")]
        seclabel: SeclabelMode,
    },
    /// Build a standalone flashable sparse (or --raw) OneiOS iKernel GSI image from a base Treble GSI
    Image {
        /// Input base TrebleDroid/AOSP/LineageOS GSI image (sparse or raw ext4, or EROFS)
        #[arg(long, value_name = "IMG")]
        base: PathBuf,
        /// Output OneiOS GSI image path
        #[arg(long, value_name = "IMG")]
        out: PathBuf,
        /// Skip Android sparse conversion (img2simg) and output raw ext4
        #[arg(long)]
        raw: bool,
        /// Explicit ext4 partition size in MiB (default: auto-sized with headroom)
        #[arg(long)]
        size_mib: Option<u64>,
        /// Optional Apple-free runtime stage directory to pre-bundle into /system/etc/oneios/runtime (refuses Apple files)
        #[arg(long, value_name = "DIR")]
        stage_runtime: Option<PathBuf>,
        /// Target runtime engine (default: ikernel; Gunyah virtualization is excluded)
        #[arg(long, value_enum, default_value = "ikernel")]
        engine: GsiEngine,
        /// Target iOS build tag (default: 24C69 = iOS 27.3)
        #[arg(long, default_value = DEFAULT_IOS_BUILD)]
        ios_build: String,
        /// SELinux label mode for the oneios_treble init service
        #[arg(long, value_enum, default_value = "auto")]
        seclabel: SeclabelMode,
    },
    /// Emit rendered oneios-treble.rc and oneios-treble-init scripts into a directory
    Assets {
        /// Output directory
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Target runtime engine (default: ikernel)
        #[arg(long, value_enum, default_value = "ikernel")]
        engine: GsiEngine,
        /// Target iOS build tag (default: 24C69 = iOS 27.3)
        #[arg(long, default_value = DEFAULT_IOS_BUILD)]
        ios_build: String,
        /// SELinux label mode
        #[arg(long, value_enum, default_value = "auto")]
        seclabel: SeclabelMode,
    },
}

pub fn run(_root: &Path, argv: &[String]) -> i32 {
    let args = match Args::try_parse_from(std::iter::once("build gsi").chain(argv.iter().map(String::as_str))) {
        Ok(a) => a,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 };
        }
    };
    match execute(args.command) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("build gsi: {err}");
            1
        }
    }
}

fn execute(cmd: Command) -> Result<(), String> {
    match cmd {
        Command::Transform { rootfs, engine, ios_build, seclabel } => {
            job::step("transform Treble GSI rootfs");
            let report = transform_rootfs(&rootfs, &TransformOptions { engine, ios_build, seclabel })
                .map_err(|e| format!("{e:#}"))?;
            println!(
                "build gsi: transformed {} (engine={}, ios_build={}, seclabel={}, removed_dirs={}, removed_rcs={}, removed_apex={}, kept_apex={})",
                report.sys_dir.display(),
                report.engine,
                report.ios_build,
                report.seclabel.as_deref().unwrap_or("none"),
                report.removed_dirs,
                report.removed_rcs,
                report.removed_apex,
                report.kept_apex
            );
            Ok(())
        }
        Command::Image { base, out, raw, size_mib, stage_runtime, engine, ios_build, seclabel } => {
            job::step(&format!("build iKernel {} Treble GSI from {}", ios_build, base.display()));
            let report = build_gsi_image(&ImageBuildOptions {
                base_image: base,
                out_image: out,
                raw_only: raw,
                size_mib,
                stage_runtime,
                transform: TransformOptions { engine, ios_build, seclabel },
            })
            .map_err(|e| format!("{e:#}"))?;
            println!(
                "build gsi: wrote {} ({} bytes, sparse={}, engine={}, ios_build={}, sha256={})",
                report.out_image.display(),
                report.size_bytes,
                report.sparse,
                report.transform.engine,
                report.transform.ios_build,
                report.sha256
            );
            Ok(())
        }
        Command::Assets { out, engine, ios_build, seclabel } => {
            job::step("emit Treble GSI init assets");
            fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
            let label = resolve_seclabel(seclabel, None);
            let rc = render_treble_rc(engine, &ios_build, label).map_err(|e| format!("{e:#}"))?;
            let init = render_treble_init(engine);
            fs::write(out.join("oneios-treble.rc"), rc).map_err(|e| format!("write oneios-treble.rc: {e}"))?;
            fs::write(out.join("oneios-treble-init"), init).map_err(|e| format!("write oneios-treble-init: {e}"))?;
            println!("build gsi: wrote Treble init assets to {}", out.display());
            Ok(())
        }
    }
}
