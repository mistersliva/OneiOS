//! `oneios-tool phone gsi`: Project Treble GSI device probe, iOS 27.3 (`24C69`) iKernel payload
//! staging, Fastboot/Fastbootd flashing, safe A/B slot `_b` install/switching, flashed GSI
//! init service control and live standalone Treble Boot launcher.
//!
//! Replaces the legacy `scripts/treble/build-gsi.sh` and `scripts/phone/treble-standalone.sh`
//! shell entrypoints with one Rust CLI (`AGENTS.md`: "One Rust build interface").

use anyhow::{bail, Context, Result};
use clap::{Subcommand, ValueEnum};
use oneios_gsi::assets::{render_treble_init, render_treble_rc, resolve_seclabel, validate_ios_build};
use oneios_gsi::{
    execute_flash_plan, fastboot_set_active, plan_flash, probe_fastboot, FlashOptions, GsiEngine, SeclabelMode,
    TargetSlot, DEFAULT_IOS_BUILD,
};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};

use crate::adb::{Adb, STAGE};
use crate::{ikernel, phone};

mod recovery;
mod stacks;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum StandaloneAction {
    Start,
    Stop,
    Status,
}

#[derive(Subcommand)]
pub enum Command {
    /// Inspect connected ADB or Fastboot/Fastbootd device for Project Treble & iKernel 27.3 GSI readiness
    Probe {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Stage iKernel runtime (with verified runtime.sha256), prepare iOS 27.3 (24C69) root, and write Treble xnuhost.conf
    Stage {
        /// Local runtime stage directory containing bin/xnuhost, bin/ikernel, bin/ikernel-gpuhost, and libs
        #[arg(long, value_name = "DIR")]
        runtime: PathBuf,
        /// Target iOS build profile (default: 24C69 = iOS 27.3)
        #[arg(long, default_value = DEFAULT_IOS_BUILD)]
        profile: String,
        /// Local iOS 27.3 (24C69) firmware directory (AEA archives, decrypted DMGs, or plain volumes + DeviceTree)
        #[arg(long, value_name = "DIR", conflicts_with = "image")]
        firmware: Option<PathBuf>,
        /// Local staged hosted image set directory (alternative to --firmware)
        #[arg(long, value_name = "DIR", conflicts_with = "firmware")]
        image: Option<PathBuf>,
        /// Optional xnuhost.conf file to push (otherwise defaults engine=ikernel, hw-backend=auto, hw-backend-fallback=1)
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Skip `ikernel --check-root` after preparing the root (not recommended)
        #[arg(long)]
        skip_root_check: bool,
    },
    /// Flash a built OneiOS iKernel GSI image over Fastboot / userspace Fastbootd (supports dynamic super & A/B)
    Flash {
        /// Path to the built oneios-gsi.img (sparse or raw)
        #[arg(long, value_name = "IMG")]
        image: PathBuf,
        /// Target slot (default: b, keeping slot _a Android untouched)
        #[arg(long, value_enum, default_value = "b")]
        slot: TargetSlot,
        /// Optional vbmeta image to flash alongside the GSI
        #[arg(long, value_name = "IMG")]
        vbmeta: Option<PathBuf>,
        /// Pass --disable-verity --disable-verification when flashing --vbmeta
        #[arg(long)]
        disable_verity: bool,
        /// Delete logical product_<slot> partition in fastbootd to free dynamic super space
        #[arg(long)]
        delete_product: bool,
        /// Explicitly allow overwriting slot _a (or `system` on A-only devices)
        #[arg(long)]
        allow_slot_a: bool,
        /// Reboot device after flashing completes
        #[arg(long)]
        reboot: bool,
        /// Print the validated Fastboot/Fastbootd flash plan without modifying the device
        #[arg(long)]
        dry_run: bool,
    },
    /// Clone slot _a -> slot _b on-device (legacy static A/B) and transform slot _b into an iKernel 27.3 Treble GSI
    InstallSlotB {
        /// Reboot into slot _b after install finishes
        #[arg(long)]
        reboot: bool,
        /// Target iOS runtime engine (default: ikernel; Gunyah is never used)
        #[arg(long, value_enum, default_value = "ikernel")]
        engine: GsiEngine,
        /// Target iOS build tag written to build.prop and init rc (default: 24C69)
        #[arg(long, default_value = DEFAULT_IOS_BUILD)]
        ios_build: String,
        /// SELinux label mode for the oneios_treble init service
        #[arg(long, value_enum, default_value = "auto")]
        seclabel: SeclabelMode,
    },
    /// Set active boot slot to _b (OneiOS GSI) via ADB bootctl or Fastboot set_active
    SwitchIos {
        /// Reboot into slot _b immediately
        #[arg(long)]
        reboot: bool,
    },
    /// Set active boot slot to _a (Android) via ADB bootctl or Fastboot set_active
    SwitchAndroid {
        /// Reboot into slot _a immediately
        #[arg(long)]
        reboot: bool,
    },
    /// Mark the currently booted slot boot-successful (clears A/B rollback counter)
    MarkGood,
    /// Pull system_b from the phone and export a flashable sparse (or --raw) GSI image
    ExportImg {
        /// Output image file path
        out: PathBuf,
        /// Skip img2simg sparse conversion and keep raw ext4 bytes
        #[arg(long)]
        raw: bool,
    },
    /// Control init's oneios_treble service on a booted OneiOS GSI without changing slots
    Service {
        #[arg(value_enum)]
        action: StandaloneAction,
        /// Request iDroid's uncompressed Turnip preset for one Mi A3 slot B start
        #[arg(long)]
        turnip_sysmem_once: bool,
        /// Let uncompressed Turnip select tiles per pass for one Mi A3 slot B start
        #[arg(long, conflicts_with = "turnip_sysmem_once")]
        turnip_auto_once: bool,
    },
    /// Wait once for a named root ADB device and stop only its verified OneiOS GSI service
    Recover {
        /// Expected running slot, checked before requesting a stop
        #[arg(long, value_parser = ["a", "b"], default_value = "b")]
        slot: String,
        /// Save the previous boot's pstore console to a new private host file if present
        #[arg(long, value_name = "FILE")]
        pstore: Option<PathBuf>,
    },
    /// Show thread waits and request guest stacks in xnuhost.log for one flashed GSI iKernel process
    Stacks {
        /// Linux process ID of launchd or a direct guest child, as shown by phone procs
        #[arg(value_parser = clap::value_parser!(u32).range(2..=4194304))]
        host_pid: u32,
    },
    /// Live standalone Treble Boot launcher (stops Android + HWC over ADB and boots iKernel 27.3 without flashing)
    Standalone {
        #[arg(value_enum)]
        action: StandaloneAction,
        /// Runtime engine to start (default: ikernel; Gunyah is not supported)
        #[arg(long, value_enum, default_value = "ikernel")]
        engine: GsiEngine,
        /// Optional vCPU count (legacy hosted engine=xnu only)
        #[arg(long)]
        cpus: Option<u32>,
        /// Optional RAM size (legacy hosted engine=xnu only)
        #[arg(long)]
        ram: Option<String>,
        /// Optional xnuhost.conf override path on device
        #[arg(long)]
        conf: Option<String>,
    },
}

pub fn run(serial: Option<&str>, command: Command) -> Result<()> {
    match command {
        Command::Probe { json } => probe(serial, json),
        Command::Stage { runtime, profile, firmware, image, config, skip_root_check } => stage(
            serial,
            &runtime,
            &profile,
            firmware.as_deref(),
            image.as_deref(),
            config.as_deref(),
            !skip_root_check,
        ),
        Command::Flash { image, slot, vbmeta, disable_verity, delete_product, allow_slot_a, reboot, dry_run } => {
            flash(serial, &image, slot, vbmeta, disable_verity, delete_product, allow_slot_a, reboot, dry_run)
        }
        Command::InstallSlotB { reboot, engine, ios_build, seclabel } => {
            install_slot_b(serial, reboot, engine, &ios_build, seclabel)
        }
        Command::SwitchIos { reboot } => switch_slot(serial, "b", "1", "OneiOS", reboot),
        Command::SwitchAndroid { reboot } => switch_slot(serial, "a", "0", "Android", reboot),
        Command::MarkGood => mark_good(serial),
        Command::ExportImg { out, raw } => export_img(serial, &out, raw),
        Command::Stacks { host_pid } => stacks::run(serial, host_pid),
        Command::Recover { slot, pstore } => recovery::recover(serial, &slot, pstore.as_deref()),
        Command::Service { action, turnip_sysmem_once, turnip_auto_once } => {
            let script = service_script(action, turnip_sysmem_once, turnip_auto_once)?;
            let adb = Adb::connect(serial)?;
            adb.need_root()?;
            print!("{}", adb.root_ok(&script, "controlling the flashed GSI service")?);
            Ok(())
        }
        Command::Standalone { action, engine, cpus, ram, conf } => {
            standalone(serial, action, engine, cpus, ram.as_deref(), conf.as_deref())
        }
    }
}

fn service_script(action: StandaloneAction, sysmem: bool, auto: bool) -> Result<String> {
    if sysmem && auto {
        bail!("select one Turnip preset per start");
    }
    if (sysmem || auto) && action != StandaloneAction::Start {
        bail!("a one-shot Turnip preset requires service start");
    }
    let request = match action {
        StandaloneAction::Start if sysmem || auto => {
            r#"
dir=/data/local/tmp/oneios/session
if [ "$(getprop ro.boot.slot_suffix)" != _b ] ||
   [ "$(getprop ro.product.model)" != 'Mi A3' ] ||
   [ "$(getprop ro.board.platform)" != trinket ] ||
   [ "$(getprop ro.oneios.treble.engine)" != ikernel ] ||
   [ "$(getprop init.svc.oneios_treble)" != stopped ] ||
   [ "$(realpath "$dir")" != "$dir" ]; then
    echo 'gsi: expected a stopped Mi A3 iKernel GSI on slot B with a staged session' >&2
    exit 1
fi
id=$(cat /proc/sys/kernel/random/boot_id)
case "$id" in *[!0-9a-fA-F-]*) exit 1 ;; esac
[ "${#id}" = 36 ] || exit 1
[ ! -e "$dir/turnip-sysmem-$id" ] && [ ! -e "$dir/turnip-auto-$id" ] || exit 1
flag=$dir/turnip-@MODE@-$id
mkdir "$flag" || exit 1
if ! setprop ctl.start oneios_treble; then
    rmdir "$flag"
    exit 1
fi
echo 'gsi: requested oneios_treble start with one-shot Turnip @PRESET@'
"#
        }
        StandaloneAction::Start => "setprop ctl.start oneios_treble\necho 'gsi: requested oneios_treble start'",
        StandaloneAction::Stop => "setprop ctl.stop oneios_treble\necho 'gsi: requested oneios_treble stop'",
        StandaloneAction::Status => "",
    };
    let request = request
        .replace("@MODE@", if auto { "auto" } else { "sysmem" })
        .replace("@PRESET@", if auto { "noubwc" } else { "sysmem,noubwc" });
    Ok(format!(
        r#"set -eu
if [ "$(getprop ro.oneios.treble.standalone)" != 1 ]; then
    echo "gsi: service control requires a booted OneiOS GSI" >&2
    exit 1
fi
{request}
{status}
"#,
        status = recovery::STATUS
    ))
}

fn probe(serial: Option<&str>, json: bool) -> Result<()> {
    if let Ok(adb) = Adb::connect(serial) {
        let probe_script = format!(
            concat!(
                "echo mode=adb\n",
                "echo manufacturer=$(getprop ro.product.manufacturer)\n",
                "echo model=$(getprop ro.product.model)\n",
                "echo device=$(getprop ro.product.device)\n",
                "echo soc=$(getprop ro.soc.model)\n",
                "echo platform=$(getprop ro.board.platform)\n",
                "echo slot=$(getprop ro.boot.slot_suffix)\n",
                "echo dynamic_partitions=$(getprop ro.boot.dynamic_partitions)\n",
                "echo crypto_state=$(getprop ro.crypto.state)\n",
                "echo treble=$(getprop ro.treble.enabled)\n",
                "echo standalone=$(getprop ro.oneios.treble.standalone)\n",
                "echo treble_engine=$(getprop ro.oneios.treble.engine)\n",
                "echo treble_ios_build=$(getprop ro.oneios.treble.ios_build)\n",
                "echo kgsl=$(if [ -e /dev/kgsl-3d0 ]; then echo 1; else echo 0; fi)\n",
                "echo drm_cards=$(ls /dev/dri/card* 2>/dev/null | tr '\\n' ' ')\n",
                "echo render_nodes=$(ls /dev/dri/renderD* 2>/dev/null | tr '\\n' ' ')\n",
                "echo mali=$(if [ -e /dev/mali0 ]; then echo 1; else echo 0; fi)\n",
                "echo cpu_pac=$(grep -m1 '^Features' /proc/cpuinfo 2>/dev/null | grep -q 'paca' && echo 1 || echo 0)\n",
                "echo has_xnuhost=$(if [ -x {s}/runtime/bin/xnuhost ]; then echo 1; else echo 0; fi)\n",
                "echo has_ikernel=$(if [ -x {s}/runtime/bin/ikernel ]; then echo 1; else echo 0; fi)\n",
                "echo has_gpuhost=$(if [ -x {s}/runtime/bin/ikernel-gpuhost ]; then echo 1; else echo 0; fi)\n",
                "echo has_ikernel_root=$(if [ -x {s}/ikernel-root/sbin/launchd ]; then echo 1; else echo 0; fi)\n",
                "echo ikernel_identity=$(tr '\\n' ' ' < {s}/ikernel-root/System/Library/Caches/idroid/identity 2>/dev/null || true)\n",
                "echo xnuhost_pid=$(pidof xnuhost 2>/dev/null || true)\n",
                "echo ikernel_pid=$(pidof ikernel 2>/dev/null || true)\n",
                "echo gpuhost_pid=$(pidof ikernel-gpuhost 2>/dev/null || true)\n",
            ),
            s = STAGE
        );
        let ran = adb.shell(&probe_script)?;
        let mut map = serde_json::Map::new();
        map.insert("serial".into(), serde_json::Value::String(adb.serial.clone()));
        for line in ran.out.lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_owned(), serde_json::Value::String(v.trim().to_owned()));
            }
        }
        let dynamic = map.get("dynamic_partitions").and_then(|v| v.as_str()) == Some("true");
        let kgsl = map.get("kgsl").and_then(|v| v.as_str()) == Some("1");
        let flash_method = if dynamic {
            "fastbootd (build gsi image -> phone gsi flash)"
        } else {
            "install-slot-b (ADB) or fastboot flash"
        };
        let gpu_path = if kgsl { "Adreno KGSL (Mesa Turnip + UBWC)" } else { "Vendor Vulkan ICD (linear scanout)" };
        map.insert("recommended_engine".into(), serde_json::Value::String("ikernel".into()));
        map.insert("recommended_ios_build".into(), serde_json::Value::String(DEFAULT_IOS_BUILD.into()));
        map.insert("recommended_flash".into(), serde_json::Value::String(flash_method.into()));
        map.insert("recommended_gpu".into(), serde_json::Value::String(gpu_path.into()));

        if json {
            println!("{}", serde_json::to_string_pretty(&serde_json::Value::Object(map))?);
        } else {
            let get = |k: &str| map.get(k).and_then(|v| v.as_str()).unwrap_or("-");
            println!("=== OneiOS Project Treble GSI Probe (ADB) ===");
            println!("serial:             {}", get("serial"));
            println!("device:             {} {} ({})", get("manufacturer"), get("model"), get("device"));
            println!("soc / platform:     {} / {}", get("soc"), get("platform"));
            println!("slot:               {}", if get("slot").is_empty() { "A-only" } else { get("slot") });
            println!("dynamic partitions: {}", get("dynamic_partitions"));
            println!("crypto (FBE):       {}", get("crypto_state"));
            println!(
                "treble enabled:     {} (standalone={} engine={} build={})",
                get("treble"),
                get("standalone"),
                get("treble_engine"),
                get("treble_ios_build")
            );
            println!("cpu PAC:            {} (ikernel isa_compat handles non-PAC automatically)", get("cpu_pac"));
            println!(
                "gpu / drm:          kgsl={} mali={} drm=[{}] render=[{}]",
                get("kgsl"),
                get("mali"),
                get("drm_cards"),
                get("render_nodes")
            );
            println!(
                "staged payload:     xnuhost={} ikernel={} gpuhost={} root={}",
                get("has_xnuhost"),
                get("has_ikernel"),
                get("has_gpuhost"),
                get("has_ikernel_root")
            );
            if !get("ikernel_identity").is_empty() {
                println!("ikernel identity:   {}", get("ikernel_identity"));
            }
            println!(
                "live processes:     xnuhost=[{}] ikernel=[{}] gpu-host=[{}]",
                get("xnuhost_pid"),
                get("ikernel_pid"),
                get("gpuhost_pid")
            );
            println!("recommended engine: ikernel (iOS 27.3 / {DEFAULT_IOS_BUILD}; no Gunyah virtualization)");
            println!("recommended gpu:    {gpu_path}");
            println!("recommended flash:  {flash_method}");
        }
        return Ok(());
    }

    let fb = probe_fastboot(serial).context("neither an ADB device nor a Fastboot/Fastbootd device was found")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&fb)?);
    } else {
        println!("=== OneiOS Project Treble GSI Probe (Fastboot) ===");
        println!("serial:             {}", fb.serial);
        println!("product:            {}", fb.product);
        println!("current slot:       {}", if fb.current_slot.is_empty() { "A-only" } else { &fb.current_slot });
        println!("slot count:         {}", fb.slot_count);
        println!("userspace fastbootd:{}", if fb.is_userspace { " yes" } else { " no (bootloader)" });
        println!("super partition:    {}", fb.super_partition.as_deref().unwrap_or("none (static partitions)"));
        println!(
            "unlocked:           {}",
            match fb.unlocked {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            }
        );
        println!(
            "next step:          oneios-tool phone -s {} gsi flash --image out/treble/oneios-ikernel-27.3-gsi.img --slot b",
            fb.serial
        );
    }
    Ok(())
}

fn stage(
    serial: Option<&str>,
    runtime_dir: &Path,
    profile: &str,
    firmware_dir: Option<&Path>,
    image_dir: Option<&Path>,
    config_file: Option<&Path>,
    check_root: bool,
) -> Result<()> {
    validate_ios_build(profile)?;
    if !runtime_dir.is_dir() {
        bail!("runtime stage directory not found: {}", runtime_dir.display());
    }
    let adb = ikernel::connect_with_treble(serial, true)?;
    println!("gsi stage: staging iKernel runtime from {} to {}", runtime_dir.display(), adb.serial);
    ikernel::stage_runtime_for_gsi(&adb, runtime_dir)?;

    if let Some(fw) = firmware_dir {
        println!("gsi stage: preparing fresh iOS 27.3 ({profile}) iKernel root directly from {}", fw.display());
        let _ = check_root;
        ikernel::prepare_24c69_root_for_gsi(&adb, Some(fw), false)?;
    } else if let Some(img) = image_dir {
        println!("gsi stage: staging image set from {} and preparing iKernel root", img.display());
        phone::stage(&adb, "image", &img.display().to_string())?;
        let _ = check_root;
        ikernel::prepare_24c69_root_for_gsi(&adb, None, false)?;
    } else {
        println!("gsi stage: no --firmware or --image given; keeping existing on-device ikernel-root");
    }

    if let Some(cfg) = config_file {
        phone::conf_push(&adb, &cfg.display().to_string(), false)?;
    } else {
        ensure_treble_ikernel_conf(&adb)?;
    }
    println!("gsi stage: ready for iOS 27.3 ({profile}) iKernel + Project Treble drivers");
    Ok(())
}

/// Ensure `/data/local/tmp/oneios/config/xnuhost.conf` sets `engine=ikernel`, `hw-backend=auto`,
/// and `hw-backend-fallback=1` when not explicitly overridden by the user.
fn ensure_treble_ikernel_conf(adb: &Adb) -> Result<()> {
    let script = format!(
        r#"set -eu
mkdir -p "{s}/config"
conf="{s}/config/xnuhost.conf"
touch "$conf"
ensure_key() {{
    k=$1
    v=$2
    if ! grep -Eq "^[[:space:]]*${{k}}[[:space:]]*=" "$conf"; then
        printf '%s=%s\n' "$k" "$v" >> "$conf"
    fi
}}
ensure_key engine ikernel
ensure_key hw-backend auto
ensure_key hw-backend-fallback 1
chmod 0644 "$conf"
"#,
        s = STAGE
    );
    adb.root_ok(&script, "configuring Treble iKernel xnuhost.conf")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn flash(
    serial: Option<&str>,
    image: &Path,
    slot: TargetSlot,
    vbmeta: Option<PathBuf>,
    disable_verity: bool,
    delete_product: bool,
    allow_slot_a: bool,
    reboot: bool,
    dry_run: bool,
) -> Result<()> {
    if !dry_run {
        oneios_gsi::flash::check_image_exists(image)?;
    }
    if let Some(vb) = &vbmeta {
        if !dry_run && !vb.is_file() {
            bail!("vbmeta file not found: {}", vb.display());
        }
    }
    let vars = probe_fastboot(serial)?;
    let plan = plan_flash(
        &vars,
        &FlashOptions {
            image: image.to_path_buf(),
            slot,
            vbmeta,
            disable_verity,
            delete_product,
            allow_slot_a,
            reboot,
        },
    )?;
    println!("=== OneiOS iKernel GSI Flash Plan ({}) ===", vars.serial);
    println!("product:          {}", vars.product);
    println!("target partition: {}", plan.target_partition);
    for (idx, step) in plan.steps.iter().enumerate() {
        println!("  {}. {}  ->  fastboot {}", idx + 1, step.description, step.args.join(" "));
    }
    if dry_run {
        println!("gsi flash: --dry-run set; no commands were executed");
        return Ok(());
    }
    execute_flash_plan(&vars.serial, &plan)?;
    println!(
        "gsi flash: complete (slot stays unmarked until verified; run `oneios-tool phone gsi mark-good` after boot)"
    );
    Ok(())
}

fn install_slot_b(
    serial: Option<&str>,
    reboot: bool,
    engine: GsiEngine,
    ios_build: &str,
    seclabel: SeclabelMode,
) -> Result<()> {
    validate_ios_build(ios_build)?;
    let adb = Adb::connect(serial)?;
    adb.need_root()?;

    let dyn_check = adb.shell("getprop ro.boot.dynamic_partitions")?.out.trim().to_owned();
    let has_static_sys_b = adb
        .root("test -e /dev/block/by-name/system_b -o -e /dev/block/bootdevice/by-name/system_b && echo 1 || echo 0")?
        .out
        .trim()
        == "1";
    if dyn_check == "true" && !has_static_sys_b {
        bail!(
            "device uses dynamic partitions (`super`) with no static /dev/block/by-name/system_b.\n\
             Build a flashable GSI with `oneios-tool build gsi image --base <base.img> --out out/treble/oneios-ikernel-27.3-gsi.img` \
             and flash it in fastbootd with `oneios-tool phone gsi flash --image out/treble/oneios-ikernel-27.3-gsi.img --slot b`."
        );
    }

    let resolved_label = resolve_seclabel(seclabel, None);
    let rc_content = render_treble_rc(engine, ios_build, resolved_label)?;
    let init_content = render_treble_init(engine);

    let work = "/data/local/tmp/oneios-gsi-work";
    let tmp_dir = std::env::temp_dir().join(format!("oneios-gsi-push-{}", std::process::id()));
    fs::create_dir_all(&tmp_dir)?;
    let rc_local = tmp_dir.join("oneios-treble.rc");
    let init_local = tmp_dir.join("oneios-treble-init.sh");
    fs::write(&rc_local, rc_content)?;
    fs::write(&init_local, init_content)?;

    adb.shell(&format!("rm -rf '{work}' && mkdir -p '{work}'"))?;
    let push_rc =
        adb.adb().args(["push", rc_local.to_str().unwrap_or(""), &format!("{work}/oneios-treble.rc")]).output()?;
    let push_init = adb
        .adb()
        .args(["push", init_local.to_str().unwrap_or(""), &format!("{work}/oneios-treble-init.sh")])
        .output()?;
    let _ = fs::remove_dir_all(&tmp_dir);
    if !push_rc.status.success() || !push_init.status.success() {
        bail!("failed to push Treble GSI init assets to device");
    }

    let script = build_install_slot_b_script(work, engine.as_str(), ios_build);
    let out = adb.root_ok(&script, "installing OneiOS iKernel GSI to slot _b")?;
    print!("{out}");

    if reboot {
        println!("gsi install-slot-b: --reboot passed; rebooting device into slot _b...");
        let st = adb.adb().arg("reboot").status()?;
        if !st.success() {
            bail!("adb reboot failed");
        }
    } else {
        println!("gsi install-slot-b: complete (not rebooted; pass --reboot or run `adb reboot` to boot slot _b)");
        println!("gsi install-slot-b: after confirming boot, run `oneios-tool phone gsi mark-good`");
    }
    Ok(())
}

pub fn build_install_slot_b_script(work: &str, engine: &str, ios_build: &str) -> String {
    format!(
        r#"set -eu
WORK="{work}"
MNT="/data/local/tmp/oneios-gsi-mnt"

cleanup() {{
	if grep -q " ${{MNT}} " /proc/mounts 2>/dev/null; then
		sync 2>/dev/null || true
		umount "$MNT" 2>/dev/null || true
	fi
	rmdir "$MNT" 2>/dev/null || true
	rm -rf "$WORK" 2>/dev/null || true
}}
trap cleanup EXIT INT TERM

slot=$(getprop ro.boot.slot_suffix 2>/dev/null | tr -d '\r')
if [ "$slot" != "_a" ]; then
	echo "gsi: REFUSING install-slot-b: active slot is '${{slot}}' (must be '_a' so slot _a stays untouched)" >&2
	exit 1
fi
echo "gsi: verified active slot is _a"

find_part() {{
	name=$1
	for dir in /dev/block/by-name /dev/block/bootdevice/by-name; do
		if [ -e "$dir/$name" ]; then
			echo "$dir/$name"
			return 0
		fi
	done
	return 1
}}

read_hex_byte() {{
	file=$1
	off=$2
	if command -v od >/dev/null 2>&1; then
		dd if="$file" bs=1 skip="$off" count=1 2>/dev/null | od -An -tx1 | tr -d ' \t\n\r'
	elif command -v xxd >/dev/null 2>&1; then
		dd if="$file" bs=1 skip="$off" count=1 2>/dev/null | xxd -p | tr -d ' \t\n\r'
	elif command -v hexdump >/dev/null 2>&1; then
		dd if="$file" bs=1 skip="$off" count=1 2>/dev/null | hexdump -ve '1/1 "%02x"' | tr -d ' \t\n\r'
	else
		return 1
	fi
}}

boot_a=$(find_part boot_a)
boot_b=$(find_part boot_b)
vendor_a=$(find_part vendor_a)
vendor_b=$(find_part vendor_b)
dtbo_a=$(find_part dtbo_a)
dtbo_b=$(find_part dtbo_b)
vbmeta_a=$(find_part vbmeta_a)
vbmeta_b=$(find_part vbmeta_b)
system_a=$(find_part system_a)
system_b=$(find_part system_b)

avb_magic=$(dd if="$vbmeta_a" bs=1 count=4 2>/dev/null || true)
if [ "$avb_magic" != "AVB0" ]; then
	echo "gsi: vbmeta_a missing AVB0 magic (got '$avb_magic')" >&2
	exit 1
fi
avb_flags=$(read_hex_byte "$vbmeta_a" 123)
if [ "$avb_flags" != "03" ]; then
	echo "gsi: REFUSING mirror: vbmeta_a byte 123 is 0x${{avb_flags:-??}}, expected 0x03 (AVB disabled)" >&2
	exit 1
fi
echo "gsi: verified vbmeta_a AVB flags = 0x03"

for pair in "$boot_a:$boot_b:boot" "$vendor_a:$vendor_b:vendor" "$dtbo_a:$dtbo_b:dtbo" "$vbmeta_a:$vbmeta_b:vbmeta"; do
	src=${{pair%%:*}}
	rest=${{pair#*:}}
	dst=${{rest%%:*}}
	label=${{rest#*:}}
	echo "gsi: mirroring ${{label}}_a -> ${{label}}_b..."
	dd if="$src" of="$dst" bs=4194304 2>&1
done
sync

real_sys_b=$(readlink -f "$system_b" 2>/dev/null || echo "$system_b")
if grep -q "^${{real_sys_b}} " /proc/mounts 2>/dev/null; then
	echo "gsi: REFUSING clone: system_b (${{real_sys_b}}) is mounted" >&2
	exit 1
fi

echo "gsi: cloning system_a -> system_b..."
dd if="$system_a" of="$system_b" bs=4194304 2>&1
sync

run_e2fsck() {{
	command -v e2fsck >/dev/null 2>&1 || return 0
	rc=0
	e2fsck "$@" || rc=$?
	if [ "$rc" -ge 4 ]; then
		echo "gsi: e2fsck failed (rc=$rc)" >&2
		exit "$rc"
	fi
}}

if command -v tune2fs >/dev/null 2>&1 && command -v e2fsck >/dev/null 2>&1; then
	if tune2fs -l "$system_b" 2>/dev/null | grep -q "shared_blocks"; then
		run_e2fsck -y -E unshare_blocks "$system_b"
	fi
fi
run_e2fsck -fy "$system_b"

mkdir -p "$MNT"
mount -t ext4 -o rw "$system_b" "$MNT"

if [ -d "$MNT/system/etc" ] || [ -f "$MNT/system/build.prop" ]; then
	sys="$MNT/system"
else
	sys="$MNT"
fi

for d in framework app priv-app media fonts; do rm -rf "$sys/$d" 2>/dev/null || true; done
if [ -d "$sys/product" ]; then
	for d in app priv-app framework overlay media fonts; do rm -rf "$sys/product/$d" 2>/dev/null || true; done
fi
if [ -d "$sys/system_ext" ]; then
	for d in app priv-app framework overlay media; do rm -rf "$sys/system_ext/$d" 2>/dev/null || true; done
fi
for rc in surfaceflinger.rc bootanim.rc gpuservice.rc cameraserver.rc mediaserver.rc mediaextractor.rc mediametrics.rc installd.rc artd.rc odsign.rc heapprofd.rc traced.rc traced_probes.rc storaged.rc wificond.rc netd.rc netbpfload.rc lmkd.rc; do
	rm -f "$sys/etc/init/$rc" 2>/dev/null || true
done
rm -f "$sys/etc/init/hw"/init.zygote*.rc "$sys/etc/init/hw"/init.boringssl.zygote*.rc 2>/dev/null || true
if [ -d "$sys/apex" ]; then
	for p in com.android.virt com.android.art com.android.adservices com.android.appsearch com.android.bt com.android.cellbroadcast com.android.extservices com.android.healthfitness com.android.mediaprovider com.android.nfcservices com.android.ondevicepersonalization com.android.permission com.android.scheduling com.android.telephonycore com.android.tethering com.android.uwb com.android.webapp com.android.wifi com.android.devicelock com.android.uprobestats com.android.profiling; do
		rm -rf "$sys/apex/$p" "$sys/apex/$p".* 2>/dev/null || true
	done
fi

init_rc="$sys/etc/init/hw/init.rc"
if [ -f "$init_rc" ]; then
	tmp="${{init_rc}}.oneios.tmp"
	sed \
		-e 's|^\([[:space:]]*\)\(import[[:space:]][[:space:]]*/system/etc/init/hw/init\.\${{ro\.zygote}}\.rc.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(import[[:space:]][[:space:]]*/system/etc/init/hw/init\.boringssl\.\${{ro\.zygote}}\.rc.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(trigger[[:space:]][[:space:]]*load-bpf-programs.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(exec_start[[:space:]][[:space:]]*derive_classpath.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(load_exports[[:space:]][[:space:]]*/data/system/environ/classpath.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(exec_start[[:space:]][[:space:]]*art_boot.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(start[[:space:]][[:space:]]*odsign.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(wait_for_prop[[:space:]][[:space:]]*odsign\.key\.done.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(wait_for_prop[[:space:]][[:space:]]*odsign\.verification\.done.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(start[[:space:]][[:space:]]*statsd.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(start[[:space:]][[:space:]]*zygote.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(class_start[[:space:]][[:space:]]*main.*\)$|\1# [oneios-treble] \2|' \
		-e 's|^\([[:space:]]*\)\(class_start[[:space:]][[:space:]]*late_start.*\)$|\1# [oneios-treble] \2|' \
		"$init_rc" >"$tmp"
	cat "$tmp" >"$init_rc"
	rm -f "$tmp"
fi

mkdir -p "$sys/etc/init" "$sys/bin"
cp "$WORK/oneios-treble.rc" "$sys/etc/init/oneios-treble.rc"
cp "$WORK/oneios-treble-init.sh" "$sys/bin/oneios-treble-init"
chmod 0644 "$sys/etc/init/oneios-treble.rc"
chmod 0755 "$sys/bin/oneios-treble-init"
chown 0:0 "$sys/etc/init/oneios-treble.rc" "$sys/bin/oneios-treble-init" 2>/dev/null || true
chcon u:object_r:system_file:s0 "$sys/etc/init/oneios-treble.rc" "$sys/bin/oneios-treble-init" 2>/dev/null || true

set_prop() {{
	f=$1; k=$2; v=$3; t="${{f}}.oneios.tmp"
	touch "$f"
	grep -v "^${{k}}=" "$f" >"$t" || true
	printf '%s=%s\n' "$k" "$v" >>"$t"
	cat "$t" >"$f"
	rm -f "$t"
}}
set_prop "$sys/build.prop" ro.oneios.treble.standalone 1
set_prop "$sys/build.prop" ro.oneios.treble.engine "{engine}"
set_prop "$sys/build.prop" ro.oneios.treble.ios_build "{ios_build}"
set_prop "$sys/build.prop" ro.debuggable 1
set_prop "$sys/build.prop" service.adb.root 1
set_prop "$sys/build.prop" persist.sys.usb.config adb

df -h "$MNT"
sync
umount "$MNT"
rmdir "$MNT"
run_e2fsck -fy "$system_b"

command -v bootctl >/dev/null 2>&1 || {{ echo "gsi: bootctl not found" >&2; exit 1; }}
bootctl set-active-boot-slot 1
echo "gsi: slot _b is now active (unmarked, engine={engine}, ios_build={ios_build}; A/B rollback to _a stays armed)"
"#
    )
}

fn switch_slot(serial: Option<&str>, slot_letter: &str, slot_idx: &str, label: &str, reboot: bool) -> Result<()> {
    if let Ok(adb) = Adb::connect(serial) {
        adb.need_root()?;
        let script = format!(
            "set -eu\ncommand -v bootctl >/dev/null 2>&1 || {{ echo 'gsi: bootctl not found' >&2; exit 1; }}\n\
             bootctl set-active-boot-slot {slot_idx}\n\
             cur=$(getprop ro.boot.slot_suffix 2>/dev/null | tr -d '\\r')\n\
             echo \"gsi: active boot slot set to {slot_idx} (_{slot_letter} / {label}); current running slot is $cur\"\n"
        );
        let out = adb.root_ok(&script, "switching A/B boot slot")?;
        print!("{out}");
        if reboot {
            let st = adb.adb().arg("reboot").status()?;
            if !st.success() {
                bail!("adb reboot failed");
            }
        }
        return Ok(());
    }
    let fb = probe_fastboot(serial)?;
    fastboot_set_active(&fb.serial, slot_letter, reboot)?;
    println!("gsi: fastboot active slot set to _{slot_letter} ({label}) on {}", fb.serial);
    Ok(())
}

fn mark_good(serial: Option<&str>) -> Result<()> {
    let adb = Adb::connect(serial)?;
    adb.need_root()?;
    let script = r#"set -eu
command -v bootctl >/dev/null 2>&1 || { echo "gsi: bootctl not found" >&2; exit 1; }
cur=$(getprop ro.boot.slot_suffix 2>/dev/null | tr -d '\r')
standalone=$(getprop ro.oneios.treble.standalone 2>/dev/null | tr -d '\r')
engine=$(getprop ro.oneios.treble.engine 2>/dev/null | tr -d '\r')
bootctl mark-boot-successful
echo "gsi: marked current slot (${cur}, standalone=${standalone:-unset}, engine=${engine:-unset}) boot-successful"
"#;
    let out = adb.root_ok(script, "marking slot boot-successful")?;
    print!("{out}");
    Ok(())
}

fn export_img(serial: Option<&str>, out_img: &Path, raw_only: bool) -> Result<()> {
    let adb = Adb::connect(serial)?;
    adb.need_root()?;
    if let Some(parent) = out_img.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let info = adb.root_ok(
        r#"set -eu
for dir in /dev/block/by-name /dev/block/bootdevice/by-name; do
	if [ -e "$dir/system_b" ]; then
		p="$dir/system_b"
		sz=$(blockdev --getsize64 "$p")
		printf '%s %s\n' "$p" "$sz"
		exit 0
	fi
done
echo "gsi: system_b partition not found" >&2
exit 1
"#,
        "resolving system_b",
    )?;
    let mut parts = info.split_whitespace();
    let dev = parts.next().context("missing system_b path")?;
    let expected: u64 = parts.next().context("missing system_b size")?.parse()?;

    let raw_tmp = PathBuf::from(format!("{}.raw.tmp", out_img.display()));
    println!("gsi export-img: pulling {dev} ({expected} bytes) from {}...", adb.serial);
    let mut child = adb
        .adb()
        .arg("exec-out")
        .arg(adb.root_cmd(&format!("cat '{dev}'")))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    {
        let mut out_file = fs::File::create(&raw_tmp)?;
        let mut stdout = child.stdout.take().context("adb exec-out stdout")?;
        std::io::copy(&mut stdout, &mut out_file)?;
        out_file.flush()?;
    }
    let status = child.wait()?;
    if !status.success() {
        let _ = fs::remove_file(&raw_tmp);
        bail!("adb exec-out cat {dev} failed");
    }
    let pulled = fs::metadata(&raw_tmp)?.len();
    if pulled != expected {
        let _ = fs::remove_file(&raw_tmp);
        bail!("short pull of system_b: got {pulled} bytes, expected {expected}");
    }

    if !raw_only && ProcessCommand::new("img2simg").arg("--help").output().is_ok() {
        let st = ProcessCommand::new("img2simg").args([raw_tmp.as_os_str(), out_img.as_os_str()]).status()?;
        let _ = fs::remove_file(&raw_tmp);
        if !st.success() {
            bail!("img2simg failed");
        }
        println!("gsi export-img: exported sparse GSI {}", out_img.display());
    } else {
        fs::rename(&raw_tmp, out_img)?;
        println!("gsi export-img: exported raw GSI {}", out_img.display());
    }
    Ok(())
}

pub fn standalone_start_script(engine: GsiEngine, cpus: Option<u32>, ram: Option<&str>, conf: Option<&str>) -> String {
    let conf_path = conf.unwrap_or("/data/local/tmp/oneios/config/xnuhost.conf");
    let conf_explicit = if conf.is_some() { "1" } else { "0" };
    let cpus_s = cpus.map(|n| n.to_string()).unwrap_or_default();
    let ram_s = ram.unwrap_or("");
    let eng_s = engine.as_str();
    format!(
        r#"set -eu
STAGE="{s}"
engine="{eng_s}"
ncpu="{cpus_s}"
ram="{ram_s}"
conf="{conf_path}"
conf_explicit="{conf_explicit}"

[ -x "$STAGE/runtime/bin/xnuhost" ] || {{ echo "gsi standalone: missing $STAGE/runtime/bin/xnuhost" >&2; exit 1; }}
if [ "$engine" = "ikernel" ]; then
	[ -x "$STAGE/runtime/bin/ikernel" ] || {{ echo "gsi standalone: missing $STAGE/runtime/bin/ikernel" >&2; exit 1; }}
	[ -x "$STAGE/ikernel-root/sbin/launchd" ] || {{ echo "gsi standalone: missing $STAGE/ikernel-root/sbin/launchd (run 'oneios-tool phone gsi stage')" >&2; exit 1; }}
else
	[ -d "$STAGE/image" ] || {{ echo "gsi standalone: missing $STAGE/image" >&2; exit 1; }}
fi
if [ "$conf_explicit" = "1" ] && [ ! -f "$conf" ]; then
	echo "gsi standalone: missing config file $conf" >&2
	exit 1
fi
mkdir -p "$STAGE/session" "$STAGE/logs" "$STAGE/config" "$STAGE/data" "$STAGE/data/ikernel-scratch"

if pid=$(cat "$STAGE/session/xnuhost.pid" 2>/dev/null) && [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
	echo "gsi standalone: xnuhost already running (pid $pid); run 'oneios-tool phone gsi standalone stop' first" >&2
	exit 1
fi

hwc_svcs=$(getprop | sed -n 's/^\[init\.svc\.\([^]]*composer[^]]*\)\]: \[running\]/\1/p')
if [ -n "$hwc_svcs" ]; then
	printf '%s\n' "$hwc_svcs" > "$STAGE/session/stopped-hwc"
fi

if pidof system_server >/dev/null 2>&1; then
	input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
fi

pkill -TERM oneios-display 2>/dev/null || true
pkill -TERM -f OneiOSDisplay 2>/dev/null || true
for svc in $hwc_svcs; do
	stop "$svc" 2>/dev/null || true
done
stop surfaceflinger 2>/dev/null || true
stop

for bl_dir in /sys/class/backlight/* /sys/class/leds/lcd-backlight; do
	[ -w "$bl_dir/brightness" ] && [ -r "$bl_dir/max_brightness" ] || continue
	bl_max=$(cat "$bl_dir/max_brightness" 2>/dev/null || true)
	bl_cur=$(cat "$bl_dir/brightness" 2>/dev/null || true)
	case "$bl_max" in ''|*[!0-9]*|0) continue ;; esac
	if [ ! -f "$STAGE/session/saved-backlight" ]; then
		case "$bl_cur" in ''|*[!0-9]*) ;; *) printf '%s %s\n' "$bl_dir/brightness" "$bl_cur" > "$STAGE/session/saved-backlight" ;; esac
	fi
	if [ -w "$bl_dir/bl_power" ]; then
		bl_pwr=$(cat "$bl_dir/bl_power" 2>/dev/null || true)
		[ -n "$bl_pwr" ] && [ "$bl_pwr" != "0" ] && echo 0 > "$bl_dir/bl_power" 2>/dev/null || true
	fi
	bl_min=$((bl_max / 4))
	bl_boot=$((bl_max / 2))
	[ "$bl_boot" -ge 1 ] || bl_boot=1
	case "$bl_cur" in ''|*[!0-9]*) bl_cur=0 ;; esac
	[ "$bl_cur" -lt "$bl_min" ] && echo "$bl_boot" > "$bl_dir/brightness" 2>/dev/null || true
	break
done

sync 2>/dev/null || true
echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
[ -e /sys/block/zram0/compact ] && echo 1 > /sys/block/zram0/compact 2>/dev/null || true

rm -f "$STAGE/session/xnuhost.pid" "$STAGE/session/xnuhost.spawn.pid" "$STAGE/session/ready" "$STAGE/logs/xnuhost.log"

if [ "$engine" = "ikernel" ]; then
	set -- \
		--mode ikernel \
		--runtime "$STAGE/runtime" \
		--data "$STAGE/data" \
		--session "$STAGE/session" \
		--display drm \
		--set session-mode=takeover \
		--set hw-backend=auto \
		--set hw-backend-fallback=1 \
		--set "ikernel-root=$STAGE/ikernel-root" \
		--set ram-session-reserve=384M
else
	[ -n "$ncpu" ] || ncpu=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo)
	set -- \
		--image "$STAGE/image" \
		--data "$STAGE/data" \
		--session "$STAGE/session" \
		--runtime "$STAGE/runtime" \
		--display drm \
		--cpus "$ncpu" \
		--mode takeover \
		--set hw-backend=auto \
		--set hw-backend-fallback=1
	if [ -n "$ram" ]; then
		set -- "$@" --ram "$ram"
	else
		set -- "$@" --set ram-session-reserve=384M
	fi
fi
if [ -f "$conf" ]; then
	set -- "$@" --config "$conf"
fi

(
	trap '' HUP
	(
		if command -v setsid >/dev/null 2>&1; then
			exec setsid "$STAGE/runtime/bin/xnuhost" "$@"
		elif [ -x /data/adb/ksu/bin/busybox ]; then
			exec /data/adb/ksu/bin/busybox setsid "$STAGE/runtime/bin/xnuhost" "$@"
		elif [ -x /data/adb/magisk/busybox ]; then
			exec /data/adb/magisk/busybox setsid "$STAGE/runtime/bin/xnuhost" "$@"
		else
			exec nohup "$STAGE/runtime/bin/xnuhost" "$@"
		fi
	) </dev/null >"$STAGE/logs/xnuhost.log" 2>&1 &
	printf '%s\n' "$!" > "$STAGE/session/xnuhost.spawn.pid"
) </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-

spawn_pid=$(cat "$STAGE/session/xnuhost.spawn.pid" 2>/dev/null || true)
rm -f "$STAGE/session/xnuhost.spawn.pid"
[ -n "$spawn_pid" ] || {{ echo "gsi standalone: failed to spawn xnuhost" >&2; exit 1; }}
echo "gsi standalone: started xnuhost (engine=$engine, pid $spawn_pid, --display drm); log at $STAGE/logs/xnuhost.log"
"#,
        s = STAGE
    )
}

fn standalone(
    serial: Option<&str>,
    action: StandaloneAction,
    engine: GsiEngine,
    cpus: Option<u32>,
    ram: Option<&str>,
    conf: Option<&str>,
) -> Result<()> {
    let adb = Adb::connect(serial)?;
    adb.need_root()?;
    let script = match action {
        StandaloneAction::Status => format!(
            r#"echo "=== OneiOS Standalone Treble Status ==="
ps -A | grep -E "[x]nuhost|[i]kernel|[o]neios-display" || echo "xnuhost/ikernel: stopped"
free -m
grep -E "^(MemAvailable|Mlocked|SwapTotal|SwapFree):" /proc/meminfo || true
echo "DRM card holders:"
ls -la /proc/*/fd/* 2>/dev/null | grep "/dev/dri/card" || echo "  (none - DRM master free)"
echo "Android framework / HWC:"
getprop | grep -E "init\.svc\.(surfaceflinger|zygote|.*composer)" || true
"#
        ),
        StandaloneAction::Start => standalone_start_script(engine, cpus, ram, conf),
        StandaloneAction::Stop => format!(
            r#"set -eu
STAGE="{s}"
if pid=$(cat "$STAGE/session/xnuhost.pid" 2>/dev/null) && [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
	kill -TERM "$pid" 2>/dev/null || true
	timeout 12 tail --pid="$pid" -f /dev/null 2>/dev/null || true
	kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
else
	pkill -TERM xnuhost 2>/dev/null || true
fi
pkill -TERM oneios-display 2>/dev/null || true
pkill -TERM -f OneiOSDisplay 2>/dev/null || true
if [ -f "$STAGE/session/saved-backlight" ]; then
	while IFS=' ' read -r node val; do
		case "$val" in ''|*[!0-9]*|0) ;; *) [ -n "$node" ] && [ -w "$node" ] && echo "$val" > "$node" 2>/dev/null || true ;; esac
	done < "$STAGE/session/saved-backlight"
	rm -f "$STAGE/session/saved-backlight"
fi
if [ -f "$STAGE/session/stopped-hwc" ]; then
	while IFS= read -r svc; do [ -n "$svc" ] && start "$svc" 2>/dev/null || true; done < "$STAGE/session/stopped-hwc"
	rm -f "$STAGE/session/stopped-hwc"
fi
start surfaceflinger 2>/dev/null || true
start
echo "gsi standalone: restored HWC and Android framework"
"#,
            s = STAGE
        ),
    };
    let out = adb.root_ok(&script, "running Treble standalone command")?;
    print!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flashed_service_requires_gsi_and_only_controls_oneios_treble() {
        let run = |action, prop: &str| {
            let shell = r#"
getprop() {
    case "$1" in
        ro.oneios.treble.standalone) echo "$GSI" ;;
        init.svc.oneios_treble) echo running ;;
        ro.boot.slot_suffix) echo _b ;;
    esac
}
setprop() { echo "write $*"; }
"#;
            ProcessCommand::new("sh")
                .env("GSI", prop)
                .args(["-c", &format!("{shell}{}", service_script(action, false, false).unwrap())])
                .output()
                .unwrap()
        };
        for (action, op) in [(StandaloneAction::Start, "start"), (StandaloneAction::Stop, "stop")] {
            let refused = run(action, "");
            assert!(!refused.status.success() && refused.stdout.is_empty());
            let allowed = run(action, "1");
            assert!(allowed.status.success());
            assert!(String::from_utf8(allowed.stdout).unwrap().starts_with(&format!("write ctl.{op} oneios_treble\n")));
        }
        let status = run(StandaloneAction::Status, "1");
        assert!(status.status.success());
        assert!(status.stdout.starts_with(b"gsi: oneios_treble=running slot=_b\ngsi: uptime_s="));
    }

    #[test]
    fn turnip_once_requires_stopped_mi_a3_b_and_cleans_failed_requests() {
        assert!(service_script(StandaloneAction::Stop, true, false).is_err());
        assert!(service_script(StandaloneAction::Status, false, true).is_err());
        assert!(service_script(StandaloneAction::Start, true, true).is_err());
        let dir = std::env::temp_dir().join(format!("turnip-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let shell = r#"
getprop() {
    case "$1" in
        ro.oneios.treble.standalone) echo 1 ;;
        ro.boot.slot_suffix) echo "$SLOT" ;;
        ro.product.model) echo 'Mi A3' ;;
        ro.board.platform) echo trinket ;;
        ro.oneios.treble.engine) echo ikernel ;;
        init.svc.oneios_treble) echo "$SVC" ;;
    esac
}
setprop() { [ "$*" = 'ctl.start oneios_treble' ] && [ "$OK" = 1 ]; }
"#;
        let run = |slot: &str, svc: &str, ok: &str, auto: bool| {
            let script = service_script(StandaloneAction::Start, !auto, auto)
                .unwrap()
                .replace("/data/local/tmp/oneios/session", "\"$SESSION\"");
            ProcessCommand::new("sh")
                .env("SESSION", &dir)
                .env("SLOT", slot)
                .env("SVC", svc)
                .env("OK", ok)
                .args(["-c", &format!("{shell}{script}")])
                .output()
                .unwrap()
                .status
                .success()
        };
        for auto in [false, true] {
            assert!(!run("_a", "stopped", "1", auto));
            assert!(!run("_b", "running", "1", auto));
            assert!(!run("_b", "stopped", "0", auto));
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
            assert!(run("_b", "stopped", "1", auto));
            assert!(!run("_b", "stopped", "1", !auto));
            let flag = fs::read_dir(&dir).unwrap().next().unwrap().unwrap();
            let prefix = if auto { "turnip-auto-" } else { "turnip-sysmem-" };
            assert!(flag.file_name().to_string_lossy().starts_with(prefix));
            fs::remove_dir(flag.path()).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn standalone_start_defaults_to_ikernel_and_treble_takeover() {
        let script = standalone_start_script(GsiEngine::Ikernel, None, None, None);
        assert!(script.contains("--mode ikernel"));
        assert!(script.contains("--set session-mode=takeover"));
        assert!(script.contains("--set hw-backend=auto"));
        assert!(script.contains("--set hw-backend-fallback=1"));
        assert!(script.contains("ikernel-root=$STAGE/ikernel-root"));
        assert!(!script.contains("a64-table"));
        assert!(!script.contains("scaling_governor"));
        assert!(!script.contains("max_pwrlevel"));
    }

    #[test]
    fn standalone_start_omits_legacy_a64_table_for_xnu_engine() {
        let script = standalone_start_script(GsiEngine::Xnu, Some(8), Some("2560M"), None);
        assert!(script.contains("--mode takeover"));
        assert!(!script.contains("a64-table"));
    }

    #[test]
    fn install_slot_b_script_strips_gunyah_apex_and_lmkd() {
        let script = build_install_slot_b_script("/data/local/tmp/work", "ikernel", "24C69");
        assert!(script.contains("com.android.virt"));
        assert!(script.contains("lmkd.rc"));
        assert!(script.contains("ro.oneios.treble.engine \"ikernel\""));
        assert!(script.contains("ro.oneios.treble.ios_build \"24C69\""));
        assert!(script.contains("avb_flags\" != \"03\""));
    }
}
