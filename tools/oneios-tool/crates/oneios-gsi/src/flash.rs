//! Fastboot / Fastbootd probe, flash planner, and executor for Project Treble GSIs.
//!
//! Supports:
//! - Modern dynamic partition (`super`) devices via userspace `fastbootd` (with optional
//!   `delete-logical-partition product_<slot>` when `super` space is tight),
//! - Legacy static A/B devices (`system_b`),
//! - A-only devices (`system`, gated behind explicit `--allow-slot-a`),
//! - AVB `vbmeta` flashing (`--disable-verity --disable-verification`),
//! - Safe A/B rollback protection (never writes slot `_a` unless explicitly allowed; never
//!   reboots unless `--reboot` is passed).

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetSlot {
    /// Inactive slot `_b` (recommended: keeps Android on `_a` untouched).
    #[default]
    B,
    /// Slot `_a` (requires `--allow-slot-a` safety opt-in).
    A,
    /// Current active slot reported by fastboot (or `system` on A-only devices).
    Current,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct FastbootDevice {
    pub serial: String,
    pub mode: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct FastbootVars {
    pub serial: String,
    pub product: String,
    pub current_slot: String,
    pub slot_count: u32,
    pub is_userspace: bool,
    pub super_partition: Option<String>,
    pub unlocked: Option<bool>,
}

impl FastbootVars {
    pub fn is_ab(&self) -> bool {
        self.slot_count >= 2 || !self.current_slot.is_empty()
    }

    pub fn has_dynamic_partitions(&self) -> bool {
        self.super_partition.as_deref().is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            || self.is_userspace
    }
}

#[derive(Clone, Debug)]
pub struct FlashOptions {
    pub image: PathBuf,
    pub slot: TargetSlot,
    pub vbmeta: Option<PathBuf>,
    pub disable_verity: bool,
    pub delete_product: bool,
    pub allow_slot_a: bool,
    pub reboot: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlashStep {
    pub description: String,
    pub args: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlashPlan {
    pub target_partition: String,
    pub target_slot: Option<String>,
    pub needs_fastbootd_reboot: bool,
    pub steps: Vec<FlashStep>,
}

fn fastboot_bin() -> String {
    std::env::var("FASTBOOT").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "fastboot".to_owned())
}

pub fn parse_fastboot_devices(stdout: &str) -> Vec<FastbootDevice> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let serial = parts.next()?.to_owned();
            let mode = parts.next().unwrap_or("fastboot").to_owned();
            Some(FastbootDevice { serial, mode })
        })
        .collect()
}

pub fn parse_fastboot_getvar(key: &str, text: &str) -> String {
    let prefix = format!("{key}:");
    for line in text.lines() {
        let trimmed = line.trim().trim_start_matches("(bootloader)").trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            return rest.trim().to_owned();
        }
    }
    String::new()
}

pub fn fastboot_devices() -> Result<Vec<FastbootDevice>> {
    let bin = fastboot_bin();
    let out = Command::new(&bin).arg("devices").output().with_context(|| format!("cannot start {bin}"))?;
    if !out.status.success() {
        bail!("{bin} devices failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(parse_fastboot_devices(&String::from_utf8_lossy(&out.stdout)))
}

fn getvar(serial: &str, key: &str) -> String {
    let bin = fastboot_bin();
    match Command::new(&bin).args(["-s", serial, "getvar", key]).output() {
        Ok(out) => {
            let mut combined = String::from_utf8_lossy(&out.stderr).into_owned();
            combined.push('\n');
            combined.push_str(&String::from_utf8_lossy(&out.stdout));
            parse_fastboot_getvar(key, &combined)
        }
        Err(_) => String::new(),
    }
}

/// Probe a Fastboot/Fastbootd device's partition layout, slot state, and unlock status.
pub fn probe_fastboot(serial: Option<&str>) -> Result<FastbootVars> {
    let devices = fastboot_devices()?;
    let chosen = match serial {
        Some(want) => devices
            .into_iter()
            .find(|d| d.serial == want)
            .ok_or_else(|| anyhow::anyhow!("device {want} is not in fastboot/fastbootd mode"))?,
        None => match devices.len() {
            0 => bail!("no device found in fastboot/fastbootd mode"),
            1 => devices.into_iter().next().unwrap(),
            n => bail!("{n} fastboot devices attached; specify one with --serial"),
        },
    };
    let s = &chosen.serial;
    let product = getvar(s, "product");
    let current_slot = getvar(s, "current-slot").trim_start_matches('_').to_owned();
    let slot_count = getvar(s, "slot-count").parse::<u32>().unwrap_or(if current_slot.is_empty() { 1 } else { 2 });
    let is_userspace = matches!(getvar(s, "is-userspace").to_ascii_lowercase().as_str(), "yes" | "true" | "1");
    let super_raw = getvar(s, "super-partition-name");
    let super_partition = (!super_raw.is_empty() && !super_raw.eq_ignore_ascii_case("none")).then_some(super_raw);
    let unlocked = match getvar(s, "unlocked").to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    };
    Ok(FastbootVars {
        serial: chosen.serial,
        product,
        current_slot,
        slot_count,
        is_userspace,
        super_partition,
        unlocked,
    })
}

/// Build a safe, deterministic Fastboot / Fastbootd flash plan for an OneiOS iKernel GSI.
pub fn plan_flash(vars: &FastbootVars, opts: &FlashOptions) -> Result<FlashPlan> {
    if opts.image.as_os_str().is_empty() {
        bail!("--image path is required");
    }
    if vars.unlocked == Some(false) {
        bail!("bootloader reports unlocked=no; refusing to flash GSI onto a locked bootloader");
    }
    if opts.disable_verity && opts.vbmeta.is_none() {
        bail!("--disable-verity requires --vbmeta <vbmeta.img> (pass the device's stock or empty vbmeta image)");
    }

    let is_ab = vars.is_ab();
    let target_slot: Option<String> = if is_ab {
        let resolved = match opts.slot {
            TargetSlot::B => "b".to_owned(),
            TargetSlot::A => "a".to_owned(),
            TargetSlot::Current => {
                if vars.current_slot.is_empty() {
                    "b".to_owned()
                } else {
                    vars.current_slot.trim_start_matches('_').to_owned()
                }
            }
        };
        if resolved == "a" && !opts.allow_slot_a {
            bail!(
                "refusing to overwrite Android on slot _a without --allow-slot-a (use --slot b to keep Android safe)"
            );
        }
        Some(resolved)
    } else {
        if !opts.allow_slot_a {
            bail!(
                "A-only (single-slot) device detected: flashing `system` replaces Android; pass --allow-slot-a to confirm"
            );
        }
        None
    };

    let target_partition = match &target_slot {
        Some(slot) => format!("system_{slot}"),
        None => "system".to_owned(),
    };

    let dynamic = vars.has_dynamic_partitions();
    let needs_fastbootd_reboot = dynamic && !vars.is_userspace;
    let mut steps = Vec::new();

    if let Some(vbmeta) = &opts.vbmeta {
        let vb_part = match &target_slot {
            Some(slot) => format!("vbmeta_{slot}"),
            None => "vbmeta".to_owned(),
        };
        let mut args = vec!["flash".to_owned()];
        if opts.disable_verity {
            args.push("--disable-verity".to_owned());
            args.push("--disable-verification".to_owned());
        }
        args.push(vb_part.clone());
        args.push(vbmeta.display().to_string());
        steps.push(FlashStep { description: format!("Flash {vb_part} (AVB)"), args });
    }

    if needs_fastbootd_reboot {
        steps.push(FlashStep {
            description: "Reboot into userspace fastbootd for dynamic super partition flashing".to_owned(),
            args: vec!["reboot".to_owned(), "fastboot".to_owned()],
        });
    }

    if dynamic && opts.delete_product {
        let prod_part = match &target_slot {
            Some(slot) => format!("product_{slot}"),
            None => "product".to_owned(),
        };
        steps.push(FlashStep {
            description: format!("Free dynamic super space by deleting logical partition {prod_part}"),
            args: vec!["delete-logical-partition".to_owned(), prod_part],
        });
    }

    steps.push(FlashStep {
        description: format!("Flash OneiOS iKernel GSI to {target_partition}"),
        args: vec!["flash".to_owned(), target_partition.clone(), opts.image.display().to_string()],
    });

    if let Some(slot) = &target_slot {
        steps.push(FlashStep {
            description: format!("Set active boot slot to _{slot} (unmarked so A/B rollback stays armed)"),
            args: vec!["set_active".to_owned(), slot.clone()],
        });
    }

    if opts.reboot {
        steps.push(FlashStep {
            description: "Reboot into flashed OneiOS iKernel GSI".to_owned(),
            args: vec!["reboot".to_owned()],
        });
    }

    Ok(FlashPlan { target_partition, target_slot, needs_fastbootd_reboot, steps })
}

/// Execute a validated `FlashPlan` against the given Fastboot serial.
pub fn execute_flash_plan(serial: &str, plan: &FlashPlan) -> Result<()> {
    let bin = fastboot_bin();
    for (idx, step) in plan.steps.iter().enumerate() {
        eprintln!("[{}/{}] {}", idx + 1, plan.steps.len(), step.description);
        let status = Command::new(&bin)
            .arg("-s")
            .arg(serial)
            .args(&step.args)
            .status()
            .with_context(|| format!("failed to run {bin} {}", step.args.join(" ")))?;
        if !status.success() {
            bail!("fastboot step failed ({}): exit {:?}", step.description, status.code());
        }
    }
    Ok(())
}

/// Switch active A/B slot directly via Fastboot (`fastboot set_active <a|b>`).
pub fn fastboot_set_active(serial: &str, slot: &str, reboot: bool) -> Result<()> {
    let bin = fastboot_bin();
    let clean = slot.trim_start_matches('_');
    let status = Command::new(&bin)
        .args(["-s", serial, "set_active", clean])
        .status()
        .with_context(|| format!("failed to run {bin} set_active {clean}"))?;
    if !status.success() {
        bail!("fastboot set_active {clean} failed (exit {:?})", status.code());
    }
    if reboot {
        let status = Command::new(&bin)
            .args(["-s", serial, "reboot"])
            .status()
            .with_context(|| format!("failed to run {bin} reboot"))?;
        if !status.success() {
            bail!("fastboot reboot failed (exit {:?})", status.code());
        }
    }
    Ok(())
}

pub fn check_image_exists(path: &Path) -> Result<()> {
    if !path.is_file() {
        bail!("GSI image file not found: {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dynamic_ab_bootloader() -> FastbootVars {
        FastbootVars {
            serial: "SER123".into(),
            product: "panther".into(),
            current_slot: "a".into(),
            slot_count: 2,
            is_userspace: false,
            super_partition: Some("super".into()),
            unlocked: Some(true),
        }
    }

    #[test]
    fn plans_dynamic_ab_fastbootd_flash_without_touching_slot_a() {
        let vars = dynamic_ab_bootloader();
        let plan = plan_flash(
            &vars,
            &FlashOptions {
                image: PathBuf::from("out/treble/oneios-gsi.img"),
                slot: TargetSlot::B,
                vbmeta: Some(PathBuf::from("out/vbmeta.img")),
                disable_verity: true,
                delete_product: true,
                allow_slot_a: false,
                reboot: false,
            },
        )
        .unwrap();
        assert_eq!(plan.target_partition, "system_b");
        assert_eq!(plan.target_slot.as_deref(), Some("b"));
        assert!(plan.needs_fastbootd_reboot);
        assert_eq!(plan.steps.len(), 5);
        assert_eq!(
            plan.steps[0].args,
            ["flash", "--disable-verity", "--disable-verification", "vbmeta_b", "out/vbmeta.img"]
        );
        assert_eq!(plan.steps[1].args, ["reboot", "fastboot"]);
        assert_eq!(plan.steps[2].args, ["delete-logical-partition", "product_b"]);
        assert_eq!(plan.steps[3].args, ["flash", "system_b", "out/treble/oneios-gsi.img"]);
        assert_eq!(plan.steps[4].args, ["set_active", "b"]);
    }

    #[test]
    fn refuses_slot_a_and_locked_bootloader_and_a_only_without_opt_in() {
        let mut vars = dynamic_ab_bootloader();
        let opts = FlashOptions {
            image: PathBuf::from("gsi.img"),
            slot: TargetSlot::A,
            vbmeta: None,
            disable_verity: false,
            delete_product: false,
            allow_slot_a: false,
            reboot: false,
        };
        assert!(plan_flash(&vars, &opts).is_err(), "slot _a must require --allow-slot-a");

        vars.unlocked = Some(false);
        let opts_b = FlashOptions { slot: TargetSlot::B, ..opts.clone() };
        assert!(plan_flash(&vars, &opts_b).is_err(), "locked bootloader must be refused");

        let a_only = FastbootVars {
            serial: "AONLY".into(),
            product: "legacy".into(),
            current_slot: String::new(),
            slot_count: 1,
            is_userspace: false,
            super_partition: None,
            unlocked: Some(true),
        };
        assert!(plan_flash(&a_only, &opts_b).is_err(), "A-only must require --allow-slot-a");
        let confirmed = plan_flash(&a_only, &FlashOptions { allow_slot_a: true, ..opts_b }).unwrap();
        assert_eq!(confirmed.target_partition, "system");
        assert_eq!(confirmed.target_slot, None);
    }

    #[test]
    fn parses_fastboot_getvar_lines() {
        let sample = "(bootloader) current-slot: a\nis-userspace: yes\nsuper-partition-name: super\nFinished. Total time: 0.002s\n";
        assert_eq!(parse_fastboot_getvar("current-slot", sample), "a");
        assert_eq!(parse_fastboot_getvar("is-userspace", sample), "yes");
        assert_eq!(parse_fastboot_getvar("super-partition-name", sample), "super");
    }
}
