//! Canonical Project Treble GSI init assets (`oneios-treble.rc` and `oneios-treble-init`),
//! embedded from `scripts/treble/` and parameterized for engine, iOS build, and SELinux policy.

use anyhow::{bail, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const DEFAULT_IOS_BUILD: &str = "24C69";

const TREBLE_RC_TEMPLATE: &str = include_str!("../../../../../scripts/treble/oneios-treble.rc");
const TREBLE_INIT_TEMPLATE: &str = include_str!("../../../../../scripts/treble/oneios-treble-init.sh");

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GsiEngine {
    /// Native iKernel runtime (default: full CPU/RAM/GPU resources, zero Gunyah virtualization).
    #[default]
    Ikernel,
    /// Legacy hosted XNU runtime (only for older non-iKernel test images).
    Xnu,
}

impl GsiEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ikernel => "ikernel",
            Self::Xnu => "xnu",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeclabelMode {
    /// Detect `su` domain in target rootfs SELinux policy; fall back to `u:r:init:s0` on stock AOSP/TrebleDroid.
    #[default]
    Auto,
    /// Force `seclabel u:r:su:s0` (LineageOS / rooted AOSP builds with `su` domain).
    Su,
    /// Force `seclabel u:r:init:s0` (stock AOSP / TrebleDroid builds without `su` domain).
    Init,
    /// Omit `seclabel` line (inherit init's default transition).
    None,
}

/// Detect whether the target Android `/system` tree defines the `su` SELinux domain.
pub fn rootfs_has_su_sepolicy(sys_dir: &Path) -> bool {
    let candidates = [
        sys_dir.join("etc/selinux/plat_sepolicy.cil"),
        sys_dir.join("etc/selinux/plat_file_contexts"),
        sys_dir.join("system_ext/etc/selinux/system_ext_sepolicy.cil"),
        sys_dir.join("product/etc/selinux/product_sepolicy.cil"),
    ];
    for path in candidates {
        if let Ok(text) = fs::read_to_string(&path) {
            if text.contains("(type su)")
                || text.contains("(typeattribute su)")
                || text.contains("u:object_r:su_exec:s0")
            {
                return true;
            }
        }
    }
    false
}

/// Resolve the concrete `seclabel` value (or `None` to omit the line).
pub fn resolve_seclabel(mode: SeclabelMode, sys_dir: Option<&Path>) -> Option<&'static str> {
    match mode {
        SeclabelMode::Auto => {
            if sys_dir.is_some_and(rootfs_has_su_sepolicy) {
                Some("u:r:su:s0")
            } else {
                Some("u:r:init:s0")
            }
        }
        SeclabelMode::Su => Some("u:r:su:s0"),
        SeclabelMode::Init => Some("u:r:init:s0"),
        SeclabelMode::None => None,
    }
}

/// Render `/system/etc/init/oneios-treble.rc` for the selected engine, iOS build, and SELinux label.
pub fn render_treble_rc(engine: GsiEngine, ios_build: &str, seclabel: Option<&str>) -> Result<String> {
    validate_ios_build(ios_build)?;
    let mut out = String::with_capacity(TREBLE_RC_TEMPLATE.len() + 64);
    for line in TREBLE_RC_TEMPLATE.lines() {
        if line.trim_start().starts_with("setprop ro.oneios.treble.engine ") {
            out.push_str("    setprop ro.oneios.treble.engine ");
            out.push_str(engine.as_str());
            out.push('\n');
        } else if line.trim_start().starts_with("setprop ro.oneios.treble.ios_build ") {
            out.push_str("    setprop ro.oneios.treble.ios_build ");
            out.push_str(ios_build);
            out.push('\n');
        } else if line.trim_start().starts_with("seclabel ") {
            if let Some(label) = seclabel {
                out.push_str("    seclabel ");
                out.push_str(label);
                out.push('\n');
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

/// Render `/system/bin/oneios-treble-init` (POSIX sh entrypoint).
pub fn render_treble_init(engine: GsiEngine) -> String {
    if engine == GsiEngine::Ikernel {
        TREBLE_INIT_TEMPLATE.to_owned()
    } else {
        TREBLE_INIT_TEMPLATE.replace("[ -n \"$engine\" ] || engine=ikernel", "[ -n \"$engine\" ] || engine=xnu")
    }
}

pub fn validate_ios_build(build: &str) -> Result<()> {
    if build.is_empty() || build.len() > 24 || !build.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("invalid iOS build identifier '{build}' (expected e.g. 24C69 or 24B156)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_fbe_and_ikernel_24c69_rc() {
        let rc = render_treble_rc(GsiEngine::Ikernel, DEFAULT_IOS_BUILD, Some("u:r:init:s0")).unwrap();
        assert!(rc.contains("setprop ro.oneios.treble.engine ikernel"));
        assert!(rc.contains("setprop ro.oneios.treble.ios_build 24C69"));
        assert!(rc.contains("property:ro.crypto.state=encrypted"));
        assert!(rc.contains("vendor.hwcomposer-3"));
        assert!(rc.contains("oom_score_adjust 0"));
        assert!(rc.contains("seclabel u:r:init:s0"));
        assert!(!rc.contains("seclabel u:r:su:s0"));
    }

    #[test]
    fn renders_omitted_seclabel_when_none() {
        let rc = render_treble_rc(GsiEngine::Ikernel, "24C69", None).unwrap();
        assert!(!rc.contains("seclabel "));
    }

    #[test]
    fn init_script_defaults_to_ikernel_and_refuses_gunyah() {
        let init = render_treble_init(GsiEngine::Ikernel);
        assert!(init.contains("--mode ikernel"));
        assert!(init.contains("hw-backend=auto"));
        assert!(init.contains("REFUSING engine=gunyah"));
        assert!(init.contains("session-mode=takeover"));
    }
}
