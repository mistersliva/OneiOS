// SPDX-License-Identifier: MIT
//! Host thermal monitoring and backlight/ALS sync for `ikernel`.
//!
//! - **Thermal monitoring**: reuses [`onebridges::thermal::Thermal`] (Samsung `lrp`/`sec-ap-thermistor` + thermal
//!   zones, with automatic Treble `IThermal` HAL / `/sys/class/thermal` fallback). Emits the standard `thermal:` log
//!   lines parsed by `oneios-tool log summary` and `oneios-tool log thermal` (`thermal: on: ...`, level transitions,
//!   `30 s: host CPU ...`, `30 s clocks: ...`). Never caps GPU or CPU clocks (`cap_off = true` in `ikernel` mode)
//!   and never writes `/sys/power` or kernel thermal trips, preserving all kernel hardware thermal safeguards.
//! - **Guest thermal pressure mirror & selective background-only backoff**: atomically publishes Apple's
//!   `OSThermalNotification` pressure level (`0..50`) both to `<scratch>/thermal.level` and (when configured) to the
//!   guest-visible `<ikernel-root>/private/var/oneios/run/thermal.level`. On SM-S928, trapping requires
//!   case or battery pressure while both readings are available. Under sustained host pressure
//!   (`MODERATE`/`HEAVY`/`TRAPPING+`, `case >= 42 C` or `SoC >= 95 C`) applies a `uclamp.max` ceiling strictly to
//!   unboosted background `SCHED_OTHER` daemon threads (`nice >= 0`, `util_min == 0`, outside protected UI/GPU/audio
//!   processes) so foreground `SpringBoard`/`backboardd`/GPU remain uncapped (`ONEIOS_THERMAL_BG_CAP=0` disables).
//! - **Backlight & ALS sync**: binds a listener onto [`onebridges::brightness::Bright`] (fed either by the front SSC
//!   ambient light sensor via `Bright::als_feed` or by `als_rear` evdev) and forwards ambient light updates into
//!   `ikernel`'s panel link as `IDTM` + `IDSN` (`sensor = SENSOR_ALS = 6`, CIE 1931 `[X, Y, Z]` with `Y` in lux),
//!   honoring `IDSR(Sensor::AmbientLight)` rate control and optional auto-brightness synchronization while iOS's
//!   display is on. Cleanly restores backlight and touch/pen IC state on [`ThermalAlsLink::stop`].

use std::collections::HashMap;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use onebridges::brightness::{self, AlsSample, Bright, FULL as BRIGHT_FULL};
use onebridges::thermal::{
    level_name, Options as ThermalOptions, State as ThermalState, Thermal, BY_BATTERY, BY_SKIN, BY_SOC, NOMINAL,
    UNKNOWN,
};
use xh_core::{loge, logi};

use super::color_transform;
use super::control_link::ControlReporter;
use super::panel::Panel;
use super::realtime::{
    is_thermal_bg_backoff_eligible, thermal_bg_uclamp_max, BG_BACKOFF_TRAPPING_UCLAMP_MAX, UCLAMP_MAX_UNBOUNDED,
};
use super::wire;

/// Environmental `IDSN` IDs following the motion IDs 1 through 5.
pub const SENSOR_ALS: u32 = 6;
pub const SENSOR_PROXIMITY: u32 = 7;
pub const SENSOR_PRESSURE: u32 = 8;

/// Minimum interval between ambient light wire samples when iOS sets a non-zero `ReportInterval`
/// (50 ms, matching iDroid's AmbientLight).
const ALS_MIN_INTERVAL_US: u32 = 50_000;

#[derive(Clone, Copy, Debug)]
pub enum EnvironmentalSample {
    /// Ambient light reading: illuminance in millilux and correlated colour temperature in Kelvin
    /// (`color_transform::DAYLIGHT_K` when no calibrated colour sensor is present). Encoded as
    /// CIE 1931 `[X, Y, Z]` with `Y` in lux on `IDSN` sensor 6.
    Light {
        millilux: u32,
        kelvin: f32,
    },
    Proximity {
        near: bool,
        raw: u32,
    },
    Pressure(u32), // pascals
}

impl EnvironmentalSample {
    /// Ambient light reading with standard D65 daylight chromaticity (`6504 K`).
    pub fn light_daylight(millilux: u32) -> Self {
        Self::Light { millilux, kelvin: color_transform::DAYLIGHT_K }
    }

    fn sensor(self) -> u32 {
        match self {
            Self::Light { .. } => SENSOR_ALS,
            Self::Proximity { .. } => SENSOR_PROXIMITY,
            Self::Pressure(_) => SENSOR_PRESSURE,
        }
    }

    fn encode(self) -> [u8; 20] {
        let values = match self {
            Self::Light { millilux, kelvin } => {
                color_transform::lux_kelvin_to_xyz(als_millilux_to_lux(millilux), kelvin)
            }
            Self::Proximity { near, raw } => [f32::from(u8::from(near)), raw as f32, 0.0],
            Self::Pressure(pascals) => [pascals as f32, 0.0, 0.0],
        };
        let [x, y, z] = values.map(f32::to_bits);
        let mut record = [0u8; 20];
        for (out, word) in record.as_chunks_mut::<4>().0.iter_mut().zip([wire::IDSN, self.sensor(), x, y, z]) {
            *out = word.to_le_bytes();
        }
        record
    }
}

struct EnvironmentState {
    latest: [Option<EnvironmentalSample>; 3],
    /// Last `IDSR(Sensor::AmbientLight, us)` from iOS: `None` before iOS asks (boot replay allowed),
    /// `Some(0)` while paused (still caches `latest[0]`), `Some(us)` while subscribed (`>= ALS_MIN_INTERVAL_US`).
    als_rate_us: Option<u32>,
    last_als_sent_ns: u64,
}

/// Light and proximity report on change, so retain their first sample even before the panel connects.
pub struct Environment {
    panel: Arc<Panel>,
    state: Mutex<EnvironmentState>,
}

impl Environment {
    pub fn new(panel: Arc<Panel>) -> Self {
        Self {
            panel,
            state: Mutex::new(EnvironmentState { latest: [None; 3], als_rate_us: None, last_als_sent_ns: 0 }),
        }
    }

    pub fn publish(&self, sample: EnvironmentalSample) {
        self.publish_at(sample, xh_core::time::monotonic_ns());
    }

    fn publish_at(&self, sample: EnvironmentalSample, now_ns: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.latest[(sample.sensor() - SENSOR_ALS) as usize] = Some(sample);
        if matches!(sample, EnvironmentalSample::Light { .. }) {
            match state.als_rate_us {
                Some(0) => return,
                Some(us) => {
                    let iv_ns = u64::from(us.max(ALS_MIN_INTERVAL_US)) * 1_000;
                    if state.last_als_sent_ns != 0 && now_ns < state.last_als_sent_ns.saturating_add(iv_ns) {
                        return;
                    }
                    state.last_als_sent_ns = now_ns;
                }
                None => {}
            }
        }
        self.send_at(sample, now_ns);
    }

    /// Handles `IDSR(Sensor::AmbientLight, interval_us)` from iOS: pauses wire sends on `0`,
    /// clamps active intervals to `>= 50 ms`, and replays the cached ambient light sample immediately
    /// when iOS subscribes so CoreBrightness / True Tone sees the current room light right away.
    pub fn on_als_rate(&self, interval_us: u32) {
        self.on_als_rate_at(interval_us, xh_core::time::monotonic_ns());
    }

    fn on_als_rate_at(&self, interval_us: u32, now_ns: u64) {
        let effective = if interval_us == 0 { 0 } else { interval_us.max(ALS_MIN_INTERVAL_US) };
        logi!(
            "ikernel: sensors: iOS asks AmbientLight every {} us{}",
            interval_us,
            if interval_us == 0 { " (off)" } else { "" }
        );
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.als_rate_us = Some(effective);
        state.last_als_sent_ns = 0;
        if effective > 0 {
            if let Some(sample) = state.latest[0] {
                if self.send_at(sample, now_ns) {
                    state.last_als_sent_ns = now_ns;
                }
            }
        }
    }

    pub fn replay(&self) {
        let now_ns = xh_core::time::monotonic_ns();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Fresh panel connection: reset any prior connection's ALS rate until the new guest sends IDSR.
        state.als_rate_us = None;
        state.last_als_sent_ns = 0;
        for &sample in state.latest.iter().flatten() {
            self.send_at(sample, now_ns);
        }
    }

    fn send_at(&self, sample: EnvironmentalSample, now_ns: u64) -> bool {
        let mut frame = [0u8; 40];
        frame[..20].copy_from_slice(&wire::time(now_ns));
        frame[20..].copy_from_slice(&sample.encode());
        self.panel.send(&frame)
    }
}

/// Upper bound for reported ambient light in lux (direct sunlight ~100,000 lux).
pub const MAX_ALS_LUX: f32 = 100_000.0;

/// Minimum auto-brightness level on `0..=65535` (10%, never turns panel off).
const AUTO_BRIGHT_MIN: u32 = 6_553;
/// Smooth fade duration (ms) when host-side auto-brightness adjusts the panel.
const AUTO_BRIGHT_FADE_MS: u32 = 400;

/// Formats a temperature in tenths of a degree Celsius (e.g. `384 -> "38.4 C"`, `UNKNOWN -> "-"`).
pub fn format_deci(tenths_c: i32) -> String {
    if tenths_c == UNKNOWN {
        return "-".to_owned();
    }
    let sign = if tenths_c < 0 { "-" } else { "" };
    let abs = tenths_c.unsigned_abs();
    format!("{sign}{}.{} C", abs / 10, abs % 10)
}

/// Maps a thermal bridge [`ThermalState`] to Apple's `OSThermalNotification.h` pressure level
/// (`0` nominal, `10` light, `20` moderate, `30` heavy, `40` trapping, `50` sleeping).
fn pressure_level(state: &ThermalState, case_first: bool) -> u32 {
    if case_first {
        state.enclosure_level()
    } else {
        state.level
    }
}

/// Formats one concise `thermal:` status snapshot matching `oneios-tool log summary` / `log thermal` conventions.
pub fn format_snapshot(state: &ThermalState) -> String {
    let mut reasons = Vec::new();
    if state.reason & BY_SKIN != 0 {
        reasons.push("case");
    }
    if state.reason & BY_SOC != 0 {
        reasons.push("SoC");
    }
    if state.reason & BY_BATTERY != 0 {
        reasons.push("battery");
    }
    let by = if reasons.is_empty() { String::new() } else { format!(" (by {})", reasons.join(" ")) };
    let zone = if state.raw.soc_zone.is_empty() { "-" } else { &state.raw.soc_zone };
    format!(
        "thermal: {}{}: case {}, SoC {} ({}), battery {}",
        level_name(state.level),
        by,
        format_deci(state.raw.skin),
        format_deci(state.raw.soc),
        zone,
        format_deci(state.raw.battery)
    )
}

/// Converts millilux (as produced by [`onebridges::brightness`] / [`onebridges::sensors`]) to clamped lux.
pub fn als_millilux_to_lux(millilux: u32) -> f32 {
    (millilux as f32 / 1000.0).clamp(0.0, MAX_ALS_LUX)
}

/// Maps ambient illuminance in lux (`0..=100_000`) to a perceptual backlight slider level (`0..=65535`).
/// Uses a smooth logarithmic curve (`ln(1 + lux) / ln(1 + 20_000)`) clamped to `[AUTO_BRIGHT_MIN, BRIGHT_FULL]`.
pub fn als_lux_to_backlight_level(lux: f32) -> u32 {
    if !lux.is_finite() || lux <= 0.0 {
        return AUTO_BRIGHT_MIN;
    }
    let clamped = lux.min(MAX_ALS_LUX);
    let norm = ((1.0 + clamped).ln() / (1.0f32 + 20_000.0).ln()).clamp(0.0, 1.0);
    let span = (BRIGHT_FULL - AUTO_BRIGHT_MIN) as f32;
    (AUTO_BRIGHT_MIN as f32 + span * norm).round().clamp(AUTO_BRIGHT_MIN as f32, BRIGHT_FULL as f32) as u32
}

/// Encodes one ambient light reading as a 20-byte `IDSN` panel-link record (`sensor = SENSOR_ALS = 6`)
/// carrying CIE 1931 `[X, Y, Z]` with `Y` in lux for `kelvin` K.
pub fn encode_als_sensor(millilux: u32, kelvin: f32) -> [u8; 20] {
    EnvironmentalSample::Light { millilux, kelvin }.encode()
}

fn write_atomic(path: &str, text: &str, world_readable: bool) -> std::io::Result<()> {
    let tmp = format!("{path}.tmp.{}", std::process::id());
    std::fs::write(&tmp, text)?;
    if world_readable {
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn write_pressure_file(path: &str, level: u32) {
    if let Err(e) = write_atomic(path, &format!("{level}\n"), false) {
        loge!("ikernel: thermal: cannot write {}: {}", path, e);
    }
}

/// Atomically mirrors Apple's thermal pressure level (`0..50`) into a guest-visible path inside `<ikernel-root>`
/// (e.g. `private/var/oneios/run/thermal.level`). Refuses to follow symlinks on the parent directory or target file.
fn write_guest_pressure_file(path: &str, level: u32) {
    let p = Path::new(path);
    let Some(parent) = p.parent() else { return };
    let parent_ok = std::fs::symlink_metadata(parent).is_ok_and(|m| m.is_dir());
    if !parent_ok {
        return;
    }
    let target_ok = match std::fs::symlink_metadata(p) {
        Ok(m) => m.is_file(),
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(_) => false,
    };
    if !target_ok {
        return;
    }
    if let Err(e) = write_atomic(path, &format!("{level}\n"), true) {
        loge!("ikernel: thermal: cannot mirror {}: {}", path, e);
    }
}

fn remove_non_symlink(path: &str) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        let _ = std::fs::remove_file(path);
    }
}

// ---- selective background-only thermal backoff (zero polling, foreground/UI/GPU always uncapped) --------------------

/// `SCHED_FLAG_KEEP_POLICY (0x08) | SCHED_FLAG_KEEP_PARAMS (0x10) | SCHED_FLAG_UTIL_CLAMP_MAX (0x40)`.
/// Touches only `util_max`, leaving `policy`, `nice`, and `util_min` untouched.
const UCLAMP_MAX_ONLY: u64 = 0x08 | 0x10 | 0x40;
/// `SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS | SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX`.
/// Required when lowering `util_max` below a thread's current `util_min` (otherwise Linux rejects with `EINVAL`).
const UCLAMP_MIN_AND_MAX: u64 = 0x08 | 0x10 | 0x20 | 0x40;
/// Mandatory Android takeover battery safeguard threshold: `55.0 °C` in tenths of a degree C.
pub const BATTERY_SAFEGUARD_DECI_C: i32 = 550;
/// Latched 60% CPU utilization ceiling (`round(0.60 * 1024) = 614`) held across session threads until return.
pub const BATTERY_SAFEGUARD_UCLAMP_MAX: u32 = 614;
/// Minimum spacing between descendant refreshes while sustained thermal pressure stays at the same level.
const BG_BACKOFF_REFRESH_NS: u64 = 30_000_000_000;
// A native SM-S938 trace went from 60.2 to 103.8 C in one five-second
// interval. The next interval added over 300 background threads. Read the
// existing sensors sooner, but keep expensive descendant scans spaced out.
const S25_SOC_SAMPLE_MS: u32 = 1_000;
const S25_SOC_REFRESH_NS: u64 = 5_000_000_000;

/// Callback invoked once to request a safe return to Android/One UI (e.g. `control_link::request_session_return`).
pub type ReturnCallback = Arc<dyn Fn() -> std::io::Result<()> + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct BgThreadSched {
    tid: i32,
    policy: u32,
    nice: i32,
    util_min: u32,
    util_max: u32,
    proc_comm: String,
}

trait BgSchedOps: Send + Sync {
    fn threads(&self) -> Vec<BgThreadSched>;
    fn read(&self, tid: i32) -> Option<BgThreadSched>;
    fn set_uclamp_max(&self, tid: i32, util_max: u32) -> Result<(), i32>;
    fn set_uclamp_bounds(&self, tid: i32, util_min: u32, util_max: u32) -> Result<(), i32>;
}

#[repr(C)]
#[derive(Default)]
struct SchedAttr {
    size: u32,
    policy: u32,
    flags: u64,
    nice: i32,
    priority: u32,
    runtime: u64,
    deadline: u64,
    period: u64,
    util_min: u32,
    util_max: u32,
}

fn parse_stat_comm_ppid(stat: &str) -> Option<(String, i32)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = stat[open + 1..close].to_owned();
    let rest = &stat[close + 1..];
    let ppid = rest.split_ascii_whitespace().nth(1)?.parse().ok()?;
    Some((comm, ppid))
}

fn descendants(root: i32, procs: &[(i32, i32)]) -> Vec<i32> {
    let mut out = Vec::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for &(pid, ppid) in procs {
            if ppid == parent && pid != root && !out.contains(&pid) {
                out.push(pid);
                frontier.push(pid);
            }
        }
    }
    out
}

struct KernelBgSched {
    root: i32,
}

impl KernelBgSched {
    fn read_sched_attr(&self, tid: i32) -> Option<(u32, i32, u32, u32)> {
        let mut a = SchedAttr::default();
        let size = std::mem::size_of::<SchedAttr>() as u32;
        // SAFETY: sched_getattr fills at most `size` bytes of `a`.
        let r = unsafe { libc::syscall(libc::SYS_sched_getattr, tid, &mut a as *mut SchedAttr, size, 0u32) };
        (r == 0).then_some((a.policy, a.nice, a.util_min, a.util_max))
    }

    fn descendant_procs(&self) -> Vec<(i32, String)> {
        let mut procs = Vec::new();
        let mut comms = Vec::new();
        if let Ok(dir) = std::fs::read_dir("/proc") {
            for e in dir.flatten() {
                let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
                if let Ok(stat) = xh_core::fs::read_bytes(format!("/proc/{pid}/stat"), 512) {
                    if let Some((comm, ppid)) = parse_stat_comm_ppid(&String::from_utf8_lossy(&stat)) {
                        procs.push((pid, ppid));
                        comms.push((pid, comm));
                    }
                }
            }
        }
        descendants(self.root, &procs)
            .into_iter()
            .map(|pid| {
                let comm = comms.iter().find(|(p, _)| *p == pid).map(|(_, s)| s.clone()).unwrap_or_default();
                (pid, comm)
            })
            .collect()
    }
}

impl BgSchedOps for KernelBgSched {
    fn threads(&self) -> Vec<BgThreadSched> {
        let mut out = Vec::new();
        for (pid, proc_comm) in self.descendant_procs() {
            let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { continue };
            for t in tasks.flatten() {
                let Some(tid) = t.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
                let Some((policy, nice, util_min, util_max)) = self.read_sched_attr(tid) else { continue };
                out.push(BgThreadSched { tid, policy, nice, util_min, util_max, proc_comm: proc_comm.clone() });
            }
        }
        out
    }

    fn read(&self, tid: i32) -> Option<BgThreadSched> {
        let (policy, nice, util_min, util_max) = self.read_sched_attr(tid)?;
        Some(BgThreadSched { tid, policy, nice, util_min, util_max, proc_comm: String::new() })
    }

    fn set_uclamp_max(&self, tid: i32, util_max: u32) -> Result<(), i32> {
        loop {
            if crate::task::sched_setattr_uclamp(tid, UCLAMP_MAX_ONLY, 0, util_max) == 0 {
                return Ok(());
            }
            let e = xh_core::sys::errno();
            if e != libc::EINTR {
                return Err(e);
            }
        }
    }

    fn set_uclamp_bounds(&self, tid: i32, util_min: u32, util_max: u32) -> Result<(), i32> {
        loop {
            if crate::task::sched_setattr_uclamp(tid, UCLAMP_MIN_AND_MAX, util_min, util_max) == 0 {
                return Ok(());
            }
            let e = xh_core::sys::errno();
            if e != libc::EINTR {
                return Err(e);
            }
        }
    }
}

/// Reads the battery temperature (deci-°C) from vendor-neutral Treble `power_supply` sysfs when
/// `onebridges::thermal` reports `UNKNOWN` (e.g., thermal HAL omitted `BATTERY`).
fn read_treble_battery_temp_deci(root: &str) -> i32 {
    let ps_dir = Path::new(root).join("sys/class/power_supply");
    let Some(bat) = onebridges::hw::treble::discover_power_supplies(&ps_dir).battery else {
        return UNKNOWN;
    };
    let path = ps_dir.join(bat).join("temp");
    let Ok(bytes) = xh_core::fs::read_bytes(&path, 31) else {
        return UNKNOWN;
    };
    let Ok(v) = String::from_utf8_lossy(&bytes).trim().parse::<i32>() else {
        return UNKNOWN;
    };
    if (-400..=2000).contains(&v) {
        v
    } else {
        UNKNOWN
    }
}

/// Mandatory Android takeover battery safeguard (default ON on every device):
/// whenever battery temperature reaches `>= 55.0 °C` (`550` deci-°C), requests return to One UI
/// (falling back to `SIGTERM` self in standalone GSI without a session file) and latches a 60%
/// CPU ceiling (`uclamp.max = 614`, preserving any stricter existing cap) on all session threads
/// until return, even when the case is cool or another cap is already active.
struct BatterySafeguard {
    ops: Box<dyn BgSchedOps>,
    latched: Arc<AtomicBool>,
    return_requested: AtomicBool,
    on_return: Option<ReturnCallback>,
    fallback_temp: Box<dyn Fn() -> i32 + Send + Sync>,
    self_term: Box<dyn Fn() + Send + Sync>,
}

impl BatterySafeguard {
    fn new_live(latched: Arc<AtomicBool>, on_return: Option<ReturnCallback>) -> Option<Self> {
        if std::env::var_os("ONEIOS_BATTERY_SAFEGUARD").is_some_and(|v| v == "0") {
            logi!("ikernel: thermal: battery safeguard: off (explicit ONEIOS_BATTERY_SAFEGUARD=0)");
            return None;
        }
        // SAFETY: getpid has no preconditions.
        let root = unsafe { libc::getpid() };
        Some(Self {
            ops: Box::new(KernelBgSched { root }),
            latched,
            return_requested: AtomicBool::new(false),
            on_return,
            fallback_temp: Box::new(|| read_treble_battery_temp_deci("/")),
            self_term: Box::new(|| {
                // SAFETY: sending SIGTERM to self triggers the supervisor signalfd clean return path.
                unsafe {
                    libc::kill(libc::getpid(), libc::SIGTERM);
                }
            }),
        })
    }

    #[cfg(test)]
    fn with_ops(
        ops: Box<dyn BgSchedOps>,
        latched: Arc<AtomicBool>,
        on_return: Option<ReturnCallback>,
        fallback_temp: Box<dyn Fn() -> i32 + Send + Sync>,
        self_term: Box<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self { ops, latched, return_requested: AtomicBool::new(false), on_return, fallback_temp, self_term }
    }

    fn is_latched(&self) -> bool {
        self.latched.load(Ordering::Acquire)
    }

    fn effective_battery_temp(&self, state: &ThermalState) -> i32 {
        if state.raw.battery != UNKNOWN {
            state.raw.battery
        } else {
            (self.fallback_temp)()
        }
    }

    /// Evaluates one thermal sample. Once triggered (`battery >= 55.0 °C`), the return request is sent
    /// once and the 60% CPU ceiling stays latched for the remainder of the session even if battery
    /// temperature fluctuates below 55.0 °C or case temperature is cool.
    fn observe(&self, state: &ThermalState) -> bool {
        let batt = self.effective_battery_temp(state);
        if !self.is_latched() {
            if batt == UNKNOWN || batt < BATTERY_SAFEGUARD_DECI_C {
                return false;
            }
            self.latched.store(true, Ordering::Release);
            loge!(
                "ikernel: thermal: BATTERY SAFEGUARD: battery {} >= 55.0 C (case {}, SoC {}): requesting return to \
                 One UI and latching 60% CPU ceiling (uclamp.max {})",
                format_deci(batt),
                format_deci(state.raw.skin),
                format_deci(state.raw.soc),
                BATTERY_SAFEGUARD_UCLAMP_MAX
            );
            if !self.return_requested.swap(true, Ordering::AcqRel) {
                match &self.on_return {
                    Some(cb) => {
                        if let Err(e) = cb() {
                            loge!("ikernel: thermal: battery safeguard return request failed ({e}); sending SIGTERM");
                            (self.self_term)();
                        }
                    }
                    None => (self.self_term)(),
                }
            }
        }
        self.enforce_latched();
        true
    }

    /// Clamps every session descendant thread to at most `BATTERY_SAFEGUARD_UCLAMP_MAX` (614 = 60%),
    /// preserving any stricter ceiling already active on a thread and lowering `util_min <= target`
    /// atomically so Linux never rejects the clamp with `EINVAL`.
    fn enforce_latched(&self) -> usize {
        let mut clamped = 0usize;
        for t in self.ops.threads() {
            let target = BATTERY_SAFEGUARD_UCLAMP_MAX.min(t.util_max);
            let target_min = t.util_min.min(target);
            if t.util_max > target || t.util_min > target {
                if self.ops.set_uclamp_bounds(t.tid, target_min, target).is_ok() {
                    clamped += 1;
                }
            }
        }
        clamped
    }
}

#[derive(Clone, Copy)]
struct BgCeiling {
    before: u32,
    applied: u32,
}

struct BgBackoffState {
    // Hundreds to thousands of TIDs. Each refresh checks every guest thread.
    applied: HashMap<i32, BgCeiling>,
    active_ceiling: u32,
    last_scan_ns: u64,
    disabled: bool,
}

impl Default for BgBackoffState {
    fn default() -> Self {
        Self { applied: HashMap::new(), active_ceiling: UCLAMP_MAX_UNBOUNDED, last_scan_ns: 0, disabled: false }
    }
}

/// Applies a selective `uclamp.max` ceiling to background iOS daemon threads (`nice >= 0`, `util_min == 0`,
/// non-protected `proc_comm`) under `MODERATE`/`HEAVY`/`TRAPPING+` thermal pressure, with zero polling at
/// `NOMINAL`/`LIGHT` and complete restoration on cooldown or session exit.
struct BgThermalBackoff {
    ops: Box<dyn BgSchedOps>,
    battery_latched: Arc<AtomicBool>,
    st: Mutex<BgBackoffState>,
}

impl BgThermalBackoff {
    fn new_live(battery_latched: Arc<AtomicBool>) -> Option<Self> {
        if std::env::var_os("ONEIOS_THERMAL_BG_CAP").is_some_and(|v| v == "0") {
            logi!("ikernel: thermal: bg backoff: off (ONEIOS_THERMAL_BG_CAP=0)");
            return None;
        }
        // SAFETY: getpid has no preconditions.
        let root = unsafe { libc::getpid() };
        Some(Self::with_ops_and_latch(Box::new(KernelBgSched { root }), battery_latched))
    }

    #[cfg(test)]
    fn with_ops(ops: Box<dyn BgSchedOps>) -> Self {
        Self::with_ops_and_latch(ops, Arc::new(AtomicBool::new(false)))
    }

    fn with_ops_and_latch(ops: Box<dyn BgSchedOps>, battery_latched: Arc<AtomicBool>) -> Self {
        Self { ops, battery_latched, st: Mutex::new(BgBackoffState::default()) }
    }

    fn restore_locked(&self, st: &mut BgBackoffState, final_stop: bool) -> usize {
        let was_active = st.active_ceiling < UCLAMP_MAX_UNBOUNDED || !st.applied.is_empty();
        let latched = !final_stop && self.battery_latched.load(Ordering::Acquire);
        let mut restored = 0usize;
        for (tid, cap) in std::mem::take(&mut st.applied) {
            // While the 55 C battery safeguard is latched, never lift any thread above the 60% ceiling.
            let target = if latched { cap.before.min(BATTERY_SAFEGUARD_UCLAMP_MAX) } else { cap.before };
            // Only restore threads whose uclamp.max is still the ceiling we applied.
            if self.ops.read(tid).is_some_and(|t| t.util_max == cap.applied) {
                let ok = if target < UCLAMP_MAX_UNBOUNDED {
                    self.ops
                        .read(tid)
                        .is_some_and(|t| self.ops.set_uclamp_bounds(tid, t.util_min.min(target), target).is_ok())
                } else {
                    self.ops.set_uclamp_max(tid, target).is_ok()
                };
                if ok {
                    restored += 1;
                }
            }
        }
        st.active_ceiling = if latched { BATTERY_SAFEGUARD_UCLAMP_MAX } else { UCLAMP_MAX_UNBOUNDED };
        st.last_scan_ns = 0;
        if was_active {
            logi!("ikernel: thermal: bg backoff off (restored {} thread(s) to previous uclamp.max)", restored);
        }
        restored
    }

    fn update(&self, level: u32, now_ns: u64) {
        self.apply(level, thermal_bg_uclamp_max(level), now_ns, BG_BACKOFF_REFRESH_NS);
    }

    fn s25_sample(&self, state: &ThermalState, now_ns: u64) {
        if state.soc_level >= onebridges::thermal::HEAVY {
            // Use the existing strongest *background* ceiling as soon as
            // the SoC rule raises pressure. Keep the actual level for iOS,
            // logs and the control report. The rule owns recovery hysteresis.
            self.apply(state.level, BG_BACKOFF_TRAPPING_UCLAMP_MAX, now_ns, S25_SOC_REFRESH_NS);
        } else {
            self.update(state.level, now_ns);
        }
    }

    fn apply(&self, level: u32, ceiling: u32, now_ns: u64, refresh_ns: u64) {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        if st.disabled {
            return;
        }
        let latched = self.battery_latched.load(Ordering::Acquire);
        let ceiling = if latched { ceiling.min(BATTERY_SAFEGUARD_UCLAMP_MAX) } else { ceiling };
        if ceiling >= UCLAMP_MAX_UNBOUNDED {
            if st.active_ceiling < UCLAMP_MAX_UNBOUNDED || !st.applied.is_empty() {
                self.restore_locked(&mut st, false);
            }
            return;
        }
        let level_changed = st.active_ceiling != ceiling;
        if !level_changed && st.last_scan_ns != 0 && now_ns.saturating_sub(st.last_scan_ns) < refresh_ns {
            return;
        }
        let prev_count = st.applied.len();
        let prev_applied = std::mem::take(&mut st.applied);
        let threads = self.ops.threads();
        let mut next_applied = HashMap::with_capacity(prev_applied.len().max(16));

        for t in threads {
            // A change by another scheduler replaces the baseline. Keep a
            // stricter ceiling through cooldown and foreground promotion.
            let ours = prev_applied.get(&t.tid).copied().filter(|c| c.applied == t.util_max);
            let before = ours.map_or(t.util_max, |c| c.before);
            let eligible = is_thermal_bg_backoff_eligible(t.policy, t.nice, t.util_min, &t.proc_comm);
            let mut target = if eligible { ceiling.min(before) } else { before };
            if latched {
                target = target.min(BATTERY_SAFEGUARD_UCLAMP_MAX);
            }
            if t.util_max != target {
                let res = if latched && t.util_min > target {
                    self.ops.set_uclamp_bounds(t.tid, target, target)
                } else {
                    self.ops.set_uclamp_max(t.tid, target)
                };
                match res {
                    Ok(()) => {}
                    Err(libc::EPERM) => {
                        loge!("ikernel: thermal: bg backoff disabled (sched_setattr uclamp.max EPERM)");
                        st.applied = next_applied;
                        for (tid, cap) in prev_applied {
                            st.applied.entry(tid).or_insert(cap);
                        }
                        self.restore_locked(&mut st, false);
                        st.disabled = true;
                        return;
                    }
                    Err(_) => {
                        if let Some(cap) = ours {
                            next_applied.insert(t.tid, cap);
                        }
                        continue;
                    }
                }
            }
            if target < before {
                next_applied.insert(t.tid, BgCeiling { before, applied: target });
            }
        }

        st.applied = next_applied;
        st.active_ceiling = ceiling;
        st.last_scan_ns = now_ns.max(1);
        if level_changed || (prev_count == 0 && !st.applied.is_empty()) {
            logi!(
                "ikernel: thermal: bg backoff {} (uclamp.max {} on {} background thread(s); foreground/UI/GPU uncapped)",
                level_name(level),
                ceiling,
                st.applied.len()
            );
        }
    }

    fn restore(&self) -> usize {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        self.restore_locked(&mut st, true)
    }
}

/// Configuration for [`ThermalAlsLink`].
#[derive(Clone)]
pub struct ThermalConfig {
    /// Use the surface and cell sensors for the guest enclosure alert on SM-S928.
    pub case_first: bool,
    /// Model or board identifies a Galaxy S25 Ultra.
    pub s25_ultra: bool,
    /// Session runs in Android takeover (`SessionMode::Takeover`), enabling the mandatory 55 °C battery safeguard.
    pub takeover: bool,
    /// Mandatory 55 °C battery safeguard in Android takeover (default ON; never disabled in device defaults).
    pub battery_safeguard: bool,
    /// Optional return callback invoked when the 55 °C battery safeguard triggers (standalone GSI falls back to SIGTERM).
    pub on_return: Option<ReturnCallback>,
    /// Optional status file (e.g. `<scratch>/thermal.level`) updated with Apple's thermal pressure level (`0..50`).
    pub pressure_file: Option<String>,
    /// Optional guest-visible mirror inside `<ikernel-root>` (e.g. `private/var/oneios/run/thermal.level`).
    pub guest_pressure_file: Option<String>,
    /// Forward ambient light sensor updates to `ikernel` via `IDTM` + `IDSN(SENSOR_ALS)`.
    pub emit_als_wire: bool,
    /// When true, also drive panel backlight smoothly from ambient light while iOS's display is on.
    /// Defaults to `false` so manual backlight levels are preserved unless explicitly opted in.
    pub auto_brightness: bool,
    /// Optional thermal cap dwell override (ms); ignored while `cap_off` is true.
    pub cap_dwell_ms: u32,
    /// Enable selective background-only `uclamp.max` backoff at `MODERATE`/`HEAVY`/`TRAPPING+`
    /// (`ONEIOS_THERMAL_BG_CAP=0` overrides to off).
    pub bg_backoff: bool,
    /// Optional control-link telemetry reporter for `OneiOS.app` (`telemetry.json` + `recent.log`).
    pub control: Option<ControlReporter>,
}

impl std::fmt::Debug for ThermalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThermalConfig")
            .field("case_first", &self.case_first)
            .field("s25_ultra", &self.s25_ultra)
            .field("takeover", &self.takeover)
            .field("battery_safeguard", &self.battery_safeguard)
            .field("on_return", &self.on_return.is_some())
            .field("pressure_file", &self.pressure_file)
            .field("guest_pressure_file", &self.guest_pressure_file)
            .field("emit_als_wire", &self.emit_als_wire)
            .field("auto_brightness", &self.auto_brightness)
            .field("cap_dwell_ms", &self.cap_dwell_ms)
            .field("bg_backoff", &self.bg_backoff)
            .field("control", &self.control)
            .finish()
    }
}

impl Default for ThermalConfig {
    fn default() -> Self {
        Self {
            case_first: false,
            s25_ultra: false,
            takeover: false,
            battery_safeguard: true,
            on_return: None,
            pressure_file: None,
            guest_pressure_file: None,
            emit_als_wire: true,
            auto_brightness: false,
            cap_dwell_ms: 0,
            bg_backoff: true,
            control: None,
        }
    }
}

impl ThermalConfig {
    /// Preserve explicit thresholds and the wall-clock duration of a custom
    /// multi-sample window. A disabled backoff needs no extra sensor reads.
    fn fast_soc(&self) -> bool {
        self.s25_ultra
            && self.bg_backoff
            && std::env::var_os("ONEIOS_THERMAL_BG_CAP").is_none_or(|v| v != "0")
            && ["ONEIOS_THERMAL_SOC", "ONEIOS_THERMAL_SOC_SAMPLES", "ONEIOS_THERMAL_SOC_TRIPS"]
                .iter()
                .all(|key| std::env::var_os(key).is_none())
    }
}

fn publish_control(control: &ControlReporter, state: &ThermalState, pressure: u32) {
    use super::control_link::Thermal as ControlThermal;
    let temp = |value| (value != UNKNOWN).then(|| f64::from(value) / 10.0);
    control.record_line(&format_snapshot(state));
    control.report(|report| {
        report.thermal = ControlThermal {
            state: Some(level_name(pressure)),
            soc_c: temp(state.raw.soc),
            case_c: temp(state.raw.skin),
            battery_c: temp(state.raw.battery),
            ..ControlThermal::default()
        };
    });
}

/// Receives ambient light in millilux and the raw clear and infrared channels.
pub type AlsCallback = Arc<dyn Fn(u32, u32, u32) + Send + Sync>;

/// Active thermal monitor and ALS/backlight synchronizer for `ikernel` mode.
pub struct ThermalAlsLink {
    thermal: Mutex<Option<Thermal>>,
    bright: Mutex<Option<Arc<Bright>>>,
    owns_bright: bool,
    pressure_file: Option<String>,
    guest_pressure_file: Option<String>,
    bg_backoff: Option<Arc<BgThermalBackoff>>,
    level: Arc<AtomicU32>,
    last_millilux: Arc<AtomicU32>,
}

impl ThermalAlsLink {
    /// Opens [`onebridges::thermal::Thermal`] (with `cap_off = true`: never caps CPU or GPU) and attaches an ALS
    /// listener to `bright` (if present). `owns_bright` controls whether [`Self::stop`] also calls `bright.shutdown()`.
    pub fn start(
        environment: Arc<Environment>,
        bright: Option<Arc<Bright>>,
        owns_bright: bool,
        cfg: ThermalConfig,
    ) -> Self {
        Self::start_with_als_cb(environment, bright, owns_bright, cfg, None)
    }

    /// Starts thermal + ALS sync with an optional extra ALS callback (used by `BrightnessServer`).
    pub fn start_with_als_cb(
        environment: Arc<Environment>,
        bright: Option<Arc<Bright>>,
        owns_bright: bool,
        cfg: ThermalConfig,
        on_als: Option<AlsCallback>,
    ) -> Self {
        let mut topts = ThermalOptions::from_env();
        // ikernel mode gives iOS every CPU and never caps GPU/CPU clocks (options.rs).
        // Kernel junction trips and LMh remain completely untouched.
        topts.cap_off = true;
        if cfg.fast_soc() {
            topts.poll_ms = S25_SOC_SAMPLE_MS;
        }
        if cfg.cap_dwell_ms != 0 {
            topts.cap_dwell_ms = cfg.cap_dwell_ms;
        }
        let thermal = Thermal::open(&topts);
        Self::start_with_thermal_and_cb(environment, thermal, bright, owns_bright, cfg, on_als)
    }

    /// Testable constructor taking an already-opened [`Thermal`] and [`Bright`].
    pub fn start_with_thermal(
        environment: Arc<Environment>,
        thermal: Option<Thermal>,
        bright: Option<Arc<Bright>>,
        owns_bright: bool,
        cfg: ThermalConfig,
    ) -> Self {
        Self::start_with_thermal_and_cb(environment, thermal, bright, owns_bright, cfg, None)
    }

    fn start_with_thermal_and_cb(
        environment: Arc<Environment>,
        thermal: Option<Thermal>,
        bright: Option<Arc<Bright>>,
        owns_bright: bool,
        cfg: ThermalConfig,
        on_als: Option<AlsCallback>,
    ) -> Self {
        let level = Arc::new(AtomicU32::new(NOMINAL));
        let last_millilux = Arc::new(AtomicU32::new(0));
        let battery_latched = Arc::new(AtomicBool::new(false));
        let bg_backoff = if cfg.bg_backoff && thermal.is_some() {
            BgThermalBackoff::new_live(battery_latched.clone()).map(Arc::new)
        } else {
            None
        };
        let safeguard = if cfg.takeover && cfg.battery_safeguard && thermal.is_some() {
            BatterySafeguard::new_live(battery_latched, cfg.on_return.clone()).map(Arc::new)
        } else {
            None
        };

        if let Some(t) = &thermal {
            let init = t.get();
            let case_first = cfg.case_first;
            let init_lvl = pressure_level(&init, case_first);
            level.store(init_lvl, Ordering::Relaxed);
            if let Some(p) = &cfg.pressure_file {
                write_pressure_file(p, init_lvl);
            }
            if let Some(gp) = &cfg.guest_pressure_file {
                write_guest_pressure_file(gp, init_lvl);
            }
            let bg_for_sample = if cfg.fast_soc() {
                if let Some(bg) = &bg_backoff {
                    bg.s25_sample(&init, xh_core::time::monotonic_ns());
                }
                bg_backoff.clone()
            } else {
                if let Some(bg) = &bg_backoff {
                    bg.update(init.level, xh_core::time::monotonic_ns());
                }
                None
            };
            let bg_cb = if cfg.fast_soc() { None } else { bg_backoff.clone() };
            if let Some(sg) = &safeguard {
                sg.observe(&init);
            }
            if bg_for_sample.is_some() || safeguard.is_some() {
                let sg_sample = safeguard.clone();
                t.on_sample(Some(Arc::new(move |st| {
                    if let Some(bg) = &bg_for_sample {
                        bg.s25_sample(st, xh_core::time::monotonic_ns());
                    }
                    if let Some(sg) = &sg_sample {
                        sg.observe(st);
                    }
                })));
            }
            logi!("ikernel: {}", format_snapshot(&init));
            if let Some(control) = &cfg.control {
                publish_control(control, &init, init_lvl);
            }

            let level_cb = level.clone();
            let file_cb = cfg.pressure_file.clone();
            let guest_file_cb = cfg.guest_pressure_file.clone();
            let control_cb = cfg.control.clone();
            let sg_report = safeguard.clone();
            t.on_report(Some(Arc::new(move |st: &ThermalState| {
                let lvl = pressure_level(st, case_first);
                let prev = level_cb.swap(lvl, Ordering::Relaxed);
                if lvl != prev {
                    if let Some(p) = &file_cb {
                        write_pressure_file(p, lvl);
                    }
                    if let Some(gp) = &guest_file_cb {
                        write_guest_pressure_file(gp, lvl);
                    }
                    logi!(
                        "ikernel: thermal: pressure {} -> {} (case {}, SoC {})",
                        level_name(prev),
                        level_name(lvl),
                        format_deci(st.raw.skin),
                        format_deci(st.raw.soc)
                    );
                }
                if let Some(bg) = &bg_cb {
                    bg.update(st.level, xh_core::time::monotonic_ns());
                }
                if let Some(sg) = &sg_report {
                    sg.observe(st);
                }
                if let Some(control) = &control_cb {
                    publish_control(control, st, lvl);
                }
            })));
        } else {
            logi!("ikernel: thermal: off (no readable thermal sensors)");
        }

        if let Some(br) = &bright {
            let mlx_cb = last_millilux.clone();
            let emit_wire = cfg.emit_als_wire;
            let auto_bl = cfg.auto_brightness;
            let br_weak = Arc::downgrade(br);
            br.listen(Some(Arc::new(move |sample: &AlsSample| {
                mlx_cb.store(sample.millilux, Ordering::Relaxed);
                if let Some(cb) = &on_als {
                    cb(sample.millilux, sample.clear, sample.ir);
                }
                if emit_wire {
                    environment.publish(EnvironmentalSample::light_daylight(sample.millilux));
                }
                if auto_bl && brightness::display_on() {
                    if let Some(b) = br_weak.upgrade() {
                        let lux = als_millilux_to_lux(sample.millilux);
                        b.set(als_lux_to_backlight_level(lux), false, AUTO_BRIGHT_FADE_MS);
                    }
                }
            })));
            logi!(
                "ikernel: brightness/als: attached (als={}, wire={}, auto-brightness={})",
                br.info().als,
                cfg.emit_als_wire,
                cfg.auto_brightness
            );
        }

        Self {
            thermal: Mutex::new(thermal),
            bright: Mutex::new(bright),
            owns_bright,
            pressure_file: cfg.pressure_file,
            guest_pressure_file: cfg.guest_pressure_file,
            bg_backoff,
            level,
            last_millilux,
        }
    }

    /// Feeds a front SSC ambient light reading (millilux) into the attached [`Bright`] bridge.
    pub fn als_feed(&self, millilux: u32) {
        if let Some(br) = self.bright.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            br.als_feed(millilux);
        }
    }

    /// Latest iOS thermal pressure level (`0, 10, 20, 30, 40, 50`).
    pub fn current_level(&self) -> u32 {
        self.level.load(Ordering::Relaxed)
    }

    /// Latest observed ambient light reading in millilux.
    pub fn last_millilux(&self) -> u32 {
        self.last_millilux.load(Ordering::Relaxed)
    }

    /// Latest full thermal state snapshot if the thermal bridge is active.
    pub fn snapshot(&self) -> Option<ThermalState> {
        self.thermal.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(Thermal::get)
    }

    /// Stops the thermal monitor thread, detaches the ALS listener, removes any pressure file,
    /// and (when `owns_bright` is true) shuts down `Bright` to restore One UI's panel backlight and touch/pen ICs.
    pub fn stop(&mut self) {
        if let Some(t) = self.thermal.lock().unwrap_or_else(|e| e.into_inner()).take() {
            t.on_report(None);
            t.on_sample(None);
            t.close();
        }
        if let Some(bg) = &self.bg_backoff {
            bg.restore();
        }
        if let Some(br) = self.bright.lock().unwrap_or_else(|e| e.into_inner()).take() {
            br.listen(None);
            if self.owns_bright {
                br.shutdown();
            }
        }
        if let Some(path) = &self.pressure_file {
            remove_non_symlink(path);
        }
        if let Some(path) = &self.guest_pressure_file {
            remove_non_symlink(path);
        }
    }
}

impl Drop for ThermalAlsLink {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onebridges::thermal::{Raw, HEAVY, SLEEPING};
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn thermal_snapshot_formatting_and_pressure_levels() {
        assert_eq!(format_deci(UNKNOWN), "-");
        assert_eq!(format_deci(384), "38.4 C");
        assert_eq!(format_deci(-15), "-1.5 C");
        assert_eq!(format_deci(0), "0.0 C");

        let mut st = ThermalState {
            level: HEAVY,
            reason: BY_SOC,
            raw: Raw { skin: 412, soc: 963, soc_zone: "cpu-1-2-0".into(), battery: 365, ..Raw::default() },
            ..ThermalState::default()
        };
        assert_eq!(pressure_level(&st, true), 30);
        let spike = ThermalState { level: onebridges::thermal::TRAPPING, ..st.clone() };
        assert_eq!(pressure_level(&spike, false), 40);
        assert_eq!(pressure_level(&spike, true), 30);
        assert_eq!(
            format_snapshot(&st),
            "thermal: heavy (by SoC): case 41.2 C, SoC 96.3 C (cpu-1-2-0), battery 36.5 C"
        );

        st.level = SLEEPING;
        st.reason = BY_SKIN | BY_BATTERY;
        st.raw.soc = UNKNOWN;
        st.raw.soc_zone.clear();
        assert_eq!(pressure_level(&st, true), 50);
        assert_eq!(format_snapshot(&st), "thermal: sleeping (by case battery): case 41.2 C, SoC - (-), battery 36.5 C");
    }

    #[test]
    fn als_lux_mapping_and_idsn_wire_encoding() {
        assert_eq!(als_millilux_to_lux(0), 0.0);
        assert!((als_millilux_to_lux(250_500) - 250.5).abs() < 0.01);
        assert_eq!(als_millilux_to_lux(u32::MAX), MAX_ALS_LUX);

        // Auto-brightness curve is monotonic and bounded.
        let l_dark = als_lux_to_backlight_level(0.0);
        let l_room = als_lux_to_backlight_level(300.0);
        let l_out = als_lux_to_backlight_level(10_000.0);
        let l_sun = als_lux_to_backlight_level(50_000.0);
        assert_eq!(l_dark, AUTO_BRIGHT_MIN);
        assert!(l_dark < l_room && l_room < l_out && l_out <= l_sun);
        assert_eq!(l_sun, BRIGHT_FULL);
        assert_eq!(als_lux_to_backlight_level(f32::NAN), AUTO_BRIGHT_MIN);
        assert_eq!(als_lux_to_backlight_level(-5.0), AUTO_BRIGHT_MIN);

        // IDSN encoding matches ikernel's 20-byte panel link CIE XYZ layout (Y = lux).
        let pkt = encode_als_sensor(123_500, color_transform::DAYLIGHT_K);
        let (msg, len) = wire::ClientMsg::decode(&pkt).unwrap().unwrap();
        assert_eq!(len, 20);
        let expected_xyz = color_transform::lux_kelvin_to_xyz(123.5, color_transform::DAYLIGHT_K);
        assert_eq!(msg, wire::ClientMsg::Sensor { sensor: SENSOR_ALS, xyz: expected_xyz });
        assert_eq!(expected_xyz[1], 123.5);
    }

    #[test]
    fn thermal_als_link_forwards_als_to_panel_and_restores_backlight() {
        let dir = std::env::temp_dir().join(format!("oneios-ik-thermal-als-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bl_dir = dir.join("backlight/panel");
        std::fs::create_dir_all(&bl_dir).unwrap();
        std::fs::write(bl_dir.join("max_brightness"), "1000\n").unwrap();
        std::fs::write(bl_dir.join("brightness"), "400\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let panel = Panel::new(2, Box::new(|_, _| {}), Box::new(|_, _| {}));
        panel.connect(addr);
        let (mut server, _) = listener.accept().unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        let mut opt_in = [0u8; 20];
        server.read_exact(&mut opt_in).unwrap();
        assert_eq!(wire::ClientMsg::decode(&opt_in), Ok(Some((wire::ClientMsg::ColorOptIn(true), 20))));

        let bo = brightness::Options {
            backlight_dir: Some(dir.join("backlight")),
            touch_dir: Some(dir.join("no-sec")),
            als_external: Some("test-ssc-als".into()),
            ..brightness::Options::default()
        };
        let bright = Arc::new(Bright::open(&bo).expect("fake panel opens"));
        let pressure_file = dir.join("thermal.level").display().to_string();

        let mut link = ThermalAlsLink::start_with_thermal(
            Arc::new(Environment::new(panel.clone())),
            None,
            Some(bright),
            true,
            ThermalConfig {
                case_first: true,
                s25_ultra: false,
                pressure_file: Some(pressure_file.clone()),
                guest_pressure_file: None,
                emit_als_wire: true,
                auto_brightness: false,
                cap_dwell_ms: 0,
                bg_backoff: false,
                control: None,
                ..ThermalConfig::default()
            },
        );

        link.als_feed(350_000); // 350.0 lux
        assert_eq!(link.last_millilux(), 350_000);

        let mut got = [0u8; 40];
        server.read_exact(&mut got).unwrap();
        let (m0, n0) = wire::ClientMsg::decode(&got).unwrap().unwrap();
        assert_eq!(n0, 20);
        assert!(matches!(m0, wire::ClientMsg::Time(_)));
        let (m1, n1) = wire::ClientMsg::decode(&got[20..]).unwrap().unwrap();
        assert_eq!(n1, 20);
        let expected = color_transform::lux_kelvin_to_xyz(350.0, color_transform::DAYLIGHT_K);
        assert_eq!(m1, wire::ClientMsg::Sensor { sensor: SENSOR_ALS, xyz: expected });

        link.stop();
        panel.close();
        // Saved One UI backlight value (400) was restored on shutdown.
        assert_eq!(std::fs::read_to_string(bl_dir.join("brightness")).unwrap().trim(), "400");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn environmental_samples_received_before_connect_replay_with_latest_values() {
        let panel = Panel::new(2, Box::new(|_, _| {}), Box::new(|_, _| {}));
        let environment = Environment::new(panel.clone());
        environment.publish(EnvironmentalSample::Proximity { near: true, raw: 310 });
        environment.publish(EnvironmentalSample::Proximity { near: false, raw: 42 });
        environment.publish(EnvironmentalSample::Pressure(101_325));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        panel.connect(listener.local_addr().unwrap());
        let (mut server, _) = listener.accept().unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        let mut opt_in = [0u8; 20];
        server.read_exact(&mut opt_in).unwrap();
        assert_eq!(wire::ClientMsg::decode(&opt_in), Ok(Some((wire::ClientMsg::ColorOptIn(true), 20))));
        environment.replay();

        for (sensor, xyz) in [(SENSOR_PROXIMITY, [0.0, 42.0, 0.0]), (SENSOR_PRESSURE, [101_325.0, 0.0, 0.0])] {
            let mut frame = [0; 40];
            server.read_exact(&mut frame).unwrap();
            assert!(matches!(wire::ClientMsg::decode(&frame).unwrap(), Some((wire::ClientMsg::Time(_), 20))));
            assert_eq!(
                wire::ClientMsg::decode(&frame[20..]).unwrap(),
                Some((wire::ClientMsg::Sensor { sensor, xyz }, 20))
            );
        }
        panel.close();
    }

    #[test]
    fn environment_als_rate_replays_cached_xyz_rate_limits_and_pauses_cleanly() {
        let panel = Panel::new(2, Box::new(|_, _| {}), Box::new(|_, _| {}));
        let environment = Environment::new(panel.clone());
        // Sample cached before panel connects.
        environment.publish_at(EnvironmentalSample::Light { millilux: 200_000, kelvin: 3000.0 }, 1_000_000_000);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        panel.connect(listener.local_addr().unwrap());
        let (mut server, _) = listener.accept().unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        let mut opt_in = [0u8; 20];
        server.read_exact(&mut opt_in).unwrap();
        assert_eq!(wire::ClientMsg::decode(&opt_in), Ok(Some((wire::ClientMsg::ColorOptIn(true), 20))));

        // Subscribing at 100 ms immediately replays the cached warm XYZ reading.
        environment.on_als_rate_at(100_000, 2_000_000_000);
        let mut frame = [0u8; 40];
        server.read_exact(&mut frame).unwrap();
        assert_eq!(
            wire::ClientMsg::decode(&frame[20..]).unwrap(),
            Some((
                wire::ClientMsg::Sensor { sensor: SENSOR_ALS, xyz: color_transform::lux_kelvin_to_xyz(200.0, 3000.0) },
                20
            ))
        );

        // 40 ms later (< 100 ms interval): dropped from wire, still updates cache.
        environment.publish_at(EnvironmentalSample::light_daylight(400_000), 2_040_000_000);
        // 110 ms after the previous send: delivered immediately.
        environment.publish_at(EnvironmentalSample::light_daylight(500_000), 2_110_000_000);
        server.read_exact(&mut frame).unwrap();
        assert_eq!(
            wire::ClientMsg::decode(&frame[20..]).unwrap(),
            Some((
                wire::ClientMsg::Sensor {
                    sensor: SENSOR_ALS,
                    xyz: color_transform::lux_kelvin_to_xyz(500.0, color_transform::DAYLIGHT_K),
                },
                20
            ))
        );

        // Pausing ALS (rate = 0) suppresses wire sends while still retaining latest value in cache.
        environment.on_als_rate_at(0, 2_200_000_000);
        environment.publish_at(EnvironmentalSample::light_daylight(750_000), 2_500_000_000);

        // Re-enabling replays the 750 lux reading cached while paused (interval < 50 ms clamped to 50 ms).
        environment.on_als_rate_at(1_000, 2_600_000_000);
        server.read_exact(&mut frame).unwrap();
        assert_eq!(
            wire::ClientMsg::decode(&frame[20..]).unwrap(),
            Some((
                wire::ClientMsg::Sensor {
                    sensor: SENSOR_ALS,
                    xyz: color_transform::lux_kelvin_to_xyz(750.0, color_transform::DAYLIGHT_K),
                },
                20
            ))
        );
        panel.close();
    }

    #[test]
    fn guest_pressure_mirror_writes_atomically_and_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("oneios-ik-thermal-mirror-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let run_dir = dir.join("private/var/oneios/run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let mirror = run_dir.join("thermal.level");

        write_guest_pressure_file(mirror.to_str().unwrap(), 30);
        assert_eq!(std::fs::read_to_string(&mirror).unwrap(), "30\n");

        remove_non_symlink(mirror.to_str().unwrap());
        assert!(!mirror.exists());

        // A symlink target must never be overwritten or removed.
        let victim = dir.join("victim");
        std::fs::write(&victim, "keep\n").unwrap();
        std::os::unix::fs::symlink(&victim, &mirror).unwrap();
        write_guest_pressure_file(mirror.to_str().unwrap(), 40);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
        remove_non_symlink(mirror.to_str().unwrap());
        assert!(victim.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct FakeBgOps {
        threads: Mutex<Vec<BgThreadSched>>,
        set_calls: Mutex<Vec<(i32, u32)>>,
        fail_eperm: bool,
    }

    impl FakeBgOps {
        fn new(threads: Vec<BgThreadSched>, fail_eperm: bool) -> Arc<Self> {
            Arc::new(Self { threads: Mutex::new(threads), set_calls: Mutex::new(Vec::new()), fail_eperm })
        }

        fn util_max_of(&self, tid: i32) -> u32 {
            self.threads.lock().unwrap().iter().find(|t| t.tid == tid).unwrap().util_max
        }
    }

    struct SharedBgOps(Arc<FakeBgOps>);

    impl BgSchedOps for SharedBgOps {
        fn threads(&self) -> Vec<BgThreadSched> {
            self.0.threads.lock().unwrap().clone()
        }

        fn read(&self, tid: i32) -> Option<BgThreadSched> {
            self.0.threads.lock().unwrap().iter().find(|t| t.tid == tid).cloned()
        }

        fn set_uclamp_max(&self, tid: i32, util_max: u32) -> Result<(), i32> {
            if self.0.fail_eperm {
                return Err(libc::EPERM);
            }
            self.0.set_calls.lock().unwrap().push((tid, util_max));
            let mut guard = self.0.threads.lock().unwrap();
            let t = guard.iter_mut().find(|t| t.tid == tid).ok_or(libc::ESRCH)?;
            t.util_max = util_max;
            Ok(())
        }

        fn set_uclamp_bounds(&self, tid: i32, util_min: u32, util_max: u32) -> Result<(), i32> {
            if self.0.fail_eperm {
                return Err(libc::EPERM);
            }
            self.0.set_calls.lock().unwrap().push((tid, util_max));
            let mut guard = self.0.threads.lock().unwrap();
            let t = guard.iter_mut().find(|t| t.tid == tid).ok_or(libc::ESRCH)?;
            t.util_min = util_min;
            t.util_max = util_max;
            Ok(())
        }
    }

    #[test]
    fn bg_thermal_backoff_caps_only_background_daemons_and_restores_cleanly() {
        let ops = FakeBgOps::new(
            vec![
                BgThreadSched {
                    tid: 101,
                    policy: 0,
                    nice: -8,
                    util_min: 768,
                    util_max: 1024,
                    proc_comm: "backboardd".into(),
                },
                BgThreadSched {
                    tid: 102,
                    policy: 0,
                    nice: 0,
                    util_min: 0,
                    util_max: 1024,
                    proc_comm: "SpringBoard".into(),
                },
                BgThreadSched {
                    tid: 103,
                    policy: 0,
                    nice: 0,
                    util_min: 0,
                    util_max: 1024,
                    proc_comm: "ikernel-gpuhost".into(),
                },
                BgThreadSched {
                    tid: 104,
                    policy: 1,
                    nice: 0,
                    util_min: 0,
                    util_max: 1024,
                    proc_comm: "searchd".into(),
                },
                BgThreadSched {
                    tid: 105,
                    policy: 0,
                    nice: -4,
                    util_min: 0,
                    util_max: 1024,
                    proc_comm: "MobileSafari".into(),
                },
                BgThreadSched {
                    tid: 106,
                    policy: 0,
                    nice: 0,
                    util_min: 512,
                    util_max: 1024,
                    proc_comm: "searchd".into(),
                },
                BgThreadSched {
                    tid: 107,
                    policy: 0,
                    nice: 0,
                    util_min: 0,
                    util_max: 1024,
                    proc_comm: "searchd".into(),
                },
                BgThreadSched {
                    tid: 108,
                    policy: 0,
                    nice: 4,
                    util_min: 0,
                    util_max: 1024,
                    proc_comm: "cameracaptured".into(),
                },
            ],
            false,
        );
        let backoff = BgThermalBackoff::with_ops(Box::new(SharedBgOps(ops.clone())));

        // Nominal and light perform zero uclamp changes.
        backoff.update(0, 1_000_000_000);
        backoff.update(10, 2_000_000_000);
        assert!(ops.set_calls.lock().unwrap().is_empty());

        // Moderate (20) caps ONLY tids 107 & 108 to 512.
        backoff.update(20, 3_000_000_000);
        for protected in [101, 102, 103, 104, 105, 106] {
            assert_eq!(ops.util_max_of(protected), 1024, "tid {protected} must stay uncapped");
        }
        assert_eq!(ops.util_max_of(107), 512);
        assert_eq!(ops.util_max_of(108), 512);

        // Heavy (30) tightens to 320, trapping (40) tightens to 192.
        backoff.update(30, 4_000_000_000);
        assert_eq!(ops.util_max_of(107), 320);
        assert_eq!(ops.util_max_of(108), 320);

        backoff.update(40, 5_000_000_000);
        assert_eq!(ops.util_max_of(107), 192);
        assert_eq!(ops.util_max_of(108), 192);

        // Cooldown back to light (10) restores both background threads to 1024.
        backoff.update(10, 6_000_000_000);
        assert_eq!(ops.util_max_of(107), 1024);
        assert_eq!(ops.util_max_of(108), 1024);

        // Re-cap at heavy and verify explicit stop restore() puts them back to 1024.
        backoff.update(30, 40_000_000_000);
        assert_eq!(ops.util_max_of(107), 320);
        assert_eq!(backoff.restore(), 2);
        assert_eq!(ops.util_max_of(107), 1024);
        assert_eq!(ops.util_max_of(108), 1024);
    }

    #[test]
    fn s25_soc_burst_protects_new_background_threads_before_trapping_and_recovers() {
        use onebridges::thermal::{decide, Limits, TRAPPING};
        let daemon =
            |tid| BgThreadSched { tid, policy: 0, nice: 0, util_min: 0, util_max: 1024, proc_comm: "lsd".into() };
        let gpu = BgThreadSched { proc_comm: "ikernel-gpuhost".into(), ..daemon(102) };
        let ops = FakeBgOps::new(vec![daemon(101), gpu], false);
        let backoff = BgThermalBackoff::with_ops(Box::new(SharedBgOps(ops.clone())));
        let sample =
            |soc, prev| decide(&Limits::default(), &Raw { skin: 333, battery: 254, soc, ..Raw::default() }, prev);
        let cool = sample(602, None);
        let hot = sample(1038, Some(&cool));
        let peak = sample(1054, Some(&hot));
        let held = sample(1031, Some(&peak));
        let recovered = sample(892, Some(&held));
        assert_eq!((hot.level, peak.level, held.level, recovered.level), (HEAVY, TRAPPING, TRAPPING, NOMINAL));
        backoff.s25_sample(&cool, 1);
        backoff.s25_sample(&hot, 5_000_000_000);
        assert_eq!(ops.util_max_of(101), 192);
        assert_eq!(ops.util_max_of(102), 1024);
        ops.threads.lock().unwrap().push(daemon(103));
        backoff.s25_sample(&hot, 9_000_000_000);
        assert_eq!(ops.util_max_of(103), 1024);
        backoff.s25_sample(&peak, 10_000_000_000);
        assert_eq!(ops.util_max_of(103), 192);
        backoff.s25_sample(&held, 15_000_000_000);
        assert_eq!(*ops.set_calls.lock().unwrap(), [(101, 192), (103, 192)]);
        backoff.s25_sample(&recovered, 20_000_000_000);
        assert_eq!(ops.util_max_of(101), 1024);
        assert_eq!(ops.util_max_of(103), 1024);

        // The same aggregate pressure from the case alone uses the usual ceiling.
        let case = decide(&Limits::default(), &Raw { skin: 443, soc: 600, ..Raw::default() }, None);
        backoff.s25_sample(&case, 25_000_000_000);
        assert_eq!(ops.util_max_of(101), 320);
    }

    #[test]
    fn bg_refresh_matches_by_tid_across_reordering_and_respects_external_caps() {
        let ops = FakeBgOps::new(
            (100..104)
                .map(|tid| BgThreadSched {
                    tid,
                    policy: 0,
                    nice: 0,
                    util_min: 0,
                    util_max: 1024,
                    proc_comm: "searchd".into(),
                })
                .collect(),
            false,
        );
        let backoff = BgThermalBackoff::with_ops(Box::new(SharedBgOps(ops.clone())));
        backoff.update(30, 1);
        {
            let mut tasks = ops.threads.lock().unwrap();
            tasks[0].nice = -8;
            tasks[1].util_max = 128;
            tasks.pop();
            tasks.reverse();
        }
        ops.set_calls.lock().unwrap().clear();
        backoff.update(30, 1 + BG_BACKOFF_REFRESH_NS);
        assert_eq!(*ops.set_calls.lock().unwrap(), [(100, 1024)]);
        assert_eq!(backoff.restore(), 1);
        assert_eq!(ops.util_max_of(101), 128);
        assert_eq!(ops.util_max_of(102), 1024);
    }

    #[test]
    fn bg_backoff_retains_external_ceilings_through_pressure_changes() {
        let ops = FakeBgOps::new(
            [256, 640, 1024, 384]
                .into_iter()
                .enumerate()
                .map(|(i, util_max)| BgThreadSched {
                    tid: 100 + i as i32,
                    policy: 0,
                    nice: 0,
                    util_min: 0,
                    util_max,
                    proc_comm: "lsd".into(),
                })
                .collect(),
            false,
        );
        let backoff = BgThermalBackoff::with_ops(Box::new(SharedBgOps(ops.clone())));
        let ceilings = || [100, 101, 102, 103].map(|tid| ops.util_max_of(tid));
        backoff.update(HEAVY, 1);
        assert_eq!(ceilings(), [256, 320, 320, 320]);
        {
            let mut threads = ops.threads.lock().unwrap();
            threads[2].util_max = 224;
            threads[3].nice = -4;
        }
        backoff.update(onebridges::thermal::TRAPPING, 2);
        assert_eq!(ceilings(), [192, 192, 192, 384]);
        backoff.update(onebridges::thermal::MODERATE, 3);
        assert_eq!(ceilings(), [256, 512, 224, 384]);
        backoff.update(NOMINAL, 4);
        assert_eq!(ceilings(), [256, 640, 224, 384]);
    }

    #[test]
    fn bg_thermal_backoff_disables_gracefully_on_eperm() {
        let ops = FakeBgOps::new(
            vec![BgThreadSched {
                tid: 201,
                policy: 0,
                nice: 0,
                util_min: 0,
                util_max: 1024,
                proc_comm: "searchd".into(),
            }],
            true,
        );
        let backoff = BgThermalBackoff::with_ops(Box::new(SharedBgOps(ops.clone())));
        backoff.update(30, 1_000_000_000);
        assert!(backoff.st.lock().unwrap().disabled);
        assert_eq!(ops.util_max_of(201), 1024);
    }

    #[test]
    fn battery_safeguard_55c_default_return_and_latched_60pct_cap() {
        use std::sync::atomic::AtomicUsize;

        // Default ThermalConfig keeps battery_safeguard enabled.
        assert!(ThermalConfig::default().battery_safeguard);

        let ops = FakeBgOps::new(
            vec![
                // Foreground compositor boosted with uclamp.min = 768 (above 614) and unbounded max.
                BgThreadSched {
                    tid: 10,
                    policy: 0,
                    nice: -8,
                    util_min: 768,
                    util_max: 1024,
                    proc_comm: "backboardd".into(),
                },
                // GPU host unbounded.
                BgThreadSched {
                    tid: 11,
                    policy: 0,
                    nice: 0,
                    util_min: 0,
                    util_max: 1024,
                    proc_comm: "ikernel-gpuhost".into(),
                },
                // Background daemon already under a stricter cap (320 < 614).
                BgThreadSched { tid: 12, policy: 0, nice: 0, util_min: 0, util_max: 320, proc_comm: "searchd".into() },
            ],
            false,
        );

        let latched = Arc::new(AtomicBool::new(false));
        let returns = Arc::new(AtomicUsize::new(0));
        let terms = Arc::new(AtomicUsize::new(0));
        let ret_cb: ReturnCallback = {
            let returns = returns.clone();
            Arc::new(move || {
                returns.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        };
        let term_cb = {
            let terms = terms.clone();
            Box::new(move || {
                terms.fetch_add(1, Ordering::Relaxed);
            })
        };

        let backoff = BgThermalBackoff::with_ops_and_latch(Box::new(SharedBgOps(ops.clone())), latched.clone());
        let sg = BatterySafeguard::with_ops(
            Box::new(SharedBgOps(ops.clone())),
            latched.clone(),
            Some(ret_cb),
            Box::new(|| UNKNOWN),
            term_cb,
        );

        let state_with = |skin: i32, soc: i32, battery: i32| ThermalState {
            raw: Raw { skin, soc, battery, ..Raw::default() },
            ..ThermalState::default()
        };

        // (c) Below 55.0 C (54.9 C) does not trigger return or latch the 60% ceiling.
        assert!(!sg.observe(&state_with(300, 450, 549)));
        assert!(!sg.is_latched());
        assert_eq!(returns.load(Ordering::Relaxed), 0);
        assert_eq!(terms.load(Ordering::Relaxed), 0);
        assert_eq!(ops.util_max_of(10), 1024);
        assert_eq!(ops.util_max_of(11), 1024);
        assert_eq!(ops.util_max_of(12), 320);

        // (a) Battery >= 55.0 C triggers return and latches 60% cap (614) even when case is cool (30.0 C)
        // and another stricter cap (320 on tid 12) is already active.
        assert!(sg.observe(&state_with(300, 450, BATTERY_SAFEGUARD_DECI_C)));
        assert!(sg.is_latched());
        assert_eq!(returns.load(Ordering::Relaxed), 1);
        assert_eq!(terms.load(Ordering::Relaxed), 0);
        assert_eq!(ops.util_max_of(10), BATTERY_SAFEGUARD_UCLAMP_MAX);
        assert_eq!(
            ops.threads.lock().unwrap().iter().find(|t| t.tid == 10).unwrap().util_min,
            BATTERY_SAFEGUARD_UCLAMP_MAX
        );
        assert_eq!(ops.util_max_of(11), BATTERY_SAFEGUARD_UCLAMP_MAX);
        assert_eq!(ops.util_max_of(12), 320, "existing stricter cap must never be loosened");

        // (b) Latch holds even if battery temp fluctuates below 55.0 C, newly spawned threads are clamped,
        // BgThermalBackoff cooldown cannot lift threads above 614, and return is requested only once.
        ops.threads.lock().unwrap().push(BgThreadSched {
            tid: 13,
            policy: 0,
            nice: -4,
            util_min: 512,
            util_max: 1024,
            proc_comm: "MobileSafari".into(),
        });
        assert!(sg.observe(&state_with(290, 400, 510)));
        assert!(sg.is_latched());
        assert_eq!(returns.load(Ordering::Relaxed), 1, "return request is one-shot");
        assert_eq!(ops.util_max_of(13), BATTERY_SAFEGUARD_UCLAMP_MAX);

        // Even when BgThermalBackoff sees NOMINAL cooldown, latched 60% ceiling holds.
        backoff.update(NOMINAL, 50_000_000_000);
        assert_eq!(ops.util_max_of(10), BATTERY_SAFEGUARD_UCLAMP_MAX);
        assert_eq!(ops.util_max_of(11), BATTERY_SAFEGUARD_UCLAMP_MAX);
        assert_eq!(ops.util_max_of(12), 320);

        // Standalone GSI without a session return hook falls back to SIGTERM self and still reads Treble battery temp.
        let gsi_terms = Arc::new(AtomicUsize::new(0));
        let gsi_sg = BatterySafeguard::with_ops(
            Box::new(SharedBgOps(ops.clone())),
            Arc::new(AtomicBool::new(false)),
            None,
            Box::new(|| 560),
            {
                let gsi_terms = gsi_terms.clone();
                Box::new(move || {
                    gsi_terms.fetch_add(1, Ordering::Relaxed);
                })
            },
        );
        assert!(gsi_sg.observe(&state_with(310, 450, UNKNOWN)));
        assert!(gsi_sg.is_latched());
        assert_eq!(gsi_terms.load(Ordering::Relaxed), 1);
    }
}
