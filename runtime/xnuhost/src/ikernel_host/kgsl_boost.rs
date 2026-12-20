// SPDX-License-Identifier: MIT
//! Event-driven KGSL interactive GPU floor boost for `xnuhost --mode ikernel`.
//!
//! Mirrors hosted `gpu3d_kgsl`'s `gpu-level=hold` contract on Qualcomm Adreno GPUs:
//! - Saves One UI's original `/sys/class/kgsl/kgsl-3d0/min_pwrlevel` at session start and always restores it when
//!   idle, on display off (`IDPW(0)`), and at session exit (`Bridge::stop()` / `Drop`).
//! - Applies the thermally bounded interactive floor before scanning UI threads. Only active-display contacts,
//!   delivered power gestures and panel wakes request `touch_wake`. AOD retains live scanout and animation boosts.
//!   The hold lasts `hold_ms` (`gpu-anim-hold-ms`, default 2500 ms when 0). Fast flips and slower flips near
//!   touch/wake extend the hold directly. For slower unattended scenes the watchdog reads GPU utilization off the
//!   scanout path, so a saturated Lock Screen poster can boost while low-load 20 Hz ticks leave the floor at idle.
//! - Zero polling: one `Condvar` watchdog thread sleeps indefinitely when idle and wakes once at `hold_until`.
//! - The CPU side of the same bursts ([`UiClamp`]): the ikernel tree has no `CAP_SYS_NICE` (realtime.rs), so its own
//!   `uclamp.min` requests fail (Boot #17: `sched_setattr(uclamp.min=0) failed ... errno 1`, Cortex-X4 at 6 %/995 MHz).
//!   xnuhost keeps the capability and mirrors each descendant thread's tier from its nice (ikernel sets nice -8 for
//!   backboardd/SpringBoard and its display threads, -4 for apps, within `RLIMIT_NICE`): `uclamp.min` 768 / 512 while
//!   active, original minima on demotion, critical heat, idle, display off and stop. SCHED_OTHER only, KEEP_POLICY.
//!   `IKERNEL_UI_UCLAMP=0` in xnuhost's environment turns it off.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use xh_core::logi;

use super::control_link::ControlReporter;
use super::panel::PowerMode;
use crate::config::GpuLevel;
use crate::gpu3d_kgsl::policy::parse_frequencies;

const FREQS_PATH: &str = "/sys/class/kgsl/kgsl-3d0/gpu_available_frequencies";
const MIN_PWRLEVEL_PATH: &str = "/sys/class/kgsl/kgsl-3d0/min_pwrlevel";
const THERMAL_PWRLEVEL_PATH: &str = "/sys/class/kgsl/kgsl-3d0/thermal_pwrlevel";
const TOUCH_WAKE_PATH: &str = "/sys/class/kgsl/kgsl-3d0/touch_wake";
const CASE_TEMP_PATHS: [&str; 2] =
    ["/sys/class/power_supply/battery/lrp", "/sys/class/sec/sec-ap-thermistor/temperature"];
const BATT_TEMP_PATH: &str = "/sys/class/power_supply/battery/temp";

/// Minimum spacing between redundant `touch_wake` writes during continuous finger motion.
const TOUCH_WAKE_COOLDOWN_NS: u64 = 50_000_000;
/// Minimum spacing between idle-state `gpu_busy_percentage` probes triggered by isolated/slow frames.
const BUSY_PROBE_COOLDOWN_NS: u64 = 250_000_000;
/// Accept slower animation flips for this long after touch or panel wake.
const INPUT_FRAME_GAP_NS: u64 = 250_000_000;
const INPUT_RECENT_NS: u64 = 500_000_000;
/// Default hold duration when `gpu-level=hold|deadline` is active and `gpu-anim-hold-ms` was left at 0.
const DEFAULT_HOLD_MS: u64 = 2500;
/// At hold expiry (or an idle probe), real load must justify boosting a slow unattended scene. Boot #21 held the
/// floor through low-load 20 Hz ticks from `CA_DISABLE_APT=1`. A slow saturated poster still raises the floor.
const BUSY_KEEP_PCT: u32 = 10;
/// Fast flips (40 Hz or more) qualify even without touch, including a scroll settling after the finger lifts.
const SMOOTH_FRAME_GAP_NS: u64 = 25_000_000;
const BUSY_PATH: &str = "/sys/class/kgsl/kgsl-3d0/gpu_busy_percentage";
/// Thread list refresh while active (new app threads): at most this often, on an event, never on a timer. Boot #21:
/// 1 s refreshes walked ~650 thread comms a second (4-6% of xnuhost's CPU while boosted).
const UI_REFRESH_NS: u64 = 5_000_000_000;
/// Target interactive floor for Adreno 750 Liquid Glass / Control Center animations: pin to peak `idx 0`
/// (~1000 MHz on S24 Ultra) while cool/nominal (`ThermalTier::Full`, always bounded by KGSL `thermal_pwrlevel`).
/// Smooth thermal step-down targets (% of top GPU frequency) under real case/battery thermal pressure.
const WARM_TARGET_PCT: u64 = 78;
const HOT_TARGET_PCT: u64 = 58;
/// Thermal step-down thresholds (tenths of a degree C) with 2.0 C cool-down hysteresis.
const CASE_WARM_DECI_C: i32 = 430;
const CASE_HOT_DECI_C: i32 = 460;
const CASE_CRIT_DECI_C: i32 = 490;
const BATT_WARM_DECI_C: i32 = 460;
const BATT_HOT_DECI_C: i32 = 490;
const BATT_CRIT_DECI_C: i32 = 520;
const THERMAL_HYSTERESIS_DECI_C: i32 = 20;

/// Hardware-derived high interactive KGSL clock from descending `gpu_available_frequencies` (`0` = fastest).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InteractiveLevel {
    pwrlevel_idx: usize,
    freq_hz: u64,
}

/// Read-only thermal snapshot sampled off the hot path (never writes any thermal node or `/sys/power`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ThermalSample {
    /// Kernel-driven `/sys/class/kgsl/kgsl-3d0/thermal_pwrlevel` (0 = uncapped; higher = lower clock).
    kgsl_thermal_pwrlevel: Option<usize>,
    /// Case thermistor (`battery/lrp` or `sec-ap-thermistor/temperature`) in tenths of a degree C.
    case_deci_c: Option<i32>,
    /// Battery cell temperature (`battery/temp`) in tenths of a degree C.
    batt_deci_c: Option<i32>,
}

/// Smooth thermal step-down state for the KGSL floor boost (with 2 C recovery hysteresis).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum ThermalTier {
    #[default]
    Full,
    Warm,
    Hot,
    Critical,
}

impl ThermalTier {
    fn raw_for(sample: ThermalSample, margin: i32) -> Self {
        let case = sample.case_deci_c.unwrap_or(i32::MIN / 2);
        let batt = sample.batt_deci_c.unwrap_or(i32::MIN / 2);
        if case >= CASE_CRIT_DECI_C - margin || batt >= BATT_CRIT_DECI_C - margin {
            Self::Critical
        } else if case >= CASE_HOT_DECI_C - margin || batt >= BATT_HOT_DECI_C - margin {
            Self::Hot
        } else if case >= CASE_WARM_DECI_C - margin || batt >= BATT_WARM_DECI_C - margin {
            Self::Warm
        } else {
            Self::Full
        }
    }

    fn step(self, sample: ThermalSample) -> Self {
        let up = Self::raw_for(sample, 0);
        if up > self {
            return up;
        }
        if up < self {
            // Only step down once temperatures are at least 2.0 C below the current tier's threshold.
            let cool = Self::raw_for(sample, THERMAL_HYSTERESIS_DECI_C);
            if cool < self {
                return cool;
            }
        }
        self
    }
}

/// KGSL `min_pwrlevel` indices for each thermal tier (`0` = fastest clock, `orig_idx` = One UI idle floor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FloorProfile {
    orig_idx: usize,
    boost_idx: usize,
    warm_idx: usize,
    hot_idx: usize,
}

impl FloorProfile {
    fn from_freqs(freqs_hz: &[u64], orig_idx: usize, boost_idx: usize) -> Self {
        let Some(&top_hz) = freqs_hz.first() else {
            return Self::simple(orig_idx, boost_idx);
        };
        if top_hz == 0 || orig_idx <= boost_idx {
            return Self::simple(orig_idx, boost_idx);
        }
        let closest = |pct: u64, lo_idx: usize| -> usize {
            let target = top_hz * pct / 100;
            let hi_idx = orig_idx.min(freqs_hz.len().saturating_sub(1));
            let mut best = (lo_idx, freqs_hz[lo_idx].abs_diff(target));
            for (idx, &hz) in freqs_hz.iter().enumerate().take(hi_idx + 1).skip(lo_idx) {
                let diff = hz.abs_diff(target);
                if diff < best.1 {
                    best = (idx, diff);
                }
            }
            best.0
        };
        let warm_idx = closest(WARM_TARGET_PCT, boost_idx);
        let hot_idx = closest(HOT_TARGET_PCT, warm_idx);
        Self { orig_idx, boost_idx, warm_idx, hot_idx }
    }

    fn simple(orig_idx: usize, boost_idx: usize) -> Self {
        let span = orig_idx.saturating_sub(boost_idx);
        let warm_idx = (boost_idx + span / 3).min(orig_idx);
        let hot_idx = (boost_idx + (span * 2) / 3).min(orig_idx);
        Self { orig_idx, boost_idx, warm_idx, hot_idx }
    }

    /// Effective `min_pwrlevel` index for `tier`, never fighting KGSL's kernel-driven `thermal_pwrlevel`.
    fn index_for(self, tier: ThermalTier, kgsl_thermal_pwrlevel: Option<usize>) -> usize {
        let base = match tier {
            ThermalTier::Full => self.boost_idx,
            ThermalTier::Warm => self.warm_idx,
            ThermalTier::Hot => self.hot_idx,
            ThermalTier::Critical => self.orig_idx,
        };
        base.max(kgsl_thermal_pwrlevel.unwrap_or(0)).min(self.orig_idx)
    }
}

/// Picks the interactive `min_pwrlevel` for 120 Hz Liquid Glass / Control Center animations from KGSL's descending
/// `gpu_available_frequencies` (`freqs_hz[0]` = fastest).
///
/// Uses peak `idx 0` (e.g. ~1000 MHz on S24 Ultra's Adreno 750) while cool/nominal (`ThermalTier::Full`), always
/// respecting KGSL's kernel `thermal_pwrlevel` ceiling and stepping down smoothly at `Warm`/`Hot`/`Critical`
/// temperatures and restoring One UI's original floor on idle, display-off, and exit.
fn pick_interactive_level(freqs_hz: &[u64]) -> Option<InteractiveLevel> {
    let &top_hz = freqs_hz.first()?;
    if top_hz == 0 {
        return None;
    }
    if freqs_hz.len() == 1 {
        return Some(InteractiveLevel { pwrlevel_idx: 0, freq_hz: top_hz });
    }
    let bottom_hz = *freqs_hz.last()?;
    if top_hz <= bottom_hz {
        return None;
    }
    Some(InteractiveLevel { pwrlevel_idx: 0, freq_hz: top_hz })
}

/// Favors `xh-ik-kgsl` under normal CFS (`SCHED_OTHER`, `uclamp.min = 512`, 1 ns timer slack, never realtime) so
/// off-thread `touch_wake` and `min_pwrlevel` writes execute immediately on touch-down without stalling on idle E-cores.
fn boost_kgsl_thread() {
    // SAFETY: prctl with integer arguments (1 ns timer slack for crisp hold expiry).
    unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1 as libc::c_ulong, 0, 0, 0) };
    // SCHED_FLAG_KEEP_POLICY (0x08) | SCHED_FLAG_KEEP_PARAMS (0x10) | SCHED_FLAG_UTIL_CLAMP_MIN (0x20)
    const FLAGS: u64 = 0x08 | 0x10 | 0x20;
    const KGSL_UCLAMP_MIN: u32 = 512;
    while crate::task::sched_setattr_uclamp(0, FLAGS, KGSL_UCLAMP_MIN, 0) != 0 && xh_core::sys::errno() == libc::EINTR {
    }
}

trait Sysfs: Send + Sync {
    fn write_min_pwrlevel(&self, idx: usize) -> bool;
    fn poke_touch_wake(&self);
    /// KGSL's busy percentage, read once at a hold's end or slow-frame probe (None: not readable).
    fn gpu_busy_pct(&self) -> Option<u32> {
        None
    }
    /// Read-only thermal snapshot sampled when applying/refreshing the floor (never writes any thermal node).
    fn thermal_sample(&self) -> ThermalSample {
        ThermalSample::default()
    }
}

/// No KGSL floor (no KGSL, `gpu-level=governor`, or nothing to raise): the bursts still drive [`UiClamp`].
struct NullSysfs;

impl Sysfs for NullSysfs {
    fn write_min_pwrlevel(&self, _idx: usize) -> bool {
        true
    }

    fn poke_touch_wake(&self) {}

    fn thermal_sample(&self) -> ThermalSample {
        // gpu-level=governor leaves the CPU side enabled. The same case and battery limits still apply.
        enclosure_sample()
    }
}

/// `gpu_busy_percentage` as KGSL prints it (`"37 %"` or `"37"`).
fn parse_busy_pct(s: &str) -> Option<u32> {
    s.trim().trim_end_matches('%').trim().parse::<u32>().ok().filter(|&p| p <= 100)
}

fn read_i32_sysfs(path: &str) -> Option<i32> {
    let raw = xh_core::fs::read_bytes(path, 31).ok()?;
    String::from_utf8_lossy(&raw).trim().parse::<i32>().ok()
}

fn cached_treble_zones() -> Option<&'static onebridges::thermal::TrebleZones> {
    static ZONES: std::sync::OnceLock<Option<onebridges::thermal::TrebleZones>> = std::sync::OnceLock::new();
    ZONES.get_or_init(|| onebridges::thermal::TrebleZones::find("")).as_ref()
}

fn enclosure_sample_in(root: &str, treble: Option<&onebridges::thermal::TrebleZones>) -> ThermalSample {
    let join = |rel: &str| if root.is_empty() { rel.to_owned() } else { format!("{root}{rel}") };
    let mut case_deci_c = CASE_TEMP_PATHS.iter().find_map(|p| read_i32_sysfs(&join(p)));
    let mut batt_deci_c = read_i32_sysfs(&join(BATT_TEMP_PATH));
    if case_deci_c.is_none() || batt_deci_c.is_none() {
        if let Some(tz) = treble {
            let (raw, _) = tz.read();
            if case_deci_c.is_none() && raw.skin != onebridges::thermal::UNKNOWN {
                case_deci_c = Some(raw.skin);
            }
            if batt_deci_c.is_none() && raw.battery != onebridges::thermal::UNKNOWN {
                batt_deci_c = Some(raw.battery);
            }
        }
        if batt_deci_c.is_none() {
            let ps_dir = std::path::PathBuf::from(join("/sys/class/power_supply"));
            if let Some(bat) = onebridges::hw::treble::discover_power_supplies(&ps_dir).battery {
                batt_deci_c = read_i32_sysfs(&join(&format!("/sys/class/power_supply/{bat}/temp")));
            }
        }
    }
    ThermalSample { case_deci_c, batt_deci_c, ..ThermalSample::default() }
}

fn enclosure_sample() -> ThermalSample {
    let case_deci_c = CASE_TEMP_PATHS.iter().find_map(|p| read_i32_sysfs(p));
    let batt_deci_c = read_i32_sysfs(BATT_TEMP_PATH);
    if case_deci_c.is_some() && batt_deci_c.is_some() {
        return ThermalSample { case_deci_c, batt_deci_c, ..ThermalSample::default() };
    }
    enclosure_sample_in("", cached_treble_zones())
}

struct RealSysfs {
    touch_wake_ok: bool,
}

impl Sysfs for RealSysfs {
    fn write_min_pwrlevel(&self, idx: usize) -> bool {
        std::fs::write(MIN_PWRLEVEL_PATH, format!("{idx}\n")).is_ok()
    }

    fn poke_touch_wake(&self) {
        if self.touch_wake_ok {
            let _ = std::fs::write(TOUCH_WAKE_PATH, "1\n");
        }
    }

    fn gpu_busy_pct(&self) -> Option<u32> {
        parse_busy_pct(&String::from_utf8_lossy(&xh_core::fs::read_bytes(BUSY_PATH, 31).ok()?))
    }

    fn thermal_sample(&self) -> ThermalSample {
        let kgsl_thermal_pwrlevel = read_i32_sysfs(THERMAL_PWRLEVEL_PATH).and_then(|v| usize::try_from(v).ok());
        ThermalSample { kgsl_thermal_pwrlevel, ..enclosure_sample() }
    }
}

enum Input {
    Contact,
    PowerKey,
    PanelWake,
}

struct State {
    active: bool,
    applied_idx: Option<usize>,
    /// True whenever a non-orig `min_pwrlevel` has been written and not yet confirmed restored.
    needs_restore: bool,
    thermal_tier: ThermalTier,
    want_active: bool,
    pending_touch_wake: bool,
    /// Off-hot-path check of `gpu_busy_percentage` on a slow/first frame while idle.
    pending_busy_probe: bool,
    /// GPU utilization is device-wide. Each renewal must consume new guest interaction or scanout work.
    busy_demand: bool,
    power: PowerMode,
    stop: bool,
    hold_until_ns: u64,
    last_frame_ns: u64,
    /// Beginning of a sustained fast stream. A compositor can flip at 120 Hz even at rest.
    fast_since_ns: u64,
    /// The last touch (or panel wake), for telling an interactive burst from untouched idle ticks.
    last_input_ns: u64,
    /// Recheck the thermal floor and refresh UiClamp if its thread list is due.
    refresh_pending: bool,
    /// Holds extended at their end because the GPU was still busy.
    busy_extensions: u64,
}

type DisplayPowerHook = Box<dyn Fn(bool) + Send + Sync>;

struct Inner {
    floors: FloorProfile,
    hold_ns: u64,
    async_sysfs: bool,
    sysfs: Box<dyn Sysfs>,
    /// The CPU side of the bursts (None: off).
    ui: Option<UiClamp>,
    /// Serializes actual sysfs writes off the `state` lock so `on_touch()`/`on_frame()` never block on kernel I/O.
    sysfs_lock: Mutex<()>,
    /// Optional display-power listener (wired by `ScanoutReceiver::start_drm` so `IDPW` lock/unlock blanks and resumes
    /// KMS scanout cleanly without stale pre-lock frame flashes).
    display_power_hook: Mutex<Option<DisplayPowerHook>>,
    /// Optional control-link telemetry reporter for thermal-tier and write-error events.
    control: Mutex<Option<ControlReporter>>,
    last_touch_wake_ns: AtomicU64,
    last_busy_probe_ns: AtomicU64,
    stopped: AtomicBool,
    /// A `min_pwrlevel` write failed (said once).
    write_failed: AtomicBool,
    state: Mutex<State>,
    wake: Condvar,
}

impl State {
    fn showing(&self) -> bool {
        self.power != PowerMode::Off
    }

    fn steady(&self, now_ns: u64) -> bool {
        self.fast_since_ns != 0
            && now_ns.saturating_sub(self.fast_since_ns) >= 2_000_000_000
            && now_ns.saturating_sub(self.last_frame_ns) <= SMOOTH_FRAME_GAP_NS
    }
}

impl Inner {
    fn apply_floor_now(&self, on: bool, force_restore: bool) {
        let _io = self.sysfs_lock.lock().unwrap_or_else(|e| e.into_inner());
        let boost_ui = if on {
            let sample = self.sysfs.thermal_sample();
            let (prev_applied, needs_restore, prev_tier, new_tier, target_idx) = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let new_tier = st.thermal_tier.step(sample);
                let target_idx = self.floors.index_for(new_tier, sample.kgsl_thermal_pwrlevel);
                (st.applied_idx, st.needs_restore, st.thermal_tier, new_tier, target_idx)
            };
            if new_tier != prev_tier {
                let line = format!(
                    "ikernel: gpu boost: thermal step {:?} -> {:?} (min_pwrlevel idx {}, case {:?}, batt {:?}, kgsl_thermal {:?})",
                    prev_tier,
                    new_tier,
                    target_idx,
                    sample.case_deci_c,
                    sample.batt_deci_c,
                    sample.kgsl_thermal_pwrlevel
                );
                logi!("{}", line);
                if let Some(control) = self.control.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                    control.record_line(&line);
                    control.report(|_| {});
                }
            }
            let need_write = match prev_applied {
                Some(cur) => cur != target_idx,
                None => target_idx != self.floors.orig_idx || needs_restore,
            };
            let written = !need_write || self.sysfs.write_min_pwrlevel(target_idx);
            if !written && !self.write_failed.swap(true, Ordering::Relaxed) {
                let line = format!(
                    "ikernel: gpu boost: min_pwrlevel {} not written (said once); the state follows anyway",
                    target_idx
                );
                logi!("{}", line);
                if let Some(control) = self.control.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                    control.record_line(&line);
                    control.report(|_| {});
                }
            }
            // The state follows even when the write fails: otherwise the watchdog saw "want != active" forever and
            // spun through write after write without sleeping. stop() still restores orig_idx.
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active = true;
            st.thermal_tier = new_tier;
            // Keep the previous confirmed floor across errors, especially a failed critical release.
            if written {
                st.needs_restore = target_idx != self.floors.orig_idx;
                st.applied_idx = st.needs_restore.then_some(target_idx);
            }
            new_tier != ThermalTier::Critical
        } else {
            let (was_active, had_applied, needs_restore) = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                (st.active, st.applied_idx.is_some(), st.needs_restore)
            };
            let need_write = had_applied || (force_restore && needs_restore);
            if !was_active && !need_write {
                return;
            }
            let mut restored_ok = true;
            if need_write {
                restored_ok = self.sysfs.write_min_pwrlevel(self.floors.orig_idx);
                if !restored_ok && !self.write_failed.swap(true, Ordering::Relaxed) {
                    let line = format!(
                        "ikernel: gpu boost: min_pwrlevel {} not written (said once); the state follows anyway",
                        self.floors.orig_idx
                    );
                    logi!("{}", line);
                    if let Some(control) = self.control.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                        control.record_line(&line);
                        control.report(|_| {});
                    }
                }
            }
            if was_active && restored_ok {
                logi!("ikernel: gpu boost: hold released (One UI min_pwrlevel idx {})", self.floors.orig_idx);
            }
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active = false;
            st.applied_idx = None;
            if restored_ok || force_restore {
                st.needs_restore = false;
            }
            false
        };
        // The /proc walk and hundreds of scheduler updates can take several frame periods.
        // Apply the thermally checked floor (or restore it) first, even if the CPU scan is slow.
        if let Some(ui) = &self.ui {
            ui.set(boost_ui, xh_core::time::monotonic_ns());
        }
    }

    fn should_poke_touch_wake(&self, now_ns: u64, force_fresh: bool) -> bool {
        let prev = self.last_touch_wake_ns.load(Ordering::Relaxed);
        let ready = force_fresh || now_ns.saturating_sub(prev) >= TOUCH_WAKE_COOLDOWN_NS;
        ready && self.last_touch_wake_ns.compare_exchange(prev, now_ns, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    }

    fn should_probe_busy(&self, now_ns: u64) -> bool {
        let prev = self.last_busy_probe_ns.load(Ordering::Relaxed);
        let ready = prev == 0 || now_ns.saturating_sub(prev) >= BUSY_PROBE_COOLDOWN_NS;
        ready && self.last_busy_probe_ns.compare_exchange(prev, now_ns, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    }

    fn touch_at(&self, now_ns: u64, brightness_inactive: bool) {
        // brightness.sock can announce AOD or Off before IDPW. In the opposite order the
        // panel mode below already suppresses contact boosts. Input still reaches iOS.
        if !brightness_inactive {
            self.arm_for(now_ns, Input::Contact, self.hold_ns);
        }
    }

    fn power_key_at(&self, now_ns: u64, display_on: bool) {
        // Lock has two bursts. Boot 33's dim frame started 2.03 s after the key, well after
        // the last fast flip's 1.2 s hold. Budget one more hold, capped at the normal 2.5 s
        // fallback overall. Never shorten a longer configured hold or double a wake gesture.
        let lock_ns = self.hold_ns.saturating_mul(2).min(DEFAULT_HOLD_MS * 1_000_000);
        let duration = if display_on { self.hold_ns.max(lock_ns) } else { self.hold_ns };
        self.arm_for(now_ns, Input::PowerKey, duration);
    }

    fn arm_for(&self, now_ns: u64, input: Input, duration_ns: u64) {
        let (do_wake_sync, do_floor_sync) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.stop || !st.showing() || (st.power == PowerMode::Aod && matches!(input, Input::Contact)) {
                return;
            }
            let fresh = !st.want_active && !st.active;
            // Boot 38's IDPW On followed the AOD wake key by 99 ms, past the 50 ms
            // cooldown. Renew the hold without another poke when already armed.
            let check =
                (!matches!(input, Input::PanelWake) || !st.want_active) && self.should_poke_touch_wake(now_ns, fresh);
            // At 120 Hz both a scanout and a contact arrive every ~8 ms. Keep
            // checking thermal pressure at the same cadence, without issuing
            // another KGSL wake in the middle of an already running burst.
            let streaming = matches!(input, Input::Contact)
                && st.active
                && st.want_active
                && st.applied_idx.is_some()
                && st.last_frame_ns != 0
                && st.last_input_ns != 0
                && now_ns.saturating_sub(st.last_frame_ns) <= SMOOTH_FRAME_GAP_NS
                && now_ns.saturating_sub(st.last_input_ns) <= SMOOTH_FRAME_GAP_NS;
            let poke = check && !streaming;
            st.last_input_ns = now_ns;
            st.busy_demand = st.power == PowerMode::On;
            st.hold_until_ns = st.hold_until_ns.max(now_ns.saturating_add(duration_ns));
            st.want_active = true;
            st.pending_busy_probe = false;
            if self.async_sysfs {
                st.pending_touch_wake |= poke;
                st.refresh_pending |= check;
                let refresh = self.ui_refresh_due(&mut st, now_ns);
                if !st.active || check || refresh {
                    self.wake.notify_one();
                }
                return;
            }
            (poke, !st.active)
        };
        if do_wake_sync {
            let _io = self.sysfs_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.sysfs.poke_touch_wake();
        }
        if do_floor_sync {
            self.apply_floor_now(true, false);
            self.wake.notify_one();
        }
    }

    fn on_frame_at(&self, now_ns: u64) {
        let (probe_sync, do_floor_sync) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.stop || !st.showing() {
                return;
            }
            let prev = st.last_frame_ns;
            st.last_frame_ns = now_ns;
            let gap = if prev != 0 { now_ns.saturating_sub(prev) } else { u64::MAX };
            // A single 1 Hz AOD tick or minute update is not an animation. Preserve the existing lock
            // hold and let subsequent animation frames, a key or IDPW On supply interactive demand.
            if st.power == PowerMode::Aod && gap > INPUT_FRAME_GAP_NS {
                st.fast_since_ns = 0;
                st.busy_demand = false;
                return;
            }
            st.busy_demand = true;
            let recent_input = st.last_input_ns != 0 && now_ns.saturating_sub(st.last_input_ns) <= INPUT_RECENT_NS;
            if recent_input || gap > SMOOTH_FRAME_GAP_NS {
                st.fast_since_ns = 0;
            } else if st.fast_since_ns == 0 {
                st.fast_since_ns = now_ns;
            }
            let animated =
                (gap <= SMOOTH_FRAME_GAP_NS && !st.steady(now_ns)) || (recent_input && gap <= INPUT_FRAME_GAP_NS);
            if !animated {
                // An isolated or slow unattended flip may come from a saturated GPU or a quiet compositor tick.
                // Check GPU use on the watchdog, including at active hold expiry.
                if st.want_active || st.active {
                    if self.async_sysfs && self.ui_refresh_due(&mut st, now_ns) {
                        self.wake.notify_one();
                    }
                    return;
                }
                if self.async_sysfs {
                    if !st.pending_busy_probe && self.should_probe_busy(now_ns) {
                        st.pending_busy_probe = true;
                        self.wake.notify_one();
                    }
                    return;
                }
                (true, false)
            } else {
                st.hold_until_ns = st.hold_until_ns.max(now_ns.saturating_add(self.hold_ns));
                st.want_active = true;
                st.pending_busy_probe = false;
                if self.async_sysfs {
                    let refresh = self.ui_refresh_due(&mut st, now_ns);
                    if !st.active || refresh {
                        self.wake.notify_one();
                    }
                    return;
                }
                (false, !st.active)
            }
        };
        if probe_sync {
            if self.busy_enough(now_ns, false) {
                let arm_now = {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.stop || !st.showing() || !st.busy_demand {
                        false
                    } else {
                        st.hold_until_ns = st.hold_until_ns.max(now_ns.saturating_add(self.hold_ns));
                        st.want_active = true;
                        !st.active
                    }
                };
                if arm_now {
                    self.apply_floor_now(true, false);
                    self.wake.notify_one();
                }
            }
            return;
        }
        if do_floor_sync {
            self.apply_floor_now(true, false);
            self.wake.notify_one();
        }
    }

    fn display_power_at(&self, now_ns: u64, mode: PowerMode) {
        let (wake, drop_sync) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let previous = std::mem::replace(&mut st.power, mode);
            if previous != mode {
                st.pending_busy_probe = false;
                st.busy_demand = false;
            }
            if mode == PowerMode::Off {
                st.want_active = false;
                st.pending_touch_wake = false;
                st.pending_busy_probe = false;
                st.hold_until_ns = 0;
                st.last_frame_ns = 0;
                st.fast_since_ns = 0;
                st.last_input_ns = 0;
                if self.async_sysfs {
                    self.wake.notify_one();
                    (false, false)
                } else {
                    (false, st.active)
                }
            } else {
                // AOD keeps scanout live and any existing lock animation hold intact.
                // A guest-accepted tap may wake without a KEY_WAKEUP or side key.
                (mode == PowerMode::On && previous != PowerMode::On, false)
            }
        };
        if drop_sync {
            self.apply_floor_now(false, false);
            self.wake.notify_one();
        } else if wake {
            self.arm_for(now_ns, Input::PanelWake, self.hold_ns);
        }
        if let Some(hook) = self.display_power_hook.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            hook(mode != PowerMode::Off);
        }
    }

    /// While active, asks the watchdog for a thread-list refresh at most once every five seconds (new app threads).
    fn ui_refresh_due(&self, st: &mut State, now_ns: u64) -> bool {
        let due = st.active
            && st.thermal_tier != ThermalTier::Critical
            && !st.refresh_pending
            && self.ui.as_ref().is_some_and(|u| u.refresh_due(now_ns));
        st.refresh_pending |= due;
        due
    }

    fn busy_enough(&self, now_ns: u64, active: bool) -> bool {
        let steady = self.state.lock().unwrap_or_else(|e| e.into_inner()).steady(now_ns);
        // Boot 31 kept a peak floor at just 14% busy indefinitely. On a continuous
        // stream let the governor choose the clock, with hysteresis for the higher
        // busy percentage at lower clocks. Touch and wake always bypass this.
        let threshold = match (steady, active) {
            (true, true) => 20,
            (true, false) => 70,
            _ => BUSY_KEEP_PCT,
        };
        self.sysfs.gpu_busy_pct().map_or(steady && active, |p| p >= threshold)
    }

    fn watchdog_step(&self, now_ns: u64) -> Option<Option<Duration>> {
        // Off-hot-path busy probe queued by a slow/first frame while idle: lifts a saturated GPU off 231 MHz
        // without ever blocking `xh-ik-scanout` on sysfs I/O.
        let do_busy_probe = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let probe = std::mem::take(&mut st.pending_busy_probe);
            probe && !st.stop && st.showing() && !st.want_active && st.busy_demand
        };
        if do_busy_probe && self.busy_enough(now_ns, false) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.stop && st.showing() && st.busy_demand {
                st.want_active = true;
                st.hold_until_ns = st.hold_until_ns.max(now_ns.saturating_add(self.hold_ns));
            }
        }
        // Qualifying flips already update the deadline. Low-load compositor ticks may continue even
        // at idle, so only measured GPU use can extend an expiring hold without those events.
        let expiring = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            !st.stop && st.want_active && st.showing() && st.active && st.busy_demand && now_ns >= st.hold_until_ns
        };
        if expiring && self.busy_enough(now_ns, true) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.stop && st.showing() && st.want_active && st.busy_demand && now_ns >= st.hold_until_ns {
                st.busy_demand = false;
                st.hold_until_ns = now_ns.saturating_add(self.hold_ns);
                st.busy_extensions += 1;
            }
        }
        let (stop, do_touch_wake, target_on, wait) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.stop {
                st.want_active = false;
                st.pending_touch_wake = false;
                st.pending_busy_probe = false;
                (true, false, false, None)
            } else {
                if st.want_active && (!st.showing() || now_ns >= st.hold_until_ns) {
                    st.want_active = false;
                    st.hold_until_ns = 0;
                }
                st.refresh_pending = false; // apply_floor_now below refreshes when due
                let do_wake = st.showing() && std::mem::take(&mut st.pending_touch_wake);
                let target = st.want_active && st.showing();
                // Recheck the thermal tier at the original hold interval even across the two lock bursts.
                let wait =
                    target.then(|| Duration::from_nanos(st.hold_until_ns.saturating_sub(now_ns).min(self.hold_ns)));
                (false, do_wake, target, wait)
            }
        };
        if do_touch_wake {
            let _io = self.sysfs_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.sysfs.poke_touch_wake();
        }
        self.apply_floor_now(target_on, false);
        if stop {
            None
        } else {
            Some(wait)
        }
    }
}

/// Interactive KGSL floor boost handle shared by `touch.rs`, `scanout_link.rs`, `panel.rs`, and `bridge.rs`.
pub struct KgslBoost {
    inner: Arc<Inner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl KgslBoost {
    /// Probes KGSL sysfs and starts the zero-polling watchdog. The GPU floor needs `level` to request a hold (`Hold` or
    /// `Deadline`) and a writable `min_pwrlevel`; the CPU side ([`UiClamp`]) needs only `CAP_SYS_NICE` (xnuhost keeps
    /// it) and is off with `IKERNEL_UI_UCLAMP=0`. Returns `None` when neither applies.
    pub fn start(level: GpuLevel, anim_hold_ms: u32) -> Option<Arc<Self>> {
        let hold_ms = if anim_hold_ms > 0 { u64::from(anim_hold_ms) } else { DEFAULT_HOLD_MS };
        let ui = UiClamp::start();
        let kgsl = if matches!(level, GpuLevel::Governor) {
            logi!("ikernel: gpu boost: KGSL floor off (gpu-level=governor)");
            None
        } else {
            probe_kgsl()
        };
        match kgsl {
            Some((floors, floor, touch_wake_ok)) => {
                logi!(
                    "ikernel: gpu boost: KGSL min_pwrlevel floor {} MHz (idx {}, warm idx {}, hot idx {}, orig {}, hold {} ms, bursts <= {} ms apart, busy >= {}% or steady 20/70%, touch_wake={}, ui uclamp {})",
                    floor.freq_hz / 1_000_000,
                    floors.boost_idx,
                    floors.warm_idx,
                    floors.hot_idx,
                    floors.orig_idx,
                    hold_ms,
                    SMOOTH_FRAME_GAP_NS / 1_000_000,
                    BUSY_KEEP_PCT,
                    if touch_wake_ok { "on" } else { "off" },
                    if ui.is_some() { "on" } else { "off" }
                );
                Some(Self::with_floors(floors, hold_ms, Box::new(RealSysfs { touch_wake_ok }), true, ui))
            }
            None => {
                let ui = ui?;
                logi!("ikernel: gpu boost: no KGSL floor; ui uclamp on (hold {} ms)", hold_ms);
                Some(Self::with_floors(FloorProfile::simple(0, 0), hold_ms, Box::new(NullSysfs), true, Some(ui)))
            }
        }
    }

    #[cfg(test)]
    fn with_sysfs(
        orig_idx: usize,
        boost_idx: usize,
        hold_ms: u64,
        sysfs: Box<dyn Sysfs>,
        spawn_watchdog: bool,
        ui: Option<UiClamp>,
    ) -> Arc<Self> {
        Self::with_floors(FloorProfile::simple(orig_idx, boost_idx), hold_ms, sysfs, spawn_watchdog, ui)
    }

    fn with_floors(
        floors: FloorProfile,
        hold_ms: u64,
        sysfs: Box<dyn Sysfs>,
        spawn_watchdog: bool,
        ui: Option<UiClamp>,
    ) -> Arc<Self> {
        let inner = Arc::new(Inner {
            floors,
            hold_ns: hold_ms.saturating_mul(1_000_000),
            async_sysfs: spawn_watchdog,
            sysfs,
            ui,
            sysfs_lock: Mutex::new(()),
            display_power_hook: Mutex::new(None),
            control: Mutex::new(None),
            last_touch_wake_ns: AtomicU64::new(0),
            last_busy_probe_ns: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            write_failed: AtomicBool::new(false),
            state: Mutex::new(State {
                active: false,
                applied_idx: None,
                needs_restore: false,
                thermal_tier: ThermalTier::Full,
                want_active: false,
                pending_touch_wake: false,
                pending_busy_probe: false,
                busy_demand: false,
                power: PowerMode::On,
                stop: false,
                hold_until_ns: 0,
                last_frame_ns: 0,
                fast_since_ns: 0,
                last_input_ns: 0,
                refresh_pending: false,
                busy_extensions: 0,
            }),
            wake: Condvar::new(),
        });
        let thread = if spawn_watchdog {
            let w = inner.clone();
            std::thread::Builder::new()
                .name("xh-ik-kgsl".into())
                .spawn(move || {
                    boost_kgsl_thread();
                    loop {
                        let started = xh_core::time::monotonic_ns();
                        let wait = match w.watchdog_step(started) {
                            None => break,
                            Some(d) => d,
                        };
                        let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.stop
                            || st.pending_touch_wake
                            || st.pending_busy_probe
                            || st.refresh_pending
                            || (st.want_active && st.showing()) != st.active
                        {
                            drop(st);
                            continue;
                        }
                        match wait {
                            None => {
                                drop(w.wake.wait(st).unwrap_or_else(|e| e.into_inner()));
                            }
                            Some(dur) => {
                                // The CPU task scan can consume a substantial part of this hold under pressure.
                                let elapsed =
                                    Duration::from_nanos(xh_core::time::monotonic_ns().saturating_sub(started));
                                if let Some(remaining) = dur.checked_sub(elapsed) {
                                    drop(w.wake.wait_timeout(st, remaining).unwrap_or_else(|e| e.into_inner()));
                                }
                            }
                        }
                    }
                })
                .ok()
        } else {
            None
        };
        Arc::new(Self { inner, thread: Mutex::new(thread) })
    }

    /// Finger and pen activity only request an interactive hold on the active display.
    pub fn on_touch(&self) {
        self.inner.touch_at(
            xh_core::time::monotonic_ns(),
            onebridges::brightness::display_power() != onebridges::brightness::DisplayPower::On,
        );
    }

    /// Physical power-down or accepted wake gesture. Full off waits for IDPW, while
    /// AOD keeps scanout enabled and needs the input edge to restore interactive clocks.
    pub fn on_power_key(&self, display_on: bool) {
        self.inner.power_key_at(xh_core::time::monotonic_ns(), display_on);
    }

    /// Scanout frame flip: holds the interactive GPU floor during active animations (not isolated idle ticks).
    pub fn on_frame(&self) {
        self.inner.on_frame_at(xh_core::time::monotonic_ns());
    }

    /// Display power change (`IDPW`): immediately drops the floor when the panel turns off and notifies any
    /// registered scanout listener.
    pub fn on_display_power(&self, mode: PowerMode) {
        self.inner.display_power_at(xh_core::time::monotonic_ns(), mode);
    }

    /// Registers a listener invoked on `IDPW` display power changes (`false` = lock/off, `true` = unlock/on).
    pub fn set_display_power_hook(&self, hook: DisplayPowerHook) {
        *self.inner.display_power_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    /// Clears the display power listener (called when `ScanoutReceiver` stops).
    pub fn clear_display_power_hook(&self) {
        *self.inner.display_power_hook.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Attaches a control-link telemetry reporter for KGSL thermal-tier and write-error events.
    pub fn set_control_reporter(&self, control: ControlReporter) {
        *self.inner.control.lock().unwrap_or_else(|e| e.into_inner()) = Some(control);
    }

    /// Restores One UI's original `min_pwrlevel` and stops the watchdog thread. Idempotent.
    pub fn stop(&self) {
        if self.inner.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.stop = true;
            st.want_active = false;
            st.pending_touch_wake = false;
            st.pending_busy_probe = false;
            st.hold_until_ns = 0;
            self.inner.wake.notify_all();
        }
        if let Some(t) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = t.join();
        }
        // Guarantee restore even when no watchdog thread ran (or exited before observing active=true).
        self.inner.apply_floor_now(false, true);
    }
}

impl Drop for KgslBoost {
    fn drop(&mut self) {
        self.stop();
    }
}

/// KGSL's floor, when it can be raised: (floor profile with thermal step-downs, interactive level, `touch_wake` writable).
fn probe_kgsl() -> Option<(FloorProfile, InteractiveLevel, bool)> {
    let freqs_raw = xh_core::fs::read_bytes(FREQS_PATH, 4096).ok()?;
    let freqs = parse_frequencies(&String::from_utf8_lossy(&freqs_raw));
    let floor = pick_interactive_level(&freqs)?;
    let raw = xh_core::fs::read_bytes(MIN_PWRLEVEL_PATH, 31).ok()?;
    let orig_idx = String::from_utf8_lossy(&raw).trim().parse::<usize>().ok()?;
    if orig_idx <= floor.pwrlevel_idx {
        return None;
    }
    // Verify write permission with a no-op write of the original value.
    std::fs::write(MIN_PWRLEVEL_PATH, format!("{orig_idx}\n")).ok()?;
    let touch_wake_ok = std::fs::OpenOptions::new().write(true).open(TOUCH_WAKE_PATH).is_ok();
    let profile = FloorProfile::from_freqs(&freqs, orig_idx, floor.pwrlevel_idx);
    Some((profile, floor, touch_wake_ok))
}

// ---- the CPU side: uclamp.min for iOS's UI threads, set from xnuhost ------------------------------------------------

/// Linux SCHED_OTHER (SCHED_NORMAL).
const SCHED_OTHER: u32 = 0;
/// KEEP_POLICY | KEEP_PARAMS | UTIL_CLAMP_MIN: only uclamp.min changes; the policy and nice stay what they are.
const UCLAMP_MIN_ONLY: u64 = 0x08 | 0x10 | 0x20;
/// The tiers ikernel's proc.rs gives by nice (UiSchedTier): compositor/shell and its display threads, apps.
const UI_NICE: i32 = -8;
const APP_NICE: i32 = -4;
const UI_UCLAMP: u32 = 768;
const APP_UCLAMP: u32 = 512;
/// How long the list of xnuhost's descendant processes is trusted before /proc is read again.
const PROC_CACHE_NS: u64 = 2_000_000_000;
/// The summary line: at most this often (on a burst's start).
const UI_LOG_NS: u64 = 60_000_000_000;

/// A thread's scheduling as `sched_getattr` reads it, plus its process and thread `comm` (15-byte Linux task name).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ThreadSched {
    tid: i32,
    policy: u32,
    nice: i32,
    util_min: u32,
    proc_comm: String,
    thread_comm: String,
}

/// The uclamp.min a thread gets during a burst from its nice alone: SCHED_OTHER only, so a thread of iOS's realtime
/// band (SCHED_FIFO, realtime.rs) is never touched, and nothing here ever makes one.
fn ui_uclamp_for(policy: u32, nice: i32) -> Option<u32> {
    if policy != SCHED_OTHER {
        None
    } else if nice <= UI_NICE {
        Some(UI_UCLAMP)
    } else if nice <= APP_NICE {
        Some(APP_UCLAMP)
    } else {
        None
    }
}

/// True when a `ikernel-gpuhost` thread is a background/housekeeping thread that should stay unboosted so it never
/// steals prime/big cores from per-frame `backboardd` / `m2v-submit` / `scanout-link` work.
fn is_background_gpuhost_thread(thread_comm: &str) -> bool {
    thread_comm.starts_with("reims-vgpu.grap")
        || thread_comm.starts_with("rgfx-q-bg")
        || thread_comm.starts_with("rgfx-lane-bg")
        || thread_comm.starts_with("disk_cache")
        || thread_comm == "sigterm-wait"
        || thread_comm == "signal-dump"
}

fn is_poster(proc_comm: &str) -> bool {
    proc_comm == "PosterBoard" || proc_comm.contains("PosterEx")
}

// The scanner still returns demoted threads so UiClamp can undo previous boosts.
// Skip the /proc task-name read when the classifier cannot use it. Keep the
// existing nice-only fast path for ordinary foreground apps.
fn needs_thread_comm(policy: u32, nice: i32, proc_comm: &str) -> bool {
    policy == SCHED_OTHER
        && nice > UI_NICE
        && (proc_comm == "ikernel-gpuhost"
            || (ui_uclamp_for(policy, nice).is_none() && (nice <= 0 || (nice == 4 && is_poster(proc_comm)))))
}

/// Full `UiClamp` tier classification combining nice tiers (`ikernel/src/proc.rs`) and process/thread `comm` names.
/// Strictly `SCHED_OTHER` only (never touches `SCHED_FIFO`/`SCHED_RR`/`SCHED_IDLE`):
/// - [`UI_UCLAMP`] (768): `backboardd`, `SpringBoard`, `WindowServer`, hot `ikernel-gpuhost` per-frame threads
///   (`reims-vgpu.wind*`, `m2v-submit*`, `m2v-complete*`, `gpu-service*`, `scanout-link*`, `display-link*`,
///   `rgfx-ctrl*`, `rgfx-vbl*`, `rgfx-ring0*`, `rgfx-q-ui*`, `rgfx-lane-ui*`, `CARenderServer`, `RenderServer`), or
///   any `SCHED_OTHER` thread with `nice <= -8`.
/// - [`APP_UCLAMP`] (512): foreground apps (`nice <= -4`), `MercuryPosterEx` / `*PosterEx*` / `PosterBoard` (Lock
///   Screen Liquid Glass poster renderers — kept at lower CFS weight `nice +4` so `backboardd` wins tie-breaks,
///   while placed on big/prime cores during bursts), `ikernel-gpuhost` main/Vulkan/Turnip/Metal threads (excluding
///   background shader-compile pool `reims-vgpu.grap` and poster/background queue workers `rgfx-q-bg` / `rgfx-lane-bg`),
///   `CommCenter`, `mediaserverd`, `runningboardd`, `UIKitSystem`, and `Metal` / `CAMetal` / `CA::` / `gpulink` /
///   `vulkan` / `turnip` threads.
fn ui_uclamp_for_thread(policy: u32, nice: i32, proc_comm: &str, thread_comm: &str) -> Option<u32> {
    if policy != SCHED_OTHER {
        return None;
    }
    // Native threads.rs maps utility/background/maintenance work to noninteractive nice values.
    // The poster is special: even its interactive workers start at +4. Do not promote its +8/+12/+16
    // workers, or let e.g. a Metal thread name override a real guest background QoS assignment.
    let poster = is_poster(proc_comm);
    if proc_comm != "ikernel-gpuhost" && nice > 0 && !(poster && nice == 4) {
        return None;
    }
    if nice <= UI_NICE
        || (matches!(proc_comm, "backboardd" | "SpringBoard" | "WindowServer") && nice < 0)
        || thread_comm.starts_with("reims-vgpu.wind")
        || thread_comm.starts_with("m2v-submit")
        || thread_comm.starts_with("m2v-complete")
        || thread_comm.starts_with("gpu-service")
        || thread_comm.starts_with("scanout-link")
        || thread_comm.starts_with("display-link")
        || thread_comm.starts_with("rgfx-ctrl")
        || thread_comm.starts_with("rgfx-vbl")
        || thread_comm.starts_with("rgfx-ring0")
        || thread_comm.starts_with("rgfx-q-ui")
        || thread_comm.starts_with("rgfx-lane-ui")
        || thread_comm.starts_with("CARenderServer")
        || thread_comm.starts_with("RenderServer")
    {
        return Some(UI_UCLAMP);
    }
    if proc_comm == "ikernel-gpuhost" {
        if is_background_gpuhost_thread(thread_comm) {
            return None;
        }
        return Some(APP_UCLAMP);
    }
    if nice <= APP_NICE
        || poster
        || matches!(proc_comm, "CommCenter" | "mediaserverd" | "runningboardd" | "UIKitSystem")
        || thread_comm.starts_with("Metal")
        || thread_comm.starts_with("CAMetal")
        || thread_comm.starts_with("CA::")
        || thread_comm.starts_with("gpulink")
        || thread_comm.starts_with("vulkan")
        || thread_comm.starts_with("vk-")
        || thread_comm.starts_with("turnip")
        || thread_comm.starts_with("tu_")
    {
        return Some(APP_UCLAMP);
    }
    None
}

/// `(comm, ppid)` of a `/proc/<pid>/stat` line (the name in parentheses may hold spaces and parentheses).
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

/// `ppid` of a `/proc/<pid>/stat` line (the name in parentheses may hold spaces and parentheses).
#[cfg(test)]
fn parse_stat_ppid(stat: &str) -> Option<i32> {
    parse_stat_comm_ppid(stat).map(|(_, ppid)| ppid)
}

/// Every process below `root` in a (pid, ppid) list, `root` itself left out.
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

/// Where UiClamp reads and sets threads (the kernel, or a test's).
trait SchedOps: Send + Sync {
    /// The threads of xnuhost's descendant processes (ikernel's tree, the GPU host), not xnuhost's own.
    fn threads(&self, now_ns: u64) -> Vec<ThreadSched>;
    fn read(&self, tid: i32) -> Option<ThreadSched>;
    /// Err: the errno.
    fn set_uclamp_min(&self, tid: i32, util_min: u32) -> Result<(), i32>;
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

struct KernelSched {
    root: i32,
    /// (when read, the descendant `(pid, proc_comm)` list).
    cache: Mutex<(u64, Vec<(i32, String)>)>,
}

impl KernelSched {
    fn descendant_procs(&self, now_ns: u64) -> Vec<(i32, String)> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.0 != 0 && now_ns.saturating_sub(c.0) < PROC_CACHE_NS {
            return c.1.clone();
        }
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
        let desc = descendants(self.root, &procs);
        let tagged: Vec<(i32, String)> = desc
            .into_iter()
            .map(|pid| {
                let comm = comms.iter().find(|(p, _)| *p == pid).map(|(_, s)| s.clone()).unwrap_or_default();
                (pid, comm)
            })
            .collect();
        *c = (now_ns.max(1), tagged);
        c.1.clone()
    }

    fn read_sched_attr(&self, tid: i32) -> Option<(u32, i32, u32)> {
        let mut a = SchedAttr::default();
        let size = std::mem::size_of::<SchedAttr>() as u32;
        // SAFETY: sched_getattr fills at most `size` bytes of `a`.
        let r = unsafe { libc::syscall(libc::SYS_sched_getattr, tid, &mut a as *mut SchedAttr, size, 0u32) };
        (r == 0).then_some((a.policy, a.nice, a.util_min))
    }
}

impl SchedOps for KernelSched {
    fn threads(&self, now_ns: u64) -> Vec<ThreadSched> {
        let mut out = Vec::new();
        for (pid, proc_comm) in self.descendant_procs(now_ns) {
            let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { continue };
            for t in tasks.flatten() {
                let Some(tid) = t.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
                let Some((policy, nice, util_min)) = self.read_sched_attr(tid) else { continue };
                let thread_comm = if needs_thread_comm(policy, nice, &proc_comm) {
                    xh_core::fs::read_bytes(format!("/proc/{pid}/task/{tid}/comm"), 64)
                        .ok()
                        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                out.push(ThreadSched { tid, policy, nice, util_min, proc_comm: proc_comm.clone(), thread_comm });
            }
        }
        out
    }

    fn read(&self, tid: i32) -> Option<ThreadSched> {
        let (policy, nice, util_min) = self.read_sched_attr(tid)?;
        Some(ThreadSched { tid, policy, nice, util_min, proc_comm: String::new(), thread_comm: String::new() })
    }

    fn set_uclamp_min(&self, tid: i32, util_min: u32) -> Result<(), i32> {
        loop {
            if crate::task::sched_setattr_uclamp(tid, UCLAMP_MIN_ONLY, util_min, 0) == 0 {
                return Ok(());
            }
            let e = xh_core::sys::errno();
            if e != libc::EINTR {
                return Err(e);
            }
        }
    }
}

#[derive(Default)]
struct UiState {
    on: bool,
    /// tid -> (Android's original minimum, our last write). Only restore clamps we still own.
    applied: HashMap<i32, (u32, u32)>,
    last_scan_ns: u64,
    last_log_ns: u64,
    disabled: bool,
    bursts: u64,
}

/// What one scan did, for the log and the tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UiScan {
    ui: u32,
    app: u32,
    readback_ok: u32,
    failed: u32,
}

/// The CPU half of a touch or animation burst: iOS's UI threads get `uclamp.min` from xnuhost (which has
/// `CAP_SYS_NICE`; the ikernel tree does not, so its own request fails), and lose it at idle, display off and stop.
pub struct UiClamp {
    ops: Box<dyn SchedOps>,
    last_scan_ns: AtomicU64,
    st: Mutex<UiState>,
}

impl UiClamp {
    /// None with `IKERNEL_UI_UCLAMP=0`.
    fn start() -> Option<UiClamp> {
        if std::env::var_os("IKERNEL_UI_UCLAMP").is_some_and(|v| v == "0") {
            logi!("ikernel: ui uclamp: off (IKERNEL_UI_UCLAMP=0)");
            return None;
        }
        // SAFETY: getpid has no preconditions.
        let root = unsafe { libc::getpid() };
        Some(Self::with_ops(Box::new(KernelSched { root, cache: Mutex::new((0, Vec::new())) })))
    }

    fn with_ops(ops: Box<dyn SchedOps>) -> UiClamp {
        UiClamp { ops, last_scan_ns: AtomicU64::new(0), st: Mutex::new(UiState::default()) }
    }

    /// While on, a refresh is due every five seconds (cheap check from the event paths).
    fn refresh_due(&self, now_ns: u64) -> bool {
        now_ns.saturating_sub(self.last_scan_ns.load(Ordering::Relaxed)) >= UI_REFRESH_NS
    }

    fn restore(&self, st: &mut UiState) {
        st.on = false;
        for (tid, (original, written)) in st.applied.drain() {
            if self.ops.read(tid).is_some_and(|t| t.policy == SCHED_OTHER && t.util_min == written) {
                let _ = self.ops.set_uclamp_min(tid, original);
            }
        }
    }

    /// `on`: the burst's start (or a refresh while on, when due). Off restores previous minima.
    fn set(&self, on: bool, now_ns: u64) -> Option<UiScan> {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        if st.disabled {
            return None;
        }
        if !on {
            self.restore(&mut st);
            return None;
        }
        if st.on && now_ns.saturating_sub(st.last_scan_ns) < UI_REFRESH_NS {
            return None;
        }
        let first = !st.on;
        st.on = true;
        st.last_scan_ns = now_ns;
        self.last_scan_ns.store(now_ns, Ordering::Relaxed);
        if first {
            st.bursts += 1;
        }
        let mut scan = UiScan::default();
        for t in self.ops.threads(now_ns) {
            if t.policy != SCHED_OTHER {
                continue;
            }
            let original = match st.applied.get(&t.tid) {
                Some(&(_, written)) if written != t.util_min => continue, // another owner changed it
                Some(&(original, _)) => original,
                None => t.util_min,
            };
            // QoS may decrease within a single long interaction. Reconcile both directions on the same
            // event-driven refresh rather than leaving a demoted thread boosted until display-off.
            let hint = ui_uclamp_for_thread(t.policy, t.nice, &t.proc_comm, &t.thread_comm);
            let want = original.max(hint.unwrap_or(0));
            if t.util_min == want {
                continue;
            }
            match self.ops.set_uclamp_min(t.tid, want) {
                Ok(()) => {
                    if want == original {
                        st.applied.remove(&t.tid);
                        continue;
                    }
                    st.applied.insert(t.tid, (original, want));
                    if want == UI_UCLAMP {
                        scan.ui += 1;
                    } else {
                        scan.app += 1;
                    }
                    // Readback: the value took and the policy did not move (never realtime).
                    if self.ops.read(t.tid).is_some_and(|r| r.util_min == want && r.policy == t.policy) {
                        scan.readback_ok += 1;
                    }
                }
                // A pre-uclamp sched_attr is only 48 bytes. On the Mi A3
                // the kernel rejects a nonzero util_min with E2BIG. There
                // is no point rescanning thousands of tasks every burst.
                Err(err @ (libc::EPERM | libc::E2BIG | libc::EOPNOTSUPP | libc::ENOSYS)) => {
                    st.disabled = true;
                    self.last_scan_ns.store(u64::MAX, Ordering::Relaxed);
                    logi!(
                        "ikernel: ui uclamp: kernel refused utilization clamps (errno {}), keeping CFS nice priorities and GPU floor", err
                    );
                    self.restore(&mut st);
                    return Some(scan);
                }
                Err(_) => scan.failed += 1, // ESRCH: the thread ended between the list and here
            }
        }
        if first && (st.last_log_ns == 0 || now_ns.saturating_sub(st.last_log_ns) >= UI_LOG_NS) {
            st.last_log_ns = now_ns;
            logi!(
                "ikernel: ui uclamp: burst {}: uclamp.min {} on {} thread(s), {} on {} (readback {}/{}, {} gone; SCHED_OTHER only, from xnuhost; restore at idle)",
                st.bursts,
                UI_UCLAMP,
                scan.ui,
                APP_UCLAMP,
                scan.app,
                scan.readback_ok,
                scan.ui + scan.app,
                scan.failed
            );
        }
        Some(scan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSysfs {
        writes: Arc<Mutex<Vec<usize>>>,
        wakes: Arc<AtomicU64>,
    }

    impl Sysfs for MockSysfs {
        fn write_min_pwrlevel(&self, idx: usize) -> bool {
            self.writes.lock().unwrap().push(idx);
            true
        }

        fn poke_touch_wake(&self) {
            self.wakes.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn continuous_drag_keeps_thermal_checks_without_repeated_kgsl_wakes() {
        let wakes = Arc::new(AtomicU64::new(0));
        let boost = KgslBoost::with_sysfs(
            13,
            7,
            1200,
            Box::new(MockSysfs { writes: Arc::new(Mutex::new(Vec::new())), wakes: wakes.clone() }),
            false,
            None,
        );
        let k = &boost.inner;
        let start = 1_000_000_000;
        k.touch_at(start, false);
        for frame in 1..=120 {
            let now = start + frame * 8_333_333;
            k.on_frame_at(now);
            k.touch_at(now, false);
        }
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert!(k.last_touch_wake_ns.load(Ordering::Relaxed) > start + 900_000_000);
        // No scanout for 60 ms, even though contacts continue.
        for frame in 1..=8 {
            k.touch_at(start + 1_000_000_000 + frame * 8_333_333, false);
        }
        assert!(wakes.load(Ordering::Relaxed) > 1);
        let resumed = start + 1_200_000_000;
        k.on_frame_at(resumed);
        let before = wakes.load(Ordering::Relaxed);
        k.touch_at(resumed, false);
        assert_eq!(wakes.load(Ordering::Relaxed), before + 1);
    }

    #[test]
    fn touch_and_animation_boost_then_restore_on_idle_and_display_off() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wakes = Arc::new(AtomicU64::new(0));
        let boost = KgslBoost::with_sysfs(
            13,
            7,
            1200,
            Box::new(MockSysfs { writes: writes.clone(), wakes: wakes.clone() }),
            false,
            None,
        );

        // Isolated clock-tick frames (60 s apart) do not raise the GPU floor.
        boost.inner.on_frame_at(1_000_000_000);
        boost.inner.on_frame_at(61_000_000_000);
        assert!(writes.lock().unwrap().is_empty());

        // Consecutive animation frames (8.3 ms apart) raise the floor to idx 7 (629 MHz).
        boost.inner.on_frame_at(61_008_333_333);
        assert_eq!(*writes.lock().unwrap(), vec![7]);

        // Before hold expiry, watchdog reports remaining wait; after expiry, restores orig idx 13.
        let rem = boost.inner.watchdog_step(61_500_000_000).unwrap();
        assert!(rem.is_some());
        assert_eq!(*writes.lock().unwrap(), vec![7]);
        let idle = boost.inner.watchdog_step(62_300_000_000).unwrap();
        assert!(idle.is_none());
        assert_eq!(*writes.lock().unwrap(), vec![7, 13]);

        // Touch pokes touch_wake (cooldown-gated) and re-arms floor; display off drops immediately.
        boost.inner.touch_at(70_000_000_000, false);
        boost.inner.touch_at(70_010_000_000, false);
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7]);
        boost.on_display_power(PowerMode::Off);
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7, 13]);

        // Touch while display is off does nothing.
        boost.inner.touch_at(71_000_000_000, false);
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7, 13]);

        // Re-enable display, boost, and verify stop() restores orig idx 13.
        boost.on_display_power(PowerMode::On);
        boost.inner.touch_at(72_000_000_000, false);
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7, 13, 7]);
        boost.stop();
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7, 13, 7, 13]);
    }

    #[test]
    fn power_key_covers_boot33_dim_frame_then_releases_without_idle_flips() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wakes = Arc::new(AtomicU64::new(0));
        let boost = KgslBoost::with_sysfs(
            13,
            0,
            1200,
            Box::new(MockSysfs { writes: writes.clone(), wakes: wakes.clone() }),
            false,
            None,
        );
        let key = 318_480_949_000_000;
        boost.inner.power_key_at(key, true);
        assert_eq!(boost.inner.watchdog_step(key), Some(Some(Duration::from_millis(1200))));
        // The last animation flip would ordinarily expire at 318482.499.
        boost.inner.on_frame_at(key + 340_000_000);
        boost.inner.on_frame_at(key + 350_000_000);
        assert_eq!(boost.inner.watchdog_step(key + 1_550_000_000), Some(Some(Duration::from_millis(850))));
        assert_eq!(boost.inner.watchdog_step(key + 2_125_000_000), Some(Some(Duration::from_millis(275))));
        assert_eq!(*writes.lock().unwrap(), [0]);
        assert_eq!(boost.inner.watchdog_step(key + 2_400_000_000), Some(None));
        assert_eq!(*writes.lock().unwrap(), [0, 13]);

        // AOD is still showing, so a wake needs one normal hold. Off cancels even a lock hold.
        boost.inner.power_key_at(key + 5_000_000_000, false);
        assert_eq!(boost.inner.watchdog_step(key + 6_200_000_000), Some(None));
        boost.inner.power_key_at(key + 7_000_000_000, true);
        boost.on_display_power(PowerMode::Off);
        boost.inner.power_key_at(key + 8_000_000_000, false);
        assert_eq!(*writes.lock().unwrap(), [0, 13, 0, 13, 0, 13]);
        assert_eq!(wakes.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn aod_ignores_contacts_in_both_power_orders_and_preserves_the_side_key_hold() {
        use super::super::touch::{handle_key_event, WakeGesture, KEY_WAKEUP};
        use xh_core::evdev::{
            codes::{EV_KEY, KEY_POWER},
            InputEvent,
        };

        // The phone tool sends a PMIC KEY_POWER down/up pair. IDPW may be handled
        // before the sending thread returns from panel.send, or well afterwards.
        let wake = WakeGesture::new(true);
        let event = |code, value| InputEvent { sec: 1, usec: 0, kind: EV_KEY, code, value };
        let down = handle_key_event(&event(KEY_POWER, 1), &wake, true, 0);
        assert!(down.is_power_key && down.wake_tsp && !down.wire.is_empty());
        assert!(!handle_key_event(&event(KEY_POWER, 0), &wake, true, 1).wake_tsp);
        let tap = handle_key_event(&event(KEY_WAKEUP, 1), &wake, false, 2);
        assert!(tap.is_dt2w && tap.wake_tsp && !tap.wire.is_empty());

        for panel_first in [true, false] {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let wakes = Arc::new(AtomicU64::new(0));
            let (ui, _, sets) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0)], None);
            let sys = MockSysfs { writes: writes.clone(), wakes: wakes.clone() };
            let boost = KgslBoost::with_sysfs(13, 0, 1200, Box::new(sys), false, Some(ui));
            let k = &boost.inner;
            if panel_first {
                k.display_power_at(900_000_000, PowerMode::Aod);
            }
            // Either IDPW or the brightness socket has reported AOD, but not both yet.
            k.touch_at(950_000_000, !panel_first);
            assert!(writes.lock().unwrap().is_empty());
            assert!(sets.lock().unwrap().is_empty());
            k.power_key_at(1_000_000_000, true); // display was On before sending the lock key
            if !panel_first {
                k.display_power_at(1_010_000_000, PowerMode::Aod);
            }
            k.touch_at(3_200_000_000, true);
            assert_eq!(k.watchdog_step(3_300_000_000), Some(Some(Duration::from_millis(100))));
            assert_eq!(k.watchdog_step(3_400_000_000), Some(None));
            // Even a stale brightness On cannot re-arm the floor during AOD.
            k.touch_at(5_000_000_000, false);
            k.on_frame_at(61_000_000_000);
            assert_eq!(*writes.lock().unwrap(), [0, 13]);
            assert_eq!(*sets.lock().unwrap(), [(100, UI_UCLAMP), (100, 0)]);
            assert_eq!(wakes.load(Ordering::Relaxed), 1);

            // An accepted key or double tap on AOD still gets the normal wake hold.
            k.power_key_at(62_000_000_000, false);
            k.display_power_at(62_099_000_000, PowerMode::On);
            assert_eq!(k.watchdog_step(63_200_000_000), Some(Some(Duration::from_millis(99))));
            assert_eq!(k.watchdog_step(63_299_000_000), Some(None));
            assert_eq!(*writes.lock().unwrap(), [0, 13, 0, 13]);
            assert_eq!(wakes.load(Ordering::Relaxed), 2);
        }
    }

    #[test]
    fn aod_keeps_scanout_animation_and_guest_accepted_wake() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wakes = Arc::new(AtomicU64::new(0));
        let sys = MockSysfs { writes: writes.clone(), wakes: wakes.clone() };
        let boost = KgslBoost::with_sysfs(13, 0, 1200, Box::new(sys), false, None);
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        boost.set_display_power_hook(Box::new(move |on| ev.lock().unwrap().push(on)));
        let k = &boost.inner;
        k.display_power_at(1_000_000_000, PowerMode::Aod);
        k.on_frame_at(2_000_000_000);
        k.on_frame_at(2_008_333_333);
        assert_eq!(*writes.lock().unwrap(), [0]);
        assert_eq!(k.watchdog_step(3_300_000_000), Some(None));
        k.touch_at(4_000_000_000, true);
        assert_eq!(*writes.lock().unwrap(), [0, 13]);
        k.display_power_at(4_100_000_000, PowerMode::On);
        k.display_power_at(5_100_000_000, PowerMode::On);
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert_eq!(k.watchdog_step(5_300_000_000), Some(None));
        assert_eq!(*writes.lock().unwrap(), [0, 13, 0, 13]);
        assert_eq!(*events.lock().unwrap(), [true, true, true]);
    }

    #[test]
    fn async_watchdog_boosts_off_hot_path_and_restores_on_stop() {
        struct NotifyingSysfs {
            writes: Arc<(Mutex<Vec<usize>>, Condvar)>,
            wakes: Arc<AtomicU64>,
        }
        impl Sysfs for NotifyingSysfs {
            fn write_min_pwrlevel(&self, idx: usize) -> bool {
                let mut w = self.writes.0.lock().unwrap();
                w.push(idx);
                self.writes.1.notify_all();
                true
            }
            fn poke_touch_wake(&self) {
                self.wakes.fetch_add(1, Ordering::Relaxed);
            }
        }

        let writes = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
        let wakes = Arc::new(AtomicU64::new(0));
        let boost = KgslBoost::with_sysfs(
            13,
            7,
            1200,
            Box::new(NotifyingSysfs { writes: writes.clone(), wakes: wakes.clone() }),
            true,
            None,
        );

        // Touch down queues wake + floor boost asynchronously on `xh-ik-kgsl`.
        boost.on_touch();
        {
            let mut w = writes.0.lock().unwrap();
            let (guard, _) = writes.1.wait_timeout_while(w, Duration::from_secs(2), |v| v.is_empty()).unwrap();
            w = guard;
            assert_eq!(*w, vec![7]);
        }
        assert!(wakes.load(Ordering::Relaxed) >= 1);

        // Sustained animation frames while already boosted must not duplicate sysfs writes.
        boost.on_frame();
        boost.on_frame();
        assert_eq!(*writes.0.lock().unwrap(), vec![7]);

        // Stop joins watchdog and always restores One UI's original min_pwrlevel (13).
        boost.stop();
        assert_eq!(*writes.0.lock().unwrap(), vec![7, 13]);
    }

    #[test]
    fn interactive_level_picks_peak_idx0_on_s24_ultra_and_validates_table() {
        // S24 Ultra Adreno 750 descending KGSL table (idx 0 = 1000 MHz, ..., idx 13 = 231 MHz).
        let s24_freqs = [
            1_000_000_000,
            950_000_000,
            903_000_000,
            850_000_000,
            770_000_000,
            710_000_000,
            680_000_000,
            650_000_000,
            629_000_000,
            550_000_000,
            490_000_000,
            420_000_000,
            342_000_000,
            231_000_000,
        ];
        assert_eq!(
            pick_interactive_level(&s24_freqs),
            Some(InteractiveLevel { pwrlevel_idx: 0, freq_hz: 1_000_000_000 })
        );

        let mid_gpu = [700_000_000, 630_000_000, 520_000_000, 200_000_000];
        assert_eq!(pick_interactive_level(&mid_gpu), Some(InteractiveLevel { pwrlevel_idx: 0, freq_hz: 700_000_000 }));

        // Single-entry table picks idx 0; empty, zero, or non-descending returns None.
        assert_eq!(
            pick_interactive_level(&[900_000_000]),
            Some(InteractiveLevel { pwrlevel_idx: 0, freq_hz: 900_000_000 })
        );
        assert_eq!(pick_interactive_level(&[]), None);
        assert_eq!(pick_interactive_level(&[0, 0]), None);
        assert_eq!(pick_interactive_level(&[231_000_000, 903_000_000]), None);
    }

    #[test]
    fn display_power_hook_fires_on_lock_and_unlock_and_restores_kgsl() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wakes = Arc::new(AtomicU64::new(0));
        let boost =
            KgslBoost::with_sysfs(13, 1, 1500, Box::new(MockSysfs { writes: writes.clone(), wakes }), false, None);
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        boost.set_display_power_hook(Box::new(move |on| ev.lock().unwrap().push(on)));

        boost.inner.touch_at(10_000_000_000, false);
        assert_eq!(*writes.lock().unwrap(), vec![1]);

        boost.on_display_power(PowerMode::Off);
        assert_eq!(*writes.lock().unwrap(), vec![1, 13]);
        assert_eq!(*events.lock().unwrap(), vec![false]);

        boost.on_display_power(PowerMode::On);
        assert_eq!(*events.lock().unwrap(), vec![false, true]);

        boost.clear_display_power_hook();
        boost.on_display_power(PowerMode::Off);
        assert_eq!(*events.lock().unwrap(), vec![false, true]);
    }

    type MockThreads = Arc<Mutex<Vec<ThreadSched>>>;
    type ClampWrites = Arc<Mutex<Vec<(i32, u32)>>>;

    /// A kernel of threads for UiClamp: (tid, policy, nice, uclamp.min), plus an errno to answer every set with.
    struct MockSched {
        threads: MockThreads,
        sets: ClampWrites,
        refuse: Option<i32>,
    }

    impl SchedOps for MockSched {
        fn threads(&self, _now_ns: u64) -> Vec<ThreadSched> {
            self.threads.lock().unwrap().clone()
        }

        fn read(&self, tid: i32) -> Option<ThreadSched> {
            self.threads.lock().unwrap().iter().find(|t| t.tid == tid).cloned()
        }

        fn set_uclamp_min(&self, tid: i32, util_min: u32) -> Result<(), i32> {
            if let Some(e) = self.refuse {
                return Err(e);
            }
            let mut ts = self.threads.lock().unwrap();
            let t = ts.iter_mut().find(|t| t.tid == tid).ok_or(libc::ESRCH)?;
            t.util_min = util_min;
            self.sets.lock().unwrap().push((tid, util_min));
            Ok(())
        }
    }

    fn t(tid: i32, policy: u32, nice: i32, util_min: u32) -> ThreadSched {
        ThreadSched { tid, policy, nice, util_min, proc_comm: String::new(), thread_comm: String::new() }
    }

    fn tn(tid: i32, policy: u32, nice: i32, util_min: u32, proc_comm: &str, thread_comm: &str) -> ThreadSched {
        ThreadSched {
            tid,
            policy,
            nice,
            util_min,
            proc_comm: proc_comm.to_owned(),
            thread_comm: thread_comm.to_owned(),
        }
    }

    fn mock_ui(threads: Vec<ThreadSched>, refuse: Option<i32>) -> (UiClamp, MockThreads, ClampWrites) {
        let threads = Arc::new(Mutex::new(threads));
        let sets = Arc::new(Mutex::new(Vec::new()));
        let ui = UiClamp::with_ops(Box::new(MockSched { threads: threads.clone(), sets: sets.clone(), refuse }));
        (ui, threads, sets)
    }

    #[test]
    fn ui_uclamp_follows_ikernels_nice_tiers_and_never_touches_realtime() {
        assert_eq!(ui_uclamp_for(SCHED_OTHER, -8), Some(768), "backboardd, SpringBoard, display threads");
        assert_eq!(ui_uclamp_for(SCHED_OTHER, -4), Some(512), "apps");
        assert_eq!(ui_uclamp_for(SCHED_OTHER, -6), Some(512));
        assert_eq!(ui_uclamp_for(SCHED_OTHER, 0), None, "daemons");
        assert_eq!(ui_uclamp_for(SCHED_OTHER, 4), None, "posters");
        assert_eq!(ui_uclamp_for(libc::SCHED_FIFO as u32, -8), None, "iOS's realtime band is left alone");
        assert_eq!(ui_uclamp_for(libc::SCHED_RR as u32, 0), None);
        assert_eq!(ui_uclamp_for(libc::SCHED_IDLE as u32, -8), None);
        // ikernel can reach both tiers itself (RLIMIT_NICE, no CAP_SYS_NICE).
        let p = super::super::realtime::Policy::decide(false, None);
        assert!(super::super::realtime::uclamp_mirror_nice_reachable(&p, UI_NICE));
        assert!(super::super::realtime::uclamp_mirror_nice_reachable(&p, APP_NICE));
    }

    #[test]
    fn ui_clamp_bursts_set_then_restore_only_its_own_values() {
        let (ui, threads, sets) = mock_ui(
            vec![
                t(100, SCHED_OTHER, -8, 0),             // backboardd
                t(101, SCHED_OTHER, -8, 0),             // SpringBoard
                t(102, SCHED_OTHER, -4, 0),             // an app
                t(103, SCHED_OTHER, 0, 0),              // a daemon
                t(104, libc::SCHED_FIFO as u32, -8, 0), // a realtime render thread
                t(105, SCHED_OTHER, -8, 1024),          // already higher: kept
            ],
            None,
        );
        let s = ui.set(true, 10_000_000_000).unwrap();
        assert_eq!(s, UiScan { ui: 2, app: 1, readback_ok: 3, failed: 0 });
        assert_eq!(*sets.lock().unwrap(), vec![(100, 768), (101, 768), (102, 512)]);
        // Events inside the refresh interval do not rescan; a later event picks up new threads.
        assert!(ui.set(true, 10_500_000_000).is_none());
        assert!(!ui.refresh_due(10_500_000_000));
        threads.lock().unwrap().push(t(106, SCHED_OTHER, -8, 0));
        assert!(ui.refresh_due(10_000_000_000 + UI_REFRESH_NS));
        let r = ui.set(true, 10_000_000_000 + UI_REFRESH_NS).unwrap();
        assert_eq!((r.ui, r.app), (1, 0), "only the new thread");
        // Someone else changes 101 meanwhile: the release leaves it.
        threads.lock().unwrap().iter_mut().find(|t| t.tid == 101).unwrap().util_min = 900;
        ui.set(false, 16_000_000_000);
        let ts = threads.lock().unwrap().clone();
        let u = |tid| ts.iter().find(|t| t.tid == tid).unwrap().util_min;
        assert_eq!((u(100), u(101), u(102), u(103), u(104), u(105), u(106)), (0, 900, 0, 0, 0, 1024, 0));
        // Idempotent off.
        let n = sets.lock().unwrap().len();
        ui.set(false, 17_000_000_000);
        assert_eq!(sets.lock().unwrap().len(), n);
    }

    #[test]
    fn keeps_android_clamps_and_tracks_ios_qos_demotion_within_a_burst() {
        let (ui, threads, _) = mock_ui(
            vec![
                t(100, SCHED_OTHER, -8, 128),
                tn(101, SCHED_OTHER, -4, 0, "mediaserverd", "Metal-Worker"),
                t(102, SCHED_OTHER, -8, 0),
                t(103, SCHED_OTHER, -8, 256),
            ],
            None,
        );
        ui.set(true, 1);
        {
            let mut ts = threads.lock().unwrap();
            ts[0].nice = -4; // Interactive app after a display task.
            ts[1].nice = 10; // iOS switched this workqueue worker to background QoS.
            ts[2].util_min = 64; // Set since our write. Do not undo another policy.
        }
        ui.set(true, 1 + UI_REFRESH_NS);
        let levels = || threads.lock().unwrap().iter().map(|t| t.util_min).collect::<Vec<_>>();
        assert_eq!(levels(), [APP_UCLAMP, 0, 64, UI_UCLAMP]);
        ui.set(false, 2 + UI_REFRESH_NS);
        assert_eq!(levels(), [128, 0, 64, 256]);
    }

    #[test]
    fn critical_case_releases_both_floors_and_retries_a_failed_gpu_restore() {
        struct CaseTemp {
            hot: Arc<AtomicBool>,
            writes: Arc<Mutex<Vec<usize>>>,
        }
        impl Sysfs for CaseTemp {
            fn write_min_pwrlevel(&self, idx: usize) -> bool {
                let mut writes = self.writes.lock().unwrap();
                writes.push(idx);
                writes.len() != 2
            }
            fn poke_touch_wake(&self) {}
            fn thermal_sample(&self) -> ThermalSample {
                let case = if self.hot.load(Ordering::Relaxed) { 495 } else { 395 };
                ThermalSample { case_deci_c: Some(case), ..ThermalSample::default() }
            }
        }
        let writes = Arc::new(Mutex::new(Vec::new()));
        let hot = Arc::new(AtomicBool::new(false));
        let sys = CaseTemp { hot: hot.clone(), writes: writes.clone() };
        let (ui, threads, _) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0)], None);
        let boost = KgslBoost::with_sysfs(14, 0, 2500, Box::new(sys), false, Some(ui));
        let level = || threads.lock().unwrap()[0].util_min;
        let k = &boost.inner;
        k.touch_at(1, false);
        assert_eq!(level(), UI_UCLAMP);
        hot.store(true, Ordering::Relaxed);
        k.watchdog_step(2);
        assert_eq!(level(), 0);
        assert!(k.state.lock().unwrap().needs_restore);
        k.watchdog_step(3);
        assert_eq!(writes.lock().unwrap().clone(), [0, 14, 14]);
        assert!(!k.state.lock().unwrap().needs_restore);
        // A fresh burst while already critical must not re-arm CPU floors either.
        k.watchdog_step(2_500_000_001);
        k.touch_at(3_000_000_000, false);
        assert_eq!(level(), 0);
        hot.store(false, Ordering::Relaxed);
        k.watchdog_step(3_100_000_000);
        assert_eq!(level(), UI_UCLAMP);
        boost.stop();
        assert_eq!(*writes.lock().unwrap(), [0, 14, 14, 0, 14]);
        assert_eq!(level(), 0);
    }

    #[test]
    fn global_gpu_activity_cannot_hold_idle_ios_or_rearm_on_aod_clock_ticks() {
        struct Busy;
        impl Sysfs for Busy {
            fn write_min_pwrlevel(&self, _idx: usize) -> bool {
                true
            }
            fn poke_touch_wake(&self) {}
            fn gpu_busy_pct(&self) -> Option<u32> {
                Some(99)
            }
        }
        let (ui, _, clamps) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0)], None);
        let boost = KgslBoost::with_sysfs(13, 0, 1200, Box::new(Busy), false, Some(ui));
        let k = &boost.inner;
        k.on_frame_at(1);
        // Let a saturated poster finish. Another extension requires new guest activity.
        assert!(k.watchdog_step(1_200_000_001).unwrap().is_some());
        assert_eq!(k.watchdog_step(2_400_000_001), Some(None));
        k.display_power_at(3_000_000_000, PowerMode::Aod);
        k.on_frame_at(4_000_000_000);
        k.on_frame_at(5_000_000_000);
        assert_eq!(k.watchdog_step(5_010_000_000), Some(None));
        assert_eq!(*clamps.lock().unwrap(), [(100, UI_UCLAMP), (100, 0)]);
        // IDPW On is an immediate wake. Switching back to AOD keeps only its animation hold.
        k.display_power_at(6_000_000_000, PowerMode::On);
        k.display_power_at(6_100_000_000, PowerMode::Aod);
        assert_eq!(k.watchdog_step(7_200_000_000), Some(None));
        assert_eq!(clamps.lock().unwrap().len(), 4);
    }

    #[test]
    fn no_repeated_ui_walk_when_legacy_kernel_rejects_utilization_fields() {
        let (ui, _, sets) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0), t(101, SCHED_OTHER, -4, 0)], Some(libc::E2BIG));
        ui.set(true, 1);
        let attempts = sets.lock().unwrap().len();
        assert!(ui.set(true, 2 * UI_REFRESH_NS).is_none());
        assert_eq!(sets.lock().unwrap().len(), attempts);
        let (transient, _, _) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0)], Some(libc::ESRCH));
        transient.set(true, 1);
        assert!(transient.set(true, 2 * UI_REFRESH_NS).is_some());
    }

    #[test]
    fn ui_clamp_turns_itself_off_on_eperm() {
        let (ui, threads, _) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0)], Some(libc::EPERM));
        ui.set(true, 1);
        assert!(ui.set(true, 5_000_000_000).is_none(), "disabled for the session");
        assert_eq!(threads.lock().unwrap()[0].util_min, 0);
    }

    #[test]
    fn floor_changes_do_not_wait_for_the_thread_walk_or_unclamp() {
        struct OrderedSysfs(MockThreads);
        impl Sysfs for OrderedSysfs {
            fn poke_touch_wake(&self) {}
            fn write_min_pwrlevel(&self, idx: usize) -> bool {
                let clamp = self.0.lock().unwrap()[0].util_min;
                assert_eq!((idx, clamp), if idx == 0 { (0, 0) } else { (13, UI_UCLAMP) });
                true
            }
        }
        let (ui, threads, sets) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0)], None);
        let boost = KgslBoost::with_sysfs(13, 0, 1200, Box::new(OrderedSysfs(threads)), false, Some(ui));
        boost.inner.power_key_at(1_000_000_000, false);
        assert_eq!(boost.inner.watchdog_step(2_200_000_000), Some(None));
        assert_eq!(*sets.lock().unwrap(), [(100, UI_UCLAMP), (100, 0)]);
    }

    #[test]
    fn ui_clamp_follows_the_gpu_floor_display_power_and_stop() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wakes = Arc::new(AtomicU64::new(0));
        let (ui, threads, _) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0), t(102, SCHED_OTHER, -4, 0)], None);
        let boost =
            KgslBoost::with_sysfs(13, 1, 2500, Box::new(MockSysfs { writes: writes.clone(), wakes }), false, Some(ui));
        let u = |tid: i32| threads.lock().unwrap().iter().find(|t| t.tid == tid).unwrap().util_min;
        boost.inner.touch_at(10_000_000_000, false);
        assert_eq!((u(100), u(102)), (768, 512));
        boost.on_display_power(PowerMode::Off);
        assert_eq!((u(100), u(102)), (0, 0), "display off: back to 0");
        boost.on_display_power(PowerMode::On);
        boost.inner.touch_at(20_000_000_000, false);
        assert_eq!(u(100), 768);
        boost.stop();
        assert_eq!(u(100), 0, "stop: back to 0");
        assert_eq!(*writes.lock().unwrap(), vec![1, 13, 1, 13]);
    }

    #[test]
    fn slow_saturated_animation_keeps_the_floor_and_busy_gpu_extends_the_hold() {
        struct BusySysfs {
            writes: Arc<Mutex<Vec<usize>>>,
            busy: Arc<AtomicU64>,
        }
        impl Sysfs for BusySysfs {
            fn write_min_pwrlevel(&self, idx: usize) -> bool {
                self.writes.lock().unwrap().push(idx);
                true
            }
            fn poke_touch_wake(&self) {}
            fn gpu_busy_pct(&self) -> Option<u32> {
                Some(self.busy.load(Ordering::Relaxed) as u32)
            }
        }
        let writes = Arc::new(Mutex::new(Vec::new()));
        let busy = Arc::new(AtomicU64::new(0));
        let boost = KgslBoost::with_sysfs(
            13,
            1,
            2500,
            Box::new(BusySysfs { writes: writes.clone(), busy: busy.clone() }),
            false,
            None,
        );
        // Slow flips keep the hold for a recent touch even before the GPU reports busy.
        boost.inner.touch_at(950_000_000, false);
        boost.inner.on_frame_at(1_000_000_000);
        boost.inner.on_frame_at(1_150_000_000);
        assert_eq!(*writes.lock().unwrap(), vec![1]);
        // At the hold's end the GPU is still 40 % busy (at 903 MHz): the floor stays another hold.
        busy.store(40, Ordering::Relaxed);
        let w = boost.inner.watchdog_step(3_700_000_000).unwrap();
        assert!(w.is_some(), "extended");
        assert_eq!(*writes.lock().unwrap(), vec![1]);
        assert_eq!(boost.inner.state.lock().unwrap().busy_extensions, 1);
        // Idle GPU at the next end: back to One UI's level.
        busy.store(3, Ordering::Relaxed);
        assert!(boost.inner.watchdog_step(6_300_000_000).unwrap().is_none());
        assert_eq!(*writes.lock().unwrap(), vec![1, 13]);
        // Frames 300 ms apart (a caret) stay idle.
        boost.inner.on_frame_at(10_000_000_000);
        boost.inner.on_frame_at(10_300_000_000);
        assert_eq!(*writes.lock().unwrap(), vec![1, 13]);
    }

    #[test]
    fn kgsl_failed_write_does_not_spin_the_watchdog() {
        struct FailSysfs;
        impl Sysfs for FailSysfs {
            fn write_min_pwrlevel(&self, _idx: usize) -> bool {
                false
            }
            fn poke_touch_wake(&self) {}
        }
        let boost = KgslBoost::with_sysfs(13, 1, 2500, Box::new(FailSysfs), false, None);
        boost.inner.touch_at(1_000_000_000, false);
        let st = boost.inner.state.lock().unwrap();
        assert_eq!((st.want_active && st.showing()), st.active, "the watchdog's wake condition settles");
    }

    #[test]
    fn proc_parsing_finds_only_xnuhosts_descendants_and_busy_percent() {
        assert_eq!(parse_stat_ppid("1234 (backboardd) S 1200 1234 1234 0 -1"), Some(1200));
        assert_eq!(parse_stat_ppid("77 (a (weird) name) R 5 77"), Some(5));
        assert_eq!(parse_stat_ppid("garbage"), None);
        // xnuhost 10 -> ikernel 11 -> backboardd 12, SpringBoard 13 -> app 14; gpuhost 15; One UI's 20 under 1.
        let procs = [(10, 1), (11, 10), (12, 11), (13, 11), (14, 13), (15, 10), (20, 1), (1, 0)];
        let mut d = descendants(10, &procs);
        d.sort_unstable();
        assert_eq!(d, vec![11, 12, 13, 14, 15]);
        assert_eq!(parse_busy_pct("37 %\n"), Some(37));
        assert_eq!(parse_busy_pct("5"), Some(5));
        assert_eq!(parse_busy_pct("x"), None);
        assert_eq!(parse_busy_pct("140"), None);
        assert_eq!(
            parse_stat_comm_ppid("19458 (MercuryPosterEx) R 1200 19458"),
            Some(("MercuryPosterEx".to_owned(), 1200))
        );
    }

    #[test]
    fn burst_scan_skips_only_redundant_task_name_reads() {
        assert!(!needs_thread_comm(SCHED_OTHER, 8, "searchd"));
        assert!(!needs_thread_comm(SCHED_OTHER, UI_NICE, "ikernel-gpuhost"));
        assert!(needs_thread_comm(SCHED_OTHER, 4, "MercuryPosterEx"));
        assert!(needs_thread_comm(SCHED_OTHER, 0, "searchd"));
        assert!(needs_thread_comm(SCHED_OTHER, 4, "ikernel-gpuhost"));
        for policy in [SCHED_OTHER, libc::SCHED_FIFO as u32] {
            for nice in -20..=19 {
                for proc in ["SpringBoard", "ikernel-gpuhost", "MercuryPosterEx", "PosterBoard", "searchd"] {
                    let old_read =
                        policy == SCHED_OTHER && (proc == "ikernel-gpuhost" || ui_uclamp_for(policy, nice).is_none());
                    for thread in ["m2v-submit", "reims-vgpu.grap", "Metal-CommandQ", "worker"] {
                        let tier = |read| ui_uclamp_for_thread(policy, nice, proc, if read { thread } else { "" });
                        assert_eq!(tier(needs_thread_comm(policy, nice, proc)), tier(old_read));
                    }
                }
            }
        }
    }

    #[test]
    fn ui_uclamp_boosts_mercury_poster_gpuhost_metal_and_commcenter_strictly_sched_other() {
        let (ui, threads, sets) = mock_ui(
            vec![
                tn(200, SCHED_OTHER, -8, 0, "backboardd", "backboardd"),
                tn(201, SCHED_OTHER, -6, 0, "SpringBoard", "SpringBoard"),
                tn(217, SCHED_OTHER, 0, 0, "SpringBoard", "sb-bg-worker"),
                tn(202, SCHED_OTHER, 4, 0, "MercuryPosterEx", "MercuryPosterEx"),
                tn(203, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "ikernel-gpuhost"),
                tn(204, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "m2v-submit-0"),
                tn(205, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "reims-vgpu.wind"),
                tn(206, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "reims-vgpu.grap"),
                tn(207, SCHED_OTHER, 0, 0, "CommCenter", "CommCenter"),
                tn(208, SCHED_OTHER, 0, 0, "SomeDaemon", "Metal-CommandQ"),
                tn(209, SCHED_OTHER, 0, 0, "launchd", "launchd"),
                tn(210, libc::SCHED_FIFO as u32, -8, 0, "backboardd", "CARenderServer"),
                tn(211, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "rgfx-q-ui"),
                tn(212, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "rgfx-lane-ui"),
                tn(213, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "rgfx-ctrl"),
                tn(214, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "rgfx-vbl"),
                tn(215, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "rgfx-q-bg"),
                tn(216, SCHED_OTHER, 0, 0, "ikernel-gpuhost", "rgfx-lane-bg"),
            ],
            None,
        );
        let scan = ui.set(true, 10_000_000_000).unwrap();
        assert_eq!(scan, UiScan { ui: 8, app: 4, readback_ok: 12, failed: 0 });
        assert_eq!(
            *sets.lock().unwrap(),
            vec![
                (200, UI_UCLAMP),
                (201, UI_UCLAMP),
                (202, APP_UCLAMP),
                (203, APP_UCLAMP),
                (204, UI_UCLAMP),
                (205, UI_UCLAMP),
                (207, APP_UCLAMP),
                (208, APP_UCLAMP),
                (211, UI_UCLAMP),
                (212, UI_UCLAMP),
                (213, UI_UCLAMP),
                (214, UI_UCLAMP),
            ]
        );
        // Background shader compiler (206), launchd (209), SCHED_FIFO (210), and background queue workers (215, 216) stay untouched.
        let u = |tid: i32| threads.lock().unwrap().iter().find(|t| t.tid == tid).unwrap().util_min;
        assert_eq!((u(206), u(209), u(210), u(215), u(216)), (0, 0, 0, 0, 0));
        // Release restores all boosted threads cleanly to 0.
        ui.set(false, 12_000_000_000);
        for tid in [200, 201, 202, 203, 204, 205, 207, 208, 211, 212, 213, 214] {
            assert_eq!(u(tid), 0, "tid {tid} restored to 0");
        }
    }

    #[test]
    fn slow_first_frame_with_busy_gpu_boosts_then_low_load_twenty_hz_releases_hold() {
        struct BusySysfs {
            writes: Arc<Mutex<Vec<usize>>>,
            busy: Arc<AtomicU64>,
        }
        impl Sysfs for BusySysfs {
            fn write_min_pwrlevel(&self, idx: usize) -> bool {
                self.writes.lock().unwrap().push(idx);
                true
            }
            fn poke_touch_wake(&self) {}
            fn gpu_busy_pct(&self) -> Option<u32> {
                Some(self.busy.load(Ordering::Relaxed) as u32)
            }
        }
        let writes = Arc::new(Mutex::new(Vec::new()));
        let busy = Arc::new(AtomicU64::new(80));
        let (ui, _, clamps) = mock_ui(vec![t(100, SCHED_OTHER, -8, 0)], None);
        let boost = KgslBoost::with_sysfs(
            13,
            1,
            1200,
            Box::new(BusySysfs { writes: writes.clone(), busy: busy.clone() }),
            false,
            Some(ui),
        );
        // Very first Lock Screen Liquid Glass frame while GPU is saturated at 231 MHz (80% busy) boosts immediately!
        boost.inner.on_frame_at(1_000_000_000);
        assert_eq!(*writes.lock().unwrap(), vec![1]);

        // A saturated scene can keep the hold even when fresh flips are slow.
        busy.store(u64::from(BUSY_KEEP_PCT), Ordering::Relaxed);
        assert!(boost.inner.watchdog_step(2_300_000_000).unwrap().is_some());
        assert_eq!(*writes.lock().unwrap(), vec![1]);

        // Boot #21 produced a flip every 50 ms with very little actual GPU work.
        busy.store(3, Ordering::Relaxed);
        for tick in 0..24 {
            boost.inner.on_frame_at(2_320_000_000 + tick * 50_000_000);
        }
        assert!(boost.inner.watchdog_step(3_500_000_000).unwrap().is_none());
        assert_eq!(*writes.lock().unwrap(), vec![1, 13]);
        assert_eq!(*clamps.lock().unwrap(), vec![(100, UI_UCLAMP), (100, 0)]);
        boost.inner.on_frame_at(3_520_000_000);
        assert_eq!(*writes.lock().unwrap(), vec![1, 13]);

        // A return to fast flips boosts immediately even without touching the display.
        boost.inner.on_frame_at(3_528_000_000);
        assert_eq!(*writes.lock().unwrap(), vec![1, 13, 1]);

        busy.store(14, Ordering::Relaxed);
        for tick in 1..=420 {
            boost.inner.on_frame_at(3_528_000_000 + tick * 8_333_333);
        }
        assert!(boost.inner.watchdog_step(7_028_000_000).unwrap().is_none());
        assert_eq!(*writes.lock().unwrap(), vec![1, 13, 1, 13]);
        busy.store(45, Ordering::Relaxed);
        boost.inner.on_frame_at(7_036_000_000);
        assert_eq!(writes.lock().unwrap().len(), 4);
        boost.inner.touch_at(7_037_000_000, false);
        assert_eq!(*writes.lock().unwrap(), vec![1, 13, 1, 13, 1]);
    }

    #[test]
    fn thermal_step_down_and_kgsl_thermal_pwrlevel_are_respected_with_hysteresis() {
        struct ThermalMockSysfs {
            writes: Arc<Mutex<Vec<usize>>>,
            busy: Arc<AtomicU64>,
            thermal: Arc<Mutex<ThermalSample>>,
        }
        impl Sysfs for ThermalMockSysfs {
            fn write_min_pwrlevel(&self, idx: usize) -> bool {
                self.writes.lock().unwrap().push(idx);
                true
            }
            fn poke_touch_wake(&self) {}
            fn gpu_busy_pct(&self) -> Option<u32> {
                Some(self.busy.load(Ordering::Relaxed) as u32)
            }
            fn thermal_sample(&self) -> ThermalSample {
                *self.thermal.lock().unwrap()
            }
        }
        let s24_freqs = [
            1_000_000_000,
            903_000_000,
            850_000_000,
            770_000_000,
            710_000_000,
            680_000_000,
            650_000_000,
            629_000_000,
            550_000_000,
            490_000_000,
            420_000_000,
            342_000_000,
            290_000_000,
            231_000_000,
        ];
        let profile = FloorProfile::from_freqs(&s24_freqs, 13, 0);
        assert_eq!((profile.boost_idx, profile.warm_idx, profile.hot_idx, profile.orig_idx), (0, 3, 8, 13));

        let writes = Arc::new(Mutex::new(Vec::new()));
        let busy = Arc::new(AtomicU64::new(40));
        let thermal = Arc::new(Mutex::new(ThermalSample {
            kgsl_thermal_pwrlevel: Some(0),
            case_deci_c: Some(360),
            batt_deci_c: Some(320),
        }));
        let boost = KgslBoost::with_floors(
            profile,
            1000,
            Box::new(ThermalMockSysfs { writes: writes.clone(), busy: busy.clone(), thermal: thermal.clone() }),
            false,
            None,
        );

        // Cool: full peak floor idx 0 (1000 MHz).
        boost.inner.touch_at(1_000_000_000, false);
        assert_eq!(*writes.lock().unwrap(), vec![0]);

        // Case warms to 43.5 C: hold extends (busy 40%) and steps smoothly to warm idx 3 (770 MHz).
        thermal.lock().unwrap().case_deci_c = Some(435);
        assert!(boost.inner.watchdog_step(2_100_000_000).unwrap().is_some());
        assert_eq!(*writes.lock().unwrap(), vec![0, 3]);

        // Hysteresis: case dips to 42.0 C (only 1 C below 43.0 C): holds warm idx 3 without bouncing.
        boost.inner.on_frame_at(3_150_000_000);
        thermal.lock().unwrap().case_deci_c = Some(420);
        assert!(boost.inner.watchdog_step(3_200_000_000).unwrap().is_some());
        assert_eq!(*writes.lock().unwrap(), vec![0, 3]);

        // Kernel thermal_pwrlevel caps at idx 7: floor clamps down to idx 7 immediately.
        boost.inner.on_frame_at(4_250_000_000);
        thermal.lock().unwrap().kgsl_thermal_pwrlevel = Some(7);
        assert!(boost.inner.watchdog_step(4_300_000_000).unwrap().is_some());
        assert_eq!(*writes.lock().unwrap(), vec![0, 3, 7]);

        // Critical case 49.5 C: releases floor completely back to orig idx 13.
        boost.inner.on_frame_at(5_350_000_000);
        thermal.lock().unwrap().kgsl_thermal_pwrlevel = Some(0);
        thermal.lock().unwrap().case_deci_c = Some(495);
        assert!(boost.inner.watchdog_step(5_400_000_000).unwrap().is_some());
        assert_eq!(*writes.lock().unwrap(), vec![0, 3, 7, 13]);

        // Cools below 41.0 C: recovers smoothly to full idx 0, then stop() restores idx 13.
        boost.inner.on_frame_at(6_450_000_000);
        thermal.lock().unwrap().case_deci_c = Some(390);
        assert!(boost.inner.watchdog_step(6_500_000_000).unwrap().is_some());
        assert_eq!(*writes.lock().unwrap(), vec![0, 3, 7, 13, 0]);
        boost.stop();
        assert_eq!(*writes.lock().unwrap(), vec![0, 3, 7, 13, 0, 13]);
    }

    #[test]
    fn async_watchdog_busy_probe_and_display_wake_restore_cleanly_on_drop() {
        struct ProbeSysfs {
            writes: Arc<(Mutex<Vec<usize>>, Condvar)>,
            busy: Arc<AtomicU64>,
        }
        impl Sysfs for ProbeSysfs {
            fn write_min_pwrlevel(&self, idx: usize) -> bool {
                let mut w = self.writes.0.lock().unwrap();
                w.push(idx);
                self.writes.1.notify_all();
                true
            }
            fn poke_touch_wake(&self) {}
            fn gpu_busy_pct(&self) -> Option<u32> {
                Some(self.busy.load(Ordering::Relaxed) as u32)
            }
        }
        let writes = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
        let busy = Arc::new(AtomicU64::new(65));
        {
            let boost = KgslBoost::with_sysfs(
                13,
                1,
                2500,
                Box::new(ProbeSysfs { writes: writes.clone(), busy: busy.clone() }),
                true,
                None,
            );
            // Single first frame on a busy GPU (65%): async watchdog probes off hot path and boosts to idx 1.
            boost.on_frame();
            {
                let w = writes.0.lock().unwrap();
                let (w, _) = writes.1.wait_timeout_while(w, Duration::from_secs(2), |v| v.is_empty()).unwrap();
                assert_eq!(*w, vec![1]);
            }
            // Display off restores idx 13; display wake (Off -> On) pre-boosts idx 1 immediately.
            boost.on_display_power(PowerMode::Off);
            {
                let w = writes.0.lock().unwrap();
                let (w, _) = writes.1.wait_timeout_while(w, Duration::from_secs(2), |v| v.len() < 2).unwrap();
                assert_eq!(*w, vec![1, 13]);
            }
            boost.on_display_power(PowerMode::On);
            {
                let w = writes.0.lock().unwrap();
                let (w, _) = writes.1.wait_timeout_while(w, Duration::from_secs(2), |v| v.len() < 3).unwrap();
                assert_eq!(*w, vec![1, 13, 1]);
            }
            // Drop must restore One UI's original min_pwrlevel (13) cleanly.
        }
        assert_eq!(*writes.0.lock().unwrap(), vec![1, 13, 1, 13]);
    }

    #[test]
    fn enclosure_sample_falls_back_to_treble_zones_and_power_supply() {
        let dir = std::env::temp_dir().join(format!("oneios-kgsl-treble-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tz = dir.join("sys/class/thermal/thermal_zone0");
        let bat = dir.join("sys/class/power_supply/mtk-gauge");
        std::fs::create_dir_all(&tz).unwrap();
        std::fs::create_dir_all(&bat).unwrap();
        std::fs::write(tz.join("type"), "virtual-skin\n").unwrap();
        std::fs::write(tz.join("temp"), "43500\n").unwrap();
        std::fs::write(bat.join("type"), "Battery\n").unwrap();
        std::fs::write(bat.join("capacity"), "70\n").unwrap();
        std::fs::write(bat.join("temp"), "365\n").unwrap();

        let root = dir.display().to_string();
        let treble = onebridges::thermal::TrebleZones::find(&root);
        let sample = enclosure_sample_in(&root, treble.as_ref());
        assert_eq!(sample.case_deci_c, Some(435));
        assert_eq!(sample.batt_deci_c, Some(365));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
