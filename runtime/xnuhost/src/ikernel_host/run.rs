// SPDX-License-Identifier: MIT
//! The session of `xnuhost --mode ikernel` (engine=ikernel), from the finished config to the exit code.
//!
//! 1. What iOS gets: every online CPU (this process's affinity widened to all of them before any thread or child
//!    exists, so ikernel and every iOS process inherit it), no RAM block, no lock, no prefault, no CPU or GPU cap of
//!    ours (options.rs `Resources`, the `ikernel: cpus=...` line), and the realtime policy (realtime.rs, its line).
//! 2. xnuhost becomes the child subreaper and takes the stop signals and SIGCHLD on a signalfd, before any thread.
//! 3. The panel by DRM takeover (display::init), at its own mode.
//! 4. The GPU host when one is set (it says `gpu-host: listening on ...` before ikernel may connect), then ikernel
//!    with the command line of options.rs. Each child's output goes to xnuhost.log on its own thread (childlog.rs).
//! 5. The main thread is the return guard: SCHED_FIFO 50 when the realtime band is granted, blocked in one poll on
//!    the signalfd and the graceful timer (supervisor::wait).
//! 6. The end, always: every descendant killed and reaped, the panel given back, the exit code (supervisor.rs).

use std::path::Path;
use std::sync::Arc;

use onebridges::hw::host_device::host_read;
use xh_core::{loge, logi};

use super::bridge::{Bridge, Paths, ReturnHook, TorchMode};
use super::childlog::{self, Event};
use super::control_link::{self, ControlLink, Display as ControlDisplay, Reports as ControlReports};
use super::options::{self, Panel, RefreshSource, Resources, Settings};
use super::realtime::{self, Policy, Throttle};
use super::supervisor::{self, End};
use crate::config::{Config, Encoder10, SessionMode};
use crate::display;
use crate::session::EXIT_SETUP;

/// How long the GPU host may take to listen before setup fails (ms).
pub const GPU_HOST_START_MS: u64 = 15_000;
/// The scanout link's socket (abstract namespace): xnuhost listens, the GPU host connects (PROTOCOL.md).
pub const SCANOUT_SOCKET: &str = "@oneios-scanout";

// Android libc already returns a usize; Linux libc exposes a C int.
#[cfg(target_os = "android")]
const CPU_SET_LIMIT: usize = libc::CPU_SETSIZE;
#[cfg(not(target_os = "android"))]
const CPU_SET_LIMIT: usize = libc::CPU_SETSIZE as usize;

/// The CPUs a `/sys/devices/system/cpu/online` list names ("0-7", "0,2-3").
pub fn parse_cpu_list(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in text.trim().split(',').filter(|p| !p.is_empty()) {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (Ok(a), Ok(b)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) else { continue };
        if a <= b && b < CPU_SET_LIMIT {
            out.extend(a..=b);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Every online CPU, and this thread's affinity (inherited by every thread and child made after) widened to all of
/// them: a launcher's narrower mask never reaches iOS. The cgroup's cpuset still bounds it (xnuhost never leaves its
/// cgroup). Returns the CPUs.
pub fn claim_all_cpus() -> Vec<usize> {
    let cpus =
        std::fs::read_to_string("/sys/devices/system/cpu/online").map(|t| parse_cpu_list(&t)).unwrap_or_default();
    let cpus = if cpus.is_empty() {
        (0..std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)).collect()
    } else {
        cpus
    };
    // SAFETY: a local cpu_set_t filled with CPU_SET, then sched_setaffinity of this thread.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        for &c in &cpus {
            libc::CPU_SET(c, &mut set);
        }
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
            loge!("ikernel: the affinity to every CPU: {}", std::io::Error::last_os_error());
        }
    }
    cpus
}

/// The GPU host's command line: Vulkan for iOS on `GPU_SOCKET`, its frames to xnuhost's scanout link at the panel's
/// mode (runtime/ikernel-gpuhost/PROTOCOL.md), plus `--driver DIR` when a custom Vulkan driver (Mesa Turnip) is
/// staged or configured. Frame hints are on by default on every phone; `ikernel-features=-frame-hint` passes
/// `--no-frame-hint`.
///
/// `panel` is the guest's display. With `turn` (90 or 270 degrees clockwise) the GPU host draws it turned into a window
/// of the panel's own KMS mode, whose sides are the other way round.
pub fn gpu_host_argv(
    path: &str,
    panel: Panel,
    turn: u32,
    driver: Option<&str>,
    frame_hint: bool,
    adapt: bool,
) -> Vec<String> {
    let mut argv = vec![
        path.to_owned(),
        "--scanout".into(),
        SCANOUT_SOCKET.into(),
        "--mode".into(),
        format!("{}x{}", panel.width, panel.height),
    ];
    if !frame_hint {
        argv.push("--no-frame-hint".into());
    }
    if turn != 0 {
        argv.push("--scanout-turn".into());
        argv.push(turn.to_string());
    }
    if let Some(dir) = driver.filter(|d| !d.is_empty()) {
        argv.push("--driver".into());
        argv.push(dir.to_owned());
    }
    if adapt {
        argv.push("--adapt".into());
    }
    argv.push(options::GPU_SOCKET.into());
    argv
}

/// The display iOS gets on a panel of KMS mode `mode`, and the clockwise turn its picture takes there. Touch, the pen and
/// every report use the turned size: the digitizers already follow the upright phone.
fn guest_panel(mode: Panel, rotate: crate::config::PanelRotate) -> (Panel, u32) {
    match rotate.turn(mode.width, mode.height) {
        0 => (mode, 0),
        turn => (Panel { width: mode.height, height: mode.width, hz: mode.hz }, turn),
    }
}

/// Default `TU_DEBUG` for staged Mesa Turnip (`ikernel-gpu-driver`) on Adreno 750, matching hosted
/// `userland/metal/rt/RtSwitches.inc` (disables concurrent binning while letting Turnip select GMEM/sysmem).
pub const DEFAULT_TURNIP_TU_DEBUG: &str = "nocb";

fn set_env_var(out: &mut Vec<String>, key: &str, value: &str) {
    let prefix = format!("{key}=");
    out.retain(|e| !e.starts_with(&prefix));
    out.push(format!("{prefix}{value}"));
}

// Android's inherited shell home may disappear behind the session's /data bind.
// Reims uses HOME/.cache. Android Mesa defaults its own cache off because EGL normally
// supplies a blob cache. Native Vulkan has no EGL layer to do that work.
fn gpu_cache_env(env: &mut Vec<String>, data: &str, usable: impl Fn(&str) -> bool) {
    if !data.starts_with('/') || data == "/" {
        return;
    }
    if !env.iter().any(|e| e.starts_with("MESA_SHADER_CACHE_DISABLE=")) {
        env.push("MESA_SHADER_CACHE_DISABLE=false".into());
    }
    if !env.iter().any(|e| e.starts_with("MESA_SHADER_CACHE_DIR=") || e.starts_with("MESA_GLSL_CACHE_DIR=")) {
        env.push(format!("MESA_SHADER_CACHE_DIR={}/.cache", data.trim_end_matches('/')));
    }
    if env
        .iter()
        .filter_map(|e| e.strip_prefix("HOME="))
        .any(|home| home.starts_with('/') && home != "/" && usable(home))
    {
        return;
    }
    set_env_var(env, "HOME", data);
    if !env.iter().any(|e| e.starts_with("XDG_CACHE_HOME=")) {
        env.push(format!("XDG_CACHE_HOME={}/.cache", data.trim_end_matches('/')));
    }
}

/// Child environment for `ikernel-gpuhost`:
/// - prepends `<runtime>/lib` (and `<runtime>/lib/ikernel-gpu` when present) to `LD_LIBRARY_PATH` so
///   `libreims_vgpu.so` resolves to the staged patched library before any system path;
/// - sets `TU_DEBUG=nocb` (hosted S24 Ultra Turnip default) when `custom_driver` (`ikernel-gpu-driver`) is active
///   and the caller did not already specify `TU_DEBUG`.
pub fn gpu_host_env(
    base_env: &[String],
    runtime: &str,
    custom_driver: bool,
    has_dir: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    gpu_host_env_for_settings(base_env, runtime, custom_driver, &Settings::default(), has_dir)
}

/// Child environment for `ikernel-gpuhost` including 120 FPS rollback switches from `Settings`.
pub fn gpu_host_env_for_settings(
    base_env: &[String],
    runtime: &str,
    custom_driver: bool,
    settings: &Settings,
    has_dir: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let rt = runtime.trim_end_matches('/');
    let mut prefixes = Vec::new();
    if !rt.is_empty() {
        prefixes.push(format!("{rt}/lib"));
        let gpu_lib = format!("{rt}/lib/ikernel-gpu");
        if has_dir(&gpu_lib) {
            prefixes.push(gpu_lib);
        }
    }
    let has_tu_debug = base_env.iter().any(|e| e.starts_with("TU_DEBUG="));
    let add_tu_debug = custom_driver && !has_tu_debug;
    let mut out = Vec::with_capacity(base_env.len() + 5);
    let mut existing = Vec::new();
    for entry in base_env {
        if !prefixes.is_empty() {
            if let Some(val) = entry.strip_prefix("LD_LIBRARY_PATH=") {
                existing.extend(val.split(':').filter(|p| !p.is_empty()));
                continue;
            }
        }
        out.push(entry.clone());
    }
    if !prefixes.is_empty() {
        let mut combined: Vec<String> = Vec::with_capacity(prefixes.len() + existing.len());
        for dir in prefixes {
            if !combined.iter().any(|d| d == &dir) {
                combined.push(dir);
            }
        }
        for dir in existing {
            if !combined.iter().any(|d| d == dir) {
                combined.push(dir.to_owned());
            }
        }
        out.push(format!("LD_LIBRARY_PATH={}", combined.join(":")));
    }
    if add_tu_debug {
        out.push(format!("TU_DEBUG={DEFAULT_TURNIP_TU_DEBUG}"));
    }
    if settings.refresh_source == RefreshSource::Legacy {
        set_env_var(&mut out, "IKERNEL_REFRESH_LEGACY", "1");
    }
    if !settings.gpu_deadline_submit {
        set_env_var(&mut out, "IKERNEL_GPU_DEADLINE_SUBMIT", "0");
    }
    if !settings.scanout_ubwc {
        set_env_var(&mut out, "IKERNEL_SCANOUT_UBWC", "0");
    }
    out
}

// Direct Treble scanout has the same unfenced producer as the S24 Ultra.
// Let the worker drain one pending surface before BackBoard renders another.
fn swap_pacing_env(env: &mut Vec<String>, settings: &Settings, s24_ultra: bool, standalone: bool) {
    if !(s24_ultra || standalone) || settings.gpu_host().is_none() || settings.gpu_driver().is_none() {
        env.retain(|e| !e.starts_with("IKERNEL_SWAP_PACING="));
    } else if settings.was_set("ikernel-swap-pacing") || !env.iter().any(|e| e.starts_with("IKERNEL_SWAP_PACING=")) {
        set_env_var(env, "IKERNEL_SWAP_PACING", if settings.swap_pacing { "1" } else { "0" });
    }
}

/// The GPU host's half of `queued-present`: the window's copy runs behind its writers on the GPU's queue instead of
/// waiting for them to finish. An inherited value stays.
fn queue_display_env(env: &mut Vec<String>, settings: &Settings) {
    if !env.iter().any(|e| e.starts_with("IKERNEL_QUEUE_DISPLAY=")) {
        let on = settings.feature_on("queued-present");
        env.push(format!("IKERNEL_QUEUE_DISPLAY={}", u8::from(on)));
    }
}

/// What ikernel took over from iDroid is on, on every phone; `ikernel-features=-NAME` is the way to switch one off.
fn features_env(env: &mut Vec<String>, settings: &Settings) {
    if settings.features.is_empty() {
        env.retain(|e| !e.starts_with("IKERNEL_FEATURES="));
    } else {
        set_env_var(env, "IKERNEL_FEATURES", &settings.features);
    }
}

/// Child environment for `ikernel` including `IDROID_RESOLV_CONF` and 120 FPS rollback switches from `Settings`.
pub fn ikernel_env(
    base_env: &[String],
    settings: &Settings,
    resolv_conf: Option<&str>,
    return_reserve: u64,
) -> Vec<String> {
    let mut out = base_env.to_vec();
    // Guest memory queries must leave the configured One UI return headroom intact.
    set_env_var(&mut out, "ONEIOS_RETURN_RESERVE_BYTES", &return_reserve.to_string());
    if let Some(resolv) = resolv_conf
        .filter(|_| !base_env.iter().any(|v| v.strip_prefix("IDROID_RESOLV_CONF=").is_some_and(|p| !p.is_empty())))
    {
        set_env_var(&mut out, "IDROID_RESOLV_CONF", resolv);
    }
    if !settings.vsync {
        set_env_var(&mut out, "IKERNEL_VSYNC", "0");
    }
    if !settings.swap_release {
        set_env_var(&mut out, "IKERNEL_SWAP_RELEASE", "0");
    }
    if settings.jailbreak {
        set_env_var(&mut out, "ONEIOS_IKERNEL_JAILBREAK", "1");
    } else if settings.was_set("ikernel-jailbreak") {
        set_env_var(&mut out, "ONEIOS_IKERNEL_JAILBREAK", "0");
    }
    if settings.jailbreak && settings.tweaks {
        set_env_var(&mut out, "ONEIOS_IKERNEL_TWEAKS", "1");
    } else if settings.was_set("ikernel-tweaks") || !settings.jailbreak {
        set_env_var(&mut out, "ONEIOS_IKERNEL_TWEAKS", "0");
    }
    if settings.carplay {
        set_env_var(&mut out, "ONEIOS_IKERNEL_CARPLAY", "1");
        set_env_var(&mut out, "ONEIOS_CARPLAY_SOCKET", &settings.carplay_socket());
        set_env_var(&mut out, "ONEIOS_AVC_SOCKET", &settings.avc_socket());
        if !settings.carplay_display_uuid.is_empty() {
            set_env_var(&mut out, "ONEIOS_CARPLAY_DISPLAY_UUID", &settings.carplay_display_uuid);
        }
    }
    out
}

fn env() -> Vec<String> {
    std::env::vars_os().filter_map(|(k, v)| Some(format!("{}={}", k.to_str()?, v.to_str()?))).collect()
}

fn baseband_enabled(config: &Config, env_requested: bool) -> bool {
    config.session_mode == crate::config::SessionMode::Takeover
        && config.native_cellular != Some(false)
        && (config.native_cellular_request() == Some(true) || env_requested)
}

fn s25_pdn_allowed(profile: &str, facts: &onebridges::hw::HostFacts, enabled: bool, simulated: bool) -> bool {
    enabled && !simulated && profile == "galaxy-s25-ultra" && crate::session::native_cellular_host(profile, facts)
}

fn sensor_hub_options(config: &Config) -> Option<onebridges::sensors::Options> {
    let enabled = |key| {
        config
            .boot_args
            .split_ascii_whitespace()
            .filter_map(|arg| arg.split_once('='))
            .rfind(|&(k, _)| k == key)
            .is_some_and(|(_, value)| value == "1")
    };
    (config.sensors != crate::config::Sensors::Off).then(|| onebridges::sensors::Options {
        hz: config.sensors_hz,
        light_index: config.sensors_light.map(|index| index as usize),
        coalesce_motion: config.coalesce_motion(),
        mag_cal: true,
        pressure: enabled("oneios-baro"),
        proximity: enabled("oneios-prox"),
        ..onebridges::sensors::Options::default()
    })
}

fn follow_thread(child_log: std::os::fd::OwnedFd, who: &'static str, on_event: Arc<dyn Fn(Event) + Send + Sync>) {
    follow_thread_with_exit(childlog::reader(child_log), who, on_event, None);
}

fn follow_thread_with_exit(
    child_log: childlog::Log,
    who: &'static str,
    on_event: Arc<dyn Fn(Event) + Send + Sync>,
    on_exit: Option<Box<dyn FnOnce() + Send>>,
) {
    let spawned = std::thread::Builder::new().name(format!("xh-log-{who}")).spawn(move || {
        childlog::follow(child_log, who, |e| on_event(e));
        if let Some(cb) = on_exit {
            cb();
        }
    });
    if let Err(e) = spawned {
        loge!("ikernel: the {} log thread: {}", who, e);
    }
}

/// Sets `IKERNEL_SCANOUT_UBWC` when not already specified:
/// - Preserves any explicit user `IKERNEL_SCANOUT_UBWC` environment variable.
/// - On non-S24 Ultra devices (including Adreno 610v1 / Linux 4.14 Treble phones where `/dev/kgsl-3d0` exists),
///   non-Adreno hosts (`!has_kgsl`), or DRM drivers without `DRM_CAP_ADDFB2_MODIFIERS`, defaults
///   `IKERNEL_SCANOUT_UBWC=0` so gralloc allocates linear scanout buffers that KMS can scan out directly.
/// - On S24 Ultra with KGSL, `DRM_CAP_ADDFB2_MODIFIERS`, staged Turnip, and `ikernel-scanout-ubwc=1`, preserves
///   `IKERNEL_SCANOUT_UBWC=1` (unchanged).
fn apply_scanout_ubwc_env(
    gpu_env: &mut Vec<String>,
    settings: &Settings,
    s24_ultra: bool,
    custom_driver: bool,
    has_kgsl: bool,
    addfb2_modifiers: bool,
) {
    if gpu_env.iter().any(|e| e.starts_with("IKERNEL_SCANOUT_UBWC=")) {
        return;
    }
    if !s24_ultra || !has_kgsl || !addfb2_modifiers {
        gpu_env.push("IKERNEL_SCANOUT_UBWC=0".into());
    } else if custom_driver && settings.scanout_ubwc {
        gpu_env.push("IKERNEL_SCANOUT_UBWC=1".into());
    }
}

// On the standalone GSI a hard reset re-enters this oneshot service from init.
// Leave adbd up on the first attempt after an XPU reset. An explicit service
// start in the same Linux boot may retry without consuming another slot try.
fn hold_after_xpu_reset(cmdline: &str, boot_id: &str, session: &Path) -> std::io::Result<bool> {
    if !cmdline.split_ascii_whitespace().any(|s| s.eq_ignore_ascii_case("androidboot.bootreason=TZ-xpu-uio")) {
        return Ok(false);
    }
    let id = boot_id.trim();
    let mark = session.join("treble-xpu-boot");
    if !id.is_empty() && std::fs::read_to_string(&mark).as_deref().ok() == Some(id) {
        return Ok(false);
    }
    std::fs::write(mark, id)?;
    Ok(true)
}

// Keep the staged Vulkan driver and all Metal features. A610 has only one
// CCU and no fast GMEM clear. Render directly in system memory instead of
// binning and resolving the multi-attachment icon passes on this profile.
fn turnip_render_path(
    env: &mut Vec<String>,
    profile: &str,
    custom_driver: bool,
    session: &Path,
    boot_id: &str,
    uncompressed: bool,
) {
    // An empty, boot-scoped directory is an atomic one-shot request. No
    // config or Android property is changed, even if a GPU reset follows.
    let id = boot_id.trim();
    let valid =
        !session.as_os_str().is_empty() && id.len() == 36 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    let take = |mode: &str| valid && std::fs::remove_dir(session.join(format!("turnip-{mode}-{id}"))).is_ok();
    let sysmem = take("sysmem");
    let auto = take("auto");
    if custom_driver && profile == "xiaomi-mi-a3" && !env.iter().any(|v| v.starts_with("TU_DEBUG=")) {
        // Consume both on a conflict and prefer the proven system-memory path.
        let preset = match (sysmem, auto) {
            (false, true) => "noubwc",
            (true, _) => "sysmem,noubwc",
            _ if uncompressed => "sysmem,noubwc",
            _ => "nocb,sysmem",
        };
        env.push(format!("TU_DEBUG={preset}"));
    }
}

fn phone_ui_env(env: &mut Vec<String>, profile: &str, settings: &Settings) {
    let mi_a3 = profile == "xiaomi-mi-a3";
    if mi_a3 || settings.was_set("ikernel-dynamic-island") {
        let island = settings.was_set("ikernel-dynamic-island") && settings.dynamic_island;
        set_env_var(env, "ONEIOS_PHONE_NOTCH", if island { "0" } else { "1" });
    }
    if mi_a3 {
        set_env_var(env, "ONEIOS_UI_NICE_FLOOR", "1");
    }
}

/// engine=ikernel: the whole session.
pub fn main(config: &Config) -> i32 {
    let s = &config.ikernel;
    if !config.session.is_empty() && Path::new("/system/etc/init/oneios-treble.rc").is_file() {
        let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        match hold_after_xpu_reset(&cmdline, &id, Path::new(&config.session)) {
            Ok(false) => {}
            Ok(true) => {
                loge!("ikernel: GSI held after TZ-xpu-uio reset; use phone gsi service start to retry");
                return EXIT_SETUP;
            }
            Err(e) => {
                loge!("ikernel: GSI held after TZ-xpu-uio reset: cannot record the boot: {}", e);
                return EXIT_SETUP;
            }
        }
    }
    // 1. what iOS gets, while this process has one thread
    crate::session::memory::treble_oom_adj(config);
    if let Some(h) = config.host {
        onebridges::hw::host_env_apply(h.0);
    }
    onebridges::haptics::set_native_impacts(config.haptics_native_impacts);
    let ten = match config.encoder_10bit {
        Encoder10::Main10 => oneencoder::switches::TenBit::Main10,
        Encoder10::EightBit => oneencoder::switches::TenBit::EightBit,
        Encoder10::Nv12 => oneencoder::switches::TenBit::Nv12,
    };
    oneencoder::switches::set(ten, config.encoder_warmup);
    let cpus = claim_all_cpus();
    logi!("{}", Resources::of(s, cpus.len(), config.ram_session_reserve).line());
    let throttle = Throttle::read("");
    let policy = Policy::decide(s.realtime, throttle);
    logi!("{}", policy.line(throttle));
    // 2. the subreaper and the stop signals
    if let Err(e) = supervisor::become_subreaper() {
        loge!("ikernel: child subreaper: {}", e);
        return EXIT_SETUP;
    }
    let signals = match supervisor::signal_fd() {
        Ok(fd) => fd,
        Err(e) => {
            loge!("ikernel: signalfd: {}", e);
            return EXIT_SETUP;
        }
    };
    if let Err(e) = std::fs::create_dir_all(&s.scratch) {
        loge!("ikernel: the scratch folder {}: {}", s.scratch, e);
        return EXIT_SETUP;
    }
    if !std::path::Path::new(&s.bin).is_file() {
        loge!("ikernel: no ikernel at {} (ikernel-bin=)", s.bin);
        return EXIT_SETUP;
    }
    let sapd = super::sapd::start(config);
    // 3. Hardware backends (hw-backend=samsung|treble|auto, hw-backend-<bridge>, hw-backend-fallback):
    // must be configured before display::init and before any onebridges driver opens (matching hosted board.rs).
    configure_hw_backends(&config.hw);
    // 4. the panel
    let Ok((width, height, hz)) = display::init(config) else { return EXIT_SETUP };
    let (panel, turn) = guest_panel(Panel { width, height, hz }, config.panel_rotate);
    if turn != 0 {
        logi!(
            "ikernel: panel-rotate: iOS draws {}x{}, turned {} degrees clockwise onto the panel's {}x{}",
            panel.width,
            panel.height,
            turn,
            width,
            height
        );
    }
    let host_root = if config.host_root.is_empty() { "/" } else { &config.host_root };
    let facts = host_read(&config.host_props, &config.host_root).unwrap_or_default();
    let s25_ultra = onebridges::thermal::is_s25_ultra(&facts);
    let model = facts.model;
    let ultra = [("SM-S928", "Galaxy S24 Ultra"), ("SM-S938", "Galaxy S25 Ultra"), ("SM-S948", "Galaxy S26 Ultra")];
    let s24_or_ultra = ultra.iter().any(|(prefix, _)| model.starts_with(*prefix));
    let physical_mm = display::panel_physical_mm();
    let ppi = s.effective_ppi(panel, physical_mm, s24_or_ultra);
    let device = ultra
        .iter()
        .find(|(prefix, _)| model.starts_with(*prefix))
        .map(|(_, name)| format!("{name} ({model})"))
        .unwrap_or_else(|| if model.is_empty() { config.host_device.clone() } else { model.clone() });
    let return_hook = (!config.session.is_empty()).then(|| {
        let session = Path::new(&config.session).to_owned();
        ReturnHook(Arc::new(move || control_link::request_session_return(&session)))
    });
    let on_return = return_hook.as_ref().map(|hook| {
        let cb = hook.0.clone();
        Box::new(move || cb()) as Box<dyn Fn() -> std::io::Result<()> + Send>
    });
    let mut control = match ControlLink::start(
        Path::new(&s.root),
        Path::new(host_root),
        device,
        ControlReports {
            display: ControlDisplay {
                width: panel.width,
                height: panel.height,
                scale: config.scale,
                target_hz: panel.hz,
                vrr: display::panel_vrr_active(),
                aod: Some(false),
                ..ControlDisplay::default()
            },
            ..ControlReports::default()
        },
        on_return,
    ) {
        Ok(link) => Some(link),
        Err(err) => {
            loge!("ikernel: control: cannot start: {}", err);
            None
        }
    };
    // the adapters (bridge.rs): the device readers now, each link when its line comes
    let root_parent = std::path::Path::new(&s.root).parent().map(|p| p.display().to_string()).unwrap_or_default();
    let guest_thermal_level_file = if control.is_some() {
        format!("{}/private/var/oneios/run/thermal.level", s.root.trim_end_matches('/'))
    } else {
        String::new()
    };
    let baseband_enabled = baseband_enabled(config, std::env::var("ONEIOS_IKERNEL_BASEBAND").is_ok_and(|v| v == "1"));
    let baseband_sim = std::env::var("ONEIOS_BASEBAND_SIM").is_ok_and(|v| v == "1");
    // Recheck the physical phone. A forced profile, saved property dump or
    // inherited environment variable cannot enable cellular changes on the S24.
    let s25_pdn = cfg!(target_os = "android")
        && baseband_enabled
        && !baseband_sim
        && config.wifi != crate::config::Wifi::Cell
        && !std::env::var("ONEIOS_S25_PDN").is_ok_and(|v| v == "0")
        && config.host.as_ref().is_some_and(|host| {
            host_read("", "")
                .is_ok_and(|physical| s25_pdn_allowed(host.0.name, &physical, baseband_enabled, baseband_sim))
        });
    // iOS's microphone (mic_link.rs): on by default; ONEIOS_IKERNEL_MIC=0 is the rollback (iOS then has no input).
    let mic_dir =
        if std::env::var("ONEIOS_IKERNEL_MIC").is_ok_and(|v| v == "0") { String::new() } else { root_parent.clone() };
    let mic_headroom_db = std::env::var("ONEIOS_IKERNEL_MIC_HEADROOM_DB")
        .ok()
        .and_then(|v| v.parse::<f32>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(super::mic_link::DEFAULT_HEADROOM_DB);
    let touch_panel_height_mm = match super::touch::physical_panel_height_mm(&model) {
        0 => physical_mm.map(|(_, h)| h).unwrap_or(0),
        h => h,
    };
    let paths = Paths {
        bin: format!("{}/bin", config.runtime),
        scratch: s.scratch.clone(),
        root_parent,
        battery_socket: s.battery_socket(),
        torch_socket: s.torch_socket(),
        torch_mode: TorchMode::select(&model, &std::env::var("ONEIOS_TORCH_BACKEND").unwrap_or_default()),
        s24_ultra: model.starts_with("SM-S928"),
        s25_ultra,
        takeover: config.session_mode == SessionMode::Takeover,
        on_return: return_hook,
        touch_wake: super::touch::WakePolicy::for_host(
            config.touch_wake_gesture && super::touch::wake_gesture_policy_from_env(),
            &model,
        ),
        haptics: config.haptics,
        haptic_socket: s.haptic_socket(),
        mic_dir,
        mic_headroom_db,
        camera_socket: s.camera_socket(),
        bt_socket: s.bt_socket(),
        brightness_socket: s.brightness_socket(),
        gnss_socket: s.gnss_socket(),
        baseband_socket: s.baseband_socket(),
        baseband_enabled,
        baseband_sim,
        s25_pdn,
        codec_socket: s.codec_socket(),
        carplay_enabled: s.carplay || std::env::var("ONEIOS_IKERNEL_CARPLAY").is_ok_and(|v| v == "1"),
        carplay_socket: s.carplay_socket(),
        avc_socket: s.avc_socket(),
        carplay_encoder_sim: config.encoder == crate::config::Encoder::Sim,
        bt_sim: config.bluetooth == crate::config::Bluetooth::Sim,
        bt_disabled: config.bluetooth == crate::config::Bluetooth::Virtual,
        pen_enabled: config.pen == crate::config::Pen::Auto,
        pen_rotate: config.pen_rotate.degrees(),
        pen_mirror: config.pen_mirror,
        panel_width: panel.width,
        panel_height: panel.height,
        touch_panel_height_mm,
        touch_rim_mm: config.touch_rim_mm,
        thermal_level_file: s.thermal_level_file(),
        guest_thermal_level_file,
        thermal_cap_dwell_ms: config.thermal_cap_dwell_ms,
        sensor_hub: sensor_hub_options(config),
        require_ssc_light: config.sensors == crate::config::Sensors::Ssc,
        cell_iradio: config.session_mode == SessionMode::Takeover
            && config.cell_iradio.unwrap_or_else(|| std::env::var("ONEIOS_CELL_IRADIO").is_ok_and(|v| v == "1")),
        scanout_socket: SCANOUT_SOCKET.to_owned(),
        panel_hz: panel.hz,
        gpu_level: config.gpu_level,
        gpu_anim_hold_ms: config.gpu_anim_hold_ms,
    };
    let bridge = Bridge::new_with_control(cpus.len(), paths, control.as_ref().map(ControlLink::reporter));
    bridge.start_devices();
    let usb_mux = super::usb_mux::start(config);
    let code = run_children(config, &policy, &signals, (panel, turn), ppi, &bridge, sapd.is_some());
    drop(usb_mux);
    bridge.stop();
    if let Some(link) = control.as_mut() {
        link.stop();
    }
    display::close();
    code
}

fn configure_hw_backends(hw: &onebridges::hw::HwSettings) {
    onebridges::hw::hw_configure(hw);
    use onebridges::hw::{Backend, Bridge};
    let (disp, disp_why) = hw.choose(Bridge::Display, Backend::Unset);
    let (hap, hap_why) = hw.choose(Bridge::Haptics, Backend::Unset);
    let (therm, therm_why) = hw.choose(Bridge::Thermal, Backend::Unset);
    let (bat, bat_why) = hw.choose(Bridge::Battery, Backend::Unset);
    let (bl, bl_why) = hw.choose(Bridge::Backlight, Backend::Unset);
    logi!(
        "ikernel: hw backends: display={} ({}), backlight={} ({}), battery={} ({}), thermal={} ({}), haptics={} ({}), fallback={}",
        disp.name(),
        disp_why,
        bl.name(),
        bl_why,
        bat.name(),
        bat_why,
        therm.name(),
        therm_why,
        hap.name(),
        hap_why,
        if hw.fallback_allowed() { 1 } else { 0 }
    );
}

fn gpu_ready(pid: libc::pid_t, log: &mut childlog::Log) -> bool {
    let ready = format!("gpu-host: listening on {}", options::GPU_SOCKET);
    let result = childlog::wait_for(log, GPU_HOST_START_MS, &ready);
    if let Err(e) = &result {
        if e.kind() == std::io::ErrorKind::TimedOut {
            loge!("ikernel: gpu-host (pid {}) readiness timed out after {} ms", pid, GPU_HOST_START_MS);
        } else {
            loge!("ikernel: gpu-host (pid {}) startup: {}", pid, e);
        }
    }
    gpu_running(pid, result.is_err()) && result.is_ok()
}

/// Pipe EOF can precede a waitable exit by a scheduler tick. Give an exiting child a bounded
/// chance to publish its status without hanging on a live process that just closed stderr.
fn gpu_running(pid: libc::pid_t, failed: bool) -> bool {
    if failed {
        // SAFETY: pid is our unreaped child. A kernel without pidfds still gets the nonblocking wait.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) } as i32;
        if fd >= 0 {
            let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd and a fresh pidfd owned here.
            unsafe {
                libc::poll(&mut p, 1, 100);
                libc::close(fd);
            }
        }
    }
    let mut status = 0;
    // SAFETY: only this child's status, before the supervisor takes over reaping.
    match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } {
        0 => return true,
        -1 => loge!("ikernel: gpu-host (pid {}) wait: {}", pid, std::io::Error::last_os_error()),
        _ => loge!("ikernel: gpu-host (pid {}) ended during startup ({})", pid, supervisor::status_text(status)),
    }
    false
}

/// Wires `Panel`'s Night Shift / True Tone colour-matrix callback onto the DRM/KMS CRTC `"CTM"` path.
fn wire_panel_color(panel: &super::panel::Panel) {
    wire_panel_color_with(panel, display::set_color_matrix);
}

fn wire_panel_color_with(panel: &super::panel::Panel, apply: impl Fn(Option<[f32; 9]>) + Send + Sync + 'static) {
    panel.set_on_color(Some(Box::new(apply)));
}

fn run_children(
    config: &Config,
    policy: &Policy,
    signals: &std::os::fd::OwnedFd,
    (panel, turn): (Panel, u32),
    ppi: u32,
    bridge: &Arc<Bridge>,
    sapd: bool,
) -> i32 {
    let b = Arc::clone(bridge);
    let on_event: Arc<dyn Fn(Event) + Send + Sync> = Arc::new(move |e| b.on_event(e));
    let s = &config.ikernel;
    let env = env();
    bridge.panel.set_scanout_owner(super::scanout_link::drm_kms_owner());
    wire_panel_color(&bridge.panel);
    // 4. the GPU host first: ikernel connects to it at its first Vulkan call
    bridge.panel.set_scanout_active(false);
    let mut gpu_pid: Option<libc::pid_t> = None;
    let standalone = !config.session.is_empty() && Path::new("/system/etc/init/oneios-treble.rc").is_file();
    if let Some(path) = s.gpu_host() {
        let gpu_driver = s.gpu_driver();
        let argv = gpu_host_argv(path, panel, turn, gpu_driver, s.feature_on("frame-hint"), s.gpu_adapt);
        let mut gpu_base = env.clone();
        let profile = config.host.as_ref().map_or("", |h| h.0.name);
        if profile == "xiaomi-mi-a3" && standalone {
            let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
            turnip_render_path(
                &mut gpu_base,
                profile,
                gpu_driver.is_some(),
                Path::new(&config.session),
                &id,
                s.turnip_uncompressed,
            );
        }
        let mut gpu_env = gpu_host_env_for_settings(&gpu_base, &config.runtime, gpu_driver.is_some(), s, &|d| {
            std::path::Path::new(d).is_dir()
        });
        if !config.data.is_empty() {
            gpu_cache_env(&mut gpu_env, &config.data, |home| std::path::Path::new(home).is_dir());
        }
        queue_display_env(&mut gpu_env, s);
        let has_kgsl = Path::new("/dev/kgsl-3d0").exists();
        let addfb2_modifiers = display::drm_addfb2_modifiers_supported();
        apply_scanout_ubwc_env(
            &mut gpu_env,
            s,
            bridge.is_s24_ultra(),
            gpu_driver.is_some(),
            has_kgsl,
            addfb2_modifiers,
        );
        if let Some(tu) = gpu_env.iter().find(|v| v.starts_with("TU_DEBUG=")) {
            logi!("ikernel: gpu host: {}", tu);
        }
        logi!("ikernel: gpu host: {}", argv.join(" "));
        // Spawn ikernel-gpuhost strictly CFS-only (rtprio=0, unbounded RLIMIT_RTTIME) so heavy shader compilation
        // (e.g. Camera Cinematic/Portrait pipelines) can never enter SCHED_FIFO or be killed by SIGXCPU (signal 24).
        let gpu_policy = policy.cfs_only();
        match supervisor::spawn(&argv, &gpu_env, &gpu_policy) {
            Ok(gpu) => {
                gpu_pid = Some(gpu.pid);
                let mut log = childlog::reader(gpu.log);
                if !gpu_ready(gpu.pid, &mut log) {
                    supervisor::kill_all();
                    return EXIT_SETUP;
                }
                on_event(Event::GpuHost);
                bridge.panel.set_scanout_active(super::scanout_link::drm_listening());
                let panel_on_exit = bridge.panel.clone();
                follow_thread_with_exit(
                    log,
                    "gpu-host",
                    on_event.clone(),
                    Some(Box::new(move || panel_on_exit.set_scanout_active(false))),
                );
            }
            Err(e) => {
                loge!("ikernel: cannot start gpu-host {}: {}", path, e);
                supervisor::kill_all();
                return EXIT_SETUP;
            }
        }
    }
    let mut ik_settings = s.clone();
    ik_settings.ppi = ppi;
    let profile = config.host.as_ref().map_or("", |h| h.0.name);
    let argv = options::argv_for_display(&ik_settings, panel, profile, config.scale);
    logi!("ikernel: {}", argv.join(" "));
    let mut ik_env = ikernel_env(&env, s, bridge.resolv_conf().as_deref(), config.ram_session_reserve);
    swap_pacing_env(&mut ik_env, s, bridge.is_s24_ultra(), standalone);
    features_env(&mut ik_env, s);
    phone_ui_env(&mut ik_env, profile, s);
    set_env_var(&mut ik_env, "ONEIOS_S25_PDN", if bridge.s25_pdn() { "1" } else { "0" });
    set_env_var(&mut ik_env, "ONEIOS_NATIVE_SAPD", if sapd { "1" } else { "0" });
    set_env_var(&mut ik_env, "IDROID_ENVIRONMENT_SENSORS", &bridge.environmental_mask().to_string());
    if bridge.pen_stylus_active() {
        set_env_var(&mut ik_env, "IDROID_PEN", "1");
    }
    let ik = match supervisor::spawn(&argv, &ik_env, policy) {
        Ok(c) => c,
        Err(e) => {
            loge!("ikernel: cannot start {}: {}", s.bin, e);
            let n = supervisor::kill_all();
            logi!("ikernel: end: {} process(es) killed", n);
            return EXIT_SETUP;
        }
    };
    logi!("ikernel: started, pid {}", ik.pid);
    follow_thread(ik.log, "ikernel", on_event);
    // 5. the return guard
    if let Some(prio) = policy.guard {
        match realtime::set_this_thread_fifo(prio) {
            Ok(()) => logi!("ikernel: return guard at SCHED_FIFO {}", prio),
            Err(e) => loge!("ikernel: return guard stays CFS (errno {})", e),
        }
    }
    let end = supervisor::wait(signals, ik.pid, gpu_pid, config.return_graceful_ms, &|| bridge.stop());
    // 6. the end
    let end = match end {
        Ok(end) => end,
        Err(e) => {
            loge!("ikernel: the wait failed: {}", e);
            End::Stopped
        }
    };
    match end {
        End::Exited(status) => logi!("ikernel: launchd ended ({})", supervisor::status_text(status)),
        End::GpuHostExited { pid, status } => {
            // The panel's software frames cannot restore the guest's Metal connections.
            loge!("ikernel: gpu-host (pid {pid}) ended ({}): returning to One UI", supervisor::status_text(status));
            bridge.stop();
        }
        End::Stopped => {}
    }
    let n = supervisor::kill_all();
    let code = supervisor::exit_code(end);
    logi!("ikernel: end: {} process(es) killed, exit {}", n, code);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xpu_recovery_holds_once_per_crashed_boot() {
        let dir = std::env::temp_dir().join(format!("oneios-xpu-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let reason = "console=tty0 androidboot.bootreason=TZ-xpu-uio quiet";
        assert!(!hold_after_xpu_reset("androidboot.bootreason=cold", "a", &dir).unwrap());
        assert!(hold_after_xpu_reset(reason, "a\n", &dir).unwrap());
        assert!(!hold_after_xpu_reset(reason, "a", &dir).unwrap());
        assert!(hold_after_xpu_reset(reason, "b", &dir).unwrap());
        std::fs::remove_file(dir.join("treble-xpu-boot")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn mi_a3_passes_native_phone_scale_separately_from_panel_ppi() {
        let panel = Panel { width: 720, height: 1560, hz: 60 };
        let mut s = options::Settings::default();
        s.ppi = 283;
        let args = options::argv_for_display(&s, panel, "xiaomi-mi-a3", 2);
        assert!(args.windows(2).any(|p| p == ["--panel", "720x1560@283"]));
        assert!(args.windows(2).any(|p| p == ["--phone-display", "720x1560@2"]));
        assert_eq!(args.last(), Some(&s.program));
        for (profile, scale) in [("galaxy-s24-ultra", 2), ("xiaomi-mi-a3", 3)] {
            assert_eq!(options::argv_for_display(&s, panel, profile, scale), options::argv(&s, panel));
        }
    }

    #[test]
    fn sysmem_only_for_mi_a3_staged_turnip_without_override() {
        let mut env = Vec::new();
        let dir = std::env::temp_dir().join(format!("oneios-turnip-{}", std::process::id()));
        let id = "10000000-0000-0000-0000-123456789abc";
        turnip_render_path(&mut env, "galaxy-s24-ultra", true, &dir, id, true);
        turnip_render_path(&mut env, "xiaomi-mi-a3", false, &dir, id, true);
        assert!(env.is_empty());
        std::fs::create_dir_all(dir.join(format!("turnip-sysmem-{id}"))).unwrap();
        turnip_render_path(&mut env, "xiaomi-mi-a3", true, &dir, &format!("{id}\n"), false);
        assert_eq!(env, ["TU_DEBUG=sysmem,noubwc"]);
        env.clear();
        turnip_render_path(&mut env, "xiaomi-mi-a3", true, &dir, id, false);
        assert_eq!(env, ["TU_DEBUG=nocb,sysmem"]);
        let marker = dir.join(format!("turnip-auto-{id}"));
        std::fs::create_dir(&marker).unwrap();
        env.clear();
        turnip_render_path(&mut env, "xiaomi-mi-a3", true, &dir, id, true);
        assert_eq!(env, ["TU_DEBUG=noubwc"]);
        assert!(!marker.exists());
        env.clear();
        turnip_render_path(&mut env, "xiaomi-mi-a3", true, &dir, id, true);
        assert_eq!(env, ["TU_DEBUG=sysmem,noubwc"]);
        std::fs::create_dir(&marker).unwrap();
        std::fs::create_dir(dir.join(format!("turnip-sysmem-{id}"))).unwrap();
        env.clear();
        turnip_render_path(&mut env, "xiaomi-mi-a3", true, &dir, id, false);
        assert_eq!(env, ["TU_DEBUG=sysmem,noubwc"]);
        std::fs::remove_dir(&dir).unwrap();
        let mut explicit = vec!["TU_DEBUG=nocb".to_owned()];
        turnip_render_path(&mut explicit, "xiaomi-mi-a3", true, &dir, id, true);
        assert_eq!(explicit, ["TU_DEBUG=nocb"]);
        let mut s = Settings::default();
        env.clear();
        phone_ui_env(&mut env, "galaxy-s24-ultra", &s);
        assert!(env.is_empty());
        turnip_render_path(&mut env, "xiaomi-mi-a3", true, &dir, id, s.turnip_uncompressed);
        phone_ui_env(&mut env, "xiaomi-mi-a3", &s);
        assert_eq!(env, ["TU_DEBUG=sysmem,noubwc", "ONEIOS_PHONE_NOTCH=1", "ONEIOS_UI_NICE_FLOOR=1"]);
        s.set("ikernel-dynamic-island", "1").unwrap();
        s.set("ikernel-turnip-uncompressed", "0").unwrap();
        phone_ui_env(&mut env, "xiaomi-mi-a3", &s);
        assert!(env.contains(&"ONEIOS_PHONE_NOTCH=0".to_owned()));
        assert!(!s.turnip_uncompressed);
    }

    #[test]
    fn host_pdn_is_exclusive_to_a_matched_native_s25_ultra() {
        let mut facts = onebridges::hw::HostFacts {
            model: "SM-S938B".into(),
            device: "pa3q".into(),
            soc_model: "SM8750".into(),
            ..Default::default()
        };
        let profile = "galaxy-s25-ultra";
        assert!(s25_pdn_allowed(profile, &facts, true, false));
        assert!(!s25_pdn_allowed(profile, &facts, false, false));
        assert!(!s25_pdn_allowed(profile, &facts, true, true));
        assert!(!s25_pdn_allowed("galaxy-s24-ultra", &facts, true, false));
        facts.model = "SM-S928B".into();
        facts.device = "e3q".into();
        facts.soc_model = "SM8650".into();
        assert!(!s25_pdn_allowed(profile, &facts, true, false));
        assert!(!s25_pdn_allowed("galaxy-s24-ultra", &facts, true, false));
    }

    #[test]
    fn baseband_explicit_disable_wins_over_debug_environment() {
        use crate::config::SessionMode;

        let mut config = Config::default();
        config.session_mode = SessionMode::Takeover;
        assert!(!baseband_enabled(&config, false));
        assert!(baseband_enabled(&config, true));
        config.native_cellular = Some(false);
        assert!(!baseband_enabled(&config, true));
        config.native_cellular = Some(true);
        assert!(baseband_enabled(&config, false));
        config.session_mode = SessionMode::Hosted;
        assert!(!baseband_enabled(&config, true));
    }

    #[test]
    fn sensor_options_follow_hosted_switches_and_keep_front_als_enabled() {
        let mut config = Config::default();
        config.sensors = crate::config::Sensors::Auto;
        config.sensors_hz = 25;
        config.sensors_light = Some(1);
        config.boot_args = "oneios-baro=1 oneios-prox=1 oneios-prox=0".into();
        let options = sensor_hub_options(&config).unwrap();
        assert!(options.light && options.motion && options.pressure);
        assert!(!options.proximity);
        assert_eq!(options.hz, 25);
        assert_eq!(options.light_index, Some(1));

        config.sensors = crate::config::Sensors::Off;
        assert!(sensor_hub_options(&config).is_none());
    }

    #[test]
    fn cpu_lists() {
        assert_eq!(parse_cpu_list("0-7\n"), (0..8).collect::<Vec<_>>());
        assert_eq!(parse_cpu_list("0,2-3,5"), [0, 2, 3, 5]);
        assert_eq!(parse_cpu_list("3-1,x,4"), [4]);
        assert!(parse_cpu_list("").is_empty());
        assert_eq!(parse_cpu_list(&(CPU_SET_LIMIT - 1).to_string()), [CPU_SET_LIMIT - 1]);
        assert!(parse_cpu_list(&CPU_SET_LIMIT.to_string()).is_empty());
    }

    #[test]
    fn all_cpus_claimed() {
        let cpus = claim_all_cpus();
        assert!(!cpus.is_empty());
        // SAFETY: reads this thread's affinity into a local set.
        let count = unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            assert_eq!(libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set), 0);
            libc::CPU_COUNT(&set) as usize
        };
        // A container's cpuset may hold fewer than /sys lists; never more.
        assert!(count <= cpus.len() && count > 0);
    }

    #[test]
    fn gpu_exit_before_ready_blocks_guest_launch() {
        let policy = Policy { nice_limit: 0, ..Policy::decide(false, None) };
        let argv = ["/bin/sh", "-c", "echo 'gpu-host: listening on @wrong'; echo 'no graphics device' >&2; exit 1"]
            .map(String::from);
        let child = supervisor::spawn(&argv, &[], &policy).unwrap();
        assert!(!gpu_ready(child.pid, &mut childlog::reader(child.log)));
        // On kernels without pidfd support the child may still need reaping.
        // SAFETY: only this test's child, which exits unconditionally.
        unsafe {
            libc::waitpid(child.pid, std::ptr::null_mut(), 0);
        }
    }

    /// Issue 396: the Fold5's inner panel scans 2176x1812, and its touchscreen follows the upright phone.
    #[test]
    fn a_sideways_panel_gives_ios_the_upright_size() {
        use crate::config::PanelRotate;
        let size = |(p, turn): (Panel, u32)| (p.width, p.height, p.hz, turn);
        let fold = Panel { width: 2176, height: 1812, hz: 120 };
        let cover = Panel { width: 904, height: 2316, hz: 120 };
        let s24 = Panel { width: 1440, height: 3120, hz: 120 };
        assert_eq!(size(guest_panel(fold, PanelRotate::R270)), (1812, 2176, 120, 270));
        assert_eq!(size(guest_panel(fold, PanelRotate::R90)), (1812, 2176, 120, 90));
        assert_eq!(size(guest_panel(fold, PanelRotate::R0)), (2176, 1812, 120, 0));
        assert_eq!(size(guest_panel(cover, PanelRotate::R270)), (904, 2316, 120, 0));
        for rotate in PanelRotate::ALL {
            assert_eq!(size(guest_panel(s24, *rotate)), (1440, 3120, 120, 0));
        }
        let (panel, turn) = guest_panel(fold, PanelRotate::R270);
        let argv = gpu_host_argv("/rt/bin/ikernel-gpuhost", panel, turn, None, true, false).join(" ");
        assert!(argv.contains("--mode 1812x2176 --scanout-turn 270 "), "{argv}");
    }

    #[test]
    fn gpu_host_command_line() {
        let panel = Panel { width: 1440, height: 3120, hz: 120 };
        let a = gpu_host_argv("/rt/bin/ikernel-gpuhost", panel, 0, None, true, false);
        assert_eq!(
            a.join(" "),
            "/rt/bin/ikernel-gpuhost --scanout @oneios-scanout --mode 1440x3120 @oneios-ikernel-gpu"
        );
        let with_driver = gpu_host_argv("/rt/bin/ikernel-gpuhost", panel, 0, Some("/rt/lib"), true, false);
        assert_eq!(
            with_driver.join(" "),
            "/rt/bin/ikernel-gpuhost --scanout @oneios-scanout --mode 1440x3120 --driver /rt/lib @oneios-ikernel-gpu"
        );
        let no_hint = gpu_host_argv("/rt/bin/ikernel-gpuhost", panel, 0, Some("/rt/lib"), false, false);
        assert_eq!(
            no_hint.join(" "),
            "/rt/bin/ikernel-gpuhost --scanout @oneios-scanout --mode 1440x3120 --no-frame-hint --driver /rt/lib @oneios-ikernel-gpu"
        );
        let with_adapt = gpu_host_argv("/rt/bin/ikernel-gpuhost", panel, 0, None, true, true);
        assert_eq!(
            with_adapt.join(" "),
            "/rt/bin/ikernel-gpuhost --scanout @oneios-scanout --mode 1440x3120 --adapt @oneios-ikernel-gpu"
        );
        // Feature switch wiring: frame-hint is on by default and disabled by -frame-hint.
        let mut s = Settings::default();
        assert!(s.feature_on("frame-hint"));
        s.set("ikernel-features", "-frame-hint").unwrap();
        assert!(!s.feature_on("frame-hint"));
        s.set("ikernel-features", "-frame-hint,frame-hint").unwrap();
        assert!(s.feature_on("frame-hint"));
    }

    #[test]
    fn gpu_host_ld_library_path_prepends_runtime_libs() {
        let base = vec!["PATH=/system/bin".to_owned()];
        let env_plain = gpu_host_env(&base, "/data/runtime", false, &|_| false);
        assert!(env_plain.contains(&"PATH=/system/bin".to_owned()));
        assert!(env_plain.contains(&"LD_LIBRARY_PATH=/data/runtime/lib".to_owned()));
        assert!(!env_plain.iter().any(|e| e.starts_with("TU_DEBUG=")));

        let base_existing =
            vec!["HOME=/data".to_owned(), "LD_LIBRARY_PATH=/vendor/lib64:/data/runtime/lib:/system/lib64".to_owned()];
        let env_with_subdir =
            gpu_host_env(&base_existing, "/data/runtime/", false, &|d| d == "/data/runtime/lib/ikernel-gpu");
        assert!(env_with_subdir.contains(&"HOME=/data".to_owned()));
        assert_eq!(
            env_with_subdir.iter().find(|e| e.starts_with("LD_LIBRARY_PATH=")).map(String::as_str),
            Some("LD_LIBRARY_PATH=/data/runtime/lib:/data/runtime/lib/ikernel-gpu:/vendor/lib64:/system/lib64")
        );
    }

    #[test]
    fn gpu_cache_uses_private_data_when_android_home_is_hidden() {
        for home in ["HOME=/", "HOME=", "HOME=/data/local/tmp"] {
            let mut env = vec![home.to_owned()];
            gpu_cache_env(&mut env, "/data/data", |_| false);
            assert!(env.contains(&"HOME=/data/data".to_owned()));
            assert!(env.contains(&"XDG_CACHE_HOME=/data/data/.cache".to_owned()));
            assert!(env.contains(&"MESA_SHADER_CACHE_DISABLE=false".to_owned()));
            assert!(env.contains(&"MESA_SHADER_CACHE_DIR=/data/data/.cache".to_owned()));
        }
        let mut env = vec!["HOME=/custom".to_owned(), "XDG_CACHE_HOME=/kept".to_owned()];
        gpu_cache_env(&mut env, "/data/data", |_| true);
        assert_eq!(&env[..2], ["HOME=/custom", "XDG_CACHE_HOME=/kept"]);
        assert_eq!(&env[2..], ["MESA_SHADER_CACHE_DISABLE=false", "MESA_SHADER_CACHE_DIR=/data/data/.cache"]);
        gpu_cache_env(&mut env, "/data/data", |_| false);
        assert_eq!(env.len(), 4);
        assert_eq!(env[0], "XDG_CACHE_HOME=/kept");
        assert_eq!(env[3], "HOME=/data/data");
    }

    #[test]
    fn turnip_cache_preserves_explicit_policy_and_requires_private_data() {
        for key in ["MESA_SHADER_CACHE_DIR", "MESA_GLSL_CACHE_DIR"] {
            let mut env = vec!["HOME=/custom".into(), "MESA_SHADER_CACHE_DISABLE=true".into(), format!("{key}=/kept")];
            let before = env.clone();
            gpu_cache_env(&mut env, "/data/data/", |_| true);
            assert_eq!(env, before);
        }
        for path in ["", "/", "relative"] {
            let mut env = Vec::new();
            gpu_cache_env(&mut env, path, |_| false);
            assert!(env.is_empty());
        }
    }

    #[test]
    fn gpu_host_env_sets_hosted_turnip_tu_debug_default_without_overwriting() {
        let base = vec!["PATH=/system/bin".to_owned()];
        let env_turnip = gpu_host_env(&base, "/data/runtime", true, &|_| false);
        assert!(env_turnip.contains(&format!("TU_DEBUG={DEFAULT_TURNIP_TU_DEBUG}")));

        let base_override = vec!["PATH=/system/bin".to_owned(), "TU_DEBUG=sysmem,nocb".to_owned()];
        let env_override = gpu_host_env(&base_override, "/data/runtime", true, &|_| false);
        let tu_entries: Vec<&str> =
            env_override.iter().filter(|e| e.starts_with("TU_DEBUG=")).map(String::as_str).collect();
        assert_eq!(tu_entries, vec!["TU_DEBUG=sysmem,nocb"]);
    }

    #[test]
    fn only_the_user_switches_a_feature_off() {
        let mut s = Settings::default();
        let mut env = vec!["IKERNEL_FEATURES=stale".to_owned()];
        features_env(&mut env, &s);
        assert!(env.is_empty());
        assert!(s.set("ikernel-features", "Bad Name").is_err());
        s.set("ikernel-features", "-port-limit").unwrap();
        features_env(&mut env, &s);
        assert_eq!(env, ["IKERNEL_FEATURES=-port-limit"]);
    }

    #[test]
    fn the_gpu_host_queues_presents_unless_the_feature_is_off() {
        let mut s = Settings::default();
        let ask = |s: &Settings, env: &[&str]| {
            let mut env: Vec<String> = env.iter().map(|e| (*e).to_owned()).collect();
            queue_display_env(&mut env, s);
            env
        };
        assert_eq!(ask(&s, &[]), ["IKERNEL_QUEUE_DISPLAY=1"]);
        assert_eq!(ask(&s, &["IKERNEL_QUEUE_DISPLAY=0"]), ["IKERNEL_QUEUE_DISPLAY=0"]);
        s.set("ikernel-features", "queued-present,-queued-present,-port-limit").unwrap();
        assert_eq!(ask(&s, &[]), ["IKERNEL_QUEUE_DISPLAY=0"]);
        assert!(!s.feature_on("port-limit") && s.feature_on("export-remap"));
    }

    #[test]
    fn swap_pacing_requires_a_supported_gpu_path_and_honors_overrides() {
        let mut s = Settings::default();
        s.resolve("/rt", "/img", "/data", &|_| true);
        let mut env = Vec::new();
        swap_pacing_env(&mut env, &s, true, false);
        assert_eq!(env, ["IKERNEL_SWAP_PACING=1"]);
        env.clear();
        swap_pacing_env(&mut env, &s, false, true);
        assert_eq!(env, ["IKERNEL_SWAP_PACING=1"]);
        env[0] = "IKERNEL_SWAP_PACING=0".into();
        swap_pacing_env(&mut env, &s, false, true);
        assert_eq!(env, ["IKERNEL_SWAP_PACING=0"]);
        s.set("ikernel-swap-pacing", "1").unwrap();
        swap_pacing_env(&mut env, &s, true, false);
        assert_eq!(env, ["IKERNEL_SWAP_PACING=1"]);
        s.set("ikernel-swap-pacing", "0").unwrap();
        swap_pacing_env(&mut env, &s, false, true);
        assert_eq!(env, ["IKERNEL_SWAP_PACING=0"]);

        s.set("ikernel-swap-pacing", "1").unwrap();
        swap_pacing_env(&mut env, &s, false, false);
        assert!(env.is_empty());
        for key in ["ikernel-gpu-host", "ikernel-gpu-driver"] {
            let mut off = s.clone();
            off.set(key, "off").unwrap();
            let mut env = vec!["IKERNEL_SWAP_PACING=1".into()];
            swap_pacing_env(&mut env, &off, true, false);
            assert!(env.is_empty());
            swap_pacing_env(&mut env, &off, false, true);
            assert!(env.is_empty());
        }
    }

    #[test]
    fn rollback_120fps_env_vars_wire_to_ikernel_and_gpuhost() {
        let base = vec!["PATH=/system/bin".to_owned()];

        // Defaults emit none of the rollback override variables.
        let defaults = Settings::default();
        let ik_default = ikernel_env(&base, &defaults, Some("/tmp/resolv.conf"), 1536 << 20);
        assert!(ik_default.contains(&"ONEIOS_RETURN_RESERVE_BYTES=1610612736".to_owned()));
        assert!(ik_default.contains(&"IDROID_RESOLV_CONF=/tmp/resolv.conf".to_owned()));
        let explicit = vec!["IDROID_RESOLV_CONF=/local/servers".to_owned(), "ONEIOS_RETURN_RESERVE_BYTES=0".to_owned()];
        let env = ikernel_env(&explicit, &defaults, Some("/tmp/resolv.conf"), 2048 << 20);
        assert!(env.contains(&"ONEIOS_RETURN_RESERVE_BYTES=2147483648".to_owned()));
        assert!(!env.contains(&explicit[1]));
        assert!(env.contains(&explicit[0]));
        assert_eq!(env.iter().filter(|v| v.starts_with("IDROID_RESOLV_CONF=")).count(), 1);
        assert!(!ik_default.iter().any(|e| e.starts_with("IKERNEL_VSYNC=")));
        assert!(!ik_default.iter().any(|e| e.starts_with("IKERNEL_SWAP_RELEASE=")));

        let gpu_default = gpu_host_env_for_settings(&base, "/data/runtime", false, &defaults, &|_| false);
        assert!(!gpu_default.iter().any(|e| e.starts_with("IKERNEL_REFRESH_LEGACY=")));
        assert!(!gpu_default.iter().any(|e| e.starts_with("IKERNEL_GPU_DEADLINE_SUBMIT=")));
        assert!(!gpu_default.iter().any(|e| e.starts_with("IKERNEL_SCANOUT_UBWC=")));

        // Disabling each switch sets the exact rollback environment variable on the right child process.
        let mut rolled_back = Settings::default();
        rolled_back.set("ikernel-vsync", "0").unwrap();
        rolled_back.set("ikernel-swap-release", "0").unwrap();
        rolled_back.set("ikernel-refresh-source", "legacy").unwrap();
        rolled_back.set("ikernel-gpu-deadline-submit", "0").unwrap();
        rolled_back.set("ikernel-scanout-ubwc", "0").unwrap();

        let ik_rb = ikernel_env(&base, &rolled_back, None, 0);
        assert!(ik_rb.contains(&"IKERNEL_VSYNC=0".to_owned()));
        assert!(ik_rb.contains(&"IKERNEL_SWAP_RELEASE=0".to_owned()));
        assert!(!ik_rb.iter().any(|e| e.starts_with("IKERNEL_REFRESH_LEGACY=")));
        assert!(!ik_rb.iter().any(|e| e.starts_with("IKERNEL_GPU_DEADLINE_SUBMIT=")));
        assert!(!ik_rb.iter().any(|e| e.starts_with("IKERNEL_SCANOUT_UBWC=")));

        let gpu_rb = gpu_host_env_for_settings(&base, "/data/runtime", false, &rolled_back, &|_| false);
        assert!(gpu_rb.contains(&"IKERNEL_REFRESH_LEGACY=1".to_owned()));
        assert!(gpu_rb.contains(&"IKERNEL_GPU_DEADLINE_SUBMIT=0".to_owned()));
        assert!(gpu_rb.contains(&"IKERNEL_SCANOUT_UBWC=0".to_owned()));
        assert!(!gpu_rb.iter().any(|e| e.starts_with("IKERNEL_VSYNC=")));
        assert!(!gpu_rb.iter().any(|e| e.starts_with("IKERNEL_SWAP_RELEASE=")));
    }

    #[test]
    fn configure_hw_backends_propagates_treble_settings_to_onebridges() {
        struct Restore(onebridges::hw::HwSettings);
        impl Drop for Restore {
            fn drop(&mut self) {
                onebridges::hw::hw_configure(&self.0);
            }
        }
        let _restore = Restore(onebridges::hw::hw_current());
        let mut hw = onebridges::hw::HwSettings::default();
        hw.all = onebridges::hw::Backend::Treble;
        hw.fallback = Some(true);
        configure_hw_backends(&hw);
        let cur = onebridges::hw::hw_current();
        assert_eq!(cur.all, onebridges::hw::Backend::Treble);
        assert!(cur.fallback_allowed());
        assert_eq!(
            cur.backend(onebridges::hw::Bridge::Haptics, onebridges::hw::Backend::Unset),
            onebridges::hw::Backend::Treble
        );
    }

    #[test]
    fn wire_panel_color_handles_idcx_updates_and_disconnect_without_drm() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        let panel = super::super::panel::Panel::new(1, Box::new(|_, _| {}), Box::new(|_, _| {}));
        wire_panel_color_with(&panel, move |m| {
            display::set_color_matrix(m);
            let _ = tx.send(m);
        });
        panel.connect(addr);
        let (mut server, _) = listener.accept().unwrap();

        let mut opt_in = [0u8; 20];
        server.read_exact(&mut opt_in).unwrap();
        assert_eq!(
            super::super::wire::ClientMsg::decode(&opt_in),
            Ok(Some((super::super::wire::ClientMsg::ColorOptIn(true), 20)))
        );

        let warm = [1.0f32, 0.0, 0.0, 0.0, 0.85, 0.0, 0.0, 0.0, 0.55];
        server.write_all(&super::super::wire::PanelMsg::ColorMatrix { seq: 1 }.encode()).unwrap();
        server.write_all(&super::super::wire::encode_color_matrix(&warm)).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Some(warm));

        // Neutral calibration matrix resets colour matrix to None.
        let cal = [0.998f32, 0.0, 0.0, 0.0, 0.999, 0.0, 0.0, 0.0, 0.997];
        server.write_all(&super::super::wire::PanelMsg::ColorMatrix { seq: 2 }.encode()).unwrap();
        server.write_all(&super::super::wire::encode_color_matrix(&cal)).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), None);

        // Re-enable warm matrix then close link -> disconnect resets colour matrix back to None cleanly.
        server.write_all(&super::super::wire::PanelMsg::ColorMatrix { seq: 3 }.encode()).unwrap();
        server.write_all(&super::super::wire::encode_color_matrix(&warm)).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Some(warm));
        drop(server);

        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), None);
        assert_eq!(panel.color_matrix(), None);

        // Direct production wiring also accepts updates cleanly without DRM.
        let (ptx, prx) = mpsc::channel();
        let panel2 = super::super::panel::Panel::new(
            1,
            Box::new(|_, _| {}),
            Box::new(move |on, hz| {
                let _ = ptx.send((on, hz));
            }),
        );
        wire_panel_color(&panel2);
        panel2.connect(addr);
        let (mut server2, _) = listener.accept().unwrap();
        server2.read_exact(&mut opt_in).unwrap();
        server2.write_all(&super::super::wire::PanelMsg::ColorMatrix { seq: 1 }.encode()).unwrap();
        server2.write_all(&super::super::wire::encode_color_matrix(&warm)).unwrap();
        server2.write_all(&super::super::wire::PanelMsg::Power { on: true, refresh_hz: 120 }.encode()).unwrap();
        assert_eq!(prx.recv_timeout(Duration::from_secs(5)).unwrap(), (true, 120));
        assert_eq!(panel2.color_matrix(), Some(warm));
        drop(server2);
    }

    #[test]
    fn non_adreno_scanout_forces_linear_ubwc_zero_while_s24_ultra_keeps_ubwc_one() {
        let s = Settings::default();

        // Non-Adreno host (no /dev/kgsl-3d0): forces IKERNEL_SCANOUT_UBWC=0 so ScanoutWindow requests linear buffers.
        let mut non_adreno_env = Vec::new();
        apply_scanout_ubwc_env(&mut non_adreno_env, &s, false, false, false, true);
        assert_eq!(non_adreno_env, ["IKERNEL_SCANOUT_UBWC=0"]);

        // Non-S24 Adreno host (e.g. Mi A3 SM6125 Adreno 610v1 where /dev/kgsl-3d0 exists): defaults to linear 0.
        let mut non_s24_adreno_env = Vec::new();
        apply_scanout_ubwc_env(&mut non_s24_adreno_env, &s, false, true, true, true);
        assert_eq!(non_s24_adreno_env, ["IKERNEL_SCANOUT_UBWC=0"]);

        // DRM device without DRM_CAP_ADDFB2_MODIFIERS: defaults to linear 0 even on S24 Ultra.
        let mut no_mod_cap_env = Vec::new();
        apply_scanout_ubwc_env(&mut no_mod_cap_env, &s, true, true, true, false);
        assert_eq!(no_mod_cap_env, ["IKERNEL_SCANOUT_UBWC=0"]);

        // Explicit user env override is preserved on every host.
        let mut explicit_env = vec!["IKERNEL_SCANOUT_UBWC=1".to_owned()];
        apply_scanout_ubwc_env(&mut explicit_env, &s, false, false, false, false);
        assert_eq!(explicit_env, ["IKERNEL_SCANOUT_UBWC=1"]);

        // S24 Ultra with KGSL + DRM_CAP_ADDFB2_MODIFIERS + staged Turnip keeps IKERNEL_SCANOUT_UBWC=1.
        let mut s24_env = Vec::new();
        apply_scanout_ubwc_env(&mut s24_env, &s, true, true, true, true);
        assert_eq!(s24_env, ["IKERNEL_SCANOUT_UBWC=1"]);

        // S24 Ultra without custom driver and with modifiers keeps env unset (preserving prior S24 behavior).
        let mut s24_stock_env = Vec::new();
        apply_scanout_ubwc_env(&mut s24_stock_env, &s, true, false, true, true);
        assert!(s24_stock_env.is_empty());
    }
}
