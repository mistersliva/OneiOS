// SPDX-License-Identifier: MIT
//! Guest status files and a one-shot, graceful return request for an ikernel session.
//! Producers publish at their existing report cadence. A separate solver keeps graceful return responsive during tracker proofs.

use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use onebridges::battery::Units;
use onebridges::thermal::{
    cpu_list, cpu_ticks, decide as thermal_decide, level_name as thermal_level_name, Limits as ThermalLimits,
    Sensors as ThermalSensors, UNKNOWN as THERMAL_UNKNOWN,
};
use serde::Serialize;
use serde_json::json;
use xh_core::{loge, logi};

use super::pen_link::{self, PenButtonAction};

const RUN_DIR: &str = "private/var/oneios/run";
const REQUEST: &str = "return.request";
const RESTART: &str = "restart.request";
const ATTEST: &str = "attest.request";
const ATTEST_REPLY: &str = "attest.response.json";
const WIFI: &str = "import_wifi.request";
const WIFI_REPLY: &str = "import_wifi.response.json";
const PRIVACY_DISPLAY: &str = "privacy_display.request";
const PRIVACY_DISPLAY_REPLY: &str = "privacy_display.response.json";
const PRIVACY_DISPLAY_NODE: &str = "sys/class/lcd/panel/screen_mode";
const PEN_BUTTON: &str = "pen_button.request";
const PEN_BUTTON_REPLY: &str = "pen_button.response.json";
const RECENT_LINES: usize = 128;
const LINE_BYTES: usize = 512;
const REFRESH_MS: i32 = 15_000;
const LOG_TAIL_CHUNK_BYTES: usize = 65536;

#[derive(Clone, Default, Serialize)]
pub struct Display {
    pub width: u32,
    pub height: u32,
    pub scale: u32,
    pub target_hz: u32,
    pub fps: Option<f64>,
    pub vrr: Option<bool>,
    pub aod: Option<bool>,
    pub dt2w: Option<bool>,
}

#[derive(Clone, Default, Serialize)]
pub struct Thermal {
    pub state: Option<&'static str>,
    pub soc_c: Option<f64>,
    pub case_c: Option<f64>,
    pub battery_c: Option<f64>,
    pub battery_pct: Option<u32>,
    pub battery_ma: Option<i64>,
}

#[derive(Clone, Default, Serialize)]
pub struct Cpu {
    total_pct: Option<f64>,
    clusters: Vec<Cluster>,
}

#[derive(Clone, Serialize)]
struct Cluster {
    name: String,
    busy_pct: Option<f64>,
    freq_mhz: Option<u64>,
    max_mhz: Option<u64>,
}

#[derive(Clone, Default, Serialize)]
pub struct Gpu {
    pub freq_mhz: Option<u64>,
    pub max_mhz: Option<u64>,
    pub busy_pct: Option<f64>,
}

#[derive(Clone, Default, Serialize)]
pub struct Memory {
    used_mib: Option<u64>,
    total_mib: Option<u64>,
    swap_out_kib_s: Option<u64>,
}

#[derive(Clone, Copy, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeState {
    #[default]
    Unknown,
    Idle,
    Ready,
    Disabled,
    Unavailable,
}

#[derive(Clone, Default, Serialize)]
pub struct Bridges {
    pub wifi: BridgeState,
    pub bt: BridgeState,
    pub camera: BridgeState,
    pub audio: BridgeState,
    pub gnss: BridgeState,
    pub baseband: BridgeState,
    pub brightness: BridgeState,
    pub haptics: BridgeState,
}

#[derive(Clone, Default, Serialize)]
pub struct PrivacyDisplay {
    pub available: bool,
    pub enabled: bool,
    pub mode: Option<i32>,
    pub level: Option<i32>,
}

#[derive(Clone, Serialize)]
pub struct PenButton {
    pub available: bool,
    pub action: &'static str,
}

fn pen_button() -> PenButton {
    PenButton { available: pen_link::button_available(), action: pen_link::button_action().as_str() }
}

#[derive(Clone, Default)]
pub struct Reports {
    pub display: Display,
    pub thermal: Thermal,
    pub bridges: Bridges,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    version: u32,
    timestamp_ms: u64,
    uptime_s: u64,
    device: &'a str,
    engine: &'static str,
    display: &'a Display,
    thermal: Thermal,
    cpu: &'a Cpu,
    gpu: &'a Gpu,
    memory: &'a Memory,
    bridges: &'a Bridges,
    privacy_display: PrivacyDisplay,
    pen_button: PenButton,
}

#[derive(Serialize)]
struct SnapshotBody<'a> {
    display: &'a Display,
    thermal: &'a Thermal,
    cpu: &'a Cpu,
    gpu: &'a Gpu,
    memory: &'a Memory,
    bridges: &'a Bridges,
    privacy_display: &'a PrivacyDisplay,
    pen_button: &'a PenButton,
}

struct Policy {
    dir: PathBuf,
    cpus: Vec<u32>,
    name: String,
    max_mhz: Option<u64>,
}

struct HostSample {
    last: Option<Instant>,
    ticks: Vec<(u64, u64)>,
    swap: Option<u64>,
    cpu: Cpu,
    gpu: Gpu,
    memory: Memory,
    policies: Vec<Policy>,
    /// Lazily probed only when no `ThermalAlsLink` reporter supplies thermal readings.
    thermal_sensors: Option<Option<ThermalSensors>>,
    thermal_state: Option<&'static str>,
    soc_c: Option<f64>,
    case_c: Option<f64>,
    battery_c: Option<f64>,
    battery_pct: Option<u32>,
    battery_ma: Option<i64>,
    battery_units: Units,
}

fn number<T: std::str::FromStr>(path: &Path) -> Option<T> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn keyed_number(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| line.strip_prefix(key)?.split_whitespace().next()?.parse().ok())
}

fn busy(previous: &[(u64, u64)], now: &[(u64, u64)], cpus: impl Iterator<Item = usize>) -> Option<f64> {
    let (used, all) = cpus
        .filter_map(|i| {
            let ((b0, a0), (b1, a1)) = (previous.get(i)?, now.get(i)?);
            // Exclude a newly online CPU's lifetime counters and reset/offline counters.
            if *a0 == 0 || a1 <= a0 {
                return None;
            }
            Some((b1.checked_sub(*b0)?.min(a1 - a0), a1 - a0))
        })
        .fold((0, 0), |(b, a), (used, all)| (b + used, a + all));
    (all != 0).then(|| used as f64 * 100.0 / all as f64)
}

impl HostSample {
    fn new(root: &Path) -> Self {
        let mut policies = Vec::new();
        if let Ok(entries) = fs::read_dir(root.join("sys/devices/system/cpu/cpufreq")) {
            for entry in entries.flatten() {
                let dir = entry.path();
                let Some(text) = fs::read_to_string(dir.join("related_cpus")).ok() else { continue };
                let mut cpus = cpu_list(&text);
                cpus.sort_unstable();
                cpus.dedup();
                let Some(first) = cpus.first() else { continue };
                let last = cpus.last().unwrap_or(first);
                let name = if cpus.len() == 1 {
                    format!("cpu{first}")
                } else if (*first..=*last).eq(cpus.iter().copied()) {
                    format!("cpu{first}-{last}")
                } else {
                    let names: Vec<_> = cpus.iter().map(u32::to_string).collect();
                    format!("cpu{}", names.join(","))
                };
                let max_mhz = number::<u64>(&dir.join("cpuinfo_max_freq")).map(|khz| khz / 1000);
                policies.push(Policy { dir, cpus, name, max_mhz });
            }
        }
        policies.sort_unstable_by_key(|policy| policy.cpus[0]);
        let gpu_max = number::<u64>(&root.join("sys/class/kgsl/kgsl-3d0/max_gpuclk")).map(|hz| hz / 1_000_000);
        Self {
            last: None,
            ticks: Vec::new(),
            swap: None,
            cpu: Cpu::default(),
            gpu: Gpu { max_mhz: gpu_max, ..Gpu::default() },
            memory: Memory::default(),
            policies,
            thermal_sensors: None,
            thermal_state: None,
            soc_c: None,
            case_c: None,
            battery_c: None,
            battery_pct: None,
            battery_ma: None,
            battery_units: Units::for_current(Units::current_override()),
        }
    }

    #[cfg(test)]
    fn refresh(&mut self, root: &Path, now: Instant, page_kib: u64) {
        self.refresh_with_thermal(root, now, page_kib, true);
    }

    fn refresh_with_thermal(&mut self, root: &Path, now: Instant, page_kib: u64, read_thermal: bool) {
        let elapsed = self.last.map(|last| now.duration_since(last));
        if elapsed.is_some_and(|span| span < Duration::from_secs(1)) {
            return;
        }
        self.last = Some(now);
        let ticks = fs::read_to_string(root.join("proc/stat")).map_or_else(|_| Vec::new(), |s| cpu_ticks(&s));
        self.cpu.total_pct = busy(&self.ticks, &ticks, 0..ticks.len());
        self.cpu.clusters = self
            .policies
            .iter()
            .map(|policy| Cluster {
                name: policy.name.clone(),
                busy_pct: busy(&self.ticks, &ticks, policy.cpus.iter().map(|&i| i as usize)),
                freq_mhz: number::<u64>(&policy.dir.join("scaling_cur_freq")).map(|khz| khz / 1000),
                max_mhz: policy.max_mhz,
            })
            .collect();
        self.ticks = ticks;

        let mem = fs::read_to_string(root.join("proc/meminfo")).unwrap_or_default();
        let total = keyed_number(&mem, "MemTotal:");
        let available = keyed_number(&mem, "MemAvailable:");
        self.memory.total_mib = total.map(|kib| kib / 1024);
        self.memory.used_mib = total.zip(available).map(|(t, a)| t.saturating_sub(a) / 1024);
        let swap = fs::read_to_string(root.join("proc/vmstat")).ok().and_then(|s| keyed_number(&s, "pswpout "));
        self.memory.swap_out_kib_s = swap.zip(self.swap).zip(elapsed).and_then(|((new, old), elapsed)| {
            Some((new.checked_sub(old)? as u128 * u128::from(page_kib) * 1000 / elapsed.as_millis()) as u64)
        });
        self.swap = swap;

        let kgsl = root.join("sys/class/kgsl/kgsl-3d0");
        self.gpu.freq_mhz = number::<u64>(&kgsl.join("gpuclk")).map(|hz| hz / 1_000_000);
        self.gpu.busy_pct = fs::read_to_string(kgsl.join("gpu_busy_percentage"))
            .ok()
            .and_then(|s| s.split_whitespace().next()?.trim_end_matches('%').parse::<u32>().ok())
            .filter(|&percent| percent <= 100)
            .map(f64::from);
        let battery = root.join("sys/class/power_supply/battery");
        self.battery_pct = number::<u32>(&battery.join("capacity")).filter(|&pct| pct <= 100);
        self.battery_ma = number::<i64>(&battery.join("current_now")).map(|value| self.battery_units.current_ma(value));
        if read_thermal {
            let thermal_root = if root == Path::new("/") { "" } else { root.to_str().unwrap_or("") };
            let sensors = self.thermal_sensors.get_or_insert_with(|| ThermalSensors::find(thermal_root));
            if let Some(sensors) = sensors.as_ref() {
                let raw = sensors.read();
                let temp = |v: i32| (v != THERMAL_UNKNOWN).then(|| f64::from(v) / 10.0);
                self.soc_c = temp(raw.soc);
                self.case_c = temp(raw.skin);
                self.battery_c = temp(raw.battery);
                self.thermal_state = (self.soc_c.is_some() || self.case_c.is_some() || self.battery_c.is_some())
                    .then(|| thermal_level_name(thermal_decide(&ThermalLimits::default(), &raw, None).level));
            }
        }
    }
}

fn sanitize_log_line(line: &str) -> String {
    let mut end = line.len().min(LINE_BYTES);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].trim_end_matches(['\r', '\n']).replace(['\r', '\n'], " ")
}

fn is_sensitive_log_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("psk=") || lower.contains("password=") || lower.contains("secret=") || lower.contains("passphrase=")
}

struct LogTail {
    path: Option<PathBuf>,
    /// Kept open across polls; reopened only on rotation (inode/dev change) or read error.
    file: Option<(File, u64, u64)>,
    offset: u64,
    partial: String,
    lines: VecDeque<String>,
}

impl LogTail {
    fn for_host_root(host_root: &Path) -> Self {
        let path = if host_root == Path::new("/") { detect_xnuhost_log_path() } else { None };
        Self::new(path)
    }

    fn new(path: Option<PathBuf>) -> Self {
        Self { path, file: None, offset: 0, partial: String::new(), lines: VecDeque::with_capacity(RECENT_LINES) }
    }

    fn poll(&mut self) -> bool {
        let Some(path) = &self.path else { return false };
        let Ok(meta) = fs::metadata(path) else {
            self.file = None;
            return false;
        };
        if !meta.is_file() {
            self.file = None;
            return false;
        }
        let (dev, ino) = (meta.dev(), meta.ino());
        if self.file.as_ref().is_some_and(|&(_, cur_dev, cur_ino)| (cur_dev, cur_ino) != (dev, ino)) {
            self.file = None;
            self.offset = 0;
            self.partial.clear();
            self.lines.clear();
        }
        let len = meta.len();
        if len < self.offset {
            self.offset = 0;
            self.partial.clear();
            self.lines.clear();
        }
        if len == self.offset {
            return false;
        }
        if self.file.is_none() {
            let Ok(file) = File::open(path) else { return false };
            let Ok(fmeta) = file.metadata() else { return false };
            if !fmeta.is_file() {
                return false;
            }
            self.file = Some((file, fmeta.dev(), fmeta.ino()));
        }
        // On initial attach to a large existing log, jump to the trailing chunk.
        if self.offset == 0 && len > LOG_TAIL_CHUNK_BYTES as u64 {
            self.offset = len - LOG_TAIL_CHUNK_BYTES as u64;
        }
        let Some((file, _, _)) = self.file.as_mut() else { return false };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            self.file = None;
            return false;
        }
        let to_read = (len - self.offset).min(LOG_TAIL_CHUNK_BYTES as u64) as usize;
        let mut buf = vec![0u8; to_read];
        let Ok(n) = file.read(&mut buf) else {
            self.file = None;
            return false;
        };
        if n == 0 {
            return false;
        }
        self.offset += n as u64;
        let text = String::from_utf8_lossy(&buf[..n]);
        let mut added = false;
        for chunk in text.split_inclusive('\n') {
            self.partial.push_str(chunk);
            if chunk.ends_with('\n') {
                let raw = std::mem::take(&mut self.partial);
                let clean = sanitize_log_line(&raw);
                if !clean.is_empty() && !is_sensitive_log_line(&clean) {
                    if self.lines.len() == RECENT_LINES {
                        self.lines.pop_front();
                    }
                    self.lines.push_back(clean);
                    added = true;
                }
            } else if self.partial.len() > LINE_BYTES * 2 {
                self.partial.truncate(LINE_BYTES);
            }
        }
        added
    }

    fn has_lines(&self) -> bool {
        !self.lines.is_empty()
    }

    fn format(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            out.push_str(line);
            out.push('\n');
        }
        out
    }
}

fn detect_xnuhost_log_path() -> Option<PathBuf> {
    let fd = xh_core::log::fd();
    if fd < 0 {
        return None;
    }
    let link = PathBuf::from(format!("/proc/self/fd/{fd}"));
    let meta = fs::metadata(&link).ok()?;
    if !meta.is_file() {
        return None;
    }
    let target = fs::read_link(&link).ok()?;
    let target_str = target.to_string_lossy();
    if target_str.ends_with(" (deleted)") {
        return None;
    }
    Some(target)
}

struct Pending {
    reports: Reports,
    lines: VecDeque<String>,
    dirty: bool,
    log_dirty: bool,
    stopped: bool,
}

struct Shared {
    pending: Mutex<Pending>,
    wake: OwnedFd,
}

/// Cheap producer handle. Calls enqueue data and wake the worker only when work becomes pending.
#[derive(Clone)]
pub struct ControlReporter(Weak<Shared>);

impl std::fmt::Debug for ControlReporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControlReporter(..)")
    }
}

impl ControlReporter {
    pub fn report(&self, update: impl FnOnce(&mut Reports)) {
        let Some(shared) = self.0.upgrade() else { return };
        let mut pending = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.stopped {
            return;
        }
        update(&mut pending.reports);
        if !std::mem::replace(&mut pending.dirty, true) {
            notify(&shared.wake);
        }
    }

    /// Updates cached report fields in place without waking the worker or forcing a flash write.
    pub fn update_quiet(&self, update: impl FnOnce(&mut Reports)) {
        let Some(shared) = self.0.upgrade() else { return };
        let mut pending = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.stopped {
            return;
        }
        update(&mut pending.reports);
    }

    /// Append an event summary, flushed on the next report or on stop. Pass only guest-visible diagnostics.
    pub fn record_line(&self, line: &str) {
        let Some(shared) = self.0.upgrade() else { return };
        let line = sanitize_log_line(line);
        let mut pending = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.stopped {
            return;
        }
        if pending.lines.len() == RECENT_LINES {
            pending.lines.pop_front();
        }
        pending.lines.push_back(line);
        if !std::mem::replace(&mut pending.log_dirty, true) {
            notify(&shared.wake);
        }
    }
}

pub struct ControlLink {
    shared: Option<Arc<Shared>>,
    worker: Option<JoinHandle<()>>,
}

impl ControlLink {
    /// Start before launching the guest. Pass an absolute host sysfs/proc root, normally `/`.
    /// The callback runs on the worker and must only enqueue the existing graceful return.
    pub fn start(
        guest_root: &Path,
        host_root: &Path,
        device: String,
        initial: Reports,
        on_return: Option<Box<dyn Fn() -> io::Result<()> + Send>>,
    ) -> io::Result<Self> {
        Self::start_with_restart(guest_root, host_root, device, initial, on_return, None)
    }

    pub fn start_with_restart(
        guest_root: &Path,
        host_root: &Path,
        device: String,
        initial: Reports,
        on_return: Option<Box<dyn Fn() -> io::Result<()> + Send>>,
        on_restart: Option<Box<dyn Fn() -> io::Result<()> + Send>>,
    ) -> io::Result<Self> {
        let (dir, path, events) = open_and_watch_control_dir(guest_root, true)?;
        // SAFETY: pure descriptor creation with valid flags.
        let wake = owned_fd(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })?;
        let shared = Arc::new(Shared {
            pending: Mutex::new(Pending {
                reports: initial,
                lines: Default::default(),
                dirty: true,
                log_dirty: true,
                stopped: false,
            }),
            wake,
        });
        let worker_state = shared.clone();
        let guest_root = guest_root.to_owned();
        let host_root = host_root.to_owned();
        let worker = thread::Builder::new().name("xh-ik-control".into()).spawn(move || {
            if let Err(err) =
                monitor(&guest_root, dir, path, events, &host_root, &device, &worker_state, on_return, on_restart)
            {
                loge!("ikernel: control: worker stopped: {}", err);
            }
        })?;
        notify(&shared.wake);
        Ok(Self { shared: Some(shared), worker: Some(worker) })
    }

    pub fn reporter(&self) -> ControlReporter {
        ControlReporter(self.shared.as_ref().map(Arc::downgrade).unwrap_or_default())
    }

    pub fn stop(&mut self) {
        if let Some(shared) = self.shared.take() {
            shared.pending.lock().unwrap_or_else(|e| e.into_inner()).stopped = true;
            notify(&shared.wake);
        }
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                loge!("ikernel: control: worker panicked");
            }
        }
    }
}

impl Drop for ControlLink {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The OneOS session watcher handles this file just as it handles the volume-key chord.
pub fn request_session_return(session: &Path) -> io::Result<()> {
    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(session.join(REQUEST)) {
        Ok(mut file) => file.write_all(b"OneiOS.app requested return to Android\n"),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

fn control_dir(root: &Path) -> io::Result<File> {
    let flags = libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let mut dir = OpenOptions::new().read(true).custom_flags(flags).open(root)?;
    for part in RUN_DIR.split('/') {
        let name = CString::new(part).map_err(|_| ErrorKind::InvalidInput)?;
        // SAFETY: descriptor is an open directory, and name is a single path component.
        let status = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o755) };
        if status < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::AlreadyExists {
                return Err(err);
            }
        }
        // SAFETY: descriptor and name are valid. O_NOFOLLOW prevents escapes through guest symlinks.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
        dir = File::from(owned_fd(fd)?);
        if part == "oneios" || part == "run" {
            dir.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
    }
    // ikernel emulates Darwin uid/gid with this xattr. Guest mobile owns the directory and can create the request.
    let owner = [501u32, 501u32];
    // SAFETY: a live directory descriptor and an 8-byte owner value.
    if unsafe { libc::fsetxattr(dir.as_raw_fd(), c"user.idroid.owner".as_ptr(), owner.as_ptr().cast(), 8, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(dir)
}

fn open_existing_control_dir(root: &Path) -> io::Result<File> {
    let flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut dir = OpenOptions::new().read(true).custom_flags(flags).open(root)?;
    for part in RUN_DIR.split('/') {
        let name = CString::new(part).map_err(|_| ErrorKind::InvalidInput)?;
        // SAFETY: descriptor and single path component are valid; O_NOFOLLOW blocks guest symlinks.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        dir = File::from(owned_fd(fd)?);
    }
    Ok(dir)
}

fn open_and_watch_control_dir(guest_root: &Path, clean_stale: bool) -> io::Result<(Arc<File>, PathBuf, OwnedFd)> {
    let dir = control_dir(guest_root)?;
    // SAFETY: the directory descriptor stays open while this worker owns the session.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Pin the directory for all path operations, including the watch. Renames of guest
    // ancestors cannot redirect host writes.
    let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    if clean_stale {
        for name in [
            REQUEST,
            RESTART,
            ATTEST,
            ATTEST_REPLY,
            WIFI,
            WIFI_REPLY,
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            PEN_BUTTON,
            PEN_BUTTON_REPLY,
        ] {
            remove_if_present(&path.join(name))?;
        }
    }
    // SAFETY: pure descriptor creation with valid flags.
    let events = owned_fd(unsafe { libc::inotify_init1(libc::IN_CLOEXEC) })?;
    let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| ErrorKind::InvalidInput)?;
    // SAFETY: both the descriptor and path remain valid across the call.
    if unsafe {
        libc::inotify_add_watch(
            events.as_raw_fd(),
            cpath.as_ptr(),
            libc::IN_ONLYDIR | libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((Arc::new(dir), path, events))
}

/// Verifies `guest_root/RUN_DIR` still exists on the same inode as `dir`. If it was removed or replaced,
/// recreates the directory with 0755 permissions, re-acquires the lock, and re-arms the inotify watch.
fn ensure_control_dir(
    guest_root: &Path,
    dir: &mut Arc<File>,
    path: &mut PathBuf,
    events: &mut OwnedFd,
) -> io::Result<bool> {
    let pinned = dir.metadata()?;
    let intact = open_existing_control_dir(guest_root)
        .and_then(|live| live.metadata())
        .is_ok_and(|live| (live.dev(), live.ino()) == (pinned.dev(), pinned.ino()));
    if intact {
        return Ok(false);
    }
    let (new_dir, new_path, new_events) = open_and_watch_control_dir(guest_root, false)?;
    *dir = new_dir;
    *path = new_path;
    *events = new_events;
    logi!("ikernel: control: recreated {} and re-armed inotify watch", RUN_DIR);
    Ok(true)
}

fn owned_fd(raw: i32) -> io::Result<OwnedFd> {
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: caller transfers a newly opened descriptor on success.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn notify(wake: &OwnedFd) {
    let one = 1u64.to_ne_bytes();
    loop {
        // SAFETY: the eventfd expects exactly eight bytes.
        if unsafe { libc::write(wake.as_raw_fd(), one.as_ptr().cast(), one.len()) } >= 0 {
            return;
        }
        if io::Error::last_os_error().kind() != ErrorKind::Interrupted {
            return; // EAGAIN means the eventfd is already signaled.
        }
    }
}

fn read_fd(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: valid descriptor and writable buffer of the supplied size.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    // Unique even when a prior session died mid-write. O_EXCL never opens a guest-created symlink.
    let template = dir.join(format!(".{name}.XXXXXX"));
    let mut temp =
        CString::new(template.as_os_str().as_bytes()).map_err(|_| ErrorKind::InvalidInput)?.into_bytes_with_nul();
    // SAFETY: the mutable, NUL-terminated template ends in six Xs. O_CLOEXEC keeps the fd out of guest children.
    let fd = unsafe { libc::mkostemp(temp.as_mut_ptr().cast(), libc::O_CLOEXEC) };
    let mut file = File::from(owned_fd(fd)?);
    let temp = Path::new(std::ffi::OsStr::from_bytes(&temp[..temp.len() - 1]));
    let result = (|| {
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        fs::rename(temp, dir.join(name))
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

#[derive(Default)]
struct Requests {
    returning: bool,
    restarting: bool,
    attest: bool,
    wifi: bool,
    privacy_display: bool,
    pen_button: bool,
    watch_lost: bool,
}

fn read_request(path: &Path) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file() || meta.nlink() != 1 {
        return Ok(None);
    }
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.nlink() != 1 || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Ok(None);
    }
    fs::remove_file(path)?;
    let mut bytes = Vec::new();
    const LIMIT: u64 = 8192;
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        bytes.clear();
    }
    Ok(Some(bytes))
}

fn wifi_request(dir: &Path) -> io::Result<()> {
    let Some(bytes) = read_request(&dir.join(WIFI))? else { return Ok(()) };
    #[derive(serde::Deserialize)]
    struct Action {
        action: String,
    }
    let message = if serde_json::from_slice::<Action>(&bytes).is_ok_and(|a| a.action == "import_wifi") {
        logi!("ikernel: control: guest requested opt-in Wi-Fi import");
        "opt-in Wi-Fi import is not staged in this takeover session; join networks directly in iOS Settings -> Wi-Fi"
    } else {
        "invalid import_wifi request"
    };
    atomic_write(dir, WIFI_REPLY, json!({"version":1,"ok":false,"message":message}).to_string().as_bytes())
}

fn privacy_display_supported(device: &str) -> bool {
    device.contains("SM-S948") || device.contains("Galaxy S26 Ultra")
}

fn privacy_display_path(host_root: &Path) -> PathBuf {
    host_root.join(PRIVACY_DISPLAY_NODE)
}

/// The S26 Ultra panel exposes its privacy mode through `/sys/class/lcd/panel/screen_mode`:
/// two integers, `mode level`, where mode 0 is off, 1 is full privacy, and 2..5 are partial modes.
fn parse_privacy_display(text: &str) -> Option<(i32, i32)> {
    let mut fields = text.split_whitespace();
    let mode = fields.next()?.parse::<i32>().ok()?;
    let level = fields.next()?.parse::<i32>().ok()?;
    ((0..=5).contains(&mode) && (0..=9).contains(&level)).then_some((mode, level))
}

fn read_privacy_display(host_root: &Path, device: &str) -> PrivacyDisplay {
    if !privacy_display_supported(device) {
        return PrivacyDisplay::default();
    }
    let Ok(text) = fs::read_to_string(privacy_display_path(host_root)) else { return PrivacyDisplay::default() };
    let Some((mode, level)) = parse_privacy_display(&text) else { return PrivacyDisplay::default() };
    PrivacyDisplay { available: true, enabled: mode != 0, mode: Some(mode), level: Some(level) }
}

fn set_privacy_display(
    host_root: &Path,
    device: &str,
    enable: Option<bool>,
    level: Option<i32>,
) -> Result<PrivacyDisplay, String> {
    if !privacy_display_supported(device) {
        return Err("Privacy Display is only supported on Galaxy S26 Ultra".into());
    }
    let path = privacy_display_path(host_root);
    let current = fs::read_to_string(&path).map_err(|e| format!("cannot read Privacy Display node: {e}"))?;
    let Some((current_mode, current_level)) = parse_privacy_display(&current) else {
        return Err("unexpected Privacy Display node contents".into());
    };
    if let Some(value) = level {
        if !(0..=1).contains(&value) {
            return Err("Privacy Display level must be 0 or 1".into());
        }
    }
    let target_mode = match enable {
        Some(true) => 1,
        Some(false) => 0,
        None => current_mode,
    };
    let target_level = level.unwrap_or(current_level);
    if current_mode != target_mode || current_level != target_level {
        fs::write(&path, format!("{target_mode} {target_level}\n"))
            .map_err(|e| format!("cannot write Privacy Display node: {e}"))?;
    }
    let after = fs::read_to_string(&path).map_err(|e| format!("cannot read Privacy Display node: {e}"))?;
    let Some((mode, level)) = parse_privacy_display(&after) else {
        return Err("Privacy Display node readback is invalid".into());
    };
    if mode != target_mode || level != target_level {
        return Err(format!("Privacy Display did not change (mode {mode}, level {level})"));
    }
    Ok(PrivacyDisplay { available: true, enabled: mode != 0, mode: Some(mode), level: Some(level) })
}

fn pen_button_request(dir: &Path) -> io::Result<()> {
    let Some(bytes) = read_request(&dir.join(PEN_BUTTON))? else { return Ok(()) };
    #[derive(serde::Deserialize)]
    struct Action {
        action: String,
        #[serde(alias = "button_action", alias = "pen_action")]
        mapping: Option<String>,
        request_id: Option<String>,
    }
    let request = serde_json::from_slice::<Action>(&bytes);
    let mut reply = match &request {
        Ok(action) if action.action == "pen_button" => match action.mapping.as_deref().and_then(PenButtonAction::parse)
        {
            Some(mapping) => {
                pen_link::set_button_action(mapping);
                logi!("ikernel: control: S Pen side button action set to {}", mapping.as_str());
                json!({
                    "version": 1,
                    "ok": true,
                    "mapping": mapping.as_str(),
                    "message": format!("S Pen side button: {}", mapping.label()),
                })
            }
            None => json!({"version": 1, "ok": false, "message": "invalid pen_button mapping"}),
        },
        _ => json!({"version": 1, "ok": false, "message": "invalid pen_button request"}),
    };
    if let Ok(Action { request_id: Some(id), .. }) = request {
        reply["request_id"] = json!(id);
    }
    atomic_write(dir, PEN_BUTTON_REPLY, reply.to_string().as_bytes())
}

fn privacy_display_request(dir: &Path, host_root: &Path, device: &str) -> io::Result<()> {
    let Some(bytes) = read_request(&dir.join(PRIVACY_DISPLAY))? else { return Ok(()) };
    #[derive(serde::Deserialize)]
    struct Action {
        action: String,
        request_id: Option<String>,
        #[serde(alias = "enabled")]
        enable: Option<bool>,
        level: Option<i32>,
    }
    let request = serde_json::from_slice::<Action>(&bytes);
    let mut reply = match &request {
        Ok(action) if action.action == "privacy_display" && (action.enable.is_some() || action.level.is_some()) => {
            match set_privacy_display(host_root, device, action.enable, action.level) {
                Ok(state) => {
                    let message = match (state.enabled, state.level) {
                        (true, Some(1)) => "Privacy Display on (maximum)",
                        (true, _) => "Privacy Display on",
                        (false, _) => "Privacy Display off",
                    };
                    logi!(
                        "ikernel: control: {} (mode {}, level {})",
                        message,
                        state.mode.unwrap_or(-1),
                        state.level.unwrap_or(-1)
                    );
                    json!({"version":1,"ok":true,"enabled":state.enabled,"mode":state.mode,"level":state.level,"message":message})
                }
                Err(err) => {
                    loge!("ikernel: control: Privacy Display request: {}", err);
                    json!({"version":1,"ok":false,"message":err})
                }
            }
        }
        _ => json!({"version":1,"ok":false,"message":"invalid privacy_display request"}),
    };
    if let Ok(Action { request_id: Some(id), .. }) = request {
        reply["request_id"] = json!(id);
    }
    atomic_write(dir, PRIVACY_DISPLAY_REPLY, reply.to_string().as_bytes())
}

// SHA-256 with reusable full prefix blocks. Only the suffix and decimal counter
// need padding and compression for each attempt.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (word, &bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(bytes);
    }
    for i in 16..64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, word) in K.into_iter().zip(w) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t1 = h.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(k).wrapping_add(word);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        [a, b, c, d, e, f, g, h] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    for (out, n) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *out = out.wrapping_add(n);
    }
}

struct ShaPrefix<'a> {
    state: [u32; 8],
    tail: &'a [u8],
    len: usize,
}
impl<'a> ShaPrefix<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut state =
            [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        let (blocks, tail) = data.as_chunks::<64>();
        for block in blocks {
            compress(&mut state, block);
        }
        Self { state, tail, len: data.len() }
    }
    fn finish(&self, decimal: &[u8]) -> [u32; 8] {
        let mut state = self.state;
        let mut pad = [0u8; 128];
        let n = self.tail.len() + decimal.len();
        pad[..self.tail.len()].copy_from_slice(self.tail);
        pad[self.tail.len()..n].copy_from_slice(decimal);
        pad[n] = 0x80;
        let end = if n < 56 { 64 } else { 128 };
        pad[end - 8..end].copy_from_slice(&(((self.len + decimal.len()) as u64) * 8).to_be_bytes());
        for block in pad[..end].as_chunks::<64>().0 {
            compress(&mut state, block);
        }
        state
    }
}
fn hex(words: [u32; 8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for word in words {
        write!(out, "{word:08x}").unwrap();
    }
    out
}
fn sha256(text: &str) -> String {
    hex(ShaPrefix::new(text.as_bytes()).finish(&[]))
}

#[derive(serde::Deserialize)]
struct Challenge {
    action: String,
    nonce: String,
    sig: String,
    expires_at: String,
    difficulty: u64,
}

struct Job {
    dir: Arc<File>,
    bytes: Vec<u8>,
    metrics: String,
}
impl Snapshot<'_> {
    fn metrics(&self) -> String {
        let d = self.display;
        let t = &self.thermal;
        json!({"engine":self.engine,"device":self.device,"uptime_s":self.uptime_s,
        "display":{"target_hz":d.target_hz,"fps":d.fps,"vrr":d.vrr,"aod":d.aod,"dt2w":d.dt2w},
        "thermal":{"state":t.state,"soc_c":t.soc_c,"case_c":t.case_c,"battery_c":t.battery_c},
        "memory":self.memory,"bridges":self.bridges})
        .to_string()
    }
}

fn attest(device: &str, job: Job, shared: &Shared) -> io::Result<()> {
    use std::fmt::Write;
    let dir_path = PathBuf::from(format!("/proc/self/fd/{}", job.dir.as_raw_fd()));
    let dir = dir_path.as_path();
    let refuse =
        |message: &str| atomic_write(dir, ATTEST_REPLY, json!({"ok":false,"message":message}).to_string().as_bytes());
    let Ok(ch) = serde_json::from_slice::<Challenge>(&job.bytes) else { return refuse("invalid attest request") };
    if ch.action != "attest" || ch.nonce.trim().is_empty() || ch.sig.trim().is_empty() {
        return refuse("invalid attest request");
    }
    let difficulty = ch.difficulty.min(24) as u32;
    let fp = sha256(&format!("oneios-host-model-v1:{device}"));
    let metrics_sha256 = sha256(&job.metrics);
    let prefix = format!("oneios-report-v1:{}:{fp}::{metrics_sha256}:", ch.nonce);
    let base = ShaPrefix::new(prefix.as_bytes());
    let mut decimal = String::with_capacity(10);
    let start = Instant::now();
    for counter in 0u32..(1 << 27) {
        if counter % 1024 == 0 {
            if shared.pending.lock().unwrap_or_else(|e| e.into_inner()).stopped {
                return Ok(());
            }
            if start.elapsed() >= Duration::from_secs(12) {
                break;
            }
        }
        decimal.clear();
        write!(decimal, "{counter}").unwrap();
        let digest = base.finish(decimal.as_bytes());
        if digest[0].leading_zeros() < difficulty {
            continue;
        }
        let hash = hex(digest);
        let proof = json!({"version":1,"nonce":ch.nonce,"sig":ch.sig,"expires_at":ch.expires_at,
            "difficulty":difficulty,"device_fp":fp,"bundle_sha256":"","metrics_sha256":metrics_sha256,
            "counter":counter,"pow_hash":hash,"hash":hash});
        let response = json!({"ok":true,"metrics":job.metrics,"attestation":proof.to_string(),"fingerprint":fp});
        atomic_write(dir, ATTEST_REPLY, response.to_string().as_bytes())?;
        logi!("ikernel: control: attested tracker challenge (difficulty={})", difficulty);
        return Ok(());
    }
    refuse("proof of work budget exhausted")
}

fn request_events(events: &OwnedFd) -> io::Result<Requests> {
    let mut buffer = [0u8; 4096];
    let n = read_fd(events, &mut buffer)?;
    let header = std::mem::size_of::<libc::inotify_event>();
    let mut records = &buffer[..n];
    let mut requested = Requests::default();
    while records.len() >= header {
        // SAFETY: the remaining bytes cover an entire header, with no alignment guarantee.
        let event = unsafe { std::ptr::read_unaligned(records.as_ptr().cast::<libc::inotify_event>()) };
        let end = header + event.len as usize;
        if end > records.len() {
            return Err(io::Error::other("truncated inotify event"));
        }
        if event.mask & (libc::IN_IGNORED | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF) != 0 {
            requested.watch_lost = true;
            records = &records[end..];
            continue;
        }
        let name = records[header..end].split(|&byte| byte == 0).next().unwrap_or_default();
        let overflow = event.mask & libc::IN_Q_OVERFLOW != 0;
        requested.returning |= overflow || name == REQUEST.as_bytes();
        requested.restarting |= overflow || name == RESTART.as_bytes();
        requested.attest |= overflow || name == ATTEST.as_bytes();
        requested.wifi |= overflow || name == WIFI.as_bytes();
        requested.privacy_display |= overflow || name == PRIVACY_DISPLAY.as_bytes();
        requested.pen_button |= overflow || name == PEN_BUTTON.as_bytes();
        records = &records[end..];
    }
    Ok(requested)
}

fn take_request(path: &Path) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if !meta.is_file() || meta.nlink() != 1 || meta.len() == 0 {
        return Ok(false);
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn monitor(
    guest_root: &Path,
    mut dir: Arc<File>,
    mut path: PathBuf,
    mut events: OwnedFd,
    host_root: &Path,
    device: &str,
    shared: &Shared,
    on_return: Option<Box<dyn Fn() -> io::Result<()> + Send>>,
    on_restart: Option<Box<dyn Fn() -> io::Result<()> + Send>>,
) -> io::Result<()> {
    let mut on_return = on_return;
    let mut on_restart = on_restart;
    let started = Instant::now();
    let mut host = HostSample::new(host_root);
    let mut log_tail = LogTail::for_host_root(host_root);
    // SAFETY: _SC_PAGESIZE takes no additional arguments.
    let page_kib = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1024) as u64 / 1024;
    let mut first_snapshot = true;
    let mut last_telemetry_body: Option<Vec<u8>> = None;
    let mut last_log: Option<String> = None;
    thread::scope(|scope| {
        let (jobs, queue) = std::sync::mpsc::sync_channel::<Job>(1);
        thread::Builder::new().name("xh-ik-attest".into()).spawn_scoped(scope, move || {
            while let Ok(job) = queue.recv() {
                if let Err(err) = attest(device, job, shared) {
                    loge!("ikernel: control: attestation: {}", err);
                }
            }
        })?;

        loop {
            let mut fds = [
                libc::pollfd { fd: shared.wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: events.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            // SAFETY: two live descriptors. Bounded timeout refreshes host telemetry, tails logs, and guards the dir.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, REFRESH_MS) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let timed_out = ready == 0;
            let requests = if fds[1].revents != 0 { request_events(&events)? } else { Requests::default() };
            let recreated = match ensure_control_dir(guest_root, &mut dir, &mut path, &mut events) {
                Ok(recreated) => recreated,
                Err(err) => {
                    loge!("ikernel: control: verify {}: {}", RUN_DIR, err);
                    false
                }
            };
            if recreated {
                last_telemetry_body = None;
                last_log = None;
            }
            if requests.watch_lost && !recreated {
                if let Ok((new_dir, new_path, new_events)) = open_and_watch_control_dir(guest_root, false) {
                    dir = new_dir;
                    path = new_path;
                    events = new_events;
                    logi!("ikernel: control: re-armed inotify watch on {}", RUN_DIR);
                }
            }
            let challenge = if requests.attest {
                match read_request(&path.join(ATTEST)) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        loge!("ikernel: control: attest request: {}", err);
                        None
                    }
                }
            } else {
                None
            };
            if fds[0].revents != 0 || challenge.is_some() || timed_out || recreated {
                if fds[0].revents != 0 {
                    read_fd(&shared.wake, &mut [0u8; 8])?;
                }
                let tail_grew = log_tail.poll();
                let (reports, log, stopped) = {
                    let mut pending = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
                    let want_snapshot =
                        std::mem::take(&mut pending.dirty) || challenge.is_some() || timed_out || recreated;
                    let reports = want_snapshot.then(|| pending.reports.clone());
                    let want_log = std::mem::take(&mut pending.log_dirty) || tail_grew || recreated;
                    let log = want_log.then(|| {
                        if log_tail.has_lines() {
                            log_tail.format()
                        } else {
                            let mut log = String::new();
                            for line in &pending.lines {
                                log.push_str(line);
                                log.push('\n');
                            }
                            log
                        }
                    });
                    (reports, log, pending.stopped)
                };
                if let Some(reports) = reports {
                    let now = Instant::now();
                    let has_reported_thermal = reports.thermal.soc_c.is_some()
                        || reports.thermal.case_c.is_some()
                        || reports.thermal.battery_c.is_some();
                    host.refresh_with_thermal(host_root, now, page_kib, !has_reported_thermal);
                    let thermal = Thermal {
                        state: reports.thermal.state.or(host.thermal_state),
                        soc_c: reports.thermal.soc_c.or(host.soc_c),
                        case_c: reports.thermal.case_c.or(host.case_c),
                        battery_c: reports.thermal.battery_c.or(host.battery_c),
                        battery_pct: reports.thermal.battery_pct.or(host.battery_pct),
                        battery_ma: reports.thermal.battery_ma.or(host.battery_ma),
                    };
                    let privacy_display = read_privacy_display(host_root, device);
                    let pen_button = pen_button();
                    let body = serde_json::to_vec(&SnapshotBody {
                        display: &reports.display,
                        thermal: &thermal,
                        cpu: &host.cpu,
                        gpu: &host.gpu,
                        memory: &host.memory,
                        bridges: &reports.bridges,
                        privacy_display: &privacy_display,
                        pen_button: &pen_button,
                    })
                    .ok();
                    let snapshot = Snapshot {
                        version: 1,
                        timestamp_ms: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
                            as u64,
                        uptime_s: now.duration_since(started).as_secs(),
                        device,
                        engine: "ikernel",
                        display: &reports.display,
                        thermal,
                        cpu: &host.cpu,
                        gpu: &host.gpu,
                        memory: &host.memory,
                        bridges: &reports.bridges,
                        privacy_display,
                        pen_button,
                    };
                    if let Some(bytes) = challenge {
                        if !stopped
                            && jobs.try_send(Job { dir: dir.clone(), bytes, metrics: snapshot.metrics() }).is_err()
                        {
                            let busy = br#"{"ok":false,"message":"tracker challenge queue full"}"#;
                            if let Err(err) = atomic_write(&path, ATTEST_REPLY, busy) {
                                loge!("ikernel: control: tracker refusal: {}", err);
                            }
                        }
                    }
                    let changed = body.as_ref().is_none_or(|b| last_telemetry_body.as_deref() != Some(b.as_slice()));
                    if changed {
                        let result = serde_json::to_vec(&snapshot)
                            .map_err(io::Error::other)
                            .and_then(|bytes| atomic_write(&path, "telemetry.json", &bytes));
                        if let Err(err) = result {
                            loge!("ikernel: control: telemetry.json: {}", err);
                        } else {
                            last_telemetry_body = body;
                            if std::mem::take(&mut first_snapshot) {
                                logi!("ikernel: control: telemetry.json v1 published at {}", RUN_DIR);
                            }
                        }
                    }
                }
                if let Some(log) = log {
                    if last_log.as_deref() != Some(log.as_str()) {
                        if let Err(err) = atomic_write(&path, "recent.log", log.as_bytes()) {
                            loge!("ikernel: control: recent.log: {}", err);
                        } else {
                            last_log = Some(log);
                        }
                    }
                }
                if stopped {
                    return Ok(());
                }
            }
            if requests.wifi {
                if let Err(err) = wifi_request(&path) {
                    loge!("ikernel: control: import_wifi request: {}", err);
                }
            }
            if requests.privacy_display {
                match privacy_display_request(&path, host_root, device) {
                    Ok(()) => {
                        shared.pending.lock().unwrap_or_else(|e| e.into_inner()).dirty = true;
                        notify(&shared.wake);
                    }
                    Err(err) => loge!("ikernel: control: privacy_display request: {}", err),
                }
            }
            if requests.pen_button {
                match pen_button_request(&path) {
                    Ok(()) => {
                        shared.pending.lock().unwrap_or_else(|e| e.into_inner()).dirty = true;
                        notify(&shared.wake);
                    }
                    Err(err) => loge!("ikernel: control: pen_button request: {}", err),
                }
            }
            if requests.restarting {
                let request = path.join(RESTART);
                match take_request(&request) {
                    Ok(true) => {
                        if let Some(callback) = &on_restart {
                            match callback() {
                                Ok(()) => {
                                    on_restart = None;
                                    logi!("ikernel: control: guest asked to restart (restart.request)");
                                }
                                Err(err) => loge!("ikernel: control: guest restart failed: {}", err),
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(err) => loge!("ikernel: control: reading guest restart request: {}", err),
                }
            }
            if requests.returning {
                let request = path.join(REQUEST);
                match take_request(&request) {
                    Ok(true) => {
                        if let Some(callback) = &on_return {
                            match callback() {
                                Ok(()) => {
                                    on_return = None;
                                    logi!("ikernel: control: guest asked to return (session/return.request)");
                                }
                                Err(err) => loge!("ikernel: control: guest return failed: {}", err),
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(err) => loge!("ikernel: control: reading guest return request: {}", err),
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::io::{Read, Seek, SeekFrom};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    #[test]
    fn sha256_vectors() {
        assert_eq!(sha256(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        for len in [55, 56, 63, 64, 119, 120, 127, 128] {
            let text = "a".repeat(len);
            assert_eq!(sha256(&text), crate::imageset::hex(&crate::imageset::sha256(text.as_bytes())));
        }
    }

    // Watch the old inode for replacement so a partial in-place write cannot pass.
    fn exchange(dir: &Path, name: &str, reply: &str, bytes: &[u8]) -> Value {
        let path = dir.join(reply);
        fs::write(&path, "stale").unwrap();
        let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid flags and a live, NUL-terminated path.
        let events = owned_fd(unsafe { libc::inotify_init1(libc::IN_CLOEXEC) }).unwrap();
        // SAFETY: the descriptor and path are valid for this call.
        assert!(unsafe { libc::inotify_add_watch(events.as_raw_fd(), cpath.as_ptr(), libc::IN_DELETE_SELF) } >= 0);
        atomic_write(dir, name, bytes).unwrap();
        let mut fd = libc::pollfd { fd: events.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: a single live descriptor, bounded event wait.
        assert_eq!(unsafe { libc::poll(&mut fd, 1, 3000) }, 1);
        assert!(!dir.join(name).exists());
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o644);
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn live_attestation_binds_exact_metrics_and_decimal_counter() {
        let fixture = Fixture::new();
        let link = fixture.start(None);
        link.reporter().report(|r| r.display.fps = Some(77.5));
        let response = exchange(
            &fixture.run_dir(),
            ATTEST,
            ATTEST_REPLY,
            br#"{"action":"attest","nonce":"abc","sig":"test","expires_at":"later","difficulty":8}"#,
        );
        assert_eq!(response["ok"], true);
        let metrics = response["metrics"].as_str().unwrap();
        let data: Value = serde_json::from_str(metrics).unwrap();
        assert_eq!(data["display"]["fps"], 77.5);
        assert_eq!(data["bridges"]["bt"], "ready");
        assert!(data["thermal"].get("battery_ma").is_none());
        let proof: Value = serde_json::from_str(response["attestation"].as_str().unwrap()).unwrap();
        let fp = response["fingerprint"].as_str().unwrap();
        assert_eq!(fp.len(), 64);
        assert_eq!(proof["device_fp"], fp);
        assert_eq!(proof["bundle_sha256"], "");
        assert_eq!(proof["nonce"], "abc");
        assert_eq!(proof["sig"], "test");
        assert_eq!(proof["expires_at"], "later");
        assert_eq!(proof["difficulty"], 8);
        let digest = crate::imageset::hex(&crate::imageset::sha256(metrics.as_bytes()));
        assert_eq!(proof["metrics_sha256"], digest);
        let input = format!("oneios-report-v1:abc:{fp}::{digest}:{}", proof["counter"].as_u64().unwrap());
        let hash = crate::imageset::sha256(input.as_bytes());
        assert_eq!(hash[0], 0);
        assert_eq!(proof["pow_hash"], crate::imageset::hex(&hash));
        assert_eq!(proof["hash"], proof["pow_hash"]);
    }

    #[test]
    fn guest_actions_reject_links_and_bad_json_and_clear_stale_files() {
        let fixture = Fixture::new();
        let dir = fixture.run_dir();
        fs::create_dir_all(&dir).unwrap();
        let names = [
            ATTEST,
            ATTEST_REPLY,
            WIFI,
            WIFI_REPLY,
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            PEN_BUTTON,
            PEN_BUTTON_REPLY,
        ];
        for name in names {
            fs::write(dir.join(name), "stale").unwrap();
        }
        let _link = fixture.start(None);
        for name in names {
            assert!(!dir.join(name).exists());
        }
        let outside = fixture.0.join("outside");
        fs::write(&outside, "untouched").unwrap();
        for (name, reply) in [
            (ATTEST, ATTEST_REPLY),
            (WIFI, WIFI_REPLY),
            (PRIVACY_DISPLAY, PRIVACY_DISPLAY_REPLY),
            (PEN_BUTTON, PEN_BUTTON_REPLY),
        ] {
            let path = dir.join(name);
            std::os::unix::fs::symlink(&outside, &path).unwrap();
            assert!(read_request(&path).unwrap().is_none());
            fs::remove_file(path).unwrap();
            assert_eq!(exchange(&dir, name, reply, b"{")["ok"], false);
            assert_eq!(exchange(&dir, name, reply, br#"{"action":"wrong"}"#)["ok"], false);
        }
        for (nonce, sig) in [("", "s"), ("n", "")] {
            let req = json!({"action":"attest","nonce":nonce,"sig":sig,"expires_at":"later","difficulty":0});
            assert_eq!(exchange(&dir, ATTEST, ATTEST_REPLY, req.to_string().as_bytes())["ok"], false);
        }
        let reply = exchange(&dir, WIFI, WIFI_REPLY, br#"{"action":"import_wifi"}"#);
        assert_eq!(reply["version"], 1);
        assert_eq!(reply["ok"], false);
        assert!(reply["message"].as_str().unwrap().contains("not staged"));
        assert_eq!(fs::read_to_string(outside).unwrap(), "untouched");
    }

    #[test]
    fn privacy_display_toggles_s26_panel_node_and_reports_state() {
        let fixture = Fixture::new();
        let node = fixture.0.join(PRIVACY_DISPLAY_NODE);
        fs::create_dir_all(node.parent().unwrap()).unwrap();
        fs::write(&node, "0 1\n").unwrap();
        let _link = fixture.start_for("Galaxy S26 Ultra (SM-S948B)", None);

        let reply = exchange(
            &fixture.run_dir(),
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            br#"{"action":"privacy_display","enable":true,"request_id":"enable-1"}"#,
        );
        assert_eq!(reply["request_id"], "enable-1");
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["enabled"], true);
        assert_eq!(reply["mode"], 1);
        assert_eq!(reply["level"], 1);
        assert_eq!(fs::read_to_string(&node).unwrap(), "1 1\n");

        let telemetry = fixture.run_dir().join("telemetry.json");
        let mut snapshot = Value::Null;
        for _ in 0..200 {
            if let Ok(bytes) = fs::read(&telemetry) {
                if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                    if value["privacy_display"]["enabled"] == true {
                        snapshot = value;
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(snapshot["privacy_display"]["available"], true);
        assert_eq!(snapshot["privacy_display"]["enabled"], true);
        assert_eq!(snapshot["privacy_display"]["mode"], 1);
        assert_eq!(snapshot["privacy_display"]["level"], 1);

        let reply = exchange(
            &fixture.run_dir(),
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            br#"{"action":"privacy_display","level":0}"#,
        );
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["enabled"], true);
        assert_eq!(reply["mode"], 1);
        assert_eq!(reply["level"], 0);
        assert_eq!(fs::read_to_string(&node).unwrap(), "1 0\n");

        let reply = exchange(
            &fixture.run_dir(),
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            br#"{"action":"privacy_display","enable":false}"#,
        );
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["enabled"], false);
        assert_eq!(reply["level"], 0);
        assert_eq!(fs::read_to_string(&node).unwrap(), "0 0\n");

        let reply = exchange(
            &fixture.run_dir(),
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            br#"{"action":"privacy_display","enable":true}"#,
        );
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["level"], 0);
        assert_eq!(fs::read_to_string(&node).unwrap(), "1 0\n");

        let reply = exchange(
            &fixture.run_dir(),
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            br#"{"action":"privacy_display","level":1}"#,
        );
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["mode"], 1);
        assert_eq!(reply["level"], 1);
        assert_eq!(fs::read_to_string(&node).unwrap(), "1 1\n");

        let reply = exchange(
            &fixture.run_dir(),
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            br#"{"action":"privacy_display","level":2,"request_id":"bad-level"}"#,
        );
        assert_eq!(reply["request_id"], "bad-level");
        assert_eq!(reply["ok"], false);
        assert_eq!(fs::read_to_string(&node).unwrap(), "1 1\n");

        let reply =
            exchange(&fixture.run_dir(), PRIVACY_DISPLAY, PRIVACY_DISPLAY_REPLY, br#"{"action":"privacy_display"}"#);
        assert_eq!(reply["ok"], false);
    }

    #[test]
    fn pen_button_request_sets_mapping_and_publishes_it() {
        let fixture = Fixture::new();
        let _link = fixture.start(None);

        let reply = exchange(
            &fixture.run_dir(),
            PEN_BUTTON,
            PEN_BUTTON_REPLY,
            br#"{"action":"pen_button","mapping":"media_play_pause","request_id":"pen-1"}"#,
        );
        assert_eq!(reply["request_id"], "pen-1");
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["mapping"], "media_play_pause");
        assert_eq!(pen_link::button_action(), PenButtonAction::MediaPlayPause);

        let telemetry = fixture.run_dir().join("telemetry.json");
        let mut snapshot = Value::Null;
        for _ in 0..200 {
            if let Ok(bytes) = fs::read(&telemetry) {
                if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                    if value["pen_button"]["action"] == "media_play_pause" {
                        snapshot = value;
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(snapshot["pen_button"]["action"], "media_play_pause");
        assert!(snapshot["pen_button"]["available"].is_boolean());

        let reply = exchange(
            &fixture.run_dir(),
            PEN_BUTTON,
            PEN_BUTTON_REPLY,
            br#"{"action":"pen_button","mapping":"action_button"}"#,
        );
        assert_eq!(reply["ok"], true);
        assert_eq!(pen_link::button_action(), PenButtonAction::ActionButton);

        let reply = exchange(
            &fixture.run_dir(),
            PEN_BUTTON,
            PEN_BUTTON_REPLY,
            br#"{"action":"pen_button","mapping":"unknown"}"#,
        );
        assert_eq!(reply["ok"], false);
        assert_eq!(pen_link::button_action(), PenButtonAction::ActionButton);
        pen_link::set_button_action(PenButtonAction::Off);
    }

    #[test]
    fn privacy_display_request_is_refused_on_other_models() {
        let fixture = Fixture::new();
        let node = fixture.0.join(PRIVACY_DISPLAY_NODE);
        fs::create_dir_all(node.parent().unwrap()).unwrap();
        fs::write(&node, "0 1\n").unwrap();
        let _link = fixture.start(None);

        let reply = exchange(
            &fixture.run_dir(),
            PRIVACY_DISPLAY,
            PRIVACY_DISPLAY_REPLY,
            br#"{"action":"privacy_display","enable":true}"#,
        );
        assert_eq!(reply["ok"], false);
        assert!(reply["message"].as_str().unwrap().contains("S26 Ultra"));
        assert_eq!(fs::read_to_string(&node).unwrap(), "0 1\n");
    }

    static NEXT_ROOT: AtomicUsize = AtomicUsize::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "oneios-control-{}-{}",
                std::process::id(),
                NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }

        fn run_dir(&self) -> PathBuf {
            self.0.join(RUN_DIR)
        }

        fn start(&self, on_return: Option<Box<dyn Fn() -> io::Result<()> + Send>>) -> ControlLink {
            self.start_for("Galaxy \"S24\" Ultra (SM-S928B)", on_return)
        }

        fn start_for(&self, device: &str, on_return: Option<Box<dyn Fn() -> io::Result<()> + Send>>) -> ControlLink {
            let initial = Reports {
                display: Display {
                    width: 1440,
                    height: 3120,
                    scale: 3,
                    target_hz: 120,
                    fps: Some(119.4),
                    vrr: Some(true),
                    aod: Some(false),
                    dt2w: Some(true),
                },
                thermal: Thermal { state: Some("nominal"), soc_c: Some(48.2), ..Thermal::default() },
                bridges: Bridges { bt: BridgeState::Ready, wifi: BridgeState::Idle, ..Bridges::default() },
            };
            ControlLink::start(&self.0, &self.0, device.to_string(), initial, on_return).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn telemetry_schema_and_atomic_replacement() {
        let fixture = Fixture::new();
        let telemetry = fixture.run_dir().join("telemetry.json");
        let mut first = fixture.start(None);
        first.stop();
        let mut old_fd = File::open(&telemetry).unwrap();
        let mut old_text = String::new();
        old_fd.read_to_string(&mut old_text).unwrap();

        let mut second = fixture.start(None);
        second.reporter().report(|reports| reports.display.fps = Some(60.0));
        second.stop();
        let next_text = fs::read_to_string(&telemetry).unwrap();
        let saved: Value = serde_json::from_str(&next_text).unwrap();
        assert_eq!(saved["version"], 1);
        assert_eq!(saved["engine"], "ikernel");
        assert_eq!(saved["device"], "Galaxy \"S24\" Ultra (SM-S928B)");
        assert!(saved["timestamp_ms"].as_u64().unwrap() >= 1_700_000_000_000);
        assert_eq!(saved["uptime_s"], 0);
        assert_eq!(
            saved["display"],
            serde_json::json!({
                "width": 1440, "height": 3120, "scale": 3, "target_hz": 120,
                "fps": 60.0, "vrr": true, "aod": false, "dt2w": true,
            })
        );
        assert_eq!(
            saved["thermal"],
            serde_json::json!({
                "state": "nominal", "soc_c": 48.2, "case_c": null, "battery_c": null,
                "battery_pct": null, "battery_ma": null,
            })
        );
        assert_eq!(saved["cpu"], serde_json::json!({"total_pct": null, "clusters": []}));
        assert_eq!(saved["gpu"], serde_json::json!({"freq_mhz": null, "max_mhz": null, "busy_pct": null}));
        assert_eq!(saved["memory"], serde_json::json!({"used_mib": null, "total_mib": null, "swap_out_kib_s": null}));
        assert_eq!(
            saved["bridges"],
            serde_json::json!({
                "wifi": "idle", "bt": "ready", "camera": "unknown", "audio": "unknown",
                "gnss": "unknown", "baseband": "unknown", "brightness": "unknown", "haptics": "unknown",
            })
        );
        assert_ne!(old_fd.metadata().unwrap().ino(), fs::metadata(&telemetry).unwrap().ino());
        old_fd.seek(SeekFrom::Start(0)).unwrap();
        let mut still_old = String::new();
        old_fd.read_to_string(&mut still_old).unwrap();
        assert_eq!(still_old, old_text);
        assert_eq!(fixture.run_dir().read_dir().unwrap().count(), 2);
    }

    #[test]
    fn recent_log_keeps_latest_bounded_lines() {
        let fixture = Fixture::new();
        let mut link = fixture.start(None);
        let report = link.reporter();
        for i in 0..RECENT_LINES + 5 {
            report.record_line(&format!("line {i}"));
        }
        report.record_line(&format!("x\n{}", "é".repeat(LINE_BYTES)));
        link.stop();
        let text = fs::read_to_string(fixture.run_dir().join("recent.log")).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), RECENT_LINES);
        assert_eq!(lines[0], "line 6");
        assert_eq!(lines[RECENT_LINES - 2], format!("line {}", RECENT_LINES + 4));
        assert!(lines[RECENT_LINES - 1].starts_with("x é"));
        assert!(lines[RECENT_LINES - 1].len() <= LINE_BYTES);
    }

    #[test]
    fn only_completed_nonempty_regular_file_can_return() {
        let fixture = Fixture::new();
        let request = fixture.run_dir().join(REQUEST);
        let session = fixture.0.join("session");
        fs::create_dir(&session).unwrap();
        let (sent, received) = mpsc::channel();
        let callback_session = session.clone();
        let callback_request = request.clone();
        let mut link = fixture.start(Some(Box::new(move || {
            assert!(!callback_request.exists());
            request_session_return(&callback_session)?;
            sent.send(()).unwrap();
            Ok(())
        })));
        File::create(&request).unwrap();
        // Put a separate file in the watch directory, then replace the empty request atomically.
        let replacement = fixture.run_dir().join("request.tmp");
        fs::write(&replacement, "return\n").unwrap();
        fs::rename(replacement, &request).unwrap();
        received.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(!request.exists());
        assert_eq!(fs::read_to_string(session.join(REQUEST)).unwrap(), "OneiOS.app requested return to Android\n");
        request_session_return(&session).unwrap(); // preserve a pre-existing return cause
        link.stop();
    }

    #[test]
    fn direct_write_and_drop_join_without_a_timer() {
        let fixture = Fixture::new();
        let request = fixture.run_dir().join(REQUEST);
        fs::create_dir_all(fixture.run_dir()).unwrap();
        fs::write(&request, "old session").unwrap();
        let (sent, received) = mpsc::channel();
        let link = fixture.start(Some(Box::new(move || {
            sent.send(()).unwrap();
            Ok(())
        })));
        let reporter = link.reporter();
        assert!(ControlLink::start(&fixture.0, &fixture.0, String::new(), Reports::default(), None).is_err());
        assert!(!request.exists());
        let mut file = File::create(&request).unwrap();
        file.write_all(b"now").unwrap();
        assert!(matches!(received.try_recv(), Err(mpsc::TryRecvError::Empty)));
        drop(file);
        received.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(!request.exists());
        reporter.record_line("before drop");
        drop(link);
        reporter.record_line("after drop");
        assert!(reporter.0.upgrade().is_none());
        assert_eq!(fs::read_to_string(fixture.run_dir().join("recent.log")).unwrap(), "before drop\n");
    }

    #[test]
    fn symlink_and_empty_files_are_never_requests() {
        let fixture = Fixture::new();
        let target = fixture.0.join("host_file");
        fs::write(&target, "outside").unwrap();
        let request = fixture.0.join(REQUEST);
        std::os::unix::fs::symlink(&target, &request).unwrap();
        assert!(!take_request(&request).unwrap());
        fs::remove_file(&request).unwrap();
        File::create(&request).unwrap();
        assert!(!take_request(&request).unwrap());
        assert_eq!(fs::read_to_string(target).unwrap(), "outside");
        fs::create_dir(fixture.0.join("private")).unwrap();
        let outside = Fixture::new();
        std::os::unix::fs::symlink(&outside.0, fixture.0.join("private/var")).unwrap();
        assert!(control_dir(&fixture.0).is_err());
        assert_eq!(outside.0.read_dir().unwrap().count(), 0);
    }

    #[test]
    fn host_cpu_memory_swap_and_gpu_across_samples() {
        let fixture = Fixture::new();
        let root = &fixture.0;
        let policy = root.join("sys/devices/system/cpu/cpufreq/policy0");
        let kgsl = root.join("sys/class/kgsl/kgsl-3d0");
        let sys_battery = root.join("sys/class/power_supply/battery");
        for dir in [root.join("proc"), policy.clone(), kgsl.clone(), sys_battery.clone()] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(policy.join("related_cpus"), "0 1").unwrap();
        fs::write(policy.join("scaling_cur_freq"), "1600000").unwrap();
        fs::write(policy.join("cpuinfo_max_freq"), "2265000").unwrap();
        fs::write(kgsl.join("gpu_busy_percentage"), "24 %").unwrap();
        fs::write(kgsl.join("gpuclk"), "903000000").unwrap();
        fs::write(kgsl.join("max_gpuclk"), "1000000000").unwrap();
        fs::write(sys_battery.join("capacity"), "92").unwrap();
        fs::write(sys_battery.join("current_now"), "-420000").unwrap();
        fs::write(root.join("proc/meminfo"), "MemTotal: 11673600 kB\nMemAvailable: 8171520 kB\n").unwrap();
        fs::write(root.join("proc/stat"), "cpu0 10 0 0 90\ncpu1 10 0 0 90\n").unwrap();
        fs::write(root.join("proc/vmstat"), "pswpout 900\n").unwrap();

        let mut host = HostSample::new(root);
        host.battery_units = Units::for_current(Some('u'));
        let start = Instant::now();
        host.refresh(root, start, 4);
        assert_eq!(host.cpu.total_pct, None);
        assert_eq!(host.memory.swap_out_kib_s, None);
        fs::write(root.join("proc/stat"), "cpu0 30 0 0 170\ncpu1 30 0 0 170\ncpu2 9900 0 0 100\n").unwrap();
        fs::write(root.join("proc/vmstat"), "pswpout 904\n").unwrap();
        host.refresh(root, start + Duration::from_secs(2), 4);
        assert_eq!(host.cpu.total_pct, Some(20.0));
        let cluster = &host.cpu.clusters[0];
        assert_eq!(cluster.name, "cpu0-1");
        assert_eq!(cluster.busy_pct, Some(20.0));
        assert_eq!(cluster.freq_mhz, Some(1600));
        assert_eq!(cluster.max_mhz, Some(2265));
        assert_eq!(host.memory.used_mib, Some(3420));
        assert_eq!(host.memory.total_mib, Some(11400));
        assert_eq!(host.memory.swap_out_kib_s, Some(8));
        assert_eq!(host.gpu.freq_mhz, Some(903));
        assert_eq!(host.gpu.max_mhz, Some(1000));
        assert_eq!(host.gpu.busy_pct, Some(24.0));
        assert_eq!(host.battery_pct, Some(92));
        assert_eq!(host.battery_ma, Some(-420));
    }

    #[test]
    fn persistent_dir_permissions_and_recreation_after_removal() {
        assert_eq!(RUN_DIR, "private/var/oneios/run");
        let fixture = Fixture::new();
        let (sent, received) = mpsc::channel();
        let mut link = fixture.start(Some(Box::new(move || {
            sent.send(()).unwrap();
            Ok(())
        })));
        let run_dir = fixture.run_dir();
        let parent_dir = fixture.0.join("private/var/oneios");
        assert_eq!(parent_dir.metadata().unwrap().mode() & 0o777, 0o755);
        assert_eq!(run_dir.metadata().unwrap().mode() & 0o777, 0o755);

        // Simulate external directory wipe while the control worker is live.
        // SAFETY: pure descriptor creation with valid flags.
        let parent_events = owned_fd(unsafe { libc::inotify_init1(libc::IN_CLOEXEC) }).unwrap();
        let parent_cpath = CString::new(parent_dir.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid inotify fd and live NUL-terminated path.
        let watch =
            unsafe { libc::inotify_add_watch(parent_events.as_raw_fd(), parent_cpath.as_ptr(), libc::IN_CREATE) };
        assert!(watch >= 0);

        fs::remove_dir_all(&run_dir).unwrap();

        // Trigger a report; worker must recreate the directory, republish files with 0644, and re-arm inotify.
        link.reporter().report(|r| r.display.fps = Some(120.0));
        link.reporter().record_line("recovered after wipe");
        let mut pfd = libc::pollfd { fd: parent_events.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: single live inotify descriptor, bounded wait for recreation event.
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 3000) }, 1);

        // mkdir wakes the parent watch before the worker starts watching requests. Telemetry is renamed into place
        // only after that watch is armed. Install our watch before checking for the file to cover either ordering.
        // SAFETY: pure descriptor creation with valid flags.
        let publish_events = owned_fd(unsafe { libc::inotify_init1(libc::IN_CLOEXEC) }).unwrap();
        let run_cpath = CString::new(run_dir.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid inotify fd and live NUL-terminated path.
        let watch =
            unsafe { libc::inotify_add_watch(publish_events.as_raw_fd(), run_cpath.as_ptr(), libc::IN_MOVED_TO) };
        assert!(watch >= 0);
        let telemetry = run_dir.join("telemetry.json");
        if !telemetry.is_file() {
            let mut pfd = libc::pollfd { fd: publish_events.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: single live inotify descriptor, bounded wait for publication.
            assert_eq!(unsafe { libc::poll(&mut pfd, 1, 3000) }, 1);
        }
        assert!(telemetry.is_file());
        let reply = exchange(&run_dir, WIFI, WIFI_REPLY, br#"{"action":"import_wifi"}"#);
        assert_eq!(reply["version"], 1);
        assert_eq!(run_dir.metadata().unwrap().mode() & 0o777, 0o755);
        assert_eq!(telemetry.metadata().unwrap().mode() & 0o777, 0o644);
        assert_eq!(run_dir.join("recent.log").metadata().unwrap().mode() & 0o777, 0o644);
        let saved: Value = serde_json::from_str(&fs::read_to_string(telemetry).unwrap()).unwrap();
        assert_eq!(saved["display"]["fps"], 120.0);

        // Verify re-armed inotify also delivers return.request.
        atomic_write(&run_dir, REQUEST, b"return\n").unwrap();
        received.recv_timeout(Duration::from_secs(3)).unwrap();
        link.stop();
    }

    #[test]
    fn host_sample_reads_sm8650_thermals_and_log_tail_bounds_lines() {
        let fixture = Fixture::new();
        let root = &fixture.0;
        let tz0 = root.join("sys/class/thermal/thermal_zone0");
        let tz1 = root.join("sys/class/thermal/thermal_zone1");
        let bat = root.join("sys/class/power_supply/battery");
        for dir in [&tz0, &tz1, &bat] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(tz0.join("type"), "cpu-1-0\n").unwrap();
        fs::write(tz0.join("temp"), "54200\n").unwrap();
        fs::write(tz1.join("type"), "gpuss-0\n").unwrap();
        fs::write(tz1.join("temp"), "51800\n").unwrap();
        fs::write(bat.join("temp"), "345\n").unwrap();
        fs::write(bat.join("lrp"), "392\n").unwrap();

        let mut host = HostSample::new(root);
        host.refresh(root, Instant::now(), 4);
        assert_eq!(host.soc_c, Some(54.2));
        assert_eq!(host.case_c, Some(39.2));
        assert_eq!(host.battery_c, Some(34.5));
        assert_eq!(host.thermal_state, Some("light"));

        let log_path = root.join("xnuhost.log");
        let mut tail = LogTail::new(Some(log_path.clone()));
        assert!(!tail.poll());
        let mut content = String::new();
        for i in 0..RECENT_LINES + 10 {
            content.push_str(&format!("[  10.000] xnuhost I ikernel: gpu line {i}\n"));
        }
        content.push_str("[  11.000] xnuhost I wifi psk=supersecret\n");
        content.push_str("[  12.000] xnuhost I ikernel: camera ready\n");
        fs::write(&log_path, content).unwrap();
        assert!(tail.poll());
        let formatted = tail.format();
        let lines: Vec<_> = formatted.lines().collect();
        assert_eq!(lines.len(), RECENT_LINES);
        assert!(!formatted.contains("supersecret"));
        assert_eq!(lines.last().copied(), Some("[  12.000] xnuhost I ikernel: camera ready"));

        // Second poll with no new bytes keeps the same open handle and does not rewrite.
        let open_ino = tail.file.as_ref().map(|&(_, _, ino)| ino);
        assert!(open_ino.is_some());
        assert!(!tail.poll());
        assert_eq!(tail.file.as_ref().map(|&(_, _, ino)| ino), open_ino);

        // Appending reuses the same file handle; rotation (new inode) reopens and resets cleanly.
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(f, "[  13.000] xnuhost I ikernel: appended").unwrap();
        drop(f);
        assert!(tail.poll());
        assert_eq!(tail.file.as_ref().map(|&(_, _, ino)| ino), open_ino);
        assert_eq!(tail.format().lines().last(), Some("[  13.000] xnuhost I ikernel: appended"));

        let rotated = root.join("xnuhost.log.new");
        fs::write(&rotated, "[  14.000] xnuhost I ikernel: rotated\n").unwrap();
        fs::rename(&rotated, &log_path).unwrap();
        assert!(tail.poll());
        assert_ne!(tail.file.as_ref().map(|&(_, _, ino)| ino), open_ino);
        assert_eq!(tail.format(), "[  14.000] xnuhost I ikernel: rotated\n");
    }

    #[test]
    fn control_link_skips_duplicate_thermal_reads_and_unchanged_telemetry_writes() {
        let fixture = Fixture::new();
        let tz0 = fixture.0.join("sys/class/thermal/thermal_zone0");
        fs::create_dir_all(&tz0).unwrap();
        fs::write(tz0.join("type"), "cpu-1-0\n").unwrap();
        fs::write(tz0.join("temp"), "99900\n").unwrap();

        let mut link = fixture.start(None);
        let telemetry = fixture.run_dir().join("telemetry.json");
        for _ in 0..200 {
            if telemetry.is_file() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        // Reporter already provided soc_c = 48.2; HostSample must reuse it instead of reading 99.9 C.
        let first: Value = serde_json::from_str(&fs::read_to_string(&telemetry).unwrap()).unwrap();
        assert_eq!(first["thermal"]["soc_c"], 48.2);
        let first_ino = fs::metadata(&telemetry).unwrap().ino();

        // Reporting the exact same values must not rewrite telemetry.json.
        link.reporter().report(|r| r.display.fps = Some(119.4));
        link.stop();
        assert_eq!(fs::metadata(&telemetry).unwrap().ino(), first_ino);
    }
}
