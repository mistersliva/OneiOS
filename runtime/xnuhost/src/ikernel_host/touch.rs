// SPDX-License-Identifier: MIT
//! Touch and the side keys to ikernel's panel link ('IDTM' + 'IDTC', 'IDKY'), read from /dev/input/event* with
//! OneiOS's evdev helpers. Nothing is ever grabbed: the side keys (event0, event2, event4 on the S24 Ultra) reach One
//! UI's switch readers as well, so the way back always works; the touchscreen is read beside whoever else reads it.
//!
//! One thread blocks in one poll on the devices and a stop eventfd. Touch follows the multitouch protocol B: each
//! SYN_REPORT sends the frame's time ('IDTM', the kernel's CLOCK_MONOTONIC stamp) and one 'IDTC' per slot that
//! changed (finger = slot, x and y 0..1 across the panel from the device's axis ranges), in one write. After
//! SYN_DROPPED the events up to the next SYN_REPORT are dropped and the slots are read again (EVIOCGMTSLOTS): the
//! difference goes out as a frame of its own, so a lift lost in the drop does not leave a finger down in iOS.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use onebridges::brightness::{self, DisplayPower};
use xh_core::evdev::{self, codes::*, InputEvent};
use xh_core::{loge, logi};

use super::kgsl_boost::KgslBoost;
use super::panel::{self, Panel};
use super::pen_link::{
    PenMode, PenWireRecord, IDPN, PEN_FLAG_BARREL, PEN_FLAG_ERASER, PEN_FLAG_IN_RANGE, PEN_FLAG_TOUCH,
};
use super::wire::{self, Phase};

pub const SLOTS: usize = 16;
/// Linux `KEY_WAKEUP` (143): emitted by Samsung `sec_touchscreen` firmware on hardware double-tap to wake (DT2W)
/// while the display is off (LPM with `aot_enable,1`), matching hosted `runtime/xnuhost/src/input.rs`.
pub const KEY_WAKEUP: u16 = 143;
/// Share one debounce window across firmware and finger reports of the same wake.
pub const WAKE_REPEAT_NS: i64 = 800_000_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WakePolicy {
    #[default]
    Disabled,
    Firmware,
    FirmwareAndAodTaps,
}

impl WakePolicy {
    pub fn for_host(enabled: bool, model: &str) -> Self {
        if !enabled {
            Self::Disabled
        } else if model.starts_with("SM-S928") {
            Self::FirmwareAndAodTaps
        } else {
            Self::Firmware
        }
    }

    fn raw_taps(self, native_wake: bool, mode: DisplayPower) -> bool {
        native_wake && self == Self::FirmwareAndAodTaps && mode == DisplayPower::Aod
    }
}

// IDPW and brightness.sock arrive in either order. AOD keeps the panel lit but
// it is not interactive. Never turn explicit Off into a raw-contact wake.
fn input_power(on: bool, aod: bool, brightness: DisplayPower) -> DisplayPower {
    if !on || brightness == DisplayPower::Off {
        DisplayPower::Off
    } else if aod || brightness == DisplayPower::Aod {
        DisplayPower::Aod
    } else {
        DisplayPower::On
    }
}

fn power(panel: &Panel) -> DisplayPower {
    input_power(panel.is_on(), panel.is_aod(), brightness::display_power())
}

/// An axis range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Axis {
    pub min: i32,
    pub max: i32,
}

impl Axis {
    pub fn unit(&self, v: i32) -> f32 {
        if self.max <= self.min {
            return 0.0;
        }
        ((v - self.min) as f32 / (self.max - self.min) as f32).clamp(0.0, 1.0)
    }
}

/// Host-side rim snap for the start of a gesture (iDroid `PanelView.RIM_MM`): iOS only
/// recognizes status-bar, Control Center and Home swipes when the contact begins at the
/// screen edge, while Samsung panels often report the first touch a few millimetres inside.
/// MOVE is raw; UP repeats the last delivered position.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rim {
    /// Height of each snap band as a fraction of the panel (0..=0.25).
    pub band_y: f32,
}

/// Physical active panel height, calibrated from the S26 Ultra's 3120 rows at about 505 yPPI.
/// Do not derive this from guest DPI or from a selected display mode.
pub fn physical_panel_height_mm(model: &str) -> u32 {
    if model.starts_with("SM-S948") {
        157
    } else {
        0
    }
}

impl Rim {
    /// The top/bottom band for `mm` millimetres on a calibrated panel.
    /// `None` disables snapping when the setting is off or the geometry is unknown.
    pub fn from_mm(mm: u32, physical_height_mm: u32) -> Option<Self> {
        if mm == 0 || physical_height_mm == 0 {
            return None;
        }
        let band_y = (mm as f32 / physical_height_mm as f32).clamp(0.0, 0.25);
        Some(Self { band_y })
    }

    pub fn snap_y(self, y: f32) -> f32 {
        if y <= self.band_y {
            0.0
        } else if y >= 1.0 - self.band_y {
            1.0
        } else {
            y
        }
    }
}

/// A slot as the device says it and as ikernel was last told.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Slot {
    id: i32,
    x: i32,
    y: i32,
    sent_id: i32,
    sent: (i32, i32),
    sent_y: f32,
}

impl Default for Slot {
    fn default() -> Self {
        Slot { id: -1, x: 0, y: 0, sent_id: -1, sent: (0, 0), sent_y: 0.0 }
    }
}

/// The touchscreen's state machine: evdev events in, panel-link records out (pure, for the tests).
pub struct Touch {
    pub ax: Axis,
    pub ay: Axis,
    rim: Option<Rim>,
    slots: [Slot; SLOTS],
    cur: usize,
    dropping: bool,
    records: Vec<u8>,
}

impl Touch {
    pub fn new(ax: Axis, ay: Axis) -> Touch {
        Self::with_rim(ax, ay, None)
    }

    pub fn with_rim(ax: Axis, ay: Axis, rim: Option<Rim>) -> Touch {
        Touch {
            ax,
            ay,
            rim,
            slots: [Slot::default(); SLOTS],
            cur: 0,
            dropping: false,
            // One time record and at most an up/down pair per slot.
            records: Vec::with_capacity((1 + 2 * SLOTS) * wire::time(0).len()),
        }
    }

    /// One event; at SYN_REPORT the records of the frame (empty when nothing changed). `resync` reads the device's
    /// slots again after a drop: per slot (tracking id, x, y).
    pub fn event(&mut self, e: &InputEvent, resync: &mut dyn FnMut() -> Option<[(i32, i32, i32); SLOTS]>) -> &[u8] {
        match (e.kind, e.code) {
            (EV_SYN, SYN_DROPPED) => {
                self.dropping = true;
                return &[];
            }
            (EV_SYN, SYN_REPORT) => {
                if self.dropping {
                    self.dropping = false;
                    if let Some(state) = resync() {
                        for (s, (id, x, y)) in self.slots.iter_mut().zip(state) {
                            (s.id, s.x, s.y) = (id, x, y);
                        }
                    }
                }
                return self.frame(scan_ns(e));
            }
            _ if self.dropping => {}
            (EV_ABS, ABS_MT_SLOT) => self.cur = (e.value.max(0) as usize).min(SLOTS - 1),
            (EV_ABS, ABS_MT_TRACKING_ID) => self.slots[self.cur].id = e.value,
            (EV_ABS, ABS_MT_POSITION_X) => self.slots[self.cur].x = e.value,
            (EV_ABS, ABS_MT_POSITION_Y) => self.slots[self.cur].y = e.value,
            _ => {}
        }
        &[]
    }

    fn frame(&mut self, ns: u64) -> &[u8] {
        let out = &mut self.records;
        out.clear();
        for (i, s) in self.slots.iter_mut().enumerate() {
            let phase = if s.sent_id >= 0 && s.id < 0 {
                Phase::Up
            } else if s.sent_id >= 0 && s.id != s.sent_id {
                if out.is_empty() {
                    out.extend_from_slice(&wire::time(ns));
                }
                // a new contact in the same slot within one frame: the old one lifts first
                out.extend_from_slice(&wire::touch(i as u32, Phase::Up, self.ax.unit(s.sent.0), s.sent_y));
                Phase::Down
            } else if s.sent_id < 0 && s.id >= 0 {
                Phase::Down
            } else if s.id >= 0 && (s.x, s.y) != s.sent {
                Phase::Move
            } else {
                continue;
            };
            if out.is_empty() {
                out.extend_from_slice(&wire::time(ns));
            }
            let (x, y) = if phase == Phase::Up { s.sent } else { (s.x, s.y) };
            let mut y = if phase == Phase::Up { s.sent_y } else { self.ay.unit(y) };
            if phase == Phase::Down {
                if let Some(rim) = self.rim {
                    y = rim.snap_y(y);
                }
            }
            out.extend_from_slice(&wire::touch(i as u32, phase, self.ax.unit(x), y));
            s.sent_id = s.id;
            s.sent = (s.x, s.y);
            s.sent_y = y;
        }
        out
    }
}

fn scan_ns(e: &InputEvent) -> u64 {
    e.sec as u64 * 1_000_000_000 + e.usec as u64 * 1000
}

#[derive(Clone, Copy)]
struct Tap {
    ns: u64,
    x: f32,
    y: f32,
}

impl Tap {
    // The S24 Ultra advertises 0..4095 on both axes but is roughly twice as tall as wide.
    fn near(self, other: Self, radius: f32) -> bool {
        let dx = self.x - other.x;
        let dy = 2.0 * (self.y - other.y);
        dx * dx + dy * dy <= radius * radius
    }
}

/// In AOD the S24 Ultra touch IC is awake and can report ordinary MT slots
/// instead of LPM KEY_WAKEUP. Observe complete reports without consuming them.
#[derive(Default)]
enum AodTaps {
    #[default]
    Idle,
    Down {
        start: Tap,
        second: bool,
    },
    Lifted(Tap),
}

impl AodTaps {
    fn forward(
        &mut self,
        touch: &mut Touch,
        e: &InputEvent,
        eligible: bool,
        resync: &mut dyn FnMut() -> Option<[(i32, i32, i32); SLOTS]>,
        send: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        let double = if eligible {
            self.report(touch, scan_ns(e))
        } else {
            *self = Self::Idle;
            false
        };
        // The transition benchmark uses a distinct tracking ID per gesture.
        // Record only its down edge, without coordinates or ordinary touch data.
        let slot = &touch.slots[0];
        let marker = (slot.sent_id < 0 && !touch.dropping && (31000..31064).contains(&slot.id)).then_some(slot.id);
        let frame = touch.event(e, resync);
        if frame.is_empty() {
            return false;
        }
        if !send(frame) {
            *self = Self::Idle;
            return false;
        }
        if let Some(id) = marker {
            logi!("ikernel: transition {} down-us {}", id - 31000, scan_ns(e) / 1000);
        }
        double
    }

    /// Before Touch::frame advances sent_id, so even a stationary second
    /// finger or a same-slot replacement invalidates the whole gesture.
    fn report(&mut self, touch: &Touch, ns: u64) -> bool {
        if touch.dropping || touch.ax.max <= touch.ax.min || touch.ay.max <= touch.ay.min {
            *self = Self::Idle;
            return false;
        }
        let mut slots = touch.slots.iter().filter(|s| s.id >= 0 || s.sent_id >= 0);
        let Some(s) = slots.next() else { return false };
        if slots.next().is_some() || (s.id >= 0 && s.sent_id >= 0 && s.id != s.sent_id) {
            *self = Self::Idle;
            return false;
        }
        let here = Tap { ns, x: touch.ax.unit(s.x), y: touch.ay.unit(s.y) };
        if s.sent_id < 0 {
            let second = matches!(self, Self::Lifted(last)
                if (30_000_000..=350_000_000).contains(&ns.saturating_sub(last.ns)) && here.near(*last, 0.12));
            *self = Self::Down { start: here, second };
        } else if let Self::Down { start, second } = *self {
            let duration = ns.saturating_sub(start.ns);
            if ns < start.ns || duration > 220_000_000 || !here.near(start, 0.05) {
                *self = Self::Idle;
            } else if s.id < 0 {
                *self = if second || duration < 15_000_000 { Self::Idle } else { Self::Lifted(here) };
                return second && duration >= 15_000_000;
            }
        }
        false
    }
}

/// A side key's record, None for anything else (autorepeat included).
pub fn key_record(e: &InputEvent) -> Option<[u8; 20]> {
    if e.kind != EV_KEY || e.value == 2 {
        return None;
    }
    panel::key_usage(e.code).map(|u| wire::key(wire::PAGE_CONSUMER, u, e.value != 0))
}

/// Hardware double-tap wake policy from environment (`ONEIOS_TOUCH_WAKE_GESTURE`, default `true` on Galaxy S24 Ultra,
/// mirroring hosted `touch-wake-gesture=1`; `0`/`false`/`no`/`off` disables it).
pub fn wake_gesture_policy_from_env() -> bool {
    match std::env::var("ONEIOS_TOUCH_WAKE_GESTURE") {
        Ok(v) => !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"),
        Err(_) => true,
    }
}

fn is_side_key_device(keys: &[u8]) -> bool {
    [KEY_VOLUMEDOWN, KEY_VOLUMEUP, KEY_POWER].iter().any(|&k| evdev::bit(keys, k as usize))
}

fn is_stylus_device(keys: &[u8]) -> bool {
    evdev::bit(keys, BTN_TOOL_PEN as usize) || evdev::bit(keys, BTN_STYLUS as usize)
}

/// Hardware double-tap wake (`KEY_WAKEUP`) source:
/// - Samsung's native `"sec_touchscreen"`;
/// - any non-Samsung direct touchscreen (when `touch == true`) advertising `KEY_WAKEUP`.
///
/// Never accepts stylus devices (`BTN_TOOL_PEN` / `BTN_STYLUS`), side-key devices (`KEY_POWER` /
/// `KEY_VOLUMEUP` / `KEY_VOLUMEDOWN`), or virtual wearable/power-key devices.
pub fn native_wake_source(policy: bool, touch: bool, name: &str, keys: &[u8]) -> bool {
    if !policy || !touch || !evdev::bit(keys, KEY_WAKEUP as usize) || is_stylus_device(keys) || is_side_key_device(keys)
    {
        return false;
    }
    if name == "sec_touchscreen" {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    !lower.is_empty() && !lower.contains("pwrkey") && !lower.contains("wearable")
}

/// Hardware double-tap to wake (`KEY_WAKEUP`) filter for a native touchscreen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeGesture {
    pub enabled: bool,
    last_wake_ns: Option<i64>,
}

impl WakeGesture {
    pub const fn new(enabled: bool) -> Self {
        Self { enabled, last_wake_ns: None }
    }

    /// Translates a `KEY_WAKEUP` press (`value == 1`) while the guest display is off into a synthetic Consumer/Power
    /// press+release pair (40 bytes), debounced by [`WAKE_REPEAT_NS`]. Returns `None` while the display is on, when
    /// disabled, for release/autorepeat, or inside the debounce window.
    pub fn handle(&self, e: &InputEvent, display_on: bool, now_ns: i64) -> Option<[u8; 40]> {
        if display_on || e.kind != EV_KEY || e.code != KEY_WAKEUP || e.value != 1 {
            return None;
        }
        self.pair(now_ns)
    }

    fn pair(&self, now_ns: i64) -> Option<[u8; 40]> {
        if !self.enabled || self.last_wake_ns.is_some_and(|last| now_ns.saturating_sub(last) < WAKE_REPEAT_NS) {
            return None;
        }
        let mut out = [0u8; 40];
        out[..20].copy_from_slice(&wire::key(wire::PAGE_CONSUMER, wire::USAGE_POWER, true));
        out[20..].copy_from_slice(&wire::key(wire::PAGE_CONSUMER, wire::USAGE_POWER, false));
        Some(out)
    }

    fn after_double_tap(&self, mode: DisplayPower, now_ns: i64) -> KeyAction {
        if mode == DisplayPower::Aod {
            KeyAction::gesture(self.pair(now_ns))
        } else {
            KeyAction::default()
        }
    }

    // A failed panel write did not wake iOS. Leave the next gesture eligible.
    fn send(
        &mut self,
        action: &KeyAction,
        now_ns: i64,
        display_on: bool,
        send: impl FnOnce(&[u8]) -> bool,
        on_power_key: &dyn Fn(),
        boost: Option<&KgslBoost>,
    ) -> bool {
        let sent = !action.wire.is_empty() && send(&action.wire);
        if sent && action.wake_tsp {
            if !display_on {
                self.last_wake_ns = Some(now_ns);
            }
            on_power_key();
            if let Some(k) = boost {
                k.on_power_key(display_on);
            }
        }
        sent
    }
}

/// Outcome of handling one `EV_KEY` event from a side-key device or the native touchscreen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyAction {
    /// Wire records (`IDKY`) to send on the panel link (empty if dropped/unmapped).
    pub wire: Vec<u8>,
    /// True when the brightness bridge should wake the touch IC (`on_power_key`).
    pub wake_tsp: bool,
    /// True for a firmware or raw double-tap wake gesture.
    pub is_dt2w: bool,
    /// True when this event was a physical power button press/release (`KEY_POWER`, value 0 or 1).
    pub is_power_key: bool,
}

impl KeyAction {
    fn gesture(pair: Option<[u8; 40]>) -> Self {
        match pair {
            Some(pair) => Self { wire: pair.to_vec(), wake_tsp: true, is_dt2w: true, is_power_key: false },
            None => Self::default(),
        }
    }
}

/// Pure dispatcher for `EV_KEY` events (used by `read_main` and unit tests).
pub fn handle_key_event(e: &InputEvent, wake: &WakeGesture, display_on: bool, now_ns: i64) -> KeyAction {
    if e.kind != EV_KEY {
        return KeyAction::default();
    }
    if e.code == KEY_WAKEUP {
        return KeyAction::gesture(wake.handle(e, display_on, now_ns));
    }
    let Some(rec) = key_record(e) else {
        return KeyAction::default();
    };
    let is_power_key = e.code == KEY_POWER;
    let wake_tsp = is_power_key && e.value == 1;
    KeyAction { wire: rec.to_vec(), wake_tsp, is_dt2w: false, is_power_key }
}

struct Device {
    path: String,
    fd: OwnedFd,
    touch: Option<Touch>,
    native_wake: bool,
}

fn resync(fd: RawFd) -> Option<[(i32, i32, i32); SLOTS]> {
    let ids = evdev::mt_slots(fd, ABS_MT_TRACKING_ID)?;
    let xs = evdev::mt_slots(fd, ABS_MT_POSITION_X)?;
    let ys = evdev::mt_slots(fd, ABS_MT_POSITION_Y)?;
    let mut out = [(-1, 0, 0); SLOTS];
    for i in 0..SLOTS {
        out[i] = (ids[i], xs[i], ys[i]);
    }
    Some(out)
}

/// Prefers Samsung's native `"sec_touchscreen"` when present so an attached wearable's virtual direct touchscreen
/// cannot steal touch input (mirrors hosted `input::accept_touch`).
fn accept_touch_device(name: &str, direct: bool, have_touch: bool, native_present: bool) -> bool {
    direct && !have_touch && (!native_present || name == "sec_touchscreen")
}

fn native_touch_present() -> bool {
    (0..64).filter_map(evdev::open).any(|(_, fd)| {
        let raw = fd.as_raw_fd();
        if evdev::name(raw, 63).unwrap_or_default() != "sec_touchscreen" {
            return false;
        }
        let (mut abs, mut key, mut props) = ([0u8; 8], [0u8; 96], [0u8; 8]);
        evdev::bits(raw, EV_KEY, &mut key);
        !is_stylus_device(&key)
            && evdev::bits(raw, EV_ABS, &mut abs)
            && evdev::props(raw, &mut props)
            && evdev::bit(&abs, ABS_MT_POSITION_X as usize)
            && evdev::bit(&abs, ABS_MT_POSITION_Y as usize)
            && evdev::bit(&props, INPUT_PROP_DIRECT as usize)
    })
}

fn open_devices(policy: WakePolicy, rim: Option<Rim>) -> Vec<Device> {
    let mut out: Vec<Device> = Vec::new();
    let mut have_touch = false;
    let native_touch = native_touch_present();
    for i in 0..64 {
        let Some((path, fd)) = evdev::open(i) else { continue };
        let raw = fd.as_raw_fd();
        let (mut abs, mut key, mut props) = ([0u8; 8], [0u8; 96], [0u8; 8]);
        evdev::bits(raw, EV_ABS, &mut abs);
        evdev::bits(raw, EV_KEY, &mut key);
        let direct = evdev::props(raw, &mut props) && evdev::bit(&props, INPUT_PROP_DIRECT as usize);
        let name = evdev::name(raw, 63).unwrap_or_default();
        let mt = evdev::bit(&abs, ABS_MT_POSITION_X as usize) && evdev::bit(&abs, ABS_MT_POSITION_Y as usize);
        let stylus = is_stylus_device(&key);
        let touch = mt && !stylus && accept_touch_device(&name, direct, have_touch, native_touch);
        let keys = is_side_key_device(&key);
        if !touch && !keys {
            continue;
        }
        // SAFE-RETURN INVARIANT: never call evdev::grab (EVIOCGRAB) on any device here; side keys (event0, event1,
        // event2, event4) stay shared with One UI's Volume Up + Volume Down return watcher.
        evdev::clock_monotonic(raw);
        let wake_enabled = native_wake_source(policy != WakePolicy::Disabled, touch, &name, &key);
        let t = if touch {
            let a = |axis| {
                evdev::abs(raw, axis).map_or(Axis { min: 0, max: 0 }, |i| Axis { min: i.minimum, max: i.maximum })
            };
            have_touch = true;
            let (ax, ay) = (a(ABS_MT_POSITION_X), a(ABS_MT_POSITION_Y));
            logi!(
                "ikernel: input {} \"{}\" touch (x {}..{}, y {}..{}), not grabbed",
                path,
                name,
                ax.min,
                ax.max,
                ay.min,
                ay.max
            );
            if wake_enabled {
                logi!(
                    "ikernel: input: native touchscreen supports hardware wake (KEY_WAKEUP, AOD taps={})",
                    policy == WakePolicy::FirmwareAndAodTaps
                );
            }
            if let Some(rim) = rim {
                logi!("ikernel: input: rim snap band {:.2}% of panel height at top and bottom", rim.band_y * 100.0);
            }
            Some(Touch::with_rim(ax, ay, rim))
        } else {
            logi!("ikernel: input {} \"{}\" keys, not grabbed", path, name);
            None
        };
        out.push(Device { path, fd, touch: t, native_wake: wake_enabled });
    }
    out
}

/// The reader: its thread and its stop.
pub struct Reader {
    stop: OwnedFd,
    thread: Option<std::thread::JoinHandle<()>>,
    dt2w_enabled: bool,
}

impl Reader {
    /// Starts the reader; None when no device was found or no thread could be made.
    pub fn start(
        panel: Arc<Panel>,
        on_power_key: Box<dyn Fn() + Send + Sync>,
        boost: Option<Arc<KgslBoost>>,
        policy: WakePolicy,
        rim: Option<Rim>,
    ) -> Option<Reader> {
        let devices = open_devices(policy, rim);
        if devices.is_empty() {
            logi!("ikernel: input: no touchscreen or side key under /dev/input");
            return None;
        }
        let dt2w_enabled = devices.iter().any(|device| device.native_wake);
        // SAFETY: a new eventfd.
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if efd < 0 {
            loge!("ikernel: input: eventfd: {}", std::io::Error::last_os_error());
            return None;
        }
        // SAFETY: a fresh descriptor of ours.
        let stop = unsafe { OwnedFd::from_raw_fd(efd) };
        let stop_raw = stop.as_raw_fd();
        let thread = std::thread::Builder::new()
            .name("xh-ik-input".into())
            .spawn(move || read_main(devices, stop_raw, panel, on_power_key, boost, policy))
            .map_err(|e| loge!("ikernel: input thread: {}", e))
            .ok()?;
        Some(Reader { stop, thread: Some(thread), dt2w_enabled })
    }

    /// True when at least one opened touch device supports hardware double-tap to wake (`KEY_WAKEUP`).
    pub fn dt2w_enabled(&self) -> bool {
        self.dt2w_enabled
    }

    pub fn stop(&mut self) {
        let one: u64 = 1;
        // SAFETY: writes 8 bytes to our eventfd.
        unsafe { libc::write(self.stop.as_raw_fd(), (&one as *const u64).cast(), 8) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Environment override for `ikernel` S Pen wire mode (`stylus`/`hover`/`auto` = full `IDPN` stylus + hover;
/// `touch`/`touchcompat`/`compat`/`0` = legacy slot-4 finger touch rollback).
pub const PEN_MODE_ENV: &str = "ONEIOS_IKERNEL_PEN_MODE";

/// Minimum normalized hover Z (`1 / 255`) emitted while the pen is hovering (`in_range && !touch`).
/// 24B156 UIKitCore's `__UIEventHIDPencilMaximumPositionZForEvent` suppresses hover generation whenever Z == 0.0.
pub const MIN_HOVER_DISTANCE: f32 = 1.0 / crate::pen::DISTANCE_MAX as f32;

/// Pure parser for [`PEN_MODE_ENV`]. Defaults to [`PenMode::StylusWire`] (full Stylus + Hover over `IDPN`) so
/// S Pen hover, pressure, tilt, and side button ship enabled on update while preserving an explicit `TouchCompat`
/// rollback (in addition to `pen=off` in `xnuhost.conf`).
pub fn parse_pen_mode(raw: Option<&str>) -> PenMode {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("touch" | "touchcompat" | "touch_compat" | "touch-compat" | "compat" | "0") => PenMode::TouchCompat,
        _ => PenMode::StylusWire,
    }
}

/// Resolves the `ikernel` S Pen wire mode from [`PEN_MODE_ENV`] (default: [`PenMode::StylusWire`]).
pub fn pen_mode_from_env() -> PenMode {
    parse_pen_mode(std::env::var(PEN_MODE_ENV).ok().as_deref())
}

/// Human-readable mode label logged on `ikernel: pen:` startup.
pub const fn pen_mode_label(mode: PenMode) -> &'static str {
    match mode {
        PenMode::StylusWire => "StylusHover",
        PenMode::TouchCompat => "TouchCompat",
    }
}

/// Computes Apple Pencil polar orientation `(altitude_rad, azimuth_rad)` from screen-space tilt in degrees
/// (`-89.0..=89.0`), matching hosted `DroidVMVirtioInput.c:631-660` and 24B156 UIKitCore (`altitudeAngle = pi/2 -
/// altitude`, `azimuth = -atan2(tan(ty), tan(tx))` for UIKit's y-up convention). Upright `(0, 0)` yields `(0.0, 0.0)`.
pub fn stylus_polar_from_tilt_deg(tilt_x_deg: f32, tilt_y_deg: f32) -> (f64, f64) {
    let tx = if tilt_x_deg.is_finite() { f64::from(tilt_x_deg.clamp(-89.0, 89.0)) } else { 0.0 };
    let ty = if tilt_y_deg.is_finite() { f64::from(tilt_y_deg.clamp(-89.0, 89.0)) } else { 0.0 };
    let tan_x = tx.to_radians().tan();
    let tan_y = ty.to_radians().tan();
    let r = tan_x.hypot(tan_y);
    let altitude = r.atan();
    let azimuth = if r == 0.0 { 0.0 } else { -tan_y.atan2(tan_x) };
    (altitude, azimuth)
}

/// Builds a normalized 40-byte `IDPN` [`PenWireRecord`] from a [`crate::pen::Sample`], preserving `fallback_xy` on
/// range-out and enforcing UIKit's hover invariants (`distance >= MIN_HOVER_DISTANCE` and `pressure == 0.0` while
/// hovering; `distance == 0.0` while touching or out of range).
pub fn stylus_wire_record(sample: &crate::pen::Sample, fallback_xy: (f32, f32)) -> PenWireRecord {
    if !sample.in_range {
        return PenWireRecord {
            flags: 0,
            x: fallback_xy.0.clamp(0.0, 1.0),
            y: fallback_xy.1.clamp(0.0, 1.0),
            pressure: 0.0,
            distance: 0.0,
            tilt_x: 0.0,
            tilt_y: 0.0,
        };
    }
    let mut flags = PEN_FLAG_IN_RANGE;
    if sample.touch {
        flags |= PEN_FLAG_TOUCH;
    }
    if sample.barrel {
        flags |= PEN_FLAG_BARREL;
    }
    if sample.eraser {
        flags |= PEN_FLAG_ERASER;
    }
    let x = (sample.x as f32 / crate::pen::XY_MAX as f32).clamp(0.0, 1.0);
    let y = (sample.y as f32 / crate::pen::XY_MAX as f32).clamp(0.0, 1.0);
    let pressure =
        if sample.touch { (sample.pressure as f32 / crate::pen::PRESSURE_MAX as f32).clamp(0.0, 1.0) } else { 0.0 };
    let distance = if sample.touch {
        0.0
    } else {
        (sample.distance.max(1) as f32 / crate::pen::DISTANCE_MAX as f32).clamp(MIN_HOVER_DISTANCE, 1.0)
    };
    PenWireRecord {
        flags,
        x,
        y,
        pressure,
        distance,
        tilt_x: (sample.tilt_x as f32).clamp(-89.0, 89.0),
        tilt_y: (sample.tilt_y as f32).clamp(-89.0, 89.0),
    }
}

/// Stateful `IDTM` (20 B) + `IDPN` (40 B) wire framer for `ikernel`'s panel link.
/// Suppresses duplicate out-of-range frames (zero traffic while garaged or away from screen), preserves the last known
/// `(x, y)` on range-out/stop, and never leaks stale tilt or pressure across proximity sessions.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct StylusHoverStream {
    in_range: bool,
    touch: bool,
    last_xy: (f32, f32),
}

impl StylusHoverStream {
    pub const fn new() -> Self {
        Self { in_range: false, touch: false, last_xy: (0.0, 0.0) }
    }

    pub const fn is_active(&self) -> bool {
        self.in_range || self.touch
    }

    /// Encodes one pen sample as `IDTM` (20 B) + `IDPN` (40 B), or `None` when already out of range.
    pub fn encode_sample(&mut self, ts_ns: u64, sample: &crate::pen::Sample) -> Option<[u8; 60]> {
        if !sample.in_range && !self.in_range {
            return None;
        }
        let rec = stylus_wire_record(sample, self.last_xy);
        if sample.in_range {
            self.last_xy = (rec.x, rec.y);
        }
        self.in_range = sample.in_range;
        self.touch = sample.in_range && sample.touch;
        Some(pack_stylus_frame(ts_ns, &rec))
    }

    /// Emits a clean out-of-range `IDTM` + `IDPN(flags = 0)` at the last known position if the pen was active on stop.
    pub fn release_on_stop(&mut self, now_ns: u64) -> Option<[u8; 60]> {
        if !self.is_active() {
            return None;
        }
        self.in_range = false;
        self.touch = false;
        let rec = stylus_wire_record(&crate::pen::Sample::default(), self.last_xy);
        Some(pack_stylus_frame(now_ns, &rec))
    }
}

fn pack_stylus_frame(ts_ns: u64, rec: &PenWireRecord) -> [u8; 60] {
    let mut out = [0u8; 60];
    out[..20].copy_from_slice(&wire::time(ts_ns));
    out[20..60].copy_from_slice(&rec.encode());
    out
}

/// Decoded panel-link client record including 40-byte `IDPN` stylus/hover frames alongside standard `wire::ClientMsg`
/// records (`IDTM`, `IDTC`, `IDKY`, `IDSN`, `IDDM`, `IDNP`, `IDCR`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PanelInputRecord {
    Client(wire::ClientMsg),
    Stylus(PenWireRecord),
}

/// Decodes a mixed stream of panel-link client records (backwards compatible with finger `IDTC`, side keys `IDKY`,
/// timestamps `IDTM`, and 40-byte stylus/hover `IDPN`).
pub fn decode_panel_input_stream(bytes: &[u8]) -> Result<Vec<PanelInputRecord>, wire::WireError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rem = &bytes[i..];
        if rem.len() < 20 {
            break;
        }
        let magic = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
        if magic == IDPN {
            if rem.len() < 40 {
                break;
            }
            let raw: &[u8; 40] = rem[..40].try_into().unwrap();
            let rec = PenWireRecord::decode(raw).ok_or(wire::WireError::UnknownTag(magic))?;
            out.push(PanelInputRecord::Stylus(rec));
            i += 40;
            continue;
        }
        let Some((msg, n)) = wire::ClientMsg::decode(rem)? else { break };
        out.push(PanelInputRecord::Client(msg));
        i += n;
    }
    Ok(out)
}

/// Favors `xh-ik-input` (and `xh-ik-pen`) under normal CFS (`SCHED_OTHER`, `nice -5`, `uclamp.min = 512`, never
/// realtime: AGENTS.md) so touchscreen, stylus, and side-key reads wake immediately on big/medium cores instead of
/// stalling on idle E-cores.
pub(crate) fn boost_input_thread() {
    // SAFETY: gettid and setpriority of this thread only (stays SCHED_OTHER).
    unsafe { libc::setpriority(libc::PRIO_PROCESS, libc::gettid() as libc::id_t, -5) };
    // SCHED_FLAG_KEEP_POLICY (0x08) | SCHED_FLAG_KEEP_PARAMS (0x10) | SCHED_FLAG_UTIL_CLAMP_MIN (0x20)
    const FLAGS: u64 = 0x08 | 0x10 | 0x20;
    const INPUT_UCLAMP_MIN: u32 = 512;
    while crate::task::sched_setattr_uclamp(0, FLAGS, INPUT_UCLAMP_MIN, 0) != 0 && xh_core::sys::errno() == libc::EINTR
    {
    }
}

fn rebuild_pollfds(devices: &[Device], stop: RawFd, fds: &mut Vec<libc::pollfd>) {
    fds.clear();
    fds.extend(devices.iter().map(|d| libc::pollfd { fd: d.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }));
    fds.push(libc::pollfd { fd: stop, events: libc::POLLIN, revents: 0 });
}

fn read_main(
    mut devices: Vec<Device>,
    stop: RawFd,
    panel: Arc<Panel>,
    on_power_key: Box<dyn Fn() + Send + Sync>,
    boost: Option<Arc<KgslBoost>>,
    policy: WakePolicy,
) {
    boost_input_thread();
    let mut wake = WakeGesture::new(devices.iter().any(|d| d.native_wake));
    let mut taps = AodTaps::Idle;
    let mut events = [InputEvent::default(); 64];
    let mut fds = Vec::with_capacity(devices.len() + 1);
    rebuild_pollfds(&devices, stop, &mut fds);
    loop {
        for p in &mut fds {
            p.revents = 0;
        }
        // SAFETY: valid pollfds; blocks until one is ready.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            loge!("ikernel: input: poll: {}", std::io::Error::last_os_error());
            return;
        }
        if fds.last().is_some_and(|p| p.revents != 0) {
            return;
        }
        let mut gone = Vec::new();
        for (i, p) in fds[..devices.len()].iter().enumerate() {
            if p.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                gone.push(i);
                continue;
            }
            if p.revents & libc::POLLIN == 0 {
                continue;
            }
            let d = &mut devices[i];
            let raw = d.fd.as_raw_fd();
            while let Some(n) = evdev::read(raw, &mut events) {
                for e in &events[..n] {
                    let raw_tap = e.kind != EV_KEY;
                    if raw_tap {
                        let Some(t) = d.touch.as_mut() else { continue };
                        if e.kind != EV_SYN || e.code != SYN_REPORT {
                            t.event(e, &mut || resync(raw));
                            continue;
                        }
                        let mode = power(&panel);
                        let eligible = policy.raw_taps(d.native_wake, mode);
                        let double = taps.forward(t, e, eligible, &mut || resync(raw), |frame| {
                            let sent = panel.send(frame);
                            if sent && mode == DisplayPower::On {
                                if let Some(k) = &boost {
                                    k.on_touch();
                                }
                            }
                            sent
                        });
                        if !double {
                            continue;
                        }
                    } else if e.code == KEY_WAKEUP && (!d.native_wake || d.touch.as_ref().is_some_and(|t| t.dropping)) {
                        continue;
                    }
                    // Recheck after delivering the last lift: iOS may already have
                    // accepted the contact. A power pair on an active phone locks it.
                    let mode = power(&panel);
                    let display_on = mode == DisplayPower::On;
                    let now_ns = xh_core::time::monotonic_ns() as i64;
                    let action = if raw_tap {
                        wake.after_double_tap(mode, now_ns)
                    } else {
                        handle_key_event(e, &wake, display_on, now_ns)
                    };
                    if action.wake_tsp {
                        taps = AodTaps::Idle;
                    }
                    let sent = wake.send(
                        &action,
                        now_ns,
                        display_on,
                        |bytes| panel.send(bytes),
                        &on_power_key,
                        boost.as_deref(),
                    );
                    if action.is_dt2w {
                        logi!(
                            "ikernel: input: native touchscreen wake gesture ({}) -> iOS power pair (linked={})",
                            if raw_tap { "AOD double tap" } else { "KEY_WAKEUP" },
                            sent
                        );
                    } else if action.is_power_key {
                        logi!(
                            "ikernel: input: power key {} (display_on={}, linked={})",
                            if e.value != 0 { "down" } else { "up" },
                            display_on,
                            sent
                        );
                    }
                }
            }
        }
        if !gone.is_empty() {
            for i in gone.into_iter().rev() {
                logi!("ikernel: input {} is gone", devices[i].path);
                devices.remove(i);
            }
            rebuild_pollfds(&devices, stop, &mut fds);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: u16, code: u16, value: i32) -> InputEvent {
        InputEvent { sec: 1, usec: 500, kind, code, value }
    }

    fn records(b: &[u8]) -> Vec<wire::ClientMsg> {
        let mut out = Vec::new();
        let mut i = 0;
        while let Some((m, n)) = wire::ClientMsg::decode(&b[i..]).unwrap() {
            out.push(m);
            i += n;
        }
        out
    }

    #[test]
    fn down_move_up_with_the_scan_time() {
        let mut t = Touch::new(Axis { min: 0, max: 1000 }, Axis { min: 0, max: 2000 });
        let mut none = || None;
        for e in [ev(EV_ABS, ABS_MT_SLOT, 1), ev(EV_ABS, ABS_MT_TRACKING_ID, 7), ev(EV_ABS, ABS_MT_POSITION_X, 500)] {
            assert!(t.event(&e, &mut none).is_empty());
        }
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 500), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[0], wire::ClientMsg::Time(1_000_500_000));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 1, phase: Phase::Down as u32, x: 0.5, y: 0.25 });
        assert!(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none).is_empty(), "nothing changed: nothing sent");
        t.event(&ev(EV_ABS, ABS_MT_POSITION_X, 1000), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 1, phase: Phase::Move as u32, x: 1.0, y: 0.25 });
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, -1), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 1, phase: Phase::Up as u32, x: 1.0, y: 0.25 });
    }

    #[test]
    fn rim_snaps_down_at_top_and_bottom_but_not_move_or_middle() {
        let physical_height = physical_panel_height_mm("SM-S948B");
        let rim = Rim::from_mm(5, physical_height).unwrap();
        assert!((rim.band_y - 5.0 / 157.0).abs() < 1e-6);
        assert!(Rim::from_mm(0, physical_height).is_none());
        assert!(Rim::from_mm(5, physical_panel_height_mm("SM-S942B")).is_none());

        let mut t = Touch::with_rim(Axis { min: 0, max: 4095 }, Axis { min: 0, max: 4095 }, Some(rim));
        let mut none = || None;
        // 50/4095 is inside the 5 mm top band (~130 axis units): DOWN snaps to 0.
        t.event(&ev(EV_ABS, ABS_MT_SLOT, 0), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 7), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_X, 1000), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 50), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 0, phase: Phase::Down as u32, x: 1000.0 / 4095.0, y: 0.0 });

        // MOVE stays at the digitizer's coordinate, even inside the same band.
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 60), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(
            r[1],
            wire::ClientMsg::Touch { finger: 0, phase: Phase::Move as u32, x: 1000.0 / 4095.0, y: 60.0 / 4095.0 }
        );
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, -1), &mut none);
        t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none);

        // Middle of the panel is untouched.
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 8), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 2000), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(
            r[1],
            wire::ClientMsg::Touch { finger: 0, phase: Phase::Down as u32, x: 1000.0 / 4095.0, y: 2000.0 / 4095.0 }
        );
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, -1), &mut none);
        t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none);

        // 4050/4095 is inside the bottom band: DOWN snaps to 1.0.
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 9), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 4050), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 0, phase: Phase::Down as u32, x: 1000.0 / 4095.0, y: 1.0 });
    }

    #[test]
    fn stationary_edge_tap_and_slot_replacement_do_not_jump() {
        let axis = Axis { min: 0, max: 1000 };
        let mut t = Touch::with_rim(axis, axis, Rim::from_mm(5, 157));
        let mut none = || None;
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 7), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 20), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 0, phase: Phase::Down as u32, x: 0.0, y: 0.0 });

        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 8), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 980), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 0, phase: Phase::Up as u32, x: 0.0, y: 0.0 });
        assert_eq!(r[2], wire::ClientMsg::Touch { finger: 0, phase: Phase::Down as u32, x: 0.0, y: 1.0 });

        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, -1), &mut none);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 0, phase: Phase::Up as u32, x: 0.0, y: 1.0 });
    }

    #[test]
    fn a_drop_resyncs_and_lifts_the_lost_finger() {
        let mut t = Touch::new(Axis { min: 0, max: 100 }, Axis { min: 0, max: 100 });
        let mut none = || None;
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 3), &mut none);
        t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none);
        t.event(&ev(EV_SYN, SYN_DROPPED, 0), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 9), &mut none); // dropped
        let mut lifted = || Some([(-1, 0, 0); SLOTS]);
        let r = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut lifted));
        assert_eq!(r.len(), 2);
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 0, phase: Phase::Up as u32, x: 0.0, y: 0.0 });
    }

    #[test]
    fn keys_and_no_autorepeat() {
        assert_eq!(
            records(&key_record(&ev(EV_KEY, KEY_VOLUMEUP, 1)).unwrap()),
            [wire::ClientMsg::Key { page: 0x0c, usage: 0xe9, down: true }]
        );
        assert!(key_record(&ev(EV_KEY, KEY_VOLUMEUP, 2)).is_none());
        assert!(key_record(&ev(EV_KEY, KEY_MUTE, 1)).is_none());
    }

    #[test]
    fn same_slot_replacement_emits_single_time_then_up_and_down_immediately() {
        let mut t = Touch::new(Axis { min: 0, max: 1000 }, Axis { min: 0, max: 2000 });
        let mut none = || None;
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 1), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_X, 250), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 500), &mut none);
        let first = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(first.len(), 2);

        // New tracking ID in same slot within one SYN_REPORT: single IDTM + Up(old pos) + Down(new pos).
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 2), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_X, 750), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 1500), &mut none);
        let rep = records(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(rep.len(), 3);
        assert_eq!(rep[0], wire::ClientMsg::Time(1_000_500_000));
        assert_eq!(rep[1], wire::ClientMsg::Touch { finger: 0, phase: Phase::Up as u32, x: 0.25, y: 0.25 });
        assert_eq!(rep[2], wire::ClientMsg::Touch { finger: 0, phase: Phase::Down as u32, x: 0.75, y: 0.75 });
    }

    #[test]
    fn prefers_native_sec_touchscreen_over_virtual_direct_device() {
        assert!(!accept_touch_device("wearable_touch", true, false, true));
        assert!(accept_touch_device("sec_touchscreen", true, false, true));
        assert!(!accept_touch_device("sec_touchscreen", true, true, true));
        assert!(accept_touch_device("generic_touch", true, false, false));
        assert!(!accept_touch_device("sec_touchpad", false, false, false));
    }

    #[test]
    fn power_key_forwards_press_and_release_and_drops_autorepeat() {
        let wake = WakeGesture::new(false);
        let down = handle_key_event(&ev(EV_KEY, KEY_POWER, 1), &wake, true, 100);
        assert!(down.wake_tsp);
        assert!(down.is_power_key);
        assert!(!down.is_dt2w);
        assert_eq!(records(&down.wire), [wire::ClientMsg::Key { page: 0x0c, usage: 0x30, down: true }]);

        // Autorepeat (value == 2) must be dropped without waking TSP or emitting IDKY.
        let rep = handle_key_event(&ev(EV_KEY, KEY_POWER, 2), &wake, true, 200);
        assert!(!rep.wake_tsp);
        assert!(rep.wire.is_empty());

        let up = handle_key_event(&ev(EV_KEY, KEY_POWER, 0), &wake, true, 300);
        assert!(!up.wake_tsp);
        assert!(up.is_power_key);
        assert_eq!(records(&up.wire), [wire::ClientMsg::Key { page: 0x0c, usage: 0x30, down: false }]);

        // Volume keys still forward press/release without touching power/TSP wake.
        let vol = handle_key_event(&ev(EV_KEY, KEY_VOLUMEDOWN, 1), &wake, true, 400);
        assert!(!vol.wake_tsp && !vol.is_power_key && !vol.is_dt2w);
        assert_eq!(records(&vol.wire), [wire::ClientMsg::Key { page: 0x0c, usage: 0xea, down: true }]);
    }

    #[test]
    fn dt2w_requires_native_sec_touchscreen_with_key_wakeup_capability() {
        let mut keys = [0u8; 96];
        keys[usize::from(KEY_WAKEUP) / 8] = 1 << (KEY_WAKEUP % 8);
        assert!(native_wake_source(true, true, "sec_touchscreen", &keys));
        assert!(native_wake_source(true, true, "goodix_ts", &keys));
        assert!(native_wake_source(true, true, "fts_ts", &keys));
        assert!(!native_wake_source(false, true, "sec_touchscreen", &keys));
        assert!(!native_wake_source(true, false, "sec_touchscreen", &keys));
        assert!(!native_wake_source(true, true, "pmic_pwrkey", &keys));
        assert!(!native_wake_source(true, true, "wearable_touch", &keys));
        assert!(!native_wake_source(true, true, "sec_touchscreen", &[0u8; 96]));

        // Stylus devices and side-key devices are never accepted as wake or touch sources.
        let mut pen_keys = keys;
        pen_keys[usize::from(BTN_TOOL_PEN) / 8] |= 1 << (BTN_TOOL_PEN % 8);
        assert!(is_stylus_device(&pen_keys));
        assert!(!native_wake_source(true, true, "goodix_pen", &pen_keys));

        let mut stylus_keys = keys;
        stylus_keys[usize::from(BTN_STYLUS) / 8] |= 1 << (BTN_STYLUS % 8);
        assert!(is_stylus_device(&stylus_keys));
        assert!(!native_wake_source(true, true, "goodix_pen", &stylus_keys));

        let mut side_keys = keys;
        side_keys[usize::from(KEY_POWER) / 8] |= 1 << (KEY_POWER % 8);
        assert!(is_side_key_device(&side_keys));
        assert!(!native_wake_source(true, true, "goodix_ts", &side_keys));
    }

    #[test]
    fn dt2w_emits_power_tap_only_when_display_off_and_debounces() {
        let mut wake = WakeGesture::new(false);
        // Disabled: ignored even when display is off.
        assert!(handle_key_event(&ev(EV_KEY, KEY_WAKEUP, 1), &wake, false, 10).wire.is_empty());

        wake.enabled = true;
        // Display on: ignored so stray KEY_WAKEUP never locks an awake phone.
        assert!(handle_key_event(&ev(EV_KEY, KEY_WAKEUP, 1), &wake, true, 20).wire.is_empty());

        // Display off + KEY_WAKEUP press: wakes TSP and emits Consumer/Power down+up pair.
        let act = handle_key_event(&ev(EV_KEY, KEY_WAKEUP, 1), &wake, false, 1_000);
        assert!(act.wake_tsp);
        assert!(act.is_dt2w);
        assert!(!act.is_power_key);
        assert_eq!(
            records(&act.wire),
            [
                wire::ClientMsg::Key { page: 0x0c, usage: 0x30, down: true },
                wire::ClientMsg::Key { page: 0x0c, usage: 0x30, down: false },
            ]
        );

        // Autorepeat, release, and another press inside WAKE_REPEAT_NS are ignored.
        assert!(wake.send(&act, 1_000, false, |_| true, &|| {}, None));
        assert!(handle_key_event(&ev(EV_KEY, KEY_WAKEUP, 2), &wake, false, 1_100).wire.is_empty());
        assert!(handle_key_event(&ev(EV_KEY, KEY_WAKEUP, 0), &wake, false, 1_200).wire.is_empty());
        assert!(handle_key_event(&ev(EV_KEY, KEY_WAKEUP, 1), &wake, false, WAKE_REPEAT_NS + 999).wire.is_empty());

        // Once debounce expires while still off, a new gesture wakes again.
        let again = handle_key_event(&ev(EV_KEY, KEY_WAKEUP, 1), &wake, false, WAKE_REPEAT_NS + 1_000);
        assert!(again.wake_tsp && again.is_dt2w);
        assert_eq!(records(&again.wire).len(), 2);
    }

    #[test]
    fn aod_recognition_requires_the_native_s24_and_respects_off_in_both_orders() {
        use DisplayPower::*;
        let policy = WakePolicy::for_host(true, "SM-S928B");
        assert!(!WakePolicy::for_host(false, "SM-S928B").raw_taps(true, Aod));
        assert!(!WakePolicy::for_host(true, "SM-S938B").raw_taps(true, Aod));
        assert!(!policy.raw_taps(false, Aod));
        let wake = WakeGesture::new(true);
        for (on, dim, brightness, expected) in [
            (true, false, On, On),
            (true, true, On, Aod),
            (true, false, Aod, Aod),
            (true, true, Aod, Aod),
            (true, true, Off, Off),
            (false, false, Aod, Off),
        ] {
            let mode = input_power(on, dim, brightness);
            assert_eq!(mode, expected);
            assert_eq!(policy.raw_taps(true, mode), mode == Aod);
            assert_eq!(wake.after_double_tap(mode, 10).is_dt2w, mode == Aod);
            assert_eq!(handle_key_event(&ev(EV_KEY, KEY_WAKEUP, 1), &wake, mode == On, 10).is_dt2w, mode != On);
        }
    }

    fn report(ms: i64) -> InputEvent {
        InputEvent { sec: 1, usec: ms * 1000, kind: EV_SYN, code: SYN_REPORT, value: 0 }
    }

    #[test]
    fn aod_forwards_both_taps_before_one_power_pair_and_debounces_only_on_delivery() {
        let axis = Axis { min: 0, max: 4095 };
        let mut touch = Touch::new(axis, axis);
        let mut taps = AodTaps::Idle;
        let mut sent = Vec::new();
        let mut wake = WakeGesture::new(true);
        for (ms, slot, id, x) in [(0, 0, 7, 600), (60, 0, -1, 600), (160, 1, 8, 710), (215, 1, -1, 710)] {
            touch.event(&ev(EV_ABS, ABS_MT_SLOT, slot), &mut || None);
            touch.event(&ev(EV_ABS, ABS_MT_POSITION_X, x), &mut || None);
            touch.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, id), &mut || None);
            let double = taps.forward(&mut touch, &report(ms), true, &mut || None, |frame| {
                sent.extend(records(frame));
                true
            });
            assert_eq!(double, ms == 215);
        }
        assert_eq!(sent.len(), 8);
        for (pair, phase) in sent.as_chunks::<2>().0.iter().zip([0, 2, 0, 2]) {
            assert!(matches!(pair[0], wire::ClientMsg::Time(_)));
            assert!(matches!(pair[1], wire::ClientMsg::Touch { phase: p, .. } if p == phase));
        }
        let raw = wake.after_double_tap(DisplayPower::Aod, 1_000);
        let key = ev(EV_KEY, KEY_WAKEUP, 1);
        assert_eq!(raw, handle_key_event(&key, &wake, false, 1_000));
        assert!(!wake.send(&raw, 1_000, false, |_| false, &|| panic!("failed delivery"), None));
        assert_eq!(wake.after_double_tap(DisplayPower::Aod, 1_001), raw);
        let count = std::cell::Cell::new(0);
        assert!(wake.send(
            &raw,
            1_001,
            false,
            |b| {
                sent.extend(records(b));
                true
            },
            &|| count.set(count.get() + 1),
            None
        ));
        assert_eq!(count.get(), 1);
        assert_eq!(sent.len(), 10);
        assert!(handle_key_event(&key, &wake, false, 1_002).wire.is_empty());
        assert!(wake.after_double_tap(DisplayPower::Aod, 1_003).wire.is_empty());
    }

    #[test]
    fn aod_rejects_holds_drags_noise_contact_changes_and_interrupted_pairs() {
        let axis = Axis { min: 0, max: 4095 };
        for case in ["hold", "drag", "noise", "gap", "far", "multi", "replace", "drop", "on", "lost"] {
            let mut touch = Touch::new(axis, axis);
            let mut taps = AodTaps::Idle;
            let mut frame = |touch: &mut Touch, ms, id, x| {
                touch.event(&ev(EV_ABS, ABS_MT_POSITION_X, x), &mut || None);
                touch.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, id), &mut || None);
                taps.forward(touch, &report(ms), case != "on" || ms != 60, &mut || None, |_| case != "lost" || ms != 60)
            };
            assert!(!frame(&mut touch, 0, 7, 1000));
            assert!(!frame(&mut touch, 60, -1, 1000));
            let x = if case == "far" { 2500 } else { 1000 };
            let start = if case == "gap" { 600 } else { 180 };
            assert!(!frame(&mut touch, start, 8, x));
            match case {
                "drag" => assert!(!frame(&mut touch, 200, 8, 1500)),
                "replace" => assert!(!frame(&mut touch, 200, 9, x)),
                "multi" => {
                    touch.event(&ev(EV_ABS, ABS_MT_SLOT, 1), &mut || None);
                    assert!(!frame(&mut touch, 200, 10, x));
                    assert!(!frame(&mut touch, 210, -1, x));
                    touch.event(&ev(EV_ABS, ABS_MT_SLOT, 0), &mut || None);
                }
                "drop" => {
                    touch.event(&ev(EV_SYN, SYN_DROPPED, 0), &mut || None);
                    assert!(!frame(&mut touch, 200, 8, x));
                }
                _ => {}
            }
            let duration = match case {
                "hold" => 350,
                "noise" => 5,
                _ => 80,
            };
            assert!(!frame(&mut touch, start + duration, -1, x), "{case}");
        }
    }

    #[test]
    fn side_keys_are_never_grabbed_in_ikernel_touch_reader() {
        let src = include_str!("touch.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let has_grab = prod.lines().any(|line| {
            let code = line.split("//").next().unwrap_or("");
            code.contains("evdev::grab") || code.contains("EVIOCGRAB")
        });
        assert!(!has_grab, "ikernel touch/key reader must never grab side-key or touchscreen evdev devices");
    }

    #[test]
    fn pen_mode_defaults_to_stylus_hover_with_touch_compat_rollback() {
        assert_eq!(parse_pen_mode(None), PenMode::StylusWire);
        assert_eq!(parse_pen_mode(Some("")), PenMode::StylusWire);
        assert_eq!(parse_pen_mode(Some("auto")), PenMode::StylusWire);
        assert_eq!(parse_pen_mode(Some("stylus")), PenMode::StylusWire);
        assert_eq!(parse_pen_mode(Some("StylusHover")), PenMode::StylusWire);
        assert_eq!(parse_pen_mode(Some("hover")), PenMode::StylusWire);
        assert_eq!(pen_mode_label(PenMode::StylusWire), "StylusHover");

        for rollback in ["touch", "TouchCompat", "touch_compat", "touch-compat", "compat", "0"] {
            assert_eq!(parse_pen_mode(Some(rollback)), PenMode::TouchCompat, "rollback {rollback}");
        }
        assert_eq!(pen_mode_label(PenMode::TouchCompat), "TouchCompat");
    }

    #[test]
    fn stylus_hover_stream_roundtrips_hover_touch_barrel_eraser_leave_and_stop() {
        let mut stream = StylusHoverStream::new();
        assert!(!stream.is_active());
        // Out of range / garaged: zero bytes emitted.
        assert!(stream.encode_sample(1_000, &crate::pen::Sample::default()).is_none());
        assert!(stream.release_on_stop(1_500).is_none());

        // 1. Hover enters with tilt + barrel button.
        let hover = crate::pen::Sample {
            in_range: true,
            eraser: false,
            touch: false,
            barrel: true,
            x: crate::pen::XY_MAX / 2,
            y: crate::pen::XY_MAX / 4,
            pressure: 999, // spurious device pressure while hovering must be zeroed
            distance: 101,
            tilt_x: 19,
            tilt_y: -12,
        };
        let b1 = stream.encode_sample(2_000, &hover).unwrap();
        assert!(stream.is_active());
        let recs = decode_panel_input_stream(&b1).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0], PanelInputRecord::Client(wire::ClientMsg::Time(2_000)));
        let PanelInputRecord::Stylus(r1) = recs[1] else { panic!("expected stylus record") };
        assert_eq!(r1.flags, PEN_FLAG_IN_RANGE | PEN_FLAG_BARREL);
        assert!((r1.x - 0.5).abs() < 0.001 && (r1.y - 0.25).abs() < 0.001);
        assert_eq!(r1.pressure, 0.0, "hover must always report zero tip pressure");
        assert!((r1.distance - (101.0 / 255.0)).abs() < 0.001);
        assert_eq!((r1.tilt_x, r1.tilt_y), (19.0, -12.0));

        // 2. Hover with distance == 0 still clamps Z >= MIN_HOVER_DISTANCE (UIKit requires Z > 0).
        let zero_dist_hover = crate::pen::Sample { distance: 0, ..hover };
        let b2 = stream.encode_sample(3_000, &zero_dist_hover).unwrap();
        let PanelInputRecord::Stylus(r2) = decode_panel_input_stream(&b2).unwrap()[1] else { panic!() };
        assert_eq!(r2.distance, MIN_HOVER_DISTANCE);
        assert_eq!(r2.pressure, 0.0);

        // 3. Tip touches down with pressure (distance must drop to 0.0).
        let stroke = crate::pen::Sample {
            in_range: true,
            eraser: false,
            touch: true,
            barrel: false,
            x: crate::pen::XY_MAX * 3 / 4,
            y: crate::pen::XY_MAX / 2,
            pressure: 2048,
            distance: 12,
            tilt_x: 25,
            tilt_y: 14,
        };
        let b3 = stream.encode_sample(4_000, &stroke).unwrap();
        let PanelInputRecord::Stylus(r3) = decode_panel_input_stream(&b3).unwrap()[1] else { panic!() };
        assert_eq!(r3.flags, PEN_FLAG_IN_RANGE | PEN_FLAG_TOUCH);
        assert!((r3.x - 0.75).abs() < 0.001 && (r3.y - 0.5).abs() < 0.001);
        assert!((r3.pressure - (2048.0 / 4095.0)).abs() < 0.001);
        assert_eq!(r3.distance, 0.0);

        // 4. Pen leaves hover range: preserves last (x, y), clears flags/pressure/distance/tilt.
        let b4 = stream.encode_sample(5_000, &crate::pen::Sample::default()).unwrap();
        assert!(!stream.is_active());
        let PanelInputRecord::Stylus(r4) = decode_panel_input_stream(&b4).unwrap()[1] else { panic!() };
        assert_eq!(r4.flags, 0);
        assert!((r4.x - 0.75).abs() < 0.001 && (r4.y - 0.5).abs() < 0.001);
        assert_eq!((r4.pressure, r4.distance, r4.tilt_x, r4.tilt_y), (0.0, 0.0, 0.0, 0.0));

        // 5. Duplicate out-of-range sample emits nothing.
        assert!(stream.encode_sample(6_000, &crate::pen::Sample::default()).is_none());

        // 6. Eraser active followed by stop -> release_on_stop emits clean range-out at last (x, y).
        let eraser = crate::pen::Sample {
            in_range: true,
            eraser: true,
            x: crate::pen::XY_MAX,
            y: 0,
            distance: 50,
            ..Default::default()
        };
        let b5 = stream.encode_sample(7_000, &eraser).unwrap();
        let PanelInputRecord::Stylus(r5) = decode_panel_input_stream(&b5).unwrap()[1] else { panic!() };
        assert_eq!(r5.flags, PEN_FLAG_IN_RANGE | PEN_FLAG_ERASER);
        let stop = stream.release_on_stop(8_000).unwrap();
        assert!(!stream.is_active());
        let PanelInputRecord::Stylus(r6) = decode_panel_input_stream(&stop).unwrap()[1] else { panic!() };
        assert_eq!(r6.flags, 0);
        assert!((r6.x - 1.0).abs() < 0.001 && r6.y.abs() < 0.001);
        assert!(stream.release_on_stop(9_000).is_none());
    }

    #[test]
    fn stylus_idpn_interleaves_cleanly_with_finger_idtc_and_side_keys() {
        let mut t = Touch::new(Axis { min: 0, max: 1000 }, Axis { min: 0, max: 2000 });
        let mut none = || None;
        t.event(&ev(EV_ABS, ABS_MT_SLOT, 0), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 11), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_X, 250), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 1000), &mut none);
        let finger_down = t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none);

        let mut stylus = StylusHoverStream::new();
        let pen_hover = stylus
            .encode_sample(
                2_000_000,
                &crate::pen::Sample {
                    in_range: true,
                    x: crate::pen::XY_MAX / 2,
                    y: crate::pen::XY_MAX / 2,
                    distance: 64,
                    tilt_x: 10,
                    tilt_y: -5,
                    ..Default::default()
                },
            )
            .unwrap();
        let vol_key = key_record(&ev(EV_KEY, KEY_VOLUMEUP, 1)).unwrap();

        let mut combined = Vec::new();
        combined.extend_from_slice(finger_down);
        combined.extend_from_slice(&pen_hover);
        combined.extend_from_slice(&vol_key);

        let decoded = decode_panel_input_stream(&combined).unwrap();
        assert_eq!(decoded.len(), 5);
        assert_eq!(decoded[0], PanelInputRecord::Client(wire::ClientMsg::Time(1_000_500_000)));
        assert_eq!(
            decoded[1],
            PanelInputRecord::Client(wire::ClientMsg::Touch { finger: 0, phase: Phase::Down as u32, x: 0.25, y: 0.5 })
        );
        assert_eq!(decoded[2], PanelInputRecord::Client(wire::ClientMsg::Time(2_000_000)));
        assert!(
            matches!(decoded[3], PanelInputRecord::Stylus(r) if r.flags == PEN_FLAG_IN_RANGE && r.distance > 0.2 && r.pressure == 0.0)
        );
        assert_eq!(decoded[4], PanelInputRecord::Client(wire::ClientMsg::Key { page: 0x0c, usage: 0xe9, down: true }));
    }

    #[test]
    fn stylus_polar_angles_match_hosted_droidvm_quadrants() {
        use std::f64::consts::{FRAC_PI_2, FRAC_PI_4, PI};

        // Upright: altitude = 0 (UIKit altitudeAngle = pi/2 - 0 = pi/2), azimuth = 0.
        assert_eq!(stylus_polar_from_tilt_deg(0.0, 0.0), (0.0, 0.0));
        assert_eq!(stylus_polar_from_tilt_deg(f32::NAN, f32::INFINITY), (0.0, 0.0));

        // +X tilt (30 deg): altitude = 30 deg in rad, azimuth = 0.
        let (alt, az) = stylus_polar_from_tilt_deg(30.0, 0.0);
        assert!((alt - 30.0f64.to_radians()).abs() < 1e-6);
        assert!(az.abs() < 1e-6);

        // +Y tilt (30 deg): altitude = 30 deg, azimuth = -pi/2 (negated for UIKit y-up).
        let (alt, az) = stylus_polar_from_tilt_deg(0.0, 30.0);
        assert!((alt - 30.0f64.to_radians()).abs() < 1e-6);
        assert!((az + FRAC_PI_2).abs() < 1e-6);

        // All four diagonal quadrants match DroidVMVirtioInput.c:646-659 signs.
        let (_, az_pp) = stylus_polar_from_tilt_deg(30.0, 30.0);
        let (_, az_np) = stylus_polar_from_tilt_deg(-30.0, 30.0);
        let (_, az_nn) = stylus_polar_from_tilt_deg(-30.0, -30.0);
        let (_, az_pn) = stylus_polar_from_tilt_deg(30.0, -30.0);
        assert!((az_pp - (-FRAC_PI_4)).abs() < 1e-6);
        assert!((az_np - (-3.0 * FRAC_PI_4)).abs() < 1e-6);
        assert!((az_nn - (3.0 * FRAC_PI_4)).abs() < 1e-6);
        assert!((az_pn - FRAC_PI_4).abs() < 1e-6);
        assert!(stylus_polar_from_tilt_deg(89.0, 89.0).0 < FRAC_PI_2);
        assert!(az_np.abs() <= PI);
    }

    #[test]
    fn touch_reader_never_claims_sec_e_pen_as_touch_or_side_key() {
        // S24 Ultra sec_e-pen has ABS_X/ABS_Y (no ABS_MT_POSITION_X/Y), no INPUT_PROP_DIRECT,
        // and AOP screen-off keys KEY_HOMEPAGE (172) + KEY_WAKEUP_UNLOCK (0x2bf) — never side keys.
        let mut keys = [0u8; 96];
        for code in [BTN_TOOL_PEN, BTN_TOOL_RUBBER, BTN_TOUCH, BTN_STYLUS, 172u16, 0x2bfu16] {
            keys[usize::from(code) / 8] |= 1 << (code % 8);
        }
        let has_side_keys = [KEY_VOLUMEDOWN, KEY_VOLUMEUP, KEY_POWER].iter().any(|&k| evdev::bit(&keys, k as usize));
        assert!(!has_side_keys, "sec_e-pen must never match side-key reader");
        assert!(!accept_touch_device("sec_e-pen", false, false, true));
        assert!(!accept_touch_device("sec_e-pen", false, false, false));
        assert!(!native_wake_source(true, false, "sec_e-pen", &keys));
    }
}
