// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/iokit.cpp, kernel/iokit.h. G6 (docs/port-handoff/g6.md).
//!
//! IOKit, as the kernel side of IOKitLib sees it: the registry (loaded from
//! /System/Library/Caches/idroid/registry.bin, built by tools/fwprep/registry.go), matching,
//! properties in binary and XML form, iterators and user-client connections.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::brightness;
use crate::global::{cbuf, Global};
use crate::shm;

mod acm;
mod awdl;
mod car_touch;
mod fairplay;
mod pointer;
mod time_sync;

// Optional CLI override for the built-in panel geometry (--panel WxH[@PPI]); 0 falls back to identity::get().
// Built-in panel geometry reported by IOMobileFramebufferShim and touch rim detection
// (defaults to iPhone14,7: 1170 x 2532 at 460 ppi; overridable with --panel WxH[@PPI]).
pub static g_panel_width: AtomicU32 = AtomicU32::new(0);
pub static g_panel_height: AtomicU32 = AtomicU32::new(0);
pub static g_panel_ppi: AtomicU32 = AtomicU32::new(0);
/// Degrees (0, 90, 180, 270) applied to touch-as-trackpad deltas.
pub static g_touch_rotate: AtomicI32 = AtomicI32::new(0);

fn panel_is_on() -> bool {
    brightness::display_power_mode() != brightness::DISPLAY_POWER_OFF
}

// Whether this process has met `key` before: for a diagnostic that says the same thing each
// time it is asked. (No lock: a fork may come at any moment. With no room left: no.)
fn said_before(mut key: u64) -> bool {
    static seen: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
    key |= 1;
    for k in 0..8u64 {
        let slot = &seen[(key.wrapping_add(k) % 512) as usize];
        let have = slot.load(Ordering::Relaxed);
        if have == key {
            return true;
        }
        if have == 0 {
            match slot.compare_exchange(0, key, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return false,
                Err(h) if h == key => return true,
                Err(_) => {}
            }
        }
    }
    false
}

// ---- HID event records shared across processes ----------------------------------------------

#[path = "hid.rs"]
mod environment_hid;

#[derive(Clone, Copy)]
struct EnvironmentReading {
    xyz: [f32; 3],
    timestamp: u64,
    sequence: u32, // zero until the first real sample
}

struct EnvironmentReadings {
    lock: shm::Lock,
    changed: AtomicU32,
    latest: [EnvironmentReading; 3],
}

static g_environment: Global<*mut EnvironmentReadings> = Global::new(core::ptr::null_mut());
static g_environment_mask: AtomicU32 = AtomicU32::new(0);

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct HidEventHeader {
    timestamp: u64,
    sender: u64,
    options: u32,
    attribute_length: u32,
    event_count: u32,
}
const _: () = assert!(core::mem::size_of::<HidEventHeader>() == 28);

// Device motion as the AOP reports it: CoreMotion's report, version 3, in a vendor-defined
// event of the motion page.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DeviceMotionReport {
    version: u8,
    status_low: u8,
    status_high: u8,
    reserved: [u8; 9],
    attitude: [f32; 4], // quaternion x, y, z, w
    rotation_rate: [f32; 3],
    user_acceleration: [f32; 3],
    trailer: [u8; 8],
}
const _: () = assert!(core::mem::size_of::<DeviceMotionReport>() == 60);

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct HidDeviceMotionEvent {
    h: HidEventHeader,
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    usage_page: u16,
    usage: u16,
    version: u32,
    length: u32,
    report: DeviceMotionReport,
}
const _: () = assert!(core::mem::size_of::<HidDeviceMotionEvent>() == 116);

// The latest device motion, for the FastPath clients of every process (shared memory, made
// before the first fork). time_ns: when, on the host's monotonic clock.
#[repr(C)]
struct LatestMotion {
    lock: shm::Lock,
    time_ns: u64,
    event: HidDeviceMotionEvent,
}
static g_latest_motion: Global<*mut LatestMotion> = Global::new(core::ptr::null_mut());

// The compass's device motion, version 2: what locationd takes its heading from. The layout is
// iDroid's (#3721), found by what locationd accepts.
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct CompassMotionReport {
    version: u8,
    calibration_level: i8, // 0..5
    status: u16,           // kCompass*
    source_id: u64,
    cal_score: f32, // level / 5, -1 without one
    mag_raw: [f32; 3],
    attitude: [f32; 4], // x to magnetic north, y west, z up: x, y, z, w
    rotation_rate: [f32; 3],
    user_acceleration: [f32; 3],
    heading_deg: f32,
    heading_accuracy_deg: f32,
    mag_bias: [f32; 3],
    mag_bias_var: [f32; 3],
    mount_angle_deg: f32, // -1: not turned in its mount
    trailer: u32,
}
const _: () = assert!(core::mem::size_of::<CompassMotionReport>() == 108);
const _: () = assert!(core::mem::offset_of!(CompassMotionReport, heading_deg) == 0x44);
// Initialized, with gravity, yaw and the field's bias at work.
const kCompassRunning: u16 = 0x011C;
const kCompassGyro: u16 = 0x0200;
// The compass is calibrated and north is valid.
const kCompassNorth: u16 = 0x2400;

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct HidCompassMotionEvent {
    h: HidEventHeader,
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    usage_page: u16,
    usage: u16,
    version: u32,
    length: u32,
    report: CompassMotionReport,
}
const _: () = assert!(core::mem::size_of::<HidCompassMotionEvent>() == 164);

// The same for the compass, and what each of its two services' clients ask: the host runs at
// the faster of them, and stopping one does not stop the other.
#[repr(C)]
struct LatestCompassMotion {
    lock: shm::Lock,
    time_ns: u64,
    rate_us: [u32; 2], // by kCompassUsages
    rate_set: [bool; 2],
    event: HidCompassMotionEvent,
}
static g_latest_compass: Global<*mut LatestCompassMotion> = Global::new(core::ptr::null_mut());

// User devices and the event system live in different guest processes. Deliver reports
// in order to the process that owns the consumer service's IODataQueue and Mach port.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ButtonReport {
    timestamp: u64,
    down: bool,
}
#[repr(C)]
struct ButtonReports {
    lock: shm::Lock,
    changed: AtomicU32,
    head: u32,
    count: u32,
    pending: [ButtonReport; 32],
    car: car_touch::Shared,
}
static g_buttons: Global<*mut ButtonReports> = Global::new(core::ptr::null_mut());
static g_pen_enabled: AtomicBool = AtomicBool::new(false);

/// Allocates the shared input queue before guest processes fork.
pub fn init_input() {
    // SAFETY: start-up, one thread.
    unsafe {
        *g_buttons.get() = shm::make::<ButtonReports>(1);
        // Always allocate the small shared environmental buffer so ambient light (sensor 6)
        // works across processes both on v8+ registries (fwprep `als`) and on older roots
        // with `IDROID_ENVIRONMENT_SENSORS`.
        *g_environment.get() = shm::make::<EnvironmentReadings>(1);
    }
    let mask = std::env::var("IDROID_ENVIRONMENT_SENSORS").ok().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
    g_environment_mask.store(u32::from(mask & 7), Ordering::Relaxed);
    let pen_on = std::env::var("IDROID_PEN").is_ok_and(|v| v == "1");
    g_pen_enabled.store(pen_on, Ordering::Relaxed);
}

/// Before the first fork: the latest device motion, which the process that takes the host's
/// samples (backboardd) writes and the FastPath clients of every process (locationd) read.
pub fn init() {
    // SAFETY: start-up, one thread.
    unsafe {
        *GPU_BUSY.get() = shm::make::<GpuBusy>(1);
        *g_latest_motion.get() = shm::make::<LatestMotion>(1);
        *g_latest_compass.get() = shm::make::<LatestCompassMotion>(1);
    }
    g_io_stats.store(shm::make::<IoStats>(1), Ordering::Release);
    fairplay::init_shm();
    crate::bsd_fs::storage::init();
    prepare_registry();
}

#[repr(C)]
struct IoStats {
    reads: AtomicU64,
    writes: AtomicU64,
    read_bytes: AtomicU64,
    written_bytes: AtomicU64,
}

static g_own_io_stats: IoStats = IoStats {
    reads: AtomicU64::new(0),
    writes: AtomicU64::new(0),
    read_bytes: AtomicU64::new(0),
    written_bytes: AtomicU64::new(0),
};
static g_io_stats: AtomicPtr<IoStats> = AtomicPtr::new(core::ptr::null_mut());

fn io_stats() -> &'static IoStats {
    // SAFETY: null, or init()'s shared arena allocation which lives for the session.
    unsafe { g_io_stats.load(Ordering::Acquire).as_ref() }.unwrap_or(&g_own_io_stats)
}

/// Records a completed read or write transfer for macOS `IOBlockStorageDriver` `Statistics`
/// (Activity Monitor disk counters).
pub fn record_io(is_write: bool, bytes: u64) {
    let stats = io_stats();
    if is_write {
        stats.writes.fetch_add(1, Ordering::Relaxed);
        stats.written_bytes.fetch_add(bytes, Ordering::Relaxed);
    } else {
        stats.reads.fetch_add(1, Ordering::Relaxed);
        stats.read_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

#[derive(Clone, Default)]
struct PlatformIdentity {
    serial: Vec<u8>,
    uuid: Vec<u8>,
    mlb: Vec<u8>,
    ecid: u64,
}

static g_platform_identity: Global<Option<PlatformIdentity>> = Global::new(None);

// 24A446/24B156 iPhone18,2 (V54) 20-byte /product product-id (libMobileGestalt MGIsDeviceOfType).
const IOS27_V54_PRODUCT_ID: [u8; 20] = [
    0x19, 0x8f, 0x22, 0x78, 0x00, 0x20, 0xde, 0x24, 0xb0, 0x92, 0xbe, 0xad, 0x66, 0x16, 0xe6, 0xf8, 0x80, 0x85, 0xe3,
    0x3c,
];

fn trim_nul(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    &bytes[..end]
}

fn is_v54_phone_tree(nodes: &[Node], dt_root: c_int) -> bool {
    if dt_root >= 0 && (dt_root as usize) < nodes.len() {
        let dt = &nodes[dt_root as usize];
        if let Some(m) = dt.props.get(b"model") {
            let s = trim_nul(&m.s);
            if !s.is_empty() {
                return s == b"iPhone18,2";
            }
        }
        if let Some(t) = dt.props.get(b"target-type") {
            let s = trim_nul(&t.s);
            if !s.is_empty() {
                return s == b"V54";
            }
        }
    }
    identity::get().machine().to_bytes() == b"iPhone18,2" || identity::get().target_type().to_bytes() == b"V54"
}

fn heal_platform_tree_for_store(nodes: &mut [Node], dt_root: c_int, prod_fuses: bool) {
    let is_v54 = is_v54_phone_tree(nodes, dt_root);
    if dt_root >= 0 && (dt_root as usize) < nodes.len() {
        let dt = &mut nodes[dt_root as usize];
        if is_v54 {
            if dt.props.get(b"region-info").is_none() {
                set_prop(&mut dt.props, b"region-info", vbytes(b"LL/A\0"));
            }
            if dt.props.get(b"regulatory-model-number").is_none() {
                set_prop(&mut dt.props, b"regulatory-model-number", vbytes(b"A3257\0"));
            }
            if dt.props.get(b"model-number").is_none() {
                set_prop(&mut dt.props, b"model-number", vbytes(b"MYW33\0"));
            }
        }
    }
    let one = vbytes(&1u32.to_le_bytes());
    for n in nodes.iter_mut() {
        if (n.planes & 2) == 0 {
            continue;
        }
        if is_v54 && n.name == b"product" {
            if n.props.get(b"udid-version").is_none() {
                set_prop(&mut n.props, b"udid-version", vbytes(&2u32.to_le_bytes()));
            }
            if n.props.get(b"product-id").is_none() {
                set_prop(&mut n.props, b"product-id", vbytes(&IOS27_V54_PRODUCT_ID));
            }
        }
        if prod_fuses && n.name == b"chosen" {
            for key in [
                b"certificate-production-status".as_slice(),
                b"effective-production-status-ap",
                b"certificate-security-mode",
                b"effective-security-mode-ap",
                b"effective-security-mode-sep",
            ] {
                set_prop(&mut n.props, key, one.clone());
            }
        }
    }
}

fn prod_fuses_enabled() -> bool {
    std::env::var("ONEIOS_IKERNEL_PROD_FUSES").is_ok_and(|v| v == "1")
}

fn apply_platform_identity(nodes: &mut [Node], dt_root: c_int, id: &PlatformIdentity) {
    let platform = nodes
        .iter()
        .position(|n| n.cls == b"AppleARMPE" || conforms(n, b"IOPlatformExpert"))
        .map(|i| i as c_int)
        .unwrap_or(-1);
    if platform < 0 && dt_root < 0 {
        return;
    }

    let serial_str = (!id.serial.is_empty()).then(|| vstr(&id.serial));
    let serial_data = (!id.serial.is_empty()).then(|| {
        let mut z = id.serial.clone();
        z.push(0);
        vbytes(&z)
    });
    let uuid_str = (!id.uuid.is_empty()).then(|| vstr(&id.uuid));
    let mlb_data = (!id.mlb.is_empty()).then(|| {
        let mut z = id.mlb.clone();
        z.push(0);
        vbytes(&z)
    });
    let ecid_data = (id.ecid != 0).then(|| vbytes(&id.ecid.to_le_bytes()));

    if platform >= 0 {
        let p = &mut nodes[platform as usize];
        if p.cls == b"AppleARMPE" {
            let mut ch = vec![
                b"AppleARMPE".as_slice(),
                b"IODTPlatformExpert",
                b"IOPlatformExpert",
                b"IOService",
                b"IORegistryEntry",
                b"OSObject",
            ];
            if dt_root < 0 {
                ch.insert(3, b"IOPlatformExpertDevice");
            }
            p.chain = chain(&ch);
        } else if dt_root < 0 && !conforms(p, b"IOPlatformExpertDevice") {
            p.chain.push(b"IOPlatformExpertDevice".to_vec());
        }
        if let Some(ref s) = serial_str {
            set_prop(&mut p.props, b"IOPlatformSerialNumber", s.clone());
        }
        if let Some(ref s) = serial_data {
            set_prop(&mut p.props, b"serial-number", s.clone());
        }
        if let Some(ref u) = uuid_str {
            set_prop(&mut p.props, b"IOPlatformUUID", u.clone());
        }
    }

    if dt_root >= 0 && (dt_root as usize) < nodes.len() {
        let fallback_props: Vec<(&[u8], Value)> = if platform >= 0 {
            [b"IOPlatformUUID".as_slice(), b"model", b"compatible"]
                .into_iter()
                .filter_map(|k| nodes[platform as usize].props.get(k).cloned().map(|v| (k, v)))
                .collect()
        } else {
            Vec::new()
        };
        let dt = &mut nodes[dt_root as usize];
        dt.cls = b"IOPlatformExpertDevice".to_vec();
        dt.chain = chain(&[b"IOPlatformExpertDevice", b"IOService", b"IORegistryEntry", b"OSObject"]);
        dt.planes |= 1; // present in both IOService and IODeviceTree planes, as in XNU
        if let Some(ref s) = serial_str {
            set_prop(&mut dt.props, b"IOPlatformSerialNumber", s.clone());
        }
        if let Some(ref s) = serial_data {
            set_prop(&mut dt.props, b"serial-number", s.clone());
        }
        if let Some(ref u) = uuid_str {
            set_prop(&mut dt.props, b"IOPlatformUUID", u.clone());
        }
        if let Some(ref m) = mlb_data {
            set_prop(&mut dt.props, b"mlb-serial-number", m.clone());
        }
        for (k, v) in fallback_props {
            if dt.props.get(k).is_none() {
                set_prop(&mut dt.props, k, v);
            }
        }
    }

    for n in nodes.iter_mut() {
        if (n.planes & 2) == 0 {
            continue;
        }
        if let Some(ref s) = serial_data {
            if n.props.get(b"serial-number").is_some() {
                set_prop(&mut n.props, b"serial-number", s.clone());
            }
        }
        if let Some(ref m) = mlb_data {
            if n.props.get(b"mlb-serial-number").is_some() {
                set_prop(&mut n.props, b"mlb-serial-number", m.clone());
            }
        }
        if let Some(ref e) = ecid_data {
            if n.props.get(b"unique-chip-id").is_some() || n.name == b"chosen" {
                set_prop(&mut n.props, b"unique-chip-id", e.clone());
            }
        }
    }
    heal_platform_tree_for_store(nodes, dt_root, prod_fuses_enabled());
}

/// Injects persistent platform identity fields (`IOPlatformSerialNumber`, `IOPlatformUUID`,
/// `mlb-serial-number`, `unique-chip-id`) into the IOKit platform / DeviceTree nodes.
/// May be called during startup before `build_registry()` or after the registry is loaded.
pub fn inject_platform_identity(serial: &str, uuid: &str, mlb: &str, ecid: u64) {
    let id = PlatformIdentity {
        serial: serial.as_bytes().to_vec(),
        uuid: uuid.as_bytes().to_vec(),
        mlb: mlb.as_bytes().to_vec(),
        ecid,
    };
    // SAFETY: serialized under REGISTRY_LOCK when the registry is already live, or during
    // single-threaded startup before fork.
    let _hold = crate::lock::Hold::new(unsafe { &*REGISTRY_LOCK.get() });
    unsafe { *g_platform_identity.get() = Some(id.clone()) };
    if REGISTRY_READY.load(Ordering::Acquire) {
        let dt_root = reg().g_dt_root;
        apply_platform_identity(building_nodes(), dt_root, &id);
    }
}

static NATIVE_BOOT_HASH: std::sync::OnceLock<[u8; 48]> = std::sync::OnceLock::new();

pub(crate) fn has_native_modem_manifest() -> bool {
    NATIVE_BOOT_HASH.get().is_some()
}

/// Read the staged registry once before launchd and share the native boot digest across forks.
fn prepare_registry() {
    let mut reg_hp = [0u8; path::kMax];
    if path::resolve(c"/System/Library/Caches/idroid/registry.bin", true, &mut reg_hp, None, None) != 0 {
        return;
    }
    use std::os::unix::ffi::OsStrExt;
    let Ok(buf) = std::fs::read(std::ffi::OsStr::from_bytes(cbuf(&reg_hp).to_bytes())) else { return };
    if crate::baseband::is_available() && crate::baseband::v54_build(identity::get()).is_some() {
        let root = std::path::Path::new(std::ffi::OsStr::from_bytes(path::root().to_bytes()));
        match crate::baseband::prepare_preboot(root, &buf, &crate::baseband::dt_baseband_defaults()) {
            Ok(hash) => {
                let _ = NATIVE_BOOT_HASH.set(hash);
                logf!("ikernel: baseband: native Preboot manifest ready (Mav25, Android-managed)");
            }
            Err(e) => {
                let reason = std::ffi::CString::new(e.to_string()).unwrap_or_default();
                logf!("ikernel: baseband: native Preboot unavailable (%s)", reason.as_ptr());
            }
        }
    }
    // Older V54AP registries carry a 270 degree camera rotation. Force MobileGestalt to
    // refresh once after sanitize_camera_orientation strips it from the in-memory tree.
    const NEEDLE: &[u8] = b"front-cam-rotation-isp";
    if !buf.windows(NEEDLE.len()).any(|w| w == NEEDLE) {
        return;
    }
    let mut cache_hp = [0u8; path::kMax];
    path::resolve(
        c"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist",
        true,
        &mut cache_hp,
        None,
        None,
    );
    // SAFETY: NUL-terminated host path inside the guest root.
    if unsafe { libc::unlink(cache_hp.as_ptr().cast()) } == 0 {
        logf!("ikernel: camera: cleared MobileGestalt cache for stripped /product/front-cam-rotation-isp");
    }
}

// ---- the C++'s constants and helpers ----------------------------------------------------------

use crate::mig::{Kobj, ReplySpec, Request};

const kIOReturnError: i32 = 0xe00002bc_u32 as i32;
const kIOReturnBadArgument: i32 = 0xe00002c2_u32 as i32;
const kIOReturnUnsupported: i32 = 0xe00002c7_u32 as i32;
const kIOReturnNotFound: i32 = 0xe00002f0_u32 as i32;
const kIOReturnNoResources: i32 = 0xe00002be_u32 as i32;
const kIOReturnIPCError: i32 = 0xe00002bf_u32 as i32;
const kIOReturnNoDevice: i32 = 0xe00002c0_u32 as i32;
const kIOReturnNotPrivileged: i32 = 0xe00002c1_u32 as i32;
const kIOReturnNoMemory: i32 = 0xe00002bd_u32 as i32;
const kIOReturnNoSpace: i32 = 0xe00002db_u32 as i32;
const kAksRefKeyOperation: u32 = 43; // AppleKeyStore: an operation on a SEP reference key
const kWrappedKeyMagic: u32 = 0x574b4449; // 'IDKW': AppleKeyStore wrapped keys

// The software guest has no passcode facility. Both read-only views must
// describe the same guest, independently of the Android screen lock.
const GUEST_NO_PASSCODE: u64 = 2;
const GUEST_UNLOCKED_SINCE_BOOT: u64 = 4;
const GUEST_LOCK_STATE: u64 = GUEST_NO_PASSCODE | GUEST_UNLOCKED_SINCE_BOOT;

// Same public device-state dictionary as the hosted AppleKeyStoreState
// driver. MobileKeyBag reads a DER set of (UTF8String, INTEGER) pairs.
// A zero-filled output buffer is not a dictionary. Only the software
// guest's existing passcode-free state is supported here.
fn guest_device_state(lock_state: u64) -> Result<Vec<u8>, i32> {
    if lock_state != (GUEST_NO_PASSCODE | GUEST_UNLOCKED_SINCE_BOOT) {
        return Err(kIOReturnUnsupported);
    }
    let fields = [
        ("bh", 0),
        ("sb", 0),
        ("ss", (lock_state & GUEST_UNLOCKED_SINCE_BOOT) as u8),
        ("sas", 0),
        ("sfa", 0),
        ("sgs", 0),
        ("sls", 3),
        ("sms", 0),
        ("sgpe", 0),
        ("srcd", 0),
    ];
    // In DER order by encoded sequence. All lengths and values fit one byte.
    let mut der = Vec::with_capacity(100);
    der.extend_from_slice(&[0x31, 0]);
    for (name, value) in fields {
        let len = name.len() as u8;
        der.extend_from_slice(&[0x30, 5 + len, 0x0c, len]);
        der.extend_from_slice(name.as_bytes());
        der.extend_from_slice(&[0x02, 1, value]);
    }
    der[1] = (der.len() - 2) as u8;
    Ok(der)
}

// The built-in panel the framebuffer service reports: CLI --panel override or the root's device (identity.h).
fn kPanelWidth() -> u32 {
    match g_panel_width.load(Ordering::Relaxed) {
        0 => crate::identity::get().panel_width,
        v => v,
    }
}
fn kPanelHeight() -> u32 {
    match g_panel_height.load(Ordering::Relaxed) {
        0 => crate::identity::get().panel_height,
        v => v,
    }
}
fn kPanelPpi() -> u32 {
    match g_panel_ppi.load(Ordering::Relaxed) {
        0 => crate::identity::get().panel_ppi,
        v => v,
    }
}

// ---- values (OSObject trees) ---------------------------------------------------------------

/// Value::T.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
enum T {
    #[default]
    kNone,
    kDict,
    kArray,
    kSet,
    kNumber,
    kString,
    kData,
    kBool,
}

#[derive(Clone, Debug)]
struct Value {
    t: T,
    num: u64,
    bits: u32,
    b: bool,
    s: Vec<u8>, // string or data bytes
    dict: Vec<(Vec<u8>, Value)>,
    arr: Vec<Value>,
}

impl Default for Value {
    fn default() -> Self {
        Value { t: T::kNone, num: 0, bits: 64, b: false, s: Vec::new(), dict: Vec::new(), arr: Vec::new() }
    }
}

impl Value {
    fn get(&self, key: &[u8]) -> Option<&Value> {
        self.dict.iter().find(|kv| kv.0 == key).map(|kv| &kv.1)
    }

    // IOKit's serializer marks a floating-point CFNumber by its size, 63 bits for a double and
    // 31 for a float, and sends its bits as they are (Flutter gives an IOSurface's width and
    // height as doubles).
    fn is_float(&self) -> bool {
        self.bits == 63 || self.bits == 31
    }

    // The number's value as a double.
    fn real(&self) -> f64 {
        if self.bits == 63 {
            return f64::from_bits(self.num);
        }
        if self.bits == 31 {
            return f32::from_bits(self.num as u32) as f64;
        }
        self.num as i64 as f64
    }

    // The number as an integer: a floating-point one truncated toward zero, and one out of range
    // (or NaN) the largest, which no size or count is.
    fn integer(&self) -> u64 {
        if !self.is_float() {
            return self.num;
        }
        let d = self.real();
        if d > -9.2e18 && d < 9.2e18 {
            d as i64 as u64
        } else {
            u64::MAX
        }
    }
}

fn equal(a: &Value, b: &Value) -> bool {
    if a.t != b.t {
        // a string matches data holding the same bytes (device tree properties are data)
        fn bytes(v: &Value) -> Option<&[u8]> {
            match v.t {
                T::kString => Some(&v.s),
                T::kData => {
                    let mut n = v.s.len();
                    while n > 0 && v.s[n - 1] == 0 {
                        n -= 1;
                    }
                    Some(&v.s[..n])
                }
                _ => None,
            }
        }
        return match (bytes(a), bytes(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        };
    }
    match a.t {
        T::kNumber => {
            if a.is_float() || b.is_float() {
                a.real() == b.real()
            } else {
                a.num == b.num
            }
        }
        T::kBool => a.b == b.b,
        T::kString | T::kData => a.s == b.s,
        T::kArray | T::kSet => a.arr.len() == b.arr.len() && a.arr.iter().zip(b.arr.iter()).all(|(x, y)| equal(x, y)),
        T::kDict => {
            if a.dict.len() != b.dict.len() {
                return false;
            }
            a.dict.iter().all(|kv| matches!(b.get(&kv.0), Some(o) if equal(&kv.1, o)))
        }
        _ => true,
    }
}

// OSSerializeBinary.
struct BinParser<'a> {
    p_: &'a [u8],
    pos_: usize,
    objs_: Vec<Value>,
    // Attachment object references become independent values on readback.
    // Bound their expanded size as well as the incoming wire representation.
    attachment_budget: Option<usize>,
}

impl<'a> BinParser<'a> {
    fn new(p: &'a [u8]) -> Self {
        BinParser { p_: p, pos_: 0, objs_: Vec::new(), attachment_budget: None }
    }

    fn parse(&mut self, out: &mut Value) -> bool {
        if self.p_.len() < 4 || (self.p_[0] != 0xd3 && self.p_[0] != 0xd4) {
            return false;
        }
        self.pos_ = 4;
        let mut end = false;
        self.one(out, &mut end, 0)
    }

    fn word(&mut self, w: &mut u32) -> bool {
        if self.pos_ + 4 > self.p_.len() {
            return false;
        }
        *w = u32::from_le_bytes(self.p_[self.pos_..self.pos_ + 4].try_into().unwrap());
        self.pos_ += 4;
        true
    }

    fn one(&mut self, v: &mut Value, end: &mut bool, depth: usize) -> bool {
        if let Some(budget) = &mut self.attachment_budget {
            if depth > 16 || *budget < size_of::<Value>() {
                return false;
            }
            *budget -= size_of::<Value>();
        }
        let mut key = 0u32;
        if !self.word(&mut key) {
            return false;
        }
        let type_ = key & 0x7F000000;
        let len = key & 0x00FFFFFF;
        *end = key & 0x80000000 != 0;
        let padded = ((len + 3) & !3u32) as usize;
        let my_index = self.objs_.len();
        self.objs_.push(Value::default());
        let n_ = self.p_.len();
        match type_ {
            0x01000000 | 0x02000000 | 0x03000000 => {
                v.t = if type_ == 0x01000000 {
                    T::kDict
                } else if type_ == 0x02000000 {
                    T::kArray
                } else {
                    T::kSet
                };
                let mut e = len == 0;
                while !e {
                    if v.t == T::kDict {
                        let mut k = Value::default();
                        let mut ke = false;
                        if !self.one(&mut k, &mut ke, depth + 1)
                            || (self.attachment_budget.is_some() && k.t != T::kString)
                        {
                            return false;
                        }
                        let mut val = Value::default();
                        if !self.one(&mut val, &mut e, depth + 1) {
                            return false;
                        }
                        let mut ks = k.s;
                        if k.t == T::kString && ks.last() == Some(&0) {
                            ks.pop();
                        }
                        v.dict.push((ks, val));
                    } else {
                        let mut val = Value::default();
                        if !self.one(&mut val, &mut e, depth + 1) {
                            return false;
                        }
                        v.arr.push(val);
                    }
                }
            }
            0x04000000 => {
                // number: len = bits, 8 bytes follow
                if self.pos_ + 8 > n_ {
                    return false;
                }
                v.t = T::kNumber;
                v.bits = len;
                v.num = u64::from_le_bytes(self.p_[self.pos_..self.pos_ + 8].try_into().unwrap());
                self.pos_ += 8;
            }
            0x08000000 => {
                // symbol (length includes the NUL)
                if self.pos_ + padded > n_ {
                    return false;
                }
                v.t = T::kString;
                let l = if len != 0 { len as usize - 1 } else { 0 };
                v.s = self.p_[self.pos_..self.pos_ + l].to_vec();
                self.pos_ += padded;
            }
            0x09000000 | 0x0A000000 => {
                // string, data
                if self.pos_ + padded > n_ {
                    return false;
                }
                v.t = if type_ == 0x09000000 { T::kString } else { T::kData };
                v.s = self.p_[self.pos_..self.pos_ + len as usize].to_vec();
                self.pos_ += padded;
            }
            0x0B000000 => {
                v.t = T::kBool;
                v.b = len != 0;
            }
            0x0C000000 => {
                // reference to an earlier object
                if len as usize >= my_index {
                    return false;
                }
                if let Some(budget) = &mut self.attachment_budget {
                    if !attachment_fits(&self.objs_[len as usize], budget, depth) {
                        return false;
                    }
                }
                *v = self.objs_[len as usize].clone();
                self.objs_.pop();
                return true;
            }
            _ => return false,
        }
        self.objs_[my_index] = v.clone();
        true
    }
}

fn attachment_fits(v: &Value, budget: &mut usize, depth: usize) -> bool {
    let cost = size_of::<Value>() + v.s.len();
    if v.t == T::kNone || depth > 16 || cost > *budget {
        return false;
    }
    *budget -= cost;
    for (key, value) in &v.dict {
        if key.len() > *budget {
            return false;
        }
        *budget -= key.len();
        if !attachment_fits(value, budget, depth + 1) {
            return false;
        }
    }
    v.arr.iter().all(|child| attachment_fits(child, budget, depth + 1))
}

// IOSurfaceSetValue uses [value, key]. SetValues sends a dictionary directly
// or wrapped in a one-element array. Resolve references before merging so
// deleting one key cannot break another key's serialized value.
pub(crate) struct SurfaceValues(Value);

impl SurfaceValues {
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        if !matches!(bytes, [0xd3 | 0xd4, 0, 0, 0, ..]) {
            return None;
        }
        let mut parser = BinParser::new(bytes);
        parser.attachment_budget = Some(8 << 20);
        let mut root = Value::default();
        if !parser.parse(&mut root) {
            return None;
        }
        if root.t == T::kArray {
            match root.arr.len() {
                1 => root = root.arr.pop()?,
                2 => {
                    let key = root.arr.pop()?;
                    if key.t != T::kString {
                        return None;
                    }
                    root = Value { t: T::kDict, dict: vec![(key.s, root.arr.pop()?)], ..Default::default() };
                }
                _ => return None,
            }
        }
        if root.t != T::kDict || root.dict.is_empty() || root.dict.len() > 2048 {
            return None;
        }
        for (key, _) in &mut root.dict {
            while key.last() == Some(&0) {
                key.pop();
            }
            if key.is_empty() || key.contains(&0) {
                return None;
            }
        }
        Some(Self(root))
    }

    pub(crate) fn empty() -> Self {
        Self(Value { t: T::kDict, ..Default::default() })
    }

    pub(crate) fn merge(&mut self, updates: Self) {
        for (key, value) in updates.0.dict {
            set_prop(&mut self.0, &key, value);
        }
    }

    pub(crate) fn remove(&mut self, key: &[u8]) {
        if key.is_empty() {
            self.0.dict.clear();
        } else {
            del_prop(&mut self.0, key);
        }
    }

    pub(crate) fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        Some(serialize(if key.is_empty() { &self.0 } else { self.0.get(key)? }))
    }

    pub(crate) fn store(&self) -> Option<Vec<u8>> {
        if self.0.dict.len() > 2048 || !attachment_fits(&self.0, &mut (8 << 20), 0) {
            return None;
        }
        Some(if self.0.dict.is_empty() { Vec::new() } else { serialize(&self.0) })
    }
}

fn ser(o: &mut Vec<u8>, v: &Value, last: bool) {
    fn word(o: &mut Vec<u8>, w: u32) {
        o.extend_from_slice(&w.to_le_bytes());
    }
    fn bytes(o: &mut Vec<u8>, p: &[u8]) {
        o.extend_from_slice(p);
        while o.len() & 3 != 0 {
            o.push(0);
        }
    }
    let e: u32 = if last { 0x80000000 } else { 0 };
    match v.t {
        T::kDict => {
            word(o, 0x01000000 | e | v.dict.len() as u32);
            for (i, kv) in v.dict.iter().enumerate() {
                word(o, 0x08000000 | (kv.0.len() as u32 + 1));
                let mut k = kv.0.clone();
                k.push(0);
                bytes(o, &k);
                ser(o, &kv.1, i + 1 == v.dict.len());
            }
        }
        T::kArray | T::kSet => {
            word(o, (if v.t == T::kArray { 0x02000000 } else { 0x03000000 }) | e | v.arr.len() as u32);
            for (i, x) in v.arr.iter().enumerate() {
                ser(o, x, i + 1 == v.arr.len());
            }
        }
        T::kNumber => {
            word(o, 0x04000000 | e | v.bits);
            bytes(o, &v.num.to_le_bytes());
        }
        T::kString => {
            word(o, 0x09000000 | e | v.s.len() as u32);
            bytes(o, &v.s);
        }
        T::kData => {
            word(o, 0x0A000000 | e | v.s.len() as u32);
            bytes(o, &v.s);
        }
        T::kBool => word(o, 0x0B000000 | e | v.b as u32),
        _ => word(o, 0x0A000000 | e),
    }
}

fn serialize(v: &Value) -> Vec<u8> {
    let mut o = vec![0xd3, 0, 0, 0];
    ser(&mut o, v, true);
    o
}

const kB64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// IOKit's XML (OSSerialize): no plist wrapper.
fn xml(o: &mut Vec<u8>, v: &Value) {
    fn esc(o: &mut Vec<u8>, s: &[u8]) {
        for &ch in s {
            match ch {
                b'<' => o.extend_from_slice(b"&lt;"),
                b'>' => o.extend_from_slice(b"&gt;"),
                b'&' => o.extend_from_slice(b"&amp;"),
                _ => o.push(ch),
            }
        }
    }
    match v.t {
        T::kDict => {
            o.extend_from_slice(b"<dict>");
            for kv in &v.dict {
                o.extend_from_slice(b"<key>");
                esc(o, &kv.0);
                o.extend_from_slice(b"</key>");
                xml(o, &kv.1);
            }
            o.extend_from_slice(b"</dict>");
        }
        T::kArray | T::kSet => {
            o.extend_from_slice(if v.t == T::kArray { b"<array>" } else { b"<set>" });
            for x in &v.arr {
                xml(o, x);
            }
            o.extend_from_slice(if v.t == T::kArray { b"</array>" } else { b"</set>" });
        }
        T::kNumber => {
            o.extend_from_slice(format!("<integer size=\"{}\">0x{:x}</integer>", v.bits, v.num).as_bytes());
        }
        T::kString => {
            o.extend_from_slice(b"<string>");
            esc(o, &v.s);
            o.extend_from_slice(b"</string>");
        }
        T::kBool => o.extend_from_slice(if v.b { b"<true/>" } else { b"<false/>" }),
        T::kData => {
            o.extend_from_slice(b"<data>");
            let d = &v.s;
            let n = d.len();
            let mut i = 0;
            while i < n {
                let x: u32 = (d[i] as u32) << 16
                    | if i + 1 < n { (d[i + 1] as u32) << 8 } else { 0 }
                    | if i + 2 < n { d[i + 2] as u32 } else { 0 };
                o.push(kB64[((x >> 18) & 63) as usize]);
                o.push(kB64[((x >> 12) & 63) as usize]);
                o.push(if i + 1 < n { kB64[((x >> 6) & 63) as usize] } else { b'=' });
                o.push(if i + 2 < n { kB64[(x & 63) as usize] } else { b'=' });
                i += 3;
            }
            o.extend_from_slice(b"</data>");
        }
        _ => {}
    }
}

// A small XML reader for matching dictionaries.
struct XmlParser<'a> {
    s_: &'a [u8],
    p_: usize,
}

impl<'a> XmlParser<'a> {
    fn new(s: &'a [u8]) -> Self {
        XmlParser { s_: s, p_: 0 }
    }

    fn parse(&mut self, v: &mut Value) -> bool {
        self.skip();
        self.value(v)
    }

    fn skip(&mut self) {
        while self.p_ < self.s_.len() && matches!(self.s_[self.p_], b' ' | b'\n' | b'\t' | b'\r') {
            self.p_ += 1;
        }
    }

    fn tag(&mut self, name: &mut Vec<u8>, close: &mut bool, empty: &mut bool) -> bool {
        self.skip();
        if self.p_ >= self.s_.len() || self.s_[self.p_] != b'<' {
            return false;
        }
        let Some(e) = self.s_[self.p_..].iter().position(|&c| c == b'>').map(|i| i + self.p_) else {
            return false;
        };
        let mut t = &self.s_[self.p_ + 1..e];
        self.p_ = e + 1;
        *close = t.first() == Some(&b'/');
        *empty = t.last() == Some(&b'/');
        if *close {
            t = &t[1..];
        }
        if *empty && !t.is_empty() {
            t = &t[..t.len() - 1];
        }
        let sp = t.iter().position(|&c| c == b' ' || c == b'\t');
        *name = match sp {
            Some(i) => t[..i].to_vec(),
            None => t.to_vec(),
        };
        true
    }

    fn text(&mut self) -> Vec<u8> {
        let e = self.s_[self.p_..].iter().position(|&c| c == b'<').map(|i| i + self.p_).unwrap_or(self.s_.len());
        let t = &self.s_[self.p_..e];
        self.p_ = e;
        let mut r = Vec::with_capacity(t.len());
        let mut i = 0;
        while i < t.len() {
            if t[i] == b'&' {
                if t[i..].starts_with(b"&lt;") {
                    r.push(b'<');
                    i += 4;
                    continue;
                }
                if t[i..].starts_with(b"&gt;") {
                    r.push(b'>');
                    i += 4;
                    continue;
                }
                if t[i..].starts_with(b"&amp;") {
                    r.push(b'&');
                    i += 5;
                    continue;
                }
            }
            r.push(t[i]);
            i += 1;
        }
        r
    }

    fn value(&mut self, v: &mut Value) -> bool {
        let mut name = Vec::new();
        let (mut close, mut empty) = (false, false);
        if !self.tag(&mut name, &mut close, &mut empty) || close {
            return false;
        }
        if name == b"true" || name == b"false" {
            v.t = T::kBool;
            v.b = name == b"true";
            return true;
        }
        if name == b"dict" || name == b"array" || name == b"set" {
            v.t = if name == b"dict" {
                T::kDict
            } else if name == b"array" {
                T::kArray
            } else {
                T::kSet
            };
            if empty {
                return true;
            }
            loop {
                let save = self.p_;
                let mut n2 = Vec::new();
                let (mut c2, mut e2) = (false, false);
                if !self.tag(&mut n2, &mut c2, &mut e2) {
                    return false;
                }
                if c2 {
                    return true;
                }
                if v.t == T::kDict {
                    if n2 != b"key" {
                        return false;
                    }
                    let k = self.text();
                    self.tag(&mut n2, &mut c2, &mut e2);
                    let mut val = Value::default();
                    if !self.value(&mut val) {
                        return false;
                    }
                    v.dict.push((k, val));
                } else {
                    self.p_ = save;
                    let mut val = Value::default();
                    if !self.value(&mut val) {
                        return false;
                    }
                    v.arr.push(val);
                }
            }
        }
        let t = if empty { Vec::new() } else { self.text() };
        if !empty {
            let mut n2 = Vec::new();
            let (mut c2, mut e2) = (false, false);
            self.tag(&mut n2, &mut c2, &mut e2);
        }
        if name == b"string" {
            v.t = T::kString;
            v.s = t;
            return true;
        }
        if name == b"integer" {
            v.t = T::kNumber;
            v.num = strtoull0(&t);
            return true;
        }
        if name == b"data" {
            v.t = T::kData;
            let mut acc: u32 = 0;
            let mut nbits = 0;
            for &ch in &t {
                let Some(k) = kB64.iter().position(|&c| c == ch) else { continue };
                if ch == 0 {
                    continue;
                }
                acc = acc << 6 | k as u32;
                nbits += 6;
                if nbits >= 8 {
                    nbits -= 8;
                    v.s.push(((acc >> nbits) & 0xFF) as u8);
                }
            }
            return true;
        }
        v.t = T::kString;
        v.s = t;
        true
    }
}

/// strtoull(s, nullptr, 0) on bytes.
fn strtoull0(t: &[u8]) -> u64 {
    let mut s = t.to_vec();
    s.push(0);
    // SAFETY: a NUL-terminated buffer.
    unsafe { libc::strtoull(s.as_ptr().cast(), core::ptr::null_mut(), 0) as u64 }
}

// ---- registry ---------------------------------------------------------------------------------

use core::cell::{Cell, RefCell};
use core::ffi::{c_char, c_int, c_uint, c_ulonglong, c_void, CStr};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

use crate::log::{log_on, Log};
use crate::{battery, commpage, gpu, hostlink, identity, iosurface, ipc, path, signals, vm};

#[derive(Clone, Default, Debug)]
struct Node {
    name: Vec<u8>,
    cls: Vec<u8>,
    chain: Vec<Vec<u8>>,
    id: u64,
    planes: c_int, // 1 IOService, 2 IODeviceTree
    props: Value,
    parent: c_int,
    children: Vec<c_int>,
    car_touch: bool,
}

/// The C++'s per-process registry globals (made at the first load, read after it).
struct Registry {
    g_nodes: Vec<Node>,
    boot_uuid: Option<std::ffi::CString>,
    g_dt_root: c_int,
    g_battery: c_int, // the power source (kernel/battery.h)
    g_backlight: c_int,
    g_car_touch: c_int,
}

impl Registry {
    const fn empty() -> Self {
        Self { g_nodes: Vec::new(), boot_uuid: None, g_dt_root: -1, g_battery: -1, g_backlight: -1, g_car_touch: -1 }
    }
}

static g_registry: Global<Registry> = Global::new(Registry::empty());
static REGISTRY_READY: AtomicBool = AtomicBool::new(false);
static REGISTRY_LOCK: Global<crate::lock::Lock> = Global::new(crate::lock::Lock::new());

fn reg() -> &'static Registry {
    // SAFETY: load publishes the completed tree before serving any reader.
    // During construction the loader is the only reader or writer.
    unsafe { &*g_registry.get() }
}

fn g_nodes() -> &'static [Node] {
    &reg().g_nodes
}

fn building_registry() -> &'static mut Registry {
    // SAFETY: only called during construction under REGISTRY_LOCK, or by a
    // single test fixture under REGISTRY_TEST_LOCK. Readers use reg() after publication.
    unsafe { &mut *g_registry.get() }
}

fn building_nodes() -> &'static mut Vec<Node> {
    &mut building_registry().g_nodes
}

fn vstr(s: &[u8]) -> Value {
    Value { t: T::kString, s: s.to_vec(), ..Default::default() }
}
fn vflag(b: bool) -> Value {
    Value { t: T::kBool, b, ..Default::default() }
}
fn vbytes(p: &[u8]) -> Value {
    Value { t: T::kData, s: p.to_vec(), ..Default::default() }
}
fn chain(c: &[&[u8]]) -> Vec<Vec<u8>> {
    c.iter().map(|x| x.to_vec()).collect()
}
fn kvs(c: Vec<(&[u8], Value)>) -> Vec<(Vec<u8>, Value)> {
    c.into_iter().map(|(k, v)| (k.to_vec(), v)).collect()
}

fn add_node(v: &Value, parent: c_int) -> c_int {
    let idx = g_nodes().len() as c_int;
    building_nodes().push(Node::default());
    let mut n = Node::default();
    if let Some(x) = v.get(b"name") {
        n.name = x.s.clone();
    }
    if let Some(x) = v.get(b"class") {
        n.cls = x.s.clone();
    }
    if let Some(x) = v.get(b"chain") {
        for c in &x.arr {
            n.chain.push(c.s.clone());
        }
    }
    if let Some(x) = v.get(b"id") {
        n.id = x.num;
    }
    if let Some(x) = v.get(b"planes") {
        n.planes = x.num as c_int;
    }
    if let Some(x) = v.get(b"props") {
        n.props = x.clone();
    }
    n.parent = parent;
    building_nodes()[idx as usize] = n;
    if let Some(x) = v.get(b"children") {
        for c in &x.arr {
            let ci = add_node(c, idx);
            building_nodes()[idx as usize].children.push(ci);
        }
    }
    if g_nodes()[idx as usize].name == b"device-tree" && reg().g_dt_root < 0 {
        building_registry().g_dt_root = idx;
    }
    idx
}

fn add_virtual_services() {
    add_virtual_services_for(identity::mac());
}

fn add_virtual_services_for(is_mac: bool) {
    let mut platform: c_int = -1;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if platform < 0 && n.cls == b"AppleARMPE" {
            platform = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if platform < 0 {
        return;
    }
    let mut publish = |mut n: Node, parent: c_int| -> c_int {
        top += 1;
        n.id = top;
        n.planes = 1;
        n.props.t = T::kDict;
        n.parent = parent;
        let at = g_nodes().len() as c_int;
        building_nodes()[parent as usize].children.push(at);
        building_nodes().push(n);
        at
    };

    let mut hid = Node::default();
    hid.name = b"IOHIDResource".to_vec();
    hid.cls = hid.name.clone();
    hid.chain = chain(&[b"IOHIDResource", b"IOService", b"IORegistryEntry", b"OSObject"]);
    publish(hid, platform);

    if is_mac && !g_nodes().iter().any(|n| n.cls == b"IOBlockStorageDriver") {
        let mut disk = Node::default();
        disk.name = b"IOBlockStorageDriver".to_vec();
        disk.cls = disk.name.clone();
        disk.chain = chain(&[b"IOBlockStorageDriver", b"IOService", b"IORegistryEntry", b"OSObject"]);
        publish(disk, platform);
    }

    // Metal looks up the guest driver bundle on an IOAcceleratorES service.
    if !gpu::present() {
        return;
    }
    let gpu_parent = if let Some((vendor_id, device_id)) = gpu::pci_ids() {
        // Dawn (macOS Metal backend) walks up from the accelerator to its parent for vendor-id /
        // device-id (4-byte little-endian CFData) before falling back to device name matching.
        let mut dev = Node::default();
        dev.name = b"gpu".to_vec();
        dev.cls = b"AppleARMIODevice".to_vec();
        dev.chain = chain(&[b"AppleARMIODevice", b"IOPlatformDevice", b"IOService", b"IORegistryEntry", b"OSObject"]);
        dev.props.dict = kvs(vec![
            (b"IOClass", vstr(b"AppleARMIODevice")),
            (b"vendor-id", vbytes(&vendor_id.to_le_bytes())),
            (b"device-id", vbytes(&device_id.to_le_bytes())),
        ]);
        publish(dev, platform)
    } else {
        platform
    };
    let svc = gpu::kServiceClass.to_bytes();
    let mut n = Node::default();
    n.name = b"RgfxAccelerator".to_vec();
    n.cls = n.name.clone();
    n.chain = chain(&[
        b"RgfxAccelerator",
        b"IOGPU",
        svc,
        b"IOGraphicsAccelerator2",
        b"IOAccelerator",
        b"IOService",
        b"IORegistryEntry",
        b"OSObject",
    ]);
    n.props.dict = kvs(vec![
        (b"IOClass", vstr(b"RgfxAccelerator")),
        (b"IOProviderClass", vstr(b"IOResources")),
        (b"IOMatchCategory", vstr(svc)),
        (b"MetalPluginName", vstr(b"reims-graphics")),
        (b"MetalPluginClassName", vstr(b"RgfxMetalDevice")),
        (b"model", vstr(b"GPU")),
    ]);
    publish(n, gpu_parent);
}

// The network stack's service, as XNU publishes it at boot. configd's InterfaceNamer waits
// for it before it publishes State:/Plugin/InterfaceNamer; without it, only after its
// stack timeout (300 s), and SCNetworkInterfaceCopyAll (Settings, ...) waits that long for
// the key. With the service and no IONetworkInterface to name, the key comes at once.
// Added here rather than by fwprep so that a root prepared before has it too. Attached to
// IOResources, its provider (IONetworkingFamily matches it there).
fn add_network_stack() {
    let mut resources: c_int = -1;
    let mut platform: c_int = -1;
    let mut have_stack = false;
    let mut have_iface = false;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if n.cls == b"IONetworkStack" {
            have_stack = true;
        }
        if n.cls == b"IONetworkInterface" {
            have_iface = true;
        }
        if resources < 0 && n.cls == b"IOResources" {
            resources = i as c_int;
        }
        if platform < 0 && n.cls == b"AppleARMPE" {
            platform = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if !have_stack && resources >= 0 {
        let mut n = Node::default();
        n.name = b"IONetworkStack".to_vec();
        n.cls = n.name.clone();
        n.chain = chain(&[b"IONetworkStack", b"IOService", b"IORegistryEntry", b"OSObject"]);
        top += 1;
        n.id = top;
        n.planes = 1;
        n.props.t = T::kDict;
        n.props.dict = kvs(vec![
            (b"IOClass", vstr(b"IONetworkStack")),
            (b"IOProviderClass", vstr(b"IOResources")),
            (b"IOMatchCategory", vstr(b"IONetworkStack")),
            (b"IOUserClientClass", vstr(b"IONetworkStackUserClient")),
        ]);
        n.parent = resources;
        let at = g_nodes().len() as c_int;
        building_nodes()[resources as usize].children.push(at);
        building_nodes().push(n);
    }
    if !have_iface && platform >= 0 {
        // Expose en0 as a built-in native Wi-Fi interface (IO80211Interface : IOEthernetInterface)
        // backed by Linux wlan0 + bsd_if.rs SIOCGA80211/SIOCSA80211 (no VM wired Ethernet card).
        let en0_mac = crate::bsd_if::en0_mac();
        let bus_idx = g_nodes().len() as c_int;
        let mut bus = Node::default();
        bus.name = b"wlan".to_vec();
        bus.cls = b"IOService".to_vec();
        bus.chain = chain(&[b"IOService", b"IORegistryEntry", b"OSObject"]);
        top += 1;
        bus.id = top;
        bus.planes = 1;
        bus.props.t = T::kDict;
        bus.props.dict = kvs(vec![
            (b"name", vstr(b"wlan")),
            (b"built-in", vflag(true)),
            (b"network-interface-unit-en", vbytes(&0u32.to_le_bytes())),
        ]);
        bus.parent = platform;
        building_nodes()[platform as usize].children.push(bus_idx);
        building_nodes().push(bus);

        let ctl_idx = g_nodes().len() as c_int;
        let mut ctl = Node::default();
        ctl.name = b"IO80211Controller".to_vec();
        ctl.cls = ctl.name.clone();
        ctl.chain = chain(&[
            b"IO80211Controller",
            b"IOEthernetController",
            b"IONetworkController",
            b"IOService",
            b"IORegistryEntry",
            b"OSObject",
        ]);
        top += 1;
        ctl.id = top;
        ctl.planes = 1;
        ctl.props.t = T::kDict;
        ctl.props.dict = kvs(vec![
            (b"IOClass", vstr(b"IO80211Controller")),
            (b"IOProviderClass", vstr(b"IOService")),
            (b"IOMACAddress", vbytes(&en0_mac)),
            (b"IOBuiltin", vflag(true)),
        ]);
        ctl.parent = bus_idx;
        building_nodes()[bus_idx as usize].children.push(ctl_idx);
        building_nodes().push(ctl);

        let if_idx = g_nodes().len() as c_int;
        let mut iface = Node::default();
        iface.name = b"en0".to_vec();
        iface.cls = b"IO80211Interface".to_vec();
        iface.chain = chain(&[
            b"IO80211Interface",
            b"IOEthernetInterface",
            b"IONetworkInterface",
            b"IOService",
            b"IORegistryEntry",
            b"OSObject",
        ]);
        top += 1;
        iface.id = top;
        iface.planes = 1;
        iface.props.t = T::kDict;
        // 24B156 IO80211.framework (__Apple80211FindService) locates en0 via
        // IOPropertyMatch { IOInterfaceName: "en0" } and opens its UserClient for the
        // bind sanity check; OneiOSWifi.cpp sets the same role and sandbox grant properties.
        iface.props.dict = kvs(vec![
            (b"IOClass", vstr(b"IO80211Interface")),
            (b"IOProviderClass", vstr(b"IO80211Controller")),
            (b"BSD Name", vstr(b"en0")),
            (b"IOInterfaceName", vstr(b"en0")),
            (b"IOInterfaceNamePrefix", vstr(b"en")),
            (b"IOInterfaceUnit", make_num(0, 64)),
            (b"IOInterfaceType", make_num(6, 64)),
            (b"IOInterfaceSubType", make_num(3, 64)),
            (b"IO80211InterfaceRole", vstr(b"Infrastructure")),
            (b"NativeSandboxGrantProcess", vstr(b"wifid,wifip2pd")),
            (b"IOUserClientClass", vstr(b"IO80211InterfaceUserClient")),
            (b"IOBuiltin", vflag(true)),
            (b"IOPrimaryInterface", vflag(true)),
            (b"IOMACAddress", vbytes(&en0_mac)),
        ]);
        iface.parent = ctl_idx;
        building_nodes()[ctl_idx as usize].children.push(if_idx);
        building_nodes().push(iface);
    }
    if platform >= 0 && crate::wifi::awdl_transport_available() {
        if let Some(mac) = crate::bsd_if::awdl_mac() {
            let index = g_nodes().len() as c_int;
            let id = g_nodes().iter().map(|n| n.id).max().unwrap_or(top) + 1;
            let iface = awdl_service(platform, id, mac);
            building_nodes()[platform as usize].children.push(index);
            building_nodes().push(iface);
        }
    }
}

fn awdl_service(platform: c_int, id: u64, mac: [u8; 6]) -> Node {
    let name = crate::bsd_if::IFNAME_AWDL.to_bytes();
    let mut iface = Node::default();
    iface.name = name.to_vec();
    iface.cls = awdl::CLASS.to_vec();
    iface.planes = 1;
    iface.chain = chain(&[awdl::CLASS, b"IOService", b"IORegistryEntry", b"OSObject"]);
    iface.id = id;
    iface.parent = platform;
    iface.props.t = T::kDict;
    iface.props.dict = kvs(vec![
        (b"IOClass", vstr(awdl::CLASS)),
        (b"IOInterfaceName", vstr(name)),
        (b"BSD Name", vstr(name)),
        (b"IOInterfaceNamePrefix", vstr(b"awdl")),
        (b"IOInterfaceUnit", make_num(0, 32)),
        (b"IOInterfaceType", make_num(6, 32)),
        (b"IO80211InterfaceRole", vstr(b"AirLink")),
        (b"IO80211VirtualInterfaceRole", vstr(b"AirLink")),
        (b"NativeSandboxGrantProcess", vstr(b"wifip2pd,wifid")),
        (b"IOMACAddress", vbytes(&mac)),
    ]);
    iface
}

// The SMC's keys endpoint, which every device has and the firmware's daemons open without
// checking: libSMC matches "AppleSMC" and treats a failed open as an error of each call, and
// PerfPowerServices walks the keys by index (SMCGetKeyFromIndex) until the SMC answers that the
// index is out of range, so without the service it never stops. Nothing here models the SMC's
// keys: the endpoint has none (its client's selector 2). It hangs below IOResources, in the
// IOService plane: the device tree's "smc" node is in IODeviceTree's alone.
fn add_smc() {
    let mut parent: c_int = -1;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if conforms(n, b"AppleSMC") {
            return;
        }
        if parent < 0 && n.cls == b"IOResources" {
            parent = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if parent < 0 {
        return;
    }
    let mut n = Node::default();
    n.name = b"AppleSMCKeysEndpoint".to_vec();
    n.cls = n.name.clone();
    n.chain = chain(&[b"AppleSMCKeysEndpoint", b"AppleSMC", b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top + 1;
    n.planes = 1;
    n.props.t = T::kDict;
    n.props.dict = kvs(vec![
        (b"IOClass", vstr(b"AppleSMCKeysEndpoint")),
        (b"IOProviderClass", vstr(b"IOResources")),
        (b"IOUserClientClass", vstr(b"AppleSMCClient")),
    ]);
    n.parent = parent;
    let at = g_nodes().len() as c_int;
    building_nodes()[parent as usize].children.push(at);
    building_nodes().push(n);
}

// What the actuator's driver publishes when the actuator's firmware runs. The audio server
// starts its haptic server (com.apple.audio.hapticd) at the first match of this class and not
// before, so without the service every haptic ends at a connection nobody accepts. The
// actuator here is the audio driver's device (guest/audio), which needs no firmware: the
// service is there from the start, on a device whose device tree has haptics.
fn add_haptics() {
    let mut parent: c_int = -1;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if n.cls == b"AHSFirmwareReadyNotifier" {
            return;
        }
        if parent < 0 && n.name == b"haptics-support-interface" {
            parent = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if parent < 0 {
        return;
    }
    let cls = vstr(b"AHSFirmwareReadyNotifier");
    let mut n = Node::default();
    n.name = cls.s.clone();
    n.cls = cls.s.clone();
    n.chain = chain(&[&cls.s, b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top + 1;
    n.planes = 1;
    n.props.t = T::kDict;
    n.props.dict = kvs(vec![(b"IOClass", cls)]);
    n.parent = parent;
    let at = g_nodes().len() as c_int;
    building_nodes()[parent as usize].children.push(at);
    building_nodes().push(n);
}

fn make_num(n: u64, bits: u32) -> Value {
    Value { t: T::kNumber, num: n, bits, ..Default::default() }
}

fn set_prop(dict: &mut Value, key: &[u8], val: Value) {
    if dict.t != T::kDict {
        dict.t = T::kDict;
    }
    for kv in dict.dict.iter_mut() {
        if kv.0 == key {
            kv.1 = val;
            return;
        }
    }
    dict.dict.push((key.to_vec(), val));
}

fn del_prop(dict: &mut Value, key: &[u8]) -> bool {
    if dict.t != T::kDict {
        return false;
    }
    let before = dict.dict.len();
    dict.dict.retain(|kv| kv.0 != key);
    dict.dict.len() != before
}

fn find_mut<'a>(dict: &'a mut Value, key: &[u8]) -> Option<&'a mut Value> {
    if dict.t != T::kDict {
        return None;
    }
    dict.dict.iter_mut().find(|kv| kv.0 == key).map(|kv| &mut kv.1)
}

fn refresh_period_ns(hz: i32) -> u64 {
    1_000_000_000u64.checked_div(hz.max(0) as u64).unwrap_or(0)
}

// Sparse clock updates must not renew the GPU host's interactive Power HAL sessions.
fn frame_hint_period_ns(mode: u8, hz: i32) -> u64 {
    if mode == brightness::DISPLAY_POWER_ON {
        refresh_period_ns(hz)
    } else {
        0
    }
}

/// Favors an interactive display/input host thread under normal CFS (`SCHED_OTHER`, `nice -8`, `uclamp.min = 768`,
/// never realtime) so `show_swaps` and `touch_from_host` wake immediately on Big/Prime cores instead of stalling
/// on 1.3 GHz LITTLE cores. Best-effort: silently ignored if unsupported or outside rlimits.
fn boost_interactive_thread() {
    #[repr(C)]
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
    // SAFETY: setpriority(PRIO_PROCESS, 0, -8) adjusts only the calling thread (stays SCHED_OTHER).
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -8) };
    // SCHED_FLAG_KEEP_POLICY (0x08) | SCHED_FLAG_KEEP_PARAMS (0x10) | SCHED_FLAG_UTIL_CLAMP_MIN (0x20)
    let attr = SchedAttr {
        size: core::mem::size_of::<SchedAttr>() as u32,
        policy: 0,
        flags: 0x08 | 0x10 | 0x20,
        nice: 0,
        priority: 0,
        runtime: 0,
        deadline: 0,
        period: 0,
        util_min: 768,
        util_max: 0,
    };
    // SAFETY: complete sched_attr struct passed to SYS_sched_setattr for calling thread (tid 0).
    unsafe {
        let _ = libc::syscall(libc::SYS_sched_setattr, 0i32, &raw const attr, 0u32);
    }
}

fn make_ios_refresh_dict(hz: u32) -> Value {
    // Matches Apple's IOMobileFramebufferLegacy::setDisplayRefreshProperties() and hosted
    // NativeLegacyDisplay.cpp (fixed 1/hz range: v0.1.44 vs v0.1.46 A/B on S24 Ultra showed
    // variable 60..120 Hz caused 100+ ms CoreAnimation frame holds).
    let interval_32_32 = (1u64 << 32) / u64::from(hz);
    let mach_ticks = commpage::kFrequency / u64::from(hz);
    // 24B156 QuartzCore AppleDisplay::update_display_limits zeroes displayRefreshStepMachTime when
    // CADeviceSupportsAPT == 0 (CA_DISABLE_APT=1, our default in proc.rs) and reads
    // displayMinRefreshInterval * 2^-32 (= 1/hz). When APT is enabled (e.g. IKERNEL_VSYNC=0),
    // QuartzCore multiplies heartbeat_rate() by hardware_minimum_frame_duration() == 2 and expects
    // a 2*hz base quantum (matching AppleInternalDisplay::heartbeat_rate's 2^-33 fallback); publish
    // 1/(2*hz) step words when hz > 60 so APT-enabled callers also pace at hz instead of hz/2.
    let step_hz = if hz > 60 { hz * 2 } else { hz };
    let step_32_32 = (1u64 << 32) / u64::from(step_hz);
    let step_mach = commpage::kFrequency / u64::from(step_hz);
    let mut dict = Value { t: T::kDict, ..Default::default() };
    set_prop(&mut dict, b"displayMinRefreshInterval", make_num(interval_32_32, 64));
    set_prop(&mut dict, b"displayMinRefreshIntervalMachTime", make_num(mach_ticks, 64));
    set_prop(&mut dict, b"displayMaxRefreshInterval", make_num(interval_32_32, 64));
    set_prop(&mut dict, b"displayMaxRefreshIntervalMachTime", make_num(mach_ticks, 64));
    set_prop(&mut dict, b"displayRefreshStep", make_num(step_32_32, 64));
    set_prop(&mut dict, b"displayRefreshStepMachTime", make_num(step_mach, 64));
    dict
}

fn make_max_src_pixels_dict() -> Value {
    // WindowServer's display source limits (update_display_limits, reading IOMFBMaxSrcPixels):
    // without this dictionary it caps scaled source surfaces at 1920x1200, so display overrides
    // could not add modes larger than that. Matches iokit.cpp:1203-1213.
    let mut src = Value { t: T::kDict, ..Default::default() };
    set_prop(&mut src, b"MaxSrcBufferWidth", make_num(16384, 32));
    set_prop(&mut src, b"MaxSrcBufferHeight", make_num(16384, 32));
    set_prop(&mut src, b"MaxSrcRectWidth", make_num(5120, 32));
    set_prop(&mut src, b"MaxSrcRectTotal", make_num(5120 * 4096, 32));
    set_prop(&mut src, b"IOMFBMaxCompressedSizeInBytes", make_num(0, 32));
    src
}

fn sync_display_timing() {
    sync_display_timing_on(building_nodes(), identity::mac());
}

fn sync_display_timing_on(nodes: &mut [Node], is_mac: bool) {
    let refresh_hz = hostlink::g_refresh_hz.load(Ordering::Relaxed);
    let (pw, ph) = (g_panel_width.load(Ordering::Relaxed), g_panel_height.load(Ordering::Relaxed));
    if pw == 0 && ph == 0 && refresh_hz <= 0 && !is_mac {
        return;
    }
    let w = kPanelWidth();
    let h = kPanelHeight();
    let ppi = if kPanelPpi() != 0 { kPanelPpi() } else { 227 };
    let hz: u32 = if refresh_hz > 0 { refresh_hz as u32 } else { 0 };
    for n in nodes.iter_mut() {
        if n.cls != b"IOMobileFramebufferShim" {
            continue;
        }
        if is_mac {
            // Respect the registry's IOMFBNumLayers (e.g. MaxNumLayers=1 with CAUseSWCursor=true
            // for single-plane zero-copy S24 Ultra DMA-BUF scanout) and publish IOMFBMaxSrcPixels
            // so WindowServer does not clamp scaled displays to 1920x1200.
            set_prop(&mut n.props, b"IOMFBMaxSrcPixels", make_max_src_pixels_dict());
        }
        let has_timings =
            find_mut(&mut n.props, b"TimingElements").is_some_and(|t| t.t == T::kArray && !t.arr.is_empty());
        if !has_timings {
            // iOS disp0 has no macOS TimingElements array: QuartzCore paces its CADisplay timer from
            // IOMFBDisplayRefresh (6-key fixed-point/mach-time dictionary) when refresh > 60 Hz, and
            // reads MaxNumLayers from the IOMFBNumLayers dictionary.
            let num_layers_is_dict = find_mut(&mut n.props, b"IOMFBNumLayers").is_some_and(|v| v.t == T::kDict);
            if !num_layers_is_dict {
                let mut layers = Value { t: T::kDict, ..Default::default() };
                set_prop(&mut layers, b"MaxNumLayers", make_num(1, 32));
                set_prop(&mut layers, b"FullFrameRequired", vflag(true));
                set_prop(&mut n.props, b"IOMFBNumLayers", layers);
            }
            // Match hosted OneiOSDisplay.cpp: publish 64-byte linear alignment requirements (Adreno 750 fd6_layout)
            // read by QuartzCore CA::WindowServer::AppleDisplay::update_display_limits.
            if find_mut(&mut n.props, b"DisplayPipeStrideRequirements").is_none() {
                let mut stride = Value { t: T::kDict, ..Default::default() };
                set_prop(&mut stride, b"StrideLinearHorizontal", make_num(64, 32));
                set_prop(&mut stride, b"StrideLinearVertical", make_num(64, 32));
                set_prop(&mut n.props, b"DisplayPipeStrideRequirements", stride);
            }
            if find_mut(&mut n.props, b"DisplayPipePlaneBaseAlignment").is_none() {
                let mut align = Value { t: T::kDict, ..Default::default() };
                set_prop(&mut align, b"PlaneBaseAlignmentLinear", make_num(64, 32));
                set_prop(&mut n.props, b"DisplayPipePlaneBaseAlignment", align);
            }
            if hz > 60 && hz <= 240 {
                let dict = make_ios_refresh_dict(hz);
                set_prop(&mut n.props, b"IOMFBDisplayRefresh", dict);
                logf!(
                    "ikernel: display timing: IOMFBDisplayRefresh fixed %u Hz (interval %llu, mach %llu, step_mach %llu)",
                    hz as c_uint,
                    ((1u64 << 32) / u64::from(hz)) as c_ulonglong,
                    (commpage::kFrequency / u64::from(hz)) as c_ulonglong,
                    (commpage::kFrequency / u64::from(hz * 2)) as c_ulonglong
                );
            }
            continue;
        }
        if pw != 0 && ph != 0 {
            {
                let elem = &mut find_mut(&mut n.props, b"TimingElements").unwrap().arr[0];
                if let Some(ha) = find_mut(elem, b"HorizontalAttributes") {
                    set_prop(ha, b"Active", make_num(w as u64, 32));
                    set_prop(ha, b"Total", make_num(w as u64 + 80, 32));
                }
                if let Some(va) = find_mut(elem, b"VerticalAttributes") {
                    set_prop(va, b"Active", make_num(h as u64, 32));
                    set_prop(va, b"Total", make_num(h as u64 + 60, 32));
                }
            }
            set_prop(&mut n.props, b"IOFBTransform", make_num(if w > h { 0 } else { 3 }, 32));
            if let Some(da) = find_mut(&mut n.props, b"DisplayAttributes") {
                if let Some(pa) = find_mut(da, b"ProductAttributes") {
                    let w_cm = 1u32.max((w as u64 * 254 / (ppi as u64 * 100)) as u32);
                    let h_cm = 1u32.max((h as u64 * 254 / (ppi as u64 * 100)) as u32);
                    set_prop(pa, b"MaxHorizontalImageSize", make_num(w_cm as u64, 32));
                    set_prop(pa, b"MaxVerticalImageSize", make_num(h_cm as u64, 32));
                }
            }
        }
        if hz != 0 {
            let rate16 = (hz as u64) << 16;
            {
                let elem = &mut find_mut(&mut n.props, b"TimingElements").unwrap().arr[0];
                if let Some(ha) = find_mut(elem, b"HorizontalAttributes") {
                    set_prop(ha, b"SyncRate", make_num(rate16, 32));
                    set_prop(ha, b"PreciseSyncRate", make_num(rate16, 32));
                }
                if let Some(va) = find_mut(elem, b"VerticalAttributes") {
                    set_prop(va, b"SyncRate", make_num(rate16, 32));
                    set_prop(va, b"PreciseSyncRate", make_num(rate16, 32));
                }
            }
            set_prop(&mut n.props, b"IOMFBDisplayRefresh", make_num(hz as u64, 32));
        }
    }
}

// The native phone's Data mount is the host directory at /private/var.
// IOKit and statfs should describe the same filesystem for that mount.
fn size_disk() {
    if let Some(capacity) = crate::bsd_fs::storage::capacity() {
        apply_disk_size(building_nodes(), Some(capacity), true, crate::bsd_fs::storage::has_update_volume());
        publish_boot_storage_device(building_nodes());
        return;
    }
    let mut hp = [0u8; path::kMax];
    if path::resolve(c"/private/var", true, &mut hp, None, None) != 0 {
        return;
    }
    let is_phone = identity::get().machine().to_bytes().starts_with(b"iPhone");
    apply_disk_size(building_nodes(), disk_capacity(cbuf(&hp)), is_phone, false);
}

// SpaceAttribution walks from the boot volume up to IOBlockStorageDevice,
// then down to its first IOMedia to read Size. The firmware-prepared tree
// starts at the whole media. Insert its provider without renumbering nodes
// or creating a second device with the same BSD name.
fn publish_boot_storage_device(nodes: &mut Vec<Node>) {
    let Some(disk) = nodes.iter().position(|n| {
        n.cls == b"IOMedia"
            && n.planes == 1
            && n.props.get(b"BSD Name").is_some_and(|v| v.t == T::kString && v.s == b"disk0")
            && n.props.get(b"Whole").is_some_and(|v| v.t == T::kBool && v.b)
    }) else {
        return;
    };
    let parent = nodes[disk].parent;
    let Some(provider) = nodes.get(parent as usize).filter(|p| p.planes & 1 != 0) else { return };
    let Some(slot) = provider.children.iter().position(|&c| c == disk as c_int) else { return };
    if !conforms(provider, b"IOBlockStorageDevice") {
        let Some(id) = nodes.iter().map(|n| n.id).max().and_then(|id| id.checked_add(1)) else { return };
        let index = nodes.len() as c_int;
        nodes.push(Node {
            name: b"IOBlockStorageDevice".to_vec(),
            cls: b"IOBlockStorageDevice".to_vec(),
            chain: chain(&[b"IOBlockStorageDevice", b"IOService", b"IORegistryEntry", b"OSObject"]),
            id,
            planes: 1,
            parent,
            children: vec![disk as c_int],
            props: Value::default(),
            car_touch: false,
        });
        nodes[parent as usize].children[slot] = index;
        nodes[disk].parent = index;
    }
    // libpartition2 matches this boolean on the device and searches the
    // IOService parents of a volume for it. Only disk0's provider is root.
    let device = nodes[disk].parent as usize;
    set_prop(&mut nodes[device].props, b"EmbeddedDeviceTypeRoot", vflag(true));
    complete_boot_partition_metadata(nodes, disk);
}

// Existing V54 registries carry the APFS type in Content. The partition
// scanner reads Content Hint, then walks partition schemes and leaf media.
// Complete only the guest boot store. Keep any explicit registry choices.
fn complete_boot_partition_metadata(nodes: &mut [Node], disk: usize) {
    const APFS_STORE: &[u8] = b"7C3457EF-0000-11AA-AA11-00306543ECAC";
    let Some(store) = nodes[disk].children.iter().copied().find(|&index| {
        nodes.get(index as usize).is_some_and(|n| {
            n.planes & 1 != 0
                && n.cls == b"IOMedia"
                && n.props.get(b"BSD Name").is_some_and(|v| v.s == b"disk0s1")
                && n.props.get(b"Content").is_some_and(|v| v.t == T::kString && v.s == APFS_STORE)
        })
    }) else {
        return;
    };
    let props = &mut nodes[store as usize].props;
    if props.get(b"Content Hint").is_none() {
        set_prop(props, b"Content Hint", vstr(APFS_STORE));
    }
    for index in registry_walk(nodes, store, 1, 1) {
        let n = &mut nodes[index as usize];
        if n.cls == b"AppleAPFSContainer" && !conforms(n, b"IOPartitionScheme") {
            if let Some(pos) = n.chain.iter().position(|name| name == b"IOStorage") {
                n.chain.insert(pos, b"IOPartitionScheme".to_vec());
            }
        }
        if n.cls == b"AppleAPFSSnapshot" && n.children.is_empty() && n.props.get(b"Leaf").is_none() {
            set_prop(&mut n.props, b"Leaf", vflag(true));
        }
    }
}

fn disk_capacity(host_path: &CStr) -> Option<u64> {
    // SAFETY: statfs receives a C string and writable local storage.
    let mut hs: libc::statfs = unsafe { core::mem::zeroed() };
    if unsafe { libc::statfs(host_path.as_ptr(), &mut hs) } != 0 {
        return None;
    }
    // Use the same block units as the native statfs/getattrlist path.
    (hs.f_blocks as u64).checked_mul(hs.f_bsize as u64).filter(|&size| size != 0)
}

fn apply_disk_size(nodes: &mut [Node], capacity: Option<u64>, is_phone: bool, has_update: bool) {
    let Some(size) = capacity.filter(|&size| size != 0) else { return };
    for node in nodes {
        let volume = |bsd: &[u8], role: &[u8]| {
            node.props.get(b"BSD Name").is_some_and(|name| name.t == T::kString && name.s == bsd)
                && node.props.get(b"Role").is_some_and(|roles| {
                    roles.t == T::kArray && roles.arr.iter().any(|entry| entry.t == T::kString && entry.s == role)
                })
        };
        let shared = is_phone
            && node.cls == b"AppleAPFSVolume"
            && (volume(b"disk0s1s2", b"Data") || (has_update && volume(b"disk0s1s5", b"Update")));
        if node.cls != b"IOMedia" && !shared {
            continue;
        }
        if let Some(prop) = find_mut(&mut node.props, b"Size").filter(|prop| prop.t == T::kNumber) {
            *prop = make_num(size, 64);
        }
    }
}

fn is_display_subsystem_node(n: &Node) -> bool {
    let Some(dt) = n.props.get(b"device_type") else {
        return false;
    };
    if !matches!(dt.t, T::kData | T::kString) {
        return false;
    }
    let mut s: &[u8] = &dt.s;
    while s.last() == Some(&0) {
        s = &s[..s.len() - 1];
    }
    s == b"display-subsystem" || s == b"ext-display-subsystem"
}

fn subtree_has_iomfb(nodes: &[Node], idx: c_int) -> bool {
    let n = &nodes[idx as usize];
    if conforms(n, b"IOMobileFramebuffer") || conforms(n, b"IOMobileFramebufferShim") {
        return true;
    }
    n.children.iter().any(|&c| subtree_has_iomfb(nodes, c))
}

fn clear_subtree_planes(nodes: &mut [Node], idx: c_int) {
    nodes[idx as usize].planes = 0;
    let children = nodes[idx as usize].children.clone();
    for c in children {
        clear_subtree_planes(nodes, c);
    }
}

// IOMobileFramebuffer.framework (_iomfb_populate_all_display_infos) counts every child of
// IODeviceTree:/arm-io whose `device_type` is "display-subsystem" or "ext-display-subsystem",
// and _iomfb_populate_thread blocks for 30.0 s in CFRunLoopRunInMode if fewer IOMobileFramebuffer
// services match. V54AP (iPhone18,2) has `dispext0` ("ext-display-subsystem") with no framebuffer
// service, stalling backboardd's WindowServer startup for 30.0 s and racing CoreRCPlugin's 30 s
// +[CADisplay displays] abort(). Prune any unbacked display-subsystem child of /arm-io here so
// existing staged registry.bin images match 1:1 immediately without an image rebuild.
fn prune_unbacked_display_subsystems() {
    let arm_io = from_path(b"IODeviceTree:/arm-io");
    if arm_io < 0 {
        return;
    }
    let to_prune: Vec<c_int> = {
        let nodes = g_nodes();
        nodes[arm_io as usize]
            .children
            .iter()
            .copied()
            .filter(|&c| {
                let n = &nodes[c as usize];
                n.planes & 2 != 0 && is_display_subsystem_node(n) && !subtree_has_iomfb(nodes, c)
            })
            .collect()
    };
    if to_prune.is_empty() {
        return;
    }
    let nodes = building_nodes();
    nodes[arm_io as usize].children.retain(|c| !to_prune.contains(c));
    for c in &to_prune {
        clear_subtree_planes(nodes, *c);
    }
    ilog!(kLoad, "IOKit registry: pruned %zu unbacked display-subsystem node(s) under /arm-io", to_prune.len());
}

// IOMobileFramebuffer.framework (`_iomfb_match_callback` -> `_isServicingInternalSecondary`) reads
// IORegistry property `"primary"` via CFNumberGetValue (which coerces kCFBooleanTrue to 1 via
// `-[__NSCFBoolean _getValue:forType:]`). Any non-zero `"primary"` property marks the framebuffer as
// an internal secondary display (`"primary-1"` instead of `"primary"`), causing
// IOMobileFramebufferGetMainDisplay to return kIOReturnNoDevice and QuartzCore to create zero displays
// (`SpringBoard: Invalid condition not satisfying: mainDisplay`). Strip any stale `"primary"` property
// at load time so existing staged Boot #19 registry.bin images heal immediately on runtime update.
fn sanitize_display_services(machine: &[u8]) {
    let mut stripped = 0usize;
    let is_oled_phone = matches!(machine, b"iPhone18,2" | b"iPhone19,4");
    if is_oled_phone {
        // Match fwprep's V54/V68 profile on runtime-only updates. Only /product/iopm
        // describes AOT policy. Leave unrelated power controllers and explicit zeros alone.
        let defaults: &[(&[u8], &[(&[u8], u32)])] = &[
            (
                b"IODeviceTree:/product",
                &[(b"oled-display", 1), (b"supports-burnin-mitigation", 1), (b"always-on-time", 1)],
            ),
            (b"IODeviceTree:/product/iopm", &[(b"aot-mode", 13), (b"aot-linger-time-ms", 0)]),
        ];
        for &(path, entries) in defaults {
            let index = from_path(path);
            if index < 0 {
                continue;
            }
            let props = &mut building_nodes()[index as usize].props;
            for &(key, value) in entries {
                if props.get(key).is_none() {
                    set_prop(props, key, vbytes(&value.to_le_bytes()));
                }
            }
        }
    }
    for n in building_nodes().iter_mut() {
        if conforms(n, b"IOMobileFramebuffer") || n.cls == b"IOMobileFramebufferShim" {
            if del_prop(&mut n.props, b"primary") {
                stripped += 1;
            }
            if is_oled_phone && n.props.get(b"SupportsAOTPowerSaving").is_none() {
                set_prop(&mut n.props, b"SupportsAOTPowerSaving", vflag(true));
            }
        } else if is_oled_phone && n.planes & 2 != 0 {
            if n.name == b"disp0" {
                for key in [b"always-on-time".as_slice(), b"always-on-device", b"always-on-device-flipbook"] {
                    if n.props.get(key).is_none() {
                        set_prop(&mut n.props, key, vbytes(&1u32.to_le_bytes()));
                    }
                }
            } else if n.name == b"defaults" && n.props.get(b"aod-max-mem").is_none() {
                set_prop(&mut n.props, b"aod-max-mem", vbytes(&300u32.to_le_bytes()));
            } else if n.name == b"product" {
                del_prop(&mut n.props, b"aod-default-disable");
            }
        }
    }
    if stripped != 0 {
        logf!("ikernel: display: stripped stale IOMobileFramebuffer 'primary' property from %zu node(s)", stripped);
    }
}

// V54AP DeviceTrees set `/product/front-cam-rotation-isp = 270` for Apple's portrait-mounted
// square Charleston front sensor, making MobileGestalt report `FrontCameraRotationForISP = 270`
// and CMCapture/AVFCapture classify PortTypeFront as portrait-mounted (0 deg in portrait).
// OneiOS's camera bridge (`camera_link.rs`) and `V54/AVCaptureSession.plist` deliver standard
// landscape-mounted 180-deg-rotated front buffers (matching D27AP / iDroid), so strip this
// property at load time so existing staged registry.bin images heal on runtime update.
fn sanitize_camera_orientation() {
    let mut stripped = 0usize;
    for n in building_nodes().iter_mut() {
        if n.name == b"product" && del_prop(&mut n.props, b"front-cam-rotation-isp") {
            stripped += 1;
        }
    }
    if stripped != 0 {
        ilog!(kLoad, "camera: stripped /product/front-cam-rotation-isp from %zu node(s)", stripped);
    }
}

fn load() {
    load_registry_once(build_registry);
}

fn load_registry_once(build: impl FnOnce()) {
    if REGISTRY_READY.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: the child's private lock is reset before it can start other threads.
    let _hold = crate::lock::Hold::new(unsafe { &*REGISTRY_LOCK.get() });
    if !REGISTRY_READY.load(Ordering::Relaxed) {
        build();
        let uuid = g_nodes().iter().find_map(|n| {
            if n.cls != b"AppleAPFSVolume" || n.name != b"Macintosh HD" {
                return None;
            }
            let id = n.props.get(b"UUID")?;
            if id.t != T::kString || id.s.is_empty() {
                return None;
            }
            std::ffi::CString::new(id.s.as_slice()).ok()
        });
        building_registry().boot_uuid = uuid;
        REGISTRY_READY.store(true, Ordering::Release);
    }
}

fn build_registry() {
    let mut hp = [0u8; path::kMax];
    path::resolve(c"/System/Library/Caches/idroid/registry.bin", true, &mut hp, None, None);
    // SAFETY: open on a NUL-terminated path.
    let fd = unsafe { libc::open(hp.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        logf!("ikernel: no IOKit registry at %s", hp.as_ptr() as *const c_char);
        building_nodes().push(Node::default());
        let n = &mut building_nodes()[0];
        n.name = b"Root".to_vec();
        n.cls = b"IORegistryEntry".to_vec();
        n.planes = 3;
        n.parent = -1;
        return;
    }
    let mut buf = Vec::new();
    let mut tmp = vec![0u8; 65536];
    loop {
        // SAFETY: read into tmp's bytes.
        let r = unsafe { libc::read(fd, tmp.as_mut_ptr().cast(), tmp.len()) };
        if r <= 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..r as usize]);
    }
    // SAFETY: our own descriptor.
    unsafe { libc::close(fd) };
    let mut root = Value::default();
    if !BinParser::new(&buf).parse(&mut root) {
        fatal!("IOKit registry: bad file");
    }
    add_node(&root, -1);
    // MobileGestalt reads the backing scale from IODeviceTree:/chosen (fwprep/registry.go).
    if identity::display_scale() != 3 {
        for n in building_nodes().iter_mut() {
            if n.name != b"chosen" {
                continue;
            }
            for (key, v) in n.props.dict.iter_mut() {
                if key == b"display-scale" && v.t == T::kData && v.s.len() == 4 {
                    v.s[0] = identity::display_scale() as u8;
                }
            }
        }
    }
    sanitize_display_services(identity::get().machine().to_bytes());
    sanitize_camera_orientation();
    sync_display_timing();
    prune_unbacked_display_subsystems();
    size_disk();
    add_virtual_services();
    // SAFETY: build_registry runs under REGISTRY_LOCK.
    let platform_id = unsafe { (*g_platform_identity.get()).as_ref() }.cloned();
    if let Some(ref id) = platform_id {
        let dt_root = reg().g_dt_root;
        apply_platform_identity(building_nodes(), dt_root, id);
    } else {
        let dt_root = reg().g_dt_root;
        heal_platform_tree_for_store(building_nodes(), dt_root, prod_fuses_enabled());
    }
    if !identity::mac() {
        time_sync::publish(building_nodes());
        fairplay::publish(building_nodes(), platform_id.as_ref(), identity::get().machine().to_bytes());
        if identity::phone() && GUEST_LOCK_STATE == GUEST_NO_PASSCODE | GUEST_UNLOCKED_SINCE_BOOT {
            acm::publish(building_nodes());
        }
    }
    let mut i = 0;
    while i < g_nodes().len() && reg().g_battery < 0 {
        if conforms(&g_nodes()[i], b"IOPMPowerSource") {
            building_registry().g_battery = i as c_int;
        }
        i += 1;
    }
    add_network_stack();
    add_smc();
    add_haptics();
    add_bluetooth();
    add_environmental_sensors();
    add_stylus();
    if crate::features::on(crate::features::Feature::CompassMotion) {
        add_compass_motion();
    }
    add_backlight();
    add_gnss();
    add_baseband();
    add_codec();
    if crate::usb_mux::available() {
        add_usb_mux();
    }
    if identity::phone() {
        car_touch::add_slot();
    }
    ilog!(kLoad, "IOKit registry: %zu nodes", g_nodes().len());
}

fn read_backlight(props: &mut Value) {
    let bin = crate::brightness::all_backlight_properties_bin();
    let mut live = Value::default();
    if BinParser::new(&bin).parse(&mut live) && live.t == T::kDict {
        for (k, v) in live.dict {
            set_prop(props, &k, v);
        }
    }
}

fn add_backlight() {
    let mut parent: c_int = -1;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if conforms(n, b"AppleARMBacklight") {
            building_registry().g_backlight = i as c_int;
            return;
        }
        if parent < 0 && n.name == b"backlight" {
            parent = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if parent < 0 {
        for (i, n) in g_nodes().iter().enumerate() {
            if n.cls == b"AppleARMPE" {
                parent = i as c_int;
                break;
            }
        }
    }
    if parent < 0 {
        return;
    }
    let mut n = Node::default();
    n.name = b"AppleARMBacklight".to_vec();
    n.cls = b"AppleARMBacklight".to_vec();
    n.chain = chain(&[b"AppleARMBacklight", b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top + 1;
    n.planes = 1;
    n.props.t = T::kDict;
    read_backlight(&mut n.props);
    n.parent = parent;
    let at = g_nodes().len() as c_int;
    building_nodes()[parent as usize].children.push(at);
    building_nodes().push(n);
    building_registry().g_backlight = at;
}

fn add_gnss() {
    if !crate::gnss::is_available() {
        return;
    }
    let dt_root = reg().g_dt_root;
    if dt_root < 0 {
        return;
    }
    let top = g_nodes().iter().map(|n| n.id).max().unwrap_or(0);
    let mut n = Node::default();
    n.name = b"gps".to_vec();
    n.cls = b"IOSerialBSDClient".to_vec();
    n.chain = chain(&[b"IOSerialBSDClient", b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top + 1;
    n.planes = 3; // IOService | IODeviceTree
    n.props.t = T::kDict;
    n.props.dict = kvs(vec![
        (b"name", vbytes(b"gps\0")),
        (b"IOSerialBSDClientType", vstr(b"IOModemSerialStream")),
        (b"IOTTYDevice", vstr(b"gps")),
        (b"IOCalloutDevice", vstr(b"/dev/cu.gps")),
        (b"IODialinDevice", vstr(b"/dev/tty.gps")),
    ]);
    n.parent = dt_root;
    let at = g_nodes().len() as c_int;
    building_nodes()[dt_root as usize].children.push(at);
    building_nodes().push(n);
}

fn add_baseband() {
    publish_baseband(crate::baseband::register_services());
}

fn publish_native_boot_hash(chosen: &mut Value, hash: &[u8; 48]) {
    // Preserve a root's own boot metadata. An all-zero DT template has no digest.
    let key = b"boot-manifest-hash";
    if chosen.get(key).is_none_or(|v| v.t == T::kData && v.s.iter().all(|&b| b == 0)) {
        set_prop(chosen, key, vbytes(hash));
    }
}

fn publish_baseband(specs: Vec<crate::baseband::ServiceSpec>) {
    if specs.is_empty() {
        return;
    }
    if let Some(hash) = NATIVE_BOOT_HASH.get() {
        let chosen = from_path(b"IODeviceTree:/chosen");
        let asmb = from_path(b"IODeviceTree:/chosen/asmb");
        if chosen >= 0 && (asmb < 0 || g_nodes()[asmb as usize].props.get(b"lp-nsih").is_none()) {
            publish_native_boot_hash(&mut building_nodes()[chosen as usize].props, hash);
        }
    }
    let defs = crate::baseband::dt_baseband_defaults();
    let mut chipset_z = defs.chipset.as_bytes().to_vec();
    chipset_z.push(0);
    let mut compat_z = defs.compatible.as_bytes().to_vec();
    compat_z.push(0);
    let fw_ver_z = defs.firmware_version.as_ref().map(|v| {
        let mut b = v.as_bytes().to_vec();
        b.push(0);
        b
    });
    let dt_root = reg().g_dt_root;
    let resources = g_nodes().iter().position(|n| n.cls == b"IOResources").map(|i| i as c_int);
    let mut top = g_nodes().iter().map(|n| n.id).max().unwrap_or(0);
    if let Some(product) = building_nodes().iter_mut().find(|n| n.name == b"product" && (n.planes & 2) != 0) {
        if product.props.get(b"baseband-chipset").is_none() {
            set_prop(&mut product.props, b"baseband-chipset", vbytes(&chipset_z));
        }
    }
    for spec in specs {
        if spec.is_devicetree_baseband {
            if dt_root < 0 {
                continue;
            }
            if let Some(existing) = building_nodes().iter_mut().find(|n| n.name == b"baseband" && (n.planes & 2) != 0) {
                set_prop(&mut existing.props, b"compatible", vbytes(&compat_z));
                set_prop(&mut existing.props, b"device_type", vbytes(b"baseband\0"));
                set_prop(&mut existing.props, b"class", vbytes(&defs.class.to_le_bytes()));
                set_prop(&mut existing.props, b"imeisv", vbytes(&defs.imeisv.to_le_bytes()));
                set_prop(&mut existing.props, b"BasebandChipID", vbytes(&defs.chip_id.to_le_bytes()));
                set_prop(&mut existing.props, b"baseband-chipset", vbytes(&chipset_z));
                set_prop(
                    &mut existing.props,
                    b"smc-thermal-report-version",
                    vbytes(&defs.smc_thermal_report_version.to_le_bytes()),
                );
                set_prop(
                    &mut existing.props,
                    b"backpowering-pin-count",
                    vbytes(&defs.backpowering_pin_count.to_le_bytes()),
                );
                set_prop(&mut existing.props, b"default-options", vbytes(&defs.default_options.to_le_bytes()));
                if let Some(ref fw) = fw_ver_z {
                    set_prop(&mut existing.props, b"baseband-firmware-version", vbytes(fw));
                }
                continue;
            }
            top += 1;
            let mut n = Node::default();
            n.name = b"baseband".to_vec();
            n.cls = b"IOService".to_vec();
            n.chain = chain(&[b"IOService", b"IORegistryEntry", b"OSObject"]);
            n.id = top;
            n.planes = 2;
            n.parent = dt_root;
            n.props.t = T::kDict;
            let mut bb_props = vec![
                (b"name".as_slice(), vbytes(b"baseband\0")),
                (b"compatible", vbytes(&compat_z)),
                (b"device_type", vbytes(b"baseband\0")),
                (b"class", vbytes(&defs.class.to_le_bytes())),
                (b"imeisv", vbytes(&defs.imeisv.to_le_bytes())),
                (b"BasebandChipID", vbytes(&defs.chip_id.to_le_bytes())),
                (b"baseband-chipset", vbytes(&chipset_z)),
                (b"smc-thermal-report-version", vbytes(&defs.smc_thermal_report_version.to_le_bytes())),
                (b"backpowering-pin-count", vbytes(&defs.backpowering_pin_count.to_le_bytes())),
                (b"default-options", vbytes(&defs.default_options.to_le_bytes())),
            ];
            if let Some(ref fw) = fw_ver_z {
                bb_props.push((b"baseband-firmware-version", vbytes(fw)));
            }
            n.props.dict = kvs(bb_props);
            let at = g_nodes().len() as c_int;
            building_nodes()[dt_root as usize].children.push(at);
            building_nodes().push(n);
            continue;
        }
        let Some(parent) = resources else { continue };
        top += 1;
        let mut n = Node::default();
        n.name = spec.name.as_bytes().to_vec();
        n.cls = spec.class.as_bytes().to_vec();
        n.chain = spec.chain.iter().map(|s| s.as_bytes().to_vec()).collect();
        n.id = top;
        n.planes = spec.planes;
        n.parent = parent;
        n.props.t = T::kDict;
        let mut dict = vec![
            (b"IOClass".as_slice(), vstr(spec.class.as_bytes())),
            (b"IOProviderClass".as_slice(), vstr(b"IOResources")),
        ];
        if let Some(uc) = spec.user_client_class {
            dict.push((b"IOUserClientClass", vstr(uc.as_bytes())));
        }
        if let Some(proto) = spec.protocol {
            dict.push((b"ABPInterfaceProtocol", vstr(proto.as_bytes())));
        }
        if let Some(unit) = spec.unit {
            dict.push((b"ABPInterfaceUnit", make_num(u64::from(unit), 32)));
        }
        if spec.class == "AppleBasebandPCIControl" {
            dict.push((b"bootstage", make_num(u64::from(crate::baseband::bootstage()), 32)));
        }
        if spec.class == "AppleBaseband" {
            dict.push((b"baseband-chipset", vstr(defs.chipset.as_bytes())));
        }
        n.props.dict = kvs(dict);
        let at = g_nodes().len() as c_int;
        building_nodes()[parent as usize].children.push(at);
        building_nodes().push(n);
    }
}

fn add_usb_mux() {
    let Some(parent) = g_nodes().iter().position(|n| n.cls == b"IOResources") else { return };
    let cls = b"AppleUSBDeviceMux";
    let mut n = Node {
        name: cls.to_vec(),
        cls: cls.to_vec(),
        chain: chain(&[cls, b"IOService", b"IORegistryEntry", b"OSObject"]),
        id: g_nodes().iter().map(|n| n.id).max().unwrap_or(0) + 1,
        planes: 1,
        parent: parent as c_int,
        ..Default::default()
    };
    n.props.t = T::kDict;
    n.props.dict =
        kvs(vec![(b"IOClass", vstr(cls)), (b"IOProviderClass", vstr(b"IOResources")), (b"IsActive", vflag(false))]);
    let at = g_nodes().len() as c_int;
    building_nodes()[parent].children.push(at);
    building_nodes().push(n);
}

fn add_codec() {
    if !crate::codec::is_available() {
        return;
    }
    let Some(parent) = g_nodes().iter().position(|n| n.cls == b"IOResources") else { return };
    if g_nodes().iter().any(|n| n.cls == crate::codec::SERVICE_NAME) {
        return;
    }
    let top = g_nodes().iter().map(|n| n.id).max().unwrap_or(0) + 1;
    let mut n = Node::default();
    n.name = crate::codec::SERVICE_NAME.to_vec();
    n.cls = crate::codec::SERVICE_NAME.to_vec();
    n.chain = chain(&[crate::codec::SERVICE_NAME, b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top;
    n.planes = 1;
    n.parent = parent as c_int;
    n.props.t = T::kDict;
    n.props.dict = kvs(vec![
        (b"IOClass", vstr(crate::codec::SERVICE_NAME)),
        (b"IOProviderClass", vstr(b"IOResources")),
        (b"IOUserClientClass", vstr(crate::codec::USER_CLIENT_CLASS)),
        (b"NativeSandboxGrantProcess", vstr(crate::codec::SANDBOX_GRANT)),
    ]);
    let at = g_nodes().len() as c_int;
    building_nodes()[parent].children.push(at);
    building_nodes().push(n);
}

fn baseband_service_of_node(node: c_int) -> Option<crate::baseband::ServiceKind> {
    if node < 0 || (node as usize) >= g_nodes().len() {
        return None;
    }
    let n = &g_nodes()[node as usize];
    let proto = n.props.get(b"ABPInterfaceProtocol").map(|v| v.s.as_slice());
    let unit = n.props.get(b"ABPInterfaceUnit").map(|v| v.num as u32);
    crate::baseband::match_service(&n.cls, proto, unit)
}

// Hosted AppleBasebandPCIInterface::setup stores the channel in ABPInterfaceProtocol.
// It never calls setName, so IORegistryEntry::getName defaults to the metaclass.
// Keep the native channel names as path components and lookup aliases.
fn registry_name(n: &Node) -> &[u8] {
    if n.cls == b"AppleBasebandPCIInterface" {
        &n.cls
    } else {
        &n.name
    }
}

fn baseband_client_class(n: &Node) -> Option<&[u8]> {
    if !crate::baseband::is_baseband_class(&n.cls) {
        return None;
    }
    n.props.get(b"IOUserClientClass").map(|v| v.s.as_slice())
}

fn baseband_connection_class(index: u64) -> Option<&'static [u8]> {
    conns()
        .get(index as usize)
        .filter(|c| c.baseband_handle.load(Ordering::Acquire) != 0)
        .and_then(|c| g_nodes().get(c.node as usize))
        .and_then(baseband_client_class)
}

// The 24B156 boot-stage check looks up PCIControl without opening a client.
// Count the first hit and miss separately. Never print guest dictionaries or modem data.
fn note_pci_match(m: &Value, count: usize, notification: bool) {
    let Some(provider) = m.get(b"IOProviderClass") else { return };
    let (service, iface) = match provider.s.as_slice() {
        b"AppleBasebandPCIControl" => (c"control", 0),
        b"AppleBasebandPCIInterface" => {
            let iface = m.get(b"ABPInterfaceProtocol").and_then(|v| crate::baseband::interface_id_by_name(&v.s));
            (c"interface", iface.unwrap_or(0))
        }
        _ => return,
    };
    let key = 0x5043_4900_0000_0000
        | (u64::from(iface) << 4)
        | (u64::from(service == c"control") << 3)
        | (u64::from(notification) << 2)
        | (u64::from(count == 0) << 1);
    if !said_before(key) {
        let op = if notification { c"notify" } else { c"match" };
        let name = program_name();
        logf!(
            "ikernel: baseband: PCI %s %s %s iface=%u matches=%zu",
            name.as_ptr() as *const c_char,
            op.as_ptr(),
            service.as_ptr(),
            iface,
            count
        );
    }
}

fn als_curve_info() -> Value {
    let num = |n| make_num(n, 32);
    Value {
        t: T::kDict,
        dict: kvs(vec![
            (b"E0a", num(0)),
            (b"E0b", num(10)),
            (b"E1", num(150)),
            (b"E2", num(1500)),
            (b"L0a", num(3)),
            (b"L0b", num(30)),
            (b"L1", num(150)),
            (b"L2", num(500)),
            (b"Prefs", Value { t: T::kDict, dict: kvs(vec![(b"thirdSlope", num(0))]), ..Value::default() }),
        ]),
        ..Value::default()
    }
}

/// Ensures an ambient light HID service `(0xff00, 0x04)` carries the properties CoreBrightness
/// expects for both True Tone (`ALSSensorType = 9`, colour XYZ) and Auto-Brightness
/// (`ALSCurveInfo`, `Placement = 0`), without clobbering values already present in `registry.bin`.
fn ensure_als_properties(props: &mut Value) {
    if props.get(b"ALSSensorType").is_none() {
        set_prop(props, b"ALSSensorType", make_num(9, 32));
    }
    if props.get(b"ALSCurveInfo").is_none() {
        set_prop(props, b"ALSCurveInfo", als_curve_info());
    }
    if props.get(b"Placement").is_none() {
        set_prop(props, b"Placement", make_num(0, 32));
    }
}

fn add_environmental_sensors() {
    // Even when `registry.bin` already provides the fwprep `als` node (v8+ / pad-2+), ensure it
    // carries `ALSSensorType`, `ALSCurveInfo`, and `Placement` so True Tone and Auto-Brightness
    // both recognize it without requiring a registry rebuild or losing OneiOS curve defaults.
    for n in building_nodes().iter_mut() {
        let is_als = n.props.get(b"PrimaryUsagePage").is_some_and(|v| v.num == u64::from(kUsagePageAppleVendor))
            && n.props.get(b"PrimaryUsage").is_some_and(|v| v.num == u64::from(kUsageAmbientLight));
        if is_als {
            ensure_als_properties(&mut n.props);
        }
    }
    let mask = g_environment_mask.load(Ordering::Relaxed) as u8;
    if mask == 0 {
        return;
    }
    let Some(parent) = g_nodes().iter().position(|n| n.cls == b"IOResources") else { return };
    let mut top = g_nodes().iter().map(|n| n.id).max().unwrap_or(0);
    for sensor in environment_hid::SENSORS {
        if sensor.mask & mask == 0
            || g_nodes().iter().any(|n| {
                n.props.get(b"PrimaryUsagePage").is_some_and(|v| v.num == u64::from(sensor.page))
                    && n.props.get(b"PrimaryUsage").is_some_and(|v| v.num == u64::from(sensor.usage))
            })
        {
            continue;
        }
        let num = |n| make_num(n, 32);
        let usage = Value {
            t: T::kDict,
            dict: kvs(vec![
                (b"DeviceUsagePage", num(u64::from(sensor.page))),
                (b"DeviceUsage", num(u64::from(sensor.usage))),
            ]),
            ..Value::default()
        };
        let mut n = Node::default();
        n.name = sensor.name.to_vec();
        n.cls = b"IOHIDEventDriver".to_vec();
        n.chain = chain(&[b"IOHIDEventDriver", b"IOHIDEventService", b"IOService", b"IORegistryEntry", b"OSObject"]);
        top += 1;
        n.id = top;
        n.planes = 1;
        n.parent = parent as c_int;
        n.props.t = T::kDict;
        n.props.dict = kvs(vec![
            (b"IOClass", vstr(b"IOHIDEventDriver")),
            (b"IOProviderClass", vstr(b"IOHIDInterface")),
            (b"IOUserClientClass", vstr(b"IOHIDEventServiceUserClient")),
            (b"HIDServiceSupport", vflag(true)),
            (b"Built-In", vflag(true)),
            (b"Transport", vstr(b"SPU")),
            (b"Product", vstr(sensor.product)),
            (b"Manufacturer", vstr(b"Apple Inc.")),
            (b"VendorID", num(0x05ac)),
            (b"ProductID", num(0)),
            (b"LocationID", num(0)),
            (b"PrimaryUsagePage", num(u64::from(sensor.page))),
            (b"PrimaryUsage", num(u64::from(sensor.usage))),
            (b"DeviceUsagePairs", Value { t: T::kArray, arr: vec![usage], ..Value::default() }),
        ]);
        if sensor.id == 6 {
            ensure_als_properties(&mut n.props);
        } else if sensor.id == 7 {
            set_prop(&mut n.props, b"Placement", num(1));
        }
        let at = g_nodes().len() as c_int;
        building_nodes()[parent].children.push(at);
        building_nodes().push(n);
    }
}

// The compass's two services, beside the device motion service and like it but for their usages: a
// registry made before iDroid #3721 has neither.
fn add_compass_motion() {
    let Some(motion) = g_nodes().iter().position(|n| {
        n.props.get(b"PrimaryUsagePage").is_some_and(|v| v.num == u64::from(kUsagePageAppleVendorMotion))
            && n.props.get(b"PrimaryUsage").is_some_and(|v| v.num == u64::from(kUsageDeviceMotion))
    }) else {
        return;
    };
    let services: [(&[u8], &[u8]); 2] =
        [(b"compassmotion", b"Compass Device Motion"), (b"compassmotionaccessory", b"Accessory Compass Device Motion")];
    for ((name, product), usage) in services.into_iter().zip(kCompassUsages) {
        if g_nodes().iter().any(|n| n.name == name) {
            continue;
        }
        let mut n = g_nodes()[motion].clone();
        n.name = name.to_vec();
        n.id = g_nodes().iter().map(|n| n.id).max().unwrap_or(0) + 1;
        n.children.clear();
        set_prop(&mut n.props, b"Product", vstr(product));
        set_prop(&mut n.props, b"PrimaryUsage", make_num(u64::from(usage), 64));
        let pair = Value {
            t: T::kDict,
            dict: kvs(vec![
                (b"DeviceUsagePage", make_num(u64::from(kUsagePageAppleVendorMotion), 64)),
                (b"DeviceUsage", make_num(u64::from(usage), 64)),
            ]),
            ..Value::default()
        };
        set_prop(&mut n.props, b"DeviceUsagePairs", Value { t: T::kArray, arr: vec![pair], ..Value::default() });
        let (parent, at) = (n.parent, g_nodes().len() as c_int);
        if parent >= 0 {
            building_nodes()[parent as usize].children.push(at);
        }
        building_nodes().push(n);
    }
}

fn add_stylus() {
    if !g_pen_enabled.load(Ordering::Relaxed) {
        return;
    }
    if g_nodes().iter().any(|n| {
        n.props.get(b"PrimaryUsagePage").is_some_and(|v| v.num == u64::from(kUsagePageDigitizer))
            && n.props.get(b"PrimaryUsage").is_some_and(|v| v.num == u64::from(kUsageStylus))
    }) {
        return;
    }
    let Some(parent) = g_nodes().iter().position(|n| n.cls == b"IOResources") else { return };
    let top = g_nodes().iter().map(|n| n.id).max().unwrap_or(0);
    let num = |v| make_num(v, 32);
    let usage = Value {
        t: T::kDict,
        dict: kvs(vec![
            (b"DeviceUsagePage", num(u64::from(kUsagePageDigitizer))),
            (b"DeviceUsage", num(u64::from(kUsageStylus))),
        ]),
        ..Value::default()
    };
    let mut n = Node::default();
    n.name = b"stylus".to_vec();
    n.cls = b"IOHIDEventDriver".to_vec();
    n.chain = chain(&[b"IOHIDEventDriver", b"IOHIDEventService", b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top + 1;
    n.planes = 1;
    n.parent = parent as c_int;
    n.props.t = T::kDict;
    n.props.dict = kvs(vec![
        (b"IOClass", vstr(b"IOHIDEventDriver")),
        (b"IOProviderClass", vstr(b"IOHIDInterface")),
        (b"IOUserClientClass", vstr(b"IOHIDEventServiceUserClient")),
        (b"HIDServiceSupport", vflag(true)),
        (b"Built-In", vflag(true)),
        (b"DisplayIntegrated", vflag(true)),
        (b"DigitizerCollectionDispatch", vflag(true)),
        (b"Transport", vstr(b"SPI")),
        (b"Product", vstr(b"OneiOS pen")),
        (b"Manufacturer", vstr(b"Apple Inc.")),
        (b"VendorID", num(0x05ac)),
        (b"ProductID", num(0)),
        (b"LocationID", num(0)),
        (b"PrimaryUsagePage", num(u64::from(kUsagePageDigitizer))),
        (b"PrimaryUsage", num(u64::from(kUsageStylus))),
        (b"DeviceUsagePairs", Value { t: T::kArray, arr: vec![usage], ..Value::default() }),
        (b"ReportInterval", num(8333)),
        (b"MaxHoverHeight", num(1)),
        (b"AccurateMaxDigitizerPressureValue", num(500)),
    ]);
    let at = g_nodes().len() as c_int;
    building_nodes()[parent].children.push(at);
    building_nodes().push(n);
    logf!(
        "ikernel: HID stylus: Digitizer/Stylus (0x0d/0x20) registered (MaxHoverHeight=1, AccurateMaxDigitizerPressureValue=500)"
    );
}

fn add_bluetooth() {
    if !crate::bt::is_available() {
        return;
    }
    let dt_root = reg().g_dt_root;
    if dt_root < 0 {
        return;
    }
    let mut mac = crate::bt::kFallbackMac;
    let _ = crate::bt::read_mac(&mut mac);
    let enc = crate::bt::kTransportEncodingVm.to_le_bytes();
    let spd = (crate::bt::kLineSpeed as u32).to_le_bytes();
    let set_prop = |dict: &mut Vec<(Vec<u8>, Value)>, key: &[u8], val: Value| {
        if let Some((_, existing)) = dict.iter_mut().find(|(k, _)| k.as_slice() == key) {
            *existing = val;
        } else {
            dict.push((key.to_vec(), val));
        }
    };
    for n in building_nodes().iter_mut() {
        if n.name == b"bluetooth" {
            set_prop(&mut n.props.dict, b"local-mac-address", vbytes(&mac));
            set_prop(&mut n.props.dict, b"transport-encoding", vbytes(&enc));
            set_prop(&mut n.props.dict, b"transport-speed", vbytes(&spd));
            return;
        }
    }
    let top = g_nodes().iter().map(|n| n.id).max().unwrap_or(0);
    let mut n = Node::default();
    n.name = b"bluetooth".to_vec();
    n.cls = b"IOPlatformDevice".to_vec();
    n.chain = chain(&[b"IOPlatformDevice", b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top + 1;
    n.planes = 3; // IOService | IODeviceTree
    n.props.t = T::kDict;
    n.props.dict = kvs(vec![
        (b"name", vbytes(b"bluetooth\0")),
        (b"local-mac-address", vbytes(&mac)),
        (b"transport-encoding", vbytes(&enc)),
        (b"transport-speed", vbytes(&spd)),
    ]);
    n.parent = dt_root;
    let at = g_nodes().len() as c_int;
    building_nodes()[dt_root as usize].children.push(at);
    building_nodes().push(n);
}

// One of the battery's properties a reading changes: registry.go makes every one.
fn battery_prop<'a>(dict: &'a mut Value, key: &CStr) -> &'a mut Value {
    match dict.dict.iter_mut().find(|kv| kv.0 == key.to_bytes()) {
        Some(kv) => &mut kv.1,
        None => fatal!("IOKit registry: the battery has no %s", key.as_ptr()),
    }
}

// Overlay one reading on the caller's private copy of the registry template.
fn read_battery(props: &mut Value) {
    let mut r = battery::Report::default();
    let mut full: i64 = 0;
    if !battery::current(&mut r, &mut full) {
        return;
    }
    fn flag(props: &mut Value, key: &CStr, b: bool) {
        battery_prop(props, key).b = b;
    }
    fn set(dict: &mut Value, key: &CStr, n: i64) {
        battery_prop(dict, key).num = n as u64;
    }
    let external = r.plugged != 0;
    flag(props, c"BatteryInstalled", r.present != 0);
    flag(props, c"ExternalConnected", external);
    flag(props, c"AppleRawExternalConnected", external);
    flag(props, c"ExternalChargeCapable", external);
    flag(props, c"IsCharging", r.status == battery::kStatusCharging);
    flag(props, c"FullyCharged", r.status == battery::kStatusFull);
    flag(props, c"AtCriticalLevel", r.percent <= 1);
    set(props, c"CurrentCapacity", r.percent as i64);
    // Android tells the charge left, not the battery's capacity: the full charge is what the
    // charge left and the percent make, and that is the design capacity too (the health the
    // host does not tell is whole).
    if full != 0 {
        set(props, c"AppleRawMaxCapacity", full);
        set(props, c"NominalChargeCapacity", full);
        set(props, c"DesignCapacity", full);
    } else {
        full = battery_prop(props, c"DesignCapacity").num as i64;
    }
    let left: i64 = if r.charge >= 0 { r.charge as i64 } else { full * r.percent as i64 / 100 };
    set(props, c"AppleRawCurrentCapacity", left);
    set(props, c"Voltage", r.voltage as i64);
    set(props, c"Amperage", r.current as i64);
    set(props, c"InstantAmperage", r.current as i64);
    set(props, c"Temperature", r.temperature as i64 * 10); // 0.01 degrees Celsius
    if r.cycles >= 0 {
        set(props, c"CycleCount", r.cycles as i64);
    }
    // The gauge's own readings, which the battery's readers (powerlog's battery table among
    // them) take from BatteryData, not from the keys above.
    let data = battery_prop(props, c"BatteryData");
    for key in [c"DesignCapacity", c"NominalChargeCapacity", c"FullAvailableCapacity", c"AppleRawMaxCapacity"] {
        set(data, key, full);
    }
    set(data, c"AppleRawCurrentCapacity", left);
    set(data, c"StateOfCharge", r.percent as i64);
    set(data, c"Voltage", r.voltage as i64);
    if r.cycles >= 0 {
        set(data, c"CycleCount", r.cycles as i64);
    }
}

fn node_properties<'a>(node: c_int, snapshot: &'a mut Value) -> &'a Value {
    properties_for(node, snapshot, true)
}

/// Fast path for reading a single property from a registry node without deep-cloning
/// the entire `Node.props` tree when `key` is a static property (or synthesizing only
/// the requested dynamic sub-value).
fn single_property<'a>(node: c_int, key: &[u8], snapshot: &'a mut Value, sample: bool) -> Option<&'a Value> {
    let n = &g_nodes()[node as usize];
    let props = &n.props;
    if node == reg().g_car_touch || node == reg().g_backlight || node == reg().g_battery {
        return properties_for(node, snapshot, sample).get(key);
    }
    if n.cls == b"RgfxAccelerator" {
        if key == b"PerformanceStatistics" {
            *snapshot = Value::default();
            set_prop(snapshot, b"Device Utilization %", make_num(gpu_utilization(sample), 64));
            return Some(snapshot);
        }
        return props.get(key);
    }
    if n.cls == b"IOBlockStorageDriver" {
        if key == b"Statistics" {
            let io = io_stats();
            *snapshot = Value::default();
            set_prop(snapshot, b"Operations (Read)", make_num(io.reads.load(Ordering::Relaxed), 64));
            set_prop(snapshot, b"Operations (Write)", make_num(io.writes.load(Ordering::Relaxed), 64));
            set_prop(snapshot, b"Bytes (Read)", make_num(io.read_bytes.load(Ordering::Relaxed), 64));
            set_prop(snapshot, b"Bytes (Write)", make_num(io.written_bytes.load(Ordering::Relaxed), 64));
            return Some(snapshot);
        }
        return props.get(key);
    }
    if n.cls == b"AppleUSBDeviceMux" {
        if key == b"IsActive" {
            *snapshot = vflag(crate::usb_mux::active());
            return Some(snapshot);
        }
        return props.get(key);
    }
    if n.cls == b"AppleBasebandPCIControl" {
        if key == b"bootstage" {
            *snapshot = make_num(u64::from(crate::baseband::bootstage()), 32);
            return Some(snapshot);
        }
        return props.get(key);
    }
    if n.cls == b"IOHIDEventDriver" {
        if let Some(m) = motion_sensor_of_node(node) {
            if key == b"ReportInterval" {
                if let Some(us) = motion_interval_of(m) {
                    *snapshot = make_num(u64::from(us), 64);
                    return Some(snapshot);
                }
                return props.get(key);
            }
            if key == b"QueueSize" && m.fast_path() {
                *snapshot = make_num(u64::from(kHidQueueSize), 32);
                return Some(snapshot);
            }
        }
        return props.get(key);
    }
    props.get(key)
}

fn properties_for<'a>(node: c_int, snapshot: &'a mut Value, sample: bool) -> &'a Value {
    let props = &g_nodes()[node as usize].props;
    if node == reg().g_car_touch {
        *snapshot = props.clone();
        car_touch::published().properties(snapshot);
        return snapshot;
    }
    if g_nodes()[node as usize].cls == b"RgfxAccelerator" {
        *snapshot = props.clone();
        let mut stats = Value::default();
        set_prop(&mut stats, b"Device Utilization %", make_num(gpu_utilization(sample), 64));
        set_prop(snapshot, b"PerformanceStatistics", stats);
        return snapshot;
    }
    if g_nodes()[node as usize].cls == b"IOBlockStorageDriver" {
        let io = io_stats();
        *snapshot = props.clone();
        let mut stats = Value::default();
        set_prop(&mut stats, b"Operations (Read)", make_num(io.reads.load(Ordering::Relaxed), 64));
        set_prop(&mut stats, b"Operations (Write)", make_num(io.writes.load(Ordering::Relaxed), 64));
        set_prop(&mut stats, b"Bytes (Read)", make_num(io.read_bytes.load(Ordering::Relaxed), 64));
        set_prop(&mut stats, b"Bytes (Write)", make_num(io.written_bytes.load(Ordering::Relaxed), 64));
        set_prop(snapshot, b"Statistics", stats);
        return snapshot;
    }
    if g_nodes()[node as usize].cls == b"AppleUSBDeviceMux" {
        *snapshot = props.clone();
        set_prop(snapshot, b"IsActive", vflag(crate::usb_mux::active()));
        return snapshot;
    }
    if node == reg().g_backlight {
        *snapshot = props.clone();
        read_backlight(snapshot);
        return snapshot;
    }
    if g_nodes()[node as usize].cls == b"AppleBasebandPCIControl" {
        *snapshot = props.clone();
        set_prop(snapshot, b"bootstage", make_num(u64::from(crate::baseband::bootstage()), 32));
        return snapshot;
    }
    let hid = g_nodes()[node as usize].cls == b"IOHIDEventDriver";
    if let Some(m) = hid.then(|| motion_sensor_of_node(node)).flatten() {
        // What iOS set is what it reads, and a reader of the latest event sizes its ring by the queue's.
        let rate = motion_interval_of(m);
        if rate.is_none() && !m.fast_path() {
            return props;
        }
        *snapshot = props.clone();
        if let Some(us) = rate {
            set_prop(snapshot, b"ReportInterval", make_num(u64::from(us), 64));
        }
        if m.fast_path() {
            set_prop(snapshot, b"QueueSize", make_num(u64::from(kHidQueueSize), 32));
        }
        return snapshot;
    }
    if node != reg().g_battery {
        return props;
    }
    *snapshot = props.clone();
    read_battery(snapshot);
    snapshot
}

fn conforms(n: &Node, cls: &[u8]) -> bool {
    n.chain.iter().any(|c| c == cls) || n.cls == cls
}

fn plane_bit(plane: &[u8]) -> c_int {
    if plane == b"IODeviceTree" {
        2
    } else {
        1
    }
}

fn children_in(i: c_int, bit: c_int) -> Vec<c_int> {
    g_nodes()[i as usize]
        .children
        .iter()
        .copied()
        .filter(|&c| {
            let n = &g_nodes()[c as usize];
            n.planes & bit != 0 && car_touch::present(n)
        })
        .collect()
}

// IORegistryEntryCreateIterator supports independent recursive (1) and
// parent (2) options. The starting entry is excluded in either direction.
fn registry_walk(nodes: &[Node], start: c_int, bit: c_int, options: u32) -> Vec<c_int> {
    let mut entries = Vec::new();
    let recursive = options & 1 != 0;
    // Each entry in this registry has one parent. Walk directly so a
    // malformed self-parent or cycle cannot keep a client in the kernel.
    if options & 2 != 0 {
        let mut current = start;
        while let Some(node) = nodes.get(current as usize) {
            let parent = node.parent;
            if parent == start
                || entries.contains(&parent)
                || !nodes.get(parent as usize).is_some_and(|p| p.planes & bit != 0)
            {
                break;
            }
            entries.push(parent);
            if !recursive {
                break;
            }
            current = parent;
        }
        return entries;
    }
    let mut queue = VecDeque::from([start]);
    while let Some(current) = queue.pop_front() {
        let Some(node) = nodes.get(current as usize) else { continue };
        for &index in &node.children {
            if nodes.get(index as usize).is_some_and(|entry| entry.planes & bit != 0 && car_touch::present(entry)) {
                entries.push(index);
                if recursive {
                    queue.push_back(index);
                }
            }
        }
    }
    entries
}

fn name_matches(n: &Node, want: &[u8]) -> bool {
    if n.name == want || (want == b"AppleBasebandPCIInterface" && n.cls == want) {
        return true;
    }
    // name@unit
    if let Some(at) = want.iter().position(|&c| c == b'@') {
        if n.name == want[..at] {
            return true;
        }
    }
    if let Some(c) = n.props.get(b"compatible") {
        let s = &c.s;
        let mut p = 0;
        while p < s.len() {
            let e = s[p..].iter().position(|&c| c == 0).map(|i| i + p).unwrap_or(s.len());
            if &s[p..e] == want {
                return true;
            }
            p = e + 1;
        }
    }
    if let Some(nm) = n.props.get(b"name") {
        let mut s: &[u8] = &nm.s;
        while s.last() == Some(&0) {
            s = &s[..s.len() - 1];
        }
        if s == want {
            return true;
        }
    }
    false
}

// "IODeviceTree:/chosen", "IOService:/D27AP/AppleMobileFileIntegrity", "IODeviceTree:chosen"
fn from_path(path: &[u8]) -> c_int {
    let mut plane: &[u8] = b"IOService";
    let mut rest: Vec<u8> = path.to_vec();
    if let Some(colon) = path.iter().position(|&c| c == b':') {
        plane = &path[..colon];
        rest = path[colon + 1..].to_vec();
    }
    if plane == b"IOPower" {
        // The power plane hangs services under IOPowerConnection objects, which are not
        // published here: resolve the last component among the services.
        let last = match rest.iter().rposition(|&c| c == b'/') {
            Some(i) => &rest[i + 1..],
            None => &rest[..],
        };
        for (k, n) in g_nodes().iter().enumerate() {
            if n.planes & 1 != 0 && (n.name == last || n.cls == last) && car_touch::present(n) {
                return k as c_int;
            }
        }
        return -1;
    }
    let bit = plane_bit(plane);
    let mut cur = if bit == 2 { reg().g_dt_root } else { 0 };
    if cur < 0 {
        return -1;
    }
    if bit == 2 && !rest.is_empty() && rest[0] != b'/' {
        // an alias: /aliases/<name> holds the path
        rest.insert(0, b'/');
    }
    let mut p = 0;
    while p < rest.len() {
        while p < rest.len() && rest[p] == b'/' {
            p += 1;
        }
        if p >= rest.len() {
            break;
        }
        let e = rest[p..].iter().position(|&c| c == b'/').map(|i| i + p);
        let comp = &rest[p..e.unwrap_or(rest.len())];
        p = e.unwrap_or(rest.len());
        let mut found: c_int = -1;
        for c in children_in(cur, bit) {
            let n = &g_nodes()[c as usize];
            if name_matches(n, comp) || n.cls == comp {
                found = c;
                break;
            }
        }
        if found < 0 {
            return -1;
        }
        cur = found;
    }
    cur
}

fn path_of(i: c_int, plane: &[u8]) -> Vec<u8> {
    let bit = plane_bit(plane);
    let mut comps: Vec<&[u8]> = Vec::new();
    let stop = if bit == 2 { reg().g_dt_root } else { 0 };
    let mut c = i;
    while c >= 0 && c != stop {
        comps.push(&g_nodes()[c as usize].name);
        c = g_nodes()[c as usize].parent;
    }
    let mut r = plane.to_vec();
    r.push(b':');
    if comps.is_empty() {
        r.push(b'/');
        return r;
    }
    for x in comps.iter().rev() {
        r.push(b'/');
        r.extend_from_slice(x);
    }
    r
}

fn prop_match(props: &Value, want: &Value) -> bool {
    want.dict.iter().all(|kv| matches!(props.get(&kv.0), Some(have) if equal(have, &kv.1)))
}

fn matches(i: c_int, m: &Value) -> bool {
    let n = &g_nodes()[i as usize];
    if !car_touch::present(n) {
        return false;
    }
    // A program kept from the GPU finds no accelerator, and Metal gives it no device.
    if n.cls == b"RgfxAccelerator" && gpu::kept_from_here() {
        return false;
    }
    if let Some(v) = m.get(b"IOProviderClass") {
        if !conforms(n, &v.s) {
            return false;
        }
    }
    if let Some(v) = m.get(b"IOClass") {
        if !conforms(n, &v.s) {
            return false;
        }
    }
    if let Some(v) = m.get(b"IONameMatch") {
        let mut any = false;
        if v.t == T::kString {
            any = name_matches(n, &v.s);
        }
        for x in &v.arr {
            any = any || name_matches(n, &x.s);
        }
        if !any {
            return false;
        }
    }
    let mut snapshot = Value::default();
    let props = properties_for(i, &mut snapshot, false);
    if let Some(v) = m.get(b"IOPropertyMatch") {
        if v.t == T::kDict && !prop_match(props, v) {
            return false;
        }
        if v.t == T::kArray {
            let mut any = false;
            for x in &v.arr {
                any = any || prop_match(props, x);
            }
            if !any {
                return false;
            }
        }
    }
    if let Some(v) = m.get(b"IOPropertyExistsMatch") {
        if v.t == T::kString && props.get(&v.s).is_none() {
            return false;
        }
    }
    if let Some(v) = m.get(b"IOPathMatch") {
        if from_path(&v.s) != i {
            return false;
        }
    }
    if let Some(v) = m.get(b"IORegistryEntryID") {
        if v.num != car_touch::registry_id(car_touch::object_data(i)) {
            return false;
        }
    }
    if let Some(v) = m.get(b"IOParentMatch") {
        if n.parent < 0 || !matches(n.parent, v) {
            return false;
        }
    }
    if let Some(v) = m.get(b"IOResourceMatch") {
        let mut res: c_int = -1;
        for (k, x) in g_nodes().iter().enumerate() {
            if x.cls == b"IOResources" {
                res = k as c_int;
            }
        }
        if res < 0 || g_nodes()[res as usize].props.get(&v.s).is_none() {
            return false;
        }
        // the resource itself is published on IOResources
    }
    // Any other key is a property the entry must have with the same value (IOBSDNameMatching
    // gives {"BSD Name": ...}, IOServiceMatching plus property keys, ...).
    const kSpecial: [&[u8]; 17] = [
        b"IOProviderClass",
        b"IOClass",
        b"IONameMatch",
        b"IOPropertyMatch",
        b"IOPropertyExistsMatch",
        b"IOPathMatch",
        b"IORegistryEntryID",
        b"IOParentMatch",
        b"IOResourceMatch",
        b"IOMatchCategory",
        b"IOProbeScore",
        b"IOKitDebug",
        b"IOUserClientClass",
        b"IOMatchedPersonality",
        b"IONameMatched",
        b"IOMatchedAtBoot",
        b"IOServiceMatchDeferred",
    ];
    for kv in &m.dict {
        if kSpecial.iter().any(|k| kv.0 == *k) {
            continue;
        }
        if kv.0 == b"IOLocationMatch" {
            return false;
        }
        let key: &[u8] = if kv.0 == b"IOBSDName" { b"BSD Name" } else { &kv.0 };
        match props.get(key) {
            Some(have) if equal(have, &kv.1) => {}
            _ => return false,
        }
    }
    true
}

fn match_all(m: &Value) -> Vec<c_int> {
    (0..g_nodes().len() as c_int).filter(|&i| matches(i, m)).collect()
}

// ---- per-process objects ----------------------------------------------------------------------

// tiann/iDroid 46290935 (#1541), kernel/object_list.h. MIG drops the IPC
// lock before dispatching. Reserve an index once and initialize just its slot.
// A growing block never moves older objects. Readers use OnceLock::get, so a
// method on one connection never takes a table lock or waits for another open.
type ObjectBlock<T> = OnceLock<Box<[OnceLock<T>]>>;

struct ObjectList<T> {
    reserved: AtomicUsize,
    blocks: [ObjectBlock<T>; usize::BITS as usize],
}

impl<T> ObjectList<T> {
    const fn new() -> Self {
        Self { reserved: AtomicUsize::new(0), blocks: [const { OnceLock::new() }; usize::BITS as usize] }
    }

    // Blocks of 16, 32, 64, ... entries.
    fn slot(i: usize) -> (usize, usize) {
        let block = (i / 16 + 1).ilog2() as usize;
        (block, i - 16 * ((1usize << block) - 1))
    }

    fn add(&self, value: T) -> usize {
        let i = self.reserved.fetch_add(1, Ordering::Relaxed);
        let (block, at) = Self::slot(i);
        let entries =
            self.blocks[block].get_or_init(|| std::iter::repeat_with(OnceLock::new).take(16 << block).collect());
        assert!(entries[at].set(value).is_ok());
        i
    }

    fn get(&self, i: usize) -> Option<&T> {
        let (block, at) = Self::slot(i);
        self.blocks.get(block)?.get()?.get(at)?.get()
    }

    fn reset_after_fork(&mut self) {
        // An interrupted block initializer has no published entries. Its
        // owner is gone. Never wait on it or reuse an already reserved slot.
        let Some(last) = self.reserved.get_mut().checked_sub(1) else { return };
        for block in &mut self.blocks[..=Self::slot(last).0] {
            if block.get().is_none() {
                *block = OnceLock::new();
            }
        }
    }

    fn entries_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.blocks
            .iter_mut()
            .filter_map(OnceLock::get_mut)
            .flat_map(|block| block.iter_mut())
            .filter_map(OnceLock::get_mut)
    }
}

struct Iterator_ {
    items: Vec<c_int>,
    pos: AtomicUsize,
    car_data: Option<u64>,
    live: bool,
}

impl Iterator_ {
    fn new(items: Vec<c_int>, live: bool) -> Self {
        let car = reg().g_car_touch;
        let car_data = (car >= 0 && items.contains(&car)).then(|| car_touch::object_data(car));
        Self { items, pos: AtomicUsize::new(0), car_data, live }
    }

    fn next(&self) -> Option<c_int> {
        self.items.get(self.pos.fetch_add(1, Ordering::Relaxed)).copied()
    }

    fn next_data(&self) -> Option<u64> {
        let i = self.next()?;
        Some(self.car_data.filter(|&data| data as c_int == i).unwrap_or(i as u64))
    }
}

struct Connection {
    node: c_int,
    type_: u32,
    baseband_handle: AtomicU64, // AppleBaseband* user-client handle (0 for non-baseband)
    codec_handle: AtomicU64,    // AppleVideoToolboxParavirtualizationUserClient handle
    state: Mutex<ConnectionState>,
}

#[derive(Default)]
struct ConnectionState {
    home_button: bool,
    car: car_touch::Producer,
    report_queue: u64,
    fast_path: u64, // a FastPath client's mapping: u32 size, then the latest event
    frame_info: Option<Arc<FrameInfoClient>>,
    notify: [u32; kIOMFBNotifyTypes], // io_connect_set_notification_port's ports by type (IOMobileFramebuffer)
    awdl: Option<Arc<awdl::Client>>,
    time_sync: Option<Box<time_sync::Daemon>>,
}

impl Connection {
    fn new(node: c_int, type_: u32) -> Self {
        Self {
            node,
            type_,
            baseband_handle: AtomicU64::new(0),
            codec_handle: AtomicU64::new(0),
            state: Mutex::default(),
        }
    }

    fn gpu_bundle(&self) -> bool {
        self.type_ == gpu::kBundleClient && conforms(&g_nodes()[self.node as usize], gpu::kServiceClass.to_bytes())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, ConnectionState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reset_after_fork(&mut self) {
        // A parent worker may have held this private mutex and the client's
        // Arc at fork. Detach the child descriptors and forget that copy.
        let mut state = std::mem::take(self.state.get_mut().unwrap_or_else(|e| e.into_inner()));
        state.car = car_touch::Producer::default();
        state.time_sync = None;
        if let Some(client) = state.awdl.take() {
            client.detach_after_fork();
            core::mem::forget(client);
        }
        self.state = Mutex::new(state);
    }
}

static g_iters: Global<ObjectList<Iterator_>> = Global::new(ObjectList::new());
static g_conns: Global<ObjectList<Connection>> = Global::new(ObjectList::new());
fn iters() -> &'static ObjectList<Iterator_> {
    // SAFETY: exclusive reset only in a single-threaded child or a serialized test.
    unsafe { &*g_iters.get() }
}
fn conns() -> &'static ObjectList<Connection> {
    // SAFETY: exclusive reset only in a single-threaded child or a serialized test.
    unsafe { &*g_conns.get() }
}

// The client of IOHIDLib's FastPath (locationd's device motion): reads the latest event
// through a mapping of its own instead of the queue.
const kHidFastPathClientType: u32 = 2;
const kFastPathBytes: u64 = 0x10000;

fn release_fast_path(c: &mut ConnectionState) {
    if c.fast_path != 0 {
        vm::deallocate(std::mem::take(&mut c.fast_path), kFastPathBytes);
    }
}

fn object_port(node: c_int) -> u32 {
    if node < 0 {
        return 0;
    }
    ipc::kobject_port(Kobj::kIoObject, car_touch::object_data(node))
}

fn iterator_port(items: Vec<c_int>) -> u32 {
    let index = iters().add(Iterator_::new(items, false));
    ipc::kobject_port(Kobj::kIoIterator, index as u64)
}

fn connection_port(c: Connection) -> u32 {
    ipc::kobject_port(Kobj::kIoConnect, conns().add(c) as u64)
}

// ---- request reading ----------------------------------------------------------------------

struct Reader {
    p_: *const u8,
    end_: *const u8,
}

impl Reader {
    fn new(rq: &Request) -> Self {
        // SAFETY: data and data_size describe the request's inline bytes.
        Reader { p_: rq.data, end_: unsafe { rq.data.add(rq.data_size as usize) } }
    }
    fn left(&self) -> usize {
        (self.end_ as usize).saturating_sub(self.p_ as usize)
    }
    fn u32(&mut self) -> u32 {
        // SAFETY: as the C++, the routine's fixed layout says these bytes are there.
        let v = unsafe { core::ptr::read_unaligned(self.p_ as *const u32) };
        self.p_ = self.p_.wrapping_add(4);
        v
    }
    fn u64(&mut self) -> u64 {
        // SAFETY: as u32.
        let v = unsafe { core::ptr::read_unaligned(self.p_ as *const u64) };
        self.p_ = self.p_.wrapping_add(8);
        v
    }
    fn cstr(&mut self) -> Vec<u8> {
        // c_string[*:N]: offset, count, bytes (count includes the NUL)
        self.u32();
        let n = self.u32();
        // SAFETY: as u32.
        let mut s = unsafe { core::slice::from_raw_parts(self.p_, n as usize) }.to_vec();
        self.p_ = self.p_.wrapping_add(((n + 3) & !3u32) as usize);
        while s.last() == Some(&0) {
            s.pop();
        }
        s
    }
    fn inband(&mut self) -> Vec<u8> {
        let n = self.u32();
        // SAFETY: as u32.
        let s = unsafe { core::slice::from_raw_parts(self.p_, n as usize) }.to_vec();
        self.p_ = self.p_.wrapping_add(((n + 3) & !3u32) as usize);
        s
    }
    fn scalars(&mut self) -> Vec<u64> {
        let n = self.u32();
        let mut v = vec![0u64; n as usize];
        if n != 0 {
            // SAFETY: as u32.
            unsafe { core::ptr::copy_nonoverlapping(self.p_, v.as_mut_ptr() as *mut u8, n as usize * 8) };
        }
        self.p_ = self.p_.wrapping_add(n as usize * 8);
        v
    }

    fn interest(&mut self, type_: &mut Vec<u8>, refs: &mut [u64; 8], wide: bool) -> bool {
        if self.left() < 8 {
            return false;
        }
        let offset = self.u32();
        let size = self.u32();
        let padded = (size as u64 + 3) & !3u64;
        // SAFETY: p_[size - 1] is checked inside the bounds first.
        if offset != 0
            || size == 0
            || padded + 4 > self.left() as u64
            || unsafe { *self.p_.add(size as usize - 1) } != 0
        {
            return false;
        }
        // SAFETY: inside the bounds checked above.
        *type_ = unsafe { core::slice::from_raw_parts(self.p_, size as usize - 1) }.to_vec();
        self.p_ = self.p_.wrapping_add(padded as usize);
        self.references(refs, wide)
    }

    fn references(&mut self, refs: &mut [u64; 8], wide: bool) -> bool {
        if self.left() < 4 {
            return false;
        }
        let count = self.u32();
        let width: usize = if wide { 8 } else { 4 };
        if count as usize > refs.len() || self.left() < count as usize * width {
            return false;
        }
        for r in refs.iter_mut().take(count as usize) {
            *r = if wide { self.u64() } else { self.u32() as u64 };
        }
        true
    }
}

fn parse_matching(s: &[u8], m: &mut Value) -> bool {
    if !s.is_empty() && (s[0] == 0xd3 || s[0] == 0xd4) {
        return BinParser::new(s).parse(m);
    }
    XmlParser::new(s).parse(m)
}

fn describe(m: &Value) -> Vec<u8> {
    let mut x = Vec::new();
    xml(&mut x, m);
    if x.len() > 300 {
        x.truncate(300);
        x.extend_from_slice(b"...");
    }
    x
}

// Property bytes as io_registry_entry_get_property_bytes returns them.
fn prop_bytes(v: &Value, out: &mut Vec<u8>) -> bool {
    match v.t {
        T::kData => {
            *out = v.s.clone();
            true
        }
        T::kString => {
            *out = v.s.clone();
            out.push(0);
            true
        }
        T::kNumber => {
            *out = v.num.to_le_bytes()[..if v.bits <= 32 { 4 } else { 8 }].to_vec();
            true
        }
        // OSBoolean's bytes: "Yes" or "No" with the NUL, as XNU makes them.
        T::kBool => {
            *out = if v.b { b"Yes\0".to_vec() } else { b"No\0".to_vec() };
            true
        }
        _ => false,
    }
}

thread_local! {
    // The MIG descriptor outlives ReplySpec. kernel_send copies the bytes on this
    // thread before the next request, while other threads can serve their own.
    static PROPERTY_REPLY: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

const kMaxRetainedPropertyReply: usize = 256 * 1024;

/// Releases oversized thread-local IOKit property reply buffers (> 256 KiB) after
/// `kernel_send` has finished copying out the OOL bytes.
pub(crate) fn reclaim_oversized_property_reply() {
    PROPERTY_REPLY.with_borrow_mut(|storage| {
        if storage.capacity() > kMaxRetainedPropertyReply {
            *storage = Vec::new();
        } else {
            storage.clear();
        }
    });
}

fn ool_reply(out: &mut ReplySpec, bytes: Vec<u8>) {
    PROPERTY_REPLY.with_borrow_mut(|storage| {
        *storage = bytes;
        out.has_ool = true;
        out.ool = storage.as_ptr().cast();
        out.ool_len = storage.len() as u32;
    });
}

// The display. A swap makes a surface the front buffer: the framebuffer holds it (it
// stays mapped) until another takes its place, and the panel link reads it when it has
// something to send, as a panel scans out the buffer it is given: not once per swap
// (backboardd swaps sixty times a second, mostly the same picture).
struct FrontBuffer {
    id: u32,
    picture: hostlink::Picture,
}
// its fields under the lock
static g_front: Mutex<FrontBuffer> = Mutex::new(FrontBuffer {
    id: 0,
    picture: hostlink::Picture { pixels: core::ptr::null(), width: 0, height: 0, bytes_per_row: 0, rgba16f: false },
});
// SAFETY: the picture's pointer is to a surface mapping the framebuffer holds; the C++ shares it the same way.
unsafe impl Send for FrontBuffer {}

fn front() -> std::sync::MutexGuard<'static, FrontBuffer> {
    g_front.lock().unwrap_or_else(|e| e.into_inner())
}

thread_local! {
    // The surface a thread of the link reads: held for the read, so its pages stay.
    static t_front_read: Cell<u32> = const { Cell::new(0) };
}

// The link's read of the front buffer. It holds the surface, not the front buffer's lock:
// making the pixels current may wait for the GPU, whose work on the surface may wait for a
// swap to be shown, and showing one takes the lock. (So a swap may come meanwhile, and what
// is read is then a later picture of that surface: one that was or will be on the screen.)
fn front_lock(out: &mut hostlink::Picture) -> bool {
    let id;
    {
        let f = front();
        id = f.id;
        let mut lay = iosurface::Props::default();
        let mut base: *mut c_void = core::ptr::null_mut();
        if id == 0 || !iosurface::hold(id, &mut lay, &mut base) {
            return false;
        }
        *out = f.picture;
    }
    t_front_read.with(|t| t.set(id));
    // (Where the GPU works on the surface in place, its pixels are made current first.)
    if !iosurface::cpu_reads(id) {
        front_unlock();
        return false;
    }
    true
}
fn front_unlock() {
    let id = t_front_read.with(|t| t.replace(0));
    if id != 0 {
        iosurface::unhold(id);
    }
}

// Whether the last swap went to the screen as the GPU's own picture (the host's display link),
// so the panel link has nothing to read of it.
static g_front_on_host: AtomicBool = AtomicBool::new(false);

struct SwapSurface {
    transfer: u32,
    id: u32,
    layout: iosurface::Props,
    base: usize,
}

impl SwapSurface {
    fn hold(id: u32) -> Option<Self> {
        let mut layout = iosurface::Props::default();
        let mut base = core::ptr::null_mut();
        let mut transfer = 0;
        (id != 0 && iosurface::hold_swap(id, &mut layout, &mut base, &mut transfer)).then(|| Self {
            transfer,
            id,
            layout,
            base: base as usize,
        })
    }
}

impl Drop for SwapSurface {
    fn drop(&mut self) {
        if self.id != 0 {
            iosurface::unhold(self.id);
        }
    }
}

fn cpu_picture(surface: &SwapSurface) -> Option<hostlink::Picture> {
    let lay = &surface.layout;
    let bpp = match (lay.pixel_format, lay.bytes_per_element) {
        (0x42475241, 4) => 4, // BGRA
        (0x52476841, 8) => 8, // RGhA
        _ => return None,
    };
    let (w, h) = (lay.width, lay.height);
    if !(1..=8192).contains(&w)
        || !(1..=8192).contains(&h)
        || lay.plane_count != 0
        || lay.offset != 0
        || lay.element_width != 1
        || lay.element_height != 1
        || lay.bytes_per_row < w * bpp
    {
        return None;
    }
    let bytes = (h - 1).checked_mul(lay.bytes_per_row)?.checked_add(w * bpp)?;
    (bytes <= lay.alloc_size).then_some(hostlink::Picture {
        pixels: surface.base as *const u8,
        width: w as u32,
        height: h as u32,
        bytes_per_row: lay.bytes_per_row,
        rgba16f: bpp == 8,
    })
}

#[derive(Clone, Copy, Default)]
struct SwapResult {
    present_ns: u64,
    gpu_attempted: bool,
    on_host: bool,
    copied: bool,
    has_cpu_front: bool,
    not_rendered: bool, // the frame's event did not come: nothing of it was shown
}

fn present(swap: &mut Swap, by_host: bool) -> SwapResult {
    let Some(surface) = swap.surface.as_mut() else { return SwapResult::default() };
    if surface.layout.offset != 0 {
        return SwapResult::default();
    }
    let mut result = SwapResult { gpu_attempted: by_host, ..Default::default() };
    if by_host {
        let hz = hostlink::g_refresh_hz.load(Ordering::Relaxed);
        let period_ns = frame_hint_period_ns(brightness::display_power_mode(), hz);
        let start = frames_now_ns();
        let copied = Some(&mut result.copied);
        let render = swap.render.take().map(|e| (e.name, e.value, kSwapWaitMs));
        let shown = gpu::present_frame(surface.id, copied, swap.queued_ns, period_ns, surface.transfer, render);
        result.on_host = shown == gpu::Present::Shown;
        result.not_rendered = shown == gpu::Present::NotRendered;
        result.present_ns = frames_now_ns().saturating_sub(start);
        if result.not_rendered {
            return result;
        }
    }
    if result.on_host && !result.copied {
        // Reims showed this surface without a copy notice. Keep the swap's hold instead
        // of exposing the surface to the CPU reader while the GPU may still be reading it.
        g_front_on_host.store(true, Ordering::SeqCst);
        return result;
    }
    if let Some(picture) = cpu_picture(surface) {
        let mut f = front();
        if f.id != surface.id {
            let old = f.id;
            f.id = std::mem::take(&mut surface.id); // transfer the queued swap's hold to the CPU front
            f.picture = picture;
            drop(f);
            if old != 0 {
                iosurface::unhold(old);
            }
        } else {
            drop(f);
        }
        hostlink::set_scanout(front_lock, front_unlock);
        result.has_cpu_front = true;
        if !result.on_host {
            hostlink::changed(false);
        }
    }
    if result.on_host || result.has_cpu_front {
        g_front_on_host.store(result.on_host, Ordering::SeqCst);
    }
    result
}

// A swap names, for each layer, a shared event to wait on and one to signal: the GPU's work
// on the layer's surface gives the first its value once the picture is in it, and the
// display gives the second its value once the surface is off the glass, which is what the
// compositor's next frame into that surface waits for (QuartzCore's CA::shared_event_submit
// and IOMobileFramebuffer.framework's kern_SwapSetEventWait and kern_SwapSetEventSignal;
// measured: its third frame waits for the first surface's event to reach the value its
// first swap named). A phone's framebuffer driver does both in the kernel. Here a thread of
// the process that swaps does, in the swaps' order, so SwapEnd returns at once as the
// driver's does; the events are the GPU's (kernel/gpu.h), a port of theirs a kernel object.
#[derive(Clone, Copy, Default)]
struct SwapEvent {
    name: u64, // the event's port's
    value: u64,
}
#[derive(Default)]
struct Swap {
    frame_info: Weak<FrameInfoClient>,
    id: u32,
    surface: Option<SwapSurface>,
    waits: Vec<SwapEvent>,
    render: Option<SwapEvent>, // the wait the host does with the present
    signals: Vec<SwapEvent>,
    unresolved_waits: u32,
    unresolved_signals: u32,
    // Slots whose word is no port name of the caller's (24B156 keeps {1, surface id} at 0x2bc/0x78, not a
    // release port): skipped, neither waited for nor signalled, and not counted unresolved.
    not_ports: u32,
    queued_ns: u64, // when SwapEnd gave it, CLOCK_MONOTONIC: the host times the frame from it
    blank: bool,    // no swap: the panel is turned off, and shows no surface
}
impl Swap {
    /// `resolve(port, is_signal, value)` names the event a port of the record stands for (0: none,
    /// [`kSwapNotAPort`]: the word is no port name at all, so the slot is skipped).
    fn read(record: &[u8], mut resolve: impl FnMut(u32, bool, u64) -> u64) -> (Self, [u32; 4]) {
        let word = |off| u32::from_le_bytes(record[off..off + 4].try_into().unwrap());
        // IOMobileFramebuffer passes the size of its swap state to selector 5.
        // The 0x830-byte ABI expands the event-value area before the swap ID.
        // Both the layer list and port tables move by 64 bytes, while the
        // first five wait and signal values retain their original positions.
        let extra = if record.len() == 0x830 { 0x40 } else { 0 };
        let mut swap = Self { id: word(0x98 + extra), ..Default::default() };
        let layers = std::array::from_fn(|i| word(0x9c + extra + 4 * i));
        let mut not_ports = 0u32;
        if record.len() >= 0x2d0 {
            for slot in 0..5 {
                for (port_at, value_at, signal, events, unresolved) in [
                    (0x2a8, 0x50, false, &mut swap.waits, &mut swap.unresolved_waits),
                    (0x2bc, 0x78, true, &mut swap.signals, &mut swap.unresolved_signals),
                ] {
                    let port = word(port_at + extra + 4 * slot);
                    if port != 0 {
                        let off = value_at + 8 * slot;
                        let value = u64::from_le_bytes(record[off..off + 8].try_into().unwrap());
                        let name = resolve(port, signal, value);
                        if name == kSwapNotAPort {
                            not_ports += 1;
                        } else if name == 0 {
                            *unresolved += 1;
                        } else {
                            events.push(SwapEvent { name, value });
                        }
                    }
                }
            }
        }
        swap.not_ports = not_ports;
        (swap, layers)
    }

    /// How many of the waits are to be done before the present. The last one goes with it where the host shows the
    /// surface and `queued` says so.
    fn waits_here(&mut self, queued: bool) -> usize {
        let shown = self.surface.as_ref().is_some_and(|s| s.layout.offset == 0);
        self.render = if queued && shown { self.waits.last().copied() } else { None };
        self.waits.len() - usize::from(self.render.is_some())
    }

    fn ready_to_wait(&self) -> bool {
        self.unresolved_waits == 0
    }

    fn needs_worker(&self, gpu_available: bool) -> bool {
        !self.waits.is_empty() || !self.signals.is_empty() || (gpu_available && self.surface.is_some())
    }
}

#[derive(Default, Clone, Copy)]
struct SwapNote {
    coalesced: u64,
    paced: u64,
    timeouts: u64,
    queue_max_ns: u64,
    present_max_ns: u64,
    arrival_ns: u64,
    longest_ns: u64,
    late: u64,
    parsed: u64,
    last_ns: u64,
    attempts: u64,
    ok: u64,
    failed: u64,
    idfb: u64,
}

// Each swap is counted at dispatch. Outcomes are counted when the worker finishes or the swap is skipped.
static g_swap_parsed: AtomicU64 = AtomicU64::new(0);

fn swap_note(swap: &Swap, surface_id: u32, layout: iosurface::Props, result: SwapResult) {
    let mut hold = swaps_lock();
    if hold.pace && result.gpu_attempted {
        hold.last_present_ns = if result.on_host && panel_is_on() { result.present_ns } else { 0 };
    }
    let n = &mut hold.note;
    n.attempts += u64::from(result.gpu_attempted);
    n.present_max_ns = n.present_max_ns.max(result.present_ns);
    n.ok += u64::from(result.on_host);
    n.failed += u64::from(result.gpu_attempted && !result.on_host);
    n.idfb += u64::from(result.has_cpu_front && !result.on_host);
    let parsed = g_swap_parsed.load(Ordering::Relaxed);
    if n.parsed != 0 && swap.queued_ns.saturating_sub(n.last_ns) < 1_000_000_000 {
        return;
    }
    n.last_ns = swap.queued_ns;
    n.parsed = parsed;
    let n = *n;
    hold.note.longest_ns = 0;
    hold.note.late = 0;
    hold.note.coalesced = 0;
    hold.note.paced = 0;
    hold.note.timeouts = 0;
    hold.note.queue_max_ns = 0;
    hold.note.present_max_ns = 0;
    drop(hold);
    let fourcc = layout.pixel_format.to_be_bytes().map(|c| if c.is_ascii_graphic() { c } else { b'.' });
    logf!(
        "framebuffer: swaps parsed %llu, swap %u surface %u fourcc %.4s (0x%08x) plane_count %u, waits %u+%u unresolved, signals %u+%u unresolved, %u not ports, GPU presents %llu attempted %llu ok %llu failed, IDFB %llu publications, %llu coalesced, queue %llu max-us, present %llu max-us, SwapBegin %llu paced %llu timed out, SwapEnd %llu >12.5ms, %llu max-us",
        parsed as c_ulonglong,
        swap.id,
        surface_id,
        fourcc.as_ptr() as *const c_char,
        layout.pixel_format,
        layout.plane_count,
        swap.waits.len() as c_uint,
        swap.unresolved_waits,
        swap.signals.len() as c_uint,
        swap.unresolved_signals,
        swap.not_ports,
        n.attempts as c_ulonglong,
        n.ok as c_ulonglong,
        n.failed as c_ulonglong,
        n.idfb as c_ulonglong,
        n.coalesced as c_ulonglong,
        (n.queue_max_ns / 1000) as c_ulonglong,
        (n.present_max_ns / 1000) as c_ulonglong,
        n.paced as c_ulonglong,
        n.timeouts as c_ulonglong,
        n.late as c_ulonglong,
        (n.longest_ns / 1000) as c_ulonglong
    );
}

fn show_swap(swap: &mut Swap, by_host: bool, ready: bool) -> SwapResult {
    let (id, layout) = swap.surface.as_ref().map(|s| (s.id, s.layout)).unwrap_or_default();
    let result = if ready { present(swap, by_host) } else { SwapResult::default() };
    if result.on_host || result.has_cpu_front {
        if let Some(client) = swap.frame_info.upgrade() {
            client.presented(swap.id);
        }
    }
    swap_note(swap, id, layout, result);
    result
}

// How long a swap waits for its acquire event before skipping the picture.
const kSwapWaitMs: u32 = 1000;

#[derive(Default)]
struct Swaps {
    g_swaps: VecDeque<Swap>,
    note: SwapNote,
    g_swaps_pid: c_int, // the process whose thread shows them
    pace: bool,
    last_present_ns: u64,
    producers: usize,
}
/// g_swaps_lock (with what it guards) and g_swaps_changed, which a fork's child constructs again.
static g_swaps_lock: Global<Mutex<Swaps>> = Global::new(Mutex::new(Swaps {
    g_swaps: VecDeque::new(),
    note: SwapNote {
        coalesced: 0,
        paced: 0,
        timeouts: 0,
        queue_max_ns: 0,
        present_max_ns: 0,
        arrival_ns: 0,
        longest_ns: 0,
        late: 0,
        parsed: 0,
        last_ns: 0,
        attempts: 0,
        ok: 0,
        failed: 0,
        idfb: 0,
    },
    g_swaps_pid: 0,
    pace: false,
    last_present_ns: 0,
    producers: 0,
}));
static g_swaps_changed: Global<Condvar> = Global::new(Condvar::new());
// Separate from the worker's notify_one: a producer must never consume the worker's wake.
static g_swap_taken: Global<Condvar> = Global::new(Condvar::new());

fn swaps_lock() -> std::sync::MutexGuard<'static, Swaps> {
    // SAFETY: replaced only in reset_after_fork, in a child with one thread.
    unsafe { &*g_swaps_lock.get() }.lock().unwrap_or_else(|e| e.into_inner())
}
fn swaps_changed() -> &'static Condvar {
    // SAFETY: as swaps_lock.
    unsafe { &*g_swaps_changed.get() }
}
fn swap_taken() -> &'static Condvar {
    // SAFETY: as swaps_lock.
    unsafe { &*g_swap_taken.get() }
}

impl Swaps {
    // BackBoard's 24B156 display swaps can have no retire fence at all. Once one is being
    // presented and another is pending, drawing more just builds a GPU backlog: coalescing
    // removes the stale presents, but cannot take their rendering off the GPU's queue.
    fn waiting_for_worker(&self) -> bool {
        self.pace
            && !self.g_swaps.is_empty()
            && self.g_swaps.iter().all(|swap| {
                !swap.blank
                    && swap.surface.is_some()
                    && swap.waits.is_empty()
                    && swap.signals.is_empty()
                    && swap.unresolved_waits == 0
                    && swap.unresolved_signals == 0
            })
    }

    fn producer_wait(&self, hz: i32) -> std::time::Duration {
        // Once the GPU takes longer than two vblanks, letting even one more
        // render in on every timeout overwrites alternating scanout sources.
        // A hot S24 can take over 100 ms just to render one frame. Admitting
        // frames faster than that leaves more GPU work in front of the next
        // present even though coalescing removes the stale swaps. Allow for
        // two alternating surfaces and the present. This is a watchdog only:
        // dequeue wakes us immediately, even after a long stall.
        let normal = 2 * refresh_period_ns(hz);
        let recovery = if self.g_swaps.len() > 1 {
            250_000_000
        } else if self.last_present_ns > normal {
            self.last_present_ns.saturating_mul(3).clamp(100_000_000, 250_000_000)
        } else {
            0
        };
        std::time::Duration::from_nanos(normal.max(recovery))
    }
}

// Wait before starting the next frame, never while submitting an event the worker may
// need. Dequeue frees the slot before present starts. Bound the wait even on a stuck GPU.
fn pace_swap_begin(mut hold: std::sync::MutexGuard<'_, Swaps>, taken: &Condvar, hz: i32, powered: impl Fn() -> bool) {
    if !hold.waiting_for_worker() || !powered() || hz <= 0 {
        return;
    }
    let budget = hold.producer_wait(hz);
    hold.producers += 1;
    let (mut hold, result) = taken
        .wait_timeout_while(hold, budget, |s| s.waiting_for_worker() && powered())
        .unwrap_or_else(|e| e.into_inner());
    hold.producers -= 1;
    hold.note.paced += 1;
    hold.note.timeouts += u64::from(result.timed_out());
}

fn getpid() -> c_int {
    // SAFETY: no precondition.
    unsafe { libc::getpid() }
}

fn frames_now_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1000000000u64 + ts.tv_nsec as u64
}
fn frames_now_ms() -> u64 {
    frames_now_ns() / 1000000
}

struct FramesNote {
    since: u64,
    shown: u64,
    queued: u64,
    waited: u64,
    longest: u64,
    last_queued: u64,
    last_shown: u64,
    // Each swap of the second as "a+b": the milliseconds from the swap before's SwapEnd to its
    // own, and from its own SwapEnd until it was shown; '<' before one given before the swap
    // before it was shown (the compositor a frame ahead of the display).
    each: [u8; 900],
    each_len: usize,
}
static g_frames_note: Global<FramesNote> = Global::new(FramesNote {
    since: 0,
    shown: 0,
    queued: 0,
    waited: 0,
    longest: 0,
    last_queued: 0,
    last_shown: 0,
    each: [0; 900],
    each_len: 0,
});

// --log frames: once a second while swaps come, how many were shown, and how long they stood
// behind the swaps before them and then waited for their pictures (mean and longest).
fn frames_note(taken_ms: u64, queued_ms: u64) {
    // SAFETY: the C++'s function statics: only the thread that shows the swaps calls this.
    let s = unsafe { &mut *g_frames_note.get() };
    let now = frames_now_ms();
    if s.since == 0 {
        s.since = now;
    }
    s.shown += 1;
    s.queued = s.queued.wrapping_add(taken_ms.wrapping_sub(queued_ms));
    s.waited += now - taken_ms;
    if now - taken_ms > s.longest {
        s.longest = now - taken_ms;
    }
    if s.each_len < 880 {
        let cap = s.each.len() - s.each_len;
        // SAFETY: snprintf into the rest of `each`.
        let n = unsafe {
            libc::snprintf(
                s.each.as_mut_ptr().add(s.each_len).cast(),
                cap,
                c" %s%llu+%llu".as_ptr(),
                if queued_ms < s.last_shown { c"<".as_ptr() } else { c"".as_ptr() },
                (if s.last_queued != 0 { queued_ms.wrapping_sub(s.last_queued) } else { 0 }) as c_ulonglong,
                now.wrapping_sub(queued_ms) as c_ulonglong,
            )
        };
        s.each_len += (n.max(0) as usize).min(cap - 1);
    }
    s.last_queued = queued_ms;
    s.last_shown = now;
    if now - s.since < 1000 {
        return;
    }
    logf!(
        "frames: %llu swaps in %llu ms; behind others %llu ms, for the picture %llu ms each (longest %llu);%s",
        s.shown as c_ulonglong,
        (now - s.since) as c_ulonglong,
        (s.queued / s.shown) as c_ulonglong,
        (s.waited / s.shown) as c_ulonglong,
        s.longest as c_ulonglong,
        s.each.as_ptr() as *const c_char
    );
    s.each_len = 0;
    s.each[0] = 0;
    s.since = now;
    s.shown = 0;
    s.queued = 0;
    s.waited = 0;
    s.longest = 0;
}

/// Mailbox-coalesce queued non-blank swaps so a temporary GPU stall (e.g. heavy wallpaper or
/// Liquid Glass pass) never leaves `show_swaps` draining dozens of stale frames sequentially.
/// Move stale swaps out whole so releasing surface holds cannot block the queue lock.
/// The caller retains their retire events until the newest swap is ready.
fn pop_coalesced_swap(queue: &mut VecDeque<Swap>, superseded: &mut Vec<Swap>) -> Option<Swap> {
    let mut swap = queue.pop_front()?;
    if !swap.blank {
        while queue.front().is_some_and(|next| !next.blank) {
            superseded.push(swap);
            swap = queue.pop_front().unwrap();
        }
    }
    Some(swap)
}

// One worker checks emptiness under the same lock before sleeping. A nonempty
// queue already has a wake pending or a worker on its way back from present.
fn enqueue_swap(mut hold: std::sync::MutexGuard<'_, Swaps>, swap: Swap) {
    let wake = hold.g_swaps.is_empty();
    hold.g_swaps.push_back(swap);
    if hold.producers != 0 && !hold.waiting_for_worker() {
        swap_taken().notify_all();
    }
    drop(hold);
    if wake {
        swaps_changed().notify_one();
    }
}

/// Drop any stale queued swaps ahead of a display-off blank so `show_swaps` blanks immediately
/// without flashing pre-lock frames after `RequestPowerChange(0)`. Preserves all retire signals.
fn enqueue_blank_swap(queue: &mut VecDeque<Swap>) {
    let mut dropped_signals = Vec::new();
    for mut old in queue.drain(..) {
        dropped_signals.extend(old.signals.drain(..));
    }
    queue.push_back(Swap { blank: true, signals: dropped_signals, ..Default::default() });
}

extern "C" fn show_swaps(_: *mut c_void) -> *mut c_void {
    // SwapEnd starts this worker once per process. Publish readiness outside the frame loop.
    if program_name() == b"backboardd\0" {
        crate::proc::backboard_swaps_started();
    }
    boost_interactive_thread();
    let mut shown: Vec<SwapEvent> = Vec::new(); // the signals of the swap on the glass
    let mut settle = false;
    let mut shown_surface = None; // the GPU can keep the source when it gives no copy notice
    let mut superseded = Vec::new();
    loop {
        let (mut swap, taken_ns) = {
            let mut hold = swaps_lock();
            while hold.g_swaps.is_empty() {
                if !settle {
                    hold = swaps_changed().wait(hold).unwrap_or_else(|e| e.into_inner());
                } else {
                    let (h, r) = swaps_changed()
                        .wait_timeout(hold, std::time::Duration::from_millis(100))
                        .unwrap_or_else(|e| e.into_inner());
                    hold = h;
                    if r.timed_out() {
                        // The last swap's picture is whole by now, where its event came before its copy.
                        // (And one the GPU's host shows itself is read once it stands still, by a client
                        // of the panel link that takes those: a tool's screenshot.)
                        settle = false;
                        drop(hold);
                        hostlink::changed(g_front_on_host.load(Ordering::SeqCst));
                        hold = swaps_lock();
                    }
                }
            }
            let swap = pop_coalesced_swap(&mut hold.g_swaps, &mut superseded).unwrap();
            if hold.producers != 0 {
                swap_taken().notify_all();
            }
            let taken_ns = frames_now_ns();
            if !swap.blank {
                hold.note.coalesced += superseded.len() as u64;
                hold.note.queue_max_ns = hold.note.queue_max_ns.max(taken_ns.saturating_sub(swap.queued_ns));
            }
            (swap, taken_ns)
        };
        if swap.blank {
            // The GPU's host shows the surface no longer, so the compositor may let go of it.
            if (shown_surface.is_some() || g_front_on_host.load(Ordering::SeqCst))
                && gpu::present_surface(0, None, 0, 0)
            {
                g_front_on_host.store(false, Ordering::SeqCst);
                shown_surface = None;
                for e in shown.drain(..) {
                    swap_event_signal(&e);
                }
            }
            // Retire any swaps dropped on display power-off so the compositor never stalls.
            for e in swap.signals.drain(..) {
                swap_event_signal(&e);
            }
            settle = false;
            continue;
        }
        for old in &mut superseded {
            old.surface = None;
        }
        let by_host = gpu::present();
        let here = swap.waits_here(by_host && crate::features::on(crate::features::Feature::QueuedPresent));
        let ready = swap.waits[..here].iter().all(|e| gpu::event_wait(e.name, e.value, kSwapWaitMs));
        let result = show_swap(&mut swap, by_host, ready);
        let ready = ready && !result.not_rendered;
        // Superseded swaps were submitted before `swap`; once `swap` has completed (or timed out),
        // release their retire events so the compositor can reuse their surfaces immediately.
        for old in superseded.drain(..) {
            for e in &old.signals {
                swap_event_signal(e);
            }
        }
        if !ready {
            continue;
        }
        if !result.on_host && !result.has_cpu_front {
            // A skipped layer or a refused GPU-only surface did not replace the front.
            for e in &swap.signals {
                swap_event_signal(e);
            }
            continue;
        }
        if log_on(Log::kFrames) {
            frames_note(taken_ns / 1000000, swap.queued_ns / 1000000);
        }
        if !result.on_host && shown_surface.is_some() && !gpu::present_surface(0, None, 0, 0) {
            continue; // Keep the previous GPU source and its retire events until blank or replacement.
        }
        shown_surface = if result.on_host && !result.copied { swap.surface.take() } else { None };
        // The surfaces of the swap before are off the glass.
        for e in &shown {
            swap_event_signal(e);
        }
        shown = swap.signals;
        // And this swap's own, where the screen shows a copy of it the host's display made: a
        // phone's panel scans the surface out until the next swap, this one does not. The
        // compositor has two surfaces, and draws its next frame into the one the swap before
        // showed; freed only as this swap is shown, that frame could not start on the GPU until
        // this one's picture was whole, and the GPU stood idle between frames. Freed here, the
        // next frame is on the GPU's queue behind this one's.
        if result.copied {
            for e in &shown {
                swap_event_signal(e);
            }
            shown.clear();
        }
        settle = result.has_cpu_front;
    }
}

// The panel is turned off: drop any queued pre-lock frames and blank immediately.
fn swaps_blank() {
    let mut hold = swaps_lock();
    if hold.g_swaps_pid != getpid() {
        return; // no swap of this process went to the GPU's host
    }
    let wake = hold.g_swaps.is_empty();
    hold.last_present_ns = 0;
    enqueue_blank_swap(&mut hold.g_swaps);
    if hold.producers != 0 {
        swap_taken().notify_all();
    }
    drop(hold);
    if wake {
        swaps_changed().notify_one();
    }
}

// A swap's release ("signal") event that is a Mach semaphore of the caller's, not a GPU shared
// event: its name in the caller's space under this tag (bit 63 is gpu::kEventPortTag, stripped
// from GPU names, and the host's names stay far below bit 62).
const kSwapSemaphoreTag: u64 = 1u64 << 62;

// What `swap_event_name` answers for a slot word that is no port name in the caller's space at all
// (Boot #17: the release slot at 0x2bc held 0x1 with {1, surface id} at 0x78 on every 24B156 swap):
// the slot is skipped, not counted "unresolved", and said once per process.
const kSwapNotAPort: u64 = u64::MAX;

/// An `IKERNEL_*` switch: on unless the variable is exactly "0".
fn env_switch_on(v: Option<&std::ffi::OsStr>) -> bool {
    !matches!(v, Some(v) if v == "0")
}

fn cached_env_switch(cell: &AtomicU32, var: &str) -> bool {
    // 0 not read yet, 1 on, 2 off. Read once (before the first fork, or again in a child: the same env).
    match cell.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let on = env_switch_on(std::env::var_os(var).as_deref());
            cell.store(if on { 1 } else { 2 }, Ordering::Relaxed);
            on
        }
    }
}

/// `IKERNEL_SWAP_RELEASE=0`: only GPU shared events are swap events again (the release port of
/// any other kind is counted unresolved and dropped, as before 2026-12-13).
fn swap_release_on() -> bool {
    static cell: AtomicU32 = AtomicU32::new(0);
    cached_env_switch(&cell, "IKERNEL_SWAP_RELEASE")
}

/// What a port of a swap's state names, from its kernel object (`kind`, `data`): a GPU shared
/// event's host name, a semaphore of the caller's (release only, `extended`), or 0: none.
fn classify_swap_port(port: u32, kind: Kobj, data: u64, signal: bool, extended: bool) -> u64 {
    if kind == Kobj::kIoConnect && data & gpu::kEventPortTag != 0 {
        return data & !gpu::kEventPortTag;
    }
    if signal && extended && kind == Kobj::kSemaphore && port != 0 {
        return kSwapSemaphoreTag | u64::from(port);
    }
    0
}

// The event a port of the caller's names in a swap's state: 0 where it is none we can wait on
// or signal. A port of a kind not known here is described once per kind (lasting, cheap: the
// boot logs only ever said "signals 0+1 unresolved", never what the port was).
fn swap_event_name(port: u32, signal: bool, value: u64) -> u64 {
    if port == 0 {
        return 0;
    }
    let mut data: u64 = 0;
    let kind = ipc::kobject_of(port, Some(&mut data));
    let name = classify_swap_port(port, kind, data, signal, swap_release_on());
    if name != 0 {
        return name;
    }
    let mut rights = 0u32;
    let is_name = ipc::port_type(port, &mut rights) == 0;
    if swap_word_is_not_a_port(kind, is_name) {
        if !said_before(0x4e4f_5450_0000_0000 ^ u64::from(signal)) {
            logf!(
                "ikernel: framebuffer: swap %s word %#x (value %#llx) names no port of the caller: a 24B156 flag word, not an event; skipped (said once)",
                if signal { c"release".as_ptr() } else { c"acquire".as_ptr() },
                port as c_uint,
                value as c_ulonglong
            );
        }
        return kSwapNotAPort;
    }
    swap_port_unknown(port, kind, data, signal, value);
    0
}

/// A swap slot word that is no kernel object and no name in the caller's space is no port at all.
fn swap_word_is_not_a_port(kind: Kobj, is_name: bool) -> bool {
    kind == Kobj::kNone && !is_name
}

fn swap_port_unknown(port: u32, kind: Kobj, data: u64, signal: bool, value: u64) {
    let mut rights = 0u32;
    let have = ipc::port_type(port, &mut rights) == 0;
    // A connection's port names its class and connect type, which say whose it is.
    let (cls, type_) = if let Some(cn) = conns().get(data as usize).filter(|_| kind == Kobj::kIoConnect) {
        (nul_terminated(&g_nodes()[cn.node as usize].cls), cn.type_)
    } else {
        (b"-\0".to_vec(), 0)
    };
    let key = 0x5357_4150_0000_0000u64
        ^ (u64::from(kind.0) << 40)
        ^ (u64::from(signal) << 39)
        ^ (u64::from(rights) << 32)
        ^ u64::from(type_)
        ^ hash_bytes(&cls).rotate_left(17);
    if said_before(key) {
        return;
    }
    logf!(
        "ikernel: framebuffer: swap %s port %#x (value %llu) is no GPU shared event: kobject %u data %#llx, rights %#x%s, class %s type %#x; %s",
        if signal { c"release".as_ptr() } else { c"acquire".as_ptr() },
        port as c_uint,
        value as c_ulonglong,
        kind.0 as c_uint,
        data as c_ulonglong,
        rights as c_uint,
        if have { c"".as_ptr() } else { c" (no such name)".as_ptr() },
        cls.as_ptr() as *const c_char,
        type_ as c_uint,
        if signal { c"not signalled".as_ptr() } else { c"not waited for".as_ptr() }
    );
}

/// Releases a swap's event: the GPU's shared event, or the caller's semaphore.
fn swap_event_signal(e: &SwapEvent) {
    if e.name & kSwapSemaphoreTag != 0 {
        ipc::semaphore_signal((e.name & !kSwapSemaphoreTag) as u32, false);
    } else {
        gpu::event_signal(e.name, e.value);
    }
}

fn swap_end(mut swap: Swap) {
    swap.queued_ns = frames_now_ns();
    g_swap_parsed.fetch_add(1, Ordering::Relaxed);
    if !panel_is_on() {
        // Screen is locked / powered off: do not present onto a blanked panel (avoids lock/unlock
        // glitches and stale frame races). Forward any retire signals to the swap worker.
        swap.surface = None;
        if !swap.signals.is_empty() {
            let hold = swaps_lock();
            if hold.g_swaps_pid == getpid() {
                enqueue_swap(hold, Swap { blank: true, signals: swap.signals, ..Default::default() });
            }
        }
        return;
    }
    if !swap.ready_to_wait() {
        show_swap(&mut swap, false, false);
        return;
    }
    let mut hold = swaps_lock();
    let n = &mut hold.note;
    if n.arrival_ns != 0 {
        let gap = swap.queued_ns.saturating_sub(n.arrival_ns);
        n.longest_ns = n.longest_ns.max(gap);
        n.late += u64::from(gap > 12_500_000);
    }
    n.arrival_ns = n.arrival_ns.max(swap.queued_ns);
    if hold.g_swaps_pid != getpid() {
        if !swap.needs_worker(gpu::present()) {
            drop(hold);
            show_swap(&mut swap, false, true);
            return;
        }
        hold.g_swaps.clear();
        hold.last_present_ns = 0;
        let mut thread: libc::pthread_t = 0;
        if crate::signals::create_host_thread(&mut thread, core::ptr::null(), show_swaps, core::ptr::null_mut()) != 0 {
            logf!("ikernel: no thread for the display's swaps (errno %d)", crate::sys::errno());
            drop(hold);
            let ready = swap.waits.is_empty();
            show_swap(&mut swap, false, ready);
            return;
        }
        // SAFETY: a thread just made.
        unsafe { libc::pthread_detach(thread) };
        hold.g_swaps_pid = getpid();
        hold.pace = gpu::present()
            && program_name() == b"backboardd\0"
            && std::env::var_os("IKERNEL_SWAP_PACING").as_deref() == Some(std::ffi::OsStr::new("1"));
    }
    enqueue_swap(hold, swap);
}

// ---- the display's vsync (IOMobileFramebuffer notification type 5) ---------------------------
//
// A phone's framebuffer tells the render server (backboardd's CoreAnimation) each panel refresh
// through an IOKit async completion. Without it the render server paces itself on a fallback
// timer: 45-59 swaps a second in ikernel Boot #15/#16, where the hosted kernel, which sends this
// message at 120 Hz (NativeLegacyDisplay's vsyncTick), reached 111-119 fps on the same phone.
//
// The protocol (24B156, the same as iOS 16): IOConnectSetNotificationPort(connect, type 5, port)
// gives the port (io_connect_set_notification_port, 2818/2867), and EnableNotifications
// (selector 72) scalars {callback (0: off), refcon, type} name the callback
// (0128-display-relbuf-info.patch's selector 72 parse; Jesvi-iOS MiniIOMobileFramebuffer). The
// message is IOUserClient::sendAsyncResult64's with six io_user_reference_t args, three u64 as
// 32-bit halves: {count, mach_absolute_time of the refresh, the interval in mach ticks}
// (QuartzCore 20H392 IOMFBServer::vsync_callback reads host time + interval: iOSPlus10
// docs/notes.md section 15, patch 0253). One thread per process with a client sends them on an
// absolute CLOCK_MONOTONIC grid (no drift), SCHED_OTHER only, and parks on a condition (no CPU)
// while there is no client or the panel is off. IKERNEL_VSYNC=0: selector 72 answers
// kIOReturnUnsupported for type 5. Frame info follows swap completion independently.

// 24B156 AccelServer enables frame info only after enumerating a nonempty tag table.
// _FrameInfoNotifyFunc takes {mask, swap ID, one u64 per selected tag} with bit 31 clear.
const kFrameInfo: usize = 3;
const kPresentationTime: &[u8] = b"Presentation_time\0";

struct FrameInfoClient {
    port: u32,
    reference: [u64; 8],
    enabled: AtomicBool,
}

impl FrameInfoClient {
    fn presented(&self, id: u32) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        // Like vsync, keep a stalled local listener from accumulating an unbounded Mach queue.
        let mut pending = 0;
        if ipc::port_is_receive(self.port) && ipc::peek(self.port, &mut pending, None) {
            return;
        }
        let args = [1, u64::from(id), commpage::absolute_time()];
        for disposition in [kMachMsgTypeMakeSend, kMachMsgTypeCopySend] {
            let msg = async_message(self.port, disposition, &self.reference, &args);
            if ipc::kernel_send(self.port, disposition, &msg[..100 + 8 * args.len()], 0)
                != u64::from(ipc::MACH_SEND_INVALID_DEST)
            {
                break;
            }
        }
    }
}

fn frame_info_method(
    c: &mut ConnectionState,
    selector: u32,
    input: &[u64],
    output: &mut [u64],
    bytes: &mut [u8],
) -> i32 {
    match (selector, input) {
        (74, [0]) if !output.is_empty() && bytes.len() >= kPresentationTime.len() => {
            output[0] = 1; // one tag, no shared queue
            bytes[..kPresentationTime.len()].copy_from_slice(kPresentationTime);
        }
        (72, [callback, refcon, 3, ..]) => {
            let port = c.notify[kFrameInfo];
            if *callback != 0 && port == 0 {
                return kIOReturnBadArgument;
            }
            c.frame_info = (*callback != 0).then(|| {
                Arc::new(FrameInfoClient {
                    port,
                    reference: vsync_ref(port, *callback, *refcon),
                    enabled: AtomicBool::new(false),
                })
            });
        }
        (73, [3, mask]) if *mask <= 1 => {
            if let Some(client) = &c.frame_info {
                client.enabled.store(*mask != 0, Ordering::Relaxed);
            } else {
                return kIOReturnBadArgument;
            }
        }
        _ => return kIOReturnBadArgument,
    }
    0
}

const kIOMFBNotifyVSync: u64 = 5;
const kIOMFBNotifyTypes: usize = 16;
const kOSAsyncCompleteMessageID: u32 = 57;
const kIOAsyncCompletionNotificationType: u32 = 150;
const kIOUCAsync64Flag: u64 = 1;
const kMachMsgTypeCopySend: u32 = 19;
const kMachMsgTypeMakeSend: u32 = 20;
const kVsyncArgs: usize = 6;
const kVsyncMessageBytes: usize = 24 + 4 + 4 + 64 + 4 + 8 * kVsyncArgs;
const kVsyncLogWindowNs: u64 = 10_000_000_000;

pub(crate) fn vsync_on() -> bool {
    static cell: AtomicU32 = AtomicU32::new(0);
    cached_env_switch(&cell, "IKERNEL_VSYNC")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VsyncClient {
    conn: usize,    // this process's connection index
    port: u32,      // the client's notification port, by name (0: not given yet)
    ref_: [u64; 8], // OSAsyncReference64: [0] port | 64-bit flag, [1] callback, [2] refcon
}

struct Vsync {
    clients: Vec<VsyncClient>,
    pid: c_int, // the process whose thread ticks (0: none yet)
}
static g_vsync_lock: Global<Mutex<Vsync>> = Global::new(Mutex::new(Vsync { clients: Vec::new(), pid: 0 }));
static g_vsync_changed: Global<Condvar> = Global::new(Condvar::new());

fn vsync_lock() -> std::sync::MutexGuard<'static, Vsync> {
    // SAFETY: replaced only in reset_after_fork, in a child with one thread.
    unsafe { &*g_vsync_lock.get() }.lock().unwrap_or_else(|e| e.into_inner())
}
fn vsync_changed() -> &'static Condvar {
    // SAFETY: as vsync_lock.
    unsafe { &*g_vsync_changed.get() }
}

/// setAsyncReference64's reference for a client.
fn vsync_ref(port: u32, callback: u64, refcon: u64) -> [u64; 8] {
    let mut r = [0u64; 8];
    r[0] = u64::from(port) | kIOUCAsync64Flag;
    r[1] = callback;
    r[2] = refcon;
    r
}

/// The three values as sendAsyncResult64 args, each u64 as two 32-bit halves.
fn vsync_args(count: u64, timestamp: u64, interval: u64) -> [u64; kVsyncArgs] {
    let half = |v: u64| [v & 0xffff_ffff, v >> 32];
    let [c0, c1] = half(count);
    let [t0, t1] = half(timestamp);
    let [i0, i1] = half(interval);
    [c0, c1, t0, t1, i0, i1]
}

/// IOUserClient::_sendAsyncResult64's message (64-bit task): the header (msgh_id 57), then
/// OSNotificationHeader64 {size, type 150, reference}, IOAsyncCompletionContent {result 0} and
/// the args (packed).
fn async_message(port: u32, disposition: u32, ref_: &[u64; 8], args: &[u64]) -> [u8; kVsyncMessageBytes] {
    let size = 100 + args.len() * 8;
    let mut m = [0u8; kVsyncMessageBytes];
    let mut at = 0usize;
    let mut put = |b: &[u8]| {
        m[at..at + b.len()].copy_from_slice(b);
        at += b.len();
    };
    put(&disposition.to_ne_bytes()); // msgh_bits: the remote right only
    put(&(size as u32).to_ne_bytes());
    put(&port.to_ne_bytes()); // remote
    put(&0u32.to_ne_bytes()); // local
    put(&0u32.to_ne_bytes()); // voucher
    put(&kOSAsyncCompleteMessageID.to_ne_bytes());
    put(&((4 + 8 * args.len()) as u32).to_ne_bytes()); // notifyHdr.size: content + args
    put(&kIOAsyncCompletionNotificationType.to_ne_bytes());
    for r in ref_ {
        put(&r.to_ne_bytes());
    }
    put(&0i32.to_ne_bytes()); // asyncContent.result = kIOReturnSuccess
    for a in args {
        put(&a.to_ne_bytes());
    }
    m
}

/// The beat after `due` on the absolute grid, for a wake at `woke`: late where the wake missed
/// half a period; missed beats are skipped and the grid kept (sheng-vsync-grid=1's rule).
fn vsync_next_beat(due: u64, woke: u64, period: u64) -> (u64, bool) {
    let late = woke >= due.saturating_add(period / 2);
    let mut next = due + period;
    if next <= woke {
        next += ((woke - next) / period + 1) * period;
    }
    (next, late)
}

fn vsync_hz(mode: u8, active_hz: i32) -> u32 {
    match mode {
        brightness::DISPLAY_POWER_OFF => 0,
        brightness::DISPLAY_POWER_AOD => 1,
        _ if (1..=240).contains(&active_hz) => active_hz as u32,
        _ => 60,
    }
}

/// Sends one tick to a client. False where its port is gone (the client is dropped). A tick for
/// a client that has not read the one before is dropped, as kIOUserNotifyOptionCanDrop does: the
/// render server only wants the latest, and a stalled one must not pile up 120 messages a second.
fn vsync_send(c: &VsyncClient, args: &[u64; kVsyncArgs], dropped: &mut u64) -> bool {
    if ipc::port_is_receive(c.port) {
        let mut size = 0u32;
        if ipc::peek(c.port, &mut size, None) {
            *dropped += 1;
            return true;
        }
    }
    for disposition in [kMachMsgTypeMakeSend, kMachMsgTypeCopySend] {
        let msg = async_message(c.port, disposition, &c.ref_, args);
        if ipc::kernel_send(c.port, disposition, &msg, 0) != u64::from(ipc::MACH_SEND_INVALID_DEST) {
            return true;
        }
    }
    false
}

/// Where the thread sleeps until the next beat: an absolute CLOCK_MONOTONIC deadline.
fn sleep_until_ns(deadline: u64) {
    let ts = libc::timespec { tv_sec: (deadline / 1_000_000_000) as _, tv_nsec: (deadline % 1_000_000_000) as _ };
    loop {
        // SAFETY: a valid timespec; no remainder is asked for with TIMER_ABSTIME.
        let r =
            unsafe { libc::clock_nanosleep(libc::CLOCK_MONOTONIC, libc::TIMER_ABSTIME, &ts, core::ptr::null_mut()) };
        if r != libc::EINTR {
            return;
        }
    }
}

extern "C" fn vsync_ticks(_: *mut c_void) -> *mut c_void {
    boost_interactive_thread(); // SCHED_OTHER, nice -8, uclamp.min 768: never realtime
    let mut next = 0u64; // the next beat, CLOCK_MONOTONIC ns; 0: start again from now
    let mut last_mode = brightness::DISPLAY_POWER_OFF;
    let mut count = 0u64;
    let (mut since, mut ticks, mut late, mut dropped) = (0u64, 0u64, 0u64, 0u64);
    loop {
        let (mode, mut clients) = {
            let mut hold = vsync_lock();
            while !hold.clients.iter().any(|c| c.port != 0) {
                next = 0;
                hold = vsync_changed().wait(hold).unwrap_or_else(|e| e.into_inner());
            }
            let mode = brightness::display_power_mode();
            // Re-read subscriptions after a long AOD wait. Active frames still take this lock just once.
            let clients = if mode == brightness::DISPLAY_POWER_ON { hold.clients.clone() } else { Vec::new() };
            (mode, clients)
        };
        if mode != last_mode || next == 0 {
            last_mode = mode;
            next = 0;
            since = 0;
            (ticks, late, dropped) = (0, 0, 0);
        }
        let hz = vsync_hz(mode, hostlink::g_refresh_hz.load(Ordering::Relaxed));
        if hz == 0 {
            brightness::wait_for_power_change(mode, -1);
            continue;
        }
        let period = refresh_period_ns(hz as i32);
        if next == 0 {
            next = frames_now_ns() + period;
        }
        if mode == brightness::DISPLAY_POWER_AOD {
            let remaining = next.saturating_sub(frames_now_ns());
            if remaining != 0 && brightness::wait_for_power_change(mode, remaining as i64) {
                continue; // recheck the mode, retaining the absolute grid across interruptions
            }
            clients = vsync_lock().clients.clone();
        } else {
            sleep_until_ns(next);
        }
        if brightness::display_power_mode() != mode {
            continue;
        }
        let woke = frames_now_ns();
        count += 1;
        let args = vsync_args(count, commpage::absolute_time(), commpage::kFrequency / u64::from(hz));
        let mut gone = Vec::new();
        for c in clients.iter().filter(|c| c.port != 0) {
            if !vsync_send(c, &args, &mut dropped) {
                gone.push(*c);
            }
        }
        if !gone.is_empty() {
            let mut hold = vsync_lock();
            hold.clients.retain(|c| !gone.contains(c));
            logf!(
                "ikernel: display vsync: %u client(s) gone (dead port), %u left",
                gone.len() as c_uint,
                hold.clients.len() as c_uint
            );
        }
        let (n, was_late) = vsync_next_beat(next, woke, period);
        next = n;
        if since == 0 {
            since = woke;
        }
        ticks += 1;
        late += u64::from(was_late);
        if woke - since >= kVsyncLogWindowNs {
            logf!(
                "ikernel: display vsync: %llu ticks in 10 s at %u Hz to %u client(s) (type 5), %llu late, %llu dropped (client behind)",
                ticks as c_ulonglong,
                hz as c_uint,
                clients.iter().filter(|c| c.port != 0).count() as c_uint,
                late as c_ulonglong,
                dropped as c_ulonglong
            );
            since = woke;
            (ticks, late, dropped) = (0, 0, 0);
        }
    }
}

/// Starts this process's tick thread if it has none, and wakes it.
fn vsync_kick(hold: &mut Vsync) {
    if !cfg!(test) && hold.pid != getpid() && hold.clients.iter().any(|c| c.port != 0) {
        let mut thread: libc::pthread_t = 0;
        if signals::create_host_thread(&mut thread, core::ptr::null(), vsync_ticks, core::ptr::null_mut()) != 0 {
            logf!("ikernel: display vsync: no thread (errno %d)", crate::sys::errno());
        } else {
            // SAFETY: a thread just made.
            unsafe { libc::pthread_detach(thread) };
            hold.pid = getpid();
        }
    }
    vsync_changed().notify_all();
}

/// Selector 72 type 5 on connection `conn`: `callback` 0 removes the client.
fn vsync_register(conn: usize, port: u32, callback: u64, refcon: u64) {
    let mut hold = vsync_lock();
    hold.clients.retain(|c| c.conn != conn);
    if callback != 0 {
        hold.clients.push(VsyncClient { conn, port, ref_: vsync_ref(port, callback, refcon) });
        logf!(
            "ikernel: display vsync: client on connection %u (port %#x%s) at %u Hz, %u client(s)",
            conn as c_uint,
            port as c_uint,
            if port == 0 { c", none yet".as_ptr() } else { c"".as_ptr() },
            vsync_hz(brightness::display_power_mode(), hostlink::g_refresh_hz.load(Ordering::Relaxed)) as c_uint,
            hold.clients.len() as c_uint
        );
    }
    vsync_kick(&mut hold);
}

/// The connection's type-5 notification port arrived (or changed) after its callback.
fn vsync_set_port(conn: usize, port: u32) {
    let mut hold = vsync_lock();
    let mut changed = false;
    for c in hold.clients.iter_mut().filter(|c| c.conn == conn) {
        c.port = port;
        c.ref_[0] = u64::from(port) | kIOUCAsync64Flag;
        changed = true;
    }
    if changed {
        vsync_kick(&mut hold);
    }
}

/// The connection's vsync client, if it has no port yet, takes `port` (another notification type's).
fn vsync_set_port_if_none(conn: usize, port: u32) {
    let mut hold = vsync_lock();
    let mut changed = false;
    for c in hold.clients.iter_mut().filter(|c| c.conn == conn && c.port == 0) {
        c.port = port;
        c.ref_[0] = u64::from(port) | kIOUCAsync64Flag;
        changed = true;
    }
    if changed {
        vsync_kick(&mut hold);
    }
}

fn vsync_close(conn: usize) {
    let mut hold = vsync_lock();
    let before = hold.clients.len();
    hold.clients.retain(|c| c.conn != conn);
    if hold.clients.len() != before {
        vsync_changed().notify_all();
    }
}

/// Selector 72's request for vsync: Some((callback, refcon)), callback 0 to stop; None for any
/// other notification type. 24B156 passes {callback, refcon, type}; a caller with fewer scalars
/// ({type, enable}) takes the callback and refcon from its async reference.
fn iomfb_notification_request(scalars: &[u64], async_: bool, async_ref: &[u64; 8]) -> Option<(u64, u64)> {
    if scalars.len() >= 3 {
        return (scalars[2] == kIOMFBNotifyVSync).then_some((scalars[0], scalars[1]));
    }
    if scalars.first() != Some(&kIOMFBNotifyVSync) || !async_ {
        return None;
    }
    let enable = scalars.get(1).is_none_or(|&e| e != 0);
    Some(if enable { (async_ref[1], async_ref[2]) } else { (0, 0) })
}

/// RequestPowerChange takes exactly one scalar. Keep the legacy nonzero wake
/// convention, with 2 reserved for the native always-on mode.
fn iomfb_power_request(scalars: &[u64]) -> Option<u8> {
    use crate::brightness::{DISPLAY_POWER_AOD, DISPLAY_POWER_OFF, DISPLAY_POWER_ON};
    match scalars {
        [0] => Some(DISPLAY_POWER_OFF),
        [2] => Some(DISPLAY_POWER_AOD),
        [_] => Some(DISPLAY_POWER_ON),
        _ => None,
    }
}

// What the render server asks of the framebuffer, once per (selector, sync or async) and once per
// notification-port type, per process: lasting and cheap (a few lines a boot; the swap selectors
// 4..6 come every frame and say nothing after their first). Boot #17 had no way to tell whether
// backboardd ever called selector 72; this says so.
static g_iomfb_seen: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

/// Bit for a method call: selectors 0..=127 twice (sync, async), larger selectors share 127's.
fn iomfb_method_bit(selector: u32, async_: bool) -> u32 {
    selector.min(127) * 2 + u32::from(async_)
}
/// Bit for io_connect_set_notification_port's type (word 4; larger types share 63's).
fn iomfb_notify_bit(type_: u32) -> u32 {
    256 + type_.min(63)
}
/// True the first time `bit` is seen in this process.
fn iomfb_first(bit: u32) -> bool {
    let (w, b) = ((bit / 64) as usize, bit % 64);
    w < g_iomfb_seen.len() && g_iomfb_seen[w].fetch_or(1u64 << b, Ordering::Relaxed) & (1u64 << b) == 0
}
/// The basename of this process's program, NUL-terminated.
fn program_name() -> Vec<u8> {
    // SAFETY: written only by exec_image, before any thread of the new image runs.
    let exe = unsafe { &*crate::g_exe_path.get() };
    let len = exe.iter().position(|&b| b == 0).unwrap_or(exe.len());
    let base = exe[..len].iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    nul_terminated(&exe[base..len])
}

/// The type-5 port of a connection: its own, else any notification port it gave (IONotificationPort
/// dispatches by the callback in the reference, so any of the client's ports reaches it).
fn iomfb_vsync_port(notify: &[u32; kIOMFBNotifyTypes]) -> u32 {
    let own = notify[kIOMFBNotifyVSync as usize];
    if own != 0 {
        own
    } else {
        notify.iter().copied().find(|&p| p != 0).unwrap_or(0)
    }
}

/// In a fork's child: the display's swaps are shown by a thread of the parent's.
pub fn on_process_exit() {
    car_touch::on_exit();
}

pub fn reset_after_fork() {
    car_touch::reset_after_fork();
    g_swap_parsed.store(0, Ordering::Relaxed);
    g_touch_thread_boosted.store(false, Ordering::Relaxed);
    // Held, perhaps, by a thread that is not here; the swaps in it are the parent's to show.
    // SAFETY: the child has one thread. The old lock and condition are forgotten, not dropped, as the C++ does.
    unsafe {
        core::ptr::write(g_swaps_lock.get(), Mutex::new(Swaps::default()));
        core::ptr::write(g_swaps_changed.get(), Condvar::new());
        core::ptr::write(g_swap_taken.get(), Condvar::new());
        // The vsync clients are the parent's connections, and its thread is not here.
        core::ptr::write(g_vsync_lock.get(), Mutex::new(Vsync { clients: Vec::new(), pid: 0 }));
        core::ptr::write(g_vsync_changed.get(), Condvar::new());
        REGISTRY_LOCK.get().write(crate::lock::Lock::new());
        if !REGISTRY_READY.load(Ordering::Acquire) {
            // A parent thread may have been constructing the tree. Its Vec
            // and node fields are not safe to read or drop in this child.
            g_registry.get().write(Registry::empty());
        }
        (*g_iters.get()).reset_after_fork();
        let connections = &mut *g_conns.get();
        connections.reset_after_fork();
        for connection in connections.entries_mut() {
            connection.reset_after_fork();
        }
    }
    // SAFETY: as above. Held, perhaps, by the parent's panel link, and its services' queues are the parent's.
    unsafe { core::ptr::write(g_hid_lock.get(), Mutex::new(HidState::new())) };
    // SAFETY: the same single-threaded fork child owns the panel reader's new state.
    unsafe { hostlink::pointer::reset_after_fork() };
    crate::baseband::reset_after_fork();
    crate::codec::reset_after_fork();
}

// ---- input: the touch sensor and the buttons -------------------------------------------------
//
// IOHIDEventServices, as IOHIDFamily's event drivers are to user space: the client
// (IOHIDEventServicePlugin in the HID event system, backboardd) opens a user client of
// type 'esuc', maps the service's event queue (an IODataQueue) and gives a port that is
// sent a message when the queue goes from empty to not. Each queue entry is one
// IOHIDEvent with its children as IOHIDEventCreateWithBytes reads it from a queue: per
// event a header (u64 timestamp, u64 sender, u32 options, u32 attribute length, u32
// event count) and its data, a child after its parent (tests/guest/hidparse.c checks the
// layout against the firmware). What happens to the sensor and the buttons comes from
// the host over the panel link.

const kHidEventServiceClientType: u32 = 0x65737563; // 'esuc'
const kHidQueueBytes: u32 = 0x10000; // the whole mapping
                                     // IODataQueueMemory: u32 queueSize, u32 head, u32 tail, entries (u32 size, data). After
                                     // the queue an IODataQueueAppendix (u32 version, mach_msg_header_t) the client ignores.
const kHidQueueSize: u32 = kHidQueueBytes - 12 - 28;
const kUsagePageGenericDesktop: u32 = 0x01;
const kUsagePageKeyboard: u32 = 0x07;
const kUsagePageConsumer: u32 = 0x0C;
const kUsagePageDigitizer: u32 = 0x0D;
const kUsagePointer: u32 = 0x02;
const kUsageKeyboard: u32 = 0x06;
const kUsageConsumerControl: u32 = 0x01;
const kUsageTouchScreen: u32 = 0x04;
const kUsageStylus: u32 = 0x20;
// The motion sensors, as the DeviceTree describes them (device-usage-page and device-usage
// of accel, gyro and compass under the AOP): Apple's vendor page. Device motion and which
// way up the phone is held, which the AOP works out itself, as locationd looks them up:
// Apple's motion page, and the sensor page's device orientation.
const kUsagePageAppleVendor: u32 = 0xFF00;
const kUsagePageAppleVendorMotion: u32 = 0xFF0C;
const kUsagePageSensor: u32 = 0x20;
const kUsageAccel: u32 = 0x03;
const kUsageGyro: u32 = 0x09;
const kUsageCompass: u32 = 0x0A;
const kUsageDeviceMotion: u32 = 0x05;
// The compass, and the one a phone with MagSafe uses.
const kCompassUsages: [u32; 2] = [0x04, 0x08];
const kUsageDeviceOrientation: u32 = 0x8A;
// The AOP's ambient light sensor (fwprep light_service / ambient-light), on the vendor page.
const kUsageAmbientLight: u32 = 0x04;
// The ring/silent switch: a key of the telephony page (Ringer) on a telephony device, down
// when the switch is at ring. backboardd reads its position at start with copyEvent and
// takes a phone that gives none for one at silent.
const kUsagePageTelephony: u32 = 0x0B;
const kUsageTelephonyPhone: u32 = 0x01;
const kUsageRinger: u32 = 0x2E;

struct HidService {
    node: c_int,
    usage_page: u32,  // PrimaryUsagePage: which of the host's events it reports
    usage: u32,       // PrimaryUsage
    queue: *mut u32,  // mapped in the guest (this process is its only client)
    notify_port: u32, // the client's receive right, by name
    input_time: u64,  // the mach time of its latest event: its queue's times do not go back
    environment_sequence: u32,
}

#[derive(Clone, Copy, Default)]
struct FingerState {
    down: bool,
    from_edge: bool,
    source: c_int,
    x: f32,
    y: f32,
}

#[derive(Clone, Copy, Default)]
struct TrackpadState {
    down: [bool; 2],
    moved: bool,
    two_finger: bool,
    dragging: bool,
    source: c_int,
    start_x: f32,
    start_y: f32,
    last_x: [f32; 2],
    last_y: [f32; 2],
    last_tap_ns: u64,
}

#[derive(Clone, Copy, Default)]
struct TouchesNote {
    since: u64,
    moves: u64,
    last: [u64; 2],
    close: [u64; 2],
    longest: [u64; 2],
}

#[derive(Clone, Copy, Default)]
struct StylusState {
    in_range: bool,
    touch: bool,
    source: c_int,
    x: f64,
    y: f64,
    z: f64,
    logged_first: bool,
}

struct HidState {
    hid: Vec<HidService>, // the services with a client
    ringer_on: bool,      // the switch's position: at ring until the host says otherwise
    fingers: [FingerState; 5],
    car: car_touch::ReaderState,
    stylus: StylusState,
    trackpad: TrackpadState,
    buttons: pointer::Buttons,
    touches: TouchesNote,
    motion_sequence: u32,
    device_motion_floor: u64,
    device_motion_node: Option<c_int>,
    compass_floor: u64,
    compass_nodes: Option<[c_int; 2]>, // by kCompassUsages
    button_reader: libc::pid_t,
    environment_reader: libc::pid_t,
}

// SAFETY: HidService::queue points into guest memory owned by this process; guarded by g_hid_lock.
unsafe impl Send for HidState {}

impl HidState {
    const fn new() -> Self {
        Self {
            hid: Vec::new(),
            ringer_on: true,
            fingers: [FingerState { down: false, from_edge: false, source: 0, x: 0.0, y: 0.0 }; 5],
            car: car_touch::ReaderState::new(),
            buttons: pointer::Buttons::new(),
            stylus: StylusState {
                in_range: false,
                touch: false,
                source: 0,
                x: 0.0,
                y: 0.0,
                z: 0.0,
                logged_first: false,
            },
            trackpad: TrackpadState {
                down: [false; 2],
                moved: false,
                two_finger: false,
                dragging: false,
                source: 0,
                start_x: 0.0,
                start_y: 0.0,
                last_x: [0.0; 2],
                last_y: [0.0; 2],
                last_tap_ns: 0,
            },
            touches: TouchesNote { since: 0, moves: 0, last: [0; 2], close: [0; 2], longest: [0; 2] },
            motion_sequence: 0,
            device_motion_floor: 0,
            device_motion_node: None,
            compass_floor: 0,
            compass_nodes: None,
            button_reader: 0,
            environment_reader: 0,
        }
    }
}

static g_hid_lock: Global<Mutex<HidState>> = Global::new(Mutex::new(HidState::new()));

fn hid_lock() -> std::sync::MutexGuard<'static, HidState> {
    // SAFETY: replaced only by a child that has one thread yet.
    unsafe { &*g_hid_lock.get() }.lock().unwrap_or_else(|e| e.into_inner())
}

// The service of a node (made on first use), or of a usage page. Lock held.
fn hid_service_idx(st: &mut HidState, node: c_int) -> usize {
    if let Some(idx) = st.hid.iter().position(|h| h.node == node) {
        return idx;
    }
    let mut h = HidService {
        node,
        usage_page: 0,
        usage: 0,
        queue: core::ptr::null_mut(),
        notify_port: 0,
        input_time: 0,
        environment_sequence: 0,
    };
    if let Some(v) = g_nodes()[node as usize].props.get(b"PrimaryUsagePage") {
        h.usage_page = v.num as u32;
    }
    if let Some(v) = g_nodes()[node as usize].props.get(b"PrimaryUsage") {
        h.usage = v.num as u32;
    }
    st.hid.push(h);
    st.hid.len() - 1
}

fn hid_service_for_idx(st: &HidState, page: u32, usage: u32) -> Option<usize> {
    st.hid.iter().position(|h| h.usage_page == page && h.usage == usage && h.node != reg().g_car_touch)
}

fn now_ns() -> u64 {
    frames_now_ns()
}

// The mach time of a moment of the host's monotonic clock, for an input event that says
// when it happened (0, or a time that cannot be one: now). Never before floor, the one
// given last to the same queue, which it becomes: a queue's times do not go back, while
// each sensor's are its own. Lock held.
fn mach_time_of(floor: &mut u64, host_ns: u64) -> u64 {
    let mut at = commpage::absolute_time();
    if host_ns != 0 {
        let now = now_ns();
        let rate = commpage::kFrequency;
        // An app that was held up hands on what it has late: a quarter of a second is believed.
        if host_ns <= now && now - host_ns < 250_000_000 {
            at = at.wrapping_sub((now - host_ns).wrapping_mul(rate) / 1_000_000_000);
        }
    }
    if at < *floor {
        at = *floor;
    }
    *floor = at;
    at
}

// --log frames: once a second while a finger moves, how its samples were spaced as they
// arrived and as the times they carry say (the link's 'IDTM'): how many came within a
// millisecond of the one before, and the longest gap. Lock held.
fn touches_note(s: &mut TouchesNote, arrived: u64, stamped: u64) {
    let rate = commpage::kFrequency;
    let at = [arrived, stamped];
    if s.moves != 0 && arrived.wrapping_sub(s.last[0]) > rate / 4 {
        s.moves = 0; // another touch: its first sample has no gap
    }
    if s.moves == 0 {
        s.since = arrived;
        s.close = [0; 2];
        s.longest = [0; 2];
    }
    for k in 0..2 {
        let gap = if s.moves != 0 { at[k].wrapping_sub(s.last[k]).wrapping_mul(1_000_000) / rate } else { 0 }; // microseconds
        if s.moves != 0 && gap < 1000 {
            s.close[k] += 1;
        }
        if gap > s.longest[k] {
            s.longest[k] = gap;
        }
        s.last[k] = at[k];
    }
    s.moves += 1;
    if arrived.wrapping_sub(s.since) < rate {
        return;
    }
    logf!(
        "touches: %llu moves in %llu ms; as they arrived %llu within 1 ms of the one before, longest gap %.1f ms; by their times %llu, %.1f ms",
        s.moves as c_ulonglong,
        (arrived.wrapping_sub(s.since).wrapping_mul(1000) / rate) as c_ulonglong,
        s.close[0] as c_ulonglong,
        s.longest[0] as f64 / 1000.0,
        s.close[1] as c_ulonglong,
        s.longest[1] as f64 / 1000.0
    );
    s.moves = 0;
}

fn as_bytes<T>(v: &T) -> &[u8] {
    // SAFETY: plain C structs whose bytes are all initialized.
    unsafe { core::slice::from_raw_parts((v as *const T).cast::<u8>(), core::mem::size_of::<T>()) }
}

// IOSharedDataQueue::enqueue. Lock held. Nothing before the client has given its port: the
// reader is only told when the queue goes from empty to not, so an event queued before then
// would leave every later one unread.
fn hid_enqueue(d: &HidService, data: &[u8]) {
    if d.queue.is_null() || d.notify_port == 0 {
        return;
    }
    let size = data.len() as u32;
    let entry = size + 4;
    // SAFETY: d.queue is a kHidQueueBytes-byte guest mapping laid out as IODataQueueMemory.
    let (head_slot, tail_slot, entries) = unsafe {
        (&*(d.queue.add(1) as *const AtomicU32), &*(d.queue.add(2) as *const AtomicU32), d.queue.add(3) as *mut u8)
    };
    let head = head_slot.load(Ordering::Acquire);
    let tail = tail_slot.load(Ordering::Acquire);
    if head > kHidQueueSize || tail > kHidQueueSize {
        return;
    }
    let new_tail;
    if tail >= head {
        if tail + entry <= kHidQueueSize {
            // SAFETY: tail + entry <= kHidQueueSize fits within entries.
            unsafe {
                core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), entries.add(tail as usize), 4);
                core::ptr::copy_nonoverlapping(data.as_ptr(), entries.add(tail as usize + 4), size as usize);
            }
            new_tail = tail + entry;
        } else if head > entry {
            // wraps: the size at the old tail tells the reader so
            // SAFETY: entry < head <= kHidQueueSize; old tail checked for 4-byte room.
            unsafe {
                core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), entries, 4);
                if kHidQueueSize - tail >= 4 {
                    core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), entries.add(tail as usize), 4);
                }
                core::ptr::copy_nonoverlapping(data.as_ptr(), entries.add(4), size as usize);
            }
            new_tail = entry;
        } else {
            return; // full: the event is lost
        }
    } else if head - tail > entry {
        // SAFETY: tail + entry < head <= kHidQueueSize.
        unsafe {
            core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), entries.add(tail as usize), 4);
            core::ptr::copy_nonoverlapping(data.as_ptr(), entries.add(tail as usize + 4), size as usize);
        }
        new_tail = tail + entry;
    } else {
        return;
    }
    // Full Store-Load barrier (SeqCst -> dmb ish on ARM64) between publishing `tail` and reading `head` so
    // backboardd's consumer thread (which stores `head` then loads `tail` before sleeping on `notify_port`)
    // can never miss an empty -> non-empty wakeup on weakly-ordered ARM64 CPUs.
    tail_slot.store(new_tail, Ordering::SeqCst);
    if tail == head_slot.load(Ordering::SeqCst) {
        // Data available: an empty message to the notification port.
        let msg: [u32; 6] = [20 /* MAKE_SEND */, 24, d.notify_port, 0, 0, 0];
        ipc::kernel_send(d.notify_port, 20, as_bytes(&msg), 0);
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidDigitizerEventData {
    // IOHIDDigitizerEventData, 160 bytes
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    x: f64,
    y: f64,
    z: f64, // 0..1 across the surface
    transducer_index: u32,
    transducer_type: u32,
    identity: u32,
    event_mask: u32,
    child_event_mask: u32,
    button_mask: u32,
    tip_pressure: f64,
    barrel_pressure: f64,
    twist: f64,
    orientation_type: u32,
    pad: u32,
    quality: f64,
    density: f64,
    irregularity: f64,
    major_radius: f64,
    minor_radius: f64,
    accuracy: f64,
    generation: u32,
    will_update_mask: u32,
    did_update_mask: u32,
    pad2: u32,
}
const _: () = assert!(core::mem::size_of::<HidDigitizerEventData>() == 160);
// Verified against 24B156 HID +[HIDEvent polarDigitizerEvent:...]:
// orientation_type == 1 (Polar) at +0x58, followed at +0x60 by 6 f64s:
// altitude (+0x60), azimuth (+0x68), quality (+0x70), density (+0x78), majorRadius (+0x80), minorRadius (+0x88).
const _: () = assert!(core::mem::offset_of!(HidDigitizerEventData, orientation_type) == 0x58);
const _: () = assert!(core::mem::offset_of!(HidDigitizerEventData, quality) == 0x60);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidKeyboardEventData {
    // IOHIDKeyboardEventData, 32 bytes
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    usage_page: u16,
    usage: u16,
    down: u32,
    flags: u32,
    press_count: u32,
}
const _: () = assert!(core::mem::size_of::<HidKeyboardEventData>() == 32);

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct HidKeyboardEvent {
    h: HidEventHeader,
    e: HidKeyboardEventData,
}
const _: () = assert!(core::mem::size_of::<HidKeyboardEvent>() == 60);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidPointerEventData {
    // IOHIDPointerEventData, 48 bytes
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    x: f64,
    y: f64,
    z: f64,
    button_mask: u32,
    pad: u32,
}
const _: () = assert!(core::mem::size_of::<HidPointerEventData>() == 48);

const kHidOptAbsolute: u32 = 1;

static g_touch_thread_boosted: AtomicBool = AtomicBool::new(false);

// A touch becomes what a digitizer driver reports: a hand event (the collection) with one
// finger event per contact.
fn touch_from_host(st: &mut HidState, hid_idx: usize, finger: u32, phase: u32, x: f32, y: f32, time_ns: u64) {
    let car = st.hid[hid_idx].node == reg().g_car_touch;
    if !car && !g_touch_thread_boosted.swap(true, Ordering::Relaxed) {
        boost_interactive_thread();
    }
    let fingers: &mut [FingerState] = if car { &mut st.car.fingers } else { &mut st.fingers };
    if finger as usize >= fingers.len() || phase > 3 {
        return;
    }
    let f = &mut fingers[finger as usize];
    if (phase == 0) == f.down {
        return; // a second down, or a move or up with no contact
    }
    match (finger, phase) {
        (0, 0) if !car => crate::home_cores::begin(),
        (0, 2..) if !car => crate::home_cores::end(),
        _ => {}
    }
    f.x = x.clamp(0.0, 1.0);
    f.y = y.clamp(0.0, 1.0);
    f.down = phase < 2;
    const kRange: u32 = 1;
    const kTouch: u32 = 2;
    const kPosition: u32 = 4;
    const kCancel: u32 = 1 << 7;
    const kFromEdgeTip: u32 = 1 << 11; // kIOHIDDigitizerEvent*
    const kOptRange: u32 = 1 << 16;
    const kOptTouch: u32 = 1 << 17;
    const kOptDisplayIntegrated: u32 = 1 << 19;
    const kDigitizer: u32 = 11;
    const kHand: u32 = 3;
    const kFinger: u32 = 2;
    let mut change = if phase == 1 { kPosition } else { kRange | kTouch };
    // A contact that begins at the rim of the sensor is a finger coming in over the edge
    // of the glass; the sensor says so, and edge swipes (Home, Control Center, back) are
    // only recognized for touches that began that way. 2 mm of the panel count as the rim.
    let rim_x = 2.0f32 / 25.4f32 * kPanelPpi() as f32 / kPanelWidth() as f32;
    let rim_y = 2.0f32 / 25.4f32 * kPanelPpi() as f32 / kPanelHeight() as f32;
    // The sensor keeps saying so for every report of that contact, to its lift: UIKit's edge pan
    // recognizers read the flag from each sample, and one that needs some travel before it
    // begins (the Home gesture from the bottom edge) fails on moves without it.
    if phase == 0 {
        f.from_edge = !car && (f.x < rim_x || f.x > 1.0 - rim_x || f.y < rim_y || f.y > 1.0 - rim_y);
    }
    if phase == 3 {
        change |= kCancel;
    }
    if f.from_edge {
        change |= kFromEdgeTip;
    }
    let fx = f.x;
    let fy = f.y;
    let any = fingers.iter().any(|g| g.down);

    #[repr(C, packed)]
    #[derive(Clone, Copy, Default)]
    struct Element {
        h: HidEventHeader,
        e: HidDigitizerEventData,
    }
    let mut q = [Element::default(); 6];
    let arrived = commpage::absolute_time();
    let d = &mut st.hid[hid_idx];
    let ts = mach_time_of(&mut d.input_time, time_ns);
    let sender = if car {
        car_touch::registry_id((u64::from(st.car.source) << 32) | d.node as u64)
    } else {
        g_nodes()[d.node as usize].id
    };
    if !car && phase == 1 && log_on(Log::kFrames) {
        touches_note(&mut st.touches, arrived, ts);
    }
    let head = HidEventHeader {
        timestamp: ts,
        sender,
        options: kHidOptAbsolute | if any { kOptRange | kOptTouch } else { 0 },
        attribute_length: 0,
        event_count: 0,
    };
    let mut hand = HidDigitizerEventData {
        size: core::mem::size_of::<HidDigitizerEventData>() as u32,
        type_: kDigitizer,
        options: head.options | kOptDisplayIntegrated,
        x: fx as f64,
        y: fy as f64,
        transducer_type: kHand,
        event_mask: change & !kFromEdgeTip,
        ..Default::default()
    };
    let mut n: usize = 1;
    for (k, g) in fingers.iter().enumerate() {
        let k = k as u32;
        let changed = k == finger;
        if !g.down && !changed {
            continue;
        }
        let e = HidDigitizerEventData {
            size: core::mem::size_of::<HidDigitizerEventData>() as u32,
            type_: kDigitizer,
            options: kHidOptAbsolute | if g.down { kOptRange | kOptTouch } else { 0 },
            depth: 1,
            x: g.x as f64,
            y: g.y as f64,
            transducer_index: k + 1,
            transducer_type: kFinger,
            identity: k + 2,
            event_mask: if changed { change } else { 0 },
            orientation_type: 2, // quality: the values the firmware gives a finger event
            quality: 1.0,
            density: 1.0,
            irregularity: 1.0,
            major_radius: 5.0,
            minor_radius: 5.0,
            ..Default::default()
        };
        hand.child_event_mask |= e.event_mask;
        let mut ch = head;
        ch.options = e.options;
        q[n] = Element { h: ch, e };
        n += 1;
    }
    q[0] = Element { h: head, e: hand };
    for elem in q.iter_mut().take(n) {
        elem.h.event_count = n as u32;
    }
    let byte_len = n * core::mem::size_of::<Element>();
    // SAFETY: q[0..n] is fully initialized packed plain data.
    let bytes = unsafe { core::slice::from_raw_parts(q.as_ptr().cast::<u8>(), byte_len) };
    hid_enqueue(&st.hid[hid_idx], bytes);
}

fn build_stylus_queue_entry(
    ts: u64,
    sender: u64,
    sample: environment_hid::StylusSample,
    event_mask: u32,
) -> [u8; 2 * (core::mem::size_of::<HidEventHeader>() + core::mem::size_of::<HidDigitizerEventData>())] {
    const kOptRange: u32 = 1 << 16;
    const kOptTouch: u32 = 1 << 17;
    const kOptInvert: u32 = 1 << 18;
    const kOptDisplayIntegrated: u32 = 1 << 19;
    const kDigitizer: u32 = 11;
    const kStylus: u32 = 0;
    const kOrientationPolar: u32 = 1;

    // A single stylus transducer, as IOHIDEventDriver emits one (iDroid kernel/iokit.cpp's
    // stylus_from_host, verified on iOS 27.2.1): the collection and child are both stylus,
    // with child identity 1. The range/touch options follow the current state; eraser is
    // the invert option on the child only, as IOHIDEvent::digitizerEvent stores it.
    let head_opts =
        kHidOptAbsolute | if sample.in_range { kOptRange } else { 0 } | if sample.touch { kOptTouch } else { 0 };
    let tip_opts = head_opts | if sample.eraser { kOptInvert } else { 0 };
    let buttons = sample.button_mask();

    let parent_h = HidEventHeader { timestamp: ts, sender, options: head_opts, attribute_length: 0, event_count: 2 };
    let parent = HidDigitizerEventData {
        size: core::mem::size_of::<HidDigitizerEventData>() as u32,
        type_: kDigitizer,
        options: head_opts | kOptDisplayIntegrated,
        x: sample.x,
        y: sample.y,
        transducer_type: kStylus,
        event_mask,
        child_event_mask: event_mask,
        ..Default::default()
    };
    let child_h = HidEventHeader { timestamp: ts, sender, options: tip_opts, attribute_length: 0, event_count: 2 };
    let child = HidDigitizerEventData {
        size: core::mem::size_of::<HidDigitizerEventData>() as u32,
        type_: kDigitizer,
        options: tip_opts,
        depth: 1,
        x: sample.x,
        y: sample.y,
        z: sample.z,
        transducer_index: 1,
        transducer_type: kStylus,
        identity: 1,
        event_mask,
        button_mask: buttons,
        tip_pressure: sample.pressure,
        barrel_pressure: if sample.barrel { 1.0 } else { 0.0 },
        orientation_type: kOrientationPolar,
        // Polar union slots (+0x60..+0x88) verified against 24B156 +[HIDEvent polarDigitizerEvent:]:
        quality: sample.altitude, // +0x60: orientation.polar.altitude (rad from surface normal)
        density: sample.azimuth,  // +0x68: orientation.polar.azimuth (rad, y-up)
        irregularity: 1.0,        // +0x70: orientation.polar.quality
        major_radius: 0.5,        // +0x78: orientation.polar.density
        minor_radius: 0.5,        // +0x80: orientation.polar.majorRadius
        ..Default::default()
    };

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct Element {
        h: HidEventHeader,
        e: HidDigitizerEventData,
    }
    let pair = [Element { h: parent_h, e: parent }, Element { h: child_h, e: child }];
    let mut out = [0u8; 2 * core::mem::size_of::<Element>()];
    // SAFETY: pair is fully initialized packed plain data of identical byte length to out.
    unsafe {
        core::ptr::copy_nonoverlapping(pair.as_ptr().cast::<u8>(), out.as_mut_ptr(), out.len());
    }
    out
}

fn stylus_from_host(
    st: &mut HidState,
    hid_idx: usize,
    mut sample: environment_hid::StylusSample,
    cancel: bool,
    time_ns: u64,
) {
    if !g_touch_thread_boosted.swap(true, Ordering::Relaxed) {
        boost_interactive_thread();
    }
    const kRange: u32 = 1;
    const kTouch: u32 = 2;
    const kPosition: u32 = 4;
    const kAttribute: u32 = 1 << 6;
    const kCancel: u32 = 1 << 7;

    let prev = st.stylus;
    // Match IOHIDEventDriver's multiple-untouch suppression: drop duplicate out-of-range frames.
    if !sample.in_range && !prev.in_range {
        return;
    }
    if !sample.in_range {
        sample.x = prev.x;
        sample.y = prev.y;
        // UIKit only takes the hover path (and so ends a hover touch with phase RegionExited) when the
        // stylus child's Z stays non-zero: __UIEventHIDPencilMaximumPositionZForEvent returns 0 for a
        // zero Z, which makes __dispatchPreprocessedEventFromEventQueue skip _hoverEventForWindow:.
        // Keep the last hover height on range-out instead of reporting Z=0 with range=0.
        sample.z = if prev.z > 0.0 { prev.z } else { environment_hid::PEN_MIN_HOVER_Z };
        sample.pressure = 0.0;
        sample.touch = false;
        sample.barrel = false;
        sample.eraser = false;
    }
    let mut change = 0u32;
    if sample.in_range != prev.in_range {
        change |= kRange;
    }
    if sample.touch != prev.touch {
        change |= kTouch;
    }
    if sample.in_range && (sample.x != prev.x || sample.y != prev.y || sample.z != prev.z) {
        change |= kPosition;
    }
    if cancel {
        change |= kCancel;
    }
    if sample.in_range && change == 0 {
        // Pressure-, tilt-, or barrel-only update while stationary: still notify UIKit/PencilKit.
        change |= kPosition | kAttribute;
    }

    st.stylus.in_range = sample.in_range;
    st.stylus.touch = sample.touch;
    st.stylus.x = sample.x;
    st.stylus.y = sample.y;
    st.stylus.z = sample.z;
    if !st.stylus.logged_first && sample.in_range {
        st.stylus.logged_first = true;
        logf!(
            "ikernel: HID stylus: first event (in_range=%u touch=%u x=%.3f y=%.3f z=%.3f pressure=%.1f alt=%.3f az=%.3f)",
            u32::from(sample.in_range),
            u32::from(sample.touch),
            sample.x,
            sample.y,
            sample.z,
            sample.pressure,
            sample.altitude,
            sample.azimuth
        );
    }

    let d = &mut st.hid[hid_idx];
    let ts = mach_time_of(&mut d.input_time, time_ns);
    let sender = g_nodes()[d.node as usize].id;
    let bytes = build_stylus_queue_entry(ts, sender, sample, change);
    hid_enqueue(&st.hid[hid_idx], &bytes);
}

// A button is a key of the consumer page (0x30 power: the side button, 0xE9 and 0xEA
// volume), down or up.
fn enqueue_key(d: &mut HidService, usage_page: u32, usage: u32, down: bool, timestamp: u64) {
    let ts = if timestamp != 0 { timestamp } else { mach_time_of(&mut d.input_time, 0) };
    let q = HidKeyboardEvent {
        h: HidEventHeader {
            timestamp: ts,
            sender: g_nodes()[d.node as usize].id,
            options: kHidOptAbsolute,
            attribute_length: 0,
            event_count: 1,
        },
        e: HidKeyboardEventData {
            size: core::mem::size_of::<HidKeyboardEventData>() as u32,
            type_: 3, // keyboard
            options: kHidOptAbsolute,
            usage_page: usage_page as u16,
            usage: usage as u16,
            down: down as u32,
            press_count: 1,
            ..Default::default()
        },
    };
    hid_enqueue(d, as_bytes(&q));
}

// A wheel's turn is a scroll event along y (a watch's Digital Crown: UIKit makes its wheel
// event of one). The event's data is an axis event's: the three axes as 16.16 fixed point,
// as IOHIDEventCreateScrollEvent of this firmware stores them.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidScrollEventData {
    // IOHIDScrollEventData, 28 bytes
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    x: i32,
    y: i32,
    z: i32,
}
const _: () = assert!(core::mem::size_of::<HidScrollEventData>() == 28);

fn wheel_from_host(d: &mut HidService, dx: f32, dy: f32, time_ns: u64) {
    if !(dx > -4096.0 && dx < 4096.0 && dy > -4096.0 && dy < 4096.0) {
        return;
    }
    #[repr(C, packed)]
    struct ScrollEntry {
        h: HidEventHeader,
        e: HidScrollEventData,
    }
    let q = ScrollEntry {
        h: HidEventHeader {
            timestamp: mach_time_of(&mut d.input_time, time_ns),
            sender: g_nodes()[d.node as usize].id,
            options: 0,
            attribute_length: 0,
            event_count: 1,
        },
        e: HidScrollEventData {
            size: core::mem::size_of::<HidScrollEventData>() as u32,
            type_: 6, // scroll
            x: (dx * 65536.0) as i32,
            y: (dy * 65536.0) as i32,
            ..Default::default()
        },
    };
    hid_enqueue(d, as_bytes(&q));
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidMotionEventData {
    // IOHIDMotionEventData, 40 bytes (tests/guest/hidmotion.c)
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    x: i32,
    y: i32,
    z: i32, // 16.16
    motion_type: u32,
    motion_subtype: u32,
    sequence: u32,
}
const _: () = assert!(core::mem::size_of::<HidMotionEventData>() == 40);

// A sample of a motion sensor: type 13 accelerometer (g), 20 gyro (degrees a second: CoreMotion
// gives its clients radians), 21 compass (µT); x, y, z on the device's axes as iOS has them.
fn motion_from_host(d: &mut HidService, sequence: &mut u32, type_: u32, x: f64, y: f64, z: f64, time_ns: u64) {
    #[repr(C, packed)]
    struct MotionEntry {
        h: HidEventHeader,
        e: HidMotionEventData,
    }
    let fixed = |v: f64| (v * 65536.0) as i32;
    *sequence = sequence.wrapping_add(1);
    let q = MotionEntry {
        h: HidEventHeader {
            timestamp: mach_time_of(&mut d.input_time, time_ns),
            sender: g_nodes()[d.node as usize].id,
            options: 0,
            attribute_length: 0,
            event_count: 1,
        },
        e: HidMotionEventData {
            size: core::mem::size_of::<HidMotionEventData>() as u32,
            type_,
            x: fixed(x),
            y: fixed(y),
            z: fixed(z),
            sequence: *sequence,
            ..Default::default()
        },
    };
    hid_enqueue(d, as_bytes(&q));
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidOrientationEventData {
    // IOHIDOrientationEventData, 36 bytes (tests/guest/hidmotion.c)
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    usage: u32,
    unused: [u32; 3], // orientation_type 1: the device orientation, as a usage
    orientation_type: u32,
}
const _: () = assert!(core::mem::size_of::<HidOrientationEventData>() == 36);

// Which way up the phone is held, as UIDeviceOrientation numbers it (1 portrait .. 6 face
// down): locationd takes usage 100 + it. The AOP's time of the sample comes in a child, a
// vendor-defined event (Apple's page 0xFF15, usage 2, a u64): locationd skips an orientation
// whose time is not after the last one's. Each event of a queue entry has its own header.
fn orientation_from_host(d: &mut HidService, orientation: u32, time_ns: u64) {
    if !(1..=6).contains(&orientation) {
        return;
    }
    #[repr(C, packed)]
    struct OrientEntry {
        h: HidEventHeader,
        e: HidOrientationEventData,
        child_h: HidEventHeader,
        size: u32,
        type_: u32,
        options: u32,
        depth: u8,
        reserved: [u8; 3],
        usage_page: u16,
        usage: u16,
        version: u32,
        length: u32,
        time: u64,
    }
    const _: () = assert!(core::mem::size_of::<OrientEntry>() == 128);
    let ts = mach_time_of(&mut d.input_time, time_ns);
    let h = HidEventHeader {
        timestamp: ts,
        sender: g_nodes()[d.node as usize].id,
        options: 0,
        attribute_length: 0,
        event_count: 2,
    };
    let mut child_h = h;
    child_h.event_count = 1;
    let q = OrientEntry {
        h,
        e: HidOrientationEventData {
            size: core::mem::size_of::<HidOrientationEventData>() as u32,
            type_: 10, // kIOHIDEventTypeOrientation
            usage: 100 + orientation,
            orientation_type: 1,
            ..Default::default()
        },
        child_h,
        size: (core::mem::size_of::<OrientEntry>() - core::mem::offset_of!(OrientEntry, size)) as u32,
        type_: 1, // kIOHIDEventTypeVendorDefined
        options: 0,
        depth: 1,
        reserved: [0; 3],
        usage_page: 0xFF15,
        usage: 2,
        version: 0,
        length: core::mem::size_of::<u64>() as u32,
        time: ts,
    };
    hid_enqueue(d, as_bytes(&q));
}

// When a sample happened, for how fresh it is: the host's word, unless it is none or ahead of now.
fn sample_time(time_ns: u64) -> u64 {
    let now = now_ns();
    if time_ns != 0 && time_ns <= now {
        time_ns
    } else {
        now
    }
}

// The compass's sample, as iOS's report of one of its two services.
fn compass_event(m: &[f32; 18], flags: u32, timestamp: u64) -> HidCompassMotionEvent {
    let level = (flags & 0xff).min(5);
    let part = |from: usize| [m[from], m[from + 1], m[from + 2]];
    let report = CompassMotionReport {
        version: 2,
        calibration_level: level as i8,
        status: kCompassRunning
            | if flags & 0x100 != 0 { kCompassGyro } else { 0 }
            | if level > 0 { kCompassNorth } else { 0 },
        cal_score: if level > 0 { level as f32 / 5.0 } else { -1.0 },
        mag_raw: part(10),
        attitude: [m[0], m[1], m[2], m[3]],
        rotation_rate: part(4),
        user_acceleration: part(7),
        heading_deg: m[16],
        heading_accuracy_deg: m[17],
        mag_bias: part(13),
        mag_bias_var: [1.0; 3],
        mount_angle_deg: -1.0,
        ..Default::default()
    };
    HidCompassMotionEvent {
        h: HidEventHeader { timestamp, sender: 0, options: 1, attribute_length: 0, event_count: 1 },
        size: (core::mem::size_of::<HidCompassMotionEvent>() - core::mem::size_of::<HidEventHeader>()) as u32,
        type_: 1, // kIOHIDEventTypeVendorDefined
        options: 1,
        usage_page: kUsagePageAppleVendorMotion as u16,
        length: core::mem::size_of::<CompassMotionReport>() as u32,
        report,
        ..Default::default()
    }
}

impl HidCompassMotionEvent {
    /// The event as the service of `node` reports it.
    fn from_service(mut self, node: c_int, usage: u32) -> Self {
        self.h.sender = g_nodes()[node as usize].id;
        self.usage = usage as u16;
        self
    }
}

fn compass_motion_from_host(st: &mut HidState, m: &[f32; 18], flags: u32, time_ns: u64) {
    let nodes = *st
        .compass_nodes
        .get_or_insert_with(|| kCompassUsages.map(|usage| hid_node_of(kUsagePageAppleVendorMotion, usage)));
    if nodes == [-1; 2] {
        return;
    }
    let e = compass_event(m, flags, mach_time_of(&mut st.compass_floor, time_ns));
    // SAFETY: allocated in shared memory by init() before the first fork.
    unsafe {
        let latest = *g_latest_compass.get();
        let _hold = shm::Hold::new(&(*latest).lock);
        (*latest).time_ns = sample_time(time_ns);
        (*latest).event = e;
    }
    for (node, usage) in nodes.into_iter().zip(kCompassUsages) {
        if node < 0 {
            continue;
        }
        let e = e.from_service(node, usage);
        for h in st.hid.iter().filter(|h| h.node == node) {
            hid_enqueue(h, as_bytes(&e));
        }
    }
}

// How old the latest event may be to count: two samples and a bit at a slow rate, at least a
// quarter of a second, at most two seconds.
fn motion_window_ns(interval_us: Option<u32>) -> u64 {
    (u64::from(interval_us.unwrap_or(0)) * 2000 + 50_000_000).clamp(250_000_000, 2_000_000_000)
}

// The latest event of a FastPath client's service, as its mapping holds it: the size, then the event.
fn copy_latest_motion(cn_node: c_int, fast_path: *mut u32) {
    let Some(m) = motion_sensor_of_node(cn_node) else { return };
    let now = now_ns();
    let window = motion_window_ns(hostlink::sensor_interval_of(m.sensor));
    let fresh = |at: u64| at != 0 && now.saturating_sub(at) < window;
    let put = |event: Option<&[u8]>| {
        // SAFETY: the caller retains the kFastPathBytes mapping; both events are far smaller.
        unsafe {
            if let Some(e) = event {
                core::ptr::copy_nonoverlapping(e.as_ptr(), fast_path.add(1).cast::<u8>(), e.len());
            }
            (*(fast_path as *const AtomicU32)).store(event.map_or(0, |e| e.len() as u32), Ordering::Release);
        }
    };
    // SAFETY: both are allocated in shared memory by init() before the first fork.
    unsafe {
        if m.sensor == hostlink::kCompassMotion {
            let latest = *g_latest_compass.get();
            let _hold = shm::Hold::new(&(*latest).lock);
            let event = fresh((*latest).time_ns).then(|| (*latest).event.from_service(cn_node, m.usage));
            put(event.as_ref().map(|e| as_bytes(e)));
        } else {
            let latest = *g_latest_motion.get();
            let _hold = shm::Hold::new(&(*latest).lock);
            let event = fresh((*latest).time_ns).then_some((*latest).event);
            put(event.as_ref().map(|e| as_bytes(e)));
        }
    }
}

fn device_motion_from_host(st: &mut HidState, node: c_int, m: &[f32; 18], time_ns: u64) {
    let ts = mach_time_of(&mut st.device_motion_floor, time_ns);
    let mut report = DeviceMotionReport { version: 3, status_high: 1, ..Default::default() };
    report.attitude.copy_from_slice(&m[0..4]);
    report.rotation_rate.copy_from_slice(&m[4..7]);
    report.user_acceleration.copy_from_slice(&m[7..10]);
    let e = HidDeviceMotionEvent {
        h: HidEventHeader {
            timestamp: ts,
            sender: g_nodes()[node as usize].id,
            options: 1,
            attribute_length: 0,
            event_count: 1,
        },
        size: (core::mem::size_of::<HidDeviceMotionEvent>() - core::mem::size_of::<HidEventHeader>()) as u32,
        type_: 1, // kIOHIDEventTypeVendorDefined
        options: 1,
        depth: 0,
        reserved: [0; 3],
        usage_page: kUsagePageAppleVendorMotion as u16,
        usage: kUsageDeviceMotion as u16,
        version: 0,
        length: core::mem::size_of::<DeviceMotionReport>() as u32,
        report,
    };
    // SAFETY: g_latest_motion is allocated in shared memory by init() before the first fork.
    unsafe {
        let lm = *g_latest_motion.get();
        let _hold = shm::Hold::new(&(*lm).lock);
        (*lm).time_ns = sample_time(time_ns);
        (*lm).event = e;
    }
    for h in &st.hid {
        if h.node == node {
            hid_enqueue(h, as_bytes(&e));
        }
    }
}

// IOHIDAmbientLightSensorEventData, 80 bytes (iOS 27.2.1 24B156 IOKit).
// Verified against 24B156 IOKit.framework (`brightness.rs` / `hid.rs`): `color_temperature`
// (`kIOHIDEventFieldAmbientLightColorTemperature`, 0xC000A) is at offset 64 and `illuminance`
// (`kIOHIDEventFieldAmbientLightIlluminance`, 0xC000B) is at offset 72.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidAmbientLightEventData {
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    level: u32, // lux
    channel: [u32; 4],
    brightness_changed: u8,
    color_space: u8, // 1 = CIE XYZ
    pad: [u8; 2],
    color: [f64; 3], // CIE X, Y, Z (Y in lux)
    color_temperature: f64,
    illuminance: f64,
}
const _: () = assert!(core::mem::size_of::<HidAmbientLightEventData>() == 80);
const _: () = assert!(core::mem::offset_of!(HidAmbientLightEventData, level) == 16);
const _: () = assert!(core::mem::offset_of!(HidAmbientLightEventData, channel) == 20);
const _: () = assert!(core::mem::offset_of!(HidAmbientLightEventData, color_space) == 37);
const _: () = assert!(core::mem::offset_of!(HidAmbientLightEventData, color) == 40);
const _: () = assert!(core::mem::offset_of!(HidAmbientLightEventData, color_temperature) == 64);
const _: () = assert!(core::mem::offset_of!(HidAmbientLightEventData, illuminance) == 72);

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct HidAmbientLightEvent {
    h: HidEventHeader,
    e: HidAmbientLightEventData,
}
const _: () = assert!(core::mem::size_of::<HidAmbientLightEvent>() == 108);

// McCamy's approximation from CIE XYZ chromaticity; returns 0 on degenerate input.
fn mccamy_cct(x: f64, y: f64, z: f64) -> f64 {
    let sum = x + y + z;
    if !(sum > 0.0) || !sum.is_finite() {
        return 0.0;
    }
    let denom = 0.1858 - y / sum;
    if denom.abs() < 1e-6 {
        return 0.0;
    }
    let n = (x / sum - 0.3320) / denom;
    let cct = ((449.0 * n + 3525.0) * n + 6823.3) * n + 5520.33;
    if cct.is_finite() && cct > 0.0 {
        cct
    } else {
        0.0
    }
}

fn build_ambient_light_event(timestamp: u64, sender: u64, x: f64, y: f64, z: f64) -> HidAmbientLightEvent {
    // #467: a dark front sensor sends (0,0,0). Normalizing that as CIE XYZ loses
    // the white point and yields a 0 K HID event. Supply D65 at the smallest
    // positive bridge step for the colour fields alone. Keep actual lux below.
    let color = if [x, y, z] == [0.0; 3] {
        const STEP: f64 = 0.001;
        [STEP * 0.3127 / 0.3290, STEP, STEP * 0.3583 / 0.3290]
    } else {
        [x, y, z]
    };
    let level = if !y.is_finite() || y < 0.0 {
        0
    } else if y > 1_000_000.0 {
        1_000_000
    } else {
        y as u32
    };
    HidAmbientLightEvent {
        h: HidEventHeader { timestamp, sender, options: kHidOptAbsolute, attribute_length: 0, event_count: 1 },
        e: HidAmbientLightEventData {
            size: core::mem::size_of::<HidAmbientLightEventData>() as u32,
            type_: 12, // kIOHIDEventTypeAmbientLightSensor
            options: kHidOptAbsolute,
            depth: 0,
            reserved: [0; 3],
            level,
            channel: [level, 0, 0, 0],
            brightness_changed: 0,
            color_space: 1, // CIE XYZ
            pad: [0; 2],
            color,
            color_temperature: mccamy_cct(color[0], color[1], color[2]),
            illuminance: y,
        },
    }
}

// A sample of the ambient light: its CIE XYZ, Y in lux. CoreBrightness takes the components as
// the light's XYZ when the event's colour space is 1 (and divides them by pi for luminance),
// works out the chromaticity from them, and True Tone follows it.
fn ambient_light_from_host(d: &mut HidService, x: f64, y: f64, z: f64, time_ns: u64) {
    let ev =
        build_ambient_light_event(mach_time_of(&mut d.input_time, time_ns), g_nodes()[d.node as usize].id, x, y, z);
    hid_enqueue(d, as_bytes(&ev));
}

// Decodes IOMobileFramebufferSetMatrix(9, m) (selector 55): nine S31.32 row-major
// linear-RGB coefficients (72 bytes) into f32.
fn decode_iomfb_color_matrix(scalars: &[u64], inband: &[u8]) -> Option<[f32; 9]> {
    if scalars.len() != 1 || scalars[0] != 9 || inband.len() != 72 {
        return None;
    }
    let mut m = [0.0f32; 9];
    for (i, slot) in m.iter_mut().enumerate() {
        let v = i64::from_le_bytes(inband[8 * i..8 * (i + 1)].try_into().unwrap());
        *slot = (v as f64 / 4_294_967_296.0) as f32;
    }
    Some(m)
}

// The host's motion and ambient-light sensors: their services' usages and the events they report.
#[derive(Clone, Copy)]
struct MotionSensor {
    sensor: hostlink::Sensor,
    page: u32,
    usage: u32,
    event_type: u32,
}
impl MotionSensor {
    /// Whether its service has clients of IOHIDLib's FastPath.
    fn fast_path(&self) -> bool {
        matches!(self.sensor, hostlink::kDeviceMotion | hostlink::kCompassMotion)
    }
}
const kMotionSensors: [MotionSensor; 8] = [
    MotionSensor { sensor: hostlink::kAccelerometer, page: kUsagePageAppleVendor, usage: kUsageAccel, event_type: 13 },
    MotionSensor { sensor: hostlink::kGyro, page: kUsagePageAppleVendor, usage: kUsageGyro, event_type: 20 },
    MotionSensor { sensor: hostlink::kMagnetometer, page: kUsagePageAppleVendor, usage: kUsageCompass, event_type: 21 },
    MotionSensor {
        sensor: hostlink::kDeviceMotion,
        page: kUsagePageAppleVendorMotion,
        usage: kUsageDeviceMotion,
        event_type: 1,
    },
    MotionSensor {
        sensor: hostlink::kOrientation,
        page: kUsagePageSensor,
        usage: kUsageDeviceOrientation,
        event_type: 10,
    },
    MotionSensor {
        sensor: hostlink::kAmbientLight,
        page: kUsagePageAppleVendor,
        usage: kUsageAmbientLight,
        event_type: 12,
    },
    MotionSensor {
        sensor: hostlink::kCompassMotion,
        page: kUsagePageAppleVendorMotion,
        usage: kCompassUsages[0],
        event_type: 1,
    },
    MotionSensor {
        sensor: hostlink::kCompassMotion,
        page: kUsagePageAppleVendorMotion,
        usage: kCompassUsages[1],
        event_type: 1,
    },
];

fn motion_sensor_of_usage(page: u32, usage: u32) -> Option<&'static MotionSensor> {
    kMotionSensors.iter().find(|m| m.page == page && m.usage == usage)
}

// The registry's HID service of a usage pair, or -1.
fn hid_node_of(page: u32, usage: u32) -> c_int {
    for (n, nd) in g_nodes().iter().enumerate() {
        let p = nd.props.get(b"PrimaryUsagePage");
        let u = nd.props.get(b"PrimaryUsage");
        if matches!((p, u), (Some(p), Some(u)) if p.num == page as u64 && u.num == usage as u64)
            && conforms(nd, b"IOHIDEventService")
            && !nd.car_touch
        {
            return n as c_int;
        }
    }
    -1
}

fn motion_sensor_of_node(node: c_int) -> Option<&'static MotionSensor> {
    let props = &g_nodes()[node as usize].props;
    let page = props.get(b"PrimaryUsagePage")?;
    let usage = props.get(b"PrimaryUsage")?;
    motion_sensor_of_usage(page.num as u32, usage.num as u32)
}

// Sets how often a motion service's clients want samples, and says how often its sensor then runs.
fn set_motion_interval(m: &MotionSensor, us: u32) -> u32 {
    let Some(i) = kCompassUsages.iter().position(|&u| u == m.usage && m.sensor == hostlink::kCompassMotion) else {
        hostlink::sensor_interval(m.sensor, us);
        return us;
    };
    // SAFETY: allocated in shared memory by init() before the first fork.
    unsafe {
        let latest = *g_latest_compass.get();
        let _hold = shm::Hold::new(&(*latest).lock);
        (*latest).rate_us[i] = us;
        (*latest).rate_set[i] = true;
        let us = (*latest).rate_us.into_iter().filter(|&us| us != 0).min().unwrap_or(0);
        // Under the lock: a stop of one service must not come after a start of the other.
        hostlink::sensor_interval(m.sensor, us);
        us
    }
}

// What a motion service's clients last asked for, if they did.
fn motion_interval_of(m: &MotionSensor) -> Option<u32> {
    if m.sensor != hostlink::kCompassMotion {
        return hostlink::sensor_interval_of(m.sensor);
    }
    let i = kCompassUsages.iter().position(|&u| u == m.usage)?;
    // SAFETY: allocated in shared memory by init() before the first fork (null in a test that has not).
    unsafe {
        let latest = *g_latest_compass.get();
        if latest.is_null() {
            return None;
        }
        let _hold = shm::Hold::new(&(*latest).lock);
        (*latest).rate_set[i].then_some((*latest).rate_us[i])
    }
}

// Properties the HID event system sets on a service (io_registry_entry_set_properties or
// io_connect_set_properties: one OOL descriptor, serialized properties). On a motion sensor
// its ReportInterval, in microseconds, is how often its clients want samples, together (the
// most often any of them does), and 0 when none wants any: the host's sensor is turned on
// and off by it.
fn motion_properties(node: c_int, rq: &Request) {
    if (rq.bits & 0x80000000) == 0 || rq.size < 24 + 4 + 16 {
        return;
    }
    // SAFETY: rq.size >= 44 guarantees body has at least 20 bytes.
    let (count, desc_type, addr, size) = unsafe {
        let count = core::ptr::read_unaligned(rq.body as *const u32);
        let desc_type = *rq.body.add(4 + 11);
        let addr = core::ptr::read_unaligned(rq.body.add(4) as *const u64);
        let size = core::ptr::read_unaligned(rq.body.add(4 + 12) as *const u32);
        (count, desc_type, addr, size)
    };
    if count == 0 || desc_type != 1
    /* MACH_MSG_OOL_DESCRIPTOR */
    {
        return;
    }
    if !vm::range_in_guest(addr, size as u64) {
        return;
    }
    // SAFETY: range_in_guest checked [addr, addr + size) is inside guest memory.
    let raw = unsafe { core::slice::from_raw_parts(addr as *const u8, size as usize) };
    let mut v = Value::default();
    if !parse_matching(raw, &mut v) {
        return;
    }
    let Some(interval) = v.get(b"ReportInterval") else { return };
    if interval.t != T::kNumber {
        return;
    }
    let Some(m) = motion_sensor_of_node(node) else { return };
    let us = interval.integer() as u32;
    let runs = set_motion_interval(m, us);
    ilog!(kMissing, "motion sensor %d (usage %#x): every %u us (runs at %u us)", m.sensor as c_int, m.usage, us, runs);
}

fn input_from_host(in_: &hostlink::Input) {
    if in_.kind == hostlink::input::kSensor && in_.a == hostlink::kAmbientLight as u32 {
        update_ambient_light(in_.x, in_.y, in_.z, in_.time_ns);
        return;
    }
    if in_.kind == hostlink::input::kSensor && in_.a >= 7 {
        if let Some(sample) = environment_hid::Sample::decode(in_.a, in_.x, in_.y, in_.z) {
            update_environment(sample, [in_.x, in_.y, in_.z], in_.time_ns);
        }
        return;
    }
    let mut st = hid_lock();
    if in_.kind == hostlink::input::kDisconnected {
        if st.stylus.in_range && st.stylus.source == in_.source {
            if let Some(s_idx) = hid_service_for_idx(&st, kUsagePageDigitizer, kUsageStylus) {
                stylus_from_host(&mut st, s_idx, environment_hid::StylusSample::default(), true, 0);
            } else {
                st.stylus.in_range = false;
                st.stylus.touch = false;
            }
        }
    }
    if in_.kind == hostlink::input::kPointer {
        if let Some(idx) = hid_service_for_idx(&st, kUsagePageGenericDesktop, kUsagePointer) {
            st.buttons.set(in_.source, in_.a);
            pointer::send(&mut st, idx, (in_.x.into(), in_.y.into()), in_.b == 1, 0, in_.time_ns);
        }
        return;
    }
    if matches!(in_.kind, hostlink::input::kTouch | hostlink::input::kTrackpad | hostlink::input::kDisconnected) {
        let screen = hid_service_for_idx(&st, kUsagePageDigitizer, kUsageTouchScreen);
        if let Some(d_idx) = screen.filter(|_| in_.kind != hostlink::input::kTrackpad) {
            if in_.kind == hostlink::input::kDisconnected {
                for i in 0..5u32 {
                    let f = st.fingers[i as usize];
                    if f.down && f.source == in_.source {
                        touch_from_host(&mut st, d_idx, i, 3, f.x, f.y, 0);
                    }
                }
                return;
            }
            if in_.a >= 5 {
                return;
            }
            let f = st.fingers[in_.a as usize];
            if in_.b == 0 {
                // A new panel may already be taking input while the old connection is closing.
                if f.down {
                    touch_from_host(&mut st, d_idx, in_.a, 3, f.x, f.y, in_.time_ns);
                }
                st.fingers[in_.a as usize].source = in_.source;
            } else if f.source != in_.source {
                return;
            }
            touch_from_host(&mut st, d_idx, in_.a, in_.b, in_.x, in_.y, in_.time_ns);
        } else if let Some(p_idx) = hid_service_for_idx(&st, kUsagePageGenericDesktop, kUsagePointer) {
            // Desktop pointer mode (no touchscreen digitizer): relative trackpad with tap-to-click,
            // tap-and-drag, two-finger right-click, and two-finger scroll.
            if in_.kind == hostlink::input::kDisconnected {
                let release = st.trackpad.source == in_.source && st.trackpad.dragging;
                if st.trackpad.source == in_.source {
                    st.trackpad = TrackpadState::default();
                }
                if st.buttons.set(in_.source, 0) || release {
                    pointer::send(&mut st, p_idx, (0., 0.), false, 0, in_.time_ns);
                }
                return;
            }
            if in_.a > 1 {
                return;
            }
            let fi = in_.a as usize;
            let cx = in_.x.clamp(0.0, 1.0);
            let cy = in_.y.clamp(0.0, 1.0);
            let rotate_delta = |raw_dx: f64, raw_dy: f64| -> (f64, f64) {
                match g_touch_rotate.load(Ordering::Relaxed) {
                    90 => (-raw_dy, raw_dx),
                    180 => (-raw_dx, -raw_dy),
                    270 => (raw_dy, -raw_dx),
                    _ => (raw_dx, raw_dy),
                }
            };
            if in_.b == 0 {
                // finger down
                if !st.trackpad.down[0] && !st.trackpad.down[1] {
                    let now = if in_.time_ns != 0 { in_.time_ns } else { now_ns() };
                    let last_tap = st.trackpad.last_tap_ns;
                    let drag = fi == 0
                        && st.trackpad.source == in_.source
                        && last_tap != 0
                        && now > last_tap
                        && now - last_tap < 300_000_000;
                    st.trackpad.source = in_.source;
                    st.trackpad.moved = false;
                    st.trackpad.two_finger = false;
                    st.trackpad.dragging = drag;
                    st.trackpad.start_x = cx;
                    st.trackpad.start_y = cy;
                    if drag {
                        pointer::send(&mut st, p_idx, (0., 0.), false, 0, in_.time_ns);
                    }
                } else if st.trackpad.source != in_.source {
                    return;
                } else {
                    if st.trackpad.dragging {
                        st.trackpad.dragging = false;
                        pointer::send(&mut st, p_idx, (0., 0.), false, 0, in_.time_ns);
                    }
                    st.trackpad.two_finger = true;
                }
                st.trackpad.down[fi] = true;
                st.trackpad.last_x[fi] = cx;
                st.trackpad.last_y[fi] = cy;
            } else if !st.trackpad.down[fi] || st.trackpad.source != in_.source {
                return;
            } else if in_.b == 1 {
                // finger move
                let pw = kPanelWidth() as f64;
                let ph = kPanelHeight() as f64;
                let raw_dx = (cx - st.trackpad.last_x[fi]) as f64 * pw;
                let raw_dy = (cy - st.trackpad.last_y[fi]) as f64 * ph;
                st.trackpad.last_x[fi] = cx;
                st.trackpad.last_y[fi] = cy;
                let (dx, dy) = rotate_delta(raw_dx, raw_dy);
                if fi == 0 {
                    let tx = (cx - st.trackpad.start_x) as f64 * pw;
                    let ty = (cy - st.trackpad.start_y) as f64 * ph;
                    if tx * tx + ty * ty > 64.0 {
                        st.trackpad.moved = true;
                    }
                }
                if st.trackpad.two_finger {
                    if fi == 0 && (dx.abs() > 0.5 || dy.abs() > 0.5) {
                        st.trackpad.moved = true;
                        wheel_from_host(&mut st.hid[p_idx], (dx * 0.12) as f32, (dy * 0.12) as f32, in_.time_ns);
                    }
                } else if fi == 0 && (dx != 0.0 || dy != 0.0) {
                    pointer::send(&mut st, p_idx, (dx * 0.85, dy * 0.85), false, 0, in_.time_ns);
                }
            } else {
                // finger up / cancel
                st.trackpad.down[fi] = false;
                if !st.trackpad.down[0] && !st.trackpad.down[1] {
                    let tap = in_.b == 2 && !st.trackpad.moved;
                    if st.trackpad.dragging {
                        st.trackpad.dragging = false;
                        pointer::send(&mut st, p_idx, (0., 0.), false, 0, in_.time_ns);
                        st.trackpad.last_tap_ns = 0;
                    } else if tap {
                        let btn = if st.trackpad.two_finger { 2 } else { 1 };
                        pointer::send(&mut st, p_idx, (0., 0.), false, btn, in_.time_ns);
                        pointer::send(&mut st, p_idx, (0., 0.), false, 0, in_.time_ns);
                        st.trackpad.last_tap_ns = if st.trackpad.two_finger {
                            0
                        } else if in_.time_ns != 0 {
                            in_.time_ns
                        } else {
                            now_ns()
                        };
                    } else {
                        st.trackpad.last_tap_ns = 0;
                    }
                    st.trackpad.two_finger = false;
                }
            }
        }
    } else if in_.kind == hostlink::input::kKey && in_.a == (kUsagePageTelephony << 16 | kUsageRinger) {
        st.ringer_on = in_.b != 0;
        let on = st.ringer_on;
        if let Some(d_idx) = hid_service_for_idx(&st, kUsagePageTelephony, kUsageTelephonyPhone) {
            enqueue_key(&mut st.hid[d_idx], kUsagePageTelephony, kUsageRinger, on, 0);
        }
    } else if in_.kind == hostlink::input::kKey {
        let page = in_.a >> 16;
        let usage = in_.a & 0xffff;
        // All non-keyboard buttons, including the telephony-page Action Button (0x0b/0x2d),
        // go through the consumer-control service: backboardd's button processor reads its
        // event queue and routes the Action usage from there. The telephony Ringer service
        // is only polled through copyEvent, not read as an event queue.
        let mut d_idx = if page == kUsagePageKeyboard {
            hid_service_for_idx(&st, kUsagePageGenericDesktop, kUsageKeyboard)
        } else {
            None
        };
        if d_idx.is_none() {
            d_idx = hid_service_for_idx(&st, kUsagePageConsumer, kUsageConsumerControl);
        }
        if let Some(idx) = d_idx {
            enqueue_key(&mut st.hid[idx], page, usage, in_.b != 0, 0);
        }
    } else if in_.kind == hostlink::input::kWheel {
        let mut d_idx = hid_service_for_idx(&st, kUsagePageGenericDesktop, kUsagePointer);
        if d_idx.is_none() {
            d_idx = hid_service_for_idx(&st, kUsagePageConsumer, kUsageConsumerControl);
        }
        if let Some(idx) = d_idx {
            wheel_from_host(&mut st.hid[idx], in_.x, in_.y, in_.time_ns);
        }
    } else if in_.kind == hostlink::input::kSensor {
        for m in &kMotionSensors {
            if m.sensor != in_.a as c_int {
                continue;
            }
            let Some(d_idx) = hid_service_for_idx(&st, m.page, m.usage) else { return };
            if m.sensor == hostlink::kOrientation {
                orientation_from_host(&mut st.hid[d_idx], in_.x as u32, in_.time_ns);
                return;
            }
            let k = if m.sensor == hostlink::kGyro { 180.0 / core::f64::consts::PI } else { 1.0 };
            let HidState { hid, motion_sequence, .. } = &mut *st;
            motion_from_host(
                &mut hid[d_idx],
                motion_sequence,
                m.event_type,
                in_.x as f64 * k,
                in_.y as f64 * k,
                in_.z as f64 * k,
                in_.time_ns,
            );
        }
    } else if in_.kind == hostlink::input::kDeviceMotion {
        let node =
            *st.device_motion_node.get_or_insert_with(|| hid_node_of(kUsagePageAppleVendorMotion, kUsageDeviceMotion));
        if node >= 0 {
            device_motion_from_host(&mut st, node, &in_.motion, in_.time_ns);
        }
    } else if in_.kind == hostlink::input::kCompassMotion {
        compass_motion_from_host(&mut st, &in_.motion, in_.b, in_.time_ns);
    } else if in_.kind == hostlink::input::kPen {
        let Some(sample) = environment_hid::StylusSample::decode(
            in_.a,
            in_.x,
            in_.y,
            in_.motion[0],
            in_.z,
            in_.motion[1],
            in_.motion[2],
        ) else {
            return;
        };
        let Some(s_idx) = hid_service_for_idx(&st, kUsagePageDigitizer, kUsageStylus) else {
            return;
        };
        if sample.in_range {
            if st.stylus.in_range && st.stylus.source != in_.source {
                stylus_from_host(&mut st, s_idx, environment_hid::StylusSample::default(), true, in_.time_ns);
            }
            st.stylus.source = in_.source;
        } else if st.stylus.in_range && st.stylus.source != in_.source {
            return;
        }
        stylus_from_host(&mut st, s_idx, sample, false, in_.time_ns);
    }
}

fn update_ambient_light(x: f32, y: f32, z: f32, timestamp: u64) {
    if !x.is_finite() || !y.is_finite() || !z.is_finite() || x < 0.0 || y < 0.0 || z < 0.0 {
        return;
    }
    // Sensor 6 carries CIE XYZ with Y in lux. Feed Auto-Brightness with Y while delivering
    // the full colour XYZ sample to CoreBrightness / True Tone.
    let millilux = (y.clamp(0.0, 100_000.0) * 1_000.0).round() as u32;
    crate::brightness::on_als_sample(millilux, 0, 0);

    let mut seq = 0u32;
    // SAFETY: init_input allocates g_environment in shared memory before fork (null only in isolated unit tests).
    let shared = unsafe { *g_environment.get() };
    if !shared.is_null() {
        // SAFETY: shared points to our shm-allocated EnvironmentReadings.
        unsafe {
            let _hold = shm::Hold::new(&(*shared).lock);
            let slot = &mut (*shared).latest[0];
            seq = slot.sequence.wrapping_add(1).max(1);
            *slot = EnvironmentReading { xyz: [x, y, z], timestamp, sequence: seq };
            if seq == 1 {
                logf!("ikernel: HID ambient light sensor (XYZ): first sample");
            }
            shm::wake_all(&(*shared).changed);
        }
    }

    // Also deliver directly to any in-process client (typically backboardd) for zero wake latency;
    // advancing environment_sequence under hid_lock prevents deliver_environment from duplicating it.
    let mut st = hid_lock();
    if let Some(idx) = hid_service_for_idx(&st, kUsagePageAppleVendor, kUsageAmbientLight) {
        let d = &mut st.hid[idx];
        if !d.queue.is_null() && d.notify_port != 0 {
            let newer = seq == 0 || d.environment_sequence == 0 || seq.wrapping_sub(d.environment_sequence) as i32 > 0;
            if newer {
                if seq != 0 {
                    d.environment_sequence = seq;
                }
                ambient_light_from_host(d, f64::from(x), f64::from(y), f64::from(z), timestamp);
            }
        }
    }
}

fn update_environment(sample: environment_hid::Sample, xyz: [f32; 3], timestamp: u64) {
    let sensor = sample.sensor();
    if sensor.id == crate::brightness::kSensorAls {
        let millilux = (xyz[1].clamp(0.0, 100_000.0) * 1_000.0).round() as u32;
        crate::brightness::on_als_sample(millilux, 0, 0);
    }
    if g_environment_mask.load(Ordering::Relaxed) & u32::from(sensor.mask) == 0 {
        return;
    }
    // SAFETY: init_input allocated the shared readings before fork when this mask bit was set.
    unsafe {
        let shared = *g_environment.get();
        let _hold = shm::Hold::new(&(*shared).lock);
        let slot = &mut (*shared).latest[(sensor.id - 6) as usize];
        *slot = EnvironmentReading { xyz, timestamp, sequence: slot.sequence.wrapping_add(1).max(1) };
        if slot.sequence == 1 {
            logf!("ikernel: HID environmental sensor %u: first sample", sensor.id);
        }
        shm::wake_all(&(*shared).changed);
    }
}

fn deliver_environment_reading(d: &mut HidService, sensor: &environment_hid::Sensor, r: EnvironmentReading) {
    // A reader can take its snapshot just before the queue-mapping RPC replays a newer sample.
    let newer = d.environment_sequence == 0 || r.sequence.wrapping_sub(d.environment_sequence) as i32 > 0;
    if r.sequence == 0 || !newer || d.queue.is_null() || d.notify_port == 0 {
        return;
    }
    let [x, y, z] = r.xyz;
    if sensor.id == hostlink::kAmbientLight as u32 {
        if !x.is_finite() || !y.is_finite() || !z.is_finite() || x < 0.0 || y < 0.0 || z < 0.0 {
            return;
        }
        d.environment_sequence = r.sequence;
        ambient_light_from_host(d, f64::from(x), f64::from(y), f64::from(z), r.timestamp);
        return;
    }
    let Some(sample) = environment_hid::Sample::decode(sensor.id, x, y, z) else { return };
    d.environment_sequence = r.sequence;
    let header = HidEventHeader {
        timestamp: mach_time_of(&mut d.input_time, r.timestamp),
        sender: g_nodes()[d.node as usize].id,
        event_count: 1,
        ..HidEventHeader::default()
    };
    let mut data = [0; 80];
    let size = sample.event_data(r.sequence, &mut data);
    let mut record = [0; 108];
    record[..28].copy_from_slice(as_bytes(&header));
    record[28..28 + size].copy_from_slice(&data[..size]);
    hid_enqueue(d, &record[..28 + size]);
}

fn replay_environment_reading(d: &mut HidService) {
    let Some(sensor) = environment_hid::SENSORS.iter().find(|s| s.page == d.usage_page && s.usage == d.usage) else {
        return;
    };
    // SAFETY: a published environmental service implies init_input allocated the shared readings.
    let r = unsafe {
        let shared = *g_environment.get();
        if shared.is_null() {
            return;
        }
        let _hold = shm::Hold::new(&(*shared).lock);
        (*shared).latest[(sensor.id - 6) as usize]
    };
    deliver_environment_reading(d, sensor, r);
}

extern "C" fn deliver_environment(_: *mut c_void) -> *mut c_void {
    // SAFETY: the environmental client only starts this reader if init_input allocated the shared readings.
    let shared = unsafe { *g_environment.get() };
    let changed = unsafe { &(*shared).changed };
    loop {
        let seen = changed.load(Ordering::Acquire);
        let readings = unsafe {
            let _hold = shm::Hold::new(&(*shared).lock);
            (*shared).latest
        };
        {
            let mut st = hid_lock();
            for (sensor, reading) in environment_hid::SENSORS.iter().zip(readings) {
                if let Some(idx) = hid_service_for_idx(&st, sensor.page, sensor.usage) {
                    deliver_environment_reading(&mut st.hid[idx], sensor, reading);
                }
            }
        }
        shm::wait(changed, seen, -1, None);
    }
}

fn submit_button(report: ButtonReport) -> i32 {
    // SAFETY: g_buttons is allocated in shared memory by init_input() before the first fork.
    unsafe {
        let b = *g_buttons.get();
        let _hold = shm::Hold::new(&(*b).lock);
        let cap = (*b).pending.len() as u32;
        if (*b).count == cap {
            return kIOReturnNoSpace;
        }
        let idx = (((*b).head + (*b).count) % cap) as usize;
        (*b).pending[idx] = report;
        (*b).count += 1;
        shm::wake_all(&(*b).changed);
    }
    0
}

extern "C" fn deliver_buttons(_: *mut c_void) -> *mut c_void {
    let display_owner = car_touch::reader();
    let mut source = 0;
    loop {
        let mut action = None;
        let mut report = ButtonReport::default();
        let seen;
        let have;
        // SAFETY: g_buttons is allocated in shared memory by init_input() before the first fork.
        unsafe {
            let b = *g_buttons.get();
            seen = (*b).changed.load(Ordering::SeqCst);
            {
                let _hold = shm::Hold::new(&(*b).lock);
                have = (*b).count != 0;
                if have {
                    report = (*b).pending[(*b).head as usize];
                    (*b).head = ((*b).head + 1) % (*b).pending.len() as u32;
                    (*b).count -= 1;
                } else if display_owner {
                    action = (*b).car.next(&mut source);
                }
            }
            if !have && action.is_none() {
                shm::wait(&(*b).changed, seen, -1, None);
                continue;
            }
        }
        let mut st = hid_lock();
        if let Some(action) = action {
            car_touch::dispatch(&mut st, action);
        } else if let Some(idx) = hid_service_for_idx(&st, kUsagePageConsumer, kUsageConsumerControl) {
            enqueue_key(&mut st.hid[idx], kUsagePageConsumer, 0x40, report.down, report.timestamp);
        }
    }
}

fn button_method(cn: &mut ConnectionState, selector: u32, scalars: &[u64], input: &[u8]) -> i32 {
    match selector {
        0 => {
            // Create: consumer control, one Menu bit followed by seven padding bits.
            const DESCRIPTOR: [u8; 25] = [
                0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x40, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81,
                0x02, 0x75, 0x07, 0x95, 0x01, 0x81, 0x01, 0xc0,
            ];
            let mut props = Value::default();
            if !parse_matching(input, &mut props) {
                return kIOReturnBadArgument;
            }
            let Some(d) = props.get(b"ReportDescriptor") else { return kIOReturnUnsupported };
            if d.t != T::kData {
                return kIOReturnUnsupported;
            }
            if cn.car.source != 0 {
                return car_touch::EXCLUSIVE;
            }
            if d.s.as_slice() != DESCRIPTOR {
                if cn.home_button || scalars.len() != 1 {
                    return kIOReturnUnsupported;
                }
                return car_touch::create(cn, &props, &d.s);
            }
            cn.home_button = true;
            0
        }
        1 => {
            car_touch::close(cn);
            0 // Terminate
        }
        2 => {
            // HandleReport
            if cn.car.source != 0 {
                return car_touch::report(&cn.car, scalars, input);
            }
            if !cn.home_button {
                return kIOReturnNoDevice;
            }
            if input.len() != 1 || scalars.len() != 1 {
                return kIOReturnBadArgument;
            }
            submit_button(ButtonReport { timestamp: scalars[0], down: (input[0] & 1) != 0 })
        }
        4 => {
            if cn.home_button || car_touch::registered(&cn.car) {
                0
            } else {
                kIOReturnNoDevice // RegisterService
            }
        }
        _ => kIOReturnUnsupported,
    }
}

// User clients: services that accept io_connect_method without doing anything need a
// class name here; the rest answer kIOReturnUnsupported.
// Accepting clients answer success with zeroed outputs of the sizes asked for.
fn accepting(cls: &[u8]) -> bool {
    matches!(
        cls,
        b"AppleMobileFileIntegrity"
            | b"IOKitDiagnostics"
            | b"AppleSEPManager"
            | b"AppleKeyStore"
            | b"IOPMrootDomain"
            | b"IOMobileFramebufferShim"
            | b"IOHIDSystem"
            | b"AppleARMBacklight"
            | b"AppleSPUHapticsAudioDriver"
            | b"IONetworkStack"
    )
}

/// 24B156 `IO80211.framework` (`_Apple80211BindToInterfaceWithService`) opens `IO80211Interface` and
/// calls three struct methods before issuing BSD `SIOCGA80211`/`SIOCSA80211` ioctls:
/// - selector 0: 0x3c30-byte request (`ioctl_cmd` at `+0`, inline payload at `+8..+0x3c08`,
///   `struct apple80211req` at `+0x3c08..+0x3c30`; bind runs a sanity check for `IOC_DRIVER_VERSION` = 43);
/// - selector 1: 1-byte boolean `use_userclient` (`0` routes subsequent calls over BSD socket ioctls);
/// - selector 7: 1-byte boolean capability flag (`0`).
const kIO80211UcInputLen: usize = 0x3c30;
const kIO80211UcReqOffset: usize = 0x3c08;
static g_io80211_uc_logged: AtomicBool = AtomicBool::new(false);

fn io80211_method(selector: u32, inband: &[u8], out_cap: usize) -> Result<Vec<u8>, i32> {
    match selector {
        0 => {
            if inband.len() < kIO80211UcInputLen {
                return Err(kIOReturnBadArgument);
            }
            let ioctl_cmd = u32::from_le_bytes(inband[0..4].try_into().unwrap());
            let is_set = match ioctl_cmd {
                0x8028_69c8 | 0x802c_69c8 => true,  // SIOCSA80211 (40 / 44 B)
                0xc028_69c9 | 0xc02c_69c9 => false, // SIOCGA80211 (40 / 44 B)
                _ => return Err(kIOReturnBadArgument),
            };
            let raw = &inband[kIO80211UcReqOffset..];
            let rq = crate::wifi::Apple80211Req {
                req_if_name: raw[..16].try_into().unwrap(),
                req_type: i32::from_le_bytes(raw[16..20].try_into().unwrap()),
                req_val: i32::from_le_bytes(raw[20..24].try_into().unwrap()),
                req_len: u32::from_le_bytes(raw[24..28].try_into().unwrap()),
                ..Default::default()
            };
            let payload = &inband[8..kIO80211UcReqOffset];
            let resp =
                crate::wifi::userclient_request(is_set, &rq, payload, out_cap, crate::bsd_if::fallback_wifi_state_now)
                    .map_err(|e| match e {
                        crate::darwin::EOPNOTSUPP_ => kIOReturnUnsupported,
                        crate::darwin::ENOENT_ => kIOReturnNotFound,
                        crate::darwin::EINVAL_ => kIOReturnBadArgument,
                        _ => kIOReturnError,
                    })?;
            if !g_io80211_uc_logged.swap(true, Ordering::Relaxed) {
                logf!(
                    "ikernel: wifi: IO80211Interface userclient selector 0 (cmd=%#x req=%d) -> %zu B",
                    ioctl_cmd as c_uint,
                    rq.req_type as c_int,
                    resp.len()
                );
            }
            Ok(resp)
        }
        1 | 7 => Ok(vec![0u8; out_cap.min(1)]),
        _ => Err(kIOReturnUnsupported),
    }
}

// The layout properties of an IOSurface creation dictionary.
fn num_of(d: &Value, key: &[u8]) -> u64 {
    match d.get(key) {
        Some(v) if v.t == T::kNumber => v.integer(),
        _ => 0,
    }
}

fn surface_props(ser: &[u8], p: &mut iosurface::Props) -> bool {
    let mut d = Value::default();
    if !parse_matching(ser, &mut d) || d.t != T::kDict {
        return false;
    }
    *p = iosurface::Props::default();
    p.width = num_of(&d, b"IOSurfaceWidth");
    p.height = num_of(&d, b"IOSurfaceHeight");
    p.bytes_per_row = num_of(&d, b"IOSurfaceBytesPerRow");
    p.offset = num_of(&d, b"IOSurfaceOffset");
    p.alloc_size = num_of(&d, b"IOSurfaceAllocSize");
    p.pixel_format = num_of(&d, b"IOSurfacePixelFormat") as u32;
    p.cache_mode = num_of(&d, b"IOSurfaceCacheMode") as u32;
    p.bytes_per_element = num_of(&d, b"IOSurfaceBytesPerElement") as u16;
    p.element_width = num_of(&d, b"IOSurfaceElementWidth") as u8;
    p.element_height = num_of(&d, b"IOSurfaceElementHeight") as u8;
    if let Some(planes) = d.get(b"IOSurfacePlaneInfo") {
        if planes.t == T::kArray {
            for pl in &planes.arr {
                if p.plane_count >= 4 || pl.t != T::kDict {
                    break;
                }
                let o = &mut p.planes[p.plane_count as usize];
                p.plane_count += 1;
                o.width = num_of(pl, b"IOSurfacePlaneWidth");
                o.height = num_of(pl, b"IOSurfacePlaneHeight");
                o.base = pl.get(b"IOSurfacePlaneBase").filter(|v| v.t == T::kNumber).map(Value::integer);
                o.offset = pl
                    .get(b"IOSurfacePlaneOffset")
                    .filter(|v| v.t == T::kNumber)
                    .map_or(o.base.unwrap_or(0), Value::integer);
                o.bytes_per_row = num_of(pl, b"IOSurfacePlaneBytesPerRow");
                o.size = num_of(pl, b"IOSurfacePlaneSize");
                o.bytes_per_element = num_of(pl, b"IOSurfacePlaneBytesPerElement") as u16;
                o.element_width = num_of(pl, b"IOSurfacePlaneElementWidth") as u8;
                o.element_height = num_of(pl, b"IOSurfacePlaneElementHeight") as u8;
            }
        }
    }
    true
}

fn nul_terminated(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s);
    v.push(0);
    v
}

fn reply_cstr(out: &mut ReplySpec, s: &[u8]) {
    let v = nul_terminated(s);
    out.cstr(&v);
}

fn hash_bytes(s: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// The sealed Mac System volume, independent of the session identifier.
pub(crate) fn boot_volume_uuid() -> Option<&'static CStr> {
    load();
    reg().boot_uuid.as_deref()
}

/// devfs: is `name` ("disk0s1", or "rdisk0s1" for the raw device) the node of a disk in
/// the registry (an IOMedia with that BSD name)? Gives its device number.
pub fn disk_node(name: &CStr, raw: &mut bool, rdev: &mut u32) -> bool {
    let mut s = name.to_bytes();
    *raw = s.first() == Some(&b'r');
    if *raw {
        s = &s[1..];
    }
    if !s.starts_with(b"disk") {
        return false;
    }
    load();
    for n in g_nodes().iter() {
        // The media object: the node with the device number (drivers above it repeat the name).
        let (Some(bsd), Some(major), Some(minor)) =
            (n.props.get(b"BSD Name"), n.props.get(b"BSD Major"), n.props.get(b"BSD Minor"))
        else {
            continue;
        };
        if bsd.s != s {
            continue;
        }
        *rdev = ((major.num << 24) | minor.num) as u32;
        return true;
    }
    false
}

/// iokit_user_client_trap(connect, index, p1..p6): a[0] is the connection's name.
pub fn user_client_trap(a: &[u64]) -> u64 {
    load();
    let mut data: u64 = 0;
    if a.len() < 2 || ipc::kobject_of(a[0] as u32, Some(&mut data)) != Kobj::kIoConnect {
        return kIOReturnBadArgument as u32 as u64;
    }
    let Some(c) = conns().get(data as usize) else {
        return kIOReturnBadArgument as u32 as u64;
    };
    let cls = &g_nodes()[c.node as usize].cls;
    if cls == b"RgfxAccelerator" && gpu::permits_background(c.type_, a[1]) {
        return 0;
    }
    if cls == b"IOSurfaceRoot" {
        return iosurface::trap(a[1] as u32, &a[2..]);
    }
    let cls_c = nul_terminated(cls);
    ilog!(kMissing, "IOConnectTrap %s index %llu", cls_c.as_ptr() as *const c_char, a[1] as c_ulonglong);
    kIOReturnUnsupported as u32 as u64
}

static g_hid_sys_mem: AtomicU64 = AtomicU64::new(0);
static g_swap_id: AtomicU32 = AtomicU32::new(0);

/// Answers an IOKit MIG request (ids 2800..2899) sent to the main port or to an IOKit
/// object. Returns false if the routine is not one handled here.
pub fn serve(kind: Kobj, rq: &Request, out: &mut ReplySpec) -> bool {
    load();
    let mut rd = Reader::new(rq);
    let mut node: c_int = if kind == Kobj::kIoObject { rq.kobj_data as c_int } else { -1 };
    if node >= g_nodes().len() as c_int {
        node = -1;
    }
    let cidx = rq.kobj_data as usize;
    let conn = if kind == Kobj::kIoConnect { conns().get(cidx) } else { None };
    if node >= 0 && node == reg().g_car_touch && rq.id != 2871 && !car_touch::current(rq.kobj_data) {
        out.ret = kIOReturnNoDevice;
        return true;
    }
    let iter = if kind == Kobj::kIoIterator { iters().get(cidx) } else { None };
    let need_node = |out: &mut ReplySpec| -> bool {
        if node < 0 {
            out.ret = kIOReturnBadArgument;
            return false;
        }
        true
    };
    match rq.id {
        2877 => {
            // io_server_version
            out.u64(0x0000000013480000);
            true
        }
        2800 => {
            // io_object_get_class
            if kind == Kobj::kIoIterator {
                out.cstr(b"IOUserIterator\0");
                return true;
            }
            if kind == Kobj::kIoConnect {
                reply_cstr(out, baseband_connection_class(rq.kobj_data).unwrap_or(b"IOUserClient"));
                return true;
            }
            if !need_node(out) {
                return true;
            }
            reply_cstr(out, &g_nodes()[node as usize].cls);
            true
        }
        2801 => {
            // io_object_conforms_to
            let cls = rd.cstr();
            if kind == Kobj::kIoConnect {
                let conforms = baseband_connection_class(rq.kobj_data).is_some_and(|client| {
                    cls == client
                        || matches!(cls.as_slice(), b"IOUserClient" | b"IOService" | b"IORegistryEntry" | b"OSObject")
                });
                out.u32(u32::from(conforms));
                return true;
            }
            out.u32(u32::from(node >= 0 && conforms(&g_nodes()[node as usize], &cls)));
            true
        }
        2860 => {
            // io_object_get_superclass(main, obj_name)
            let cls = rd.cstr();
            if cls == b"IOUserClient" {
                reply_cstr(out, b"IOService");
                return true;
            }
            let mut sup: Vec<u8> = Vec::new();
            for nd in g_nodes().iter() {
                if baseband_client_class(nd) == Some(cls.as_slice()) {
                    reply_cstr(out, b"IOUserClient");
                    return true;
                }
                for k in 0..nd.chain.len().saturating_sub(1) {
                    if nd.chain[k] == cls {
                        sup = nd.chain[k + 1].clone();
                        break;
                    }
                }
            }
            if sup.is_empty() {
                out.ret = kIOReturnNotFound;
                return true;
            }
            reply_cstr(out, &sup);
            true
        }
        2802 => {
            // io_iterator_next
            let port = match iter {
                Some(it) if it.live => car_touch::next(cidx, it),
                Some(it) => it.next_data().map_or(0, |data| ipc::kobject_port(Kobj::kIoObject, data)),
                None => 0,
            };
            out.ports.push(port);
            true
        }
        2803 => {
            // io_iterator_reset
            if let Some(it) = iter {
                it.pos.store(0, Ordering::Relaxed);
            }
            true
        }
        2834 => {
            // io_iterator_is_valid
            out.u32(1);
            true
        }
        2844 | 2882 => {
            // io_service_match_property_table(_bin): does this entry match?
            if !need_node(out) {
                return true;
            }
            let ms = if rq.id == 2844 { rd.cstr() } else { rd.inband() };
            let mut m = Value::default();
            if !parse_matching(&ms, &mut m) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            out.u32(u32::from(matches(node, &m)));
            true
        }
        2873 | 2804 | 2880 | 2881 => {
            // get_matching_service(s): XML c_string (2873/2804) or binary inband (2880/2881)
            let ms = if rq.id == 2873 || rq.id == 2804 { rd.cstr() } else { rd.inband() };
            let mut m = Value::default();
            if !parse_matching(&ms, &mut m) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            let found = match_all(&m);
            note_pci_match(&m, found.len(), false);
            if found.is_empty() {
                crate::appleid::note_iokit_miss(|| describe(&m));
            }
            if log_on(Log::kMissing) {
                let desc = nul_terminated(&describe(&m));
                logf!("IOKit match %s -> %zu", desc.as_ptr() as *const c_char, found.len());
            }
            if rq.id == 2873 || rq.id == 2880 {
                out.ports.push(object_port(found.first().copied().unwrap_or(-1)));
            } else {
                out.ports.push(iterator_port(found));
            }
            true
        }
        2883 | 2884 | 2849 | 2868 => {
            // io_service_add_notification(_bin, _64): hotplug and current matches
            let type_ = rd.cstr();
            let ms = if rq.id == 2849 || rq.id == 2868 { rd.cstr() } else { rd.inband() };
            let mut m = Value::default();
            let mut found = Vec::new();
            let parsed = parse_matching(&ms, &mut m);
            if parsed && car_touch::matching(&type_, &m, rq, &mut rd, out) {
                return true;
            }
            if parsed
                && matches!(
                    type_.as_slice(),
                    b"IOServiceFirstPublish" | b"IOServicePublish" | b"IOServiceFirstMatch" | b"IOServiceMatched"
                )
            {
                found = match_all(&m);
                note_pci_match(&m, found.len(), true);
            }
            if log_on(Log::kMissing) {
                let tc = nul_terminated(&type_);
                let desc = nul_terminated(&describe(&m));
                logf!(
                    "IOKit notification %s %s -> %zu",
                    tc.as_ptr() as *const c_char,
                    desc.as_ptr() as *const c_char,
                    found.len()
                );
            }
            out.ports.push(iterator_port(found));
            true
        }
        2850 | 2869 => {
            // io_service_add_interest_notification(_64)(type, wake_port, reference)
            // The notification object. Of the services here only the battery changes: its
            // clients hear of every new reading. A null object reads as a failure
            // (IORegisterForSystemPower's callers give up).
            let mut type_ = Vec::new();
            let mut refs = [0u64; 8];
            if rq.nports != 1 || !rd.interest(&mut type_, &mut refs, rq.id == 2869) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            if node >= 0 && type_ == b"IOGeneralInterest" {
                if node == reg().g_car_touch {
                    car_touch::interest(rq, refs, out);
                    return true;
                }
                if let Some(svc) = baseband_service_of_node(node) {
                    let notifier = crate::baseband::add_interest(svc, node as u64, rq.ports[0], &refs);
                    if notifier == 0 {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    }
                    out.ports.push(0);
                    out.reply_notifier = notifier;
                    return true;
                }
            }
            if node >= 0 && node == reg().g_battery && type_ == b"IOGeneralInterest" {
                let mut rep = battery::Report::default();
                let mut fc: i64 = 0;
                if battery::current(&mut rep, &mut fc) {
                    let notifier = battery::add_interest(rq.ports[0], &refs, node as u64);
                    if notifier == 0 {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    }
                    out.ports.push(0); // IPC transfers the kernel-owned right into this descriptor.
                    out.reply_notifier = notifier;
                    return true;
                }
            }
            out.ports.push(iterator_port(Vec::new()));
            true
        }
        2809 => {
            // io_registry_entry_from_path
            let p = rd.cstr();
            let i = from_path(&p);
            if log_on(Log::kMissing) {
                let pc = nul_terminated(&p);
                logf!("IOKit path %s -> %d", pc.as_ptr() as *const c_char, i);
            }
            out.ports.push(object_port(i));
            true
        }
        2827 => {
            // io_registry_get_root_entry
            out.ports.push(object_port(0));
            true
        }
        2887 => {
            // io_device_tree_entry_exists_with_name
            let nm = rd.cstr();
            let any = g_nodes().iter().any(|nd| (nd.planes & 2) != 0 && nd.name == nm);
            out.u32(u32::from(any));
            true
        }
        2810 | 2843 => {
            // get_name(_in_plane)
            if !need_node(out) {
                return true;
            }
            reply_cstr(out, registry_name(&g_nodes()[node as usize]));
            true
        }
        2854 => {
            // io_registry_entry_get_location_in_plane(plane): position among siblings
            if !need_node(out) {
                return true;
            }
            let plane = rd.cstr();
            let parent = g_nodes()[node as usize].parent;
            if parent < 0 {
                out.ret = kIOReturnNotFound;
                return true;
            }
            let sib = children_in(parent, plane_bit(&plane));
            let k = sib.iter().position(|&x| x == node).unwrap_or(sib.len());
            let loc = format!("{}\0", k + 1);
            out.cstr(loc.as_bytes());
            true
        }
        2826 => {
            // io_registry_entry_get_path(plane)
            if !need_node(out) {
                return true;
            }
            let plane = rd.cstr();
            let p = path_of(node, &plane);
            reply_cstr(out, &p);
            true
        }
        2829 => {
            // io_registry_entry_in_plane
            let plane = rd.cstr();
            out.u32(u32::from(node >= 0 && (g_nodes()[node as usize].planes & plane_bit(&plane)) != 0));
            true
        }
        2871 => {
            // io_registry_entry_get_registry_entry_id
            out.u64(if node >= 0 { car_touch::registry_id(rq.kobj_data) } else { 0 });
            true
        }
        2813 | 2814 | 2833 | 2806 => {
            // child / parent iterator (plane), create_iterator(plane, options), registry_create_iterator
            let plane = rd.cstr();
            let bit = plane_bit(&plane);
            let mut items = Vec::new();
            if rq.id == 2813 && node >= 0 {
                items = children_in(node, bit);
            }
            if rq.id == 2814 && node >= 0 && g_nodes()[node as usize].parent >= 0 {
                items.push(g_nodes()[node as usize].parent);
            }
            if rq.id == 2833 || rq.id == 2806 {
                let options = rd.u32();
                let start = if rq.id == 2806 {
                    if bit == 2 {
                        reg().g_dt_root
                    } else {
                        0
                    }
                } else {
                    node
                };
                items = registry_walk(g_nodes(), start, bit, options);
            }
            out.ports.push(iterator_port(items));
            true
        }
        2812 => {
            // io_registry_entry_get_property_bytes(name, dataCnt)
            if !need_node(out) {
                return true;
            }
            let nm = rd.cstr();
            let cap = rd.u32();
            let mut snapshot = Value::default();
            let Some(v) = single_property(node, &nm, &mut snapshot, nm == b"PerformanceStatistics") else {
                out.ret = kIOReturnNoResources;
                return true;
            };
            let mut bytes = Vec::new();
            if !prop_bytes(v, &mut bytes) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            // Too small a buffer gets nothing, as XNU copies nothing into it and says so.
            if bytes.len() > cap as usize {
                out.ret = kIOReturnIPCError;
                return true;
            }
            out.inband(&bytes);
            true
        }
        2805 | 2879 | 2889 | 2855 => {
            // get_property (XML, by name), get_property_bin(plane, name, options),
            // get_property_bin_buf(plane, name, options, buf, bufsize), get_property_recursively
            if !need_node(out) {
                return true;
            }
            let mut plane = Vec::new();
            let nm;
            let mut options: u32 = 0;
            if rq.id == 2805 {
                nm = rd.cstr();
            } else {
                plane = rd.cstr();
                nm = rd.cstr();
                options = rd.u32();
            }
            let lookup_on = |c: c_int| -> Option<Value> {
                let mut snapshot = Value::default();
                if nm == b"IORegistryEntryPropertyKeys" {
                    let props = properties_for(c, &mut snapshot, false);
                    let keys = props
                        .dict
                        .iter()
                        .map(|(k, _)| Value { t: T::kString, s: k.clone(), ..Default::default() })
                        .collect();
                    return Some(Value { t: T::kArray, arr: keys, ..Default::default() });
                }
                single_property(c, &nm, &mut snapshot, nm == b"PerformanceStatistics").cloned()
            };
            let mut v: Option<Value> = None;
            if (options & 2) != 0 {
                // kIORegistryIterateParents: walk upward to root.
                let mut c = node;
                while c >= 0 && v.is_none() {
                    v = lookup_on(c);
                    c = g_nodes()[c as usize].parent;
                }
            } else if (options & 1) != 0 {
                // kIORegistryIterateRecursively: BFS downward in the requested plane.
                let bit = if plane.is_empty() { 3 } else { plane_bit(&plane) };
                let mut queue = std::collections::VecDeque::from([node]);
                while let Some(c) = queue.pop_front() {
                    if let Some(found) = lookup_on(c) {
                        v = Some(found);
                        break;
                    }
                    for child in children_in(c, bit) {
                        queue.push_back(child);
                    }
                }
            } else {
                v = lookup_on(node);
            }
            // Once a process for each: the compositor asks its display for two of them (underrun,
            // IdleState) every few frames.
            if log_on(Log::kMissing)
                && (log_on(Log::kTrap) || !said_before(hash_bytes(&nm).wrapping_mul(31).wrapping_add(node as u64)))
            {
                let nm_c = nul_terminated(&nm);
                let node_c = nul_terminated(&g_nodes()[node as usize].name);
                let state = if v.is_some() { c"found" } else { c"not found" };
                logf!(
                    "IOKit property %s of %s: %s",
                    nm_c.as_ptr() as *const c_char,
                    node_c.as_ptr() as *const c_char,
                    state.as_ptr()
                );
            }
            let Some(val) = v else {
                out.ret = kIOReturnNotFound;
                return true;
            };
            if nm == b"bootstage"
                && g_nodes()[node as usize].cls == b"AppleBasebandPCIControl"
                && !said_before(0x5043_4900_0000_0200 | (val.num.min(3) << 1))
            {
                let name = program_name();
                logf!("ikernel: baseband: PCI %s read bootstage=%llu", name.as_ptr() as *const c_char, val.num);
            }
            let bytes = if rq.id == 2805 || rq.id == 2855 {
                let mut x = Vec::new();
                xml(&mut x, &val);
                x.push(0);
                x
            } else {
                serialize(&val)
            };
            if rq.id == 2889 {
                let buf = rd.u64();
                let bufsize = rd.u64();
                if buf != 0 && bufsize >= bytes.len() as u64 {
                    // SAFETY: caller-supplied guest output buffer of bufsize bytes.
                    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len()) };
                    ool_reply(out, Vec::new());
                    out.u64(bytes.len() as u64);
                    out.u32(0);
                    return true;
                }
                ool_reply(out, bytes);
                out.u64(0);
                out.u32(out.ool_len);
                return true;
            }
            ool_reply(out, bytes);
            out.u32(out.ool_len);
            true
        }
        2811 | 2878 | 2888 => {
            // get_properties (XML), _bin, _bin_buf(buf, bufsize)
            if !need_node(out) {
                return true;
            }
            let mut all = if g_nodes()[node as usize].cls == b"RgfxAccelerator" {
                let mut snapshot = Value::default();
                node_properties(node, &mut snapshot);
                snapshot
            } else {
                g_nodes()[node as usize].props.clone()
            };
            if node == reg().g_battery {
                read_battery(&mut all);
            } else if node == reg().g_backlight {
                read_backlight(&mut all);
            } else if g_nodes()[node as usize].cls == b"AppleBasebandPCIControl" {
                set_prop(&mut all, b"bootstage", make_num(u64::from(crate::baseband::bootstage()), 32));
            } else if g_nodes()[node as usize].cls == b"AppleUSBDeviceMux" {
                set_prop(&mut all, b"IsActive", vflag(crate::usb_mux::active()));
            }
            if all.t != T::kDict {
                all.t = T::kDict;
            }
            let bytes = if rq.id == 2811 {
                let mut x = Vec::new();
                xml(&mut x, &all);
                x.push(0);
                x
            } else {
                serialize(&all)
            };
            if rq.id == 2888 {
                let buf = rd.u64();
                let bufsize = rd.u64();
                if buf != 0 && bufsize >= bytes.len() as u64 {
                    // SAFETY: caller-supplied guest output buffer of bufsize bytes.
                    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len()) };
                    ool_reply(out, Vec::new());
                    out.u64(bytes.len() as u64);
                    out.u32(0);
                    return true;
                }
                ool_reply(out, bytes);
                out.u64(0);
                out.u32(out.ool_len);
                return true;
            }
            ool_reply(out, bytes);
            out.u32(out.ool_len);
            true
        }
        2863 => {
            // io_connect_map_memory_into_task(memory_type, task, address, size, flags)
            let Some(c) = conn else {
                out.ret = kIOReturnUnsupported;
                return true;
            };
            let c_node = c.node;
            let c_type = c.type_;
            let mtype = rd.u32();
            if g_nodes()[c_node as usize].cls == awdl::CLASS {
                let result = c.state().awdl.as_ref().ok_or(kIOReturnNoDevice).and_then(|client| client.map(mtype));
                match result {
                    Ok((addr, size)) => {
                        out.u64(addr);
                        out.u64(size);
                    }
                    Err(err) => out.ret = err,
                }
                return true;
            }
            let handle = c.baseband_handle.load(Ordering::Acquire);
            if handle != 0 {
                match crate::baseband::map_memory(handle, mtype) {
                    Ok((addr, size)) => {
                        out.u64(addr);
                        out.u64(size);
                    }
                    Err(err) => out.ret = err,
                }
                return true;
            }
            if c_type == kHidFastPathClientType {
                if mtype != 0 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                let mut state = c.state();
                if state.fast_path == 0 {
                    let mut addr: u64 = 0;
                    if vm::map_anon(
                        &mut addr,
                        kFastPathBytes,
                        0,
                        1, /* ANYWHERE */
                        libc::PROT_READ | libc::PROT_WRITE,
                    ) != 0
                    {
                        out.ret = kIOReturnNoMemory;
                        return true;
                    }
                    state.fast_path = addr;
                }
                out.u64(state.fast_path);
                out.u64(kFastPathBytes);
                return true;
            }
            if conforms(&g_nodes()[c_node as usize], b"IOHIDSystem") {
                // Shared EvGlobals memory page for WindowServer's IOHIDCreateSharedMemory.
                const kHidSysBytes: u64 = 64 * 1024;
                let mut mem = g_hid_sys_mem.load(Ordering::Relaxed);
                if mem == 0 {
                    if vm::map_anon(
                        &mut mem,
                        kHidSysBytes,
                        0,
                        1, /* ANYWHERE */
                        libc::PROT_READ | libc::PROT_WRITE,
                    ) != 0
                    {
                        out.ret = kIOReturnNoMemory;
                        return true;
                    }
                    g_hid_sys_mem.store(mem, Ordering::Relaxed);
                }
                out.u64(mem);
                out.u64(kHidSysBytes);
                return true;
            }
            if conforms(&g_nodes()[c_node as usize], b"AppleSPUHapticsAudioDriver") {
                if mtype != 0 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                const kButtonHapticsBytes: u64 = 128 * 1024;
                let mut mem: u64 = 0;
                if vm::map_anon(
                    &mut mem,
                    kButtonHapticsBytes,
                    0,
                    1, /* ANYWHERE */
                    libc::PROT_READ | libc::PROT_WRITE,
                ) != 0
                {
                    out.ret = kIOReturnNoMemory;
                    return true;
                }
                out.u64(mem);
                out.u64(kButtonHapticsBytes);
                return true;
            }
            if mtype != 0 {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            let mut state = c.state();
            if state.home_button || state.car.source != 0 {
                // An input-only user device never receives get/set-report requests.
                if state.report_queue == 0 {
                    let mut addr: u64 = 0;
                    if vm::map_anon(&mut addr, kHidQueueBytes as u64, 0, 1, libc::PROT_READ | libc::PROT_WRITE) != 0 {
                        out.ret = kIOReturnNoMemory;
                        return true;
                    }
                    // SAFETY: fresh writable mapping of kHidQueueBytes bytes.
                    unsafe { *(addr as *mut u32) = kHidQueueSize };
                    state.report_queue = addr;
                }
                out.u64(state.report_queue);
                out.u64(kHidQueueBytes as u64);
                return true;
            }
            if !conforms(&g_nodes()[c_node as usize], b"IOHIDEventService") {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            // The event queue.
            let mut st = hid_lock();
            if c_node == reg().g_car_touch && st.car.owner != Some(cidx) {
                out.ret = kIOReturnNoDevice;
                return true;
            }
            let h_idx = hid_service_idx(&mut st, c_node);
            if st.hid[h_idx].queue.is_null() {
                let mut addr: u64 = 0;
                if vm::map_anon(
                    &mut addr,
                    kHidQueueBytes as u64,
                    0,
                    1, /* ANYWHERE */
                    libc::PROT_READ | libc::PROT_WRITE,
                ) != 0
                {
                    out.ret = kIOReturnNoMemory;
                    return true;
                }
                let q = addr as *mut u32;
                // SAFETY: fresh writable mapping of kHidQueueBytes bytes.
                unsafe { *q = kHidQueueSize };
                st.hid[h_idx].queue = q;
                replay_environment_reading(&mut st.hid[h_idx]);
                if c_node == reg().g_car_touch {
                    state.report_queue = addr;
                    car_touch::open_reader(&mut st, h_idx);
                }
            }
            out.u64(st.hid[h_idx].queue as u64);
            out.u64(kHidQueueBytes as u64);
            true
        }
        2864 => {
            // io_connect_unmap_memory_from_task: the queue stays (one client, one mapping)
            if let Some(c) = conn {
                let mut state = c.state();
                if let Some(client) = &state.awdl {
                    if let Err(err) = client.unmap(rd.u32()) {
                        out.ret = err;
                    }
                    return true;
                }
                let handle = c.baseband_handle.load(Ordering::Acquire);
                if handle != 0 {
                    let mtype = rd.u32();
                    let _ = crate::baseband::unmap_memory(handle, mtype);
                }
                release_fast_path(&mut state);
            }
            true
        }
        2818 | 2867 => {
            // io_connect_set_notification_port(_64)(type, port, reference)
            if let Some(c) = conn {
                let c_node = c.node;
                let handle = c.baseband_handle.load(Ordering::Acquire);
                if handle != 0 {
                    let type_ = rd.u32();
                    let port = if rq.nports != 0 { rq.ports[0] } else { 0 };
                    out.ret = crate::baseband::register_notification_port(handle, type_, port);
                    return true;
                }
                let handle = c.codec_handle.load(Ordering::Acquire);
                if handle != 0 {
                    let type_ = rd.u32();
                    let port = if rq.nports != 0 { rq.ports[0] } else { 0 };
                    out.ret = crate::codec::register_notification_port(handle, type_, port);
                    return true;
                }
                if g_nodes()[c_node as usize].cls == b"IOMobileFramebufferShim" {
                    // The port of each notification type (5: vsync) for selector 72's callbacks.
                    let type_ = rd.u32() as usize;
                    let port = if rq.nports != 0 { rq.ports[0] } else { 0 };
                    if iomfb_first(iomfb_notify_bit(type_ as u32)) {
                        let who = program_name();
                        logf!(
                            "ikernel: IOMFB: %s set notification port type %u (port %#x) on connection %u (first)",
                            who.as_ptr() as *const c_char,
                            type_ as c_uint,
                            port as c_uint,
                            cidx as c_uint
                        );
                    }
                    if type_ < kIOMFBNotifyTypes {
                        let mut state = c.state();
                        if type_ == kFrameInfo && state.notify[type_] != port {
                            state.frame_info = None;
                        }
                        state.notify[type_] = port;
                        if type_ as u64 == kIOMFBNotifyVSync {
                            vsync_set_port(cidx, port);
                        }
                        // A vsync client still without a port takes the first one this connection gives.
                        if port != 0
                            && type_ as u64 != kIOMFBNotifyVSync
                            && state.notify[kIOMFBNotifyVSync as usize] == 0
                        {
                            vsync_set_port_if_none(cidx, port);
                        }
                    }
                } else if conforms(&g_nodes()[c_node as usize], b"IOHIDEventService") {
                    let mut st = hid_lock();
                    if c_node == reg().g_car_touch && st.car.owner != Some(cidx) {
                        out.ret = kIOReturnNoDevice;
                        return true;
                    }
                    let h_idx = hid_service_idx(&mut st, c_node);
                    let d = &mut st.hid[h_idx];
                    let port = if rq.nports != 0 { rq.ports[0] } else { 0 };
                    if d.notify_port != port {
                        d.notify_port = port;
                        d.environment_sequence = 0;
                        replay_environment_reading(d);
                        car_touch::open_reader(&mut st, h_idx);
                    }
                }
            }
            true
        }
        2828 | 2821 | 2816 | 2832 | 2890 | 2851 => {
            // set_properties, connect_set_properties,
            // service_close, wait_quiet(_with_options), acknowledge_notification
            if let Some(c) = conn.filter(|_| rq.id == 2816) {
                let c_node = c.node;
                let mut state = c.state();
                if g_nodes()[c_node as usize].cls == b"IOMobileFramebufferShim" {
                    state.frame_info = None;
                    vsync_close(cidx);
                }
                if g_nodes()[c_node as usize].cls == b"IOHIDResource" || c_node == reg().g_car_touch {
                    if c_node == reg().g_car_touch {
                        car_touch::close_reader(&mut hid_lock(), cidx);
                    }
                    let cn = &mut *state;
                    if cn.report_queue != 0 {
                        vm::deallocate(cn.report_queue, kHidQueueBytes as u64);
                    }
                    cn.report_queue = 0;
                    car_touch::close(cn);
                }
                release_fast_path(&mut state);
                state.time_sync = None;
                let awdl = state.awdl.take();
                drop(state);
                if conforms(&g_nodes()[c_node as usize], gpu::kServiceClass.to_bytes()) {
                    gpu::close(c.type_);
                }
                let handle = c.baseband_handle.swap(0, Ordering::AcqRel);
                if handle != 0 {
                    let _ = crate::baseband::close_user_client(handle);
                }
                let handle = c.codec_handle.swap(0, Ordering::AcqRel);
                if handle != 0 {
                    let _ = crate::codec::close_user_client(handle);
                }
                if let Some(client) = awdl {
                    client.close();
                }
            }
            if rq.id == 2828 || rq.id == 2821 {
                let n = if rq.id == 2828 { node } else { conn.map_or(-1, |c| c.node) };
                if n >= 0 && conforms(&g_nodes()[n as usize], b"IOHIDEventService") {
                    motion_properties(n, rq);
                } else if n >= 0
                    && (conforms(&g_nodes()[n as usize], b"AppleARMBacklight")
                        || g_nodes()[n as usize].cls == b"IOMobileFramebufferShim"
                        || g_nodes()[n as usize].name == b"disp0")
                {
                    if (rq.bits & 0x80000000) != 0 && rq.size >= 24 + 4 + 16 {
                        // SAFETY: rq.size >= 44 guarantees one OOL descriptor header.
                        let (count, desc_type, addr, size) = unsafe {
                            (
                                core::ptr::read_unaligned(rq.body as *const u32),
                                *rq.body.add(4 + 11),
                                core::ptr::read_unaligned(rq.body.add(4) as *const u64),
                                core::ptr::read_unaligned(rq.body.add(4 + 12) as *const u32),
                            )
                        };
                        if count != 0 && desc_type == 1 && vm::range_in_guest(addr, size as u64) {
                            // SAFETY: range_in_guest validated [addr, addr + size).
                            let raw = unsafe { core::slice::from_raw_parts(addr as *const u8, size as usize) };
                            let _ = crate::brightness::on_set_properties(raw);
                        }
                    }
                }
                out.u32(0); // result
            }
            true
        }
        2831 => {
            // io_service_get_busy_state
            out.u32(0);
            true
        }
        2856 => {
            // io_service_get_state: state, busy_state, accumulated_busy_time
            out.u64(0);
            out.u32(0);
            out.u64(0);
            true
        }
        2862 => {
            // io_service_open_extended(owningTask, connect_type, ndr, properties)
            if !need_node(out) {
                return true;
            }
            if rd.left() < 4 {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            let type_ = rd.u32();
            if acm::handles(&g_nodes()[node as usize]) && type_ != 0 {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            if fairplay::handles(&g_nodes()[node as usize]) {
                if let Err(err) = fairplay::open(type_) {
                    out.ret = err;
                    return true;
                }
            }
            if time_sync::local(&g_nodes()[node as usize]) && !time_sync::supports(&g_nodes()[node as usize], type_) {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            if log_on(Log::kMissing) {
                let cls_c = nul_terminated(&g_nodes()[node as usize].cls);
                logf!("IOServiceOpen %s type %u", cls_c.as_ptr() as *const c_char, type_ as c_uint);
            }
            if g_nodes()[node as usize].cls == awdl::CLASS {
                if type_ != 0 {
                    out.ret = kIOReturnBadArgument;
                    return true;
                }
                // Match the firmware Wi-Fi daemons granted access to AirLink. Guest processes all share the host UID.
                let exe = unsafe { crate::global::cbuf(&*crate::g_exe_path.get()) }.to_bytes();
                if !matches!(exe, b"/usr/libexec/wifip2pd" | b"/usr/sbin/wifid") {
                    out.ret = kIOReturnNotPrivileged;
                    return true;
                }
                if !crate::wifi::awdl_transport_available() {
                    out.ret = kIOReturnNoDevice;
                    return true;
                }
                match awdl::Client::new() {
                    Ok(client) => {
                        let c = Connection::new(node, type_);
                        c.state().awdl = Some(Arc::new(client));
                        out.ports.push(connection_port(c));
                        out.u32(0);
                    }
                    Err(err) => out.ret = err,
                }
                return true;
            }
            let is_gpu = conforms(&g_nodes()[node as usize], gpu::kServiceClass.to_bytes());
            if is_gpu && type_ == gpu::kEventClient {
                // A shared event's port: no connection of this process's, an object every process
                // that is handed it reads the same.
                let name = gpu::event_port_open();
                if name == 0 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                out.ports.push(ipc::kobject_port(Kobj::kIoConnect, gpu::kEventPortTag | name));
                out.u32(0); // result
                return true;
            }
            if is_gpu {
                let r = gpu::open(type_);
                if r != 0 {
                    out.ret = r;
                    return true;
                }
            }
            if let Some(svc) = baseband_service_of_node(node) {
                match crate::baseband::open_user_client(svc, type_, g_nodes()[node as usize].id) {
                    Ok(handle) => {
                        let c = Connection::new(node, type_);
                        c.baseband_handle.store(handle, Ordering::Relaxed);
                        out.ports.push(connection_port(c));
                        out.u32(0); // result
                        return true;
                    }
                    Err(err) => {
                        out.ret = err;
                        return true;
                    }
                }
            }
            if g_nodes()[node as usize].cls == crate::codec::SERVICE_NAME {
                match crate::codec::open_user_client(type_) {
                    Ok(handle) => {
                        let c = Connection::new(node, type_);
                        c.codec_handle.store(handle, Ordering::Relaxed);
                        out.ports.push(connection_port(c));
                        out.u32(0);
                        return true;
                    }
                    Err(err) => {
                        out.ret = err;
                        return true;
                    }
                }
            }
            if node == reg().g_car_touch {
                if !car_touch::reader() || type_ != kHidEventServiceClientType {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                let mut st = hid_lock();
                if st.car.source != (rq.kobj_data >> 32) as u32 {
                    out.ret = kIOReturnNoDevice;
                    return true;
                }
                if st.car.owner.is_some() {
                    out.ret = car_touch::EXCLUSIVE;
                    return true;
                }
                let index = conns().add(Connection::new(node, type_));
                let port = ipc::kobject_port(Kobj::kIoConnect, index as u64);
                if port == 0 {
                    out.ret = kIOReturnNoResources;
                    return true;
                }
                st.car.owner = Some(index);
                out.ports.push(port);
                out.u32(0);
                return true;
            }
            if conforms(&g_nodes()[node as usize], b"IOHIDEventService") && type_ == kHidFastPathClientType {
                let m = motion_sensor_of_node(node);
                if !m.is_some_and(MotionSensor::fast_path) {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
            } else if conforms(&g_nodes()[node as usize], b"IOHIDEventService") {
                if type_ != kHidEventServiceClientType {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                let mut st = hid_lock();
                let h_idx = hid_service_idx(&mut st, node);
                let pid = getpid();
                let is_environmental = environment_hid::SENSORS.iter().any(|s| {
                    s.page == st.hid[h_idx].usage_page
                        && s.usage == st.hid[h_idx].usage
                        && (s.id == hostlink::kAmbientLight as u32
                            || g_environment_mask.load(Ordering::Relaxed) & u32::from(s.mask) != 0)
                });
                // SAFETY: g_environment is allocated once in init_input() before guest fork.
                if is_environmental && !unsafe { (*g_environment.get()).is_null() } && st.environment_reader != pid {
                    let mut reader: libc::pthread_t = 0;
                    if signals::create_host_thread(
                        &mut reader,
                        core::ptr::null(),
                        deliver_environment,
                        core::ptr::null_mut(),
                    ) == 0
                    {
                        // SAFETY: a host thread just made, sleeping on the shared futex between samples.
                        unsafe { libc::pthread_detach(reader) };
                        st.environment_reader = pid;
                    }
                }
                if st.hid[h_idx].usage_page == kUsagePageConsumer && st.button_reader != pid {
                    let mut reader: libc::pthread_t = 0;
                    if signals::create_host_thread(
                        &mut reader,
                        core::ptr::null(),
                        deliver_buttons,
                        core::ptr::null_mut(),
                    ) == 0
                    {
                        // SAFETY: a thread just made.
                        unsafe { libc::pthread_detach(reader) };
                        st.button_reader = pid;
                    }
                }
                crate::proc::backboard_input_started();
                hostlink::set_input_sink(input_from_host);
                hostlink::start();
            }
            out.ports.push(connection_port(Connection::new(node, type_)));
            out.u32(0); // result
            true
        }
        2820 => {
            // io_connect_add_client(connect_to)
            // The GPU bundle asks its own connection whether a port it was handed is a shared
            // event's port of the accelerator's, before it calls on it.
            let mut data: u64 = 0;
            let ours = conn.is_some_and(Connection::gpu_bundle);
            if !ours
                || rq.nports == 0
                || ipc::kobject_of(rq.ports[0], Some(&mut data)) != Kobj::kIoConnect
                || (data & gpu::kEventPortTag) == 0
            {
                out.ret = kIOReturnBadArgument;
            }
            true
        }
        2817 => {
            // io_connect_get_service
            if let Some(c) = conn {
                out.ports.push(object_port(c.node));
            } else {
                out.ret = kIOReturnBadArgument;
            }
            true
        }
        2865 | 2866 => {
            // io_connect_method, io_connect_async_method
            // The GPU bundle's calls are every frame's: in the log only with the traps.
            let event_port = kind == Kobj::kIoConnect && (rq.kobj_data & gpu::kEventPortTag) != 0;
            let gpu_call = (event_port || conn.is_some_and(Connection::gpu_bundle)) && !log_on(Log::kTrap);
            if !event_port && conn.is_none() {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            let async_ = rq.id == 2866;
            if let Some(cn) = conn {
                let node = &g_nodes()[cn.node as usize];
                if acm::handles(node) {
                    if async_ || cn.type_ != 0 {
                        out.ret = kIOReturnUnsupported;
                    } else if let Err(err) = acm::call(&rd, out) {
                        out.ret = err;
                    }
                    return true;
                }
                if fairplay::handles(node) {
                    if async_ || cn.type_ != 0 {
                        out.ret = kIOReturnUnsupported;
                    } else if let Err(err) = fairplay::call(&rd, out) {
                        out.ret = err;
                    }
                    return true;
                }
                if time_sync::local(node) {
                    let port = async_.then(|| if rq.nports == 0 { 0 } else { rq.ports[0] });
                    if let Err(err) = time_sync::call(node, cn.type_, &mut rd, out, &mut cn.state(), port) {
                        out.ret = err;
                    }
                    return true;
                }
            }
            // Preserve the caller's count. An empty reference is not an async PCI read.
            let mut async_ref = [0u64; 8];
            let mut async_port = 0u32;
            let mut async_count = 0;
            if async_ {
                if rd.left() < 4 {
                    out.ret = kIOReturnBadArgument;
                    return true;
                }
                let nref = rd.u32();
                // The fixed tail contains selector, four counts and four OOL address/size words.
                const METHOD_HEADER: usize = 5 * 4 + 4 * 8;
                if nref > async_ref.len() as u32 || rd.left() < nref as usize * 8 + METHOD_HEADER {
                    out.ret = kIOReturnBadArgument;
                    return true;
                }
                async_count = nref;
                for slot in async_ref.iter_mut().take(nref as usize) {
                    *slot = rd.u64();
                }
                if rq.nports != 0 {
                    async_port = rq.ports[0];
                }
            }
            let selector = rd.u32();
            let scalars = rd.scalars();
            let mut inband = rd.inband();
            let ool_in = rd.u64();
            let ool_in_size = rd.u64();
            if ool_in != 0 && ool_in_size != 0 && ool_in_size <= (64u64 << 20) {
                // SAFETY: caller-provided OOL input buffer in guest address space.
                inband = unsafe { core::slice::from_raw_parts(ool_in as *const u8, ool_in_size as usize) }.to_vec();
            }
            let mut inband_out = rd.u32();
            let mut scalar_out = rd.u32();
            // A struct output of more than 4096 bytes is written at ool_output, in the caller.
            let ool_addr = rd.u64();
            let ool_out = rd.u64();
            let mut ool_written: u64 = 0;
            if event_port {
                if scalar_out > 16 {
                    scalar_out = 16;
                }
                let mut oscal = vec![0u64; scalar_out as usize];
                let r = gpu::event_method(rq.kobj_data & !gpu::kEventPortTag, selector, &scalars, &mut oscal);
                if r != 0 {
                    ilog!(
                        kMissing,
                        "GPU event port %llu method %u -> %#x",
                        (rq.kobj_data & !gpu::kEventPortTag) as c_ulonglong,
                        selector as c_uint,
                        r as c_int
                    );
                    out.ret = r;
                    return true;
                }
                out.method_output(&[], &oscal[..scalar_out as usize], 0); // ool_output_size
                return true;
            }
            let Some(cn) = conn else {
                out.ret = kIOReturnBadArgument;
                return true;
            };
            let cls = g_nodes()[cn.node as usize].cls.as_slice();
            // Display swaps and IOSurface transaction queries run several times per frame.
            // Keep their full request dumps behind trap tracing.
            let frame_call = !log_on(Log::kTrap)
                && ((cls == b"IOMobileFramebufferShim" && (4..=6).contains(&selector))
                    || (cls == b"IOSurfaceRoot" && selector == 58));
            if log_on(Log::kMissing) && !gpu_call && !frame_call {
                let mut hex = [0u8; 400];
                let n = rq.size.saturating_sub(24).min(120) as usize;
                for k in 0..n {
                    // SAFETY: 3*k + 4 <= 364 < 400; rq.body has rq.size - 24 bytes.
                    unsafe {
                        libc::snprintf(
                            hex.as_mut_ptr().add(3 * k).cast(),
                            4,
                            c"%02x ".as_ptr(),
                            *rq.body.add(k) as c_uint,
                        );
                    }
                }
                logf!("  io_connect_method body(%u): %s", rq.size as c_uint, hex.as_ptr() as *const c_char);
                let cls_c = nul_terminated(cls);
                logf!(
                    "IOConnectCall %s type %u selector %u (in %zu/%zu, out %u/%u/%llu)",
                    cls_c.as_ptr() as *const c_char,
                    cn.type_ as c_uint,
                    selector as c_uint,
                    scalars.len(),
                    inband.len(),
                    scalar_out as c_uint,
                    inband_out as c_uint,
                    ool_out as c_ulonglong
                );
            }
            if inband_out > 4096 {
                inband_out = 4096;
            }
            if scalar_out > 16 {
                scalar_out = 16;
            }
            let mut obytes = vec![0u8; inband_out as usize];
            let mut oscal = vec![0u64; scalar_out as usize];
            let baseband_handle = cn.baseband_handle.load(Ordering::Acquire);
            if baseband_handle != 0 {
                let struct_out_cap =
                    if ool_addr != 0 && ool_out != 0 { ool_out.min(64 * 1024) as usize } else { inband_out as usize };
                let req = crate::baseband::MethodRequest {
                    selector,
                    scalars: &scalars,
                    struct_in: &inband,
                    scalar_out_count: scalar_out as usize,
                    struct_out_cap,
                    async_port,
                    async_ref,
                    async_ref_count: async_count,
                };
                let mut resp = crate::baseband::MethodResponse::default();
                let r = crate::baseband::external_method(baseband_handle, &req, &mut resp);
                if r != 0 {
                    out.ret = r;
                    return true;
                }
                let nsc = resp.scalars.len().min(oscal.len());
                oscal[..nsc].copy_from_slice(&resp.scalars[..nsc]);
                scalar_out = nsc as u32;
                if ool_addr != 0 && ool_out != 0 {
                    let n = resp.struct_out.len().min(ool_out as usize);
                    if n > 0 && vm::range_in_guest(ool_addr, n as u64) {
                        // SAFETY: range_in_guest validated [ool_addr, ool_addr + n).
                        unsafe { core::ptr::copy_nonoverlapping(resp.struct_out.as_ptr(), ool_addr as *mut u8, n) };
                        ool_written = n as u64;
                    }
                    inband_out = 0;
                } else {
                    let n = resp.struct_out.len().min(obytes.len());
                    obytes[..n].copy_from_slice(&resp.struct_out[..n]);
                    inband_out = n as u32;
                }
                out.method_output(&obytes[..inband_out as usize], &oscal[..scalar_out as usize], ool_written);
                return true;
            }
            let codec_handle = cn.codec_handle.load(Ordering::Acquire);
            if codec_handle != 0 {
                let struct_out_cap =
                    if ool_addr != 0 && ool_out != 0 { ool_out.min(64 * 1024) as usize } else { inband_out as usize };
                let req = crate::codec::MethodRequest {
                    selector,
                    scalars: &scalars,
                    struct_in: &inband,
                    scalar_out_count: scalar_out as usize,
                    struct_out_cap,
                    async_port,
                    async_ref,
                    async_ref_count: if async_ { 8 } else { 0 },
                };
                let mut resp = crate::codec::MethodResponse::default();
                let r = crate::codec::external_method(codec_handle, &req, &mut resp);
                if r != 0 {
                    out.ret = r;
                    return true;
                }
                let nsc = resp.scalars.len().min(oscal.len());
                oscal[..nsc].copy_from_slice(&resp.scalars[..nsc]);
                scalar_out = nsc as u32;
                out.method_output(&[], &oscal[..scalar_out as usize], 0);
                return true;
            }
            if cls == b"IOHIDResource" {
                out.ret = if async_ {
                    kIOReturnUnsupported
                } else {
                    button_method(&mut cn.state(), selector, &scalars, &inband)
                };
                if out.ret != 0 {
                    return true;
                }
            } else if cls == b"AppleAPFSContainer" && selector == 9 && inband.len() >= 4 && inband_out >= 2 {
                // volume role (APFS_VOL_ROLE_*, u16) by 0-based volume index, in the volumes' order
                let idx = u32::from_le_bytes(inband[0..4].try_into().unwrap());
                const kRoles: [u16; 7] = [0x1, 0x40, 0x10, 0x8, 0xC0, 0x100, 0x140];
                if idx >= 7 {
                    out.ret = kIOReturnNotFound;
                    return true;
                }
                obytes[0..2].copy_from_slice(&kRoles[idx as usize].to_le_bytes());
            } else if cn.type_ == kHidFastPathClientType {
                // 0 opens, 1 closes, 2 copies the latest event into the mapping (u32 size, the
                // event), none when the host's sensor is not on (the last one too old).
                if selector > 2 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                // An unmap or close must not retire this mapping during the copy.
                let state = cn.state();
                let fast_path = state.fast_path as *mut u32;
                if selector == 2 && !fast_path.is_null() {
                    copy_latest_motion(cn.node, fast_path);
                }
            } else if conforms(&g_nodes()[cn.node as usize], gpu::kServiceClass.to_bytes()) {
                let mut so = Vec::new();
                let out_max = if ool_addr != 0 && ool_out != 0 { ool_out } else { inband_out as u64 };
                let r = gpu::method(cn.type_, selector, &scalars, &inband, out_max, &mut oscal, &mut so);
                if r != 0 {
                    ilog!(
                        kMissing,
                        "GPU client %#x method %u -> %#x",
                        cn.type_ as c_uint,
                        selector as c_uint,
                        r as c_int
                    );
                    out.ret = r;
                    return true;
                }
                if ool_addr != 0 && ool_out != 0 {
                    if (so.len() as u64) > ool_out || !vm::range_in_guest(ool_addr, so.len() as u64) {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    }
                    // SAFETY: range_in_guest checked [ool_addr, ool_addr + so.len()).
                    unsafe { core::ptr::copy_nonoverlapping(so.as_ptr(), ool_addr as *mut u8, so.len()) };
                    ool_written = so.len() as u64;
                    inband_out = 0;
                } else {
                    inband_out = so.len() as u32;
                    obytes = so;
                }
            } else if cls == b"IOSurfaceRoot" && async_ {
                // Notification registrations (surface events for this client): accepted, never fired.
                ilog!(kMissing, "IOSurface async method %u: accepted", selector as c_uint);
            } else if cls == b"IOSurfaceRoot" {
                if selector == 58 && (inband_out != 0 || ool_out != 0) {
                    out.ret = kIOReturnBadArgument;
                    return true;
                }
                let mut props = iosurface::Props::default();
                let have = selector == 0 && surface_props(&inband, &mut props);
                if selector == 0 && !have {
                    out.ret = kIOReturnBadArgument;
                    return true;
                }
                let mut so = Vec::new();
                let r = iosurface::method(
                    selector,
                    &scalars,
                    &inband,
                    if have { Some(&props) } else { None },
                    &mut oscal,
                    &mut so,
                );
                if r != 0 {
                    if !frame_call {
                        ilog!(kMissing, "IOSurface method %u -> %#x", selector as c_uint, r as c_int);
                    }
                    out.ret = r;
                    return true;
                }
                if ool_addr != 0 && ool_out != 0 {
                    if so.len() as u64 > ool_out {
                        out.ret = kIOReturnNoSpace;
                        return true;
                    }
                    if !so.is_empty() {
                        if !vm::range_in_guest(ool_addr, so.len() as u64) {
                            out.ret = kIOReturnBadArgument;
                            return true;
                        }
                        // SAFETY: the guest range above covers the complete serialized result.
                        unsafe { core::ptr::copy_nonoverlapping(so.as_ptr(), ool_addr as *mut u8, so.len()) };
                    }
                    ool_written = so.len() as u64;
                    inband_out = 0;
                } else {
                    if selector == 10 && so.len() > inband_out as usize {
                        out.ret = kIOReturnNoSpace;
                        return true;
                    }
                    so.truncate(inband_out as usize);
                    if !so.is_empty() || matches!(selector, 0 | 4 | 10 | 13 | 34) {
                        inband_out = so.len() as u32;
                        obytes = so;
                    }
                }
            } else if cls == b"IOMobileFramebufferShim" {
                if iomfb_first(iomfb_method_bit(selector, async_)) {
                    let who = program_name();
                    let s = |i: usize| scalars.get(i).copied().unwrap_or(0) as c_ulonglong;
                    logf!(
                        "ikernel: IOMFB: %s selector %u (%s, %zu scalars %#llx %#llx %#llx, struct %zu, out %u/%u) (first)",
                        who.as_ptr() as *const c_char,
                        selector as c_uint,
                        if async_ { c"async".as_ptr() } else { c"sync".as_ptr() },
                        scalars.len(),
                        s(0),
                        s(1),
                        s(2),
                        inband.len(),
                        scalar_out as c_uint,
                        inband_out as c_uint
                    );
                }
                // The panel geometry (CLI --panel override or identity::get()). Everything else answers
                // success with zeros.
                if selector == 8 && scalar_out >= 2 {
                    // GetDisplaySize
                    oscal[0] = kPanelWidth() as u64;
                    oscal[1] = kPanelHeight() as u64;
                } else if selector == 28 && scalar_out >= 1 {
                    // GetDotPitch
                    oscal[0] = kPanelPpi() as u64;
                } else if selector == 29 && inband_out >= 8 {
                    // GetDisplayArea: inches, {height, width} (matching iokit.cpp:6102-6107)
                    let ppi = if kPanelPpi() != 0 { kPanelPpi() } else { 227 } as f32;
                    let h_in = kPanelHeight() as f32 / ppi;
                    let w_in = kPanelWidth() as f32 / ppi;
                    obytes[0..4].copy_from_slice(&h_in.to_le_bytes());
                    obytes[4..8].copy_from_slice(&w_in.to_le_bytes());
                } else if selector == 12 {
                    let Some(mode) = iomfb_power_request(&scalars) else {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    };
                    // An Off request during active AOT can resolve to a lit AOD hold.
                    // Never queue a blank or discard its future clock frames in that case.
                    brightness::on_display_power_mode(mode);
                    if !panel_is_on() {
                        swaps_blank();
                    }
                } else if selector == 55 {
                    // IOMobileFramebufferSetMatrix(9, m): the matrix CoreBrightness ramps for Night Shift
                    // and True Tone, nine S31.32 values, row-major, on linear RGB. The host applies it.
                    if let Some(m) = decode_iomfb_color_matrix(&scalars, &inband) {
                        hostlink::color_matrix(&m);
                    }
                } else if selector == 18 && scalar_out >= 1 {
                    // IsMainDisplay: the virtual framebuffer drives the sole built-in panel.
                    oscal[0] = 1;
                } else if selector == 25 && scalar_out >= 1 {
                    // GetPowerState
                    oscal[0] = u64::from(panel_is_on());
                } else if selector == 4 && scalar_out >= 1 {
                    // SwapBegin -> swap id
                    crate::home_cores::end();
                    pace_swap_begin(
                        swaps_lock(),
                        swap_taken(),
                        hostlink::g_refresh_hz.load(Ordering::Relaxed),
                        panel_is_on,
                    );
                    oscal[0] = g_swap_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u64;
                } else if selector == 5 && inband.len() >= 0xac {
                    // SwapEnd(swap state)
                    if log_on(Log::kMissing) {
                        // The whole state, as non-zero 32-bit words (to learn its layout).
                        let mut line = [0u8; 1024];
                        let mut n = 0usize;
                        let mut o = 0usize;
                        while o + 4 <= inband.len() && n < 980 {
                            let v = u32::from_le_bytes(inband[o..o + 4].try_into().unwrap());
                            if v != 0 {
                                let cap = line.len() - n;
                                // SAFETY: snprintf into the remaining capacity of line.
                                let w = unsafe {
                                    libc::snprintf(
                                        line.as_mut_ptr().add(n).cast(),
                                        cap,
                                        c"%zx:%x ".as_ptr(),
                                        o,
                                        v as c_uint,
                                    )
                                };
                                n += (w.max(0) as usize).min(cap - 1);
                            }
                            o += 4;
                        }
                        logf!("  SwapEnd state: %s", line.as_ptr() as *const c_char);
                    }
                    // Decode the layout from the size supplied by SwapEnd.
                    let (mut swap, layers) = Swap::read(&inband, swap_event_name);
                    for (layer, id) in layers.into_iter().enumerate() {
                        let Some(surface) = SwapSurface::hold(id) else { continue };
                        // Cursor-only swaps must not replace the primary scanout surface.
                        if layer != 0
                            && (surface.layout.width < u64::from(g_panel_width.load(Ordering::Relaxed) / 2)
                                || surface.layout.height < u64::from(g_panel_height.load(Ordering::Relaxed) / 2))
                        {
                            continue;
                        }
                        swap.surface = Some(surface);
                        break;
                    }
                    if let Some(client) = &cn.state().frame_info {
                        swap.frame_info = Arc::downgrade(client);
                    }
                    swap_end(swap);
                } else if selector == 74
                    || (selector == 72 && scalars.get(2) == Some(&3))
                    || (selector == 73 && scalars.first() == Some(&3))
                {
                    let ret = frame_info_method(&mut cn.state(), selector, &scalars, &mut oscal, &mut obytes);
                    if ret != 0 {
                        out.ret = ret;
                        return true;
                    }
                } else if selector == 72 {
                    // EnableNotifications. Type 5 (VSync) is delivered by this process's tick thread
                    // (vsync_ticks). Remaining types including 7 (RelbufInfo) are unsupported:
                    // kIOReturnUnsupported rather than a silent success on a port that never hears
                    // (as hosted XNU's oneios-display-relbuf=0). IKERNEL_VSYNC=0: type 5 too.
                    match iomfb_notification_request(&scalars, async_, &async_ref) {
                        Some((callback, refcon)) if vsync_on() => {
                            let port = if async_ && async_port != 0 {
                                async_port
                            } else {
                                iomfb_vsync_port(&cn.state().notify)
                            };
                            vsync_register(cidx, port, callback, refcon);
                        }
                        _ => {
                            out.ret = kIOReturnUnsupported;
                            return true;
                        }
                    }
                } else if let Some(ret) =
                    crate::brightness::on_iomfb_brightness_method(selector, &scalars, &inband, &mut oscal, &mut obytes)
                {
                    if ret != 0 {
                        out.ret = ret;
                        return true;
                    }
                }
            } else if conforms(&g_nodes()[cn.node as usize], b"AppleSMC") {
                // AppleSMCClient: 0 open, 1 close, 2 a command in libSMC's parameter block (0xa8
                // bytes: the command at 0x2a, its index at 0x2c, the SMC's result at 0x28). An SMC
                // without keys: listing them by index ends at once (kSMCKeyIndexRangeError), and
                // every other command names a key it does not have (kSMCKeyNotFound).
                const kBlock: usize = 0xa8;
                const kResult: usize = 0x28;
                const kCommand: usize = 0x2a;
                const kGetKeyFromIndex: u8 = 8;
                const kKeyNotFound: u8 = 0x84;
                const kKeyIndexRangeError: u8 = 0xb8;
                if selector > 2 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                if selector == 2 {
                    if inband.len() < kBlock || (inband_out as usize) < kBlock {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    }
                    inband_out = kBlock as u32; // the reply is the block, whatever room the caller gave
                    obytes[..kBlock].copy_from_slice(&inband[..kBlock]);
                    let command = inband[kCommand];
                    obytes[kResult] = if command == kGetKeyFromIndex { kKeyIndexRangeError } else { kKeyNotFound };
                }
            } else if cls == b"AppleKeyStore" && selector == 7 && scalar_out >= 1 {
                // aks_get_lock_state(handle) -> keybag state bits: locked 1, no passcode set 2,
                // has been unlocked since boot 4. A phone without a passcode: its keybag is open
                // from boot on (what waits for "first unlock" goes ahead).
                oscal[0] = GUEST_LOCK_STATE;
            } else if cls == b"AppleKeyStore" && matches!(selector, 17 | 35) && identity::phone() {
                // Device state and extended device state, read-only. The
                // native phone models just the system bag (handle zero).
                if scalars.len() > 1 || scalar_out != 0 || !inband.is_empty() {
                    out.ret = kIOReturnBadArgument;
                    return true;
                }
                if scalars.first().is_some_and(|&handle| handle != 0) {
                    out.ret = kIOReturnNotFound;
                    return true;
                }
                let state = match guest_device_state(GUEST_LOCK_STATE) {
                    Ok(state) => state,
                    Err(err) => {
                        out.ret = err;
                        return true;
                    }
                };
                if ool_out != 0 {
                    if ool_out < state.len() as u64 {
                        out.ret = kIOReturnNoSpace;
                        return true;
                    }
                    if !crate::trap::copy_out(ool_addr, state.as_ptr().cast(), state.len()) {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    }
                    ool_written = state.len() as u64;
                    inband_out = 0;
                } else if state.len() > inband_out as usize {
                    out.ret = kIOReturnNoSpace;
                    return true;
                } else {
                    inband_out = state.len() as u32;
                    obytes = state;
                }
            } else if cls == b"AppleKeyStore" && selector == 10 && !inband.is_empty() && inband.len() <= 64 {
                // aks_wrap_key(key, class, handle) -> wrapped key, class. On the phone the keybag's
                // class keys live in the SEP and wrap with AES; there is no SEP here, and nothing
                // that keeps a secret from whoever holds the files: a wrapped key is the key in an
                // envelope (magic, class, then the key: 8 bytes longer, as AES key wrap makes it)
                // that only unwraps as the class it was wrapped for.
                let cls_id = if scalars.len() > 1 { scalars[1] as u32 } else { 0 };
                if (inband_out as usize) < 8 + inband.len() {
                    out.ret = kIOReturnNoSpace;
                    return true;
                }
                inband_out = (8 + inband.len()) as u32;
                obytes.resize(inband_out as usize, 0);
                obytes[0..4].copy_from_slice(&kWrappedKeyMagic.to_le_bytes());
                obytes[4..8].copy_from_slice(&cls_id.to_le_bytes());
                obytes[8..8 + inband.len()].copy_from_slice(&inband);
                if scalar_out >= 1 {
                    oscal[0] = cls_id as u64;
                }
            } else if cls == b"AppleKeyStore" && selector == 11 {
                // aks_unwrap_key(wrapped, class, handle) -> key
                let mut env = [0u32; 2];
                if inband.len() >= 8 {
                    env[0] = u32::from_le_bytes(inband[0..4].try_into().unwrap());
                    env[1] = u32::from_le_bytes(inband[4..8].try_into().unwrap());
                }
                let cls_wanted = if scalars.len() > 1 { scalars[1] as u32 } else { 0 };
                if inband.len() <= 8
                    || env[0] != kWrappedKeyMagic
                    || env[1] != cls_wanted
                    || (inband_out as usize) < inband.len() - 8
                {
                    out.ret = kIOReturnBadArgument; // not a key wrapped here, or for another class
                    return true;
                }
                inband_out = (inband.len() - 8) as u32;
                obytes = inband[8..].to_vec();
            } else if cls == b"AppleKeyStore" && selector == kAksRefKeyOperation && identity::phone() {
                // Every reference key operation (create, sign, key agreement): the key lives in the
                // SEP, and there is none here. A success with an empty reply gave ctkd a key of type 0,
                // which aborts it ("Unexpected aks_key_type 0"). Its clients then wait for ever:
                // identityservicesd, CommCenter, callservicesd and with them the Phone app.
                out.ret = kIOReturnUnsupported;
                return true;
            } else if cls == b"IOPMrootDomain" && selector == 17 && scalar_out >= 1 {
                // kPMRequestIdleSleepRevert -> bool (1 = awake / revert succeeded).
                // powerd calls this in IOPMAssertionDeclareSystemActivityWithProperties;
                // returning 0 makes powerd report systemState=1 (sleeping), causing
                // SWSystemActivityAssertion (BKBootUIPresenter, BacklightServices) to
                // hang waiting for the next wake instead of activating immediately.
                oscal[0] = 1;
            } else if conforms(&g_nodes()[cn.node as usize], b"IOHIDEventService") {
                // IOHIDEventServiceUserClient: 0 open(options), 1 close, 2 copyEvent(type, options;
                // the matching event) -> the event. Only the telephony device answers copyEvent,
                // with the ring/silent switch's position; nothing takes element values.
                if selector == 2 {
                    let props = &g_nodes()[cn.node as usize].props;
                    let page = props.get(b"PrimaryUsagePage");
                    let usage = props.get(b"PrimaryUsage");
                    let mut match_ev = HidKeyboardEventData::default();
                    if inband.len() >= core::mem::size_of::<HidKeyboardEvent>() {
                        // SAFETY: inband holds at least sizeof(HidEventHeader) + sizeof(HidKeyboardEventData) bytes.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                inband.as_ptr().add(core::mem::size_of::<HidEventHeader>()),
                                (&mut match_ev as *mut HidKeyboardEventData).cast::<u8>(),
                                core::mem::size_of::<HidKeyboardEventData>(),
                            );
                        }
                    }
                    if !matches!(page, Some(p) if p.num == kUsagePageTelephony as u64)
                        || !matches!(usage, Some(u) if u.num == kUsageTelephonyPhone as u64)
                        || scalars.is_empty()
                        || scalars[0] != 3
                        || match_ev.usage_page as u32 != kUsagePageTelephony
                        || match_ev.usage as u32 != kUsageRinger
                    {
                        out.ret = kIOReturnUnsupported;
                        return true;
                    }
                    let down = hid_lock().ringer_on;
                    let q = HidKeyboardEvent {
                        h: HidEventHeader {
                            timestamp: commpage::absolute_time(),
                            sender: g_nodes()[cn.node as usize].id,
                            options: kHidOptAbsolute,
                            attribute_length: 0,
                            event_count: 1,
                        },
                        e: HidKeyboardEventData {
                            size: core::mem::size_of::<HidKeyboardEventData>() as u32,
                            type_: 3, // keyboard
                            options: kHidOptAbsolute,
                            usage_page: kUsagePageTelephony as u16,
                            usage: kUsageRinger as u16,
                            down: down as u32,
                            ..Default::default()
                        },
                    };
                    let qsize = core::mem::size_of::<HidKeyboardEvent>();
                    if ool_addr != 0 && ool_out != 0 {
                        if ool_out < qsize as u64 || !vm::range_in_guest(ool_addr, qsize as u64) {
                            out.ret = kIOReturnBadArgument;
                            return true;
                        }
                        // SAFETY: range_in_guest checked [ool_addr, ool_addr + qsize).
                        unsafe { core::ptr::copy_nonoverlapping(as_bytes(&q).as_ptr(), ool_addr as *mut u8, qsize) };
                        ool_written = qsize as u64;
                        inband_out = 0;
                    } else {
                        if (inband_out as usize) < qsize {
                            out.ret = kIOReturnBadArgument;
                            return true;
                        }
                        inband_out = qsize as u32;
                        obytes[..qsize].copy_from_slice(as_bytes(&q));
                    }
                } else if selector > 1 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
            } else if cls == b"AppleSPUHapticsAudioDriver" {
                if selector == 1 && scalar_out >= 1 {
                    oscal[0] = 8;
                }
            } else if cls == b"IO80211Interface" || cls == awdl::CLASS {
                let out_cap =
                    if ool_addr != 0 && ool_out != 0 { ool_out.min(64 * 1024) as usize } else { inband_out as usize };
                let result = if cls == awdl::CLASS {
                    let client = cn.state().awdl.clone();
                    client.as_ref().ok_or(kIOReturnNoDevice).and_then(|client| {
                        client.method(selector, &inband, out_cap, async_port, async_count, async_ref)
                    })
                } else {
                    io80211_method(selector, &inband, out_cap)
                };
                match result {
                    Ok(resp) => {
                        if ool_addr != 0 && ool_out != 0 {
                            let n = resp.len().min(ool_out as usize);
                            if n > 0 && !vm::range_in_guest(ool_addr, n as u64) {
                                out.ret = kIOReturnBadArgument;
                                return true;
                            }
                            if n > 0 {
                                // SAFETY: range_in_guest validated [ool_addr, ool_addr + n).
                                unsafe { core::ptr::copy_nonoverlapping(resp.as_ptr(), ool_addr as *mut u8, n) };
                            }
                            ool_written = n as u64;
                            inband_out = 0;
                        } else {
                            let n = resp.len().min(obytes.len());
                            obytes[..n].copy_from_slice(&resp[..n]);
                            inband_out = n as u32;
                        }
                    }
                    Err(err) => {
                        out.ret = err;
                        return true;
                    }
                }
            } else if !accepting(cls) {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            out.method_output(&obytes[..inband_out as usize], &oscal[..scalar_out as usize], ool_written); // ool_output_size
            true
        }
        _ => {
            ilog!(kMissing, "IOKit routine %u on kobject %d", rq.id as c_uint, kind.0 as c_int);
            false
        }
    }
}

#[cfg(test)]
pub(crate) use tests::check_surface_output;

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) static REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

    // Called by the isolated IOSurface fork fixture while its state page is live.
    pub(crate) fn check_surface_output(id: u32, expected: &[u8]) {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        REGISTRY_READY.store(true, Ordering::Release);
        let node = g_nodes().len() as c_int;
        building_nodes().push(Node { cls: b"IOSurfaceRoot".to_vec(), ..Default::default() });
        let conn = conns().add(Connection::new(node, 0)) as u64;
        let get = |key: u8, inband: u32, addr: u64, capacity: u64| {
            let mut body = Vec::new();
            for x in [10u32, 0, 14, id, 0, 0, u32::from(key), 0, 0, 0, 0, inband, 0] {
                body.extend_from_slice(&x.to_le_bytes());
            }
            body.extend_from_slice(&addr.to_le_bytes());
            body.extend_from_slice(&capacity.to_le_bytes());
            let rq = Request {
                id: 2865,
                kobj_data: conn,
                data: body.as_ptr(),
                data_size: body.len() as u32,
                ..Default::default()
            };
            let mut out = ReplySpec::default();
            assert!(serve(Kobj::kIoConnect, &rq, &mut out));
            out
        };
        let missing = get(b'Z', 64, 0, 0);
        assert_eq!(missing.ret, 0);
        assert_eq!(missing.payload, [0u8; 16]);
        assert_eq!(get(b'B', 4, 0, 0).ret, kIOReturnNoSpace);
        assert_eq!(get(b'B', 0, 1, 4096).ret, kIOReturnBadArgument);
        let len = vm::kPage as usize;
        // SAFETY: a non-fixed hint in the guest range. Only this fixture maps and releases the page.
        unsafe {
            let page = libc::mmap(
                vm::kHeapRangeLo as *mut _,
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert!(vm::range_in_guest(page as u64, len as u64));
            assert_eq!(get(b'B', 0, page as u64, 4).ret, kIOReturnNoSpace);
            assert_eq!(*page.cast::<u8>(), 0);
            let reply = get(b'B', 0, page as u64, len as u64);
            assert_eq!(reply.ret, 0);
            assert_eq!(&reply.payload[8..], &(expected.len() as u64).to_le_bytes());
            assert_eq!(core::slice::from_raw_parts(page.cast::<u8>(), expected.len()), expected);
            assert_eq!(libc::munmap(page, len), 0);
        }
    }

    #[test]
    fn the_compass_reports_its_motion_on_both_services() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        // SAFETY: the registry fixture serializes the users of both.
        let old = unsafe {
            (
                g_latest_motion.get().replace(shm::make::<LatestMotion>(1)),
                g_latest_compass.get().replace(shm::make::<LatestCompassMotion>(1)),
            )
        };
        let loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let mut motion = Node {
            name: b"devicemotion".to_vec(),
            cls: b"IOHIDEventDriver".to_vec(),
            chain: chain(&[b"IOHIDEventDriver", b"IOHIDEventService", b"IOService"]),
            planes: 1,
            parent: 0,
            id: 70,
            ..Default::default()
        };
        set_prop(&mut motion.props, b"PrimaryUsagePage", make_num(u64::from(kUsagePageAppleVendorMotion), 64));
        set_prop(&mut motion.props, b"PrimaryUsage", make_num(u64::from(kUsageDeviceMotion), 64));
        set_prop(&mut motion.props, b"ReportInterval", make_num(8333, 64));
        set_prop(&mut motion.props, b"IOCFPlugInTypes", vstr(b"plugin"));
        let mut tree = Registry::empty();
        tree.g_nodes.push(Node { cls: b"AppleARMPE".to_vec(), children: vec![1], ..Default::default() });
        tree.g_nodes.push(motion);
        (tree.g_battery, tree.g_backlight) = (-1, -1);
        let saved = std::mem::replace(building_registry(), tree);

        add_compass_motion();
        add_compass_motion(); // a registry that has them keeps its own
        assert_eq!(g_nodes().len(), 4);
        assert_eq!(g_nodes()[0].children, [1, 2, 3]);
        let nodes = kCompassUsages.map(|usage| hid_node_of(kUsagePageAppleVendorMotion, usage));
        assert_eq!(nodes, [2, 3]);
        assert_eq!((g_nodes()[2].id, g_nodes()[3].id), (71, 72));
        assert!(g_nodes()[3].props.get(b"IOCFPlugInTypes").is_some(), "its clients are the device motion's");

        // Each service keeps its own interval; the sensor runs at the faster one, and stops with the last.
        let prop = |node: c_int, key: &[u8]| {
            let mut snapshot = Value::default();
            node_properties(node, &mut snapshot).get(key).map(|v| v.num)
        };
        assert_eq!(prop(2, b"ReportInterval"), Some(8333), "nobody has set it");
        assert_eq!(prop(2, b"QueueSize"), Some(u64::from(kHidQueueSize)));
        let [first, second] = nodes.map(|n| motion_sensor_of_node(n).unwrap());
        assert_eq!(set_motion_interval(first, 50_000), 50_000);
        assert_eq!(set_motion_interval(second, 10_000), 10_000);
        assert_eq!((prop(2, b"ReportInterval"), prop(3, b"ReportInterval")), (Some(50_000), Some(10_000)));
        assert_eq!(set_motion_interval(second, 0), 50_000);
        assert_eq!(hostlink::sensor_interval_of(hostlink::kCompassMotion), Some(50_000));
        assert_eq!(set_motion_interval(first, 0), 0);
        assert_eq!(prop(3, b"ReportInterval"), Some(0));

        let mut page = vec![0xffff_ffffu32; 64];
        copy_latest_motion(2, page.as_mut_ptr());
        assert_eq!(page[0], 0, "no sample yet");
        let sample: [f32; 18] = core::array::from_fn(|i| i as f32);
        let mut st = HidState::new();
        compass_motion_from_host(&mut st, &sample, 0x109, now_ns());
        for (node, usage) in nodes.into_iter().zip(kCompassUsages) {
            copy_latest_motion(node, page.as_mut_ptr());
            assert_eq!(page[0], 164);
            // SAFETY: 164 bytes of the page, just written.
            let e = unsafe { core::ptr::read_unaligned(page.as_ptr().add(1).cast::<HidCompassMotionEvent>()) };
            let r = e.report;
            assert_eq!(({ e.h.sender }, { e.usage }), (g_nodes()[node as usize].id, usage as u16));
            assert_eq!((r.version, r.calibration_level, { r.status }), (2, 5, 0x271C));
            assert_eq!(({ r.attitude }, { r.rotation_rate }), ([0.0, 1.0, 2.0, 3.0], [4.0, 5.0, 6.0]));
            assert_eq!(({ r.mag_raw }, { r.mag_bias }), ([10.0, 11.0, 12.0], [13.0, 14.0, 15.0]));
            assert_eq!(({ r.heading_deg }, { r.heading_accuracy_deg }, { r.cal_score }), (16.0, 17.0, 1.0));
        }
        // Uncalibrated, without a gyroscope: no north.
        let e = compass_event(&sample, 0, 1);
        assert_eq!(({ e.report.status }, { e.report.cal_score }), (kCompassRunning, -1.0));
        // An old sample is none.
        compass_motion_from_host(&mut st, &sample, 5, now_ns() - 400_000_000);
        copy_latest_motion(2, page.as_mut_ptr());
        assert_eq!(page[0], 0);
        set_motion_interval(first, 200_000);
        copy_latest_motion(2, page.as_mut_ptr());
        assert_eq!(page[0], 164, "at five a second it is the latest there is");
        assert_eq!(motion_window_ns(Some(10_000_000)), 2_000_000_000);

        set_motion_interval(first, 0);
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
        // SAFETY: as above.
        unsafe {
            g_latest_motion.get().write(old.0);
            g_latest_compass.get().write(old.1);
        }
    }

    #[test]
    fn phone_data_capacity_matches_the_host_without_altering_other_volumes() {
        const PLACEHOLDER: u64 = 4 << 30;
        const HOST_SIZE: u64 = 465 << 30;
        let media = |class: &[u8], bsd: &[u8], role: &[u8]| {
            let mut node = Node { cls: class.to_vec(), ..Default::default() };
            set_prop(&mut node.props, b"BSD Name", vstr(bsd));
            set_prop(&mut node.props, b"Role", Value { t: T::kArray, arr: vec![vstr(role)], ..Default::default() });
            set_prop(&mut node.props, b"Size", make_num(PLACEHOLDER, 64));
            node
        };
        let fixture = [
            media(b"IOMedia", b"disk0", b"Container"),
            media(b"AppleAPFSVolume", b"disk0s1s2", b"Data"),
            media(b"AppleAPFSVolume", b"disk0s1s1", b"System"),
            media(b"AppleAPFSVolume", b"disk0s1s3", b"Preboot"),
            media(b"AppleAPFSSnapshot", b"disk0s1s2", b"Data"),
            media(b"AppleAPFSVolume", b"disk0s1s2", b"System"),
        ];
        let sizes = |nodes: &[Node]| nodes.iter().map(|node| node.props.get(b"Size").unwrap().num).collect::<Vec<_>>();

        let mut no_capacity = fixture.clone();
        assert_eq!(disk_capacity(c""), None);
        apply_disk_size(&mut no_capacity, disk_capacity(c""), true, false);
        apply_disk_size(&mut no_capacity, Some(0), true, false);
        assert_eq!(sizes(&no_capacity), [PLACEHOLDER; 6]);

        let mut non_phone = fixture.clone();
        apply_disk_size(&mut non_phone, Some(HOST_SIZE), false, false);
        assert_eq!(sizes(&non_phone), [HOST_SIZE, PLACEHOLDER, PLACEHOLDER, PLACEHOLDER, PLACEHOLDER, PLACEHOLDER]);

        let mut phone = fixture;
        apply_disk_size(&mut phone, Some(HOST_SIZE), true, false);
        assert_eq!(sizes(&phone), [HOST_SIZE, HOST_SIZE, PLACEHOLDER, PLACEHOLDER, PLACEHOLDER, PLACEHOLDER]);
        let mut update = [media(b"AppleAPFSVolume", b"disk0s1s5", b"Update")];
        apply_disk_size(&mut update, Some(HOST_SIZE), true, false);
        assert_eq!(sizes(&update), [PLACEHOLDER]);
        apply_disk_size(&mut update, Some(HOST_SIZE), true, true);
        assert_eq!(sizes(&update), [HOST_SIZE]);
    }

    #[test]
    fn bootuuid_matches_the_mac_system_volume_or_reports_absence() {
        use crate::trap::{Ctx, Sys};
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let saved = std::mem::replace(building_registry(), Registry::empty());
        let loaded = REGISTRY_READY.swap(false, Ordering::AcqRel);
        let name = b"kern.bootuuid";
        let read = |value: &mut [u8; 64], size: &mut usize| {
            let mut ctx = Ctx { uc: core::ptr::null_mut(), th: core::ptr::null_mut() };
            crate::bsd_sysctl::sysctlbyname(
                &mut ctx,
                &[
                    name.as_ptr() as u64,
                    name.len() as u64,
                    value.as_mut_ptr() as u64,
                    core::ptr::from_mut(size) as u64,
                    0,
                    0,
                ],
            )
        };
        let media = |class: &[u8], name: &[u8], id: Value| {
            let mut n = Node { cls: class.to_vec(), name: name.to_vec(), ..Node::default() };
            set_prop(&mut n.props, b"UUID", id);
            n
        };
        let mut value = [0x55; 64];
        let mut size = value.len();
        load_registry_once(|| {
            building_nodes().extend([
                media(b"AppleAPFSVolume", b"Data", vstr(b"data")),
                media(b"AppleAPFSSnapshot", b"Macintosh HD", vstr(b"snapshot")),
                media(b"AppleAPFSVolume", b"Macintosh HD", vbytes(b"wrong-type")),
            ]);
        });
        assert_eq!(read(&mut value, &mut size), Sys::fail(crate::darwin::ENOENT_));
        REGISTRY_READY.store(false, Ordering::Release);
        let uuid = c"DAC03225-0000-4000-8000-00000000DA74";
        load_registry_once(|| building_nodes().push(media(b"AppleAPFSVolume", b"Macintosh HD", vstr(uuid.to_bytes()))));
        assert_eq!(read(&mut value, &mut size), Sys::ok(0));
        assert_eq!(size, 37);
        assert_eq!(&value[..size], uuid.to_bytes_with_nul());
        assert_eq!(value[size], 0x55);
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
    }

    #[test]
    fn concurrent_readers_see_only_the_finished_registry() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let saved = std::mem::replace(building_registry(), Registry::empty());
        let loaded = REGISTRY_READY.swap(false, Ordering::AcqRel);
        let builds = AtomicUsize::new(0);
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    load_registry_once(|| {
                        builds.fetch_add(1, Ordering::Relaxed);
                        building_nodes().push(Node::default());
                        assert!(!REGISTRY_READY.load(Ordering::Acquire));
                        building_nodes().push(Node { id: 24, ..Node::default() });
                        building_registry().g_dt_root = 1;
                    });
                    assert_eq!(reg().g_dt_root, 1);
                    assert_eq!(g_nodes()[1].id, 24);
                });
            }
        });
        assert_eq!(builds.load(Ordering::Relaxed), 1);
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
    }

    #[test]
    fn boot_volume_reaches_whole_media_through_block_device() {
        let mut nodes = vec![
            Node { parent: -1, planes: 3, children: vec![1, 4], ..Node::default() },
            Node { cls: b"IOMedia".to_vec(), parent: 0, planes: 1, children: vec![2], ..Node::default() },
            Node { cls: b"AppleAPFSContainer".to_vec(), parent: 1, planes: 1, children: vec![3], ..Node::default() },
            Node { cls: b"AppleAPFSVolume".to_vec(), parent: 2, planes: 1, ..Node::default() },
            Node { parent: 0, planes: 2, id: 100, ..Node::default() },
        ];
        nodes[1].props.t = T::kDict;
        set_prop(&mut nodes[1].props, b"BSD Name", vstr(b"disk0"));
        set_prop(&mut nodes[1].props, b"Whole", vflag(true));
        set_prop(&mut nodes[1].props, b"Size", make_num(128 << 30, 64));
        let size = 48_335_224_832;
        apply_disk_size(&mut nodes, Some(size), true, true);
        publish_boot_storage_device(&mut nodes);
        publish_boot_storage_device(&mut nodes);
        assert_eq!(nodes.len(), 6);
        assert_eq!(nodes[5].id, 101);
        assert_eq!(registry_walk(&nodes, 0, 2, 1), vec![4]);
        assert_eq!(registry_walk(&nodes, 3, 1, 2), vec![2]);
        let parents = registry_walk(&nodes, 3, 1, 3);
        assert_eq!(parents, vec![2, 1, 5, 0]);
        let block = parents.into_iter().find(|&id| conforms(&nodes[id as usize], b"IOBlockStorageDevice")).unwrap();
        let children = registry_walk(&nodes, block, 1, 1);
        assert_eq!(children, vec![1, 2, 3]);
        assert_eq!(nodes[children[0] as usize].props.get(b"Size").unwrap().num, size);
        nodes[0].parent = 0;
        assert!(registry_walk(&nodes, 0, 1, 3).is_empty());
        assert_eq!(registry_walk(&nodes, 3, 1, 3), vec![2, 1, 5, 0]);
    }

    #[test]
    fn partition_lookup_finds_only_the_iphone_boot_provider() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let mut tree = Registry::empty();
        tree.g_nodes = vec![
            Node { parent: -1, planes: 3, children: vec![1, 3], ..Node::default() },
            Node { cls: b"IOMedia".to_vec(), parent: 0, planes: 1, children: vec![2], ..Node::default() },
            Node { cls: b"AppleAPFSVolume".to_vec(), parent: 1, planes: 1, ..Node::default() },
            Node { cls: b"IOBlockStorageDevice".to_vec(), parent: 0, planes: 1, ..Node::default() },
        ];
        set_prop(&mut tree.g_nodes[1].props, b"BSD Name", vstr(b"disk0"));
        set_prop(&mut tree.g_nodes[1].props, b"Whole", vflag(true));
        set_prop(&mut tree.g_nodes[2].props, b"BSD Name", vstr(b"disk0s1s5"));
        publish_boot_storage_device(&mut tree.g_nodes);
        let mut props = Value::default();
        set_prop(&mut props, b"EmbeddedDeviceTypeRoot", vflag(true));
        let mut query = Value::default();
        set_prop(&mut query, b"IOProviderClass", vstr(b"IOBlockStorageDevice"));
        set_prop(&mut query, b"IOPropertyMatch", props);

        let saved = std::mem::replace(building_registry(), tree);
        let created = match_all(&query);
        // A prepared registry may already contain the provider, without the role.
        del_prop(&mut building_nodes()[4].props, b"EmbeddedDeviceTypeRoot");
        publish_boot_storage_device(building_nodes());
        let reused = match_all(&query);
        let parents = registry_walk(g_nodes(), 2, 1, 3);
        let tree = std::mem::replace(building_registry(), saved);
        assert_eq!(created, [4]);
        assert_eq!(reused, [4]);
        assert_eq!(parents, [1, 4, 0]);
        assert_eq!(tree.g_nodes.len(), 5);
        assert!(tree.g_nodes[..4].iter().all(|node| node.props.get(b"EmbeddedDeviceTypeRoot").is_none()));
    }

    #[test]
    fn native_apfs_partition_scan_recognizes_the_store_and_terminal_snapshot() {
        // Also accept a V54 registry generated by fwprep, without checking
        // any firmware into the test suite.
        let mut nodes = if let Some(path) = std::env::var_os("ONEIOS_TEST_V54_REGISTRY") {
            let bytes = std::fs::read(path).unwrap();
            let mut root = Value::default();
            assert!(BinParser::new(&bytes).parse(&mut root));
            let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
            let saved = std::mem::replace(building_registry(), Registry::empty());
            add_node(&root, -1);
            std::mem::replace(building_registry(), saved).g_nodes
        } else {
            let service = |class: &[u8], bsd: &[u8], parent, children| {
                let mut n = Node { cls: class.to_vec(), parent, planes: 1, children, ..Node::default() };
                set_prop(&mut n.props, b"BSD Name", vstr(bsd));
                n
            };
            let mut tree = vec![
                Node { planes: 3, parent: -1, children: vec![1, 6], ..Node::default() },
                service(b"IOMedia", b"disk0", 0, vec![2]),
                service(b"IOMedia", b"disk0s1", 1, vec![3]),
                service(b"AppleAPFSContainer", b"disk0s1", 2, vec![4]),
                service(b"AppleAPFSVolume", b"disk0s1s1", 3, vec![5]),
                service(b"AppleAPFSSnapshot", b"disk0s1s1s1", 4, vec![]),
                service(b"AppleAPFSSnapshot", b"disk1s1s1s1", 0, vec![]),
            ];
            set_prop(&mut tree[1].props, b"Whole", vflag(true));
            set_prop(&mut tree[2].props, b"Content", vstr(b"7C3457EF-0000-11AA-AA11-00306543ECAC"));
            tree[3].chain = chain(&[b"AppleAPFSContainer", b"IOStorage", b"IOService"]);
            tree
        };
        publish_boot_storage_device(&mut nodes);
        publish_boot_storage_device(&mut nodes);
        let find = |class: &[u8], bsd: &[u8]| {
            nodes.iter().find(|n| n.cls == class && n.props.get(b"BSD Name").is_some_and(|v| v.s == bsd)).unwrap()
        };
        let store = find(b"IOMedia", b"disk0s1");
        assert!(store.props.get(b"Content Hint").is_some_and(|v| equal(v, store.props.get(b"Content").unwrap())));
        let container = find(b"AppleAPFSContainer", b"disk0s1");
        assert!(conforms(container, b"IOPartitionScheme"));
        assert_eq!(container.chain.iter().filter(|s| *s == b"IOPartitionScheme").count(), 1);
        let snapshot = find(b"AppleAPFSSnapshot", b"disk0s1s1s1");
        assert!(snapshot.props.get(b"Leaf").is_some_and(|v| v.t == T::kBool && v.b));
        assert!(nodes
            .iter()
            .filter(|n| n.props.get(b"BSD Name").is_some_and(|v| v.s == b"disk1s1s1s1"))
            .all(|n| n.props.get(b"Leaf").is_none()));
    }

    #[test]
    fn concurrent_registry_replies_keep_their_own_bytes_until_ipc_copies_them() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let mut tree = Registry::empty();
        const READERS: usize = 4;
        for i in 0..READERS {
            let mut node = Node { cls: b"IOService".to_vec(), ..Node::default() };
            set_prop(&mut node.props, b"serial", vbytes(&vec![i as u8; 71 + i * 257]));
            tree.g_nodes.push(node);
        }
        let saved = std::mem::replace(building_registry(), tree);
        let loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let ready = std::sync::Barrier::new(READERS);
        let intact = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for index in 0..READERS {
                let ready = &ready;
                workers.push(scope.spawn(move || {
                    let props = &g_nodes()[index].props;
                    let binary = serialize(props);
                    let mut text = Vec::new();
                    xml(&mut text, props);
                    text.push(0);
                    let mut ok = true;
                    for round in 0..64 {
                        let (id, expected) = if (round + index) % 2 == 0 { (2811, &text) } else { (2878, &binary) };
                        let req = Request { id, kobj_data: index as u64, ..Request::default() };
                        let mut reply = ReplySpec::default();
                        ok &= serve(Kobj::kIoObject, &req, &mut reply);
                        // Hold every descriptor through the other three property reads.
                        ready.wait();
                        ok &= reply.ret == 0 && reply.has_ool && reply.ool_len as usize == expected.len();
                        ok &= reply.payload == reply.ool_len.to_ne_bytes();
                        ok &=
                            PROPERTY_REPLY.with_borrow(|bytes| reply.ool == bytes.as_ptr().cast() && bytes == expected);
                        ready.wait();
                    }
                    ok
                }));
            }
            workers.into_iter().all(|worker| worker.join().unwrap())
        });
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
        assert!(intact);
    }

    #[test]
    fn concurrent_opens_keep_stable_connection_and_iterator_numbers() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        let loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let mut tree = Registry::empty();
        tree.g_nodes.push(Node { cls: b"IOService".to_vec(), ..Node::default() });
        tree.g_nodes.push(Node { cls: b"IOHIDEventService".to_vec(), ..Node::default() });
        let saved = std::mem::replace(building_registry(), tree);
        // SAFETY: the registry fixture serializes all global table users.
        let (old_conns, old_iters) =
            unsafe { (g_conns.get().replace(ObjectList::new()), g_iters.get().replace(ObjectList::new())) };
        let first = conns().add(Connection::new(0, u32::MAX));
        let original = conns().get(first).unwrap();
        let open = |node, ty: u32| {
            let buf = ty.to_le_bytes();
            let req = Request { id: 2862, kobj_data: node, data: buf.as_ptr(), data_size: 4, ..Request::default() };
            let mut out = ReplySpec::default();
            assert!(serve(Kobj::kIoObject, &req, &mut out));
            out
        };
        // A rejected open must never publish a connection.
        assert_eq!(open(1, 0xdead).ret, kIOReturnUnsupported);
        assert_eq!(conns().reserved.load(Ordering::Relaxed), 1);
        let index = |name, kind| {
            let mut index = 0;
            assert_eq!(ipc::kobject_of(name, Some(&mut index)), kind);
            assert_eq!(ipc::port_deallocate(name), 0);
            index as usize
        };
        const THREADS: usize = 8;
        const COUNT: usize = 128;
        let one_cursor = iters().add(Iterator_::new((0..(THREADS * COUNT) as c_int).collect(), false));
        let start = std::sync::Barrier::new(THREADS);
        let mut seen = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..THREADS)
                .map(|thread| {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        let mut seen = Vec::with_capacity(COUNT);
                        for i in 0..COUNT {
                            let tag = (thread * COUNT + i) as u32;
                            let reply = open(0, tag);
                            assert_eq!(reply.ret, 0);
                            let slot = index(reply.ports[0], Kobj::kIoConnect);
                            let cn = conns().get(slot).unwrap();
                            assert_eq!((cn.node, cn.type_), (0, tag));
                            let slot = index(iterator_port(vec![tag as c_int]), Kobj::kIoIterator);
                            let it = iters().get(slot).unwrap();
                            assert_eq!(it.next(), Some(tag as c_int));
                            assert_eq!(it.next(), None);
                            seen.push(iters().get(one_cursor).unwrap().next().unwrap());
                        }
                        seen
                    })
                })
                .collect();
            workers.into_iter().flat_map(|w| w.join().unwrap()).collect::<Vec<_>>()
        });
        seen.sort_unstable();
        assert_eq!(seen, (0..(THREADS * COUNT) as c_int).collect::<Vec<_>>());
        assert!(std::ptr::eq(original, conns().get(first).unwrap()));
        assert_eq!(original.type_, u32::MAX);
        assert!(conns().get(usize::MAX).is_none());
        let reset = Request { id: 2803, kobj_data: one_cursor as u64, data: b"".as_ptr(), ..Request::default() };
        assert!(serve(Kobj::kIoIterator, &reset, &mut ReplySpec::default()));
        assert_eq!(iters().get(one_cursor).unwrap().next(), Some(0));
        // SAFETY: every worker is joined and the fixture retains exclusive ownership.
        unsafe {
            *g_conns.get() = old_conns;
            *g_iters.get() = old_iters;
        }
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
    }

    #[test]
    fn object_list_skips_interrupted_reservations_and_resets_inherited_locks() {
        let mut table = ObjectList::new();
        let i = table.add(Connection::new(3, 5));
        let mut inherited = table.get(i).unwrap().state();
        inherited.notify[2] = 9;
        std::mem::forget(inherited); // the owner thread did not survive fork
        let hole = table.reserved.fetch_add(1, Ordering::Relaxed);
        table.reset_after_fork();
        for c in table.entries_mut() {
            c.reset_after_fork();
        }
        assert_eq!(table.get(i).unwrap().state.try_lock().unwrap().notify[2], 9);
        assert_eq!(table.add(Connection::new(4, 7)), hole + 1);
        assert!(table.get(hole).is_none());
    }

    #[test]
    fn baseband_manifest_is_binary_chosen_data_and_preserves_existing_metadata() {
        let mut chosen = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut chosen, b"display-scale", vbytes(&3u32.to_le_bytes()));
        let digest = [0xc3; 48];
        publish_native_boot_hash(&mut chosen, &digest);
        let mut decoded = Value::default();
        assert!(BinParser::new(&serialize(&chosen)).parse(&mut decoded));
        let hash = decoded.get(b"boot-manifest-hash").unwrap();
        assert_eq!(hash.t, T::kData);
        assert_eq!(hash.s, digest);
        publish_native_boot_hash(&mut chosen, &[0x37; 48]);
        assert!(equal(&chosen, &decoded));
        set_prop(&mut chosen, b"boot-manifest-hash", vbytes(&[0; 48]));
        publish_native_boot_hash(&mut chosen, &digest);
        assert!(equal(&chosen, &decoded));
        assert_eq!(chosen.get(b"display-scale").unwrap().s, 3u32.to_le_bytes());
    }

    #[test]
    fn baseband_pci_control_and_qmux_discovery_through_iokit() {
        use crate::baseband::{self, ServiceKind};
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        let saved_loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let saved = std::mem::replace(
            building_registry(),
            Registry {
                g_nodes: vec![Node {
                    name: b"IOResources".to_vec(),
                    cls: b"IOResources".to_vec(),
                    chain: chain(&[b"IOResources", b"IOService", b"IORegistryEntry", b"OSObject"]),
                    planes: 1,
                    parent: -1,
                    ..Default::default()
                }],
                g_dt_root: -1,
                boot_uuid: None,
                g_battery: -1,
                g_backlight: -1,
                g_car_touch: -1,
            },
        );
        // SAFETY: this test has the exclusive registry fixture.
        let old_iters = unsafe { g_iters.get().replace(ObjectList::new()) };
        let old_conns = unsafe { g_conns.get().replace(ObjectList::new()) };
        publish_baseband(baseband::service_specs());
        let call = |kind, index, id, data: &[u8]| {
            let req = Request {
                id,
                kobj_data: index,
                data: data.as_ptr(),
                data_size: data.len() as u32,
                ..Default::default()
            };
            let mut out = ReplySpec::default();
            assert!(serve(kind, &req, &mut out));
            assert_eq!(out.ret, 0, "IOKit request {id}");
            out
        };
        let index = |reply: ReplySpec, kind| {
            let mut data = 0;
            assert_eq!(ipc::kobject_of(reply.ports[0], Some(&mut data)), kind);
            assert_eq!(ipc::port_deallocate(reply.ports[0]), 0);
            data
        };
        let string = |s: &[u8]| {
            let mut data = ReplySpec::default();
            reply_cstr(&mut data, s);
            data.payload
        };
        let mut query = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut query, b"IOProviderClass", vstr(b"AppleBasebandPCIControl"));
        let mut request = ReplySpec::default();
        request.inband(&serialize(&query));
        let control = index(call(Kobj::kIoMain, 0, 2880, &request.payload), Kobj::kIoObject);
        assert_eq!(baseband_service_of_node(control as c_int), Some(ServiceKind::Control));
        // TelephonyBasebandControllerIsBootStageDownABP reads the number before IOServiceOpen.
        let mut property = ReplySpec::default();
        reply_cstr(&mut property, b"");
        reply_cstr(&mut property, b"bootstage");
        property.u32(0);
        let mut buffer = [0u8; 32];
        property.u64(buffer.as_mut_ptr() as u64);
        property.u64(buffer.len() as u64);
        call(Kobj::kIoObject, control, 2889, &property.payload);
        let mut stage = Value::default();
        assert!(BinParser::new(&buffer).parse(&mut stage));
        assert_eq!((stage.t, stage.bits, stage.num), (T::kNumber, 32, u64::from(baseband::bootstage())));

        let check_client = |node, class: &[u8]| {
            let conn = index(call(Kobj::kIoObject, node, 2862, &0u32.to_le_bytes()), Kobj::kIoConnect);
            assert_eq!(index(call(Kobj::kIoConnect, conn, 2817, &[]), Kobj::kIoObject), node);
            assert_eq!(call(Kobj::kIoConnect, conn, 2800, &[]).payload, string(class));
            assert_eq!(call(Kobj::kIoMain, 0, 2860, &string(class)).payload, string(b"IOUserClient"));
            for name in [class, b"IOUserClient", b"IOService"] {
                assert_eq!(call(Kobj::kIoConnect, conn, 2801, &string(name)).payload, 1u32.to_le_bytes());
            }
            assert_eq!(call(Kobj::kIoConnect, conn, 2801, &string(b"AppleBaseband")).payload, 0u32.to_le_bytes());
            if class == b"AppleBasebandPCIUserClient" {
                // A wake port alone does not make selector 3 asynchronous. No data is queued.
                let mut data = [0u8; 56];
                data[4..8].copy_from_slice(&3u32.to_le_bytes());
                let mut req = Request {
                    id: 2866,
                    kobj_data: conn,
                    nports: 1,
                    data: data.as_ptr(),
                    data_size: data.len() as u32,
                    ..Default::default()
                };
                req.ports[0] = 1;
                let mut out = ReplySpec::default();
                assert!(serve(Kobj::kIoConnect, &req, &mut out));
                assert_eq!(out.ret, baseband::kIOReturnNotReady);
                data[..4].copy_from_slice(&9u32.to_le_bytes());
                let mut out = ReplySpec::default();
                assert!(serve(Kobj::kIoConnect, &req, &mut out));
                assert_eq!(out.ret, kIOReturnBadArgument);
            }
            call(Kobj::kIoConnect, conn, 2816, &[]);
        };
        check_client(control, b"AppleBasebandPCIControlUserClient");
        set_prop(&mut query, b"IOProviderClass", vstr(b"AppleBasebandPCIInterface"));
        for (proto, iface) in [(b"qmux1", baseband::OB_BB_IF_QMUX1), (b"qmux2", baseband::OB_BB_IF_QMUX2)] {
            // 24B156 libIOABP supplies the protocol at the top level and omits the unit.
            set_prop(&mut query, b"ABPInterfaceProtocol", vstr(proto));
            let mut notify = ReplySpec::default();
            reply_cstr(&mut notify, b"IOServiceFirstMatch");
            notify.inband(&serialize(&query));
            notify.u32(0);
            let it = index(call(Kobj::kIoMain, 0, 2884, &notify.payload), Kobj::kIoIterator);
            let node = index(call(Kobj::kIoIterator, it, 2802, &[]), Kobj::kIoObject);
            assert_eq!(call(Kobj::kIoIterator, it, 2802, &[]).ports, [0]);
            let mut terminate = ReplySpec::default();
            reply_cstr(&mut terminate, b"IOServiceTerminate");
            terminate.inband(&serialize(&query));
            terminate.u32(0);
            let it = index(call(Kobj::kIoMain, 0, 2884, &terminate.payload), Kobj::kIoIterator);
            assert_eq!(call(Kobj::kIoIterator, it, 2802, &[]).ports, [0]);
            assert_eq!(baseband_service_of_node(node as c_int), Some(ServiceKind::Interface(iface)));
            assert_eq!(call(Kobj::kIoObject, node, 2810, &[]).payload, string(b"AppleBasebandPCIInterface"));
            let mut qualified = query.clone();
            let mut parent = Value { t: T::kDict, ..Default::default() };
            set_prop(&mut parent, b"IOProviderClass", vstr(b"IOResources"));
            set_prop(&mut qualified, b"IOParentMatch", parent);
            set_prop(&mut qualified, b"IONameMatch", vstr(b"AppleBasebandPCIInterface"));
            set_prop(&mut qualified, b"ABPInterfaceUnit", make_num(0, 32));
            assert_eq!(match_all(&qualified), [node as c_int]);
            set_prop(&mut qualified, b"ABPInterfaceUnit", make_num(1, 32));
            assert!(match_all(&qualified).is_empty());
            check_client(node, b"AppleBasebandPCIUserClient");
        }
        set_prop(&mut query, b"ABPInterfaceProtocol", vstr(b"sahara"));
        assert!(match_all(&query).is_empty());
        // SAFETY: no borrowed fixture objects remain.
        unsafe {
            *g_iters.get() = old_iters;
            *g_conns.get() = old_conns;
        }
        *building_registry() = saved;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn iomfb_power_requires_one_scalar_before_changing_the_panel() {
        use crate::brightness::{DISPLAY_POWER_AOD, DISPLAY_POWER_OFF, DISPLAY_POWER_ON};
        assert_eq!(iomfb_power_request(&[]), None);
        assert_eq!(iomfb_power_request(&[0, 1]), None);
        assert_eq!(iomfb_power_request(&[0]), Some(DISPLAY_POWER_OFF));
        assert_eq!(iomfb_power_request(&[1]), Some(DISPLAY_POWER_ON));
        assert_eq!(iomfb_power_request(&[2]), Some(DISPLAY_POWER_AOD));
        assert_eq!(iomfb_power_request(&[u64::MAX]), Some(DISPLAY_POWER_ON));
    }

    #[test]
    fn iomfb_calls_are_said_once_per_selector_kind_and_notify_type() {
        // Distinct bits for sync/async, selectors, and notification types; each fires exactly once.
        assert_ne!(iomfb_method_bit(72, false), iomfb_method_bit(72, true));
        assert_ne!(iomfb_method_bit(5, true), iomfb_notify_bit(5));
        assert_eq!(iomfb_method_bit(500, false), iomfb_method_bit(127, false), "large selectors share a bit");
        assert!(iomfb_notify_bit(1000) < 64 * 5);
        let bit = iomfb_method_bit(99, true);
        assert!(iomfb_first(bit));
        assert!(!iomfb_first(bit), "the swap selectors come every frame: one line only");
        let nb = iomfb_notify_bit(41);
        assert!(iomfb_first(nb));
        assert!(!iomfb_first(nb));
        assert!(!iomfb_first(64 * 5), "out of range: never logs");
    }

    #[test]
    fn iomfb_vsync_port_falls_back_to_any_notification_port() {
        let mut n = [0u32; kIOMFBNotifyTypes];
        assert_eq!(iomfb_vsync_port(&n), 0);
        n[0] = 0x1503;
        assert_eq!(iomfb_vsync_port(&n), 0x1503, "one IONotificationPort for every type");
        n[kIOMFBNotifyVSync as usize] = 0x1607;
        assert_eq!(iomfb_vsync_port(&n), 0x1607, "type 5's own port first");
    }

    #[test]
    fn swap_flag_word_at_0x2bc_is_skipped_not_unresolved() {
        // Boot #17, every 24B156 swap: 0x2bc = 0x1, 0x78 = {1, surface 92}. No kernel object, no name: not a port.
        assert!(swap_word_is_not_a_port(Kobj::kNone, false));
        assert!(!swap_word_is_not_a_port(Kobj::kNone, true), "a real name of an unknown kind stays unresolved");
        assert!(!swap_word_is_not_a_port(Kobj::kSemaphore, false));
        let mut record = [0u8; 0x6e0];
        record[0x2bc..0x2c0].copy_from_slice(&1u32.to_le_bytes());
        record[0x78..0x80].copy_from_slice(&((92u64 << 32) | 1).to_le_bytes());
        let (swap, _) = Swap::read(&record, swap_event_name);
        assert_eq!((swap.unresolved_signals, swap.signals.len(), swap.not_ports), (0, 0, 1));
        assert!(swap.ready_to_wait());
    }

    #[test]
    fn vsync_client_without_port_takes_the_connections_first_port() {
        let conn = 9_301usize;
        vsync_register(conn, 0, 0xcafe0, 0x11);
        assert_eq!(vsync_lock().clients.iter().find(|c| c.conn == conn).map(|c| c.port), Some(0));
        vsync_set_port_if_none(conn, 0x1a03);
        let c = vsync_lock().clients.iter().find(|c| c.conn == conn).copied().unwrap();
        assert_eq!((c.port, c.ref_[0], c.ref_[1]), (0x1a03, 0x1a03 | kIOUCAsync64Flag, 0xcafe0));
        vsync_set_port_if_none(conn, 0x1b07);
        assert_eq!(vsync_lock().clients.iter().find(|c| c.conn == conn).map(|c| c.port), Some(0x1a03), "kept");
        vsync_close(conn);
        assert!(vsync_lock().clients.iter().all(|c| c.conn != conn));
    }

    #[test]
    fn framebuffer_reads_24b156_swap_state() {
        let mut record = [0u8; 0x6e0];
        record[0x98..0x9c].copy_from_slice(&9u32.to_le_bytes());
        record[0x9c..0xa0].copy_from_slice(&77u32.to_le_bytes());
        record[0xa8..0xac].copy_from_slice(&88u32.to_le_bytes());
        record[0x70..0x78].copy_from_slice(&123u64.to_le_bytes());
        record[0x78..0x80].copy_from_slice(&456u64.to_le_bytes());
        record[0x2b8..0x2bc].copy_from_slice(&41u32.to_le_bytes());
        record[0x2bc..0x2c0].copy_from_slice(&42u32.to_le_bytes());
        let (swap, layers) = Swap::read(&record, |port, _, _| u64::from(port) + 1000);
        assert_eq!(swap.id, 9);
        assert_eq!(layers, [77, 0, 0, 88]);
        assert_eq!((swap.waits[0].name, swap.waits[0].value), (1041, 123));
        assert_eq!((swap.signals[0].name, swap.signals[0].value), (1042, 456));
    }

    #[test]
    fn framebuffer_reads_extended_swap_state_without_using_legacy_offsets() {
        let mut record = [0u8; 0x830];
        for (offset, value) in [
            (0x98, 100u32),
            (0x9c, 101),
            (0xd8, 9),
            (0xdc, 77),
            (0xe8, 88),
            (0x2a8, 102),
            (0x2bc, 103),
            (0x2f8, 41),
            (0x2fc, 42),
        ] {
            record[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        record[0x70..0x78].copy_from_slice(&123u64.to_le_bytes());
        record[0x78..0x80].copy_from_slice(&456u64.to_le_bytes());
        let (swap, layers) = Swap::read(&record, |port, signal, value| {
            assert!(matches!((port, signal, value), (41, false, 123) | (42, true, 456)));
            u64::from(port)
        });
        assert_eq!(swap.id, 9);
        assert_eq!(layers, [77, 0, 0, 88]);
        assert_eq!((swap.waits.len(), swap.signals.len()), (1, 1));
        assert_eq!((swap.waits[0].name, swap.signals[0].name), (41, 42));
    }

    #[test]
    fn framebuffer_eventless_and_unresolved_acquire_are_distinct() {
        let mut record = [0u8; 0x6e0];
        let (mut swap, _) = Swap::read(&record, |_, _, _| 0);
        // id 0 keeps this synthetic fixture's Drop from touching real IOSurface state.
        swap.surface = Some(SwapSurface { transfer: 0, id: 0, layout: iosurface::Props::default(), base: 0 });
        assert!(swap.ready_to_wait());
        assert!(swap.needs_worker(true));
        assert!(!swap.needs_worker(false));
        record[0x2a8..0x2ac].copy_from_slice(&41u32.to_le_bytes());
        let (blocked, _) = Swap::read(&record, |_, _, _| 0);
        assert!(blocked.waits.is_empty());
        assert_eq!(blocked.unresolved_waits, 1);
        assert!(!blocked.ready_to_wait());
        record[0x2bc..0x2c0].copy_from_slice(&42u32.to_le_bytes());
        let (signal_only, _) = Swap::read(&record, |port, _, _| if port == 41 { 141 } else { 0 });
        assert!(signal_only.ready_to_wait());
        assert_eq!(signal_only.unresolved_signals, 1);
    }

    #[test]
    fn framebuffer_planar_surface_can_use_gpu_only() {
        let layout = iosurface::Props {
            width: 1440,
            height: 3120,
            pixel_format: u32::from_be_bytes(*b"b3a8"),
            plane_count: 2,
            bytes_per_element: 4,
            element_width: 1,
            element_height: 1,
            bytes_per_row: 5888,
            alloc_size: 5888 * 3120,
            ..Default::default()
        };
        let mut surface = SwapSurface { transfer: 0, id: 0, layout, base: 0 };
        assert!(cpu_picture(&surface).is_none());
        surface.layout.pixel_format = u32::from_be_bytes(*b"BGRA");
        assert!(cpu_picture(&surface).is_none());
        surface.layout.plane_count = 0;
        assert!(cpu_picture(&surface).is_some());
        surface.layout.offset = 256;
        assert!(cpu_picture(&surface).is_none());
        surface.layout = layout;
        let swap = Swap { surface: Some(surface), ..Default::default() };
        assert!(swap.ready_to_wait() && swap.needs_worker(true));
    }

    #[test]
    fn binary_and_xml_roundtrip() {
        let mut d = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut d, b"IOProviderClass", vstr(b"IOMobileFramebufferShim"));
        set_prop(&mut d, b"Width", make_num(1170, 32));
        set_prop(&mut d, b"Enabled", vflag(true));
        set_prop(&mut d, b"Blob", vbytes(&[1, 2, 3, 4]));

        let bin = serialize(&d);
        let mut parsed = Value::default();
        assert!(BinParser::new(&bin).parse(&mut parsed));
        assert!(equal(&d, &parsed));

        let mut x = Vec::new();
        xml(&mut x, &d);
        let mut parsed_xml = Value::default();
        assert!(XmlParser::new(&x).parse(&mut parsed_xml));
        assert!(equal(&d, &parsed_xml));
    }

    #[test]
    fn float_number_and_surface_props() {
        let mut d = Value { t: T::kDict, ..Default::default() };
        set_prop(
            &mut d,
            b"IOSurfaceWidth",
            Value { t: T::kNumber, num: 1170.0_f64.to_bits(), bits: 63, ..Default::default() },
        );
        set_prop(
            &mut d,
            b"IOSurfaceHeight",
            Value { t: T::kNumber, num: 2532.0_f32.to_bits() as u64, bits: 31, ..Default::default() },
        );
        set_prop(&mut d, b"IOSurfaceBytesPerElement", make_num(4, 32));
        set_prop(&mut d, b"IOSurfaceOffset", make_num(128, 32));
        let bin = serialize(&d);
        let mut props = iosurface::Props::default();
        assert!(surface_props(&bin, &mut props));
        assert_eq!(props.width, 1170);
        assert_eq!(props.height, 2532);
        assert_eq!(props.bytes_per_element, 4);
        assert_eq!(props.offset, 128);

        let mut explicit_zero = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut explicit_zero, b"IOSurfacePlaneBase", make_num(0, 32));
        set_prop(&mut explicit_zero, b"IOSurfacePlaneOffset", make_num(256, 32));
        let mut default_origin = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut default_origin, b"IOSurfacePlaneBase", make_num(1024, 32));
        set_prop(
            &mut d,
            b"IOSurfacePlaneInfo",
            Value { t: T::kArray, arr: vec![explicit_zero, default_origin], ..Default::default() },
        );
        assert!(surface_props(&serialize(&d), &mut props));
        assert_eq!((props.planes[0].base, props.planes[0].offset), (Some(0), 256));
        assert_eq!((props.planes[1].base, props.planes[1].offset), (Some(1024), 1024));
    }

    #[test]
    fn prop_bytes_formats() {
        let mut out = Vec::new();
        assert!(prop_bytes(&vstr(b"abc"), &mut out));
        assert_eq!(out, b"abc\0");
        assert!(prop_bytes(&vflag(true), &mut out));
        assert_eq!(out, b"Yes\0");
        assert!(prop_bytes(&vflag(false), &mut out));
        assert_eq!(out, b"No\0");
        assert!(prop_bytes(&make_num(0x12345678, 32), &mut out));
        assert_eq!(out, 0x12345678u32.to_le_bytes());
    }

    #[test]
    fn equal_string_and_nul_padded_data() {
        assert!(equal(&vstr(b"D27AP"), &vbytes(b"D27AP\0\0")));
        assert!(!equal(&vstr(b"D27AP"), &vbytes(b"D28AP\0")));
    }

    #[test]
    fn reader_interest_narrow_and_wide() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_le_bytes()); // offset
        buf.extend_from_slice(&18u32.to_le_bytes()); // size including NUL
        buf.extend_from_slice(b"IOGeneralInterest\0\0\0"); // 20 bytes padded
        buf.extend_from_slice(&2u32.to_le_bytes()); // count
        buf.extend_from_slice(&0x1122334455667788u64.to_le_bytes());
        buf.extend_from_slice(&0x99aabbccddeeff00u64.to_le_bytes());
        let rq = Request { data: buf.as_ptr(), data_size: buf.len() as u32, ..Default::default() };
        let mut rd = Reader::new(&rq);
        let mut ty = Vec::new();
        let mut refs = [0u64; 8];
        assert!(rd.interest(&mut ty, &mut refs, true));
        assert_eq!(ty, b"IOGeneralInterest");
        assert_eq!(refs[0], 0x1122334455667788);
        assert_eq!(refs[1], 0x99aabbccddeeff00);
    }

    #[test]
    fn button_method_lifecycle() {
        let mut cn = ConnectionState::default();
        assert_eq!(button_method(&mut cn, 4, &[], &[]), kIOReturnNoDevice);
        let mut props = Value { t: T::kDict, ..Default::default() };
        const DESC: [u8; 25] = [
            0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x40, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
            0x75, 0x07, 0x95, 0x01, 0x81, 0x01, 0xc0,
        ];
        set_prop(&mut props, b"ReportDescriptor", vbytes(&DESC));
        let ser = serialize(&props);
        assert_eq!(button_method(&mut cn, 0, &[], &ser), 0);
        assert!(cn.home_button);
        assert_eq!(button_method(&mut cn, 4, &[], &[]), 0);
        assert_eq!(button_method(&mut cn, 2, &[], &[]), kIOReturnBadArgument);
        assert_eq!(button_method(&mut cn, 1, &[], &[]), 0);
        assert!(!cn.home_button);
    }

    #[test]
    fn serve_version_and_user_clients() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        REGISTRY_READY.store(true, Ordering::Release);
        // Build a synthetic registry + connections for deterministic host testing.
        let base = g_nodes().len() as c_int;
        let mut aks = Node::default();
        aks.name = b"AppleKeyStore".to_vec();
        aks.cls = b"AppleKeyStore".to_vec();
        aks.chain = chain(&[b"AppleKeyStore", b"IOService"]);
        building_nodes().push(aks);

        let mut smc = Node::default();
        smc.name = b"AppleSMCKeysEndpoint".to_vec();
        smc.cls = b"AppleSMCKeysEndpoint".to_vec();
        smc.chain = chain(&[b"AppleSMCKeysEndpoint", b"AppleSMC", b"IOService"]);
        building_nodes().push(smc);

        let mut media = Node::default();
        media.name = b"disk0s1".to_vec();
        media.cls = b"IOMedia".to_vec();
        media.props.t = T::kDict;
        set_prop(&mut media.props, b"BSD Name", vstr(b"disk0s1"));
        set_prop(&mut media.props, b"BSD Major", make_num(1, 32));
        set_prop(&mut media.props, b"BSD Minor", make_num(3, 32));
        building_nodes().push(media);

        // disk_node check
        let mut raw = false;
        let mut rdev = 0u32;
        assert!(disk_node(c"rdisk0s1", &mut raw, &mut rdev));
        assert!(raw);
        assert_eq!(rdev, (1u32 << 24) | 3);
        assert!(disk_node(c"disk0s1", &mut raw, &mut rdev));
        assert!(!raw);
        assert_eq!(rdev, (1u32 << 24) | 3);
        assert!(!disk_node(c"null", &mut raw, &mut rdev));

        // 2877 io_server_version
        let rq = Request { id: 2877, ..Default::default() };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoMain, &rq, &mut out));
        assert_eq!(out.ret, 0);
        assert_eq!(out.payload, 0x0000000013480000u64.to_ne_bytes());

        // Helper to build an io_connect_method (2865) request body.
        let build_method_req = |selector: u32, scalars: &[u64], inband: &[u8], inband_out: u32, scalar_out: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&selector.to_le_bytes());
            b.extend_from_slice(&(scalars.len() as u32).to_le_bytes());
            for &s in scalars {
                b.extend_from_slice(&s.to_le_bytes());
            }
            b.extend_from_slice(&(inband.len() as u32).to_le_bytes());
            b.extend_from_slice(inband);
            while b.len() & 3 != 0 {
                b.push(0);
            }
            b.extend_from_slice(&0u64.to_le_bytes()); // ool_in
            b.extend_from_slice(&0u64.to_le_bytes()); // ool_in_size
            b.extend_from_slice(&inband_out.to_le_bytes());
            b.extend_from_slice(&scalar_out.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes()); // ool_addr
            b.extend_from_slice(&0u64.to_le_bytes()); // ool_out
            b
        };

        let aks_conn = conns().add(Connection::new(base, 0)) as u64;
        let aks_query = |body: &[u8]| {
            let rq = Request {
                id: 2865,
                kobj_data: aks_conn,
                data: body.as_ptr(),
                data_size: body.len() as u32,
                ..Default::default()
            };
            let mut out = ReplySpec::default();
            assert!(serve(Kobj::kIoConnect, &rq, &mut out));
            out
        };
        let lock = aks_query(&build_method_req(7, &[0], &[], 0, 1));
        assert_eq!(lock.ret, 0);
        let flags = u64::from_ne_bytes(lock.payload[8..16].try_into().unwrap());
        assert_eq!(flags, GUEST_LOCK_STATE);
        assert_eq!(guest_device_state(flags & !GUEST_NO_PASSCODE), Err(kIOReturnUnsupported));
        assert_eq!(guest_device_state(flags | 1), Err(kIOReturnUnsupported));
        for selector in [17, 35] {
            let state = aks_query(&build_method_req(selector, &[0], &[], 4096, 0));
            assert_eq!(state.ret, 0);
            let size = u32::from_ne_bytes(state.payload[..4].try_into().unwrap());
            assert_eq!(size, 101);
            let der = &state.payload[4..4 + size as usize];
            assert_eq!(&der[..2], &[0x31, 99]);
            assert!(der.windows(10).any(|w| w == b"\x30\x08\x0c\x03sls\x02\x01\x03"));
            assert!(der.windows(9).any(|w| w == b"\x30\x07\x0c\x02ss\x02\x01\x04"));
            assert_eq!(aks_query(&build_method_req(selector, &[], &[], size, 0)).payload, state.payload);
            assert_eq!(aks_query(&build_method_req(selector, &[], &[], size - 1, 0)).ret, kIOReturnNoSpace);
            assert_eq!(aks_query(&build_method_req(selector, &[1], &[], size, 0)).ret, kIOReturnNotFound);
            assert_eq!(aks_query(&build_method_req(selector, &[0, 0], &[], size, 0)).ret, kIOReturnBadArgument);
            assert_eq!(aks_query(&build_method_req(selector, &[], &[], size, 1)).ret, kIOReturnBadArgument);
            let mut indirect = build_method_req(selector, &[0], &[], 0, 0);
            let end = indirect.len();
            indirect[end - 8..].copy_from_slice(&8192_u64.to_le_bytes());
            assert_eq!(aks_query(&indirect).ret, kIOReturnBadArgument);
        }

        // A reference key operation (43) must fail: there is no SEP to hold the key.
        let denied = aks_query(&build_method_req(kAksRefKeyOperation, &[], &[0x31, 0], 64, 0));
        assert_eq!(denied.ret, kIOReturnUnsupported);
        assert!(denied.payload.is_empty());

        // AppleKeyStore wrap (10) & unwrap (11)
        let key = b"0123456789abcdef";
        let body = build_method_req(10, &[0, 4], key, 64, 1);
        let rq = Request {
            id: 2865,
            kobj_data: aks_conn,
            data: body.as_ptr(),
            data_size: body.len() as u32,
            ..Default::default()
        };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq, &mut out));
        assert_eq!(out.ret, 0);
        let wrapped_len = u32::from_ne_bytes(out.payload[0..4].try_into().unwrap()) as usize;
        assert_eq!(wrapped_len, 8 + key.len());
        let wrapped = out.payload[4..4 + wrapped_len].to_vec();

        // Unwrap with matching class succeeds
        let body2 = build_method_req(11, &[0, 4], &wrapped, 64, 0);
        let rq2 = Request {
            id: 2865,
            kobj_data: aks_conn,
            data: body2.as_ptr(),
            data_size: body2.len() as u32,
            ..Default::default()
        };
        let mut out2 = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq2, &mut out2));
        assert_eq!(out2.ret, 0);
        let unwrapped_len = u32::from_ne_bytes(out2.payload[0..4].try_into().unwrap()) as usize;
        assert_eq!(&out2.payload[4..4 + unwrapped_len], key);

        // Unwrap with wrong class fails
        let body3 = build_method_req(11, &[0, 5], &wrapped, 64, 0);
        let rq3 = Request {
            id: 2865,
            kobj_data: aks_conn,
            data: body3.as_ptr(),
            data_size: body3.len() as u32,
            ..Default::default()
        };
        let mut out3 = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq3, &mut out3));
        assert_eq!(out3.ret, kIOReturnBadArgument);

        // AppleSMC selector 2 (kGetKeyFromIndex -> 0xb8, other -> 0x84)
        let smc_conn = conns().add(Connection::new(base + 1, 0)) as u64;
        let mut smc_in = vec![0u8; 0xa8];
        smc_in[0x2a] = 8; // kGetKeyFromIndex
        let smc_body = build_method_req(2, &[], &smc_in, 0xa8, 0);
        let rq4 = Request {
            id: 2865,
            kobj_data: smc_conn,
            data: smc_body.as_ptr(),
            data_size: smc_body.len() as u32,
            ..Default::default()
        };
        let mut out4 = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq4, &mut out4));
        assert_eq!(out4.ret, 0);
        assert_eq!(out4.payload[4 + 0x28], 0xb8);
    }

    #[test]
    fn ios_display_refresh_dict_matches_120hz_fixed() {
        let d = make_ios_refresh_dict(120);
        assert_eq!(d.t, T::kDict);
        assert_eq!(d.get(b"displayMinRefreshInterval").map(|v| (v.num, v.bits)), Some(((1u64 << 32) / 120, 64)));
        assert_eq!(d.get(b"displayMinRefreshIntervalMachTime").map(|v| (v.num, v.bits)), Some((200_000, 64)));
        assert_eq!(d.get(b"displayMaxRefreshInterval").map(|v| (v.num, v.bits)), Some(((1u64 << 32) / 120, 64)));
        assert_eq!(d.get(b"displayMaxRefreshIntervalMachTime").map(|v| (v.num, v.bits)), Some((200_000, 64)));
        assert_eq!(d.get(b"displayRefreshStep").map(|v| (v.num, v.bits)), Some(((1u64 << 32) / 240, 64)));
        assert_eq!(d.get(b"displayRefreshStepMachTime").map(|v| (v.num, v.bits)), Some((100_000, 64)));
        // 60 Hz keeps 1:1 step quantum.
        let d60 = make_ios_refresh_dict(60);
        assert_eq!(d60.get(b"displayRefreshStepMachTime").map(|v| (v.num, v.bits)), Some((400_000, 64)));
    }

    #[test]
    fn refresh_period_ns_computes_120hz_and_60hz_cleanly() {
        assert_eq!(refresh_period_ns(120), 8_333_333);
        assert_eq!(refresh_period_ns(60), 16_666_666);
        assert_eq!(refresh_period_ns(0), 0);
        assert_eq!(refresh_period_ns(-1), 0);
    }

    fn unfenced_frame() -> Swap {
        let surface = SwapSurface { id: 0, base: 0, transfer: 0, layout: Default::default() };
        Swap { surface: Some(surface), ..Default::default() }
    }

    #[test]
    fn pacing_requires_an_unfenced_frame_and_stops_at_blank() {
        let mut s = Swaps::default();
        s.g_swaps.push_back(unfenced_frame());
        assert!(!s.waiting_for_worker());
        s.pace = true;
        assert!(s.waiting_for_worker());
        s.g_swaps[0].waits.push(SwapEvent::default());
        assert!(!s.waiting_for_worker());
        s.g_swaps[0].waits.clear();
        s.g_swaps[0].signals.push(SwapEvent::default());
        assert!(!s.waiting_for_worker());
        s.g_swaps[0].signals.clear();
        s.g_swaps[0].unresolved_signals = 1;
        assert!(!s.waiting_for_worker());
        enqueue_blank_swap(&mut s.g_swaps);
        assert!(!s.waiting_for_worker());
        s.g_swaps.clear();
        assert!(!s.waiting_for_worker());
    }

    #[test]
    fn unfenced_backlog_extends_only_the_emergency_wait_until_dequeue() {
        let mut s = Swaps { pace: true, ..Default::default() };
        s.g_swaps.push_back(unfenced_frame());
        assert_eq!(s.producer_wait(120).as_nanos(), 16_666_666);
        s.g_swaps.push_back(unfenced_frame());
        assert!(s.waiting_for_worker());
        assert_eq!(s.producer_wait(120).as_millis(), 250);
        s.g_swaps[1].signals.push(SwapEvent::default());
        assert!(!s.waiting_for_worker());
        s.g_swaps.pop_front();
        assert_eq!(s.producer_wait(120).as_nanos(), 16_666_666);
    }

    #[test]
    fn swap_pacing_follows_present_cost_and_recovers_on_the_next_fast_frame() {
        let mut s = Swaps { pace: true, ..Default::default() };
        s.g_swaps.push_back(unfenced_frame());
        s.last_present_ns = 23_000_000;
        assert_eq!(s.producer_wait(120).as_millis(), 100);
        assert_eq!(s.producer_wait(60).as_nanos(), 33_333_332);
        s.last_present_ns = 58_000_000;
        assert_eq!(s.producer_wait(120).as_millis(), 174);
        s.last_present_ns = 111_000_000;
        assert_eq!(s.producer_wait(120).as_millis(), 250);
        s.last_present_ns = 3_000_000;
        assert_eq!(s.producer_wait(120).as_nanos(), 16_666_666);
        s.last_present_ns = u64::MAX;
        assert_eq!(s.producer_wait(120).as_millis(), 250);
        s.g_swaps.front_mut().unwrap().waits.push(SwapEvent::default());
        assert!(!s.waiting_for_worker());
    }

    #[test]
    fn swap_begin_timeout_leaves_pending_frame_for_worker() {
        let state = Mutex::new(Swaps { pace: true, g_swaps: VecDeque::from([unfenced_frame()]), ..Default::default() });
        let taken = Condvar::new();
        // The brightness socket tests can turn the shared panel off in parallel.
        pace_swap_begin(state.lock().unwrap(), &taken, 0, || true);
        pace_swap_begin(state.lock().unwrap(), &taken, 120, || false);
        assert_eq!(state.lock().unwrap().note.paced, 0);
        pace_swap_begin(state.lock().unwrap(), &taken, 120, || true);
        let s = state.lock().unwrap();
        assert_eq!((s.note.paced, s.note.timeouts, s.producers), (1, 1, 0));
        assert_eq!(s.g_swaps.len(), 1);
    }

    #[test]
    fn swap_begin_resumes_at_dequeue_before_present() {
        let state = Mutex::new(Swaps { pace: true, g_swaps: VecDeque::from([unfenced_frame()]), ..Default::default() });
        let taken = Condvar::new();
        std::thread::scope(|scope| {
            let hold = state.lock().unwrap();
            scope.spawn(|| {
                let mut s = state.lock().unwrap();
                assert_eq!(s.producers, 1);
                s.g_swaps.pop_front();
                taken.notify_all();
            });
            pace_swap_begin(hold, &taken, 1, || true);
        });
        let s = state.lock().unwrap();
        assert_eq!((s.note.paced, s.note.timeouts, s.producers), (1, 0, 0));
    }

    #[test]
    fn swap_begin_rechecks_panel_power_after_waking() {
        let state = Mutex::new(Swaps { pace: true, g_swaps: VecDeque::from([unfenced_frame()]), ..Default::default() });
        let taken = Condvar::new();
        let powered = AtomicBool::new(true);
        std::thread::scope(|scope| {
            let hold = state.lock().unwrap();
            scope.spawn(|| {
                let s = state.lock().unwrap();
                assert_eq!(s.producers, 1);
                powered.store(false, Ordering::Release);
                taken.notify_all();
            });
            pace_swap_begin(hold, &taken, 1, || powered.load(Ordering::Acquire));
        });
        let s = state.lock().unwrap();
        assert_eq!((s.note.paced, s.note.timeouts, s.producers), (1, 0, 0));
        assert_eq!(s.g_swaps.len(), 1);
    }

    /// iDroid #3422: the host gives the last event to the GPU with the present; any before it are waited for here.
    #[test]
    fn a_swaps_last_wait_goes_with_its_present() {
        let mut swap = Swap {
            waits: vec![SwapEvent { name: 10, value: 1 }, SwapEvent { name: 11, value: 2 }],
            surface: Some(SwapSurface { id: 0, layout: iosurface::Props::default(), transfer: 0, base: 0 }),
            ..Default::default()
        };
        assert_eq!(swap.waits_here(false), 2);
        assert!(swap.render.is_none());
        assert_eq!(swap.waits_here(true), 1);
        assert_eq!(swap.render.map(|e| (e.name, e.value)), Some((11, 2)));
        // A surface the host is not shown, and a swap with none, wait here for all.
        swap.surface.as_mut().unwrap().layout.offset = 16;
        assert_eq!(swap.waits_here(true), 2);
        swap.surface = None;
        assert_eq!(swap.waits_here(true), 2);
        swap.waits.clear();
        assert_eq!(swap.waits_here(true), 0);
    }

    #[test]
    fn pop_coalesced_swap_skips_stale_frames_and_respects_blank_barrier() {
        let mut q = VecDeque::new();
        q.push_back(Swap { id: 1, signals: vec![SwapEvent { name: 10, value: 1 }], ..Default::default() });
        q.push_back(Swap { id: 2, signals: vec![SwapEvent { name: 11, value: 2 }], ..Default::default() });
        q.push_back(Swap { id: 3, signals: vec![SwapEvent { name: 12, value: 3 }], ..Default::default() });
        q.push_back(Swap { id: 0, blank: true, ..Default::default() });
        q.push_back(Swap { id: 4, signals: vec![SwapEvent { name: 13, value: 4 }], ..Default::default() });

        let mut superseded = Vec::new();
        let latest = pop_coalesced_swap(&mut q, &mut superseded).unwrap();
        assert_eq!(latest.id, 3);
        assert!(!latest.blank);
        assert_eq!(latest.signals.len(), 1);
        assert_eq!(latest.signals[0].name, 12);
        assert_eq!(superseded.len(), 2);
        let retired: Vec<_> = superseded.drain(..).flat_map(|s| s.signals).map(|e| (e.name, e.value)).collect();
        assert_eq!(retired, [(10, 1), (11, 2)]);

        let blank = pop_coalesced_swap(&mut q, &mut superseded).unwrap();
        assert!(blank.blank);
        assert!(superseded.is_empty());

        let after_unlock = pop_coalesced_swap(&mut q, &mut superseded).unwrap();
        assert_eq!(after_unlock.id, 4);
        assert!(superseded.is_empty());
        assert!(q.is_empty());
    }

    #[test]
    fn coalescing_counts_frames_even_without_retire_events() {
        let mut q = VecDeque::from([Swap::default(), Swap::default(), Swap { id: 3, ..Default::default() }]);
        let mut retired = Vec::new();
        assert_eq!(pop_coalesced_swap(&mut q, &mut retired).unwrap().id, 3);
        assert_eq!(retired.len(), 2);
        assert!(q.is_empty());
    }

    #[test]
    fn enqueue_blank_swap_drops_queued_frames_and_preserves_signals() {
        let mut q = VecDeque::new();
        q.push_back(Swap { id: 10, signals: vec![SwapEvent { name: 21, value: 5 }], ..Default::default() });
        q.push_back(Swap { id: 11, signals: vec![SwapEvent { name: 22, value: 6 }], ..Default::default() });
        enqueue_blank_swap(&mut q);
        assert_eq!(q.len(), 1);
        let blank = q.pop_front().unwrap();
        assert!(blank.blank);
        assert_eq!(blank.signals.len(), 2);
        assert_eq!((blank.signals[0].name, blank.signals[0].value), (21, 5));
        assert_eq!((blank.signals[1].name, blank.signals[1].value), (22, 6));
    }

    fn iomfb_method_body(selector: u32, scalars: &[u64], scalar_out: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&selector.to_le_bytes());
        b.extend_from_slice(&(scalars.len() as u32).to_le_bytes());
        for s in scalars {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b.extend_from_slice(&0u32.to_le_bytes()); // inband len
        b.extend_from_slice(&0u64.to_le_bytes()); // ool_in
        b.extend_from_slice(&0u64.to_le_bytes()); // ool_in_size
        b.extend_from_slice(&0u32.to_le_bytes()); // inband_out
        b.extend_from_slice(&scalar_out.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes()); // ool_addr
        b.extend_from_slice(&0u64.to_le_bytes()); // ool_out
        b
    }

    fn vsync_client_of(conn: usize) -> Option<VsyncClient> {
        vsync_lock().clients.iter().find(|c| c.conn == conn).copied()
    }

    #[test]
    fn iomfb_aod_keeps_the_clock_surface_and_only_blanks_on_real_off() {
        use brightness::{DISPLAY_POWER_AOD, DISPLAY_POWER_OFF, DISPLAY_POWER_ON};
        // The display connection, panel power and pending swap queue are process-wide.
        const CHILD: &str = "IKERNEL_TEST_AOD_SWAPS";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap(), "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success() && stderr.contains("checked AOD swaps"), "{stderr}");
            return;
        }
        // Also exercise the initial, process-local fallback before shared memory is installed.
        assert!(panel_is_on());
        shm::init();
        brightness::init();
        brightness::set_socket(c"/nonexistent/oneios-aod-test.sock");
        hostlink::init();
        let mut expect_power = hostlink::test_power_receiver(120);
        expect_power(true, 120);
        REGISTRY_READY.store(true, Ordering::Release);
        let idx = g_nodes().len() as c_int;
        let mut disp = Node::default();
        disp.name = b"disp0".to_vec();
        disp.cls = b"IOMobileFramebufferShim".to_vec();
        disp.chain = chain(&[b"IOMobileFramebufferShim", b"IOService"]);
        building_nodes().push(disp);
        let conn = conns().add(Connection::new(idx, 0));
        let method = |selector, args: &[u64], scalar_out| {
            let body = iomfb_method_body(selector, args, scalar_out);
            let rq = Request {
                id: 2865,
                kobj_data: conn as u64,
                data: body.as_ptr(),
                data_size: body.len() as u32,
                ..Default::default()
            };
            let mut out = ReplySpec::default();
            assert!(serve(Kobj::kIoConnect, &rq, &mut out));
            assert_eq!(out.ret, 0);
            out.payload
        };
        let power = |mode| {
            method(12, &[mode], 0);
        };
        let aot = |enabled| {
            assert!(brightness::on_set_properties_dict(&[(b"AOTEnable".to_vec(), brightness::PropVal::Bool(enabled))]));
        };
        let check = |mode, lit: u64, hz, hint_ns| {
            assert_eq!(brightness::display_power_mode(), mode);
            assert_eq!(&method(25, &[], 1)[8..16], &lit.to_ne_bytes());
            assert_eq!(vsync_hz(mode, 120), hz);
            assert_eq!(frame_hint_period_ns(mode, 120), hint_ns);
            let swaps = swaps_lock();
            assert_eq!(swaps.g_swaps.len(), 1);
            assert_eq!(swaps.g_swaps[0].blank, lit == 0);
        };
        {
            let mut swaps = swaps_lock();
            swaps.g_swaps_pid = getpid();
            swaps.g_swaps.push_back(unfenced_frame());
        }
        check(DISPLAY_POWER_ON, 1, 120, 8_333_333);
        aot(true);
        expect_power(true, 1);
        power(0);
        power(0);
        check(DISPLAY_POWER_AOD, 1, 1, 0);
        power(1); // still in AOT until the service clears it
        check(DISPLAY_POWER_AOD, 1, 1, 0);
        aot(false);
        check(DISPLAY_POWER_ON, 1, 120, 8_333_333);
        expect_power(true, 120);
        aot(true);
        expect_power(true, 1);
        power(0);
        aot(false); // suspend alone must not flash a full-brightness frame
        check(DISPLAY_POWER_AOD, 1, 1, 0);
        power(0); // explicit Off after disarming AOT
        check(DISPLAY_POWER_OFF, 0, 0, 0);
        expect_power(false, 120);
        eprintln!("checked AOD swaps");
    }

    #[test]
    fn iomfb_selector_72_vsync_register_unregister_and_relbuf_unsupported() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        REGISTRY_READY.store(true, Ordering::Release);
        let idx = g_nodes().len() as c_int;
        let mut disp = Node::default();
        disp.name = b"disp0".to_vec();
        disp.cls = b"IOMobileFramebufferShim".to_vec();
        disp.chain = chain(&[b"IOMobileFramebufferShim", b"IOService"]);
        building_nodes().push(disp);
        let conn = conns().add(Connection::new(idx, 0));
        let display = conns().get(conn).unwrap();
        let call = |scalars: &[u64]| {
            let b = iomfb_method_body(72, scalars, 0);
            let rq = Request {
                id: 2865,
                kobj_data: conn as u64,
                data: b.as_ptr(),
                data_size: b.len() as u32,
                ..Default::default()
            };
            let mut out = ReplySpec::default();
            assert!(serve(Kobj::kIoConnect, &rq, &mut out));
            out.ret
        };

        // Frame info needs its own notification port. The type 5 port must never receive it.
        assert_eq!(call(&[0x1000, 0x2000, 3, 0]), kIOReturnBadArgument);
        display.state().notify[3] = 0x1703;
        assert_eq!(call(&[0x1000, 0x2000, 3, 0]), 0);
        let pending = Arc::downgrade(display.state().frame_info.as_ref().unwrap());
        assert_eq!(pending.upgrade().unwrap().port, 0x1703);

        // Type 7 (RelbufInfo) stays unsupported, as hosted oneios-display-relbuf=0.
        assert_eq!(call(&[0x1000, 0x2000, 7]), kIOReturnUnsupported);
        assert_eq!(vsync_client_of(conn), None);

        // IOConnectSetNotificationPort(connect, 5, port): 2818 (type, port, reference).
        let mut np = Vec::new();
        np.extend_from_slice(&5u32.to_le_bytes());
        np.extend_from_slice(&0u32.to_le_bytes());
        let mut ports = [0u32; 8];
        ports[0] = 0x1303;
        let rq = Request {
            id: 2818,
            kobj_data: conn as u64,
            data: np.as_ptr(),
            data_size: np.len() as u32,
            nports: 1,
            ports,
            ..Default::default()
        };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq, &mut out));
        assert_eq!(display.state().notify[5], 0x1303);

        // Type 5 {callback, refcon, 5}: registered on that port with setAsyncReference64's words.
        assert_eq!(call(&[0xabc0, 0x77, 5]), 0);
        let c = vsync_client_of(conn).expect("vsync client");
        assert_eq!(c.port, 0x1303);
        assert_eq!(&c.ref_[..3], &[0x1303 | kIOUCAsync64Flag, 0xabc0, 0x77]);

        // A new port for type 5 follows into the client.
        ports[0] = 0x1407;
        let rq = Request { ports, ..rq };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq, &mut out));
        assert_eq!(vsync_client_of(conn).map(|c| (c.port, c.ref_[0])), Some((0x1407, 0x1407 | kIOUCAsync64Flag)));

        // Callback 0 removes it.
        assert_eq!(call(&[0, 0, 5]), 0);
        assert_eq!(vsync_client_of(conn), None);

        // Registered again, then the connection closes (service_close 2816).
        assert_eq!(call(&[0xabc0, 0x77, 5]), 0);
        assert!(vsync_client_of(conn).is_some());
        let rq = Request { id: 2816, kobj_data: conn as u64, ..Default::default() };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq, &mut out));
        assert!(pending.upgrade().is_none());
        assert_eq!(vsync_client_of(conn), None);
    }

    #[test]
    fn iomfb_notification_request_forms_and_env_switch() {
        let none = [0u64; 8];
        assert_eq!(iomfb_notification_request(&[0x10, 0x20, 5], false, &none), Some((0x10, 0x20)));
        assert_eq!(iomfb_notification_request(&[0, 0, 5], false, &none), Some((0, 0)));
        assert_eq!(iomfb_notification_request(&[0x10, 0x20, 7], false, &none), None);
        assert_eq!(iomfb_notification_request(&[0x10, 0x20, 7], true, &none), None);
        // The short async form ({type, enable}, callback in the reference).
        let mut r = [0u64; 8];
        r[1] = 0xcafe;
        r[2] = 9;
        assert_eq!(iomfb_notification_request(&[5, 1], true, &r), Some((0xcafe, 9)));
        assert_eq!(iomfb_notification_request(&[5, 0], true, &r), Some((0, 0)));
        assert_eq!(iomfb_notification_request(&[5], false, &r), None);
        assert_eq!(iomfb_notification_request(&[7, 1], true, &r), None);
        // IKERNEL_VSYNC / IKERNEL_SWAP_RELEASE: off only at exactly "0".
        assert!(env_switch_on(None));
        assert!(env_switch_on(Some(std::ffi::OsStr::new("1"))));
        assert!(env_switch_on(Some(std::ffi::OsStr::new(""))));
        assert!(!env_switch_on(Some(std::ffi::OsStr::new("0"))));
    }

    #[test]
    fn frame_info_subscription_follows_the_display_connection() {
        let mut c = ConnectionState::default();
        let mut output = [0; 2];
        let mut bytes = [0; 64];
        assert_eq!(frame_info_method(&mut c, 74, &[0], &mut output, &mut bytes), 0);
        assert_eq!(output, [1, 0]);
        assert_eq!(&bytes[..18], b"Presentation_time\0");
        assert_eq!(frame_info_method(&mut c, 74, &[1], &mut output, &mut bytes), kIOReturnBadArgument);
        c.notify[3] = 0x1503;
        let mut call = |selector, input: &[u64]| frame_info_method(&mut c, selector, input, &mut [], &mut []);
        assert_eq!(call(72, &[0xabc0, 0x77, 3, 0]), 0);
        assert_eq!(call(73, &[3, 1]), 0);
        let client = c.frame_info.as_ref().unwrap();
        assert!(client.enabled.load(Ordering::Relaxed));
        let pending = Arc::downgrade(client);
        let m = async_message(client.port, kMachMsgTypeMakeSend, &client.reference, &[1, 9, 0x1_2345_6789]);
        assert_eq!(u32::from_ne_bytes(m[4..8].try_into().unwrap()), 124);
        assert_eq!(u32::from_ne_bytes(m[24..28].try_into().unwrap()), 28);
        assert_eq!(u64::from_ne_bytes(m[116..124].try_into().unwrap()), 0x1_2345_6789);
        assert_eq!(frame_info_method(&mut c, 73, &[3, 0], &mut [], &mut []), 0);
        assert!(!pending.upgrade().unwrap().enabled.load(Ordering::Relaxed));
        assert_eq!(frame_info_method(&mut c, 72, &[0, 0, 3, 0], &mut [], &mut []), 0);
        assert!(pending.upgrade().is_none());
    }

    #[test]
    fn vsync_message_is_send_async_result64_with_count_time_interval() {
        let args = vsync_args(0x1_0000_0002, 0xaabb_ccdd_1122_3344, 200_000);
        assert_eq!(args, [2, 1, 0x1122_3344, 0xaabb_ccdd, 200_000, 0]);
        let r = vsync_ref(0x1303, 0xabc0, 0x77);
        let m = async_message(0x1303, kMachMsgTypeMakeSend, &r, &args);
        let w = |o: usize| u32::from_ne_bytes(m[o..o + 4].try_into().unwrap());
        let q = |o: usize| u64::from_ne_bytes(m[o..o + 8].try_into().unwrap());
        assert_eq!(m.len(), 148);
        assert_eq!(w(0), kMachMsgTypeMakeSend);
        assert_eq!(w(4), 148); // msgh_size
        assert_eq!(w(8), 0x1303); // remote
        assert_eq!(w(20), 57); // kOSAsyncCompleteMessageID
        assert_eq!(w(24), 4 + 6 * 8); // notifyHdr.size
        assert_eq!(w(28), 150); // kIOAsyncCompletionNotificationType
        assert_eq!((q(32), q(40), q(48)), (0x1303 | 1, 0xabc0, 0x77)); // reference[0..3]
        assert_eq!(w(96), 0); // result
        for (i, a) in args.iter().enumerate() {
            assert_eq!(q(100 + 8 * i), *a);
        }
    }

    #[test]
    fn vsync_beats_stay_on_the_120hz_grid() {
        let period = refresh_period_ns(120);
        assert_eq!(period, 8_333_333);
        assert_eq!(commpage::kFrequency / 120, 200_000); // the interval in mach ticks
                                                         // On time: one period later each, no drift over 1200 beats.
        let start = 1_000_000_000u64;
        let mut due = start;
        for _ in 0..1200 {
            let (next, late) = vsync_next_beat(due, due + 50_000, period);
            assert!(!late);
            assert_eq!(next, due + period);
            due = next;
        }
        assert_eq!(due, start + 1200 * period);
        // Late by more than half a period: counted late, next beat still on the grid.
        let (next, late) = vsync_next_beat(start, start + period / 2 + 1, period);
        assert!(late);
        assert_eq!(next, start + period);
        // Two and a half beats missed: the missed ones are skipped, the grid kept.
        let (next, late) = vsync_next_beat(start, start + 2 * period + period / 2, period);
        assert!(late);
        assert_eq!(next, start + 3 * period);
        assert_eq!((next - start) % period, 0);
    }

    #[test]
    fn swap_release_port_resolution() {
        // A GPU shared event's port resolves to its host name, for waits and signals alike.
        let gpu = gpu::kEventPortTag | 77;
        assert_eq!(classify_swap_port(0x103, Kobj::kIoConnect, gpu, true, true), 77);
        assert_eq!(classify_swap_port(0x103, Kobj::kIoConnect, gpu, false, false), 77);
        // A semaphore releases the surface (signal side only, and not with IKERNEL_SWAP_RELEASE=0).
        assert_eq!(classify_swap_port(0x207, Kobj::kSemaphore, 0, true, true), kSwapSemaphoreTag | 0x207);
        assert_eq!(classify_swap_port(0x207, Kobj::kSemaphore, 0, true, false), 0);
        assert_eq!(classify_swap_port(0x207, Kobj::kSemaphore, 0, false, true), 0);
        // A plain connection (no event tag) or a non-kobject port stays unresolved.
        assert_eq!(classify_swap_port(0x30b, Kobj::kIoConnect, 3, true, true), 0);
        assert_eq!(classify_swap_port(0x30b, Kobj::kNone, 0, true, true), 0);

        // Through Swap::read, as SwapEnd does: the record's signal port at 0x2bc, value at 0x78.
        let mut record = [0u8; 0x6e0];
        record[0x2bc..0x2c0].copy_from_slice(&0x207u32.to_le_bytes());
        record[0x78..0x80].copy_from_slice(&31u64.to_le_bytes());
        let (swap, _) =
            Swap::read(&record, |port, signal, _| classify_swap_port(port, Kobj::kSemaphore, 0, signal, true));
        assert_eq!(swap.unresolved_signals, 0);
        assert_eq!(swap.signals.len(), 1);
        assert_eq!((swap.signals[0].name, swap.signals[0].value), (kSwapSemaphoreTag | 0x207, 31));
        let (old, _) =
            Swap::read(&record, |port, signal, _| classify_swap_port(port, Kobj::kSemaphore, 0, signal, false));
        assert_eq!(old.unresolved_signals, 1);
        assert!(old.signals.is_empty());
        let (gpu_swap, _) =
            Swap::read(&record, |port, signal, _| classify_swap_port(port, Kobj::kIoConnect, gpu, signal, true));
        assert_eq!((gpu_swap.signals[0].name, gpu_swap.signals[0].value), (77, 31));
    }

    #[test]
    fn prunes_unbacked_ext_display_subsystem_keeping_backed_disp0() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let saved_nodes = reg().g_nodes.clone();
        let saved_dt_root = reg().g_dt_root;
        let saved_loaded = REGISTRY_READY.load(Ordering::Relaxed);

        building_registry().g_nodes.clear();
        building_registry().g_dt_root = 0;
        REGISTRY_READY.store(true, Ordering::Release);

        let mut dt_root = Node::default();
        dt_root.name = b"device-tree".to_vec();
        dt_root.planes = 2;
        dt_root.parent = -1;
        dt_root.children = vec![1];

        let mut arm_io = Node::default();
        arm_io.name = b"arm-io".to_vec();
        arm_io.planes = 2;
        arm_io.parent = 0;
        arm_io.children = vec![2, 4, 6];

        let mut disp0 = Node::default();
        disp0.name = b"disp0".to_vec();
        disp0.planes = 2;
        disp0.parent = 1;
        disp0.props.t = T::kDict;
        set_prop(&mut disp0.props, b"device_type", vbytes(b"display-subsystem\0"));
        disp0.children = vec![3];

        let mut shim = Node::default();
        shim.name = b"disp0".to_vec();
        shim.cls = b"IOMobileFramebufferShim".to_vec();
        shim.chain = chain(&[b"IOMobileFramebufferShim", b"IOMobileFramebuffer", b"IOService"]);
        shim.planes = 1;
        shim.parent = 2;

        let mut dispext0 = Node::default();
        dispext0.name = b"dispext0".to_vec();
        dispext0.planes = 2;
        dispext0.parent = 1;
        dispext0.props.t = T::kDict;
        set_prop(&mut dispext0.props, b"device_type", vbytes(b"ext-display-subsystem\0"));
        dispext0.children = vec![5];

        let mut dcpext = Node::default();
        dcpext.name = b"dcpext0-expert".to_vec();
        dcpext.planes = 2;
        dcpext.parent = 4;

        let mut crossbar = Node::default();
        crossbar.name = b"display-crossbar".to_vec();
        crossbar.planes = 2;
        crossbar.parent = 1;
        crossbar.props.t = T::kDict;
        set_prop(&mut crossbar.props, b"device_type", vbytes(b"AAPL,display-crossbar\0"));

        building_registry().g_nodes = vec![dt_root, arm_io, disp0, shim, dispext0, dcpext, crossbar];

        prune_unbacked_display_subsystems();

        let dt_children = children_in(1, 2);
        assert_eq!(dt_children, vec![2, 6], "only backed disp0 and non-subsystem crossbar remain");
        assert_eq!(from_path(b"IODeviceTree:/arm-io/disp0"), 2);
        assert_eq!(from_path(b"IODeviceTree:/arm-io/dispext0"), -1);
        assert_eq!(from_path(b"IODeviceTree:/arm-io/display-crossbar"), 6);
        assert_eq!(reg().g_nodes[4].planes, 0);
        assert_eq!(reg().g_nodes[5].planes, 0);

        building_registry().g_nodes = saved_nodes;
        building_registry().g_dt_root = saved_dt_root;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn aod_runtime_update_restores_missing_product_and_power_defaults_only_on_supported_phones() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let saved_root = reg().g_dt_root;
        let node = |name: &[u8], parent, children| Node {
            name: name.to_vec(),
            planes: 2,
            parent,
            children,
            ..Default::default()
        };
        let tree = vec![
            node(b"device-tree", -1, vec![1, 3]),
            node(b"product", 0, vec![2]),
            node(b"iopm", 1, vec![]),
            node(b"iopm", 0, vec![]),
        ];
        let saved_nodes = std::mem::replace(&mut building_registry().g_nodes, tree);
        building_registry().g_dt_root = 0;
        sanitize_display_services(b"iPad13,1");
        assert!(g_nodes()[1].props.dict.is_empty());
        assert!(g_nodes()[2].props.dict.is_empty());

        set_prop(&mut building_nodes()[1].props, b"supports-burnin-mitigation", vbytes(&0u32.to_le_bytes()));
        sanitize_display_services(b"iPhone18,2");
        let check = |i: usize, key: &[u8], expected: u32| {
            let val = g_nodes()[i].props.get(key).unwrap();
            assert!(val.t == T::kData);
            assert_eq!(val.s, expected.to_le_bytes());
        };
        check(1, b"oled-display", 1);
        check(1, b"always-on-time", 1);
        check(1, b"supports-burnin-mitigation", 0);
        check(2, b"aot-mode", 13);
        check(2, b"aot-linger-time-ms", 0);
        set_prop(&mut building_nodes()[2].props, b"aot-mode", vbytes(&9u32.to_le_bytes()));
        del_prop(&mut building_nodes()[1].props, b"oled-display");
        sanitize_display_services(b"iPhone19,4");
        check(1, b"oled-display", 1);
        check(2, b"aot-mode", 9);
        assert!(g_nodes()[3].props.dict.is_empty());
        building_registry().g_nodes = saved_nodes;
        building_registry().g_dt_root = saved_root;
    }

    #[test]
    fn sanitize_display_services_strips_stale_primary_and_keeps_main_display_backed() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let saved_nodes = reg().g_nodes.clone();
        let saved_dt_root = reg().g_dt_root;
        let saved_loaded = REGISTRY_READY.load(Ordering::Relaxed);

        building_registry().g_nodes.clear();
        building_registry().g_dt_root = 0;
        REGISTRY_READY.store(true, Ordering::Release);

        let mut dt_root = Node::default();
        dt_root.name = b"device-tree".to_vec();
        dt_root.planes = 2;
        dt_root.parent = -1;
        dt_root.children = vec![1];

        let mut arm_io = Node::default();
        arm_io.name = b"arm-io".to_vec();
        arm_io.planes = 2;
        arm_io.parent = 0;
        arm_io.children = vec![2, 4];

        let mut disp0 = Node::default();
        disp0.name = b"disp0".to_vec();
        disp0.planes = 2;
        disp0.parent = 1;
        disp0.props.t = T::kDict;
        set_prop(&mut disp0.props, b"device_type", vbytes(b"display-subsystem\0"));
        disp0.children = vec![3];

        // Exact Boot #19 regression state: staged registry.bin had `primary = true` on IOMobileFramebufferShim.
        let mut shim = Node::default();
        shim.name = b"disp0".to_vec();
        shim.cls = b"IOMobileFramebufferShim".to_vec();
        shim.chain = chain(&[b"IOMobileFramebufferShim", b"IOMobileFramebuffer", b"IOService"]);
        shim.planes = 1;
        shim.parent = 2;
        shim.props.t = T::kDict;
        set_prop(&mut shim.props, b"IOMFBDisplayExternal", vflag(false));
        set_prop(&mut shim.props, b"primary", vflag(true));
        set_prop(&mut shim.props, b"SupportsAOTPowerSaving", vflag(true));

        let mut dispext0 = Node::default();
        dispext0.name = b"dispext0".to_vec();
        dispext0.planes = 2;
        dispext0.parent = 1;
        dispext0.props.t = T::kDict;
        set_prop(&mut dispext0.props, b"device_type", vbytes(b"ext-display-subsystem\0"));

        building_registry().g_nodes = vec![dt_root, arm_io, disp0, shim, dispext0];

        sanitize_display_services(b"iPhone18,2");
        prune_unbacked_display_subsystems();

        assert!(
            reg().g_nodes[3].props.get(b"primary").is_none(),
            "stale `primary` must be stripped so IOMobileFramebuffer does not classify disp0 as primary-1"
        );
        assert_eq!(reg().g_nodes[3].props.get(b"IOMFBDisplayExternal").map(|v| v.b), Some(false));
        assert_eq!(reg().g_nodes[3].props.get(b"SupportsAOTPowerSaving").map(|v| v.b), Some(true));
        assert_eq!(children_in(1, 2), vec![2], "dispext0 pruned while disp0 remains backed");
        let mut matching = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut matching, b"IOProviderClass", vstr(b"IOMobileFramebuffer"));
        assert_eq!(match_all(&matching), vec![3]);

        building_registry().g_nodes = saved_nodes;
        building_registry().g_dt_root = saved_dt_root;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn wifi_io80211_interface_matches_by_iointerfacename_and_serves_userclient_bind() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let saved_nodes = reg().g_nodes.clone();
        let saved_loaded = REGISTRY_READY.load(Ordering::Relaxed);

        building_registry().g_nodes.clear();
        REGISTRY_READY.store(true, Ordering::Release);

        let mut root = Node::default();
        root.name = b"Root".to_vec();
        root.cls = b"IORegistryEntry".to_vec();
        root.id = 1;
        root.planes = 1;
        root.parent = -1;
        root.children = vec![1, 2];

        let mut resources = Node::default();
        resources.name = b"IOResources".to_vec();
        resources.cls = b"IOResources".to_vec();
        resources.chain = chain(&[b"IOResources", b"IOService", b"IORegistryEntry", b"OSObject"]);
        resources.id = 2;
        resources.planes = 1;
        resources.parent = 0;

        let mut platform = Node::default();
        platform.name = b"AppleARMPE".to_vec();
        platform.cls = b"AppleARMPE".to_vec();
        platform.chain = chain(&[b"AppleARMPE", b"IOService", b"IORegistryEntry", b"OSObject"]);
        platform.id = 3;
        platform.planes = 1;
        platform.parent = 0;

        building_registry().g_nodes = vec![root, resources, platform];
        add_network_stack();

        // Exact 24B156 IO80211 __Apple80211FindService matching dictionary:
        // IOPropertyMatch { IOInterfaceName: "en0" }.
        let mut prop_match = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut prop_match, b"IOInterfaceName", vstr(b"en0"));
        let mut matching = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut matching, b"IOPropertyMatch", prop_match);
        let hits = match_all(&matching);
        assert_eq!(hits.len(), 1, "en0 must match IOPropertyMatch {{ IOInterfaceName: \"en0\" }}");

        let iface = &reg().g_nodes[hits[0] as usize];
        assert_eq!(iface.cls, b"IO80211Interface");
        assert_eq!(iface.props.get(b"IOInterfaceName").map(|v| v.s.as_slice()), Some(&b"en0"[..]));
        assert_eq!(iface.props.get(b"BSD Name").map(|v| v.s.as_slice()), Some(&b"en0"[..]));
        assert_eq!(iface.props.get(b"IOInterfaceSubType").map(|v| v.num), Some(3));
        assert_eq!(iface.props.get(b"IO80211InterfaceRole").map(|v| v.s.as_slice()), Some(&b"Infrastructure"[..]));
        assert_eq!(iface.props.get(b"NativeSandboxGrantProcess").map(|v| v.s.as_slice()), Some(&b"wifid,wifip2pd"[..]));
        assert!(accepting(b"IONetworkStack"));

        // Exact 24B156 _Apple80211BindToInterfaceWithService UserClient sequence: selectors 0, 1, 7.
        let mut req = vec![0u8; kIO80211UcInputLen];
        req[0..4].copy_from_slice(&0xc028_69c9u32.to_le_bytes()); // SIOCGA80211
        req[kIO80211UcReqOffset..kIO80211UcReqOffset + 3].copy_from_slice(b"en0");
        req[kIO80211UcReqOffset + 16..kIO80211UcReqOffset + 20]
            .copy_from_slice(&crate::wifi::IOC_DRIVER_VERSION.to_le_bytes());
        let ver = io80211_method(0, &req, 0x180).expect("selector 0 sanity check");
        assert!(ver.starts_with(b"oneios-ikernel-wifi 2\0"));
        assert_eq!(io80211_method(1, &[], 1), Ok(vec![0u8]), "selector 1 = 0 routes calls via BSD ioctls");
        assert_eq!(io80211_method(7, &[], 1), Ok(vec![0u8]));
        assert_eq!(io80211_method(99, &[], 1), Err(kIOReturnUnsupported));
        assert_eq!(io80211_method(0, &[0u8; 16], 0x180), Err(kIOReturnBadArgument));

        // Notification port type 9 (_ReqDCPResetNotifyFunc) fits inside kIOMFBNotifyTypes.
        assert!(kIOMFBNotifyTypes > 9);

        building_registry().g_nodes = saved_nodes;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn iomfb_set_matrix_decodes_s31_32_and_dispatches_to_hostlink() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        hostlink::init();
        hostlink::reset_color_matrix_for_test();

        let to_s31_32 = |v: f64| (v * 4_294_967_296.0).round() as i64;
        let expected: [f64; 9] = [1.0, 0.0, 0.0, 0.0, 0.85, -0.05, 0.0, 0.02, 0.625];
        let mut inband = Vec::with_capacity(72);
        for &c in &expected {
            inband.extend_from_slice(&to_s31_32(c).to_le_bytes());
        }
        let decoded = decode_iomfb_color_matrix(&[9], &inband).expect("valid 3x3 matrix");
        for (got, want) in decoded.iter().zip(expected.iter()) {
            assert!((f64::from(*got) - *want).abs() < 1e-6, "got {got}, want {want}");
        }
        assert!(decode_iomfb_color_matrix(&[8], &inband).is_none());
        assert!(decode_iomfb_color_matrix(&[9, 0], &inband).is_none());
        assert!(decode_iomfb_color_matrix(&[9], &inband[..71]).is_none());

        // Dispatch selector 55 through IOMobileFramebufferShim external method (id 2865).
        let saved_nodes = reg().g_nodes.clone();
        let saved_loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let node = g_nodes().len() as c_int;
        building_nodes().push(Node { cls: b"IOMobileFramebufferShim".to_vec(), ..Default::default() });
        let conn = conns().add(Connection::new(node, 0)) as u64;

        let mut body = Vec::new();
        body.extend_from_slice(&55u32.to_le_bytes()); // selector
        body.extend_from_slice(&1u32.to_le_bytes()); // scalar_cnt = 1
        body.extend_from_slice(&9u64.to_le_bytes()); // scalar[0] = 9
        body.extend_from_slice(&72u32.to_le_bytes()); // inband_cnt = 72
        body.extend_from_slice(&inband);
        body.extend_from_slice(&0u64.to_le_bytes()); // ool_in_addr
        body.extend_from_slice(&0u64.to_le_bytes()); // ool_in_size
        body.extend_from_slice(&0u32.to_le_bytes()); // scalar_out
        body.extend_from_slice(&0u32.to_le_bytes()); // inband_out
        body.extend_from_slice(&0u64.to_le_bytes()); // ool_out_addr
        body.extend_from_slice(&0u64.to_le_bytes()); // ool_out_size
        let rq = Request {
            id: 2865,
            kobj_data: conn,
            data: body.as_ptr(),
            data_size: body.len() as u32,
            ..Default::default()
        };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq, &mut out));
        assert_eq!(out.ret, 0);

        let (seq, mat) = hostlink::last_color_matrix_for_test();
        assert_eq!(seq, 1);
        for (got, want) in mat.iter().zip(expected.iter()) {
            assert!((f64::from(*got) - *want).abs() < 1e-6, "hostlink got {got}, want {want}");
        }

        hostlink::reset_color_matrix_for_test();
        building_registry().g_nodes = saved_nodes;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn ambient_light_event_layout_mccamy_and_24b156_offsets() {
        // D65 at 320 lux: x = 0.3127, y = 0.3290 -> X = 320 * x/y, Y = 320, Z = 320 * (1-x-y)/y.
        let (x_d65, y_d65) = (0.3127_f64, 0.3290_f64);
        let lux = 320.5_f64;
        let x = lux * x_d65 / y_d65;
        let y = lux;
        let z = lux * (1.0 - x_d65 - y_d65) / y_d65;
        let ev = build_ambient_light_event(123_456, 0x99, x, y, z);
        let bytes = as_bytes(&ev);
        assert_eq!(bytes.len(), 108);
        assert_eq!({ ev.h.timestamp }, 123_456);
        assert_eq!({ ev.h.sender }, 0x99);
        assert_eq!({ ev.h.options }, kHidOptAbsolute);
        assert_eq!({ ev.h.event_count }, 1);
        assert_eq!({ ev.e.size }, 80);
        assert_eq!({ ev.e.type_ }, 12);
        assert_eq!({ ev.e.options }, kHidOptAbsolute);
        assert_eq!({ ev.e.level }, 320);
        assert_eq!({ ev.e.channel }, [320, 0, 0, 0]);
        assert_eq!({ ev.e.color_space }, 1);

        // Verify exact byte offsets matching 24B156 IOKit (color_space@37, color@40, cct@64, lux@72).
        let data = &bytes[28..];
        assert_eq!(data[37], 1);
        assert_eq!(f64::from_le_bytes(data[40..48].try_into().unwrap()), x);
        assert_eq!(f64::from_le_bytes(data[48..56].try_into().unwrap()), y);
        assert_eq!(f64::from_le_bytes(data[56..64].try_into().unwrap()), z);
        let cct = f64::from_le_bytes(data[64..72].try_into().unwrap());
        let illum = f64::from_le_bytes(data[72..80].try_into().unwrap());
        assert!((cct - 6504.0).abs() < 25.0, "expected D65 McCamy CCT ~6504 K, got {cct}");
        assert_eq!(illum, lux);

        // Warm 2700 K (CIE x ~ 0.4599, y ~ 0.4106)
        let warm_cct = mccamy_cct(100.0 * 0.4599 / 0.4106, 100.0, 100.0 * (1.0 - 0.4599 - 0.4106) / 0.4106);
        assert!((warm_cct - 2700.0).abs() < 50.0, "expected ~2700 K, got {warm_cct}");

        // Degenerate / pitch dark / extreme lux clamping.
        assert_eq!(mccamy_cct(0.0, 0.0, 0.0), 0.0);
        assert_eq!(mccamy_cct(0.3, 0.1858, 0.5142), 0.0);
        let extreme = build_ambient_light_event(1, 2, 1.0, 2_500_000.0, 1.0);
        assert_eq!({ extreme.e.level }, 1_000_000);
        let dark = build_ambient_light_event(1, 2, 0.0, -5.0, 0.0);
        assert_eq!({ dark.e.level }, 0);
    }

    #[test]
    fn ambient_light_in_darkness_retains_daylight_chromaticity_and_zero_lux() {
        let ev = build_ambient_light_event(10, 20, 0.0, 0.0, 0.0);
        assert_eq!({ ev.e.level }, 0);
        assert_eq!({ ev.e.channel }, [0; 4]);
        assert_eq!({ ev.e.illuminance }, 0.0);
        assert_eq!({ ev.e.color_space }, 1);
        let [x, y, z] = ev.e.color;
        let total = x + y + z;
        assert!(y > 0.0 && y <= 0.001);
        assert!((x / total - 0.3127).abs() < 0.0001);
        assert!((y / total - 0.3290).abs() < 0.0001);
        assert!((ev.e.color_temperature - 6504.0).abs() < 25.0);

        // Real sub-lux colour still wins even when the integer level is zero.
        let warm = [0.00056, 0.0005, 0.000158];
        let ev = build_ambient_light_event(11, 20, warm[0], warm[1], warm[2]);
        assert_eq!({ ev.e.level }, 0);
        assert_eq!({ ev.e.illuminance }, warm[1]);
        assert_eq!({ ev.e.color }, warm);
        assert!((ev.e.color_temperature - 2700.0).abs() < 50.0);
    }

    #[test]
    fn ambient_light_service_properties_report_interval_and_xyz_delivery() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        hostlink::init();
        // SAFETY: serialized under REGISTRY_TEST_LOCK and shm::TEST_LOCK.
        let old_env = unsafe { g_environment.get().replace(shm::make::<EnvironmentReadings>(1)) };
        let saved_mask = g_environment_mask.swap(0, Ordering::AcqRel);
        let saved_loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);

        // 1. Existing fwprep v8 `als` node with ALSSensorType = 9 (mask == 0):
        //    must retain ALSSensorType=9 and gain ALSCurveInfo + Placement=0.
        let mut als = Node {
            name: b"als".to_vec(),
            cls: b"IOHIDEventDriver".to_vec(),
            chain: chain(&[b"IOHIDEventDriver", b"IOHIDEventService", b"IOService"]),
            planes: 1,
            parent: 0,
            id: 90,
            ..Default::default()
        };
        set_prop(&mut als.props, b"PrimaryUsagePage", make_num(u64::from(kUsagePageAppleVendor), 64));
        set_prop(&mut als.props, b"PrimaryUsage", make_num(u64::from(kUsageAmbientLight), 64));
        set_prop(&mut als.props, b"ALSSensorType", make_num(9, 64));
        let mut tree = Registry::empty();
        tree.g_nodes.push(Node { cls: b"IOResources".to_vec(), children: vec![1], id: 1, ..Default::default() });
        tree.g_nodes.push(als);
        let saved_reg = std::mem::replace(building_registry(), tree);

        add_environmental_sensors();
        assert_eq!(g_nodes().len(), 2);
        assert_eq!(g_nodes()[1].props.get(b"ALSSensorType").map(|v| v.num), Some(9));
        assert!(g_nodes()[1].props.get(b"ALSCurveInfo").is_some());
        assert_eq!(g_nodes()[1].props.get(b"Placement").map(|v| v.num), Some(0));

        // 2. ReportInterval maps to hostlink::kAmbientLight (6) and reads back via node_properties.
        let m = motion_sensor_of_node(1).expect("als maps to motion/ambient sensor table");
        assert_eq!(m.sensor, hostlink::kAmbientLight);
        assert!(!m.fast_path());
        assert_eq!(set_motion_interval(m, 100_000), 100_000);
        assert_eq!(hostlink::sensor_interval_of(hostlink::kAmbientLight), Some(100_000));
        let mut snap = Value::default();
        let live = node_properties(1, &mut snap);
        assert_eq!(live.get(b"ReportInterval").map(|v| v.num), Some(100_000));
        assert!(live.get(b"QueueSize").is_none(), "ALS does not use FastPath QueueSize");
        assert_eq!(set_motion_interval(m, 0), 0);

        // 3. Pre-v8 registry without `als` + IDROID_ENVIRONMENT_SENSORS bit 0 synthesizes ALS with ALSSensorType=9.
        building_registry().g_nodes = vec![Node { cls: b"IOResources".to_vec(), id: 1, ..Default::default() }];
        g_environment_mask.store(1, Ordering::Release);
        add_environmental_sensors();
        let als_node = hid_node_of(kUsagePageAppleVendor, kUsageAmbientLight);
        assert_eq!(als_node, 1);
        assert_eq!(g_nodes()[1].props.get(b"ALSSensorType").map(|v| v.num), Some(9));
        assert!(g_nodes()[1].props.get(b"ALSCurveInfo").is_some());
        assert_eq!(g_nodes()[1].props.get(b"Placement").map(|v| v.num), Some(0));

        // 4. Sensor 6 CIE XYZ sample updates shared memory and feeds a HID queue without duplicate on replay.
        let mut qbuf = vec![0u32; 256];
        qbuf[0] = ((qbuf.len() - 3) * 4) as u32; // IODataQueueMemory.queueSize
        let saved_hid_len = {
            let mut st = hid_lock();
            let n = st.hid.len();
            st.hid.push(HidService {
                node: als_node,
                usage_page: kUsagePageAppleVendor,
                usage: kUsageAmbientLight,
                queue: qbuf.as_mut_ptr(),
                notify_port: 0, // disable mach notify send in unit test; test direct deliver_environment_reading
                input_time: 0,
                environment_sequence: 0,
            });
            n
        };
        let input = hostlink::Input {
            kind: hostlink::input::kSensor,
            a: hostlink::kAmbientLight as u32,
            x: 190.1,
            y: 200.0,
            z: 217.8,
            time_ns: 987_654_321,
            ..Default::default()
        };
        input_from_host(&input);
        // Invalid/negative sample must be ignored (sequence stays 1).
        input_from_host(&hostlink::Input {
            kind: hostlink::input::kSensor,
            a: hostlink::kAmbientLight as u32,
            x: -1.0,
            y: 100.0,
            z: 100.0,
            ..Default::default()
        });
        // SAFETY: g_environment points to our test shm slot.
        let reading = unsafe { (**g_environment.get()).latest[0] };
        assert_eq!(reading.sequence, 1);
        assert_eq!(reading.xyz, [190.1, 200.0, 217.8]);
        assert_eq!(reading.timestamp, 987_654_321);

        // Keep the raw reading for auto-brightness and subscribers that attach in darkness.
        input_from_host(&hostlink::Input {
            kind: hostlink::input::kSensor,
            a: hostlink::kAmbientLight as u32,
            time_ns: 987_654_322,
            ..Default::default()
        });
        // SAFETY: the same isolated shared slot as above.
        let dark = unsafe { (**g_environment.get()).latest[0] };
        assert_eq!(dark.sequence, 2);
        assert_eq!(dark.xyz, [0.0; 3]);

        {
            let mut st = hid_lock();
            st.hid.truncate(saved_hid_len);
        }
        *building_registry() = saved_reg;
        g_environment_mask.store(saved_mask, Ordering::Release);
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
        // SAFETY: restore saved g_environment pointer.
        unsafe { g_environment.get().write(old_env) };
    }

    #[test]
    fn gpu_parent_exposes_pci_ids_without_leaking_to_siblings() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);

        let saved_loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let saved_reg = std::mem::replace(building_registry(), Registry::empty());
        // SAFETY: serialized under REGISTRY_TEST_LOCK and shm::TEST_LOCK.
        let old_iters = unsafe { g_iters.get().replace(ObjectList::new()) };
        let (saved_present, saved_ids) = gpu::set_present_and_pci_ids_for_test(true, Some((0x5143, 0x44050a31)));
        assert!(gpu::permits_background(1, 13));
        assert!(!gpu::permits_background(5, 13));
        assert!(!gpu::permits_background(1, 12));

        let mut root = Node {
            name: b"Root".to_vec(),
            cls: b"IORegistryEntry".to_vec(),
            id: 1,
            planes: 1,
            parent: -1,
            children: vec![1],
            ..Default::default()
        };
        root.chain = chain(&[b"IORegistryEntry", b"OSObject"]);
        let platform = Node {
            name: b"AppleARMPE".to_vec(),
            cls: b"AppleARMPE".to_vec(),
            chain: chain(&[b"AppleARMPE", b"IOService", b"IORegistryEntry", b"OSObject"]),
            id: 2,
            planes: 1,
            parent: 0,
            ..Default::default()
        };
        building_registry().g_nodes = vec![root.clone(), platform.clone()];
        add_virtual_services();

        let call = |kind, index, id, data: &[u8]| {
            let req = Request {
                id,
                kobj_data: index,
                data: data.as_ptr(),
                data_size: data.len() as u32,
                ..Default::default()
            };
            let mut out = ReplySpec::default();
            assert!(serve(kind, &req, &mut out));
            out
        };
        let index = |reply: ReplySpec, kind| {
            assert_eq!(reply.ret, 0);
            let mut data = 0;
            assert_eq!(ipc::kobject_of(reply.ports[0], Some(&mut data)), kind);
            assert_eq!(ipc::port_deallocate(reply.ports[0]), 0);
            data
        };
        let cstr = |s: &[u8]| {
            let mut body = ReplySpec::default();
            reply_cstr(&mut body, s);
            body.payload
        };

        // Match IOAcceleratorES and walk up to its parent in IOService.
        let iter = index(
            call(
                Kobj::kIoMain,
                0,
                2804,
                &cstr(b"<dict><key>IOProviderClass</key><string>IOAcceleratorES</string></dict>"),
            ),
            Kobj::kIoIterator,
        );
        let accel = index(call(Kobj::kIoIterator, iter, 2802, &[]), Kobj::kIoObject);
        let piter = index(call(Kobj::kIoObject, accel, 2814, &cstr(b"IOService")), Kobj::kIoIterator);
        let parent = index(call(Kobj::kIoIterator, piter, 2802, &[]), Kobj::kIoObject);

        let cls_reply = call(Kobj::kIoObject, parent, 2800, &[]);
        assert_eq!(cls_reply.ret, 0);
        assert_eq!(cls_reply.payload, cstr(b"AppleARMIODevice"));

        let ask_prop_bytes = |key: &[u8]| {
            let mut body = ReplySpec::default();
            reply_cstr(&mut body, key);
            body.u32(16);
            body.payload
        };
        let vendor_reply = call(Kobj::kIoObject, parent, 2812, &ask_prop_bytes(b"vendor-id"));
        assert_eq!(vendor_reply.ret, 0);
        assert!(vendor_reply.payload.len() >= 8);
        assert_eq!(u32::from_le_bytes(vendor_reply.payload[0..4].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(vendor_reply.payload[4..8].try_into().unwrap()), 0x5143);

        let device_reply = call(Kobj::kIoObject, parent, 2812, &ask_prop_bytes(b"device-id"));
        assert_eq!(device_reply.ret, 0);
        assert!(device_reply.payload.len() >= 8);
        assert_eq!(u32::from_le_bytes(device_reply.payload[0..4].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(device_reply.payload[4..8].try_into().unwrap()), 0x44050a31);

        // Upward recursive property lookup from RgfxAccelerator finds vendor-id and device-id on its parent.
        for (key, expected) in [(b"vendor-id".as_slice(), 0x5143u32), (b"device-id".as_slice(), 0x44050a31u32)] {
            let mut req = ReplySpec::default();
            reply_cstr(&mut req, b"IOService");
            reply_cstr(&mut req, key);
            req.u32(3); // kIORegistryIterateRecursively | kIORegistryIterateParents
            let mut buf = [0u8; 64];
            req.u64(buf.as_mut_ptr() as u64);
            req.u64(buf.len() as u64);
            let reply = call(Kobj::kIoObject, accel, 2889, &req.payload);
            assert_eq!(reply.ret, 0);
            let mut val = Value::default();
            assert!(BinParser::new(&buf).parse(&mut val));
            assert_eq!(val.t, T::kData);
            assert_eq!(val.s, expected.to_le_bytes());
        }

        // Sibling IOHIDResource does not expose vendor-id directly or via upward parent search.
        let hiter = index(
            call(
                Kobj::kIoMain,
                0,
                2804,
                &cstr(b"<dict><key>IOProviderClass</key><string>IOHIDResource</string></dict>"),
            ),
            Kobj::kIoIterator,
        );
        let hid = index(call(Kobj::kIoIterator, hiter, 2802, &[]), Kobj::kIoObject);
        assert_eq!(call(Kobj::kIoObject, hid, 2812, &ask_prop_bytes(b"vendor-id")).ret, kIOReturnNoResources);
        let mut search_vendor = ReplySpec::default();
        reply_cstr(&mut search_vendor, b"IOService");
        reply_cstr(&mut search_vendor, b"vendor-id");
        search_vendor.u32(3); // kIORegistryIterateRecursively | kIORegistryIterateParents
        assert_eq!(call(Kobj::kIoObject, hid, 2879, &search_vendor.payload).ret, kIOReturnNotFound);

        // Without PCI IDs, RgfxAccelerator attaches directly under AppleARMPE with no synthetic gpu parent.
        gpu::set_present_and_pci_ids_for_test(true, None);
        building_registry().g_nodes = vec![root, platform];
        add_virtual_services();
        let iter2 = index(
            call(
                Kobj::kIoMain,
                0,
                2804,
                &cstr(b"<dict><key>IOProviderClass</key><string>IOAcceleratorES</string></dict>"),
            ),
            Kobj::kIoIterator,
        );
        let accel2 = index(call(Kobj::kIoIterator, iter2, 2802, &[]), Kobj::kIoObject);
        let piter2 = index(call(Kobj::kIoObject, accel2, 2814, &cstr(b"IOService")), Kobj::kIoIterator);
        let parent2 = index(call(Kobj::kIoIterator, piter2, 2802, &[]), Kobj::kIoObject);
        assert_eq!(call(Kobj::kIoObject, parent2, 2800, &[]).payload, cstr(b"AppleARMPE"));
        assert_eq!(call(Kobj::kIoObject, accel2, 2879, &search_vendor.payload).ret, kIOReturnNotFound);

        gpu::set_present_and_pci_ids_for_test(saved_present, saved_ids);
        // SAFETY: no borrowed fixture objects remain.
        unsafe { *g_iters.get() = old_iters };
        *building_registry() = saved_reg;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn macos_display_timing_publishes_max_src_pixels_and_preserves_single_layer() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let saved_pw = g_panel_width.swap(3120, Ordering::AcqRel);
        let saved_ph = g_panel_height.swap(1440, Ordering::AcqRel);
        let saved_ppi = g_panel_ppi.swap(227, Ordering::AcqRel);
        let saved_hz = hostlink::g_refresh_hz.swap(120, Ordering::AcqRel);

        let mut layers = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut layers, b"MaxNumLayers", make_num(1, 32));
        set_prop(&mut layers, b"FullFrameRequired", vflag(true));
        let mut timing = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut timing, b"HorizontalAttributes", Value { t: T::kDict, ..Default::default() });
        set_prop(&mut timing, b"VerticalAttributes", Value { t: T::kDict, ..Default::default() });
        let timings = Value { t: T::kArray, arr: vec![timing], ..Default::default() };
        let mut shim = Node { cls: b"IOMobileFramebufferShim".to_vec(), id: 5, ..Default::default() };
        set_prop(&mut shim.props, b"TimingElements", timings);
        set_prop(&mut shim.props, b"IOMFBNumLayers", layers);
        set_prop(&mut shim.props, b"CAUseSWCursor", vflag(true));

        let mut nodes = vec![shim];
        sync_display_timing_on(&mut nodes, true);

        let src = nodes[0].props.get(b"IOMFBMaxSrcPixels").expect("IOMFBMaxSrcPixels published on macOS");
        assert_eq!(src.get(b"MaxSrcBufferWidth").map(|v| v.num), Some(16384));
        assert_eq!(src.get(b"MaxSrcBufferHeight").map(|v| v.num), Some(16384));
        assert_eq!(src.get(b"MaxSrcRectWidth").map(|v| v.num), Some(5120));
        assert_eq!(src.get(b"MaxSrcRectTotal").map(|v| v.num), Some(5120 * 4096));
        assert_eq!(src.get(b"IOMFBMaxCompressedSizeInBytes").map(|v| v.num), Some(0));

        // Registry's MaxNumLayers=1 + CAUseSWCursor=true must remain intact.
        let got_layers = nodes[0].props.get(b"IOMFBNumLayers").unwrap();
        assert_eq!(got_layers.get(b"MaxNumLayers").map(|v| v.num), Some(1));
        assert_eq!(nodes[0].props.get(b"CAUseSWCursor").map(|v| v.b), Some(true));

        // iOS path does not synthesize IOMFBMaxSrcPixels.
        let mut ios_nodes = vec![Node { cls: b"IOMobileFramebufferShim".to_vec(), id: 6, ..Default::default() }];
        sync_display_timing_on(&mut ios_nodes, false);
        assert!(ios_nodes[0].props.get(b"IOMFBMaxSrcPixels").is_none());

        g_panel_width.store(saved_pw, Ordering::Release);
        g_panel_height.store(saved_ph, Ordering::Release);
        g_panel_ppi.store(saved_ppi, Ordering::Release);
        hostlink::g_refresh_hz.store(saved_hz, Ordering::Release);
    }

    #[test]
    fn get_display_area_returns_height_and_width_in_inches() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        let saved_loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let saved_reg = std::mem::replace(building_registry(), Registry::empty());
        // SAFETY: serialized under REGISTRY_TEST_LOCK and shm::TEST_LOCK.
        let saved_conns = unsafe { g_conns.get().replace(ObjectList::new()) };
        let saved_pw = g_panel_width.swap(2560, Ordering::AcqRel);
        let saved_ph = g_panel_height.swap(1600, Ordering::AcqRel);
        let saved_ppi = g_panel_ppi.swap(227, Ordering::AcqRel);

        building_registry().g_nodes = vec![Node {
            name: b"IOMobileFramebufferShim".to_vec(),
            cls: b"IOMobileFramebufferShim".to_vec(),
            chain: chain(&[b"IOMobileFramebufferShim", b"IOService", b"IORegistryEntry", b"OSObject"]),
            id: 1,
            planes: 1,
            parent: -1,
            ..Default::default()
        }];

        let open_req = Request { id: 2862, kobj_data: 0, data: [0u8; 4].as_ptr(), data_size: 4, ..Default::default() };
        let mut open_out = ReplySpec::default();
        assert!(serve(Kobj::kIoObject, &open_req, &mut open_out));
        assert_eq!(open_out.ret, 0);
        let mut slot = 0;
        assert_eq!(ipc::kobject_of(open_out.ports[0], Some(&mut slot)), Kobj::kIoConnect);

        let mut call_body = ReplySpec::default();
        call_body.u32(29); // GetDisplayArea
        call_body.u32(0); // scalar_in
        call_body.inband(&[]);
        call_body.u64(0);
        call_body.u64(0);
        call_body.u32(8); // inband_out
        call_body.u32(0); // scalar_out
        call_body.u64(0);
        call_body.u64(0);
        let call_req = Request {
            id: 2865,
            kobj_data: slot,
            data: call_body.payload.as_ptr(),
            data_size: call_body.payload.len() as u32,
            ..Default::default()
        };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &call_req, &mut out));
        assert_eq!(out.ret, 0);
        assert_eq!(u32::from_le_bytes(out.payload[0..4].try_into().unwrap()), 8);
        let h_in = f32::from_le_bytes(out.payload[4..8].try_into().unwrap());
        let w_in = f32::from_le_bytes(out.payload[8..12].try_into().unwrap());
        assert!((h_in - (1600.0 / 227.0)).abs() < 1e-4, "expected height_in ~7.048, got {h_in}");
        assert!((w_in - (2560.0 / 227.0)).abs() < 1e-4, "expected width_in ~11.277, got {w_in}");
        assert_eq!(ipc::port_deallocate(open_out.ports[0]), 0);

        g_panel_width.store(saved_pw, Ordering::Release);
        g_panel_height.store(saved_ph, Ordering::Release);
        g_panel_ppi.store(saved_ppi, Ordering::Release);
        // SAFETY: fixture holds both locks.
        unsafe { *g_conns.get() = saved_conns };
        *building_registry() = saved_reg;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn macos_block_storage_driver_exposes_recorded_io_statistics() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        let saved_loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let saved_reg = std::mem::replace(building_registry(), Registry::empty());
        let saved_stats = g_io_stats.swap(shm::make::<IoStats>(1), Ordering::AcqRel);

        let platform = Node {
            name: b"AppleARMPE".to_vec(),
            cls: b"AppleARMPE".to_vec(),
            chain: chain(&[b"AppleARMPE", b"IOService", b"IORegistryEntry", b"OSObject"]),
            id: 1,
            planes: 1,
            parent: -1,
            ..Default::default()
        };

        // iOS does not publish IOBlockStorageDriver.
        building_registry().g_nodes = vec![platform.clone()];
        add_virtual_services_for(false);
        assert!(!g_nodes().iter().any(|n| n.cls == b"IOBlockStorageDriver"));

        // macOS publishes IOBlockStorageDriver and reports live counters via node_properties.
        building_registry().g_nodes = vec![platform];
        add_virtual_services_for(true);
        let driver = g_nodes().iter().position(|n| n.cls == b"IOBlockStorageDriver").expect("IOBlockStorageDriver");
        record_io(false, 4096);
        record_io(false, 8192);
        record_io(true, 16384);
        let mut snap = Value::default();
        let props = node_properties(driver as c_int, &mut snap);
        let stats = props.get(b"Statistics").expect("Statistics dict");
        assert_eq!(stats.get(b"Operations (Read)").map(|v| v.num), Some(2));
        assert_eq!(stats.get(b"Operations (Write)").map(|v| v.num), Some(1));
        assert_eq!(stats.get(b"Bytes (Read)").map(|v| v.num), Some(12288));
        assert_eq!(stats.get(b"Bytes (Write)").map(|v| v.num), Some(16384));

        g_io_stats.store(saved_stats, Ordering::Release);
        *building_registry() = saved_reg;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn inject_platform_identity_populates_platform_and_devicetree_properties() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let saved_loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let saved_reg = std::mem::replace(building_registry(), Registry::empty());
        // SAFETY: serialized under REGISTRY_TEST_LOCK.
        let saved_id = unsafe { (*g_platform_identity.get()).clone() };

        let mut dt_root = Node { name: b"device-tree".to_vec(), id: 1, planes: 2, parent: -1, ..Default::default() };
        set_prop(&mut dt_root.props, b"serial-number", vbytes(b"OLD\0"));
        let mut chosen = Node { name: b"chosen".to_vec(), id: 2, planes: 2, parent: 0, ..Default::default() };
        set_prop(&mut chosen.props, b"mlb-serial-number", vbytes(b"OLDMLB\0"));
        let platform = Node {
            name: b"AppleARMPE".to_vec(),
            cls: b"AppleARMPE".to_vec(),
            chain: chain(&[b"AppleARMPE", b"IOService", b"IORegistryEntry", b"OSObject"]),
            id: 3,
            planes: 1,
            parent: -1,
            ..Default::default()
        };
        building_registry().g_nodes = vec![dt_root, chosen, platform];
        building_registry().g_dt_root = 0;

        inject_platform_identity(
            "C02MACSERIAL",
            "11111111-2222-3333-4444-555555555555",
            "C02MLB12345678901",
            0x0123_4567_89ab_cdef,
        );

        let dt = &g_nodes()[0];
        assert_eq!(dt.cls, b"IOPlatformExpertDevice");
        assert_eq!(dt.planes & 3, 3);
        assert_eq!(dt.props.get(b"IOPlatformSerialNumber").map(|v| v.s.as_slice()), Some(b"C02MACSERIAL".as_slice()));
        assert_eq!(dt.props.get(b"serial-number").map(|v| v.s.as_slice()), Some(b"C02MACSERIAL\0".as_slice()));
        assert_eq!(
            dt.props.get(b"IOPlatformUUID").map(|v| v.s.as_slice()),
            Some(b"11111111-2222-3333-4444-555555555555".as_slice())
        );
        assert_eq!(dt.props.get(b"mlb-serial-number").map(|v| v.s.as_slice()), Some(b"C02MLB12345678901\0".as_slice()));
        let chosen = &g_nodes()[1];
        assert_eq!(
            chosen.props.get(b"mlb-serial-number").map(|v| v.s.as_slice()),
            Some(b"C02MLB12345678901\0".as_slice())
        );
        assert_eq!(
            chosen.props.get(b"unique-chip-id").map(|v| v.s.as_slice()),
            Some(0x0123_4567_89ab_cdefu64.to_le_bytes().as_slice())
        );
        let pe = &g_nodes()[2];
        assert_eq!(pe.props.get(b"IOPlatformSerialNumber").map(|v| v.s.as_slice()), Some(b"C02MACSERIAL".as_slice()));
        assert_eq!(
            pe.props.get(b"IOPlatformUUID").map(|v| v.s.as_slice()),
            Some(b"11111111-2222-3333-4444-555555555555".as_slice())
        );

        // V54 iPhone18,2 DeviceTree healing: fills missing /product udid-version + product-id,
        // root region-info/regulatory-model-number/model-number, and promotes /chosen fuses when gated on.
        let mut v54_root = Node { name: b"device-tree".to_vec(), id: 10, planes: 2, parent: -1, ..Default::default() };
        set_prop(&mut v54_root.props, b"model", vbytes(b"iPhone18,2\0"));
        let mut v54_chosen = Node { name: b"chosen".to_vec(), id: 11, planes: 2, parent: 0, ..Default::default() };
        set_prop(&mut v54_chosen.props, b"effective-production-status-ap", vbytes(&0u32.to_le_bytes()));
        let v54_product = Node { name: b"product".to_vec(), id: 12, planes: 2, parent: 0, ..Default::default() };
        let mut v54_nodes = vec![v54_root, v54_chosen, v54_product];
        heal_platform_tree_for_store(&mut v54_nodes, 0, false);
        assert_eq!(v54_nodes[0].props.get(b"region-info").map(|v| v.s.as_slice()), Some(b"LL/A\0".as_slice()));
        assert_eq!(
            v54_nodes[0].props.get(b"regulatory-model-number").map(|v| v.s.as_slice()),
            Some(b"A3257\0".as_slice())
        );
        assert_eq!(v54_nodes[0].props.get(b"model-number").map(|v| v.s.as_slice()), Some(b"MYW33\0".as_slice()));
        assert_eq!(
            v54_nodes[2].props.get(b"udid-version").map(|v| v.s.as_slice()),
            Some(2u32.to_le_bytes().as_slice())
        );
        assert_eq!(
            v54_nodes[2].props.get(b"product-id").map(|v| v.s.as_slice()),
            Some(IOS27_V54_PRODUCT_ID.as_slice())
        );
        assert_eq!(
            v54_nodes[1].props.get(b"effective-production-status-ap").map(|v| v.s.as_slice()),
            Some(0u32.to_le_bytes().as_slice())
        );
        heal_platform_tree_for_store(&mut v54_nodes, 0, true);
        assert_eq!(
            v54_nodes[1].props.get(b"effective-production-status-ap").map(|v| v.s.as_slice()),
            Some(1u32.to_le_bytes().as_slice())
        );

        // SAFETY: serialized under REGISTRY_TEST_LOCK.
        unsafe { *g_platform_identity.get() = saved_id };
        *building_registry() = saved_reg;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }

    #[test]
    fn macos_scroll_wheel_trackpad_pointer_and_keyboard_routing() {
        let _fixture = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        let saved_loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let saved_reg = std::mem::replace(building_registry(), Registry::empty());
        let saved_rotate = g_touch_rotate.swap(0, Ordering::AcqRel);
        let saved_pw = g_panel_width.swap(1000, Ordering::AcqRel);
        let saved_ph = g_panel_height.swap(1000, Ordering::AcqRel);

        building_registry().g_nodes = vec![
            Node { name: b"Apple Internal Trackpad".to_vec(), id: 100, ..Default::default() },
            Node { name: b"Apple Internal Keyboard".to_vec(), id: 101, ..Default::default() },
            Node { name: b"ConsumerControl".to_vec(), id: 102, ..Default::default() },
        ];

        let mut tp_q = vec![0u32; (kHidQueueBytes / 4) as usize];
        tp_q[0] = kHidQueueSize;
        let mut kb_q = vec![0u32; (kHidQueueBytes / 4) as usize];
        kb_q[0] = kHidQueueSize;
        let mut cc_q = vec![0u32; (kHidQueueBytes / 4) as usize];
        cc_q[0] = kHidQueueSize;
        let notify = ipc::port_allocate(1);
        assert_ne!(notify, 0);

        let saved_hid_len = {
            let mut st = hid_lock();
            let n = st.hid.len();
            st.trackpad = TrackpadState::default();
            st.buttons = pointer::Buttons::new();
            st.hid.push(HidService {
                node: 0,
                usage_page: kUsagePageGenericDesktop,
                usage: kUsagePointer,
                queue: tp_q.as_mut_ptr(),
                notify_port: notify,
                input_time: 0,
                environment_sequence: 0,
            });
            st.hid.push(HidService {
                node: 1,
                usage_page: kUsagePageGenericDesktop,
                usage: kUsageKeyboard,
                queue: kb_q.as_mut_ptr(),
                notify_port: notify,
                input_time: 0,
                environment_sequence: 0,
            });
            st.hid.push(HidService {
                node: 2,
                usage_page: kUsagePageConsumer,
                usage: kUsageConsumerControl,
                queue: cc_q.as_mut_ptr(),
                notify_port: notify,
                input_time: 0,
                environment_sequence: 0,
            });
            n
        };

        let read_entry = |q: &[u32], offset: usize| -> (usize, &[u8]) {
            let base = 12 + offset;
            let raw: &[u8] = unsafe { core::slice::from_raw_parts(q.as_ptr().cast::<u8>(), q.len() * 4) };
            let sz = u32::from_le_bytes(raw[base..base + 4].try_into().unwrap()) as usize;
            (offset + 4 + sz, &raw[base + 4..base + 4 + sz])
        };

        // 1. IDCR with vertical + horizontal deltas routes to Apple Internal Trackpad (not ConsumerControl).
        input_from_host(&hostlink::Input {
            kind: hostlink::input::kWheel,
            x: -2.5,
            y: 1.5,
            time_ns: 5000,
            ..Default::default()
        });
        assert_eq!(cc_q[2], 0, "macOS wheel must go to trackpad when present");
        assert!(tp_q[2] > 0);
        let (next_off, ev) = read_entry(&tp_q, 0);
        assert_eq!(ev.len(), size_of::<HidEventHeader>() + size_of::<HidScrollEventData>());
        let scroll =
            unsafe { ev.as_ptr().add(size_of::<HidEventHeader>()).cast::<HidScrollEventData>().read_unaligned() };
        assert_eq!((scroll.type_, scroll.x, scroll.y), (6, (-2.5f32 * 65536.0) as i32, (1.5f32 * 65536.0) as i32));

        // 2. IDKY page=0x07 routes to Apple Internal Keyboard.
        input_from_host(&hostlink::Input {
            kind: hostlink::input::kKey,
            a: (kUsagePageKeyboard << 16) | 0x04, // HID 'a'
            b: 1,
            ..Default::default()
        });
        assert!(kb_q[2] > 0);
        let (_, kev) = read_entry(&kb_q, 0);
        assert_eq!(kev.len(), size_of::<HidKeyboardEvent>());
        let ke = unsafe { kev.as_ptr().cast::<HidKeyboardEvent>().read_unaligned() };
        assert_eq!(({ ke.e.usage_page }, { ke.e.usage }, { ke.e.down }), (0x07, 0x04, 1));

        // 3. IDTP two-finger horizontal+vertical scroll respects --touch-rotate 0|90|180|270.
        let mut cursor_off = next_off;
        for (deg, exp_dx, exp_dy) in
            [(0, 0.0f32, 12.0f32), (90, -12.0f32, 0.0f32), (180, 0.0f32, -12.0f32), (270, 12.0f32, 0.0f32)]
        {
            g_touch_rotate.store(deg, Ordering::Release);
            for (a, b, x, y) in
                [(0, 0, 0.5, 0.5), (1, 0, 0.6, 0.5), (0, 1, 0.5, 0.6), (0, 2, 0.5, 0.6), (1, 2, 0.6, 0.5)]
            {
                input_from_host(&hostlink::Input {
                    kind: hostlink::input::kTrackpad,
                    source: 7,
                    a,
                    b,
                    x,
                    y,
                    time_ns: 6000 + deg as u64,
                    ..Default::default()
                });
            }
            let (after, tev) = read_entry(&tp_q, cursor_off);
            cursor_off = after;
            let tscroll =
                unsafe { tev.as_ptr().add(size_of::<HidEventHeader>()).cast::<HidScrollEventData>().read_unaligned() };
            assert_eq!(tscroll.type_, 6);
            assert!((tscroll.x - (exp_dx * 65536.0) as i32).abs() <= 4, "deg={deg} scroll.x={}", tscroll.x);
            assert!((tscroll.y - (exp_dy * 65536.0) as i32).abs() <= 4, "deg={deg} scroll.y={}", tscroll.y);
        }

        // 4. IDPT absolute pointer routes cleanly to Apple Internal Trackpad.
        input_from_host(&hostlink::Input {
            kind: hostlink::input::kPointer,
            source: 8,
            a: 1,
            b: 1,
            x: 0.25,
            y: 0.75,
            time_ns: 7000,
            ..Default::default()
        });
        let (_, pev) = read_entry(&tp_q, cursor_off);
        let ptr_data =
            unsafe { pev.as_ptr().add(size_of::<HidEventHeader>()).cast::<HidPointerEventData>().read_unaligned() };
        assert_eq!(({ ptr_data.type_ }, { ptr_data.x }, { ptr_data.y }, { ptr_data.button_mask }), (17, 0.25, 0.75, 1));

        {
            let mut st = hid_lock();
            st.hid.truncate(saved_hid_len);
            st.trackpad = TrackpadState::default();
            st.buttons = pointer::Buttons::new();
        }
        let _ = ipc::port_deallocate(notify);
        g_touch_rotate.store(saved_rotate, Ordering::Release);
        g_panel_width.store(saved_pw, Ordering::Release);
        g_panel_height.store(saved_ph, Ordering::Release);
        *building_registry() = saved_reg;
        REGISTRY_READY.store(saved_loaded, Ordering::Release);
    }
}

// gpubusy is a read-and-reset sample. Share it across the guest processes and expire
// stale nonzero samples to 0 after 1 s at idle (iDroid #4326).
const kGpuMinSampleIntervalNs: u64 = 200_000_000; // 200 ms
const kGpuStaleExpiryNs: u64 = 1_000_000_000; // 1 s

#[repr(C)]
#[derive(Default)]
struct GpuBusyState {
    last_ns: u64,
    last_valid_ns: u64,
    last_util: u64,
    has_sample: bool,
    has_valid: bool,
}

#[repr(C)]
struct GpuBusy {
    lock: shm::Lock,
    state: GpuBusyState,
}
static GPU_BUSY: Global<*mut GpuBusy> = Global::new(core::ptr::null_mut());

fn busy_percent(s: &str) -> Option<u64> {
    let mut values = s.split_ascii_whitespace();
    let busy = values.next()?.parse::<u64>().ok()? as u128;
    let total = values.next()?.parse::<u64>().ok()? as u128;
    (total > 0).then(|| ((100 * busy + total / 2) / total).min(100) as u64)
}

fn cached_gpu_utilization(state: &GpuBusyState, now_ns: u64) -> u64 {
    if !state.has_valid {
        return 0;
    }
    if now_ns >= state.last_valid_ns && now_ns - state.last_valid_ns >= kGpuStaleExpiryNs {
        return 0;
    }
    state.last_util
}

fn sample_gpu_utilization(
    state: &mut GpuBusyState,
    now_ns: u64,
    allow_sample: bool,
    read_sample: impl FnOnce() -> Option<String>,
) -> u64 {
    if !allow_sample {
        return cached_gpu_utilization(state, now_ns);
    }
    if state.has_sample && now_ns >= state.last_ns && now_ns - state.last_ns < kGpuMinSampleIntervalNs {
        return cached_gpu_utilization(state, now_ns);
    }
    if let Some(pct) = read_sample().and_then(|s| busy_percent(&s)) {
        state.last_util = pct;
        state.last_valid_ns = now_ns;
        state.has_valid = true;
    }
    state.last_ns = now_ns;
    state.has_sample = true;
    cached_gpu_utilization(state, now_ns)
}

fn gpu_utilization(sample: bool) -> u64 {
    // SAFETY: created once in the shared arena before forking; lock serializes all access to state.
    let cache = unsafe { *GPU_BUSY.get() };
    if cache.is_null() {
        return 0;
    }
    // SAFETY: cache points to a live GpuBusy in shared memory.
    let _hold = unsafe { shm::Hold::new(&(*cache).lock) };
    let now = now_ns();
    // SAFETY: protected by cache.lock.
    unsafe {
        sample_gpu_utilization(&mut (*cache).state, now, sample, || {
            std::fs::read_to_string("/sys/class/kgsl/kgsl-3d0/gpubusy").ok()
        })
    }
}

#[test]
fn kgsl_samples_round_and_expire_at_idle() {
    assert_eq!(busy_percent("2 3\n"), Some(67));
    assert_eq!(busy_percent("4 3"), Some(100));
    assert_eq!(busy_percent("1 0"), None);

    let mut st = GpuBusyState::default();
    assert_eq!(sample_gpu_utilization(&mut st, 100_000_000, false, || panic!("no read")), 0);
    // Initial valid sample: 14%.
    assert_eq!(sample_gpu_utilization(&mut st, 1_000_000_000, true, || Some("14 100\n".into())), 14);
    // Throttled within 200 ms: no read, returns cached 14%.
    assert_eq!(sample_gpu_utilization(&mut st, 1_100_000_000, true, || panic!("throttled")), 14);
    // Transient "0 0" within 1 s grace period keeps cached 14% without refreshing last_valid_ns.
    assert_eq!(sample_gpu_utilization(&mut st, 1_500_000_000, true, || Some("0 0\n".into())), 14);
    assert_eq!(sample_gpu_utilization(&mut st, 1_800_000_000, true, || None), 14);
    // At >= 1 s after last valid sample (2_000_000_000 ns), expires to 0 on all paths.
    assert_eq!(sample_gpu_utilization(&mut st, 2_000_000_000, false, || panic!("no read")), 0);
    assert_eq!(sample_gpu_utilization(&mut st, 2_050_000_000, true, || Some("0 0\n".into())), 0);
    // Nonzero recovery restores utilization immediately.
    assert_eq!(sample_gpu_utilization(&mut st, 2_300_000_000, true, || Some("50 100\n".into())), 50);
    // Valid 0/total drops immediately to 0.
    assert_eq!(sample_gpu_utilization(&mut st, 2_600_000_000, true, || Some("0 100\n".into())), 0);
}
