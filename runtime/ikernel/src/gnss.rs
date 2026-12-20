// SPDX-License-Identifier: GPL-3.0-or-later

//! Guest-side GNSS/GPS transport for `ikernel` (`/dev/cu.gps`, `/dev/uart.gps`, `/dev/tty.gps`, `/dev/gnss`).
//!
//! Connects to `xnuhost`'s `<scratch>/gnss.sock` server (`runtime/xnuhost/src/ikernel_host/gnss_link.rs`,
//! which lazily opens Android's vendor `android.hardware.gnss.IGnss/default` AIDL HAL and cleanly calls
//! `stop()` + `close()` on last client disconnect so One UI regains GPS immediately).
//!
//! Two guest-facing stream modes are demultiplexed from the `OGNS` wire protocol:
//! - **NMEA-0183 serial nodes** (`/dev/cu.gps`, `/dev/uart.gps`, `/dev/tty.gps`): emit clean NMEA-0183
//!   ASCII sentences (`$GPGGA`, `$GPRMC`, `$GPVTG`, `$GPGSA`) with Darwin TTY/termios + `FIONREAD` +
//!   `poll(2)`/`kevent` semantics.
//! - **Structured binary node** (`/dev/gnss`): emits fixed 88-byte little-endian [`GnssFix`] records
//!   carrying WGS-84 coordinates, altitude, speed, bearing, accuracies, UTC timestamp, and satellite counts
//!   (also queryable via `GNSS_IOC_GET_FIX` on any open GNSS fd or [`latest_fix`]).

use core::ffi::{c_char, c_int, c_void, CStr};
use core::mem::{offset_of, size_of, zeroed, MaybeUninit};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use crate::darwin as d;
use crate::global::{cbuf, copy_cstr, Global};
use crate::lock::{Hold, Lock};
use crate::path;
use crate::sys::errno;
use crate::trap::Sys;
#[cfg(not(test))]
use crate::vm;

#[path = "gnss_locationd.rs"]
pub mod locationd;

/// Primary POSIX serial NMEA device node.
pub const kCuDevice: &CStr = c"/dev/cu.gps";
/// Alternate UART NMEA device node.
pub const kUartDevice: &CStr = c"/dev/uart.gps";
/// Alternate TTY NMEA device node.
pub const kTtyDevice: &CStr = c"/dev/tty.gps";
/// Structured binary GNSS fix device node (88-byte [`GnssFix`] stream).
pub const kGnssDevice: &CStr = c"/dev/gnss";
/// Stock Apple GNSS daemon path invoked by `launchd` for Mach service `com.apple.gpsd`.
pub const kGpsdPath: &CStr = c"/usr/libexec/gpsd";
/// OneiOS `ikernel` CoreGPS guest daemon path serving `com.apple.gpsd` from `/dev/gnss`.
pub const kIkernelGpsdPath: &CStr = c"/usr/libexec/ikernel-gpsd";

/// Default reported UART line speed for NMEA serial nodes (115200 bps).
pub const kLineSpeed: u64 = 115_200;

// Wire framing shared with `runtime/xnuhost/src/ikernel_host/gnss_link.rs`.
pub const WIRE_MAGIC: [u8; 4] = *b"OGNS";
pub const WIRE_HEADER_LEN: usize = 8;
pub const WIRE_MAX_PAYLOAD: usize = 4096;
pub const WIRE_FIX_LEN: usize = 88;

pub const WIRE_KIND_FIX: u8 = 1;
pub const WIRE_KIND_NMEA: u8 = 2;
pub const WIRE_KIND_STATUS: u8 = 3;
pub const WIRE_KIND_CTRL: u8 = 4;

// `GnssFix::flags` bitmask matching `android.hardware.gnss.GnssLocation`.
pub const HAS_LAT_LONG: u32 = 0x0001;
pub const HAS_ALTITUDE: u32 = 0x0002;
pub const HAS_SPEED: u32 = 0x0004;
pub const HAS_BEARING: u32 = 0x0008;
pub const HAS_HORIZONTAL_ACCURACY: u32 = 0x0010;
pub const HAS_VERTICAL_ACCURACY: u32 = 0x0020;
pub const HAS_SPEED_ACCURACY: u32 = 0x0040;
pub const HAS_BEARING_ACCURACY: u32 = 0x0080;

// Darwin arm64 ioctl numbers for TTY / serial GNSS devices.
pub const TIOCGETA: u32 = 0x4048_7413;
pub const TIOCSETA: u32 = 0x8048_7414;
pub const TIOCSETAW: u32 = 0x8048_7415;
pub const TIOCSETAF: u32 = 0x8048_7416;
pub const TIOCEXCL: u32 = 0x2000_740d;
pub const TIOCNXCL: u32 = 0x2000_740e;
pub const TIOCFLUSH: u32 = 0x8004_7410;
pub const TIOCMGET: u32 = 0x4004_746a;
pub const TIOCMSET: u32 = 0x8004_746d;
pub const TIOCSDTR: u32 = 0x2000_7479;
pub const TIOCCDTR: u32 = 0x2000_7478;
pub const FIONBIO: u32 = 0x8004_667e;
pub const FIOASYNC: u32 = 0x8004_667d;
pub const FIONREAD: u32 = 0x4004_667f;

/// Custom Darwin `_IOR('G', 1, struct GnssFix)` ioctl to snapshot the latest structured fix (88 bytes).
pub const GNSS_IOC_GET_FIX: u32 = 0x4058_4701;
/// Custom Darwin `_IOW('G', 2, int32_t)` ioctl to update the host GNSS HAL interval (`min_interval_ms`).
pub const GNSS_IOC_SET_INTERVAL: u32 = 0x8004_4702;
/// Custom Darwin `_IOR('G', 3, int32_t)` ioctl to read the latest `IGnssCallback.GnssStatusValue`.
pub const GNSS_IOC_GET_STATUS: u32 = 0x4004_4703;

// Darwin TIOCM_* bits (DTR | RTS | CTS | CD | DSR).
const TIOCM_ONLINE: u32 = 0x0002 | 0x0004 | 0x0020 | 0x0040 | 0x0100;

/// Fixed 88-byte C-ABI structured GNSS fix matching `gnss_link.rs`'s `WIRE_KIND_FIX` payload.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GnssFix {
    pub flags: u32,
    pub satellites_used: u16,
    pub satellites_in_view: u16,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f64,
    pub speed_mps: f64,
    pub bearing_deg: f64,
    pub h_accuracy_m: f64,
    pub v_accuracy_m: f64,
    pub speed_accuracy_mps: f64,
    pub bearing_accuracy_deg: f64,
    pub timestamp_ms: i64,
}

const _: () = {
    assert!(size_of::<GnssFix>() == WIRE_FIX_LEN);
    assert!(offset_of!(GnssFix, flags) == 0);
    assert!(offset_of!(GnssFix, satellites_used) == 4);
    assert!(offset_of!(GnssFix, satellites_in_view) == 6);
    assert!(offset_of!(GnssFix, latitude_deg) == 8);
    assert!(offset_of!(GnssFix, longitude_deg) == 16);
    assert!(offset_of!(GnssFix, altitude_m) == 24);
    assert!(offset_of!(GnssFix, speed_mps) == 32);
    assert!(offset_of!(GnssFix, bearing_deg) == 40);
    assert!(offset_of!(GnssFix, h_accuracy_m) == 48);
    assert!(offset_of!(GnssFix, v_accuracy_m) == 56);
    assert!(offset_of!(GnssFix, speed_accuracy_mps) == 64);
    assert!(offset_of!(GnssFix, bearing_accuracy_deg) == 72);
    assert!(offset_of!(GnssFix, timestamp_ms) == 80);
};

impl GnssFix {
    /// Encodes this fix into the canonical 88-byte little-endian wire payload.
    pub fn encode_wire(&self) -> [u8; WIRE_FIX_LEN] {
        let mut out = [0u8; WIRE_FIX_LEN];
        out[0..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..6].copy_from_slice(&self.satellites_used.to_le_bytes());
        out[6..8].copy_from_slice(&self.satellites_in_view.to_le_bytes());
        out[8..16].copy_from_slice(&self.latitude_deg.to_le_bytes());
        out[16..24].copy_from_slice(&self.longitude_deg.to_le_bytes());
        out[24..32].copy_from_slice(&self.altitude_m.to_le_bytes());
        out[32..40].copy_from_slice(&self.speed_mps.to_le_bytes());
        out[40..48].copy_from_slice(&self.bearing_deg.to_le_bytes());
        out[48..56].copy_from_slice(&self.h_accuracy_m.to_le_bytes());
        out[56..64].copy_from_slice(&self.v_accuracy_m.to_le_bytes());
        out[64..72].copy_from_slice(&self.speed_accuracy_mps.to_le_bytes());
        out[72..80].copy_from_slice(&self.bearing_accuracy_deg.to_le_bytes());
        out[80..88].copy_from_slice(&self.timestamp_ms.to_le_bytes());
        out
    }

    /// Decodes an 88-byte little-endian `WIRE_KIND_FIX` payload.
    pub fn decode_wire(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != WIRE_FIX_LEN {
            return None;
        }
        let u32_at = |o: usize| Some(u32::from_le_bytes(bytes[o..o + 4].try_into().ok()?));
        let u16_at = |o: usize| Some(u16::from_le_bytes(bytes[o..o + 2].try_into().ok()?));
        let f64_at = |o: usize| Some(f64::from_le_bytes(bytes[o..o + 8].try_into().ok()?));
        let i64_at = |o: usize| Some(i64::from_le_bytes(bytes[o..o + 8].try_into().ok()?));
        Some(Self {
            flags: u32_at(0)?,
            satellites_used: u16_at(4)?,
            satellites_in_view: u16_at(6)?,
            latitude_deg: f64_at(8)?,
            longitude_deg: f64_at(16)?,
            altitude_m: f64_at(24)?,
            speed_mps: f64_at(32)?,
            bearing_deg: f64_at(40)?,
            h_accuracy_m: f64_at(48)?,
            v_accuracy_m: f64_at(56)?,
            speed_accuracy_mps: f64_at(64)?,
            bearing_accuracy_deg: f64_at(72)?,
            timestamp_ms: i64_at(80)?,
        })
    }
}

/// Darwin arm64 `struct termios` (72 bytes, matching `bsd.rs` `DarwinTermios`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DarwinGnssTermios {
    pub iflag: u64,
    pub oflag: u64,
    pub cflag: u64,
    pub lflag: u64,
    pub cc: [u8; 20],
    pub pad: [u8; 4],
    pub ispeed: u64,
    pub ospeed: u64,
}

const _: () = assert!(size_of::<DarwinGnssTermios>() == 72);

impl Default for DarwinGnssTermios {
    fn default() -> Self {
        let mut cc = [0xffu8; 20];
        cc[16] = 1; // VMIN = 1
        cc[17] = 0; // VTIME = 0
        Self {
            iflag: 0,
            oflag: 0,
            // CS8 (0x300) | CREAD (0x800) | CLOCAL (0x8000)
            cflag: 0x0000_8b00,
            lflag: 0,
            cc,
            pad: [0; 4],
            ispeed: kLineSpeed,
            ospeed: kLineSpeed,
        }
    }
}

/// Which representation a guest fd reads from the multiplexed `gnss.sock` stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GnssMode {
    /// Pure NMEA-0183 ASCII sentences (`$GPGGA`, `$GPRMC`, `$GPVTG`, `$GPGSA`).
    Nmea,
    /// Fixed 88-byte little-endian [`GnssFix`] binary structs.
    Binary,
}

/// Encodes one `OGNS` framed wire packet.
pub fn encode_wire_frame(kind: u8, flags: u8, payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() > WIRE_MAX_PAYLOAD {
        return None;
    }
    let mut out = Vec::with_capacity(WIRE_HEADER_LEN + payload.len());
    out.extend_from_slice(&WIRE_MAGIC);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// Encodes a guest->host control frame requesting a GNSS update interval (`min_interval_ms`).
pub fn encode_interval_ctrl(min_interval_ms: i32) -> Vec<u8> {
    encode_wire_frame(WIRE_KIND_CTRL, 0, &min_interval_ms.to_le_bytes()).expect("4-byte ctrl fits")
}

/// Incremental `OGNS` frame parser for the `<scratch>/gnss.sock` stream.
#[derive(Debug, Default)]
pub struct WireFramer {
    buf: Vec<u8>,
}

impl WireFramer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < WIRE_HEADER_LEN {
                break;
            }
            if self.buf[0..4] != WIRE_MAGIC {
                if let Some(pos) = self.buf[1..].windows(4).position(|w| w == WIRE_MAGIC) {
                    self.buf.drain(..pos + 1);
                } else {
                    let keep = self.buf.len().min(3);
                    let drop_n = self.buf.len() - keep;
                    self.buf.drain(..drop_n);
                }
                continue;
            }
            let kind = self.buf[4];
            let flags = self.buf[5];
            let len = u16::from_le_bytes([self.buf[6], self.buf[7]]) as usize;
            if len > WIRE_MAX_PAYLOAD {
                self.buf.drain(..4);
                continue;
            }
            if self.buf.len() < WIRE_HEADER_LEN + len {
                break;
            }
            let payload = self.buf[WIRE_HEADER_LEN..WIRE_HEADER_LEN + len].to_vec();
            self.buf.drain(..WIRE_HEADER_LEN + len);
            out.push((kind, flags, payload));
        }
        out
    }
}

// ---- Guest pointer validation & socket path resolution ----

#[inline]
fn valid_guest_range(addr: u64, len: u64) -> bool {
    if addr == 0 {
        return false;
    }
    #[cfg(test)]
    {
        let _ = len;
        true
    }
    #[cfg(not(test))]
    {
        vm::range_in_guest(addr, len)
    }
}

static G_SOCKET_LOCK: Lock = Lock::new();
static G_SOCKET_PATH: Global<[u8; path::kMax]> = Global::new([0; path::kMax]);

/// Sets the host `gnss.sock` path explicitly (from `--gnss-socket PATH`).
pub fn set_socket(sock: &CStr) {
    let _hold = Hold::new(&G_SOCKET_LOCK);
    // SAFETY: guarded by G_SOCKET_LOCK.
    unsafe { copy_cstr(&mut *G_SOCKET_PATH.get(), sock.to_bytes()) };
}

/// Resolves the host `gnss.sock` path: explicit `--gnss-socket`, else `<scratch>/gnss.sock`, else `<root>/../gnss.sock`.
pub fn socket_path(out: &mut [u8; path::kMax]) -> bool {
    {
        let _hold = Hold::new(&G_SOCKET_LOCK);
        // SAFETY: guarded by G_SOCKET_LOCK.
        let explicit = unsafe { cbuf(&*G_SOCKET_PATH.get()) };
        if !explicit.to_bytes().is_empty() {
            copy_cstr(out, explicit.to_bytes());
            return true;
        }
    }
    let shm = path::shm_dir().to_bytes();
    if let Some(slash) = shm.iter().rposition(|&b| b == b'/') {
        let mut buf = Vec::with_capacity(slash + 16);
        buf.extend_from_slice(&shm[..slash]);
        buf.extend_from_slice(b"/gnss.sock");
        if buf.len() < out.len() {
            copy_cstr(out, &buf);
            return true;
        }
    }
    let root = path::root().to_bytes();
    if let Some(slash) = root.iter().rposition(|&b| b == b'/') {
        let mut buf = Vec::with_capacity(slash + 16);
        buf.extend_from_slice(&root[..slash]);
        buf.extend_from_slice(b"/gnss.sock");
        if buf.len() < out.len() {
            copy_cstr(out, &buf);
            return true;
        }
    }
    false
}

/// True when xnuhost's `gnss.sock` exists on the filesystem.
pub fn is_available() -> bool {
    let mut sock = [0u8; path::kMax];
    if !socket_path(&mut sock) {
        return false;
    }
    // SAFETY: access(F_OK) on NUL-terminated path.
    unsafe { libc::access(cbuf(&sock).as_ptr(), libc::F_OK) == 0 }
}

/// True when `host_path` names one of our virtual GNSS device nodes.
pub fn is_device_path(host_path: &CStr) -> bool {
    matches!(host_path.to_bytes(), b"/dev/cu.gps" | b"/dev/uart.gps" | b"/dev/tty.gps" | b"/dev/gnss")
}

/// True when `gpath` is Apple's `locationd` daemon.
pub fn is_locationd(gpath: &CStr) -> bool {
    let b = gpath.to_bytes();
    b == b"/usr/libexec/locationd" || b.rsplit(|&c| c == b'/').next() == Some(b"locationd")
}

/// True when `gpath` is Apple's `gpsd` daemon (`/usr/libexec/gpsd`).
pub fn is_gpsd(gpath: &CStr) -> bool {
    let b = gpath.to_bytes();
    b == b"/usr/libexec/gpsd" || b.rsplit(|&c| c == b'/').next() == Some(b"gpsd")
}

fn has_configured_socket() -> bool {
    let _hold = Hold::new(&G_SOCKET_LOCK);
    // SAFETY: guarded by G_SOCKET_LOCK. An empty path keeps automatic discovery.
    unsafe { (*G_SOCKET_PATH.get())[0] != 0 }
}

/// The installed CoreGPS bridge opens /dev/gnss lazily and reports UNAVAILABLE on a failed START.
/// Keep it selected for launchd's stock job even if the configured host HAL is offline. Falling
/// back to Apple SPI hardware in that case causes a gpsd assertion and respawn loop on the Mi A3.
/// Device-node availability still requires a live socket path.
pub fn gpsd_exec_override(gpath: &CStr) -> Option<&'static CStr> {
    if !is_gpsd(gpath) {
        return None;
    }
    let configured_job = gpath == kGpsdPath && has_configured_socket();
    if !configured_job && !is_available() {
        return None;
    }
    let mut host = [0u8; path::kMax];
    let root = path::root().to_bytes();
    let rel = kIkernelGpsdPath.to_bytes();
    if root.is_empty() || root.len() + rel.len() >= host.len() {
        return None;
    }
    let mut full = Vec::with_capacity(root.len() + rel.len());
    full.extend_from_slice(root);
    full.extend_from_slice(rel);
    copy_cstr(&mut host, &full);
    // SAFETY: access(X_OK) on NUL-terminated host path.
    if unsafe { libc::access(cbuf(&host).as_ptr(), libc::X_OK) } == 0 {
        Some(kIkernelGpsdPath)
    } else {
        None
    }
}

/// Maps a guest device node path to its wire demux mode.
pub fn mode_for_path(host_path: &CStr) -> Option<GnssMode> {
    match host_path.to_bytes() {
        b"/dev/cu.gps" | b"/dev/uart.gps" | b"/dev/tty.gps" => Some(GnssMode::Nmea),
        b"/dev/gnss" => Some(GnssMode::Binary),
        _ => None,
    }
}

/// Populates a character-device `stat` for `/dev/cu.gps`, `/dev/uart.gps`, `/dev/tty.gps`, `/dev/gnss`.
pub fn stat_device(host_path: &CStr, st: &mut libc::stat) -> bool {
    let minor: u64 = match host_path.to_bytes() {
        b"/dev/uart.gps" => 0,
        b"/dev/cu.gps" => 1,
        b"/dev/tty.gps" => 2,
        b"/dev/gnss" => 3,
        _ => return false,
    };
    // SAFETY: libc::stat is POD and zero-initialized before populating fields.
    *st = unsafe { zeroed() };
    st.st_mode = libc::S_IFCHR | 0o666;
    st.st_nlink = 1;
    st.st_ino = 0x420 + minor;
    st.st_rdev = (0x11 << 8) | minor;
    st.st_blksize = 4096;
    true
}

// ---- Tracked Guest GNSS Descriptors & Latest Fix Cache ----

#[derive(Clone, Copy)]
struct GnssFdEntry {
    fd: c_int,
    mode: GnssMode,
    termios: DarwinGnssTermios,
}

static GNSS_FDS_LOCK: Lock = Lock::new();
static GNSS_FDS: Global<Vec<GnssFdEntry>> = Global::new(Vec::new());
static GNSS_FD_COUNT: AtomicUsize = AtomicUsize::new(0);

static LATEST_FIX_LOCK: Lock = Lock::new();
static LATEST_FIX: Global<Option<GnssFix>> = Global::new(None);
/// The last fix is the process's: tests whose host sends one run one at a time.
#[cfg(test)]
pub static TEST_FIX_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static LATEST_STATUS: AtomicI32 = AtomicI32::new(0);

fn record_latest_fix(fix: GnssFix) {
    let _hold = Hold::new(&LATEST_FIX_LOCK);
    // SAFETY: guarded by LATEST_FIX_LOCK.
    unsafe { *LATEST_FIX.get() = Some(fix) };
}

/// Returns the most recent structured [`GnssFix`] received from xnuhost's GNSS HAL, if any.
pub fn latest_fix() -> Option<GnssFix> {
    let _hold = Hold::new(&LATEST_FIX_LOCK);
    // SAFETY: guarded by LATEST_FIX_LOCK.
    unsafe { *LATEST_FIX.get() }
}

/// Returns the most recent `IGnssCallback.GnssStatusValue` reported by xnuhost's GNSS HAL.
pub fn latest_status() -> i32 {
    LATEST_STATUS.load(Ordering::Acquire)
}

fn register_fd(fd: c_int, mode: GnssMode) {
    let _hold = Hold::new(&GNSS_FDS_LOCK);
    // SAFETY: guarded by GNSS_FDS_LOCK.
    unsafe {
        let v = &mut *GNSS_FDS.get();
        v.retain(|e| e.fd != fd);
        v.push(GnssFdEntry { fd, mode, termios: DarwinGnssTermios::default() });
        GNSS_FD_COUNT.store(v.len(), Ordering::Release);
    }
}

/// Fast check whether `fd` is an active guest GNSS descriptor.
pub fn is_gnss_fd(fd: c_int) -> bool {
    if GNSS_FD_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    let _hold = Hold::new(&GNSS_FDS_LOCK);
    // SAFETY: guarded by GNSS_FDS_LOCK.
    unsafe { (*GNSS_FDS.get()).iter().any(|e| e.fd == fd) }
}

/// Unregisters a tracked GNSS fd on close. Closing the underlying socketpair fd immediately triggers
/// `POLLHUP` in the proxy thread, closing `<scratch>/gnss.sock` so xnuhost stops & closes Android's GNSS HAL.
pub fn close_fd(fd: c_int) {
    if GNSS_FD_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let _hold = Hold::new(&GNSS_FDS_LOCK);
    // SAFETY: guarded by GNSS_FDS_LOCK.
    unsafe {
        let v = &mut *GNSS_FDS.get();
        v.retain(|e| e.fd != fd);
        GNSS_FD_COUNT.store(v.len(), Ordering::Release);
    }
}

/// Reads from a tracked GNSS fd (returns `None` for non-GNSS fds). Standard `read(2)` on the guest fd
/// works identically because it is a real non-blocking/blocking `AF_UNIX` `SOCK_STREAM` socketpair.
pub fn read_fd(fd: c_int, buf: *mut u8, len: usize) -> Option<Sys> {
    if !is_gnss_fd(fd) {
        return None;
    }
    if len == 0 {
        return Some(Sys::ok(0));
    }
    if !valid_guest_range(buf as usize as u64, len as u64) {
        return Some(Sys::fail(d::EFAULT_));
    }
    // SAFETY: valid_guest_range checked `buf..buf+len`; `fd` is a valid open socketpair fd.
    let n = unsafe { libc::read(fd, buf.cast(), len) };
    if n < 0 {
        Some(Sys::fail(d::err(errno())))
    } else {
        Some(Sys::ok(n as u64))
    }
}

/// Writes to a tracked GNSS fd (returns `None` for non-GNSS fds). Valid `OGNS` control frames are
/// forwarded to `<scratch>/gnss.sock`; raw NMEA/AT serial writes are cleanly consumed without error.
pub fn write_fd(fd: c_int, buf: *const u8, len: usize) -> Option<Sys> {
    if !is_gnss_fd(fd) {
        return None;
    }
    if len == 0 {
        return Some(Sys::ok(0));
    }
    if !valid_guest_range(buf as usize as u64, len as u64) {
        return Some(Sys::fail(d::EFAULT_));
    }
    // SAFETY: valid_guest_range checked `buf..buf+len`; `fd` is a valid open socketpair fd.
    let n = unsafe { libc::send(fd, buf.cast(), len, libc::MSG_NOSIGNAL) };
    if n < 0 {
        Some(Sys::fail(d::err(errno())))
    } else {
        Some(Sys::ok(n as u64))
    }
}

/// Event-driven `poll(2)` helper on a tracked GNSS fd (returns `None` for non-GNSS fds).
pub fn poll_fd(fd: c_int, events: i16, timeout_ms: c_int) -> Option<Result<i16, c_int>> {
    if !is_gnss_fd(fd) {
        return None;
    }
    let mut pfd = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: single valid pollfd entry.
    let r = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    if r < 0 {
        Some(Err(d::err(errno())))
    } else {
        Some(Ok(pfd.revents))
    }
}

/// Handles Darwin TTY/serial and GNSS `ioctl`s on tracked GNSS descriptors.
/// Returns `None` if `fd` is not a GNSS fd.
pub fn ioctl(fd: c_int, req: u32, arg: u64) -> Option<Sys> {
    if !is_gnss_fd(fd) {
        return None;
    }
    match req {
        TIOCGETA => {
            if !valid_guest_range(arg, size_of::<DarwinGnssTermios>() as u64) {
                return Some(Sys::fail(d::EFAULT_));
            }
            let _hold = Hold::new(&GNSS_FDS_LOCK);
            // SAFETY: guarded by GNSS_FDS_LOCK and valid_guest_range verified above.
            unsafe {
                if let Some(e) = (*GNSS_FDS.get()).iter().find(|e| e.fd == fd) {
                    let _ = e.mode;
                    ptr::write_unaligned(arg as usize as *mut DarwinGnssTermios, e.termios);
                    return Some(Sys::ok(0));
                }
            }
            Some(Sys::fail(d::EBADF_))
        }
        TIOCSETA | TIOCSETAW | TIOCSETAF => {
            if !valid_guest_range(arg, size_of::<DarwinGnssTermios>() as u64) {
                return Some(Sys::fail(d::EFAULT_));
            }
            // SAFETY: valid_guest_range verified above.
            let t = unsafe { ptr::read_unaligned(arg as usize as *const DarwinGnssTermios) };
            let _hold = Hold::new(&GNSS_FDS_LOCK);
            // SAFETY: guarded by GNSS_FDS_LOCK.
            unsafe {
                if let Some(e) = (*GNSS_FDS.get()).iter_mut().find(|e| e.fd == fd) {
                    e.termios = t;
                    return Some(Sys::ok(0));
                }
            }
            Some(Sys::fail(d::EBADF_))
        }
        FIONREAD => {
            if !valid_guest_range(arg, size_of::<c_int>() as u64) {
                return Some(Sys::fail(d::EFAULT_));
            }
            let mut avail: c_int = 0;
            // SAFETY: Linux FIONREAD (0x541b) on Unix stream socketpair fd.
            let r = unsafe { libc::ioctl(fd, 0x541b, &raw mut avail) };
            if r < 0 {
                return Some(Sys::fail(d::err(errno())));
            }
            // SAFETY: valid_guest_range verified above.
            unsafe { ptr::write_unaligned(arg as usize as *mut c_int, avail) };
            Some(Sys::ok(0))
        }
        FIONBIO => {
            if !valid_guest_range(arg, size_of::<c_int>() as u64) {
                return Some(Sys::fail(d::EFAULT_));
            }
            // SAFETY: valid_guest_range verified above.
            let on = unsafe { ptr::read_unaligned(arg as usize as *const c_int) };
            // SAFETY: fcntl on valid open fd.
            unsafe {
                let fl = libc::fcntl(fd, libc::F_GETFL);
                if fl < 0 {
                    return Some(Sys::fail(d::err(errno())));
                }
                let next = if on != 0 { fl | libc::O_NONBLOCK } else { fl & !libc::O_NONBLOCK };
                if libc::fcntl(fd, libc::F_SETFL, next) < 0 {
                    return Some(Sys::fail(d::err(errno())));
                }
            }
            Some(Sys::ok(0))
        }
        TIOCMGET => {
            if !valid_guest_range(arg, size_of::<u32>() as u64) {
                return Some(Sys::fail(d::EFAULT_));
            }
            // SAFETY: valid_guest_range verified above.
            unsafe { ptr::write_unaligned(arg as usize as *mut u32, TIOCM_ONLINE) };
            Some(Sys::ok(0))
        }
        GNSS_IOC_GET_FIX => {
            if !valid_guest_range(arg, size_of::<GnssFix>() as u64) {
                return Some(Sys::fail(d::EFAULT_));
            }
            let Some(fix) = latest_fix() else {
                return Some(Sys::fail(d::EAGAIN_));
            };
            // SAFETY: valid_guest_range verified 88 writable bytes above.
            unsafe { ptr::write_unaligned(arg as usize as *mut GnssFix, fix) };
            Some(Sys::ok(0))
        }
        GNSS_IOC_SET_INTERVAL => {
            if !valid_guest_range(arg, size_of::<i32>() as u64) {
                return Some(Sys::fail(d::EFAULT_));
            }
            // SAFETY: valid_guest_range verified 4 readable bytes above.
            let interval_ms = unsafe { ptr::read_unaligned(arg as usize as *const i32) };
            let frame = encode_interval_ctrl(interval_ms);
            // SAFETY: send(MSG_NOSIGNAL) onto the guest socketpair fd forwards WIRE_KIND_CTRL to proxy_loop -> gnss.sock.
            let n = unsafe { libc::send(fd, frame.as_ptr().cast(), frame.len(), libc::MSG_NOSIGNAL) };
            if n < 0 {
                Some(Sys::fail(d::err(errno())))
            } else if n as usize != frame.len() {
                Some(Sys::fail(d::EAGAIN_))
            } else {
                Some(Sys::ok(0))
            }
        }
        GNSS_IOC_GET_STATUS => {
            if !valid_guest_range(arg, size_of::<i32>() as u64) {
                return Some(Sys::fail(d::EFAULT_));
            }
            let status = latest_status();
            // SAFETY: valid_guest_range verified 4 writable bytes above.
            unsafe { ptr::write_unaligned(arg as usize as *mut i32, status) };
            Some(Sys::ok(0))
        }
        FIOASYNC | TIOCEXCL | TIOCNXCL | TIOCFLUSH | TIOCMSET | TIOCSDTR | TIOCCDTR => Some(Sys::ok(0)),
        _ => Some(Sys::fail(d::ENOTTY_)),
    }
}

// ---- Host `<scratch>/gnss.sock` Connection & Event-Driven Proxy Thread ----

fn connect_gnss_sock(sock_path: &CStr) -> Result<c_int, c_int> {
    // SAFETY: standard AF_UNIX SOCK_STREAM connect + SO_PEERCRED UID verification.
    unsafe {
        let mut addr: libc::sockaddr_un = zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = sock_path.to_bytes_with_nul();
        if bytes.len() > addr.sun_path.len() {
            return Err(d::ENAMETOOLONG_);
        }
        for (dst, &src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
            *dst = src as c_char;
        }
        let host_fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if host_fd < 0 {
            return Err(d::err(errno()));
        }
        let addr_len = (offset_of!(libc::sockaddr_un, sun_path) + bytes.len()) as libc::socklen_t;
        if libc::connect(host_fd, ptr::from_ref(&addr).cast(), addr_len) != 0 {
            let e = d::err(errno());
            libc::close(host_fd);
            return Err(e);
        }
        let mut cred: libc::ucred = zeroed();
        let mut cred_len = size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            host_fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            ptr::from_mut(&mut cred).cast(),
            &mut cred_len,
        ) != 0
            || cred.uid != libc::getuid()
        {
            libc::close(host_fd);
            return Err(d::EACCES_);
        }
        Ok(host_fd)
    }
}

struct ProxyArgs {
    guest_side: c_int,
    host_side: c_int,
    mode: GnssMode,
}

fn write_all_fd(fd: c_int, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        // SAFETY: send(MSG_NOSIGNAL) on an open stream socket.
        let n = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_NOSIGNAL) };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        data = &data[n as usize..];
    }
    true
}

fn proxy_loop(guest_side: c_int, host_side: c_int, mode: GnssMode) {
    let mut h2g = WireFramer::new();
    let mut g2h = WireFramer::new();
    let mut buf = [0u8; 4096];

    'outer: loop {
        let mut fds = [
            libc::pollfd { fd: guest_side, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: host_side, events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: blocks in poll(2) until guest writes/closes or host emits a GNSS frame.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if r < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            break;
        }

        // Guest -> Host (drain writes; forward valid OGNS control frames to gnss.sock).
        if fds[0].revents & libc::POLLIN != 0 {
            // SAFETY: reads guest bytes from socketpair.
            let n = unsafe { libc::read(guest_side, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                if n < 0 && errno() == libc::EINTR {
                    continue;
                }
                break;
            }
            for (kind, flags, payload) in g2h.feed(&buf[..n as usize]) {
                if kind == WIRE_KIND_CTRL {
                    if let Some(frame) = encode_wire_frame(kind, flags, &payload) {
                        if !write_all_fd(host_side, &frame) {
                            break 'outer;
                        }
                    }
                }
            }
        } else if fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }

        // Host -> Guest (demux OGNS frames: cache latest GnssFix, emit NMEA or binary per node mode).
        if fds[1].revents & libc::POLLIN != 0 {
            // SAFETY: reads framed GNSS packets from host gnss.sock.
            let n = unsafe { libc::read(host_side, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                if n < 0 && errno() == libc::EINTR {
                    continue;
                }
                break;
            }
            for (kind, _flags, payload) in h2g.feed(&buf[..n as usize]) {
                match kind {
                    WIRE_KIND_FIX => {
                        if let Some(fix) = GnssFix::decode_wire(&payload) {
                            record_latest_fix(fix);
                            if mode == GnssMode::Binary && !write_all_fd(guest_side, &payload) {
                                break 'outer;
                            }
                        }
                    }
                    WIRE_KIND_NMEA
                        if mode == GnssMode::Nmea && !payload.is_empty() && !write_all_fd(guest_side, &payload) =>
                    {
                        break 'outer;
                    }
                    WIRE_KIND_STATUS if payload.len() >= 4 => {
                        let code = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        LATEST_STATUS.store(code, Ordering::Release);
                    }
                    _ => {}
                }
            }
        } else if fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
    }

    // SAFETY: closes both proxy ends; closing host_side triggers xnuhost HAL stop() + close().
    unsafe {
        libc::close(guest_side);
        libc::close(host_side);
    }
}

extern "C" fn proxy_entry(arg: *mut c_void) -> *mut c_void {
    // SAFETY: arg was created by Box::into_raw(Box::new(ProxyArgs { .. })) in open_device_to.
    let args = unsafe { Box::from_raw(arg.cast::<ProxyArgs>()) };
    proxy_loop(args.guest_side, args.host_side, args.mode);
    ptr::null_mut()
}

fn spawn_proxy(guest_side: c_int, host_side: c_int, mode: GnssMode) -> bool {
    let raw = Box::into_raw(Box::new(ProxyArgs { guest_side, host_side, mode })).cast::<c_void>();
    // SAFETY: spawns a detached host thread (signals::create_host_thread masks guest SIGSYS).
    unsafe {
        let mut attr = MaybeUninit::<libc::pthread_attr_t>::uninit();
        if libc::pthread_attr_init(attr.as_mut_ptr()) != 0 {
            drop(Box::from_raw(raw.cast::<ProxyArgs>()));
            return false;
        }
        let mut ok = libc::pthread_attr_setdetachstate(attr.as_mut_ptr(), libc::PTHREAD_CREATE_DETACHED) == 0;
        if ok {
            let mut tid = MaybeUninit::<libc::pthread_t>::uninit();
            #[cfg(not(test))]
            let rc = crate::signals::create_host_thread(tid.as_mut_ptr(), attr.as_ptr(), proxy_entry, raw);
            #[cfg(test)]
            let rc = libc::pthread_create(tid.as_mut_ptr(), attr.as_ptr(), proxy_entry, raw);
            ok = rc == 0;
        }
        libc::pthread_attr_destroy(attr.as_mut_ptr());
        if !ok {
            drop(Box::from_raw(raw.cast::<ProxyArgs>()));
        }
        ok
    }
}

/// Opens `/dev/cu.gps`, `/dev/uart.gps`, `/dev/tty.gps`, or `/dev/gnss`, connecting to `<scratch>/gnss.sock`.
pub fn open_device(host_path: &CStr, lflags: c_int) -> Sys {
    let Some(mode) = mode_for_path(host_path) else {
        return Sys::fail(d::ENOENT_);
    };
    let mut sock = [0u8; path::kMax];
    if !socket_path(&mut sock) {
        return Sys::fail(d::ENOENT_);
    }
    match open_device_to(cbuf(&sock), mode, lflags) {
        Ok(fd) => {
            logf!("ikernel: gnss: opened %s (fd=%d)", host_path.as_ptr(), fd);
            Sys::ok(fd as u64)
        }
        Err(e) => Sys::fail(e),
    }
}

/// Connects to `sock_path` (`AF_UNIX`, `SOCK_STREAM`, same-UID verified) and returns the guest-facing socketpair fd.
pub fn open_device_to(sock_path: &CStr, mode: GnssMode, lflags: c_int) -> Result<c_int, c_int> {
    let host_fd = connect_gnss_sock(sock_path)?;
    // SAFETY: socketpair creation and proxy thread launch for guest GNSS device.
    unsafe {
        let mut pair = [0 as c_int; 2];
        let pflags = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | (lflags & libc::O_NONBLOCK);
        if libc::socketpair(libc::AF_UNIX, pflags, 0, pair.as_mut_ptr()) != 0 {
            let e = d::err(errno());
            libc::close(host_fd);
            return Err(e);
        }
        // Keep the proxy end blocking so poll()+write_all_fd never busy-spins.
        let fl = libc::fcntl(pair[1], libc::F_GETFL);
        if fl >= 0 && (fl & libc::O_NONBLOCK) != 0 {
            libc::fcntl(pair[1], libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }

        register_fd(pair[0], mode);
        if !spawn_proxy(pair[1], host_fd, mode) {
            close_fd(pair[0]);
            libc::close(pair[0]);
            libc::close(pair[1]);
            libc::close(host_fd);
            return Err(d::EAGAIN_);
        }
        Ok(pair[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicUsize;

    fn temp_sock(tag: &str) -> CString {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ikernel-gnss-{tag}-{}-{n}.sock", std::process::id()));
        let _ = std::fs::remove_file(&p);
        CString::new(p.display().to_string()).unwrap()
    }

    fn sample_fix() -> GnssFix {
        GnssFix {
            flags: HAS_LAT_LONG | HAS_ALTITUDE | HAS_SPEED | HAS_BEARING | HAS_HORIZONTAL_ACCURACY,
            satellites_used: 8,
            satellites_in_view: 13,
            latitude_deg: 28.6139,
            longitude_deg: 77.2090,
            altitude_m: 216.0,
            speed_mps: 2.5,
            bearing_deg: 90.0,
            h_accuracy_m: 3.5,
            v_accuracy_m: 5.0,
            speed_accuracy_mps: 0.3,
            bearing_accuracy_deg: 2.0,
            timestamp_ms: 1_797_172_245_500,
        }
    }

    #[test]
    fn wire_framer_resyncs_and_splits_arbitrarily() {
        let fix = sample_fix();
        let f1 = encode_wire_frame(WIRE_KIND_FIX, 0, &fix.encode_wire()).unwrap();
        let f2 = encode_wire_frame(WIRE_KIND_NMEA, 0, b"$GPGGA,000000.00,,,,,0,00,1.0,0.0,M,0.0,M,,*66\r\n").unwrap();
        let mut raw = vec![0xde, 0xad, 0xbe, 0xef];
        raw.extend_from_slice(&f1);
        raw.extend_from_slice(&f2);

        let mut framer = WireFramer::new();
        let mut out = Vec::new();
        for chunk in raw.chunks(3) {
            out.extend(framer.feed(chunk));
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, WIRE_KIND_FIX);
        assert_eq!(GnssFix::decode_wire(&out[0].2), Some(fix));
        assert_eq!(out[1].0, WIRE_KIND_NMEA);
        assert!(out[1].2.starts_with(b"$GPGGA,"));
    }

    #[test]
    fn device_paths_and_stat_metadata() {
        assert!(is_device_path(kCuDevice));
        assert!(is_device_path(kUartDevice));
        assert!(is_device_path(kTtyDevice));
        assert!(is_device_path(kGnssDevice));
        assert!(!is_device_path(c"/dev/null"));
        assert_eq!(mode_for_path(kCuDevice), Some(GnssMode::Nmea));
        assert_eq!(mode_for_path(kGnssDevice), Some(GnssMode::Binary));
        assert!(is_locationd(c"/usr/libexec/locationd"));
        assert!(!is_locationd(c"/usr/sbin/bluetoothd"));
        assert!(is_gpsd(kGpsdPath));
        assert!(is_gpsd(c"gpsd"));
        assert!(!is_gpsd(kIkernelGpsdPath));

        // SAFETY: zeroed libc::stat passed to stat_device.
        let mut st: libc::stat = unsafe { zeroed() };
        assert!(stat_device(kCuDevice, &mut st));
        assert_eq!(st.st_mode, libc::S_IFCHR | 0o666);
        assert_eq!(st.st_ino, 0x421);
    }

    #[test]
    fn nmea_device_open_poll_ioctl_read_write_and_clean_close() {
        let _fix = TEST_FIX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let sock = temp_sock("nmea");
        let listener = UnixListener::bind(sock.to_str().unwrap()).unwrap();
        let fix = sample_fix();
        let nmea_line = b"$GPRMC,143045.50,A,2836.8340,N,07712.5400,E,4.86,90.00,131226,,,A*6B\r\n";

        let host_thread = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let f_fix = encode_wire_frame(WIRE_KIND_FIX, 0, &fix.encode_wire()).unwrap();
            let f_nmea = encode_wire_frame(WIRE_KIND_NMEA, 0, nmea_line).unwrap();
            conn.write_all(&f_fix).unwrap();
            conn.write_all(&f_nmea).unwrap();

            // Wait for control frame sent by guest, then observe clean EOF on guest close.
            let mut framer = WireFramer::new();
            let mut buf = [0u8; 256];
            let mut saw_ctrl = false;
            loop {
                let n = conn.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                for (kind, _, payload) in framer.feed(&buf[..n]) {
                    if kind == WIRE_KIND_CTRL && payload == 250i32.to_le_bytes() {
                        saw_ctrl = true;
                    }
                }
            }
            saw_ctrl
        });

        let fd = open_device_to(&sock, GnssMode::Nmea, libc::O_NONBLOCK).expect("open NMEA device");
        assert!(is_gnss_fd(fd));

        // Event-driven poll waits until NMEA bytes arrive (no sleep!).
        let revents = poll_fd(fd, libc::POLLIN, 2000).unwrap().expect("poll_fd");
        assert_ne!(revents & libc::POLLIN, 0);

        // FIONREAD reports pending NMEA bytes.
        let mut avail: c_int = 0;
        let res = ioctl(fd, FIONREAD, (&raw mut avail) as usize as u64).unwrap();
        assert_eq!(res.err, 0);
        assert!(avail > 0);

        // TIOCGETA / TIOCSETA roundtrip + TIOCMGET online.
        let mut tio = DarwinGnssTermios::default();
        assert_eq!(ioctl(fd, TIOCGETA, (&raw mut tio) as usize as u64).unwrap().err, 0);
        assert_eq!(tio.ispeed, kLineSpeed);
        tio.ispeed = 38_400;
        tio.ospeed = 38_400;
        assert_eq!(ioctl(fd, TIOCSETA, (&raw const tio) as usize as u64).unwrap().err, 0);
        let mut tio2 = DarwinGnssTermios::default();
        assert_eq!(ioctl(fd, TIOCGETA, (&raw mut tio2) as usize as u64).unwrap().err, 0);
        assert_eq!(tio2.ispeed, 38_400);

        let mut modem: u32 = 0;
        assert_eq!(ioctl(fd, TIOCMGET, (&raw mut modem) as usize as u64).unwrap().err, 0);
        assert_eq!(modem, TIOCM_ONLINE);

        // Read pure NMEA sentence from the serial fd.
        let mut rx = [0u8; 256];
        let r = read_fd(fd, rx.as_mut_ptr(), rx.len()).unwrap();
        assert_eq!(r.err, 0);
        assert_eq!(&rx[..r.v0 as usize], nmea_line);

        // Latest binary fix was cached simultaneously and is readable via GNSS_IOC_GET_FIX!
        let mut got_fix = GnssFix::default();
        assert_eq!(ioctl(fd, GNSS_IOC_GET_FIX, (&raw mut got_fix) as usize as u64).unwrap().err, 0);
        assert_eq!(got_fix, fix);
        assert_eq!(latest_fix(), Some(fix));

        // Write interval control frame to the guest fd -> proxy forwards to host socket.
        let ctrl = encode_interval_ctrl(250);
        let w = write_fd(fd, ctrl.as_ptr(), ctrl.len()).unwrap();
        assert_eq!(w.err, 0);
        assert_eq!(w.v0 as usize, ctrl.len());

        // Clean close must unregister fd and propagate EOF to host immediately.
        close_fd(fd);
        assert!(!is_gnss_fd(fd));
        // SAFETY: fd is exclusively owned by this test.
        unsafe { libc::close(fd) };

        assert!(host_thread.join().unwrap(), "host did not receive control frame + clean EOF");
        let _ = std::fs::remove_file(sock.to_str().unwrap());
    }

    #[test]
    fn binary_device_streams_88_byte_gnss_fix_structs() {
        let _fix = TEST_FIX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let sock = temp_sock("bin");
        let listener = UnixListener::bind(sock.to_str().unwrap()).unwrap();
        let fix = sample_fix();

        let host_thread = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let f_fix = encode_wire_frame(WIRE_KIND_FIX, 0, &fix.encode_wire()).unwrap();
            let f_nmea =
                encode_wire_frame(WIRE_KIND_NMEA, 0, b"$GPGGA,000000.00,,,,,0,00,1.0,0.0,M,0.0,M,,*66\r\n").unwrap();
            conn.write_all(&f_nmea).unwrap();
            conn.write_all(&f_fix).unwrap();
            // Wait for clean EOF.
            let mut sink = [0u8; 16];
            let _ = conn.read(&mut sink);
        });

        let fd = open_device_to(&sock, GnssMode::Binary, 0).expect("open /dev/gnss");
        let revents = poll_fd(fd, libc::POLLIN, 2000).unwrap().expect("poll_fd");
        assert_ne!(revents & libc::POLLIN, 0);

        let mut raw = [0u8; WIRE_FIX_LEN];
        let mut got = 0usize;
        while got < raw.len() {
            let r = read_fd(fd, raw[got..].as_mut_ptr(), raw.len() - got).unwrap();
            assert_eq!(r.err, 0);
            assert!(r.v0 > 0);
            got += r.v0 as usize;
        }
        assert_eq!(GnssFix::decode_wire(&raw), Some(fix));

        close_fd(fd);
        // SAFETY: fd is exclusively owned by this test.
        unsafe { libc::close(fd) };
        host_thread.join().unwrap();
        let _ = std::fs::remove_file(sock.to_str().unwrap());
    }

    #[test]
    fn status_and_set_interval_ioctls_roundtrip() {
        let _fix = TEST_FIX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let sock = temp_sock("status-ioctl");
        let listener = UnixListener::bind(sock.to_str().unwrap()).unwrap();
        let fix = sample_fix();

        let host_thread = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let f_status = encode_wire_frame(WIRE_KIND_STATUS, 0, &3i32.to_le_bytes()).unwrap(); // ENGINE_ON = 3
            let f_fix = encode_wire_frame(WIRE_KIND_FIX, 0, &fix.encode_wire()).unwrap();
            conn.write_all(&f_status).unwrap();
            conn.write_all(&f_fix).unwrap();

            let mut framer = WireFramer::new();
            let mut buf = [0u8; 256];
            let mut got_interval = None;
            loop {
                let n = conn.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                for (kind, _, payload) in framer.feed(&buf[..n]) {
                    if kind == WIRE_KIND_CTRL && payload.len() >= 4 {
                        got_interval = Some(i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]));
                    }
                }
            }
            got_interval
        });

        let fd = open_device_to(&sock, GnssMode::Binary, 0).expect("open /dev/gnss");
        let revents = poll_fd(fd, libc::POLLIN, 2000).unwrap().expect("poll_fd");
        assert_ne!(revents & libc::POLLIN, 0);

        // Read the binary fix (which arrived after WIRE_KIND_STATUS, guaranteeing status is cached).
        let mut raw = [0u8; WIRE_FIX_LEN];
        let r = read_fd(fd, raw.as_mut_ptr(), raw.len()).unwrap();
        assert_eq!(r.err, 0);
        assert_eq!(r.v0 as usize, WIRE_FIX_LEN);

        let mut status: i32 = 0;
        assert_eq!(ioctl(fd, GNSS_IOC_GET_STATUS, (&raw mut status) as usize as u64).unwrap().err, 0);
        assert_eq!(status, 3);
        assert_eq!(latest_status(), 3);

        let want_ms: i32 = 500;
        assert_eq!(ioctl(fd, GNSS_IOC_SET_INTERVAL, (&raw const want_ms) as usize as u64).unwrap().err, 0);

        close_fd(fd);
        // SAFETY: fd is exclusively owned by this test.
        unsafe { libc::close(fd) };
        assert_eq!(host_thread.join().unwrap(), Some(500));
        let _ = std::fs::remove_file(sock.to_str().unwrap());
    }
}
