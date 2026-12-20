// SPDX-License-Identifier: MIT
//! Host-side optional Wireless CarPlay bridge for `xnuhost --mode ikernel`.
//!
//! Strictly opt-in (`ikernel-carplay=1` / `ONEIOS_IKERNEL_CARPLAY=1`; default OFF). Ported from the guest/host
//! boundary of `tiann/iDroid#1370` (author `starfire-lzd`) and adapted cleanly to OneiOS's existing native hardware
//! bridges:
//!
//! 1. **CarPlay / iAP2 session & LAN TCP/UDP relay (`<scratch>/carplay.sock`, `OCPL` framed `SOCK_STREAM`)**:
//!    - Event-driven `poll(2)` + `eventfd` server (zero `sleep`, zero polling loops, zero realtime threads, same-UID
//!      `SO_PEERCRED` verified on every accepted peer).
//!    - Tracks wireless CarPlay session state, negotiated receiver geometry (`1920x1080@60` default), display
//!      scaling, touch coordinate mapping, iAP2 accessory control frames, and an on-link CarPlay receiver endpoint
//!      bound over OneiOS's real Wi-Fi LAN (`wlan0`) + Bluetooth stack.
//!    - Multiplexes guest-initiated LAN TCP streams and UDP datagrams to the registered receiver endpoint inside the
//!      same `poll(2)` loop (with bounded connection limits and nonblocking I/O).
//!
//! 2. **Hardware AVC H.264 encoder bridge (`<scratch>/avc.sock`, `OAVC` `SOCK_SEQPACKET` + `SCM_RIGHTS` memfd)**:
//!    - Connects `ikernel`'s VideoToolbox screen-streaming client directly to OneiOS's existing [`oneencoder`]
//!      hardware H.264 encoder (`oneios-encoder` NDK MediaCodec via [`oneencoder::backend_helper::HelperBackend`],
//!      or [`oneencoder::backend_stub::StubBackend`] in `sim` / host tests).
//!    - Uses `Session::wakes` -> `eventfd` + `poll(2)` to receive coded H.264 Annex-B access units with zero busy
//!      waiting and immediate cancellation on teardown.
//!
//! Safe return to One UI:
//! - Never grabs side keys, never touches `/sys/power`, never runs realtime threads, and closes every socket, relay
//!   stream, shared-memory mapping, and encoder session on [`CarPlayServer::stop`] or `Drop`.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::io;
use std::mem::{offset_of, size_of, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use oneencoder::backend::{Backend, BitrateMode, EncoderConfig, Session};
use oneencoder::backend_helper::HelperBackend;
use oneencoder::backend_stub::StubBackend;
use oneencoder::proto::{MEDIA_PIXFMT_H264, MEDIA_PIXFMT_NV12};
use xh_core::{loge, logi};

// ---- Shared Wire Protocol Constants (`OCPL` + `OAVC`) ---------------------------------------------------------------

pub const WIRE_MAGIC: [u8; 4] = *b"OCPL";
pub const WIRE_HEADER_LEN: usize = 8;
pub const WIRE_MAX_PAYLOAD: usize = 65536;

pub const WIRE_CP_HELLO: u16 = 0x0001;
pub const WIRE_CP_STATE: u16 = 0x0002;
pub const WIRE_CP_IAP_DATA: u16 = 0x0003;
pub const WIRE_CP_ROUTE_REGISTER: u16 = 0x0004;
pub const WIRE_CP_TOUCH_EVENT: u16 = 0x0005;
pub const WIRE_CP_UDP_RELAY: u16 = 0x0006;
pub const WIRE_CP_TCP_OPEN: u16 = 0x0007;
pub const WIRE_CP_TCP_DATA: u16 = 0x0008;
pub const WIRE_CP_TCP_CLOSE: u16 = 0x0009;
pub const WIRE_CP_TEARDOWN: u16 = 0x000A;

pub const AVC_HANDSHAKE_MAGIC: [u8; 4] = *b"OAVC";
pub const AVC_PROTOCOL_VERSION: u32 = 1;
pub const AVC_MAX_WIDTH: u32 = 4096;
pub const AVC_MAX_HEIGHT: u32 = 2160;
pub const AVC_DEFAULT_INPUT_CAP: usize = (AVC_MAX_WIDTH as usize) * (AVC_MAX_HEIGHT as usize) * 3 / 2;
pub const AVC_DEFAULT_OUTPUT_CAP: usize = 4 * 1024 * 1024;

pub const DEFAULT_CARPLAY_WIDTH: u32 = 1920;
pub const DEFAULT_CARPLAY_HEIGHT: u32 = 1080;
pub const DEFAULT_CARPLAY_FPS: u32 = 60;

const MAX_CARPLAY_CLIENTS: usize = 4;
const MAX_TCP_RELAYS: usize = 16;
const CLIENT_TX_QUEUE_MAX: usize = 128;
const AVC_FIRST_FRAME_TIMEOUT_MS: u64 = 500;
const AVC_STEADY_FRAME_TIMEOUT_MS: u64 = 80;

// ---- Framing, Display Geometry & Touch Mapping Helpers --------------------------------------------------------------

/// Encodes one `OCPL` wire frame.
pub fn encode_wire_frame(kind: u16, payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() > WIRE_MAX_PAYLOAD {
        return None;
    }
    let mut out = Vec::with_capacity(WIRE_HEADER_LEN + payload.len());
    out.extend_from_slice(&WIRE_MAGIC);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// Error returned when an `OCPL` wire frame header is malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OcplFrameError;

/// Incremental `OCPL` stream framer handling split writes and coalesced frames.
#[derive(Debug, Default)]
pub struct OcplFramer {
    buf: Vec<u8>,
}

impl OcplFramer {
    pub fn new() -> Self {
        Self { buf: Vec::with_capacity(4096) }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, OcplFrameError> {
        self.buf.extend_from_slice(bytes);
        let mut frames = Vec::new();
        loop {
            if self.buf.len() < WIRE_HEADER_LEN {
                break;
            }
            if self.buf[0..4] != WIRE_MAGIC {
                self.buf.clear();
                return Err(OcplFrameError);
            }
            let kind = u16::from_le_bytes([self.buf[4], self.buf[5]]);
            let len = usize::from(u16::from_le_bytes([self.buf[6], self.buf[7]]));
            if len > WIRE_MAX_PAYLOAD {
                self.buf.clear();
                return Err(OcplFrameError);
            }
            let total = WIRE_HEADER_LEN + len;
            if self.buf.len() < total {
                break;
            }
            let payload = self.buf[WIRE_HEADER_LEN..total].to_vec();
            self.buf.drain(..total);
            frames.push((kind, payload));
        }
        Ok(frames)
    }
}

/// Validates H.264 encode dimensions (`16..=4096` x `16..=2160`, both even).
#[inline]
pub const fn avc_dims_valid(width: u32, height: u32) -> bool {
    width >= 16
        && height >= 16
        && (width & 1) == 0
        && (height & 1) == 0
        && width <= AVC_MAX_WIDTH
        && height <= AVC_MAX_HEIGHT
}

/// Default H.264 streaming bitrate matching `app/hw_avc.cpp` (`clamp(w * h * fps / 8, 2 Mbps, 40 Mbps)`).
pub fn default_carplay_bitrate(width: u32, height: u32, fps: u32) -> u32 {
    let raw = u64::from(width) * u64::from(height) * u64::from(fps) / 8;
    raw.clamp(2_000_000, 40_000_000) as u32
}

/// Builds the low-latency H.264 streaming [`EncoderConfig`] for `oneencoder` (`oneios-encoder` NDK MediaCodec).
pub fn carplay_encoder_config(width: u32, height: u32, fps: u32) -> EncoderConfig {
    let fps = fps.clamp(1, 120);
    EncoderConfig {
        bitrate_bps: default_carplay_bitrate(width, height, fps),
        gop_frames: Some(fps * 2),
        fps,
        bitrate_mode: BitrateMode::Cbr,
        prepend_headers: Some(true),
    }
}

/// Negotiated external CarPlay display geometry and aspect-preserving coordinate mapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayGeometry {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
}

impl Default for DisplayGeometry {
    fn default() -> Self {
        Self { width: DEFAULT_CARPLAY_WIDTH, height: DEFAULT_CARPLAY_HEIGHT, fps: DEFAULT_CARPLAY_FPS }
    }
}

impl DisplayGeometry {
    pub fn validated(width: u32, height: u32, fps: u32) -> Option<Self> {
        if !avc_dims_valid(width, height) || !(1..=120).contains(&fps) {
            return None;
        }
        Some(Self { width, height, fps })
    }

    /// Maps raw receiver pixel coordinates `(x, y)` in `[0, xmax] x [0, ymax]` to normalized `[0.0, 1.0]` guest
    /// coordinates and quantized CarPlay display pixel coordinates `(px, py)`.
    pub fn map_touch(&self, x: u16, y: u16, xmax: u16, ymax: u16) -> ((f32, f32), (u32, u32)) {
        let nx = if xmax > 0 { (f32::from(x) / f32::from(xmax)).clamp(0.0, 1.0) } else { 0.0 };
        let ny = if ymax > 0 { (f32::from(y) / f32::from(ymax)).clamp(0.0, 1.0) } else { 0.0 };
        let px = ((nx * (self.width.saturating_sub(1)) as f32).round() as u32).min(self.width.saturating_sub(1));
        let py = ((ny * (self.height.saturating_sub(1)) as f32).round() as u32).min(self.height.saturating_sub(1));
        ((nx, ny), (px, py))
    }

    /// Computes uniform aspect-preserving scale dimensions to fit `src_w x src_h` inside `self.width x self.height`
    /// while keeping even dimensions required for NV12 / H.264.
    pub fn fit_even(&self, src_w: u32, src_h: u32) -> Option<(u32, u32)> {
        if src_w == 0 || src_h == 0 || self.width < 16 || self.height < 16 {
            return None;
        }
        let lhs = u64::from(src_w) * u64::from(self.height);
        let rhs = u64::from(self.width) * u64::from(src_h);
        let (raw_w, raw_h) = if lhs >= rhs {
            (self.width, ((u64::from(self.width) * u64::from(src_h)) / u64::from(src_w)) as u32)
        } else {
            (((u64::from(self.height) * u64::from(src_w)) / u64::from(src_h)) as u32, self.height)
        };
        let even_w = (raw_w & !1).clamp(16, self.width);
        let even_h = (raw_h & !1).clamp(16, self.height);
        Some((even_w, even_h))
    }
}

/// Wire payload for `WIRE_CP_STATE` (`16` bytes, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatePacket {
    pub state: u8,
    pub flags: u8,
    pub fps: u16,
    pub width: u32,
    pub height: u32,
    pub iface_index: u32,
}

impl StatePacket {
    pub const SIZE: usize = 16;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0] = self.state;
        b[1] = self.flags;
        b[2..4].copy_from_slice(&self.fps.to_le_bytes());
        b[4..8].copy_from_slice(&self.width.to_le_bytes());
        b[8..12].copy_from_slice(&self.height.to_le_bytes());
        b[12..16].copy_from_slice(&self.iface_index.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != Self::SIZE {
            return None;
        }
        Some(Self {
            state: b[0],
            flags: b[1],
            fps: u16::from_le_bytes([b[2], b[3]]),
            width: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            height: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            iface_index: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        })
    }
}

/// Wire payload for `WIRE_CP_ROUTE_REGISTER`: `[addr_len(1), addr(16), port_be(2), iface_idx_le(4), active(1)]` (24 B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteRegistration {
    pub addr: IpAddr,
    pub port: u16,
    pub iface_index: u32,
    pub active: bool,
}

impl RouteRegistration {
    pub const SIZE: usize = 24;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        match self.addr {
            IpAddr::V4(v4) => {
                b[0] = 4;
                b[1..5].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                b[0] = 16;
                b[1..17].copy_from_slice(&v6.octets());
            }
        }
        b[17..19].copy_from_slice(&self.port.to_be_bytes());
        b[19..23].copy_from_slice(&self.iface_index.to_le_bytes());
        b[23] = u8::from(self.active);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != Self::SIZE {
            return None;
        }
        let addr = match b[0] {
            4 => IpAddr::V4(Ipv4Addr::new(b[1], b[2], b[3], b[4])),
            16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[1..17]).ok()?)),
            _ => return None,
        };
        let port = u16::from_be_bytes([b[17], b[18]]);
        let iface_index = u32::from_le_bytes([b[19], b[20], b[21], b[22]]);
        let active = b[23] != 0;
        Some(Self { addr, port, iface_index, active })
    }

    /// Rejects unspecified/multicast addresses and rejects loopback unless `allow_loopback` is set (host tests).
    pub fn is_permitted(&self, allow_loopback: bool) -> bool {
        if self.port == 0 || self.addr.is_unspecified() || self.addr.is_multicast() {
            return false;
        }
        allow_loopback || !self.addr.is_loopback()
    }
}

/// Handshake struct sent over `avc.sock` (`SOCK_SEQPACKET`) alongside the shared-memory memfd (`SCM_RIGHTS`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvcHandshake {
    pub magic: [u8; 4],
    pub version: u32,
    pub input_cap: u32,
    pub output_cap: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AvcFrameRequest {
    pub pts_us: i64,
    pub width: u32,
    pub height: u32,
    pub idr: u32,
    pub sequence: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AvcFrameReply {
    pub bytes: u32,
    pub sequence: u32,
}

// ---- Low-Level Socket / eventfd / memfd / SO_PEERCRED Helpers -------------------------------------------------------

fn make_eventfd() -> io::Result<OwnedFd> {
    // SAFETY: creating a new nonblocking CLOEXEC eventfd.
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh valid fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn signal_eventfd(fd: RawFd) {
    let one: u64 = 1;
    // SAFETY: writing 8-byte increment to eventfd.
    let _ = unsafe { libc::write(fd, (&one as *const u64).cast(), size_of::<u64>()) };
}

fn drain_eventfd(fd: RawFd) {
    let mut val: u64 = 0;
    // SAFETY: reading 8-byte counter from nonblocking eventfd.
    let _ = unsafe { libc::read(fd, (&mut val as *mut u64).cast(), size_of::<u64>()) };
}

fn verify_same_uid(fd: RawFd) -> bool {
    // SAFETY: `libc::ucred` is a POD C struct valid when zero-initialized.
    let mut cred: libc::ucred = unsafe { MaybeUninit::zeroed().assume_init() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd and `ucred` storage.
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len)
    };
    // SAFETY: `getuid` has no preconditions.
    rc == 0 && len as usize == size_of::<libc::ucred>() && cred.uid == unsafe { libc::getuid() }
}

fn bind_unix_listener(path: &str, sock_type: libc::c_int, backlog: libc::c_int) -> io::Result<OwnedFd> {
    if !path.starts_with('@') {
        if let Some(parent) = Path::new(path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(path);
    }
    // SAFETY: creating a nonblocking CLOEXEC Unix socket.
    let raw = unsafe { libc::socket(libc::AF_UNIX, sock_type | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh valid fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: `libc::sockaddr_un` is a POD C struct valid when zero-initialized.
    let mut addr: libc::sockaddr_un = unsafe { MaybeUninit::zeroed().assume_init() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let max_path = addr.sun_path.len();
    let addr_len = if let Some(ab) = path.strip_prefix('@') {
        let bytes = ab.as_bytes();
        if bytes.is_empty() || bytes.len() + 1 > max_path {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "abstract socket name too long"));
        }
        addr.sun_path[0] = 0;
        // SAFETY: bounds checked above.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), addr.sun_path.as_mut_ptr().add(1).cast::<u8>(), bytes.len());
        }
        (offset_of!(libc::sockaddr_un, sun_path) + 1 + bytes.len()) as libc::socklen_t
    } else {
        let bytes = path.as_bytes();
        if bytes.is_empty() || bytes.len() >= max_path {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unix socket path too long"));
        }
        // SAFETY: bounds checked above, NUL terminator remains at `bytes.len()`.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), addr.sun_path.as_mut_ptr().cast::<u8>(), bytes.len());
        }
        (offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t
    };

    // SAFETY: valid sockaddr pointer and length.
    if unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), addr_len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if !path.starts_with('@') {
        if let Ok(c) = CString::new(path) {
            // SAFETY: NUL-terminated path; restrict socket to owner (`0600`).
            unsafe {
                libc::chmod(c.as_ptr(), 0o600);
            }
        }
    }
    // SAFETY: listening on bound socket fd.
    if unsafe { libc::listen(fd.as_raw_fd(), backlog) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn accept_same_uid(listener: RawFd) -> io::Result<Option<OwnedFd>> {
    // SAFETY: nonblocking `accept4` with CLOEXEC + NONBLOCK.
    let raw =
        unsafe { libc::accept4(listener, ptr::null_mut(), ptr::null_mut(), libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: fresh accepted fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if !verify_same_uid(fd.as_raw_fd()) {
        loge!("ikernel: carplay: rejected peer with mismatched UID");
        return Ok(None);
    }
    Ok(Some(fd))
}

fn create_memfd(name: &str, size: usize) -> io::Result<OwnedFd> {
    let cname = CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid memfd name"))?;
    // SAFETY: `SYS_memfd_create` with NUL-terminated name and `MFD_CLOEXEC`.
    let raw =
        unsafe { libc::syscall(libc::SYS_memfd_create, cname.as_ptr(), libc::MFD_CLOEXEC as libc::c_uint) } as RawFd;
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh memfd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: sizing the newly created memfd.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

struct MappedShm {
    fd: OwnedFd,
    ptr: *mut u8,
    len: usize,
}

impl MappedShm {
    fn new(name: &str, len: usize) -> io::Result<Self> {
        let fd = create_memfd(name, len)?;
        // SAFETY: mapping our sized memfd.
        let p = unsafe {
            libc::mmap(ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd.as_raw_fd(), 0)
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, ptr: p.cast::<u8>(), len })
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: valid uniquely borrowed mapped slice for lifetime of `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for MappedShm {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: unmapping region created in `new`.
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

fn send_avc_handshake(sock: RawFd, shm_fd: RawFd, input_cap: usize, output_cap: usize) -> io::Result<()> {
    let hs = AvcHandshake {
        magic: AVC_HANDSHAKE_MAGIC,
        version: AVC_PROTOCOL_VERSION,
        input_cap: input_cap as u32,
        output_cap: output_cap as u32,
    };
    let mut iov =
        libc::iovec { iov_base: (&hs as *const AvcHandshake).cast_mut().cast(), iov_len: size_of::<AvcHandshake>() };
    // SAFETY: `CMSG_SPACE` for one fd.
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) } as usize;
    let mut cmsg_buf = vec![0u64; cmsg_space.div_ceil(size_of::<u64>())];
    // SAFETY: `libc::msghdr` is a POD C struct valid when zero-initialized.
    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    // SAFETY: filling SCM_RIGHTS control header with `shm_fd`.
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() {
            return Err(io::Error::other("null CMSG_FIRSTHDR"));
        }
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as _;
        let fd_val: libc::c_int = shm_fd;
        ptr::copy_nonoverlapping(
            (&fd_val as *const libc::c_int).cast::<u8>(),
            libc::CMSG_DATA(c),
            size_of::<libc::c_int>(),
        );
    }

    // SAFETY: sending handshake + SCM_RIGHTS over SOCK_SEQPACKET.
    let sent = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
    if sent != size_of::<AvcHandshake>() as isize {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ---- Session & LAN Relay Server (`<scratch>/carplay.sock`) ----------------------------------------------------------

/// Configuration for [`CarPlayServer`].
#[derive(Clone, Debug)]
pub struct CarPlayConfig {
    /// Host-served session & LAN relay Unix socket (`<scratch>/carplay.sock`).
    pub carplay_socket: String,
    /// Host-served hardware AVC H.264 encoder Unix socket (`<scratch>/avc.sock`).
    pub avc_socket: String,
    /// Path to OneiOS's `oneios-encoder` helper binary (`<runtime>/bin/oneios-encoder`).
    pub encoder_helper: String,
    /// Use `oneencoder::backend_stub::StubBackend` instead of `oneios-encoder` (host tests / `sim`).
    pub encoder_sim: bool,
    /// Host Wi-Fi LAN interface name (normally `"wlan0"`).
    pub wlan_iface: String,
    /// Initial negotiated CarPlay display geometry.
    pub geometry: DisplayGeometry,
    /// Shared-memory input capacity for `avc.sock` (defaults to `AVC_DEFAULT_INPUT_CAP`).
    pub avc_input_cap: usize,
    /// Shared-memory output capacity for `avc.sock` (defaults to `AVC_DEFAULT_OUTPUT_CAP`).
    pub avc_output_cap: usize,
    /// Allow loopback receiver targets in unit tests (always `false` in production).
    pub allow_loopback_target: bool,
}

impl Default for CarPlayConfig {
    fn default() -> Self {
        Self {
            carplay_socket: String::new(),
            avc_socket: String::new(),
            encoder_helper: String::new(),
            encoder_sim: false,
            wlan_iface: onebridges::hw::treble::discover_wifi_iface("").unwrap_or_else(|| "wlan0".to_owned()),
            geometry: DisplayGeometry::default(),
            avc_input_cap: AVC_DEFAULT_INPUT_CAP,
            avc_output_cap: AVC_DEFAULT_OUTPUT_CAP,
            allow_loopback_target: false,
        }
    }
}

struct SessionClient {
    fd: OwnedFd,
    framer: OcplFramer,
    tx_queue: VecDeque<Vec<u8>>,
    tx_offset: usize,
}

impl SessionClient {
    fn enqueue(&mut self, kind: u16, payload: &[u8]) {
        if self.tx_queue.len() >= CLIENT_TX_QUEUE_MAX {
            self.tx_queue.pop_front();
        }
        if let Some(frame) = encode_wire_frame(kind, payload) {
            self.tx_queue.push_back(frame);
        }
    }

    fn wants_write(&self) -> bool {
        !self.tx_queue.is_empty()
    }
}

struct TcpRelay {
    stream_id: u32,
    owner_fd: RawFd,
    stream: TcpStream,
    tx_buf: VecDeque<Vec<u8>>,
    tx_offset: usize,
}

fn resolve_ifindex(ifname: &str) -> u32 {
    let Ok(c) = CString::new(ifname) else { return 0 };
    // SAFETY: NUL-terminated interface name.
    unsafe { libc::if_nametoindex(c.as_ptr()) }
}

fn bind_socket_to_iface(fd: RawFd, ifname: &str, addr: IpAddr) {
    if ifname.is_empty() || addr.is_loopback() {
        return;
    }
    let idx = resolve_ifindex(ifname);
    if idx == 0 {
        return;
    }
    let host_idx = idx.to_be();
    match addr {
        IpAddr::V4(_) => {
            // SAFETY: scoping IPv4 socket to `wlan0` interface index without requiring CAP_NET_RAW.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_UNICAST_IF,
                    (&host_idx as *const u32).cast(),
                    size_of::<u32>() as libc::socklen_t,
                );
            }
        }
        IpAddr::V6(_) => {
            // SAFETY: scoping IPv6 socket to `wlan0` interface index.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_UNICAST_IF,
                    (&host_idx as *const u32).cast(),
                    size_of::<u32>() as libc::socklen_t,
                );
            }
        }
    }
}

fn run_session_loop(listener: OwnedFd, stop_fd: OwnedFd, cfg: CarPlayConfig) {
    let mut clients: Vec<SessionClient> = Vec::new();
    let mut tcp_relays: HashMap<u32, TcpRelay> = HashMap::new();
    let mut udp_relay: Option<(RawFd, UdpSocket, SocketAddr)> = None;
    let mut route: Option<RouteRegistration> = None;
    let mut session_state: u8 = 0; // Idle
    let mut geometry = cfg.geometry;
    let wlan_idx = resolve_ifindex(&cfg.wlan_iface);

    loop {
        let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(2 + clients.len() + tcp_relays.len() + 1);
        pfds.push(libc::pollfd { fd: stop_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        pfds.push(libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        let client_start = pfds.len();
        for c in &clients {
            let mut ev = libc::POLLIN;
            if c.wants_write() {
                ev |= libc::POLLOUT;
            }
            pfds.push(libc::pollfd { fd: c.fd.as_raw_fd(), events: ev, revents: 0 });
        }
        let relay_ids: Vec<u32> = tcp_relays.keys().copied().collect();
        let relay_start = pfds.len();
        for &id in &relay_ids {
            let r = &tcp_relays[&id];
            let mut ev = libc::POLLIN;
            if !r.tx_buf.is_empty() {
                ev |= libc::POLLOUT;
            }
            pfds.push(libc::pollfd { fd: r.stream.as_raw_fd(), events: ev, revents: 0 });
        }
        let udp_slot = if let Some((_, ref sock, _)) = udp_relay {
            let idx = pfds.len();
            pfds.push(libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLIN, revents: 0 });
            Some(idx)
        } else {
            None
        };

        // SAFETY: blocking event-driven `poll(2)` until stop eventfd or socket activity.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if pfds[0].revents != 0 {
            drain_eventfd(stop_fd.as_raw_fd());
            break;
        }

        // Accept new same-UID guest CarPlay clients.
        let polled_clients = clients.len();
        if (pfds[1].revents & libc::POLLIN) != 0 {
            while let Ok(Some(fd)) = accept_same_uid(listener.as_raw_fd()) {
                if clients.len() >= MAX_CARPLAY_CLIENTS {
                    break;
                }
                let mut client =
                    SessionClient { fd, framer: OcplFramer::new(), tx_queue: VecDeque::new(), tx_offset: 0 };
                let state_pkt = StatePacket {
                    state: session_state,
                    flags: u8::from(route.is_some_and(|r| r.active)),
                    fps: geometry.fps as u16,
                    width: geometry.width,
                    height: geometry.height,
                    iface_index: wlan_idx,
                };
                client.enqueue(WIRE_CP_STATE, &state_pkt.encode());
                clients.push(client);
            }
        }

        // Handle client writes & reads for clients that were included in `pfds`.
        let mut dropped_clients: Vec<RawFd> = Vec::new();
        let mut inbound_msgs: Vec<(RawFd, u16, Vec<u8>)> = Vec::new();
        for (i, client) in clients.iter_mut().take(polled_clients).enumerate() {
            let rev = pfds[client_start + i].revents;
            if (rev & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 && (rev & libc::POLLIN) == 0 {
                dropped_clients.push(client.fd.as_raw_fd());
                continue;
            }
            if (rev & libc::POLLOUT) != 0 {
                while let Some(front) = client.tx_queue.front() {
                    let rem = &front[client.tx_offset..];
                    // SAFETY: writing to nonblocking Unix socket.
                    let n = unsafe {
                        libc::send(client.fd.as_raw_fd(), rem.as_ptr().cast(), rem.len(), libc::MSG_NOSIGNAL)
                    };
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted {
                            dropped_clients.push(client.fd.as_raw_fd());
                        }
                        break;
                    }
                    client.tx_offset += n as usize;
                    if client.tx_offset >= front.len() {
                        client.tx_queue.pop_front();
                        client.tx_offset = 0;
                    } else {
                        break;
                    }
                }
            }
            if (rev & libc::POLLIN) != 0 {
                let mut tmp = [0u8; 4096];
                // SAFETY: nonblocking recv from Unix stream.
                let n = unsafe { libc::recv(client.fd.as_raw_fd(), tmp.as_mut_ptr().cast(), tmp.len(), 0) };
                if n <= 0 {
                    if n == 0 || io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock {
                        dropped_clients.push(client.fd.as_raw_fd());
                    }
                } else {
                    match client.framer.push(&tmp[..n as usize]) {
                        Ok(frames) => {
                            for (kind, payload) in frames {
                                inbound_msgs.push((client.fd.as_raw_fd(), kind, payload));
                            }
                        }
                        Err(OcplFrameError) => dropped_clients.push(client.fd.as_raw_fd()),
                    }
                }
            }
        }

        // Dispatch decoded OCPL messages.
        for (client_fd, kind, payload) in inbound_msgs {
            match kind {
                WIRE_CP_HELLO => {
                    if session_state == 0 {
                        session_state = 1; // Discovering
                    }
                    // Optional geometry hint in HELLO: [width_le(4), height_le(4), fps_le(4)].
                    if payload.len() >= 12 {
                        let w = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                        let h = u32::from_le_bytes(payload[4..8].try_into().unwrap());
                        let f = u32::from_le_bytes(payload[8..12].try_into().unwrap());
                        if let Some(g) = DisplayGeometry::validated(w, h, f) {
                            geometry = g;
                        }
                    }
                    let state_pkt = StatePacket {
                        state: session_state,
                        flags: u8::from(route.is_some_and(|r| r.active)),
                        fps: geometry.fps as u16,
                        width: geometry.width,
                        height: geometry.height,
                        iface_index: wlan_idx,
                    };
                    if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == client_fd) {
                        c.enqueue(WIRE_CP_STATE, &state_pkt.encode());
                    }
                }
                WIRE_CP_ROUTE_REGISTER => {
                    if let Some(reg) = RouteRegistration::decode(&payload) {
                        if reg.active && reg.is_permitted(cfg.allow_loopback_target) {
                            route = Some(reg);
                            session_state = 3; // WifiHandover
                        } else {
                            route = None;
                            tcp_relays.clear();
                            udp_relay = None;
                            session_state = 1;
                        }
                        let state_pkt = StatePacket {
                            state: session_state,
                            flags: u8::from(route.is_some()),
                            fps: geometry.fps as u16,
                            width: geometry.width,
                            height: geometry.height,
                            iface_index: route.map_or(wlan_idx, |r| r.iface_index),
                        };
                        for c in &mut clients {
                            c.enqueue(WIRE_CP_STATE, &state_pkt.encode());
                        }
                    }
                }
                WIRE_CP_IAP_DATA => {
                    // Forward iAP2 accessory frame between connected guest CarPlay peers (or echo acknowledgment).
                    session_state = session_state.max(2); // IapHandshake
                    let single_client = clients.len() == 1;
                    for c in &mut clients {
                        if c.fd.as_raw_fd() != client_fd || single_client {
                            c.enqueue(WIRE_CP_IAP_DATA, &payload);
                        }
                    }
                }
                WIRE_CP_TCP_OPEN => {
                    if payload.len() >= 4 && tcp_relays.len() < MAX_TCP_RELAYS {
                        let stream_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                        if let Some(reg) = route.filter(|r| r.active && r.is_permitted(cfg.allow_loopback_target)) {
                            let target = SocketAddr::new(reg.addr, reg.port);
                            match TcpStream::connect_timeout(&target, Duration::from_millis(1200)) {
                                Ok(stream) => {
                                    let _ = stream.set_nodelay(true);
                                    let _ = stream.set_nonblocking(true);
                                    bind_socket_to_iface(stream.as_raw_fd(), &cfg.wlan_iface, reg.addr);
                                    tcp_relays.insert(
                                        stream_id,
                                        TcpRelay {
                                            stream_id,
                                            owner_fd: client_fd,
                                            stream,
                                            tx_buf: VecDeque::new(),
                                            tx_offset: 0,
                                        },
                                    );
                                    session_state = 4; // Streaming
                                }
                                Err(_) => {
                                    if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == client_fd) {
                                        c.enqueue(WIRE_CP_TCP_CLOSE, &stream_id.to_le_bytes());
                                    }
                                }
                            }
                        } else if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == client_fd) {
                            c.enqueue(WIRE_CP_TCP_CLOSE, &stream_id.to_le_bytes());
                        }
                    }
                }
                WIRE_CP_TCP_DATA => {
                    if payload.len() > 4 {
                        let stream_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                        if let Some(relay) = tcp_relays.get_mut(&stream_id) {
                            if relay.owner_fd == client_fd && relay.tx_buf.len() < CLIENT_TX_QUEUE_MAX {
                                relay.tx_buf.push_back(payload[4..].to_vec());
                            }
                        }
                    }
                }
                WIRE_CP_TCP_CLOSE => {
                    if payload.len() >= 4 {
                        let stream_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                        tcp_relays.remove(&stream_id);
                    }
                }
                WIRE_CP_UDP_RELAY => {
                    if let Some(reg) = route.filter(|r| r.active && r.is_permitted(cfg.allow_loopback_target)) {
                        let target = SocketAddr::new(reg.addr, reg.port);
                        if udp_relay.as_ref().is_none_or(|(_, _, dst)| *dst != target) {
                            let bind_addr = match reg.addr {
                                IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                                IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                            };
                            if let Ok(sock) = UdpSocket::bind(bind_addr) {
                                let _ = sock.set_nonblocking(true);
                                bind_socket_to_iface(sock.as_raw_fd(), &cfg.wlan_iface, reg.addr);
                                udp_relay = Some((client_fd, sock, target));
                            }
                        }
                        if let Some((_, ref sock, dst)) = udp_relay {
                            let _ = sock.send_to(&payload, dst);
                        }
                    }
                }
                WIRE_CP_TEARDOWN => {
                    tcp_relays.clear();
                    udp_relay = None;
                    route = None;
                    session_state = 0;
                    let state_pkt = StatePacket {
                        state: session_state,
                        flags: 0,
                        fps: geometry.fps as u16,
                        width: geometry.width,
                        height: geometry.height,
                        iface_index: wlan_idx,
                    };
                    if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == client_fd) {
                        c.enqueue(WIRE_CP_STATE, &state_pkt.encode());
                    }
                }
                _ => {}
            }
        }

        // Pump active LAN TCP relays.
        let mut closed_relays: Vec<(u32, RawFd)> = Vec::new();
        for (i, &id) in relay_ids.iter().enumerate() {
            let Some(relay) = tcp_relays.get_mut(&id) else { continue };
            let rev = pfds[relay_start + i].revents;
            if (rev & libc::POLLOUT) != 0 {
                use std::io::Write;
                while let Some(front) = relay.tx_buf.front() {
                    match relay.stream.write(&front[relay.tx_offset..]) {
                        Ok(0) => {
                            closed_relays.push((id, relay.owner_fd));
                            break;
                        }
                        Ok(n) => {
                            relay.tx_offset += n;
                            if relay.tx_offset >= front.len() {
                                relay.tx_buf.pop_front();
                                relay.tx_offset = 0;
                            } else {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            closed_relays.push((id, relay.owner_fd));
                            break;
                        }
                    }
                }
            }
            if (rev & libc::POLLIN) != 0 {
                use std::io::Read;
                let mut buf = [0u8; 4096];
                match relay.stream.read(&mut buf) {
                    Ok(0) => closed_relays.push((id, relay.owner_fd)),
                    Ok(n) => {
                        let mut frame = Vec::with_capacity(4 + n);
                        frame.extend_from_slice(&relay.stream_id.to_le_bytes());
                        frame.extend_from_slice(&buf[..n]);
                        if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == relay.owner_fd) {
                            c.enqueue(WIRE_CP_TCP_DATA, &frame);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => closed_relays.push((id, relay.owner_fd)),
                }
            }
            if (rev & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 && (rev & libc::POLLIN) == 0 {
                closed_relays.push((id, relay.owner_fd));
            }
        }
        for (id, owner) in closed_relays {
            if tcp_relays.remove(&id).is_some() {
                if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == owner) {
                    c.enqueue(WIRE_CP_TCP_CLOSE, &id.to_le_bytes());
                }
            }
        }

        // Pump active LAN UDP relay.
        if let Some(slot) = udp_slot {
            if (pfds[slot].revents & libc::POLLIN) != 0 {
                if let Some((owner_fd, ref sock, _)) = udp_relay {
                    let mut buf = [0u8; 4096];
                    if let Ok((n, _from)) = sock.recv_from(&mut buf) {
                        if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == owner_fd) {
                            c.enqueue(WIRE_CP_UDP_RELAY, &buf[..n]);
                        }
                    }
                }
            }
        }

        // Remove disconnected clients and their owned relays cleanly.
        if !dropped_clients.is_empty() {
            clients.retain(|c| !dropped_clients.contains(&c.fd.as_raw_fd()));
            tcp_relays.retain(|_, r| !dropped_clients.contains(&r.owner_fd));
            if udp_relay.as_ref().is_some_and(|(owner, _, _)| dropped_clients.contains(owner)) {
                udp_relay = None;
            }
            if clients.is_empty() {
                tcp_relays.clear();
                udp_relay = None;
                route = None;
                session_state = 0;
            }
        }
    }

    // Explicit teardown before thread exit: release every socket immediately.
    tcp_relays.clear();
    drop(udp_relay);
    clients.clear();
}

// ---- Hardware AVC H.264 Encoder Bridge (`<scratch>/avc.sock` -> `oneencoder`) ---------------------------------------

struct FrameEncodeParams {
    pts_us: i64,
    force_idr: bool,
    timeout_ms: u64,
}

fn encode_one_frame_event_driven(
    session: &mut dyn Session,
    wake_fd: RawFd,
    stop_fd: RawFd,
    nv12: &[u8],
    out_buf: &mut [u8],
    params: FrameEncodeParams,
) -> Option<usize> {
    if session.feed(nv12, params.pts_us, params.force_idr).is_err() {
        return None;
    }
    let deadline = Instant::now() + Duration::from_millis(params.timeout_ms);
    loop {
        match session.poll(out_buf) {
            Ok(polled) if polled.bytes > 0 => return Some(polled.bytes),
            Ok(polled) if polled.eos => return None,
            Ok(_) => {}
            Err(_) => return None,
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem_ms = deadline.saturating_duration_since(now).as_millis().min(i32::MAX as u128) as i32;
        let mut pfds = [
            libc::pollfd { fd: stop_fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake_fd, events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: event-driven wait on encoder wake eventfd + stop eventfd (zero sleep/polling).
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, rem_ms) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if rc == 0 || pfds[0].revents != 0 {
            return None;
        }
        if pfds[1].revents != 0 {
            drain_eventfd(wake_fd);
        }
    }
}

fn serve_avc_client(
    sock: OwnedFd,
    stop_fd: RawFd,
    backend: &dyn Backend,
    input_cap: usize,
    output_cap: usize,
    fps: u32,
) {
    let total_shm = match input_cap.checked_add(output_cap) {
        Some(n) => n,
        None => return,
    };
    let Ok(mut shm) = MappedShm::new("oneios-carplay-avc", total_shm) else {
        loge!("ikernel: carplay-avc: memfd_create failed");
        return;
    };
    if send_avc_handshake(sock.as_raw_fd(), shm.fd.as_raw_fd(), input_cap, output_cap).is_err() {
        return;
    }
    let Ok(wake_efd) = make_eventfd() else { return };
    let wake_raw = wake_efd.as_raw_fd();

    let mut session: Option<Box<dyn Session>> = None;
    let mut cur_w = 0u32;
    let mut cur_h = 0u32;

    loop {
        let mut pfds = [
            libc::pollfd { fd: stop_fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: blocking poll until stop eventfd or incoming AVC frame request.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if pfds[0].revents != 0 {
            break;
        }
        if (pfds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            && (pfds[1].revents & libc::POLLIN) == 0
        {
            break;
        }
        if (pfds[1].revents & libc::POLLIN) == 0 {
            continue;
        }

        let mut req = AvcFrameRequest::default();
        // SAFETY: receiving fixed-size `AvcFrameRequest` over `SOCK_SEQPACKET`.
        let n = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                (&mut req as *mut AvcFrameRequest).cast(),
                size_of::<AvcFrameRequest>(),
                libc::MSG_TRUNC,
            )
        };
        if n != size_of::<AvcFrameRequest>() as isize || !avc_dims_valid(req.width, req.height) {
            break;
        }
        let frame_bytes = (req.width as usize) * (req.height as usize) * 3 / 2;
        if frame_bytes > input_cap {
            break;
        }

        let reset = session.is_none() || cur_w != req.width || cur_h != req.height;
        if reset {
            session = None;
            let enc_cfg = carplay_encoder_config(req.width, req.height, fps);
            let Some(mut s) =
                backend.open_with_config(MEDIA_PIXFMT_H264, MEDIA_PIXFMT_NV12, req.width, req.height, &enc_cfg)
            else {
                loge!("ikernel: carplay-avc: {} refused H.264 {}x{}", backend.name(), req.width, req.height);
                break;
            };
            let _ = s.wakes(Arc::new(move || signal_eventfd(wake_raw)));
            cur_w = req.width;
            cur_h = req.height;
            session = Some(s);
            logi!(
                "ikernel: carplay-avc: opened {} {}x{}@{} ({} bps)",
                backend.name(),
                cur_w,
                cur_h,
                fps,
                enc_cfg.bitrate_bps
            );
        }

        let Some(ref mut s) = session else { break };
        let timeout_ms = if reset { AVC_FIRST_FRAME_TIMEOUT_MS } else { AVC_STEADY_FRAME_TIMEOUT_MS };
        let (in_region, out_region) = shm.as_mut_slice().split_at_mut(input_cap);
        let Some(encoded_bytes) = encode_one_frame_event_driven(
            s.as_mut(),
            wake_raw,
            stop_fd,
            &in_region[..frame_bytes],
            &mut out_region[..output_cap],
            FrameEncodeParams { pts_us: req.pts_us, force_idr: reset || req.idr != 0, timeout_ms },
        ) else {
            loge!("ikernel: carplay-avc: encode failed on seq {}", req.sequence);
            break;
        };

        let reply = AvcFrameReply { bytes: encoded_bytes as u32, sequence: req.sequence };
        // SAFETY: sending `AvcFrameReply` over `SOCK_SEQPACKET`.
        let sent = unsafe {
            libc::send(
                sock.as_raw_fd(),
                (&reply as *const AvcFrameReply).cast(),
                size_of::<AvcFrameReply>(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent != size_of::<AvcFrameReply>() as isize {
            break;
        }
    }

    // Explicitly drop the encoder session before closing shm/socket so MediaCodec releases immediately.
    drop(session);
}

fn run_avc_loop(listener: OwnedFd, stop_fd: OwnedFd, backend: Arc<dyn Backend>, cfg: CarPlayConfig) {
    loop {
        let mut pfds = [
            libc::pollfd { fd: stop_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: blocking poll until stop eventfd or incoming AVC client.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if pfds[0].revents != 0 {
            drain_eventfd(stop_fd.as_raw_fd());
            break;
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            if let Ok(Some(client)) = accept_same_uid(listener.as_raw_fd()) {
                serve_avc_client(
                    client,
                    stop_fd.as_raw_fd(),
                    backend.as_ref(),
                    cfg.avc_input_cap,
                    cfg.avc_output_cap,
                    cfg.geometry.fps,
                );
            }
        }
    }
}

// ---- CarPlayServer Public Lifecycle Handle --------------------------------------------------------------------------

/// Running host-side Wireless CarPlay bridge serving `<scratch>/carplay.sock` and `<scratch>/avc.sock`.
pub struct CarPlayServer {
    carplay_socket: String,
    avc_socket: String,
    session_stop: Option<OwnedFd>,
    avc_stop: Option<OwnedFd>,
    session_thread: Option<JoinHandle<()>>,
    avc_thread: Option<JoinHandle<()>>,
    helper_backend: Option<Arc<HelperBackend>>,
    stopped: AtomicBool,
}

impl CarPlayServer {
    /// Starts both the `OCPL` CarPlay session/LAN relay server and the `OAVC` hardware H.264 encoder server.
    ///
    /// Uses `oneencoder::backend_helper::HelperBackend` (`oneios-encoder`) when `cfg.encoder_sim == false` and
    /// `cfg.encoder_helper` is non-empty, or `oneencoder::backend_stub::StubBackend` in `sim` / host tests.
    pub fn start(cfg: CarPlayConfig) -> Option<Self> {
        if cfg.carplay_socket.is_empty() || cfg.avc_socket.is_empty() {
            return None;
        }
        let (backend, helper_backend): (Arc<dyn Backend>, Option<Arc<HelperBackend>>) =
            if !cfg.encoder_sim && !cfg.encoder_helper.is_empty() {
                let h = HelperBackend::new(&cfg.encoder_helper);
                (h.clone(), Some(h))
            } else {
                (Arc::new(StubBackend), None)
            };
        Self::start_with_backend(cfg, backend, helper_backend)
    }

    fn start_with_backend(
        cfg: CarPlayConfig,
        backend: Arc<dyn Backend>,
        helper_backend: Option<Arc<HelperBackend>>,
    ) -> Option<Self> {
        let session_listener = match bind_unix_listener(&cfg.carplay_socket, libc::SOCK_STREAM, 4) {
            Ok(fd) => fd,
            Err(e) => {
                loge!("ikernel: carplay: cannot bind {}: {}", cfg.carplay_socket, e);
                return None;
            }
        };
        let avc_listener = match bind_unix_listener(&cfg.avc_socket, libc::SOCK_SEQPACKET, 2) {
            Ok(fd) => fd,
            Err(e) => {
                loge!("ikernel: carplay-avc: cannot bind {}: {}", cfg.avc_socket, e);
                if !cfg.carplay_socket.starts_with('@') {
                    let _ = std::fs::remove_file(&cfg.carplay_socket);
                }
                return None;
            }
        };

        let session_stop = make_eventfd().ok()?;
        let session_stop_worker = session_stop.try_clone().ok()?;
        let avc_stop = make_eventfd().ok()?;
        let avc_stop_worker = avc_stop.try_clone().ok()?;

        let carplay_socket = cfg.carplay_socket.clone();
        let avc_socket = cfg.avc_socket.clone();
        let session_cfg = cfg.clone();
        let avc_cfg = cfg;

        let session_thread = std::thread::Builder::new()
            .name("xh-ik-carplay".into())
            .spawn(move || run_session_loop(session_listener, session_stop_worker, session_cfg))
            .ok()?;

        let avc_thread = std::thread::Builder::new()
            .name("xh-ik-cp-avc".into())
            .spawn(move || run_avc_loop(avc_listener, avc_stop_worker, backend, avc_cfg))
            .ok()?;

        logi!(
            "ikernel: carplay: listening on {} and {} (encoder={})",
            carplay_socket,
            avc_socket,
            if helper_backend.is_some() { "oneios-encoder" } else { "stub" }
        );

        Some(Self {
            carplay_socket,
            avc_socket,
            session_stop: Some(session_stop),
            avc_stop: Some(avc_stop),
            session_thread: Some(session_thread),
            avc_thread: Some(avc_thread),
            helper_backend,
            stopped: AtomicBool::new(false),
        })
    }

    /// Cleanly stops both `poll(2)` loops via `eventfd`, joins worker threads, stops the encoder helper if owned,
    /// and unlinks both Unix socket paths so One UI returns cleanly. Safe to call multiple times.
    pub fn stop(&mut self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(fd) = self.session_stop.take() {
            signal_eventfd(fd.as_raw_fd());
        }
        if let Some(fd) = self.avc_stop.take() {
            signal_eventfd(fd.as_raw_fd());
        }
        if let Some(t) = self.session_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.avc_thread.take() {
            let _ = t.join();
        }
        if let Some(helper) = self.helper_backend.take() {
            helper.stop();
        }
        if !self.carplay_socket.starts_with('@') {
            let _ = std::fs::remove_file(&self.carplay_socket);
        }
        if !self.avc_socket.starts_with('@') {
            let _ = std::fs::remove_file(&self.avc_socket);
        }
    }
}

impl Drop for CarPlayServer {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---- Unit Tests -----------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicUsize;

    fn unique_dir(tag: &str) -> std::path::PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("xnuhost-carplay-{tag}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn read_ocpl_frame(stream: &mut UnixStream) -> (u16, Vec<u8>) {
        let mut hdr = [0u8; WIRE_HEADER_LEN];
        stream.read_exact(&mut hdr).expect("read OCPL header");
        assert_eq!(&hdr[0..4], &WIRE_MAGIC);
        let kind = u16::from_le_bytes([hdr[4], hdr[5]]);
        let len = usize::from(u16::from_le_bytes([hdr[6], hdr[7]]));
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload).expect("read OCPL payload");
        }
        (kind, payload)
    }

    #[test]
    fn ocpl_framer_handles_split_coalesced_and_invalid_frames() {
        let mut f = OcplFramer::new();
        let a = encode_wire_frame(WIRE_CP_HELLO, b"abc").unwrap();
        let b = encode_wire_frame(WIRE_CP_IAP_DATA, b"xyz123").unwrap();
        let mut combined = Vec::new();
        combined.extend_from_slice(&a);
        combined.extend_from_slice(&b);

        // Feed byte-by-byte to verify partial header/payload accumulation.
        let mut got = Vec::new();
        for ch in combined.chunks(3) {
            got.extend(f.push(ch).unwrap());
        }
        assert_eq!(got, vec![(WIRE_CP_HELLO, b"abc".to_vec()), (WIRE_CP_IAP_DATA, b"xyz123".to_vec())]);

        // Bad magic resets and errors.
        assert!(f.push(b"BAD!1234").is_err());
    }

    #[test]
    fn display_scaling_and_touch_coordinate_mapping() {
        let g = DisplayGeometry::validated(1920, 1080, 60).expect("1080p60 valid");
        assert!(DisplayGeometry::validated(1921, 1080, 60).is_none());
        assert!(DisplayGeometry::validated(1920, 1080, 0).is_none());

        assert_eq!(g.fit_even(1592, 896), Some((1918, 1080)));
        assert_eq!(g.fit_even(1280, 720), Some((1920, 1080)));
        assert_eq!(g.fit_even(800, 600), Some((1440, 1080)));

        let ((nx, ny), (px, py)) = g.map_touch(400, 240, 800, 480);
        assert!((nx - 0.5).abs() < 1e-5 && (ny - 0.5).abs() < 1e-5);
        assert_eq!((px, py), (960, 540));

        // Out-of-bounds contact clamps cleanly to [0, 1].
        let ((cx, cy), (cpx, cpy)) = g.map_touch(999, 999, 800, 480);
        assert_eq!((cx, cy), (1.0, 1.0));
        assert_eq!((cpx, cpy), (1919, 1079));

        // Bitrate & EncoderConfig mapping matches app/hw_avc.cpp.
        let cfg = carplay_encoder_config(1920, 1080, 60);
        assert_eq!(cfg.bitrate_bps, 15_552_000);
        assert_eq!(cfg.gop_frames, Some(120));
        assert_eq!(cfg.bitrate_mode, BitrateMode::Cbr);
        assert_eq!(cfg.prepend_headers, Some(true));
    }

    #[test]
    fn session_lifecycle_lan_tcp_udp_relay_and_clean_teardown() {
        let dir = unique_dir("session");
        let cp_sock = dir.join("carplay.sock").display().to_string();
        let avc_sock = dir.join("avc.sock").display().to_string();

        // Local TCP echo server standing in for a wireless CarPlay receiver on LAN.
        let tcp_rx = TcpListener::bind("127.0.0.1:0").unwrap();
        let rx_port = tcp_rx.local_addr().unwrap().port();
        let tcp_server = std::thread::spawn(move || {
            let (mut s, _) = tcp_rx.accept().unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
        });

        let cfg = CarPlayConfig {
            carplay_socket: cp_sock.clone(),
            avc_socket: avc_sock.clone(),
            encoder_sim: true,
            allow_loopback_target: true,
            avc_input_cap: 64 * 1024,
            avc_output_cap: 64 * 1024,
            ..CarPlayConfig::default()
        };
        let mut srv = CarPlayServer::start(cfg).expect("start CarPlayServer");

        let mut client = UnixStream::connect(&cp_sock).expect("connect carplay.sock");
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        // Initial WIRE_CP_STATE on connect.
        let (kind, payload) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_STATE);
        let st = StatePacket::decode(&payload).unwrap();
        assert_eq!((st.state, st.width, st.height, st.fps), (0, 1920, 1080, 60));

        // Send HELLO with negotiated 1280x720@60 geometry.
        let mut hello = Vec::new();
        hello.extend_from_slice(&1280u32.to_le_bytes());
        hello.extend_from_slice(&720u32.to_le_bytes());
        hello.extend_from_slice(&60u32.to_le_bytes());
        client.write_all(&encode_wire_frame(WIRE_CP_HELLO, &hello).unwrap()).unwrap();
        let (kind, payload) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_STATE);
        let st = StatePacket::decode(&payload).unwrap();
        assert_eq!((st.state, st.width, st.height, st.fps), (1, 1280, 720, 60));

        // Register receiver endpoint and relay TCP payload end-to-end.
        let reg =
            RouteRegistration { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port: rx_port, iface_index: 1, active: true };
        client.write_all(&encode_wire_frame(WIRE_CP_ROUTE_REGISTER, &reg.encode()).unwrap()).unwrap();
        let (kind, payload) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_STATE);
        assert_eq!(StatePacket::decode(&payload).unwrap().flags, 1);

        client.write_all(&encode_wire_frame(WIRE_CP_TCP_OPEN, &7u32.to_le_bytes()).unwrap()).unwrap();
        let mut tcp_msg = 7u32.to_le_bytes().to_vec();
        tcp_msg.extend_from_slice(b"carplay-rtsp");
        client.write_all(&encode_wire_frame(WIRE_CP_TCP_DATA, &tcp_msg).unwrap()).unwrap();
        let (kind, payload) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_TCP_DATA);
        assert_eq!(&payload[..4], &7u32.to_le_bytes());
        assert_eq!(&payload[4..], b"carplay-rtsp");
        tcp_server.join().unwrap();

        // Remote echo server closed after replying -> host relays WIRE_CP_TCP_CLOSE for stream 7.
        let (kind, payload) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_TCP_CLOSE);
        assert_eq!(payload, 7u32.to_le_bytes());

        // Explicit TEARDOWN returns to Idle and clears route flag.
        client.write_all(&encode_wire_frame(WIRE_CP_TEARDOWN, &[]).unwrap()).unwrap();
        let (kind, payload) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_STATE);
        let st = StatePacket::decode(&payload).unwrap();
        assert_eq!((st.state, st.flags), (0, 0));

        drop(client);
        srv.stop();
        assert!(!Path::new(&cp_sock).exists());
        assert!(!Path::new(&avc_sock).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn avc_encoder_bridge_encodes_nv12_to_annex_b_via_oneencoder() {
        let dir = unique_dir("avc");
        let cp_sock = dir.join("carplay.sock").display().to_string();
        let avc_sock = dir.join("avc.sock").display().to_string();

        let cfg = CarPlayConfig {
            carplay_socket: cp_sock,
            avc_socket: avc_sock.clone(),
            encoder_sim: true,
            avc_input_cap: 128 * 1024,
            avc_output_cap: 128 * 1024,
            ..CarPlayConfig::default()
        };
        let mut srv = CarPlayServer::start(cfg).expect("start CarPlayServer");

        // Connect over SOCK_SEQPACKET and receive OAVC handshake + SCM_RIGHTS memfd.
        // SAFETY: test client exercising the SOCK_SEQPACKET + SCM_RIGHTS + mmap handshake against CarPlayServer.
        let (sock, shm_fd, hs, mapped, total) = unsafe {
            let raw = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
            assert!(raw >= 0);
            let sock = OwnedFd::from_raw_fd(raw);
            let mut addr: libc::sockaddr_un = MaybeUninit::zeroed().assume_init();
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            let path_bytes = avc_sock.as_bytes();
            ptr::copy_nonoverlapping(path_bytes.as_ptr(), addr.sun_path.as_mut_ptr().cast::<u8>(), path_bytes.len());
            let addr_len = (offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1) as libc::socklen_t;
            assert_eq!(libc::connect(sock.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), addr_len), 0);

            let mut hs = AvcHandshake { magic: [0; 4], version: 0, input_cap: 0, output_cap: 0 };
            let mut iov =
                libc::iovec { iov_base: (&mut hs as *mut AvcHandshake).cast(), iov_len: size_of::<AvcHandshake>() };
            let cmsg_space = libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize;
            let mut cmsg_buf = vec![0u64; cmsg_space.div_ceil(size_of::<u64>())];
            let mut msg: libc::msghdr = MaybeUninit::zeroed().assume_init();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_space as _;
            assert_eq!(
                libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC),
                size_of::<AvcHandshake>() as isize
            );
            assert_eq!(hs.magic, AVC_HANDSHAKE_MAGIC);
            assert_eq!(hs.version, AVC_PROTOCOL_VERSION);

            let c = libc::CMSG_FIRSTHDR(&msg);
            assert!(!c.is_null() && (*c).cmsg_type == libc::SCM_RIGHTS);
            let mut fd: libc::c_int = -1;
            ptr::copy_nonoverlapping(
                libc::CMSG_DATA(c),
                (&mut fd as *mut libc::c_int).cast::<u8>(),
                size_of::<libc::c_int>(),
            );
            let shm_fd = OwnedFd::from_raw_fd(fd);
            let total = hs.input_cap as usize + hs.output_cap as usize;
            let mapped = libc::mmap(
                ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                shm_fd.as_raw_fd(),
                0,
            );
            assert_ne!(mapped, libc::MAP_FAILED);
            (sock, shm_fd, hs, mapped, total)
        };

        // Write a 64x64 NV12 frame into input area and request an H.264 IDR encode.
        let (w, h) = (64u32, 64u32);
        let y_len = (w * h) as usize;
        let uv_len = y_len / 2;
        let req = AvcFrameRequest { pts_us: 16_667, width: w, height: h, idr: 1, sequence: 1 };
        // SAFETY: writing NV12 frame into mapped shm, exchanging SEQPACKET request/reply, and unmapping.
        unsafe {
            let region = std::slice::from_raw_parts_mut(mapped.cast::<u8>(), total);
            region[..y_len].fill(180);
            region[y_len..y_len + uv_len].fill(128);
            assert_eq!(
                libc::send(sock.as_raw_fd(), (&req as *const AvcFrameRequest).cast(), size_of::<AvcFrameRequest>(), 0),
                size_of::<AvcFrameRequest>() as isize
            );

            let mut reply = AvcFrameReply::default();
            assert_eq!(
                libc::recv(sock.as_raw_fd(), (&mut reply as *mut AvcFrameReply).cast(), size_of::<AvcFrameReply>(), 0),
                size_of::<AvcFrameReply>() as isize
            );
            assert_eq!(reply.sequence, 1);
            assert!(reply.bytes > 8);
            let encoded =
                std::slice::from_raw_parts(mapped.cast::<u8>().add(hs.input_cap as usize), reply.bytes as usize);
            // StubBackend produces valid H.264 Annex-B starting with 00 00 00 01 (SPS).
            assert_eq!(&encoded[0..4], &[0, 0, 0, 1]);
            libc::munmap(mapped, total);
        }
        drop(shm_fd);
        drop(sock);
        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_policy_rejects_loopback_in_production_and_relays_udp_and_iap2() {
        // Production policy rejects loopback, unspecified, multicast, and port 0.
        let lo = RouteRegistration { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port: 7000, iface_index: 4, active: true };
        assert!(!lo.is_permitted(false));
        assert!(lo.is_permitted(true));
        let lan = RouteRegistration {
            addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            port: 7000,
            iface_index: 4,
            active: true,
        };
        assert!(lan.is_permitted(false));
        let mcast = RouteRegistration {
            addr: IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
            port: 5353,
            iface_index: 4,
            active: true,
        };
        assert!(!mcast.is_permitted(true));

        let dir = unique_dir("udp-iap");
        let cp_sock = dir.join("carplay.sock").display().to_string();
        let avc_sock = dir.join("avc.sock").display().to_string();

        let udp_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp_rx.local_addr().unwrap().port();
        let udp_server = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_rx.recv_from(&mut buf).unwrap();
            udp_rx.send_to(&buf[..n], peer).unwrap();
        });

        let cfg = CarPlayConfig {
            carplay_socket: cp_sock.clone(),
            avc_socket: avc_sock,
            encoder_sim: true,
            allow_loopback_target: true,
            avc_input_cap: 64 * 1024,
            avc_output_cap: 64 * 1024,
            ..CarPlayConfig::default()
        };
        let mut srv = CarPlayServer::start(cfg).expect("start CarPlayServer");
        let mut client = UnixStream::connect(&cp_sock).expect("connect");
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (kind, _) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_STATE);

        // iAP2 control frame roundtrip.
        client.write_all(&encode_wire_frame(WIRE_CP_IAP_DATA, &[0xff, 0x5a, 0x00, 0x09]).unwrap()).unwrap();
        let (kind, payload) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_IAP_DATA);
        assert_eq!(payload, vec![0xff, 0x5a, 0x00, 0x09]);

        // Register UDP endpoint and relay datagram.
        let reg =
            RouteRegistration { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port: udp_port, iface_index: 1, active: true };
        client.write_all(&encode_wire_frame(WIRE_CP_ROUTE_REGISTER, &reg.encode()).unwrap()).unwrap();
        let (kind, _) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_STATE);

        client.write_all(&encode_wire_frame(WIRE_CP_UDP_RELAY, b"carplay-udp-ping").unwrap()).unwrap();
        let (kind, payload) = read_ocpl_frame(&mut client);
        assert_eq!(kind, WIRE_CP_UDP_RELAY);
        assert_eq!(payload, b"carplay-udp-ping");
        udp_server.join().unwrap();

        drop(client);
        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
