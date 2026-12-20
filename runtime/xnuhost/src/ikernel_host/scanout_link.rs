// SPDX-License-Identifier: MIT
//! Zero-copy DMA-BUF scanout receiver (`runtime/ikernel-gpuhost/PROTOCOL.md`).
//!
//! `xnuhost --mode ikernel` listens on an `AF_UNIX` `SOCK_SEQPACKET` socket (`@oneios-scanout` by default) before
//! `ikernel-gpuhost` starts. Each packet is 64 bytes little-endian with at most one file descriptor via `SCM_RIGHTS`:
//!
//! - `HELLO` ("OSHL") -> reply `READY` ("OSRD") with `SHOWING` and panel `refresh_mhz`.
//! - `BUFFER` ("OSBF") + dma-buf fd -> imported once via `PRIME_FD_TO_HANDLE` + `ADDFB2` (with modifier when
//!   non-linear) and cached by 64-bit buffer id; modifier logged once per imported buffer.
//! - `FRAME` ("OSFR") + optional acquire sync_file fd -> atomic KMS flip with `IN_FENCE_FD` and out-fence; previous
//!   on-screen frame released immediately via `RELEASED` ("OSRL") carrying `prev`'s own `output_fence` on Qualcomm
//!   `msm_drm` CRTC `output_fence` (command-mode `PP_DONE`), or the replacing commit's out-fence on standard video-mode
//!   DRM drivers. If KMS returns `EBUSY`, a newer `FRAME` supersedes the pending one (mailbox) and releases the skipped
//!   frame with its own acquire fence.
//! - `FORGET` ("OSFG") -> removes buffer from cache and destroys its DRM framebuffer once off the screen, closing its
//!   dma-buf fd.
//!
//! No pixel is ever read, written, or copied on the CPU.

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use xh_core::{loge, logi};

use super::control_link::ControlReporter;
use super::kgsl_boost::KgslBoost;
use crate::display::{self, ImportedFb};

/// Fixed packet size of the scanout protocol (bytes).
pub const PACKET_LEN: usize = 64;
/// Protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

pub const MAGIC_HELLO: u32 = 0x4c48_534f; // "OSHL"
pub const MAGIC_BUFFER: u32 = 0x4642_534f; // "OSBF"
pub const MAGIC_FRAME: u32 = 0x5246_534f; // "OSFR"
pub const MAGIC_FORGET: u32 = 0x4746_534f; // "OSFG"
pub const MAGIC_READY: u32 = 0x4452_534f; // "OSRD"
pub const MAGIC_RELEASED: u32 = 0x4c52_534f; // "OSRL"

/// `FRAME` flag bit 0: one acquire sync_file fd is attached.
pub const FLAG_ACQUIRE_FENCE: u32 = 1 << 0;
/// `READY` flag bit 0: xnuhost owns the panel and flips frames.
pub const FLAG_SHOWING: u32 = 1 << 0;
/// `READY` flag bit 3: KMS rejected a non-linear modifier; GPU host must recreate scanout buffers as linear (`0`).
pub const FLAG_REQUIRE_LINEAR: u32 = 1 << 3;
/// `RELEASED` flag bit 0: one release sync_file fd is attached.
pub const FLAG_RELEASE_FENCE: u32 = 1 << 0;

/// Bound on waiting for the restore/blank KMS fence at wake before committing the waiting frame anyway.
const BLANK_FENCE_WAIT_MS: i32 = 100;

/// True when an unsignaled blank/restore fence has blocked the first frame for the whole wait.
fn blank_wait_expired(start: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    start.is_some_and(|t| now.duration_since(t) >= std::time::Duration::from_millis(BLANK_FENCE_WAIT_MS as u64))
}

/// Milliseconds left on the blank-fence deadline, never zero so poll still wakes up for the check.
fn blank_remaining_ms(start: Option<std::time::Instant>) -> i32 {
    let Some(start) = start else { return BLANK_FENCE_WAIT_MS };
    let waited = start.elapsed().as_millis().min(BLANK_FENCE_WAIT_MS as u128) as i32;
    (BLANK_FENCE_WAIT_MS - waited).max(1)
}

/// One 64-byte wire packet (all fields little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Packet {
    pub magic: u32,
    pub version: u32,
    pub buffer: u64,
    pub seq: u32,
    pub flags: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub offset: u32,
    pub fourcc: u32,
    pub refresh_mhz: u32,
    pub modifier: u64,
    pub time_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    BadLen(usize),
    BadVersion(u32),
    UnknownMagic(u32),
    BadFdCount { expected: usize, got: usize },
    UnexpectedOrder,
    BadSeq,
    Truncated,
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::BadLen(n) => write!(f, "packet length {n} (expected {PACKET_LEN})"),
            ProtoError::BadVersion(v) => write!(f, "unsupported protocol version {v}"),
            ProtoError::UnknownMagic(m) => write!(f, "unknown magic {m:#010x}"),
            ProtoError::BadFdCount { expected, got } => write!(f, "expected {expected} fd(s), got {got}"),
            ProtoError::UnexpectedOrder => f.write_str("packet arrived out of order (expected HELLO first)"),
            ProtoError::BadSeq => f.write_str("FRAME with seq 0"),
            ProtoError::Truncated => f.write_str("truncated packet or control data"),
        }
    }
}

impl Packet {
    pub fn encode(&self) -> [u8; PACKET_LEN] {
        let mut b = [0u8; PACKET_LEN];
        b[0..4].copy_from_slice(&self.magic.to_le_bytes());
        b[4..8].copy_from_slice(&self.version.to_le_bytes());
        b[8..16].copy_from_slice(&self.buffer.to_le_bytes());
        b[16..20].copy_from_slice(&self.seq.to_le_bytes());
        b[20..24].copy_from_slice(&self.flags.to_le_bytes());
        b[24..28].copy_from_slice(&self.width.to_le_bytes());
        b[28..32].copy_from_slice(&self.height.to_le_bytes());
        b[32..36].copy_from_slice(&self.stride.to_le_bytes());
        b[36..40].copy_from_slice(&self.offset.to_le_bytes());
        b[40..44].copy_from_slice(&self.fourcc.to_le_bytes());
        b[44..48].copy_from_slice(&self.refresh_mhz.to_le_bytes());
        b[48..56].copy_from_slice(&self.modifier.to_le_bytes());
        b[56..64].copy_from_slice(&self.time_ns.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Packet, ProtoError> {
        if b.len() != PACKET_LEN {
            return Err(ProtoError::BadLen(b.len()));
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at =
            |o: usize| u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]]);
        let version = u32_at(4);
        if version != PROTOCOL_VERSION {
            return Err(ProtoError::BadVersion(version));
        }
        Ok(Packet {
            magic: u32_at(0),
            version,
            buffer: u64_at(8),
            seq: u32_at(16),
            flags: u32_at(20),
            width: u32_at(24),
            height: u32_at(28),
            stride: u32_at(32),
            offset: u32_at(36),
            fourcc: u32_at(40),
            refresh_mhz: u32_at(44),
            modifier: u64_at(48),
            time_ns: u64_at(56),
        })
    }

    pub fn ready(showing: bool, refresh_mhz: u32) -> Packet {
        Packet {
            magic: MAGIC_READY,
            version: PROTOCOL_VERSION,
            flags: if showing { FLAG_SHOWING } else { 0 },
            refresh_mhz,
            ..Default::default()
        }
    }

    pub fn released(buffer: u64, seq: u32, time_ns: u64, has_fence: bool) -> Packet {
        Packet {
            magic: MAGIC_RELEASED,
            version: PROTOCOL_VERSION,
            buffer,
            seq,
            flags: if has_fence { FLAG_RELEASE_FENCE } else { 0 },
            time_ns,
            ..Default::default()
        }
    }
}

fn fourcc_text(fourcc: u32) -> String {
    fourcc.to_le_bytes().iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '?' }).collect()
}

// ---- AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS -----------------------------------------------------------------------------

/// Binds and listens on an `AF_UNIX` `SOCK_SEQPACKET` address (`@name` for abstract namespace, or a filesystem path).
pub fn listen_seqpacket(addr: &str) -> std::io::Result<OwnedFd> {
    if addr.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty scanout socket address"));
    }
    // SAFETY: creates a nonblocking cloexec UNIX seqpacket socket.
    let raw =
        unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: zero-initialized sockaddr_un filled below.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let max_path = sa.sun_path.len();
    let sun_path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);

    let addr_len = if let Some(abstract_name) = addr.strip_prefix('@') {
        let bytes = abstract_name.as_bytes();
        if bytes.is_empty() || 1 + bytes.len() > max_path {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "abstract socket name out of range"));
        }
        sa.sun_path[0] = 0;
        for (i, &b) in bytes.iter().enumerate() {
            sa.sun_path[1 + i] = b as libc::c_char;
        }
        sun_path_offset + 1 + bytes.len()
    } else {
        let bytes = addr.as_bytes();
        if bytes.len() >= max_path || bytes.contains(&0) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket path out of range"));
        }
        let _ = std::fs::remove_file(addr);
        for (i, &b) in bytes.iter().enumerate() {
            sa.sun_path[i] = b as libc::c_char;
        }
        sun_path_offset + bytes.len() + 1
    };

    // SAFETY: `sa` is initialized through `addr_len` bytes.
    if unsafe { libc::bind(fd.as_raw_fd(), (&sa as *const libc::sockaddr_un).cast(), addr_len as libc::socklen_t) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: valid bound socket.
    if unsafe { libc::listen(fd.as_raw_fd(), 4) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

/// Connects to an `AF_UNIX` `SOCK_SEQPACKET` address (`@name` or filesystem path); used by tests.
#[cfg(test)]
pub fn connect_seqpacket(addr: &str) -> std::io::Result<OwnedFd> {
    // SAFETY: creates a cloexec UNIX seqpacket socket.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: zero-initialized sockaddr_un filled below.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let sun_path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    let addr_len = if let Some(abstract_name) = addr.strip_prefix('@') {
        let bytes = abstract_name.as_bytes();
        sa.sun_path[0] = 0;
        for (i, &b) in bytes.iter().enumerate() {
            sa.sun_path[1 + i] = b as libc::c_char;
        }
        sun_path_offset + 1 + bytes.len()
    } else {
        let bytes = addr.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            sa.sun_path[i] = b as libc::c_char;
        }
        sun_path_offset + bytes.len() + 1
    };
    // SAFETY: `sa` is initialized through `addr_len`.
    if unsafe { libc::connect(fd.as_raw_fd(), (&sa as *const libc::sockaddr_un).cast(), addr_len as libc::socklen_t) }
        != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

enum RecvPacket {
    Eof,
    WouldBlock,
    Msg(Packet, Option<OwnedFd>),
    Proto(ProtoError),
    Io(std::io::Error),
}

/// Sends one 64-byte packet with an optional single file descriptor over `SCM_RIGHTS`.
pub fn send_packet(fd: RawFd, pkt: &Packet, attach_fd: Option<RawFd>) -> std::io::Result<()> {
    let bytes = pkt.encode();
    let mut iov = libc::iovec { iov_base: bytes.as_ptr() as *mut libc::c_void, iov_len: bytes.len() };
    // SAFETY: CMSG_SPACE for one RawFd.
    const SPACE: usize = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
    let mut cbuf = [0u64; SPACE.div_ceil(8)];
    // SAFETY: zeroed msghdr filled below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some(raw_fd) = attach_fd {
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = SPACE as _;
        // SAFETY: `msg` holds a properly aligned control buffer of `SPACE` bytes.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                &raw_fd as *const RawFd as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<RawFd>(),
            );
            msg.msg_controllen = (*cmsg).cmsg_len;
        }
    }
    loop {
        // SAFETY: valid msghdr referencing live `iov` and `cbuf`.
        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n as usize != PACKET_LEN {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "short seqpacket send"));
        }
        return Ok(());
    }
}

/// Receives one 64-byte packet and at most one `SCM_RIGHTS` file descriptor, closing any excess fds on error.
fn recv_packet(fd: RawFd) -> RecvPacket {
    let mut bytes = [0u8; PACKET_LEN];
    let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    // Space for up to 4 fds so we can receive and close excess fds cleanly if a peer violates the protocol.
    // SAFETY: CMSG_SPACE for 4 RawFds.
    const SPACE: usize = unsafe { libc::CMSG_SPACE((4 * std::mem::size_of::<RawFd>()) as u32) as usize };
    let mut cbuf = [0u64; SPACE.div_ceil(8)];
    // SAFETY: zeroed msghdr filled below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = SPACE as _;

    let n = loop {
        // SAFETY: valid msghdr with live buffers; MSG_CMSG_CLOEXEC ensures received fds are cloexec.
        let r = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return RecvPacket::WouldBlock;
            }
            return RecvPacket::Io(e);
        }
        break r as usize;
    };

    // Keep at most one descriptor and close extras immediately, even on a malformed packet.
    let mut received = None;
    let mut fd_count = 0;
    // SAFETY: walks valid cmsg headers returned by the kernel in `msg`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_len = ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = data_len / std::mem::size_of::<RawFd>();
                let data = libc::CMSG_DATA(cmsg);
                for i in 0..count {
                    let mut raw_fd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        data.add(i * std::mem::size_of::<RawFd>()),
                        &mut raw_fd as *mut RawFd as *mut u8,
                        std::mem::size_of::<RawFd>(),
                    );
                    if raw_fd >= 0 {
                        let owned = OwnedFd::from_raw_fd(raw_fd);
                        fd_count += 1;
                        if received.is_none() {
                            received = Some(owned);
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if n == 0 {
        return RecvPacket::Eof;
    }
    if (msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
        return RecvPacket::Proto(ProtoError::Truncated);
    }
    if n != PACKET_LEN {
        return RecvPacket::Proto(ProtoError::BadLen(n));
    }
    if fd_count > 1 {
        return RecvPacket::Proto(ProtoError::BadFdCount { expected: 1, got: fd_count });
    }
    match Packet::decode(&bytes) {
        Ok(pkt) => RecvPacket::Msg(pkt, received),
        Err(e) => RecvPacket::Proto(e),
    }
}

// ---- KMS scanout backend abstraction ---------------------------------------------------------------------------------

/// Backend operations for importing DMA-BUF framebuffers and flipping them atomically.
pub trait ScanoutBackend: Send + 'static {
    fn showing(&self) -> bool;
    fn refresh_mhz(&self) -> u32;
    fn hdr_caps(&self) -> u32;
    fn test_hdr(&self, fb: u32) -> u32;
    #[allow(clippy::too_many_arguments)]
    fn import_buffer(
        &mut self,
        dmabuf_fd: RawFd,
        width: u32,
        height: u32,
        stride: u32,
        offset: u32,
        fourcc: u32,
        modifier: u64,
    ) -> std::io::Result<ImportedFb>;
    fn destroy_buffer(&mut self, fb: ImportedFb);
    fn flip(&mut self, fb_id: u32, in_fence_fd: Option<RawFd>, transfer: u32) -> std::io::Result<Option<OwnedFd>>;
    fn restore(&mut self) -> Option<OwnedFd>;
    /// Restores the panel to a clean blank framebuffer, optionally waiting briefly on `wait_fence` if KMS reports
    /// `EBUSY` while a previous flip is still latching. Defaults to [`Self::restore`].
    fn restore_with_fence(&mut self, _wait_fence: Option<RawFd>) -> Option<OwnedFd> {
        self.restore()
    }
    fn fence_completed(&self, fd: RawFd) -> bool;
    /// True when each commit's `out_fence` signals when THAT commit's buffer finishes being read by the display
    /// controller (Qualcomm `msm_drm` CRTC `output_fence` / `CrtcSdeOutputFence`, which signals at `ctl_done_irq` /
    /// `PP_DONE`). When true, replacing `prev` releases `prev` with `prev.out_fence` instead of waiting on Commit N's
    /// `out_fence` (~2 VBlanks later). Standard video-mode DRM (`OUT_FENCE_PTR`) returns false.
    fn out_fence_releases_self(&self) -> bool {
        false
    }
}

/// Read-only probe checking whether `/dev/dri/card*` exposes Qualcomm `msm_drm`'s CRTC `"output_fence"` property
/// (matching `display.rs`'s `pick_atomic_fence` selection of `AtomicFenceKind::CrtcSdeOutputFence`).
fn probe_sde_output_fence() -> bool {
    use xh_core::ioctl::{ioctl, iow, iowr};

    #[repr(C)]
    #[derive(Default)]
    struct SetClientCap {
        capability: u64,
        value: u64,
    }
    #[repr(C)]
    #[derive(Default)]
    struct CardRes {
        fb_id_ptr: u64,
        crtc_id_ptr: u64,
        connector_id_ptr: u64,
        encoder_id_ptr: u64,
        count_fbs: u32,
        count_crtcs: u32,
        count_connectors: u32,
        count_encoders: u32,
        min_width: u32,
        max_width: u32,
        min_height: u32,
        max_height: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ObjGetProperties {
        props_ptr: u64,
        prop_values_ptr: u64,
        count_props: u32,
        obj_id: u32,
        obj_type: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct GetProperty {
        values_ptr: u64,
        enum_blob_ptr: u64,
        prop_id: u32,
        flags: u32,
        name: [u8; 32],
        count_values: u32,
        count_enum_blobs: u32,
    }

    const DRM_SET_CLIENT_CAP: u32 = iow(b'd', 0x0d, std::mem::size_of::<SetClientCap>());
    const DRM_GETRESOURCES: u32 = iowr(b'd', 0xa0, std::mem::size_of::<CardRes>());
    const DRM_GETPROPERTY: u32 = iowr(b'd', 0xaa, std::mem::size_of::<GetProperty>());
    const DRM_OBJ_GETPROPERTIES: u32 = iowr(b'd', 0xb9, std::mem::size_of::<ObjGetProperties>());
    const CLIENT_CAP_ATOMIC: u64 = 3;
    const OBJECT_CRTC: u32 = 0xcccc_cccc;

    if !display::drm_atomic_ready() {
        return false;
    }

    for idx in 0..4 {
        let Ok(path) = std::ffi::CString::new(format!("/dev/dri/card{idx}")) else { continue };
        // SAFETY: read-only cloexec open on DRM card node; does not acquire DRM master.
        let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if raw < 0 {
            continue;
        }
        // SAFETY: fresh descriptor owned here and closed on drop.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut cap = SetClientCap { capability: CLIENT_CAP_ATOMIC, value: 1 };
        // SAFETY: valid SetClientCap struct for DRM_IOCTL_SET_CLIENT_CAP.
        if unsafe { ioctl(fd.as_raw_fd(), DRM_SET_CLIENT_CAP, &mut cap) }.is_err() {
            continue;
        }
        let mut res = CardRes::default();
        // SAFETY: zeroed CardRes to query counts.
        if unsafe { ioctl(fd.as_raw_fd(), DRM_GETRESOURCES, &mut res) }.is_err() || res.count_crtcs == 0 {
            continue;
        }
        let mut crtcs = vec![0u32; (res.count_crtcs as usize).min(32)];
        let mut fbs = vec![0u32; (res.count_fbs as usize).min(64)];
        let mut conns = vec![0u32; (res.count_connectors as usize).min(32)];
        let mut encs = vec![0u32; (res.count_encoders as usize).min(32)];
        res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        res.count_crtcs = crtcs.len() as u32;
        res.fb_id_ptr = fbs.as_mut_ptr() as u64;
        res.count_fbs = fbs.len() as u32;
        res.connector_id_ptr = conns.as_mut_ptr() as u64;
        res.count_connectors = conns.len() as u32;
        res.encoder_id_ptr = encs.as_mut_ptr() as u64;
        res.count_encoders = encs.len() as u32;
        // SAFETY: pointers in `res` reference live vectors for the duration of the ioctl.
        if unsafe { ioctl(fd.as_raw_fd(), DRM_GETRESOURCES, &mut res) }.is_err() {
            continue;
        }
        for &crtc_id in crtcs.iter().take(res.count_crtcs as usize) {
            let mut obj = ObjGetProperties { obj_id: crtc_id, obj_type: OBJECT_CRTC, ..Default::default() };
            // SAFETY: count query for CRTC properties.
            if unsafe { ioctl(fd.as_raw_fd(), DRM_OBJ_GETPROPERTIES, &mut obj) }.is_err() || obj.count_props == 0 {
                continue;
            }
            let n = (obj.count_props as usize).min(128);
            let mut prop_ids = vec![0u32; n];
            let mut prop_vals = vec![0u64; n];
            obj.props_ptr = prop_ids.as_mut_ptr() as u64;
            obj.prop_values_ptr = prop_vals.as_mut_ptr() as u64;
            obj.count_props = n as u32;
            // SAFETY: pointers in `obj` reference live vectors of length `n`.
            if unsafe { ioctl(fd.as_raw_fd(), DRM_OBJ_GETPROPERTIES, &mut obj) }.is_err() {
                continue;
            }
            for &prop_id in prop_ids.iter().take(obj.count_props as usize) {
                let mut gp = GetProperty { prop_id, ..Default::default() };
                // SAFETY: valid GetProperty struct querying only the property name (count_* = 0).
                if unsafe { ioctl(fd.as_raw_fd(), DRM_GETPROPERTY, &mut gp) }.is_ok() {
                    let end = gp.name.iter().position(|&b| b == 0).unwrap_or(gp.name.len());
                    if &gp.name[..end] == b"output_fence" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Real DRM/KMS backend backed by `crate::display`.
pub struct DrmScanoutBackend {
    refresh_mhz: u32,
    kgsl: Option<Arc<KgslBoost>>,
    sde_output_fence: bool,
}

impl DrmScanoutBackend {
    pub fn new(panel_hz: u32, kgsl: Option<Arc<KgslBoost>>) -> Self {
        Self { refresh_mhz: panel_hz.saturating_mul(1000), kgsl, sde_output_fence: probe_sde_output_fence() }
    }
}

impl ScanoutBackend for DrmScanoutBackend {
    fn hdr_caps(&self) -> u32 {
        display::hdr_caps()
    }
    fn test_hdr(&self, fb: u32) -> u32 {
        display::test_hdr_buffer(fb)
    }
    fn showing(&self) -> bool {
        display::drm_scanout_ready()
    }

    fn refresh_mhz(&self) -> u32 {
        self.refresh_mhz
    }

    fn import_buffer(
        &mut self,
        dmabuf_fd: RawFd,
        width: u32,
        height: u32,
        stride: u32,
        offset: u32,
        fourcc: u32,
        modifier: u64,
    ) -> std::io::Result<ImportedFb> {
        display::import_dma_buf(dmabuf_fd, width, height, stride, offset, fourcc, modifier)
    }

    fn destroy_buffer(&mut self, fb: ImportedFb) {
        display::destroy_dma_buf(fb);
    }

    fn flip(&mut self, fb_id: u32, in_fence_fd: Option<RawFd>, transfer: u32) -> std::io::Result<Option<OwnedFd>> {
        let out = display::flip_dma_buf(fb_id, in_fence_fd, transfer)?;
        if let Some(k) = &self.kgsl {
            k.on_frame();
        }
        Ok(out)
    }

    fn restore(&mut self) -> Option<OwnedFd> {
        display::restore_dumb_fb()
    }

    fn restore_with_fence(&mut self, wait_fence: Option<RawFd>) -> Option<OwnedFd> {
        display::blank_dumb_fb(wait_fence)
    }

    fn fence_completed(&self, fd: RawFd) -> bool {
        display::fence_completed(fd)
    }

    fn out_fence_releases_self(&self) -> bool {
        self.sde_output_fence
    }
}

/// Favors `xh-ik-scanout` under normal CFS (`SCHED_OTHER`, `nice -8`, `uclamp.min = 768`, never realtime) so KMS
/// atomic flip commits and `RELEASED` replies wake immediately on Big/Prime cores instead of stalling on idle
/// E-cores. Best-effort: ignored on hosts without uclamp or `CAP_SYS_NICE`.
fn boost_scanout_thread() {
    // SAFETY: gettid and setpriority of this thread only (stays SCHED_OTHER).
    unsafe { libc::setpriority(libc::PRIO_PROCESS, libc::gettid() as libc::id_t, -8) };
    // SCHED_FLAG_KEEP_POLICY (0x08) | SCHED_FLAG_KEEP_PARAMS (0x10) | SCHED_FLAG_UTIL_CLAMP_MIN (0x20)
    const FLAGS: u64 = 0x08 | 0x10 | 0x20;
    const SCANOUT_UCLAMP_MIN: u32 = 768;
    let set = loop {
        if crate::task::sched_setattr_uclamp(0, FLAGS, SCANOUT_UCLAMP_MIN, 0) == 0 {
            break Ok(());
        }
        let e = xh_core::sys::errno();
        if e != libc::EINTR {
            break Err(e);
        }
    };
    // The readback, said once a thread start (one line a session): what the kernel actually gave this thread.
    let got = read_this_thread_sched();
    let line = scanout_sched_line(set, got, -8, SCANOUT_UCLAMP_MIN);
    logi!("{}", line);
}

/// (policy, nice, uclamp.min) of the calling thread, from `sched_getattr`.
fn read_this_thread_sched() -> Option<(u32, i32, u32)> {
    #[repr(C)]
    #[derive(Default)]
    struct Attr {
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
    let mut a = Attr::default();
    // SAFETY: sched_getattr of the calling thread (0) fills at most size_of::<Attr>() bytes of `a`.
    let r = unsafe { libc::syscall(libc::SYS_sched_getattr, 0, &mut a as *mut Attr, std::mem::size_of::<Attr>(), 0) };
    (r == 0).then_some((a.policy, a.nice, a.util_min))
}

/// The scanout thread's boost line: ok when the policy is SCHED_OTHER (0) and nice and uclamp.min took.
fn scanout_sched_line(set: Result<(), i32>, got: Option<(u32, i32, u32)>, nice: i32, uclamp: u32) -> String {
    match (set, got) {
        (_, Some((policy, n, u))) if policy == 0 && n == nice && u == uclamp => {
            format!("ikernel: scanout: thread sched ok: SCHED_OTHER nice {n} uclamp.min {u}")
        }
        (set, Some((policy, n, u))) => format!(
            "ikernel: scanout: thread sched off: policy {policy} nice {n} (want {nice}) uclamp.min {u} (want {uclamp}){}",
            set.err().map(|e| format!(", sched_setattr errno {e}")).unwrap_or_default()
        ),
        (_, None) => "ikernel: scanout: thread sched unreadable (sched_getattr failed)".to_owned(),
    }
}

// ---- Connection state machine ----------------------------------------------------------------------------------------

struct CachedBuffer {
    fb: ImportedFb,
    /// Kept open until the DRM framebuffer is destroyed (PROTOCOL.md).
    _dmabuf: OwnedFd,
}

struct ShownFrame {
    buffer: u64,
    seq: u32,
    shown_ns: u64,
    /// The original KMS descriptor. Even after an EBUSY retry observes completion, Qualcomm
    /// command mode needs this frame's own PP_DONE fence for RELEASED.
    out_fence: Option<OwnedFd>,
    fence_signaled: bool,
}

struct PendingFrame {
    transfer: u32,
    buffer: u64,
    seq: u32,
    acquire_fence: Option<OwnedFd>,
}

struct RetiringBuffer {
    buf: CachedBuffer,
    fence: Option<OwnedFd>,
}

#[derive(Default)]
struct ScanoutStats {
    since_ns: u64,
    flipped: u32,
    skipped: u32,
    dropped: u32,
    ebusy: u32,
}

impl ScanoutStats {
    fn maybe_log(&mut self, control: Option<&ControlReporter>) {
        let now = xh_core::time::monotonic_ns();
        if self.since_ns == 0 {
            self.since_ns = now;
            return;
        }
        if now.saturating_sub(self.since_ns) >= 10_000_000_000 {
            if self.flipped > 0 || self.skipped > 0 || self.dropped > 0 {
                let line = format!(
                    "ikernel: scanout: {} frames flipped ({} skipped, {} dropped, {} ebusy) in 10 s",
                    self.flipped, self.skipped, self.dropped, self.ebusy
                );
                logi!("{}", line);
                if let Some(c) = control {
                    let elapsed_s = now.saturating_sub(self.since_ns) as f64 / 1_000_000_000.0;
                    let fps = if elapsed_s > 0.0 { f64::from(self.flipped) / elapsed_s } else { 0.0 };
                    c.record_line(&line);
                    c.report(|r| r.display.fps = Some(fps));
                }
            }
            *self = ScanoutStats { since_ns: now, ..Default::default() };
        }
    }
}

struct ReadySignal {
    reported: bool,
    on_ready: Box<dyn FnMut() + Send>,
    control: Option<ControlReporter>,
}

impl ReadySignal {
    fn new(on_ready: Box<dyn FnMut() + Send>) -> Self {
        Self { reported: false, on_ready, control: None }
    }

    fn default_session() -> Self {
        Self::new(Box::new(|| {
            crate::session::guest_frame(true);
        }))
    }

    fn with_control(mut self, control: Option<ControlReporter>) -> Self {
        self.control = control;
        self
    }

    fn notify_once(&mut self) {
        if !self.reported {
            self.reported = true;
            (self.on_ready)();
        }
    }
}

struct Connection {
    fd: OwnedFd,
    hello_done: bool,
    hdr_caps: u32,
    hdr_checked: bool,
    require_linear: bool,
    last_sent_showing: Option<bool>,
    buffers: HashMap<u64, CachedBuffer>,
    failed_buffers: HashSet<u64>,
    forgotten_active: HashMap<u64, CachedBuffer>,
    retiring: Vec<RetiringBuffer>,
    on_screen: Option<ShownFrame>,
    pending: Option<PendingFrame>,
    /// Out-fence of the blank/restore KMS commit issued on lock (`showing: true -> false`).
    /// While unsignaled, the first post-unlock frame waits in `pending` until this blank boundary retires.
    blank_fence: Option<OwnedFd>,
    waiting_busy: bool,
    flip_err_logged: bool,
    stats: ScanoutStats,
    kms_owner: Arc<AtomicBool>,
}

impl Connection {
    fn new(fd: OwnedFd, kms_owner: Arc<AtomicBool>) -> Self {
        Self {
            fd,
            hello_done: false,
            hdr_caps: 0,
            hdr_checked: false,
            require_linear: false,
            last_sent_showing: None,
            buffers: HashMap::new(),
            failed_buffers: HashSet::new(),
            forgotten_active: HashMap::new(),
            retiring: Vec::new(),
            on_screen: None,
            pending: None,
            blank_fence: None,
            waiting_busy: false,
            flip_err_logged: false,
            stats: ScanoutStats::default(),
            kms_owner,
        }
    }

    fn send_ready(&mut self, showing: bool, refresh_mhz: u32) -> std::io::Result<()> {
        let mut pkt = Packet::ready(showing, refresh_mhz);
        pkt.flags |= self.hdr_caps;
        if self.require_linear {
            pkt.flags |= FLAG_REQUIRE_LINEAR;
        }
        send_packet(self.fd.as_raw_fd(), &pkt, None)?;
        self.last_sent_showing = Some(showing);
        Ok(())
    }

    fn send_released(&self, buffer: u64, seq: u32, time_ns: u64, fence: Option<&OwnedFd>) -> std::io::Result<()> {
        let pkt = Packet::released(buffer, seq, time_ns, fence.is_some());
        send_packet(self.fd.as_raw_fd(), &pkt, fence.map(|f| f.as_raw_fd()))
    }

    fn reap_retiring(&mut self, backend: &mut dyn ScanoutBackend) {
        let mut i = 0;
        while i < self.retiring.len() {
            let done = match &self.retiring[i].fence {
                None => true,
                Some(f) => backend.fence_completed(f.as_raw_fd()),
            };
            if done {
                let r = self.retiring.swap_remove(i);
                backend.destroy_buffer(r.buf.fb);
            } else {
                i += 1;
            }
        }
    }

    fn pending_out_fence(&self) -> Option<&OwnedFd> {
        self.on_screen.as_ref().filter(|frame| !frame.fence_signaled)?.out_fence.as_ref()
    }

    fn release_all_held(&mut self, backend: &mut dyn ScanoutBackend) {
        if let Some(p) = self.pending.take() {
            let _ = self.send_released(p.buffer, p.seq, 0, p.acquire_fence.as_ref());
        }
        let wait_fence = self.pending_out_fence().map(AsRawFd::as_raw_fd);
        if let Some(shown) = self.on_screen.take() {
            let restore_fence = backend.restore_with_fence(wait_fence);
            self.kms_owner.store(false, Ordering::Release);
            self.blank_fence = restore_fence.as_ref().and_then(|f| f.try_clone().ok());
            let _ = self.send_released(shown.buffer, shown.seq, shown.shown_ns, restore_fence.as_ref());
            if let Some(fbuf) = self.forgotten_active.remove(&shown.buffer) {
                self.retiring.push(RetiringBuffer { buf: fbuf, fence: restore_fence });
            }
        } else {
            self.kms_owner.store(false, Ordering::Release);
            if self.blank_fence.as_ref().is_some_and(|f| backend.fence_completed(f.as_raw_fd())) {
                self.blank_fence = None;
            }
        }
        self.reap_retiring(backend);
        self.waiting_busy = false;
    }

    fn try_commit_pending(
        &mut self,
        backend: &mut dyn ScanoutBackend,
        showing: bool,
        ready: &mut ReadySignal,
    ) -> std::io::Result<()> {
        let Some(p) = self.pending.take() else { return Ok(()) };
        if !showing {
            self.stats.dropped += 1;
            self.send_released(p.buffer, p.seq, 0, p.acquire_fence.as_ref())?;
            return Ok(());
        }
        if let Some(ref bf) = self.blank_fence {
            if backend.fence_completed(bf.as_raw_fd()) {
                self.blank_fence = None;
                self.reap_retiring(backend);
            } else {
                // Wait for the blank/retire boundary before latching the first post-unlock frame so there is
                // zero stale-frame flash on unlock.
                self.pending = Some(p);
                return Ok(());
            }
        }
        let fb_id = match self.buffers.get(&p.buffer).or_else(|| self.forgotten_active.get(&p.buffer)) {
            Some(c)
                if p.transfer == 0
                    || (self.hdr_checked
                        && c.fb.fourcc == u32::from_le_bytes(*b"AB30")
                        && self.hdr_caps & p.transfer != 0) =>
            {
                c.fb.fb_id
            }
            _ => {
                self.stats.dropped += 1;
                self.send_released(p.buffer, p.seq, 0, p.acquire_fence.as_ref())?;
                return Ok(());
            }
        };
        let had_acquire = p.acquire_fence.is_some();
        // Claim KMS ownership before the atomic flip ioctl so `panel.rs` cannot contend for KMS planes mid-commit.
        if self.on_screen.is_none() {
            self.kms_owner.store(true, Ordering::Release);
        }
        match backend.flip(fb_id, p.acquire_fence.as_ref().map(|f| f.as_raw_fd()), p.transfer) {
            Ok(out_fence) => {
                // Close acquire fence after commit (dropped with `p`).
                drop(p.acquire_fence);
                self.waiting_busy = false;
                self.flip_err_logged = false;
                let now_ns = xh_core::time::monotonic_ns();
                self.stats.flipped += 1;
                self.kms_owner.store(true, Ordering::Release);
                ready.notify_once();
                let self_release = backend.out_fence_releases_self();
                if self.on_screen.is_none() && self.stats.flipped == 1 {
                    logi!(
                        "ikernel: scanout: first flip committed (fb={}, acquire_fence={}, out_fence={}, release_fence={})",
                        fb_id,
                        if had_acquire { "yes" } else { "no" },
                        if out_fence.is_some() { "yes" } else { "no" },
                        if self_release { "prev(sde_output_fence)" } else { "next(drm_out_fence)" }
                    );
                }
                let prev = self.on_screen.replace(ShownFrame {
                    buffer: p.buffer,
                    seq: p.seq,
                    shown_ns: now_ns,
                    out_fence,
                    fence_signaled: false,
                });
                if let Some(prev) = prev {
                    // SCM_RIGHTS duplicates the borrowed fence for the peer. SDE can then move
                    // its own fence to retirement. Video mode borrows the replacing commit's
                    // fence, which must stay with the new frame for EBUSY and blanking.
                    let own_fence = if self_release { prev.out_fence } else { None };
                    let release_fence = own_fence.as_ref().or_else(|| self.pending_out_fence());
                    self.send_released(prev.buffer, prev.seq, prev.shown_ns, release_fence)?;
                    if let Some(fbuf) = self.forgotten_active.remove(&prev.buffer) {
                        let retire_fence = own_fence.or_else(|| self.pending_out_fence()?.try_clone().ok());
                        self.retiring.push(RetiringBuffer { buf: fbuf, fence: retire_fence });
                    }
                }
                self.reap_retiring(backend);
                self.stats.maybe_log(ready.control.as_ref());
                Ok(())
            }
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                if self.on_screen.is_none() {
                    self.kms_owner.store(false, Ordering::Release);
                }
                self.stats.ebusy += 1;
                self.pending = Some(p);
                self.waiting_busy = true;
                Ok(())
            }
            Err(e) => {
                if self.on_screen.is_none() {
                    self.kms_owner.store(false, Ordering::Release);
                }
                if p.transfer != 0 {
                    self.hdr_caps &= !p.transfer;
                    self.send_ready(showing, backend.refresh_mhz())?;
                }
                if !self.flip_err_logged {
                    loge!("ikernel: scanout: atomic flip failed ({}): releasing frames", e);
                    self.flip_err_logged = true;
                }
                self.stats.dropped += 1;
                self.send_released(p.buffer, p.seq, 0, p.acquire_fence.as_ref())
            }
        }
    }

    fn handle_packet(
        &mut self,
        pkt: Packet,
        fd: Option<OwnedFd>,
        backend: &mut dyn ScanoutBackend,
        showing_allowed: bool,
        ready: &mut ReadySignal,
    ) -> Result<(), String> {
        let showing = showing_allowed && backend.showing();
        if !self.hello_done {
            if pkt.magic != MAGIC_HELLO {
                return Err(ProtoError::UnexpectedOrder.to_string());
            }
            if fd.is_some() {
                return Err(ProtoError::BadFdCount { expected: 0, got: 1 }.to_string());
            }
            self.hello_done = true;
            self.hdr_caps = backend.hdr_caps();
            logi!(
                "ikernel: scanout: HELLO {}x{} fourcc {} refresh {} mHz (showing={})",
                pkt.width,
                pkt.height,
                fourcc_text(pkt.fourcc),
                pkt.refresh_mhz,
                showing
            );
            self.send_ready(showing, backend.refresh_mhz()).map_err(|e| format!("send READY: {e}"))?;
            return Ok(());
        }

        match pkt.magic {
            MAGIC_HELLO => Err("duplicate HELLO".into()),
            MAGIC_BUFFER => {
                let Some(dmabuf) = fd else {
                    return Err(ProtoError::BadFdCount { expected: 1, got: 0 }.to_string());
                };
                if pkt.width == 0 || pkt.height == 0 || pkt.stride == 0 {
                    if self.failed_buffers.insert(pkt.buffer) {
                        loge!(
                            "ikernel: scanout: buffer {} invalid geometry {}x{} stride {}",
                            pkt.buffer,
                            pkt.width,
                            pkt.height,
                            pkt.stride
                        );
                    }
                    return Ok(());
                }
                if pkt.flags == 2 {
                    // One disposable gralloc allocation, before Reims chooses a swapchain.
                    if pkt.buffer == 0
                        || pkt.fourcc != u32::from_le_bytes(*b"AB30")
                        || !self.buffers.is_empty()
                        || self.on_screen.is_some()
                    {
                        return Err("invalid HDR preflight".into());
                    }
                    let checked = if showing && self.hdr_caps != 0 {
                        match backend.import_buffer(
                            dmabuf.as_raw_fd(),
                            pkt.width,
                            pkt.height,
                            pkt.stride,
                            pkt.offset,
                            pkt.fourcc,
                            pkt.modifier,
                        ) {
                            Ok(fb) => {
                                let mask = backend.test_hdr(fb.fb_id);
                                backend.destroy_buffer(fb);
                                mask
                            }
                            Err(e) => {
                                loge!("ikernel: scanout: AB30 preflight import failed: {e}");
                                0
                            }
                        }
                    } else {
                        0
                    };
                    self.hdr_caps &= checked;
                    self.hdr_checked = true;
                    logi!("ikernel: scanout: AB30 KMS TEST_ONLY transfer mask={:#x}", self.hdr_caps);
                    let mut reply = Packet::ready(showing, backend.refresh_mhz());
                    reply.flags |= self.hdr_caps;
                    reply.buffer = pkt.buffer;
                    return send_packet(self.fd.as_raw_fd(), &reply, None)
                        .map_err(|e| format!("HDR preflight reply: {e}"));
                }
                // Replace any previous entry with the same buffer id safely.
                if let Some(old) = self.buffers.remove(&pkt.buffer) {
                    self.retire_or_destroy(pkt.buffer, old, backend);
                }
                match backend.import_buffer(
                    dmabuf.as_raw_fd(),
                    pkt.width,
                    pkt.height,
                    pkt.stride,
                    pkt.offset,
                    pkt.fourcc,
                    pkt.modifier,
                ) {
                    Ok(fb) => {
                        self.failed_buffers.remove(&pkt.buffer);
                        logi!(
                            "ikernel: scanout: imported buffer {} ({}x{} stride {} offset {} fourcc {} modifier {:#018x}) -> fb {}",
                            pkt.buffer,
                            pkt.width,
                            pkt.height,
                            pkt.stride,
                            pkt.offset,
                            fourcc_text(fb.fourcc),
                            fb.modifier,
                            fb.fb_id
                        );
                        self.buffers.insert(pkt.buffer, CachedBuffer { fb, _dmabuf: dmabuf });
                    }
                    Err(e) => {
                        if self.failed_buffers.insert(pkt.buffer) {
                            loge!(
                                "ikernel: scanout: cannot import buffer {} ({}x{} stride {} fourcc {} modifier {:#018x}): {}",
                                pkt.buffer,
                                pkt.width,
                                pkt.height,
                                pkt.stride,
                                fourcc_text(pkt.fourcc),
                                pkt.modifier,
                                e
                            );
                        }
                        if pkt.modifier != 0 && e.kind() == std::io::ErrorKind::Unsupported && !self.require_linear {
                            self.require_linear = true;
                            loge!(
                                "ikernel: scanout: modifier {:#018x} unsupported by KMS ({}); signaling linear fallback to gpu-host",
                                pkt.modifier,
                                e
                            );
                            let _ = self.send_ready(showing, backend.refresh_mhz());
                        }
                    }
                }
                Ok(())
            }
            MAGIC_FRAME => {
                if pkt.seq == 0 {
                    return Err(ProtoError::BadSeq.to_string());
                }
                let transfer = pkt.flags & !FLAG_ACQUIRE_FENCE;
                if !matches!(transfer, 0 | 2 | 4) {
                    return Err("invalid FRAME transfer".into());
                }
                let wants_fence = (pkt.flags & FLAG_ACQUIRE_FENCE) != 0;
                if wants_fence != fd.is_some() {
                    return Err(ProtoError::BadFdCount {
                        expected: usize::from(wants_fence),
                        got: usize::from(fd.is_some()),
                    }
                    .to_string());
                }
                if !showing {
                    // Reject/release frames arriving while the panel is blanked without queueing or flipping to KMS.
                    self.stats.dropped += 1;
                    self.send_released(pkt.buffer, pkt.seq, 0, fd.as_ref())
                        .map_err(|e| format!("send blanked RELEASED: {e}"))?;
                    return Ok(());
                }
                // Mailbox: if an older frame is still waiting to commit, skip and release it immediately with its
                // own acquire fence so the GPU host never overwrites an in-progress draw.
                if let Some(old) =
                    self.pending.replace(PendingFrame { transfer, buffer: pkt.buffer, seq: pkt.seq, acquire_fence: fd })
                {
                    self.stats.skipped += 1;
                    self.send_released(old.buffer, old.seq, 0, old.acquire_fence.as_ref())
                        .map_err(|e| format!("send mailbox RELEASED: {e}"))?;
                }
                if !self.waiting_busy {
                    self.try_commit_pending(backend, showing, ready).map_err(|e| format!("commit frame: {e}"))?;
                }
                Ok(())
            }
            MAGIC_FORGET => {
                if fd.is_some() {
                    return Err(ProtoError::BadFdCount { expected: 0, got: 1 }.to_string());
                }
                self.failed_buffers.remove(&pkt.buffer);
                if let Some(buf) = self.buffers.remove(&pkt.buffer) {
                    self.retire_or_destroy(pkt.buffer, buf, backend);
                }
                self.reap_retiring(backend);
                Ok(())
            }
            other => Err(ProtoError::UnknownMagic(other).to_string()),
        }
    }

    fn retire_or_destroy(&mut self, id: u64, buf: CachedBuffer, backend: &mut dyn ScanoutBackend) {
        let active = self.on_screen.as_ref().is_some_and(|s| s.buffer == id)
            || self.pending.as_ref().is_some_and(|p| p.buffer == id);
        if active {
            if let Some(prev) = self.forgotten_active.insert(id, buf) {
                backend.destroy_buffer(prev.fb);
            }
        } else if let Some(fence) = self.pending_out_fence().and_then(|f| f.try_clone().ok()) {
            self.retiring.push(RetiringBuffer { buf, fence: Some(fence) });
        } else {
            backend.destroy_buffer(buf.fb);
        }
    }

    fn teardown(mut self, backend: &mut dyn ScanoutBackend, notify_not_showing: bool) {
        if notify_not_showing && self.hello_done && self.last_sent_showing != Some(false) {
            let _ = self.send_ready(false, backend.refresh_mhz());
        }
        self.release_all_held(backend);
        for (_, c) in self.buffers.drain() {
            backend.destroy_buffer(c.fb);
        }
        for (_, c) in self.forgotten_active.drain() {
            backend.destroy_buffer(c.fb);
        }
        for r in self.retiring.drain(..) {
            backend.destroy_buffer(r.buf.fb);
        }
    }
}

// ---- Receiver thread & lifecycle -------------------------------------------------------------------------------------

/// Process-wide flag set to `true` while the DRM `ScanoutReceiver` holds a DMA-BUF frame on KMS (`on_screen.is_some()`).
/// Shared with `panel.rs` so `IDFB` software fallback frames never contend for KMS planes while scanout owns them.
pub fn drm_kms_owner() -> Arc<AtomicBool> {
    static OWNER: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    OWNER.get_or_init(|| Arc::new(AtomicBool::new(false))).clone()
}

fn drm_listening_flag() -> Arc<AtomicBool> {
    static LISTENING: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    LISTENING.get_or_init(|| Arc::new(AtomicBool::new(false))).clone()
}

/// True while a DRM `ScanoutReceiver` is listening on `@oneios-scanout`.
pub fn drm_listening() -> bool {
    drm_listening_flag().load(Ordering::Acquire)
}

/// The scanout link's listener and receiver thread.
pub struct ScanoutReceiver {
    showing: Arc<AtomicBool>,
    kms_owner: Arc<AtomicBool>,
    listening: Option<Arc<AtomicBool>>,
    kgsl_hook: Option<Arc<KgslBoost>>,
    stop: OwnedFd,
    wake: OwnedFd,
    thread: Option<JoinHandle<()>>,
    unlink_path: Option<String>,
}

fn make_eventfd() -> std::io::Result<OwnedFd> {
    // SAFETY: creates a nonblocking cloexec eventfd.
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn signal_eventfd(fd: RawFd) {
    let one: u64 = 1;
    // SAFETY: writes 8 bytes to our eventfd.
    unsafe { libc::write(fd, (&one as *const u64).cast(), 8) };
}

fn drain_eventfd(fd: RawFd) {
    let mut v: u64 = 0;
    // SAFETY: drains 8 bytes from our nonblocking eventfd.
    unsafe { libc::read(fd, (&mut v as *mut u64).cast(), 8) };
}

impl ScanoutReceiver {
    /// Binds and listens on `addr` (`@oneios-scanout` or a filesystem path) synchronously before returning, then
    /// starts the receiver thread on the DRM KMS backend.
    pub fn start_drm(addr: &str, panel_hz: u32, kgsl: Option<Arc<KgslBoost>>) -> std::io::Result<Self> {
        Self::start_drm_with_control(addr, panel_hz, kgsl, None)
    }

    /// Binds and listens on `addr` on the DRM KMS backend with an optional `ControlReporter` for FPS telemetry.
    pub fn start_drm_with_control(
        addr: &str,
        panel_hz: u32,
        kgsl: Option<Arc<KgslBoost>>,
        control: Option<ControlReporter>,
    ) -> std::io::Result<Self> {
        let listening = drm_listening_flag();
        let ready = ReadySignal::default_session().with_control(control);
        let mut rx = Self::start_with_backend_owner_ready(
            addr,
            Box::new(DrmScanoutBackend::new(panel_hz, kgsl.clone())),
            drm_kms_owner(),
            ready,
        )?;
        listening.store(true, Ordering::Release);
        rx.listening = Some(listening);
        if let Some(k) = kgsl {
            rx.attach_kgsl_power_hook(k);
        }
        Ok(rx)
    }

    /// Subscribes this receiver to `KgslBoost`'s `IDPW` display-power events so lock (`false`) blanks KMS to solid
    /// black and releases held frames cleanly, and unlock (`true`) resumes scanout cleanly without stale-frame flashes.
    pub fn attach_kgsl_power_hook(&mut self, kgsl: Arc<KgslBoost>) {
        if let Ok(wake_fd) = self.wake.try_clone() {
            let showing = self.showing.clone();
            kgsl.set_display_power_hook(Box::new(move |on| {
                showing.store(on, Ordering::Release);
                signal_eventfd(wake_fd.as_raw_fd());
            }));
            self.kgsl_hook = Some(kgsl);
        }
    }

    /// Starts the receiver on `addr` using a custom `ScanoutBackend` (for unit tests).
    pub fn start_with_backend(addr: &str, backend: Box<dyn ScanoutBackend>) -> std::io::Result<Self> {
        Self::start_with_backend_owner(addr, backend, Arc::new(AtomicBool::new(false)))
    }

    /// Starts the receiver on `addr` using a custom `ScanoutBackend` and shared KMS-ownership flag.
    pub fn start_with_backend_owner(
        addr: &str,
        backend: Box<dyn ScanoutBackend>,
        kms_owner: Arc<AtomicBool>,
    ) -> std::io::Result<Self> {
        Self::start_with_backend_owner_ready(addr, backend, kms_owner, ReadySignal::default_session())
    }

    #[cfg(test)]
    fn start_with_backend_and_ready(
        addr: &str,
        backend: Box<dyn ScanoutBackend>,
        on_first_flip: Box<dyn FnMut() + Send>,
    ) -> std::io::Result<Self> {
        Self::start_with_backend_owner_ready(
            addr,
            backend,
            Arc::new(AtomicBool::new(false)),
            ReadySignal::new(on_first_flip),
        )
    }

    fn start_with_backend_owner_ready(
        addr: &str,
        backend: Box<dyn ScanoutBackend>,
        kms_owner: Arc<AtomicBool>,
        ready: ReadySignal,
    ) -> std::io::Result<Self> {
        let listen = listen_seqpacket(addr)?;
        let stop = make_eventfd()?;
        let wake = make_eventfd()?;
        let stop_rx = stop.try_clone()?;
        let wake_rx = wake.try_clone()?;
        let showing = Arc::new(AtomicBool::new(true));
        let showing_rx = showing.clone();
        let owner_rx = kms_owner.clone();
        let addr_owned = addr.to_owned();
        let unlink_path = (!addr.starts_with('@')).then(|| addr.to_owned());

        let thread = std::thread::Builder::new().name("xh-ik-scanout".into()).spawn(move || {
            logi!("ikernel: scanout: listening on {}", addr_owned);
            receiver_main(listen, stop_rx, wake_rx, showing_rx, owner_rx, backend, ready);
        })?;

        Ok(Self { showing, kms_owner, listening: None, kgsl_hook: None, stop, wake, thread: Some(thread), unlink_path })
    }

    /// Returns the shared atomic flag indicating whether this receiver currently holds a DMA-BUF on KMS.
    pub fn kms_owner(&self) -> Arc<AtomicBool> {
        self.kms_owner.clone()
    }

    /// Updates whether xnuhost currently owns the panel; wakes the receiver thread to send `READY` if connected.
    pub fn set_showing(&self, show: bool) {
        self.showing.store(show, Ordering::Release);
        signal_eventfd(self.wake.as_raw_fd());
    }

    /// Stops the receiver thread, sends `READY` without `SHOWING` if connected, releases held frames, restores the
    /// panel framebuffer, and joins the thread. Twice is harmless.
    pub fn stop(&mut self) {
        if let Some(k) = self.kgsl_hook.take() {
            k.clear_display_power_hook();
        }
        self.showing.store(false, Ordering::Release);
        if let Some(listening) = self.listening.take() {
            listening.store(false, Ordering::Release);
        }
        signal_eventfd(self.stop.as_raw_fd());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.kms_owner.store(false, Ordering::Release);
        if let Some(p) = self.unlink_path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for ScanoutReceiver {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_nonblock(listen_fd: RawFd) -> std::io::Result<Option<OwnedFd>> {
    // SAFETY: accept4 with NULL addr/addrlen on a valid listening socket.
    let raw = unsafe {
        libc::accept4(listen_fd, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK)
    };
    if raw < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(e);
    }
    // SAFETY: fresh accepted descriptor.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(raw) }))
}

fn drain_socket_packets(
    c: &mut Connection,
    backend: &mut dyn ScanoutBackend,
    showing_allowed: bool,
    ready: &mut ReadySignal,
) -> Option<String> {
    loop {
        match recv_packet(c.fd.as_raw_fd()) {
            RecvPacket::WouldBlock => return None,
            RecvPacket::Eof => return Some("peer closed".into()),
            RecvPacket::Proto(e) => return Some(format!("protocol error: {e}")),
            RecvPacket::Io(e) => return Some(format!("read error: {e}")),
            RecvPacket::Msg(pkt, fd) => {
                if let Err(why) = c.handle_packet(pkt, fd, backend, showing_allowed, ready) {
                    return Some(why);
                }
            }
        }
    }
}

fn receiver_main(
    listen: OwnedFd,
    stop: OwnedFd,
    wake: OwnedFd,
    showing_flag: Arc<AtomicBool>,
    kms_owner: Arc<AtomicBool>,
    mut backend: Box<dyn ScanoutBackend>,
    mut ready: ReadySignal,
) {
    boost_scanout_thread();
    let mut conn: Option<Connection> = None;
    // When the blank/restore fence started blocking the first post-wake frame. A monotonic deadline
    // keeps recurring socket events from resetting the wait (poll's timeout alone would be reset).
    let mut blank_wait_start: Option<std::time::Instant> = None;

    loop {
        // If a blank/retire boundary finished since the previous iteration, clear it and commit any waiting frame.
        if let Some(c) = conn.as_mut() {
            if c.blank_fence.as_ref().is_some_and(|f| backend.fence_completed(f.as_raw_fd())) {
                c.blank_fence = None;
                c.reap_retiring(&mut *backend);
                let show = showing_flag.load(Ordering::Acquire) && backend.showing();
                if show && c.pending.is_some() && !c.waiting_busy {
                    if let Err(e) = c.try_commit_pending(&mut *backend, show, &mut ready) {
                        logi!("ikernel: scanout: connection ended (commit after blank: {})", e);
                        if let Some(old) = conn.take() {
                            old.teardown(&mut *backend, false);
                        }
                    }
                }
            }
        }

        let mut fds = [
            libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: listen.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: -1, events: 0, revents: 0 },
            libc::pollfd { fd: -1, events: 0, revents: 0 },
            libc::pollfd { fd: -1, events: 0, revents: 0 },
        ];
        let mut nfds = 3usize;
        let mut conn_slot = None;
        let mut fence_slot = None;
        let mut blank_fence_slot = None;
        let mut timeout_ms = -1i32;

        if let Some(c) = conn.as_mut() {
            conn_slot = Some(nfds);
            fds[nfds] = libc::pollfd { fd: c.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            nfds += 1;
            if c.waiting_busy {
                if let Some(f) = c.pending_out_fence() {
                    if backend.fence_completed(f.as_raw_fd()) {
                        // Already signaled: do not poll it again or poll() would return immediately in a 0-ms spin.
                        if let Some(frame) = c.on_screen.as_mut() {
                            frame.fence_signaled = true;
                        }
                        timeout_ms = 8;
                    } else {
                        fence_slot = Some(nfds);
                        fds[nfds] = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                        nfds += 1;
                    }
                } else {
                    timeout_ms = 8;
                }
            }
            if c.pending.is_some() {
                if let Some(bf) = c.blank_fence.as_ref() {
                    blank_wait_start.get_or_insert_with(std::time::Instant::now);
                    let remaining = blank_remaining_ms(blank_wait_start);
                    timeout_ms = if timeout_ms < 0 { remaining } else { timeout_ms.min(remaining) };
                    blank_fence_slot = Some(nfds);
                    fds[nfds] = libc::pollfd { fd: bf.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                    nfds += 1;
                }
            }
        }

        // SAFETY: `fds[..nfds]` are valid pollfds.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            loge!("ikernel: scanout: poll failed: {}", std::io::Error::last_os_error());
            break;
        }

        // Stop requested.
        if fds[0].revents != 0 {
            break;
        }

        // Showing state changed.
        if fds[1].revents != 0 {
            drain_eventfd(wake.as_raw_fd());
            let show = showing_flag.load(Ordering::Acquire) && backend.showing();
            let mut drop_conn = None;
            if let Some(c) = conn.as_mut() {
                if c.hello_done && c.last_sent_showing != Some(show) {
                    if !show {
                        c.release_all_held(&mut *backend);
                    } else {
                        // Drain any pre-unlock packets already sitting in the socket as blanked so stale pre-lock
                        // frames cannot sneak onto KMS across the wake boundary before READY(SHOWING) is sent.
                        drop_conn = drain_socket_packets(c, &mut *backend, false, &mut ready);
                        if drop_conn.is_none() {
                            // Lock took the old frame and its fence. Reset retry state before resuming.
                            c.waiting_busy = false;
                            c.flip_err_logged = false;
                            if c.blank_fence.as_ref().is_some_and(|f| backend.fence_completed(f.as_raw_fd())) {
                                c.blank_fence = None;
                                c.reap_retiring(&mut *backend);
                            }
                        }
                    }
                    if drop_conn.is_none() {
                        if let Err(e) = c.send_ready(show, backend.refresh_mhz()) {
                            drop_conn = Some(format!("READY: {e}"));
                        }
                    }
                }
            }
            if let Some(why) = drop_conn {
                logi!("ikernel: scanout: connection ended ({})", why);
                if let Some(old) = conn.take() {
                    old.teardown(&mut *backend, false);
                }
                continue;
            }
        }

        // Incoming connection on listener.
        if fds[2].revents & libc::POLLIN != 0 {
            while let Ok(Some(accepted)) = accept_nonblock(listen.as_raw_fd()) {
                if conn.is_some() {
                    // PROTOCOL.md: refuse a second concurrent connection at once.
                    logi!("ikernel: scanout: refusing second concurrent connection");
                    drop(accepted);
                } else {
                    logi!("ikernel: scanout: gpu host connected");
                    conn = Some(Connection::new(accepted, kms_owner.clone()));
                }
            }
        }

        // Active connection readable or hangup.
        if let Some(idx) = conn_slot {
            if fds[idx].revents != 0 {
                let mut drop_conn: Option<String> = None;
                if let Some(c) = conn.as_mut() {
                    let showing_allowed = showing_flag.load(Ordering::Acquire);
                    drop_conn = drain_socket_packets(c, &mut *backend, showing_allowed, &mut ready);
                }
                if let Some(why) = drop_conn {
                    logi!("ikernel: scanout: connection ended ({})", why);
                    if let Some(c) = &ready.control {
                        c.report(|r| r.display.fps = None);
                    }
                    if let Some(old) = conn.take() {
                        old.teardown(&mut *backend, false);
                    }
                    continue;
                }
            }
        }

        // Blank/retire boundary fence signaled while the first post-unlock frame waited in `pending`.
        if blank_fence_slot.is_some_and(|idx| fds[idx].revents != 0) {
            let mut drop_conn = None;
            if let Some(c) = conn.as_mut() {
                c.blank_fence = None;
                c.reap_retiring(&mut *backend);
                let show = showing_flag.load(Ordering::Acquire) && backend.showing();
                if show && c.pending.is_some() && !c.waiting_busy {
                    if let Err(e) = c.try_commit_pending(&mut *backend, show, &mut ready) {
                        drop_conn = Some(format!("commit after blank failed: {e}"));
                    }
                }
            }
            if let Some(why) = drop_conn {
                logi!("ikernel: scanout: connection ended ({})", why);
                if let Some(old) = conn.take() {
                    old.teardown(&mut *backend, false);
                }
                continue;
            }
        }

        if blank_fence_slot.is_none() {
            blank_wait_start = None;
        }
        // A blank/restore fence that never signals must not hold the first post-wake frame forever.
        if blank_fence_slot.is_some() && blank_wait_expired(blank_wait_start, std::time::Instant::now()) {
            let mut drop_conn = None;
            if let Some(c) = conn.as_mut() {
                if c.pending.is_some()
                    && !c.waiting_busy
                    && c.blank_fence.as_ref().is_some_and(|f| !backend.fence_completed(f.as_raw_fd()))
                {
                    logi!(
                        "ikernel: scanout: blank boundary fence still unsignaled after {} ms; retrying with the waiting frame",
                        BLANK_FENCE_WAIT_MS
                    );
                    c.blank_fence = None;
                    blank_wait_start = None;
                    c.reap_retiring(&mut *backend);
                    let show = showing_flag.load(Ordering::Acquire) && backend.showing();
                    if show {
                        if let Err(e) = c.try_commit_pending(&mut *backend, show, &mut ready) {
                            drop_conn = Some(format!("commit after blank timeout failed: {e}"));
                        }
                    }
                }
            }
            if let Some(why) = drop_conn {
                logi!("ikernel: scanout: connection ended ({})", why);
                if let Some(old) = conn.take() {
                    old.teardown(&mut *backend, false);
                }
                continue;
            }
        }

        // Out-fence signaled (or fallback timeout elapsed) while a pending frame waited after EBUSY.
        let (retry_busy, fence_ready) = match fence_slot {
            Some(idx) => {
                let ready_ev = fds[idx].revents != 0;
                (ready_ev, ready_ev)
            }
            None => (r == 0 && conn.as_ref().is_some_and(|c| c.waiting_busy), false),
        };
        if retry_busy {
            let mut drop_conn = None;
            if let Some(c) = conn.as_mut() {
                if fence_ready {
                    if let Some(frame) = c.on_screen.as_mut() {
                        frame.fence_signaled = true;
                    }
                }
                c.waiting_busy = false;
                let show = showing_flag.load(Ordering::Acquire) && backend.showing();
                if let Err(e) = c.try_commit_pending(&mut *backend, show, &mut ready) {
                    drop_conn = Some(format!("commit retry failed: {e}"));
                }
            }
            if let Some(why) = drop_conn {
                logi!("ikernel: scanout: connection ended ({})", why);
                if let Some(old) = conn.take() {
                    old.teardown(&mut *backend, false);
                }
            }
        }
    }

    if let Some(c) = conn.take() {
        c.teardown(&mut *backend, true);
    }
    if let Some(c) = &ready.control {
        c.report(|r| r.display.fps = None);
    }
    kms_owner.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanout_thread_sched_readback_line() {
        assert_eq!(
            scanout_sched_line(Ok(()), Some((0, -8, 768)), -8, 768),
            "ikernel: scanout: thread sched ok: SCHED_OTHER nice -8 uclamp.min 768"
        );
        assert_eq!(
            scanout_sched_line(Err(1), Some((0, -8, 0)), -8, 768),
            "ikernel: scanout: thread sched off: policy 0 nice -8 (want -8) uclamp.min 0 (want 768), sched_setattr errno 1"
        );
        assert!(scanout_sched_line(Ok(()), Some((1, -8, 768)), -8, 768).contains("thread sched off: policy 1"));
        assert!(scanout_sched_line(Ok(()), None, -8, 768).contains("unreadable"));
        // This test thread: the readback works and reports SCHED_OTHER.
        assert_eq!(read_this_thread_sched().map(|(p, _, _)| p), Some(0));
    }
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    #[test]
    fn blank_wait_expires_on_a_monotonic_deadline() {
        let now = std::time::Instant::now();
        assert!(!blank_wait_expired(None, now));
        assert!(!blank_wait_expired(Some(now), now));
        let waited = Duration::from_millis(BLANK_FENCE_WAIT_MS as u64);
        assert!(blank_wait_expired(Some(now - waited), now));
        assert!(!blank_wait_expired(Some(now - waited / 2), now));
    }

    #[test]
    fn blank_remaining_caps_poll_at_the_deadline() {
        assert_eq!(blank_remaining_ms(None), BLANK_FENCE_WAIT_MS);
        let now = std::time::Instant::now();
        let fresh = blank_remaining_ms(Some(now));
        assert!(fresh > 0 && fresh <= BLANK_FENCE_WAIT_MS);
        let waited = Duration::from_millis(BLANK_FENCE_WAIT_MS as u64);
        assert_eq!(blank_remaining_ms(Some(std::time::Instant::now() - waited)), 1);
    }

    fn dummy_fd() -> OwnedFd {
        // An eventfd acts as a valid kernel fd for SCM_RIGHTS and poll(POLLIN) tests.
        let fd = make_eventfd().unwrap();
        signal_eventfd(fd.as_raw_fd());
        fd
    }

    fn unsignaled_fd() -> OwnedFd {
        make_eventfd().unwrap()
    }

    fn recv_blocking(fd: RawFd) -> (Packet, Option<OwnedFd>) {
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd with 2 s test timeout.
        let r = unsafe { libc::poll(&mut p, 1, 2000) };
        assert!(r > 0, "timed out waiting for packet from scanout receiver");
        match recv_packet(fd) {
            RecvPacket::Msg(pkt, f) => (pkt, f),
            RecvPacket::Eof => panic!("unexpected EOF"),
            RecvPacket::Proto(e) => panic!("protocol error: {e}"),
            RecvPacket::Io(e) => panic!("io error: {e}"),
            RecvPacket::WouldBlock => panic!("unexpected EAGAIN after poll"),
        }
    }

    #[derive(Default)]
    struct FakeState {
        hdr_caps: u32,
        transfers: Vec<u32>,
        next_fb: u32,
        fail_import_for_modifier: Option<u64>,
        unsupported_import_for_modifier: Option<u64>,
        no_out_fence: bool,
        fail_flips_left: usize,
        failed_flip_count: usize,
        ebusy_flips_left: usize,
        ebusy_count: usize,
        fence_completed_checks: usize,
        imported: Vec<(u32, u32, u32, u32, u64)>,
        destroyed: Vec<u32>,
        flipped: Vec<(u32, bool)>,
        restored: usize,
        out_fences_to_signal: Vec<OwnedFd>,
        restore_fences_to_signal: Vec<OwnedFd>,
    }

    struct FakeBackend {
        showing: bool,
        refresh_mhz: u32,
        out_fence_releases_self: bool,
        state: Arc<(Mutex<FakeState>, Condvar)>,
    }

    impl FakeBackend {
        fn new(refresh_mhz: u32) -> (Box<Self>, Arc<(Mutex<FakeState>, Condvar)>) {
            Self::with_self_release(refresh_mhz, false)
        }

        fn with_self_release(
            refresh_mhz: u32,
            out_fence_releases_self: bool,
        ) -> (Box<Self>, Arc<(Mutex<FakeState>, Condvar)>) {
            let state = Arc::new((Mutex::new(FakeState { next_fb: 100, ..Default::default() }), Condvar::new()));
            (Box::new(Self { showing: true, refresh_mhz, out_fence_releases_self, state: state.clone() }), state)
        }
    }

    impl ScanoutBackend for FakeBackend {
        fn hdr_caps(&self) -> u32 {
            self.state.0.lock().unwrap().hdr_caps
        }
        fn test_hdr(&self, _fb: u32) -> u32 {
            self.hdr_caps()
        }
        fn showing(&self) -> bool {
            self.showing
        }

        fn refresh_mhz(&self) -> u32 {
            self.refresh_mhz
        }

        fn import_buffer(
            &mut self,
            dmabuf_fd: RawFd,
            width: u32,
            height: u32,
            stride: u32,
            _offset: u32,
            fourcc: u32,
            modifier: u64,
        ) -> std::io::Result<ImportedFb> {
            assert!(dmabuf_fd >= 0);
            let mut s = self.state.0.lock().unwrap();
            if s.fail_import_for_modifier == Some(modifier) {
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
            if s.unsupported_import_for_modifier == Some(modifier) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!("unsupported modifier {modifier:#018x}"),
                ));
            }
            let fb_id = s.next_fb;
            s.next_fb += 1;
            s.imported.push((fb_id, width, height, stride, modifier));
            self.state.1.notify_all();
            Ok(ImportedFb { fb_id, handle: fb_id + 1000, fourcc, modifier })
        }

        fn destroy_buffer(&mut self, fb: ImportedFb) {
            let mut s = self.state.0.lock().unwrap();
            s.destroyed.push(fb.fb_id);
            self.state.1.notify_all();
        }

        fn flip(&mut self, fb_id: u32, in_fence_fd: Option<RawFd>, transfer: u32) -> std::io::Result<Option<OwnedFd>> {
            let mut s = self.state.0.lock().unwrap();
            if s.fail_flips_left > 0 {
                s.fail_flips_left -= 1;
                s.failed_flip_count += 1;
                self.state.1.notify_all();
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
            if s.ebusy_flips_left > 0 {
                s.ebusy_flips_left -= 1;
                s.ebusy_count += 1;
                self.state.1.notify_all();
                return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
            }
            s.transfers.push(transfer);
            s.flipped.push((fb_id, in_fence_fd.is_some()));
            if s.no_out_fence {
                self.state.1.notify_all();
                return Ok(None);
            }
            // Return an unsignaled eventfd if tests want to control signaling, else a signaled one.
            let out = if let Some(preset) = s.out_fences_to_signal.pop() { preset } else { dummy_fd() };
            self.state.1.notify_all();
            Ok(Some(out))
        }

        fn restore(&mut self) -> Option<OwnedFd> {
            let mut s = self.state.0.lock().unwrap();
            s.restored += 1;
            let out = if let Some(preset) = s.restore_fences_to_signal.pop() { preset } else { dummy_fd() };
            self.state.1.notify_all();
            Some(out)
        }

        fn fence_completed(&self, fd: RawFd) -> bool {
            self.state.0.lock().unwrap().fence_completed_checks += 1;
            let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: non-blocking poll check on test eventfd.
            unsafe { libc::poll(&mut p, 1, 0) > 0 && (p.revents & libc::POLLIN) != 0 }
        }

        fn out_fence_releases_self(&self) -> bool {
            self.out_fence_releases_self
        }
    }

    #[test]
    fn hdr_transfer_follows_the_latched_frame_and_failure_withdraws_support() {
        let (mut b, state) = FakeBackend::new(120_000);
        state.0.lock().unwrap().hdr_caps = 6;
        let mut sv = [-1; 2];
        // SAFETY: two output slots and both returned descriptors are newly owned.
        let (host, peer) = unsafe {
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, sv.as_mut_ptr()), 0);
            (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1]))
        };
        let mut c = Connection::new(host, Arc::new(AtomicBool::new(false)));
        let mut ready = ReadySignal::new(Box::new(|| {}));
        let pkt = |magic, buffer, seq, flags| Packet {
            magic,
            buffer,
            seq,
            flags,
            version: 1,
            width: 10,
            height: 10,
            stride: 40,
            fourcc: if buffer == 1 { u32::from_le_bytes(*b"AB24") } else { u32::from_le_bytes(*b"AB30") },
            ..Default::default()
        };
        c.handle_packet(pkt(MAGIC_HELLO, 0, 0, 0), None, &mut *b, true, &mut ready).unwrap();
        assert_eq!(recv_blocking(peer.as_raw_fd()).0.flags, 7);
        c.handle_packet(pkt(MAGIC_BUFFER, 10, 0, 2), Some(dummy_fd()), &mut *b, true, &mut ready).unwrap();
        let response = recv_blocking(peer.as_raw_fd()).0;
        assert_eq!((response.magic, response.flags, response.buffer), (MAGIC_READY, 7, 10));
        assert!(c.buffers.is_empty());
        assert_eq!(state.0.lock().unwrap().destroyed, [100]);
        for id in 1..=3 {
            c.handle_packet(pkt(MAGIC_BUFFER, id, 0, 0), Some(dummy_fd()), &mut *b, true, &mut ready).unwrap();
        }
        let frame = |id, seq, transfer| pkt(MAGIC_FRAME, id, seq, transfer);
        c.handle_packet(frame(1, 1, 2), None, &mut *b, true, &mut ready).unwrap();
        assert_eq!(recv_blocking(peer.as_raw_fd()).0.seq, 1);
        state.0.lock().unwrap().ebusy_flips_left = 1;
        c.handle_packet(frame(2, 2, 2), None, &mut *b, true, &mut ready).unwrap();
        c.handle_packet(frame(3, 3, 4), None, &mut *b, true, &mut ready).unwrap();
        assert_eq!(recv_blocking(peer.as_raw_fd()).0.seq, 2);
        c.try_commit_pending(&mut *b, true, &mut ready).unwrap();
        c.handle_packet(frame(2, 4, 0), None, &mut *b, true, &mut ready).unwrap();
        assert_eq!(recv_blocking(peer.as_raw_fd()).0.seq, 3);
        assert_eq!(state.0.lock().unwrap().transfers, [4, 0]);
        state.0.lock().unwrap().fail_flips_left = 1;
        c.handle_packet(frame(3, 5, 2), None, &mut *b, true, &mut ready).unwrap();
        assert_eq!(recv_blocking(peer.as_raw_fd()).0.flags, 5);
        assert_eq!(recv_blocking(peer.as_raw_fd()).0.seq, 5);
        assert!(c.handle_packet(frame(1, 6, 6), None, &mut *b, true, &mut ready).is_err());
    }

    #[test]
    fn packet_encode_decode_matches_protocol_offsets() {
        let p = Packet {
            magic: MAGIC_BUFFER,
            version: PROTOCOL_VERSION,
            buffer: 0x0102_0304_0506_0708,
            seq: 42,
            flags: FLAG_ACQUIRE_FENCE,
            width: 1440,
            height: 3120,
            stride: 5760,
            offset: 64,
            fourcc: 0x3432_4241,
            refresh_mhz: 120_000,
            modifier: 0x0500_0000_0000_0001,
            time_ns: 9_876_543_210,
        };
        let raw = p.encode();
        assert_eq!(&raw[0..4], b"OSBF");
        assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(raw[8..16].try_into().unwrap()), 0x0102_0304_0506_0708);
        assert_eq!(u64::from_le_bytes(raw[48..56].try_into().unwrap()), 0x0500_0000_0000_0001);
        assert_eq!(Packet::decode(&raw), Ok(p));
        assert_eq!(Packet::decode(&raw[..63]), Err(ProtoError::BadLen(63)));
        let mut bad_ver = raw;
        bad_ver[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(Packet::decode(&bad_ver), Err(ProtoError::BadVersion(2)));
    }

    #[test]
    fn full_lifecycle_hello_buffer_frame_release_forget_and_stop() {
        let sock = format!("@oneios-scanout-test-lifecycle-{}", std::process::id());
        let (backend, state) = FakeBackend::new(120_000);
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();

        let client = connect_seqpacket(&sock).unwrap();

        // 1. HELLO -> READY(SHOWING, 120000)
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_HELLO,
                version: PROTOCOL_VERSION,
                width: 1440,
                height: 3120,
                fourcc: 0x3432_4241,
                refresh_mhz: 120_000,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let (ready, ready_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!(ready.magic, MAGIC_READY);
        assert_eq!(ready.flags, FLAG_SHOWING);
        assert_eq!(ready.refresh_mhz, 120_000);
        assert!(ready_fd.is_none());

        // 2. Second concurrent connection is refused immediately.
        let second = connect_seqpacket(&sock).unwrap();
        let mut p = libc::pollfd { fd: second.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: valid pollfd.
        assert!(unsafe { libc::poll(&mut p, 1, 2000) } > 0);
        assert!(matches!(recv_packet(second.as_raw_fd()), RecvPacket::Eof));
        drop(second);

        // 3. BUFFER 1 and BUFFER 2 (with UBWC modifier) imported once.
        let dmabuf1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 11,
                width: 1440,
                height: 3120,
                stride: 5760,
                fourcc: 0x3432_4241,
                modifier: 0x0500_0000_0000_0001,
                ..Default::default()
            },
            Some(dmabuf1.as_raw_fd()),
        )
        .unwrap();
        let dmabuf2 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 22,
                width: 1440,
                height: 3120,
                stride: 5760,
                fourcc: 0x3432_4241,
                modifier: 0,
                ..Default::default()
            },
            Some(dmabuf2.as_raw_fd()),
        )
        .unwrap();

        // 4. FRAME 1 (buffer 11, with acquire fence) -> flipped, stays on screen.
        let acq1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 11,
                seq: 1,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq1.as_raw_fd()),
        )
        .unwrap();

        // 5. FORGET buffer 11 while it is still on screen: must NOT be destroyed yet!
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FORGET, version: PROTOCOL_VERSION, buffer: 11, ..Default::default() },
            None,
        )
        .unwrap();

        // 6. FRAME 2 (buffer 22, no acquire fence) -> flips fb 101, releases FRAME 1 with release fence,
        //    and retires forgotten buffer 11 (fb 100).
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 22, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();

        let (rel1, rel1_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!(rel1.magic, MAGIC_RELEASED);
        assert_eq!((rel1.buffer, rel1.seq, rel1.flags), (11, 1, FLAG_RELEASE_FENCE));
        assert!(rel1.time_ns > 0);
        assert!(rel1_fd.is_some());

        {
            // RELEASED transfers the fence before try_commit_pending retires the
            // forgotten buffer. Wait for destroy_buffer's notification too.
            let s = state.0.lock().unwrap();
            let (s, _) =
                state.1.wait_timeout_while(s, Duration::from_secs(2), |st| !st.destroyed.contains(&100)).unwrap();
            assert_eq!(s.imported.len(), 2);
            assert_eq!(s.imported[0].4, 0x0500_0000_0000_0001);
            assert_eq!(s.flipped, [(100, true), (101, false)]);
            assert!(s.destroyed.contains(&100), "forgotten on-screen fb 100 must be destroyed after replacement");
        }

        // 7. Stop receiver: sends READY(showing=false), releases FRAME 2, restores dumb fb, destroys fb 101.
        rx.stop();
        let (pkt_a, _) = recv_blocking(client.as_raw_fd());
        assert_eq!(pkt_a.magic, MAGIC_READY);
        assert_eq!(pkt_a.flags, 0);
        let (pkt_b, rel2_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!(pkt_b.magic, MAGIC_RELEASED);
        assert_eq!((pkt_b.buffer, pkt_b.seq), (22, 2));
        assert!(rel2_fd.is_some());

        let s = state.0.lock().unwrap();
        assert_eq!(s.restored, 1);
        assert!(s.destroyed.contains(&101));
    }

    #[test]
    fn mailbox_skips_older_frame_on_ebusy_and_unimportable_buffer_releases_immediately() {
        let sock = format!("@oneios-scanout-test-mailbox-{}", std::process::id());
        let (backend, state) = FakeBackend::new(120_000);
        let fence_gate = unsignaled_fd();
        let fence_gate_tx = fence_gate.try_clone().unwrap();
        {
            let mut s = state.0.lock().unwrap();
            s.fail_import_for_modifier = Some(0xdead_beef);
            // Frame 1 succeeds (returns `fence_gate`), Frame 2 hits EBUSY while fence_gate is unsignaled,
            // Frame 3 arrives and skips Frame 2 via mailbox, then fence_gate signals and Frame 3 commits!
            s.out_fences_to_signal.push(fence_gate);
        }
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let _ = recv_blocking(client.as_raw_fd()); // READY

        // Good buffer (id 1) and unimportable buffer (id 2).
        let d1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 1,
                width: 100,
                height: 100,
                stride: 400,
                fourcc: 0x3432_4241,
                ..Default::default()
            },
            Some(d1.as_raw_fd()),
        )
        .unwrap();
        let d2 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 2,
                width: 100,
                height: 100,
                stride: 400,
                fourcc: 0x3432_4241,
                modifier: 0xdead_beef,
                ..Default::default()
            },
            Some(d2.as_raw_fd()),
        )
        .unwrap();

        // Frame on unimportable buffer 2 -> immediately RELEASED with time_ns=0 and its acquire fence.
        let acq_bad = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 2,
                seq: 1,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq_bad.as_raw_fd()),
        )
        .unwrap();
        let (rel_bad, rel_bad_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel_bad.magic, rel_bad.buffer, rel_bad.seq, rel_bad.time_ns), (MAGIC_RELEASED, 2, 1, 0));
        assert!(rel_bad_fd.is_some());

        // Frame seq=2 commits (takes `fence_gate`).
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();
        // Wait until seq=2 flipped before arming EBUSY for seq=3.
        {
            let mut s = state.0.lock().unwrap();
            while s.flipped.is_empty() {
                s = state.1.wait(s).unwrap();
            }
            s.ebusy_flips_left = 1;
        }

        // Frame seq=3 hits EBUSY and parks in `pending`.
        let acq3 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 1,
                seq: 3,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq3.as_raw_fd()),
        )
        .unwrap();
        // Frame seq=4 arrives before fence_gate signals -> skips seq=3 immediately via mailbox!
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 4, ..Default::default() },
            None,
        )
        .unwrap();

        let (rel3, rel3_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel3.magic, rel3.buffer, rel3.seq, rel3.time_ns), (MAGIC_RELEASED, 1, 3, 0));
        assert!(rel3_fd.is_some(), "skipped frame must carry its acquire fence back");

        // Signal fence_gate -> seq=4 commits and releases seq=2!
        signal_eventfd(fence_gate_tx.as_raw_fd());
        let (rel2, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel2.magic, rel2.buffer, rel2.seq), (MAGIC_RELEASED, 1, 2));

        rx.stop();
    }

    #[test]
    fn protocol_error_closes_link_and_allows_reconnect() {
        let sock = format!("@oneios-scanout-test-protoerr-{}", std::process::id());
        let (backend, _) = FakeBackend::new(60_000);
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();

        // Send FRAME before HELLO -> receiver closes the connection.
        let c1 = connect_seqpacket(&sock).unwrap();
        send_packet(
            c1.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        let mut p = libc::pollfd { fd: c1.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: valid pollfd.
        assert!(unsafe { libc::poll(&mut p, 1, 2000) } > 0);
        assert!(matches!(recv_packet(c1.as_raw_fd()), RecvPacket::Eof));
        drop(c1);

        // Reconnect works cleanly.
        let c2 = connect_seqpacket(&sock).unwrap();
        send_packet(
            c2.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let (ready, _) = recv_blocking(c2.as_raw_fd());
        assert_eq!((ready.magic, ready.flags, ready.refresh_mhz), (MAGIC_READY, FLAG_SHOWING, 60_000));

        // set_showing(false) notifies READY without SHOWING; set_showing(true) restores SHOWING.
        rx.set_showing(false);
        let (r_off, _) = recv_blocking(c2.as_raw_fd());
        assert_eq!((r_off.magic, r_off.flags, r_off.refresh_mhz), (MAGIC_READY, 0, 60_000));
        rx.set_showing(true);
        let (r_on, _) = recv_blocking(c2.as_raw_fd());
        assert_eq!((r_on.magic, r_on.flags, r_on.refresh_mhz), (MAGIC_READY, FLAG_SHOWING, 60_000));

        rx.stop();
    }

    #[test]
    fn socketpair_scm_rights_roundtrip_and_fd_validation() {
        let mut sv = [-1i32; 2];
        // SAFETY: creates a local SOCK_SEQPACKET socketpair for testing wire transport.
        let rc =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) };
        assert_eq!(rc, 0);
        // SAFETY: fresh descriptors from socketpair.
        let (a, b) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

        let dmabuf = dummy_fd();
        let pkt = Packet {
            magic: MAGIC_BUFFER,
            version: PROTOCOL_VERSION,
            buffer: 99,
            width: 1440,
            height: 3120,
            stride: 5760,
            fourcc: 0x3432_4241,
            modifier: 0x0500_0000_0000_0001,
            ..Default::default()
        };
        send_packet(a.as_raw_fd(), &pkt, Some(dmabuf.as_raw_fd())).unwrap();
        let (got, got_fd) = recv_blocking(b.as_raw_fd());
        assert_eq!(got, pkt);
        assert!(got_fd.is_some());

        // Short packet is rejected as a protocol error.
        let short = [0u8; 16];
        // SAFETY: sends 16 bytes on our test socketpair.
        assert_eq!(unsafe { libc::send(a.as_raw_fd(), short.as_ptr().cast(), short.len(), 0) }, 16);
        assert!(matches!(recv_packet(b.as_raw_fd()), RecvPacket::Proto(ProtoError::BadLen(16))));
    }

    #[test]
    fn excess_fences_are_rejected_and_every_received_copy_is_closed() {
        use std::io::Read;
        use std::os::unix::net::{UnixDatagram, UnixStream};

        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let (writer, mut reader) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut bytes = [0u8; PACKET_LEN];
        let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
        let mut control = [0u64; 4];
        let descriptors = [writer.as_raw_fd(); 2];
        // SAFETY: the aligned control array has room for both descriptors. The arrays and
        // socket endpoints live through sendmsg, which duplicates each descriptor.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            let size = std::mem::size_of_val(&descriptors) as u32;
            msg.msg_controllen = libc::CMSG_SPACE(size) as _;
            let cm = libc::CMSG_FIRSTHDR(&msg);
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SCM_RIGHTS;
            (*cm).cmsg_len = libc::CMSG_LEN(size) as _;
            std::ptr::copy_nonoverlapping(descriptors.as_ptr().cast::<u8>(), libc::CMSG_DATA(cm), size as usize);
            assert_eq!(libc::sendmsg(sender.as_raw_fd(), &msg, 0), PACKET_LEN as isize);
        }
        drop(writer);
        assert!(matches!(
            recv_packet(receiver.as_raw_fd()),
            RecvPacket::Proto(ProtoError::BadFdCount { expected: 1, got: 2 })
        ));
        assert_eq!(reader.read(&mut [0]).unwrap(), 0, "all copies of the writer must have closed");
    }

    #[test]
    fn pre_signaled_fence_on_ebusy_stops_polling_and_backs_off() {
        let sock = format!("@oneios-scanout-test-ebusy-spin-{}", std::process::id());
        let (backend, state) = FakeBackend::new(120_000);
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();
        let kms_owner = rx.kms_owner();
        assert!(!kms_owner.load(Ordering::Acquire));

        let client = connect_seqpacket(&sock).unwrap();
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let _ = recv_blocking(client.as_raw_fd()); // READY

        let d1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 1,
                width: 100,
                height: 100,
                stride: 400,
                fourcc: 0x3432_4241,
                ..Default::default()
            },
            Some(d1.as_raw_fd()),
        )
        .unwrap();

        // Frame 1 commits with a pre-signaled eventfd (`dummy_fd()`).
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        {
            let mut s = state.0.lock().unwrap();
            while s.flipped.is_empty() {
                s = state.1.wait(s).unwrap();
            }
            assert!(kms_owner.load(Ordering::Acquire));
            // Force 3 consecutive EBUSY results on Frame 2. Observing completion on the first check must back
            // off for 3 x 8 ms instead of busy-spinning at 0 ms.
            s.ebusy_flips_left = 3;
        }

        let t0 = std::time::Instant::now();
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();
        let (rel1, _) = recv_blocking(client.as_raw_fd());
        let elapsed = t0.elapsed();
        assert_eq!((rel1.magic, rel1.buffer, rel1.seq), (MAGIC_RELEASED, 1, 1));
        assert!(
            elapsed >= std::time::Duration::from_millis(15),
            "expected 8 ms backoff after clearing pre-signaled fence, got {:?}",
            elapsed
        );
        {
            let s = state.0.lock().unwrap();
            assert_eq!(s.ebusy_count, 3);
            assert_eq!(s.fence_completed_checks, 1, "a signaled fence must not be polled twice");
            assert_eq!(s.flipped.len(), 2);
        }

        rx.stop();
        assert!(!kms_owner.load(Ordering::Acquire));
    }

    fn fd_is_signaled(fd: RawFd) -> bool {
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: non-blocking poll check on test eventfd.
        unsafe { libc::poll(&mut p, 1, 0) > 0 && (p.revents & libc::POLLIN) != 0 }
    }

    #[test]
    fn sde_shown_frame_owns_original_fence_until_replaced() {
        let (mut backend, state) = FakeBackend::with_self_release(120_000, true);
        let mut sv = [-1; 2];
        // SAFETY: two output slots and both returned descriptors are newly owned.
        let (host, peer) = unsafe {
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, sv.as_mut_ptr()), 0);
            (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1]))
        };
        let mut c = Connection::new(host, Arc::new(AtomicBool::new(false)));
        let mut ready = ReadySignal::new(Box::new(|| {}));
        let first = unsignaled_fd();
        let original = first.as_raw_fd();
        state.0.lock().unwrap().out_fences_to_signal.push(first);
        for id in [1, 2] {
            let dmabuf = dummy_fd();
            let fb = backend.import_buffer(dmabuf.as_raw_fd(), 10, 10, 40, 0, u32::from_le_bytes(*b"AB24"), 0).unwrap();
            c.buffers.insert(id, CachedBuffer { fb, _dmabuf: dmabuf });
            c.pending = Some(PendingFrame { transfer: 0, buffer: id, seq: id as u32, acquire_fence: None });
            c.try_commit_pending(&mut *backend, true, &mut ready).unwrap();
            if id == 1 {
                assert_eq!(c.on_screen.as_ref().unwrap().out_fence.as_ref().unwrap().as_raw_fd(), original);
                let forgotten = c.buffers.remove(&id).unwrap();
                c.retire_or_destroy(id, forgotten, &mut *backend);
            }
        }
        let (release, fence) = recv_blocking(peer.as_raw_fd());
        assert_eq!((release.magic, release.seq), (MAGIC_RELEASED, 1));
        let fence = fence.unwrap();
        assert!(!fd_is_signaled(fence.as_raw_fd()));
        assert_eq!(c.retiring[0].fence.as_ref().unwrap().as_raw_fd(), original);
        assert!(state.0.lock().unwrap().destroyed.is_empty());
        signal_eventfd(fence.as_raw_fd());
        c.reap_retiring(&mut *backend);
        assert_eq!(state.0.lock().unwrap().destroyed, [100]);
        c.teardown(&mut *backend, false);
    }

    #[test]
    fn sde_output_fence_releases_prev_with_prev_fence_and_survives_ebusy() {
        let sock = format!("@oneios-scanout-test-sde-release-{}", std::process::id());
        let (backend, state) = FakeBackend::with_self_release(120_000, true);
        let fence1 = dummy_fd(); // Frame 1 PP_DONE already signaled
        let fence2 = unsignaled_fd(); // Frame 2 PP_DONE still in flight
        let fence2_tx = fence2.try_clone().unwrap();
        let fence3 = unsignaled_fd(); // Frame 3 PP_DONE still in flight
        {
            let mut s = state.0.lock().unwrap();
            // `out_fences_to_signal.pop()` is LIFO, so push in reverse commit order: 3, 2, 1.
            s.out_fences_to_signal.push(fence3);
            s.out_fences_to_signal.push(fence2);
            s.out_fences_to_signal.push(fence1);
        }
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let _ = recv_blocking(client.as_raw_fd()); // READY

        for buf_id in [1u64, 2, 3] {
            let dmabuf = dummy_fd();
            send_packet(
                client.as_raw_fd(),
                &Packet {
                    magic: MAGIC_BUFFER,
                    version: PROTOCOL_VERSION,
                    buffer: buf_id,
                    width: 1440,
                    height: 3120,
                    stride: 5888,
                    fourcc: 0x3432_4241,
                    ..Default::default()
                },
                Some(dmabuf.as_raw_fd()),
            )
            .unwrap();
        }

        // Frame 1 commits with already-signaled `fence1`.
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        // Frame 2 commits with unsignaled `fence2` -> RELEASED(Frame 1) must carry `fence1` (signaled!), NOT `fence2`.
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 2, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();
        let (rel1, rel1_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel1.magic, rel1.buffer, rel1.seq, rel1.flags), (MAGIC_RELEASED, 1, 1, FLAG_RELEASE_FENCE));
        let rel1_fd = rel1_fd.expect("Frame 1 release must carry prev.out_fence");
        assert!(
            fd_is_signaled(rel1_fd.as_raw_fd()),
            "CrtcSdeOutputFence must release prev with prev.out_fence (already signaled), not Commit N's unsignaled fence"
        );

        // Force EBUSY on Frame 3: receiver must still wait on `fence2`, stop polling it,
        // then commit Frame 3 (with unsignaled `fence3`) and release Frame 2 with its own now-signaled `fence2`!
        {
            let mut s = state.0.lock().unwrap();
            s.ebusy_flips_left = 1;
        }
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 3, seq: 3, ..Default::default() },
            None,
        )
        .unwrap();
        {
            let mut s = state.0.lock().unwrap();
            while s.ebusy_count == 0 {
                s = state.1.wait(s).unwrap();
            }
        }
        signal_eventfd(fence2_tx.as_raw_fd());
        let (rel2, rel2_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel2.magic, rel2.buffer, rel2.seq, rel2.flags), (MAGIC_RELEASED, 2, 2, FLAG_RELEASE_FENCE));
        let rel2_fd = rel2_fd.expect("Frame 2 release after EBUSY must carry prev.out_fence");
        assert!(
            fd_is_signaled(rel2_fd.as_raw_fd()),
            "Frame 2 release must carry Frame 2's signaled fence2 even after EBUSY consumed the wake"
        );

        rx.stop();
    }

    #[test]
    fn non_command_mode_drm_releases_prev_with_replacing_commits_out_fence() {
        let sock = format!("@oneios-scanout-test-video-release-{}", std::process::id());
        let (backend, state) = FakeBackend::with_self_release(60_000, false);
        let fence1 = dummy_fd(); // Frame 1 signaled
        let fence2 = unsignaled_fd(); // Frame 2 unsignaled
        let fence2_tx = fence2.try_clone().unwrap();
        {
            let mut s = state.0.lock().unwrap();
            s.out_fences_to_signal.push(fence2);
            s.out_fences_to_signal.push(fence1);
        }
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let _ = recv_blocking(client.as_raw_fd()); // READY

        for buf_id in [1u64, 2] {
            let dmabuf = dummy_fd();
            send_packet(
                client.as_raw_fd(),
                &Packet {
                    magic: MAGIC_BUFFER,
                    version: PROTOCOL_VERSION,
                    buffer: buf_id,
                    width: 1440,
                    height: 3120,
                    stride: 5888,
                    fourcc: 0x3432_4241,
                    ..Default::default()
                },
                Some(dmabuf.as_raw_fd()),
            )
            .unwrap();
        }

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 2, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();
        let (rel1, rel1_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel1.magic, rel1.buffer, rel1.seq, rel1.flags), (MAGIC_RELEASED, 1, 1, FLAG_RELEASE_FENCE));
        let rel1_fd = rel1_fd.expect("Frame 1 release must carry Commit 2 out_fence");
        assert!(
            !fd_is_signaled(rel1_fd.as_raw_fd()),
            "standard video-mode DRM must keep prev held until Commit N's out_fence signals"
        );
        signal_eventfd(fence2_tx.as_raw_fd());
        assert!(fd_is_signaled(rel1_fd.as_raw_fd()), "signaling Commit 2's out_fence must signal Frame 1's release fd");

        rx.stop();
    }

    #[test]
    fn lock_and_unlock_blank_releases_held_frames_and_resumes_cleanly() {
        let sock = format!("@oneios-scanout-test-lock-unlock-{}", std::process::id());
        let (backend, state) = FakeBackend::with_self_release(120_000, true);
        let owner = Arc::new(AtomicBool::new(false));
        let mut rx = ScanoutReceiver::start_with_backend_owner(&sock, backend, owner.clone()).unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        // Handshake -> READY(showing=true, 120000 mHz).
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let (ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((ready.magic, ready.flags, ready.refresh_mhz), (MAGIC_READY, FLAG_SHOWING, 120_000));

        let dmabuf = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 7,
                width: 1440,
                height: 3120,
                stride: 5888,
                fourcc: 0x3432_4241,
                ..Default::default()
            },
            Some(dmabuf.as_raw_fd()),
        )
        .unwrap();

        // Pre-lock frame flips cleanly and claims KMS ownership.
        let acq1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 7,
                seq: 1,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq1.as_raw_fd()),
        )
        .unwrap();
        {
            let mut s = state.0.lock().unwrap();
            let (guard, _) = state.1.wait_timeout_while(s, Duration::from_secs(2), |st| st.flipped.is_empty()).unwrap();
            s = guard;
            assert_eq!(s.flipped.len(), 1);
        }
        assert!(owner.load(Ordering::Acquire));

        // Lock (`set_showing(false)`): releases held frame 1, blanks KMS (`restore`), clears kms_owner, sends READY(0).
        rx.set_showing(false);
        let (rel1, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel1.magic, rel1.buffer, rel1.seq), (MAGIC_RELEASED, 7, 1));
        let (off_ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((off_ready.magic, off_ready.flags), (MAGIC_READY, 0));
        assert!(!owner.load(Ordering::Acquire));
        assert_eq!(state.0.lock().unwrap().restored, 1);

        // Stale frame arriving while locked is dropped immediately with its acquire fence and never flipped.
        let stale_acq = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 7,
                seq: 2,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(stale_acq.as_raw_fd()),
        )
        .unwrap();
        let (rel2, rel2_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel2.magic, rel2.buffer, rel2.seq, rel2.flags), (MAGIC_RELEASED, 7, 2, FLAG_RELEASE_FENCE));
        assert!(rel2_fd.is_some());
        assert_eq!(state.0.lock().unwrap().flipped.len(), 1);

        // Unlock (`set_showing(true)`): sends READY(SHOWING), accepts first unlock frame cleanly and reclaims KMS.
        rx.set_showing(true);
        let (on_ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((on_ready.magic, on_ready.flags), (MAGIC_READY, FLAG_SHOWING));

        let acq3 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 7,
                seq: 3,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq3.as_raw_fd()),
        )
        .unwrap();
        {
            let mut s = state.0.lock().unwrap();
            let (guard, _) = state.1.wait_timeout_while(s, Duration::from_secs(2), |st| st.flipped.len() < 2).unwrap();
            s = guard;
            assert_eq!(s.flipped.len(), 2);
            assert!(s.flipped[1].1, "unlock frame must preserve acquire fence");
        }
        assert!(owner.load(Ordering::Acquire));

        rx.stop();
    }

    #[test]
    fn first_successful_flip_signals_ready_exactly_once() {
        let sock = format!("@oneios-scanout-test-ready-once-{}", std::process::id());
        let (backend, state) = FakeBackend::new(120_000);
        let (signal, ready_rx) = std::sync::mpsc::channel();
        let mut rx = ScanoutReceiver::start_with_backend_and_ready(
            &sock,
            backend,
            Box::new(move || {
                signal.send(()).unwrap();
            }),
        )
        .unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        // HELLO + BUFFER alone must NOT signal guest ready.
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let (ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!(ready.magic, MAGIC_READY);
        assert!(ready_rx.try_recv().is_err());

        let d1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 1,
                width: 1440,
                height: 3120,
                stride: 5888,
                fourcc: 0x3432_4241,
                ..Default::default()
            },
            Some(d1.as_raw_fd()),
        )
        .unwrap();
        {
            let mut s = state.0.lock().unwrap();
            let (guard, _) =
                state.1.wait_timeout_while(s, Duration::from_secs(2), |st| st.imported.is_empty()).unwrap();
            s = guard;
            assert_eq!(s.imported.len(), 1);
            // Force the first flip to fail (EINVAL) and verify ready does NOT fire.
            s.fail_flips_left = 1;
        }
        assert!(ready_rx.try_recv().is_err());

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        let (rel_fail, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel_fail.magic, rel_fail.buffer, rel_fail.seq, rel_fail.time_ns), (MAGIC_RELEASED, 1, 1, 0));
        assert_eq!(state.0.lock().unwrap().failed_flip_count, 1);
        assert!(ready_rx.try_recv().is_err(), "failed flip must never signal guest ready");

        // Frame on unknown buffer must NOT signal ready either.
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 999, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();
        let (rel_missing, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel_missing.magic, rel_missing.buffer, rel_missing.seq), (MAGIC_RELEASED, 999, 2));
        assert!(ready_rx.try_recv().is_err());

        // First successful flip signals guest ready once.
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 3, ..Default::default() },
            None,
        )
        .unwrap();
        // The backend records the flip before it returns to the worker that signals readiness.
        ready_rx.recv_timeout(Duration::from_secs(2)).expect("first successful flip must signal guest ready");
        assert_eq!(state.0.lock().unwrap().flipped.len(), 1);

        // Second and third successful flips must NOT signal ready again.
        for seq in [4u32, 5u32] {
            send_packet(
                client.as_raw_fd(),
                &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq, ..Default::default() },
                None,
            )
            .unwrap();
            let (rel, _) = recv_blocking(client.as_raw_fd());
            assert_eq!(rel.magic, MAGIC_RELEASED);
        }
        assert_eq!(state.0.lock().unwrap().flipped.len(), 3);
        rx.stop();
        assert!(ready_rx.try_recv().is_err(), "ready signal must fire at most once");
    }

    #[test]
    fn blank_retire_boundary_drops_stale_frame_and_holds_unlock_until_blank_retires() {
        let sock = format!("@oneios-scanout-test-blank-boundary-{}", std::process::id());
        let (backend, state) = FakeBackend::with_self_release(120_000, true);
        let owner = Arc::new(AtomicBool::new(false));
        let restore_fence = unsignaled_fd();
        let restore_fence_tx = restore_fence.try_clone().unwrap();
        state.0.lock().unwrap().restore_fences_to_signal.push(restore_fence);

        let mut rx = ScanoutReceiver::start_with_backend_owner(&sock, backend, owner.clone()).unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let (ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((ready.magic, ready.flags), (MAGIC_READY, FLAG_SHOWING));

        let dmabuf = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 5,
                width: 1440,
                height: 3120,
                stride: 5888,
                fourcc: 0x3432_4241,
                ..Default::default()
            },
            Some(dmabuf.as_raw_fd()),
        )
        .unwrap();

        // Pre-lock frame flips cleanly.
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 5, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        {
            let s = state.0.lock().unwrap();
            let (guard, _) = state.1.wait_timeout_while(s, Duration::from_secs(2), |st| st.flipped.is_empty()).unwrap();
            assert_eq!(guard.flipped.len(), 1);
        }
        assert!(owner.load(Ordering::Acquire));

        // Blank (`true -> false`): releases Frame 1 and keeps unsignaled `restore_fence` as blank/retire boundary.
        rx.set_showing(false);
        let (rel1, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel1.magic, rel1.buffer, rel1.seq), (MAGIC_RELEASED, 5, 1));
        let (off_ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((off_ready.magic, off_ready.flags), (MAGIC_READY, 0));
        assert!(!owner.load(Ordering::Acquire));

        // Stale frame arriving while blanked is rejected/released without flipping.
        let stale_acq = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 5,
                seq: 2,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(stale_acq.as_raw_fd()),
        )
        .unwrap();
        let (rel2, rel2_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel2.magic, rel2.buffer, rel2.seq, rel2.time_ns), (MAGIC_RELEASED, 5, 2, 0));
        assert!(rel2_fd.is_some());
        assert_eq!(state.0.lock().unwrap().flipped.len(), 1);

        // Wake (`false -> true`) while blank/retire fence is STILL unsignaled.
        rx.set_showing(true);
        let (on_ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((on_ready.magic, on_ready.flags), (MAGIC_READY, FLAG_SHOWING));

        // First post-unlock frame (seq=3) parks waiting for the blank boundary; a newer frame (seq=4) supersedes it
        // cleanly via mailbox while neither flips until the blank/retire fence signals.
        let acq3 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 5,
                seq: 3,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq3.as_raw_fd()),
        )
        .unwrap();
        let acq4 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 5,
                seq: 4,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq4.as_raw_fd()),
        )
        .unwrap();
        // Receiving RELEASED for seq=3 proves both seq=3 and seq=4 were processed by the receiver thread while
        // `restore_fence` is still unsignaled, and neither was flipped yet!
        let (rel3, rel3_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel3.magic, rel3.buffer, rel3.seq, rel3.time_ns), (MAGIC_RELEASED, 5, 3, 0));
        assert!(rel3_fd.is_some());
        assert_eq!(
            state.0.lock().unwrap().flipped.len(),
            1,
            "post-unlock frame must wait for blank/retire fence before flipping to KMS"
        );
        assert!(!owner.load(Ordering::Acquire));

        // Signal blank/retire boundary -> fresh post-unlock frame (seq=4) latches immediately!
        signal_eventfd(restore_fence_tx.as_raw_fd());
        {
            let s = state.0.lock().unwrap();
            let (guard, _) = state.1.wait_timeout_while(s, Duration::from_secs(2), |st| st.flipped.len() < 2).unwrap();
            assert_eq!(guard.flipped.len(), 2);
            assert!(guard.flipped[1].1);
        }
        assert!(owner.load(Ordering::Acquire));

        rx.stop();
    }

    #[test]
    fn blank_wait_commits_the_first_wake_frame_without_another_event() {
        let sock = format!("@oneios-scanout-test-blank-fallback-{}", std::process::id());
        let (backend, state) = FakeBackend::with_self_release(120_000, true);
        let owner = Arc::new(AtomicBool::new(false));
        let restore_fence = unsignaled_fd();
        state.0.lock().unwrap().restore_fences_to_signal.push(restore_fence);

        let mut rx = ScanoutReceiver::start_with_backend_owner(&sock, backend, owner.clone()).unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let (ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((ready.magic, ready.flags), (MAGIC_READY, FLAG_SHOWING));

        let dmabuf = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 5,
                width: 1440,
                height: 3120,
                stride: 5888,
                fourcc: 0x3432_4241,
                ..Default::default()
            },
            Some(dmabuf.as_raw_fd()),
        )
        .unwrap();
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 5, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        {
            let s = state.0.lock().unwrap();
            let (guard, _) = state.1.wait_timeout_while(s, Duration::from_secs(2), |st| st.flipped.is_empty()).unwrap();
            assert_eq!(guard.flipped.len(), 1);
        }

        // Blank keeps the unsignaled restore fence as the blank/retire boundary.
        rx.set_showing(false);
        let (rel1, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel1.magic, rel1.seq), (MAGIC_RELEASED, 1));
        let (off_ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((off_ready.magic, off_ready.flags), (MAGIC_READY, 0));

        rx.set_showing(true);
        let (on_ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((on_ready.magic, on_ready.flags), (MAGIC_READY, FLAG_SHOWING));

        // One post-wake frame; the fence stays unsignaled and no further socket traffic arrives.
        let acq = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 5,
                seq: 2,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq.as_raw_fd()),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(state.0.lock().unwrap().flipped.len(), 1, "the frame waits for the blank boundary first");

        // No fence signal and no socket event: the deadline alone commits it.
        {
            let s = state.0.lock().unwrap();
            let (guard, _) = state.1.wait_timeout_while(s, Duration::from_secs(2), |st| st.flipped.len() < 2).unwrap();
            assert_eq!(guard.flipped.len(), 2);
            assert!(guard.flipped[1].1);
        }

        rx.stop();
    }

    #[test]
    fn unsupported_nonlinear_modifier_signals_require_linear_once_and_flips_linear_recovery() {
        const UBWC: u64 = 0x0500_0000_0000_0001;
        let sock = format!("@oneios-scanout-test-linear-fallback-{}", std::process::id());
        let (backend, state) = FakeBackend::new(60_000);
        {
            let mut s = state.0.lock().unwrap();
            s.unsupported_import_for_modifier = Some(UBWC);
            s.no_out_fence = true;
        }

        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let (ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((ready.magic, ready.flags), (MAGIC_READY, FLAG_SHOWING));

        // First non-linear buffer fails with Unsupported -> xnuhost emits READY(SHOWING | REQUIRE_LINEAR) once.
        let dmabuf1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 10,
                width: 720,
                height: 1560,
                stride: 2880,
                fourcc: 0x3432_4241,
                modifier: UBWC,
                ..Default::default()
            },
            Some(dmabuf1.as_raw_fd()),
        )
        .unwrap();
        let (fallback_ready, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((fallback_ready.magic, fallback_ready.flags), (MAGIC_READY, FLAG_SHOWING | FLAG_REQUIRE_LINEAR));

        // A second non-linear buffer must not emit duplicate READY packets; its frame is still released cleanly.
        let dmabuf2 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 11,
                width: 720,
                height: 1560,
                stride: 2880,
                fourcc: 0x3432_4241,
                modifier: UBWC,
                ..Default::default()
            },
            Some(dmabuf2.as_raw_fd()),
        )
        .unwrap();
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 11, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        let (rel_rejected, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel_rejected.magic, rel_rejected.buffer, rel_rejected.seq), (MAGIC_RELEASED, 11, 1));

        // Client switches to linear (modifier 0) and presents frames cleanly (no out-fence, matching Present::Flip).
        let dmabuf_lin1 = dummy_fd();
        let dmabuf_lin2 = dummy_fd();
        for (buf_id, fd) in [(20u64, &dmabuf_lin1), (21u64, &dmabuf_lin2)] {
            send_packet(
                client.as_raw_fd(),
                &Packet {
                    magic: MAGIC_BUFFER,
                    version: PROTOCOL_VERSION,
                    buffer: buf_id,
                    width: 720,
                    height: 1560,
                    stride: 2880,
                    fourcc: 0x3432_4241,
                    modifier: 0,
                    ..Default::default()
                },
                Some(fd.as_raw_fd()),
            )
            .unwrap();
        }
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 20, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 21, seq: 3, ..Default::default() },
            None,
        )
        .unwrap();
        // Frame 2 is released without a fence once Frame 3 commits (Present::Flip out_fence == None path).
        let (rel2, fence2) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel2.magic, rel2.buffer, rel2.seq, rel2.flags), (MAGIC_RELEASED, 20, 2, 0));
        assert!(fence2.is_none());
        assert_eq!(state.0.lock().unwrap().flipped.len(), 2);

        rx.stop();
    }
}
