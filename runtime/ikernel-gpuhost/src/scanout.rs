// SPDX-License-Identifier: GPL-3.0-or-later

//! The scanout link (PROTOCOL.md): each presented frame goes to xnuhost's panel as the dma-buf it was drawn in, with
//! its layout and acquire fence, over a SOCK_SEQPACKET unix socket with SCM_RIGHTS. Nothing reads, writes or copies a
//! pixel here: per frame this sends one 64-byte packet (and, the first time a buffer of the ring is presented on a
//! connection, one more with the buffer's dma-buf).
//!
//! OneiOS's replacement for display_out.hpp's link to iDroid's app. The images come from the same AImageReader ring
//! (display_out.rs); this module only knows them as `Image`s: a buffer id, a dma-buf, a layout, and how to hand the
//! image back to its queue with a release fence.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::ndk::{AHardwareBufferDesc, AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM, AHARDWAREBUFFER_FORMAT_R8G8B8X8_UNORM};

pub const PACKET_SIZE: usize = 64;
pub const VERSION: u32 = 1;

pub const HELLO: u32 = 0x4c48_534f; // "OSHL"
pub const BUFFER: u32 = 0x4642_534f; // "OSBF"
pub const FRAME: u32 = 0x5246_534f; // "OSFR"
pub const FORGET: u32 = 0x4746_534f; // "OSFG"
pub const READY: u32 = 0x4452_534f; // "OSRD"
pub const RELEASED: u32 = 0x4c52_534f; // "OSRL"

/// FRAME flags bit 0: an acquire fence is attached.
pub const ACQUIRE_FENCE: u32 = 1 << 0;
/// READY flags bit 0: xnuhost owns the panel and flips the frames it is sent.
pub const SHOWING: u32 = 1 << 0;
pub const PQ: u32 = 2;
pub const HLG: u32 = 4;
/// READY flags bit 3: xnuhost rejected a non-linear modifier and requests linear (`0`) buffers.
pub const REQUIRE_LINEAR: u32 = 1 << 3;
pub const AB30: u32 = u32::from_le_bytes(*b"AB30");
pub const RGB10A2: u32 = 0x2b; // AHARDWAREBUFFER_FORMAT_R10G10B10A2_UNORM

fn valid_transfer(transfer: u32, caps: u32, fourcc: u32) -> bool {
    transfer == 0 || (matches!(transfer, PQ | HLG) && caps & transfer != 0 && fourcc == AB30)
}
/// RELEASED flags bit 0: a release fence is attached.
pub const RELEASE_FENCE: u32 = 1 << 0;

pub const DRM_FORMAT_ABGR8888: u32 = 0x3432_4241; // "AB24"
pub const DRM_FORMAT_XBGR8888: u32 = 0x3432_4258; // "XB24"
pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;
pub const DRM_FORMAT_MOD_QCOM_COMPRESSED: u64 = 0x0500_0000_0000_0001;
/// Qualcomm's gralloc UBWC allocation bit (GRALLOC_USAGE_PRIVATE_ALLOC_UBWC, AHARDWAREBUFFER_USAGE_VENDOR_0).
pub const USAGE_QCOM_UBWC: u64 = 1 << 28;

pub const DEFAULT_ADDRESS: &str = "@oneios-scanout";
pub const DEFAULT_IMAGES: usize = 4;
/// The least time between two connection attempts.
pub const RECONNECT: Duration = Duration::from_millis(500);

/// The 64-byte packet, both ways.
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

impl Packet {
    pub fn new(magic: u32) -> Packet {
        Packet { magic, version: VERSION, ..Default::default() }
    }

    pub fn encode(&self) -> [u8; PACKET_SIZE] {
        let mut b = [0u8; PACKET_SIZE];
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

    pub fn decode(b: &[u8]) -> Option<Packet> {
        if b.len() != PACKET_SIZE {
            return None;
        }
        let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        Some(Packet {
            magic: u32_at(0),
            version: u32_at(4),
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
}

/// A buffer of the ring as xnuhost imports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    pub id: u64,
    pub width: u32,
    pub height: u32,
    /// bytes per row
    pub stride: u32,
    pub offset: u32,
    pub fourcc: u32,
    pub modifier: u64,
}

pub(crate) fn sdr_buffer_fourcc(format: u32) -> Option<u32> {
    match format {
        AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM => Some(DRM_FORMAT_ABGR8888),
        AHARDWAREBUFFER_FORMAT_R8G8B8X8_UNORM => Some(DRM_FORMAT_XBGR8888),
        _ => None,
    }
}

impl Layout {
    fn buffer_packet(&self) -> Packet {
        Packet {
            buffer: self.id,
            width: self.width,
            height: self.height,
            stride: self.stride,
            offset: self.offset,
            fourcc: self.fourcc,
            modifier: self.modifier,
            ..Packet::new(BUFFER)
        }
    }
    /// AImageReader remains SDR. Only the negotiated direct window can use RGB10A2.
    pub(crate) fn from_sdr_buffer(id: u64, desc: &AHardwareBufferDesc, modifier: u64) -> Option<Self> {
        sdr_buffer_fourcc(desc.format)?;
        Self::from_direct_buffer(id, desc, modifier)
    }
    pub(crate) fn from_direct_buffer(id: u64, desc: &AHardwareBufferDesc, modifier: u64) -> Option<Self> {
        if desc.width == 0 || desc.height == 0 || desc.layers != 1 || desc.stride < desc.width {
            return None;
        }
        Some(Self {
            id,
            width: desc.width,
            height: desc.height,
            stride: desc.stride.checked_mul(4)?,
            offset: 0,
            fourcc: if desc.format == RGB10A2 { AB30 } else { sdr_buffer_fourcc(desc.format)? },
            modifier,
        })
    }
}

/// The modifier of a gralloc buffer: prefers `--scanout-modifier` override (`override_mod`), then Qualcomm
/// `private_handle_t` UBWC inspection (`handle_ubwc`, matching Mesa Turnip's `u_gralloc_fallback.c`), falling back
/// to the `USAGE_QCOM_UBWC` usage bit.
pub fn modifier_for(usage: u64, handle_ubwc: Option<bool>, override_mod: Option<u64>) -> u64 {
    override_mod.unwrap_or_else(|| {
        let ubwc = handle_ubwc.unwrap_or((usage & USAGE_QCOM_UBWC) != 0);
        if ubwc {
            DRM_FORMAT_MOD_QCOM_COMPRESSED
        } else {
            DRM_FORMAT_MOD_LINEAR
        }
    })
}

/// A presented image, held while xnuhost may show it.
pub trait Image: Send {
    /// Back to its queue, the next draw into it waiting for `fence` (-1: none) on the GPU. Takes the fence.
    fn release(self: Box<Self>, fence: RawFd);
}

/// Where the link goes (`--scanout`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// A filesystem path.
    Path(String),
    /// A name in the abstract namespace (`@name`).
    Abstract(String),
    /// A connected socket inherited across exec (`fd:N`): no reconnection.
    Fd(RawFd),
}

impl Address {
    pub fn parse(s: &str) -> Option<Address> {
        if let Some(n) = s.strip_prefix("fd:") {
            return n.parse().ok().filter(|&fd: &RawFd| fd >= 0).map(Address::Fd);
        }
        if let Some(name) = s.strip_prefix('@') {
            return (!name.is_empty() && name.len() < 107).then(|| Address::Abstract(name.to_string()));
        }
        (!s.is_empty() && s.len() < 108).then(|| Address::Path(s.to_string()))
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Address::Path(p) => write!(f, "{p}"),
            Address::Abstract(n) => write!(f, "@{n}"),
            Address::Fd(n) => write!(f, "fd:{n}"),
        }
    }
}

fn errno_text() -> String {
    std::io::Error::last_os_error().to_string()
}

fn connect(address: &Address) -> Result<OwnedFd, String> {
    let (name, abstract_) = match address {
        Address::Fd(fd) => return Ok(unsafe { OwnedFd::from_raw_fd(*fd) }),
        Address::Path(p) => (p.as_bytes(), false),
        Address::Abstract(n) => (n.as_bytes(), true),
    };
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(errno_text());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let at = usize::from(abstract_);
        for (i, &c) in name.iter().enumerate() {
            addr.sun_path[at + i] = c as libc::c_char;
        }
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + at + name.len();
        if libc::connect(fd.as_raw_fd(), &addr as *const _ as *const libc::sockaddr, len as libc::socklen_t) != 0 {
            return Err(errno_text());
        }
        Ok(fd)
    }
}

/// One packet, with `fd` as SCM_RIGHTS where it is one (-1: none).
pub fn send_packet(sock: RawFd, p: &Packet, fd: RawFd) -> bool {
    let bytes = p.encode();
    unsafe {
        let mut iov = libc::iovec { iov_base: bytes.as_ptr() as *mut _, iov_len: bytes.len() };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        // CMSG_SPACE(sizeof(int)) is 24 on LP64; u64 words keep it aligned for cmsghdr.
        let mut control = [0u64; 4];
        if fd >= 0 {
            msg.msg_control = control.as_mut_ptr() as *mut _;
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            let cm = libc::CMSG_FIRSTHDR(&msg);
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SCM_RIGHTS;
            (*cm).cmsg_len = libc::CMSG_LEN(4) as _;
            std::ptr::copy_nonoverlapping(&fd as *const RawFd as *const u8, libc::CMSG_DATA(cm), 4);
        }
        loop {
            let n = libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL);
            if n < 0 && errno() == libc::EINTR {
                continue;
            }
            return n == PACKET_SIZE as isize;
        }
    }
}

/// One packet and the descriptors that came with it, or None at the link's end or a packet of another size.
pub fn recv_packet(sock: RawFd) -> Option<(Packet, Vec<OwnedFd>)> {
    let mut fds = Vec::new();
    let packet = recv_packet_into(sock, |fd| fds.push(fd))?;
    Some((packet, fds))
}

// READY carries no fd and RELEASED carries at most one. Keep that fence inline on the link thread.
fn recv_release_packet(sock: RawFd) -> Option<(Packet, Option<OwnedFd>)> {
    let mut fence = None;
    let mut excess = false;
    let packet = recv_packet_into(sock, |fd| excess |= fence.replace(fd).is_some())?;
    (!excess).then_some((packet, fence))
}

fn recv_packet_into(sock: RawFd, mut receive: impl FnMut(OwnedFd)) -> Option<Packet> {
    let mut bytes = [0u8; PACKET_SIZE + 1];
    unsafe {
        let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr() as *mut _, iov_len: bytes.len() };
        let mut control = [0u64; 8];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut _;
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        let n = loop {
            let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n < 0 && errno() == libc::EINTR {
                continue;
            }
            break n;
        };
        if n >= 0 {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4;
                    for i in 0..count {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(c).add(4 * i),
                            &mut fd as *mut RawFd as *mut u8,
                            4,
                        );
                        receive(OwnedFd::from_raw_fd(fd));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        if n != PACKET_SIZE as isize || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return None;
        }
        Packet::decode(&bytes[..PACKET_SIZE])
    }
}

/// The link's settings (`--scanout`, `--mode`, `--scanout-images`, `--scanout-modifier`).
#[derive(Clone, Debug)]
pub struct Config {
    pub address: Address,
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
    pub images: usize,
    pub modifier: Option<u64>,
}

mod changes;

// The direct Vulkan queue passes a slot by value. AImageReader and callers with
// their own cleanup still use the public Image contract.
pub(crate) enum ImageToken {
    Direct(crate::scanout_window::WindowSlotImage),
    Other(Box<dyn Image>),
}
impl ImageToken {
    fn release(self, fence: RawFd) {
        match self {
            Self::Direct(slot) => slot.release(fence),
            Self::Other(image) => image.release(fence),
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Commits {
    last: u64,
    intervals: u32,
    elapsed: u64,
    over_12_5: u32,
    over_20: u32,
    longest: u64,
    unshown: u32,
}

impl Commits {
    // RELEASED carries the timestamp immediately after a successful KMS
    // commit, or zero if the mailbox discarded the frame.
    fn record(&mut self, ns: u64) {
        if ns == 0 {
            self.unshown += 1;
            return;
        }
        if self.last != 0 && ns > self.last {
            let delta = ns - self.last;
            self.intervals += 1;
            self.elapsed += delta;
            self.over_12_5 += u32::from(delta > 12_500_000);
            self.over_20 += u32::from(delta > 20_000_000);
            self.longest = self.longest.max(delta);
        }
        self.last = ns;
    }

    fn take_window(&mut self) -> Self {
        std::mem::replace(self, Self { last: self.last, ..Self::default() })
    }
}

/// Commit times on the link reader's own stack. Collect the timestamps
/// already supplied by KMS, without a new clock read or a per-frame log.
struct CommitTrace {
    us: [u64; 128],
    len: usize,
}

impl CommitTrace {
    fn new() -> Self {
        Self { us: [0; 128], len: 0 }
    }

    fn record(&mut self, ns: u64, say: impl Fn(&str)) {
        if ns == 0 {
            return; // mailbox discard
        }
        let us = ns / 1000;
        if self.len != 0 && us < self.us[self.len - 1] {
            self.flush(&say);
        }
        self.us[self.len] = us;
        self.len += 1;
        if self.len == self.us.len() || us - self.us[0] >= 1_000_000 {
            self.flush(say);
        }
    }

    fn flush(&mut self, say: impl Fn(&str)) {
        if self.len == 0 {
            return;
        }
        // Absolute first stamp per batch. Subtract after converting so that
        // rounding never accumulates and gaps between batches are recoverable.
        let mut line = String::with_capacity(48 + self.len * 7);
        write!(line, "the scanout: KMS us {}", self.us[0]).unwrap();
        let mut separator = " +";
        for pair in self.us[..self.len].windows(2) {
            write!(line, "{separator}{}", pair[1] - pair[0]).unwrap();
            separator = ",";
        }
        say(&line);
        self.len = 0;
    }
}

struct Held {
    sample: Option<Box<changes::Sample>>,
    buffer: u64,
    image: ImageToken,
}

struct State {
    commits: Commits,
    compare: Option<std::sync::mpsc::SyncSender<changes::Frame>>,
    link: Option<Arc<OwnedFd>>,
    /// bumped at each new connection, so a reader of an older one changes nothing of the new one's
    generation: u64,
    showing: bool,
    hdr_caps: u32,
    require_linear: bool,
    on_linear_fallback: Option<Box<dyn FnOnce() + Send>>,
    checked: u64,
    over: bool,
    last_try: Option<Instant>,
    /// the buffers this connection's xnuhost knows
    sent: HashSet<u64>,
    /// the frames xnuhost has, by sequence
    held: BTreeMap<u32, Held>,
    seq: u32,
    refresh_mhz: u32,
    since: Option<Instant>,
    frames: u32,
    presented: u32,
    released: u32,
    dropped: u32,
    waited: u32,
}

/// The GPU host's end of the scanout link.
pub struct Scanout {
    config: Config,
    say: fn(&str),
    state: Mutex<State>,
    image_released: Condvar,
}

/// What `present` did with an image.
#[derive(Debug, PartialEq, Eq)]
pub enum Presented {
    /// Sent: xnuhost holds it until its RELEASED.
    Sent,
    /// Not sent (no link, not showing, or a send that failed): handed back to its queue.
    Dropped,
}

impl Scanout {
    pub fn new(config: Config, say: fn(&str)) -> Arc<Scanout> {
        let refresh_mhz = config.refresh_mhz;
        Arc::new(Scanout {
            config,
            say,
            state: Mutex::new(State {
                commits: Commits::default(),
                compare: None,
                link: None,
                generation: 0,
                showing: false,
                hdr_caps: 0,
                require_linear: false,
                on_linear_fallback: None,
                checked: 0,
                over: false,
                last_try: None,
                sent: HashSet::new(),
                held: BTreeMap::new(),
                seq: 0,
                refresh_mhz,
                since: None,
                frames: 0,
                presented: 0,
                released: 0,
                dropped: 0,
                waited: 0,
            }),
            image_released: Condvar::new(),
        })
    }

    pub fn hdr_caps(&self) -> u32 {
        self.lock().hdr_caps
    }

    /// True once xnuhost signaled `READY` with `REQUIRE_LINEAR` after rejecting a non-linear modifier.
    pub fn require_linear(&self) -> bool {
        self.lock().require_linear
    }

    /// Registers a one-shot callback invoked on a helper thread when xnuhost requests linear fallback.
    pub fn set_on_linear_fallback(&self, cb: Box<dyn FnOnce() + Send>) {
        let mut s = self.lock();
        if s.require_linear {
            drop(s);
            let _ = std::thread::Builder::new().name("scanout-linear".into()).spawn(cb);
        } else {
            s.on_linear_fallback = Some(cb);
        }
    }

    /// Check one disposable allocation against both KMS states before making the swapchain.
    pub fn check_hdr(&self, layout: &Layout, fd: RawFd) -> u32 {
        let mut s = self.lock();
        let generation = s.generation;
        s.checked = 0;
        let Some(sock) = s.link.as_ref().filter(|_| s.showing && s.hdr_caps != 0 && layout.id != 0) else { return 0 };
        let mut packet = layout.buffer_packet();
        packet.flags = 2;
        if !send_packet(sock.as_raw_fd(), &packet, fd) {
            return 0;
        }
        let (s, _) = self
            .image_released
            .wait_timeout_while(s, Duration::from_millis(250), |s| {
                s.generation == generation && s.showing && s.checked != layout.id
            })
            .unwrap_or_else(|e| e.into_inner());
        if s.generation == generation && s.showing && s.checked == layout.id {
            s.hdr_caps
        } else {
            0
        }
    }

    pub fn images(&self) -> usize {
        self.config.images
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether xnuhost flips what is presented now.
    pub fn showing(&self) -> bool {
        let s = self.lock();
        s.link.is_some() && s.showing
    }

    /// Waits (on the state's condition) until xnuhost shows the frames or `timeout` passes: whether it does.
    pub fn wait_showing(&self, timeout: Duration) -> bool {
        let s = self.lock();
        let (s, _) = self
            .image_released
            .wait_timeout_while(s, timeout, |s| !(s.link.is_some() && s.showing))
            .unwrap_or_else(|e| e.into_inner());
        s.link.is_some() && s.showing
    }

    /// The panel's refresh as xnuhost last said it (millihertz), or the configured one.
    pub fn refresh_mhz(&self) -> u32 {
        self.lock().refresh_mhz
    }

    /// A second's count, for the log: a present asked of the display.
    pub fn note_presented(&self) {
        self.lock().presented += 1;
    }

    /// Connects where there is no link, at most once every RECONNECT (never again after an `fd:N` link ended).
    pub fn ensure_link(self: &Arc<Self>) {
        let mut s = self.lock();
        self.ensure_link_locked(&mut s);
    }

    /// Waits on the state's condition while the whole ring is held by xnuhost, before acquiring the next image from
    /// an `AImageReader` sized to `config.images`.
    pub fn wait_slot(&self) {
        let mut s = self.lock();
        if s.link.is_some() && s.held.len() >= self.config.images {
            s.waited += 1;
            let generation = s.generation;
            drop(
                self.image_released
                    .wait_while(s, |s| {
                        s.link.is_some() && s.generation == generation && s.held.len() >= self.config.images
                    })
                    .unwrap_or_else(|e| e.into_inner()),
            );
        }
    }

    fn ensure_link_locked(self: &Arc<Self>, s: &mut State) {
        if s.link.is_some() || s.over {
            return;
        }
        let now = Instant::now();
        if s.last_try.is_some_and(|t| now.duration_since(t) < RECONNECT) {
            return;
        }
        let first = s.last_try.is_none();
        s.last_try = Some(now);
        if matches!(self.config.address, Address::Fd(_)) {
            s.over = true; // one connection only, made now
        }
        let sock = match connect(&self.config.address) {
            Ok(sock) => Arc::new(sock),
            Err(e) => {
                if first {
                    (self.say)(&format!(
                        "the scanout: cannot connect to {} ({e}); trying again at a frame",
                        self.config.address
                    ));
                }
                return;
            }
        };
        let mut hello = Packet::new(HELLO);
        hello.width = self.config.width;
        hello.height = self.config.height;
        hello.fourcc = DRM_FORMAT_ABGR8888;
        hello.refresh_mhz = self.config.refresh_mhz;
        if !send_packet(sock.as_raw_fd(), &hello, -1) {
            (self.say)(&format!("the scanout: no hello to {} ({})", self.config.address, errno_text()));
            return;
        }
        s.commits = Commits::default();
        s.generation += 1;
        s.link = Some(sock.clone());
        s.showing = false;
        s.sent.clear();
        (self.say)(&format!(
            "the scanout: connected to {} ({}x{}, {} images)",
            self.config.address, self.config.width, self.config.height, self.config.images
        ));
        let this = self.clone();
        let generation = s.generation;
        std::thread::Builder::new()
            .name("scanout-link".into())
            .spawn(move || this.link_loop(sock, generation))
            .expect("the scanout's thread");
    }

    /// A frame presented in the buffer `layout` describes, whose dma-buf is `dmabuf` (borrowed: sent as a
    /// duplicate the first time on a connection), drawn once `acquire` signals. `swap_ns` is the compositor's
    /// SwapEnd (0 unknown). Waits while the whole ring is xnuhost's (the condition, not a poll).
    pub fn present(
        self: &Arc<Self>,
        layout: &Layout,
        dmabuf: RawFd,
        acquire: Option<OwnedFd>,
        image: Box<dyn Image>,
        swap_ns: u64,
    ) -> Presented {
        self.present_rgb(layout, dmabuf, acquire, image, swap_ns, 0)
    }
    pub fn present_rgb(
        self: &Arc<Self>,
        layout: &Layout,
        dmabuf: RawFd,
        acquire: Option<OwnedFd>,
        image: Box<dyn Image>,
        swap_ns: u64,
        transfer: u32,
    ) -> Presented {
        self.present_token(layout, dmabuf, acquire, ImageToken::Other(image), swap_ns, transfer)
    }

    pub(crate) fn present_token(
        self: &Arc<Self>,
        layout: &Layout,
        dmabuf: RawFd,
        acquire: Option<OwnedFd>,
        image: ImageToken,
        swap_ns: u64,
        transfer: u32,
    ) -> Presented {
        let mut s = self.lock();
        self.ensure_link_locked(&mut s);
        if s.link.is_some() && s.held.len() >= self.config.images {
            // The display engine may still be reading the oldest.
            s.waited += 1;
            let generation = s.generation;
            s = self
                .image_released
                .wait_while(s, |s| s.link.is_some() && s.generation == generation && s.held.len() >= self.config.images)
                .unwrap_or_else(|e| e.into_inner());
        }
        // A reconnect can keep the swapchain but loses KMS validation. Recheck the
        // first real buffer once on the new socket. No pixels are read by TEST_ONLY.
        if layout.fourcc == AB30 && s.checked == 0 && s.showing && s.hdr_caps != 0 && s.sent.is_empty() {
            drop(s);
            self.check_hdr(layout, dmabuf);
            s = self.lock();
        }
        // The state lock keeps the link alive through both sends and any shutdown.
        let Some(sock) = s
            .link
            .as_ref()
            .map(AsRawFd::as_raw_fd)
            .filter(|_| s.showing && valid_transfer(transfer, s.hdr_caps, layout.fourcc))
        else {
            s.dropped += 1;
            drop(s);
            image.release(acquire.map_or(-1, into_raw));
            return Presented::Dropped;
        };
        let mut ok = true;
        let first = !s.sent.contains(&layout.id);
        if first {
            let p = layout.buffer_packet();
            ok = send_packet(sock, &p, dmabuf);
            if ok {
                s.sent.insert(layout.id);
            }
        }
        s.seq = s.seq.wrapping_add(1).max(1);
        let seq = s.seq;
        if ok {
            let mut p = Packet::new(FRAME);
            p.buffer = layout.id;
            p.seq = seq;
            p.time_ns = swap_ns;
            p.flags = transfer | if acquire.is_some() { ACQUIRE_FENCE } else { 0 };
            ok = send_packet(sock, &p, acquire.as_ref().map_or(-1, |f| f.as_raw_fd()));
        }
        if !ok {
            // A BUFFER may have gone without its FRAME: the link starts again.
            unsafe { libc::shutdown(sock, libc::SHUT_RDWR) };
            s.dropped += 1;
            drop(s);
            image.release(acquire.map_or(-1, into_raw));
            return Presented::Dropped;
        }
        let sample = s.compare.as_ref().and_then(|tx| changes::Sample::capture(*layout, dmabuf, tx));
        s.held.insert(seq, Held { buffer: layout.id, image, sample });
        s.frames += 1;
        let now = Instant::now();
        let since = *s.since.get_or_insert(now);
        let elapsed = now.duration_since(since);
        let summary = if elapsed >= Duration::from_secs(1) {
            let (frames, presented, released, dropped, waited, held) =
                (s.frames, s.presented, s.released, s.dropped, s.waited, s.held.len());
            let c = s.commits.take_window();
            s.since = Some(now);
            s.frames = 0;
            s.presented = 0;
            s.released = 0;
            s.dropped = 0;
            s.waited = 0;
            Some((frames, presented, released, dropped, waited, held, c))
        } else {
            None
        };
        // SCM_RIGHTS duplicated the fence. Keep close(2) and all formatting
        // outside the release thread's lock, even for a new swapchain.
        drop(s);
        drop(acquire);
        if first {
            (self.say)(&format!(
                "the scanout: buffer {:#x} {}x{} stride {} offset {} fourcc {:#x} modifier {:#x}",
                layout.id, layout.width, layout.height, layout.stride, layout.offset, layout.fourcc, layout.modifier
            ));
        }
        if let Some((frames, presented, released, dropped, waited, held, c)) = summary {
            let t = elapsed.as_secs_f64();
            (self.say)(&format!(
                "the scanout: {frames} frames to the panel in {t:.2} s ({presented} presents asked, {released} released, {dropped} dropped, {waited} waits for release, {held} held) commits: {} intervals, {} ns, {} >12.5ms, {} >20ms, {} max-us, {} unshown",
                c.intervals, c.elapsed, c.over_12_5, c.over_20, c.longest.div_ceil(1000), c.unshown
            ));
        }
        Presented::Sent
    }

    /// `buffer` will not be presented again on this connection (its queue was replaced).
    pub fn forget(&self, buffer: u64) {
        let mut s = self.lock();
        if !s.sent.remove(&buffer) {
            return;
        }
        if let Some(sock) = s.link.clone() {
            let mut p = Packet::new(FORGET);
            p.buffer = buffer;
            send_packet(sock.as_raw_fd(), &p, -1);
        }
    }

    /// The link's thread: READY and RELEASED, to the link's end.
    fn link_loop(self: Arc<Self>, sock: Arc<OwnedFd>, generation: u64) {
        let mut why = "closed";
        let mut trace = CommitTrace::new();
        loop {
            let Some((p, fence)) = recv_release_packet(sock.as_raw_fd()) else { break };
            let with_fence = p.magic == RELEASED && p.flags == RELEASE_FENCE;
            let valid = p.version == VERSION
                && match p.magic {
                    RELEASED => (p.flags == 0 || with_fence) && fence.is_some() == with_fence,
                    READY => fence.is_none(),
                    _ => false,
                };
            if !valid {
                why = "a protocol error";
                break;
            }
            let mut s = self.lock();
            if s.generation != generation {
                return;
            }
            if p.magic == READY {
                let showing = p.flags & SHOWING != 0;
                let changed = showing != s.showing;
                if changed {
                    s.commits.last = 0;
                }
                s.showing = showing;
                s.hdr_caps = p.flags & (PQ | HLG);
                let mut linear_fallback_cb = None;
                let linear_newly_requested = (p.flags & REQUIRE_LINEAR != 0) && !s.require_linear;
                if linear_newly_requested {
                    s.require_linear = true;
                    linear_fallback_cb = s.on_linear_fallback.take();
                }
                if p.buffer != 0 {
                    s.checked = p.buffer;
                }
                if p.refresh_mhz != 0 {
                    s.refresh_mhz = p.refresh_mhz;
                }
                self.image_released.notify_all();
                drop(s);
                if linear_newly_requested {
                    (self.say)("the scanout: xnuhost requested linear buffers; switching to linear fallback");
                    if let Some(cb) = linear_fallback_cb {
                        let _ = std::thread::Builder::new().name("scanout-linear".into()).spawn(cb);
                    }
                }
                if changed {
                    trace.flush(self.say);
                    (self.say)(if showing {
                        "the scanout: xnuhost shows it"
                    } else {
                        "the scanout: xnuhost has the panel off"
                    });
                }
                continue;
            }
            match s.held.remove(&p.seq) {
                Some(held) if held.buffer == p.buffer || p.buffer == 0 => {
                    s.released += 1;
                    let showing = s.showing;
                    if showing {
                        s.commits.record(p.time_ns);
                    }
                    // READY handles power/HDR waits. Only a full ring had slot waiters.
                    if s.held.len() + 1 == self.config.images {
                        self.image_released.notify_all();
                    }
                    drop(s);
                    if let Some(sample) = held.sample.filter(|_| p.time_ns != 0) {
                        sample.offer(p.seq, held.image, fence);
                    } else {
                        held.image.release(fence.map_or(-1, into_raw));
                    }
                    if showing {
                        trace.record(p.time_ns, self.say);
                    }
                }
                Some(held) => {
                    s.held.insert(p.seq, held);
                    why = "a release of another buffer";
                    break;
                }
                None => {}
            }
        }
        unsafe { libc::shutdown(sock.as_raw_fd(), libc::SHUT_RDWR) };
        let held = {
            let mut s = self.lock();
            if s.generation != generation {
                return;
            }
            (self.say)(&format!("the scanout: the link to {} ended ({why})", self.config.address));
            s.link = None;
            s.showing = false;
            s.hdr_caps = 0;
            s.checked = 0;
            s.sent.clear();
            self.image_released.notify_all();
            std::mem::take(&mut s.held)
        };
        // Everything the connection held is back: xnuhost drops its framebuffers once they are off the glass.
        for (_, h) in held {
            h.image.release(-1);
        }
        trace.flush(self.say);
    }
}

/// This thread's errno.
pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn into_raw(fd: OwnedFd) -> RawFd {
    std::os::fd::IntoRawFd::into_raw_fd(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_preserves_commit_times_across_gaps_discards_and_reordering() {
        let lines = std::cell::RefCell::new(Vec::new());
        let say = |s: &str| lines.borrow_mut().push(s.to_owned());
        let mut trace = CommitTrace::new();
        trace.flush(say);
        for ns in [1_000_000_600, 1_008_333_933, 0, 1_016_667_266, 4_000_000_000, 5_000_000_000, 4_500_000_000] {
            trace.record(ns, say);
        }
        trace.flush(say);
        assert_eq!(
            lines.into_inner(),
            [
                "the scanout: KMS us 1000000 +8333,8334,2983333",
                "the scanout: KMS us 5000000",
                "the scanout: KMS us 4500000",
            ]
        );
    }

    #[test]
    fn trace_capacity_flushes_without_losing_stamps_or_truncating_a_line() {
        let lines = std::cell::RefCell::new(Vec::new());
        let say = |s: &str| lines.borrow_mut().push(s.to_owned());
        let mut trace = CommitTrace::new();
        for n in 1..=129 {
            trace.record(4_000_000 * n, say);
        }
        trace.flush(say);
        let lines = lines.into_inner();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].len() < 1900);
        assert_eq!(lines[0].split_once(" +").unwrap().1.split(',').count(), 127);
        assert_eq!(lines[1], "the scanout: KMS us 516000");
    }

    #[test]
    fn commit_spacing_preserves_boundary_gaps_and_excludes_mailbox_drops() {
        let mut c = Commits::default();
        c.record(1_000_000);
        c.record(9_333_333);
        assert_eq!(c.take_window().intervals, 1);
        c.record(0);
        c.record(26_000_000);
        c.record(48_000_000);
        let w = c.take_window();
        assert_eq!((w.intervals, w.elapsed, w.longest), (2, 38_666_667, 22_000_000));
        assert_eq!((w.unshown, w.over_12_5, w.over_20), (1, 2, 1));
        assert_eq!(c.intervals, 0);
    }

    #[test]
    fn scanout_uses_the_described_format_and_pitch() {
        let desc = AHardwareBufferDesc {
            width: 1440,
            height: 3120,
            layers: 1,
            format: AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM,
            stride: 1472,
            ..Default::default()
        };
        let layout = Layout::from_sdr_buffer(1, &desc, DRM_FORMAT_MOD_LINEAR).unwrap();
        assert_eq!((layout.fourcc, layout.stride), (DRM_FORMAT_ABGR8888, 5888));
        let deep = AHardwareBufferDesc { format: RGB10A2, ..desc };
        let deep = Layout::from_direct_buffer(1, &deep, 0).unwrap();
        assert_eq!(deep.fourcc, AB30);
        assert_eq!(deep.stride, layout.stride);
        assert!(!valid_transfer(PQ, 0, AB30));
        assert!(!valid_transfer(HLG, PQ, AB30));
        assert!(!valid_transfer(PQ | HLG, PQ | HLG, AB30));
        assert!(!valid_transfer(PQ, PQ, DRM_FORMAT_ABGR8888));
        assert!(valid_transfer(PQ, PQ, AB30));
        assert!(valid_transfer(HLG, PQ | HLG, AB30));
        assert!(valid_transfer(0, PQ | HLG, AB30));
        let rgbx = AHardwareBufferDesc { format: AHARDWAREBUFFER_FORMAT_R8G8B8X8_UNORM, ..desc };
        let layout = Layout::from_sdr_buffer(2, &rgbx, DRM_FORMAT_MOD_LINEAR).unwrap();
        assert_eq!(layout.fourcc, DRM_FORMAT_XBGR8888);

        for invalid in [
            AHardwareBufferDesc { format: 0x2b, ..desc }, // R10G10B10A2
            AHardwareBufferDesc { format: 0x16, ..desc }, // RGBA FP16
            AHardwareBufferDesc { stride: 1439, ..desc },
            AHardwareBufferDesc { stride: u32::MAX, ..desc },
            AHardwareBufferDesc { layers: 2, ..desc },
        ] {
            assert!(Layout::from_sdr_buffer(1, &invalid, DRM_FORMAT_MOD_LINEAR).is_none());
        }
    }

    #[test]
    fn magics_spell_their_names() {
        assert_eq!(&HELLO.to_le_bytes(), b"OSHL");
        assert_eq!(&BUFFER.to_le_bytes(), b"OSBF");
        assert_eq!(&FRAME.to_le_bytes(), b"OSFR");
        assert_eq!(&FORGET.to_le_bytes(), b"OSFG");
        assert_eq!(&READY.to_le_bytes(), b"OSRD");
        assert_eq!(&RELEASED.to_le_bytes(), b"OSRL");
        assert_eq!(&DRM_FORMAT_ABGR8888.to_le_bytes(), b"AB24");
        assert_eq!(&DRM_FORMAT_XBGR8888.to_le_bytes(), b"XB24");
    }

    #[test]
    fn packet_layout_is_the_protocol_table() {
        let p = Packet {
            magic: FRAME,
            version: 1,
            buffer: 0x1122_3344_5566_7788,
            seq: 9,
            flags: 1,
            width: 1440,
            height: 3120,
            stride: 5760,
            offset: 0,
            fourcc: DRM_FORMAT_ABGR8888,
            refresh_mhz: 120_000,
            modifier: DRM_FORMAT_MOD_QCOM_COMPRESSED,
            time_ns: 77,
        };
        let b = p.encode();
        assert_eq!(&b[0..4], b"OSFR");
        assert_eq!(u64::from_le_bytes(b[8..16].try_into().unwrap()), 0x1122_3344_5566_7788);
        assert_eq!(u32::from_le_bytes(b[44..48].try_into().unwrap()), 120_000);
        assert_eq!(u64::from_le_bytes(b[48..56].try_into().unwrap()), DRM_FORMAT_MOD_QCOM_COMPRESSED);
        assert_eq!(u64::from_le_bytes(b[56..64].try_into().unwrap()), 77);
        assert_eq!(Packet::decode(&b), Some(p));
        assert_eq!(Packet::decode(&b[..63]), None);
    }

    #[test]
    fn addresses_parse() {
        assert_eq!(Address::parse("@oneios-scanout"), Some(Address::Abstract("oneios-scanout".into())));
        assert_eq!(Address::parse("fd:5"), Some(Address::Fd(5)));
        assert_eq!(Address::parse("/dev/socket/x"), Some(Address::Path("/dev/socket/x".into())));
        assert_eq!(Address::parse("fd:-1"), None);
        assert_eq!(Address::parse("@"), None);
        assert_eq!(Address::parse(""), None);
    }

    #[test]
    fn ubwc_usage_picks_the_qualcomm_modifier() {
        // Qualcomm private_handle_t ('gmsm') UBWC flag overrides missing USAGE_QCOM_UBWC bit.
        assert_eq!(modifier_for(0xb00, Some(true), None), DRM_FORMAT_MOD_QCOM_COMPRESSED);
        assert_eq!(modifier_for(USAGE_QCOM_UBWC | 0xb00, Some(false), None), DRM_FORMAT_MOD_LINEAR);
        // Non-'gmsm' fallback uses USAGE_QCOM_UBWC bit.
        assert_eq!(modifier_for(USAGE_QCOM_UBWC | 0x100, None, None), DRM_FORMAT_MOD_QCOM_COMPRESSED);
        assert_eq!(modifier_for(0x100, None, None), DRM_FORMAT_MOD_LINEAR);
        // Explicit --scanout-modifier override always wins.
        assert_eq!(modifier_for(USAGE_QCOM_UBWC, Some(true), Some(0)), 0);
        assert_eq!(
            modifier_for(0x100, Some(false), Some(DRM_FORMAT_MOD_QCOM_COMPRESSED)),
            DRM_FORMAT_MOD_QCOM_COMPRESSED
        );
    }

    /// Says through its channel that it went back, and whether with a fence.
    struct TestImage(std::sync::mpsc::Sender<bool>);
    impl Image for TestImage {
        fn release(self: Box<Self>, fence: RawFd) {
            if fence >= 0 {
                unsafe { libc::close(fence) };
            }
            let _ = self.0.send(fence >= 0);
        }
    }

    fn pipe_fd() -> (OwnedFd, OwnedFd) {
        let mut p = [0; 2];
        assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) }
    }

    fn say(_: &str) {}

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn excess_release_fences_are_rejected_and_closed() {
        let mut sv = [0; 2];
        let (reader, writer) = pipe_fd();
        let mut bytes = Packet::new(RELEASED).encode();
        unsafe {
            assert_eq!(
                libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()),
                0
            );
            let tx = OwnedFd::from_raw_fd(sv[0]);
            let rx = OwnedFd::from_raw_fd(sv[1]);
            let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
            let mut control = [0u64; 4];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(8) as _;
            let cm = libc::CMSG_FIRSTHDR(&msg);
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SCM_RIGHTS;
            (*cm).cmsg_len = libc::CMSG_LEN(8) as _;
            libc::CMSG_DATA(cm).cast::<[RawFd; 2]>().write_unaligned([writer.as_raw_fd(); 2]);
            assert_eq!(libc::sendmsg(tx.as_raw_fd(), &msg, 0), PACKET_SIZE as isize);
            drop(writer);
            assert!(recv_release_packet(rx.as_raw_fd()).is_none());
            // The pipe sees HUP only once both received copies have been closed.
            let mut fd = libc::pollfd { fd: reader.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            assert_eq!(libc::poll(&mut fd, 1, 0), 1);
            assert_ne!(fd.revents & libc::POLLHUP, 0);
        }
    }

    /// xnuhost's side, as PROTOCOL.md describes it, over a socketpair given as `fd:N`.
    #[test]
    fn a_frame_goes_with_its_buffer_and_fences_and_comes_back() {
        let (tx, rx) = std::sync::mpsc::channel();
        let image = || Box::new(TestImage(tx.clone()));
        let mut sv = [0; 2];
        let made =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) };
        assert_eq!(made, 0);
        let xnuhost = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let config = Config {
            address: Address::Fd(sv[0]),
            width: 1440,
            height: 3120,
            refresh_mhz: 120_000,
            images: 2,
            modifier: None,
        };
        let scanout = Scanout::new(config, say);
        scanout.ensure_link();
        let (hello, fds) = recv_packet(xnuhost.as_raw_fd()).unwrap();
        assert_eq!((hello.magic, hello.width, hello.height, hello.fourcc), (HELLO, 1440, 3120, DRM_FORMAT_ABGR8888));
        assert!(fds.is_empty());

        let layout = Layout {
            id: 42,
            width: 1440,
            height: 3120,
            stride: 5760,
            offset: 0,
            fourcc: DRM_FORMAT_ABGR8888,
            modifier: 0,
        };
        let (dmabuf, _w) = pipe_fd();
        // Before READY with SHOWING: dropped, handed back with its fence.
        let (fence, _fw) = pipe_fd();
        assert_eq!(scanout.present(&layout, dmabuf.as_raw_fd(), Some(fence), image(), 0), Presented::Dropped);
        assert_eq!(rx.recv_timeout(WAIT), Ok(true));

        let mut ready = Packet::new(READY);
        ready.flags = SHOWING | PQ;
        ready.refresh_mhz = 60_000;
        assert!(send_packet(xnuhost.as_raw_fd(), &ready, -1));
        assert!(scanout.wait_showing(WAIT));
        assert_eq!(scanout.refresh_mhz(), 60_000);
        assert_eq!(scanout.hdr_caps(), PQ);
        let test_layout = Layout { id: 81, fourcc: AB30, ..layout };
        std::thread::scope(|scope| {
            let preflight = scope.spawn(|| scanout.check_hdr(&test_layout, dmabuf.as_raw_fd()));
            let (test, fds) = recv_packet(xnuhost.as_raw_fd()).unwrap();
            assert_eq!((test.magic, test.flags, test.buffer, test.fourcc, fds.len()), (BUFFER, 2, 81, AB30, 1));
            let mut checked = ready;
            checked.buffer = test.buffer;
            assert!(send_packet(xnuhost.as_raw_fd(), &checked, -1));
            assert_eq!(preflight.join().unwrap(), PQ);
        });

        let (fence, _fw) = pipe_fd();
        assert_eq!(scanout.present(&layout, dmabuf.as_raw_fd(), Some(fence), image(), 99), Presented::Sent);
        let (buffer, fds) = recv_packet(xnuhost.as_raw_fd()).unwrap();
        assert_eq!((buffer.magic, buffer.buffer, buffer.stride, fds.len()), (BUFFER, 42, 5760, 1));
        let (frame, fds) = recv_packet(xnuhost.as_raw_fd()).unwrap();
        assert_eq!(
            (frame.magic, frame.buffer, frame.seq, frame.flags, frame.time_ns),
            (FRAME, 42, 1, ACQUIRE_FENCE, 99)
        );
        assert_eq!(fds.len(), 1);

        // The same buffer again: no second BUFFER, and no fence.
        assert_eq!(scanout.present(&layout, dmabuf.as_raw_fd(), None, image(), 0), Presented::Sent);
        let (frame2, fds) = recv_packet(xnuhost.as_raw_fd()).unwrap();
        assert_eq!((frame2.magic, frame2.seq, frame2.flags, fds.len()), (FRAME, 2, 0, 0));

        // Released with a release fence: the image goes back with it, and the third present (the ring holds 2,
        // so it waits for that release on the condition) is sent.
        let mut rl = Packet::new(RELEASED);
        rl.buffer = 42;
        rl.seq = 1;
        rl.flags = RELEASE_FENCE;
        let (rf, _rw) = pipe_fd();
        assert!(send_packet(xnuhost.as_raw_fd(), &rl, rf.as_raw_fd()));
        let deep = Layout { id: 43, fourcc: AB30, ..layout };
        let (fence, _fw) = pipe_fd();
        assert_eq!(scanout.present_rgb(&deep, dmabuf.as_raw_fd(), Some(fence), image(), 0, PQ), Presented::Sent);
        assert_eq!(rx.recv_timeout(WAIT), Ok(true));
        let (buffer, _) = recv_packet(xnuhost.as_raw_fd()).unwrap();
        assert_eq!((buffer.magic, buffer.fourcc), (BUFFER, AB30));
        let (frame3, fds) = recv_packet(xnuhost.as_raw_fd()).unwrap();
        assert_eq!((frame3.seq, frame3.flags, fds.len()), (3, PQ | ACQUIRE_FENCE, 1));

        // A RELEASED with a fence flag but no fence is a protocol error: the link ends and gives back every frame
        // xnuhost held (2 and 3); an fd:N link is not made again.
        let mut bad = Packet::new(RELEASED);
        bad.buffer = 42;
        bad.seq = 2;
        bad.flags = RELEASE_FENCE;
        assert!(send_packet(xnuhost.as_raw_fd(), &bad, -1));
        assert_eq!(rx.recv_timeout(WAIT), Ok(false));
        assert_eq!(rx.recv_timeout(WAIT), Ok(false));
        assert!(!scanout.showing());
        assert_eq!(scanout.present(&layout, dmabuf.as_raw_fd(), None, image(), 0), Presented::Dropped);
        assert_eq!(rx.recv_timeout(WAIT), Ok(false));
        // xnuhost sees the end too.
        assert!(recv_packet(xnuhost.as_raw_fd()).is_none());
    }
}
