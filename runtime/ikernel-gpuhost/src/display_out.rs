// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of iDroid's `gpu/host/display_out.hpp` (tiann/iDroid 2340844), plus OneiOS's zero-copy scanout backend
//! (`scanout.rs`, `PROTOCOL.md`).
//!
//! Both backends feed `libreims_vgpu`'s Vulkan swapchain through an Android `AImageReader` window owned by this
//! process. Nothing reads, writes or copies a pixel on the CPU:
//! - `--scanout`: extracts each acquired `AImage`'s gralloc dma-buf fd via `AHardwareBuffer_getNativeHandle`, hands
//!   it once to xnuhost as `BUFFER`, sends each frame's `FRAME` with its acquire fence, and releases the `AImage`
//!   asynchronously (`AImage_deleteAsync`) with xnuhost's release fence when `RELEASED` arrives.
//! - `--display RELAY`: exact port of `display_out.hpp`, sending `AHardwareBuffer` handles and fences to iDroid's
//!   Android app over the relay subprocess (`display_link.rs`).

use std::collections::{BTreeMap, HashSet};
use std::ffi::{c_int, c_void, CString, OsStr};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::display_link::{
    Packet as DisplayPacket, ACQUIRE_FENCE, BUFFER, FRAME, PACKET_SIZE, RELEASED, RELEASE_FENCE, RELEASE_FENCES,
    SHOWING, VERSION,
};
use crate::ndk::{
    self, AHardwareBuffer, AHardwareBufferDesc, AImage, AImageReader, AImageReaderImageListener, ANativeWindow,
    ImageDeleteAsyncFn, Ndk, AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY, AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN,
    AHARDWAREBUFFER_USAGE_GPU_COLOR_OUTPUT, AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE, AIMAGE_FORMAT_RGBA_8888,
    AMEDIA_OK,
};
use crate::rvg;
use crate::scanout::{self, Layout, Scanout};
use crate::scanout_window::{
    gralloc_modifier_with_mapper, query_gralloc_pixel_format_modifier, scanout_usage, ScanoutWindow,
};

/// 120 Hz presentation with async release-fence feedback can legitimately keep 5-6 images in flight at once
/// (`app/jni/display.c` caches up to `kBuffers = 16`).
const K_RELAY_IMAGES: i32 = 8;
/// Monotonic wait window for PanVK acquire fences on MediaTek SurfaceFlinger (iDroid #3591): long enough for heavy
/// 3D frames on 2-core Mali-G57 GPUs while still timing out wedged fences.
const K_PANVK_FENCE_TIMEOUT: Duration = Duration::from_millis(500);

fn is_panvk_driver(name: Option<&OsStr>) -> bool {
    name == Some(OsStr::new("libvulkan_panfrost.so"))
}

/// On ARM Mali with PanVK over `mali_kbase`, `COMPOSER_OVERLAY` selects vendor AFBC/tiled layouts that
/// SurfaceFlinger shows black; linear uncompressed buffers stay zero-copy (iDroid #730).
fn relay_reader_usage(panvk: bool) -> u64 {
    if panvk {
        AHARDWAREBUFFER_USAGE_GPU_COLOR_OUTPUT
            | AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE
            | AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN
    } else {
        AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE | AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY
    }
}

/// Polls an acquire fence against a monotonic deadline (`ceil` milliseconds) so `EINTR` retries never reset the wait
/// window (iDroid #3591).
fn poll_acquire_fence_with(timeout: Duration, mut poll_once: impl FnMut(c_int) -> (c_int, i16, c_int)) -> (c_int, i16) {
    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return (0, 0);
        }
        let rem = deadline.saturating_duration_since(now);
        let rem_ms = rem.as_nanos().div_ceil(1_000_000).clamp(1, c_int::MAX as u128) as c_int;
        let (waited, revents, err) = poll_once(rem_ms);
        if waited < 0 && err == libc::EINTR {
            continue;
        }
        return (waited, revents);
    }
}

fn poll_acquire_fence(fence: RawFd, timeout: Duration) -> (c_int, i16) {
    poll_acquire_fence_with(timeout, |rem_ms| {
        let mut p = libc::pollfd { fd: fence, events: libc::POLLIN, revents: 0 };
        let waited = unsafe { libc::poll(&mut p, 1, rem_ms) };
        let err = if waited < 0 { scanout::errno() } else { 0 };
        (waited, p.revents, err)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum PanvkPollOutcome {
    Ready,
    TimedOut(c_int),
    ReaderRetired,
}

/// Unlocks `lock` while polling PanVK's acquire fence so release-fence handling (`relay_loop`) and `note_presented`
/// stay unblocked, tracks active unlocked polls in `panvk_polling` so `replace_reader` waits before deleting a
/// discarded `AImageReader`, and re-checks reader ownership after re-locking (iDroid #3591).
fn poll_panvk_fence_unlocked<'a>(
    lock: &'a Mutex<RelayState>,
    image_released: &Condvar,
    mut s: MutexGuard<'a, RelayState>,
    source: *mut AImageReader,
    poll_fn: impl FnOnce() -> (c_int, i16),
) -> (MutexGuard<'a, RelayState>, PanvkPollOutcome) {
    s.panvk_polling += 1;
    drop(s);
    let (waited, revents) = poll_fn();
    let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
    s.panvk_polling -= 1;
    image_released.notify_all();
    if waited <= 0 || (revents & libc::POLLIN) == 0 {
        return (s, PanvkPollOutcome::TimedOut(waited));
    }
    if source != s.next_reader && (source != s.reader || s.retired) {
        return (s, PanvkPollOutcome::ReaderRetired);
    }
    (s, PanvkPollOutcome::Ready)
}

/// Completes a reader swap under `lock` and waits for any unlocked PanVK acquire-fence polls on the discarded reader
/// to finish before returning the reader to delete (iDroid #3591).
fn finish_replace_reader(
    lock: &Mutex<RelayState>,
    image_released: &Condvar,
    next: *mut AImageReader,
    replaced: bool,
) -> *mut AImageReader {
    let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
    s.next_reader = std::ptr::null_mut();
    let discard = if replaced {
        let old = s.reader;
        s.reader = next;
        s.held.clear(); // AImageReader_delete also deletes each acquired image.
        s.retired = false;
        old
    } else {
        next
    };
    let _s = image_released.wait_while(s, |s| s.panvk_polling > 0).unwrap_or_else(|e| e.into_inner());
    discard
}

/// Minimum scanout ring depth when running against OneiOS's direct gralloc `ScanoutWindow` (which allocates 6 buffers):
/// matching the scanout ring to at least 6 avoids artificial `wait_slot` stalls during 120 Hz bursts.
fn scanout_ring_images(requested: usize) -> usize {
    requested.clamp(6, 8)
}

/// Favors a display-output host thread under normal CFS (`SCHED_OTHER`, `nice -8`, `uclamp.min = 768`, never realtime)
/// so scanout/relay release packets wake immediately on Big/Prime cores.
fn boost_display_thread() {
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
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -8) };
    // SCHED_FLAG_KEEP_POLICY (0x08) | SCHED_FLAG_KEEP_PARAMS (0x10) | SCHED_FLAG_UTIL_CLAMP_MIN (0x20)
    let attr = SchedAttr {
        size: std::mem::size_of::<SchedAttr>() as u32,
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
    unsafe {
        let _ = libc::syscall(libc::SYS_sched_setattr, 0i32, &raw const attr, 0u32);
    }
}

/// Wrapper for an `AImage*` held by `scanout::Scanout` until xnuhost returns `RELEASED`.
struct ScanoutImage {
    image: *mut AImage,
    delete_async: ImageDeleteAsyncFn,
}

// SAFETY: `AImage_deleteAsync` may be called from the `scanout-link` thread once xnuhost releases the frame
// (the same pattern as `display_out.hpp`'s `link_loop` calling `AImage_deleteAsync`).
unsafe impl Send for ScanoutImage {}

impl scanout::Image for ScanoutImage {
    fn release(self: Box<Self>, fence: RawFd) {
        unsafe { (self.delete_async)(self.image, fence) };
    }
}

struct RelayState {
    reader: *mut AImageReader,
    next_reader: *mut AImageReader,
    link: RawFd,
    showing: bool,
    release_fences: bool,
    retired: bool,
    sent: HashSet<u64>,
    held: BTreeMap<u32, *mut AImage>,
    seq: u32,
    since: Option<Instant>,
    frames: u32,
    presented: u32,
    released: u32,
    dropped: u32,
    waited: u32,
    failures: u32,
    panvk_polling: usize,
}

// SAFETY: all raw pointers (`AImageReader*`, `AImage*`) are owned by `DisplayOut` and accessed only under `lock`.
unsafe impl Send for RelayState {}

struct ScanoutState {
    reader: *mut AImageReader,
    failures: u32,
    dmabuf_failures: u32,
}

// SAFETY: `AImageReader*` is owned by `DisplayOut` and accessed only on initialization / callback under `lock`.
unsafe impl Send for ScanoutState {}

enum Backend {
    Relay {
        relay: String,
        panvk: bool,
        lock: Mutex<RelayState>,
        image_released: Condvar,
    },
    Scanout {
        scanout: Arc<Scanout>,
        modifier: Option<u64>,
        last_swap_ns: Arc<AtomicU64>,
        direct_window: Mutex<Option<ScanoutWindow>>,
        lock: Mutex<ScanoutState>,
    },
}

/// The GPU host's display output: owns the `AImageReader` whose `ANativeWindow` `libreims_vgpu` presents into.
pub struct DisplayOut {
    say: fn(&str),
    ndk: &'static Ndk,
    width: u32,
    height: u32,
    /// Initial window pointer, used only for graphics device creation (`rvg_android_set_native_window`).
    window: usize,
    backend: Backend,
}

// SAFETY: `DisplayOut` is shared across the `AImageReader` callback thread, the link thread, and `Host`'s server
// threads; all mutable state is guarded by `Mutex` or atomics, and `window` is immutable after creation.
unsafe impl Send for DisplayOut {}
unsafe impl Sync for DisplayOut {}

impl DisplayOut {
    /// Starts the `--display RELAY` backend (iDroid's Android app link).
    pub fn start_relay(width: u32, height: u32, relay: String, say: fn(&str)) -> Option<Arc<Self>> {
        let ndk = match ndk::get() {
            Ok(n) => n,
            Err(e) => {
                say(&format!("the display: {e}"));
                return None;
            }
        };
        let panvk = is_panvk_driver(std::env::var_os("IDROID_VULKAN_DRIVER_NAME").as_deref());
        let out = Arc::new(DisplayOut {
            say,
            ndk,
            width,
            height,
            window: 0,
            backend: Backend::Relay {
                relay,
                panvk,
                lock: Mutex::new(RelayState {
                    reader: std::ptr::null_mut(),
                    next_reader: std::ptr::null_mut(),
                    link: -1,
                    showing: false,
                    release_fences: false,
                    retired: false,
                    sent: HashSet::new(),
                    held: BTreeMap::new(),
                    seq: 0,
                    since: None,
                    frames: 0,
                    presented: 0,
                    released: 0,
                    dropped: 0,
                    waited: 0,
                    failures: 0,
                    panvk_polling: 0,
                }),
                image_released: Condvar::new(),
            },
        });
        let (reader, window) = out.make_reader(K_RELAY_IMAGES)?;
        // SAFETY: `out` has a single strong reference here before any thread or callback can observe `window`.
        unsafe {
            let ptr = Arc::as_ptr(&out) as *mut DisplayOut;
            (*ptr).window = window as usize;
        }
        if let Backend::Relay { ref lock, .. } = out.backend {
            lock.lock().unwrap_or_else(|e| e.into_inner()).reader = reader;
        }
        let thread_out = out.clone();
        if let Err(e) = std::thread::Builder::new().name("display-link".into()).spawn(move || thread_out.relay_loop()) {
            say(&format!("the display: cannot start link thread ({e})"));
            return None;
        }
        Some(out)
    }

    /// Starts the `--scanout` backend (`PROTOCOL.md`, zero-copy dma-buf handoff to xnuhost).
    pub fn start_scanout(mut config: scanout::Config, say: fn(&str)) -> Option<Arc<Self>> {
        let ndk = match ndk::get() {
            Ok(n) => n,
            Err(e) => {
                say(&format!("the scanout: {e}"));
                return None;
            }
        };
        if ndk.ahb_get_native_handle.is_none() {
            say("the scanout: libnativewindow.so lacks AHardwareBuffer_getNativeHandle");
            return None;
        }
        let width = config.width;
        let height = config.height;
        config.images = scanout_ring_images(config.images);
        let images = config.images as i32;
        let modifier = if std::env::var_os("IKERNEL_SCANOUT_UBWC").as_deref() == Some("0".as_ref()) {
            Some(scanout::DRM_FORMAT_MOD_LINEAR)
        } else if std::env::var_os("IKERNEL_SCANOUT_UBWC").as_deref() == Some("1".as_ref()) {
            config.modifier.or(Some(scanout::DRM_FORMAT_MOD_QCOM_COMPRESSED))
        } else {
            config.modifier
        };
        let scanout = Scanout::new(config, say);
        let last_swap_ns = Arc::new(AtomicU64::new(0));
        // Prefer a direct gralloc ANativeWindow (`ScanoutWindow`) over `AImageReader`: on Samsung One UI,
        // `AImageReader`'s `BufferQueueCore::queryFrameBoosterConfigLocked()` blocks forever waiting for
        // `SurfaceFlinger` while SurfaceFlinger is stopped in OneiOS takeover mode.
        if let Ok(direct_win) = ScanoutWindow::new(
            ndk,
            width,
            height,
            images as usize,
            scanout.clone(),
            modifier,
            last_swap_ns.clone(),
            say,
        ) {
            let window = direct_win.as_native_window() as usize;
            let out = Arc::new(DisplayOut {
                say,
                ndk,
                width,
                height,
                window,
                backend: Backend::Scanout {
                    scanout: scanout.clone(),
                    modifier,
                    last_swap_ns,
                    direct_window: Mutex::new(Some(direct_win)),
                    lock: Mutex::new(ScanoutState { reader: std::ptr::null_mut(), failures: 0, dmabuf_failures: 0 }),
                },
            });
            let weak_out = Arc::downgrade(&out);
            scanout.set_on_linear_fallback(Box::new(move || {
                if let Some(out) = weak_out.upgrade() {
                    out.replace_direct_window_linear();
                }
            }));
            scanout.ensure_link();
            return Some(out);
        }
        let out = Arc::new(DisplayOut {
            say,
            ndk,
            width,
            height,
            window: 0,
            backend: Backend::Scanout {
                scanout: scanout.clone(),
                modifier,
                last_swap_ns,
                direct_window: Mutex::new(None),
                lock: Mutex::new(ScanoutState { reader: std::ptr::null_mut(), failures: 0, dmabuf_failures: 0 }),
            },
        });
        let (reader, window) = out.make_reader(images)?;
        // SAFETY: `out` has a single strong reference here before `scanout.ensure_link()` or any present runs.
        unsafe {
            let ptr = Arc::as_ptr(&out) as *mut DisplayOut;
            (*ptr).window = window as usize;
        }
        if let Backend::Scanout { ref lock, .. } = out.backend {
            lock.lock().unwrap_or_else(|e| e.into_inner()).reader = reader;
        }
        scanout.ensure_link();
        Some(out)
    }

    pub fn window(&self) -> *mut c_void {
        self.window as *mut c_void
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// Whether the app or xnuhost shows what is presented now.
    pub fn showing(&self) -> bool {
        match &self.backend {
            Backend::Relay { lock, .. } => {
                let s = lock.lock().unwrap_or_else(|e| e.into_inner());
                s.link >= 0 && s.showing && !s.retired
            }
            Backend::Scanout { scanout, .. } => {
                // Attempt reconnect (rate-limited to 500 ms, no-op when connected or after fd:N ends) so a
                // disconnected scanout link can come back before Host::present skips posting PRESENT_SURFACE.
                scanout.ensure_link();
                scanout.showing()
            }
        }
    }

    #[cfg(target_os = "android")]
    pub fn direct_hdr_caps(&self) -> u32 {
        match &self.backend {
            Backend::Scanout { direct_window, .. } => {
                direct_window.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(0, ScanoutWindow::hdr_caps)
            }
            _ => 0,
        }
    }

    /// Replaces the active `ScanoutWindow` with a linear-modifier window when KMS rejects a non-linear modifier.
    /// Runs on a helper thread spawned by `Scanout` so `scanout-link` stays unblocked to deliver `RELEASED` packets.
    fn replace_direct_window_linear(&self) {
        let Backend::Scanout { ref scanout, ref last_swap_ns, ref direct_window, .. } = self.backend else { return };
        let Some(replace) = rvg::loaded().and_then(|r| r.android_replace_native_window) else { return };
        let Ok(next_win) = ScanoutWindow::new(
            self.ndk,
            self.width,
            self.height,
            scanout.images(),
            scanout.clone(),
            Some(scanout::DRM_FORMAT_MOD_LINEAR),
            last_swap_ns.clone(),
            self.say,
        ) else {
            return;
        };
        let replaced = unsafe { replace(next_win.as_native_window()) };
        if replaced {
            let mut guard = direct_window.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(next_win);
            (self.say)("the scanout: replaced direct Vulkan window with linear fallback");
        }
    }

    /// Reads the nominal KMS mode from READY before Reims constructs its HostScreen.
    #[cfg(target_os = "android")]
    pub fn startup_refresh_mhz(&self) -> u32 {
        let Backend::Scanout { scanout, .. } = &self.backend else { return 0 };
        if scanout.refresh_mhz() == 0 {
            scanout.wait_showing(Duration::from_millis(250));
        }
        crate::scanout_window::ready_refresh_mhz(scanout)
    }

    /// Waits up to `timeout` for the scanout link to become `showing` (zero-polling condvar wait) so the very first
    /// post-unlock present never races with `IDPW(1)` -> `READY(SHOWING)` and falls back to glitched CPU `IDFB`.
    pub fn wait_showing_if_scanout(&self, timeout: Duration) -> bool {
        match &self.backend {
            Backend::Relay { .. } => self.showing(),
            Backend::Scanout { scanout, .. } => {
                scanout.ensure_link();
                scanout.showing() || scanout.wait_showing(timeout)
            }
        }
    }

    pub fn compare_frames(&self) {
        if let Backend::Scanout { scanout, direct_window, .. } = &self.backend {
            if direct_window.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                scanout.compare_frames();
            }
        }
    }

    /// Count a present request and record its swap timestamp for scanout.
    pub fn note_presented(&self, swap_ns: u64) {
        match &self.backend {
            Backend::Relay { lock, .. } => {
                lock.lock().unwrap_or_else(|e| e.into_inner()).presented += 1;
            }
            Backend::Scanout { scanout, last_swap_ns, .. } => {
                if swap_ns != 0 {
                    last_swap_ns.store(swap_ns, Ordering::Release);
                }
                scanout.note_presented();
            }
        }
    }

    fn make_reader(self: &Arc<Self>, max_images: i32) -> Option<(*mut AImageReader, *mut ANativeWindow)> {
        let ir = match self.ndk.image_reader() {
            Ok(ir) => ir,
            Err(e) => {
                (self.say)(&format!("the display: {e}"));
                return None;
            }
        };
        let base_usage = AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE | AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY;
        let usage = match &self.backend {
            Backend::Relay { panvk, .. } => relay_reader_usage(*panvk),
            Backend::Scanout { modifier: Some(scanout::DRM_FORMAT_MOD_LINEAR), .. } => {
                scanout_usage(base_usage, AIMAGE_FORMAT_RGBA_8888 as u32, Some(scanout::DRM_FORMAT_MOD_LINEAR))
            }
            Backend::Scanout { .. } => base_usage,
        };
        let mut reader: *mut AImageReader = std::ptr::null_mut();
        let result = unsafe {
            (ir.image_reader_new_with_usage)(
                self.width as i32,
                self.height as i32,
                AIMAGE_FORMAT_RGBA_8888,
                usage,
                max_images,
                &mut reader,
            )
        };
        if result != AMEDIA_OK || reader.is_null() {
            (self.say)(&format!("the display: no image reader ({result})"));
            return None;
        }
        let mut window: *mut ANativeWindow = std::ptr::null_mut();
        let mut listener = AImageReaderImageListener {
            context: Arc::as_ptr(self) as *mut c_void,
            on_image_available: Some(on_image_available_trampoline),
        };
        let win_res = unsafe { (ir.image_reader_get_window)(reader, &mut window) };
        let lst_res = unsafe { (ir.image_reader_set_image_listener)(reader, &mut listener) };
        if win_res != AMEDIA_OK || window.is_null() || lst_res != AMEDIA_OK {
            (self.say)("the display: cannot set up the image reader");
            unsafe { (ir.image_reader_delete)(reader) };
            return None;
        }
        Some((reader, window))
    }

    /// The old images are still acquired. Once the window thread has destroyed its producer, deleting that reader
    /// cannot return them to a live swapchain.
    fn replace_reader(self: &Arc<Self>) -> bool {
        let Ok(ir) = self.ndk.image_reader() else { return false };
        let Backend::Relay { ref lock, ref image_released, .. } = self.backend else { return false };
        let Some((next, next_window)) = self.make_reader(K_RELAY_IMAGES) else { return false };
        {
            lock.lock().unwrap_or_else(|e| e.into_inner()).next_reader = next;
        }
        let replaced = rvg::loaded()
            .and_then(|r| r.android_replace_native_window)
            .is_some_and(|f| unsafe { f(next_window as *mut c_void) });
        let discard = finish_replace_reader(lock, image_released, next, replaced);
        unsafe { (ir.image_reader_delete)(discard) };
        replaced
    }

    fn image_available(&self, source: *mut AImageReader) {
        match &self.backend {
            Backend::Relay { .. } => self.image_available_relay(source),
            Backend::Scanout { .. } => self.image_available_scanout(source),
        }
    }

    /// The reader's thread (`--scanout`): acquire the next `AImage` (waiting on `scanout.wait_slot()` if the whole
    /// ring is held by xnuhost) and hand its dma-buf + acquire fence to `scanout::Scanout::present` with no copy.
    fn image_available_scanout(&self, source: *mut AImageReader) {
        let Ok(ir) = self.ndk.image_reader() else { return };
        let Backend::Scanout { ref scanout, modifier, ref last_swap_ns, ref lock, .. } = self.backend else { return };
        scanout.wait_slot();
        let mut image: *mut AImage = std::ptr::null_mut();
        let mut fence: c_int = -1;
        let r = unsafe { (ir.image_reader_acquire_next_image_async)(source, &mut image, &mut fence) };
        if r != AMEDIA_OK || image.is_null() {
            let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
            s.failures += 1;
            if s.failures <= 5 {
                (self.say)(&format!("the scanout: no image of a presented frame ({r})"));
            }
            return;
        }
        let mut buffer: *mut AHardwareBuffer = std::ptr::null_mut();
        let got_buf = unsafe { (ir.image_get_hardware_buffer)(image, &mut buffer) };
        if got_buf != AMEDIA_OK || buffer.is_null() {
            unsafe { (ir.image_delete_async)(image, fence) };
            return;
        }
        let get_handle = self.ndk.ahb_get_native_handle.unwrap();
        let handle = unsafe { get_handle(buffer) };
        let dmabuf = unsafe { ndk::native_handle_dmabuf(handle) };
        let Some(dmabuf) = dmabuf else {
            let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
            s.dmabuf_failures += 1;
            if s.dmabuf_failures <= 5 {
                (self.say)("the scanout: buffer has no dma-buf fd in its native handle");
            }
            unsafe { (ir.image_delete_async)(image, fence) };
            return;
        };
        let handle_ubwc = unsafe { ndk::native_handle_qcom_ubwc(handle) };
        let mapper_mod =
            if handle_ubwc.is_none() { unsafe { query_gralloc_pixel_format_modifier(handle) } } else { None };
        let mut id: u64 = 0;
        let mut desc = AHardwareBufferDesc::default();
        unsafe {
            (self.ndk.ahb_get_id)(buffer, &mut id);
            (self.ndk.ahb_describe)(buffer, &mut desc);
        }
        let eff_modifier = if scanout.require_linear() { Some(scanout::DRM_FORMAT_MOD_LINEAR) } else { modifier };
        let Some(modifier) = gralloc_modifier_with_mapper(desc.usage, handle_ubwc, mapper_mod, eff_modifier) else {
            let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
            s.dmabuf_failures += 1;
            if s.dmabuf_failures == 1 {
                (self.say)("the scanout: image reader returned an incompatible gralloc layout");
            }
            unsafe { (ir.image_delete_async)(image, fence) };
            return;
        };
        let Some(layout) = Layout::from_sdr_buffer(id, &desc, modifier) else {
            let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
            s.dmabuf_failures += 1;
            if s.dmabuf_failures == 1 {
                (self.say)(&format!(
                    "the scanout: image reader returned an incompatible buffer format or geometry (format {:#x})",
                    desc.format
                ));
            }
            unsafe { (ir.image_delete_async)(image, fence) };
            return;
        };
        let acquire = if fence >= 0 { Some(unsafe { OwnedFd::from_raw_fd(fence) }) } else { None };
        let swap_ns = last_swap_ns.swap(0, Ordering::AcqRel);
        let boxed = Box::new(ScanoutImage { image, delete_async: ir.image_delete_async });
        let _ = scanout.present(&layout, dmabuf, acquire, boxed, swap_ns);
    }

    /// The reader's thread (`--display`): a frame the library presented, sent to iDroid's Android app.
    fn image_available_relay(&self, source: *mut AImageReader) {
        let Ok(ir) = self.ndk.image_reader() else { return };
        let Backend::Relay { panvk, ref lock, ref image_released, .. } = self.backend else { return };
        let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
        if source == s.reader && s.held.len() == K_RELAY_IMAGES as usize {
            // SurfaceFlinger may still be scanning out the oldest image.
            s.waited += 1;
            s = image_released
                .wait_while(s, |s| s.held.len() >= K_RELAY_IMAGES as usize && !s.retired && source == s.reader)
                .unwrap_or_else(|e| e.into_inner());
        }
        // The new producer may draw before the replacement call returns. Drain its frames while there is no link.
        // Never acquire from the retired reader.
        if source != s.next_reader && (source != s.reader || s.retired) {
            return;
        }
        let mut image: *mut AImage = std::ptr::null_mut();
        let mut fence: c_int = -1;
        let r = unsafe { (ir.image_reader_acquire_next_image_async)(source, &mut image, &mut fence) };
        if r != AMEDIA_OK || image.is_null() {
            s.failures += 1;
            if s.failures <= 5 {
                (self.say)(&format!("the display: no image of a presented frame ({r})"));
            }
            return;
        }
        // PanVK's acquire fence is not always signalled cleanly across MediaTek SurfaceFlinger; wait here without
        // holding `lock` so release-fence feedback and `note_presented` stay unblocked, then publish without a fence
        // only once the fence has signalled (iDroid #3591).
        if panvk && fence >= 0 {
            let (guard, outcome) = poll_panvk_fence_unlocked(lock, image_released, s, source, || {
                poll_acquire_fence(fence, K_PANVK_FENCE_TIMEOUT)
            });
            s = guard;
            match outcome {
                PanvkPollOutcome::Ready => {
                    unsafe { libc::close(fence) };
                    fence = -1;
                }
                PanvkPollOutcome::TimedOut(waited) => {
                    s.failures += 1;
                    if s.failures <= 5 {
                        (self.say)(&format!("the display: PanVK acquire fence did not signal ({waited})"));
                    }
                    unsafe { (ir.image_delete_async)(image, fence) };
                    s.dropped += 1;
                    return;
                }
                PanvkPollOutcome::ReaderRetired => {
                    unsafe { libc::close(fence) };
                    unsafe { (ir.image_delete_async)(image, -1) };
                    s.dropped += 1;
                    return;
                }
            }
        }
        let mut buffer: *mut AHardwareBuffer = std::ptr::null_mut();
        let got_buf = unsafe { (ir.image_get_hardware_buffer)(image, &mut buffer) };
        if s.link < 0 || !s.showing || got_buf != AMEDIA_OK || buffer.is_null() {
            unsafe { (ir.image_delete_async)(image, fence) };
            s.dropped += 1;
            return;
        }
        let mut id: u64 = 0;
        unsafe { (self.ndk.ahb_get_id)(buffer, &mut id) };
        let mut ok = true;
        if !s.sent.contains(&id) {
            let mut d = AHardwareBufferDesc::default();
            unsafe { (self.ndk.ahb_describe)(buffer, &mut d) };
            let p = DisplayPacket { magic: BUFFER, a: id as u32, b: (id >> 32) as u32, c: d.width, d: d.height };
            let raw = p.encode();
            ok = unsafe {
                libc::send(s.link, raw.as_ptr() as *const c_void, raw.len(), libc::MSG_NOSIGNAL) == PACKET_SIZE as isize
                    && (self.ndk.ahb_send_handle_to_unix_socket)(buffer, s.link) == 0
            };
            if ok {
                s.sent.insert(id);
            }
        }
        s.seq = s.seq.wrapping_add(1);
        let seq = s.seq;
        if ok {
            let flags =
                (if fence >= 0 { ACQUIRE_FENCE } else { 0 }) | (if s.release_fences { RELEASE_FENCES } else { 0 });
            let p = DisplayPacket { magic: FRAME, a: id as u32, b: (id >> 32) as u32, c: seq, d: flags };
            ok = send_display_packet(s.link, &p, fence);
        }
        if !ok {
            // An IDBF header may have arrived without its handle. Restart the packet stream.
            unsafe {
                libc::shutdown(s.link, libc::SHUT_RDWR);
                (ir.image_delete_async)(image, fence);
            }
            s.dropped += 1;
            return;
        }
        if fence >= 0 {
            unsafe { libc::close(fence) };
        }
        s.held.insert(seq, image);
        s.frames += 1;
        let now = Instant::now();
        let since = *s.since.get_or_insert(now);
        let dt = now.duration_since(since).as_secs_f64();
        if dt >= 1.0 {
            (self.say)(&format!(
                "the display: {} frames to the app in {:.2} s ({} presents asked, {} released, {} dropped, {} waits \
                 for release, {} held)",
                s.frames,
                dt,
                s.presented,
                s.released,
                s.dropped,
                s.waited,
                s.held.len()
            ));
            s.since = Some(now);
            s.frames = 0;
            s.presented = 0;
            s.released = 0;
            s.dropped = 0;
            s.waited = 0;
        }
    }

    /// The relay, for as long as it lives, again and again: the app may come and go (`display_out.hpp::link_loop`).
    fn relay_loop(self: Arc<Self>) {
        boost_display_thread();
        let Backend::Relay { ref relay, ref lock, ref image_released, .. } = self.backend else { return };
        loop {
            let mut sv: [RawFd; 2] = [-1, -1];
            if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) }
                != 0
            {
                (self.say)(&format!("the display: no socket pair ({})", std::io::Error::last_os_error()));
                return;
            }
            let command = CString::new(format!("exec {relay} {}", sv[1])).unwrap_or_else(|_| CString::new("").unwrap());
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe {
                    libc::fcntl(sv[1], libc::F_SETFD, 0);
                    for fd in 3..1024 {
                        if fd != sv[1] {
                            libc::close(fd);
                        }
                    }
                    libc::execl(
                        c"/system/bin/sh".as_ptr(),
                        c"sh".as_ptr(),
                        c"-c".as_ptr(),
                        command.as_ptr(),
                        std::ptr::null::<c_void>(),
                    );
                    libc::_exit(127);
                }
            }
            unsafe { libc::close(sv[1]) };
            if pid < 0 {
                unsafe { libc::close(sv[0]) };
                (self.say)(&format!("the display: no relay ({})", std::io::Error::last_os_error()));
                return;
            }
            {
                lock.lock().unwrap_or_else(|e| e.into_inner()).link = sv[0];
            }
            while let Some((n, p, mut fence, descriptors, trunc)) = recv_display_packet(sv[0]) {
                let received = n == PACKET_SIZE as isize && !trunc;
                let released = received && p.magic == RELEASED;
                let with_fence = released && p.b == RELEASE_FENCE;
                if !received || (released && p.b != 0 && !with_fence) || descriptors != usize::from(with_fence) {
                    if fence >= 0 {
                        unsafe { libc::close(fence) };
                    }
                    if n > 0 {
                        (self.say)("the display: incomplete release packet");
                    }
                    break;
                }
                {
                    let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if released {
                        if let Some(img) = s.held.remove(&p.a) {
                            if let Ok(ir) = self.ndk.image_reader() {
                                unsafe { (ir.image_delete_async)(img, fence) };
                                fence = -1;
                            }
                            image_released.notify_one();
                            s.released += 1;
                        }
                    } else if p.magic == SHOWING {
                        // Older APKs can acknowledge a buffer while SurfaceFlinger still uses it.
                        let compatible = p.c == VERSION;
                        let showing = compatible && p.a != 0;
                        if showing != s.showing {
                            (self.say)(&format!(
                                "the display: the app {}",
                                if showing { "shows it" } else { "has no surface" }
                            ));
                        }
                        // Losing the layer does not release submitted images. The app can still acknowledge them.
                        s.release_fences = compatible && p.b != 0;
                        s.showing = showing;
                    }
                }
                if fence >= 0 {
                    unsafe { libc::close(fence) };
                }
            }
            // Wake any producer send before taking its lock and closing the link.
            unsafe { libc::shutdown(sv[0], libc::SHUT_RDWR) };
            let retired = {
                let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
                if s.showing {
                    (self.say)("the display: the app is gone");
                }
                s.link = -1;
                s.showing = false;
                s.release_fences = false;
                s.sent.clear();
                // Keep unresolved images acquired while this producer still owns the queue.
                let ret = !s.held.is_empty();
                s.retired = ret;
                image_released.notify_one();
                ret
            };
            unsafe { libc::close(sv[0]) };
            let mut status: c_int = 0;
            let ended = loop {
                let e = unsafe { libc::waitpid(pid, &mut status, 0) };
                if e < 0 && scanout::errno() == libc::EINTR {
                    continue;
                }
                break e;
            };
            // The relay ends with 0 (this end closed) or 3 (the app went); anything else is a relay that cannot run,
            // or run-as refusing the package.
            if ended < 0 {
                (self.say)(&format!("the display: waiting for the relay failed ({})", std::io::Error::last_os_error()));
                return;
            }
            if !libc::WIFEXITED(status) || (libc::WEXITSTATUS(status) != 0 && libc::WEXITSTATUS(status) != 3) {
                (self.say)(&format!(
                    "the display: the relay cannot run ({relay}: status {status:#x}); frames go the panel link's way"
                ));
                return;
            }
            if retired && !self.replace_reader() {
                (self.say)("the display: cannot replace the retired queue; frames go the panel link's way");
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

unsafe extern "C" fn on_image_available_trampoline(ctx: *mut c_void, source: *mut AImageReader) {
    if ctx.is_null() {
        return;
    }
    let out = &*(ctx as *const DisplayOut);
    out.image_available(source);
}

fn send_display_packet(sock: RawFd, p: &DisplayPacket, fence: RawFd) -> bool {
    let raw = p.encode();
    unsafe {
        let mut iov = libc::iovec { iov_base: raw.as_ptr() as *mut c_void, iov_len: raw.len() };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let mut control = [0u64; 4];
        if fence >= 0 {
            msg.msg_control = control.as_mut_ptr() as *mut c_void;
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            let cm = libc::CMSG_FIRSTHDR(&msg);
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SCM_RIGHTS;
            (*cm).cmsg_len = libc::CMSG_LEN(4) as _;
            std::ptr::copy_nonoverlapping(&fence as *const RawFd as *const u8, libc::CMSG_DATA(cm), 4);
        }
        libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) == PACKET_SIZE as isize
    }
}

fn recv_display_packet(sock: RawFd) -> Option<(isize, DisplayPacket, RawFd, usize, bool)> {
    let mut raw = [0u8; PACKET_SIZE];
    unsafe {
        let mut iov = libc::iovec { iov_base: raw.as_mut_ptr() as *mut c_void, iov_len: raw.len() };
        let mut control = [0u64; 4];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut c_void;
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        let n = loop {
            let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n < 0 && scanout::errno() == libc::EINTR {
                continue;
            }
            break n;
        };
        let mut fence: RawFd = -1;
        let mut descriptors: usize = 0;
        if n > 0 {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4;
                    descriptors += count;
                    for i in 0..count {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(c).add(4 * i),
                            &mut fd as *mut RawFd as *mut u8,
                            4,
                        );
                        if fence < 0 {
                            fence = fd;
                        } else {
                            libc::close(fd);
                        }
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        if n <= 0 {
            if fence >= 0 {
                libc::close(fence);
            }
            return None;
        }
        let trunc = msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
        let p = DisplayPacket::decode(&raw).unwrap_or_default();
        Some((n, p, fence, descriptors, trunc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, Ordering};

    static RELEASED_FENCE: AtomicI32 = AtomicI32::new(-99);

    unsafe extern "C" fn fake_delete_async(_image: *mut AImage, fence: c_int) {
        RELEASED_FENCE.store(fence, Ordering::SeqCst);
    }

    #[test]
    fn scanout_image_calls_delete_async_with_fence() {
        RELEASED_FENCE.store(-99, Ordering::SeqCst);
        let img: Box<dyn scanout::Image> =
            Box::new(ScanoutImage { image: std::ptr::null_mut(), delete_async: fake_delete_async });
        img.release(42);
        assert_eq!(RELEASED_FENCE.load(Ordering::SeqCst), 42);
    }

    #[test]
    fn display_packet_round_trips_over_socketpair() {
        let mut sv = [0; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) },
            0
        );
        let p = DisplayPacket { magic: FRAME, a: 10, b: 20, c: 3, d: ACQUIRE_FENCE | RELEASE_FENCES };
        let mut pipe = [0; 2];
        assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        assert!(send_display_packet(sv[0], &p, pipe[0]));
        let (n, got, fd, count, trunc) = recv_display_packet(sv[1]).unwrap();
        assert_eq!((n as usize, got, count, trunc), (PACKET_SIZE, p, 1, false));
        assert!(fd >= 0);
        unsafe {
            libc::close(fd);
            libc::close(pipe[0]);
            libc::close(pipe[1]);
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
    }

    #[test]
    fn scanout_ring_images_matches_six_buffer_direct_window() {
        assert_eq!(scanout_ring_images(2), 6);
        assert_eq!(scanout_ring_images(4), 6);
        assert_eq!(scanout_ring_images(6), 6);
        assert_eq!(scanout_ring_images(8), 8);
        assert_eq!(scanout_ring_images(12), 8);
    }

    fn empty_relay_state(reader: *mut AImageReader) -> RelayState {
        RelayState {
            reader,
            next_reader: std::ptr::null_mut(),
            link: -1,
            showing: true,
            release_fences: true,
            retired: false,
            sent: HashSet::new(),
            held: BTreeMap::new(),
            seq: 0,
            since: None,
            frames: 0,
            presented: 0,
            released: 0,
            dropped: 0,
            waited: 0,
            failures: 0,
            panvk_polling: 0,
        }
    }

    #[test]
    fn panvk_driver_detection_and_linear_usage() {
        assert!(is_panvk_driver(Some(OsStr::new("libvulkan_panfrost.so"))));
        assert!(!is_panvk_driver(Some(OsStr::new("libvulkan_freedreno.so"))));
        assert!(!is_panvk_driver(None));
        assert_eq!(
            relay_reader_usage(true),
            AHARDWAREBUFFER_USAGE_GPU_COLOR_OUTPUT
                | AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE
                | AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN
        );
        assert_eq!(
            relay_reader_usage(false),
            AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE | AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY
        );
    }

    #[test]
    fn panvk_fence_poll_uses_monotonic_deadline_across_eintr() {
        // Ready pipe signals immediately.
        let mut pipe = [0; 2];
        assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        assert_eq!(unsafe { libc::write(pipe[1], [1u8].as_ptr().cast(), 1) }, 1);
        let (waited, revents) = poll_acquire_fence(pipe[0], Duration::from_millis(50));
        assert_eq!(waited, 1);
        assert_ne!(revents & libc::POLLIN, 0);
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }

        // Empty pipe times out near the requested deadline.
        let mut pipe = [0; 2];
        assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let t0 = Instant::now();
        let (waited, revents) = poll_acquire_fence(pipe[0], Duration::from_millis(20));
        assert_eq!((waited, revents), (0, 0));
        assert!(t0.elapsed() >= Duration::from_millis(15));
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }

        // Repeated EINTR retries shrink the remaining timeout instead of resetting it.
        let mut timeouts = Vec::new();
        let mut calls = 0;
        let (waited, revents) = poll_acquire_fence_with(Duration::from_millis(40), |rem_ms| {
            timeouts.push(rem_ms);
            calls += 1;
            if calls <= 2 {
                std::thread::sleep(Duration::from_millis(15));
                (-1, 0, libc::EINTR)
            } else {
                (1, libc::POLLIN, 0)
            }
        });
        assert_eq!((waited, revents), (1, libc::POLLIN));
        assert_eq!(timeouts.len(), 3);
        assert!(timeouts[0] <= 40 && timeouts[2] < timeouts[0], "timeouts did not shrink: {timeouts:?}");
    }

    #[test]
    fn panvk_acquire_fence_poll_releases_display_lock_and_blocks_replace_reader() {
        let old_addr: usize = 0x1000;
        let new_addr: usize = 0x2000;
        let lock = Arc::new(Mutex::new(empty_relay_state(old_addr as *mut AImageReader)));
        let cv = Arc::new(Condvar::new());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_poll_tx, release_poll_rx) = std::sync::mpsc::channel();

        let lock_p = Arc::clone(&lock);
        let cv_p = Arc::clone(&cv);
        let poller = std::thread::spawn(move || {
            let s = lock_p.lock().unwrap();
            let (s, outcome) = poll_panvk_fence_unlocked(&lock_p, &cv_p, s, old_addr as *mut AImageReader, || {
                entered_tx.send(()).unwrap();
                release_poll_rx.recv().unwrap();
                (1, libc::POLLIN)
            });
            assert_eq!(s.panvk_polling, 0);
            outcome
        });

        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // While the poll is in flight, other threads can lock RelayState without blocking (note_presented / releases).
        {
            let mut s = lock.lock().unwrap();
            assert_eq!(s.panvk_polling, 1);
            s.presented += 1;
            s.next_reader = new_addr as *mut AImageReader;
        }

        // replace_reader must wait until the unlocked poll finishes before returning the discarded reader.
        let (replaced_tx, replaced_rx) = std::sync::mpsc::channel();
        let lock_r = Arc::clone(&lock);
        let cv_r = Arc::clone(&cv);
        let replacer = std::thread::spawn(move || {
            let discard = finish_replace_reader(&lock_r, &cv_r, new_addr as *mut AImageReader, true);
            replaced_tx.send(discard as usize).unwrap();
        });

        assert!(
            replaced_rx.recv_timeout(Duration::from_millis(40)).is_err(),
            "replace_reader must wait while panvk_polling > 0"
        );

        // Once the fence signals, poller detects the reader was replaced and replace_reader unblocks.
        release_poll_tx.send(()).unwrap();
        assert_eq!(poller.join().unwrap(), PanvkPollOutcome::ReaderRetired);
        assert_eq!(replaced_rx.recv_timeout(Duration::from_secs(2)).unwrap(), old_addr);
        replacer.join().unwrap();

        let s = lock.lock().unwrap();
        assert_eq!(s.reader, new_addr as *mut AImageReader);
        assert_eq!(s.presented, 1);
        assert_eq!(s.panvk_polling, 0);
    }
}
