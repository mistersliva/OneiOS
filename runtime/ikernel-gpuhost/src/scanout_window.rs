// SPDX-License-Identifier: GPL-3.0-or-later

//! SurfaceFlinger-free `ANativeWindow` for `--scanout`.
//!
//! Android's `AImageReader` routes `ANativeWindow::query()` through `libgui.so`'s `BufferQueueCore`. On Samsung
//! One UI (S24 Ultra, SM8650), `BufferQueueCore::queryFrameBoosterConfigLocked()` calls
//! `ComposerService::connectLocked()`, which blocks forever on binder while `SurfaceFlinger` is stopped during
//! OneiOS takeover mode.
//!
//! `ScanoutWindow` implements the frozen AOSP `ANativeWindow` C vtable directly over `AHardwareBuffer_allocate`
//! (`libnativewindow.so` -> Gralloc HAL), with zero `libgui.so` / `BufferQueue` / `SurfaceFlinger` calls. Vulkan's
//! `vkQueuePresentKHR` (`queueBuffer`) hands each gralloc dma-buf and its acquire fence straight to
//! `scanout::Scanout::present`, and `xnuhost`'s `RELEASED` packet returns the slot and KMS release fence to
//! `dequeueBuffer`.

use std::collections::VecDeque;
use std::ffi::{c_int, c_void};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use crate::ndk::{
    self, AHardwareBuffer, AHardwareBufferDesc, Ndk, AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM,
    AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY, AHARDWAREBUFFER_USAGE_GPU_COLOR_OUTPUT,
    AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE,
};
use crate::scanout::{self, Layout, Scanout};

/// READY carries the nominal mode rate. A missing rate is left unset for the Reims default.
pub(crate) fn ready_refresh_mhz(scanout: &Scanout) -> u32 {
    match scanout.refresh_mhz() {
        0 => 0,
        mhz => mhz.clamp(30_000, 240_000),
    }
}

/// Resolved `libui.so` `android::GraphicBufferMapper` symbols for querying non-Qualcomm DRM format modifiers
/// (Mali/Exynos/MediaTek/PowerVR), matching `external/ikernel-oneios/gpu/host/vulkan_shim.c`.
#[cfg(target_pointer_width = "64")]
struct GrallocMapperApi {
    get_modifier: unsafe extern "C" fn(*mut c_void, *const c_void, *mut u64) -> i32,
    get_instance: Option<unsafe extern "C" fn() -> *mut c_void>,
    instance_ptr: *const *mut c_void,
}

#[cfg(target_pointer_width = "64")]
// SAFETY: resolved function pointers and singleton pointer in `libui.so` are process-global and thread-safe.
unsafe impl Send for GrallocMapperApi {}
#[cfg(target_pointer_width = "64")]
unsafe impl Sync for GrallocMapperApi {}

#[cfg(target_pointer_width = "64")]
static GRALLOC_MAPPER: OnceLock<Option<GrallocMapperApi>> = OnceLock::new();

#[cfg(target_pointer_width = "64")]
fn load_gralloc_mapper() -> Option<GrallocMapperApi> {
    // Only inspect an already-loaded `libui.so` (`RTLD_NOLOAD | RTLD_LAZY`) so stripped GSIs and Linux hosts never
    // trigger side effects trying to pull in `libui.so`.
    unsafe {
        let mut libui = libc::dlopen(c"libui.so".as_ptr(), libc::RTLD_NOLOAD | libc::RTLD_LAZY);
        if libui.is_null() {
            libui = libc::dlopen(c"/system/lib64/libui.so".as_ptr(), libc::RTLD_NOLOAD | libc::RTLD_LAZY);
        }
        if libui.is_null() {
            return None;
        }
        let sym_mod = libc::dlsym(
            libui,
            c"_ZN7android19GraphicBufferMapper22getPixelFormatModifierEPK13native_handlePm".as_ptr(),
        );
        let sym_get = libc::dlsym(libui, c"_ZN7android9SingletonINS_19GraphicBufferMapperEE11getInstanceEv".as_ptr());
        let sym_ptr = libc::dlsym(libui, c"_ZN7android9SingletonINS_19GraphicBufferMapperEE9sInstanceE".as_ptr());
        if sym_mod.is_null() || (sym_get.is_null() && sym_ptr.is_null()) {
            libc::dlclose(libui);
            return None;
        }
        Some(GrallocMapperApi {
            get_modifier: std::mem::transmute::<
                *mut c_void,
                unsafe extern "C" fn(*mut c_void, *const c_void, *mut u64) -> i32,
            >(sym_mod),
            get_instance: (!sym_get.is_null())
                .then(|| std::mem::transmute::<*mut c_void, unsafe extern "C" fn() -> *mut c_void>(sym_get)),
            instance_ptr: sym_ptr as *const *mut c_void,
        })
    }
}

/// Queries `android::GraphicBufferMapper::getPixelFormatModifier` from an already-loaded `libui.so` to obtain the
/// true DRM modifier of a non-Qualcomm gralloc handle (Mali/Exynos/MediaTek/PowerVR).
pub(crate) unsafe fn query_gralloc_pixel_format_modifier(handle: *const ndk::NativeHandle) -> Option<u64> {
    #[cfg(target_pointer_width = "64")]
    {
        if handle.is_null() {
            return None;
        }
        let api = GRALLOC_MAPPER.get_or_init(load_gralloc_mapper).as_ref()?;
        let inst = if let Some(get_inst) = api.get_instance {
            get_inst()
        } else if !api.instance_ptr.is_null() {
            *api.instance_ptr
        } else {
            std::ptr::null_mut()
        };
        if inst.is_null() {
            return None;
        }
        let mut modifier: u64 = 0;
        if (api.get_modifier)(inst, handle as *const c_void, &mut modifier) == 0 {
            Some(modifier)
        } else {
            None
        }
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        let _ = handle;
        None
    }
}

/// Resolves the DRM format modifier for a gralloc buffer:
/// - Qualcomm `private_handle_t` confirmation (`confirmed_ubwc = Some(..)`) stays authoritative;
/// - When `confirmed_ubwc` is `None` (non-Qualcomm gralloc: Mali/Exynos/MediaTek/PowerVR), prefers the true DRM
///   modifier returned by `GraphicBufferMapper::getPixelFormatModifier` (`mapper_modifier`) before falling back to
///   `DRM_FORMAT_MOD_LINEAR`.
pub(crate) fn gralloc_modifier_with_mapper(
    usage: u64,
    confirmed_ubwc: Option<bool>,
    mapper_modifier: Option<u64>,
    request: Option<u64>,
) -> Option<u64> {
    match confirmed_ubwc {
        Some(true) if request != Some(scanout::DRM_FORMAT_MOD_LINEAR) => Some(scanout::DRM_FORMAT_MOD_QCOM_COMPRESSED),
        Some(true) => None,
        Some(false) => Some(scanout::DRM_FORMAT_MOD_LINEAR),
        None if usage & scanout::USAGE_QCOM_UBWC != 0 => None,
        None => Some(mapper_modifier.unwrap_or(scanout::DRM_FORMAT_MOD_LINEAR)),
    }
}

/// A request or override alone cannot establish that gralloc produced a Qualcomm UBWC layout.
#[cfg(test)]
pub(crate) fn gralloc_modifier(usage: u64, confirmed_ubwc: Option<bool>, request: Option<u64>) -> Option<u64> {
    gralloc_modifier_with_mapper(usage, confirmed_ubwc, None, request)
}

/// Qualcomm gralloc disables UBWC on buffers requested with CPU access. The host never maps these buffers.
pub(crate) fn scanout_usage(usage: u64, format: u32, request: Option<u64>) -> u64 {
    if request == Some(scanout::DRM_FORMAT_MOD_LINEAR) {
        const CPU_READ_RARELY: u64 = 2;
        (usage & !scanout::USAGE_QCOM_UBWC) | CPU_READ_RARELY
    } else if request == Some(scanout::DRM_FORMAT_MOD_QCOM_COMPRESSED)
        && format == AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM
        && usage & 0xff == 0
    {
        // The two low nibbles are AHB CPU read and write access masks.
        usage | scanout::USAGE_QCOM_UBWC
    } else {
        usage
    }
}

const ANDROID_NATIVE_WINDOW_MAGIC: c_int =
    ((b'_' as c_int) << 24) | ((b'w' as c_int) << 16) | ((b'n' as c_int) << 8) | (b'd' as c_int);

/// Android's `libvulkan.so` WSI computes `VkSurfaceCapabilitiesKHR::minImageCount = MIN_UNDEQUEUED_BUFFERS + 1`,
/// and `reims-vgpu` (`WINDOW_SPARE_IMAGES = 0` on Android, `FIFO_IMAGES = 3`) creates a swapchain of
/// `max(minImageCount, 3)` buffers. With `1`, Vulkan allocates only 3 buffers (stalling `vkAcquireNextImageKHR` at
/// 120 Hz whenever KMS holds 2 frames + GPU renders 1). Setting `4` negotiates 5 swapchain buffers (or 6 when a
/// spare image is requested, bounded by `MAX_BUFFER_COUNT = 8`), keeping 120 Hz presentation stall-free.
const MIN_UNDEQUEUED_BUFFERS: c_int = 4;
const MAX_BUFFER_COUNT: c_int = 8;
const CONSUMER_USAGE: u64 = AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE | AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY;
const DEFAULT_USAGE: u64 = CONSUMER_USAGE | AHARDWAREBUFFER_USAGE_GPU_COLOR_OUTPUT;

// Reims scopes the tag to the synchronous vkQueuePresentKHR on its render thread.
// A later swap, a failed draw or another thread cannot label this frame.
thread_local! {static DRAW_TRANSFER: std::cell::Cell<u32>=const{std::cell::Cell::new(0)};}
#[cfg(any(target_os = "android", test))]
pub(crate) extern "C" fn kms_draw(transfer: u32) {
    DRAW_TRANSFER.set(transfer);
}

/// Android WSI dataspaces alone never authorize HDR. Direct KMS has its own per-draw signal.
fn hdr_dataspace(dataspace: c_int) -> bool {
    let transfer = (dataspace >> 22) & 0x1f;
    let range = (dataspace >> 27) & 0x7;
    matches!(transfer, 7 | 8) || range == 3
}

// AOSP `system/window.h` query constants.
const NATIVE_WINDOW_WIDTH: c_int = 0;
const NATIVE_WINDOW_HEIGHT: c_int = 1;
const NATIVE_WINDOW_FORMAT: c_int = 2;
const NATIVE_WINDOW_MIN_UNDEQUEUED_BUFFERS: c_int = 3;
const NATIVE_WINDOW_QUEUES_TO_WINDOW_COMPOSER: c_int = 4;
const NATIVE_WINDOW_CONCRETE_TYPE: c_int = 5;
const NATIVE_WINDOW_DEFAULT_WIDTH: c_int = 6;
const NATIVE_WINDOW_DEFAULT_HEIGHT: c_int = 7;
const NATIVE_WINDOW_TRANSFORM_HINT: c_int = 8;
const NATIVE_WINDOW_CONSUMER_RUNNING_BEHIND: c_int = 9;
const NATIVE_WINDOW_CONSUMER_USAGE_BITS: c_int = 10;
const NATIVE_WINDOW_STICKY_TRANSFORM: c_int = 11;
const NATIVE_WINDOW_DEFAULT_DATASPACE: c_int = 12;
const NATIVE_WINDOW_BUFFER_AGE: c_int = 13;
const NATIVE_WINDOW_FRAME_TIMESTAMPS_SUPPORTS_PRESENT: c_int = 14;
const NATIVE_WINDOW_IS_VALID: c_int = 17;
const NATIVE_WINDOW_BUFFER_TRANSFORM: c_int = 19;
const NATIVE_WINDOW_DATASPACE: c_int = 20;
const NATIVE_WINDOW_MAX_BUFFER_COUNT: c_int = 21;
const NATIVE_WINDOW_LAYER_COUNT: c_int = 22;
const ANATIVEWINDOW_QUERY_MIN_SWAP_INTERVAL: c_int = 0x10000;
const ANATIVEWINDOW_QUERY_MAX_SWAP_INTERVAL: c_int = 0x10001;

// AOSP `system/window.h` perform opcodes (verified against Android 15/16 `libnativewindow.so`).
const NATIVE_WINDOW_SET_USAGE: c_int = 0;
const NATIVE_WINDOW_SET_CROP: c_int = 3;
const NATIVE_WINDOW_SET_BUFFER_COUNT: c_int = 4;
const NATIVE_WINDOW_SET_BUFFERS_TRANSFORM: c_int = 6;
const NATIVE_WINDOW_SET_BUFFERS_TIMESTAMP: c_int = 7;
const NATIVE_WINDOW_SET_BUFFERS_DIMENSIONS: c_int = 8;
const NATIVE_WINDOW_SET_BUFFERS_FORMAT: c_int = 9;
const NATIVE_WINDOW_SET_SCALING_MODE: c_int = 10;
const NATIVE_WINDOW_API_CONNECT: c_int = 13;
const NATIVE_WINDOW_API_DISCONNECT: c_int = 14;
const NATIVE_WINDOW_SET_BUFFERS_USER_DIMENSIONS: c_int = 15;
const NATIVE_WINDOW_SET_POST_TRANSFORM_CROP: c_int = 16;
const NATIVE_WINDOW_SET_BUFFERS_STICKY_TRANSFORM: c_int = 17;
const NATIVE_WINDOW_SET_BUFFERS_DATASPACE: c_int = 19;
const NATIVE_WINDOW_SET_SURFACE_DAMAGE: c_int = 20;
const NATIVE_WINDOW_SET_SHARED_BUFFER_MODE: c_int = 21;
const NATIVE_WINDOW_SET_AUTO_REFRESH: c_int = 22;
const NATIVE_WINDOW_GET_REFRESH_CYCLE_DURATION: c_int = 23;
const NATIVE_WINDOW_GET_NEXT_FRAME_ID: c_int = 24;
const NATIVE_WINDOW_ENABLE_FRAME_TIMESTAMPS: c_int = 25;
const NATIVE_WINDOW_GET_WIDE_COLOR_SUPPORT: c_int = 28;
const NATIVE_WINDOW_GET_HDR_SUPPORT: c_int = 29;
const NATIVE_WINDOW_SET_USAGE64: c_int = 30;
const NATIVE_WINDOW_GET_CONSUMER_USAGE64: c_int = 31;
const NATIVE_WINDOW_SET_AUTO_PREROTATION: c_int = 35;
const NATIVE_WINDOW_SET_DEQUEUE_TIMEOUT: c_int = 37;
const NATIVE_WINDOW_SET_FRAME_RATE: c_int = 40;
const NATIVE_WINDOW_TRY_ALLOCATE_BUFFERS: c_int = 45;
const NATIVE_WINDOW_SET_PRODUCER_THROTTLING_ENABLED: c_int = 51;
// Android 15/16 libvulkan.so swapchain setup (`perform(53, 1, 0)`).
const NATIVE_WINDOW_SET_SWAPCHAIN_HINT: c_int = 53;
const NATIVE_WINDOW_API_CONNECT_WITH_LISTENER: c_int = 57;

#[repr(C)]
struct AndroidNativeBase {
    magic: c_int,
    version: c_int,
    reserved: [*mut c_void; 4],
    inc_ref: unsafe extern "C" fn(*mut AndroidNativeBase),
    dec_ref: unsafe extern "C" fn(*mut AndroidNativeBase),
}

/// Exact AOSP 64-bit `struct ANativeWindow` layout plus `reserved_proc` tail slots.
///
/// Standard AOSP defines `void* reserved_proc[2]` at offsets `0xc0` and `0xc8`; OEM Android 17
/// `libvulkan.so` builds (e.g. OPlus/ColorOS GSIs) call `[win + 0xc8]` unconditionally during
/// `vkCreateAndroidSurfaceKHR` and skip `[win + 0xd0..0xe0]` when it returns non-zero. Keeping 8
/// trailing stub pointers returning `-ENOSYS` prevents OEM loaders from jumping into Rust fields.
#[repr(C)]
struct RawANativeWindow {
    common: AndroidNativeBase,
    flags: u32,
    min_swap_interval: c_int,
    max_swap_interval: c_int,
    xdpi: f32,
    ydpi: f32,
    oem: [isize; 4],
    set_swap_interval: unsafe extern "C" fn(*mut RawANativeWindow, c_int) -> c_int,
    dequeue_buffer_deprecated: unsafe extern "C" fn(*mut RawANativeWindow, *mut *mut c_void) -> c_int,
    lock_buffer_deprecated: unsafe extern "C" fn(*mut RawANativeWindow, *mut c_void) -> c_int,
    queue_buffer_deprecated: unsafe extern "C" fn(*mut RawANativeWindow, *mut c_void) -> c_int,
    query: unsafe extern "C" fn(*const RawANativeWindow, c_int, *mut c_int) -> c_int,
    // AAPCS64 and x86_64 SysV both pass the first 4 integer/pointer variadic arguments in the same registers
    // as fixed parameters (`x2..x5` on aarch64, `rdx, rcx, r8, r9` on x86_64).
    perform: unsafe extern "C" fn(*mut RawANativeWindow, c_int, usize, usize, usize, usize) -> c_int,
    cancel_buffer_deprecated: unsafe extern "C" fn(*mut RawANativeWindow, *mut c_void) -> c_int,
    dequeue_buffer: unsafe extern "C" fn(*mut RawANativeWindow, *mut *mut c_void, *mut c_int) -> c_int,
    queue_buffer: unsafe extern "C" fn(*mut RawANativeWindow, *mut c_void, c_int) -> c_int,
    cancel_buffer: unsafe extern "C" fn(*mut RawANativeWindow, *mut c_void, c_int) -> c_int,
    reserved_proc: [unsafe extern "C" fn(*mut RawANativeWindow) -> c_int; 8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct AllocSpec {
    width: u32,
    height: u32,
    format: u32,
    usage: u64,
    count: usize,
    modifier: Option<u64>,
}

struct BufferSlot {
    ahb: *mut AHardwareBuffer,
    anwb: *mut c_void,
    dmabuf: RawFd,
    layout: Layout,
    in_use: bool,
}

unsafe impl Send for BufferSlot {}

/// Allocates and frees hardware buffer slots (real `AHardwareBuffer` on Android, injectable mock in host tests).
trait SlotAllocator: Send + Sync {
    fn alloc_slot(
        &self,
        width: u32,
        height: u32,
        format: u32,
        usage: u64,
        modifier_override: Option<u64>,
    ) -> Result<BufferSlot, String>;
    fn free_slot(&self, slot: BufferSlot);
}

struct GrallocAllocator {
    ndk: &'static Ndk,
}

impl SlotAllocator for GrallocAllocator {
    fn alloc_slot(
        &self,
        width: u32,
        height: u32,
        format: u32,
        usage: u64,
        modifier_override: Option<u64>,
    ) -> Result<BufferSlot, String> {
        let allocate = self.ndk.ahb_allocate.ok_or("missing AHardwareBuffer_allocate")?;
        let release = self.ndk.ahb_release.ok_or("missing AHardwareBuffer_release")?;
        let to_anwb = self.ndk.ahb_to_anwb.ok_or("missing AHardwareBuffer_to_ANativeWindowBuffer")?;
        let get_handle = self.ndk.ahb_get_native_handle.ok_or("missing AHardwareBuffer_getNativeHandle")?;

        let req = AHardwareBufferDesc {
            width,
            height,
            layers: 1,
            format,
            usage: scanout_usage(usage | DEFAULT_USAGE, format, modifier_override),
            stride: 0,
            rfu0: 0,
            rfu1: 0,
        };
        let mut ahb: *mut AHardwareBuffer = std::ptr::null_mut();
        let rc = unsafe { allocate(&req, &mut ahb) };
        if rc != 0 || ahb.is_null() {
            if req.usage & scanout::USAGE_QCOM_UBWC != 0 {
                return self.alloc_slot(width, height, format, usage, Some(scanout::DRM_FORMAT_MOD_LINEAR));
            }
            return Err(format!(
                "AHardwareBuffer_allocate({width}x{height} fmt {format} usage {:#x}) failed ({rc})",
                req.usage
            ));
        }
        let anwb = unsafe { to_anwb(ahb) };
        if anwb.is_null() {
            unsafe { release(ahb) };
            return Err("AHardwareBuffer_to_ANativeWindowBuffer returned null".into());
        }
        let handle = unsafe { get_handle(ahb) };
        let Some(dmabuf) = (unsafe { ndk::native_handle_dmabuf(handle) }) else {
            unsafe { release(ahb) };
            return Err("allocated AHardwareBuffer has no dma-buf fd".into());
        };
        let handle_ubwc = unsafe { ndk::native_handle_qcom_ubwc(handle) };
        let mapper_mod =
            if handle_ubwc.is_none() { unsafe { query_gralloc_pixel_format_modifier(handle) } } else { None };
        let mut id: u64 = 0;
        let mut desc = AHardwareBufferDesc::default();
        unsafe {
            (self.ndk.ahb_get_id)(ahb, &mut id);
            (self.ndk.ahb_describe)(ahb, &mut desc);
        }
        if id == 0 {
            id = anwb as usize as u64;
        }
        let Some(modifier) =
            gralloc_modifier_with_mapper(req.usage | desc.usage, handle_ubwc, mapper_mod, modifier_override)
        else {
            unsafe { release(ahb) };
            if modifier_override != Some(scanout::DRM_FORMAT_MOD_LINEAR) {
                return self.alloc_slot(width, height, format, usage, Some(scanout::DRM_FORMAT_MOD_LINEAR));
            }
            return Err("gralloc did not return a verifiable linear layout".into());
        };
        let Some(layout) = Layout::from_direct_buffer(id, &desc, modifier)
            .filter(|_| desc.format == format && desc.width == width && desc.height == height)
        else {
            unsafe { release(ahb) };
            return Err(format!("incompatible scanout buffer format or geometry (format {:#x})", desc.format));
        };
        Ok(BufferSlot { ahb, anwb, dmabuf, layout, in_use: false })
    }

    fn free_slot(&self, slot: BufferSlot) {
        if let Some(release) = self.ndk.ahb_release {
            if !slot.ahb.is_null() {
                unsafe { release(slot.ahb) };
            }
        }
    }
}

struct WinState {
    default_width: u32,
    default_height: u32,
    width: u32,
    height: u32,
    format: u32,
    usage: u64,
    target_count: usize,
    dataspace: c_int,
    dequeue_timeout_ns: i64,
    allocated_spec: Option<AllocSpec>,
    slots: Vec<BufferSlot>,
    free: VecDeque<(usize, RawFd)>,
    closed: bool,
    alloc_err_logged: bool,
}

impl WinState {
    fn current_spec(&self, modifier: Option<u64>) -> AllocSpec {
        AllocSpec {
            width: if self.width != 0 { self.width } else { self.default_width },
            height: if self.height != 0 { self.height } else { self.default_height },
            format: if self.format != 0 { self.format } else { AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM },
            usage: self.usage | DEFAULT_USAGE,
            count: self.target_count,
            modifier,
        }
    }

    fn clear_slots(&mut self, alloc: &dyn SlotAllocator, scanout: &Scanout) {
        for (_, fd) in self.free.drain(..) {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }
        for slot in self.slots.drain(..) {
            scanout.forget(slot.layout.id);
            alloc.free_slot(slot);
        }
        self.allocated_spec = None;
    }

    fn ensure_allocated(
        &mut self,
        alloc: &dyn SlotAllocator,
        scanout: &Scanout,
        modifier: Option<u64>,
        say: fn(&str),
    ) -> bool {
        let spec = self.current_spec(modifier);
        if self.allocated_spec == Some(spec) && !self.slots.is_empty() {
            return true;
        }
        if self.slots.iter().any(|s| s.in_use) {
            return !self.slots.is_empty();
        }
        self.clear_slots(alloc, scanout);
        let mut new_slots = Vec::with_capacity(spec.count);
        for _ in 0..spec.count {
            match alloc.alloc_slot(spec.width, spec.height, spec.format, spec.usage, modifier) {
                Ok(slot) => new_slots.push(slot),
                Err(e) => {
                    if !self.alloc_err_logged {
                        say(&format!("the scanout: direct window buffer allocation failed: {e}"));
                        self.alloc_err_logged = true;
                    }
                    for s in new_slots {
                        alloc.free_slot(s);
                    }
                    return false;
                }
            }
        }
        if let Some(first) = new_slots.first() {
            say(&format!(
                "the scanout: direct gralloc window ready ({}x{} stride {} modifier {:#018x}, {} buffers, no SurfaceFlinger)",
                first.layout.width,
                first.layout.height,
                first.layout.stride,
                first.layout.modifier,
                new_slots.len()
            ));
        }
        self.free.clear();
        for idx in 0..new_slots.len() {
            self.free.push_back((idx, -1));
        }
        self.slots = new_slots;
        self.allocated_spec = Some(spec);
        self.alloc_err_logged = false;
        true
    }
}

#[repr(C)]
struct ScanoutWindowInner {
    raw: RawANativeWindow,
    refs: AtomicUsize,
    scanout: Arc<Scanout>,
    allocator: Box<dyn SlotAllocator>,
    modifier: Option<u64>,
    last_swap_ns: Arc<AtomicU64>,
    say: fn(&str),
    state: Mutex<WinState>,
    slot_free: Condvar,
    queued_once: AtomicBool,
    next_frame_id: AtomicU64,
    unhandled_query_mask: AtomicU64,
    unhandled_perform_mask: AtomicU64,
}

impl ScanoutWindowInner {
    fn effective_modifier(&self) -> Option<u64> {
        if self.scanout.require_linear() {
            Some(scanout::DRM_FORMAT_MOD_LINEAR)
        } else {
            self.modifier
        }
    }

    unsafe fn from_raw<'a>(w: *const RawANativeWindow) -> &'a Self {
        &*(w as *const Self)
    }

    unsafe fn inc_ref_ptr(inner: *const Self) {
        (*inner).refs.fetch_add(1, Ordering::Relaxed);
    }

    unsafe fn dec_ref_ptr(inner: *mut Self) {
        if (*inner).refs.fetch_sub(1, Ordering::Release) == 1 {
            std::sync::atomic::fence(Ordering::Acquire);
            let boxed = Box::from_raw(inner);
            let mut st = boxed.state.lock().unwrap_or_else(|e| e.into_inner());
            st.clear_slots(boxed.allocator.as_ref(), &boxed.scanout);
            drop(st);
            drop(boxed);
        }
    }

    fn return_slot(&self, idx: usize, fence: RawFd) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if idx < st.slots.len() {
            st.slots[idx].in_use = false;
            if st.closed {
                if fence >= 0 {
                    unsafe { libc::close(fence) };
                }
            } else {
                st.free.push_back((idx, fence));
            }
        } else if fence >= 0 {
            unsafe { libc::close(fence) };
        }
        // A return makes exactly one slot available. Closing still wakes everyone.
        self.slot_free.notify_one();
    }
}

pub(crate) struct WindowSlotImage {
    inner: *mut ScanoutWindowInner,
    idx: usize,
}

unsafe impl Send for WindowSlotImage {}

impl WindowSlotImage {
    pub(crate) fn release(self, fence: RawFd) {
        let inner = self.inner;
        let idx = self.idx;
        unsafe {
            (*inner).return_slot(idx, fence);
            ScanoutWindowInner::dec_ref_ptr(inner);
        }
    }
}

/// Owned handle to a SurfaceFlinger-free `ANativeWindow` backed by gralloc `AHardwareBuffer`s.
pub struct ScanoutWindow {
    inner: *mut ScanoutWindowInner,
}

unsafe impl Send for ScanoutWindow {}
unsafe impl Sync for ScanoutWindow {}

impl ScanoutWindow {
    pub fn new(
        ndk: &'static Ndk,
        width: u32,
        height: u32,
        images: usize,
        scanout: Arc<Scanout>,
        modifier: Option<u64>,
        last_swap_ns: Arc<AtomicU64>,
        say: fn(&str),
    ) -> Result<Self, String> {
        if ndk.ahb_allocate.is_none()
            || ndk.ahb_release.is_none()
            || ndk.ahb_to_anwb.is_none()
            || ndk.ahb_get_native_handle.is_none()
        {
            return Err("libnativewindow.so lacks AHardwareBuffer direct window symbols".into());
        }
        Ok(Self::with_allocator(
            Box::new(GrallocAllocator { ndk }),
            width,
            height,
            images,
            scanout,
            modifier,
            last_swap_ns,
            say,
        ))
    }

    fn with_allocator(
        allocator: Box<dyn SlotAllocator>,
        width: u32,
        height: u32,
        images: usize,
        scanout: Arc<Scanout>,
        modifier: Option<u64>,
        last_swap_ns: Arc<AtomicU64>,
        say: fn(&str),
    ) -> Self {
        let count = images.clamp(2, MAX_BUFFER_COUNT as usize);
        let raw = RawANativeWindow {
            common: AndroidNativeBase {
                magic: ANDROID_NATIVE_WINDOW_MAGIC,
                version: std::mem::size_of::<RawANativeWindow>() as c_int,
                reserved: [std::ptr::null_mut(); 4],
                inc_ref: anw_inc_ref,
                dec_ref: anw_dec_ref,
            },
            flags: 0,
            min_swap_interval: 0,
            max_swap_interval: 1,
            xdpi: 505.0,
            ydpi: 505.0,
            oem: [0; 4],
            set_swap_interval: anw_set_swap_interval,
            dequeue_buffer_deprecated: anw_dequeue_buffer_deprecated,
            lock_buffer_deprecated: anw_lock_buffer_deprecated,
            queue_buffer_deprecated: anw_queue_buffer_deprecated,
            query: anw_query,
            perform: anw_perform,
            cancel_buffer_deprecated: anw_cancel_buffer_deprecated,
            dequeue_buffer: anw_dequeue_buffer,
            queue_buffer: anw_queue_buffer,
            cancel_buffer: anw_cancel_buffer,
            reserved_proc: [anw_reserved_unsupported; 8],
        };
        let inner = Box::into_raw(Box::new(ScanoutWindowInner {
            raw,
            refs: AtomicUsize::new(1),
            scanout,
            allocator,
            modifier,
            last_swap_ns,
            say,
            state: Mutex::new(WinState {
                default_width: width,
                default_height: height,
                width,
                height,
                format: AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM,
                usage: DEFAULT_USAGE,
                target_count: count,
                dataspace: 0,
                dequeue_timeout_ns: -1,
                allocated_spec: None,
                slots: Vec::new(),
                free: VecDeque::new(),
                closed: false,
                alloc_err_logged: false,
            }),
            slot_free: Condvar::new(),
            queued_once: AtomicBool::new(false),
            next_frame_id: AtomicU64::new(1),
            unhandled_query_mask: AtomicU64::new(0),
            unhandled_perform_mask: AtomicU64::new(0),
        }));
        Self { inner }
    }

    #[cfg(target_os = "android")]
    pub fn hdr_caps(&self) -> u32 {
        // SAFETY: this handle owns a reference to the window throughout the allocation.
        let inner = unsafe { &*self.inner };
        let caps = inner.scanout.hdr_caps();
        if caps == 0 {
            return 0;
        }
        let modifier = inner.effective_modifier();
        let spec = inner.state.lock().unwrap_or_else(|e| e.into_inner()).current_spec(modifier);
        match inner.allocator.alloc_slot(spec.width, spec.height, scanout::RGB10A2, spec.usage, modifier) {
            Ok(slot) => {
                let checked = inner.scanout.check_hdr(&slot.layout, slot.dmabuf);
                inner.allocator.free_slot(slot);
                checked
            }
            Err(e) => {
                (inner.say)(&format!("the scanout: RGB10A2 unavailable ({e}), keeping SDR"));
                0
            }
        }
    }

    pub fn as_native_window(&self) -> *mut c_void {
        self.inner as *mut c_void
    }

    pub fn close(&self) {
        let inner = unsafe { &*self.inner };
        let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        inner.slot_free.notify_all();
    }
}

impl Drop for ScanoutWindow {
    fn drop(&mut self) {
        self.close();
        unsafe { ScanoutWindowInner::dec_ref_ptr(self.inner) };
    }
}

unsafe extern "C" fn anw_inc_ref(base: *mut AndroidNativeBase) {
    ScanoutWindowInner::inc_ref_ptr(base as *const ScanoutWindowInner);
}

unsafe extern "C" fn anw_dec_ref(base: *mut AndroidNativeBase) {
    ScanoutWindowInner::dec_ref_ptr(base as *mut ScanoutWindowInner);
}

unsafe extern "C" fn anw_set_swap_interval(_w: *mut RawANativeWindow, _interval: c_int) -> c_int {
    0
}

unsafe extern "C" fn anw_reserved_unsupported(_w: *mut RawANativeWindow) -> c_int {
    -libc::ENOSYS
}

unsafe extern "C" fn anw_lock_buffer_deprecated(_w: *mut RawANativeWindow, _buf: *mut c_void) -> c_int {
    0
}

unsafe extern "C" fn anw_query(w: *const RawANativeWindow, what: c_int, value: *mut c_int) -> c_int {
    if w.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let inner = ScanoutWindowInner::from_raw(w);
    let st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
    let ans = match what {
        NATIVE_WINDOW_WIDTH => st.width as c_int,
        NATIVE_WINDOW_HEIGHT => st.height as c_int,
        NATIVE_WINDOW_FORMAT => st.format as c_int,
        NATIVE_WINDOW_MIN_UNDEQUEUED_BUFFERS => MIN_UNDEQUEUED_BUFFERS,
        NATIVE_WINDOW_QUEUES_TO_WINDOW_COMPOSER => 1,
        NATIVE_WINDOW_CONCRETE_TYPE => 1,
        NATIVE_WINDOW_DEFAULT_WIDTH => st.default_width as c_int,
        NATIVE_WINDOW_DEFAULT_HEIGHT => st.default_height as c_int,
        NATIVE_WINDOW_TRANSFORM_HINT => 0,
        NATIVE_WINDOW_CONSUMER_RUNNING_BEHIND => 0,
        NATIVE_WINDOW_CONSUMER_USAGE_BITS => CONSUMER_USAGE as c_int,
        NATIVE_WINDOW_STICKY_TRANSFORM => 0,
        NATIVE_WINDOW_DEFAULT_DATASPACE => 0,
        NATIVE_WINDOW_BUFFER_AGE => 0,
        NATIVE_WINDOW_FRAME_TIMESTAMPS_SUPPORTS_PRESENT => 0,
        NATIVE_WINDOW_IS_VALID => i32::from(!st.closed),
        NATIVE_WINDOW_BUFFER_TRANSFORM => 0,
        NATIVE_WINDOW_DATASPACE => st.dataspace,
        NATIVE_WINDOW_MAX_BUFFER_COUNT => MAX_BUFFER_COUNT,
        NATIVE_WINDOW_LAYER_COUNT => 1,
        ANATIVEWINDOW_QUERY_MIN_SWAP_INTERVAL => 0,
        ANATIVEWINDOW_QUERY_MAX_SWAP_INTERVAL => 1,
        other => {
            let bit = 1u64.wrapping_shl((other as u32) & 63);
            if (inner.unhandled_query_mask.fetch_or(bit, Ordering::Relaxed) & bit) == 0 {
                (inner.say)(&format!("the scanout: direct window unhandled query({other})"));
            }
            return -libc::ENOSYS;
        }
    };
    *value = ans;
    0
}

unsafe extern "C" fn anw_perform(
    w: *mut RawANativeWindow,
    op: c_int,
    a0: usize,
    a1: usize,
    _a2: usize,
    _a3: usize,
) -> c_int {
    if w.is_null() {
        return -libc::EINVAL;
    }
    let inner = ScanoutWindowInner::from_raw(w);
    match op {
        NATIVE_WINDOW_SET_USAGE => {
            inner.state.lock().unwrap_or_else(|e| e.into_inner()).usage = a0 as u32 as u64;
            0
        }
        NATIVE_WINDOW_SET_USAGE64 => {
            inner.state.lock().unwrap_or_else(|e| e.into_inner()).usage = a0 as u64;
            0
        }
        NATIVE_WINDOW_GET_CONSUMER_USAGE64 => {
            if a0 == 0 {
                return -libc::EINVAL;
            }
            *(a0 as *mut u64) = CONSUMER_USAGE;
            0
        }
        NATIVE_WINDOW_SET_BUFFER_COUNT => {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let requested = a0;
            st.target_count = if requested == 0 {
                inner.scanout.images().max((MIN_UNDEQUEUED_BUFFERS + 1) as usize).clamp(2, MAX_BUFFER_COUNT as usize)
            } else {
                requested.clamp(2, MAX_BUFFER_COUNT as usize)
            };
            0
        }
        NATIVE_WINDOW_SET_BUFFERS_DIMENSIONS => {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let (dw, dh) = (a0 as u32, a1 as u32);
            st.width = if dw != 0 { dw } else { st.default_width };
            st.height = if dh != 0 { dh } else { st.default_height };
            0
        }
        NATIVE_WINDOW_SET_BUFFERS_FORMAT => {
            let format = if a0 == 0 { AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM } else { a0 as u32 };
            if scanout::sdr_buffer_fourcc(format).is_none()
                && !(format == scanout::RGB10A2 && inner.scanout.hdr_caps() != 0)
            {
                return -libc::EINVAL;
            }
            inner.state.lock().unwrap_or_else(|e| e.into_inner()).format = format;
            0
        }
        NATIVE_WINDOW_SET_BUFFERS_DATASPACE => {
            let dataspace = a0 as c_int;
            if hdr_dataspace(dataspace) {
                return -libc::EINVAL;
            }
            inner.state.lock().unwrap_or_else(|e| e.into_inner()).dataspace = dataspace;
            0
        }
        NATIVE_WINDOW_SET_DEQUEUE_TIMEOUT => {
            inner.state.lock().unwrap_or_else(|e| e.into_inner()).dequeue_timeout_ns = a0 as i64;
            0
        }
        NATIVE_WINDOW_SET_SHARED_BUFFER_MODE => {
            if a0 != 0 {
                -libc::ENOSYS
            } else {
                0
            }
        }
        NATIVE_WINDOW_GET_REFRESH_CYCLE_DURATION => {
            if a0 == 0 {
                return -libc::EINVAL;
            }
            let mhz = ready_refresh_mhz(&inner.scanout);
            let ns: i64 = if mhz > 0 { (1_000_000_000_000u64 / u64::from(mhz)) as i64 } else { 8_333_333 };
            *(a0 as *mut i64) = ns;
            0
        }
        NATIVE_WINDOW_GET_NEXT_FRAME_ID => {
            if a0 == 0 {
                return -libc::EINVAL;
            }
            *(a0 as *mut u64) = inner.next_frame_id.load(Ordering::Relaxed);
            0
        }
        NATIVE_WINDOW_ENABLE_FRAME_TIMESTAMPS => 0,
        NATIVE_WINDOW_GET_WIDE_COLOR_SUPPORT | NATIVE_WINDOW_GET_HDR_SUPPORT => {
            if a0 != 0 {
                *(a0 as *mut bool) = false;
            }
            0
        }
        NATIVE_WINDOW_TRY_ALLOCATE_BUFFERS => {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.ensure_allocated(inner.allocator.as_ref(), &inner.scanout, inner.effective_modifier(), inner.say) {
                0
            } else {
                -libc::ENOMEM
            }
        }
        NATIVE_WINDOW_API_CONNECT
        | NATIVE_WINDOW_API_CONNECT_WITH_LISTENER
        | NATIVE_WINDOW_API_DISCONNECT
        | NATIVE_WINDOW_SET_CROP
        | NATIVE_WINDOW_SET_BUFFERS_TRANSFORM
        | NATIVE_WINDOW_SET_BUFFERS_TIMESTAMP
        | NATIVE_WINDOW_SET_SCALING_MODE
        | NATIVE_WINDOW_SET_BUFFERS_USER_DIMENSIONS
        | NATIVE_WINDOW_SET_POST_TRANSFORM_CROP
        | NATIVE_WINDOW_SET_BUFFERS_STICKY_TRANSFORM
        | NATIVE_WINDOW_SET_SURFACE_DAMAGE
        | NATIVE_WINDOW_SET_AUTO_REFRESH
        | NATIVE_WINDOW_SET_AUTO_PREROTATION
        | NATIVE_WINDOW_SET_FRAME_RATE
        | NATIVE_WINDOW_SET_PRODUCER_THROTTLING_ENABLED
        | NATIVE_WINDOW_SET_SWAPCHAIN_HINT => 0,
        other => {
            let bit = 1u64.wrapping_shl((other as u32) & 63);
            if (inner.unhandled_perform_mask.fetch_or(bit, Ordering::Relaxed) & bit) == 0 {
                (inner.say)(&format!("the scanout: direct window unhandled perform({other}, a0={a0:#x}, a1={a1:#x})"));
            }
            -libc::ENOSYS
        }
    }
}

unsafe extern "C" fn anw_dequeue_buffer(
    w: *mut RawANativeWindow,
    out_buffer: *mut *mut c_void,
    out_fence_fd: *mut c_int,
) -> c_int {
    if w.is_null() || out_buffer.is_null() || out_fence_fd.is_null() {
        return -libc::EINVAL;
    }
    let inner = ScanoutWindowInner::from_raw(w);
    let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
    if st.closed {
        return -libc::ENODEV;
    }
    if !st.ensure_allocated(inner.allocator.as_ref(), &inner.scanout, inner.effective_modifier(), inner.say) {
        return -libc::ENOMEM;
    }
    let timeout_ns = st.dequeue_timeout_ns;
    while st.free.is_empty() && !st.closed {
        if timeout_ns >= 0 {
            let (next, res) = inner
                .slot_free
                .wait_timeout(st, Duration::from_nanos(timeout_ns as u64))
                .unwrap_or_else(|e| e.into_inner());
            st = next;
            if res.timed_out() && st.free.is_empty() {
                return -libc::ETIMEDOUT;
            }
        } else {
            st = inner.slot_free.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }
    if st.closed {
        return -libc::ENODEV;
    }
    let Some((idx, fence)) = st.free.pop_front() else {
        return -libc::EAGAIN;
    };
    st.slots[idx].in_use = true;
    *out_buffer = st.slots[idx].anwb;
    *out_fence_fd = fence;
    0
}

unsafe extern "C" fn anw_dequeue_buffer_deprecated(w: *mut RawANativeWindow, out_buffer: *mut *mut c_void) -> c_int {
    let mut fence: c_int = -1;
    let rc = anw_dequeue_buffer(w, out_buffer, &mut fence);
    if rc == 0 && fence >= 0 {
        // Wait synchronously if a deprecated caller cannot accept a fence fd.
        let mut pfd = libc::pollfd { fd: fence, events: libc::POLLIN, revents: 0 };
        let _ = libc::poll(&mut pfd, 1, 1000);
        libc::close(fence);
    }
    rc
}

unsafe extern "C" fn anw_queue_buffer(w: *mut RawANativeWindow, buffer: *mut c_void, fence_fd: c_int) -> c_int {
    if w.is_null() || buffer.is_null() {
        if fence_fd >= 0 {
            libc::close(fence_fd);
        }
        return -libc::EINVAL;
    }
    let inner = ScanoutWindowInner::from_raw(w);
    let found = {
        let st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.slots.iter().position(|s| s.anwb == buffer).map(|idx| (idx, st.slots[idx].layout, st.slots[idx].dmabuf))
    };
    let Some((idx, layout, dmabuf)) = found else {
        if fence_fd >= 0 {
            libc::close(fence_fd);
        }
        return -libc::EINVAL;
    };
    let acquire = (fence_fd >= 0).then(|| OwnedFd::from_raw_fd(fence_fd));
    let swap_ns = inner.last_swap_ns.swap(0, Ordering::AcqRel);
    let inner_ptr = w as *mut ScanoutWindowInner;
    ScanoutWindowInner::inc_ref_ptr(inner_ptr);
    let token = scanout::ImageToken::Direct(WindowSlotImage { inner: inner_ptr, idx });
    if !inner.queued_once.swap(true, Ordering::AcqRel) {
        (inner.say)(&format!(
            "the scanout: first frame queued directly from Vulkan ({}x{} stride {} modifier {:#018x})",
            layout.width, layout.height, layout.stride, layout.modifier
        ));
    }
    inner.next_frame_id.fetch_add(1, Ordering::Relaxed);
    let transfer = if layout.fourcc == scanout::AB30 { DRAW_TRANSFER.replace(0) } else { 0 };
    let _ = inner.scanout.present_token(&layout, dmabuf, acquire, token, swap_ns, transfer);
    0
}

unsafe extern "C" fn anw_queue_buffer_deprecated(w: *mut RawANativeWindow, buffer: *mut c_void) -> c_int {
    anw_queue_buffer(w, buffer, -1)
}

unsafe extern "C" fn anw_cancel_buffer(w: *mut RawANativeWindow, buffer: *mut c_void, fence_fd: c_int) -> c_int {
    if w.is_null() || buffer.is_null() {
        if fence_fd >= 0 {
            libc::close(fence_fd);
        }
        return -libc::EINVAL;
    }
    let inner = ScanoutWindowInner::from_raw(w);
    let idx = {
        let st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.slots.iter().position(|s| s.anwb == buffer)
    };
    match idx {
        Some(idx) => {
            inner.return_slot(idx, fence_fd);
            0
        }
        None => {
            if fence_fd >= 0 {
                libc::close(fence_fd);
            }
            -libc::EINVAL
        }
    }
}

unsafe extern "C" fn anw_cancel_buffer_deprecated(w: *mut RawANativeWindow, buffer: *mut c_void) -> c_int {
    anw_cancel_buffer(w, buffer, -1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    use std::os::fd::AsRawFd;

    struct FakeAllocator {
        next_id: AtomicU64,
        freed: Arc<AtomicUsize>,
    }

    impl SlotAllocator for FakeAllocator {
        fn alloc_slot(
            &self,
            width: u32,
            height: u32,
            _format: u32,
            usage: u64,
            modifier_override: Option<u64>,
        ) -> Result<BufferSlot, String> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
            assert!(fd >= 0);
            Ok(BufferSlot {
                ahb: std::ptr::null_mut(),
                anwb: (0x10000 + id * 0x100) as usize as *mut c_void,
                dmabuf: fd,
                layout: Layout {
                    id,
                    width,
                    height,
                    stride: width * 4,
                    offset: 0,
                    fourcc: scanout::DRM_FORMAT_ABGR8888,
                    modifier: scanout::modifier_for(usage, Some(true), modifier_override),
                },
                in_use: false,
            })
        }

        fn free_slot(&self, slot: BufferSlot) {
            if slot.dmabuf >= 0 {
                unsafe { libc::close(slot.dmabuf) };
            }
            self.freed.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn silent(_: &str) {}

    #[test]
    fn hdr_scope_is_local_to_one_draw() {
        kms_draw(scanout::PQ);
        assert_eq!(std::thread::spawn(|| DRAW_TRANSFER.get()).join().unwrap(), 0);
        assert_eq!(DRAW_TRANSFER.replace(0), scanout::PQ);
        kms_draw(scanout::HLG);
        kms_draw(0);
        assert_eq!(DRAW_TRANSFER.get(), 0);
    }

    #[test]
    fn ubwc_requires_handle_confirmation_and_linear_rollback_changes_allocation_usage() {
        let ubwc = scanout::DRM_FORMAT_MOD_QCOM_COMPRESSED;
        let linear = scanout::DRM_FORMAT_MOD_LINEAR;
        assert_eq!(gralloc_modifier(DEFAULT_USAGE, Some(true), None), Some(ubwc));
        assert_eq!(gralloc_modifier(DEFAULT_USAGE, Some(false), Some(ubwc)), Some(linear));
        assert_eq!(gralloc_modifier(DEFAULT_USAGE | scanout::USAGE_QCOM_UBWC, None, Some(ubwc)), None);
        assert_eq!(gralloc_modifier(DEFAULT_USAGE, Some(true), Some(linear)), None);
        let rgba = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM;
        assert_eq!(scanout_usage(DEFAULT_USAGE, rgba, Some(ubwc)), DEFAULT_USAGE | scanout::USAGE_QCOM_UBWC);
        assert_eq!(scanout_usage(DEFAULT_USAGE | 2, rgba, Some(ubwc)), DEFAULT_USAGE | 2);
        assert_eq!(scanout_usage(DEFAULT_USAGE, scanout::RGB10A2, Some(ubwc)), DEFAULT_USAGE);
        assert_eq!(scanout_usage(DEFAULT_USAGE | scanout::USAGE_QCOM_UBWC, rgba, Some(linear)), DEFAULT_USAGE | 2);
        assert_eq!(scanout_usage(DEFAULT_USAGE, rgba, None), DEFAULT_USAGE);

        // Non-Qualcomm gralloc: GraphicBufferMapper::getPixelFormatModifier supplies true modifier before linear fallback.
        const AFBC: u64 = 0x0800_0000_0000_0011;
        assert_eq!(gralloc_modifier_with_mapper(DEFAULT_USAGE, None, Some(AFBC), None), Some(AFBC));
        assert_eq!(gralloc_modifier_with_mapper(DEFAULT_USAGE, None, Some(linear), None), Some(linear));
        assert_eq!(gralloc_modifier_with_mapper(DEFAULT_USAGE, None, None, None), Some(linear));
        // Qualcomm handle confirmation still takes precedence over mapper_modifier.
        assert_eq!(gralloc_modifier_with_mapper(DEFAULT_USAGE, Some(true), Some(AFBC), None), Some(ubwc));
        assert_eq!(gralloc_modifier_with_mapper(DEFAULT_USAGE, Some(false), Some(AFBC), None), Some(linear));
        // USAGE_QCOM_UBWC without Qualcomm handle confirmation remains unverifiable.
        assert_eq!(
            gralloc_modifier_with_mapper(DEFAULT_USAGE | scanout::USAGE_QCOM_UBWC, None, Some(ubwc), Some(ubwc)),
            None
        );
    }

    #[test]
    fn require_linear_signal_recreates_scanout_window_slots_as_linear_once() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) },
            0
        );
        let peer = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let scanout = Scanout::new(
            scanout::Config {
                address: scanout::Address::Fd(sv[0]),
                width: 720,
                height: 1560,
                refresh_mhz: 60_000,
                images: 2,
                modifier: None,
            },
            silent,
        );
        scanout.ensure_link();
        let mut buf = [0u8; scanout::PACKET_SIZE];
        assert_eq!(
            unsafe { libc::recv(peer.as_raw_fd(), buf.as_mut_ptr() as *mut c_void, buf.len(), 0) as usize },
            scanout::PACKET_SIZE
        );
        let mut ready = scanout::Packet::new(scanout::READY);
        ready.flags = scanout::SHOWING;
        ready.refresh_mhz = 60_000;
        let enc = ready.encode();
        assert_eq!(
            unsafe { libc::send(peer.as_raw_fd(), enc.as_ptr() as *const c_void, enc.len(), 0) as usize },
            enc.len()
        );
        assert!(scanout.wait_showing(Duration::from_secs(1)));

        let freed = Arc::new(AtomicUsize::new(0));
        let win = ScanoutWindow::with_allocator(
            Box::new(FakeAllocator { next_id: AtomicU64::new(1), freed: freed.clone() }),
            720,
            1560,
            2,
            scanout.clone(),
            None,
            Arc::new(AtomicU64::new(0)),
            silent,
        );
        let raw = win.as_native_window() as *mut RawANativeWindow;
        unsafe {
            // Initial frame uses non-linear UBWC modifier.
            let mut b1: *mut c_void = std::ptr::null_mut();
            let mut f1: c_int = 0;
            assert_eq!(anw_dequeue_buffer(raw, &mut b1, &mut f1), 0);
            assert_eq!(anw_queue_buffer(raw, b1, -1), 0);

            let mut p1 = [0u8; scanout::PACKET_SIZE];
            let mut p2 = [0u8; scanout::PACKET_SIZE];
            assert_eq!(libc::recv(peer.as_raw_fd(), p1.as_mut_ptr() as *mut c_void, p1.len(), 0) as usize, p1.len());
            assert_eq!(libc::recv(peer.as_raw_fd(), p2.as_mut_ptr() as *mut c_void, p2.len(), 0) as usize, p2.len());
            let pkt_buf = scanout::Packet::decode(&p1).unwrap();
            let pkt_frm = scanout::Packet::decode(&p2).unwrap();
            assert_eq!(pkt_buf.magic, scanout::BUFFER);
            assert_eq!(pkt_buf.modifier, scanout::DRM_FORMAT_MOD_QCOM_COMPRESSED);

            // Peer rejects UBWC by sending READY(SHOWING | REQUIRE_LINEAR) and releasing the frame.
            let mut req_lin = scanout::Packet::new(scanout::READY);
            req_lin.flags = scanout::SHOWING | scanout::REQUIRE_LINEAR;
            req_lin.refresh_mhz = 60_000;
            let req_enc = req_lin.encode();
            assert_eq!(
                libc::send(peer.as_raw_fd(), req_enc.as_ptr() as *const c_void, req_enc.len(), 0) as usize,
                req_enc.len()
            );
            let mut rel = scanout::Packet::new(scanout::RELEASED);
            rel.buffer = pkt_frm.buffer;
            rel.seq = pkt_frm.seq;
            let rel_enc = rel.encode();
            assert_eq!(
                libc::send(peer.as_raw_fd(), rel_enc.as_ptr() as *const c_void, rel_enc.len(), 0) as usize,
                rel_enc.len()
            );

            // Wait until scanout-link processes READY(REQUIRE_LINEAR) and releases the in-use slot.
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !scanout.require_linear() && std::time::Instant::now() < deadline {
                std::thread::yield_now();
            }
            assert!(scanout.require_linear());
            // Wait until slot 0 is returned so ensure_allocated can recreate the pool cleanly.
            loop {
                let any_in_use = {
                    let st = (*win.inner).state.lock().unwrap();
                    st.slots.iter().any(|s| s.in_use)
                };
                if !any_in_use || std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::yield_now();
            }

            // Next dequeue recreates the 2 slots with modifier = DRM_FORMAT_MOD_LINEAR (freeing old 2 slots).
            let mut b2: *mut c_void = std::ptr::null_mut();
            let mut f2: c_int = 0;
            assert_eq!(anw_dequeue_buffer(raw, &mut b2, &mut f2), 0);
            assert_eq!(freed.load(Ordering::Relaxed), 2);
            assert_eq!(anw_queue_buffer(raw, b2, -1), 0);

            // Drain FORGET for old buffer, then verify new BUFFER carries linear modifier 0.
            let mut saw_linear_buffer = false;
            for _ in 0..4 {
                let mut pkt_raw = [0u8; scanout::PACKET_SIZE];
                assert_eq!(
                    libc::recv(peer.as_raw_fd(), pkt_raw.as_mut_ptr() as *mut c_void, pkt_raw.len(), 0) as usize,
                    pkt_raw.len()
                );
                let pkt = scanout::Packet::decode(&pkt_raw).unwrap();
                if pkt.magic == scanout::BUFFER {
                    assert_eq!(pkt.modifier, scanout::DRM_FORMAT_MOD_LINEAR);
                    saw_linear_buffer = true;
                    break;
                }
            }
            assert!(saw_linear_buffer);
        }
        drop(win);
        drop(peer);
    }

    #[test]
    fn raw_native_window_matches_aosp_64bit_vtable_offsets() {
        assert_eq!(offset_of!(AndroidNativeBase, inc_ref), 0x28);
        assert_eq!(offset_of!(AndroidNativeBase, dec_ref), 0x30);
        assert_eq!(offset_of!(RawANativeWindow, set_swap_interval), 0x70);
        assert_eq!(offset_of!(RawANativeWindow, query), 0x90);
        assert_eq!(offset_of!(RawANativeWindow, perform), 0x98);
        assert_eq!(offset_of!(RawANativeWindow, dequeue_buffer), 0xa8);
        assert_eq!(offset_of!(RawANativeWindow, queue_buffer), 0xb0);
        assert_eq!(offset_of!(RawANativeWindow, cancel_buffer), 0xb8);
        assert_eq!(offset_of!(RawANativeWindow, reserved_proc), 0xc0);
        assert_eq!(size_of::<RawANativeWindow>(), 0x100);
        assert_eq!(unsafe { anw_reserved_unsupported(std::ptr::null_mut()) }, -libc::ENOSYS);
    }

    #[test]
    fn query_perform_and_swapchain_predequeue_cancel_cycle() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) },
            0
        );
        let peer = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let scanout = Scanout::new(
            scanout::Config {
                address: scanout::Address::Fd(sv[0]),
                width: 1440,
                height: 3120,
                refresh_mhz: 120_000,
                images: 4,
                modifier: None,
            },
            silent,
        );
        let freed = Arc::new(AtomicUsize::new(0));
        let win = ScanoutWindow::with_allocator(
            Box::new(FakeAllocator { next_id: AtomicU64::new(1), freed: freed.clone() }),
            1440,
            3120,
            4,
            scanout.clone(),
            None,
            Arc::new(AtomicU64::new(0)),
            silent,
        );
        let raw = win.as_native_window() as *mut RawANativeWindow;

        unsafe {
            let mut val: c_int = 0;
            assert_eq!(anw_query(raw, NATIVE_WINDOW_WIDTH, &mut val), 0);
            assert_eq!(val, 1440);
            assert_eq!(anw_query(raw, NATIVE_WINDOW_HEIGHT, &mut val), 0);
            assert_eq!(val, 3120);
            assert_eq!(anw_query(raw, NATIVE_WINDOW_MIN_UNDEQUEUED_BUFFERS, &mut val), 0);
            assert_eq!(val, MIN_UNDEQUEUED_BUFFERS);

            let mut hdr = true;
            assert_eq!(anw_perform(raw, NATIVE_WINDOW_GET_HDR_SUPPORT, &mut hdr as *mut bool as usize, 0, 0, 0), 0);
            assert!(!hdr);
            assert_eq!(anw_perform(raw, NATIVE_WINDOW_SET_BUFFERS_FORMAT, 0x2b, 0, 0, 0), -libc::EINVAL);
            assert_eq!(anw_query(raw, NATIVE_WINDOW_FORMAT, &mut val), 0);
            assert_eq!(val as u32, AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM);
            assert_eq!(anw_perform(raw, NATIVE_WINDOW_SET_BUFFERS_DATASPACE, 142671872, 0, 0, 0), 0); // sRGB
            for hdr_space in [163971072, 302383104, 406913024] {
                // BT.2020 PQ, limited HLG, scRGB linear
                assert_eq!(anw_perform(raw, NATIVE_WINDOW_SET_BUFFERS_DATASPACE, hdr_space, 0, 0, 0), -libc::EINVAL);
            }
            assert_eq!(anw_query(raw, NATIVE_WINDOW_DATASPACE, &mut val), 0);
            assert_eq!(val, 142671872);

            let mut usage64: u64 = 0;
            assert_eq!(
                anw_perform(raw, NATIVE_WINDOW_GET_CONSUMER_USAGE64, &mut usage64 as *mut u64 as usize, 0, 0, 0),
                0
            );
            assert_eq!(usage64, CONSUMER_USAGE);
            assert_eq!(anw_perform(raw, NATIVE_WINDOW_SET_BUFFER_COUNT, 4, 0, 0, 0), 0);

            // Simulate vkCreateSwapchainKHR pre-dequeue of all 4 buffers + cancel of all 4.
            let mut bufs = Vec::new();
            for _ in 0..4 {
                let mut b: *mut c_void = std::ptr::null_mut();
                let mut f: c_int = 99;
                assert_eq!(anw_dequeue_buffer(raw, &mut b, &mut f), 0);
                assert!(!b.is_null());
                assert_eq!(f, -1);
                bufs.push(b);
            }
            for b in bufs {
                assert_eq!(anw_cancel_buffer(raw, b, -1), 0);
            }

            // Queueing when not showing drops cleanly and returns the slot immediately.
            let mut b: *mut c_void = std::ptr::null_mut();
            let mut f: c_int = 0;
            assert_eq!(anw_dequeue_buffer(raw, &mut b, &mut f), 0);
            assert_eq!(anw_queue_buffer(raw, b, -1), 0);
            // Slot must be back in the free queue so 4 buffers can still be dequeued.
            for _ in 0..4 {
                let mut b2: *mut c_void = std::ptr::null_mut();
                let mut f2: c_int = 0;
                assert_eq!(anw_dequeue_buffer(raw, &mut b2, &mut f2), 0);
            }
        }
        drop(win);
        drop(peer);
        let _ = scanout;
        assert_eq!(freed.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn queue_and_release_returns_slot_with_kms_fence() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) },
            0
        );
        let peer = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let scanout = Scanout::new(
            scanout::Config {
                address: scanout::Address::Fd(sv[0]),
                width: 1440,
                height: 3120,
                refresh_mhz: 0,
                images: 2,
                modifier: None,
            },
            silent,
        );
        scanout.ensure_link();
        assert_eq!(ready_refresh_mhz(&scanout), 0);
        // Read HELLO and send READY(showing=true).
        let mut buf = [0u8; scanout::PACKET_SIZE];
        let n = unsafe { libc::recv(peer.as_raw_fd(), buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
        assert_eq!(n as usize, scanout::PACKET_SIZE);
        let mut ready = scanout::Packet::new(scanout::READY);
        ready.flags = scanout::SHOWING;
        ready.refresh_mhz = 120_000;
        let enc = ready.encode();
        assert_eq!(
            unsafe { libc::send(peer.as_raw_fd(), enc.as_ptr() as *const c_void, enc.len(), 0) as usize },
            enc.len()
        );
        assert!(scanout.wait_showing(Duration::from_secs(1)));
        assert_eq!(ready_refresh_mhz(&scanout), 120_000);

        let freed = Arc::new(AtomicUsize::new(0));
        let win = ScanoutWindow::with_allocator(
            Box::new(FakeAllocator { next_id: AtomicU64::new(1), freed }),
            1440,
            3120,
            2,
            scanout.clone(),
            None,
            Arc::new(AtomicU64::new(42)),
            silent,
        );
        let raw = win.as_native_window() as *mut RawANativeWindow;
        unsafe {
            let mut b1: *mut c_void = std::ptr::null_mut();
            let mut f1: c_int = 0;
            assert_eq!(anw_dequeue_buffer(raw, &mut b1, &mut f1), 0);
            assert_eq!(anw_queue_buffer(raw, b1, -1), 0);

            // Peer receives BUFFER + FRAME.
            let mut p1 = [0u8; scanout::PACKET_SIZE];
            let mut p2 = [0u8; scanout::PACKET_SIZE];
            assert_eq!(libc::recv(peer.as_raw_fd(), p1.as_mut_ptr() as *mut c_void, p1.len(), 0) as usize, p1.len());
            assert_eq!(libc::recv(peer.as_raw_fd(), p2.as_mut_ptr() as *mut c_void, p2.len(), 0) as usize, p2.len());
            let pkt_buf = scanout::Packet::decode(&p1).unwrap();
            let pkt_frm = scanout::Packet::decode(&p2).unwrap();
            assert_eq!(pkt_buf.magic, scanout::BUFFER);
            assert_eq!(pkt_buf.modifier, scanout::DRM_FORMAT_MOD_QCOM_COMPRESSED);
            assert_eq!(pkt_frm.magic, scanout::FRAME);
            assert_eq!(pkt_frm.time_ns, 42);

            // Send RELEASED back so slot 0 returns.
            let mut rel = scanout::Packet::new(scanout::RELEASED);
            rel.buffer = pkt_frm.buffer;
            rel.seq = pkt_frm.seq;
            let rel_enc = rel.encode();
            assert_eq!(
                libc::send(peer.as_raw_fd(), rel_enc.as_ptr() as *const c_void, rel_enc.len(), 0) as usize,
                rel_enc.len()
            );

            // Drain slot 1 then verify slot 0 comes back.
            let mut b2: *mut c_void = std::ptr::null_mut();
            let mut f2: c_int = 0;
            assert_eq!(anw_dequeue_buffer(raw, &mut b2, &mut f2), 0);
            assert_ne!(b2, b1);
            let mut b3: *mut c_void = std::ptr::null_mut();
            let mut f3: c_int = 0;
            assert_eq!(anw_dequeue_buffer(raw, &mut b3, &mut f3), 0);
            assert_eq!(b3, b1);
        }
    }

    #[test]
    fn min_undequeued_buffers_negotiates_five_to_six_inflight_images_at_120hz() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) },
            0
        );
        let peer = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let scanout = Scanout::new(
            scanout::Config {
                address: scanout::Address::Fd(sv[0]),
                width: 1440,
                height: 3120,
                refresh_mhz: 120_000,
                images: 4,
                modifier: None,
            },
            silent,
        );
        let freed = Arc::new(AtomicUsize::new(0));
        let win = ScanoutWindow::with_allocator(
            Box::new(FakeAllocator { next_id: AtomicU64::new(1), freed: freed.clone() }),
            1440,
            3120,
            4,
            scanout.clone(),
            None,
            Arc::new(AtomicU64::new(0)),
            silent,
        );
        let raw = win.as_native_window() as *mut RawANativeWindow;

        unsafe {
            let mut min_undeq: c_int = 0;
            let mut max_bufs: c_int = 0;
            assert_eq!(anw_query(raw, NATIVE_WINDOW_MIN_UNDEQUEUED_BUFFERS, &mut min_undeq), 0);
            assert_eq!(anw_query(raw, NATIVE_WINDOW_MAX_BUFFER_COUNT, &mut max_bufs), 0);
            // Android libvulkan computes minImageCount = min_undequeued + 1; verify it negotiates 5..=6 images.
            let min_image_count = min_undeq + 1;
            assert!(
                (5..=6).contains(&min_image_count),
                "expected 5..=6 negotiated swapchain images, got {min_image_count}"
            );
            assert!(max_bufs >= 6);

            // Negotiating 6 buffers works cleanly (pre-dequeue all 6, cancel all 6, then hold 5 in flight + 1 free).
            assert_eq!(anw_perform(raw, NATIVE_WINDOW_SET_BUFFER_COUNT, 6, 0, 0, 0), 0);
            let mut bufs = Vec::new();
            for _ in 0..6 {
                let mut b: *mut c_void = std::ptr::null_mut();
                let mut f: c_int = -1;
                assert_eq!(anw_dequeue_buffer(raw, &mut b, &mut f), 0);
                assert!(!b.is_null());
                bufs.push(b);
            }
            // All 6 slots are distinct.
            for i in 0..bufs.len() {
                for j in (i + 1)..bufs.len() {
                    assert_ne!(bufs[i], bufs[j]);
                }
            }
            for b in bufs {
                assert_eq!(anw_cancel_buffer(raw, b, -1), 0);
            }

            // Refresh cycle duration reports 120 Hz (~8.333 ms).
            let mut cycle_ns: i64 = 0;
            assert_eq!(
                anw_perform(raw, NATIVE_WINDOW_GET_REFRESH_CYCLE_DURATION, &mut cycle_ns as *mut i64 as usize, 0, 0, 0),
                0
            );
            assert_eq!(cycle_ns, 8_333_333);
        }
        drop(win);
        drop(peer);
        let _ = scanout;
        assert_eq!(freed.load(Ordering::Relaxed), 6);
    }
}
